#
# Copyright © 2018 Sven Ruppert (contact@sven-ruppert.com)
#
# Licensed under the EUPL, Version 1.2 or - as soon they will be
# approved by the European Commission - subsequent versions of the
# EUPL (the "Licence"); You may not use this work except in
# compliance with the Licence. You may obtain a copy of the Licence at:
#
# https://joinup.ec.europa.eu/software/page/eupl
#
"""
Tests of scripts/enforcer-evidence.py (security analysis 2026-12-22, SC164).

testdata/enforcer holds a three-project reactor (root.pom with two
executions, alpha.pom inheriting them and adding one, bom.pom without a
parent) and three logs that Maven 4.0.0-rc-5 with maven-enforcer-plugin 3.7.0
wrote for it: passing.txt (validate), skipped.txt (-Denforcer.skip=true) and
partial-skip.txt (-Denforcer.skipRules=bannedRepositories). Only the lines
that name local paths were dropped. The header lines of skipped.txt are the
same as those of passing.txt, which is what the enforcer stage of the gate
counted up to 00.86.00.

The script runs as a separate process, as the gate runs it; no Maven build.

Run: python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]
SCRIPT = REPOSITORY / "scripts" / "enforcer-evidence.py"
FIXTURES = Path(__file__).resolve().parent / "testdata" / "enforcer"
HEADER = re.compile(r"^\[INFO\] --- enforcer:[^ ]+:enforce \(([^)]+)\) @ ", re.MULTILINE)


def clean_environment():
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "HOME": tempfile.gettempdir()}


class Reactor(unittest.TestCase):
    """A copy of the fixture reactor in a temporary directory (no git: the script walks the tree)."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="enforcer-evidence-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        shutil.copy(FIXTURES / "root.pom", self.root / "pom.xml")
        for module in ("alpha", "bom"):
            (self.root / module).mkdir()
            shutil.copy(FIXTURES / f"{module}.pom", self.root / module / "pom.xml")

    def run_script(self, *arguments, environment=None):
        return subprocess.run(["python3", "-I", str(SCRIPT), *arguments, "--root", str(self.root)],
                              capture_output=True, text=True, timeout=60, env=environment or clean_environment())

    def evidence(self, log_text):
        log = self.root / "build.log"
        log.write_text(log_text, encoding="utf-8")
        return self.run_script("evidence", "--log", str(log))

    def edit(self, relative, old, new):
        path = self.root / relative
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1), encoding="utf-8")


class EvidenceTest(Reactor):

    def test_the_passing_log_passes(self):
        run = self.evidence((FIXTURES / "passing.txt").read_text(encoding="utf-8"))
        self.assertEqual(0, run.returncode, run.stdout + run.stderr)
        self.assertEqual("ban-mocking-frameworks 2/2, enforce-repository-hygiene 2/2, ban-json-libraries 1/1 "
                         "projects with every rule passed (2 projects inherit the root rules)", run.stdout.strip())

    def test_the_skipped_log_fails_although_every_header_line_is_there(self):
        skipped = (FIXTURES / "skipped.txt").read_text(encoding="utf-8")
        passing = (FIXTURES / "passing.txt").read_text(encoding="utf-8")
        # The count of header lines, the evidence of the gate up to 00.86.00, cannot tell them apart.
        self.assertEqual(HEADER.findall(passing), HEADER.findall(skipped))
        run = self.evidence(skipped)
        self.assertEqual(1, run.returncode, run.stdout)
        for execution, project in (("ban-mocking-frameworks", "fixture-parent"),
                                   ("enforce-repository-hygiene", "fixture-parent"),
                                   ("ban-mocking-frameworks", "fixture-alpha"),
                                   ("enforce-repository-hygiene", "fixture-alpha"),
                                   ("ban-json-libraries", "fixture-alpha")):
            self.assertIn(f'{execution} @ {project}: skipped ("Skipping Rule Enforcement.")', run.stdout)
        self.assertIn("5 finding(s)", run.stdout)

    def test_a_rule_left_out_with_skip_rules_fails(self):
        run = self.evidence((FIXTURES / "partial-skip.txt").read_text(encoding="utf-8"))
        self.assertEqual(1, run.returncode, run.stdout)
        for project in ("fixture-parent", "fixture-alpha"):
            self.assertIn(f"enforce-repository-hygiene @ {project}: 1 of 2 rule(s) reported passed, "
                          "missing BannedRepositories", run.stdout)
        self.assertIn("2 finding(s)", run.stdout)

    def test_an_execution_that_did_not_run_fails(self):
        passing = (FIXTURES / "passing.txt").read_text(encoding="utf-8")
        without = re.sub(r"\[INFO\] --- enforcer:[^\n]*\(ban-json-libraries\) @ fixture-alpha ---\n[^\n]*\n", "",
                         passing)
        self.assertNotEqual(passing, without)
        run = self.evidence(without)
        self.assertEqual(1, run.returncode, run.stdout)
        self.assertIn("ban-json-libraries @ fixture-alpha: did not run", run.stdout)

    def test_a_project_without_the_root_as_parent_expects_nothing(self):
        run = self.evidence((FIXTURES / "passing.txt").read_text(encoding="utf-8"))
        self.assertNotIn("fixture-bom", run.stdout)

    def test_the_expectations_of_this_repository(self):
        """Every execution of the root POM, the Guava rule of SC166 included, in every inheriting project."""
        run = subprocess.run(["python3", "-I", "-B", "-c", (
            "import importlib.util, sys\n"
            f"spec = importlib.util.spec_from_file_location('evidence', {str(SCRIPT)!r})\n"
            "module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)\n"
            f"expected, root, projects = module.expectations({str(REPOSITORY)!r})\n"
            "print(len(projects)); print(' '.join(sorted(root)))\n"
            "print(' '.join(sorted({e[0] for e in expected if e[0] not in root})))\n")],
            capture_output=True, text=True, timeout=60, env=clean_environment())
        self.assertEqual(0, run.returncode, run.stderr)
        count, root, modules = run.stdout.splitlines()
        reactor = subprocess.run(["python3", "-I", str(REPOSITORY / "scripts" / "lib" / "reactor.py"), "libraries"],
                                 capture_output=True, text=True, check=True).stdout.split()
        demos = subprocess.run(["python3", "-I", str(REPOSITORY / "scripts" / "lib" / "reactor.py"), "demos"],
                               capture_output=True, text=True, check=True).stdout.split()
        # The root project and every module but the BOM, which has no parent.
        self.assertEqual(len(reactor) + len(demos), int(count))
        for execution in ("enforce-maven-3", "ban-mocking-frameworks", "ban-vulnerable-jackson",
                          "ban-vulnerable-vaadin", "ban-vulnerable-guava", "enforce-repository-hygiene",
                          "enforce-release-dependencies", "enforce-dependency-convergence"):
            self.assertIn(execution, root.split())
        for execution in ("ban-json-libraries", "ban-json-libraries-on-compile-runtime", "ban-jose-libraries",
                          "ban-external-autoservice"):
            self.assertIn(execution, modules.split())


class ConfigTest(Reactor):

    def assert_finding(self, run, text):
        self.assertEqual(1, run.returncode, run.stdout + run.stderr)
        self.assertIn(text, run.stdout)

    def test_the_fixture_reactor_passes(self):
        run = self.run_script("config")
        self.assertEqual(0, run.returncode, run.stdout + run.stderr)

    def test_a_skip_property_in_a_module_is_found_with_its_line(self):
        self.edit("alpha/pom.xml", "<packaging>pom</packaging>",
                  "<packaging>pom</packaging>\n    <properties>\n        <enforcer.skip>true</enforcer.skip>\n"
                  "    </properties>")
        run = self.run_script("config")
        line = next(number for number, text in
                    enumerate((self.root / "alpha" / "pom.xml").read_text(encoding="utf-8").splitlines(), 1)
                    if "<enforcer.skip>" in text)
        self.assert_finding(run, f"alpha/pom.xml:{line}: sets the property enforcer.skip")

    def test_every_switch_property_is_found(self):
        for property_ in ("enforcer.skipRules", "enforcer.failIfNoRules", "enforcer.fail"):
            with self.subTest(property_):
                self.setUp()
                self.edit("pom.xml", "<packaging>pom</packaging>",
                          f"<packaging>pom</packaging>\n    <properties><{property_}>x</{property_}></properties>")
                self.assert_finding(self.run_script("config"), f"sets the property {property_}")

    def test_a_skip_in_a_module_execution_is_found(self):
        self.edit("alpha/pom.xml", "<id>ban-json-libraries</id>",
                  "<id>ban-json-libraries</id>\n                        <configuration><skip>true</skip></configuration>")
        self.assert_finding(self.run_script("config"), "sets <skip> to 'true' (only false is allowed)")

    def test_rules_to_skip_fail_and_fail_if_no_rules_are_found(self):
        self.edit("pom.xml", "<fail>true</fail>",
                  "<fail>false</fail><failIfNoRules>false</failIfNoRules><rulesToSkip>bannedRepositories</rulesToSkip>")
        run = self.run_script("config")
        self.assert_finding(run, "sets <fail> to 'false' (only true is allowed)")
        self.assertIn("sets <failIfNoRules> to 'false' (only true is allowed)", run.stdout)
        self.assertIn("names <rulesToSkip>, which leaves rules out", run.stdout)

    def test_the_values_of_the_root_pom_of_this_repository_are_allowed(self):
        self.edit("pom.xml", "<artifactId>maven-enforcer-plugin</artifactId>",
                  "<artifactId>maven-enforcer-plugin</artifactId>\n                <configuration><skip>false</skip>"
                  "<failIfNoRules>true</failIfNoRules><fail>true</fail></configuration>")
        run = self.run_script("config")
        self.assertEqual(0, run.returncode, run.stdout)

    def test_the_maven_config_files_are_checked(self):
        (self.root / ".mvn").mkdir()
        (self.root / ".mvn" / "maven.config").write_text("--strict-checksums\n-Denforcer.skip=true\n", encoding="utf-8")
        (self.root / ".mvn" / "jvm.config").write_text("-Xmx1g -Denforcer.fail=false\n", encoding="utf-8")
        run = self.run_script("config")
        self.assert_finding(run, ".mvn/maven.config:2: names enforcer.skip")
        self.assertIn(".mvn/jvm.config:1: names enforcer.fail", run.stdout)

    def test_maven_args_and_maven_opts_are_checked(self):
        for variable in ("MAVEN_ARGS", "MAVEN_OPTS"):
            with self.subTest(variable):
                run = self.run_script("config", environment=dict(clean_environment(),
                                                                 **{variable: "-Denforcer.skip=true"}))
                self.assert_finding(run, f"environment: {variable} mentions enforcer.")

    def test_the_poms_of_this_repository_pass(self):
        run = subprocess.run(["python3", "-I", str(SCRIPT), "config", "--root", str(REPOSITORY)],
                             capture_output=True, text=True, timeout=60, env=clean_environment())
        self.assertEqual(0, run.returncode, run.stdout + run.stderr)

    def test_the_root_pom_of_this_repository_fixes_the_switches(self):
        """SC164 step 1: a value in the POM takes precedence over the user property."""
        text = (REPOSITORY / "pom.xml").read_text(encoding="utf-8")
        plugin = text[text.index("<artifactId>maven-enforcer-plugin</artifactId>"):]
        configuration = plugin[:plugin.index("<executions>")]
        for element in ("<skip>false</skip>", "<failIfNoRules>true</failIfNoRules>", "<fail>true</fail>"):
            self.assertIn(element, configuration)


if __name__ == "__main__":
    unittest.main()
