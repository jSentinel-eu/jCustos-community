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
Tests of the checks in scripts/consumer-probe.py (SA44). Each test writes the
POM or the dependency list the check reads into a temporary directory; the
values are synthetic. Maven is not started: the gate runs the probe end to end.

Run: python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests
"""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROBE = os.path.join(SCRIPTS, "consumer-probe.py")
ROOT_POM = os.path.join(os.path.dirname(SCRIPTS), "pom.xml")

_spec = importlib.util.spec_from_file_location("consumer_probe", PROBE)
probe = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(probe)


def pom(body):
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<project xmlns="http://maven.apache.org/POM/4.0.0">\n'
            f'<modelVersion>4.0.0</modelVersion>{body}</project>\n')


def managed(*entries):
    dependencies = "".join(
        f"<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>"
        f"<version>1</version>{extra}</dependency>" for group, artifact, extra in entries)
    return f"<dependencyManagement><dependencies>{dependencies}</dependencies></dependencyManagement>"


def repository(identifier, url, snapshots="false", item="repository"):
    return (f"<{item}><id>{identifier}</id><url>{url}</url>"
            f"<snapshots><enabled>{snapshots}</enabled></snapshots></{item}>")


class ConsumerProbeChecksTest(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

    def write(self, name, content):
        path = os.path.join(self.directory.name, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        return path

    def test_bom_with_own_entries_only_passes(self):
        path = self.write("bom.pom", pom(managed(("eu.jsentinel", "jCustos-core", ""),
                                                 ("eu.jsentinel", "jCustos-rest", ""))))
        problems, count = probe.check_bom(path)
        self.assertEqual([], problems)
        self.assertEqual(2, count)

    def test_bom_managing_a_third_party_artefact_fails(self):
        path = self.write("bom.pom", pom(managed(("eu.jsentinel", "jCustos-core", ""),
                                                 ("tools.jackson.core", "jackson-databind", ""))))
        problems, _ = probe.check_bom(path)
        self.assertEqual(1, len(problems))
        self.assertIn("tools.jackson.core:jackson-databind", problems[0])

    def test_bom_importing_another_bom_fails(self):
        path = self.write("bom.pom", pom(managed(
            ("eu.jsentinel", "jCustos-other-bom", "<type>pom</type><scope>import</scope>"))))
        problems, _ = probe.check_bom(path)
        self.assertTrue(any("imports" in problem for problem in problems), problems)

    def test_bom_with_a_parent_fails(self):
        parent = ("<parent><groupId>eu.jsentinel</groupId><artifactId>jCustos-community-parent</artifactId>"
                  "<version>1</version></parent>")
        path = self.write("bom.pom", pom(parent + managed(("eu.jsentinel", "jCustos-core", ""))))
        problems, _ = probe.check_bom(path)
        self.assertTrue(any("<parent>" in problem for problem in problems), problems)

    def test_empty_bom_fails(self):
        problems, _ = probe.check_bom(self.write("bom.pom", pom("")))
        self.assertEqual(1, len(problems))

    def test_allowed_repositories_pass(self):
        body = ("<repositories>"
                + repository("jsentinel-releases", "https://repo.jsentinel.eu/releases")
                + repository("central", "https://repo.maven.apache.org/maven2")
                + "</repositories><pluginRepositories>"
                + repository("central", "https://repo.maven.apache.org/maven2", item="pluginRepository")
                + "</pluginRepositories>")
        problems, count = probe.check_repositories(self.write("parent.pom", pom(body)))
        self.assertEqual([], problems)
        self.assertEqual(3, count)

    def test_foreign_repository_fails(self):
        body = "<repositories>" + repository("other", "https://repo.example.org/maven") + "</repositories>"
        problems, _ = probe.check_repositories(self.write("parent.pom", pom(body)))
        self.assertEqual(1, len(problems))
        self.assertIn("https://repo.example.org/maven", problems[0])

    def test_lookalike_host_fails(self):
        body = ("<pluginRepositories>"
                + repository("x", "https://repo.jsentinel.eu.example.org/releases", item="pluginRepository")
                + "</pluginRepositories>")
        problems, _ = probe.check_repositories(self.write("parent.pom", pom(body)))
        self.assertEqual(1, len(problems))

    def test_repository_with_snapshots_enabled_fails(self):
        body = ("<repositories>"
                + repository("jsentinel-snapshots", "https://repo.jsentinel.eu/snapshots", snapshots="true")
                + "</repositories>")
        problems, _ = probe.check_repositories(self.write("parent.pom", pom(body)))
        self.assertEqual(1, len(problems))
        self.assertIn("enables snapshots", problems[0])

    def test_jackson_floors_come_from_the_enforcer_rule_of_the_root_pom(self):
        ranges = probe.banned_ranges(ROOT_POM)
        self.assertIn(("tools.jackson.core", "*"), [(group, artifact) for group, artifact, _ in ranges])
        self.assertIn(("com.fasterxml.jackson.core", "jackson-databind"),
                      [(group, artifact) for group, artifact, _ in ranges])

    def test_jackson_below_a_floor_fails_and_at_the_floor_passes(self):
        ranges = [("tools.jackson.core", "*", "3.2.4"),
                  ("com.fasterxml.jackson.core", "jackson-databind", "2.22.3")]
        self.assertEqual(1, len(probe.check_jackson([("tools.jackson.core", "jackson-core", "3.2.3")], ranges)))
        self.assertEqual(1, len(probe.check_jackson([("tools.jackson.core", "jackson-core", "3.1.10")], ranges)))
        self.assertEqual(1, len(probe.check_jackson(
            [("com.fasterxml.jackson.core", "jackson-databind", "2.9.10")], ranges)))
        self.assertEqual([], probe.check_jackson([("tools.jackson.core", "jackson-core", "3.2.4")], ranges))
        self.assertEqual([], probe.check_jackson([("tools.jackson.core", "jackson-core", "3.10.0")], ranges))
        self.assertEqual([], probe.check_jackson(
            [("com.fasterxml.jackson.core", "jackson-annotations", "2.9")], ranges),
            "an artefact the rule does not name is not checked")

    def test_a_pre_release_of_the_floor_is_below_it(self):
        ranges = [("tools.jackson.core", "*", "3.2.4")]
        self.assertEqual(1, len(probe.check_jackson([("tools.jackson.core", "jackson-core", "3.2.4-rc1")], ranges)))

    def test_dependency_list_is_parsed(self):
        path = self.write("list.txt", "The following files have been resolved:\n"
                                      "   eu.jsentinel:jCustos-core:jar:1.0:compile -- module jCustos.core (auto)\n"
                                      "   org.example:lib:jar:tests:2.0:runtime\n\n")
        self.assertEqual([("eu.jsentinel", "jCustos-core", "1.0"), ("org.example", "lib", "2.0")],
                         probe.parse_dependency_list(path))

    def test_pre_releases_of_third_parties_are_problems(self):
        resolved = [("org.slf4j", "slf4j-simple", "2.1.0-alpha1"), ("org.example", "a", "1.0.0-M2"),
                    ("org.example", "b", "5.0.0.RC1"), ("org.example", "c", "1.0-SNAPSHOT"),
                    ("org.example", "d", "2.0.17"), ("eu.jsentinel", "jCustos-core", "00.87.00-SNAPSHOT")]
        warnings = probe.pre_releases(resolved)
        self.assertEqual(4, len(warnings), warnings)
        self.assertFalse(any("jCustos-core" in warning for warning in warnings))

    def test_logging_providers_and_annotation_libraries_are_leaks(self):
        resolved = [("org.slf4j", "slf4j-simple", "2.1.0-alpha1"), ("org.slf4j", "slf4j-api", "2.0.17"),
                    ("com.github.spotbugs", "spotbugs-annotations", "4.9.8"),
                    ("com.google.code.findbugs", "jsr305", "3.0.2"),
                    ("ch.qos.logback", "logback-classic", "1.5.18"),
                    ("eu.jsentinel", "jCustos-core", "00.87.00-SNAPSHOT")]
        problems = probe.leaks(resolved)
        self.assertEqual(4, len(problems), problems)
        self.assertTrue(any("org.slf4j:slf4j-simple:2.1.0-alpha1, an SLF4J provider" in problem
                            for problem in problems), problems)
        self.assertFalse(any("slf4j-api" in problem for problem in problems),
                         "the SLF4J API is what a library logs against and no leak")

    def test_a_clean_runtime_class_path_has_no_leaks(self):
        self.assertEqual([], probe.leaks([("org.slf4j", "slf4j-api", "2.0.17"),
                                          ("com.svenruppert", "core", "06.02.07"),
                                          ("eu.jsentinel", "jCustos-core", "00.87.00-SNAPSHOT")]))

    def test_the_consumer_depends_on_every_probed_module(self):
        consumer = probe.consumer_pom("1", ("jCustos-core", "jCustos-rest", "jCustos-vaadin"))
        for artifact in ("jCustos-core", "jCustos-rest", "jCustos-vaadin"):
            self.assertIn(f"<artifactId>{artifact}</artifactId>", consumer)
        self.assertNotIn("<version>1</version>\n    </dependency>\n  </dependencies>", consumer,
                         "the modules are managed by the imported BOM, not versioned")
        self.assertIn("<artifactId>jCustos-core</artifactId>", probe.consumer_pom("1"))

    def test_the_root_pom_excludes_what_com_svenruppert_dependencies_exports(self):
        """SC032: the managed core and functional-reactive of this repository's parent carry the exclusions.

        The copy of this test in jCustos-enterprise checks the enterprise parent the same way.
        """
        self.assertEqual([], probe.check_managed_exclusions(ROOT_POM))

    def test_a_managed_library_without_an_exclusion_fails(self):
        exclusions = "".join(f"<exclusion><groupId>{group}</groupId><artifactId>{artifact}</artifactId></exclusion>"
                             for group, artifact in probe.REQUIRED_EXCLUSIONS
                             if artifact != "slf4j-simple")
        body = managed(("com.svenruppert", "core", f"<exclusions>{exclusions}</exclusions>"),
                       ("com.svenruppert", "functional-reactive", ""))
        problems = probe.check_managed_exclusions(self.write("parent.pom", pom(body)))
        self.assertEqual(2, len(problems), problems)
        self.assertIn("com.svenruppert:core lacks the exclusions org.slf4j:slf4j-simple", problems[0])
        self.assertIn("org.slf4j:slf4j-simple, org.slf4j:slf4j-api, com.github.spotbugs:spotbugs-annotations, "
                      "com.google.code.findbugs:jsr305", problems[1])

    def test_an_unmanaged_library_fails(self):
        problems = probe.check_managed_exclusions(self.write("parent.pom", pom("")))
        self.assertEqual(2, len(problems), problems)
        self.assertTrue(all("is not managed" in problem for problem in problems), problems)

    def test_the_log4j_version_comes_from_the_root_pom(self):
        self.assertRegex(probe.root_property(ROOT_POM, probe.LOG4J_VERSION_PROPERTY), r"^2\.\d+\.\d+$")
        self.assertEqual("", probe.root_property(self.write("parent.pom", pom("")), "log4j.version"))

    def test_the_runtime_consumer_declares_log4j_after_the_probed_modules(self):
        consumer = probe.consumer_pom("1", ("jCustos-core", "jCustos-rest"), backend_version="2.26.0")
        positions = [consumer.index(f"<artifactId>{artifact}</artifactId>")
                     for artifact in ("jCustos-core", "jCustos-rest", "log4j-slf4j2-impl", "log4j-core")]
        self.assertEqual(sorted(positions), positions,
                         "the backend follows jCustos, the order in which Maven 3 put slf4j-simple first")
        self.assertEqual(2, consumer.count("<version>2.26.0</version>"))
        self.assertNotIn("log4j", probe.consumer_pom("1", ("jCustos-core",)))

    def test_without_a_bom_the_consumer_versions_the_modules(self):
        consumer = probe.consumer_pom("00.87.00", ("jCustos-oauth2-server",), "eu.jsentinel.jcustos.enterprise", None)
        self.assertNotIn("<dependencyManagement>", consumer)
        self.assertIn("<groupId>eu.jsentinel.jcustos.enterprise</groupId>\n"
                      "      <artifactId>jCustos-oauth2-server</artifactId>\n"
                      "      <version>00.87.00</version>", consumer)

    def test_the_enterprise_group_is_own(self):
        self.assertTrue(probe.is_own("eu.jsentinel"))
        self.assertTrue(probe.is_own("eu.jsentinel.jcustos.enterprise"))
        self.assertFalse(probe.is_own("eu.jsentinelx"))
        self.assertEqual([], probe.pre_releases([("eu.jsentinel.jcustos.enterprise", "jCustos-monitoring",
                                                  "00.87.00-SNAPSHOT")]))

    def test_the_runtime_probe_passes_with_log4j_bound_and_the_line_written(self):
        stdout = f"{probe.PROVIDER_PREFIX}{probe.LOG4J_FACTORY}\n"
        audit = "AUDIT type=LoginFailed subject=probe-user client=192.0.2.1 reason=consumer?probe\n"
        self.assertEqual([], probe.evaluate_runtime(0, stdout, "", audit))

    def test_the_runtime_probe_reports_what_00_86_00_does(self):
        """Output of the audit probe against the published 00.86.00 artefacts, Maven 3.9.9 and Maven 4."""
        stdout = f"{probe.PROVIDER_PREFIX}org.slf4j.simple.SimpleLoggerFactory\n"
        stderr = ("SLF4J(W): Class path contains multiple SLF4J providers.\n"
                  "SLF4J(W): Found provider [org.slf4j.simple.SimpleServiceProvider@25f38edc]\n"
                  "SLF4J(W): Found provider [org.apache.logging.slf4j.SLF4JServiceProvider@1a86f2f1]\n"
                  "[main] INFO eu.jsentinel.jcustos.audit - AUDIT type=LoginFailed subject=probe-user\n")
        problems = probe.evaluate_runtime(0, stdout, stderr, "")
        self.assertEqual(3, len(problems), problems)
        self.assertIn("org.slf4j.simple.SimpleLoggerFactory", problems[0])
        self.assertIn("did not reach the file", problems[1])
        self.assertIn("multiple providers", problems[2])

    def test_a_failed_or_silent_runtime_probe_fails(self):
        problems = probe.evaluate_runtime(1, "", "", "")
        self.assertEqual(3, len(problems), problems)
        self.assertIn("exit code 1", problems[0])
        self.assertIn("no provider", problems[1])

    def test_divergent_resolution_is_reported(self):
        runs = [("maven4", [("org.slf4j", "slf4j-simple", "2.0.17"), ("org.example", "same", "1")]),
                ("maven3", [("org.slf4j", "slf4j-simple", "2.1.0-alpha1"), ("org.example", "same", "1")])]
        warnings = probe.divergences(runs)
        self.assertEqual(1, len(warnings))
        self.assertIn("org.slf4j:slf4j-simple", warnings[0])

    def test_without_a_maven_command_the_probe_does_not_run(self):
        result = subprocess.run([sys.executable, "-I", PROBE, "--version", "1", "--repo", self.directory.name,
                                 "--work", self.directory.name], capture_output=True, text=True)
        self.assertEqual(2, result.returncode, result.stdout + result.stderr)

    def test_without_installed_artefacts_the_probe_does_not_run(self):
        result = subprocess.run([sys.executable, "-I", PROBE, "--version", "1", "--repo", self.directory.name,
                                 "--work", self.directory.name, "--maven", "mvn"], capture_output=True, text=True)
        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn("is not installed", result.stdout)


if __name__ == "__main__":
    unittest.main()
