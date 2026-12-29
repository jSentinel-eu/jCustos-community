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
Tests of "reactor.py check-bom" (SC154, completes SA39 step 2): the fixture
modules are managed in test scope, every other entry carries no scope, and the
set of fixture modules follows the property jcustos.fixture in the module POMs.
Each test copies the POMs of this reactor into a throw-away directory, changes
the copy and runs the script on it as the gate does, as a separate process.

Run: python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
REPOSITORY = SCRIPTS.parent
REACTOR = SCRIPTS / "lib" / "reactor.py"
BOM = "jCustos-bom"
FIXTURES = ("jCustos-test", "jCustos-test-oidc", "jCustos-events-testkit", "jCustos-persistence-testkit")
SCOPE_TEST = "        <scope>test</scope>\n"


def entry(artifact, scope=None):
    """The BOM entry of <artifact> as the BOM writes it."""
    lines = ["      <dependency>\n",
             "        <groupId>eu.jsentinel</groupId>\n",
             f"        <artifactId>{artifact}</artifactId>\n",
             "        <version>${project.version}</version>\n"]
    if scope:
        lines.append(f"        <scope>{scope}</scope>\n")
    lines.append("      </dependency>\n")
    return "".join(lines)


class CheckBomTest(unittest.TestCase):

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="reactor-bom-"))
        self.addCleanup(shutil.rmtree, self.directory, True)
        shutil.copy2(REPOSITORY / "pom.xml", self.directory / "pom.xml")
        for pom in REPOSITORY.glob("*/pom.xml"):
            target = self.directory / pom.parent.name
            target.mkdir()
            shutil.copy2(pom, target / "pom.xml")

    def run_check(self):
        result = subprocess.run([sys.executable, "-I", str(REACTOR), "--root", str(self.directory), "check-bom"],
                                capture_output=True, text=True, timeout=60)
        return result.returncode, result.stdout + result.stderr

    def edit(self, relative, old, new):
        path = self.directory / relative
        content = path.read_text(encoding="utf-8")
        self.assertEqual(1, content.count(old), f"{relative}: expected exactly one {old!r}")
        path.write_text(content.replace(old, new), encoding="utf-8")

    def problems(self, output):
        return [line.strip()[2:] for line in output.splitlines() if line.strip().startswith("- ")]

    def test_the_bom_of_this_reactor_passes_with_the_fixtures_in_test_scope(self):
        code, output = self.run_check()
        self.assertEqual(0, code, output)
        self.assertIn(f"({len(FIXTURES)} fixtures in test scope)", output)
        bom = (self.directory / BOM / "pom.xml").read_text(encoding="utf-8")
        for fixture in FIXTURES:
            self.assertIn(entry(fixture, "test"), bom, fixture)

    def test_a_fixture_without_test_scope_is_reported(self):
        self.edit(f"{BOM}/pom.xml", entry("jCustos-test-oidc", "test"), entry("jCustos-test-oidc"))
        code, output = self.run_check()
        self.assertEqual(1, code, output)
        self.assertEqual(["jCustos-test-oidc: fixture module must be managed with <scope>test</scope>"],
                         self.problems(output))

    def test_a_fixture_in_compile_scope_is_reported(self):
        self.edit(f"{BOM}/pom.xml", entry("jCustos-test", "test"), entry("jCustos-test", "compile"))
        code, output = self.run_check()
        self.assertEqual(1, code, output)
        self.assertEqual(["jCustos-test: fixture module must be managed with <scope>test</scope>"],
                         self.problems(output))

    def test_a_scope_on_a_library_is_reported(self):
        self.edit(f"{BOM}/pom.xml", entry("jCustos-core"), entry("jCustos-core", "test"))
        code, output = self.run_check()
        self.assertEqual(1, code, output)
        problems = self.problems(output)
        self.assertEqual(1, len(problems), output)
        self.assertTrue(problems[0].startswith("jCustos-core: <scope> does not belong in the BOM"), output)

    def test_the_fixtures_follow_the_mark_in_the_module_pom(self):
        # A new testkit: marked as a fixture in its own POM, listed in the BOM without a scope.
        module = "jCustos-extra-testkit"
        (self.directory / module).mkdir()
        shutil.copy2(self.directory / "jCustos-events-testkit" / "pom.xml", self.directory / module / "pom.xml")
        self.edit(f"{module}/pom.xml", "<artifactId>jCustos-events-testkit</artifactId>",
                  f"<artifactId>{module}</artifactId>")
        self.edit("pom.xml", "<module>jCustos-events-testkit</module>",
                  f"<module>jCustos-events-testkit</module>\n        <module>{module}</module>")
        self.edit(f"{BOM}/pom.xml", entry("jCustos-events-testkit", "test"),
                  entry("jCustos-events-testkit", "test") + entry(module))
        code, output = self.run_check()
        self.assertEqual(1, code, output)
        self.assertEqual([f"{module}: fixture module must be managed with <scope>test</scope>"],
                         self.problems(output))

    def test_a_module_that_loses_its_mark_is_no_fixture_any_more(self):
        self.edit("jCustos-persistence-testkit/pom.xml", "<jcustos.fixture>true</jcustos.fixture>",
                  "<jcustos.fixture>false</jcustos.fixture>")
        code, output = self.run_check()
        self.assertEqual(1, code, output)
        problems = self.problems(output)
        self.assertEqual(1, len(problems), output)
        self.assertTrue(problems[0].startswith("jCustos-persistence-testkit: <scope> does not belong in the BOM"),
                        output)


if __name__ == "__main__":
    unittest.main()
