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
Tests of "reactor.py check-frontend" (SC163, SA43 step 2, decision SC163-D1):
every module that binds the Vaadin goal build-frontend needs ciBuild,
nodeVersion and requireHomeNodeExec in its effective plugin configuration and
a committed package.json and package-lock.json. Each test copies the POMs of
this reactor into a throw-away git repository, changes the copy and runs the
script on it as the gate does, as a separate process.

Run: python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests
"""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
REPOSITORY = SCRIPTS.parent
REACTOR = SCRIPTS / "lib" / "reactor.py"
FRONTEND_MODULES = ("demo-vaadin", "demo-vaadin-rest-client", "demo-jcustos-vaadin",
                    "demo-jcustos-vaadin-persistence", "demo-jcustos-vaadin-hardening",
                    "demo-jcustos-vaadin-rest-client")
ROOT_PLUGIN = """                <artifactId>vaadin-maven-plugin</artifactId>
                <version>${vaadin.version}</version>
"""
PINNED = """                <configuration>
                    <ciBuild>true</ciBuild>
                    <nodeVersion>%s</nodeVersion>
                    <requireHomeNodeExec>true</requireHomeNodeExec>
                </configuration>
"""


@unittest.skipUnless(shutil.which("git"), "needs git")
class CheckFrontendTest(unittest.TestCase):

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="reactor-frontend-"))
        self.addCleanup(shutil.rmtree, self.directory, True)
        shutil.copy2(REPOSITORY / "pom.xml", self.directory / "pom.xml")
        for pom in REPOSITORY.glob("*/pom.xml"):
            target = self.directory / pom.parent.name
            target.mkdir()
            shutil.copy2(pom, target / "pom.xml")
        self.git("init", "-q")

    def git(self, *arguments):
        subprocess.run(["git", "-C", str(self.directory), "-c", "user.name=Frontend Test",
                        "-c", "user.email=frontend@example.invalid", "-c", "commit.gpgsign=false", *arguments],
                       check=True, capture_output=True)

    def run_check(self):
        result = subprocess.run([sys.executable, "-I", str(REACTOR), "--root", str(self.directory), "check-frontend"],
                                capture_output=True, text=True, timeout=60)
        return result.returncode, result.stdout + result.stderr

    def pin_root(self, node_version="v24.24.0"):
        pom = self.directory / "pom.xml"
        text = pom.read_text(encoding="utf-8")
        self.assertEqual(1, text.count(ROOT_PLUGIN), "the root POM declares vaadin-maven-plugin once")
        pom.write_text(text.replace(ROOT_PLUGIN, ROOT_PLUGIN + PINNED % node_version), encoding="utf-8")

    def commit_lockfiles(self, modules=FRONTEND_MODULES, add=True):
        for module in modules:
            (self.directory / module / "package.json").write_text('{"name": "%s"}\n' % module, encoding="utf-8")
            (self.directory / module / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
            if add:
                self.git("add", "-f", f"{module}/package.json", f"{module}/package-lock.json")

    def test_the_reactor_as_it_stands_is_not_pinned(self):
        status, output = self.run_check()
        self.assertEqual(1, status, output)
        self.assertIn("6 modules run build-frontend", output)
        for module in FRONTEND_MODULES:
            for problem in ("does not set ciBuild to true", "does not set requireHomeNodeExec to true",
                            "sets no nodeVersion", "package.json is not committed",
                            "package-lock.json is not committed"):
                self.assertIn(f"{module}: {problem}" if "committed" in problem
                              else f"{module}: vaadin-maven-plugin {problem}", output)

    def test_a_pinned_reactor_with_committed_lockfiles_passes(self):
        self.pin_root()
        self.commit_lockfiles()
        status, output = self.run_check()
        self.assertEqual(0, status, output)
        self.assertIn("6 modules with committed lockfiles", output)

    def test_a_lockfile_that_is_not_committed_is_reported(self):
        self.pin_root()
        self.commit_lockfiles()
        (self.directory / "demo-vaadin" / "package-lock.json").unlink()
        self.git("rm", "-q", "--cached", "demo-vaadin/package-lock.json")
        (self.directory / "demo-vaadin" / "package-lock.json").write_text("{}\n", encoding="utf-8")
        status, output = self.run_check()
        self.assertEqual(1, status, output)
        self.assertIn("demo-vaadin: package-lock.json is not committed", output)
        self.assertNotIn("demo-vaadin-rest-client:", output)

    def test_a_module_that_switches_ci_build_off_is_reported(self):
        self.pin_root()
        self.commit_lockfiles()
        pom = self.directory / "demo-vaadin" / "pom.xml"
        text = pom.read_text(encoding="utf-8")
        marker = "<artifactId>vaadin-maven-plugin</artifactId>"
        self.assertIn(marker, text)
        pom.write_text(text.replace(marker, marker + "\n<configuration><ciBuild>false</ciBuild></configuration>", 1),
                       encoding="utf-8")
        status, output = self.run_check()
        self.assertEqual(1, status, output)
        self.assertIn("demo-vaadin: vaadin-maven-plugin does not set ciBuild to true", output)

    def test_a_node_version_from_a_property_is_resolved(self):
        self.pin_root("${jcustos.node.version}")
        self.commit_lockfiles()
        status, output = self.run_check()
        self.assertEqual(1, status, output)
        self.assertIn("sets no nodeVersion", output)
        pom = self.directory / "pom.xml"
        text = pom.read_text(encoding="utf-8")
        pom.write_text(text.replace("<properties>", "<properties>\n<jcustos.node.version>v24.24.0</jcustos.node.version>",
                                    1), encoding="utf-8")
        status, output = self.run_check()
        self.assertEqual(0, status, output)

    def test_a_root_profile_that_switches_ci_build_off_is_reported(self):
        self.pin_root()
        self.commit_lockfiles()
        pom = self.directory / "pom.xml"
        text = pom.read_text(encoding="utf-8")
        marker = "<id>production</id>"
        self.assertEqual(1, text.count(marker))
        profile = text[text.index(marker):]
        plugin = "<artifactId>vaadin-maven-plugin</artifactId>"
        self.assertIn(plugin, profile)
        changed = profile.replace(plugin, plugin + "\n<configuration><ciBuild>false</ciBuild>"
                                  "<nodeVersion></nodeVersion></configuration>", 1)
        pom.write_text(text[:text.index(marker)] + changed, encoding="utf-8")
        status, output = self.run_check()
        self.assertEqual(1, status, output)
        for module in FRONTEND_MODULES:
            self.assertIn(f"{module}: vaadin-maven-plugin does not set ciBuild to true "
                          "(profile production of the root POM)", output)
            self.assertIn(f"{module}: vaadin-maven-plugin sets no nodeVersion (profile production of the root POM)",
                          output)
        self.assertNotIn("requireHomeNodeExec", output)

    def test_a_module_profile_property_that_empties_the_node_version_is_reported(self):
        self.pin_root("${jcustos.node.version}")
        self.commit_lockfiles()
        pom = self.directory / "pom.xml"
        text = pom.read_text(encoding="utf-8")
        pom.write_text(text.replace("<properties>", "<properties>\n<jcustos.node.version>v24.24.0</jcustos.node.version>",
                                    1), encoding="utf-8")
        module = self.directory / "demo-vaadin" / "pom.xml"
        text = module.read_text(encoding="utf-8")
        self.assertIn("</project>", text)
        self.assertNotIn("<profiles>", text, "demo-vaadin declares no profile of its own")
        profile = ("<profiles><profile><id>local-node</id><properties>"
                   "<jcustos.node.version></jcustos.node.version></properties></profile></profiles>\n")
        module.write_text(text.replace("</project>", profile + "</project>", 1), encoding="utf-8")
        status, output = self.run_check()
        self.assertEqual(1, status, output)
        self.assertIn("demo-vaadin: vaadin-maven-plugin sets no nodeVersion (profile local-node of the module POM)",
                      output)
        self.assertNotIn("demo-vaadin-rest-client:", output)


if __name__ == "__main__":
    unittest.main()
