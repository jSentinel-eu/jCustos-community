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
Tests of scripts/pit-summary.py (SA44-F). Each test writes synthetic PIT
reports (mutations.xml in the format PIT 1.31 writes) into a throw-away
reactor directory and runs the script on it as scripts/mutation.sh does, as a
separate process. The last test reads the PIT configuration of this
repository's pom.xml.

Run: python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests
"""
import os
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

SCRIPTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPOSITORY = os.path.dirname(SCRIPTS)
SUMMARY = os.path.join(SCRIPTS, "pit-summary.py")
POM_NS = "{http://maven.apache.org/POM/4.0.0}"


def mutation(mutated_class, status):
    detected = "true" if status in ("KILLED", "TIMED_OUT") else "false"
    return (f"<mutation detected='{detected}' status='{status}' numberOfTestsRun='1'>"
            f"<sourceFile>{mutated_class.rsplit('.', 1)[-1]}.java</sourceFile>"
            f"<mutatedClass>{mutated_class}</mutatedClass><mutatedMethod>check</mutatedMethod>"
            f"<methodDescription>()V</methodDescription><lineNumber>12</lineNumber>"
            f"<mutator>org.pitest.mutationtest.engine.gregor.mutators.NegateConditionalsMutator</mutator>"
            f"<indexes><index>3</index></indexes><blocks><block>1</block></blocks>"
            f"<killingTest/><description>negated conditional</description></mutation>\n")


class PitSummaryTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="pit-summary-test-")
        self.root = self.directory.name

    def tearDown(self):
        self.directory.cleanup()

    def report(self, module, mutations, subdirectory=None):
        directory = os.path.join(self.root, module, "target", "pit-reports", *([subdirectory] if subdirectory else []))
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, "mutations.xml"), "w", encoding="utf-8") as handle:
            handle.write("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<mutations partial=\"true\">\n")
            handle.write("".join(mutation(name, status) for name, status in mutations))
            handle.write("</mutations>\n")

    def write_test_sources(self, module):
        directory = os.path.join(self.root, module, "src", "test", "java", "eu", "jsentinel")
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, "SomeTest.java"), "w", encoding="utf-8") as handle:
            handle.write("package eu.jsentinel;\nclass SomeTest {}\n")

    def summary(self, *args):
        result = subprocess.run([sys.executable, "-I", SUMMARY, "--root", self.root, *args],
                                capture_output=True, text=True)
        return result.returncode, result.stdout

    def test_mutated_project_classes_pass(self):
        self.report("jCustos-core", [("eu.jsentinel.jcustos.core.A", "KILLED"),
                                     ("eu.jsentinel.jcustos.core.A", "SURVIVED"),
                                     ("eu.jsentinel.jcustos.core.B", "NO_COVERAGE"),
                                     ("eu.jsentinel.jcustos.core.B", "TIMED_OUT")])
        self.report("jCustos-jwt", [("eu.jsentinel.jcustos.jwt.C", "KILLED")])
        code, output = self.summary()
        self.assertEqual(0, code, output)
        self.assertIn("3 classes under eu.jsentinel. in 2 module(s), 5 mutations, 60 % detected", output)
        core = next(line for line in output.splitlines() if line.startswith("jCustos-core"))
        self.assertEqual(["jCustos-core", "2", "4", "1", "1", "1", "1", "50", "%"], core.split())

    def test_no_report_means_not_run(self):
        os.makedirs(os.path.join(self.root, "jCustos-core", "target"))
        code, output = self.summary()
        self.assertEqual(2, code, output)
        self.assertIn("no PIT report", output)

    def test_reports_without_any_mutation_fail(self):
        # The state up to 00.84.00: the target named a package the sources had left, PIT found nothing.
        self.report("jCustos-core", [])
        self.report("jCustos-jwt", [])
        code, output = self.summary()
        self.assertEqual(1, code, output)
        self.assertIn("no class under eu.jsentinel. was mutated", output)

    def test_class_outside_the_package_fails(self):
        self.report("jCustos-core", [("eu.jsentinel.jcustos.core.A", "KILLED"),
                                     ("com.svenruppert.dependencies.core.logger.HasLogger", "KILLED")])
        code, output = self.summary()
        self.assertEqual(1, code, output)
        self.assertIn("jCustos-core: mutated class com.svenruppert.dependencies.core.logger.HasLogger is outside "
                      "eu.jsentinel.", output)

    def test_package_option(self):
        self.report("jCustos-core", [("eu.jsentinel.jcustos.core.A", "KILLED")])
        code, output = self.summary("--package", "eu.jsentinel.jcustos.audit.")
        self.assertEqual(1, code, output)
        self.assertIn("is outside eu.jsentinel.jcustos.audit.", output)

    def test_selected_modules_only(self):
        self.report("jCustos-core", [("eu.jsentinel.jcustos.core.A", "KILLED")])
        self.report("jCustos-jwt", [("com.example.Foreign", "KILLED")])
        code, output = self.summary("jCustos-core")
        self.assertEqual(0, code, output)
        self.assertNotIn("jCustos-jwt", output)
        code, output = self.summary("jCustos-jwt")
        self.assertEqual(1, code, output)

    def test_newest_timestamped_report_counts(self):
        self.report("jCustos-core", [("com.example.Old", "KILLED")], "202612240100")
        old = os.path.join(self.root, "jCustos-core", "target", "pit-reports", "202612240100", "mutations.xml")
        os.utime(old, (1_000_000_000, 1_000_000_000))
        self.report("jCustos-core", [("eu.jsentinel.jcustos.core.A", "KILLED")], "202612250100")
        code, output = self.summary()
        self.assertEqual(0, code, output)

    def test_unreadable_report_fails(self):
        directory = os.path.join(self.root, "jCustos-core", "target", "pit-reports")
        os.makedirs(directory)
        with open(os.path.join(directory, "mutations.xml"), "w", encoding="utf-8") as handle:
            handle.write("<mutations><mutation")
        self.report("jCustos-jwt", [("eu.jsentinel.jcustos.jwt.C", "KILLED")])
        code, output = self.summary()
        self.assertEqual(1, code, output)
        self.assertIn("jCustos-core:", output)
        self.assertIn("cannot be read", output)

    def test_module_with_tests_but_no_mutation_warns(self):
        # One module with a wrong target of its own passes on the total, but no longer silently.
        self.report("jCustos-core", [("eu.jsentinel.jcustos.core.A", "KILLED")])
        self.report("jCustos-jwt", [])
        self.write_test_sources("jCustos-jwt")
        code, output = self.summary()
        self.assertEqual(0, code, output)
        self.assertIn("WARN jCustos-jwt: has test sources, but PIT mutated no class under eu.jsentinel.", output)
        self.assertIn("1 classes under eu.jsentinel. in 2 module(s), 1 mutations, 100 % detected, 1 warning(s)",
                      output)

    def test_module_without_tests_does_not_warn(self):
        self.report("jCustos-core", [("eu.jsentinel.jcustos.core.A", "KILLED")])
        self.write_test_sources("jCustos-core")
        self.report("jCustos-api", [])
        code, output = self.summary()
        self.assertEqual(0, code, output)
        self.assertNotIn("WARN", output)
        self.assertNotIn("warning(s)", output)

    def test_selected_module_with_tests_but_no_report_warns(self):
        self.report("jCustos-core", [("eu.jsentinel.jcustos.core.A", "KILLED")])
        self.write_test_sources("jCustos-jwt")
        code, output = self.summary("jCustos-core", "jCustos-jwt")
        self.assertEqual(0, code, output)
        self.assertIn("WARN jCustos-jwt: has test sources, but PIT wrote no report", output)

    def test_usage_error(self):
        code, _ = self.summary("--unknown")
        self.assertEqual(64, code)


class RepositoryPitTargetTest(unittest.TestCase):
    """The PIT target of this reactor is the package the summary requires."""

    def test_pit_target_is_the_project_package(self):
        properties = ET.parse(os.path.join(REPOSITORY, "pom.xml")).getroot().find(f"{POM_NS}properties")
        for name in ("pitest-prod-classes", "pitest-test-classes"):
            value = properties.findtext(f"{POM_NS}{name}").strip()
            self.assertTrue(value.startswith("eu.jsentinel.") and value.endswith("*"), f"{name} = {value}")


if __name__ == "__main__":
    unittest.main()
