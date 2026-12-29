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
Tests of the "hex escape" ban of scripts/single-definitions.py (SC107) and of
the search for copies of the transport rule (SC152). Each
test writes a small source tree into a throw-away directory and runs the
script on it as the gate does, as a separate process; the tree holds none of
the single definitions, so only the lines of the ban are judged.

Run: python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests
"""
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(SCRIPTS, "single-definitions.py")

READER = """package demo;
final class Reader {
  int unicode(String s, int i) {
    if (s.charAt(i) == '{') { return 0; }
    %s
  }
}
"""


class HexEscapeBanTest(unittest.TestCase):

    def run_on(self, files):
        with tempfile.TemporaryDirectory() as root:
            library = os.path.join(root, "jCustos-x", "src", "main", "java")
            os.makedirs(library)
            with open(os.path.join(library, "A.java"), "w", encoding="utf-8") as out:
                out.write("final class A {}\n")
            for relative, content in files.items():
                path = os.path.join(root, relative)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as out:
                    out.write(content)
            done = subprocess.run([sys.executable, "-I", "-B", SCRIPT, "--root", root],
                                  capture_output=True, text=True, check=False)
            return [line for line in done.stdout.splitlines() if line.startswith("hex escape")]

    def test_parse_int_in_a_demo_reader_fails(self):
        lines = self.run_on({"demo-y/src/main/java/demo/Reader.java":
                             READER % "return Integer.parseInt(s.substring(i, i + 4), 16);"})
        self.assertEqual(1, len(lines), lines)
        self.assertIn("demo-y/src/main/java/demo/Reader.java (1x)", lines[0])

    def test_character_digit_in_a_skill_template_fails(self):
        lines = self.run_on({"docs/skills/claude/x/references/Json.java.tmpl":
                             READER % "return Character.digit(s.charAt(i), 16);"})
        self.assertEqual(1, len(lines), lines)
        self.assertIn("Json.java.tmpl", lines[0])

    def test_an_ascii_helper_and_a_comment_pass(self):
        lines = self.run_on({"demo-y/src/main/java/demo/Reader.java": READER % (
            "// was Integer.parseInt(hex, 16)\n    return hexDigit(s.charAt(i));")})
        self.assertEqual(["hex escape: none in 2 source files"], lines)

    def test_a_hex_parse_outside_a_json_reader_passes(self):
        lines = self.run_on({"demo-y/src/main/java/demo/Colour.java":
                             "final class Colour { int rgb(String h) {"
                             " return Integer.parseInt(h, 16); } }\n"})
        self.assertEqual(["hex escape: none in 2 source files"], lines)


COPY = """package x;
final class WebhookConfig {
  private static final String SCHEME_HTTPS = "https";
  private static void requireSecureScheme(java.net.URI endpoint) {
    if (SCHEME_HTTPS.equals(scheme(endpoint))) { return; }
    throw new IllegalArgumentException("no");
  }
  private static String scheme(java.net.URI u) { return ""; }
}
"""


class TransportRuleCopyTest(unittest.TestCase):
    """SC152: a copy of the https rule behind a constant and an unusual method name, and the
    enterprise mode that runs on a repository without the single definitions."""

    def run_on(self, files, *extra):
        with tempfile.TemporaryDirectory() as root:
            for relative, content in files.items():
                path = os.path.join(root, relative)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as out:
                    out.write(content)
            done = subprocess.run([sys.executable, "-I", "-B", SCRIPT, "--root", root, *extra],
                                  capture_output=True, text=True, check=False)
            return done.returncode, done.stdout.splitlines()

    def test_a_copy_behind_a_scheme_constant_is_found(self):
        code, lines = self.run_on({"jCustos-x/src/main/java/x/WebhookConfig.java": COPY})
        copies = [line for line in lines if "second definition in" in line]
        self.assertEqual(1, code)
        self.assertTrue(any(line.startswith("https rule:") for line in copies), lines)
        self.assertTrue(any(line.startswith("scheme check:") for line in copies), lines)

    def test_the_enterprise_mode_reports_the_copy_and_no_missing_home(self):
        code, lines = self.run_on({"jCustos-x/src/main/java/x/WebhookConfig.java": COPY},
                                  "--edition", "enterprise")
        self.assertEqual(1, code)
        self.assertFalse(any("is missing" in line for line in lines), lines)
        self.assertTrue(any(line.startswith("https rule: second definition in jCustos-x/")
                            for line in lines), lines)

    def test_the_enterprise_mode_passes_a_tree_without_copies(self):
        code, lines = self.run_on({"jCustos-x/src/main/java/x/A.java": "final class A {}\n"},
                                  "--edition", "enterprise")
        self.assertEqual(0, code, lines)
        self.assertIn("scheme check: no copy, the definition is in the community edition", lines)

    def test_the_enterprise_mode_tolerates_the_oauth2_redirect_rules(self):
        code, lines = self.run_on({
            "jCustos-oauth2-server/src/main/java/eu/jsentinel/jcustos/oauth2/server/"
            "AuthorizationEndpoint.java":
                "final class AuthorizationEndpoint { boolean a(java.net.URI u) {"
                " return \"http\".equals(u.getScheme()); } }\n"}, "--edition", "enterprise")
        self.assertEqual(0, code, lines)

    def test_an_unknown_edition_is_a_usage_error(self):
        code, _ = self.run_on({"jCustos-x/src/main/java/x/A.java": "final class A {}\n"},
                              "--edition", "other")
        self.assertEqual(64, code)


if __name__ == "__main__":
    unittest.main()
