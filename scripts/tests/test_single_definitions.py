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
Tests of the "hex escape" ban of scripts/single-definitions.py (SC107). Each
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


if __name__ == "__main__":
    unittest.main()
