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
Tests of scripts/security-policy.py (SA45, and the release key check of SA42): the script runs as a separate
process on policies written to a temporary directory. The SECURITY.md of this
repository is checked by the gate and the release scripts, with the reactor's
version and the sections that edition requires.

Run: python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests
"""
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY = os.path.join(SCRIPTS, "security-policy.py")
SECTIONS = ["Reporting a vulnerability", "Scope", "Supported versions"]
# Synthetic fingerprints: test values, not the keys of the project.
RELEASE_KEY = "0123456789ABCDEF0123456789ABCDEF01234567"
GROUPED_KEY = "0123 4567 89AB CDEF 0123  4567 89AB CDEF 0123 4567"
GROUPED_OTHER_KEY = "FEDC BA98 7654 3210 FEDC  BA98 7654 3210 FEDC BA98"


def policy(rows, sections=SECTIONS):
    text = "# Security policy\n\n"
    for title in sections:
        text += f"## {title}\n\nText.\n\n"
        if title == "Supported versions":
            text += "| Version | Status |\n|---|---|\n" + "".join(f"| {v} | {s} |\n" for v, s in rows) + "\n"
    return text


class SecurityPolicyTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="security-policy-test-")
        self.path = os.path.join(self.directory.name, "SECURITY.md")

    def tearDown(self):
        self.directory.cleanup()

    def run_check(self, text, version, sections=SECTIONS):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(text)
        arguments = [arg for title in sections for arg in ("--section", title)]
        result = subprocess.run([sys.executable, "-I", POLICY, self.path, "--version", version, *arguments],
                                capture_output=True, text=True)
        return result.returncode, result.stdout

    def run_key_check(self, text, key, *extra):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(text)
        result = subprocess.run([sys.executable, "-I", POLICY, self.path, "--release-key", key, *extra],
                                capture_output=True, text=True)
        return result.returncode, result.stdout + result.stderr

    def test_current_line_marked_supported_passes(self):
        rows = [("00.87.x", "supported"), ("00.86.x", "critical fixes only, until 1 April 2027"),
                ("all other versions", "not supported")]
        for version in ("00.87.00-SNAPSHOT", "00.87.00", "00.87.10"):
            with self.subTest(version=version):
                status, output = self.run_check(policy(rows), version)
                self.assertEqual(0, status, output)

    def test_table_left_on_an_older_line_fails(self):
        # Synthetic table of the shape 00.85.00 and 00.86.00 shipped: it still called 00.84.x the
        # supported line.
        rows = [("00.84.x", "supported"), ("00.83.x", "critical fixes only, until three months after 00.84.00"),
                ("all other versions", "not supported")]
        status, output = self.run_check(policy(rows), "00.87.00-SNAPSHOT")
        self.assertEqual(1, status, output)
        self.assertIn("marks 00.84.x as supported; expected exactly 00.87.x", output)

    def test_two_supported_lines_fail(self):
        rows = [("00.87.x", "supported"), ("00.86.x", "supported")]
        status, output = self.run_check(policy(rows), "00.87.00")
        self.assertEqual(1, status, output)
        self.assertIn("marks 00.87.x, 00.86.x as supported", output)

    def test_line_newer_than_the_reactor_fails(self):
        rows = [("00.88.x", "critical fixes only"), ("00.87.x", "supported")]
        status, output = self.run_check(policy(rows), "00.87.00")
        self.assertEqual(1, status, output)
        self.assertIn("names 00.88.x, a line newer than version 00.87.00", output)

    def test_critical_fix_release_of_an_older_line_passes(self):
        # A critical fix for 00.86.x and 00.83.x after 00.87.00: the tag states the support of the newest
        # release instead of calling its own line the supported one.
        rows = [("00.87.x", "supported"), ("00.86.x", "critical fixes only, until three months after 00.87.00"),
                ("00.83.x", "critical fixes only, until 19 February 2027"), ("all other versions", "not supported")]
        for version in ("00.86.10", "00.86.10-SNAPSHOT", "00.83.10"):
            with self.subTest(version=version):
                status, output = self.run_check(policy(rows), version)
                self.assertEqual(0, status, output)
                self.assertIn("passes for the line", output)

    def test_critical_fix_release_without_a_newer_supported_line_fails(self):
        cases = {
            "own line also supported": [("00.87.x", "supported"), ("00.86.x", "supported")],
            "no supported line": [("00.86.x", "critical fixes only"), ("00.85.x", "critical fixes only")],
            "older line supported": [("00.86.x", "critical fixes only"), ("00.85.x", "supported")],
            "two newer lines supported": [("00.88.x", "supported"), ("00.87.x", "supported"),
                                          ("00.86.x", "critical fixes only")],
        }
        for name, rows in cases.items():
            with self.subTest(case=name):
                status, output = self.run_check(policy(rows), "00.86.10")
                self.assertEqual(1, status, output)

    def test_critical_fix_release_naming_a_line_beyond_the_supported_one_fails(self):
        rows = [("00.88.x", "critical fixes only"), ("00.87.x", "supported"), ("00.86.x", "critical fixes only")]
        status, output = self.run_check(policy(rows), "00.86.10")
        self.assertEqual(1, status, output)
        self.assertIn("names 00.88.x, a line newer than the supported line 00.87.x", output)

    def test_line_of_the_version_missing_or_unsupported_fails(self):
        for rows in ([("00.87.x", "supported")], [("00.87.x", "supported"), ("00.86.x", "not supported")]):
            with self.subTest(rows=rows):
                status, output = self.run_check(policy(rows), "00.86.10")
                self.assertEqual(1, status, output)
                self.assertIn("expected exactly 00.86.x", output)

    def test_comment_in_a_code_block_is_not_a_heading(self):
        # A '# Scope' line in a fenced block neither satisfies --section nor ends the table's section.
        text = policy([("00.87.x", "supported")], sections=["Reporting a vulnerability", "Supported versions"])
        text = text.replace("| 00.87.x | supported |\n",
                            "| 00.87.x | supported |\n\n```sh\n# Scope\n```\n\n| 00.88.x | supported |\n")
        status, output = self.run_check(text, "00.87.00")
        self.assertEqual(1, status, output)
        self.assertIn("section 'Scope' is missing", output)
        self.assertIn("names 00.88.x, a line newer than version 00.87.00", output)

    def test_rows_inside_a_code_block_do_not_count(self):
        text = policy([("00.84.x", "supported")]).replace("| 00.84.x | supported |\n",
                                                          "~~~\n| 00.87.x | supported |\n~~~\n")
        status, output = self.run_check(text, "00.87.00")
        self.assertEqual(1, status, output)
        self.assertIn("has no table row", output)

    def test_missing_section_fails(self):
        text = policy([("00.87.x", "supported")], sections=["Reporting a vulnerability", "Supported versions"])
        status, output = self.run_check(text, "00.87.00")
        self.assertEqual(1, status, output)
        self.assertIn("section 'Scope' is missing", output)

    def test_rows_outside_the_supported_versions_section_do_not_count(self):
        text = policy([("00.84.x", "supported")]) + "## Elsewhere\n\n| 00.87.x | supported |\n"
        status, output = self.run_check(text, "00.87.00")
        self.assertEqual(1, status, output)

    def test_section_without_table_fails(self):
        text = "# Security policy\n\n## Supported versions\n\nThe newest version.\n"
        status, output = self.run_check(text, "00.87.00", sections=["Supported versions"])
        self.assertEqual(1, status, output)
        self.assertIn("has no table row", output)

    def test_malformed_version_fails(self):
        status, output = self.run_check(policy([("00.87.x", "supported")]), "latest")
        self.assertEqual(1, status, output)

    # --- release key (SA42) ---------------------------------------------------------------------

    def test_fingerprint_in_the_grouping_gpg_prints_passes(self):
        text = f"Fingerprint of the release signing key:\n\n- `{GROUPED_KEY}` (RSA 2048)\n"
        for key in (RELEASE_KEY, RELEASE_KEY.lower(), GROUPED_KEY):
            with self.subTest(key=key):
                status, output = self.run_key_check(text, key)
                self.assertEqual(0, status, output)
                self.assertIn(f"names the release key {RELEASE_KEY}", output)

    def test_contiguous_fingerprint_passes(self):
        status, output = self.run_key_check(f"Key: `{RELEASE_KEY.lower()}`.\n", RELEASE_KEY)
        self.assertEqual(0, status, output)

    def test_document_naming_another_key_fails(self):
        # The pinned key changed, the document was left on the old one (or the other way round).
        status, output = self.run_key_check(f"- `{GROUPED_OTHER_KEY}`\n", RELEASE_KEY)
        self.assertEqual(1, status, output)
        self.assertIn(f"does not name the pinned release key {RELEASE_KEY}", output)

    def test_document_naming_both_keys_during_a_change_of_keys_passes(self):
        text = f"New key: `{GROUPED_KEY}`.\n\nPrevious key, still valid: `{GROUPED_OTHER_KEY}`.\n"
        status, output = self.run_key_check(text, RELEASE_KEY)
        self.assertEqual(0, status, output)

    def test_fingerprint_only_inside_a_fenced_block_fails(self):
        text = f"See below.\n\n```bash\ngpg --recv-keys {RELEASE_KEY}\n```\n"
        status, output = self.run_key_check(text, RELEASE_KEY)
        self.assertEqual(1, status, output)

    def test_longer_hex_run_does_not_count_as_the_fingerprint(self):
        # A run that merely contains the fingerprint is a different value.
        status, output = self.run_key_check(f"Digest: `{RELEASE_KEY}ABCD`\n", RELEASE_KEY)
        self.assertEqual(1, status, output)
        status, output = self.run_key_check(f"Digest: `ABCD {GROUPED_KEY}`\n", RELEASE_KEY)
        self.assertEqual(1, status, output)

    def test_fingerprint_with_one_group_missing_fails(self):
        shortened = GROUPED_KEY.rsplit(" ", 1)[0]
        status, output = self.run_key_check(f"- `{shortened}`\n", RELEASE_KEY)
        self.assertEqual(1, status, output)

    def test_key_check_together_with_the_policy(self):
        text = policy([("00.87.x", "supported")]) + f"## Verifying a release\n\n- `{GROUPED_KEY}`\n"
        status, output = self.run_key_check(text, RELEASE_KEY, "--version", "00.87.00")
        self.assertEqual(0, status, output)
        status, output = self.run_key_check(policy([("00.87.x", "supported")]), RELEASE_KEY,
                                            "--version", "00.87.00")
        self.assertEqual(1, status, output)
        self.assertIn("does not name the pinned release key", output)

    def test_malformed_release_key_is_a_usage_error(self):
        for key in ("", "4CCC", RELEASE_KEY[:-1], RELEASE_KEY[:-1] + "G"):
            with self.subTest(key=key):
                status, output = self.run_key_check(f"- `{GROUPED_KEY}`\n", key)
                self.assertEqual(2, status, output)

    def test_neither_version_nor_release_key_is_a_usage_error(self):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(f"- `{GROUPED_KEY}`\n")
        result = subprocess.run([sys.executable, "-I", POLICY, self.path], capture_output=True, text=True)
        self.assertEqual(2, result.returncode, result.stderr)


if __name__ == "__main__":
    unittest.main()
