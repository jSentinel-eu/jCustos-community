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
Tests of scripts/docs-references.py (SC174). Each test writes a small
repository - a release-common.sh with a pinned key, a library module with one
main class and one test, and a page below docs/security/ - into a throw-away
directory and runs the script on it as the gate does, as a separate process.

Run: python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests
"""
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(SCRIPTS, "docs-references.py")

PINNED = "4CCCE751C38AD66AB1DC94D044A7EECD37010CF3"
OTHER = "1111 2222 3333 4444 5555  6666 7777 8888 9999 AAAA"

BROKEN = """# FIPS checklist

- [ ] `jSentinel-crypto-bc` is not on the runtime classpath.
- Covered by `FooTest`.
- See [the trust page](missing-page.md).
- Release key: `%s`
""" % OTHER

CORRECTED = """# FIPS checklist

- [ ] `eu.jsentinel:jCustos-crypto-bc` is not on the runtime classpath (before
      00.81.10: `com.svenruppert.jsentinel:jSentinel-crypto-bc`).
- Covered by `FipsProfileTest`; the profile is `eu.jsentinel.jcustos.standards.FipsProfile`.
- See [the trust page](trust.md#maintenance).
- Release key: `4CCC E751 C38A D66A B1DC  94D0 44A7 EECD 3701 0CF3`
"""


class DocsReferencesTest(unittest.TestCase):

    def run_on(self, page, *extra, files=None):
        with tempfile.TemporaryDirectory() as root:
            content = {
                "scripts/lib/release-common.sh":
                    'JC_DEFAULT_RELEASE_KEY_FINGERPRINT="%s"\n' % PINNED,
                "jCustos-core/src/main/java/eu/jsentinel/jcustos/standards/FipsProfile.java":
                    "package eu.jsentinel.jcustos.standards; public record FipsProfile() {}\n",
                "jCustos-core/src/test/java/eu/jsentinel/jcustos/standards/FipsProfileTest.java":
                    "package eu.jsentinel.jcustos.standards; class FipsProfileTest {}\n",
                "docs/security/credentials/trust.md": "# Trust\n\n## Maintenance\n",
                "docs/security/credentials/page.md": page,
            }
            content.update(files or {})
            for relative, text in content.items():
                path = os.path.join(root, relative)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as out:
                    out.write(text)
            done = subprocess.run([sys.executable, "-I", "-B", SCRIPT, "--root", root, *extra],
                                  capture_output=True, text=True, check=False)
            problems = [line for line in done.stdout.splitlines()
                        if line.startswith("docs/") or line.startswith("SECURITY")]
            return done.returncode, problems

    def test_a_page_with_four_stale_references_reports_four_problems(self):
        code, problems = self.run_on(BROKEN)
        self.assertEqual(1, code)
        self.assertEqual(4, len(problems), problems)
        self.assertTrue(any("legacy name 'jSentinel-crypto-bc'" in line for line in problems), problems)
        self.assertTrue(any("test FooTest does not exist" in line for line in problems), problems)
        self.assertTrue(any("link target missing-page.md" in line for line in problems), problems)
        self.assertTrue(any("is not the pinned release key" in line for line in problems), problems)

    def test_the_corrected_page_passes(self):
        code, problems = self.run_on(CORRECTED)
        self.assertEqual((0, []), (code, problems))

    def test_a_page_path_in_backticks_that_does_not_exist_is_reported(self):
        # SC180: the provider-compromise playbook pointed to a playbook directory that does not
        # exist, written in backticks; a path inside a code block is not a reference
        page = ("# Provider compromise\n\n"
                "- Fall back to the reset flow (see `../../playbooks/reset-abuse.md`).\n"
                "- The trust page is `./trust.md#maintenance`, the FIPS page `../fips.md`.\n"
                "\n```\ncat ../../playbooks/elsewhere.md\n```\n")
        code, problems = self.run_on(page, files={"docs/security/fips.md": "# FIPS\n"})
        self.assertEqual(1, code)
        self.assertEqual(1, len(problems), problems)
        self.assertIn("page ../../playbooks/reset-abuse.md does not exist", problems[0])

    def test_an_unresolved_qualified_name_and_a_test_path_are_reported(self):
        code, problems = self.run_on(
            "`eu.jsentinel.jcustos.standards.Missing` and\n"
            "`jCustos-core/src/test/java/.../standards/GoneTest.java`\n")
        self.assertEqual(1, code)
        self.assertEqual(2, len(problems), problems)

    def test_members_packages_and_archunit_patterns_resolve(self):
        code, problems = self.run_on(
            "`eu.jsentinel.jcustos.standards.FipsProfile.strict()` "
            "`eu.jsentinel.jcustos.standards` `eu.jsentinel.jcustos..`\n")
        self.assertEqual((0, []), (code, problems))

    def test_a_key_that_is_not_decided_yet_is_reported(self):
        code, problems = self.run_on(
            "The fingerprint of that key is to be published; it is not\ndecided yet.\n")
        self.assertEqual(1, code)
        self.assertEqual(1, len(problems), problems)

    def test_a_migration_section_may_name_the_old_names(self):
        code, problems = self.run_on(
            "# Page\n\n## Migration from jSentinel\n\n`JSentinelSubject` became `JCustosSubject`.\n\n"
            "## Today\n\nNothing old.\n")
        self.assertEqual((0, []), (code, problems))

    def test_a_legacy_name_after_the_migration_section_is_reported(self):
        code, problems = self.run_on(
            "# Page\n\n## Migration\n\nold\n\n## Today\n\n`jSentinel-core`\n")
        self.assertEqual(1, code)
        self.assertEqual(1, len(problems), problems)

    def test_an_enterprise_test_is_checked_only_with_the_enterprise_tree(self):
        page = "| row | enterprise `ServerTest` |\n"
        self.assertEqual((0, []), self.run_on(page))
        with tempfile.TemporaryDirectory() as enterprise:
            code, problems = self.run_on(page, "--enterprise", enterprise)
        self.assertEqual(1, code)
        self.assertEqual(1, len(problems), problems)

    def test_dated_audit_reports_are_not_checked(self):
        code, problems = self.run_on(CORRECTED, files={
            "docs/security/audit/security-audit-2026-07-02.md": "`jSentinel-core` `OldTest`\n"})
        self.assertEqual((0, []), (code, problems))


if __name__ == "__main__":
    unittest.main()
