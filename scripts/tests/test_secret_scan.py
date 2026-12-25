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
Tests of scripts/secret-scan.py (SA45). Every test builds a throw-away git
repository in a temporary directory and runs the script on it as the gate and
the pre-commit hook do: as a separate process, against real git. The planted
values are synthetic and assembled at run time, so this file itself carries
nothing the scan would report.

Run: python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests
"""
import base64
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN = os.path.join(SCRIPTS, "secret-scan.py")
HOOK = os.path.join(SCRIPTS, "hooks", "pre-commit")

PEM_LABEL = "PRIVATE" + " KEY"
SYNTHETIC_KEY_BODY = base64.b64encode(bytes(range(96))).decode("ascii")
SYNTHETIC_PEM = (f"-----BEGIN {PEM_LABEL}-----\n{SYNTHETIC_KEY_BODY[:64]}\n{SYNTHETIC_KEY_BODY[64:]}\n"
                 f"-----END {PEM_LABEL}-----\n")
MIB = 1024 * 1024


def jwt_like(claims):
    def segment(text):
        return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")
    header = segment('{"alg":"HS256"}')
    return f"{header}.{segment(claims)}.{'s' * 43}"


class Repository:
    def __init__(self, root):
        self.root = root
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Secret Scan Test")
        self.git("config", "commit.gpgsign", "false")

    def git(self, *args):
        subprocess.run(["git", "-C", self.root, *args], check=True, capture_output=True)

    def write(self, name, content):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(content if isinstance(content, bytes) else content.encode("utf-8"))
        return path

    def add(self, name, content):
        self.write(name, content)
        self.git("add", "--", name)

    def scan(self, *args):
        result = subprocess.run([sys.executable, "-I", SCAN, "--repo", self.root, *args],
                                capture_output=True, text=True)
        return result.returncode, result.stdout


class SecretScanTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="secret-scan-test-")
        self.repo = Repository(self.directory.name)
        self.repo.add("README.md", "A clean repository.\n")
        self.repo.add("src/Main.java", 'class Main { String pem = "-----BEGIN ' + PEM_LABEL + '-----\\n"; }\n')

    def tearDown(self):
        self.directory.cleanup()

    def test_clean_tree_passes(self):
        status, output = self.repo.scan()
        self.assertEqual(0, status, output)
        self.assertIn("2 tracked file(s) scanned, 0 finding(s)", output)

    def test_planted_private_key_fails_without_printing_it(self):
        self.repo.add("config/issuer.txt", SYNTHETIC_PEM)
        status, output = self.repo.scan()
        self.assertEqual(1, status, output)
        self.assertIn("private-key config/issuer.txt:1", output)
        self.assertNotIn(SYNTHETIC_KEY_BODY[:64], output)

    def test_private_key_in_a_string_literal_fails(self):
        literal = SYNTHETIC_PEM.replace("\n", "\\n")
        self.repo.add("src/Key.java", f'class Key {{ String pem = "{literal}"; }}\n')
        status, output = self.repo.scan()
        self.assertEqual(1, status, output)
        self.assertIn("private-key src/Key.java:1", output)

    def test_private_key_in_a_java_text_block_fails(self):
        lines = SYNTHETIC_PEM.splitlines()
        block = "".join(f"        {line}\n" for line in lines)
        self.repo.add("src/Block.java", f'class Block {{\n  String pem = """\n{block}        """;\n}}\n')
        status, output = self.repo.scan()
        self.assertEqual(1, status, output)
        self.assertIn("private-key src/Block.java:3", output)
        self.assertNotIn(SYNTHETIC_KEY_BODY[:64], output)

    def test_private_key_in_a_yaml_block_scalar_fails(self):
        block = "".join(f"    {line}\n" for line in SYNTHETIC_PEM.splitlines())
        self.repo.add("config/application.yaml", f"issuer:\n  key: |\n{block}  name: test\n")
        status, output = self.repo.scan()
        self.assertEqual(1, status, output)
        self.assertIn("private-key config/application.yaml:3", output)

    def test_private_key_in_concatenated_string_literals_fails(self):
        lines = SYNTHETIC_PEM.splitlines()
        concatenated = f'"{lines[0]}\\n"\n' + "".join(f'      + "{line}\\n"\n' for line in lines[1:])
        self.repo.add("src/Concat.java", f"class Concat {{\n  String pem = {concatenated}      ;\n}}\n")
        status, output = self.repo.scan()
        self.assertEqual(1, status, output)
        self.assertIn("private-key src/Concat.java:2", output)

    def test_private_key_as_a_list_of_lines_fails(self):
        lines = ", ".join(f'"{line}"' for line in SYNTHETIC_PEM.splitlines())
        self.repo.add("config/key.json", f'{{"key": [{lines}]}}\n')
        status, output = self.repo.scan()
        self.assertEqual(1, status, output)
        self.assertIn("private-key config/key.json:1", output)

    def test_encrypted_pem_with_armour_headers_fails(self):
        pem = SYNTHETIC_PEM.replace(f"{PEM_LABEL}-----\n", f"{PEM_LABEL}-----\nProc-Type: 4,ENCRYPTED\n"
                                                         "DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n", 1)
        self.repo.add("config/legacy.txt", pem.replace("BEGIN ", "BEGIN RSA ", 1))
        status, output = self.repo.scan()
        self.assertEqual(1, status, output)
        self.assertIn("private-key config/legacy.txt:1", output)

    def test_header_with_code_that_builds_the_material_passes(self):
        # The form of the project's own tests: the key is encoded at run time, between header and
        # footer stand only identifiers and a short literal.
        self.repo.add("src/test/Build.java",
                      f'String pem = "-----BEGIN {PEM_LABEL}-----\\n"\n'
                      '    + Base64.getMimeEncoder(64, "\\n".getBytes(UTF_8)).encodeToString(key.getEncoded())\n'
                      f'    + "\\n-----END {PEM_LABEL}-----\\n";\n'
                      f'String broken = "-----BEGIN ENCRYPTED {PEM_LABEL}-----\\nMIIBsecretsecret\\n"\n'
                      f'    + "-----END ENCRYPTED {PEM_LABEL}-----\\n";\n')
        status, output = self.repo.scan()
        self.assertEqual(0, status, output)

    def test_file_over_one_mebibyte_fails(self):
        self.repo.add("dump/heap.bin", b"\0" * (2 * MIB))
        status, output = self.repo.scan()
        self.assertEqual(1, status, output)
        self.assertIn(f"oversized dump/heap.bin {2 * MIB} bytes, limit {MIB}", output)

    def test_token_formats_fail(self):
        tokens = {
            "github-token": "gh" + "p_" + "A1b2C3d4" * 5,
            "gitlab-token": "gl" + "pat-" + "x" * 20,
            "aws-key-id": "AK" + "IA" + "ABCDEFGHIJKLMNOP",
            "slack-token": "xo" + "xb-" + "1234567890-abcdef",
            "npm-token": "np" + "m_" + "a" * 36,
            "clickup-token": "p" + "k_12345678_" + "A" * 32,
            "jwt": jwt_like('{"sub":"alice"}'),
        }
        for rule, token in tokens.items():
            with self.subTest(rule=rule):
                self.repo.add("leak.txt", f"value = {token}\n")
                status, output = self.repo.scan()
                self.assertEqual(1, status, output)
                self.assertIn(f"{rule} leak.txt:1", output)
                self.assertNotIn(token, output)

    def test_forgejo_token_next_to_its_host_fails(self):
        self.repo.add("ci.env", "FORGEJO_TOKEN=" + "0123456789abcdef" * 2 + "01234567\n")
        status, output = self.repo.scan()
        self.assertEqual(1, status, output)
        self.assertIn("forgejo-token ci.env:1", output)

    def test_credentials_in_url_fail(self):
        self.repo.add("deploy.txt", "push to https://deployer:" + "hunter2" + "@git.example.invalid/repo\n")
        status, output = self.repo.scan()
        self.assertEqual(1, status, output)
        self.assertIn("basic-auth-url deploy.txt:1", output)

    def test_literal_password_in_maven_settings_fails_and_placeholder_passes(self):
        self.repo.add(".mvn/settings.xml", "<settings><servers><server><password>${env.REPO_TOKEN}</password>"
                                           "</server></servers></settings>\n")
        self.assertEqual(0, self.repo.scan()[0])
        self.repo.add(".mvn/settings.xml", "<settings><servers><server><password>s3cr3t-value</password>"
                                           "</server></servers></settings>\n")
        status, output = self.repo.scan()
        self.assertEqual(1, status, output)
        self.assertIn("maven-password .mvn/settings.xml:1", output)

    def test_three_dotted_segments_that_are_not_a_jwt_pass(self):
        self.repo.add("notes.txt", "eyJhbGciOiJub25lIn0.synthetic-bearer-token.0123456789abcdef\n")
        status, output = self.repo.scan()
        self.assertEqual(0, status, output)

    def test_allowlist_accepts_a_finding_with_a_reason(self):
        self.repo.add("src/test/UrlTest.java", "uri = \"https://user:" + "secret" + "@app.example.com/\";\n")
        self.repo.add("scripts/secret-scan-allowlist.txt",
                      "basic-auth-url src/test/UrlTest.java synthetic user information, the test proves it is rejected\n")
        status, output = self.repo.scan()
        self.assertEqual(0, status, output)
        self.assertIn("1 accepted by the allowlist", output)

    def test_pinned_allowlist_entry_reports_a_further_value(self):
        url = "uri = \"https://user:" + "secret" + "@app.example.com/\";\n"
        self.repo.add("src/test/UrlTest.java", url)
        self.repo.add("scripts/secret-scan-allowlist.txt",
                      "basic-auth-url src/test/UrlTest.java count=1 synthetic user information\n")
        status, output = self.repo.scan()
        self.assertEqual(0, status, output)
        self.repo.add("src/test/UrlTest.java", url + "real = \"https://deployer:" + "hunter2" + "@git.example.invalid/\";\n")
        status, output = self.repo.scan()
        self.assertEqual(1, status, output)
        self.assertIn("basic-auth-url src/test/UrlTest.java:2", output)
        self.assertIn("allowlist line 1 accepts only 1", output)
        self.assertIn("1 finding(s), 1 accepted by the allowlist", output)

    def test_allowlist_count_without_reason_or_of_zero_stops_the_scan(self):
        for entry in ("basic-auth-url src/test/UrlTest.java count=1\n",
                      "basic-auth-url src/test/UrlTest.java count=0 reason\n",
                      "basic-auth-url src/test/UrlTest.java count=many reason\n"):
            with self.subTest(entry=entry):
                self.repo.add("scripts/secret-scan-allowlist.txt", entry)
                status, output = self.repo.scan()
                self.assertEqual(2, status, output)
                self.assertIn("NOT RUN", output)

    def test_binary_file_gets_the_size_check_only(self):
        # Documented limit: binary key material is caught by .gitignore, not by the scan.
        self.repo.add("keys/store.p12", b"\0" + SYNTHETIC_PEM.encode("ascii"))
        status, output = self.repo.scan()
        self.assertEqual(0, status, output)

    def test_allowlist_entry_for_another_rule_does_not_accept(self):
        self.repo.add("config/issuer.txt", SYNTHETIC_PEM)
        self.repo.add("scripts/secret-scan-allowlist.txt", "basic-auth-url config/* wrong rule\n")
        self.assertEqual(1, self.repo.scan()[0])

    def test_allowlist_entry_without_reason_stops_the_scan(self):
        self.repo.add("scripts/secret-scan-allowlist.txt", "private-key config/issuer.txt\n")
        status, output = self.repo.scan()
        self.assertEqual(2, status, output)
        self.assertIn("NOT RUN", output)

    def test_not_a_repository_is_not_run(self):
        with tempfile.TemporaryDirectory(prefix="secret-scan-empty-") as empty:
            result = subprocess.run([sys.executable, "-I", SCAN, "--repo", empty], capture_output=True, text=True)
        self.assertEqual(2, result.returncode, result.stdout)

    def test_staged_mode_reads_the_index_not_the_working_tree(self):
        self.repo.git("commit", "-q", "-m", "clean start")
        self.repo.add("config/issuer.txt", SYNTHETIC_PEM)
        # The working tree no longer holds the key, the index still does: the commit would carry it.
        self.repo.write("config/issuer.txt", "harmless\n")
        status, output = self.repo.scan("--staged")
        self.assertEqual(1, status, output)
        self.assertIn("private-key config/issuer.txt:1", output)
        self.assertIn("1 staged file(s) scanned", output)

    def test_pre_commit_hook_refuses_a_planted_key_and_lets_a_clean_commit_pass(self):
        self.repo.git("config", "core.hooksPath", os.path.dirname(HOOK))
        # The hook calls the scan of the repository it runs in, so the scripts belong there.
        with open(SCAN, "rb") as script:
            self.repo.add("scripts/secret-scan.py", script.read())
        commit = ["git", "-C", self.repo.root, "commit", "-q", "-m", "change"]
        self.assertEqual(0, subprocess.run(commit, capture_output=True).returncode)
        self.repo.add("config/issuer.txt", SYNTHETIC_PEM)
        refused = subprocess.run(commit, capture_output=True, text=True)
        self.assertNotEqual(0, refused.returncode)
        self.assertIn("commit refused", refused.stderr)


if __name__ == "__main__":
    unittest.main()
