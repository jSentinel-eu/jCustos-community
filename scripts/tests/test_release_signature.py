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
Tests of the gpg status parser of scripts/lib/release-common.sh (security
analysis 2026-12-22, SC165): jc_validsig_fingerprints accepts exactly one good
signature and nothing else. Up to 00.86.00 it kept one state for the whole
status output, so a file that carried a good signature of any key in the
keyring followed by a signature of the revoked pinned key passed as signed with
the pinned key.

Real gpg with throw-away keys in a temporary GNUPGHOME, a real git repository
for the tag case; no network. Every function under test is the one of
release-common.sh, sourced by bash.

Run: python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests
"""
import base64
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]
LIBRARY = REPOSITORY / "scripts" / "lib" / "release-common.sh"


def tools(*names):
    return all(shutil.which(name) for name in names)


def crc24(data):
    """The CRC-24 of the OpenPGP ASCII armour (RFC 4880, 6.1)."""
    crc = 0xB704CE
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def armour(signatures):
    """One ASCII-armoured signature block that holds the given binary signature packets, in this order."""
    data = b"".join(signatures)
    body = base64.b64encode(data).decode()
    lines = [body[index:index + 64] for index in range(0, len(body), 64)]
    checksum = base64.b64encode(crc24(data).to_bytes(3, "big")).decode()
    return "-----BEGIN PGP SIGNATURE-----\n\n" + "\n".join(lines) + f"\n={checksum}\n-----END PGP SIGNATURE-----\n"


class Keyring:
    """A throw-away GNUPGHOME with keys made on request; removed with the test."""

    def __init__(self, test, name):
        # A short path below /tmp: the agent's socket path has a length limit on macOS.
        self.home = Path(tempfile.mkdtemp(prefix=name, dir="/tmp" if Path("/tmp").is_dir() else None))
        self.home.chmod(0o700)
        test.addCleanup(shutil.rmtree, self.home, True)
        self.environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.home),
                            "GNUPGHOME": str(self.home), "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1"}
        test.addCleanup(subprocess.run, ["gpgconf", "--kill", "all"], env=self.environment, capture_output=True)

    def gpg(self, *arguments, data=None):
        return subprocess.run(["gpg", "--batch", "--yes", *arguments], env=self.environment, capture_output=True,
                              input=data, check=True, timeout=120)

    def key(self, user):
        self.gpg("--passphrase", "", "--quick-generate-key", f"{user} <{user.lower()}@example.invalid>",
                 "ed25519", "sign", "1d")
        listing = self.gpg("--with-colons", "--list-secret-keys", user).stdout.decode()
        return re.search(r"(?m)^fpr:+([0-9A-F]{40}):", listing).group(1)

    def v5_key(self, user):
        """The 64-digit fingerprint of a new ed448 key, which GnuPG 2.5 makes as a v5 key; None when this gpg makes
        no such key (older builds make ed448 keys as v4 or not at all)."""
        try:
            self.gpg("--passphrase", "", "--quick-generate-key", f"{user} <{user.lower()}@example.invalid>",
                     "ed448", "sign", "1d")
        except subprocess.CalledProcessError:
            return None
        listing = self.gpg("--with-colons", "--list-secret-keys", user).stdout.decode()
        match = re.search(r"(?m)^fpr:+([0-9A-F]{64}):", listing)
        return match.group(1) if match else None

    def sign(self, fingerprint, path):
        return self.gpg("--local-user", fingerprint, "--detach-sign", "--output", "-", str(path)).stdout

    def revoke(self, fingerprint):
        certificate = (self.home / "openpgp-revocs.d" / f"{fingerprint}.rev").read_text(encoding="utf-8")
        self.gpg("--import", data=certificate.replace(":-----BEGIN", "-----BEGIN").encode())

    def export(self, fingerprint):
        return self.gpg("--export", fingerprint).stdout

    def import_key(self, key):
        self.gpg("--import", data=key)


@unittest.skipUnless(tools("bash", "gpg", "gpgconf", "git"), "needs bash, gpg and git")
class StatusParserTest(unittest.TestCase):
    """SC165, the cases of the finding: (a) to (g)."""

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="release-signature-"))
        self.addCleanup(shutil.rmtree, self.directory, True)
        self.keyring = Keyring(self, "g")
        self.pinned = self.keyring.key("Pinned")
        self.other = self.keyring.key("Other")
        self.artefact = self.directory / "artefact.jar"
        self.artefact.write_bytes(b"sc165 artefact\n")
        self.pinned_signature = self.keyring.sign(self.pinned, self.artefact)
        self.other_signature = self.keyring.sign(self.other, self.artefact)

    def file(self, name, data):
        path = self.directory / name
        path.write_bytes(data)
        return path

    def accepted(self, signature, pin=None):
        """Whether jc_signature_is_pinned accepts the signature file for the artefact."""
        environment = dict(self.keyring.environment, JCUSTOS_RELEASE_KEY_FINGERPRINT=pin or self.pinned)
        run = subprocess.run(["bash", "-c", f'. "{LIBRARY}"; jc_signature_is_pinned "$1" "$2" && echo accepted '
                                            '|| echo rejected', "_", str(signature), str(self.artefact)],
                             capture_output=True, text=True, timeout=120, env=environment)
        self.assertIn(run.stdout.strip(), ("accepted", "rejected"), run.stderr)
        return run.stdout.strip() == "accepted"

    def test_a_the_signature_of_the_valid_pinned_key_is_accepted(self):
        self.assertTrue(self.accepted(self.file("P.sig", self.pinned_signature)))

    def test_b_the_signature_of_the_revoked_pinned_key_is_rejected(self):
        signature = self.file("P.sig", self.pinned_signature)
        self.keyring.revoke(self.pinned)
        self.assertFalse(self.accepted(signature))

    def test_c_another_key_followed_by_the_revoked_pinned_key_is_rejected(self):
        signature = self.file("O-then-P.sig", self.other_signature + self.pinned_signature)
        self.keyring.revoke(self.pinned)
        self.assertFalse(self.accepted(signature))

    def test_c2_the_revoked_pinned_key_followed_by_another_key_is_rejected(self):
        signature = self.file("P-then-O.sig", self.pinned_signature + self.other_signature)
        self.keyring.revoke(self.pinned)
        self.assertFalse(self.accepted(signature))

    def test_d_two_valid_signatures_in_one_file_are_rejected(self):
        self.assertFalse(self.accepted(self.file("O-then-P.sig", self.other_signature + self.pinned_signature)))
        self.assertFalse(self.accepted(self.file("P-then-O.sig", self.pinned_signature + self.other_signature)))

    def test_e_a_tag_with_another_key_and_the_revoked_pinned_key_in_one_block_is_rejected(self):
        repository = self.directory / "repository"
        git = ["git", "-C", str(repository), "-c", "user.name=Release Test", "-c", "user.email=release@example.invalid",
               "-c", "commit.gpgsign=false"]
        subprocess.run(["git", "init", "-q", str(repository)], check=True, env=self.keyring.environment)
        subprocess.run(git + ["commit", "-q", "--allow-empty", "-m", "sc165"], check=True,
                       env=self.keyring.environment)
        commit = subprocess.run(git + ["rev-parse", "HEAD"], capture_output=True, text=True, check=True,
                                env=self.keyring.environment).stdout.strip()
        payload = (f"object {commit}\ntype commit\ntag v9.9.9\n"
                   "tagger Release Test <release@example.invalid> 1767225600 +0000\n\nv9.9.9\n")
        payload_file = self.file("tag-payload", payload.encode())
        block = armour([self.keyring.sign(self.other, payload_file), self.keyring.sign(self.pinned, payload_file)])
        tag = subprocess.run(git + ["mktag"], input=payload + block, capture_output=True, text=True, check=True,
                             env=self.keyring.environment).stdout.strip()
        subprocess.run(git + ["update-ref", "refs/tags/v9.9.9", tag], check=True, env=self.keyring.environment)
        check = (f'. "{LIBRARY}"; JC_DRY_RUN=true; JC_REPO_ROOT="{repository}"; jc_check_tag_signature v9.9.9; '
                 'printf "failures=%s\\n" "$JC_CHECK_FAILURES"')
        environment = dict(self.keyring.environment, JCUSTOS_RELEASE_KEY_FINGERPRINT=self.pinned)
        before = subprocess.run(["bash", "-c", check], capture_output=True, text=True, timeout=120, env=environment)
        self.assertIn("failures=1", before.stdout, before.stdout + before.stderr)
        self.keyring.revoke(self.pinned)
        after = subprocess.run(["bash", "-c", check], capture_output=True, text=True, timeout=120, env=environment)
        self.assertIn("failures=1", after.stdout, after.stdout + after.stderr)
        self.assertNotIn("is signed with the pinned release key", after.stdout)
        # The single block passes the check of the enterprise tool, which counts BEGIN lines only.
        self.assertEqual(1, (payload + block).count("-----BEGIN PGP SIGNATURE-----"))

    def test_f_a_good_signature_next_to_one_of_an_unknown_key_is_rejected(self):
        stranger = Keyring(self, "u")
        unknown = stranger.key("Unknown")
        unknown_signature = stranger.sign(unknown, self.artefact)
        self.assertFalse(self.accepted(self.file("P-then-U.sig", self.pinned_signature + unknown_signature)))
        self.assertFalse(self.accepted(self.file("U-then-P.sig", unknown_signature + self.pinned_signature)))

    def test_g_a_rotated_pin_rejects_the_file_of_case_c(self):
        third = self.keyring.key("Third")
        signature = self.file("O-then-P.sig", self.other_signature + self.pinned_signature)
        self.keyring.revoke(self.pinned)
        self.assertFalse(self.accepted(signature, pin=third))

    def test_the_parser_ignores_lines_that_are_no_status_lines(self):
        status = subprocess.run(["gpg", "--batch", "--status-fd", "1", "--verify",
                                 str(self.file("P.sig", self.pinned_signature)), str(self.artefact)],
                                capture_output=True, text=True, env=self.keyring.environment)
        noisy = "gpg: Signature made today\n" + status.stdout + "gpg: Good signature\n"
        run = subprocess.run(["bash", "-c", f'. "{LIBRARY}"; jc_validsig_fingerprints'], input=noisy,
                             capture_output=True, text=True, timeout=60, env=self.keyring.environment)
        self.assertEqual([self.pinned, self.pinned], run.stdout.split(), run.stderr)


@unittest.skipUnless(tools("bash", "gpg", "gpgconf", "git"), "needs bash, gpg and git")
class V5KeyTest(unittest.TestCase):
    """RF14: the key id in GOODSIG is the high-order end of a 64-digit (v5/v6) fingerprint. The parser compared the
    low-order end only and rejected every signature of a v5 key, although jc_check_trust_anchor accepts its
    fingerprint as a pin."""

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="release-signature-v5-"))
        self.addCleanup(shutil.rmtree, self.directory, True)
        self.keyring = Keyring(self, "v")
        self.pinned = self.keyring.v5_key("Pinned")
        if self.pinned is None:
            self.skipTest("this gpg makes no v5 keys")
        self.other = self.keyring.key("Other")
        self.artefact = self.directory / "artefact.jar"
        self.artefact.write_bytes(b"rf14 artefact\n")
        self.pinned_signature = self.keyring.sign(self.pinned, self.artefact)
        self.other_signature = self.keyring.sign(self.other, self.artefact)

    def file(self, name, data):
        path = self.directory / name
        path.write_bytes(data)
        return path

    def bash(self, script, *arguments, pin=None):
        environment = dict(self.keyring.environment, JCUSTOS_RELEASE_KEY_FINGERPRINT=pin or self.pinned)
        return subprocess.run(["bash", "-c", f'. "{LIBRARY}"; {script}', "_", *arguments], capture_output=True,
                              text=True, timeout=120, env=environment)

    def accepted(self, signature, pin=None):
        run = self.bash('jc_signature_is_pinned "$1" "$2" && echo accepted || echo rejected', str(signature),
                        str(self.artefact), pin=pin)
        self.assertIn(run.stdout.strip(), ("accepted", "rejected"), run.stderr)
        return run.stdout.strip() == "accepted"

    def test_the_trust_anchor_accepts_the_64_digit_pin(self):
        run = self.bash('JC_DRY_RUN=true; jc_check_trust_anchor; printf "failures=%s\\n" "$JC_CHECK_FAILURES"')
        self.assertIn("failures=0", run.stdout, run.stdout + run.stderr)

    def test_the_parser_reports_the_64_digit_fingerprint(self):
        status = subprocess.run(["gpg", "--batch", "--status-fd", "1", "--verify",
                                 str(self.file("P.sig", self.pinned_signature)), str(self.artefact)],
                                capture_output=True, text=True, env=self.keyring.environment)
        self.assertIn(f"GOODSIG {self.pinned[:16]} ", status.stdout)
        run = subprocess.run(["bash", "-c", f'. "{LIBRARY}"; jc_validsig_fingerprints'], input=status.stdout,
                             capture_output=True, text=True, timeout=60, env=self.keyring.environment)
        self.assertEqual([self.pinned, self.pinned], run.stdout.split(), run.stderr)

    def test_a_single_signature_of_the_pinned_v5_key_is_accepted(self):
        self.assertTrue(self.accepted(self.file("P.sig", self.pinned_signature)))

    def test_the_low_order_end_of_a_v5_fingerprint_is_no_key_id(self):
        status = subprocess.run(["gpg", "--batch", "--status-fd", "1", "--verify",
                                 str(self.file("P.sig", self.pinned_signature)), str(self.artefact)],
                                capture_output=True, text=True, env=self.keyring.environment).stdout
        forged = status.replace(f"GOODSIG {self.pinned[:16]} ", f"GOODSIG {self.pinned[-16:]} ")
        self.assertNotEqual(status, forged)
        run = subprocess.run(["bash", "-c", f'. "{LIBRARY}"; jc_validsig_fingerprints'], input=forged,
                             capture_output=True, text=True, timeout=60, env=self.keyring.environment)
        self.assertEqual("", run.stdout, run.stderr)

    def test_the_signature_of_the_v5_key_is_rejected_for_another_pin(self):
        self.assertFalse(self.accepted(self.file("P.sig", self.pinned_signature), pin=self.other))

    def test_two_signatures_with_the_v5_key_are_rejected(self):
        self.assertFalse(self.accepted(self.file("O-then-P.sig", self.other_signature + self.pinned_signature)))
        self.assertFalse(self.accepted(self.file("P-then-O.sig", self.pinned_signature + self.other_signature)))

    def test_the_signature_of_the_revoked_v5_key_is_rejected(self):
        signature = self.file("P.sig", self.pinned_signature)
        self.keyring.revoke(self.pinned)
        self.assertFalse(self.accepted(signature))

    def test_a_tag_signed_with_the_pinned_v5_key_passes_the_tag_check(self):
        repository = self.directory / "repository"
        git = ["git", "-C", str(repository), "-c", "user.name=Release Test", "-c", "user.email=release@example.invalid",
               "-c", "commit.gpgsign=false", "-c", f"user.signingkey={self.pinned}"]
        subprocess.run(["git", "init", "-q", str(repository)], check=True, env=self.keyring.environment)
        subprocess.run(git + ["commit", "-q", "--allow-empty", "-m", "rf14"], check=True,
                       env=self.keyring.environment)
        subprocess.run(git + ["tag", "-s", "-m", "v9.9.9", "v9.9.9"], check=True, capture_output=True,
                       env=self.keyring.environment)
        run = self.bash(f'JC_DRY_RUN=true; JC_REPO_ROOT="{repository}"; jc_check_tag_signature v9.9.9; '
                        'printf "failures=%s\\n" "$JC_CHECK_FAILURES"')
        self.assertIn("failures=0", run.stdout, run.stdout + run.stderr)
        self.assertIn("is signed with the pinned release key", run.stdout)


if __name__ == "__main__":
    unittest.main()
