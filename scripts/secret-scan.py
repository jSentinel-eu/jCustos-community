#!/usr/bin/env python3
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
Looks for credentials and oversized files in what git tracks (security
analysis 2026-11-10, SA45 / SA44 step 4).

Usage:
  secret-scan.py [--repo <dir>] [--allowlist <file>] [--staged] [--max-bytes <n>]

  --repo <dir>        The git working tree to scan (default: the current
                      directory).
  --allowlist <file>  Accepted findings, see below (default:
                      scripts/secret-scan-allowlist.txt of the scanned tree,
                      if it exists).
  --staged            Scans the content staged for the next commit instead of
                      every tracked file: the files the index adds or changes
                      against HEAD, read from the index. This is the mode of
                      the pre-commit hook in scripts/hooks.
  --max-bytes <n>     Size limit per file (default 1048576, 1 MiB). A larger
                      file is a finding: binaries and dumps of that size do not
                      belong in the repository, and a scan of their text says
                      little.

What counts as a finding:
  private-key     a PEM or OpenPGP private-key header (RSA, EC, DSA, OPENSSH,
                  ENCRYPTED, PGP ... PRIVATE KEY) followed by at least 40
                  characters of base64 key material, also where the key is
                  pasted into source or configuration: indented (Java text
                  block, YAML block scalar), as one string literal with \n, or
                  as a concatenation of literals ("...\n" + "MIIE..."). The
                  header alone, as code that writes or parses PEM carries it,
                  is not a finding
  github-token    ghp_/gho_/ghu_/ghs_/ghr_ tokens and github_pat_ tokens
  gitlab-token    glpat- personal access tokens
  aws-key-id      AKIA/ASIA access key ids
  slack-token     xoxa-/xoxb-/xoxp-/xoxo-/xoxr-/xoxs- tokens and Slack webhook URLs
  npm-token       npm_ access tokens
  forgejo-token   a 40-digit hex value assigned to a name containing forgejo,
                  gitea or a "token" key next to git.jsentinel.eu
  clickup-token   pk_<digits>_<32 characters> API keys
  jwt             three base64url segments whose first two decode to a JSON
                  object (header and claims of a signed JSON Web Token)
  basic-auth-url  a URL with user name and password before the host
  maven-password  a <password> element in a Maven settings file with a literal
                  value (a ${...} placeholder is fine)
  oversized       a file larger than --max-bytes

Findings are printed as "<rule> <path>:<line> <redacted excerpt>". The matched
value itself is never printed in full: only its first four characters and its
length, so that a log of the scan does not become a copy of the secret.

Binary files: a file with a NUL byte in its first 8 KiB gets the size check
only; its content is not examined. Binary key material - PKCS#12 and JKS
keystores, DER-encoded keys - is therefore caught only by the .gitignore
patterns of the repository (*.p12, *.jks, *.der ...), not by this scan, and a
keystore that the .gitignore admits by name (a synthetic test keystore) is not
examined by anything.

Allowlist: one accepted finding per line,
"<rule> <path pattern> [count=<n>] <reason>".
The rule may be "*" for every rule; the path pattern is matched with fnmatch
against the path relative to the repository root ("*" crosses directories).
"count=<n>" pins the entry to the n findings it was written for: the entry
accepts at most n findings, and every further one is reported. An entry without
it accepts any number, so a real credential added later to an allowlisted file
would pass unseen; pin every entry. The reason is required: an entry without
one is rejected, so that every exception says why the value is harmless. Lines
starting with # are comments.

Result:
  0  no finding outside the allowlist
  1  at least one finding
  2  the scan could not run (not a git working tree, unreadable allowlist,
     usage). A scan that could not run is not a scan that found nothing.

Not a replacement for gitleaks or a provider-side scanner: it knows a fixed
set of formats, reads no history and no binary content (see above). Python 3 standard
library only; run it with python3 -I.
"""
import base64
import binascii
import fnmatch
import json
import os
import re
import subprocess
import sys

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_NOT_RUN = 2

DEFAULT_MAX_BYTES = 1024 * 1024
DEFAULT_ALLOWLIST = os.path.join("scripts", "secret-scan-allowlist.txt")
BINARY_PROBE_BYTES = 8192
EXCERPT_CHARACTERS = 4
RULE_OVERSIZED = "oversized"
RULE_WILDCARD = "*"
COUNT_PREFIX = "count="

RULES = [
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})")),
    ("gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("aws-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack-token", re.compile(
        r"\bxox[abposr]-[A-Za-z0-9-]{10,}"
        r"|https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+")),
    ("npm-token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("forgejo-token", re.compile(
        r"(?i)(?:forgejo|gitea|git\.jsentinel\.eu)[^\n]{0,40}?[\"'=: ]\s*[\"']?[0-9a-f]{40}\b")),
    ("clickup-token", re.compile(r"\bpk_[0-9]{4,}_[A-Z0-9]{32}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}")),
    ("basic-auth-url", re.compile(
        r"\b[a-z][a-z0-9+.-]{1,15}://[A-Za-z0-9._~%!$&'()*+,;=-]{1,64}"
        r":[A-Za-z0-9._~%!$&'()*+,;=-]{1,128}@[A-Za-z0-9.-]+")),
    ("maven-password", re.compile(r"<password>\s*([^<$\s][^<]*)</password>")),
]
# A private-key header followed by key material: base64 runs of at least 40 characters in
# all, after optional armour headers ("Proc-Type: ...", "Version: ...") and a blank line. A
# header alone, as source code that writes or parses PEM files carries it, is not a finding.
# Between the header and the material, and between material lines, may stand anything a key
# pasted into a source or configuration file is wrapped in: real line breaks, the escapes \n
# and \r of a string literal, indentation (text block, YAML block scalar), quotes, commas and
# the + of a string concatenation.
PRIVATE_KEY_HEADER = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
KEY_SEPARATOR = re.compile(r"(?:[ \t\r\n\"',+]|\\+[nrt])*")
ARMOUR_HEADER = re.compile(r"[A-Za-z-]+: [^\r\n\"\\]*")
KEY_MATERIAL_LINE = re.compile(r"[A-Za-z0-9+/=]{16,}")
KEY_MATERIAL_MINIMUM = 40
RULE_PRIVATE_KEY = "private-key"
KNOWN_RULES = {RULE_WILDCARD, RULE_OVERSIZED, RULE_PRIVATE_KEY} | {name for name, _ in RULES}
SETTINGS_FILE = re.compile(r"(?:^|/)(?:settings|settings-security)[^/]*\.xml$")


def usage():
    print(__doc__.split("Usage:")[1].split("\n\n")[0], file=sys.stderr)
    return EXIT_NOT_RUN


def git(repo, *args):
    result = subprocess.run(["git", "-C", repo, *args], capture_output=True)
    if result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def read_allowlist(path):
    entries = []
    if path is None:
        return entries
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 2)
            if len(parts) < 3:
                raise ValueError(f"{path}:{number}: expected '<rule> <path pattern> [count=<n>] <reason>'")
            rule, pattern, rest = parts
            if rule not in KNOWN_RULES:
                raise ValueError(f"{path}:{number}: unknown rule '{rule}'")
            limit = None
            if rest.startswith(COUNT_PREFIX):
                pin, _, rest = rest.partition(" ")
                if not pin[len(COUNT_PREFIX):].isdigit() or int(pin[len(COUNT_PREFIX):]) < 1:
                    raise ValueError(f"{path}:{number}: '{pin}' is not a count of at least 1")
                if not rest.strip():
                    raise ValueError(f"{path}:{number}: expected '<rule> <path pattern> [count=<n>] <reason>'")
                limit = int(pin[len(COUNT_PREFIX):])
            entries.append(AllowlistEntry(rule, pattern, limit, number))
    return entries


class AllowlistEntry:
    """One accepted finding pattern; `limit` is the pinned count, or None for any number."""

    def __init__(self, rule, pattern, limit, line):
        self.rule = rule
        self.pattern = pattern
        self.limit = limit
        self.line = line
        self.used = 0

    def matches(self, rule, path):
        return self.rule in (RULE_WILDCARD, rule) and fnmatch.fnmatchcase(path, self.pattern)


def allowed(allowlist, rule, path):
    """Accepts a finding with the first matching entry that has room left; counts it there."""
    for entry in allowlist:
        if entry.matches(rule, path) and (entry.limit is None or entry.used < entry.limit):
            entry.used += 1
            return True
    return False


def exhausted(allowlist, rule, path):
    """The entries that would have accepted the finding but have used their pinned count."""
    return [entry for entry in allowlist
            if entry.matches(rule, path) and entry.limit is not None and entry.used >= entry.limit]


def redact(value):
    return f"{value[:EXCERPT_CHARACTERS]}... ({len(value)} characters)"


def looks_like_jwt(value):
    for segment in value.split(".")[:2]:
        try:
            decoded = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
            if not isinstance(json.loads(decoded), dict):
                return False
        except (binascii.Error, ValueError):
            return False
    return True


def key_material_end(text, position):
    """The end of the key material behind a private-key header, or None if there is too little."""
    position = KEY_SEPARATOR.match(text, position).end()
    armour = ARMOUR_HEADER.match(text, position)
    while armour:
        position = KEY_SEPARATOR.match(text, armour.end()).end()
        armour = ARMOUR_HEADER.match(text, position)
    material = 0
    end = None
    line = KEY_MATERIAL_LINE.match(text, position)
    while line:
        material += len(line.group(0))
        end = line.end()
        line = KEY_MATERIAL_LINE.match(text, KEY_SEPARATOR.match(text, end).end())
    return end if material >= KEY_MATERIAL_MINIMUM else None


def scan_text(path, text):
    findings = []
    for header in PRIVATE_KEY_HEADER.finditer(text):
        end = key_material_end(text, header.end())
        if end is not None:
            number = text.count("\n", 0, header.start()) + 1
            findings.append((RULE_PRIVATE_KEY, f"{path}:{number}", redact(text[header.start():end])))
    for number, line in enumerate(text.splitlines(), 1):
        for rule, pattern in RULES:
            if rule == "maven-password" and not SETTINGS_FILE.search(path):
                continue
            for match in pattern.finditer(line):
                value = match.group(0)
                if rule == "jwt" and not looks_like_jwt(value):
                    continue
                findings.append((rule, f"{path}:{number}", redact(value)))
    return findings


def scan_content(path, content, max_bytes):
    findings = []
    if len(content) > max_bytes:
        findings.append((RULE_OVERSIZED, path, f"{len(content)} bytes, limit {max_bytes}"))
    if b"\0" not in content[:BINARY_PROBE_BYTES]:
        findings.extend(scan_text(path, content.decode("utf-8", errors="replace")))
    return findings


def tracked_files(repo):
    names = git(repo, "ls-files", "-z").decode("utf-8").split("\0")
    for name in names:
        full = os.path.join(repo, name)
        # A tracked file deleted in the working tree, or a submodule: nothing to read.
        if name and os.path.isfile(full) and not os.path.islink(full):
            with open(full, "rb") as handle:
                yield name, handle.read()


def staged_files(repo):
    names = git(repo, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR").decode("utf-8").split("\0")
    for name in names:
        if name:
            yield name, git(repo, "cat-file", "blob", f":{name}")


def main(argv):
    repo = "."
    allowlist_path = None
    staged = False
    max_bytes = DEFAULT_MAX_BYTES
    args = list(argv)
    while args:
        arg = args.pop(0)
        if arg == "--repo" and args:
            repo = args.pop(0)
        elif arg == "--allowlist" and args:
            allowlist_path = args.pop(0)
        elif arg == "--staged":
            staged = True
        elif arg == "--max-bytes" and args and args[0].isdigit():
            max_bytes = int(args.pop(0))
        else:
            return usage()
    try:
        repo = git(repo, "rev-parse", "--show-toplevel").decode("utf-8").strip()
        if allowlist_path is None and os.path.isfile(os.path.join(repo, DEFAULT_ALLOWLIST)):
            allowlist_path = os.path.join(repo, DEFAULT_ALLOWLIST)
        allowlist = read_allowlist(allowlist_path)
        files = list(staged_files(repo) if staged else tracked_files(repo))
    except (OSError, RuntimeError, ValueError) as error:
        print(f"secret scan NOT RUN: {error}")
        return EXIT_NOT_RUN

    reported = 0
    accepted = 0
    for path, content in files:
        for rule, location, excerpt in scan_content(path, content, max_bytes):
            if allowed(allowlist, rule, path):
                accepted += 1
                continue
            reported += 1
            pinned = exhausted(allowlist, rule, path)
            note = "".join(f" (allowlist line {entry.line} accepts only {entry.limit})" for entry in pinned)
            print(f"{rule} {location} {excerpt}{note}")
    scope = "staged file(s)" if staged else "tracked file(s)"
    summary = f"{len(files)} {scope} scanned, {reported} finding(s), {accepted} accepted by the allowlist"
    if reported:
        print(f"secret scan FAILED: {summary}")
        return EXIT_FINDINGS
    print(f"secret scan passed: {summary}")
    return EXIT_CLEAN


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
