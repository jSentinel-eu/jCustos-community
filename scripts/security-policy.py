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
Checks that a SECURITY.md is complete and current (security analysis
2026-11-10, SA45), and that a published document names the pinned release
signing key (SA42).

Usage:
  security-policy.py <file> [--version <version>] [--section <title>]...
                     [--release-key <fingerprint>]

  --version <version>  The version of the reactor, for example 00.87.00 or
                       00.87.00-SNAPSHOT. Its minor line (00.87.x) is the one
                       the policy has to mark as supported, or as receiving
                       critical fixes (maintenance release, see below).
  --section <title>    A heading the policy must have (any level, exact text).
                       Repeatable.
  --release-key <fingerprint>
                       The OpenPGP fingerprint the release scripts sign with and
                       verify against (40 hex digits, or 64 for a v5 key;
                       spaces and case do not matter). The file has to name it.

  At least one of --version and --release-key is required. Without --version
  the file is not read as a policy: only --section and --release-key apply, so
  the same check covers README.md and docs/security/release-verification.md.

Checks:
  * every --section heading is present;
  * with --release-key: a line outside fenced code blocks names that
    fingerprint, contiguous or in groups of four hex digits separated by up to
    two spaces (the form gpg prints), on one line. The fingerprint in these
    documents is the trust anchor users compare a signature with; when the key
    pinned in the release scripts changes, a document left on the old one would
    make every new release look forged, and a document changed to a foreign key
    would make a forged release look genuine. The check only asks that the
    pinned key is named: during a change of keys the old one stays named too,
    because earlier releases are still verified against it.
  With --version, in addition:
  * the section "Supported versions" holds a table with rows
    "| <minor>.x | <status> |";
  * exactly one row has the status "supported". A policy that still calls an
    older line the supported one tells users that the current release gets no
    fixes. Which line that has to be depends on the status of the line of
    --version:
      - "supported" (a release of the newest line, and every build on develop):
        the line of --version is the only supported line, and no row names a
        newer line - it would promise something for a version that does not
        exist;
      - "critical fixes only..." (a maintenance release: a critical fix for an
        older line, for example 00.86.10 after 00.87.00): exactly one line
        newer than that of --version is supported, and no row names a line
        newer than that one. The tag of such a release then states the same
        support as the newest release, instead of having to call its own line
        the supported one;
      - anything else, or no row at all: the check fails.
  * Lines inside fenced code blocks (``` or ~~~) are neither headings nor table
    rows.

Limit: the script reads only the file. It cannot tell whether the newer line a
maintenance release names as supported has been released; a table that marks
the line of --version as receiving critical fixes and a newer, unreleased line
as supported passes. The release scripts accept that, because the tag they
check is signed by the release key and its policy is reviewed with the
release (decision SA45-D3).

Result:
  0  the policy passes
  1  at least one check failed (printed, one line each)
  2  usage, or the file cannot be read

Python 3 standard library only; run it with python3 -I.
"""
import re
import sys

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_USAGE = 2

SUPPORTED_SECTION = "Supported versions"
SUPPORTED_STATUS = "supported"
MAINTENANCE_STATUS = "critical fixes only"
FENCES = ("```", "~~~")
VERSION = re.compile(r"^(\d+)\.(\d+)(?:\.\d+)*(?:-SNAPSHOT)?$")
HEADING = re.compile(r"^(#+)\s+(.*?)\s*$")
VERSION_ROW = re.compile(r"^\|\s*(\d+)\.(\d+)\.x\s*\|\s*([^|]*?)\s*\|\s*$")
# A run of hex digits in groups of four, separated by at most two spaces (gpg prints two between
# the halves of a fingerprint); not preceded or followed by a further hex digit.
FINGERPRINT_RUN = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{4}(?: {0,2}[0-9A-Fa-f]{4})+(?![0-9A-Fa-f])")
FINGERPRINT = re.compile(r"^(?:[0-9A-F]{40}|[0-9A-F]{64})$")


def usage():
    print(__doc__.split("Usage:")[1].split("\n\n")[0], file=sys.stderr)
    return EXIT_USAGE


def unfenced(lines):
    """The lines with every line of a fenced code block, fences included, replaced by ''."""
    result = []
    fence = None
    for line in lines:
        marker = next((candidate for candidate in FENCES if line.lstrip().startswith(candidate)), None)
        if fence is None and marker is not None:
            fence = marker
            result.append("")
        elif fence is not None:
            if marker == fence:
                fence = None
            result.append("")
        else:
            result.append(line)
    return result


def headings(lines):
    return [(index, len(match.group(1)), match.group(2))
            for index, line in enumerate(lines)
            for match in [HEADING.match(line)] if match]


def section_lines(lines, title):
    """The lines below heading `title` up to the next heading of the same or a higher level."""
    found = headings(lines)
    for position, (index, level, text) in enumerate(found):
        if text == title:
            end = next((other for other, other_level, _ in found[position + 1:] if other_level <= level),
                       len(lines))
            return lines[index + 1:end]
    return None


def normalised_fingerprint(value):
    """`value` without spaces and in upper case, or None unless that is 40 or 64 hex digits."""
    candidate = "".join(value.split()).upper()
    return candidate if FINGERPRINT.match(candidate) else None


def names_fingerprint(lines, fingerprint):
    """True when one of `lines` names `fingerprint` (normalised), in any grouping gpg or a reader uses."""
    return any("".join(run.group(0).split()).upper() == fingerprint
               for line in lines for run in FINGERPRINT_RUN.finditer(line))


def check(text, version, sections, release_key=None):
    problems = []
    match = None
    if version is not None:
        match = VERSION.match(version)
        if not match:
            return [f"--version {version!r} is not a version of the form 00.87.00 or 00.87.00-SNAPSHOT"]
    lines = unfenced(text.splitlines())
    present = {title for _, _, title in headings(lines)}
    for title in sections:
        if title not in present:
            problems.append(f"section '{title}' is missing")
    if release_key is not None and not names_fingerprint(lines, release_key):
        problems.append(f"does not name the pinned release key {release_key} outside code blocks; "
                        f"the published trust anchor and the key the release scripts use have drifted apart")
    if match is None:
        return problems
    current = (int(match.group(1)), int(match.group(2)))
    current_line = f"{match.group(1)}.{match.group(2)}.x"

    body = section_lines(lines, SUPPORTED_SECTION)
    if body is None:
        if SUPPORTED_SECTION not in sections:
            problems.append(f"section '{SUPPORTED_SECTION}' is missing")
        return problems
    rows = [(int(row.group(1)), int(row.group(2)), f"{row.group(1)}.{row.group(2)}.x", row.group(3))
            for row in (VERSION_ROW.match(line) for line in body) if row]
    if not rows:
        problems.append(f"'{SUPPORTED_SECTION}' has no table row of the form '| {current_line} | {SUPPORTED_STATUS} |'")
        return problems
    supported = [(major, minor, name) for major, minor, name, status in rows if status == SUPPORTED_STATUS]
    supported_names = ", ".join(name for _, _, name in supported) or "no line"
    current_status = next((status for _, _, name, status in rows if name == current_line), None)
    ceiling = current
    ceiling_text = f"version {version}"
    if current_status is not None and current_status.startswith(MAINTENANCE_STATUS):
        if len(supported) == 1 and supported[0][:2] > current:
            ceiling = supported[0][:2]
            ceiling_text = f"the supported line {supported[0][2]}"
        else:
            problems.append(f"'{SUPPORTED_SECTION}' marks {current_line}, the line of version {version}, as "
                            f"'{MAINTENANCE_STATUS}', so exactly one newer line must be {SUPPORTED_STATUS}; "
                            f"it marks {supported_names} as {SUPPORTED_STATUS}")
    elif [name for _, _, name in supported] != [current_line]:
        problems.append(f"'{SUPPORTED_SECTION}' marks {supported_names} as {SUPPORTED_STATUS}; "
                        f"expected exactly {current_line}, the line of version {version}")
    for major, minor, name, _ in rows:
        if (major, minor) > ceiling:
            problems.append(f"'{SUPPORTED_SECTION}' names {name}, a line newer than {ceiling_text}")
    return problems


def main(argv):
    path = None
    version = None
    release_key = None
    sections = []
    args = list(argv)
    while args:
        arg = args.pop(0)
        if arg == "--version" and args:
            version = args.pop(0)
        elif arg == "--section" and args:
            sections.append(args.pop(0))
        elif arg == "--release-key" and args and release_key is None:
            given = args.pop(0)
            release_key = normalised_fingerprint(given)
            if release_key is None:
                print(f"--release-key {given!r} is not an OpenPGP fingerprint of 40 or 64 hex digits",
                      file=sys.stderr)
                return EXIT_USAGE
        elif path is None and not arg.startswith("--"):
            path = arg
        else:
            return usage()
    if path is None or (version is None and release_key is None):
        return usage()
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except OSError as error:
        print(f"{path}: {error}")
        return EXIT_USAGE
    problems = check(text, version, sections, release_key)
    for problem in problems:
        print(f"{path}: {problem}")
    if problems:
        return EXIT_FAIL
    passed = [f"{len(sections)} section(s) present"] if sections or release_key is None else []
    if release_key is not None:
        passed.append(f"names the release key {release_key}")
    if version is not None:
        line = ".".join(VERSION.match(version).group(1, 2))
        passed.append(f"'{SUPPORTED_SECTION}' passes for the line {line}.x")
    print(f"{path}: {', '.join(passed)}")
    return EXIT_PASS


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
