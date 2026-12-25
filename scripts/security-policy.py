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
2026-11-10, SA45).

Usage:
  security-policy.py <SECURITY.md> --version <version> [--section <title>]...

  --version <version>  The version of the reactor, for example 00.87.00 or
                       00.87.00-SNAPSHOT. Its minor line (00.87.x) is the one
                       the policy has to mark as supported, or as receiving
                       critical fixes (maintenance release, see below).
  --section <title>    A heading the policy must have (any level, exact text).
                       Repeatable.

Checks:
  * every --section heading is present;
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


def check(text, version, sections):
    problems = []
    match = VERSION.match(version)
    if not match:
        return [f"--version {version!r} is not a version of the form 00.87.00 or 00.87.00-SNAPSHOT"]
    current = (int(match.group(1)), int(match.group(2)))
    current_line = f"{match.group(1)}.{match.group(2)}.x"
    lines = unfenced(text.splitlines())
    present = {title for _, _, title in headings(lines)}
    for title in sections:
        if title not in present:
            problems.append(f"section '{title}' is missing")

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
    sections = []
    args = list(argv)
    while args:
        arg = args.pop(0)
        if arg == "--version" and args:
            version = args.pop(0)
        elif arg == "--section" and args:
            sections.append(args.pop(0))
        elif path is None and not arg.startswith("--"):
            path = arg
        else:
            return usage()
    if path is None or version is None:
        return usage()
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except OSError as error:
        print(f"{path}: {error}")
        return EXIT_USAGE
    problems = check(text, version, sections)
    for problem in problems:
        print(f"{path}: {problem}")
    if problems:
        return EXIT_FAIL
    line = ".".join(VERSION.match(version).group(1, 2))
    print(f"{path}: {len(sections)} section(s) present, '{SUPPORTED_SECTION}' passes for the line {line}.x")
    return EXIT_PASS


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
