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
Checks that the operator documents name modules, classes, tests, pages and
the release key that exist (SC174, CWE-1059).

Usage:
  docs-references.py [--root <directory>] [--enterprise <directory>]

The pages under docs/security/ are written as working instructions: the FIPS
checklist, the incident playbooks, the traceability matrix from requirement to
code and test, the verification recipe of the serialisation policy. After the
rename from jSentinel to jCustos (00.81.10) they kept pointing to modules,
packages and tests that no longer exist; a checklist that searches for an
artefact nobody publishes any more is ticked off although the module is on the
classpath. Searched are docs/security/**/*.md (without the dated audit reports
docs/security/audit/security-audit-*.md, which are historical), SECURITY.md
and FEATURES.md. The checks:

  legacy name      jSentinel-<module>, a JSentinel* type or the package
                   com.svenruppert.jsentinel. Allowed are the GitHub
                   organisation jSentinel-eu, the Maven coordinates of the
                   releases before 00.81.10 written with their group
                   (com.svenruppert.jsentinel:jSentinel-<module>, which a
                   relocation POM can still bring in), and every line below a
                   heading that names a migration or the history
  test name        a name in backticks that ends in Test, or the file name
                   <name>.java of a test path, exists as
                   <name>.java below */src/test/java of the community edition,
                   or of the enterprise edition given with --enterprise. A name
                   that the line attributes to the enterprise edition (the word
                   enterprise before it) is checked only with --enterprise;
                   test base classes of libraries (Vaadin's BrowserlessTest)
                   are not jCustos tests
  class name       a fully qualified name eu.jsentinel.jcustos.<...> in
                   backticks resolves to a source file below */src/main/java,
                   or a member or nested type of one, or a package directory
                   (a trailing .. as in ArchUnit names a package)
  relative link    the target of every relative Markdown link outside a code
                   block exists, relative to the page; so does a page path in
                   backticks that starts with ./ or ../ and ends in .md (SC180:
                   the provider-compromise playbook sent the reader to
                   `../../playbooks/reset-abuse.md`, a directory that does
                   not exist)
  release key      every OpenPGP fingerprint of 40 hex digits (contiguous or in
                   groups of four) equals JC_DEFAULT_RELEASE_KEY_FINGERPRINT of
                   scripts/lib/release-common.sh, and no page says that the key
                   is "not decided yet"

Result:
  0  every reference resolves
  1  a reference does not resolve
  64 usage

Python 3 standard library only.
"""
import pathlib
import re
import sys

EXIT_PASS, EXIT_FAIL, EXIT_USAGE = 0, 1, 64

DOC_GLOBS = ("docs/security/**/*.md", "SECURITY.md", "FEATURES.md")
HISTORICAL = re.compile(r"^docs/security/audit/security-audit-[^/]*\.md$")
RELEASE_COMMON = "scripts/lib/release-common.sh"
FENCES = ("```", "~~~")

LEGACY = re.compile(r"jSentinel-(?!eu\b)[\w*-]+|\w*JSentinel\w*|com\.svenruppert\.jsentinel[\w.]*")
# The coordinates of a release before 00.81.10, group and artifact: what a dependency tree or an
# SBOM shows for a relocated dependency. Removed before the legacy search.
LEGACY_COORDINATES = re.compile(r"com\.svenruppert\.jsentinel:jSentinel-[\w*-]+")
HISTORY_HEADING = re.compile(r"migrat|histor", re.IGNORECASE)
HEADING = re.compile(r"^(#+)\s+(.*?)\s*$")
# `FooTest`, and the file name of a test path such as `.../standards/FooTest.java`.
TEST_NAME = re.compile(r"`([A-Z][A-Za-z0-9_]*Test)`|[/`]([A-Z][A-Za-z0-9_]*Test)\.java\b")
QUALIFIED = re.compile(r"`(eu\.jsentinel\.jcustos(?:\.[A-Za-z_$][\w$]*)*(?:\.\.)?)")
LINK = re.compile(r"\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
# A page path written in backticks instead of as a link, such as `../standards/fips-profile.md`.
BACKTICK_PAGE = re.compile(r"`(\.{1,2}/[^`\s]*?\.md)(?:#[^`\s]*)?`")
FINGERPRINT_RUN = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{4}(?: {0,2}[0-9A-Fa-f]{4}){9}(?![0-9A-Fa-f])"
                             r"|(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])")
PINNED = re.compile(r'^JC_DEFAULT_RELEASE_KEY_FINGERPRINT="([0-9A-Fa-f]{40})"', re.MULTILINE)
NOT_DECIDED = re.compile(r"not\s+decided\s+yet", re.IGNORECASE)
# Test base classes of the libraries the documents describe, not tests of jCustos.
LIBRARY_TEST_TYPES = frozenset({"BrowserlessTest"})


def usage():
    print(__doc__.split("Usage:")[1].split("\n\n")[0], file=sys.stderr)
    return EXIT_USAGE


def lines_with_context(text):
    """(line number, line, inside a code block, below a migration or history heading) per line."""
    result = []
    fence = None
    history_level = None
    for number, line in enumerate(text.splitlines(), start=1):
        marker = next((candidate for candidate in FENCES if line.lstrip().startswith(candidate)), None)
        if fence is None and marker is not None:
            fence = marker
            result.append((number, line, True, history_level is not None))
            continue
        if fence is not None:
            if marker == fence:
                fence = None
            result.append((number, line, True, history_level is not None))
            continue
        heading = HEADING.match(line)
        if heading:
            level = len(heading.group(1))
            if history_level is not None and level <= history_level:
                history_level = None
            if history_level is None and HISTORY_HEADING.search(heading.group(2)):
                history_level = level
        result.append((number, line, False, history_level is not None))
    return result


def index_files(roots, part, suffix=".java"):
    """The file names (without suffix) and the package directories below */<part> of every root."""
    names, files, packages = set(), set(), set()
    for root in roots:
        for source_root in root.glob("*/" + part):
            for path in source_root.rglob("*" + suffix):
                if "target" in path.relative_to(root).parts:
                    continue
                relative = path.relative_to(source_root).with_suffix("")
                names.add(path.stem)
                files.add(".".join(relative.parts))
                packages.update(".".join(relative.parts[:end]) for end in range(1, len(relative.parts)))
    return names, files, packages


def resolves(qualified, files, packages):
    """True when `qualified` is a package, a source file, or a member or nested type of one."""
    name = qualified[:-2] if qualified.endswith("..") else qualified.rstrip(".")
    if name in packages or name in files:
        return True
    parts = name.split(".")
    return any(".".join(parts[:end]) in files for end in range(len(parts) - 1, 3, -1))


def check_page(relative, path, text, test_names, files, packages, fingerprint, with_enterprise):
    problems = []
    for number, line, in_code, historical in lines_with_context(text):
        where = f"{relative}:{number}"
        if not historical:
            remainder = LEGACY_COORDINATES.sub("", line)
            match = LEGACY.search(remainder)
            if match:
                problems.append(f"{where}: legacy name {match.group(0)!r} - name the jCustos module, "
                                "package or type (coordinates before 00.81.10 are written "
                                "com.svenruppert.jsentinel:jSentinel-<module>)")
        for match in TEST_NAME.finditer(line):
            name = match.group(1) or match.group(2)
            if name in test_names or name in LIBRARY_TEST_TYPES:
                continue
            if not with_enterprise and "enterprise" in line[:match.start()].lower():
                continue
            problems.append(f"{where}: test {name} does not exist below */src/test/java")
        for qualified in QUALIFIED.findall(line):
            if not resolves(qualified, files, packages):
                problems.append(f"{where}: {qualified} does not resolve below */src/main/java")
        if not in_code:
            for target in LINK.findall(line):
                if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.IGNORECASE) or target.startswith("#"):
                    continue
                file_part = target.split("#", 1)[0]
                if file_part and not (path.parent / file_part).exists():
                    problems.append(f"{where}: link target {file_part} does not exist")
            for target in BACKTICK_PAGE.findall(line):
                if not (path.parent / target).exists():
                    problems.append(f"{where}: page {target} does not exist")
        for run in FINGERPRINT_RUN.finditer(line):
            if "".join(run.group(0).split()).upper() != fingerprint:
                problems.append(f"{where}: fingerprint {run.group(0)!r} is not the pinned release key "
                                f"{fingerprint} ({RELEASE_COMMON})")
    flat = " ".join(text.split())
    for match in NOT_DECIDED.finditer(flat):
        context = flat[max(0, match.start() - 200):match.end()].lower()
        if "key" in context or "fingerprint" in context:
            problems.append(f"{relative}: says the release key is 'not decided yet'; it is pinned in "
                            f"{RELEASE_COMMON} and published in SECURITY.md")
    return problems


def main(argv):
    root = pathlib.Path(".")
    enterprise = None
    args = list(argv)
    while args:
        arg = args.pop(0)
        if arg == "--root" and args:
            root = pathlib.Path(args.pop(0))
        elif arg == "--enterprise" and args:
            enterprise = pathlib.Path(args.pop(0))
        else:
            return usage()
    release_common = root / RELEASE_COMMON
    pinned = PINNED.search(release_common.read_text(encoding="utf-8")) if release_common.is_file() else None
    if not pinned:
        print(f"{RELEASE_COMMON}: JC_DEFAULT_RELEASE_KEY_FINGERPRINT is missing", file=sys.stderr)
        return EXIT_FAIL
    fingerprint = pinned.group(1).upper()
    roots = [root] + ([enterprise] if enterprise is not None else [])
    test_names, _, _ = index_files(roots, "src/test/java")
    _, files, packages = index_files(roots, "src/main/java")

    pages = sorted({path for glob in DOC_GLOBS for path in root.glob(glob) if path.is_file()})
    problems = []
    checked = 0
    for path in pages:
        relative = path.relative_to(root).as_posix()
        if HISTORICAL.match(relative):
            continue
        checked += 1
        problems += check_page(relative, path, path.read_text(encoding="utf-8"),
                               test_names, files, packages, fingerprint, enterprise is not None)
    for problem in problems:
        print(problem)
    print(f"{checked} document(s) checked, {len(problems)} problem(s)")
    return EXIT_FAIL if problems else EXIT_PASS


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
