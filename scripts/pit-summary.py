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
Summarises the PIT mutation reports of a reactor and fails when PIT mutated
nothing of the project (security analysis 2026-11-10, SA44-F).

Up to 00.84.00 the PIT target was com.svenruppert.*, a package the sources had
left long before; every run reported success because it found no class to
mutate. A green mutation run proves nothing unless it mutated the project's own
classes, so this summary is the check behind the nightly run
(scripts/mutation.sh, .forgejo/workflows/mutation.yml).

Usage:
  pit-summary.py [--root <dir>] [--package <prefix>] [<module>...]

  --root <dir>        Reactor root (default: the parent of scripts/). Reads
                      <module>/target/pit-reports/mutations.xml and, for
                      timestamped reports, <module>/target/pit-reports/*/mutations.xml.
  --package <prefix>  Package prefix every mutated class must have
                      (default: eu.jsentinel.).
  <module>            Only these module directories (default: every directory
                      below --root that holds a report).

Prints one line per module (mutated classes, mutations, killed, survived, no
coverage, other, the share detected) and a total.

The pass or fail is decided on the total. A module whose PIT target is wrong
on its own (it mutates nothing while other modules do) cannot be told from a
module without anything to mutate by the report alone, so it does not fail the
run; it is reported as a WARN line when the module has test sources
(src/test/**/*.java) and PIT mutated no class under --package in it, or, for a
module named on the command line, wrote no report at all.

Exit codes:
  0  at least one class under --package was mutated, and none outside it
     (WARN lines do not change it)
  1  no class under --package was mutated, a class outside it was, or a report
     cannot be read
  2  no report found (PIT did not run)
  64 usage
Python 3 standard library only.
"""
import argparse
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

DEFAULT_PACKAGE = "eu.jsentinel."
DETECTED = {"KILLED", "TIMED_OUT", "MEMORY_ERROR", "RUN_ERROR"}


def reports(root, selected):
    found = []
    modules = [root / name for name in selected] if selected else sorted(root.iterdir())
    for module in (path for path in modules if path.is_dir()):
        base = module / "target" / "pit-reports"
        candidates = [base / "mutations.xml"] + sorted(base.glob("*/mutations.xml"))
        newest = [path for path in candidates if path.is_file()]
        if newest:
            # Timestamped runs leave one directory per run; the newest one counts.
            found.append((module.name, max(newest, key=lambda path: path.stat().st_mtime)))
    return found


def has_test_sources(module):
    tests = module / "src" / "test"
    return tests.is_dir() and any(path.is_file() for path in tests.rglob("*.java"))


def summarise(module, path, package, problems):
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError) as error:
        problems.append(f"{module}: {path} cannot be read ({error})")
        return None
    counts = {"mutations": 0, "KILLED": 0, "SURVIVED": 0, "NO_COVERAGE": 0, "other": 0, "detected": 0}
    classes = set()
    foreign = set()
    for mutation in root.iter("mutation"):
        mutated = (mutation.findtext("mutatedClass") or "").strip()
        status = mutation.get("status", "")
        counts["mutations"] += 1
        counts[status if status in ("KILLED", "SURVIVED", "NO_COVERAGE") else "other"] += 1
        if status in DETECTED:
            counts["detected"] += 1
        if mutated.startswith(package):
            classes.add(mutated)
        else:
            foreign.add(mutated)
    for mutated in sorted(foreign):
        problems.append(f"{module}: mutated class {mutated or '(none)'} is outside {package}")
    counts["classes"] = len(classes)
    return counts


def main(argv):
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--package", default=DEFAULT_PACKAGE)
    parser.add_argument("modules", nargs="*")
    try:
        options = parser.parse_args(argv)
    except SystemExit as error:
        return 0 if error.code == 0 else 64
    found = reports(Path(options.root), options.modules)
    if not found:
        print(f"pit summary: no PIT report below {options.root}/*/target/pit-reports")
        return 2
    problems = []
    total = {"classes": 0, "mutations": 0, "KILLED": 0, "SURVIVED": 0, "NO_COVERAGE": 0, "other": 0,
             "detected": 0}
    print(f"{'module':44} {'classes':>7} {'mutations':>9} {'killed':>7} {'survived':>8} "
          f"{'no cover':>8} {'other':>6} {'detected':>8}")
    warnings = []
    root = Path(options.root)
    for module, path in found:
        counts = summarise(module, path, options.package, problems)
        if counts is None:
            continue
        for key in total:
            total[key] += counts[key]
        print(line(module, counts))
        if counts["classes"] == 0 and has_test_sources(root / module):
            warnings.append(f"WARN {module}: has test sources, but PIT mutated no class under {options.package}")
    reported = {module for module, _ in found}
    for module in options.modules:
        if Path(module).name not in reported and has_test_sources(root / module):
            warnings.append(f"WARN {module}: has test sources, but PIT wrote no report")
    print(line("total", total))
    for warning in warnings:
        print(warning)
    for problem in problems:
        print(problem)
    if total["classes"] == 0:
        problems.append(f"no class under {options.package} was mutated")
    if problems:
        print(f"pit summary: FAIL, {len(problems)} problem(s); last: {problems[-1]}")
        return 1
    print(f"pit summary: {total['classes']} classes under {options.package} in {len(found)} module(s), "
          f"{total['mutations']} mutations, {share(total)} detected"
          + (f", {len(warnings)} warning(s)" if warnings else ""))
    return 0


def share(counts):
    return f"{100 * counts['detected'] // counts['mutations']} %" if counts["mutations"] else "-"


def line(module, counts):
    return (f"{module:44} {counts['classes']:7} {counts['mutations']:9} {counts['KILLED']:7} "
            f"{counts['SURVIVED']:8} {counts['NO_COVERAGE']:8} {counts['other']:6} {share(counts):>8}")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
