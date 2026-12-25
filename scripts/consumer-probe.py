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
Builds a throw-away consumer of the freshly installed artefacts and checks what
a project that uses jCustos actually receives (security analysis 2026-11-10,
SA44 remediation point 6). The reactor's own build cannot see this: it resolves
its modules from the reactor, with the parent's dependencyManagement in force,
whereas a consumer sees only the published POMs.

Usage:
  consumer-probe.py --version <v> --repo <dir> [--tail <dir>] [--root-pom <file>]
                    --work <dir> [--offline] --maven <command> [--maven <command> ...]

  --version <v>     The reactor version the probe asks for.
  --repo <dir>      Local repository into which the gate installed jCustos-bom,
                    the community parent and jCustos-core (and what they need
                    from the reactor). The probe resolves with it as the head.
  --tail <dir>      Read-only local repository behind it (maven.repo.local.tail),
                    for third-party artefacts, so the probe needs no network
                    when they are present there.
  --root-pom <file> The community root POM; the Jackson floors are read from
                    its enforcer execution ban-vulnerable-jackson, so the probe
                    and the build apply the same versions (default: pom.xml
                    next to scripts/).
  --work <dir>      Directory for the consumer POM and the outputs.
  --offline         Passes -o to Maven.
  --maven <command> A Maven command to run the consumer with, for example
                    ./mvnw or /opt/maven-3.9/bin/mvn; may be repeated. Each one
                    resolves the consumer on its own.

What is checked:
  bom           the installed jCustos-bom manages eu.jsentinel artefacts only,
                imports nothing and has no parent: a consumer that imports it
                must not have its own third-party versions overridden
  repositories  the installed community parent, which every published module
                inherits, names no repository other than Maven Central and
                repo.jsentinel.eu (decision 5b74b40e: the project's own
                registry first) and enables snapshots in none of them
  resolution    every Maven command resolves the consumer (jCustos-core
                without a version, managed by the imported BOM)
  jackson       no resolved artefact falls into a range that the build's
                ban-vulnerable-jackson rule bans

Reported as warnings, without failing:
  pre-release   a third-party artefact the consumer receives in an alpha, beta,
                milestone, release-candidate or SNAPSHOT version
  divergence    two Maven commands resolve different versions of the same
                artefact (Maven 3.9 and 4 mediate managed versions of
                transitive dependencies differently)

Exit codes: 0 every check passed, 3 every check passed with warnings, 1 a check
failed, 2 the probe could not run (no Maven command, an installed POM is
missing), 64 usage.
"""
import argparse
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

POM_NS = "{http://maven.apache.org/POM/4.0.0}"
OWN_GROUP = "eu.jsentinel"
BOM_ARTIFACT = "jCustos-bom"
PARENT_ARTIFACT = "jCustos-community-parent"
PROBED_ARTIFACT = "jCustos-core"
ALLOWED_REPOSITORY_PREFIXES = (
    "https://repo.maven.apache.org/maven2",
    "https://repo.jsentinel.eu/",
)
DEPENDENCY_PLUGIN = "org.apache.maven.plugins:maven-dependency-plugin:3.11.0"
JACKSON_RULE_EXECUTION = "ban-vulnerable-jackson"


def strip(tag):
    return tag[len(POM_NS):] if tag.startswith(POM_NS) else tag


def child(element, name):
    for candidate in element:
        if strip(candidate.tag) == name:
            return candidate
    return None


def children(element, name):
    return [candidate for candidate in element if strip(candidate.tag) == name]


def text(element, name):
    found = child(element, name) if element is not None else None
    return (found.text or "").strip() if found is not None else ""


def installed_pom(repository, artifact, version):
    return os.path.join(repository, *OWN_GROUP.split("."), artifact, version,
                        f"{artifact}-{version}.pom")


def check_bom(path):
    """Problems of the published BOM: foreign managed entries, imports, a parent."""
    root = ET.parse(path).getroot()
    problems = []
    if child(root, "parent") is not None:
        problems.append(f"{path}: has a <parent>, whose dependencyManagement a consumer would import")
    management = child(root, "dependencyManagement")
    dependencies = child(management, "dependencies") if management is not None else None
    entries = children(dependencies, "dependency") if dependencies is not None else []
    if not entries:
        problems.append(f"{path}: manages nothing")
    for entry in entries:
        group, artifact = text(entry, "groupId"), text(entry, "artifactId")
        if group != OWN_GROUP:
            problems.append(f"{path}: manages {group}:{artifact}, which is not a jCustos artefact")
        if text(entry, "scope") == "import":
            problems.append(f"{path}: imports {group}:{artifact}")
    return problems, len(entries)


def check_repositories(path):
    """Problems of the repositories a published module inherits from the parent."""
    root = ET.parse(path).getroot()
    problems = []
    count = 0
    for section, item in (("repositories", "repository"), ("pluginRepositories", "pluginRepository")):
        container = child(root, section)
        for repository in children(container, item) if container is not None else []:
            count += 1
            url = text(repository, "url")
            if not url.startswith(ALLOWED_REPOSITORY_PREFIXES):
                problems.append(f"{path}: {item} {text(repository, 'id')} points to {url}")
            if text(child(repository, "snapshots"), "enabled") == "true":
                problems.append(f"{path}: {item} {text(repository, 'id')} enables snapshots")
    return problems, count


def version_key(version):
    """Orders the numeric parts of a Jackson version; a qualifier sorts below the release."""
    numbers = [int(part) for part in re.findall(r"\d+", version.split("-")[0])]
    return numbers + [0] * (4 - len(numbers)), "-" not in version


def banned_ranges(root_pom):
    """(group, artifact pattern, upper bound) of each exclude of ban-vulnerable-jackson."""
    root = ET.parse(root_pom).getroot()
    ranges = []
    for execution in root.iter(f"{POM_NS}execution"):
        if text(execution, "id") != JACKSON_RULE_EXECUTION:
            continue
        for exclude in execution.iter(f"{POM_NS}exclude"):
            match = re.fullmatch(r"([^:]+):([^:]+):\(,([^)]+)\)", (exclude.text or "").strip())
            if match:
                ranges.append(match.groups())
    return ranges


def check_jackson(resolved, ranges):
    """Problems: a resolved group:artifact:version inside a banned range."""
    problems = []
    for group, artifact, version in resolved:
        for banned_group, banned_artifact, bound in ranges:
            if group == banned_group and banned_artifact in ("*", artifact) \
                    and version_key(version) < version_key(bound):
                problems.append(f"the consumer resolves {group}:{artifact}:{version}, below {bound}")
    return problems


PRE_RELEASE = re.compile(r"(?i)[-.](alpha|beta|m|rc|cr)[-.]?\d*([-.].*)?$|-SNAPSHOT$")


def pre_releases(resolved):
    """Warnings: third-party artefacts resolved in a pre-release version."""
    return [f"the consumer receives {group}:{artifact}:{version}, a pre-release"
            for group, artifact, version in resolved
            if group != OWN_GROUP and PRE_RELEASE.search(version)]


def divergences(runs):
    """Warnings: artefacts that two Maven commands resolve in different versions."""
    warnings = []
    versions = {}
    for maven, resolved in runs:
        for group, artifact, version in resolved:
            versions.setdefault((group, artifact), {})[maven] = version
    for (group, artifact), by_maven in sorted(versions.items()):
        if len(set(by_maven.values())) > 1:
            warnings.append(f"{group}:{artifact} resolves differently: "
                            + ", ".join(f"{version} with {maven}" for maven, version in by_maven.items()))
    return warnings


def parse_dependency_list(path):
    """group, artifact, version of each line 'group:artifact:type[:classifier]:version:scope'."""
    resolved = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            parts = line.strip().split(" ")[0].split(":")
            if len(parts) >= 5 and "." in parts[0]:
                resolved.append((parts[0], parts[1], parts[-2]))
    return resolved


def consumer_pom(version):
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>probe.consumer</groupId>
  <artifactId>jcustos-consumer-probe</artifactId>
  <version>1</version>
  <packaging>jar</packaging>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>{OWN_GROUP}</groupId>
        <artifactId>{BOM_ARTIFACT}</artifactId>
        <version>{version}</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>{OWN_GROUP}</groupId>
      <artifactId>{PROBED_ARTIFACT}</artifactId>
    </dependency>
  </dependencies>
</project>
"""


def resolve(maven, work, repository, tail, offline, label):
    """Runs dependency:list with one Maven command; returns (resolved, problem or None)."""
    output = os.path.join(work, f"dependencies-{label}.txt")
    log = os.path.join(work, f"maven-{label}.log")
    command = maven.split() + ["-B", "-q", "-f", os.path.join(work, "pom.xml"),
                               f"-Dmaven.repo.local={repository}",
                               f"{DEPENDENCY_PLUGIN}:list", "-DincludeScope=runtime",
                               f"-DoutputFile={output}", "-DappendOutput=false"]
    if tail:
        command.append(f"-Dmaven.repo.local.tail={tail}")
    if offline:
        command.append("-o")
    with open(log, "w", encoding="utf-8") as handle:
        status = subprocess.run(command, stdout=handle, stderr=subprocess.STDOUT, cwd=work).returncode
    if status != 0 or not os.path.exists(output):
        return [], f"{maven}: the consumer does not resolve (exit {status}, see {log})"
    resolved = parse_dependency_list(output)
    if not any(group == OWN_GROUP and artifact == PROBED_ARTIFACT for group, artifact, _ in resolved):
        return resolved, f"{maven}: {PROBED_ARTIFACT} is not among the resolved artefacts ({output})"
    return resolved, None


def main(argv):
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--tail")
    parser.add_argument("--root-pom",
                        default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "pom.xml"))
    parser.add_argument("--work", required=True)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--maven", action="append", default=[])
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 64
    if not args.maven:
        print("consumer probe NOT RUN: no Maven command given")
        return 2
    bom = installed_pom(args.repo, BOM_ARTIFACT, args.version)
    parent = installed_pom(args.repo, PARENT_ARTIFACT, args.version)
    for path in (bom, parent):
        if not os.path.isfile(path):
            print(f"consumer probe NOT RUN: {path} is not installed")
            return 2
    ranges = banned_ranges(args.root_pom)
    if not ranges:
        print(f"consumer probe NOT RUN: no {JACKSON_RULE_EXECUTION} rule found in {args.root_pom}")
        return 2

    os.makedirs(args.work, exist_ok=True)
    with open(os.path.join(args.work, "pom.xml"), "w", encoding="utf-8") as handle:
        handle.write(consumer_pom(args.version))

    problems, managed = check_bom(bom)
    repository_problems, repositories = check_repositories(parent)
    problems += repository_problems
    runs = []
    warnings = []
    for index, maven in enumerate(args.maven):
        resolved, problem = resolve(maven, args.work, args.repo, args.tail, args.offline, str(index))
        if problem:
            problems.append(problem)
        problems += check_jackson(resolved, ranges)
        warnings += [f"{warning} ({maven})" for warning in pre_releases(resolved)]
        runs.append((maven, resolved))
    warnings += divergences(runs)
    for problem in problems:
        print(problem)
    for warning in warnings:
        print(f"WARNING: {warning}")
    summary = (f"BOM manages {managed} jCustos artefacts only; the parent names {repositories} allowed "
               f"repositories without snapshots; {PROBED_ARTIFACT} {args.version} resolved with "
               + ", ".join(f"{maven} ({len(resolved)} artefacts)" for maven, resolved in runs)
               + f"; no Jackson below the {len(ranges)} enforcer floors")
    if problems:
        print(f"consumer probe FAILED: {len(problems)} problem(s)")
        return 1
    if warnings:
        print(f"{summary}; {len(warnings)} warning(s)")
        return 3
    print(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
