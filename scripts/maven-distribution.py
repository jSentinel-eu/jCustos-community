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
Checks the Maven distribution that ./mvnw runs (security analysis 2026-12-22,
SC167).

Usage:
  maven-distribution.py check    [--root <directory>] [--umbrella <directory>]
  maven-distribution.py home     [--root <directory>]
  maven-distribution.py manifest [--root <directory>] --archive <distribution zip>

mvnw checks distributionSha256Sum only when it downloads the distribution. It
derives the installation directory from distributionUrl alone
(<MAVEN_USER_HOME>/wrapper/dists/<name>/<hash of the URL>) and runs a directory
that already exists without any check. Every wrapper on the machine with the
same URL - the umbrella's, or any other project's without the checksum -
shares that directory, and whichever runs first decides whether the
distribution was ever checked.

  check     computes the directory exactly as mvnw does (MAVEN_USER_HOME,
            default $HOME/.m2; MVNW_REPOURL applied as mvnw applies it) and
            compares every file in it with .mvn/wrapper/maven-distribution.sha256:
            same content and the same set of files - a changed, missing or
            additional file (a jar below lib/ext/, say) fails. mvnw.url, which
            the wrapper writes itself, is left out. The manifest names the
            distributionUrl and distributionSha256Sum it was made for; a
            manifest for another URL or checksum fails as well. Nothing is
            downloaded: a missing directory fails with the hint to install the
            distribution through ./mvnw --version first. With --umbrella, the
            wrapper of the umbrella directory, when there is one, has to be
            wrapper 3.3.4 or later with the same distributionUrl and
            distributionSha256Sum as this repository (wrapper 3.3.2 rejects
            every archive on macOS, see .mvn/wrapper/maven-wrapper.properties).
  home      prints the directory mvnw runs Maven from.
  manifest  prints the manifest for a distribution archive, after checking the
            archive against distributionSha256Sum. Run it when distributionUrl
            changes, on an archive downloaded afresh, and commit its output as
            .mvn/wrapper/maven-distribution.sha256 together with the new URL
            and checksum.

Exit codes: 0 as expected, 1 a finding, 64 usage.
"""
import hashlib
import io
import os
import re
import sys
import zipfile

PROPERTIES = os.path.join(".mvn", "wrapper", "maven-wrapper.properties")
MANIFEST = os.path.join(".mvn", "wrapper", "maven-distribution.sha256")
WRAPPER_URL_FILE = "mvnw.url"
MINIMUM_WRAPPER = (3, 3, 4)
UMBRELLA_ARTIFACT = "jCustos-project-aggregator"
LINE = re.compile(r"^([0-9a-f]{64})  (\S.*)$")


def read_properties(path):
    values = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = "".join(value.split())
    return values


def hash_string(text):
    """The hash_string of mvnw: Java's String.hashCode as an unsigned 32-bit value, in hex."""
    value = 0
    for byte in text.encode("utf-8"):
        value = (value * 31 + byte) % 4294967296
    return format(value, "x")


def wrapper_home(properties, environment):
    """The MAVEN_HOME that mvnw computes for distributionUrl, MVNW_REPOURL and MAVEN_USER_HOME."""
    url = properties.get("distributionUrl", "")
    if not url:
        raise ValueError(f"{PROPERTIES} names no distributionUrl")
    name = url.rsplit("/", 1)[-1]
    if name.startswith("maven-mvnd-"):
        raise ValueError("mvnd distributions are not supported")
    pattern = "/org/apache/maven/"
    repository = environment.get("MVNW_REPOURL", "")
    if repository:
        url = repository + pattern + (url.split(pattern, 1)[1] if pattern in url else url)
        name = url.rsplit("/", 1)[-1]
    main = name.rsplit(".", 1)[0]
    if main.endswith("-bin"):
        main = main[:-4]
    user_home = environment.get("MAVEN_USER_HOME") or os.path.join(environment.get("HOME", ""), ".m2")
    return os.path.join(user_home, "wrapper", "dists", main, hash_string(url))


def tree_digests(home):
    """{relative path: sha256} of every file below home except mvnw.url; links are reported as such."""
    digests = {}
    links = []
    for directory, subdirectories, files in os.walk(home):
        for name in sorted(subdirectories):
            if os.path.islink(os.path.join(directory, name)):
                links.append(os.path.relpath(os.path.join(directory, name), home))
        for name in files:
            path = os.path.join(directory, name)
            relative = os.path.relpath(path, home).replace(os.sep, "/")
            if relative == WRAPPER_URL_FILE:
                continue
            if os.path.islink(path):
                links.append(relative)
                continue
            with open(path, "rb") as handle:
                digests[relative] = hashlib.sha256(handle.read()).hexdigest()
    return digests, sorted(links)


def read_manifest(path):
    """(header {key: value}, {relative path: sha256}, [problems])."""
    header = {}
    entries = {}
    problems = []
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            line = line.rstrip("\n")
            if line.startswith("# ") and "=" in line:
                key, value = line[2:].split("=", 1)
                header[key.strip()] = value.strip()
                continue
            if not line or line.startswith("#"):
                continue
            match = LINE.match(line)
            if not match:
                problems.append(f"{MANIFEST}:{number}: not a line '<sha256>  <path>'")
                continue
            entries[match.group(2)] = match.group(1)
    return header, entries, problems


def manifest_text(properties, digests):
    lines = ["# The files of the Maven distribution that mvnw unpacks, with their SHA-256",
             "# (security analysis 2026-12-22, SC167). scripts/maven-distribution.py check",
             "# compares the installed distribution with it before a build of the gate;",
             "# change it only together with distributionUrl and distributionSha256Sum,",
             "# with the output of: scripts/maven-distribution.py manifest --archive <zip>",
             f"# distributionUrl={properties.get('distributionUrl', '')}",
             f"# distributionSha256Sum={properties.get('distributionSha256Sum', '')}"]
    lines += [f"{digest}  {path}" for path, digest in sorted(digests.items())]
    return "\n".join(lines) + "\n"


def archive_digests(archive, properties):
    """{relative path: sha256} of the files in the distribution zip, after checking its checksum."""
    with open(archive, "rb") as handle:
        content = handle.read()
    expected = properties.get("distributionSha256Sum", "")
    actual = hashlib.sha256(content).hexdigest()
    if not expected or actual != expected:
        raise ValueError(f"{archive} has sha256 {actual}, distributionSha256Sum is {expected or 'not set'}")
    digests = {}
    with zipfile.ZipFile(io.BytesIO(content)) as distribution:
        for entry in distribution.infolist():
            if entry.is_dir():
                continue
            parts = entry.filename.split("/", 1)
            if len(parts) != 2 or not parts[1]:
                continue
            digests[parts[1]] = hashlib.sha256(distribution.read(entry)).hexdigest()
    return digests


def wrapper_version(properties):
    try:
        return tuple(int(part) for part in properties.get("wrapperVersion", "").split("."))
    except ValueError:
        return ()


def check_umbrella(umbrella, properties):
    """Findings for the wrapper of the umbrella directory; none when there is no umbrella or no wrapper."""
    pom = os.path.join(umbrella, "pom.xml")
    try:
        with open(pom, encoding="utf-8") as handle:
            if f"<artifactId>{UMBRELLA_ARTIFACT}</artifactId>" not in handle.read():
                return [], "no umbrella"
    except OSError:
        return [], "no umbrella"
    path = os.path.join(umbrella, PROPERTIES)
    if not os.path.isfile(path):
        if os.path.exists(os.path.join(umbrella, "mvnw")):
            return [f"{umbrella}/mvnw exists without {PROPERTIES}"], ""
        return [], "the umbrella has no wrapper"
    umbrella_properties = read_properties(path)
    findings = []
    if wrapper_version(umbrella_properties) < MINIMUM_WRAPPER:
        findings.append(f"{path}: wrapperVersion {umbrella_properties.get('wrapperVersion', 'not set')}, "
                        f"expected {'.'.join(map(str, MINIMUM_WRAPPER))} or later (SA43, SC167)")
    for key in ("distributionUrl", "distributionSha256Sum"):
        if umbrella_properties.get(key) != properties.get(key):
            findings.append(f"{path}: {key} is {umbrella_properties.get(key) or 'not set'}, "
                            f"expected {properties.get(key)} as in this repository (SA43, SC167)")
    return findings, "the umbrella wrapper pins the same distribution"


def check(root, environment, umbrella):
    findings = []
    properties = read_properties(os.path.join(root, PROPERTIES))
    if not re.fullmatch(r"[0-9a-f]{64}", properties.get("distributionSha256Sum", "")):
        findings.append(f"{PROPERTIES}: distributionSha256Sum is missing or malformed")
    home = wrapper_home(properties, environment)
    manifest = os.path.join(root, MANIFEST)
    umbrella_note = ""
    if umbrella:
        umbrella_findings, umbrella_note = check_umbrella(umbrella, properties)
        findings += umbrella_findings
    if not os.path.isfile(manifest):
        findings.append(f"{MANIFEST} is missing")
        return findings, home, 0
    header, expected, problems = read_manifest(manifest)
    findings += problems
    for key in ("distributionUrl", "distributionSha256Sum"):
        if header.get(key) != properties.get(key):
            findings.append(f"{MANIFEST} was made for {key}={header.get(key) or '(none)'}, {PROPERTIES} names "
                            f"{properties.get(key) or '(none)'}; regenerate it with the manifest command")
    if not expected:
        findings.append(f"{MANIFEST} lists no file")
    if not os.path.isdir(home):
        findings.append(f"{home} does not exist: install the distribution with ./mvnw --version (the wrapper "
                        "checks distributionSha256Sum when it downloads), then run the check again; "
                        "nothing is downloaded here")
        return findings, home, len(expected)
    actual, links = tree_digests(home)
    for link in links:
        findings.append(f"{home}/{link}: is a symbolic link, the distribution has none")
    for path in sorted(set(expected) | set(actual)):
        if path not in actual:
            findings.append(f"{home}/{path}: missing")
        elif path not in expected:
            findings.append(f"{home}/{path}: not part of the distribution")
        elif actual[path] != expected[path]:
            findings.append(f"{home}/{path}: different content (sha256 {actual[path]}, expected {expected[path]})")
    if any(finding.startswith(home) for finding in findings):
        print(f"remove {home} and run ./mvnw --version to install the checked distribution afresh")
    return findings, home + (f"; {umbrella_note}" if umbrella_note else ""), len(expected)


def main(argv):
    if not argv or argv[0] not in ("check", "home", "manifest"):
        print(__doc__.split("mvnw checks")[0].strip(), file=sys.stderr)
        return 64
    command, arguments = argv[0], argv[1:]
    options = {"--root": ".", "--umbrella": None, "--archive": None}
    while arguments:
        option = arguments.pop(0)
        if option in options and arguments:
            options[option] = arguments.pop(0)
        else:
            print(f"unknown argument: {option}", file=sys.stderr)
            return 64
    root = options["--root"]
    try:
        properties = read_properties(os.path.join(root, PROPERTIES))
        if command == "home":
            print(wrapper_home(properties, os.environ))
            return 0
        if command == "manifest":
            if not options["--archive"]:
                print("manifest needs --archive <distribution zip>", file=sys.stderr)
                return 64
            sys.stdout.write(manifest_text(properties, archive_digests(options["--archive"], properties)))
            return 0
        findings, home, count = check(root, os.environ, options["--umbrella"])
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        print(f"cannot check the Maven distribution: {error}")
        return 1
    for finding in findings:
        print(finding)
    if findings:
        print(f"{len(findings)} finding(s): the Maven distribution that ./mvnw runs is not the checked one")
        return 1
    print(f"the Maven distribution that ./mvnw runs matches {MANIFEST} ({count} files): {home}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
