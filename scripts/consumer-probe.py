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
                    [--group <id>] [--parent <id>] [--bom <id> | --no-bom]
                    [--artifact <id> ...] [--log4j-version <v>] [--no-runtime]
                    --work <dir> [--offline]
                    --maven <command> [--maven <command> ...]

  --version <v>     The reactor version the probe asks for.
  --repo <dir>      Local repository into which the gate installed jCustos-bom,
                    the community parent and the probed modules (and what they
                    need from the reactor). The probe resolves with it as the
                    head.
  --tail <dir>      Read-only local repository behind it (maven.repo.local.tail),
                    for third-party artefacts, so the probe needs no network
                    when they are present there.
  --root-pom <file> The root POM of the reactor under test; the Jackson floors
                    are read from its enforcer execution ban-vulnerable-jackson,
                    the Log4j version of the runtime check from its property
                    log4j.version, so the probe and the build apply the same
                    versions; the managed exclusions are checked in it (default:
                    pom.xml next to scripts/).
  --group <id>      groupId of the probed modules and of their parent
                    (default: eu.jsentinel; the enterprise gate passes
                    eu.jsentinel.jcustos.enterprise).
  --parent <id>     artifactId of the installed parent whose repositories are
                    checked (default: jCustos-community-parent).
  --bom <id>        artifactId of the BOM, in --group, that the consumer
                    imports and the probe checks (default: jCustos-bom).
  --no-bom          The reactor publishes no BOM: the consumer declares the
                    probed modules with --version, the bom check is not run.
  --artifact <id>   A module of --group the consumer depends on; may be
                    repeated. Default: jCustos-core.
  --log4j-version <v>
                    Log4j 2 version of the runtime check (default: the
                    property log4j.version of --root-pom).
  --no-runtime      Leaves out the runtime check (for a quick look at the
                    dependency list only; the gates never pass it).
  --work <dir>      Directory for the consumer POM and the outputs.
  --offline         Passes -o to Maven.
  --maven <command> A Maven command to run the consumer with, for example
                    ./mvnw or /opt/maven-3.9/bin/mvn; may be repeated. Each one
                    resolves the consumer on its own.

What is checked:
  exclusions    the root POM manages com.svenruppert:core and
                functional-reactive with exclusions for slf4j-simple,
                slf4j-api, spotbugs-annotations and jsr305 (SC032), so a
                module that declares them directly does not export what
                com.svenruppert:dependencies declares for its children
  bom           the installed jCustos-bom manages jCustos artefacts only,
                imports nothing and has no parent: a consumer that imports it
                must not have its own third-party versions overridden
  repositories  the installed parent, which every published module
                inherits, names no repository other than Maven Central and
                repo.jsentinel.eu (decision 5b74b40e: the project's own
                registry first) and enables snapshots in none of them
  resolution    every Maven command resolves the consumer (the probed modules
                without a version, managed by the imported BOM)
  jackson       no resolved artefact falls into a range that the build's
                ban-vulnerable-jackson rule bans
  leaks         no SLF4J provider (slf4j-simple and the other bindings) and
                neither spotbugs-annotations nor jsr305 arrives at compile or
                runtime scope (SC032): a library must leave the logging
                backend to the application, or the audit logger
                eu.jsentinel.jcustos.audit can end up in a provider the
                operator never configured
  pre-release   no third-party artefact arrives in an alpha, beta, milestone,
                release-candidate or SNAPSHOT version (SC032; a warning until
                00.87.00)
  runtime       a second consumer declares the probed modules and, after
                them, Log4j 2 (log4j-slf4j2-impl, log4j-core) as its logging
                backend, as the getting-started guides do. Each Maven command
                builds its runtime class path in its own order (Maven 3
                depth-first, Maven 4 level by level); with that class path a
                small main class writes one audit line through
                LoggingAuditSink under a real Log4j 2 configuration that sends
                eu.jsentinel.jcustos.audit to a file. Asserted: SLF4J is bound
                to org.apache.logging.slf4j.Log4jLoggerFactory, the line
                "AUDIT type=LoginFailed" is in the file, standard error does
                not report multiple SLF4J providers (SC032, acceptance
                criterion 2; real SLF4J service loader, real Log4j 2, real
                file)

Reported as warnings, without failing:
  divergence    two Maven commands resolve different versions of the same
                artefact (Maven 3.9 and 4 mediate managed versions of
                transitive dependencies differently)

Exit codes: 0 every check passed, 3 every check passed with warnings, 1 a check
failed, 2 the probe could not run (no Maven command, an installed POM is
missing, no javac or java for the runtime check), 64 usage.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

POM_NS = "{http://maven.apache.org/POM/4.0.0}"
OWN_GROUP = "eu.jsentinel"
OWN_GROUP_PREFIX = OWN_GROUP + "."
BOM_ARTIFACT = "jCustos-bom"
PARENT_ARTIFACT = "jCustos-community-parent"
PROBED_ARTIFACT = "jCustos-core"
# SC032: what a library must not hand to its consumers. The SLF4J providers would compete with
# the application's backend for the audit logger; the annotations are needed at compile time only.
LEAKED_ARTEFACTS = {
    ("org.slf4j", "slf4j-simple"): "an SLF4J provider",
    ("org.slf4j", "slf4j-nop"): "an SLF4J provider",
    ("org.slf4j", "slf4j-jdk14"): "an SLF4J provider",
    ("org.slf4j", "slf4j-reload4j"): "an SLF4J provider",
    ("org.apache.logging.log4j", "log4j-slf4j2-impl"): "an SLF4J provider",
    ("ch.qos.logback", "logback-classic"): "an SLF4J provider",
    ("com.github.spotbugs", "spotbugs-annotations"): "a compile-time annotation library",
    ("com.google.code.findbugs", "jsr305"): "a compile-time annotation library",
}
ALLOWED_REPOSITORY_PREFIXES = (
    "https://repo.maven.apache.org/maven2",
    "https://repo.jsentinel.eu/",
)
DEPENDENCY_PLUGIN = "org.apache.maven.plugins:maven-dependency-plugin:3.11.0"
JACKSON_RULE_EXECUTION = "ban-vulnerable-jackson"
# SC032: what both parents exclude from every managed com.svenruppert library.
SVENRUPPERT_GROUP = "com.svenruppert"
SVENRUPPERT_LIBRARIES = ("core", "functional-reactive")
REQUIRED_EXCLUSIONS = (("org.slf4j", "slf4j-simple"), ("org.slf4j", "slf4j-api"),
                       ("com.github.spotbugs", "spotbugs-annotations"),
                       ("com.google.code.findbugs", "jsr305"))
# The runtime check (SC032, acceptance criterion 2).
LOG4J_GROUP = "org.apache.logging.log4j"
LOG4J_BACKEND = ("log4j-slf4j2-impl", "log4j-core")
LOG4J_VERSION_PROPERTY = "log4j.version"
LOG4J_FACTORY = "org.apache.logging.slf4j.Log4jLoggerFactory"
MULTIPLE_PROVIDERS = "multiple slf4j providers"
PROVIDER_PREFIX = "provider="
AUDIT_FILE_PROPERTY = "jcustos.probe.audit.file"
AUDIT_LINE = "AUDIT type=LoginFailed"
AUDIT_PROBE_CLASS = "AuditProbe"
RUNTIME_TIMEOUT_SECONDS = 120
# Synthetic values only: a documentation address (RFC 5737) and an invented user.
AUDIT_PROBE_SOURCE = f"""import eu.jsentinel.jcustos.audit.LoggingAuditSink;
import eu.jsentinel.jcustos.audit.LoginFailed;
import java.time.Instant;
import org.apache.logging.log4j.LogManager;
import org.slf4j.LoggerFactory;

/** Writes one audit line through the jCustos audit logger of a consumer (consumer-probe.py). */
public final class {AUDIT_PROBE_CLASS} {{
  public static void main(String[] args) {{
    System.out.println("{PROVIDER_PREFIX}" + LoggerFactory.getILoggerFactory().getClass().getName());
    new LoggingAuditSink().accept(new LoginFailed(Instant.parse("2026-01-01T00:00:00Z"),
        "probe-user", "192.0.2.1", "consumer probe"));
    LogManager.shutdown();
  }}
}}
"""
# The operator's set-up: the audit logger goes to a file of its own, nothing else is written.
LOG4J_CONFIGURATION = f"""<?xml version="1.0" encoding="UTF-8"?>
<Configuration status="WARN">
  <Appenders>
    <File name="AUDIT" fileName="${{sys:{AUDIT_FILE_PROPERTY}}}" append="false">
      <PatternLayout pattern="%m%n"/>
    </File>
  </Appenders>
  <Loggers>
    <Logger name="eu.jsentinel.jcustos.audit" level="info" additivity="false">
      <AppenderRef ref="AUDIT"/>
    </Logger>
    <Root level="off"/>
  </Loggers>
</Configuration>
"""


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


def is_own(group):
    return group == OWN_GROUP or group.startswith(OWN_GROUP_PREFIX)


def installed_pom(repository, artifact, version, group=OWN_GROUP):
    return os.path.join(repository, *group.split("."), artifact, version,
                        f"{artifact}-{version}.pom")


def check_managed_exclusions(root_pom):
    """Problems: a com.svenruppert library of SVENRUPPERT_LIBRARIES managed without the exclusions."""
    root = ET.parse(root_pom).getroot()
    management = child(root, "dependencyManagement")
    dependencies = child(management, "dependencies") if management is not None else None
    found = {}
    for entry in children(dependencies, "dependency") if dependencies is not None else []:
        if text(entry, "groupId") == SVENRUPPERT_GROUP and text(entry, "artifactId") in SVENRUPPERT_LIBRARIES:
            exclusions = child(entry, "exclusions")
            found[text(entry, "artifactId")] = {
                (text(exclusion, "groupId"), text(exclusion, "artifactId"))
                for exclusion in (children(exclusions, "exclusion") if exclusions is not None else [])}
    problems = []
    for library in SVENRUPPERT_LIBRARIES:
        if library not in found:
            problems.append(f"{root_pom}: {SVENRUPPERT_GROUP}:{library} is not managed, so nothing excludes "
                            "what com.svenruppert:dependencies declares for it (SC032)")
            continue
        missing = [f"{group}:{artifact}" for group, artifact in REQUIRED_EXCLUSIONS
                   if (group, artifact) not in found[library]]
        if missing:
            problems.append(f"{root_pom}: the managed {SVENRUPPERT_GROUP}:{library} lacks the exclusions "
                            f"{', '.join(missing)} (SC032)")
    return problems


def root_property(root_pom, name):
    """The value of a property of the root POM, or an empty string."""
    return text(child(ET.parse(root_pom).getroot(), "properties"), name)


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
        if not is_own(group):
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
    """Problems: third-party artefacts resolved in a pre-release version."""
    return [f"the consumer receives {group}:{artifact}:{version}, a pre-release"
            for group, artifact, version in resolved
            if not is_own(group) and PRE_RELEASE.search(version)]


def leaks(resolved):
    """Problems: artefacts of LEAKED_ARTEFACTS that reach the consumer's runtime class path."""
    return [f"the consumer receives {group}:{artifact}:{version}, {LEAKED_ARTEFACTS[(group, artifact)]}"
            " (SC032: exclude it where com.svenruppert:dependencies declares it)"
            for group, artifact, version in resolved
            if (group, artifact) in LEAKED_ARTEFACTS]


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


def consumer_pom(version, artifacts=(PROBED_ARTIFACT,), group=OWN_GROUP, bom=BOM_ARTIFACT,
                 backend_version=None, name="jcustos-consumer-probe"):
    """A consumer without a parent: it imports the BOM, or, with bom None, versions the modules.

    With backend_version, Log4j 2 follows the probed modules as the consumer's logging backend.
    """
    version_element = "" if bom else f"""
      <version>{version}</version>"""
    dependencies = "".join(f"""
    <dependency>
      <groupId>{group}</groupId>
      <artifactId>{artifact}</artifactId>{version_element}
    </dependency>""" for artifact in artifacts)
    if backend_version:
        dependencies += "".join(f"""
    <dependency>
      <groupId>{LOG4J_GROUP}</groupId>
      <artifactId>{artifact}</artifactId>
      <version>{backend_version}</version>
    </dependency>""" for artifact in LOG4J_BACKEND)
    management = f"""
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>{group}</groupId>
        <artifactId>{bom}</artifactId>
        <version>{version}</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
    </dependencies>
  </dependencyManagement>""" if bom else ""
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>probe.consumer</groupId>
  <artifactId>{name}</artifactId>
  <version>1</version>
  <packaging>jar</packaging>{management}
  <dependencies>{dependencies}
  </dependencies>
</project>
"""


def maven_command(maven, pom_file, repository, tail, offline, goal_and_options):
    command = maven.split() + ["-B", "-q", "-f", pom_file, f"-Dmaven.repo.local={repository}"]
    command += goal_and_options
    if tail:
        command.append(f"-Dmaven.repo.local.tail={tail}")
    if offline:
        command.append("-o")
    return command


def resolve(maven, work, repository, tail, offline, label, artifacts=(PROBED_ARTIFACT,), group=OWN_GROUP):
    """Runs dependency:list with one Maven command; returns (resolved, problem or None)."""
    output = os.path.join(work, f"dependencies-{label}.txt")
    log = os.path.join(work, f"maven-{label}.log")
    command = maven_command(maven, os.path.join(work, "pom.xml"), repository, tail, offline,
                            [f"{DEPENDENCY_PLUGIN}:list", "-DincludeScope=runtime",
                             f"-DoutputFile={output}", "-DappendOutput=false"])
    with open(log, "w", encoding="utf-8") as handle:
        status = subprocess.run(command, stdout=handle, stderr=subprocess.STDOUT, cwd=work).returncode
    if status != 0 or not os.path.exists(output):
        return [], f"{maven}: the consumer does not resolve (exit {status}, see {log})"
    resolved = parse_dependency_list(output)
    missing = [probed for probed in artifacts
               if not any(found_group == group and artifact == probed for found_group, artifact, _ in resolved)]
    if missing:
        return resolved, f"{maven}: {', '.join(missing)} not among the resolved artefacts ({output})"
    return resolved, None


def java_tool(name):
    """javac or java of JAVA_HOME, else from the PATH; None if there is none."""
    home = os.environ.get("JAVA_HOME")
    if home:
        candidate = os.path.join(home, "bin", name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return shutil.which(name)


def evaluate_runtime(status, stdout, stderr, audit):
    """Problems of one run of the audit probe: the bound provider, the audit file, standard error."""
    problems = []
    if status != 0:
        problems.append(f"the audit probe ended with exit code {status}")
    providers = [line[len(PROVIDER_PREFIX):].strip() for line in stdout.splitlines()
                 if line.startswith(PROVIDER_PREFIX)]
    if providers != [LOG4J_FACTORY]:
        problems.append("SLF4J serves the audit logger with "
                        f"{providers[0] if providers else 'no provider'}, not {LOG4J_FACTORY}")
    if AUDIT_LINE not in audit:
        problems.append(f"the audit line '{AUDIT_LINE}' did not reach the file of the Log4j 2 configuration")
    if MULTIPLE_PROVIDERS in stderr.lower():
        problems.append("SLF4J reports multiple providers on the consumer's class path")
    return problems


def run_runtime(maven, work, repository, tail, offline, label, pom_text, javac, java):
    """Builds the runtime class path with one Maven command and runs the audit probe; returns problems."""
    directory = os.path.join(work, f"runtime-{label}")
    classes = os.path.join(directory, "classes")
    os.makedirs(classes, exist_ok=True)
    pom_file = os.path.join(directory, "pom.xml")
    source = os.path.join(directory, f"{AUDIT_PROBE_CLASS}.java")
    configuration = os.path.join(directory, "log4j2.xml")
    audit_file = os.path.join(directory, "audit.log")
    classpath_file = os.path.join(directory, "classpath.txt")
    log = os.path.join(directory, "maven.log")
    for path, content in ((pom_file, pom_text), (source, AUDIT_PROBE_SOURCE), (configuration, LOG4J_CONFIGURATION)):
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
    for stale in (audit_file, classpath_file):
        if os.path.exists(stale):
            os.remove(stale)
    command = maven_command(maven, pom_file, repository, tail, offline,
                            [f"{DEPENDENCY_PLUGIN}:build-classpath", "-DincludeScope=runtime",
                             f"-Dmdep.outputFile={classpath_file}"])
    with open(log, "w", encoding="utf-8") as handle:
        status = subprocess.run(command, stdout=handle, stderr=subprocess.STDOUT, cwd=directory).returncode
    if status != 0 or not os.path.exists(classpath_file):
        return [f"the runtime consumer does not resolve (exit {status}, see {log})"]
    with open(classpath_file, encoding="utf-8") as handle:
        classpath = handle.read().strip()
    compiled = subprocess.run([javac, "-d", classes, "-cp", classpath, source],
                              capture_output=True, text=True, cwd=directory)
    if compiled.returncode != 0:
        return [f"the audit probe does not compile against the runtime class path: {compiled.stderr.strip()}"]
    try:
        ran = subprocess.run([java, f"-Dlog4j2.configurationFile={configuration}",
                              f"-D{AUDIT_FILE_PROPERTY}={audit_file}",
                              "-cp", classes + os.pathsep + classpath, AUDIT_PROBE_CLASS],
                             capture_output=True, text=True, cwd=directory, timeout=RUNTIME_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return [f"the audit probe did not end within {RUNTIME_TIMEOUT_SECONDS} s"]
    for name, content in (("stdout.txt", ran.stdout), ("stderr.txt", ran.stderr)):
        with open(os.path.join(directory, name), "w", encoding="utf-8") as handle:
            handle.write(content)
    audit = ""
    if os.path.exists(audit_file):
        with open(audit_file, encoding="utf-8") as handle:
            audit = handle.read()
    return evaluate_runtime(ran.returncode, ran.stdout, ran.stderr, audit)


def main(argv):
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--tail")
    parser.add_argument("--root-pom",
                        default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "pom.xml"))
    parser.add_argument("--group", default=OWN_GROUP)
    parser.add_argument("--parent", default=PARENT_ARTIFACT)
    parser.add_argument("--bom", default=BOM_ARTIFACT)
    parser.add_argument("--no-bom", action="store_true")
    parser.add_argument("--log4j-version")
    parser.add_argument("--no-runtime", action="store_true")
    parser.add_argument("--work", required=True)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--maven", action="append", default=[])
    parser.add_argument("--artifact", action="append", default=[])
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 64
    if not args.maven:
        print("consumer probe NOT RUN: no Maven command given")
        return 2
    artifacts = tuple(dict.fromkeys(args.artifact)) or (PROBED_ARTIFACT,)
    bom_artifact = None if args.no_bom else args.bom
    bom = installed_pom(args.repo, bom_artifact, args.version, args.group) if bom_artifact else None
    parent = installed_pom(args.repo, args.parent, args.version, args.group)
    for path in (bom, parent):
        if path and not os.path.isfile(path):
            print(f"consumer probe NOT RUN: {path} is not installed")
            return 2
    ranges = banned_ranges(args.root_pom)
    if not ranges:
        print(f"consumer probe NOT RUN: no {JACKSON_RULE_EXECUTION} rule found in {args.root_pom}")
        return 2
    runtime = not args.no_runtime
    log4j_version = args.log4j_version or root_property(args.root_pom, LOG4J_VERSION_PROPERTY)
    javac, java = java_tool("javac"), java_tool("java")
    if runtime and not log4j_version:
        print(f"consumer probe NOT RUN: no {LOG4J_VERSION_PROPERTY} in {args.root_pom} and no --log4j-version")
        return 2
    if runtime and not (javac and java):
        print("consumer probe NOT RUN: the runtime check needs javac and java (JAVA_HOME or PATH)")
        return 2

    os.makedirs(args.work, exist_ok=True)
    with open(os.path.join(args.work, "pom.xml"), "w", encoding="utf-8") as handle:
        handle.write(consumer_pom(args.version, artifacts, args.group, bom_artifact))
    runtime_pom = consumer_pom(args.version, artifacts, args.group, bom_artifact, log4j_version,
                               "jcustos-consumer-runtime-probe")

    problems = check_managed_exclusions(args.root_pom)
    managed = 0
    if bom:
        bom_problems, managed = check_bom(bom)
        problems += bom_problems
    repository_problems, repositories = check_repositories(parent)
    problems += repository_problems
    runs = []
    warnings = []
    for index, maven in enumerate(args.maven):
        resolved, problem = resolve(maven, args.work, args.repo, args.tail, args.offline, str(index),
                                    artifacts, args.group)
        if problem:
            problems.append(problem)
        problems += check_jackson(resolved, ranges)
        problems += [f"{leak} ({maven})" for leak in leaks(resolved)]
        problems += [f"{pre_release} ({maven})" for pre_release in pre_releases(resolved)]
        if runtime:
            problems += [f"{problem} ({maven})" for problem in
                         run_runtime(maven, args.work, args.repo, args.tail, args.offline, str(index),
                                     runtime_pom, javac, java)]
        runs.append((maven, resolved))
    warnings += divergences(runs)
    for problem in problems:
        print(problem)
    for warning in warnings:
        print(f"WARNING: {warning}")
    summary = ("the managed com.svenruppert libraries carry the SC032 exclusions; "
               + (f"BOM manages {managed} jCustos artefacts only; " if bom else "")
               + f"the parent names {repositories} allowed repositories without snapshots; "
               + f"{', '.join(artifacts)} {args.version} resolved with "
               + ", ".join(f"{maven} ({len(resolved)} artefacts)" for maven, resolved in runs)
               + f"; no Jackson below the {len(ranges)} enforcer floors, no logging provider, "
               "no annotation library and no pre-release"
               + (f"; with Log4j {log4j_version} declared after them the audit line reached the Log4j 2 file "
                  "appender through Log4jLoggerFactory, without a second SLF4J provider" if runtime
                  else "; runtime check left out (--no-runtime)"))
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
