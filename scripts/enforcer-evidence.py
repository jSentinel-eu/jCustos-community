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
Evidence that the maven-enforcer-plugin rules of the reactor really ran
(security analysis 2026-12-22, SC164).

Usage:
  enforcer-evidence.py config   [--root <directory>]
  enforcer-evidence.py evidence [--root <directory>] --log <build.log>

Up to 00.86.00 the enforcer stage of scripts/gate.sh counted the header line
"--- enforcer:<v>:enforce (<id>) @ <artifactId> ---" that Maven prints before
every execution. Maven prints it before the plugin runs, and the plugin then
checks its parameter skip first: with skip set it logs "Skipping Rule
Enforcement." and returns, so the stage reported PASS for rules that never
ran. skip, rulesToSkip, failIfNoRules and fail are bound to the user
properties enforcer.skip, enforcer.skipRules, enforcer.failIfNoRules and
enforcer.fail, which a -D argument, .mvn/maven.config, .mvn/jvm.config,
MAVEN_ARGS, MAVEN_OPTS or a property of a module can set.

  config    the static check of the preflight stage. Fails when a tracked
            pom.xml sets one of these properties, when a configuration of the
            maven-enforcer-plugin (plugin, execution, pluginManagement or
            profile) sets skip to anything but false, failIfNoRules or fail to
            anything but true, or names rulesToSkip at all, when
            .mvn/maven.config or .mvn/jvm.config names one of the properties,
            or when MAVEN_ARGS, MAVEN_OPTS or MAVEN_CONFIG of the environment
            mention "enforcer.". Every finding names file and line.

  evidence  the log check of the enforcer stage. The expected executions are
            read from the POMs: every execution of the root POM's
            build/plugins runs once in every project that inherits from the
            root (the root itself and every module whose parent is the root;
            a module without that parent, such as the BOM, inherits nothing),
            every execution a module adds runs once in that module. The log
            is cut into one block per header line. A block fails when it
            reports "Skipping Rule Enforcement.", when the rules that report
            "Rule <n>: <class> passed" are not exactly the rules of the
            execution (a rule left out with enforcer.skipRules is missing
            then), and an execution fails when it has fewer blocks than
            projects. The build has to run with -Denforcer.ignoreCache=true:
            a rule with a cache id (requireMavenVersion) is otherwise served
            from the cache in later projects and reports nothing.

Exit codes: 0 everything as expected, 1 at least one finding, 2 an input
cannot be read, 64 usage.
"""
import os
import re
import subprocess
import sys
import xml.parsers.expat

POM_NAMESPACE = "http://maven.apache.org/POM/4.0.0"
ENFORCER = ("org.apache.maven.plugins", "maven-enforcer-plugin")
SWITCH_PROPERTIES = ("enforcer.skip", "enforcer.skipRules", "enforcer.failIfNoRules", "enforcer.fail")
# Parameter name -> the only value a configuration may give it; None: not allowed at all.
REQUIRED_VALUES = {"skip": "false", "failIfNoRules": "true", "fail": "true", "rulesToSkip": None}
MAVEN_FILES = (".mvn/maven.config", ".mvn/jvm.config")
ENVIRONMENT = ("MAVEN_ARGS", "MAVEN_OPTS", "MAVEN_CONFIG")
HEADER = re.compile(r"^\[INFO\] --- enforcer:[^ ]+:enforce \(([^)]+)\) @ (\S+) ---\s*$")
BLOCK_END = re.compile(r"^\[(INFO|ERROR|WARNING)\] (--- |-{3,}|Building |BUILD )")
SKIPPED = "Skipping Rule Enforcement."
PASSED = re.compile(r"^\[INFO\] Rule \d+: (?:[\w$]+\.)*([\w$]+) passed\s*$")


class Node:
    """An XML element with the line it starts on; namespaces removed."""

    def __init__(self, tag, line):
        self.tag = tag
        self.line = line
        self.text = ""
        self.children = []

    def find(self, tag):
        return next((child for child in self.children if child.tag == tag), None)

    def findall(self, tag):
        return [child for child in self.children if child.tag == tag]

    def value(self, tag):
        child = self.find(tag)
        return child.text.strip() if child is not None else None


def parse(path):
    """Parses path into a tree of Nodes that keep their line numbers."""
    parser = xml.parsers.expat.ParserCreate(namespace_separator="}")
    stack = []
    root = []

    def start(name, attributes):
        node = Node(name.split("}")[-1], parser.CurrentLineNumber)
        if stack:
            stack[-1].children.append(node)
        else:
            root.append(node)
        stack.append(node)

    def end(name):
        stack.pop()

    def characters(data):
        if stack:
            stack[-1].text += data

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = characters
    with open(path, "rb") as handle:
        parser.ParseFile(handle)
    return root[0]


def descendants(node):
    for child in node.children:
        yield child
        yield from descendants(child)


def enforcer_plugins(node):
    """Every maven-enforcer-plugin element below node (plugins, pluginManagement, profiles)."""
    for element in descendants(node):
        if element.tag == "plugin" and element.value("artifactId") == ENFORCER[1] and \
                element.value("groupId") in (None, ENFORCER[0]):
            yield element


def tracked_poms(root):
    """The pom.xml files git tracks below root; every pom.xml outside target/ when root is no checkout."""
    try:
        listed = subprocess.run(["git", "-C", root, "ls-files", "-z", "--", "pom.xml", "*/pom.xml"],
                                capture_output=True, check=True, timeout=60).stdout
        names = [name.decode() for name in listed.split(b"\0") if name]
        if names:
            return sorted(names)
    except (OSError, subprocess.SubprocessError):
        pass
    found = []
    for directory, subdirectories, files in os.walk(root):
        subdirectories[:] = [name for name in subdirectories if name not in ("target", ".git", "node_modules")]
        if "pom.xml" in files:
            found.append(os.path.relpath(os.path.join(directory, "pom.xml"), root))
    return sorted(found)


def check_config(root, environment):
    findings = []
    for name in tracked_poms(root):
        try:
            project = parse(os.path.join(root, name))
        except (OSError, xml.parsers.expat.ExpatError) as error:
            findings.append(f"{name}: cannot be read: {error}")
            continue
        for element in descendants(project):
            if element.tag == "properties":
                for property_ in element.children:
                    if property_.tag in SWITCH_PROPERTIES:
                        findings.append(f"{name}:{property_.line}: sets the property {property_.tag}, which "
                                        "switches enforcer rules off or makes them warn only")
        for plugin in enforcer_plugins(project):
            configurations = [plugin.find("configuration")]
            executions = plugin.find("executions")
            if executions is not None:
                configurations += [execution.find("configuration") for execution in executions.findall("execution")]
            for configuration in configurations:
                if configuration is None:
                    continue
                for parameter, required in REQUIRED_VALUES.items():
                    element = configuration.find(parameter)
                    if element is None:
                        continue
                    if required is None:
                        findings.append(f"{name}:{element.line}: the enforcer configuration names <{parameter}>, "
                                        "which leaves rules out")
                    elif element.text.strip() != required:
                        findings.append(f"{name}:{element.line}: the enforcer configuration sets <{parameter}> to "
                                        f"'{element.text.strip()}' (only {required} is allowed)")
    for name in MAVEN_FILES:
        path = os.path.join(root, name)
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as handle:
            for number, line in enumerate(handle, 1):
                for property_ in SWITCH_PROPERTIES:
                    if re.search(r"(^|\s)-D" + re.escape(property_) + r"(=|\s|$)", line):
                        findings.append(f"{name}:{number}: names {property_}, which switches enforcer rules off "
                                        "or makes them warn only")
    for variable in ENVIRONMENT:
        if "enforcer." in environment.get(variable, ""):
            findings.append(f"environment: {variable} mentions enforcer. ({environment[variable].strip()}); "
                            "unset it for the gate")
    return findings


def rule_name(element):
    """The simple class name the plugin reports for a rule element (bannedDependencies -> BannedDependencies)."""
    return element.tag[:1].upper() + element.tag[1:]


def executions_of(project):
    """{id: [rule class names]} of the enforcer executions in build/plugins of project."""
    build = project.find("build")
    plugins = build.find("plugins") if build is not None else None
    result = {}
    if plugins is None:
        return result
    for plugin in plugins.findall("plugin"):
        if plugin.value("artifactId") != ENFORCER[1] or plugin.value("groupId") not in (None, ENFORCER[0]):
            continue
        executions = plugin.find("executions")
        if executions is None:
            continue
        for execution in executions.findall("execution"):
            identifier = execution.value("id") or "default"
            if execution.value("phase") == "none":
                continue
            configuration = execution.find("configuration")
            rules = configuration.find("rules") if configuration is not None else None
            result[identifier] = sorted(rule_name(rule) for rule in rules.children) if rules is not None else []
    return result


def expectations(root):
    """[(execution id, artifactId, [rule names])] - one entry per project an execution has to run in."""
    project = parse(os.path.join(root, "pom.xml"))
    root_artifact = project.value("artifactId")
    root_executions = executions_of(project)
    projects = [root_artifact]
    expected = []
    for identifier, rules in root_executions.items():
        expected.append((identifier, root_artifact, rules))
    modules = project.find("modules")
    for module in modules.findall("module") if modules is not None else []:
        module_pom = parse(os.path.join(root, module.text.strip(), "pom.xml"))
        artifact = module_pom.value("artifactId")
        parent = module_pom.find("parent")
        inherits = parent is not None and parent.value("artifactId") == root_artifact
        if inherits:
            projects.append(artifact)
            for identifier, rules in root_executions.items():
                expected.append((identifier, artifact, rules))
        for identifier, rules in executions_of(module_pom).items():
            if inherits and identifier in root_executions:
                # The module changes an inherited execution; its rules merge with the root's.
                continue
            expected.append((identifier, artifact, rules))
    return expected, root_executions, projects


def blocks(log_path):
    """{(execution id, artifactId): [{"skipped": bool, "passed": [rule names]}]} read from a Maven log."""
    found = {}
    current = None
    with open(log_path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.rstrip("\n")
            header = HEADER.match(line)
            if header:
                current = {"skipped": False, "passed": []}
                found.setdefault((header.group(1), header.group(2)), []).append(current)
                continue
            if current is None:
                continue
            if BLOCK_END.match(line):
                current = None
                continue
            if line.endswith(SKIPPED):
                current["skipped"] = True
            passed = PASSED.match(line)
            if passed:
                current["passed"].append(passed.group(1))
    return found


def check_evidence(root, log_path):
    expected, root_executions, projects = expectations(root)
    found = blocks(log_path)
    findings = []
    confirmed = {}
    for identifier, artifact, rules in expected:
        runs = found.get((identifier, artifact), [])
        totals = confirmed.setdefault(identifier, [0, 0])
        totals[1] += 1
        if not runs:
            findings.append(f"{identifier} @ {artifact}: did not run")
            continue
        if len(runs) > 1:
            findings.append(f"{identifier} @ {artifact}: ran {len(runs)} times, expected once")
        ok = True
        for run in runs:
            if run["skipped"]:
                ok = False
                findings.append(f"{identifier} @ {artifact}: skipped (\"{SKIPPED}\")")
            elif sorted(run["passed"]) != rules:
                ok = False
                missing = sorted(set(rules) - set(run["passed"]))
                findings.append(f"{identifier} @ {artifact}: {len(run['passed'])} of {len(rules)} rule(s) reported "
                                f"passed" + (f", missing {', '.join(missing)}" if missing else
                                             f" ({', '.join(sorted(run['passed']))} instead of {', '.join(rules)})"))
        if ok:
            totals[0] += 1
    summary = ", ".join(f"{identifier} {passed}/{total}" for identifier, (passed, total) in confirmed.items())
    return findings, f"{summary} projects with every rule passed ({len(projects)} projects inherit the root rules)"


def main(argv):
    if not argv or argv[0] not in ("config", "evidence"):
        print(__doc__.split("Up to 00.86.00")[0].strip(), file=sys.stderr)
        return 64
    command, arguments = argv[0], argv[1:]
    root = "."
    log = None
    while arguments:
        option = arguments.pop(0)
        if option in ("--root", "--log") and arguments:
            value = arguments.pop(0)
            if option == "--root":
                root = value
            else:
                log = value
        else:
            print(f"unknown argument: {option}", file=sys.stderr)
            return 64
    try:
        if command == "config":
            findings = check_config(root, os.environ)
            detail = "no POM, .mvn file or environment variable switches an enforcer rule off"
            failure = "an enforcer rule can be switched off, see above"
        else:
            if log is None:
                print("evidence needs --log <build.log>", file=sys.stderr)
                return 64
            findings, detail = check_evidence(root, log)
            failure = detail
    except (OSError, xml.parsers.expat.ExpatError, AttributeError) as error:
        print(f"cannot read the input: {error}")
        return 2
    for finding in findings:
        print(finding)
    print(f"{len(findings)} finding(s): {failure}" if findings else detail)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
