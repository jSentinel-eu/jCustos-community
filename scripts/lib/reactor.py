#!/usr/bin/env python3
#
# Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
#
# Licensed under the EUPL, Version 1.2 or - as soon they will be
# approved by the European Commission - subsequent versions of the
# EUPL (the "Licence"); You may not use this work except in
# compliance with the Licence. You may obtain a copy of the Licence at:
#
# https://joinup.ec.europa.eu/software/page/eupl
#
"""
Facts about the community reactor, read from the POMs with an XML parser.

The release scripts used to cut the version and the module list out of pom.xml
with grep and sed ("the second <version> element"). That breaks silently as
soon as the file is rearranged, so every script asks this helper instead.

Usage (from any directory):
  reactor.py [--root <dir>] <command>

  --root <dir>              reactor to read (default: the repository this
                            script belongs to); the tests point it at copies
  reactor.py version        project version of the root POM
  reactor.py libraries      publishable modules, one per line (root POM order)
  reactor.py demos          modules that are not published - demos and test-only
                            modules - one per line
  reactor.py timestamp      project.build.outputTimestamp of the root POM
  reactor.py check-bom      compare jCustos-bom/pom.xml with the reactor
  reactor.py check-frontend every module that runs the Vaadin goal
                            build-frontend is pinned (see below)

A module is publishable when its directory name neither starts with "demo"
nor ends in "-it". A directory ending in "-it" holds a test-only module (for
example jCustos-vaadin-it, the end-to-end tests on embedded Jetty): it is
neither installed nor deployed, needs no BOM entry, and the release builds
leave it out like the demos (decision SB65-U-D1). The root project
(jCustos-community-parent) is published as well, but it is not a module and
therefore not in the list.

check-bom also applies the scope rule of the BOM (SC154, completes SA39): a
fixture module - its own POM sets the property jcustos.fixture to true, as
jCustos-test, jCustos-test-oidc, jCustos-events-testkit and
jCustos-persistence-testkit do - is managed with <scope>test</scope>, every
other entry carries no scope. The set of fixture modules is read from that
mark, not from a list here, so a new testkit cannot be missed.

check-frontend (SC163, SA43 step 2) finds every module whose own POM binds the
goal build-frontend of vaadin-maven-plugin - the Vaadin demos - and requires
the pinning that keeps the npm build of a fresh checkout reproducible: the
plugin configuration, the module's own over the one the root POM declares for
every module, sets ciBuild to true (npm ci, which refuses a lockfile that does
not match package.json), a nodeVersion and requireHomeNodeExec to true (the
Node.js release Vaadin installs, not whatever lies on the PATH), and git
tracks the module's package.json and package-lock.json. Every profile of the
root POM and of the module is checked as well, with its properties and its
plugin configuration (in plugins or pluginManagement) applied where Maven
applies them: a profile that switches ciBuild off or empties nodeVersion is
reported with its id. Until the lockfiles are created (decision SC163-D1) the
check fails, and the gate stage frontend reports npm runs as a warning instead
of failing.

Exit codes: 0 success, 1 check-bom or check-frontend found a difference, 2
usage or parse error.
Python 3 standard library only.
"""
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

NS = {"m": "http://maven.apache.org/POM/4.0.0"}
ROOT = Path(__file__).resolve().parents[2]
BOM_MODULE = "jCustos-bom"
GROUP_ID = "eu.jsentinel"
DEMO_PREFIX = "demo"
TEST_MODULE_SUFFIX = "-it"
FIXTURE_PROPERTY = "jcustos.fixture"
FIXTURE_SCOPE = "test"
VAADIN_PLUGIN = "vaadin-maven-plugin"
BUILD_FRONTEND = "build-frontend"
FRONTEND_FLAGS = ("ciBuild", "requireHomeNodeExec")
FRONTEND_VALUES = ("nodeVersion",)
FRONTEND_FILES = ("package.json", "package-lock.json")
PROPERTY = re.compile(r"\$\{([^}]+)\}")


def _die(message):
    print(f"reactor.py: {message}", file=sys.stderr)
    sys.exit(2)


def parse(path):
    try:
        return ET.parse(path).getroot()
    except (OSError, ET.ParseError) as error:
        _die(f"cannot read {path}: {error}")


def text(node, xpath):
    found = node.find(xpath, NS)
    return found.text.strip() if found is not None and found.text else None


def root_pom(root=ROOT):
    return parse(root / "pom.xml")


def version(pom):
    value = text(pom, "m:version")
    if not value:
        _die("the root POM has no <version>")
    return value


def modules(pom):
    return [m.text.strip() for m in pom.findall("m:modules/m:module", NS)]


def unpublished(module):
    return module.startswith(DEMO_PREFIX) or module.endswith(TEST_MODULE_SUFFIX)


def libraries(pom):
    return [m for m in modules(pom) if not unpublished(m)]


def demos(pom):
    """Every module that is not published: the demos and the test-only modules."""
    return [m for m in modules(pom) if unpublished(m)]


def timestamp(pom):
    return text(pom, "m:properties/m:project.build.outputTimestamp")


def is_fixture(module_pom):
    """A fixture module marks itself with the property jcustos.fixture=true."""
    return text(module_pom, f"m:properties/m:{FIXTURE_PROPERTY}") == "true"


def check_bom(pom, root=ROOT, bom_path=None):
    """The BOM has no parent, so nothing in Maven ties it to the reactor."""
    bom = parse(bom_path or root / BOM_MODULE / "pom.xml")
    problems = []

    expected = [m for m in libraries(pom) if m != BOM_MODULE]
    fixtures = set()
    for module in expected:
        module_pom = parse(root / module / "pom.xml")
        declared = text(module_pom, "m:artifactId")
        if declared != module:
            problems.append(
                f"module directory {module} declares artifactId {declared!r}")
        if is_fixture(module_pom):
            fixtures.add(module)

    if bom.find("m:parent", NS) is not None:
        problems.append("the BOM declares a <parent>; it must stand alone")

    reactor_version = version(pom)
    bom_version = text(bom, "m:version")
    if bom_version != reactor_version:
        problems.append(
            f"version: BOM {bom_version!r}, reactor {reactor_version!r}")

    reactor_timestamp = timestamp(pom)
    bom_timestamp = text(bom, "m:properties/m:project.build.outputTimestamp")
    if not reactor_timestamp:
        problems.append("the root POM sets no project.build.outputTimestamp")
    if bom_timestamp != reactor_timestamp:
        problems.append(
            "project.build.outputTimestamp: "
            f"BOM {bom_timestamp!r}, reactor {reactor_timestamp!r}")

    if bom.find("m:dependencies", NS) is not None:
        problems.append("the BOM declares <dependencies> outside its management section")

    managed = []
    for dependency in bom.findall(
            "m:dependencyManagement/m:dependencies/m:dependency", NS):
        group = text(dependency, "m:groupId")
        artifact = text(dependency, "m:artifactId")
        entry_version = text(dependency, "m:version")
        if group != GROUP_ID:
            problems.append(f"foreign entry {group}:{artifact}")
        if entry_version not in ("${project.version}", reactor_version):
            problems.append(
                f"{artifact}: version {entry_version!r} does not follow the BOM version")
        for forbidden in ("type", "classifier", "optional", "exclusions"):
            if dependency.find(f"m:{forbidden}", NS) is not None:
                problems.append(f"{artifact}: <{forbidden}> does not belong in the BOM")
        scope = text(dependency, "m:scope")
        if artifact in fixtures:
            if scope != FIXTURE_SCOPE:
                problems.append(
                    f"{artifact}: fixture module must be managed with <scope>test</scope>")
        elif dependency.find("m:scope", NS) is not None:
            problems.append(
                f"{artifact}: <scope> does not belong in the BOM "
                f"(only fixture modules, marked with {FIXTURE_PROPERTY}, carry <scope>test</scope>)")
        managed.append(artifact)

    duplicates = sorted({a for a in managed if managed.count(a) > 1})
    if duplicates:
        problems.append("listed more than once: " + ", ".join(duplicates))

    missing = sorted(set(expected) - set(managed))
    surplus = sorted(set(managed) - set(expected))
    if missing:
        problems.append("publishable modules missing in the BOM: " + ", ".join(missing))
    if surplus:
        problems.append("BOM entries without a publishable module: " + ", ".join(surplus))
    if BOM_MODULE not in modules(pom):
        problems.append(f"{BOM_MODULE} is not a module of the reactor")

    if problems:
        print(f"jCustos-bom does not match the reactor ({len(problems)} difference(s)):")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    print(f"jCustos-bom matches the reactor: version {reactor_version}, "
          f"{len(managed)} managed modules ({len(fixtures)} fixtures in test scope), "
          f"outputTimestamp {reactor_timestamp}")
    return 0


def vaadin_plugin(pom):
    for plugin in pom.findall("m:build/m:plugins/m:plugin", NS):
        if text(plugin, "m:artifactId") == VAADIN_PLUGIN:
            return plugin
    return None


def binds_build_frontend(module_pom):
    plugin = vaadin_plugin(module_pom)
    if plugin is None:
        return False
    return any(goal.text and goal.text.strip() == BUILD_FRONTEND
               for goal in plugin.findall("m:executions/m:execution/m:goals/m:goal", NS))


def vaadin_configurations(container):
    """The configurations of vaadin-maven-plugin in the build of container (a POM or a profile):
    pluginManagement first, then plugins, which Maven merges over it."""
    nodes = []
    for path in ("m:build/m:pluginManagement/m:plugins/m:plugin", "m:build/m:plugins/m:plugin"):
        for plugin in container.findall(path, NS):
            if text(plugin, "m:artifactId") == VAADIN_PLUGIN:
                configuration = plugin.find("m:configuration", NS)
                if configuration is not None:
                    nodes.append(configuration)
    return nodes


def frontend_layers(pom, module_pom, profile=None):
    """The POM parts whose properties and plugin configuration a module sees, in the order Maven
    applies them: the root POM, a profile of the root POM, the module, a profile of the module.
    profile is (owner, profile node) with owner "root" or "module", or None for no profile."""
    layers = [pom]
    if profile is not None and profile[0] == "root":
        layers.append(profile[1])
    layers.append(module_pom)
    if profile is not None and profile[0] == "module":
        layers.append(profile[1])
    return layers


def frontend_configuration(pom, module_pom, profile=None):
    """The plugin configuration a module sees: the root POM's, overridden by the module's own, and
    by the profile when one is given (SC163: a profile can switch ciBuild off just as well)."""
    layers = frontend_layers(pom, module_pom, profile)
    properties = {}
    for source in layers:
        for node in source.findall("m:properties/*", NS):
            properties[node.tag.split("}")[-1]] = (node.text or "").strip()
    values = {}
    for source in layers:
        for configuration in vaadin_configurations(source):
            for node in configuration:
                values[node.tag.split("}")[-1]] = (node.text or "").strip()
    return {key: PROPERTY.sub(lambda match: properties.get(match.group(1), match.group(0)), value)
            for key, value in values.items()}


def profiles(pom, module_pom):
    """Every profile of the root POM and of the module, as (owner, profile node, id)."""
    found = []
    for owner, source in (("root", pom), ("module", module_pom)):
        for profile in source.findall("m:profiles/m:profile", NS):
            found.append((owner, profile, text(profile, "m:id") or "(no id)"))
    return found


def configuration_problems(module, configuration):
    problems = []
    for flag in FRONTEND_FLAGS:
        if configuration.get(flag) != "true":
            problems.append(f"{module}: {VAADIN_PLUGIN} does not set {flag} to true")
    for value in FRONTEND_VALUES:
        if not configuration.get(value) or PROPERTY.search(configuration[value]):
            problems.append(f"{module}: {VAADIN_PLUGIN} sets no {value}")
    return problems


def tracked(root, path):
    result = subprocess.run(["git", "-C", str(root), "ls-files", "--error-unmatch", "--", path],
                            capture_output=True, text=True)
    return result.returncode == 0


def check_frontend(pom, root=ROOT):
    problems = []
    frontend_modules = []
    for module in modules(pom):
        module_pom = parse(root / module / "pom.xml")
        if not binds_build_frontend(module_pom):
            continue
        frontend_modules.append(module)
        base = configuration_problems(module, frontend_configuration(pom, module_pom))
        problems.extend(base)
        for owner, profile, identifier in profiles(pom, module_pom):
            # Only what the profile breaks: a problem of the base configuration is reported once.
            for problem in configuration_problems(module, frontend_configuration(pom, module_pom, (owner, profile))):
                if problem not in base:
                    problems.append(f"{problem} (profile {identifier} of the {owner} POM)")
        for name in FRONTEND_FILES:
            if not tracked(root, f"{module}/{name}"):
                problems.append(f"{module}: {name} is not committed")
    if problems:
        print(f"Vaadin frontend builds are not pinned ({len(frontend_modules)} modules run {BUILD_FRONTEND}):")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    print(f"Vaadin frontend builds pinned: {len(frontend_modules)} modules with committed lockfiles, "
          f"ciBuild, nodeVersion and requireHomeNodeExec")
    return 0


def main(arguments):
    root = ROOT
    if len(arguments) == 3 and arguments[0] == "--root":
        root = Path(arguments[1]).resolve()
        arguments = arguments[2:]
    if len(arguments) != 1:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    command = arguments[0]
    pom = root_pom(root)
    if command == "version":
        print(version(pom))
    elif command == "libraries":
        print("\n".join(libraries(pom)))
    elif command == "demos":
        print("\n".join(demos(pom)))
    elif command == "timestamp":
        print(timestamp(pom) or "")
    elif command == "check-bom":
        return check_bom(pom, root)
    elif command == "check-frontend":
        return check_frontend(pom, root)
    else:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
