#!/usr/bin/env bash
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
# The verification gate of the community edition: one command that runs what a
# commit has to pass before it is released (security analysis 2026-11-10,
# SA44). It needs no credentials and changes nothing outside target
# directories and its own log directory. .forgejo/workflows/verify.yml runs the
# same script on push, pull request and nightly; until a runner executes it as
# a required check of develop, this script, run by the maintainer, is the
# binding gate. Mutation testing is not a stage: scripts/mutation.sh, nightly
# in .forgejo/workflows/mutation.yml.
#
# Stages, in this order; all of them run even if an earlier one fails:
#
#   preflight        shell and Python syntax of scripts/, the tests of the
#                    Python scripts (scripts/tests), the Maven wrapper pins
#                    its download, the installed Maven distribution that
#                    ./mvnw runs equals .mvn/wrapper/maven-distribution.sha256
#                    and a wrapper of the umbrella directory pins the same
#                    distribution (scripts/maven-distribution.py, SC167), no
#                    POM, .mvn file, MAVEN_ARGS or MAVEN_OPTS switches an
#                    enforcer rule off (scripts/enforcer-evidence.py config,
#                    SC164), SECURITY.md has its sections and marks the
#                    reactor's minor line as the supported one (on a
#                    maintenance line: as receiving critical fixes, next to
#                    one newer supported line; scripts/security-policy.py,
#                    SA45), SECURITY.md, README.md and
#                    docs/security/release-verification.md name the release
#                    key pinned in scripts/lib/release-common.sh (the same
#                    script, SA42), the operator documents (docs/security,
#                    SECURITY.md, FEATURES.md) name no jSentinel-era module,
#                    type or package and only tests, classes, pages and the
#                    release key that exist (scripts/docs-references.py,
#                    SC174), the reverse-proxy guide still shows the nginx
#                    X-Forwarded-For line
#                    (SB27) and, under Topology B, all nine headers of Jetty's
#                    ForwardedRequestCustomizer with the four nginx lines
#                    that were missing (SC185), every skill text that recommends
#                    trustedProxies(...) states the append-or-replace
#                    precondition and points to it (SC117), no tracked file
#                    is covered by .gitignore, every
#                    Claude Code skill is written for the reactor's version
#                    (scripts/install-skills.sh --check-versions, SB35), the
#                    Forgejo workflows exist and keep their rules: no action,
#                    images pinned by digest, read-only permissions, a timeout
#                    per job, no expression in a script, the job token named
#                    only in a step that does not build and unset at the start
#                    of every script, the build started with exec
#                    (scripts/workflow-policy.py, SA44-F), no curl command of
#                    scripts/ hands a credential over as an argument (--user,
#                    -u, CENTRAL_PASSWORD; SC156), no script of scripts/
#                    names a fixed path in a shared temporary directory
#                    outside mktemp (SC160), and the legacy ClickUp download
#                    script and its snapshots stay out of this public
#                    repository (SC161). Reports WARN while
#                    decisions
#                    of the maintainer are still open in the published
#                    documents (contact address, release key and so on)
#   secrets          no tracked file carries a private key, an access token,
#                    credentials in a URL or a Maven settings file, and none
#                    is larger than 1 MiB (scripts/secret-scan.py, SA45; the
#                    accepted findings are in scripts/secret-scan-allowlist.txt)
#   definitions      the rules consolidated in 00.84.00 (ER31) have one
#                    definition each in the library sources: the https and
#                    loopback rule, the dev flag, the JOSE segment counter and
#                    the JSON reader (scripts/single-definitions.py)
#   skills           informative: the jcustos-* skills installed in
#                    ${CLAUDE_SKILLS_DIR:-$HOME/.claude/skills} match this
#                    checkout (scripts/install-skills.sh --check, SB35). WARN
#                    on a difference, because the installed copies belong to
#                    the workstation, not to the commit; the release scripts
#                    refuse to publish while they differ. SKIPPED when none
#                    is installed
#   bom              jCustos-bom has the reactor's version and output timestamp
#                    and manages exactly the publishable modules (the BOM has no
#                    parent, so Maven itself does not tie it to the reactor);
#                    the fixture modules (property jcustos.fixture) in test
#                    scope, every other entry without a scope (SC154)
#   build            clean reactor build with all tests (mvnw clean verify)
#   enforcer         the rules against vulnerable Jackson, Vaadin and Guava
#                    versions, foreign repositories, unversioned plugins,
#                    mocking frameworks, SNAPSHOT dependencies of a release and
#                    diverging dependency versions, the Maven version rule and
#                    the rules the modules add (ban-json-libraries and so on):
#                    every rule of these executions reported "passed" once in
#                    every project that inherits it; a skipped execution or a
#                    rule left out fails the stage (scripts/enforcer-evidence.py,
#                    SC164; the build runs with -Denforcer.ignoreCache=true)
#   sast             SpotBugs with FindSecBugs (-Pstatic-analysis) over the
#                    library modules: every one of them ran the spotbugs-gate
#                    check and none reported a finding that
#                    config/spotbugs/spotbugs-exclude.xml does not name (SA44)
#   consumer         a throw-away project that imports jCustos-bom and depends
#                    on jCustos-core, jCustos-rest, jCustos-vaadin and the two
#                    processors resolves against the artefacts installed from
#                    this commit, with the Maven wrapper and with Maven 3.9;
#                    the BOM manages jCustos artefacts only, the published
#                    parent names only the allowed repositories, and neither a
#                    Jackson version below the enforcer floors, nor an SLF4J
#                    provider, spotbugs-annotations or jsr305, nor a
#                    pre-release arrives; the parent manages
#                    com.svenruppert:core and functional-reactive with the
#                    SC032 exclusions; and a second consumer, with Log4j 2
#                    declared after the jCustos modules, writes an audit line
#                    through LoggingAuditSink that a real Log4j 2 configuration
#                    puts into a file, with SLF4J bound to Log4j and no second
#                    provider reported (scripts/consumer-probe.py, SA44,
#                    SC032). WARN when the two Maven versions resolve
#                    differently, or when no Maven 3.9 is available
#   sources          the build, the sast stage and the consumer install left
#                    every tracked file as it was (nine modules still run
#                    license:update-file-header, which rewrites sources instead
#                    of checking them)
#   frontend         whether a demo ran npm, and how. Binding once
#                    "reactor.py check-frontend" passes - every module that
#                    runs build-frontend has a committed package.json and
#                    package-lock.json and the plugin sets ciBuild,
#                    nodeVersion and requireHomeNodeExec -: FAIL when npm ran
#                    "npm install" instead of "npm ci". Until then WARN when
#                    npm ran at all, because Vite and its plugins then run as
#                    code in this account (SC163, decision SC163-D1; the
#                    release scripts leave the demos out)
#   sbom             a CycloneDX SBOM per library module and the aggregate
#   advisories       every third-party component of those SBOMs against OSV
#   licence-headers  informative: Java sources without the EUPL header
#   reproducibility  optional, slow: two builds in two directories give the
#                    same jars - the libraries and demo-standalone, the module
#                    whose jar carries wrappers generated from @Secured (SL122)
#
# Usage:
#   scripts/gate.sh [--offline] [--with-reproducibility]
#
#   --offline               Maven runs with -o and nothing asks the network.
#                           The CycloneDX plugin and the OSV scan need it, so
#                           sbom and advisories are reported as NOT RUN and
#                           the gate ends with exit code 2: usable while
#                           developing, not as a release gate.
#   --with-reproducibility  Adds the reproducibility stage.
#
#   JCUSTOS_GATE_DIR        Directory for the logs (default: a new temporary
#                           directory, printed at the start).
#   JCUSTOS_MAVEN3          Maven 3.9 command for the consumer stage (default:
#                           mvn on the PATH, if it is a 3.9).
#   JCUSTOS_PROBE_TAIL      Local repository the consumer stage reads
#                           third-party artefacts from (default:
#                           $HOME/.m2/repository, where the build put them).
#
# Exit codes:
#   0   every required stage passed
#   1   at least one stage failed
#   2   no stage failed, but a required stage did not run (incomplete)
#   64  usage
set -uo pipefail

# shellcheck source=scripts/lib/release-common.sh
. "$(cd "$(dirname "$0")" && pwd)/lib/release-common.sh"

OFFLINE=false
REPRODUCIBILITY=false
while [ $# -gt 0 ]; do
  case "$1" in
  --offline) OFFLINE=true ;;
  --with-reproducibility) REPRODUCIBILITY=true ;;
  -h | --help)
    sed -n '/^# Usage:/,/^#   64  usage/p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
    ;;
  *)
    sed -n '/^# Usage:/,/^#   64  usage/p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 64
    ;;
  esac
  shift
done

jc_require_tools git python3 shasum java
cd "$JC_REPO_ROOT" || exit 1

GATE_DIR="${JCUSTOS_GATE_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/jcustos-gate.XXXXXX")}"
mkdir -p "$GATE_DIR"
GATE_STARTED=$(date +%s)
VERSION=$(jc_reactor version)
LIBRARIES=$(jc_reactor libraries)
EXCEPTIONS="$JC_REPO_ROOT/scripts/osv-exceptions.txt"
REVERSE_PROXY_GUIDE="docs/security/deployment/reverse-proxy.md"

STAGE_NAMES=()
STAGE_RESULTS=()
STAGE_SECONDS=()
STAGE_DETAILS=()
STAGE_STARTED=0
DETAIL=""

begin() {
  STAGE_STARTED=$(date +%s)
  DETAIL=""
  printf '\n=== %s ===\n' "$1"
}
# record <name> <PASS|FAIL|NOT RUN|WARN|SKIPPED> <detail>
record() {
  STAGE_NAMES+=("$1")
  STAGE_RESULTS+=("$2")
  STAGE_SECONDS+=("$(($(date +%s) - STAGE_STARTED))")
  STAGE_DETAILS+=("$3")
  printf -- '--- %s: %s (%s)\n' "$1" "$2" "$3"
}

jc_say "jCustos community gate: version $VERSION, commit $(jc_head_commit)$(jc_tree_is_clean || printf ' with local changes')"
jc_say "Mode: $([ "$OFFLINE" = true ] && printf 'offline' || printf 'online'), logs in $GATE_DIR"
# SC158: the published documents are checked against the pinned key whatever the shell says.
jc_warn_fingerprint_source

# --- preflight ---------------------------------------------------------------
begin preflight
problems=0
for script in scripts/*.sh scripts/lib/*.sh scripts/hooks/*; do
  if ! bash -n "$script" 2>"$GATE_DIR/syntax.log"; then
    problems=$((problems + 1))
    jc_say "syntax error in $script:"
    cat "$GATE_DIR/syntax.log"
  fi
done
for script in scripts/*.py scripts/lib/*.py; do
  if ! python3 -c 'import ast, sys; ast.parse(open(sys.argv[1], encoding="utf-8").read(), sys.argv[1])' "$script" 2>"$GATE_DIR/syntax.log"; then
    problems=$((problems + 1))
    jc_say "syntax error in $script:"
    cat "$GATE_DIR/syntax.log"
  fi
done
# The script tests build throw-away repositories in a temporary directory; no network.
if ! python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests >"$GATE_DIR/script-tests.log" 2>&1; then
  problems=$((problems + 1))
  jc_say "tests of the Python scripts failed:"
  cat "$GATE_DIR/script-tests.log"
fi
if [ "$(grep -c -E '^distributionSha256Sum=[0-9a-f]{64}$' .mvn/wrapper/maven-wrapper.properties)" != 1 ]; then
  problems=$((problems + 1))
  jc_say ".mvn/wrapper/maven-wrapper.properties: distributionSha256Sum is missing or malformed"
fi
# SC167 (CWE-494): mvnw checks distributionSha256Sum only when it downloads; an installed
# distribution - put there by any wrapper with the same URL, the umbrella's included - is run
# unchecked. Compare it with the manifest before the first build. On a machine without it, the
# wrapper installs it first, and a fresh download is checked against the checksum.
if [ ! -d "$(python3 -I scripts/maven-distribution.py home)" ] && [ "$OFFLINE" != true ]; then
  jc_say "installing the Maven distribution through the wrapper (checked against distributionSha256Sum)"
  ./mvnw -B --version >"$GATE_DIR/maven-install.log" 2>&1 || cat "$GATE_DIR/maven-install.log"
fi
if ! python3 -I scripts/maven-distribution.py check --umbrella "$JC_REPO_ROOT/.." >"$GATE_DIR/maven-distribution.log" 2>&1; then
  problems=$((problems + 1))
  cat "$GATE_DIR/maven-distribution.log"
fi
# SC164 (CWE-693): enforcer.skip and its siblings switch the rules off while Maven still prints
# the execution's header line; no POM, .mvn file or variable of this run may name them.
if ! python3 -I scripts/enforcer-evidence.py config >"$GATE_DIR/enforcer-config.log" 2>&1; then
  problems=$((problems + 1))
  cat "$GATE_DIR/enforcer-config.log"
fi
# SA44-F: the rules of the CI workflows, which a later edit could otherwise drop unnoticed.
if ! python3 -I scripts/workflow-policy.py --require verify.yml --require mutation.yml \
  --require dependency-updates.yml --allow-secret GITHUB_TOKEN >"$GATE_DIR/workflow-policy.log" 2>&1; then
  problems=$((problems + 1))
  cat "$GATE_DIR/workflow-policy.log"
fi
if [ -f SECURITY.md ]; then
  # SA45: the sections, and a supported-versions table that is current for this reactor's minor line.
  # SA42: SECURITY.md, README.md and the verification guide name the pinned release key.
  if ! jc_security_policy "$VERSION" >"$GATE_DIR/security-policy.log" 2>&1; then
    problems=$((problems + 1))
    cat "$GATE_DIR/security-policy.log"
  fi
  open_decisions=$(jc_open_decisions | wc -l | tr -d ' ')
else
  problems=$((problems + 1))
  open_decisions=0
  jc_say "SECURITY.md is missing"
fi
# SC174 (CWE-1059): a checklist or playbook that names a module, test or class that no longer
# exists is ticked off although nothing was checked - the FIPS checklist searched for
# jSentinel-crypto-bc while jCustos-crypto-bc was on the classpath.
if ! python3 -I scripts/docs-references.py >"$GATE_DIR/docs-references.log" 2>&1; then
  problems=$((problems + 1))
  cat "$GATE_DIR/docs-references.log"
fi
# SB27 (CWE-348): nginx passes a client's X-Forwarded-For on unchanged unless the configuration
# sets it, and the trusted-proxy resolver then returns the address the client chose. The guide
# must keep showing the directive, so that a rewrite of the page cannot drop it unnoticed.
if ! grep -q -E '^[[:space:]]*proxy_set_header X-Forwarded-For ' "$REVERSE_PROXY_GUIDE" 2>/dev/null; then
  problems=$((problems + 1))
  jc_say "$REVERSE_PROXY_GUIDE: the nginx line 'proxy_set_header X-Forwarded-For ...' is missing (SB27)"
fi
# SC185 (CWE-348, CWE-807): in Topology B Jetty's ForwardedRequestCustomizer takes address, host,
# port, scheme and isSecure() from nine headers; the guide named four, so behind nginx a client
# chose the host of reset links and made plain HTTP look like TLS. The Topology B section must
# keep naming all nine, and its nginx fragment must keep setting or removing the four it lacked.
# ForwardedCustomizerTopologyHttpTest (jCustos-architecture-it) applies the fragments to a real
# Jetty; this check keeps the text from losing them in a rewrite without a build.
topology_b=$(awk '/^### Topology B/ { inside = 1; print; next } /^### / { inside = 0 } inside' \
  "$REVERSE_PROXY_GUIDE" 2>/dev/null)
for header in Forwarded X-Forwarded-For X-Forwarded-Host X-Forwarded-Server X-Forwarded-Port \
  X-Forwarded-Proto X-Proxied-Https Proxy-auth-cert Proxy-ssl-id; do
  if ! printf '%s\n' "$topology_b" | grep -q -F "\`$header\`"; then
    problems=$((problems + 1))
    jc_say "$REVERSE_PROXY_GUIDE: Topology B does not name the customizer header $header (SC185)"
  fi
done
for header in X-Forwarded-Host X-Forwarded-Proto Proxy-auth-cert Proxy-ssl-id; do
  if ! printf '%s\n' "$topology_b" | grep -q -E "^[[:space:]]*proxy_set_header $header "; then
    problems=$((problems + 1))
    jc_say "$REVERSE_PROXY_GUIDE: the Topology B nginx line 'proxy_set_header $header ...' is missing (SC185)"
  fi
done
# SC117 (SB27, CWE-348): a skill text or template that recommends trustedProxies(...) must name
# the append-or-replace precondition and point to the guide; the guide alone is not read by
# someone who follows a skill.
for skill_file in docs/skills/claude/*/SKILL.md docs/skills/claude/*/references/*.tmpl; do
  [ -f "$skill_file" ] || continue
  grep -q -F -e 'trustedProxies(' -e 'TRUSTED_PROXIES_PROPERTY} (SB37)' "$skill_file" || continue
  if ! grep -q -F "$(basename "$REVERSE_PROXY_GUIDE")" "$skill_file"; then
    problems=$((problems + 1))
    jc_say "$skill_file: recommends trustedProxies(...) without pointing to $REVERSE_PROXY_GUIDE (SC117)"
  fi
  if ! { grep -q -F 'X-Forwarded-For' "$skill_file" && grep -q -F 'append' "$skill_file" \
    && grep -q -F 'replace' "$skill_file"; }; then
    problems=$((problems + 1))
    jc_say "$skill_file: recommends trustedProxies(...) without the append-or-replace precondition (SC117)"
  fi
done
# SC156 (CWE-214): a credential in the argument list of curl can be read by every local user
# while the process starts. The scripts print and run curl commands; none may pass one that way.
credential_arguments=$(jc_credentials_on_command_line scripts/*.sh scripts/lib/*.sh)
if [ -n "$credential_arguments" ]; then
  problems=$((problems + 1))
  jc_say "curl commands that pass a credential as an argument (SC156):"
  printf '%s\n' "$credential_arguments"
fi
# SC160 (CWE-377, CWE-59): a fixed name in a shared temporary directory can be created, or linked
# elsewhere, by another local user before the script writes to it; every script uses mktemp.
fixed_temporary_names=$(jc_fixed_temporary_names scripts/*.sh scripts/lib/*.sh)
if [ -n "$fixed_temporary_names" ]; then
  problems=$((problems + 1))
  jc_say "fixed names in a shared temporary directory, outside mktemp (SC160):"
  printf '%s\n' "$fixed_temporary_names"
fi
# SC161 (CWE-538): ClickUp snapshots hold internal plans and audit prompts, private material that
# belongs in the umbrella repository; this repository is mirrored publicly.
if [ -n "$(git ls-files scripts/download-clickup-prompts.py)" ]; then
  problems=$((problems + 1))
  jc_say "scripts/download-clickup-prompts.py is tracked; it does not belong in this public repository (SC161)"
fi
if ! git check-ignore -q --no-index docs/clickup-snapshot/PLAN.md; then
  problems=$((problems + 1))
  jc_say ".gitignore does not cover docs/clickup-snapshot/ (SC161)"
fi
if [ -n "$(git ls-files docs/clickup-snapshot)" ]; then
  problems=$((problems + 1))
  jc_say "files below docs/clickup-snapshot/ are tracked (SC161)"
fi
# SB35 (CWE-1104): a skill names the jCustos release it is written for, and step 0 of every skill
# compares that with the project. A version mark the bump of the release window missed would
# make a current skill refuse current projects, or an old one pass as current.
if ! scripts/install-skills.sh --check-versions >"$GATE_DIR/skill-versions.log" 2>&1; then
  problems=$((problems + 1))
  cat "$GATE_DIR/skill-versions.log"
fi
ignored_but_tracked=$(git ls-files -ci --exclude-standard | wc -l | tr -d ' ')
if [ "$ignored_but_tracked" != 0 ]; then
  problems=$((problems + 1))
  jc_say "$ignored_but_tracked tracked file(s) are covered by .gitignore:"
  git ls-files -ci --exclude-standard | head -20
fi
DETAIL="scripts parse and their tests pass, wrapper checksum set, installed Maven distribution matches its manifest, nothing switches an enforcer rule off, SECURITY.md complete and current for ${VERSION%-SNAPSHOT}, published release key matches the pinned one, operator documents name existing modules, tests, classes and pages, reverse-proxy guide shows the nginx X-Forwarded-For line and all nine Topology B headers, skills written for ${VERSION%-SNAPSHOT}, workflows conform, no credential on a curl command line, no fixed temporary name, no ClickUp snapshot"
if [ "$problems" != 0 ]; then
  record preflight FAIL "$problems problem(s), see above"
elif [ "$open_decisions" != 0 ]; then
  # Not a defect of the commit, so the gate does not fail on it; the release
  # scripts do, because a release must not publish a policy with blanks.
  jc_open_decisions
  record preflight WARN "$DETAIL; $open_decisions maintainer decision(s) still open, which blocks a release"
else
  record preflight PASS "$DETAIL"
fi

# --- secrets -----------------------------------------------------------------
begin secrets
# SA45 (CWE-538, CWE-798): a credential committed by mistake is published with the sources jar
# and the mirror; a large binary is usually a build output or a dump that does not belong here.
# Tracked files of the working tree only; the history and binary content are not read.
python3 -I scripts/secret-scan.py | tee "$GATE_DIR/secrets.log"
case "${PIPESTATUS[0]}" in
0) record secrets PASS "$(tail -1 "$GATE_DIR/secrets.log")" ;;
1) record secrets FAIL "$(tail -1 "$GATE_DIR/secrets.log"); see above" ;;
*) record secrets "NOT RUN" "$(tail -1 "$GATE_DIR/secrets.log")" ;;
esac

# --- definitions -------------------------------------------------------------
begin definitions
# ER31 (JS-SEC-098, CWE-1041): a second copy of a security rule drifts from the first; every
# hardening has to find all of them. Source search only, no build needed.
python3 scripts/single-definitions.py | tee "$GATE_DIR/definitions.log"
if [ "${PIPESTATUS[0]}" = 0 ]; then
  record definitions PASS "$(tail -1 "$GATE_DIR/definitions.log")"
else
  record definitions FAIL "$(tail -1 "$GATE_DIR/definitions.log"); see above"
fi

# --- skills (informative) --------------------------------------------------------
begin skills
# SB35 (CWE-1104): copies of the skills installed before 00.84.00 kept rendering the defects
# 00.84.00 fixed, and nothing noticed. The installed copies are workstation state, so a
# difference is a warning here; deploy-jsentinel.sh and clean-bundle-for-central.sh refuse.
SKILLS_DIR="$(jc_skills_dir)"
installed_skills=$(jc_installed_skill_count)
if [ "$installed_skills" = 0 ]; then
  record skills SKIPPED "no jcustos-* skill installed in ${SKILLS_DIR:-(no skill directory)}"
elif scripts/install-skills.sh --check >"$GATE_DIR/skills.log" 2>&1; then
  record skills PASS "the $installed_skills jcustos-* skill(s) in $SKILLS_DIR match this checkout"
else
  grep -v '^  \[ok\]' "$GATE_DIR/skills.log"
  record skills WARN "jcustos-* skills in $SKILLS_DIR differ from this checkout; scripts/install-skills.sh replaces them, the release scripts refuse until then"
fi

# --- bom -----------------------------------------------------------------------
begin bom
if DETAIL=$(jc_reactor check-bom); then
  record bom PASS "$DETAIL"
else
  printf '%s\n' "$DETAIL"
  record bom FAIL "jCustos-bom does not match the reactor"
fi

# --- build -------------------------------------------------------------------
begin build
git status --porcelain --untracked-files=all >"$GATE_DIR/tree-before.txt"
git diff HEAD | shasum -a 256 >>"$GATE_DIR/tree-before.txt"
# -Denforcer.ignoreCache=true: requireMavenVersion has a cache id, and from the second project on
# the plugin serves it from the cache without reporting "passed" (SC164, enforcer stage below).
MAVEN=(./mvnw -B -V -fae -Denforcer.ignoreCache=true)
if [ "$OFFLINE" = true ]; then
  MAVEN+=(-o)
else
  MAVEN+=(-Psbom)
fi
MAVEN+=(clean verify)
jc_say "${MAVEN[*]}   (log: $GATE_DIR/build.log)"
"${MAVEN[@]}" >"$GATE_DIR/build.log" 2>&1
BUILD_STATUS=$?
TESTS=$(python3 - <<'PY'
import glob
import xml.etree.ElementTree as ET
totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
outcome_elements = {"failures": "failure", "errors": "error", "skipped": "skipped"}
modules = set()
# Count the test cases, not the testsuite attributes: Surefire writes a "tests"
# attribute that undercounts a class with @Nested tests (00.83.00: 14 for 18 cases).
for report in glob.glob("*/target/surefire-reports/TEST-*.xml"):
    root = ET.parse(report).getroot()
    modules.add(report.split("/", 1)[0])
    for case in root.iter("testcase"):
        totals["tests"] += 1
        for key, element in outcome_elements.items():
            if case.find(element) is not None:
                totals[key] += 1
print(f"{totals['tests']} tests in {len(modules)} modules, {totals['failures']} failures, "
      f"{totals['errors']} errors, {totals['skipped']} skipped")
PY
)
if [ "$BUILD_STATUS" = 0 ]; then
  record build PASS "$TESTS"
else
  grep -E '^\[ERROR\]' "$GATE_DIR/build.log" | head -30
  record build FAIL "mvnw ended with $BUILD_STATUS; $TESTS"
fi

# --- enforcer ----------------------------------------------------------------
begin enforcer
# SC164 (CWE-693): Maven prints the header line of an execution before the plugin runs, and a
# skipped execution prints nothing but "Skipping Rule Enforcement.". Counting header lines, as
# up to 00.86.00, passed rules that never ran. scripts/enforcer-evidence.py reads the
# executions from the POMs - every execution of the root POM in every project that inherits it
# (all but the BOM), and the executions of the modules (ban-json-libraries and so on) in their
# module - and requires each to report every one of its rules as "passed", exactly once.
python3 -I scripts/enforcer-evidence.py evidence --log "$GATE_DIR/build.log" >"$GATE_DIR/enforcer.log" 2>&1
evidence_status=$?
DETAIL=$(tail -1 "$GATE_DIR/enforcer.log")
if [ "$evidence_status" = 0 ] && [ "$BUILD_STATUS" = 0 ]; then
  record enforcer PASS "$DETAIL"
elif [ "$evidence_status" = 0 ]; then
  record enforcer FAIL "$DETAIL; the build failed, so a rule may be the reason"
else
  grep -v -x -F "$DETAIL" "$GATE_DIR/enforcer.log" | head -40
  record enforcer FAIL "$DETAIL"
fi

# --- sast ----------------------------------------------------------------------
begin sast
# SA44 (CWE-1053): the static-analysis profile existed, but nothing ran it, and 48 findings
# had accumulated unnoticed when this stage was added. The library modules only: the demos
# are not released. Runs after the build, so it compiles nothing new.
SAST_MODULES=$(printf '%s\n' $LIBRARIES | grep -v -x "$JC_BOM_ARTIFACT" | paste -sd, -)
SAST_EXPECTED=$(printf '%s\n' $LIBRARIES | grep -v -x "$JC_BOM_ARTIFACT" | grep -c .)
SAST=(./mvnw -B -fae)
[ "$OFFLINE" = true ] && SAST+=(-o)
SAST+=(-Pstatic-analysis -DskipTests -pl "$SAST_MODULES" verify)
jc_say "./mvnw -B -fae -Pstatic-analysis -DskipTests -pl <$SAST_EXPECTED library modules> verify   (log: $GATE_DIR/sast.log)"
"${SAST[@]}" >"$GATE_DIR/sast.log" 2>&1
SAST_STATUS=$?
sast_ran=$(grep -c -E '^\[INFO\] --- spotbugs:[^ ]+:check \(spotbugs-gate\) @ ' "$GATE_DIR/sast.log")
sast_findings=$(grep -c -E '^\[ERROR\] (High|Medium|Low): ' "$GATE_DIR/sast.log")
if [ "$SAST_STATUS" = 0 ] && [ "$sast_ran" -ge "$SAST_EXPECTED" ]; then
  record sast PASS "spotbugs-gate ran in $sast_ran of $SAST_EXPECTED library modules, no finding outside config/spotbugs/spotbugs-exclude.xml"
elif [ "$SAST_STATUS" = 0 ]; then
  record sast FAIL "spotbugs-gate ran in $sast_ran of $SAST_EXPECTED library modules only"
else
  grep -E '^\[ERROR\] (High|Medium|Low): |^\[ERROR\] Failed to execute goal' "$GATE_DIR/sast.log" | head -40
  record sast FAIL "mvnw ended with $SAST_STATUS; $sast_findings finding(s), see above"
fi

# --- consumer ------------------------------------------------------------------
begin consumer
# SA44 (remediation point 6): what a project that uses jCustos receives is decided by the
# published POMs, not by the reactor. The artefacts are installed into a throw-away local
# repository; third-party artefacts are read from the build's repository behind it.
PROBE="$GATE_DIR/consumer-probe"
rm -rf "$PROBE"
mkdir -p "$PROBE"
PROBE_TAIL="${JCUSTOS_PROBE_TAIL:-$HOME/.m2/repository}"
# SC032: the core, the two adapters most applications start from, and the processors, which a
# consumer may declare as an ordinary dependency instead of on the annotation processor path.
PROBE_MODULES=(jCustos-core jCustos-rest jCustos-vaadin jCustos-processor jCustos-propagation-processor)
PROBE_INSTALL=(./mvnw -B -q)
[ "$OFFLINE" = true ] && PROBE_INSTALL+=(-o)
PROBE_INSTALL+=("-Dmaven.repo.local=$PROBE/repo" "-Dmaven.repo.local.tail=$PROBE_TAIL"
  -DskipTests -pl "$JC_BOM_ARTIFACT,$(IFS=,; printf '%s' "${PROBE_MODULES[*]}")" -am install)
PROBE_MAVENS=(--maven "$JC_REPO_ROOT/mvnw")
MAVEN3="${JCUSTOS_MAVEN3:-}"
if [ -z "$MAVEN3" ] && command -v mvn >/dev/null 2>&1 && mvn -v 2>/dev/null | grep -q '^Apache Maven 3\.9\.'; then
  MAVEN3=mvn
fi
[ -n "$MAVEN3" ] && PROBE_MAVENS+=(--maven "$MAVEN3")
PROBE_ARGS=(--version "$VERSION" --repo "$PROBE/repo" --tail "$PROBE_TAIL" --work "$PROBE/work")
for module in "${PROBE_MODULES[@]}"; do PROBE_ARGS+=(--artifact "$module"); done
[ "$OFFLINE" = true ] && PROBE_ARGS+=(--offline)
if ! "${PROBE_INSTALL[@]}" >"$PROBE/install.log" 2>&1; then
  tail -20 "$PROBE/install.log"
  record consumer FAIL "installing jCustos-bom and ${PROBE_MODULES[*]} into $PROBE/repo failed"
else
  python3 -I scripts/consumer-probe.py "${PROBE_ARGS[@]}" "${PROBE_MAVENS[@]}" | tee "$GATE_DIR/consumer.log"
  probe_status=${PIPESTATUS[0]}
  probe_detail="$(tail -1 "$GATE_DIR/consumer.log")"
  [ -n "$MAVEN3" ] || probe_detail="$probe_detail; no Maven 3.9 found (set JCUSTOS_MAVEN3)"
  case "$probe_status" in
  0) if [ -n "$MAVEN3" ]; then record consumer PASS "$probe_detail"; else record consumer WARN "$probe_detail"; fi ;;
  3) record consumer WARN "$probe_detail" ;;
  1) record consumer FAIL "$probe_detail; see above" ;;
  *) record consumer "NOT RUN" "$probe_detail" ;;
  esac
fi

# --- sources -------------------------------------------------------------------
begin sources
git status --porcelain --untracked-files=all >"$GATE_DIR/tree-after.txt"
git diff HEAD | shasum -a 256 >>"$GATE_DIR/tree-after.txt"
if cmp -s "$GATE_DIR/tree-before.txt" "$GATE_DIR/tree-after.txt"; then
  record sources PASS "the build, the static analysis and the consumer install changed no tracked file and left no untracked one"
else
  diff "$GATE_DIR/tree-before.txt" "$GATE_DIR/tree-after.txt" | head -20
  record sources FAIL "the build, the static analysis or the consumer install modified the working tree (git status before and after differ)"
fi

# --- frontend ----------------------------------------------------------------------
begin frontend
# A Vaadin demo builds its own production bundle when src/main/bundles holds no
# current one, which is the case in every fresh checkout: npm and Vite run
# then, as code in this account, where the release key and the deploy
# credentials live. Without a committed package-lock.json the transitive npm
# packages are whatever the registry serves that day (SC163, SA43 step 2).
# Binding once every frontend module has a committed package.json and
# package-lock.json and the plugin sets ciBuild, nodeVersion and
# requireHomeNodeExec (reactor.py check-frontend): then "npm install" instead
# of "npm ci" fails the stage. Until then npm running at all is a WARN
# (decision SC163-D1: the maintainer creates the lockfiles once, in a
# controlled environment).
frontend_builds=$(grep -c -E '^\[INFO\] --- vaadin:[^ ]+:build-frontend ' "$GATE_DIR/build.log")
npm_runs=$(grep -c -E 'Running `npm (install|ci)`' "$GATE_DIR/build.log")
npm_installs=$(grep -c -E 'Running `npm install`' "$GATE_DIR/build.log")
lockfiles=$(git ls-files '*package-lock.json' | wc -l | tr -d ' ')
if jc_reactor check-frontend >"$GATE_DIR/check-frontend.log" 2>&1; then
  if [ "$npm_installs" != 0 ]; then
    record frontend FAIL "$npm_installs of $frontend_builds Vaadin frontend builds ran npm install instead of npm ci, although every frontend module is pinned (see $GATE_DIR/check-frontend.log)"
  else
    record frontend PASS "$frontend_builds Vaadin frontend builds pinned (lockfiles, ciBuild, nodeVersion); $npm_runs ran npm ci"
  fi
elif [ "$npm_runs" = 0 ]; then
  record frontend PASS "$frontend_builds Vaadin frontend builds, none ran npm (production bundles under src/main/bundles were current); not yet pinned, see $GATE_DIR/check-frontend.log (SC163-D1)"
else
  record frontend WARN "$npm_runs of $frontend_builds Vaadin frontend builds ran npm in this account, $lockfiles lockfile(s) committed, not pinned (reactor.py check-frontend: $(grep -c '^  - ' "$GATE_DIR/check-frontend.log" || true) finding(s); SC163, decision SC163-D1)"
fi

# --- sbom ----------------------------------------------------------------------
begin sbom
SBOMS=()
if [ "$OFFLINE" = true ]; then
  record sbom "NOT RUN" "offline: the CycloneDX plugin requires online mode"
else
  problems=0
  for module in $LIBRARIES; do
    [ "$module" = "$JC_BOM_ARTIFACT" ] && continue
    sbom="$module/target/CycloneDX-SBom.json"
    if [ ! -f "$sbom" ] || [ ! -f "$module/target/CycloneDX-SBom.xml" ]; then
      problems=$((problems + 1))
      jc_say "missing: $sbom (or its .xml)"
      continue
    fi
    SBOMS+=("$sbom")
  done
  if ! python3 - "$VERSION" target/CycloneDX-SBom.json ${SBOMS[@]+"${SBOMS[@]}"} <<'PY'; then
import json
import sys
version, aggregate_path, module_paths = sys.argv[1], sys.argv[2], sys.argv[3:]
problems = []

def load(path):
    try:
        with open(path, encoding="utf-8") as handle:
            bom = json.load(handle)
    except (OSError, ValueError) as error:
        problems.append(f"{path}: {error}")
        return None
    if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.6":
        problems.append(f"{path}: not a CycloneDX 1.6 document")
    return bom

modules = []
for path in module_paths:
    bom = load(path)
    if bom is None:
        continue
    component = bom.get("metadata", {}).get("component", {})
    module = path.split("/", 1)[0]
    modules.append(module)
    if component.get("name") != module or component.get("version") != version:
        problems.append(f"{path}: describes {component.get('name')} {component.get('version')}, "
                        f"expected {module} {version}")
aggregate = load(aggregate_path)
if aggregate is not None:
    listed = {c.get("name") for c in aggregate.get("components", [])
              if c.get("group") == "eu.jsentinel"}
    missing = sorted(set(modules) - listed)
    if missing:
        problems.append(f"{aggregate_path}: aggregate does not list {', '.join(missing)}")
for problem in problems:
    print(problem)
sys.exit(1 if problems else 0)
PY
    problems=$((problems + 1))
  fi
  if [ "$problems" = 0 ]; then
    record sbom PASS "${#SBOMS[@]} module SBOMs (CycloneDX 1.6, json and xml) and the aggregate in target/"
  else
    record sbom FAIL "$problems problem(s), see above"
  fi
fi

# --- advisories ----------------------------------------------------------------
begin advisories
if [ "$OFFLINE" = true ]; then
  record advisories "NOT RUN" "offline: the OSV database was not asked"
elif [ "${#SBOMS[@]}" = 0 ]; then
  record advisories "NOT RUN" "no SBOM to scan"
else
  python3 scripts/osv-scan.py --exceptions "$EXCEPTIONS" "${SBOMS[@]}" | tee "$GATE_DIR/osv.log"
  case "${PIPESTATUS[0]}" in
  0) record advisories PASS "$(tail -1 "$GATE_DIR/osv.log")" ;;
  1) record advisories FAIL "$(tail -1 "$GATE_DIR/osv.log")" ;;
  *) record advisories "NOT RUN" "$(tail -1 "$GATE_DIR/osv.log")" ;;
  esac
fi

# --- licence headers (informative) ---------------------------------------------
begin licence-headers
without=$(git ls-files -z '*.java' | xargs -0 grep -L 'Licensed under the EUPL' | wc -l | tr -d ' ')
total=$(git ls-files '*.java' | wc -l | tr -d ' ')
if [ "$without" = 0 ]; then
  record licence-headers PASS "all $total tracked Java files carry the EUPL header"
else
  record licence-headers WARN "$without of $total tracked Java files carry no EUPL header; informative, the build has no header check"
fi

# --- reproducibility (optional) --------------------------------------------------
begin reproducibility
if [ "$REPRODUCIBILITY" != true ]; then
  record reproducibility SKIPPED "not requested (--with-reproducibility)"
else
  REPRO="$GATE_DIR/reproducibility"
  REPRODUCIBLE_WRAPPER_MODULE=demo-standalone
  rm -rf "$REPRO"
  status=0
  for copy in first second; do
    mkdir -p "$REPRO/$copy"
    git ls-files -co --exclude-standard -z | python3 -c '
import os, shutil, sys
target = sys.argv[1]
for name in sys.stdin.buffer.read().split(b"\0"):
    name = name.decode()
    if name and os.path.isfile(name):
        destination = os.path.join(target, name)
        os.makedirs(os.path.dirname(destination), exist_ok=True)
        shutil.copy2(name, destination)
' "$REPRO/$copy"
    # SL122: the libraries contain no generated @Secured wrapper, so one demo that does stays
    # in the comparison - a time stamp returning to the wrappers would go unnoticed otherwise.
    REBUILD=(./mvnw -B -DskipTests -pl "$(jc_reactor demos | grep -vxF "$REPRODUCIBLE_WRAPPER_MODULE" | sed 's/^/!/' | paste -sd, -)")
    if [ "$OFFLINE" = true ]; then
      REBUILD+=(-o)
    else
      REBUILD+=(-Psbom)
    fi
    REBUILD+=(clean package)
    jc_say "build $copy: ${REBUILD[*]}   (log: $REPRO/$copy.log)"
    (cd "$REPRO/$copy" && "${REBUILD[@]}") >"$REPRO/$copy.log" 2>&1 || status=1
  done
  for copy in first second; do
    (cd "$REPRO/$copy" && find . -path '*/target/*' \( -name '*.jar' -o -name 'CycloneDX-SBom.*' \) -not -path '*/project-local-repo/*' -type f -exec shasum -a 256 {} + | sort -k 2) >"$REPRO/$copy.sha256"
  done
  compared=$(wc -l <"$REPRO/first.sha256" | tr -d ' ')
  if [ "$status" != 0 ]; then
    record reproducibility FAIL "a rebuild failed, see $REPRO/first.log and second.log"
  elif [ "$compared" = 0 ]; then
    record reproducibility FAIL "the rebuilds produced no artefact to compare"
  elif cmp -s "$REPRO/first.sha256" "$REPRO/second.sha256"; then
    record reproducibility PASS "$compared artefacts (jars$([ "$OFFLINE" = true ] || printf ' and SBOMs')) byte-identical in two builds from different directories"
  else
    diff "$REPRO/first.sha256" "$REPRO/second.sha256" | head -40
    record reproducibility FAIL "$(diff "$REPRO/first.sha256" "$REPRO/second.sha256" | grep -c '^<') of $compared artefacts differ between two builds"
  fi
fi

# --- summary -------------------------------------------------------------------
failed=0
incomplete=0
printf '\n=== summary: jCustos community %s, commit %s ===\n' "$VERSION" "$(jc_head_commit)"
printf '%-16s %-8s %6s  %s\n' stage result time detail
index=0
while [ "$index" -lt "${#STAGE_NAMES[@]}" ]; do
  printf '%-16s %-8s %5ss  %s\n' "${STAGE_NAMES[$index]}" "${STAGE_RESULTS[$index]}" "${STAGE_SECONDS[$index]}" "${STAGE_DETAILS[$index]}"
  case "${STAGE_RESULTS[$index]}" in
  FAIL) failed=$((failed + 1)) ;;
  "NOT RUN") incomplete=$((incomplete + 1)) ;;
  esac
  index=$((index + 1))
done
printf 'total %ss, logs in %s\n' "$(($(date +%s) - GATE_STARTED))" "$GATE_DIR"

if [ "$failed" != 0 ]; then
  printf 'GATE FAILED: %s stage(s) failed.\n' "$failed"
  exit 1
fi
if [ "$incomplete" != 0 ]; then
  printf 'GATE INCOMPLETE: nothing failed, but %s required stage(s) did not run. Not a release gate result.\n' "$incomplete"
  exit 2
fi
printf 'GATE PASSED.\n'
exit 0
