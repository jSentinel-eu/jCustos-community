#!/usr/bin/env bash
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
# Mutation testing with PIT over the library modules of the community edition
# (security analysis 2026-11-10, SA44-F). .forgejo/workflows/mutation.yml runs
# it once a night; it is not part of scripts/gate.sh and not a required check,
# because a run over all modules takes hours.
#
# Three steps:
#   1. ./mvnw install -DskipTests for the selected modules and the modules they
#      need (by default every module but the demos and the test-only modules):
#      compiles main and test classes, installs the upstream SNAPSHOTs.
#   2. org.pitest:pitest-maven:mutationCoverage on the selected modules, each
#      against its own classes (pitest-prod-classes in pom.xml). A module
#      without tests reports no mutation and does not fail the run.
#   3. scripts/pit-summary.py: one line per module, and failure when PIT
#      mutated no class under eu.jsentinel. or a class outside it - the target
#      pointed at a package that no longer existed until 00.84.00, and every
#      run passed without mutating anything.
#      A module with test sources in which PIT mutated no class is a WARN
#      line, not a failure: the total decides.
#
# Usage:
#   scripts/mutation.sh [<module>...]
#
#   <module>   Module directories to mutate (default: every library module,
#              scripts/lib/reactor.py libraries). The reports stay in
#              <module>/target/pit-reports (HTML and mutations.xml).
#
# Exit codes: those of scripts/pit-summary.py (0 passed, 1 failed, 2 PIT
# produced no report), 1 when a Maven step fails, 64 usage.
set -uo pipefail

# shellcheck source=scripts/lib/release-common.sh
. "$(cd "$(dirname "$0")" && pwd)/lib/release-common.sh"

case "${1:-}" in
-h | --help)
  sed -n '/^# Usage:/,/^#              <module>\/target/p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
  ;;
-*)
  sed -n '/^# Usage:/,/^#              <module>\/target/p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 64
  ;;
esac

jc_require_tools python3 java
cd "$JC_REPO_ROOT" || exit 1

if [ $# -gt 0 ]; then
  MODULES=$(printf '%s\n' "$@")
  SELECTION=$(printf '%s\n' "$MODULES" | paste -s -d, -)
  INSTALL=(-pl "$SELECTION" -am)
else
  # All libraries: the demos are taken out instead of the libraries named, as in the release
  # scripts - Maven 4 expands the root project, an aggregator, to all of its modules.
  MODULES=$(jc_reactor libraries)
  SELECTION=$(jc_demo_exclusions)
  INSTALL=(-pl "$SELECTION")
fi
for module in $MODULES; do
  [ -f "$module/pom.xml" ] || {
    printf 'ERROR: %s is not a module of this reactor\n' "$module" >&2
    exit 64
  }
done
# A report left by an earlier run must not stand in for one this run did not write.
for module in $MODULES; do
  rm -rf "$module/target/pit-reports"
done

jc_say "mutation testing of $(printf '%s\n' "$MODULES" | grep -c .) module(s), version $(jc_reactor version), commit $(jc_head_commit)"
./mvnw -B -fae "${INSTALL[@]}" -DskipTests install || {
  jc_say "ERROR: the build before the mutation run failed"
  exit 1
}
# -DskipTests must not reach this invocation: pitest-maven honours it and would skip every module.
./mvnw -B -fae -pl "$SELECTION" -DfailWhenNoMutations=false org.pitest:pitest-maven:mutationCoverage || {
  jc_say "ERROR: the mutation run failed (see the PIT output above)"
  # shellcheck disable=SC2086 # one module directory per word
  python3 -I scripts/pit-summary.py --root "$JC_REPO_ROOT" $MODULES
  exit 1
}
# shellcheck disable=SC2086 # one module directory per word
python3 -I scripts/pit-summary.py --root "$JC_REPO_ROOT" $MODULES
