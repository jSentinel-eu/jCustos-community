# shellcheck shell=bash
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
# Shared by deploy-jsentinel.sh, clean-bundle-for-central.sh,
# build-relocation-bundle.sh and gate.sh. Sourced, never executed.
# Written for bash 3.2 (the bash of macOS): no mapfile, no associative arrays.

JC_REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
JC_GROUP_ID="eu.jsentinel"
JC_GROUP_PATH="eu/jsentinel"
JC_PARENT_ARTIFACT="jCustos-community-parent"
JC_BOM_ARTIFACT="jCustos-bom"
JC_RELEASES_URL="https://repo.jsentinel.eu/releases"
JC_SNAPSHOTS_URL="https://repo.jsentinel.eu/snapshots"

# ---------------------------------------------------------------------------
# Trust anchor for release signatures (security analysis 2026-11-10, SA42).
#
# The OpenPGP fingerprint of the key that signs jCustos releases: 40 hex
# digits, no spaces. The scripts sign with exactly this key (-Dgpg.keyname,
# gpg --local-user), refuse a release tag that is not signed with it, and
# refuse to bundle or to accept an upload whose signatures come from another
# key. Consumers compare against the same value; it is published in
# docs/security/release-verification.md, SECURITY.md and README.md, which the
# gate and the release scripts check against this value (jc_security_policy),
# and on https://jsentinel.eu/docs/release-verification/ and in
# https://jsentinel.eu/.well-known/security.txt, which have to be changed with
# it by hand.
#
# The key that signed 00.81.10 to 00.83.00 on Maven Central, pinned since
# 00.84.00 (decision SA42-D1, 2026-11-17). It stays the trust anchor until a
# dedicated release key is announced in SECURITY.md; that key replaces this
# value then.
JC_DEFAULT_RELEASE_KEY_FINGERPRINT="4CCCE751C38AD66AB1DC94D044A7EECD37010CF3"
# ---------------------------------------------------------------------------
# JCUSTOS_RELEASE_KEY_FINGERPRINT in the environment replaces the value above.
# Up to 00.86.00 it did so without a word, and every message of the run then
# called the foreign key "pinned" (SC158). Where the value comes from is kept:
# the runs that sign refuse a value from the environment
# (jc_require_tracked_release_key) - a new release key is introduced by
# changing JC_DEFAULT_RELEASE_KEY_FINGERPRINT in a commit -, and
# "deploy-jsentinel.sh --verify-published", which may check against another
# key, warns (jc_warn_fingerprint_source) and names the source.
JC_FINGERPRINT_FROM_ENVIRONMENT=false
if [ -n "${JCUSTOS_RELEASE_KEY_FINGERPRINT:-}" ]; then
  JC_FINGERPRINT_FROM_ENVIRONMENT=true
fi
JCUSTOS_RELEASE_KEY_FINGERPRINT="${JCUSTOS_RELEASE_KEY_FINGERPRINT:-$JC_DEFAULT_RELEASE_KEY_FINGERPRINT}"
JCUSTOS_RELEASE_KEY_FINGERPRINT=$(printf '%s' "$JCUSTOS_RELEASE_KEY_FINGERPRINT" | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]')

# In a dry run a failed check is recorded and the run goes on, so that one
# pass shows everything that stands between the working copy and a release.
# In a real run the first failed check ends the script.
JC_DRY_RUN=false
JC_CHECK_FAILURES=0

jc_say() { printf '%s\n' "$*"; }
jc_warn() { printf 'WARNING: %s\n' "$*" >&2; }
jc_die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}
jc_pass() { printf '  [ok]   %s\n' "$*"; }
jc_fail() {
  printf '  [FAIL] %s\n' "$*"
  JC_CHECK_FAILURES=$((JC_CHECK_FAILURES + 1))
  if [ "$JC_DRY_RUN" != true ]; then
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
  fi
}

jc_reactor() { python3 "$JC_REPO_ROOT/scripts/lib/reactor.py" "$@"; }

# --- build environment (security analysis 2026-12-22, SC157) -------------------

# Environment variables that hand options to Maven, to its JVM, to javac or to
# the wrapper's choice of Maven. None of them may reach a release build: what is
# built and signed has to follow from the tag alone. MAVEN_DEBUG_OPTS reaches
# the JVM command line even without --debug, MAVEN_MAIN_CLASS chooses the class
# the launcher starts; MAVEN_CONFIG is not read by the launcher of
# 4.0.0-rc-5, but by others. MAVEN_REPO_CENTRAL is read by
# conf/maven-system.properties of 4.0.0-rc-5 as maven.repo.central, the
# address of Central for everything resolved outside the project model, such as
# core extensions (SC162); jc_release_maven drops it like every variable that
# is not allow-listed, and the refusal makes a stale setting visible. Kept in
# step with BUILD_ENVIRONMENT of the enterprise scripts deploy-sensitive.sh and
# issue-licence.sh, whose test requires every name of this list.
JC_BUILD_ENVIRONMENT="MAVEN_OPTS MAVEN_ARGS MAVEN_DEBUG_OPTS MAVEN_MAIN_CLASS MAVEN_CONFIG JAVA_TOOL_OPTIONS JDK_JAVA_OPTIONS JDK_JAVAC_OPTIONS _JAVA_OPTIONS MVNW_REPOURL MAVEN_USER_HOME MAVEN_REPO_CENTRAL"

# The only variables a release build receives (jc_release_maven). A list of
# refused names is never complete; the allow-list closes the class. GNUPGHOME
# and GPG_TTY are for the signing, JAVA_HOME chooses the JDK the build runs
# with.
JC_RELEASE_ENVIRONMENT="PATH HOME LANG LC_ALL LC_CTYPE TZ TMPDIR GNUPGHOME GPG_TTY JAVA_HOME"

# Files of Maven's user configuration directory (maven.user.conf, which
# conf/maven-system.properties of 4.0.0-rc-5 sets to ${user.home}/.m2) that the
# launcher reads besides settings.xml: maven-system.properties,
# maven-user.properties and maven.properties are included as system and user
# properties - a user property works like a -D argument (maven.repo.local,
# maven.repo.local.tail, gpg.executable) -, extensions.xml loads core
# extensions, that is code, into the signing build, and toolchains.xml names
# the JDK programs that plugins with toolchain support run. env -i does not keep
# them out: Java takes user.home from the account database, not from HOME. A
# release is refused while one of them exists (decision SC157-D2); kept in step
# with USER_CONFIGURATION_FILES of the enterprise
# scripts/lib/release-environment.sh.
JC_USER_CONFIGURATION_FILES="extensions.xml maven-user.properties maven.properties maven-system.properties toolchains.xml"

# A fresh directory for the Maven distribution of a release build, set by
# jc_prepare_release_maven_home. The wrapper checks distributionSha256Sum only
# when it downloads; a distribution already unpacked under ~/.m2/wrapper/dists
# is run as it lies there (decision SC157-D1: a release build downloads it
# afresh into this directory).
JC_RELEASE_MAVEN_USER_HOME=""

# user.home of the JVM a release build runs with: the JDK of JAVA_HOME or PATH,
# started with the allow-listed environment of jc_release_maven. Prints nothing
# when the JDK cannot be started.
jc_release_user_home() {
  jc_release_maven "${JAVA_HOME:+$JAVA_HOME/bin/}java" -XshowSettings:properties -version 2>&1 |
    sed -n 's/^[[:space:]]*user\.home = //p' | head -1
}

# The directories Maven 4 may take as maven.user.conf, one per line: $HOME/.m2
# and, when it differs, ${user.home}/.m2 of the release JVM. Returns 1 when
# user.home cannot be determined.
jc_user_configuration_directories() {
  local user_home
  user_home=$(jc_release_user_home)
  if [ -n "${HOME:-}" ]; then
    printf '%s/.m2\n' "$HOME"
  fi
  [ -n "$user_home" ] || return 1
  if [ "$user_home" != "${HOME:-}" ]; then
    printf '%s/.m2\n' "$user_home"
  fi
  return 0
}

# Refuses every variable of JC_BUILD_ENVIRONMENT that is set and not empty,
# Maven arguments after "--" ($1: their number) and every file of
# JC_USER_CONFIGURATION_FILES in a user configuration directory. In a dry run
# the findings are reported and the run goes on.
jc_check_build_environment() {
  local extra="${1:-0}" variable outside=0 directories directory file
  for variable in $JC_BUILD_ENVIRONMENT; do
    if [ -n "${!variable:-}" ]; then
      outside=$((outside + 1))
      jc_fail "$variable is set; it would reach the release build from outside the tag (unset it)"
    fi
  done
  if [ "$extra" -gt 0 ]; then
    outside=$((outside + 1))
    jc_fail "Maven arguments after -- would reach the release build from outside the tag"
  fi
  if ! directories=$(jc_user_configuration_directories); then
    outside=$((outside + 1))
    jc_fail "cannot determine user.home of the JDK the release build runs with, so its Maven user configuration cannot be checked"
  fi
  while IFS= read -r directory; do
    [ -n "$directory" ] || continue
    for file in $JC_USER_CONFIGURATION_FILES; do
      if [ -e "$directory/$file" ] || [ -L "$directory/$file" ]; then
        outside=$((outside + 1))
        jc_fail "$directory/$file exists; Maven reads it into the release build from outside the tag (move it away for the release, SC157-D2)"
      fi
    done
  done <<EOF
$directories
EOF
  if [ "$outside" -eq 0 ]; then
    jc_pass "no Maven or JVM options from the environment, the command line or the Maven user configuration ($(printf '%s' "$directories" | paste -sd ',' - | sed 's/,/, /g'): no $(printf '%s' "$JC_USER_CONFIGURATION_FILES" | sed 's/ /, /g'))"
  fi
  return 0
}

# Creates the empty, private directory $1 for the Maven distribution of a
# release build and makes jc_release_maven hand it to the wrapper as
# MAVEN_USER_HOME. The wrapper then downloads the distribution and refuses it
# unless it matches distributionSha256Sum. ~/.m2/settings.xml and the local
# repository are not affected: Maven reads them from ${user.home}/.m2.
jc_prepare_release_maven_home() {
  local directory="$1"
  rm -rf "$directory"
  (umask 077 && mkdir -p "$directory") || jc_die "cannot create $directory"
  JC_RELEASE_MAVEN_USER_HOME="$directory"
}

# Runs "$@" - a release build - with the variables of JC_RELEASE_ENVIRONMENT
# that are set, MAVEN_SKIP_RC=true (the mvn launcher would otherwise source
# /usr/local/etc/mavenrc, /etc/mavenrc and ~/.mavenrc) and, after
# jc_prepare_release_maven_home, MAVEN_USER_HOME; nothing else of the caller's
# environment.
jc_release_maven() {
  local variable environment=()
  for variable in $JC_RELEASE_ENVIRONMENT; do
    if [ -n "${!variable:-}" ]; then
      environment+=("$variable=${!variable}")
    fi
  done
  if [ -n "$JC_RELEASE_MAVEN_USER_HOME" ]; then
    environment+=("MAVEN_USER_HOME=$JC_RELEASE_MAVEN_USER_HOME")
  fi
  env -i ${environment[@]+"${environment[@]}"} MAVEN_SKIP_RC=true "$@"
}

# One line for logs and the manifest: what the release build receives.
jc_release_environment_description() {
  local variable names=""
  for variable in $JC_RELEASE_ENVIRONMENT; do
    if [ -n "${!variable:-}" ]; then
      names="$names $variable"
    fi
  done
  printf 'env -i with%s, MAVEN_SKIP_RC=true; Maven distribution %s' "$names" \
    "$([ -n "$JC_RELEASE_MAVEN_USER_HOME" ] && printf 'downloaded afresh into %s and checked against distributionSha256Sum' "$JC_RELEASE_MAVEN_USER_HOME" || printf 'from ~/.m2/wrapper/dists')"
}

# The first line of "java -version" for the JDK a release build runs with.
jc_release_java_version() {
  "${JAVA_HOME:+$JAVA_HOME/bin/}java" -version 2>&1 | head -1
}

jc_require_tools() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null 2>&1 || jc_die "required tool not found: $tool"
  done
}

# Maven -pl argument that removes the demo modules from the reactor, and with
# them the test-only modules (directory ending in -it, see reactor.py). Selecting
# the libraries by name does not work for the root project: Maven 4 expands an
# aggregator to all of its modules, demos included.
jc_demo_exclusions() {
  jc_reactor demos | sed 's/^/!/' | paste -sd, -
}

jc_sha256() { shasum -a 256 "$1" | awk '{print $1}'; }

jc_file_size() { stat -f%z "$1" 2>/dev/null || stat -c%s "$1"; }

jc_write_checksums() {
  local file="$1"
  if command -v md5sum >/dev/null 2>&1; then
    md5sum "$file" | awk '{print $1}' >"$file.md5"
  else
    md5 -q "$file" >"$file.md5"
  fi
  shasum -a 1 "$file" | awk '{print $1}' >"$file.sha1"
  shasum -a 256 "$file" | awk '{print $1}' >"$file.sha256"
  shasum -a 512 "$file" | awk '{print $1}' >"$file.sha512"
}

# Reads the checksum files back and compares them with the file as it lies in
# the staging directory now. Returns 1 on the first mismatch.
jc_verify_checksums() {
  local file="$1" algorithm expected actual
  for algorithm in 1 256 512; do
    [ -f "$file.sha$algorithm" ] || return 1
    expected=$(cat "$file.sha$algorithm")
    actual=$(shasum -a "$algorithm" "$file" | awk '{print $1}')
    [ "$expected" = "$actual" ] || return 1
  done
  [ -f "$file.md5" ] || return 1
  return 0
}

# --- git state --------------------------------------------------------------

jc_git() { git -C "$JC_REPO_ROOT" "$@"; }

jc_head_commit() { jc_git rev-parse HEAD; }

jc_tree_is_clean() {
  [ -z "$(jc_git status --porcelain --untracked-files=normal)" ]
}

# Succeeds when the attributes file $1 is missing or holds nothing but blank
# lines and comments; prints the first other line otherwise.
jc_attributes_file_is_empty() {
  [ -f "$1" ] || return 0
  ! grep -v -m 1 -E '^[[:space:]]*(#|$)' "$1"
}

# git archive applies export-ignore and export-subst not only from the tag's
# own .gitattributes files but also from $GIT_DIR/info/attributes, from
# core.attributesFile and from the system-wide gitattributes file - none of
# them part of the tag, all of them able to drop files from the export or to
# rewrite them (SC159). jc_archive_tag switches the last two off; a non-empty
# info/attributes, which a script cannot switch off without changing the
# repository, is a failed check here.
jc_check_archive_attributes() {
  local tag="$1" info first
  info=$(jc_git rev-parse --git-path info/attributes) || jc_die "cannot locate info/attributes of $JC_REPO_ROOT"
  case "$info" in /*) ;; *) info="$JC_REPO_ROOT/$info" ;; esac
  if first=$(jc_attributes_file_is_empty "$info"); then
    jc_pass "no attributes from $info in the export of $tag"
  else
    jc_fail "$info sets attributes that git archive would apply to the export of $tag (\"$first\"); move it away"
  fi
}

# Writes "git archive" of tag $1 as a tar stream to stdout, with the attributes
# of the tag's own .gitattributes files and of info/attributes only (see
# jc_check_archive_attributes).
jc_archive_tag() {
  GIT_ATTR_NOSYSTEM=1 jc_git -c core.attributesFile=/dev/null archive --format=tar "$1"
}

# Fills the empty directory $2 with the sources a release build reads, and
# sets JC_SOURCE_DESCRIPTION. When the working tree is clean and HEAD is the
# commit of tag $1, that is "git archive" of the tag: ignored files of the
# working tree - key stores, .env files, stale resources, all of them ignored
# by .gitignore and therefore invisible to jc_tree_is_clean - cannot reach the
# build (SC159). Otherwise - reached in a dry run only, a real run has stopped
# at jc_check_clean_tree or jc_check_head_is_tag - the tracked and the
# untracked files that are not ignored are copied, so that a dry run before
# tagging still builds what the tag would hold and nothing that is ignored.
JC_SOURCE_DESCRIPTION=""

jc_export_release_source() {
  local tag="$1" target="$2" tag_commit
  tag_commit=$(jc_git rev-parse -q --verify "refs/tags/$tag^{commit}" 2>/dev/null || true)
  if jc_tree_is_clean && [ -n "$tag_commit" ] && [ "$tag_commit" = "$(jc_head_commit)" ]; then
    jc_check_archive_attributes "$tag"
    jc_archive_tag "$tag" | tar -x -C "$target" || jc_die "cannot export tag $tag into $target"
    JC_SOURCE_DESCRIPTION="git archive of tag $tag"
    return 0
  fi
  [ "$JC_DRY_RUN" = true ] || jc_die "the working tree is not a clean checkout of tag $tag; a release is built from the tag only"
  (cd "$JC_REPO_ROOT" && git ls-files -co --exclude-standard -z) |
    python3 -I -c '
import os, shutil, sys
source, target = sys.argv[1:3]
for name in sys.stdin.buffer.read().split(b"\0"):
    name = name.decode()
    path = os.path.join(source, name)
    if name and os.path.isfile(path):
        destination = os.path.join(target, name)
        os.makedirs(os.path.dirname(destination), exist_ok=True)
        shutil.copy2(path, destination)
' "$JC_REPO_ROOT" "$target" || jc_die "cannot copy the working tree into $target"
  JC_SOURCE_DESCRIPTION="WORKING TREE at $(jc_head_commit) without ignored files, not a clean checkout of tag $tag (not releasable)"
}

jc_check_release_version() {
  local version="$1"
  case "$version" in
  *-SNAPSHOT) jc_fail "version $version is a snapshot; a release needs a release version in every POM" ;;
  '') jc_fail "the root POM has no version" ;;
  *) jc_pass "version $version is a release version" ;;
  esac
}

jc_check_clean_tree() {
  if jc_tree_is_clean; then
    jc_pass "working tree is clean (no modified, staged or untracked files)"
  else
    jc_fail "working tree is not clean: $(jc_git status --porcelain --untracked-files=normal | wc -l | tr -d ' ') path(s) differ from HEAD"
  fi
}

jc_check_head_is_tag() {
  local tag="$1" tag_commit head
  head=$(jc_head_commit)
  tag_commit=$(jc_git rev-parse -q --verify "refs/tags/$tag^{commit}" 2>/dev/null || true)
  if [ -z "$tag_commit" ]; then
    jc_fail "tag $tag does not exist"
  elif [ "$tag_commit" != "$head" ]; then
    jc_fail "HEAD ($head) is not the commit of tag $tag ($tag_commit)"
  else
    jc_pass "HEAD is the commit of tag $tag ($head)"
  fi
}

jc_check_trust_anchor() {
  case "$JCUSTOS_RELEASE_KEY_FINGERPRINT" in
  '')
    jc_fail "no trust anchor: the fingerprint of the release signing key is not configured (scripts/lib/release-common.sh or JCUSTOS_RELEASE_KEY_FINGERPRINT)"
    ;;
  *[!0-9A-F]*)
    jc_fail "the configured release key fingerprint contains characters that are not hex digits"
    ;;
  *)
    if [ "${#JCUSTOS_RELEASE_KEY_FINGERPRINT}" -eq 40 ] || [ "${#JCUSTOS_RELEASE_KEY_FINGERPRINT}" -eq 64 ]; then
      if [ "$JC_FINGERPRINT_FROM_ENVIRONMENT" = true ]; then
        jc_pass "release signing key pinned: $JCUSTOS_RELEASE_KEY_FINGERPRINT (from JCUSTOS_RELEASE_KEY_FINGERPRINT, not from scripts/lib/release-common.sh)"
      else
        jc_pass "release signing key pinned: $JCUSTOS_RELEASE_KEY_FINGERPRINT"
      fi
    else
      jc_fail "the configured release key fingerprint has ${#JCUSTOS_RELEASE_KEY_FINGERPRINT} digits; expected 40 (or 64 for a v5 key)"
    fi
    ;;
  esac
}

# Where the trust anchor of this run comes from, for messages and the manifest.
jc_release_key_source() {
  if [ "$JC_FINGERPRINT_FROM_ENVIRONMENT" = true ]; then
    printf 'from JCUSTOS_RELEASE_KEY_FINGERPRINT, not from scripts/lib/release-common.sh'
  else
    printf 'pinned in scripts/lib/release-common.sh'
  fi
}

jc_release_key_description() {
  printf '%s (%s)' "${JCUSTOS_RELEASE_KEY_FINGERPRINT:-not configured}" "$(jc_release_key_source)"
}

# A block on stderr when the trust anchor comes from the environment, so that
# it is not lost in a long build log. Called at the start and at the end of a
# run; prints nothing for the pinned value.
jc_warn_fingerprint_source() {
  [ "$JC_FINGERPRINT_FROM_ENVIRONMENT" = true ] || return 0
  {
    printf '%s\n' '************************************************************************'
    printf 'WARNING: the release key fingerprint comes from the environment variable\n'
    printf 'WARNING: JCUSTOS_RELEASE_KEY_FINGERPRINT, not from scripts/lib/release-common.sh:\n'
    printf 'WARNING:   %s\n' "$JCUSTOS_RELEASE_KEY_FINGERPRINT"
    printf 'WARNING: the script pins %s\n' "$JC_DEFAULT_RELEASE_KEY_FINGERPRINT"
    printf 'WARNING: every signature of this run is checked against the value above.\n'
    printf '%s\n' '************************************************************************'
  } >&2
}

# A run that signs takes the release key from this file only (SC158, decision
# SC158-D1). Consumers verify against the published key; a release signed with
# another one is immutable on Maven Central and useless to them.
jc_require_tracked_release_key() {
  if [ "$JC_FINGERPRINT_FROM_ENVIRONMENT" = true ]; then
    jc_fail "JCUSTOS_RELEASE_KEY_FINGERPRINT is set ($JCUSTOS_RELEASE_KEY_FINGERPRINT); a run that signs takes the release key from scripts/lib/release-common.sh only ($JC_DEFAULT_RELEASE_KEY_FINGERPRINT). Unset it; a new release key is introduced by changing JC_DEFAULT_RELEASE_KEY_FINGERPRINT in a commit"
  else
    jc_pass "the release key is the one pinned in scripts/lib/release-common.sh"
  fi
}

# Prints the fingerprints gpg reports for a good signature: the key that made
# it and, last, its primary key - only when the status output holds exactly one
# signature, that signature is good (GOODSIG, and a VALIDSIG whose fingerprint
# carries the key id of GOODSIG) and no line reports a bad, unverifiable,
# expired or revoked signature or key (BADSIG, ERRSIG, EXPSIG, EXPKEYSIG,
# REVKEYSIG, NO_PUBKEY). Prints nothing otherwise, including for a file that
# carries more than one signature: GnuPG reports each signature of a file on
# its own (NEWSIG ... VALIDSIG) and emits VALIDSIG for every cryptographically
# valid one, revoked keys included, so a parser that kept one state for the
# whole output took the GOODSIG of another key in the keyring for the VALIDSIG
# of a revoked pinned key (SC165). An official artefact or tag carries exactly
# one signature. Older GnuPG versions send no NEWSIG before the first
# signature, so the results are counted as well. The enterprise edition keeps
# the same program as validsig_fingerprints in scripts/lib/release-trust.sh.
# The key id of GOODSIG is the low-order 64 bits of a v4 fingerprint (40 hex
# digits) but the high-order 64 bits of a v5 or v6 fingerprint (64 hex digits,
# RFC 9580 5.5.4); comparing the low-order end only rejected every signature
# of a v5 or v6 key although the trust anchor accepts its fingerprint (RF14).
jc_validsig_fingerprints() {
  awk '
    $1 != "[GNUPG:]" { next }
    $2 == "NEWSIG" { blocks++ }
    $2 == "GOODSIG" { results++; good++; goodkey = $3 }
    $2 == "BADSIG" || $2 == "ERRSIG" || $2 == "EXPSIG" || $2 == "EXPKEYSIG" || $2 == "REVKEYSIG" { results++; veto = 1 }
    $2 == "NO_PUBKEY" { veto = 1 }
    $2 == "VALIDSIG" { validsig++; signer = $3; primary = $NF }
    END {
      if (veto || blocks > 1 || results != 1 || good != 1 || validsig != 1 || signer == "") exit
      keyid = length(signer) == 64 ? substr(signer, 1, 16) : substr(signer, length(signer) - 15)
      if (goodkey != signer && goodkey != keyid) exit
      print signer
      print primary
    }
  '
}

jc_fingerprint_matches() {
  local fingerprints="$1"
  [ -n "$JCUSTOS_RELEASE_KEY_FINGERPRINT" ] || return 1
  grep -qx "$JCUSTOS_RELEASE_KEY_FINGERPRINT" <<<"$fingerprints"
}

# 0 when <signature> is a good signature over <file> made with the pinned key.
jc_signature_is_pinned() {
  local signature="$1" file="$2" fingerprints
  fingerprints=$(gpg --batch --status-fd 1 --verify "$signature" "$file" 2>/dev/null | jc_validsig_fingerprints || true)
  jc_fingerprint_matches "$fingerprints"
}

jc_check_tag_signature() {
  local tag="$1" fingerprints
  if [ "$(jc_git cat-file -t "refs/tags/$tag" 2>/dev/null || true)" != "tag" ]; then
    jc_fail "tag $tag is not an annotated tag, so it cannot carry a signature"
    return 0
  fi
  fingerprints=$(jc_git verify-tag --raw "$tag" 2>&1 | jc_validsig_fingerprints || true)
  if [ -z "$fingerprints" ]; then
    jc_fail "tag $tag carries no valid signature (create release tags with git tag -s)"
  elif jc_fingerprint_matches "$fingerprints"; then
    jc_pass "tag $tag is signed with the pinned release key"
  else
    jc_fail "tag $tag is signed, but not with the pinned release key (signed by $(printf '%s' "$fingerprints" | tail -1))"
  fi
}

# Places in the published policy documents that still wait for a decision of
# the maintainer, as "file:line: text". The marker is spelt out in the legend of
# SECURITY.md as well; the legend is followed by an ellipsis and does not count.
jc_open_decisions() {
  (cd "$JC_REPO_ROOT" && grep -n -E '<<TO BE DECIDED BY THE MAINTAINER: [A-Za-z]' \
    SECURITY.md docs/security/release-verification.md 2>/dev/null) || true
}

jc_check_no_open_decisions() {
  local open
  open=$(jc_open_decisions | wc -l | tr -d ' ')
  if [ "$open" = 0 ]; then
    jc_pass "SECURITY.md and the release verification page have no open decision"
  else
    jc_fail "$open decision(s) of the maintainer are still open in SECURITY.md / docs/security/release-verification.md (<<TO BE DECIDED BY THE MAINTAINER: ...>>)"
  fi
}

# --- security policy and secret scan (security analysis 2026-11-10, SA45) --------

# The sections SECURITY.md must have, one per line.
JC_SECURITY_SECTIONS="Reporting a vulnerability
What to include
What to expect
Coordinated disclosure
Scope
Supported versions
Verifying a release"

# The documents besides SECURITY.md that publish the fingerprint of the release
# signing key, relative to the repository root, one per line (SA42).
JC_RELEASE_KEY_DOCUMENTS="README.md
docs/security/release-verification.md"

# Runs scripts/security-policy.py on SECURITY.md for version $1: the sections
# above are present and "Supported versions" marks exactly the minor line of $1
# as supported, or, for a critical fix of an older line, marks that line as
# receiving critical fixes and exactly one newer line as supported. Up to
# 00.86.00 nothing compared the table with the release:
# 00.85.00 was published with a policy that called it unsupported.
# SECURITY.md and every document in JC_RELEASE_KEY_DOCUMENTS also have to name
# $JC_DEFAULT_RELEASE_KEY_FINGERPRINT, the key the scripts sign with and verify
# against (SA42): up to 00.86.00 nothing tied the published trust anchor to the
# pinned value, so a change of either went unnoticed. The pinned value, not a
# JCUSTOS_RELEASE_KEY_FINGERPRINT from the environment, which would have made
# the documents agree with whatever key the shell named (SC158). Prints the
# script's output; succeeds when every document passes.
jc_security_policy() {
  local version="$1" section document status=0 arguments=()
  while IFS= read -r section; do
    arguments+=(--section "$section")
  done <<EOF
$JC_SECURITY_SECTIONS
EOF
  python3 -I "$JC_REPO_ROOT/scripts/security-policy.py" "$JC_REPO_ROOT/SECURITY.md" --version "$version" \
    --release-key "$JC_DEFAULT_RELEASE_KEY_FINGERPRINT" "${arguments[@]}" || status=1
  while IFS= read -r document; do
    python3 -I "$JC_REPO_ROOT/scripts/security-policy.py" "$JC_REPO_ROOT/$document" \
      --release-key "$JC_DEFAULT_RELEASE_KEY_FINGERPRINT" || status=1
  done <<EOF
$JC_RELEASE_KEY_DOCUMENTS
EOF
  return "$status"
}

jc_check_security_policy() {
  local output
  if output=$(jc_security_policy "$1" 2>&1); then
    jc_pass "SECURITY.md has its sections and a supported-versions table that is current for $1; it, README.md and docs/security/release-verification.md name the release key $JC_DEFAULT_RELEASE_KEY_FINGERPRINT"
  else
    jc_fail "SECURITY.md is incomplete or not current for $1, or a document does not name the release key: $(printf '%s' "$output" | paste -sd ';' -)"
  fi
}

# Runs scripts/secret-scan.py over the tracked files of the repository (tokens,
# private keys, credentials in URLs and settings files, files over 1 MiB). A
# release publishes a sources jar of every module, so what the scan finds would
# leave with it.
jc_check_secret_scan() {
  local output
  if output=$(python3 -I "$JC_REPO_ROOT/scripts/secret-scan.py" --repo "$JC_REPO_ROOT" 2>&1); then
    jc_pass "$(printf '%s' "$output" | tail -1)"
  else
    jc_fail "$(printf '%s' "$output" | paste -sd ';' -)"
  fi
}

# --- the Central upload (security analysis 2026-12-22, SC156) --------------------

JC_CENTRAL_PUBLISHER_URL="https://central.sonatype.com/api/v1/publisher"

# Prints the commands that upload bundle $1 as the user-managed deployment
# jCustos-V$2 to the Central Portal, for the maintainer to paste into a shell
# where CENTRAL_USER and CENTRAL_PASSWORD hold the user token. The token never
# becomes an argument of a process that other local users can list: the
# command substitution and printf run inside the shell (printf is a builtin),
# base64 reads the token on standard input, and curl reads the header -
# Authorization: Bearer <base64 of user:password>, as the Publisher API
# documents it - as configuration from standard input (--config -). The
# base64 value is a secret as well (it decodes to the password), so it never
# appears in an option either. tr removes the line break GNU base64 inserts
# after 76 characters; macOS has no "base64 -w0". The bundle path stands in
# single quotes, a single quote inside it written as '\''.
jc_central_upload_command() {
  local bundle version="$2"
  bundle=$(printf '%s' "$1" | sed "s/'/'\\\\''/g")
  cat <<EOF
CENTRAL_AUTH=\$(printf '%s:%s' "\$CENTRAL_USER" "\$CENTRAL_PASSWORD" | base64 | tr -d '\n')
printf 'header = "Authorization: Bearer %s"\n' "\$CENTRAL_AUTH" |
  curl --fail-with-body --silent --show-error --config - \\
    --request POST \\
    --form 'bundle=@$bundle' \\
    '$JC_CENTRAL_PUBLISHER_URL/upload?name=jCustos-V$version&publishingType=USER_MANAGED'
unset CENTRAL_AUTH
EOF
}

# Prints "file:line: command" for every command of the shell files "$@" that
# runs curl and hands it a credential as an argument (SC156): the options
# --user, --proxy-user or -u, or the variable CENTRAL_PASSWORD on the command
# itself. Lines continued with a backslash count as one command; comments are
# skipped. Prints nothing when every file is clean.
jc_credentials_on_command_line() {
  awk '
    FNR == 1 { command = "" }
    {
      if (command == "") { first = FNR }
      command = command $0
    }
    /\\$/ { sub(/\\+$/, " ", command); next }
    {
      if (command !~ /^[[:space:]]*#/ &&
          command ~ /(^|[^A-Za-z0-9_.-])curl([^A-Za-z0-9_-]|$)/ &&
          command ~ /(--user|--proxy-user|(^|[[:space:]])-u[[:space:]=]|CENTRAL_PASSWORD)/) {
        print FILENAME ":" first ": " command
      }
      command = ""
    }
  ' "$@"
}

# Prints "file:line: text" for every line of the shell files "$@" that names a
# fixed path in a shared temporary directory: /tmp/<name>, /var/tmp/<name>,
# $TMPDIR/<name>, "$TMPDIR"/<name>, ${TMPDIR}/<name> or ${TMPDIR:-...}/<name>,
# whether in an assignment, as an argument or as the target of a redirection
# (>/tmp/<name>)
# (SC160, as XR20-M14 in the enterprise edition). Another local user can create
# such a name, or a link under it, before the script writes there. The template
# of a mktemp call is no such name: the call is cut out of the line before the
# line is matched, so a fixed name elsewhere on the same line is still found.
# Comments are skipped. Prints nothing when every file is clean.
jc_fixed_temporary_names() {
  awk '
    /^[[:space:]]*#/ { next }
    {
      text = $0
      sub(/[[:space:]]#.*$/, "", text)
      gsub(/mktemp[^)]*/, "", text)
      if (text ~ /(^|[[:space:]=">(])(\/var\/tmp|\/tmp|[$]TMPDIR|[$][{]TMPDIR(:-[^}]*)?[}])["]?\/[^[:space:]"]/) {
        line = $0
        sub(/^[[:space:]]+/, "", line)
        print FILENAME ":" FNR ": " line
      }
    }
  ' "$@"
}

# Succeeds when $1 may serve as the base URL of a repository that a check
# compares against or verifies: https:// anywhere, plain http:// only on the
# loopback interface (127.0.0.1, localhost, [::1]; the tests serve their files
# there). Over plain HTTP to another host anyone on the path can answer in place
# of the repository - with the bytes of the local file, so that --compare
# reports "same bytes" for a copy it never saw.
jc_acceptable_base_url() {
  # No "@": user information in front of a host name would put another host
  # behind the loopback name (http://localhost:80 followed by "@example.org/").
  [[ "$1" =~ ^https://[^/@]+(/[^@]*)?$ ]] && return 0
  [[ "$1" =~ ^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/[^@]*)?$ ]] && return 0
  return 1
}

# Fetches $2 (a URL) and compares it byte for byte with the local file $1,
# by SHA-256; $3 names the file in the messages. A missing or different copy
# is a failed check (SC159: the same version on repo.jsentinel.eu and on
# Maven Central is built twice from the same tag and expected to have the same
# bytes; --verify-published --compare checks that instead of assuming it).
jc_same_bytes() {
  local file="$1" url="$2" name="$3" copy expected actual
  copy="$file.compare"
  if ! curl -fsS -m 60 -o "$copy" "$url" 2>/dev/null; then
    rm -f "$copy"
    jc_fail "not published for comparison: $url"
    return 0
  fi
  expected=$(jc_sha256 "$file")
  actual=$(jc_sha256 "$copy")
  rm -f "$copy"
  if [ "$expected" = "$actual" ]; then
    jc_pass "same bytes: $name"
  else
    jc_fail "different bytes: $name (sha256 $expected here, $actual at $url)"
  fi
  return 0
}

# --- Claude Code skills (security analysis 2026-12-02, SB35) ---------------------

# The directory Claude Code reads skills from; empty when neither
# CLAUDE_SKILLS_DIR nor HOME is set.
jc_skills_dir() {
  if [ -n "${CLAUDE_SKILLS_DIR:-}" ]; then
    printf '%s' "$CLAUDE_SKILLS_DIR"
  elif [ -n "${HOME:-}" ]; then
    printf '%s' "$HOME/.claude/skills"
  fi
}

jc_installed_skill_count() {
  local dir skills count=0
  skills=$(jc_skills_dir)
  if [ -n "$skills" ]; then
    for dir in "$skills"/jcustos-*; do
      [ -d "$dir" ] && count=$((count + 1))
    done
  fi
  printf '%s' "$count"
}

# Every SKILL.md and pom snippet names the version being released.
jc_check_skill_versions() {
  local log
  if log=$("$JC_REPO_ROOT/scripts/install-skills.sh" --check-versions 2>&1); then
    jc_pass "every Claude Code skill is written for this version"
  else
    printf '%s\n' "$log" | sed 's/^/         /'
    jc_fail "Claude Code skills name another version (scripts/install-skills.sh --set-version)"
  fi
}

# The skills installed on this workstation are the ones being released. A copy
# from an earlier state keeps rendering what the release fixed (SB35).
jc_check_installed_skills() {
  local log count
  count=$(jc_installed_skill_count)
  if [ "$count" = 0 ]; then
    jc_pass "no jcustos-* skill installed in $(jc_skills_dir)"
  elif log=$("$JC_REPO_ROOT/scripts/install-skills.sh" --check 2>&1); then
    jc_pass "the $count jcustos-* skill(s) installed in $(jc_skills_dir) match this checkout"
  else
    printf '%s\n' "$log" | grep -v '^  \[ok\]' | sed 's/^/         /'
    jc_fail "installed jcustos-* skills in $(jc_skills_dir) differ from this checkout; run scripts/install-skills.sh"
  fi
}

# --- what is published --------------------------------------------------------

# 0 for a file of a module's repository directory that belongs in a release:
# the consumer POM, the jar with sources and Javadoc, and the SBOM. Maven 4's
# build POM, the test jar and the test sources stay behind.
jc_is_published_file() {
  case "$1" in
  *-build.pom | *-tests.jar | *-test-sources.jar) return 1 ;;
  *.pom | *.jar | *-cyclonedx.json | *-cyclonedx.xml) return 0 ;;
  *) return 1 ;;
  esac
}

# Lists, one name per line, what a module would publish, read from the
# project-local repository Maven 4 fills below the root target directory during
# package or verify. Used by the dry runs, which neither install nor deploy.
# There the consumer POM carries the classifier "consumer" and the plain .pom is
# the build POM; in a real repository the names are <a>-<v>.pom and
# <a>-<v>-build.pom. The BOM has no parent and is not copied there: its POM is
# published as it stands.
jc_planned_files() {
  local source_root="$1" module="$2" version="$3" directory name
  if [ "$module" = "$JC_BOM_ARTIFACT" ]; then
    [ -f "$source_root/$module/pom.xml" ] && printf '%s\n' "$module-$version.pom"
    return 0
  fi
  directory="$source_root/target/project-local-repo/$JC_GROUP_ID/$module/$version"
  [ -d "$directory" ] || return 0
  for name in "$directory"/*; do
    name=$(basename "$name")
    case "$name" in
    "$module-$version-consumer.pom") printf '%s\n' "$module-$version.pom" ;;
    "$module-$version.pom") ;;
    *) if jc_is_published_file "$name"; then printf '%s\n' "$name"; fi ;;
    esac
  done
}

# Path of a planned file inside the source tree of a dry run. For the BOM this
# is the source POM, which is not what Maven 4 publishes: the consumer POM it
# installs and deploys as <a>-<v>.pom is a transformed copy, and the source POM
# goes out as <a>-<v>-build.pom. Good enough to list names and sizes in a dry
# run; never a file to compare published bytes with - jc_published_path is
# (RF01).
jc_planned_path() {
  local source_root="$1" module="$2" version="$3" name="$4"
  if [ "$module" = "$JC_BOM_ARTIFACT" ]; then
    printf '%s\n' "$source_root/$module/pom.xml"
    return 0
  fi
  case "$name" in
  "$module-$version.pom") name="$module-$version-consumer.pom" ;;
  esac
  printf '%s\n' "$source_root/target/project-local-repo/$JC_GROUP_ID/$module/$version/$name"
}

# Path of published file $4 of module $2 in version $3 inside the local
# repository $1 the release build installed into (install:install before
# deploy:deploy, as clean-bundle-for-central.sh reads it): the bytes Maven
# deployed, including the consumer POM under <a>-<v>.pom and, where the signing
# plugin made one, the .asc beside it. Up to RF01 the check after the upload
# compared the BOM's POM with the source jCustos-bom/pom.xml, which Maven 4
# publishes as -build.pom only, so every real release failed after its upload.
jc_published_path() {
  printf '%s\n' "$1/$JC_GROUP_PATH/$2/$3/$4"
}

# Checks that every file the check after the upload compares with exists in
# the local repository $1 for module $2 in version $3, and that the POM there
# is Maven 4's consumer POM: the build POM lies beside it as <a>-<v>-build.pom
# and its bytes differ from it. Run by the dry run of a release, which installs
# into its private local repository as the release does, and before the check
# after the upload; failures go through jc_fail (RF01).
jc_check_comparison_files() {
  local local_repository="$1" module="$2" version="$3" suffix name file build_pom
  for suffix in $(jc_published_suffixes "$module"); do
    name="$module-$version$suffix"
    file=$(jc_published_path "$local_repository" "$module" "$version" "$name")
    if [ ! -f "$file" ]; then
      jc_fail "$module: nothing installed to compare the published $name with: $file"
      continue
    fi
    [ "$suffix" = .pom ] || continue
    build_pom=$(jc_published_path "$local_repository" "$module" "$version" "$module-$version-build.pom")
    if [ ! -f "$build_pom" ]; then
      jc_fail "$module: $name has no build POM beside it ($build_pom); it is not the consumer POM Maven 4 installs"
    elif [ "$(jc_sha256 "$file")" = "$(jc_sha256 "$build_pom")" ]; then
      jc_fail "$module: $name has the bytes of the build POM, not those of the consumer POM Maven 4 publishes"
    fi
  done
  return 0
}

# The acceptance checks every release artefact set has to pass, whatever the
# directory layout it is read from. $1 module, $2 version, $3 newline-separated
# list of file names. Jar modules need sources, Javadoc and an SBOM; the parent
# carries the aggregate SBOM; the BOM is a POM and nothing else.
jc_check_module_files() {
  local module="$1" version="$2" files="$3" base="$1-$2" required
  if ! grep -qx "$base.pom" <<<"$files"; then
    jc_fail "$module: no POM ($base.pom)"
  fi
  if grep -qx "$base.jar" <<<"$files"; then
    for required in "$base-sources.jar" "$base-javadoc.jar" "$base-cyclonedx.json" "$base-cyclonedx.xml"; do
      grep -qx "$required" <<<"$files" || jc_fail "$module: $required is missing"
    done
  elif [ "$module" = "$JC_PARENT_ARTIFACT" ]; then
    for required in "$base-cyclonedx.json" "$base-cyclonedx.xml"; do
      grep -qx "$required" <<<"$files" || jc_fail "$module: aggregate SBOM $required is missing"
    done
  elif [ "$module" != "$JC_BOM_ARTIFACT" ]; then
    jc_fail "$module: no jar ($base.jar)"
  fi
  return 0
}

# Minimum size of a -javadoc.jar. An empty one (manifest only) has about 300
# bytes, the smallest real one about 111 KB. 00.74.10 shipped empty Javadoc
# jars to Maven Central because the javadoc tool had aborted and failOnError is
# false; Central is immutable, so this is checked before anything is uploaded.
JC_JAVADOC_MIN_BYTES=51200

jc_check_javadoc_size() {
  local module="$1" file="$2" size
  [ -f "$file" ] || return 0
  size=$(jc_file_size "$file")
  if [ "$size" -lt "$JC_JAVADOC_MIN_BYTES" ]; then
    jc_fail "$module: $(basename "$file") has only $size bytes (below $JC_JAVADOC_MIN_BYTES), almost certainly empty"
  fi
  return 0
}

# 0 when the file is a CycloneDX document that names the expected component.
jc_check_sbom_file() {
  local module="$1" version="$2" file="$3"
  [ -f "$file" ] || return 0
  if ! python3 - "$file" "$module" "$version" <<'PY'; then
import json, sys
path, module, version = sys.argv[1:4]
try:
    with open(path, encoding="utf-8") as handle:
        bom = json.load(handle)
    component = bom["metadata"]["component"]
    ok = (bom.get("bomFormat") == "CycloneDX"
          and component.get("name") == module
          and component.get("version") == version)
except (OSError, ValueError, KeyError):
    ok = False
sys.exit(0 if ok else 1)
PY
    jc_fail "$module: $(basename "$file") is not a CycloneDX SBOM for $module $version"
  fi
  return 0
}

# --- what the registry serves (security analysis 2026-12-22, SC168) -------------

# The kinds of file every module publishes, one suffix per line - the same set
# jc_check_module_files requires of a release: a jar module its POM, jar,
# sources, Javadoc and both SBOM formats, the parent its POM and the aggregate
# SBOM in both formats, the BOM its POM. Up to 00.86.00 the check after the
# upload fetched POM, jar and the JSON SBOM only.
jc_published_suffixes() {
  case "$1" in
  "$JC_BOM_ARTIFACT") printf '%s\n' .pom ;;
  "$JC_PARENT_ARTIFACT") printf '%s\n' .pom -cyclonedx.json -cyclonedx.xml ;;
  *) printf '%s\n' .pom .jar -sources.jar -javadoc.jar -cyclonedx.json -cyclonedx.xml ;;
  esac
}

# Succeeds when file $1, published as $4 of module $2 in version $3 (group
# JC_GROUP_ID), declares these coordinates; prints the mismatch otherwise. A
# signature binds bytes to a key, not to a path: every file the release key
# ever signed passes the signature check under every path, so a registry that
# served the signed jar of an older release under a newer version passed
# (SC168, R7 of the exit review 00.84.10 in the enterprise edition). The
# rules: a POM names groupId, artifactId and version (or those of its parent),
# the jar and the sources jar carry META-INF/maven/<group>/<artifact>/
# pom.properties, an SBOM names group, name and version in metadata.component,
# and the Javadoc jar, which carries no coordinates, names the version in the
# title of its index.html ("... <version> API", windowtitle of the parent);
# which module's Javadoc it is, only the comparison with the build output or a
# release manifest shows. Any other kind of file fails. Call it for files whose
# signature verified, so that the parser reads bytes the release key signed.
jc_coordinates_match() {
  python3 -I - "$1" "$JC_GROUP_ID" "$2" "$3" "$4" <<'PY'
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile

path, group, artifact, version, name = sys.argv[1:6]
expected = (group, artifact, version)
stem = artifact + "-" + version


def local(tag):
    return tag.rsplit("}", 1)[-1]


def child_text(element, child_name):
    if element is None:
        return None
    for child in element:
        if local(child.tag) == child_name and child.text:
            return child.text.strip()
    return None


def child(element, child_name):
    if element is None:
        return None
    return next((node for node in element if local(node.tag) == child_name), None)


def properties_of(jar_path):
    entry = "META-INF/maven/%s/%s/pom.properties" % (group, artifact)
    try:
        with zipfile.ZipFile(jar_path) as jar:
            lines = jar.read(entry).decode("utf-8").splitlines()
    except (KeyError, OSError, zipfile.BadZipFile, UnicodeDecodeError):
        sys.exit("the jar has no readable " + entry)
    values = {}
    for line in lines:
        line = line.strip()
        if line and not line.startswith(("#", "!")) and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values.get("groupId"), values.get("artifactId"), values.get("version")


try:
    if name == stem + ".pom":
        project = ET.parse(path).getroot()
        if local(project.tag) != "project":
            sys.exit("not a POM")
        parent = child(project, "parent")
        found = (child_text(project, "groupId") or child_text(parent, "groupId"),
                 child_text(project, "artifactId"),
                 child_text(project, "version") or child_text(parent, "version"))
    elif name in (stem + ".jar", stem + "-sources.jar"):
        found = properties_of(path)
    elif name == stem + "-javadoc.jar":
        try:
            with zipfile.ZipFile(path) as jar:
                index = jar.read("index.html").decode("utf-8", "replace")
        except (KeyError, OSError, zipfile.BadZipFile):
            sys.exit("the Javadoc jar has no readable index.html")
        title = re.search(r"<title>([^<]*)</title>", index)
        if not title or not re.search(r"(^|[\s(])" + re.escape(version) + r" API\b", title.group(1)):
            sys.exit("the Javadoc title does not name version %s (%s)"
                     % (version, title.group(1) if title else "no title"))
        found = expected
    elif name == stem + "-cyclonedx.json":
        with open(path, encoding="utf-8") as handle:
            component = json.load(handle).get("metadata", {}).get("component", {})
        found = (component.get("group"), component.get("name"), component.get("version"))
    elif name == stem + "-cyclonedx.xml":
        component = child(child(ET.parse(path).getroot(), "metadata"), "component")
        found = (child_text(component, "group"), child_text(component, "name"), child_text(component, "version"))
    else:
        sys.exit("not a kind of file whose coordinates can be checked")
except (OSError, ValueError, ET.ParseError, AttributeError) as error:
    sys.exit("cannot be read: %s" % error)
if found != expected:
    sys.exit("it declares %s:%s:%s, its path %s:%s:%s" % (tuple(str(part) for part in found) + expected))
PY
}

# The SHA-256 that release manifest $1 lists for path $2 (<module>/<version>/<file>); nothing when
# the manifest does not list it. The format is "<sha256>  <path>", as central-bundle.manifest.txt.
jc_manifest_sha256() {
  awk -v path="$2" '$2 == path && NF == 2 { print $1; exit }' "$1"
}

# Fetches what the registry serves for version $1 of the modules $2 (one per
# line or separated by blanks) and checks it: every kind of file a module
# publishes (jc_published_suffixes) with its .asc, the signature against the
# pinned key, and for a file whose signature verified the coordinates it
# declares against its path (jc_coordinates_match): a signature binds bytes to
# a key, not to a path (SC168). $3, after the upload: the
# local repository this run's release build installed into (install:install
# before deploy:deploy) - every fetched file and, where the build signed it,
# its .asc are compared by SHA-256 with the file Maven installed there
# (jc_published_path), the consumer POM included, and a release manifest is
# written to $4. Up to RF01 $3 was the source root and the BOM's POM was
# compared with jCustos-bom/pom.xml, which Maven 4 publishes as -build.pom
# only. $3 empty and $4 set (--manifest): the
# files and their .asc are compared with the manifest a release run wrote.
# Neither: signature and coordinates only, and the output says so. $5: the
# base URL of a second repository whose copies must have the same bytes
# (--compare); the .asc files are not compared there, they differ between two
# signing runs. Failed checks go through jc_fail; the caller sets JC_DRY_RUN
# to report all of them. Used by deploy-jsentinel.sh.
jc_verify_published() {
  local version="$1" modules="$2" installed="${3:-}" manifest="${4:-}" compare_base="${5:-}"
  local base="${JCUSTOS_VERIFY_BASE_URL:-$JC_RELEASES_URL}"
  local directory module name url suffix missing=0 checked=0 unverified=0 foreign=0 compared=0 bound=0
  local mismatch local_file entry expected written=""
  jc_require_tools curl gpg
  # The callers check the URL already; a check that fetched over plain HTTP from another host
  # would compare whatever the path answers.
  jc_acceptable_base_url "$base" || jc_die "not an https:// URL (plain http:// on the loopback interface only): $base"
  directory=$(mktemp -d)
  # shellcheck disable=SC2064
  trap "rm -rf '$directory'" EXIT
  jc_say "Verifying $JC_GROUP_ID $version on $base"
  jc_check_trust_anchor
  if [ -n "$installed" ] && [ -n "$manifest" ]; then
    written="$manifest"
    : >"$written.part"
  fi
  for module in $modules; do
    for suffix in $(jc_published_suffixes "$module"); do
      name="$module-$version$suffix"
      url="$base/$JC_GROUP_PATH/$module/$version/$name"
      entry="$module/$version/$name"
      checked=$((checked + 1))
      if ! curl -fsS -m 60 -o "$directory/$name" "$url" 2>/dev/null; then
        missing=$((missing + 1))
        jc_fail "not published: $url"
        continue
      fi
      if ! curl -fsS -m 60 -o "$directory/$name.asc" "$url.asc" 2>/dev/null; then
        missing=$((missing + 1))
        jc_fail "no signature: $url.asc"
        continue
      fi
      if ! jc_signature_is_pinned "$directory/$name.asc" "$directory/$name"; then
        unverified=$((unverified + 1))
        [ -z "$JCUSTOS_RELEASE_KEY_FINGERPRINT" ] || jc_fail "signature does not verify against the pinned key: $name"
        continue
      fi
      if ! mismatch=$(jc_coordinates_match "$directory/$name" "$module" "$version" "$name" 2>&1); then
        foreign=$((foreign + 1))
        jc_fail "$name carries a valid release signature, but is not that artefact: $mismatch"
        continue
      fi
      if [ -n "$installed" ]; then
        local_file=$(jc_published_path "$installed" "$module" "$version" "$name")
        if [ ! -f "$local_file" ]; then
          jc_fail "nothing this run installed to compare $name with: $local_file"
        elif [ "$(jc_sha256 "$directory/$name")" != "$(jc_sha256 "$local_file")" ]; then
          jc_fail "the registry serves other bytes than this run built: $name"
        else
          bound=$((bound + 1))
          # The signature lies beside the file when the signing plugin attached it, as in a release.
          if [ -f "$local_file.asc" ] && [ "$(jc_sha256 "$directory/$name.asc")" != "$(jc_sha256 "$local_file.asc")" ]; then
            jc_fail "the registry serves another signature than this run made: $name.asc"
          fi
        fi
        if [ -n "$written" ]; then
          printf '%s  %s\n%s  %s\n' "$(jc_sha256 "$directory/$name")" "$entry" \
            "$(jc_sha256 "$directory/$name.asc")" "$entry.asc" >>"$written.part"
        fi
      elif [ -n "$manifest" ]; then
        expected=$(jc_manifest_sha256 "$manifest" "$entry")
        if [ -z "$expected" ]; then
          jc_fail "the manifest $manifest does not list $entry"
        elif [ "$expected" != "$(jc_sha256 "$directory/$name")" ]; then
          jc_fail "the registry serves other bytes than the release manifest lists: $name"
        elif [ "$(jc_manifest_sha256 "$manifest" "$entry.asc")" != "$(jc_sha256 "$directory/$name.asc")" ]; then
          jc_fail "the registry serves another signature than the release manifest lists: $name.asc"
        else
          bound=$((bound + 1))
        fi
      fi
      if [ -n "$compare_base" ]; then
        compared=$((compared + 1))
        jc_same_bytes "$directory/$name" "$compare_base/$JC_GROUP_PATH/$module/$version/$name" "$name"
      fi
    done
  done
  jc_say ""
  jc_say "$checked files checked (POM, jar, sources, Javadoc and SBOMs): $missing missing or unsigned, $unverified not verified against $(jc_release_key_description), $foreign signed but not the artefact of their path."
  if [ -n "$installed" ]; then
    jc_say "$bound of $checked files equal the build output of this run (SHA-256, as installed into $installed)."
  elif [ -n "$manifest" ]; then
    jc_say "$bound of $checked files and their signatures equal the release manifest $manifest (SHA-256)."
  else
    jc_say "Signatures and coordinates only: without --manifest nothing binds the files to the bytes of the release build; the Javadoc jar of another module of the same version, or a file of a second signing run, would pass."
  fi
  if [ -n "$compare_base" ]; then
    jc_say "$compared files compared byte for byte with $compare_base."
  fi
  if [ -n "$written" ]; then
    if [ "$JC_CHECK_FAILURES" -eq 0 ]; then
      mv "$written.part" "$written"
      jc_say "Release manifest: $written - keep it with the release; scripts/deploy-jsentinel.sh --verify-published $version --manifest <copy> compares against it later."
    else
      rm -f "$written.part"
    fi
  fi
  jc_warn_fingerprint_source
}
