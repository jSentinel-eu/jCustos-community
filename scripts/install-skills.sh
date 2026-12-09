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
# Installs the Claude Code skills of this checkout and checks installed copies
# against it (security analysis 2026-12-02, SB35).
#
# Until 00.84.30 the only way to use a skill was to copy its directory once into
# ~/.claude/skills. Nothing recorded which state a copy came from and nothing
# noticed when the repository moved on: copies taken in August 2026 (00.81.10)
# still rendered, in December, the token store, route table, seed accounts and
# hashing slot that 00.84.00 had fixed, and the generated applications built
# green. This script replaces that manual step:
#
#   * Installing empties each target directory first, so files the checkout no
#     longer ships disappear, and writes a stamp file .jcustos-skill-stamp into
#     it: the jCustos version the skill is written for, tag, commit and the
#     SHA-256 manifest of every installed file.
#   * --check compares the installed copies with this checkout and fails on any
#     difference. scripts/gate.sh reports the result, and the release scripts
#     refuse to publish while an installed copy differs.
#   * Every SKILL.md declares the release it is written for in its frontmatter
#     (metadata.jcustos-version); the pom snippets that pin <jcustos.version>
#     pin the same value. --check-versions holds both to the reactor version,
#     --set-version writes it with the version bump of a release window.
#
# Usage:
#   scripts/install-skills.sh [<skill>...]
#   scripts/install-skills.sh --check [<skill>...]
#   scripts/install-skills.sh --check-versions
#   scripts/install-skills.sh --set-version [<version>]
#
#   (no option)       Installs the named skills, or every jcustos-* skill of
#                     the checkout, into the skill directory. Without named
#                     skills, an installed jcustos-* directory the checkout no
#                     longer ships is removed when it carries a stamp, and
#                     reported when it does not.
#   --check           Changes nothing. Compares every installed jcustos-* skill
#                     (or the named ones) with the checkout. Exit code 1 when a
#                     file differs, is missing or is extra, when the stamp is
#                     missing, or when an installed jcustos-* skill is not
#                     shipped by the checkout. No installed skill is not a
#                     difference.
#   --check-versions  Changes nothing. Every SKILL.md declares
#                     metadata.jcustos-version and every pom snippet that pins
#                     <jcustos.version> pins the same value; both must equal
#                     the reactor version without -SNAPSHOT.
#   --set-version     Writes <version> (default: the reactor version without
#                     -SNAPSHOT) into those places of the checkout.
#
#   CLAUDE_SKILLS_DIR      The skill directory (default: $HOME/.claude/skills).
#   JCUSTOS_SKILL_SOURCES  The skill sources (default: docs/skills/claude of
#                          this checkout); meant for tests.
#
# Exit codes:
#   0   done, or the check found no difference
#   1   the check found a difference
#   2   error (no skill sources, no skill directory, a copy failed)
#   64  usage
set -uo pipefail

# shellcheck source=scripts/lib/release-common.sh
. "$(cd "$(dirname "$0")" && pwd)/lib/release-common.sh"

STAMP=".jcustos-skill-stamp"
SOURCE_DIR="${JCUSTOS_SKILL_SOURCES:-$JC_REPO_ROOT/docs/skills/claude}"
if [ -n "${CLAUDE_SKILLS_DIR:-}" ]; then
  SKILLS_DIR="$CLAUDE_SKILLS_DIR"
elif [ -n "${HOME:-}" ]; then
  SKILLS_DIR="$HOME/.claude/skills"
else
  SKILLS_DIR=""
fi

usage() {
  sed -n '/^# Usage:/,/^#   64  usage/p' "$0" | sed 's/^# \{0,1\}//'
}

MODE=install
SET_VERSION=""
NAMED=()
while [ $# -gt 0 ]; do
  case "$1" in
  --check) MODE=check ;;
  --check-versions) MODE=check-versions ;;
  --set-version)
    MODE=set-version
    if [ $# -gt 1 ]; then
      SET_VERSION="$2"
      shift
    fi
    ;;
  -h | --help)
    usage
    exit 0
    ;;
  -*)
    usage >&2
    exit 64
    ;;
  *)
    # A skill name becomes a path below the skill directory, which install
    # empties: nothing but a plain jcustos-* name is accepted.
    case "$1" in
    jcustos-*[!abcdefghijklmnopqrstuvwxyz0123456789-]* | jcustos-) jc_say "not a skill name: $1" >&2; exit 64 ;;
    jcustos-*) NAMED+=("$1") ;;
    *) jc_say "not a skill name: $1" >&2; exit 64 ;;
    esac
    ;;
  esac
  shift
done
if [ "${#NAMED[@]}" -gt 0 ] && { [ "$MODE" = check-versions ] || [ "$MODE" = set-version ]; }; then
  usage >&2
  exit 64
fi

[ -d "$SOURCE_DIR" ] || {
  jc_say "ERROR: no skill sources at $SOURCE_DIR" >&2
  exit 2
}

if command -v shasum >/dev/null 2>&1; then
  HASH=(shasum -a 256)
elif command -v sha256sum >/dev/null 2>&1; then
  HASH=(sha256sum)
else
  jc_say "ERROR: neither shasum nor sha256sum is available" >&2
  exit 2
fi

# The release the skills are written for: the reactor version without -SNAPSHOT.
reactor_release() {
  local version
  version=$(jc_reactor version) || return 1
  printf '%s' "${version%-SNAPSHOT}"
}

# Shipped skills, one name per line.
shipped_skills() {
  local dir
  for dir in "$SOURCE_DIR"/jcustos-*; do
    [ -f "$dir/SKILL.md" ] && basename "$dir"
  done
  return 0
}

# Installed jcustos-* directories, one name per line.
installed_skills() {
  local dir
  [ -n "$SKILLS_DIR" ] || return 0
  for dir in "$SKILLS_DIR"/jcustos-*; do
    [ -d "$dir" ] && basename "$dir"
  done
  return 0
}

# metadata.jcustos-version from the frontmatter of a SKILL.md, empty if absent.
skill_version() {
  awk '
    NR == 1 { if ($0 != "---") exit; next }
    $0 == "---" { exit }
    /^[[:space:]]+jcustos-version:/ { value = $2; gsub(/["\047]/, "", value); print value; exit }
  ' "$1"
}

# "<sha256>  <path>" for every file below <dir>, sorted by path. The stamp and
# Finder's .DS_Store are not part of a skill.
manifest() {
  local dir="$1" files
  files=$(cd "$dir" && find . -type f ! -name "$STAMP" ! -name .DS_Store | sed 's|^\./||' | LC_ALL=C sort)
  [ -n "$files" ] || return 0
  (cd "$dir" && printf '%s\n' "$files" | tr '\n' '\0' | xargs -0 "${HASH[@]}") |
    sed 's/^\([0-9a-f]\{64\}\) [ *]/\1  /'
}

# compare <expected manifest> <actual manifest>: one line per path that
# differs, is missing or is extra, sorted.
compare_manifests() {
  awk '
    FILENAME == ARGV[1] { want[substr($0, 67)] = substr($0, 1, 64); next }
    { have[substr($0, 67)] = substr($0, 1, 64) }
    END {
      for (path in want) {
        if (!(path in have)) print "missing: " path
        else if (want[path] != have[path]) print "differs: " path
      }
      for (path in have) if (!(path in want)) print "extra:   " path
    }
  ' "$1" "$2" | LC_ALL=C sort -b -k 2
}

# The manifest recorded in a stamp file.
stamp_manifest() {
  sed -n '/^manifest:$/,$p' "$1" | sed '1d'
}

stamp_field() {
  sed -n "s/^$2: //p" "$1" | head -1
}

WORK=$(mktemp -d "${TMPDIR:-/tmp}/jcustos-skills.XXXXXX") || exit 2
STAGING=""
cleanup() {
  rm -rf "$WORK"
  [ -z "$STAGING" ] || rm -rf "$STAGING"
}
trap cleanup EXIT

# --- versions -----------------------------------------------------------------

check_versions() {
  local expected skill version snippet pinned problems=0
  expected=$(reactor_release) || return 2
  for skill in $(shipped_skills); do
    version=$(skill_version "$SOURCE_DIR/$skill/SKILL.md")
    if [ -z "$version" ]; then
      problems=$((problems + 1))
      jc_say "  [FAIL] $skill/SKILL.md declares no metadata.jcustos-version"
    elif [ "$version" != "$expected" ]; then
      problems=$((problems + 1))
      jc_say "  [FAIL] $skill/SKILL.md is written for $version, the reactor is at $expected"
    fi
  done
  for snippet in "$SOURCE_DIR"/jcustos-*/references/*pom-snippet*.tmpl; do
    [ -f "$snippet" ] || continue
    for pinned in $(sed -n 's/.*<jcustos\.version>\([^<]*\)<\/jcustos\.version>.*/\1/p' "$snippet"); do
      if [ "$pinned" != "$expected" ]; then
        problems=$((problems + 1))
        jc_say "  [FAIL] ${snippet#"$SOURCE_DIR"/} pins jcustos.version $pinned, the reactor is at $expected"
      fi
    done
  done
  if [ "$problems" = 0 ]; then
    jc_say "Every skill is written for $expected, the version of the reactor."
    return 0
  fi
  jc_say "$problems version mark(s) differ from $expected; scripts/install-skills.sh --set-version writes the reactor's."
  return 1
}

set_versions() {
  local version="$1"
  python3 - "$SOURCE_DIR" "$version" <<'PY'
import pathlib
import re
import sys

source, version = pathlib.Path(sys.argv[1]), sys.argv[2]
changed = 0
for skill in sorted(source.glob("jcustos-*/SKILL.md")):
    text = skill.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        sys.exit(f"{skill}: no frontmatter")
    end = text.index("\n---\n", 4)
    head, body = text[:end + 1], text[end + 1:]
    field = f'  jcustos-version: "{version}"\n'
    if re.search(r"^\s+jcustos-version:", head, re.M):
        head = re.sub(r"^\s+jcustos-version:.*\n", field, head, count=1, flags=re.M)
    elif re.search(r"^metadata:\s*\n", head, re.M):
        head = re.sub(r"^metadata:\s*\n", "metadata:\n" + field, head, count=1, flags=re.M)
    else:
        head += "metadata:\n" + field
    if head + body != text:
        skill.write_text(head + body, encoding="utf-8")
        changed += 1
for snippet in sorted(source.glob("jcustos-*/references/*pom-snippet*.tmpl")):
    text = snippet.read_text(encoding="utf-8")
    updated = re.sub(r"<jcustos\.version>[^<]*</jcustos\.version>",
                     f"<jcustos.version>{version}</jcustos.version>", text)
    if updated != text:
        snippet.write_text(updated, encoding="utf-8")
        changed += 1
print(f"{changed} file(s) now name {version}")
PY
}

case "$MODE" in
check-versions)
  check_versions
  exit $?
  ;;
set-version)
  jc_require_tools python3
  if [ -z "$SET_VERSION" ]; then
    SET_VERSION=$(reactor_release) || exit 2
  fi
  case "$SET_VERSION" in
  [0-9][0-9].[0-9][0-9].[0-9][0-9]) ;;
  *)
    jc_say "not a release version (NN.NN.NN): $SET_VERSION" >&2
    exit 64
    ;;
  esac
  set_versions "$SET_VERSION" || exit 2
  exit 0
  ;;
esac

# --- install and check ----------------------------------------------------------

[ -n "$SKILLS_DIR" ] || {
  jc_say "ERROR: neither CLAUDE_SKILLS_DIR nor HOME is set" >&2
  exit 2
}

if [ "${#NAMED[@]}" -gt 0 ]; then
  SELECTED=$(printf '%s\n' "${NAMED[@]}")
elif [ "$MODE" = check ]; then
  SELECTED=$(installed_skills)
else
  SELECTED=$(shipped_skills)
fi

describe_stamp() {
  local stamp="$1"
  printf '%s, tag %s, commit %s' "$(stamp_field "$stamp" jcustos-version)" \
    "$(stamp_field "$stamp" tag)" "$(stamp_field "$stamp" commit | cut -c1-12)"
}

check_skill() {
  local skill="$1" installed="$SKILLS_DIR/$1" source="$SOURCE_DIR/$1" findings stamp_note=""
  if [ ! -f "$source/SKILL.md" ]; then
    jc_say "  [FAIL] $skill is installed in $SKILLS_DIR, but this checkout does not ship it; remove $installed"
    return 1
  fi
  if [ ! -d "$installed" ]; then
    jc_say "  [FAIL] $skill is not installed in $SKILLS_DIR"
    return 1
  fi
  manifest "$source" >"$WORK/expected"
  manifest "$installed" >"$WORK/actual"
  findings=$(compare_manifests "$WORK/expected" "$WORK/actual")
  if [ ! -f "$installed/$STAMP" ]; then
    findings=$(printf '%s\n%s' "no stamp: $STAMP is missing, so the copy was not installed by this script (copied by hand, or before 00.84.30)" "$findings")
  else
    stamp_note=" (installed from $(describe_stamp "$installed/$STAMP"))"
    stamp_manifest "$installed/$STAMP" >"$WORK/stamped"
    if ! cmp -s "$WORK/stamped" "$WORK/actual"; then
      findings=$(printf '%s\n%s' "edited:  the files no longer match the manifest of the stamp" "$findings")
    fi
  fi
  findings=$(printf '%s\n' "$findings" | sed '/^$/d')
  if [ -z "$findings" ]; then
    jc_say "  [ok]   $skill matches this checkout$stamp_note"
    return 0
  fi
  jc_say "  [FAIL] $skill differs from this checkout$stamp_note:"
  printf '%s\n' "$findings" | sed 's/^/           /'
  return 1
}

# Where the installed files come from, asked once per run.
ORIGIN_COMMIT=""
ORIGIN_TAG=""
ORIGIN_TREE=""
read_origin() {
  [ -z "$ORIGIN_COMMIT" ] || return 0
  ORIGIN_COMMIT=$(jc_head_commit 2>/dev/null) || ORIGIN_COMMIT=unknown
  ORIGIN_TAG=$(jc_git describe --tags --exact-match HEAD 2>/dev/null) || ORIGIN_TAG=none
  if [ "$ORIGIN_COMMIT" = unknown ]; then
    ORIGIN_TREE=unknown
  elif jc_tree_is_clean 2>/dev/null; then
    ORIGIN_TREE=clean
  else
    ORIGIN_TREE=modified
  fi
}

write_stamp() {
  local skill="$1" dir="$2"
  read_origin
  {
    printf '# jCustos skill stamp, written by scripts/install-skills.sh (SB35). Do not edit:\n'
    printf '# "scripts/install-skills.sh --check" compares the installed files with a checkout.\n'
    printf 'skill: %s\n' "$skill"
    printf 'jcustos-version: %s\n' "$(skill_version "$dir/SKILL.md")"
    printf 'tag: %s\n' "$ORIGIN_TAG"
    printf 'commit: %s\n' "$ORIGIN_COMMIT"
    printf 'working-tree: %s\n' "$ORIGIN_TREE"
    printf 'installed: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'manifest:\n'
    manifest "$dir"
  } >"$dir/$STAMP"
}

install_skill() {
  local skill="$1" source="$SOURCE_DIR/$1" target="$SKILLS_DIR/$1"
  if [ ! -f "$source/SKILL.md" ]; then
    jc_say "  [FAIL] $skill: this checkout does not ship it"
    return 1
  fi
  # Copy into a hidden staging directory next to the target, then swap: the
  # target never holds a mix of the old and the new state.
  STAGING=$(mktemp -d "$SKILLS_DIR/.jcustos-install.XXXXXX") || return 2
  if ! cp -R "$source/." "$STAGING/"; then
    jc_say "  [FAIL] $skill: copying into $SKILLS_DIR failed"
    return 2
  fi
  find "$STAGING" -name .DS_Store -type f -exec rm -f {} +
  write_stamp "$skill" "$STAGING"
  rm -rf "$target"
  mv "$STAGING" "$target" || return 2
  STAGING=""
  jc_say "  [ok]   $skill installed ($(skill_version "$target/SKILL.md"), tag $(stamp_field "$target/$STAMP" tag), commit $(stamp_field "$target/$STAMP" commit | cut -c1-12))"
}

if [ "$MODE" = check ]; then
  jc_say "Checking the jCustos skills in $SKILLS_DIR against $SOURCE_DIR"
  if [ -z "$SELECTED" ]; then
    jc_say "No jcustos-* skill is installed in $SKILLS_DIR; nothing to compare."
    exit 0
  fi
  failed=0
  for skill in $SELECTED; do
    check_skill "$skill" || failed=$((failed + 1))
  done
  if [ -d "$SKILLS_DIR/.pre-jcustos-backup" ]; then
    jc_say "  note:  $SKILLS_DIR/.pre-jcustos-backup holds an old copy; remove it"
  fi
  if [ "$failed" = 0 ]; then
    jc_say "Every checked skill matches this checkout."
    exit 0
  fi
  jc_say "$failed skill(s) differ from this checkout; scripts/install-skills.sh replaces them."
  exit 1
fi

mkdir -p "$SKILLS_DIR" || exit 2
jc_say "Installing the jCustos skills of $SOURCE_DIR into $SKILLS_DIR"
failed=0
for skill in $SELECTED; do
  install_skill "$skill" || failed=$((failed + 1))
done
if [ "${#NAMED[@]}" = 0 ]; then
  for skill in $(installed_skills); do
    [ -f "$SOURCE_DIR/$skill/SKILL.md" ] && continue
    if [ -f "$SKILLS_DIR/$skill/$STAMP" ]; then
      rm -rf "${SKILLS_DIR:?}/$skill"
      jc_say "  [ok]   $skill removed: this checkout no longer ships it"
    else
      jc_say "  note:  $skill is not shipped by this checkout and was not installed by this script; left in place"
    fi
  done
fi
[ "$failed" = 0 ] || exit 2
exit 0
