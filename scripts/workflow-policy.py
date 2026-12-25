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
Checks the Forgejo Actions workflows of the repository against the rules the
verification pipeline was designed with (security analysis 2026-11-10, SA44 and
its follow-up SA44-F). A workflow file is code that runs with the job's token
on the runner; a rule that only lives in a comment is lost with the next edit.

Usage:
  workflow-policy.py [--repo <dir>] [--require <file>]... [--allow-secret <name>]...

  --repo <dir>          Repository root (default: the parent of scripts/).
  --require <file>      A workflow that has to exist in .forgejo/workflows, for
                        example verify.yml. Repeatable.
  --allow-secret <name> A secret the workflows may reference, for example
                        GITHUB_TOKEN (the job token Forgejo issues for the
                        run). Repeatable. Without it no secret is allowed.

Rules, each reported as "<rule> <file>:<line>: <message>":

  required    every --require file exists
  action      no step uses an action ("uses:"). An action is code from
              another repository that runs inside the job with its token;
              checkout and tools are plain commands instead
  image       every container image is pinned by digest
              (name[:tag]@sha256:<64 hex digits>); a tag can be moved
  trigger     no pull_request_target trigger: it runs the workflow of the
              base branch with secrets for code from a fork
  permissions the file declares top-level permissions, and no permission is
              write (the jobs read the repository and nothing else)
  timeout     every job declares timeout-minutes
  expression  no ${{ ... }} expression inside a run: script. Values of the
              event go through the environment, so a branch name or a title
              cannot become shell code
  context     no expression reads github.event or github.head_ref, the fields
              an outsider controls
  secret      every secret an expression names (secrets.<name>, github.token)
              is one of --allow-secret
  scope       a secret is named in the env: of a single step, never for the
              whole workflow or job, and that step does not run the build
              (./mvnw or a script of scripts/): Maven plugins, annotation
              processors and tests are third-party code and must not see a
              token
  unset       the run: script of every step is a block whose first line is
              "unset" with all of TOKEN_VARIABLES. Forgejo puts the job token
              into the environment of every step as FORGEJO_TOKEN and
              GITHUB_TOKEN, whether or not the workflow names it; naming the
              secret in one step only does not keep it from the others
  exec        a line of a script that runs the build starts with "exec" and
              holds that one command. The step's shell keeps the environment
              it was started with in /proc/<pid>/environ, readable by every
              process of the same user, even after "unset"; exec replaces it
  token       no run: script mentions one of TOKEN_VARIABLES other than in
              its leading "unset" line
  envfile     a step that holds a secret does not touch the files through
              which a step hands variables, outputs or PATH entries to the
              later steps (GITHUB_ENV, GITHUB_OUTPUT, GITHUB_PATH, GITHUB_STATE
              and the FORGEJO_ and GITEA_ forms): what is written there reaches
              the build

The check reads the files line by line; it relies on the block style the
workflows of this repository use (two-space indentation, run scripts as "|"
block scalars), not on a YAML parser, which the Python standard library lacks.

Exit codes: 0 every rule holds, 1 a rule is broken, 64 usage.
Python 3 standard library only.
"""
import argparse
import re
import sys
from pathlib import Path

WORKFLOW_DIR = Path(".forgejo") / "workflows"
DIGEST = re.compile(r"^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$")
EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}")
SECRET_REFERENCE = re.compile(r"\bsecrets\.([A-Za-z_][A-Za-z0-9_]*)|\b(github\.token|gitea\.token|forgejo\.token)\b")
FORBIDDEN_CONTEXT = re.compile(r"\bgithub\.(event\b|head_ref\b)|\bgitea\.(event\b|head_ref\b)")
KEY = re.compile(r"^(?P<indent> *)(?:- +)?(?P<key>[A-Za-z_][A-Za-z0-9_-]*) *:(?P<rest>.*)$")
BLOCK_SCALAR = re.compile(r"^[|>][+-]?\d*\s*(#.*)?$")
BUILD_COMMAND = re.compile(r"(^|[\s;&|(/])(\./)?mvnw\b|\bmvn\b|(^|[\s;&|(])(\./)?scripts/")
# The names under which a runner may hand a step the job's credentials. Forgejo
# documents FORGEJO_TOKEN and its GITHUB_* alias; GITEA_TOKEN is the alias of
# the Gitea runner it derives from, ACTIONS_RUNTIME_TOKEN the token of the
# artefact and cache services, ACTIONS_ID_TOKEN_REQUEST_TOKEN the one that
# requests an OpenID Connect token. Unsetting a name that is not set is
# harmless, so the list errs on the side of more names.
TOKEN_VARIABLES = ("FORGEJO_TOKEN", "GITHUB_TOKEN", "GITEA_TOKEN", "ACTIONS_RUNTIME_TOKEN",
                   "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
TOKEN_NAME = re.compile(r"\b(" + "|".join(TOKEN_VARIABLES) + r")\b")
UNSET_LINE = re.compile(r"^unset((?: +[A-Za-z_][A-Za-z0-9_]*)+) *$")
ENV_FILE = re.compile(r"\b(?:GITHUB|FORGEJO|GITEA)_(?:ENV|OUTPUT|PATH|STATE)\b")
EXEC_LINE = re.compile(r"^exec +[^;&|]+$")


def strip_value(text):
    value = text.split(" #", 1)[0].strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return value


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


class Checker:
    def __init__(self, allowed_secrets):
        self.allowed_secrets = set(allowed_secrets)
        self.findings = []

    def report(self, rule, name, number, message):
        self.findings.append(f"{rule} {name}:{number}: {message}")

    def check_file(self, path):
        name = f"{WORKFLOW_DIR.as_posix()}/{path.name}"
        lines = path.read_text(encoding="utf-8").splitlines()
        self.check_lines(name, lines)
        self.check_permissions(name, lines)
        self.check_timeouts(name, lines)
        self.check_secret_scope(name, lines)
        self.check_step_scripts(name, lines)

    def check_lines(self, name, lines):
        # Column of the key of the run: block scalar being read, or None outside one.
        run_column = None
        for number, line in enumerate(lines, 1):
            in_run = run_column is not None and (not line.strip() or indent_of(line) > run_column)
            if not in_run:
                run_column = None
                if line.lstrip().startswith("#"):
                    continue
            match = None if in_run else KEY.match(line)
            inline_run = match is not None and match.group("key") == "run" \
                and not BLOCK_SCALAR.match(match.group("rest").strip())
            for expression in EXPRESSION.findall(line):
                if in_run or inline_run:
                    self.report("expression", name, number,
                                "${{ ... }} inside a run: script; pass the value through env:")
                if FORBIDDEN_CONTEXT.search(expression):
                    self.report("context", name, number,
                                f"the expression reads an outsider-controlled field: ${{{{{expression}}}}}")
                for secret, token in SECRET_REFERENCE.findall(expression):
                    referenced = secret or token
                    if referenced not in self.allowed_secrets:
                        self.report("secret", name, number, f"{referenced} is not an allowed secret")
            if match is None:
                continue
            key, value = match.group("key"), strip_value(match.group("rest"))
            if key == "uses":
                self.report("action", name, number, f"step uses an action ({value}); use plain commands")
            elif key == "image" or (key == "container" and value):
                if not DIGEST.match(value):
                    self.report("image", name, number, f"{value} is not pinned by digest (@sha256:...)")
            elif key == "pull_request_target" or (key == "on" and "pull_request_target" in value):
                self.report("trigger", name, number, "pull_request_target runs base-branch secrets on fork code")
            elif key == "run" and not inline_run:
                run_column = len(line) - len(line.lstrip(" -"))

    def check_permissions(self, name, lines):
        top_level = None
        for number, line in enumerate(lines, 1):
            match = KEY.match(line)
            if match is None or line.lstrip().startswith("#"):
                continue
            if match.group("key") == "permissions":
                if not match.group("indent"):
                    top_level = number
                self.check_permission_block(name, lines, number, match)
        if top_level is None:
            self.report("permissions", name, 1, "no top-level permissions: (contents: read)")

    def check_permission_block(self, name, lines, number, match):
        value = strip_value(match.group("rest"))
        if value:
            if "write" in value:
                self.report("permissions", name, number, f"permissions: {value} grants write access")
            return
        indent = indent_of(lines[number - 1])
        for offset, line in enumerate(lines[number:], number + 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if indent_of(line) <= indent:
                break
            entry = KEY.match(line)
            if entry and strip_value(entry.group("rest")) not in ("read", "none"):
                self.report("permissions", name, offset,
                            f"{entry.group('key')}: {strip_value(entry.group('rest'))} is more than read")

    def check_timeouts(self, name, lines):
        jobs_line = None
        for number, line in enumerate(lines, 1):
            if re.match(r"^jobs *:\s*(#.*)?$", line):
                jobs_line = number
                break
        if jobs_line is None:
            return
        job_indent = None
        job = None
        for number, line in enumerate(lines[jobs_line:], jobs_line + 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            indent = indent_of(line)
            if indent == 0:
                break
            if job_indent is None:
                job_indent = indent
            if indent == job_indent:
                self.close_job(name, job)
                key = KEY.match(line)
                job = [key.group("key") if key else line.strip(), number, False]
            elif job is not None and re.match(r"^ *timeout-minutes *: *\d+", line) \
                    and indent == job_indent + 2:
                job[2] = True
        self.close_job(name, job)

    def check_secret_scope(self, name, lines):
        steps = self.steps(lines)
        for number, line in enumerate(lines, 1):
            if line.lstrip().startswith("#"):
                continue
            referenced = [secret or token for expression in EXPRESSION.findall(line)
                          for secret, token in SECRET_REFERENCE.findall(expression)]
            if not referenced:
                continue
            step = next((step for step in steps if step[0] <= number <= step[1]), None)
            if step is None:
                self.report("scope", name, number,
                            f"{', '.join(referenced)} is named outside a step; name it in the env: of the one step that needs it")
                continue
            body = [text for text in lines[step[0] - 1:step[1]] if not text.lstrip().startswith("#")]
            if any(BUILD_COMMAND.search(text) for text in body):
                self.report("scope", name, number,
                            f"{', '.join(referenced)} is given to a step that runs the build")

    def check_step_scripts(self, name, lines):
        for first, last in self.steps(lines):
            script = self.run_script(lines, first, last)
            if script is None:
                continue
            number, block, body = script
            holds_secret = any(SECRET_REFERENCE.search(expression)
                               for text in lines[first - 1:last] if not text.lstrip().startswith("#")
                               for expression in EXPRESSION.findall(text))
            commands = [(line_number, text.strip()) for line_number, text in body
                        if text.strip() and not text.strip().startswith("#")]
            leading = commands[0] if commands else (number, "")
            unset = UNSET_LINE.match(leading[1]) if block else None
            if unset is None:
                self.report("unset", name, leading[0],
                            f"the script is not a block beginning with \"unset {' '.join(TOKEN_VARIABLES)}\"; "
                            "the runner gives every step the job token")
            else:
                missing = [variable for variable in TOKEN_VARIABLES if variable not in unset.group(1).split()]
                if missing:
                    self.report("unset", name, leading[0], f"the leading unset leaves {', '.join(missing)} set")
            for line_number, text in body:
                if unset is not None and (line_number, text.strip()) == leading:
                    continue
                for variable in sorted(set(TOKEN_NAME.findall(text))):
                    self.report("token", name, line_number, f"the script reads the job token ({variable})")
                if holds_secret:
                    for variable in sorted(set(ENV_FILE.findall(text))):
                        self.report("envfile", name, line_number,
                                    f"a step that holds a secret writes to {variable}, which the later steps read")
                if BUILD_COMMAND.search(text) and not text.strip().startswith("#") \
                        and not EXEC_LINE.match(text.strip()):
                    self.report("exec", name, line_number,
                                "the build is not started with exec as the only command of its line; the step's "
                                "shell would keep the job token in its initial environment")

    @staticmethod
    def run_script(lines, first, last):
        """(line of the run: key, block scalar?, [(line, text)] of the script) of a step, or None without one."""
        column = None
        for number in range(first, last + 1):
            line = lines[number - 1]
            if line.lstrip().startswith("#") or not line.strip():
                continue
            key_column = len(line) - len(line.lstrip(" -"))
            if column is None:
                column = key_column
            match = KEY.match(line)
            if match is None or key_column != column or match.group("key") != "run":
                continue
            rest = match.group("rest").strip()
            if not BLOCK_SCALAR.match(rest):
                return number, False, [(number, strip_value(rest))]
            body = []
            for index in range(number + 1, last + 1):
                text = lines[index - 1]
                if text.strip() and indent_of(text) <= column:
                    break
                body.append((index, text))
            return number, True, body
        return None

    @staticmethod
    def steps(lines):
        """(first line, last line) of every step, 1-based."""
        found = []
        number = 0
        while number < len(lines):
            if re.match(r"^ *steps *:\s*(#.*)?$", lines[number]):
                steps_indent = None
                start = None
                index = number + 1
                while index < len(lines):
                    line = lines[index]
                    if line.strip() and not line.lstrip().startswith("#"):
                        indent = indent_of(line)
                        if steps_indent is None:
                            steps_indent = indent
                        if indent < steps_indent:
                            break
                        if indent == steps_indent and line.lstrip().startswith("-"):
                            if start is not None:
                                found.append((start, index))
                            start = index + 1
                    index += 1
                if start is not None:
                    found.append((start, index))
                number = index
            else:
                number += 1
        return found

    def close_job(self, name, job):
        if job is not None and not job[2]:
            self.report("timeout", name, job[1], f"job {job[0]} declares no timeout-minutes")


def main(argv):
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--repo", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--require", action="append", default=[])
    parser.add_argument("--allow-secret", action="append", default=[])
    try:
        options = parser.parse_args(argv)
    except SystemExit as error:
        return 0 if error.code == 0 else 64
    directory = Path(options.repo) / WORKFLOW_DIR
    checker = Checker(options.allow_secret)
    for required in options.require:
        if not (directory / required).is_file():
            checker.report("required", f"{WORKFLOW_DIR.as_posix()}/{required}", 0, "the workflow is missing")
    files = sorted(directory.glob("*.yml")) + sorted(directory.glob("*.yaml")) if directory.is_dir() else []
    for path in files:
        checker.check_file(path)
    for finding in checker.findings:
        print(finding)
    if checker.findings:
        print(f"workflow policy: {len(checker.findings)} finding(s) in {len(files)} workflow(s)")
        return 1
    print(f"workflow policy: {len(files)} workflow(s), no finding")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
