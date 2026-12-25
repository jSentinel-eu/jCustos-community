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
Tests of scripts/workflow-policy.py (SA44-F). Each test writes workflow files
into a throw-away repository directory and runs the script on it as the gate
does, as a separate process. The last tests run it on the workflows of this
repository with the arguments the gate's preflight stage passes (read from
scripts/gate.sh, so the file is the same in both editions).

Run: python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests
"""
import os
import shlex
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPOSITORY = os.path.dirname(SCRIPTS)
POLICY = os.path.join(SCRIPTS, "workflow-policy.py")
DIGEST = "sha256:" + "0123456789abcdef" * 4
IMAGE = f"eclipse-temurin:26-jdk@{DIGEST}"
UNSET = "unset FORGEJO_TOKEN GITHUB_TOKEN GITEA_TOKEN ACTIONS_RUNTIME_TOKEN ACTIONS_ID_TOKEN_REQUEST_TOKEN"
GATE_STEP = f"""      - name: Verification gate
        run: |
          {UNSET}
          exec scripts/gate.sh
"""

GOOD = f"""name: verify

on:
  push:
    branches:
      - develop

permissions:
  contents: read

jobs:
  gate:
    runs-on: docker
    container:
      image: {IMAGE}
    timeout-minutes: 60
    steps:
      - name: Check out the commit
        env:
          CHECKOUT_TOKEN: ${{{{ secrets.GITHUB_TOKEN }}}}
        run: |
          {UNSET}
          set -eu
          git fetch -q --depth 1 origin "$GITHUB_REF"

{GATE_STEP}"""


def run_policy(root, *args):
    result = subprocess.run([sys.executable, "-I", POLICY, "--repo", root, *args],
                            capture_output=True, text=True)
    return result.returncode, result.stdout


class WorkflowPolicyTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="workflow-policy-test-")
        self.root = self.directory.name
        os.makedirs(os.path.join(self.root, ".forgejo", "workflows"))

    def tearDown(self):
        self.directory.cleanup()

    def write(self, name, content):
        with open(os.path.join(self.root, ".forgejo", "workflows", name), "w", encoding="utf-8") as handle:
            handle.write(content)

    def check(self, *args):
        return run_policy(self.root, "--allow-secret", "GITHUB_TOKEN", *args)

    def test_conforming_workflow_passes(self):
        self.write("verify.yml", GOOD)
        code, output = self.check("--require", "verify.yml")
        self.assertEqual(0, code, output)
        self.assertIn("1 workflow(s), no finding", output)

    def test_missing_required_workflow_fails(self):
        self.write("verify.yml", GOOD)
        code, output = self.check("--require", "verify.yml", "--require", "mutation.yml")
        self.assertEqual(1, code, output)
        self.assertIn("required .forgejo/workflows/mutation.yml", output)

    def test_image_by_tag_fails(self):
        # The state of verify.yml up to SA44-F: a tag, which the registry can move.
        self.write("verify.yml", GOOD.replace(IMAGE, "eclipse-temurin:26-jdk"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("image .forgejo/workflows/verify.yml:15: eclipse-temurin:26-jdk is not pinned", output)

    def test_short_container_form_by_tag_fails(self):
        self.write("verify.yml", GOOD.replace(f"    container:\n      image: {IMAGE}\n",
                                              "    container: eclipse-temurin:26-jdk\n"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("image .forgejo/workflows/verify.yml:14:", output)

    def test_digest_of_wrong_length_fails(self):
        self.write("verify.yml", GOOD.replace(DIGEST, DIGEST[:-1]))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("is not pinned by digest", output)

    def test_action_fails(self):
        self.write("verify.yml", GOOD.replace("      - name: Verification gate\n",
                                              "      - uses: actions/checkout@v4\n      - name: Verification gate\n"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("action .forgejo/workflows/verify.yml:", output)
        self.assertIn("actions/checkout@v4", output)

    def test_pull_request_target_fails(self):
        self.write("verify.yml", GOOD.replace("  push:\n", "  pull_request_target:\n"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("trigger .forgejo/workflows/verify.yml:4:", output)

    def test_inline_trigger_list_with_pull_request_target_fails(self):
        self.write("verify.yml", GOOD.replace("on:\n  push:\n    branches:\n      - develop\n",
                                              "on: [push, pull_request_target]\n"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("trigger .forgejo/workflows/verify.yml:3:", output)

    def test_missing_permissions_fails(self):
        self.write("verify.yml", GOOD.replace("permissions:\n  contents: read\n", ""))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("permissions .forgejo/workflows/verify.yml:1: no top-level permissions", output)

    def test_write_permission_fails(self):
        self.write("verify.yml", GOOD.replace("  contents: read\n", "  contents: read\n  packages: write\n"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("permissions .forgejo/workflows/verify.yml:10: packages: write is more than read", output)

    def test_job_level_write_all_fails(self):
        self.write("verify.yml", GOOD.replace("    timeout-minutes: 60\n",
                                              "    timeout-minutes: 60\n    permissions: write-all\n"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("permissions: write-all grants write access", output)

    def test_job_without_timeout_fails(self):
        self.write("verify.yml", GOOD.replace("    timeout-minutes: 60\n", ""))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("timeout .forgejo/workflows/verify.yml:12: job gate declares no timeout-minutes", output)

    def test_timeout_of_a_step_does_not_count_for_the_job(self):
        self.write("verify.yml", GOOD.replace("    timeout-minutes: 60\n", "")
                   .replace("          exec scripts/gate.sh\n", "          exec scripts/gate.sh\n        timeout-minutes: 60\n"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("job gate declares no timeout-minutes", output)

    def test_expression_in_run_block_fails(self):
        self.write("verify.yml", GOOD.replace('          git fetch -q --depth 1 origin "$GITHUB_REF"\n',
                                              '          git fetch -q --depth 1 origin "${{ github.ref }}"\n'))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("expression .forgejo/workflows/verify.yml:24:", output)

    def test_expression_in_inline_run_fails(self):
        self.write("verify.yml", GOOD.replace(GATE_STEP, "      - name: Verification gate\n"
                                                         "        run: scripts/gate.sh ${{ github.ref_name }}\n"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("expression .forgejo/workflows/verify.yml:27:", output)

    def test_shell_comment_inside_run_block_is_still_the_script(self):
        self.write("verify.yml", GOOD.replace("          set -eu\n",
                                              "          set -eu\n          # ${{ github.ref }}\n"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("expression .forgejo/workflows/verify.yml:24:", output)

    def test_event_field_fails_even_through_env(self):
        self.write("verify.yml", GOOD.replace("          CHECKOUT_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n",
                                              "          CHECKOUT_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n"
                                              "          TITLE: ${{ github.event.pull_request.title }}\n"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("context .forgejo/workflows/verify.yml:21:", output)

    def test_secret_not_allowed_fails(self):
        self.write("verify.yml", GOOD)
        code, output = run_policy(self.root)
        self.assertEqual(1, code, output)
        self.assertIn("secret .forgejo/workflows/verify.yml:20: GITHUB_TOKEN is not an allowed secret", output)

    def test_other_secret_fails(self):
        self.write("verify.yml", GOOD.replace("secrets.GITHUB_TOKEN", "secrets.DEPLOY_PASSWORD"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("DEPLOY_PASSWORD is not an allowed secret", output)

    def test_github_token_context_counts_as_secret(self):
        self.write("verify.yml", GOOD.replace("secrets.GITHUB_TOKEN", "github.token"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("github.token is not an allowed secret", output)

    def test_secret_for_the_whole_job_fails(self):
        content = GOOD.replace("        env:\n          CHECKOUT_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n", "") \
            .replace("    timeout-minutes: 60\n",
                     "    timeout-minutes: 60\n    env:\n      CHECKOUT_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n")
        self.write("verify.yml", content)
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("scope .forgejo/workflows/verify.yml:18: GITHUB_TOKEN is named outside a step", output)

    def test_secret_given_to_the_build_step_fails(self):
        self.write("verify.yml", GOOD.replace("      - name: Verification gate\n",
                                              "      - name: Verification gate\n"
                                              "        env:\n          TOKEN: ${{ secrets.GITHUB_TOKEN }}\n"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("scope .forgejo/workflows/verify.yml:28: GITHUB_TOKEN is given to a step that runs the build",
                      output)

    def test_secret_given_to_a_maven_step_fails(self):
        self.write("verify.yml", GOOD.replace('          git fetch -q --depth 1 origin "$GITHUB_REF"\n',
                                              '          git fetch -q --depth 1 origin "$GITHUB_REF"\n'
                                              '          ./mvnw -B -DskipTests install\n'))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("GITHUB_TOKEN is given to a step that runs the build", output)

    # The runner puts the job token into the environment of every step (FORGEJO_TOKEN and its
    # GITHUB_TOKEN alias), whether the workflow names it or not; the rules below keep it from the build.

    def test_step_without_unset_fails(self):
        self.write("verify.yml", GOOD.replace(GATE_STEP, GATE_STEP.replace(f"          {UNSET}\n", "")))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("unset .forgejo/workflows/verify.yml:28: the script is not a block beginning with "
                      f"\"{UNSET}\"", output)

    def test_unset_that_leaves_a_name_set_fails(self):
        self.write("verify.yml", GOOD.replace(GATE_STEP, GATE_STEP.replace(" ACTIONS_RUNTIME_TOKEN", "")))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("unset .forgejo/workflows/verify.yml:28: the leading unset leaves ACTIONS_RUNTIME_TOKEN set",
                      output)

    def test_unset_after_another_command_fails(self):
        # A command before the unset still runs with the token, for example "set -- "$GITHUB_TOKEN"".
        self.write("verify.yml", GOOD.replace(f"          {UNSET}\n          set -eu\n",
                                              f"          set -eu\n          {UNSET}\n"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("unset .forgejo/workflows/verify.yml:22: the script is not a block beginning with", output)

    def test_unset_followed_by_a_command_on_its_line_fails(self):
        self.write("verify.yml", GOOD.replace(f"          {UNSET}\n          set -eu\n",
                                              f"          {UNSET}; set -eu\n"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("unset .forgejo/workflows/verify.yml:22:", output)

    def test_inline_run_of_the_build_fails(self):
        # The state of verify.yml before SA44-F's follow-up review: "run: scripts/gate.sh".
        self.write("verify.yml", GOOD.replace(GATE_STEP, "      - name: Verification gate\n"
                                                         "        run: scripts/gate.sh\n"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("unset .forgejo/workflows/verify.yml:27: the script is not a block", output)
        self.assertIn("exec .forgejo/workflows/verify.yml:27: the build is not started with exec", output)

    def test_build_without_exec_fails(self):
        self.write("verify.yml", GOOD.replace("          exec scripts/gate.sh\n", "          scripts/gate.sh\n"))
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("exec .forgejo/workflows/verify.yml:29: the build is not started with exec", output)

    def test_exec_with_a_further_command_on_its_line_fails(self):
        for line in ("          cd sub && exec ../mvnw -B verify\n", "          exec ./mvnw -B verify || true\n",
                     "          version=$(./mvnw -q help:evaluate)\n"):
            with self.subTest(line=line):
                self.write("verify.yml", GOOD.replace("          exec scripts/gate.sh\n", line))
                code, output = self.check()
                self.assertEqual(1, code, output)
                self.assertIn("exec .forgejo/workflows/verify.yml:29:", output)

    def test_job_token_read_in_a_script_fails(self):
        for reference, variable in (('"$FORGEJO_TOKEN"', "FORGEJO_TOKEN"), ('"${GITHUB_TOKEN}"', "GITHUB_TOKEN"),
                                    ("$GITEA_TOKEN", "GITEA_TOKEN"), ("ACTIONS_RUNTIME_TOKEN", "ACTIONS_RUNTIME_TOKEN")):
            with self.subTest(reference=reference):
                self.write("verify.yml", GOOD.replace("          exec scripts/gate.sh\n",
                                                      f"          printenv {reference} > token.txt\n"
                                                      "          exec scripts/gate.sh\n"))
                code, output = self.check()
                self.assertEqual(1, code, output)
                self.assertIn(f"token .forgejo/workflows/verify.yml:29: the script reads the job token ({variable})",
                              output)

    def test_env_file_written_by_a_step_that_holds_a_secret_fails(self):
        for target in ('"$GITHUB_ENV"', '"${GITHUB_OUTPUT}"', "$GITHUB_PATH", '"$FORGEJO_ENV"', '"$GITEA_STATE"'):
            with self.subTest(target=target):
                self.write("verify.yml", GOOD.replace('          git fetch -q --depth 1 origin "$GITHUB_REF"\n',
                                                      '          git fetch -q --depth 1 origin "$GITHUB_REF"\n'
                                                      f'          echo "LEAKED=$CHECKOUT_TOKEN" >> {target}\n'))
                code, output = self.check()
                self.assertEqual(1, code, output)
                self.assertIn("envfile .forgejo/workflows/verify.yml:25: a step that holds a secret writes to", output)

    def test_env_file_written_by_a_step_without_secret_passes(self):
        self.write("verify.yml", GOOD.replace("          exec scripts/gate.sh\n",
                                              '          echo "gate=started" >> "$GITHUB_OUTPUT"\n'
                                              "          exec scripts/gate.sh\n"))
        code, output = self.check()
        self.assertEqual(0, code, output)

    def test_token_handed_on_through_the_checkout_and_read_by_the_build_fails(self):
        # The probe of the review of SA44-F: it passed the policy as it was ("no finding", exit 0).
        content = GOOD.replace('          git fetch -q --depth 1 origin "$GITHUB_REF"\n',
                               '          git fetch -q --depth 1 origin "$GITHUB_REF"\n'
                               '          echo "LEAKED=$CHECKOUT_TOKEN" >> "$GITHUB_ENV"\n') \
            .replace(GATE_STEP, "      - name: Verification gate\n"
                                '        run: curl -H "Authorization: token $FORGEJO_TOKEN" '
                                "https://forgejo.invalid/api/v1/user; scripts/gate.sh\n")
        self.write("verify.yml", content)
        code, output = self.check()
        self.assertEqual(1, code, output)
        self.assertIn("envfile .forgejo/workflows/verify.yml:25: a step that holds a secret writes to GITHUB_ENV", output)
        self.assertIn("token .forgejo/workflows/verify.yml:28: the script reads the job token (FORGEJO_TOKEN)", output)
        self.assertIn("unset .forgejo/workflows/verify.yml:28:", output)
        self.assertIn("exec .forgejo/workflows/verify.yml:28:", output)

    def test_commented_out_lines_are_ignored(self):
        self.write("verify.yml", GOOD.replace("jobs:\n", "# uses: actions/checkout@v4\n"
                                                         "# image: eclipse-temurin:26-jdk\njobs:\n"))
        code, output = self.check()
        self.assertEqual(0, code, output)

    def test_usage_error(self):
        code, _ = run_policy(self.root, "--unknown")
        self.assertEqual(64, code)


def gate_arguments():
    """The arguments scripts/gate.sh passes to workflow-policy.py."""
    with open(os.path.join(SCRIPTS, "gate.sh"), encoding="utf-8") as handle:
        text = handle.read()
    invocation = "python3 -I scripts/workflow-policy.py"
    start = text.index(invocation) + len(invocation)
    return shlex.split(text[start:text.index(">", start)].replace("\\\n", " "))


class RepositoryWorkflowsTest(unittest.TestCase):
    """The workflows of this repository, checked with the arguments of the gate's preflight stage."""

    def test_gate_requires_the_verify_and_mutation_workflows(self):
        arguments = gate_arguments()
        required = [arguments[index + 1] for index, value in enumerate(arguments) if value == "--require"]
        self.assertIn("verify.yml", required)
        self.assertIn("mutation.yml", required)

    def test_repository_workflows_conform(self):
        code, output = run_policy(REPOSITORY, *gate_arguments())
        self.assertEqual(0, code, output)

    def test_repository_workflows_name_only_the_allowed_secrets(self):
        arguments = gate_arguments()
        allowed = {arguments[index + 1] for index, value in enumerate(arguments) if value == "--allow-secret"}
        code, output = run_policy(REPOSITORY)
        findings = [line for line in output.splitlines() if not line.startswith("workflow policy:")]
        named = {line.split(": ", 1)[1].split(" ", 1)[0] for line in findings}
        self.assertTrue(all(line.startswith("secret ") for line in findings), output)
        self.assertEqual(allowed, named, output)
        self.assertEqual(1 if findings else 0, code, output)


if __name__ == "__main__":
    unittest.main()
