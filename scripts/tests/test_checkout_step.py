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
Tests of the step "Check out the commit" of every workflow in
.forgejo/workflows (SC155): the step checks out the event commit GITHUB_SHA,
to which Forgejo attaches the status of the run, and never another one. The
script of the step is read from the workflow file and run with bash against a
throw-away bare repository behind a file:// URL; no runner, no network.

Run: python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests
"""
import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]
WORKFLOWS = REPOSITORY / ".forgejo" / "workflows"
STEP = "Check out the commit"
GIT = ["git", "-c", "user.name=SC155 Test", "-c", "user.email=sc155@example.invalid",
       "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=develop"]


def checkout_script(workflow):
    """The run: script of the step named STEP, dedented; None if the workflow has no such step."""
    lines = workflow.read_text(encoding="utf-8").splitlines()
    for index, line in enumerate(lines):
        if line.strip() == f"- name: {STEP}":
            step_indent = len(line) - len(line.lstrip())
            body = []
            run_indent = None
            for following in lines[index + 1:]:
                stripped = following.strip()
                indent = len(following) - len(following.lstrip())
                if stripped and indent <= step_indent:
                    break
                if run_indent is None:
                    if stripped == "run: |":
                        run_indent = indent
                    continue
                if stripped and indent <= run_indent:
                    break
                body.append(following)
            return textwrap.dedent("\n".join(body)) + "\n"
    return None


class CheckoutStepTest(unittest.TestCase):

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="checkout-step-"))
        self.addCleanup(shutil.rmtree, self.directory, True)
        self.home = self.directory / "home"
        self.home.mkdir()
        self.server = self.directory / "srv"
        self.server.mkdir()
        self.git("init", "-q", "--bare", str(self.server / "repo.git"))
        source = self.directory / "source"
        self.git("init", "-q", str(source))
        self.commits = []
        for message in ("A", "B"):
            self.git("-C", str(source), "commit", "-q", "--allow-empty", "-m", message)
            self.commits.append(self.git("-C", str(source), "rev-parse", "HEAD"))
        # A is the event commit; B was pushed after the event and is the tip by the time of the checkout.
        self.git("-C", str(source), "push", "-q", str(self.server / "repo.git"), "HEAD:refs/heads/develop")
        # A commit the server never received, as after a force push and garbage collection.
        stray = self.directory / "stray"
        self.git("init", "-q", str(stray))
        self.git("-C", str(stray), "commit", "-q", "--allow-empty", "-m", "C")
        self.unknown = self.git("-C", str(stray), "rev-parse", "HEAD")

    def git(self, *arguments):
        result = subprocess.run(GIT + list(arguments), capture_output=True, text=True, timeout=60,
                                env=self.environment())
        self.assertEqual(0, result.returncode, result.stderr)
        return result.stdout.strip()

    def environment(self, **extra):
        environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.home),
                       "GIT_CONFIG_NOSYSTEM": "1", "LC_ALL": "C"}
        environment.update(extra)
        return environment

    def run_step(self, workflow, event_commit):
        work = Path(tempfile.mkdtemp(prefix="work-" + workflow.stem + "-", dir=self.directory))
        script = self.directory / (work.name + ".sh")
        script.write_text(checkout_script(workflow), encoding="utf-8")
        environment = self.environment(GITHUB_SERVER_URL=f"file://{self.server}", GITHUB_REPOSITORY="repo",
                                       GITHUB_REF="refs/heads/develop", GITHUB_SHA=event_commit,
                                       CHECKOUT_TOKEN="sc155-synthetic-token")
        result = subprocess.run(["bash", "-e", str(script)], cwd=work, capture_output=True, text=True,
                                timeout=60, env=environment)
        head = subprocess.run(["git", "-C", str(work), "rev-parse", "-q", "--verify", "HEAD"],
                              capture_output=True, text=True, env=self.environment()).stdout.strip()
        return result, head

    def workflows(self):
        found = sorted(WORKFLOWS.glob("*.yml"))
        self.assertTrue(found, f"no workflow in {WORKFLOWS}")
        return found

    def test_every_workflow_has_the_step(self):
        for workflow in self.workflows():
            with self.subTest(workflow=workflow.name):
                self.assertIsNotNone(checkout_script(workflow), f"{workflow.name} has no step '{STEP}'")

    def test_the_event_commit_is_checked_out_although_the_ref_has_moved(self):
        event, tip = self.commits
        for workflow in self.workflows():
            with self.subTest(workflow=workflow.name):
                result, head = self.run_step(workflow, event)
                self.assertEqual(0, result.returncode, result.stdout + result.stderr)
                self.assertEqual(event, head, f"checked out {head}, the tip is {tip}")
                self.assertIn(f"checked out event commit {event}", result.stdout)

    def test_an_event_commit_the_server_cannot_hand_out_fails_the_step(self):
        for workflow in self.workflows():
            with self.subTest(workflow=workflow.name):
                result, head = self.run_step(workflow, self.unknown)
                self.assertNotEqual(0, result.returncode, result.stdout + result.stderr)
                self.assertIn("ref moved", result.stderr)
                self.assertIn(self.unknown, result.stderr)

    def test_an_unmoved_ref_passes(self):
        tip = self.commits[1]
        for workflow in self.workflows():
            with self.subTest(workflow=workflow.name):
                result, head = self.run_step(workflow, tip)
                self.assertEqual(0, result.returncode, result.stdout + result.stderr)
                self.assertEqual(tip, head)

    def test_an_event_commit_that_is_no_object_id_fails_the_step(self):
        for workflow in self.workflows():
            with self.subTest(workflow=workflow.name):
                result, head = self.run_step(workflow, "refs/heads/develop")
                self.assertNotEqual(0, result.returncode, result.stdout + result.stderr)
                self.assertIn("GITHUB_SHA is not an object id", result.stderr)
                self.assertEqual("", head)


if __name__ == "__main__":
    unittest.main()
