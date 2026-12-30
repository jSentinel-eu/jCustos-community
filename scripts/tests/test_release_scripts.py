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
Tests of the release scripts and scripts/lib/release-common.sh (security
analysis 2026-12-22):

  SC156  the Central upload recipe hands the user token to curl on standard
         input, never as an argument, and the gate's check finds a curl
         command that passes a credential as an argument;
  SC157  a release build refuses Maven and JVM options from the environment,
         Maven arguments after "--" and the files of Maven's user
         configuration directory that the launcher reads besides
         settings.xml (decision SC157-D2), and runs with an allow-listed
         environment and MAVEN_SKIP_RC=true;
  SC158  JCUSTOS_RELEASE_KEY_FINGERPRINT from the environment is named as
         such, warned about, and refused by every run that signs;
  SC159  the registry release is built from "git archive" of the tag into an
         empty local repository with strict checksums, so ignored files of
         the working tree stay out, and --verify-published --compare checks
         that a second repository serves the same bytes;
  SC160  the deploy log lies in a private directory, never under a fixed name
         in a shared temporary directory, and the gate finds such names;
  SC161  the ClickUp download script is gone and its output path is ignored;
  SC162  MAVEN_REPO_CENTRAL is refused like the other option variables.
  RF15   the usage text, the release notes and FEATURES.md name every kind of
         file --compare compares (jc_published_suffixes), not "POM, jar and
         SBOM" only.

The scripts run as separate processes with bash, against a throw-away copy of
scripts/ and the root POM where they would write or need a release version.
No Maven build runs: every refusal comes before the build, and the copy holds
no Maven wrapper. Real curl against a loopback HTTP server, real gpg with a
throw-away key in a temporary GNUPGHOME; no network.

Run: python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests
"""
import base64
import http.server
import os
import pwd
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]
LIBRARY = REPOSITORY / "scripts" / "lib" / "release-common.sh"
PINNED = "4CCCE751C38AD66AB1DC94D044A7EECD37010CF3"
FOREIGN = "0123456789ABCDEF0123456789ABCDEF01234567"
CENTRAL = "https://central.sonatype.com"
REFUSED = ("MAVEN_OPTS", "MAVEN_ARGS", "MAVEN_DEBUG_OPTS", "MAVEN_MAIN_CLASS", "MAVEN_CONFIG",
           "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "JDK_JAVAC_OPTIONS", "_JAVA_OPTIONS", "MVNW_REPOURL",
           "MAVEN_USER_HOME", "MAVEN_REPO_CENTRAL")
VALUES = {"MVNW_REPOURL": "http://127.0.0.1:1", "MAVEN_MAIN_CLASS": "x", "MAVEN_USER_HOME": "/nonexistent",
          "MAVEN_REPO_CENTRAL": "http://127.0.0.1:1/"}
SCRIPTS = ("deploy-jsentinel.sh", "clean-bundle-for-central.sh")
USER_CONFIGURATION = ("extensions.xml", "maven-user.properties", "maven.properties", "maven-system.properties",
                      "toolchains.xml")


def tools(*names):
    return all(shutil.which(name) for name in names)


def clean_environment(home, **extra):
    """An environment without anything the release scripts refuse or take over."""
    environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "LC_ALL": "C",
                   "TMPDIR": str(home), "GIT_CONFIG_NOSYSTEM": "1"}
    if os.environ.get("JAVA_HOME"):
        environment["JAVA_HOME"] = os.environ["JAVA_HOME"]
    environment.update(extra)
    return environment


def library(snippet, environment, library_path=LIBRARY):
    return subprocess.run(["bash", "-c", f'. "{library_path}"; {snippet}'], capture_output=True, text=True,
                          timeout=120, env=environment)


class Workspace(unittest.TestCase):
    """A temporary home and, on request, a git copy of scripts/ with a chosen version."""

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="release-scripts-"))
        self.addCleanup(shutil.rmtree, self.directory, True)
        self.home = self.directory / "home"
        self.home.mkdir()

    def copy(self, version):
        clone = Path(tempfile.mkdtemp(prefix="clone-", dir=self.directory))
        shutil.copytree(REPOSITORY / "scripts", clone / "scripts",
                        ignore=shutil.ignore_patterns("__pycache__", "tests"))
        current = subprocess.run(["python3", "-I", str(LIBRARY.parent / "reactor.py"), "version"],
                                 capture_output=True, text=True, check=True).stdout.strip()
        pom = (REPOSITORY / "pom.xml").read_text(encoding="utf-8")
        (clone / "pom.xml").write_text(pom.replace(f"<version>{current}</version>", f"<version>{version}</version>"),
                                       encoding="utf-8")
        git = ["git", "-C", str(clone), "-c", "user.name=Release Test", "-c", "user.email=release@example.invalid",
               "-c", "commit.gpgsign=false"]
        environment = clean_environment(self.home)
        subprocess.run(git[:3] + ["init", "-q"], check=True, env=environment)
        subprocess.run(git + ["add", "-A"], check=True, env=environment)
        subprocess.run(git + ["commit", "-q", "-m", "release test"], check=True, env=environment)
        return clone

    def tag(self, clone, name):
        git = ["git", "-C", str(clone), "-c", "user.name=Release Test", "-c", "user.email=release@example.invalid",
               "-c", "tag.gpgsign=false"]
        subprocess.run(git + ["tag", "-a", "-m", name, name], check=True, env=clean_environment(self.home))

    def script(self, clone, name, *arguments, **environment):
        return subprocess.run(["bash", str(clone / "scripts" / name), *arguments], cwd=clone, capture_output=True,
                              text=True, timeout=300, env=clean_environment(self.home, **environment))


class CentralUploadRecipeTest(Workspace):
    """SC156."""

    def setUp(self):
        super().setUp()
        self.received = {}
        received = self.received

        class Publisher(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                received["path"] = self.path
                received["authorization"] = self.headers.get("Authorization")
                received["body"] = self.rfile.read(length)
                answer = b"sc156-deployment-id"
                self.send_response(201)
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            def log_message(self, *arguments):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Publisher)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    @unittest.skipUnless(tools("bash", "curl", "base64"), "needs bash, curl and base64")
    def test_the_recipe_uploads_without_the_token_in_an_argument(self):
        bundle_directory = self.directory / "bundle with space and it's quote"
        bundle_directory.mkdir()
        bundle = bundle_directory / "central-bundle.zip"
        content = b"PK\x03\x04sc156-" + secrets.token_bytes(64)
        bundle.write_bytes(content)
        user = "sc156-user"
        password = "sc156-secret-" + secrets.token_hex(12)
        token = base64.b64encode(f"{user}:{password}".encode()).decode()

        recipe = library(f'jc_central_upload_command "{bundle}" 9.9.9', clean_environment(self.home))
        self.assertEqual(0, recipe.returncode, recipe.stderr)
        command = recipe.stdout.replace(CENTRAL, f"http://127.0.0.1:{self.server.server_address[1]}")
        self.assertNotIn(CENTRAL, command)

        # A pass-through curl first on the PATH records the argument vector the shell hands over.
        wrappers = self.directory / "bin"
        wrappers.mkdir()
        record = self.directory / "curl-arguments.txt"
        (wrappers / "curl").write_text(
            f'#!/bin/sh\nfor argument in "$@"; do printf \'%s\\n\' "$argument" >>"{record}"; done\n'
            f'exec "{shutil.which("curl")}" "$@"\n', encoding="utf-8")
        (wrappers / "curl").chmod(0o755)
        environment = clean_environment(self.home, PATH=f"{wrappers}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                                        CENTRAL_USER=user, CENTRAL_PASSWORD=password)
        run = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=60, env=environment)

        self.assertEqual(0, run.returncode, run.stdout + run.stderr)
        arguments = record.read_text(encoding="utf-8")
        self.assertNotIn(password, arguments)
        self.assertNotIn(token, arguments)
        for option in ("--user", "-u"):
            self.assertNotIn(option, arguments.splitlines())
        self.assertEqual(f"Bearer {token}", self.received["authorization"])
        self.assertTrue(self.received["path"].startswith("/api/v1/publisher/upload?name=jCustos-V9.9.9&"),
                        self.received["path"])
        self.assertIn(b'name="bundle"', self.received["body"])
        self.assertIn(content, self.received["body"])

    def test_the_bundle_script_prints_the_recipe_of_the_library(self):
        text = (REPOSITORY / "scripts" / "clean-bundle-for-central.sh").read_text(encoding="utf-8")
        self.assertIn('jc_central_upload_command "$BUNDLE" "$VERSION"', text)
        self.assertNotIn("--user", text)

    def test_the_gate_check_finds_a_credential_on_a_curl_command_line(self):
        sample = self.directory / "sample.sh"
        sample.write_text('#!/bin/sh\n'
                          '# a comment about curl --user is no command\n'
                          'curl -fsS "https://example.invalid/a"\n'
                          'curl --request POST \\\n'
                          '  --user "$CENTRAL_USER:$CENTRAL_PASSWORD" \\\n'
                          '  https://example.invalid/b\n'
                          'curl -u "x:$TOKEN" https://example.invalid/c\n', encoding="utf-8")
        run = library(f'jc_credentials_on_command_line "{sample}"', clean_environment(self.home))
        self.assertEqual(0, run.returncode, run.stderr)
        lines = run.stdout.splitlines()
        self.assertEqual(2, len(lines), run.stdout)
        self.assertTrue(lines[0].startswith(f"{sample}:4: "), lines[0])
        self.assertTrue(lines[1].startswith(f"{sample}:7: "), lines[1])

    def test_the_scripts_of_this_repository_pass_the_gate_check(self):
        scripts = sorted(str(path) for path in (REPOSITORY / "scripts").glob("*.sh")) + [str(LIBRARY)]
        run = library("jc_credentials_on_command_line " + " ".join(f'"{path}"' for path in scripts),
                      clean_environment(self.home))
        self.assertEqual("", run.stdout)


@unittest.skipUnless(tools("bash", "git", "python3", "shasum", "java"), "needs bash, git, python3, shasum and java")
class BuildEnvironmentTest(Workspace):
    """SC157."""

    def assert_refused_before_the_build(self, run, message):
        output = run.stdout + run.stderr
        self.assertEqual(1, run.returncode, output)
        self.assertIn(f"[FAIL] {message}", run.stdout)
        self.assertNotRegex(run.stdout, r"(?m)^Build:")

    def test_every_variable_is_refused_by_both_release_scripts(self):
        clone = self.copy("9.9.9")
        for name in SCRIPTS:
            if name == "clean-bundle-for-central.sh" and not tools("tar", "zip", "unzip", "gpg"):
                continue
            for variable in REFUSED:
                with self.subTest(script=name, variable=variable):
                    run = self.script(clone, name, **{variable: VALUES.get(variable, "-Dsc157=1")})
                    self.assert_refused_before_the_build(run, f"{variable} is set")
                    self.assertFalse((clone / "target" / "release-9.9.9" / "build.log").exists())

    def test_maven_arguments_after_the_separator_are_refused_for_a_release(self):
        clone = self.copy("9.9.9")
        for name in SCRIPTS:
            if name == "clean-bundle-for-central.sh" and not tools("tar", "zip", "unzip", "gpg"):
                continue
            for extra in (["-o"], ["-Dmaven.repo.local.tail=/tmp/x"]):
                with self.subTest(script=name, extra=extra):
                    run = self.script(clone, name, "--", *extra)
                    self.assert_refused_before_the_build(run, "Maven arguments after -- would reach")

    def test_maven_user_configuration_files_are_refused_by_both_release_scripts(self):
        clone = self.copy("9.9.9")
        configuration = self.home / ".m2"
        configuration.mkdir()
        for name in SCRIPTS:
            if name == "clean-bundle-for-central.sh" and not tools("tar", "zip", "unzip", "gpg"):
                continue
            for file in USER_CONFIGURATION:
                with self.subTest(script=name, file=file):
                    marker = configuration / file
                    # A malformed descriptor, as the reviewer used: Maven stops on it if it ever reads it.
                    marker.write_text("<extensions><not-closed>\n" if file.endswith(".xml")
                                      else "maven.repo.local=/nonexistent/hijacked-repo\n", encoding="utf-8")
                    try:
                        run = self.script(clone, name)
                        self.assert_refused_before_the_build(run, f"{marker} exists")
                    finally:
                        marker.unlink()

    def test_a_dry_run_reports_every_user_configuration_file(self):
        configuration = self.home / ".m2"
        configuration.mkdir()
        for file in USER_CONFIGURATION:
            (configuration / file).write_text("x\n", encoding="utf-8")
        (configuration / "settings.xml").write_text("<settings/>\n", encoding="utf-8")
        run = library('JC_DRY_RUN=true; jc_check_build_environment 0; printf "failures=%s\\n" "$JC_CHECK_FAILURES"',
                      clean_environment(self.home))
        self.assertEqual(0, run.returncode, run.stderr)
        for file in USER_CONFIGURATION:
            self.assertIn(f"[FAIL] {configuration / file} exists", run.stdout)
        self.assertNotIn("settings.xml exists", run.stdout)
        self.assertIn(f"failures={len(USER_CONFIGURATION)}", run.stdout)

    def test_the_user_configuration_of_the_account_is_checked_whatever_home_says(self):
        account_home = pwd.getpwuid(os.getuid()).pw_dir
        run = library("jc_user_configuration_directories", clean_environment(self.home))
        self.assertEqual(0, run.returncode, run.stderr)
        directories = run.stdout.splitlines()
        self.assertIn(f"{self.home}/.m2", directories)
        self.assertIn(f"{account_home}/.m2", directories)

    def test_an_unknown_user_home_is_refused(self):
        run = library('JC_DRY_RUN=true; jc_check_build_environment 0; printf "failures=%s\\n" "$JC_CHECK_FAILURES"',
                      clean_environment(self.home, JAVA_HOME="/nonexistent"))
        self.assertIn("[FAIL] cannot determine user.home", run.stdout)
        self.assertIn("failures=1", run.stdout)

    def test_a_snapshot_keeps_its_maven_arguments(self):
        clone = self.copy("9.9.9-SNAPSHOT")
        run = self.script(clone, "deploy-jsentinel.sh", "--dry-run", "--", "-o")
        self.assertNotIn("Maven arguments after --", run.stdout + run.stderr)
        self.assertRegex(run.stdout, r"(?m)^Build: .* -o$")

    def test_the_release_build_receives_the_allow_list_only(self):
        polluted = {variable: VALUES.get(variable, "-Dsc157=1") for variable in REFUSED}
        polluted["SC157_UNLISTED"] = "leaked"
        maven_home = self.directory / "maven-user-home"
        run = library(f'jc_prepare_release_maven_home "{maven_home}"; jc_release_maven env',
                      clean_environment(self.home, **polluted))
        self.assertEqual(0, run.returncode, run.stderr)
        received = dict(line.split("=", 1) for line in run.stdout.splitlines() if "=" in line)
        self.assertEqual("true", received.get("MAVEN_SKIP_RC"))
        self.assertEqual(str(maven_home), received.get("MAVEN_USER_HOME"))
        self.assertEqual(str(self.home), received.get("HOME"))
        self.assertNotIn("SC157_UNLISTED", received)
        for variable in REFUSED:
            if variable != "MAVEN_USER_HOME":
                self.assertNotIn(variable, received)
        self.assertTrue(maven_home.is_dir())
        self.assertEqual(0o700, maven_home.stat().st_mode & 0o777)

    def test_mavenrc_is_not_read_by_a_release_build(self):
        launchers = sorted(Path.home().glob(".m2/wrapper/dists/apache-maven-4*/*/bin/mvn"))
        if not launchers:
            self.skipTest("no Maven 4 distribution under ~/.m2/wrapper/dists")
        launcher = launchers[-1]
        marker = self.directory / "mavenrc-was-read"
        (self.home / ".mavenrc").write_text(f'touch "{marker}"\n', encoding="utf-8")
        control = subprocess.run([str(launcher), "-v"], capture_output=True, text=True, timeout=120,
                                 env=clean_environment(self.home))
        self.assertTrue(marker.exists(), "control: the launcher reads ~/.mavenrc\n" + control.stdout + control.stderr)
        marker.unlink()
        run = library(f'jc_release_maven "{launcher}" -v', clean_environment(self.home))
        self.assertEqual(0, run.returncode, run.stdout + run.stderr)
        self.assertFalse(marker.exists(), "jc_release_maven let the launcher read ~/.mavenrc")

    def test_the_documentation_names_what_still_reaches_the_build(self):
        for document in ("scripts/deploy-jsentinel.sh", "scripts/clean-bundle-for-central.sh",
                         "docs/security/release-verification.md"):
            text = (REPOSITORY / document).read_text(encoding="utf-8")
            with self.subTest(document=document):
                for phrase in ("MAVEN_SKIP_RC", "~/.m2/settings.xml", "distributionSha256Sum", "MAVEN_DEBUG_OPTS",
                               "SC157-D2", "user.home", *(f"~/.m2/{file}" for file in USER_CONFIGURATION)):
                    self.assertTrue(phrase in text, f"{document} does not name {phrase}")


def serve(directory):
    """A loopback HTTP server that serves the files below directory."""

    class Files(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *arguments, **keywords):
            super().__init__(*arguments, directory=str(directory), **keywords)

        def log_message(self, *arguments):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Files)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class ReleaseSourceTest(Workspace):
    """SC159: what the registry release is built from."""

    def release_copy(self):
        clone = self.copy("9.9.9")
        shutil.copy2(REPOSITORY / ".gitignore", clone / ".gitignore")
        resources = clone / "jCustos-core" / "src" / "main" / "resources"
        resources.mkdir(parents=True)
        (resources / "tracked.properties").write_text("tracked=true\n", encoding="utf-8")
        git = ["git", "-C", str(clone), "-c", "user.name=Release Test", "-c", "user.email=release@example.invalid",
               "-c", "commit.gpgsign=false"]
        subprocess.run(git + ["add", "-A"], check=True, env=clean_environment(self.home))
        subprocess.run(git + ["commit", "-q", "-m", "resources"], check=True, env=clean_environment(self.home))
        # Ignored by .gitignore (*.p12, .env), so invisible to the clean-tree check.
        (resources / "ignored.p12").write_bytes(secrets.token_bytes(64))
        (resources / ".env").write_text("TOKEN=sc159\n", encoding="utf-8")
        return clone, resources

    def export(self, clone, dry_run):
        target = self.directory / f"export-{dry_run}"
        target.mkdir()
        run = library(f'JC_DRY_RUN={str(dry_run).lower()}; jc_export_release_source v9.9.9 "{target}"; '
                      'printf "description=%s\\n" "$JC_SOURCE_DESCRIPTION"', clean_environment(self.home),
                      clone / "scripts" / "lib" / "release-common.sh")
        return run, target

    def test_the_tree_with_ignored_files_counts_as_clean(self):
        clone, _ = self.release_copy()
        run = library("jc_tree_is_clean && echo clean", clean_environment(self.home),
                      clone / "scripts" / "lib" / "release-common.sh")
        self.assertEqual("clean", run.stdout.strip(), run.stderr)

    def test_the_export_of_the_tag_leaves_ignored_files_behind(self):
        clone, _ = self.release_copy()
        self.tag(clone, "v9.9.9")
        run, target = self.export(clone, False)
        self.assertEqual(0, run.returncode, run.stdout + run.stderr)
        self.assertIn("description=git archive of tag v9.9.9", run.stdout)
        resources = target / "jCustos-core" / "src" / "main" / "resources"
        self.assertTrue((resources / "tracked.properties").is_file())
        self.assertFalse((resources / "ignored.p12").exists())
        self.assertFalse((resources / ".env").exists())

    def test_a_dry_run_away_from_the_tag_copies_the_tree_without_ignored_files(self):
        clone, resources = self.release_copy()
        (resources / "untracked.properties").write_text("untracked=true\n", encoding="utf-8")
        run, target = self.export(clone, True)
        self.assertEqual(0, run.returncode, run.stdout + run.stderr)
        self.assertIn("description=WORKING TREE at", run.stdout)
        self.assertIn("not releasable", run.stdout)
        copied = target / "jCustos-core" / "src" / "main" / "resources"
        self.assertTrue((copied / "tracked.properties").is_file())
        self.assertTrue((copied / "untracked.properties").is_file())
        self.assertFalse((copied / "ignored.p12").exists())
        self.assertFalse((copied / ".env").exists())

    def test_the_attributes_file_of_the_account_does_not_reach_the_export(self):
        clone, resources = self.release_copy()
        self.tag(clone, "v9.9.9")
        attributes = self.directory / "account-attributes"
        attributes.write_text("*.properties export-ignore\n", encoding="utf-8")
        (self.home / ".gitconfig").write_text(f"[core]\n\tattributesFile = {attributes}\n", encoding="utf-8")
        probe = subprocess.run(["git", "-C", str(clone), "archive", "--format=tar", "v9.9.9"], capture_output=True,
                               env=clean_environment(self.home))
        self.assertNotIn(b"tracked.properties", probe.stdout, "plain git archive applies core.attributesFile")
        run, target = self.export(clone, False)
        self.assertEqual(0, run.returncode, run.stdout + run.stderr)
        self.assertTrue((target / "jCustos-core" / "src" / "main" / "resources" / "tracked.properties").is_file())

    def test_info_attributes_of_the_repository_are_a_failed_check(self):
        clone, _ = self.release_copy()
        self.tag(clone, "v9.9.9")
        info = clone / ".git" / "info" / "attributes"
        info.parent.mkdir(exist_ok=True)
        info.write_text("# only a comment\n\n", encoding="utf-8")
        run, target = self.export(clone, False)
        self.assertEqual(0, run.returncode, run.stdout + run.stderr)
        self.assertIn(f"[ok]   no attributes from {info} in the export of v9.9.9", run.stdout)
        info.write_text("# a comment\n*.properties export-ignore\n", encoding="utf-8")
        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                shutil.rmtree(self.directory / f"export-{dry_run}", ignore_errors=True)
                run, target = self.export(clone, dry_run)
                self.assertIn(f'[FAIL] {info} sets attributes that git archive would apply to the export of v9.9.9 '
                              '("*.properties export-ignore"); move it away', run.stdout)
                if dry_run:
                    self.assertEqual(0, run.returncode, run.stdout + run.stderr)
                else:
                    self.assertEqual(1, run.returncode, run.stdout + run.stderr)
                    self.assertEqual([], list(target.iterdir()))

    def test_a_real_run_away_from_the_tag_exports_nothing(self):
        clone, _ = self.release_copy()
        run, target = self.export(clone, False)
        self.assertEqual(1, run.returncode, run.stdout + run.stderr)
        self.assertIn("a release is built from the tag only", run.stderr)
        self.assertEqual([], list(target.iterdir()))

    @unittest.skipUnless(tools("bash", "git", "python3", "shasum", "java", "tar"),
                         "needs bash, git, python3, shasum, java and tar")
    def test_the_release_build_runs_in_the_export_against_an_empty_repository(self):
        clone, _ = self.release_copy()
        self.tag(clone, "v9.9.9")
        # The copy holds no Maven wrapper, so the build itself fails right after it is started.
        run = self.script(clone, "deploy-jsentinel.sh", "--dry-run")
        work = clone / "target" / "registry-release-9.9.9"
        self.assertIn("Source:           git archive of tag v9.9.9", run.stdout)
        self.assertIn(f"Build directory:  {work / 'source'}", run.stdout)
        self.assertIn(f"Local repository: {work / 'local-repository'} (empty)", run.stdout)
        build = re.search(r"(?m)^Build: (.*)$", run.stdout)
        self.assertIsNotNone(build, run.stdout)
        self.assertIn(" -C ", build.group(1))
        self.assertIn(f"-Dmaven.repo.local={work / 'local-repository'}", build.group(1))
        self.assertIn(f"Log:   {work / 'deploy.log'}", run.stdout)
        self.assertTrue((work / "deploy.log").is_file())
        self.assertFalse((work / "source" / "jCustos-core" / "src" / "main" / "resources" / "ignored.p12").exists())
        self.assertEqual([], list((work / "local-repository").iterdir()))


class CompareTest(Workspace):
    """SC159: --verify-published --compare; RF15: its documentation names every kind of file it compares."""

    @unittest.skipUnless(tools("bash", "curl", "shasum"), "needs bash, curl and shasum")
    def test_the_comparison_reports_same_different_and_missing_files(self):
        served = self.directory / "served"
        served.mkdir()
        (served / "same.jar").write_bytes(b"sc159-same")
        (served / "different.jar").write_bytes(b"sc159-other")
        local = self.directory / "local"
        local.mkdir()
        (local / "same.jar").write_bytes(b"sc159-same")
        (local / "different.jar").write_bytes(b"sc159-mine")
        (local / "missing.jar").write_bytes(b"sc159-missing")
        server = serve(served)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        snippet = "JC_DRY_RUN=true; " + "; ".join(
            f'jc_same_bytes "{local / name}" "{base}/{name}" {name}' for name in
            ("same.jar", "different.jar", "missing.jar")) + '; printf "failures=%s\\n" "$JC_CHECK_FAILURES"'
        run = library(snippet, clean_environment(self.home))
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertIn("[ok]   same bytes: same.jar", run.stdout)
        self.assertIn("[FAIL] different bytes: different.jar", run.stdout)
        self.assertIn(f"[FAIL] not published for comparison: {base}/missing.jar", run.stdout)
        self.assertIn("failures=2", run.stdout)
        self.assertEqual(sorted(["same.jar", "different.jar", "missing.jar"]),
                         sorted(path.name for path in local.iterdir()))

    def test_compare_is_a_usage_error_outside_verify_published(self):
        clone = self.copy("9.9.9")
        for arguments in (["--compare", "https://repo.maven.apache.org/maven2"],
                          ["--verify-published", "--compare", "not-a-url"],
                          ["--verify-published", "--compare", "http://repo.maven.apache.org/maven2"]):
            with self.subTest(arguments=arguments):
                run = self.script(clone, "deploy-jsentinel.sh", *arguments)
                self.assertEqual(64, run.returncode, run.stdout + run.stderr)

    def test_a_plain_http_base_url_is_refused_outside_the_loopback_interface(self):
        # Over plain HTTP anyone on the path can answer with the local bytes: a false "same bytes".
        accepted = ("https://repo.maven.apache.org/maven2", "http://127.0.0.1", "http://127.0.0.1:8080/maven2",
                    "http://localhost:9", "http://[::1]:9/x")
        refused = ("http://repo.maven.apache.org/maven2", "http://127.0.0.1.example.org",
                   "http://localhost:80" + "@example.org/", "https://user@example.org", "https://", "ftp://example.org",
                   "not-a-url", "")
        snippet = "; ".join(f"jc_acceptable_base_url '{url}' && echo 'yes {url}' || echo 'no {url}'"
                            for url in accepted + refused)
        run = library(snippet, clean_environment(self.home))
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertEqual([f"yes {url}" for url in accepted] + [f"no {url}" for url in refused],
                         run.stdout.splitlines())

    def test_the_verify_base_url_is_refused_over_plain_http(self):
        clone = self.copy("9.9.9")
        run = self.script(clone, "deploy-jsentinel.sh", "--verify-published",
                          JCUSTOS_VERIFY_BASE_URL="http://repo.maven.apache.org/maven2")
        self.assertEqual(64, run.returncode, run.stdout + run.stderr)
        self.assertIn("JCUSTOS_VERIFY_BASE_URL must be an https:// URL", run.stderr)
        self.assertNotIn("Verifying", run.stdout)

    def test_the_documentation_of_compare_names_every_kind_of_file_it_compares(self):
        # RF15: since SC168 --compare covers every published kind of file; the usage text, the release
        # notes and FEATURES.md said "POM, jar and SBOM", so a differing Javadoc jar looked like a bug.
        suffixes = library('jc_published_suffixes jCustos-core', clean_environment(self.home))
        self.assertEqual(0, suffixes.returncode, suffixes.stderr)
        self.assertEqual([".pom", ".jar", "-sources.jar", "-javadoc.jar", "-cyclonedx.json", "-cyclonedx.xml"],
                         suffixes.stdout.split())
        run = subprocess.run(["bash", str(REPOSITORY / "scripts" / "deploy-jsentinel.sh"), "--help"],
                             capture_output=True, text=True, timeout=60, env=clean_environment(self.home))
        self.assertEqual(0, run.returncode, run.stderr)
        usage = re.search(r"(?ms)^  --compare <base URL>\n(.*?)^  --", run.stdout)
        self.assertIsNotNone(usage, run.stdout)
        usage_text = " ".join(usage.group(1).split())
        notes = "\n".join((REPOSITORY / name).read_text(encoding="utf-8")
                          for name in ("RELEASE-NOTES-00.87.00.md", "RELEASE-NOTES-00.87.00-DETAILS.md"))
        notes_row = next(line for line in notes.splitlines() if line.startswith("| `--verify-published --compare"))
        features = (REPOSITORY / "FEATURES.md").read_text(encoding="utf-8")
        features_row = next(line for line in features.splitlines()
                            if line.startswith("| `deploy-jsentinel.sh --verify-published <version> --compare"))
        for name, text, words in (
                ("usage", usage_text, ("POM", "jar", "sources", "Javadoc", "both SBOM formats")),
                ("release notes", notes_row, ("POM", "jar", "sources", "Javadoc", "both SBOM formats")),
                ("FEATURES.md", features_row, ("POM", "Jar", "Sources-Jar", "Javadoc-Jar", "-cyclonedx.json",
                                               "-cyclonedx.xml"))):
            with self.subTest(document=name):
                self.assertNotIn("POM, jar and SBOM", text)
                self.assertNotIn("POM, Jar und SBOM", text)
                for word in words:
                    self.assertIn(word, text)


class TemporaryNameTest(Workspace):
    """SC160."""

    def test_the_gate_check_finds_fixed_temporary_names(self):
        script = self.directory / "sample.sh"
        script.write_text('# LOG="${TMPDIR:-/tmp}/commented.log"\n'
                          'LOG="${TMPDIR:-/tmp}/fixed.log"\n'
                          'OTHER=/tmp/fixed-too\n'
                          'DIR=$(mktemp -d "${TMPDIR:-/tmp}/private.XXXXXX")\n'
                          'A="$TMPDIR/plain"\n'
                          'B="${TMPDIR}/braced"\n'
                          'echo x >/tmp/redirected\n'
                          'echo x 2> "$TMPDIR"/quoted\n'
                          'cp a /var/tmp/argument\n'
                          'F=$(mktemp) && echo x > /tmp/beside-mktemp\n'
                          'cd /tmp\n'
                          'H="$HOME/tmp/not-shared"\n'
                          'echo ok # see /tmp/trailing-comment\n', encoding="utf-8")
        run = library(f'jc_fixed_temporary_names "{script}"', clean_environment(self.home))
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertEqual([f'{script}:2: LOG="${{TMPDIR:-/tmp}}/fixed.log"', f"{script}:3: OTHER=/tmp/fixed-too",
                          f'{script}:5: A="$TMPDIR/plain"', f'{script}:6: B="${{TMPDIR}}/braced"',
                          f"{script}:7: echo x >/tmp/redirected", f'{script}:8: echo x 2> "$TMPDIR"/quoted',
                          f"{script}:9: cp a /var/tmp/argument",
                          f"{script}:10: F=$(mktemp) && echo x > /tmp/beside-mktemp"],
                         run.stdout.splitlines())

    def test_the_scripts_of_this_repository_pass_the_gate_check(self):
        scripts = sorted(str(path) for path in (REPOSITORY / "scripts").glob("*.sh")) + \
                  sorted(str(path) for path in (REPOSITORY / "scripts" / "lib").glob("*.sh"))
        run = library("jc_fixed_temporary_names " + " ".join(f'"{path}"' for path in scripts),
                      clean_environment(self.home))
        self.assertEqual("", run.stdout, run.stdout)

    @unittest.skipUnless(tools("bash", "git", "python3", "java"), "needs bash, git, python3 and java")
    def test_a_prepared_name_in_the_temporary_directory_is_left_alone(self):
        shared = self.directory / "shared"
        shared.mkdir()
        shared.chmod(0o1777)
        sentinel = self.directory / "sentinel.txt"
        sentinel.write_text("sc160 sentinel\n", encoding="utf-8")
        (shared / "jcustos-community-deploy.log").symlink_to(sentinel)
        clone = self.copy("9.9.9-SNAPSHOT")
        run = self.script(clone, "deploy-jsentinel.sh", "--dry-run", TMPDIR=str(shared))
        log = re.search(r"(?m)^Log:   (.*)$", run.stdout)
        self.assertIsNotNone(log, run.stdout + run.stderr)
        log = Path(log.group(1))
        self.assertEqual("sc160 sentinel\n", sentinel.read_text(encoding="utf-8"))
        self.assertEqual(shared, log.parent.parent)
        self.assertTrue(log.parent.name.startswith("jcustos-community-deploy."), log)
        self.assertEqual(0o700, log.parent.stat().st_mode & 0o777)
        self.assertTrue(log.is_file(), "the log is kept after the run")
        check = self.script(clone, "deploy-jsentinel.sh", "--check-log", str(log))
        self.assertIn("the log shows no upload to the registry", check.stdout)


class PrivateMaterialTest(unittest.TestCase):
    """SC161: ClickUp snapshots are private material of the umbrella repository."""

    def test_the_download_script_is_gone(self):
        self.assertFalse((REPOSITORY / "scripts" / "download-clickup-prompts.py").exists())

    @unittest.skipUnless(tools("git"), "needs git")
    def test_the_snapshot_directory_is_ignored(self):
        for path in ("docs/clickup-snapshot/PLAN.md", "docs/clickup-snapshot/v00.79.00/prompts/006-x.md"):
            with self.subTest(path=path):
                run = subprocess.run(["git", "-C", str(REPOSITORY), "check-ignore", "-q", "--no-index", path])
                self.assertEqual(0, run.returncode)


class TrustAnchorTest(Workspace):
    """SC158."""

    def test_a_fingerprint_from_the_environment_is_named_and_warned_about(self):
        run = library("JC_DRY_RUN=true; jc_check_trust_anchor; jc_warn_fingerprint_source; jc_release_key_description",
                      clean_environment(self.home, JCUSTOS_RELEASE_KEY_FINGERPRINT=FOREIGN.lower()))
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertIn(f"release signing key pinned: {FOREIGN} (from JCUSTOS_RELEASE_KEY_FINGERPRINT", run.stdout)
        warnings = [line for line in run.stderr.splitlines() if line.startswith("WARNING:")]
        self.assertTrue(any(FOREIGN in line for line in warnings), run.stderr)
        self.assertTrue(any(PINNED in line for line in warnings), run.stderr)
        self.assertIn(f"{FOREIGN} (from JCUSTOS_RELEASE_KEY_FINGERPRINT", run.stdout.splitlines()[-1])

    def test_the_pinned_fingerprint_needs_no_warning(self):
        run = library("JC_DRY_RUN=true; jc_check_trust_anchor; jc_warn_fingerprint_source; "
                      "jc_require_tracked_release_key; jc_release_key_description", clean_environment(self.home))
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertIn(f"  [ok]   release signing key pinned: {PINNED}\n", run.stdout)
        self.assertNotIn("WARNING", run.stderr)
        self.assertIn("[ok]   the release key is the one pinned", run.stdout)
        self.assertEqual(f"{PINNED} (pinned in scripts/lib/release-common.sh)", run.stdout.splitlines()[-1])

    def test_a_run_that_signs_refuses_a_fingerprint_from_the_environment(self):
        run = library('JC_DRY_RUN=true; jc_require_tracked_release_key; printf "failures=%s\\n" "$JC_CHECK_FAILURES"',
                      clean_environment(self.home, JCUSTOS_RELEASE_KEY_FINGERPRINT=PINNED))
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertIn("[FAIL] JCUSTOS_RELEASE_KEY_FINGERPRINT is set", run.stdout)
        self.assertIn("failures=1", run.stdout)

    def test_the_relocation_bundle_refuses_the_variable_even_in_a_dry_run(self):
        clone = self.copy("9.9.9")
        run = self.script(clone, "build-relocation-bundle.sh", "--dry-run", "00.81.10",
                          JCUSTOS_RELEASE_KEY_FINGERPRINT=FOREIGN)
        self.assertEqual(1, run.returncode, run.stdout + run.stderr)
        self.assertIn("[FAIL] JCUSTOS_RELEASE_KEY_FINGERPRINT is set", run.stdout)
        self.assertIn("WARNING: JCUSTOS_RELEASE_KEY_FINGERPRINT", run.stderr)
        self.assertEqual([], sorted(clone.glob("target/**/*.asc")))
        control = self.script(clone, "build-relocation-bundle.sh", "--dry-run", "00.81.10")
        self.assertEqual(0, control.returncode, control.stdout + control.stderr)

    @unittest.skipUnless(tools("bash", "git", "python3", "shasum", "java"), "needs bash, git, python3, shasum and java")
    def test_a_release_of_either_script_refuses_the_variable(self):
        clone = self.copy("9.9.9")
        for name in SCRIPTS:
            with self.subTest(script=name):
                run = self.script(clone, name, "--dry-run", JCUSTOS_RELEASE_KEY_FINGERPRINT=FOREIGN)
                self.assertNotEqual(0, run.returncode, run.stdout + run.stderr)
                self.assertIn("[FAIL] JCUSTOS_RELEASE_KEY_FINGERPRINT is set", run.stdout)
                self.assertIn("WARNING: JCUSTOS_RELEASE_KEY_FINGERPRINT", run.stderr)

    def test_the_published_documents_are_checked_against_the_pinned_key(self):
        version = subprocess.run(["python3", "-I", str(LIBRARY.parent / "reactor.py"), "version"],
                                 capture_output=True, text=True, check=True).stdout.strip()
        run = library(f'jc_security_policy "{version}"',
                      clean_environment(self.home, JCUSTOS_RELEASE_KEY_FINGERPRINT=FOREIGN))
        self.assertEqual(0, run.returncode, run.stdout + run.stderr)

    @unittest.skipUnless(tools("bash", "gpg", "gpgconf"), "needs bash and gpg")
    def test_a_foreign_signature_is_accepted_only_under_the_warning(self):
        gnupg = Path(tempfile.mkdtemp(prefix="g", dir="/tmp" if Path("/tmp").is_dir() else None))
        self.addCleanup(shutil.rmtree, gnupg, True)
        gnupg.chmod(0o700)
        environment = clean_environment(self.home, GNUPGHOME=str(gnupg))
        self.addCleanup(subprocess.run, ["gpgconf", "--kill", "all"], env=environment, capture_output=True)
        subprocess.run(["gpg", "--batch", "--passphrase", "", "--quick-generate-key",
                        "SC158 Test <sc158@example.invalid>", "ed25519", "sign", "1d"],
                       env=environment, capture_output=True, check=True, timeout=120)
        listing = subprocess.run(["gpg", "--batch", "--with-colons", "--list-secret-keys"], env=environment,
                                 capture_output=True, text=True, check=True).stdout
        fingerprint = re.search(r"(?m)^fpr:+([0-9A-F]{40}):", listing).group(1)
        artefact = self.directory / "artefact.txt"
        artefact.write_text("sc158\n", encoding="utf-8")
        subprocess.run(["gpg", "--batch", "--yes", "--armor", "--local-user", fingerprint, "--detach-sign",
                        str(artefact)], env=environment, capture_output=True, check=True, timeout=60)
        check = f'jc_signature_is_pinned "{artefact}.asc" "{artefact}" && echo accepted || echo rejected'
        pinned = library(check, environment)
        self.assertEqual("rejected", pinned.stdout.strip(), pinned.stderr)
        overridden = library("jc_warn_fingerprint_source; " + check,
                             dict(environment, JCUSTOS_RELEASE_KEY_FINGERPRINT=fingerprint))
        self.assertEqual("accepted", overridden.stdout.strip(), overridden.stderr)
        self.assertIn(f"WARNING:   {fingerprint}", overridden.stderr)


if __name__ == "__main__":
    unittest.main()
