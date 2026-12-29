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
Tests of scripts/maven-distribution.py (security analysis 2026-12-22, SC167).

mvnw checks distributionSha256Sum only when it downloads; a MAVEN_HOME that
already exists is run as it stands. The tests first show that with the real
mvnw of this repository: a directory planted at the path mvnw computes is
executed. Then they check that the script computes the same path and that the
check rejects every change to an installed distribution. The distribution is
synthetic (a few files with a manifest made for them), the wrapper and its
properties are the real ones; nothing is downloaded.

Run: python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests
"""
import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]
SCRIPT = REPOSITORY / "scripts" / "maven-distribution.py"
PROPERTIES = Path(".mvn") / "wrapper" / "maven-wrapper.properties"
MANIFEST = Path(".mvn") / "wrapper" / "maven-distribution.sha256"
PLANTED = "#!/bin/sh\necho planted maven \"$@\"\n"


class Checkout(unittest.TestCase):
    """A copy of the wrapper of this repository with a synthetic distribution installed for it."""

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="maven-distribution-"))
        self.addCleanup(shutil.rmtree, self.directory, True)
        self.root = self.directory / "edition"
        (self.root / PROPERTIES.parent).mkdir(parents=True)
        shutil.copy(REPOSITORY / PROPERTIES, self.root / PROPERTIES)
        shutil.copy(REPOSITORY / "mvnw", self.root / "mvnw")
        self.user_home = self.directory / "maven-user-home"
        self.environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.directory),
                            "MAVEN_USER_HOME": str(self.user_home), "LC_ALL": "C"}

    def run_script(self, *arguments, environment=None):
        return subprocess.run(["python3", "-I", str(SCRIPT), *arguments, "--root", str(self.root)],
                              capture_output=True, text=True, timeout=60, env=environment or self.environment)

    def home(self, environment=None):
        run = self.run_script("home", environment=environment)
        self.assertEqual(0, run.returncode, run.stderr)
        return Path(run.stdout.strip())

    def install(self):
        """Plants a distribution at the path mvnw runs and writes the manifest for exactly these files."""
        home = self.home()
        (home / "bin").mkdir(parents=True)
        (home / "lib").mkdir()
        (home / "bin" / "mvn").write_text(PLANTED, encoding="utf-8")
        (home / "bin" / "mvn").chmod(0o755)
        (home / "lib" / "maven-core.jar").write_bytes(b"synthetic core")
        (home / "LICENSE").write_text("synthetic licence\n", encoding="utf-8")
        (home / "mvnw.url").write_text("written by the wrapper\n", encoding="utf-8")
        properties = (self.root / PROPERTIES).read_text(encoding="utf-8")
        values = dict(line.split("=", 1) for line in properties.splitlines() if "=" in line and not line.startswith("#"))
        lines = [f"# distributionUrl={values['distributionUrl']}",
                 f"# distributionSha256Sum={values['distributionSha256Sum']}"]
        for path in sorted(["LICENSE", "bin/mvn", "lib/maven-core.jar"]):
            lines.append(f"{hashlib.sha256((home / path).read_bytes()).hexdigest()}  {path}")
        (self.root / MANIFEST).write_text("\n".join(lines) + "\n", encoding="utf-8")
        return home

    def assert_finding(self, run, text):
        self.assertEqual(1, run.returncode, run.stdout + run.stderr)
        self.assertIn(text, run.stdout)


class WrapperTest(Checkout):

    def test_mvnw_runs_a_planted_home_without_any_check_at_the_path_the_script_computes(self):
        """The premise of SC167, on the real wrapper; the script names the same path."""
        self.install()
        run = subprocess.run(["sh", str(self.root / "mvnw"), "--version"], capture_output=True, text=True,
                             timeout=60, env=self.environment, cwd=self.root)
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertEqual("planted maven --version", run.stdout.strip())

    def test_mvnw_repourl_moves_the_home_as_in_mvnw(self):
        environment = dict(self.environment, MVNW_REPOURL="https://mirror.example.invalid/maven2")
        home = self.home(environment)
        self.assertNotEqual(self.home(), home)
        (home / "bin").mkdir(parents=True)
        (home / "bin" / "mvn").write_text(PLANTED, encoding="utf-8")
        (home / "bin" / "mvn").chmod(0o755)
        run = subprocess.run(["sh", str(self.root / "mvnw"), "-q"], capture_output=True, text=True, timeout=60,
                             env=environment, cwd=self.root)
        self.assertEqual("planted maven -q", run.stdout.strip(), run.stderr)

    def test_the_standard_url_maps_to_the_directory_of_this_machine_layout(self):
        self.assertEqual(self.user_home / "wrapper" / "dists" / "apache-maven-4.0.0-rc-5" / "1d86e591", self.home())


class CheckTest(Checkout):

    def test_the_installed_distribution_that_matches_its_manifest_passes(self):
        self.install()
        run = self.run_script("check")
        self.assertEqual(0, run.returncode, run.stdout)
        self.assertIn("matches .mvn/wrapper/maven-distribution.sha256 (3 files)", run.stdout)

    def test_a_changed_byte_fails(self):
        home = self.install()
        (home / "bin" / "mvn").write_text(PLANTED + "# changed\n", encoding="utf-8")
        self.assert_finding(self.run_script("check"), "bin/mvn: different content")

    def test_an_additional_jar_below_lib_ext_fails(self):
        home = self.install()
        (home / "lib" / "ext").mkdir()
        (home / "lib" / "ext" / "extension.jar").write_bytes(b"extension")
        self.assert_finding(self.run_script("check"), "lib/ext/extension.jar: not part of the distribution")

    def test_a_deleted_file_fails(self):
        home = self.install()
        (home / "LICENSE").unlink()
        self.assert_finding(self.run_script("check"), "LICENSE: missing")

    def test_a_symbolic_link_fails(self):
        home = self.install()
        (home / "lib" / "maven-core.jar").unlink()
        (home / "lib" / "maven-core.jar").symlink_to(home / "LICENSE")
        self.assert_finding(self.run_script("check"), "lib/maven-core.jar: is a symbolic link")

    def test_a_missing_home_fails_without_downloading(self):
        self.install()
        shutil.rmtree(self.home())
        run = self.run_script("check")
        self.assert_finding(run, "does not exist: install the distribution with ./mvnw --version")
        self.assertFalse(self.home().exists())

    def test_a_missing_manifest_fails(self):
        self.install()
        (self.root / MANIFEST).unlink()
        self.assert_finding(self.run_script("check"), ".mvn/wrapper/maven-distribution.sha256 is missing")

    def test_a_manifest_for_another_distribution_fails(self):
        self.install()
        manifest = (self.root / MANIFEST).read_text(encoding="utf-8")
        (self.root / MANIFEST).write_text(manifest.replace("4.0.0-rc-5", "4.0.0-rc-4", 1), encoding="utf-8")
        self.assert_finding(self.run_script("check"), "was made for distributionUrl=")

    def test_a_missing_checksum_fails(self):
        self.install()
        properties = (self.root / PROPERTIES).read_text(encoding="utf-8")
        (self.root / PROPERTIES).write_text(
            "\n".join(line for line in properties.splitlines() if not line.startswith("distributionSha256Sum")) + "\n",
            encoding="utf-8")
        self.assert_finding(self.run_script("check"), "distributionSha256Sum is missing or malformed")

    def test_the_manifests_of_this_repository_name_its_distribution(self):
        manifest = (REPOSITORY / MANIFEST).read_text(encoding="utf-8")
        properties = (REPOSITORY / PROPERTIES).read_text(encoding="utf-8")
        for key in ("distributionUrl", "distributionSha256Sum"):
            value = next(line.split("=", 1)[1] for line in properties.splitlines() if line.startswith(key + "="))
            self.assertIn(f"# {key}={value}\n", manifest)
        self.assertIn("  lib/maven-core-4.0.0-rc-5.jar\n", manifest)
        self.assertIn("  bin/mvn\n", manifest)


class UmbrellaTest(Checkout):

    def umbrella(self, wrapper_version, checksum=True):
        umbrella = self.directory
        (umbrella / "pom.xml").write_text("<project><artifactId>jCustos-project-aggregator</artifactId></project>\n",
                                          encoding="utf-8")
        (umbrella / PROPERTIES.parent).mkdir(parents=True, exist_ok=True)
        lines = [line for line in (self.root / PROPERTIES).read_text(encoding="utf-8").splitlines()
                 if checksum or not line.startswith("distributionSha256Sum")]
        lines = [f"wrapperVersion={wrapper_version}" if line.startswith("wrapperVersion=") else line for line in lines]
        (umbrella / PROPERTIES).write_text("\n".join(lines) + "\n", encoding="utf-8")
        (umbrella / "mvnw").write_text("#!/bin/sh\n", encoding="utf-8")
        return umbrella

    def test_an_umbrella_wrapper_3_3_2_without_checksum_fails(self):
        """The state of the umbrella up to 00.86.00: it installs into the same MAVEN_HOME unchecked."""
        self.install()
        run = self.run_script("check", "--umbrella", str(self.umbrella("3.3.2", checksum=False)))
        self.assert_finding(run, "wrapperVersion 3.3.2, expected 3.3.4 or later")
        self.assertIn("distributionSha256Sum is not set", run.stdout)

    def test_an_umbrella_wrapper_with_the_same_pins_passes(self):
        self.install()
        run = self.run_script("check", "--umbrella", str(self.umbrella("3.3.4")))
        self.assertEqual(0, run.returncode, run.stdout)
        self.assertIn("the umbrella wrapper pins the same distribution", run.stdout)

    def test_an_umbrella_mvnw_without_properties_fails(self):
        self.install()
        umbrella = self.umbrella("3.3.4")
        (umbrella / PROPERTIES).unlink()
        self.assert_finding(self.run_script("check", "--umbrella", str(umbrella)), "mvnw exists without")

    def test_a_directory_that_is_no_umbrella_is_ignored(self):
        self.install()
        run = self.run_script("check", "--umbrella", str(self.directory / "nowhere"))
        self.assertEqual(0, run.returncode, run.stdout)

    def test_the_umbrella_of_this_checkout_pins_the_same_distribution(self):
        umbrella = REPOSITORY.parent
        if not (umbrella / "pom.xml").is_file() or "jCustos-project-aggregator" not in (umbrella / "pom.xml").read_text(
                encoding="utf-8"):
            self.skipTest("no umbrella checkout around this repository")
        properties = (umbrella / PROPERTIES).read_text(encoding="utf-8")
        self.assertIn("wrapperVersion=3.3.4", properties)
        self.assertEqual((REPOSITORY / PROPERTIES).read_text(encoding="utf-8"), properties)
        self.assertEqual((REPOSITORY / "mvnw").read_bytes(), (umbrella / "mvnw").read_bytes())
        self.assertTrue((umbrella / "mvnw").stat().st_mode & stat.S_IXUSR)


if __name__ == "__main__":
    unittest.main()
