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
Tests of jc_verify_published of scripts/lib/release-common.sh, the check of
what the registry serves after a release upload and on --verify-published
(security analysis 2026-12-22, SC168). Up to 00.86.00 the check fetched POM,
jar and JSON SBOM only and verified nothing but the signature, so the signed
files of an older release served under a newer version passed, and sources,
Javadoc and the XML SBOM were never fetched.

Synthetic releases 0.0.1 and 0.0.2 of jCustos-core with all six kinds of file,
signed with a throw-away key in a temporary GNUPGHOME, served by a real HTTP
server on the loopback interface; real curl and gpg, no network.

RF01: after the upload the files are compared with what the release build
installed into its local repository (install:install before deploy:deploy),
not with the source tree. Maven 4 publishes the consumer POM as <a>-<v>.pom and
the source POM as <a>-<v>-build.pom; up to RF01 the BOM's POM was compared with
jCustos-bom/pom.xml and every real release failed after its upload. The
jCustos-bom cases model that with a consumer POM whose bytes differ from the
source POM.

RF15: --compare compares every kind of file the check fetches with the copy in
a second repository; a Javadoc jar that differs there alone fails the run.

Run: python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests
"""
import hashlib
import http.server
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]
LIBRARY = REPOSITORY / "scripts" / "lib" / "release-common.sh"
DEPLOY = REPOSITORY / "scripts" / "deploy-jsentinel.sh"
MODULE = "jCustos-core"
BOM = "jCustos-bom"
GROUP_PATH = "eu/jsentinel"
SUFFIXES = (".pom", ".jar", "-sources.jar", "-javadoc.jar", "-cyclonedx.json", "-cyclonedx.xml")


def tools(*names):
    return all(shutil.which(name) for name in names)


def jar(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def pom_properties(artifact, version):
    return f"artifactId={artifact}\ngroupId=eu.jsentinel\nversion={version}\n"


def release_files(version, artifact=MODULE, variant=""):
    """{suffix: bytes} of a synthetic release of artifact; variant changes the bytes, not the coordinates."""
    properties = f"META-INF/maven/eu.jsentinel/{artifact}/pom.properties"
    return {
        ".pom": (f'<?xml version="1.0" encoding="UTF-8"?>\n<project xmlns="http://maven.apache.org/POM/4.0.0">\n'
                 f"  <parent><groupId>eu.jsentinel</groupId><artifactId>jCustos-community-parent</artifactId>"
                 f"<version>{version}</version></parent>\n  <artifactId>{artifact}</artifactId>\n"
                 f"<!--{variant}--></project>\n").encode(),
        ".jar": jar({properties: pom_properties(artifact, version), "Core.class": f"core {variant}"}),
        "-sources.jar": jar({properties: pom_properties(artifact, version), "Core.java": f"class Core {{}} //{variant}"}),
        "-javadoc.jar": jar({"index.html": f"<html><head><title>Overview (Sentinel for Java {version} API)</title>"
                                           f"</head><body>{variant}</body></html>"}),
        "-cyclonedx.json": json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": variant,
                                       "metadata": {"component": {"group": "eu.jsentinel", "name": artifact,
                                                                  "version": version}}}).encode(),
        "-cyclonedx.xml": (f'<?xml version="1.0" encoding="UTF-8"?>\n<bom xmlns="http://cyclonedx.org/schema/bom/1.6">'
                           f"<metadata><component type=\"library\"><group>eu.jsentinel</group><name>{artifact}</name>"
                           f"<version>{version}</version></component></metadata><!--{variant}--></bom>\n").encode(),
    }


def bom_poms(version):
    """(source POM, consumer POM) of a synthetic jCustos-bom: Maven 4 drops the comments and reformats the root."""
    entries = ("  <dependencyManagement><dependencies><dependency><groupId>eu.jsentinel</groupId>"
               f"<artifactId>jCustos-core</artifactId><version>{version}</version></dependency>"
               "</dependencies></dependencyManagement>\n")
    source = ('<?xml version="1.0" encoding="UTF-8"?>\n<project xmlns="http://maven.apache.org/POM/4.0.0"\n'
              '         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">\n  <modelVersion>4.0.0</modelVersion>\n'
              "  <!-- This POM deliberately has NO <parent>. -->\n  <groupId>eu.jsentinel</groupId>\n"
              f"  <artifactId>{BOM}</artifactId>\n  <version>{version}</version>\n  <packaging>pom</packaging>\n"
              f"{entries}</project>\n").encode()
    consumer = ('<?xml version="1.0" encoding="UTF-8"?>\n<project xmlns="http://maven.apache.org/POM/4.0.0" '
                'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">\n  <modelVersion>4.0.0</modelVersion>\n'
                f"  <groupId>eu.jsentinel</groupId>\n  <artifactId>{BOM}</artifactId>\n  <version>{version}</version>\n"
                f"  <packaging>pom</packaging>\n{entries}</project>\n").encode()
    return source, consumer


def serve(directory):
    class Files(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *arguments, **keywords):
            super().__init__(*arguments, directory=str(directory), **keywords)

        def log_message(self, *arguments):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Files)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@unittest.skipUnless(tools("bash", "gpg", "gpgconf", "curl", "shasum"), "needs bash, gpg, curl and shasum")
class VerifyPublishedTest(unittest.TestCase):
    """SC168, the cases (a) to (e) of the finding."""

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="verify-published-"))
        self.addCleanup(shutil.rmtree, self.directory, True)
        # A short path below /tmp: the agent's socket path has a length limit on macOS.
        self.gnupg = Path(tempfile.mkdtemp(prefix="g", dir="/tmp" if Path("/tmp").is_dir() else None))
        self.gnupg.chmod(0o700)
        self.addCleanup(shutil.rmtree, self.gnupg, True)
        self.environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.directory),
                            "GNUPGHOME": str(self.gnupg), "LC_ALL": "C", "TMPDIR": str(self.directory)}
        self.addCleanup(subprocess.run, ["gpgconf", "--kill", "all"], env=self.environment, capture_output=True)
        self.pinned = self.key("Release")
        self.foreign = self.key("Foreign")
        self.served = self.directory / "served"
        server = serve(self.served)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = f"http://127.0.0.1:{server.server_address[1]}"

    def key(self, user):
        subprocess.run(["gpg", "--batch", "--passphrase", "", "--quick-generate-key",
                        f"{user} <{user.lower()}@example.invalid>", "ed25519", "sign", "1d"],
                       env=self.environment, capture_output=True, check=True, timeout=120)
        listing = subprocess.run(["gpg", "--batch", "--with-colons", "--list-secret-keys", user],
                                 env=self.environment, capture_output=True, text=True, check=True).stdout
        return re.search(r"(?m)^fpr:+([0-9A-F]{40}):", listing).group(1)

    def signature(self, data, key=None):
        return subprocess.run(["gpg", "--batch", "--armor", "--local-user", key or self.pinned, "--detach-sign",
                               "--output", "-"], input=data, env=self.environment, capture_output=True, check=True,
                              timeout=60).stdout

    def publish(self, version, files, signatures=None, module=MODULE):
        """Places files ({suffix: bytes}) with their signatures under the path of version."""
        target = self.served / GROUP_PATH / module / version
        target.mkdir(parents=True, exist_ok=True)
        signatures = signatures or {}
        for suffix, data in files.items():
            (target / f"{module}-{version}{suffix}").write_bytes(data)
            signature = signatures.get(suffix, self.signature(data))
            if signature is not None:
                (target / f"{module}-{version}{suffix}.asc").write_bytes(signature)

    def build_output(self, version, files, module=MODULE, build_pom=None):
        """The local repository a release build installed files into (install:install, RF01): the
        consumer POM under <a>-<v>.pom and the source POM beside it as <a>-<v>-build.pom."""
        repository = self.directory / "local-repository"
        target = repository / GROUP_PATH / module / version
        target.mkdir(parents=True, exist_ok=True)
        for suffix, data in files.items():
            (target / f"{module}-{version}{suffix}").write_bytes(data)
        (target / f"{module}-{version}-build.pom").write_bytes(
            build_pom if build_pom is not None else b"<project><!-- build POM --></project>\n")
        return repository

    def shell(self, snippet):
        run = subprocess.run(["bash", "-c", f'. "{LIBRARY}"; {snippet}'], capture_output=True, text=True,
                             timeout=300, env=dict(self.environment, JCUSTOS_VERIFY_BASE_URL=self.base,
                                                   JCUSTOS_RELEASE_KEY_FINGERPRINT=self.pinned))
        failures = re.search(r"failures=(\d+)", run.stdout)
        self.assertIsNotNone(failures, run.stdout + run.stderr)
        return int(failures.group(1)), run.stdout

    def verify(self, version, build_root="", manifest="", module=MODULE):
        return self.shell(f'JC_DRY_RUN=true; jc_verify_published "{version}" "{module}" "{build_root}" "{manifest}" ""; '
                          'printf "failures=%s\\n" "$JC_CHECK_FAILURES"')

    def check_comparison_files(self, repository, version, module=MODULE):
        return self.shell(f'JC_DRY_RUN=true; jc_check_comparison_files "{repository}" "{module}" "{version}"; '
                          'printf "failures=%s\\n" "$JC_CHECK_FAILURES"')

    def test_a_the_signed_files_of_an_older_release_under_a_newer_version_fail(self):
        self.publish("0.0.2", release_files("0.0.1"))
        failures, output = self.verify("0.0.2")
        self.assertEqual(len(SUFFIXES), failures, output)
        for suffix in SUFFIXES:
            self.assertIn(f"[FAIL] {MODULE}-0.0.2{suffix} carries a valid release signature, but is not that "
                          "artefact", output)
        self.assertIn("declares eu.jsentinel:jCustos-core:0.0.1", output)

    def test_b_a_pom_with_another_artifact_id_fails(self):
        files = release_files("0.0.2")
        files[".pom"] = release_files("0.0.2", artifact="jCustos-rest")[".pom"]
        self.publish("0.0.2", files)
        failures, output = self.verify("0.0.2")
        self.assertEqual(1, failures, output)
        self.assertIn("jCustos-core-0.0.2.pom carries a valid release signature, but is not that artefact: it "
                      "declares eu.jsentinel:jCustos-rest:0.0.2", output)

    def test_c_a_foreign_signature_and_a_missing_one_fail_for_sources_and_javadoc(self):
        files = release_files("0.0.2")
        self.publish("0.0.2", files, {"-sources.jar": self.signature(files["-sources.jar"], self.foreign),
                                      "-javadoc.jar": None})
        failures, output = self.verify("0.0.2")
        self.assertEqual(2, failures, output)
        self.assertIn("[FAIL] signature does not verify against the pinned key: jCustos-core-0.0.2-sources.jar",
                      output)
        self.assertIn("[FAIL] no signature: ", output)
        self.assertIn("jCustos-core-0.0.2-javadoc.jar.asc", output)

    def test_d_other_bytes_than_the_build_output_or_the_manifest_fail(self):
        built = release_files("0.0.2")
        served = dict(built, **{".jar": release_files("0.0.2", variant="second build")[".jar"]})
        self.publish("0.0.2", served)
        root = self.build_output("0.0.2", built)
        manifest = self.directory / "written.manifest.txt"
        failures, output = self.verify("0.0.2", build_root=root, manifest=manifest)
        self.assertEqual(1, failures, output)
        self.assertIn("[FAIL] the registry serves other bytes than this run built: jCustos-core-0.0.2.jar", output)
        self.assertFalse(manifest.exists(), "a failed run must not leave a release manifest")
        # A manifest of the build, against which the served jar differs.
        listed = self.directory / "release.manifest.txt"
        lines = []
        for suffix, data in built.items():
            name = f"{MODULE}/0.0.2/{MODULE}-0.0.2{suffix}"
            served_signature = (self.served / GROUP_PATH / MODULE / "0.0.2" / f"{MODULE}-0.0.2{suffix}.asc")
            lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}")
            lines.append(f"{hashlib.sha256(served_signature.read_bytes()).hexdigest()}  {name}.asc")
        listed.write_text("\n".join(lines) + "\n", encoding="utf-8")
        failures, output = self.verify("0.0.2", manifest=listed)
        self.assertEqual(1, failures, output)
        self.assertIn("[FAIL] the registry serves other bytes than the release manifest lists: "
                      "jCustos-core-0.0.2.jar", output)

    def test_e_the_complete_release_passes_in_both_modes(self):
        files = release_files("0.0.2")
        self.publish("0.0.1", release_files("0.0.1"))
        self.publish("0.0.2", files)
        failures, output = self.verify("0.0.2")
        self.assertEqual(0, failures, output)
        self.assertIn("6 files checked (POM, jar, sources, Javadoc and SBOMs): 0 missing or unsigned", output)
        self.assertIn("Signatures and coordinates only", output)
        manifest = self.directory / "jsentinel-release.manifest.txt"
        failures, output = self.verify("0.0.2", build_root=self.build_output("0.0.2", files), manifest=manifest)
        self.assertEqual(0, failures, output)
        self.assertIn("6 of 6 files equal the build output of this run (SHA-256, as installed into", output)
        self.assertEqual(12, len(manifest.read_text(encoding="utf-8").splitlines()))
        failures, output = self.verify("0.0.2", manifest=manifest)
        self.assertEqual(0, failures, output)
        self.assertIn("6 of 6 files and their signatures equal the release manifest", output)
        # The manifest of 0.0.2 does not vouch for the signature of another signing run.
        (self.served / GROUP_PATH / MODULE / "0.0.2" / f"{MODULE}-0.0.2.jar.asc").write_bytes(
            self.signature(files[".jar"]))
        failures, output = self.verify("0.0.2", manifest=manifest)
        self.assertEqual(1, failures, output)
        self.assertIn("another signature than the release manifest lists: jCustos-core-0.0.2.jar.asc", output)

    def test_f_the_bom_passes_against_the_consumer_pom_maven_installed(self):
        """RF01: the registry serves the consumer POM, whose bytes differ from jCustos-bom/pom.xml."""
        source, consumer = bom_poms("0.0.2")
        self.assertNotEqual(source, consumer)
        tree = self.directory / "source" / BOM
        tree.mkdir(parents=True)
        (tree / "pom.xml").write_bytes(source)
        self.publish("0.0.2", {".pom": consumer}, module=BOM)
        repository = self.build_output("0.0.2", {".pom": consumer}, module=BOM, build_pom=source)
        manifest = self.directory / "jsentinel-release.manifest.txt"
        failures, output = self.verify("0.0.2", build_root=repository, manifest=manifest, module=BOM)
        self.assertEqual(0, failures, output)
        self.assertIn("1 of 1 files equal the build output of this run", output)
        self.assertEqual(2, len(manifest.read_text(encoding="utf-8").splitlines()))
        # Compared with the source POM, as up to RF01, the same upload fails.
        (repository / GROUP_PATH / BOM / "0.0.2" / f"{BOM}-0.0.2.pom").write_bytes(source)
        manifest.unlink()
        failures, output = self.verify("0.0.2", build_root=repository, manifest=manifest, module=BOM)
        self.assertEqual(1, failures, output)
        self.assertIn("[FAIL] the registry serves other bytes than this run built: jCustos-bom-0.0.2.pom", output)
        self.assertFalse(manifest.exists())

    def test_g_the_path_to_compare_the_bom_with_is_never_the_source_pom(self):
        root = self.directory / "source"
        for module in (BOM, MODULE, "jCustos-community-parent"):
            name = f"{module}-0.0.2.pom"
            run = subprocess.run(["bash", "-c", f'. "{LIBRARY}"; jc_published_path "{root}" "{module}" 0.0.2 "{name}"'],
                                 capture_output=True, text=True, timeout=60, env=self.environment, check=True)
            self.assertEqual(f"{root}/{GROUP_PATH}/{module}/0.0.2/{name}", run.stdout.strip())
            self.assertNotIn("pom.xml", run.stdout)

    def test_h_the_dry_run_check_requires_every_file_and_the_consumer_pom(self):
        source, consumer = bom_poms("0.0.2")
        repository = self.build_output("0.0.2", {".pom": consumer}, module=BOM, build_pom=source)
        failures, output = self.check_comparison_files(repository, "0.0.2", module=BOM)
        self.assertEqual(0, failures, output)
        # The build POM under the name of the consumer POM.
        bom_pom = repository / GROUP_PATH / BOM / "0.0.2" / f"{BOM}-0.0.2.pom"
        bom_pom.write_bytes(source)
        failures, output = self.check_comparison_files(repository, "0.0.2", module=BOM)
        self.assertEqual(1, failures, output)
        self.assertIn("jCustos-bom-0.0.2.pom has the bytes of the build POM", output)
        # No build POM beside it: not what Maven 4 installs.
        (repository / GROUP_PATH / BOM / "0.0.2" / f"{BOM}-0.0.2-build.pom").unlink()
        failures, output = self.check_comparison_files(repository, "0.0.2", module=BOM)
        self.assertEqual(1, failures, output)
        self.assertIn("has no build POM beside it", output)
        # A jar module with a missing Javadoc jar and no POM at all.
        files = release_files("0.0.2")
        del files["-javadoc.jar"]
        del files[".pom"]
        repository = self.build_output("0.0.2", files)
        failures, output = self.check_comparison_files(repository, "0.0.2")
        self.assertEqual(2, failures, output)
        self.assertIn("nothing installed to compare the published jCustos-core-0.0.2.pom with", output)
        self.assertIn("nothing installed to compare the published jCustos-core-0.0.2-javadoc.jar with", output)
        files = release_files("0.0.2")
        failures, output = self.check_comparison_files(self.build_output("0.0.2", files), "0.0.2")
        self.assertEqual(0, failures, output)

    def test_a_javadoc_jar_of_another_version_fails(self):
        files = release_files("0.0.2")
        files["-javadoc.jar"] = release_files("0.0.1")["-javadoc.jar"]
        self.publish("0.0.2", files)
        failures, output = self.verify("0.0.2")
        self.assertEqual(1, failures, output)
        self.assertIn("the Javadoc title does not name version 0.0.2", output)

    def test_i_compare_fails_for_a_javadoc_jar_that_differs_in_the_second_repository(self):
        # RF15: --compare covers every kind of file the check fetches, not only POM, jar and SBOM. A Javadoc
        # jar of a second build (another time stamp, another tool version) is a gap in reproducibility.
        files = release_files("0.0.2")
        self.publish("0.0.2", files)
        second = self.directory / "second"
        target = second / GROUP_PATH / MODULE / "0.0.2"
        target.mkdir(parents=True)
        copies = dict(files, **{"-javadoc.jar": release_files("0.0.2", variant="second build")["-javadoc.jar"]})
        for suffix, data in copies.items():
            (target / f"{MODULE}-0.0.2{suffix}").write_bytes(data)
        server = serve(second)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        compare = f"http://127.0.0.1:{server.server_address[1]}"
        failures, output = self.shell(f'JC_DRY_RUN=true; jc_verify_published "0.0.2" "{MODULE}" "" "" "{compare}"; '
                                      'printf "failures=%s\\n" "$JC_CHECK_FAILURES"')
        self.assertEqual(1, failures, output)
        self.assertIn(f"[FAIL] different bytes: {MODULE}-0.0.2-javadoc.jar", output)
        for suffix in SUFFIXES:
            if suffix != "-javadoc.jar":
                self.assertIn(f"[ok]   same bytes: {MODULE}-0.0.2{suffix}", output)
        self.assertIn(f"{len(SUFFIXES)} files compared byte for byte with {compare}.", output)


class UsageTest(unittest.TestCase):

    def run_script(self, *arguments):
        return subprocess.run(["bash", str(DEPLOY), *arguments], capture_output=True, text=True, timeout=60,
                              env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tempfile.gettempdir()})

    def test_manifest_needs_an_existing_file(self):
        self.assertEqual(64, self.run_script("--verify-published", "--manifest", "/nonexistent/manifest").returncode)

    def test_the_verify_base_url_is_refused_outside_verify_published(self):
        run = subprocess.run(["bash", str(DEPLOY), "--dry-run"], capture_output=True, text=True, timeout=60,
                             env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tempfile.gettempdir(),
                                  "JCUSTOS_VERIFY_BASE_URL": "https://mirror.example.invalid/releases"})
        self.assertEqual(64, run.returncode, run.stdout + run.stderr)
        self.assertIn("JCUSTOS_VERIFY_BASE_URL applies to --verify-published only", run.stderr)

    def test_manifest_is_a_usage_error_outside_verify_published(self):
        with tempfile.NamedTemporaryFile() as manifest:
            self.assertEqual(64, self.run_script("--dry-run", "--manifest", manifest.name).returncode)


if __name__ == "__main__":
    unittest.main()
