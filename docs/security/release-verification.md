# Verifying a jCustos release

Status: V00.84.10 (security analysis 2026-11-10, SA42 – SA44; resolution order 7f768a00)

This page is for anyone who consumes jCustos and wants to know that the
artefact in their build is the one the project released: which key signed it,
whether the file is intact, what it contains, and how the release was built.
The second half describes the release procedure itself, because a signature is
only worth as much as the process behind it.

## What a release consists of

Per module (`eu.jsentinel:<artifactId>:<version>`):

| File | Content |
|---|---|
| `<a>-<v>.pom` | consumer POM |
| `<a>-<v>.jar` | classes |
| `<a>-<v>-sources.jar` | sources |
| `<a>-<v>-javadoc.jar` | API documentation |
| `<a>-<v>-cyclonedx.json`, `<a>-<v>-cyclonedx.xml` | CycloneDX 1.6 SBOM of the module (from 00.84.00) |
| `<file>.asc` | detached OpenPGP signature, one per file above |
| `<file>.md5`, `.sha1`, `.sha256`, `.sha512` | checksums on Maven Central; `repo.jsentinel.eu` holds the types Maven's deploy uploads (for `jCustos-core` 00.83.00 `.sha256` and `.sha512` are absent there) |

The parent POM `jCustos-community-parent` carries the aggregate SBOM of all
library modules under the same classifier. `jCustos-bom` is a POM only.

Test jars and test sources are not published. Demo modules are not published.

Where:

- `https://repo.jsentinel.eu/releases/eu/jsentinel/` — the project's own
  registry and the first place a release appears: every release is published
  there on the day it is made, with the artefact set above from 00.84.00 on.
  Up to 00.83.00 the deploy script uploaded there without signing and without
  the release profile, so signatures, sources and Javadoc are missing (checked
  for `jCustos-core` 00.83.00); verify those versions against Maven Central.
- Maven Central — `https://repo.maven.apache.org/maven2/eu/jsentinel/`. From
  00.84.10 on Central receives at most one deploy a month, which carries the
  releases made since the previous one. A version can therefore be on
  `repo.jsentinel.eu` for some weeks before it reaches Central.

### Resolving from `repo.jsentinel.eu`

To use a release before it reaches Central, list the registry before Central
and restrict it to the jCustos groups, so that it is never asked for anything
else:

```xml
<repositories>
  <repository>
    <id>jsentinel-releases</id>
    <url>https://repo.jsentinel.eu/releases</url>
    <snapshots><enabled>false</enabled></snapshots>
  </repository>
  <repository>
    <id>central</id>
    <url>https://repo.maven.apache.org/maven2</url>
    <snapshots><enabled>false</enabled></snapshots>
  </repository>
</repositories>
```

The restriction is a feature of Maven's resolver (Maven 3.9 and 4), the
groupId filter. Enable it in `.mvn/maven.config` of your project:

```text
-Daether.remoteRepositoryFilter.groupId=true
-Daether.remoteRepositoryFilter.groupId.basedir=${session.rootDirectory}/.mvn/rrf
```

and create `.mvn/rrf/groupId-jsentinel-releases.txt` (the file name carries
the repository id):

```text
eu.jsentinel
eu.jsentinel.jcustos.enterprise
```

Any other artefact asked of `jsentinel-releases` is refused there and resolved
from Central; a repository without a rules file is not filtered. With Maven 4
(resolver 2.0) an entry also permits every group below it, so the first line
alone would do; Maven 3.9 (resolver 1.9) compares the groupId exactly, hence
the second line. `${session.rootDirectory}` is a Maven 4 expression; with
Maven 3.9 give the directory as an absolute path or leave the property out,
which places the rules under `<local repository>/.remoteRepositoryFilters/`.
The enterprise build itself resolves this way from 00.84.10 on.

The filter decides which host is asked, not whether the answer is genuine. Keep
`--strict-checksums` and verify the signatures as described below, wherever an
artefact came from.

## The release signing key

Every file of a release is signed with one key. Its fingerprint is the trust
anchor: a signature proves nothing unless it is compared with a fingerprint
obtained from a place the attacker does not control.

- Fingerprint: `4CCC E751 C38A D66A B1DC  94D0 44A7 EECD 3701 0CF3`
  (without spaces `4CCCE751C38AD66AB1DC94D044A7EECD37010CF3`), RSA 2048,
  created 2013-08-08, user ID `Sven Ruppert <sven.ruppert@gmail.com>`.
- Published at: this page, `SECURITY.md` and `README.md` in the repository,
  the website (`https://jsentinel.eu/docs/release-verification/`, and as the
  `Encryption` key of `https://jsentinel.eu/.well-known/security.txt`, from
  00.87.00 on), and the key servers `keys.openpgp.org` and
  `keyserver.ubuntu.com`:

  ```bash
  gpg --keyserver hkps://keys.openpgp.org --recv-keys 4CCCE751C38AD66AB1DC94D044A7EECD37010CF3
  ```

This key signed the releases 00.81.10 to 00.83.00 on Maven Central and signs
every release from 00.84.00 on (00.85.00 included). It stays the release key
until a dedicated one is announced. A dedicated release key, Ed25519 and held
on a hardware token, is planned; it will be certified by this key and
announced here and in `SECURITY.md` before it signs a release, and this key
stays valid, so earlier releases can still be verified.

The same value is configured in `scripts/lib/release-common.sh`
(`JC_DEFAULT_RELEASE_KEY_FINGERPRINT`); the release scripts sign with that key
and refuse artefacts and tags signed with another one. Up to 00.86.00 an
environment variable `JCUSTOS_RELEASE_KEY_FINGERPRINT` replaced the value
without a word, and every message of the run then called the other key
"pinned". From 00.87.00 on every run that signs (`deploy-jsentinel.sh` for a
release, `clean-bundle-for-central.sh`, `build-relocation-bundle.sh`) refuses
the variable, in a dry run as well; a new release key is introduced by changing
`JC_DEFAULT_RELEASE_KEY_FINGERPRINT` in a commit. Only
`deploy-jsentinel.sh --verify-published` accepts it, to check a repository
against another key, and then prints a warning at the start and at the end and
names the source of the key in its messages (SC158). From 00.87.00 on the
gate (`scripts/gate.sh`, stage `preflight`) and the release scripts also
refuse a tree in which this page, `SECURITY.md` or `README.md` does not name
that key (`scripts/security-policy.py --release-key`), so the published anchor
and the pinned one cannot drift apart unnoticed. The website is not part of
the repository; compare it with this page when in doubt, and report a
difference through the channel in `SECURITY.md`.

Earlier versions of the documentation pointed to `gpg.svenruppert.com` for the
key. That host does not exist; do not rely on it.

## Verifying a signature

Fetch the artefact and its signature, import the release key once, and compare
the fingerprint gpg reports with the one above.

```bash
BASE=https://repo.maven.apache.org/maven2/eu/jsentinel/jCustos-core/00.84.00
# a release that has not reached Central yet:
# BASE=https://repo.jsentinel.eu/releases/eu/jsentinel/jCustos-core/00.84.00
curl -fsSO $BASE/jCustos-core-00.84.00.jar
curl -fsSO $BASE/jCustos-core-00.84.00.jar.asc

gpg --verify jCustos-core-00.84.00.jar.asc jCustos-core-00.84.00.jar
```

The output has to say `Good signature`, and the line `Primary key fingerprint`
(or `using … key`) has to show the release key's fingerprint. `Good signature`
from any other key means the file was signed by someone else. A warning that
the key is not certified with a trusted signature only says that you have not
marked the key as trusted in your own keyring; the fingerprint comparison is
what counts. A release signature file holds exactly one signature. If gpg
reports two or more for one file, or `revoked` for any of them, do not use the
file: one `Good signature` from the release key next to a signature by a
revoked or unknown key is not a valid release signature. The release scripts
refuse such files from 00.87.00 on (SC165). They accept a release key with a
fingerprint of 40 hex digits (a v4 key) or of 64 (a v5 or v6 key, whose
signatures gpg names by the first 16 digits of the fingerprint, a v4 key's by
the last 16; RF14).

For a whole build, Maven can do the comparison for every dependency. One way
is the plugin `org.simplify4u.plugins:pgpverify-maven-plugin` with a key map
that pins `eu.jsentinel:*` to the fingerprint above.

## Verifying a checksum

A checksum shows that a download is complete and unchanged in transit. It does
not show where the file comes from: whoever can replace the file on a server
can replace the checksum next to it. Use it together with the signature, not
instead of it.

```bash
curl -fsSO $BASE/jCustos-core-00.84.00.jar.sha512
echo "$(cat jCustos-core-00.84.00.jar.sha512)  jCustos-core-00.84.00.jar" | shasum -a 512 -c
```

Maven compares the checksums of everything it downloads. By default a mismatch
is a warning; `mvn --strict-checksums` (`-C`) makes it an error, and the
release build of jCustos runs with it.

Maven Central and `repo.jsentinel.eu` are filled by two separate builds of the
same tag, from 00.84.10 on usually weeks apart. From 00.87.00 on both build an
export of the signed tag (`git archive`) into an empty local repository with
strict checksums (SC159), and the build is reproducible, so a version is
expected to have the same bytes in both places.
`scripts/deploy-jsentinel.sh --verify-published <version> --compare https://repo.maven.apache.org/maven2`
checks that: it verifies the signatures on `repo.jsentinel.eu` and fails for
every POM, jar, sources or Javadoc jar or SBOM whose SHA-256 differs from the
copy on Central, or that Central does not serve (decision SC159-D1). The signature files differ between
the two because they are made in separate runs; both verify against the same
key. The reproducibility stage of `scripts/gate.sh` compares jars and SBOMs
only, so a sources or Javadoc jar that differs between the two builds - a time
stamp, another tool version - is first reported by `--compare`: a failure
there for such a file is a gap in reproducibility, not an error of the script.

## Using the SBOM

The SBOM of a module lists every Maven component on its compile, provided and
runtime class path with version and hashes, in CycloneDX 1.6.

```bash
curl -fsSO $BASE/jCustos-core-00.84.00-cyclonedx.json
curl -fsSO $BASE/jCustos-core-00.84.00-cyclonedx.json.asc
gpg --verify jCustos-core-00.84.00-cyclonedx.json.asc jCustos-core-00.84.00-cyclonedx.json
```

Verify its signature like that of the jar, then feed it to the tool of your
choice (OSV-Scanner, Grype, Dependency-Track, `cyclonedx diff` between two
releases). What it does not describe:

- the JDK and the servlet container, which are not Maven components;
- test-scoped dependencies;
- what your own build resolves. Your dependency management can move a
  transitive version, so the SBOM of your application is the authority for
  your deployment; the jCustos SBOM tells you what jCustos was built and
  tested with.

The SBOM is generated by `cyclonedx-maven-plugin` 2.9.3 in the release build
(profile `_release_prepare`) and on request (`./mvnw -Psbom package`). It is
not part of an ordinary build: every goal of the plugin needs online mode, and
Maven skips it in an offline build with no more than a warning. The scripts
below therefore check that the files exist instead of trusting the build to
have produced them.

## Rebuilding a release

The build is reproducible: `project.build.outputTimestamp` is fixed in the
POMs (up to 00.83.00 Maven 4 supplied its default), so the same commit built
with the same JDK gives the same jars, byte for byte. This was checked for
00.83.00: `jCustos-core`, `jCustos-jwt` and `jCustos-rest`, rebuilt from the
tag `v00.83.00`, have the SHA-1 that Maven Central publishes for them. To
recompute a published jar:

```bash
git clone https://github.com/jSentinel-eu/jCustos-community.git
cd jCustos-community
git checkout v00.84.00
git tag -v v00.84.00                   # signed with the release key
./mvnw -DskipTests -pl jCustos-core -am package
shasum -a 256 jCustos-core/target/jCustos-core-00.84.00.jar
```

Compare with the SHA-256 of the published jar. Use the JDK release the jar was
built with (`Build-Jdk-Spec` in its `META-INF/MANIFEST.MF` names the feature
release, the release manifest the exact build); a different compiler may emit
different class files. The Maven version is fixed by the wrapper, whose
download is pinned by `distributionSha256Sum` in
`.mvn/wrapper/maven-wrapper.properties`. The wrapper checks that sum only when
it downloads; a distribution already unpacked in `~/.m2/wrapper/dists` - by
another wrapper with the same URL, say - is run as it stands. From 00.87.00 on
`.mvn/wrapper/maven-distribution.sha256` lists the SHA-256 of every file of
the distribution, and `scripts/maven-distribution.py check` compares the
installed one with it (SC167); the gate does so before its first build.

The same holds for your own jars that carry wrappers generated from
`@Secured`. Up to 00.86.00 the `@GeneratedByProxyBuilder` marker of every
wrapper carried the time of the compilation and a stale proxybuilder version,
so no two builds of such a jar were alike. From 00.87.00 on the marker carries
no time stamp and names the proxybuilder version of the processor path
(SL122), and `scripts/gate.sh --with-reproducibility` compares `demo-standalone`,
a module with generated wrappers, next to the libraries.

Release tags from 00.84.00 on are signed with the release key. Tags up to
`v00.83.00` are annotated, most of them unsigned.

## How a release is made

Three scripts. The two that publish have a `--dry-run` that performs every
check and the whole build without signing, installing or uploading anything.

1. `scripts/gate.sh` — the verification gate. Clean reactor build with all
   tests, the enforcer rules (among them: no SNAPSHOT dependency in a release,
   converging dependency versions; from 00.87.00 on the stage `enforcer`
   requires every rule of every execution to report "passed" in every project
   that inherits it, and refuses a POM, `.mvn` file or `MAVEN_ARGS` that
   switches a rule off - up to 00.86.00 it counted the header lines Maven
   prints before an execution, which a skipped execution prints as well,
   SC164), the BOM against the reactor, SpotBugs with
   FindSecBugs over the library modules (stage `sast`; the accepted findings
   are listed per class and method in `config/spotbugs/spotbugs-exclude.xml`),
   a throw-away consumer project resolved against the freshly installed
   artefacts with Maven 4 and Maven 3.9 (stage `consumer`), SBOM generation, an
   advisory scan of every third-party component against OSV, and optionally
   two builds compared byte for byte. It needs no credentials and changes
   nothing outside build directories. Exit code 0 means passed, 1 failed,
   2 incomplete (a required stage could not run, for example offline). The
   commit to be tagged has to pass it with 0; the two scripts below do not run
   it themselves.
2. `scripts/clean-bundle-for-central.sh` — the bundle for Maven Central. It
   refuses to run unless the version is a release version, the working tree is
   clean, `HEAD` is the commit of the tag `v<version>` and that tag is signed
   with the release key, every Claude Code skill names the version and the
   `jcustos-*` skills installed on the maintainer's machine match the tag
   (`scripts/install-skills.sh --check`, SB35). It then exports the tag with `git archive` into an
   empty directory and builds it into an empty local repository with strict
   checksums, takes the artefacts from that repository only, verifies every
   signature against the release key, writes and re-reads the checksums and
   records tag, commit, tool versions, the release key with its source, the
   build environment and the SHA-256 of every file in
   `target/central-publishing/central-bundle.manifest.txt`.
   The build receives an allow-listed environment only - `env -i` with
   `PATH`, `HOME`, the locale, `TZ`, `TMPDIR`, `GNUPGHOME`, `GPG_TTY` and
   `JAVA_HOME` - and `MAVEN_SKIP_RC=true`, so `/usr/local/etc/mavenrc`,
   `/etc/mavenrc` and `~/.mavenrc` are not read; the Maven distribution is
   downloaded afresh into the work directory and checked against
   `distributionSha256Sum` instead of being taken from `~/.m2/wrapper/dists`,
   where the wrapper never checks it again. A release is refused while one of
   `MAVEN_OPTS`, `MAVEN_ARGS`, `MAVEN_DEBUG_OPTS`, `MAVEN_MAIN_CLASS`,
   `MAVEN_CONFIG`, `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`,
   `JDK_JAVAC_OPTIONS`, `_JAVA_OPTIONS`, `MVNW_REPOURL`, `MAVEN_USER_HOME`
   or `MAVEN_REPO_CENTRAL` is set, or with Maven arguments after `--` (SC157,
   SC162, from 00.87.00 on). It
   is also refused while one of `~/.m2/extensions.xml`,
   `~/.m2/maven-user.properties`, `~/.m2/maven.properties`,
   `~/.m2/maven-system.properties` or `~/.m2/toolchains.xml` exists, both in
   `HOME` and in `user.home` of the JDK, which Java takes from the account
   database rather than from `HOME` (decision SC157-D2): Maven 4 reads these
   files as properties that act like `-D` arguments, as core extensions,
   which are code inside the signing build, and as toolchains, and `env -i`
   does not keep them out. What the machine still contributes:
   `~/.m2/settings.xml` with its mirrors, proxies and profiles (the
   properties of an active profile act like `-D` arguments as well), the
   JDK of `JAVA_HOME` or `PATH`, and `$GIT_DIR/info/attributes`, which
   `git archive` applies to the export: a non-empty one refuses the release,
   while the account's `core.attributesFile` and the system-wide
   gitattributes file are switched off for the export (SC159). The signature check against the release key
   cannot see a change made inside the build before signing; that is why
   these channels are closed or named here.
3. `scripts/deploy-jsentinel.sh` — the upload to `repo.jsentinel.eu`, under
   the same preconditions, environment rules and launcher settings as step 2
   and with the same profiles and key. Like step 2 it builds an export of the
   tag (`git archive`, into `target/registry-release-<version>/source`) into
   an empty local repository with strict checksums (SC159, from 00.87.00 on;
   before, it built the working tree against `~/.m2/repository`, so files
   that `.gitignore` hides from the clean-tree check - a key store or an
   `.env` file below `src/main/resources` - and artefacts installed by hand
   could reach the signed jars). Its log lies next to the export; a snapshot
   deploy writes its log into a new private directory created with `mktemp`
   (SC160). After the upload
   it fails if any uploaded file lacks an uploaded signature or a test jar was
   uploaded, and it fetches every published file of every module back - POM,
   jar, sources, Javadoc and both SBOM formats - verifies its signature against
   the release key, compares the coordinates the file declares with its path
   (`pom.properties` in the jars, the POM, the SBOM component, the version in
   the Javadoc title) and its SHA-256 with the build output of the run. A
   signature binds bytes to a key, not to a path: up to 00.86.00 a correctly
   signed file of an older release, served under the new version, passed, and
   sources, Javadoc and the XML SBOM were not fetched at all (SC168). The
   build output is what Maven deployed: the release build runs
   `install:install` before `deploy:deploy` into its empty local repository,
   and every file is compared with the one installed there, the consumer POM
   that Maven 4 publishes as `<artifactId>-<version>.pom` included - never
   with a POM of the source tree, which Maven 4 publishes as
   `<artifactId>-<version>-build.pom` only (RF01). The dry run of a release
   installs as well and fails when a file to compare is missing or a POM is
   not the consumer POM. A
   passing run writes the SHA-256 of every file and signature to
   `target/registry-release-<version>/jsentinel-release.manifest.txt`; keep a
   copy with the release.
   `scripts/deploy-jsentinel.sh --verify-published <version> [--manifest <file>]`
   repeats signature and coordinate checks at any time, and with the manifest
   also the bytes; without it the output says that nothing binds the files to
   the release build. With `JCUSTOS_VERIFY_BASE_URL` it checks another
   repository, for example Maven Central; a release run refuses the variable,
   it reads back from the registry it uploaded to. That URL and the one of `--compare`
   have to use `https://` (plain `http://` on the loopback interface only):
   over plain HTTP anyone on the path could answer with the local bytes.

Before step 3 the maintainer also looks through the open Dependabot alerts of
the GitHub mirror (`jSentinel-eu/jCustos-community`, tab *Security*). They are
a second source next to the `advisories` stage, which asks OSV; an alert that
OSV does not report is fixed on `develop` or, if it does not apply, dismissed
on the mirror with the reason. Dependabot pull requests are switched off on
the mirror: they cannot be merged there, and the weekly report
`.forgejo/workflows/dependency-updates.yml` lists newer versions instead
(decision SA44-F-D2).

The order: step 3 for every release on the day it is made, step 2 for the
monthly deploy to Central (at most one a month, after the maintainer's
approval), for each release made since the previous one. The enterprise release
(`scripts/deploy-sensitive.sh` in that repository) resolves the community
artefacts from `repo.jsentinel.eu` first and verifies the signature of each of
them against the release key above before it builds.

Only the library modules are built in steps 2 and 3. The demo applications run
an npm build without a committed lockfile whenever they have no current
production bundle, which is the case in every fresh checkout. That build stays
out of the process that holds the signing key, but not out of the account:
`scripts/gate.sh` builds the whole reactor, demos included, so Vite and its
plugins run as code in the account where the release key and
`~/.m2/settings.xml` live (SC163, step 2 of SA43). Since 00.87.00 a package
version younger than seven days is not installed (`minimumFrontendPackageAgeDays`
in the root POM, `@vaadin/*` excepted; the value takes precedence over the one of
npm's own configuration in `.npmrc`, which the plugin would otherwise use, also
over a longer one), and the gate stage `frontend` warns
whenever npm ran. Decision SC163-D1 completes this: once the demos have a
committed `package.json` and `package-lock.json` and the plugin sets
`ciBuild`, `nodeVersion` and `requireHomeNodeExec`
(`scripts/lib/reactor.py check-frontend` lists what is missing, for the
plugin configuration of every profile as well), the stage
fails on every `npm install` instead of `npm ci`. Until then, run the gate
for a release from a checkout whose production bundles under
`src/main/bundles` are current, so that npm does not run at all; the stage
then reports that none ran.

Not part of the process yet, and stated here so that nobody assumes it:

- no entry in a transparency log, no Sigstore signature;
- no SLSA or in-toto provenance attestation;
- the gate runs on the maintainer's machine. `.forgejo/workflows/verify.yml`
  runs the same script on push, pull request and nightly, but no runner
  executes it yet and it is not a required check of `develop`. The workflow
  uses no action and a container image pinned by digest, and names the job
  token in the checkout step only. The checkout step fetches the commit the
  run was triggered for (`GITHUB_SHA`) by its object id and fails when it
  would check out another one, so the status of a run belongs to the commit it
  checked, also when the branch moved on before the checkout (SC155). Forgejo puts that token into the
  environment of every step as well, and on a push it can write to the
  repository (Forgejo documents it as read-only for pull requests from forks
  only), so every script begins by unsetting it and the build is started with
  `exec`. `scripts/workflow-policy.py` (stage `preflight`) keeps it so. A pull
  request can change the workflow itself: the policy then fails its gate, but
  the changed workflow has already run, with the token Forgejo issues for that
  pull request. Nightly mutation testing is
  `.forgejo/workflows/mutation.yml` (`scripts/mutation.sh`), informative.
