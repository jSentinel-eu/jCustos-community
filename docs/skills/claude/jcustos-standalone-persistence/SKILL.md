---
name: jcustos-standalone-persistence
description: Layer-2 follow-up to the `jcustos-standalone` skill — swaps the in-memory stores for Eclipse-Store + replaces the plaintext admin/admin seed with the token-based first-admin bootstrap. The CLI gets a new "setup" command that prompts for the bootstrap token + admin credentials when `bootstrapRequired()` is true; the regular login command is blocked until then. User-directory persistence is **pluggable** — the default `EclipseStoreUserDirectoryPersistence` keeps its root in the pair's app half (`JCustosStorageProvider.app()`), covered by a pair backup; swap for JDBC / LDAP by implementing `UserDirectoryPersistence`. **Additive via the layer-1 `BootstrapExtension` SPI** — no overwrite of `Main`'s bootstrap; persistence ships a `PersistenceBootstrapExtension` picked up by `BootstrapBuilder.apply(...)`. Prerequisite: a project that already ran `jcustos-standalone`. Adds 1 dependency (`jCustos-persistence-eclipsestore`), 9 templates (`JCustosStorageProvider`, `AdministratorAccountStoreImpl`, `BootstrapWiring`, `PersistentUserDirectory`, `Main` delta, `StoredUser`, `UserDirectoryPersistence`, `EclipseStoreUserDirectoryPersistence`, `InMemoryUserDirectoryPersistence`).
metadata:
  jcustos-version: "00.87.00"
---

# jCustos Standalone persistence — layer 2

Same shape as `jcustos-rest-persistence` / `jcustos-vaadin-persistence`,
but the entry point that triggers `BootstrapWiring.instance()` is
`Main.main()` itself.

## Step 0 — check the skill against the project (SB35)

Do this before anything else, and stop when it fails:

1. `metadata.jcustos-version` in the frontmatter of this file names the
   jCustos release this skill is written for.
2. Determine the jCustos version of the target project: the
   `jcustos.version` property, else the version of its `eu.jsentinel`
   dependencies or of `jCustos-bom`. A project that does not use jCustos
   yet counts with the version it is about to receive. Compare the
   numbers and ignore a `-SNAPSHOT` suffix.
3. **The project is newer than the skill: stop.** This copy of the skill
   is out of date and renders patterns that later releases have fixed.
   Ask the user to replace the installed skill directories first, with
   `scripts/install-skills.sh` from a jCustos-community checkout at the
   project's release tag, and to confirm with
   `scripts/install-skills.sh --check`.
4. **The project is older than the skill: stop and ask** whether to raise
   the project's jCustos version first; the templates may use API that
   the older release lacks.
5. When this file is read from an installed skill directory (not from
   `docs/skills/claude/` of a jCustos checkout) and the directory holds
   no `.jcustos-skill-stamp`, the copy was not installed with
   `scripts/install-skills.sh` and nothing tells whether it has drifted.
   Say so and recommend reinstalling before rendering.

## Templates

| Template | Source |
|---|---|
| `pom-snippet.xml.tmpl` | NEW (dependency + Surefire `<systemPropertyVariables>` block) |
| `AppStoragePaths.java.tmpl` | NEW (single source of truth for storage paths; reads `app.storage.dir` system property) |
| `JCustosStorageProvider.java.tmpl` | shared |
| `AdministratorAccountStoreImpl.java.tmpl` | shared (logs at INFO/ERROR via `HasLogger`; no swallowed exceptions) |
| `BootstrapWiring.java.tmpl` | shared (from rest-persistence) |
| `StoredUser.java.tmpl` | shared (top-level record, no Serializable) - keep the override of `toString()` that masks the password hash; log the user id, never the record or the hash (SC118, CWE-532) |
| `UserDirectoryPersistence.java.tmpl` | shared (pluggable persistence SPI) |
| `EclipseStoreUserDirectoryPersistence.java.tmpl` | shared (default impl; uses the `JCustosStoragePair`'s app-side `EmbeddedStorageManager`; lifecycle owned by the pair, V00.74.20+) |
| `InMemoryUserDirectoryPersistence.java.tmpl` | shared (test seam) |
| `PersistentUserDirectory.java.tmpl` | shared (takes `UserDirectoryPersistence` + `PasswordHasher` via ctor) |
| `UserDirectoryProvider.java.tmpl` | shared (wires `EclipseStoreUserDirectoryPersistence` + shutdown hook) |
| `PersistenceBootstrapExtension.java.tmpl` | shared — store-backed audit, sessions and login throttle (SB80) |
| `Main.java.tmpl` | OVERWRITE — adds the setup-token prompt path; up to three login prompts per start (SB80); registers a `SubjectClearingLogoutService` (SL092), refuses a runtime with an ERROR finding (`requireNoErrors`, SL086) and reads token and passwords through `SecretPrompt` without echo into `char[]` (SL108) |
| `services-BootstrapExtension.tmpl` | **APPEND** to `src/main/resources/META-INF/services/{{BASE_PACKAGE}}.security.bootstrap.BootstrapExtension` (deduplicated union); registers `PersistenceBootstrapExtension` - without it the store-backed layer never runs (SL087) |

## Slots

| Slot | Default |
|---|---|
| `{{STORAGE_DIR}}` | `./data/jcustos-standalone` (development only - a deployment sets an absolute `-Dapp.storage.dir`, SL096) |
| `{{BOOTSTRAP_TOKEN_FILE}}` | none since 00.87.00 (SL081): not a slot of its own - the file is `AppStoragePaths.bootstrapTokenFile()`, that is `<app.storage.dir>/jcustos-store/bootstrap.token` (default `./data/jcustos-standalone/jcustos-store/bootstrap.token`); the CLI prints only this path, never the token |

The `{{STORAGE_DIR}}` slot only seeds `AppStoragePaths.DEFAULT`. At
runtime the path is the value of the system property
`app.storage.dir` (defaulting to that slot). To redirect storage in
a production deployment:

```bash
java -Dapp.storage.dir=$HOME/.myapp -jar myapp.jar
```

Tests automatically get `target/test-data` via the Surefire block
shipped in `pom-snippet.xml.tmpl`.

`Main.java.tmpl` also takes `{{BOOTSTRAP_PROFILE}}` from the base layer
`jcustos-standalone`, whose default is `DEVELOPMENT`. Rendered by this
layer alone, the CLI therefore starts in `DEVELOPMENT`, where findings such
as `bruteforce/noop-policy` are only warnings. The tested reference
`demo-jcustos-standalone-persistence` is rendered with `STRICT`, as the
hardening layer `jcustos-standalone-hardening` does (SL086). Set
`{{BOOTSTRAP_PROFILE}}` = `STRICT` here as well unless the project is a local
try-out; `requireNoErrors` refuses a runtime with an ERROR finding in every
mode.

### Keep the store out of version control (SL096, since 00.87.00)

The default `{{STORAGE_DIR}}` is relative and resolves against the working
directory, which is the project directory under `jetty:run`, `exec:java` or
an IDE. The store holds user names, password hashes, roles, session, token
and audit records and, until the first administrator exists, the bootstrap
token in plain text. **Always do this step** when rendering the skill:

1. Add the storage directory and token files to the `.gitignore` of the
   generated project, without duplicating lines that are already there:
   ```gitignore
   # jCustos store and bootstrap token (SL096) - never commit
   /data/
   *.token
   ```
   For a `{{STORAGE_DIR}}` outside `./data/`, ignore that directory instead
   of `/data/`.
2. A deployment sets `-Dapp.storage.dir` to an **absolute** directory outside
   the project, owned by the process user.
3. Wire Surefire with `app.storage.dir = ${project.build.directory}/test-data`
   (see `AppStoragePaths`).

`Main.installSecurity` checks the base before the bootstrap: `AppStoragePaths.requireSafeBaseDir(mode)` refuses a relative base in
`PRODUCTION` and `STRICT` (`storage/base-dir-relative`, naming
`app.storage.dir`) and logs it at WARN in every other mode; a base inside a
git work tree is logged at WARN in every mode (`storage/base-dir-in-work-tree`).
A project rendered before 00.87.00 checks `git ls-files data/`: a store that
was committed is removed from the history, and the passwords in it are
changed.

## Pitfalls

### Eager Eclipse-Store init at classload time

The pre-IODH version of `UserDirectoryProvider` had this shape:

```java
private static volatile UserDirectory directory = buildDefault();
```

The field initialiser runs at classload. Anything that touches the
class — static analysis (SpotBugs, PMD), code-coverage
instrumentation, a PIT mutation worker scanning class metadata, or
a unit test that imports the package — opens Eclipse-Store and
writes the `{{STORAGE_DIR}}` directory tree. Tests that intend to
install a substitute via `setDirectory(...)` are too late: the
production directory was already constructed.

The rendered template uses the
[Initialization-on-Demand Holder](https://en.wikipedia.org/wiki/Initialization-on-demand_holder_idiom)
idiom — Eclipse-Store opens only on the first call to `directory()`
that finds no test override installed. If a test calls
`setDirectory(...)` before any production code reaches `directory()`,
the holder is never initialised and Eclipse-Store is never touched.

### Tests writing to repo-root `{{STORAGE_DIR}}` corrupt themselves

Symptoms when storage paths are hard-coded under the repo root:

- `git status` shows `{{STORAGE_DIR}}` dirty unless gitignored - see "Keep the store out of version control" (SL096).
- `mvn clean` does NOT wipe it — manual `rm -rf` required.
- Sequential CLI test runs share state: a "create admin" test leaks
  into the next "no admin yet" assertion.
- PIT forks many JVMs that all race for the same Eclipse-Store
  directory → "Unknown transactions entry type: -106" checksum
  errors that look like flaky test failures.

Fix: the rendered `AppStoragePaths` helper reads the
`app.storage.dir` system property; the rendered
`pom-snippet.xml.tmpl` sets that property in Surefire to
`${project.build.directory}/test-data`. Every test fork writes
under `target/`. `mvn clean` is now the only state-reset command
needed.

## Login throttle across restarts (SB80)

A CLI is started once per login, and the accounts of this layer outlive
the process. With the resolver's in-memory default every start began at
zero and no account was ever locked (CWE-307). Since 00.85.00
`PersistenceBootstrapExtension.loginAttemptPolicy()` contributes a
`StoreBackedLoginAttemptPolicy` over
`JCustosStorageProvider.framework().loginAttemptStore()` with the limits
of `security.login.attempts.*` / `SECURITY_LOGIN_ATTEMPTS_*`; the
layer-1 `BootstrapBuilder.apply(...)` passes it to `.bruteForce(...)`.
Failures and lockouts survive a restart; a counter is forgotten once no
failure has been recorded for a full window. The lockout is flat (no
progressive backoff). Test seam: `PersistenceBootstrapExtension.useClock(clock)`.
A regression test restarts the CLI on the same storage directory —
`JCustosServiceResolver.resetAll()`, reopen the `JCustosStoragePair`,
`Main.installSecurity()` — and expects the lockout on the sixth start;
tests that run several CLI instances in one JVM share the counter and
prove nothing about restarts.

## A change that cannot be stored is not applied (SB77)

Every mutator of `PersistentUserDirectory` (`addUser`,
`registerWithHashedPassword`, `deleteUser`, `assignRole`, `revokeRole`
and the hash upgrade after a login) applies its change to a copy, saves
the copy and only then puts it in place. When
`UserDirectoryPersistence.save` throws - a full disk, an I/O error, a
closed storage, or the `java.lang.Error` a start without
`--add-exports java.base/jdk.internal.misc=ALL-UNNAMED` produces - the
directory stays exactly as it was, logs the failure at `ERROR` and
rethrows it. Up to 00.84.30 the change stayed in memory: a revoked
`ADMIN` role was gone until the next restart and then came back, and a
first administrator existed only in memory.
`EclipseStoreUserDirectoryPersistence` also puts its root back when the
commit fails, so `load()` in the same process returns the stored state.
Projects generated from an earlier version: take
`PersistentUserDirectory.java.tmpl` and
`EclipseStoreUserDirectoryPersistence.java.tmpl` again.

## One tenant per credential layer (SC181)

The credential layer - `CredentialStore`, `PasswordHistoryStore`,
`ResetTokenStore`, `credential.reset.PasswordResetService`,
`PasswordChangeService`, `CredentialLifecycleService` and
`MassCredentialStatusChange` - is keyed by user name and serves one tenant
per instance, as does `AdministratorAccountStore`. The generated application
is single-tenant and needs nothing. A multi-tenant application keeps a
separate credential layer per tenant - with a separate
`EclipseStoreJCustosStorage`, because every `resetTokenStore()` of one
storage works on the same table - or qualifies the user name with the
tenant before it reaches the layer.

## One account per canonical name (SC113)

The login throttle counts failures per canonical user name
(`SubjectKeyCanonicalizer.defaults()`: NFKC, lower case, trimmed;
JS-SEC-123). Since 00.87.00 `PersistentUserDirectory` agrees with it:
a name whose canonical form is in use is refused (`USERNAME_TAKEN` or
`IllegalStateException`, as for the exact name), and every spelling
finds the account. The snapshot keeps each account under the spelling it
was registered with, so the stored format is unchanged and an existing
storage loads as before.

A storage written before 00.87.00 can hold two accounts such as `alice`
and `Alice`. The directory then refuses the start with
`IllegalStateException` and names the account ids of each group, never
the names; nothing is loaded or changed. Rename or delete all but one
account of each group, then start again. A throttle with a canonicaliser
of its own needs the directory constructor that takes the same instance.

## A foreign root refuses the start (SL082)

`EclipseStoreUserDirectoryPersistence` creates a new, empty `AppUsersRoot`
only when the storage has no root, and takes over an existing
`AppUsersRoot`. A root of any other type - the directory of another
application, a renamed or moved root class, a restore from another product -
throws `IllegalStateException` with the code `persistence/foreign-root`
(`FOREIGN_ROOT_CODE`), the class name of the root found (never its content)
and "Nothing was changed."; the storage is not written and the start fails,
as the framework storage does since SA36. Until 00.86.00 such a root was
replaced by an empty user directory: every account was lost without a word,
and the first-administrator setup was offered again. Choose another storage
directory, never delete the foreign root to get past the refusal. Projects
generated from an earlier version: take
`EclipseStoreUserDirectoryPersistence.java.tmpl` again.

## Accounts are created, never replaced; the id mark survives a restart (SL061, SL062)

`PersistentUserDirectory.addUser` follows the contract of the layer-1
`UserDirectory`: the password passes the directory's `passwordPolicy()` -
`BootstrapBuilder.accountPasswordPolicy()`, with the application's rule on
top where the constructor gets one - and a name in use or an id at or below
`highestIssuedId()` is refused. A policy given to the constructor goes
through `BootstrapBuilder.accountPasswordPolicy(PasswordPolicy)`: it can
tighten the rule, never loosen it. `BootstrapWiring` hands
`BootstrapBuilder.accountPasswordPolicy(directory.passwordPolicy())` to
`InitialAdminBootstrapService`, so the first administrator and every later
account follow one rule, and the twelve code points and every extension's
checks - in the hardening layer the `PasswordPreflight` - hold for the first
administrator whatever policy the directory answers. The id high-water mark is saved with the accounts
(`UserDirectoryPersistence.save(snapshot, highestIssuedId)`,
`loadHighestIssuedId()`, `AppUsersRoot.highestIssuedId`); a storage written
before 00.87.00 starts from its highest stored id.
`AdministratorAccountStoreImpl` picks the first administrator's id above the
mark (at least 1000). Projects generated from an earlier version: take
`PersistentUserDirectory.java.tmpl`, `UserDirectoryPersistence.java.tmpl`,
`InMemoryUserDirectoryPersistence.java.tmpl`,
`EclipseStoreUserDirectoryPersistence.java.tmpl`,
`AdministratorAccountStoreImpl.java.tmpl`, `BootstrapWiring.java.tmpl` and
`Main.java.tmpl` again, together with the layer-1 templates of
`jcustos-standalone`.

## Backup and restore (00.85.00)

The users this skill stores live in the application half of the storage
pair (`JCustosStorageProvider.app()`, below `{{STORAGE_DIR}}/app-store`),
the roles, sessions and token hashes in the framework half. Back up the
pair, not only the framework storage:

```java
Path written = JCustosStorageProvider.pair()
    .backupTo(Path.of("/var/backups/myapp/" + timestamp));
```

`backupTo` writes a consistent online backup of both halves in the
layout of the pair; the target must be new or empty, owned by the
process user, and lie outside `{{STORAGE_DIR}}` - a target inside it is
refused with `persistence/backup-target-in-storage`. Restore is opening
the backup: stop the application, copy the backup to `{{STORAGE_DIR}}`
with owner and modes preserved (or point `-Dapp.storage.dir` at it), and
start again. Offline, a copy of the stopped `{{STORAGE_DIR}}` is a
backup as well. A restore takes back what was written since - revocations
included; see `docs/operations/backup-and-restore.md` of jCustos.

A pair backup that throws (`persistence/storage-pair-backup-incomplete`
or any other exception) may have written one half only: discard that
target and repeat into a new directory. Such a target keeps the marker
`.jcustos-backup-in-progress`, and `openAt` refuses it. A project generated before
00.74.20 may still start its user directory in an `EmbeddedStorageManager`
of its own (`EmbeddedStorage.start(...)`, for instance under
`{{STORAGE_DIR}}/users`); `backupTo` does not cover that storage - back it
up separately, or move the user directory onto `JCustosStorageProvider.app()`.

## First administrator (JS-SEC-134)

- `BootstrapWiring` hashes the first administrator with the user
  directory's own pipeline (`UserDirectory.hashingService()`, i.e.
  `JCustosServiceResolver.credentialHashingService()`), so the account
  the setup creates can log in. Build it after `install()` — the
  server / CLI calls `BootstrapWiring.instance()` right after the
  bootstrap; `PersistenceBootstrapExtension` no longer triggers it from
  a static initialiser.
- The password must pass `MinimumLengthPasswordPolicy(12)` plus every
  `BootstrapExtension.initialAdminPasswordPolicy(...)` contribution
  (the hardening layer adds its `PasswordPreflight`), and the directory's
  own rule where it has one - never less.
- The CLI reads the token and the password into `char[]` (SL108);
  `Main.createInitialAdmin(token, username, password)` overwrites both
  arrays before it returns, whatever the outcome. The command still takes
  the one-time token as a `String`, which is spent by the call.
- Test seam: `BootstrapWiring.setInstance(BootstrapWiring.create(config,
  new InMemoryBootstrapTokenStore(), capturingOutput))` before the
  server starts, together with `JCustosStorageProvider.setPair(...)`
  and `UserDirectoryProvider.setDirectory(...)`.

## The set-up stays closed once it is done (ER38)

`BootstrapWiring` builds `BootstrapStateService` with the bootstrap-state
store of the framework storage (jCustos 00.87.00 and later):

```java
BootstrapStateService state = new BootstrapStateService(
    adminStore, config.mode(), JCustosStorageProvider.framework().bootstrapStateStore(),
    TenantId.DEFAULT, Clock.systemUTC());
```

- Once the first administrator has been created, `InitialAdminBootstrapService`
  records the completion in the framework storage. From then on
  `bootstrapRequired()` stays `false` and no token is generated, even when
  the user directory has lost every administrator (CWE-284): deleting the
  administrator rows no longer re-opens the set-up for whoever reaches it
  first.
- A project set up before jCustos 00.87.00 gains the record at its first
  start on 00.87.00: `BootstrapStartup` writes it when the user directory
  has an administrator.
- To re-bootstrap deliberately, delete the whole storage directory, or call
  `reset()` on a `StoreBackedBootstrapStateService` over
  `JCustosStorageProvider.framework().bootstrapStateStore()` from operator
  tooling. The reset is audited as `BootstrapStateReset`; never expose it to
  end users.
- Do not drive an existing installation with `StoreBackedBootstrapStateService`
  instead: it reports the record, not the accounts, so an installation
  without the record would receive a fresh token at every start.
- The two-argument constructor `new BootstrapStateService(adminStore, mode)`
  writes no record; a project that keeps it has no such protection.
- `BootstrapCompletionRestartTest` restarts the CLI on the same storage
  directory with an empty user directory and checks that the set-up is not
  offered again, that an audited reset re-opens it and that an installation
  without the record gains it at the next start.
