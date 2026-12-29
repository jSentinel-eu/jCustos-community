---
name: jcustos-vaadin-persistence
description: Layer-2 follow-up to the `jcustos-vaadin` skill — swaps the in-memory audit + session stores for the Eclipse-Store-backed persistence module and replaces the plaintext admin-seed in `InMemoryUserDirectory` with the V00.70 first-admin bootstrap flow (`InitialAdminBootstrapService` + `BootstrapStateService` + token-based `SetupView`). **Additive via the layer-1 `BootstrapExtension` SPI** — no overwrite of `JCustosBootstrapInitListener.java`; the persistence layer ships a `PersistenceBootstrapExtension` that gets picked up by `BootstrapBuilder.apply(...)` alongside any other layer's contributions. Order is therefore irrelevant — applying hardening before or after this skill gives the same result. Prerequisite: a project that already ran `jcustos-vaadin`. Use PROACTIVELY when the user mentions persistent stores, eclipse-store, `EclipseStoreJCustosStorage`, "users survive restart", "audit log persistence", token-based first-admin bootstrap, `InitialAdminBootstrapService`, `BootstrapStateService`, `SetupView`, `BootstrapWiring`, `PERSISTENT_FILE` mode, `AdministratorAccountStore`, "remove the plaintext admin seed", or "production-ready user store". Adds 1 dependency (`jCustos-persistence-eclipsestore`), 6 new templates (`JCustosStorageProvider`, `AdministratorAccountStoreImpl`, `BootstrapWiring`, `SetupView`, `PersistentUserDirectory`, `PersistenceBootstrapExtension`) and 3 replacement templates (`InMemoryUserDirectory` becomes `PersistentUserDirectory`; `SessionStoreProvider` returns one `SweepingSessionStore` over the storage's session store; `MyLoginView` gets a `BeforeEnterObserver` redirect to `/setup`). Plus 1 META-INF/services file (`BootstrapExtension`) — append-safe: if hardening already wrote the file, the persistence line is added; otherwise the file is created. Does NOT cover modern crypto (Argon2id via BouncyCastle), HIBP leak check, drift detection, rate limiting — those are the layer-3 `jcustos-vaadin-hardening` skill.
metadata:
  jcustos-version: "00.87.00"
---

# jCustos persistence — layer 2

Additive layer on top of `jcustos-vaadin`. Adds Eclipse-Store
persistence + first-admin bootstrap, **without touching the
layer-1 `JCustosBootstrapInitListener`**.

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

## How it works

The layer-1 skill ships a `BootstrapExtension` SPI plus a
`BootstrapBuilder` helper that loads every registered extension via
`ServiceLoader` and applies them in a single `.audit(...) /
.sessions(...) / .credentials(...)` call on the fluent
`VaadinSecurity.bootstrap()` chain.

This skill ships a `PersistenceBootstrapExtension implements
BootstrapExtension`:

- `contributeAudit(a)`: `a.storeBacked(storage.auditEventStore()).logging()`
- `contributeSessions(s)`: `s.storeBacked(SessionStoreProvider.sessionStore())` —
  the Eclipse-Store session store. The login view records each session
  under `SessionRef.of(id)`, so the store holds references, never the
  session cookie (JS-SEC-117). The bootstrap registers it for the
  per-request revocation check: Revoke ends the session at the click on
  this node and on its next request on every other node (JS-SEC-131).
- `order()`: `10` (after layer 1, before hardening)

Plus a static initialiser that opens the Eclipse-Store backend and
triggers `BootstrapWiring.instance()` so the bootstrap token is
written to the token file on first start; stdout shows the path of
that file, never the token (SL100).

## Slots

Inherited from layer 1: `{{BASE_PACKAGE}}`, `{{SUBJECT_TYPE}}`,
`{{SUBJECT_PREFIX}}`, `{{BOOTSTRAP_PROFILE}}`, `{{LOGIN_ROUTE}}`.

New for this skill:

| Slot | Example | Default |
|---|---|---|
| `{{STORAGE_DIR}}` | `./data/jcustos`, `/var/lib/myapp/jcustos` | `./data/jcustos` (development only - a deployment sets an absolute `-Dapp.storage.dir`, SL096) |
| `{{BOOTSTRAP_TOKEN_FILE}}` | `./data/jcustos/bootstrap.token` | `./data/jcustos/bootstrap.token` (becomes `BootstrapWiring.DEFAULT_TOKEN_FILE`; `SetupView` names this path, the token itself only stands in the file - SL081) |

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
   the project, the WAR and the web root of the servlet container, owned by the process user.
3. Wire Surefire with `app.storage.dir = ${project.build.directory}/test-data`
   (see `AppStoragePaths`).

`JCustosStorageProvider` checks the base before it opens the store, with `requireSafeBaseDir(null)`: the mode is not known there, so it only warns. Called with a mode, `AppStoragePaths.requireSafeBaseDir(mode)` refuses a relative base in
`PRODUCTION` and `STRICT` (`storage/base-dir-relative`, naming
`app.storage.dir`) and logs it at WARN in every other mode; a base inside a
git work tree is logged at WARN in every mode (`storage/base-dir-in-work-tree`).
A project rendered before 00.87.00 checks `git ls-files data/`: a store that
was committed is removed from the history, and the passwords in it are
changed.

## POM patch

Add ONE dependency under `<dependencies>`:

```xml
<dependency>
    <groupId>eu.jsentinel</groupId>
    <artifactId>jCustos-persistence-eclipsestore</artifactId>
    <version>${jcustos.version}</version>
</dependency>
```

## Templates

| Template | Target |
|---|---|
| `pom-snippet.xml.tmpl` | merge into `pom.xml` |
| `AppStoragePaths.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/storage/AppStoragePaths.java` (the storage paths `JCustosStorageProvider` resolves) |
| `JCustosStorageProvider.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/bootstrap/JCustosStorageProvider.java` |
| `AdministratorAccountStoreImpl.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/bootstrap/AdministratorAccountStoreImpl.java` |
| `BootstrapWiring.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/bootstrap/BootstrapWiring.java` |
| `SetupView.java.tmpl` | `src/main/java/{{BASE_PATH}}/views/SetupView.java` |
| `StoredUser.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/model/StoredUser.java` - keep the override of `toString()` that masks the password hash; log the user id, never the record or the hash (SC118, CWE-532) |
| `UserDirectoryPersistence.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/model/UserDirectoryPersistence.java` |
| `EclipseStoreUserDirectoryPersistence.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/model/EclipseStoreUserDirectoryPersistence.java` |
| `InMemoryUserDirectoryPersistence.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/model/InMemoryUserDirectoryPersistence.java` |
| `PersistentUserDirectory.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/model/PersistentUserDirectory.java` **— delete the old `InMemoryUserDirectory.java`** |
| `PersistenceBootstrapExtension.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/bootstrap/PersistenceBootstrapExtension.java` |
| `UserDirectoryProvider.java.tmpl` | OVERWRITE existing |
| `SessionStoreProvider.java.tmpl` | OVERWRITE existing (one `SweepingSessionStore` over the Eclipse-Store session store, SL107) |
| `MyLoginView.java.tmpl` | OVERWRITE existing (adds `BeforeEnterObserver` redirect to `/setup`) |
| `services-BootstrapExtension.tmpl` | **APPEND** to `src/main/resources/META-INF/services/{{BASE_PACKAGE}}.security.bootstrap.BootstrapExtension` |

### META-INF/services append rule

The service file may already exist (layer 1 always writes it with
`DefaultBootstrapExtension`). The rendered template lists the
extensions this skill cares about (`DefaultBootstrapExtension` +
`PersistenceBootstrapExtension`). The deterministic merge rule is
**union of lines**:

- If the file exists, read existing lines, append any line from the
  rendered template that is not already present, write the
  deduplicated union back.
- If the file does not exist (only happens when layer 1 + hardening
  somehow skipped writing it), use the rendered template as-is.

This guarantees idempotency: applying the same skill twice produces
the same file.

## Bootstrap flow on first start

1. JVM start → Vaadin service init calls
   `JCustosBootstrapInitListener.serviceInit()` (still the layer-1
   listener, unchanged).
2. `BootstrapBuilder.apply(builder)` loads
   `PersistenceBootstrapExtension` — its `<clinit>` opens a
   `JCustosStoragePair` at `{{STORAGE_DIR}}` via
   `JCustosStorageFactory.openAt(...)` (V00.74.20+) and calls
   `BootstrapWiring.instance()`. The pair holds both the framework
   storage (`pair.framework()`) and the application's user-directory
   storage (`pair.app()`); both shut down together via the pair's
   two-phase `close()`.
3. `BootstrapStartup.initializeIfRequired(...)` generates a fresh
   token, persists it to `{{BOOTSTRAP_TOKEN_FILE}}` and prints the
   path of that file - never the token - on stdout
   (`FileBootstrapTokenOutput`, SL100).
4. User visits `/login`; the layer-2 `MyLoginView` template's
   `BeforeEnterObserver` forwards them to `/setup`.
5. User pastes the token + picks a username/password →
   `bootstrapService.createInitialAdmin(...)` succeeds → admin lives
   in Eclipse-Store from now on.

The setup hashes the password with `ConfiguredHashingService` — the
service the bootstrap configured, the same one `PersistentUserDirectory`
verifies with (JS-SEC-134). Hashing it with any other service writes an
envelope the directory cannot verify, and the administrator cannot log
in. The password must pass the `PasswordPolicy` a layer registers in
`META-INF/services/eu.jsentinel.jcustos.bootstrap.PasswordPolicy` (the
hardening layer registers its preflight), otherwise
`BootstrapWiring.DEFAULT_MIN_PASSWORD_LENGTH` characters - since 00.87.00
`BootstrapBuilder.MIN_PASSWORD_LENGTH` (12; 8 before, SL066). Every later
account passes the account policy of `PersistentUserDirectory.createUser`
(`BootstrapBuilder.accountPasswordPolicy()`) with the same minimum length,
so the first administrator and the accounts the role administration
creates follow one length rule.
`BootstrapWiring` reads mode, token file and validity through
`BootstrapConfigurationLoader` (`security.bootstrap.mode`,
`security.bootstrap.token.file`, `security.bootstrap.token.ttl`).
`SetupView` and the login view carry `@PublicRoute` (the bootstrap runs
with deny-by-default) and live outside any layout.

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

## Verification

```bash
./mvnw -pl <module> -am compile -DskipTests   # must be green
./mvnw -pl <module> jetty:run                  # prints the path of the token file
# read the bootstrap token from that file (owner-only), never from the log
# open http://localhost:8080/login → redirected to /setup
# paste token, pick admin/<real-password> → can log in
```

After the bootstrap is done, restart the JVM and verify that the
admin still exists (Eclipse-Store data survives in `{{STORAGE_DIR}}`).

## Pitfalls

### Storage directory must be writable

Eclipse-Store creates the directory if missing but needs write
permission. In production: `-Dapp.storage.dir` set to an absolute
directory outside the project, outside the WAR and outside the web
root of the servlet container, with the servlet user owning it (SL096).

On POSIX jCustos creates the directory with mode 0700 and restricts an
existing, empty one to 0700. Since 00.85.00 (SB84) it refuses to start
— `IllegalStateException` `persistence/storage-permissions` — when an
existing directory that group or others could write already holds a
storage, or when a storage file in it belongs to another user, is a
symbolic link, has a second hard link, or could be written by group or
others through the directories above it (a `0755` directory holding
`0664` files, as a umask of `0002` leaves them): nobody can tell who
wrote that content. Check it, `chown -R` the tree to the servlet user if
needed, `chmod -R go-rwx` the tree and `chmod 700` the directory
yourself, and start again. Deployment tools that set the directory to
`2775` on every deployment have to stop doing so.

Since 00.87.00 the directory is judged where its path leads (SL203):
a symbolic link on the configured path to a directory of another user
is refused, and a link held by a directory that others can write is
reported with a warning - the path is followed link by link as the
system follows it, so this also covers a link inside the target of
another link and a `..` after a link. Every data file Eclipse Store adds while it
runs is owner-only from its first byte (SL201). On a filesystem
without POSIX attributes (Windows) links, files and directories of
another account are refused and a directory whose access cannot be
limited to its owner is reported once with
`persistence/storage-permissions-unenforced` (SL202). Set
`-Djcustos.persistence.storage.strictPermissions=true` to refuse in
both reported cases instead.

With a storage pair whose layout places one half at the parent itself
(`new StorageLayout(".", "users")`, the V00.70 layout, or
`new StorageLayout("fw", ".")`), the parent *is* a storage directory and
gets the same checks before anything in it is changed: an open parent
that holds a storage is refused, not restricted (RF01, 00.85.00). Such a
parent must not be a symbolic link either - configure the directory the
link points to.

### Token file readability

`{{BOOTSTRAP_TOKEN_FILE}}` is a plaintext file containing a
one-time admin grant. The store writes it owner-only and, on POSIX,
adopts an existing file only when it belongs to the process user, has
no group or other access and holds a token in the generator's format
(JS-SEC-130); a hand-written or widely readable file is replaced by a
fresh token.

### Concurrent storage instances

One process per storage directory. Since jCustos 00.84.30 both
halves of the storage pair take an operating-system lock
(`.jcustos.lock`) before Eclipse Store starts; a second instance on
the same `{{STORAGE_DIR}}` — another WAR, an overlapping rolling
update, a maintenance tool — fails at start-up with
`IllegalStateException` `persistence/storage-in-use` (up to 00.84.20
it opened the running storage silently and the two processes
diverged). Deploy with `strategy: Recreate` or a one-replica
StatefulSet, keep the directory on a local volume, and do not delete
the lock file. The template uses a single static instance per JVM
— in clustered deployments swap Eclipse-Store for a network-backed
store (custom `SessionStore` / `AuditEventStore` impl).

### Login against a concurrent deletion or revocation (SB40)

`PersistentUserDirectory.findByCredentials` follows the layer-1
directory since 00.84.30 (see "A login sees a deletion or revocation
made while it runs" in `jcustos-vaadin`): after the key derivation it
reads the entry again under its lock, fails the login when the account
is gone or carries another hash, and writes an upgraded hash only onto
the current entry, saved before it is put in place. If that save fails,
the old entry stays in memory, so memory and storage keep the same hash.
Until 00.84.20 a rehash wrote the copy read before the derivation back
to the store: an account deleted during the login was persisted again
and could not be deleted through `/admin/roles` until the next restart.
`MyLoginView.java.tmpl` of this skill binds the user of the one check
and reads it again in `navigateToApp`, as the layer-1 view does.
Projects generated from an earlier version: take
`PersistentUserDirectory.java.tmpl` and `MyLoginView.java.tmpl` again,
together with `AuthenticationService.java.tmpl` of `jcustos-vaadin`.

`createUser` and `addUser` derive the password hash outside the lock
(SC119, since 00.87.00, as RF07 for the REST skills): they check the
name and the id under the lock, hash outside it, and check again before
they save; `createUser` draws the id only then. The save itself stays
under the lock, and a save that fails installs and audits nothing
(SB77). Until 00.86.00 both hashed under the lock, so every login waited
in `confirmVerified` for a creation in `/admin/roles`. Projects
generated from an earlier version: take `PersistentUserDirectory.java.tmpl`
again.

### User ids survive a restart (RF10)

`PersistentUserDirectory` issues ids like the layer-1 directory (see
"User ids are never issued twice" in `jcustos-vaadin`) and keeps the
highest id it has ever issued across restarts: every snapshot goes
through the default method `UserDirectoryPersistence.save(snapshot,
highestIssuedId)`, and the constructor reads the mark back through
`loadHighestIssuedId()`. `EclipseStoreUserDirectoryPersistence` keeps it
in `AppUsersRoot.highestIssuedId`, stored in the same commit as the
users; `InMemoryUserDirectoryPersistence` keeps it beside the snapshot.
A storage written before 00.84.30, or a persistence of your own without
the two methods, falls back to the highest stored id - an account
deleted with the highest id before the upgrade can then lend its id once
more. `AdministratorAccountStoreImpl` gives the first administrator an
id above the mark (at least 1000), also when the setup runs again after
a restart. Projects generated from an earlier version: take
`PersistentUserDirectory.java.tmpl`, `UserDirectoryPersistence.java.tmpl`,
`EclipseStoreUserDirectoryPersistence.java.tmpl`,
`InMemoryUserDirectoryPersistence.java.tmpl` and
`AdministratorAccountStoreImpl.java.tmpl` again, together with
`UserDirectory.java.tmpl`, `UserDirectoryError.java.tmpl` and
`AdminRolesView.java.tmpl` of `jcustos-vaadin`.

### The session inventory is swept and follows the end of a session (SL107)

Since 00.87.00 (SL107, CWE-613, CWE-770) `SessionStoreProvider` hands out one
`SweepingSessionStore` over `TimeoutSessionPolicy.secureDefault(...)` per
storage - the same instance for the bootstrap (`storeBacked(...)`), the
per-request revocation check and `/admin/sessions`. The Eclipse-Store session
store retires nothing by itself: until 00.86.00 a record stayed `ACTIVE` for
good, also across restarts, until it was evicted as the oldest `ACTIVE` record
at the capacity bound. Now a record past the absolute lifetime reads as
`EXPIRED` and a terminal record is dropped after the retention period. The
login, the sign-out and the session-destroy listener keep the inventory in
step through the layer-1 class `SessionInventory` (see "SL107" in
`jcustos-vaadin`): the record of a session that ends is removed, a
`REVOKED` record stays. After the update, records that a former run left
`ACTIVE` read as `EXPIRED` once their absolute lifetime (12 h) is over.

### A login whose session cannot be recorded is undone (SL106, SL090)

The session record is what puts a Vaadin session into `/admin/sessions` and
in reach of `VaadinSessionRevocation.revoke`: a session without a record is
neither listed nor revocable. The Eclipse-Store session store refuses a new
record deliberately when it is full of revocations within their retention
(`persistence/session-store-capacity-exceeded`), and it fails on an I/O
error or a full disk. Since 00.87.00 `MyLoginView.onSessionRotated(...)`
does not swallow such a failure: it logs the exception class at WARN (never
the session id or the message), ends the session with `session-not-recorded`
and `navigateToApp()` refuses the login. Until 00.86.00 the catch block was
empty, and the login went on with a session no administrator could see or
end. A project rendered from an earlier version replaces `recordSession` and
`onSessionRotated` of its `MyLoginView` with the current template.

### A change that cannot be stored is not applied (SB77)

Every mutator of `PersistentUserDirectory` (`createUser`, `addUser`,
`registerWithHashedPassword`, `deleteUser`, `assignRole`, `revokeRole`
and the hash upgrade after a login) applies its change to a copy, saves
the copy and only then puts it in place. When
`UserDirectoryPersistence.save` throws - a full disk, an I/O error, a
closed storage, or the `java.lang.Error` a start without
`--add-exports java.base/jdk.internal.misc=ALL-UNNAMED` produces - the
directory stays exactly as it was, logs the failure at `ERROR` and
rethrows it. Up to 00.84.30 the change stayed in memory: a revoked
`ADMIN` role was gone until the next restart and then came back, a
second click on Revoke found nothing to do, and a first administrator
existed only in memory, so the setup guard was lifted.
`EclipseStoreUserDirectoryPersistence` also puts its root back when the
commit fails, so `load()` in the same process returns the stored state.
A deletion in `AdminRolesView` that cannot be stored still ends the
user's sessions (the hardening view bumps the version), because the
administrator meant to remove the account. Projects generated from an
earlier version: take `PersistentUserDirectory.java.tmpl` and
`EclipseStoreUserDirectoryPersistence.java.tmpl` again, together with
`AdminRolesView.java.tmpl` of `jcustos-vaadin` (or of
`jcustos-vaadin-hardening`).

### The last administrator stays (SB38-B)

`PersistentUserDirectory` refuses, under its lock and before it saves
anything, to delete the last account with the `ADMIN` role or to revoke
that role from it (see "The last administrator stays" in
`jcustos-vaadin`). Without the refusal a directory without an
administrator made `bootstrapRequired()` true again and reopened the
first-administrator setup. Projects generated from an earlier
version: take `PersistentUserDirectory.java.tmpl` again, together with
`UserDirectory.java.tmpl`, `UserDirectoryError.java.tmpl` and
`AdminRolesView.java.tmpl` of `jcustos-vaadin`.

### Audit-store substring filter

The `audit:read` view in `jcustos-vaadin` does a client-side
substring match on subject because `AuditQuery.subjectId` is exact.
With a persistent store the *amount* of data grows — substring
filtering across 100k events is slow. For production-scale audit,
extend `AuditEventStore` with a substring-capable query method.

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

## What this skill deliberately does NOT cover

- **Token-rotation UI** — beyond the initial bootstrap, the skill
  has no UI for re-issuing tokens. Delete the storage dir if needed, or
  reset the completion record through
  `StoreBackedBootstrapStateService.reset()` on the framework's
  bootstrap-state store, which is audited as `BootstrapStateReset` (see
  "The set-up stays closed once it is done").
- **Multi-tenant** — `AdministratorAccountStore` is single-tenant, and so is
  the credential layer (SC181): `CredentialStore`, `PasswordHistoryStore`,
  `ResetTokenStore`, `credential.reset.PasswordResetService`,
  `PasswordChangeService`, `CredentialLifecycleService` and
  `MassCredentialStatusChange` are keyed by user name and serve one tenant
  per instance. A multi-tenant application keeps a credential layer - and an
  `EclipseStoreJCustosStorage`, whose `resetTokenStore()` calls all share one
  table - per tenant, or qualifies the user name with the tenant.
- **Modern crypto / leak check** — see `jcustos-vaadin-hardening`.
- **Drift detection** — see `jcustos-vaadin-hardening`. The layer-1
  role administration already ends a user's sessions on every role
  change, and the authorisation service reads the roles from the
  persistent directory on every check (SB31); this layer keeps both
  unchanged.
