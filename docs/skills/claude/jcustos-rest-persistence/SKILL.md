---
name: jcustos-rest-persistence
description: Layer-2 follow-up to the `jcustos-rest` skill — swaps the in-memory stores (audit ring buffer, session store) for the Eclipse-Store-backed persistence module and replaces the in-memory admin/admin seed with the V00.70 first-admin bootstrap flow (`InitialAdminBootstrapService` + `BootstrapStateService` + `POST /api/setup` endpoint). User-directory persistence is **pluggable** — the default `EclipseStoreUserDirectoryPersistence` keeps its root in the pair's app half (`JCustosStorageProvider.app()`), covered by a pair backup; swap for JDBC / LDAP / IAM by implementing `UserDirectoryPersistence`. **Additive via the layer-1 `BootstrapExtension` SPI** — no overwrite of `RestServer.java`'s bootstrap; the persistence layer ships a `PersistenceBootstrapExtension` that gets picked up by `BootstrapBuilder.apply(...)` alongside any other layer's contributions. Order is therefore irrelevant. Prerequisite: a project that already ran `jcustos-rest`. Use PROACTIVELY when the user mentions persistent REST stores, eclipse-store REST, "REST users survive restart", "audit log persistence REST", token-based first-admin bootstrap for REST, `InitialAdminBootstrapService`, `BootstrapStateService`, `/api/setup`, `BootstrapWiring`, `PERSISTENT_FILE` mode, "remove the plaintext admin seed from my REST API". Adds 1 new dependency (`jCustos-persistence-eclipsestore`), 9 new templates (`AppStoragePaths`, `JCustosStorageProvider`, `AdministratorAccountStoreImpl`, `BootstrapWiring`, `BootstrapHandler`, `StoredUser`, `UserDirectoryPersistence`, `EclipseStoreUserDirectoryPersistence`, `InMemoryUserDirectoryPersistence`) and replacement templates (`InMemoryUserDirectory` becomes `PersistentUserDirectory`, `SessionStoreProvider` returns the storage's session store, `UserDirectoryProvider` becomes IODH-lazy via `AppStoragePaths`). Surefire-`<systemPropertyVariables>` block in `pom-snippet.xml.tmpl` redirects test runs to `target/test-data`. Plus 1 META-INF/services file (`BootstrapExtension`) — append-safe. Does NOT cover modern crypto, HIBP, drift detection — those are `jcustos-rest-hardening`.
metadata:
  jcustos-version: "00.87.00"
---

# jCustos REST persistence — layer 2

Same shape as `jcustos-vaadin-persistence` but the Vaadin-specific
parts (`SetupView`, `BeforeEnterObserver`, `VaadinServiceInitListener`)
are replaced by REST equivalents:

- `BootstrapHandler` exposing `POST /api/setup` for the token-based
  first-admin creation
- A 503 guard in the `Router` that rejects every other endpoint while
  `bootstrapRequired()` is true
- `RestServer` calls `BootstrapWiring.instance()` at startup so the
  token file is written before the first request; the start-up banner
  names the path of that file, never the token (SL100)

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

## Slots (in addition to layer-1)

| Slot | Default |
|---|---|
| `{{STORAGE_DIR}}` | `./data/jcustos-rest` (development only - a deployment sets an absolute `-Dapp.storage.dir`, SL096) |
| `{{BOOTSTRAP_TOKEN_FILE}}` | none since 00.87.00 (SL081): not a slot of its own - the file is `AppStoragePaths.bootstrapTokenFile()`, that is `<app.storage.dir>/jcustos-store/bootstrap.token` (default `./data/jcustos-rest/jcustos-store/bootstrap.token`) |
| `{{BOOTSTRAP_PROFILE}}` | `PRODUCTION` (this layer; `STRICT` in `jcustos-rest-hardening`) |

`RestServer.java.tmpl` takes `{{BOOTSTRAP_PROFILE}}` from the base layer,
whose default is `DEVELOPMENT`. Render this layer with `PRODUCTION`, as the
tested reference `demo-jcustos-rest-persistence` is (SL099, CWE-1188, since
00.87.00): `PRODUCTION` reports a missing protection as an ERROR, and
`RestServer.requireNoErrors` refuses to start with one in every mode. The
chain is ready for it: `TokenLogoutService` is registered with
`.logout(...)`, `PersistenceBootstrapExtension.loginAttemptPolicy()`
contributes a `StoreBackedLoginAttemptPolicy` over the framework storage's
`loginAttemptStore()` - a lockout survives a restart - and the route table
goes to `.discoverHandlers(...)`. A weaker mode for a local try-out is
chosen explicitly with `-Djcustos.demo.bootstrap-mode=DEVELOPMENT`; an
unknown value refuses the start. Up to 00.86.00 the reference ran in
`DEVELOPMENT` with the in-memory throttle beside store-backed sessions,
which only `PRODUCTION` and `STRICT` report
(`bruteforce/in-memory-with-shared-sessions`).

The `{{STORAGE_DIR}}` slot only seeds `AppStoragePaths.DEFAULT`. At
runtime the path is the value of the system property
`app.storage.dir` (defaulting to that slot). To redirect storage in
a production deployment:

```bash
java -Dapp.storage.dir=/var/lib/myapp -jar myapp.jar
```

Tests automatically get `${project.build.directory}/test-data` via
the Surefire block shipped in `pom-snippet.xml.tmpl`.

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

`RestServer.start` checks the base before the bootstrap: `AppStoragePaths.requireSafeBaseDir(mode)` refuses a relative base in
`PRODUCTION` and `STRICT` (`storage/base-dir-relative`, naming
`app.storage.dir`) and logs it at WARN in every other mode; a base inside a
git work tree is logged at WARN in every mode (`storage/base-dir-in-work-tree`).
A project rendered before 00.87.00 checks `git ls-files data/`: a store that
was committed is removed from the history, and the passwords in it are
changed.

## Templates

| Template | Target | Source |
|---|---|---|
| `pom-snippet.xml.tmpl` | merge | NEW (dependency + Surefire `<systemPropertyVariables>` block) |
| `AppStoragePaths.java.tmpl` | `security/storage/` | NEW (single source of truth for storage paths; reads `app.storage.dir` system property) |
| `JCustosStorageProvider.java.tmpl` | `security/bootstrap/` | shared (resolves base via `AppStoragePaths.frameworkStorageDir()`) |
| `AdministratorAccountStoreImpl.java.tmpl` | `security/bootstrap/` | shared (logs at INFO/ERROR via `HasLogger`; no swallowed exceptions) |
| `BootstrapWiring.java.tmpl` | `security/bootstrap/` | shared (token file via `AppStoragePaths.bootstrapTokenFile()`) |
| `StoredUser.java.tmpl` | `security/model/` | shared (top-level record, no Serializable) - keep the override of `toString()` that masks the password hash; log the user id, never the record or the hash (SC118, CWE-532) |
| `UserDirectoryPersistence.java.tmpl` | `security/model/` | shared (pluggable persistence SPI) |
| `EclipseStoreUserDirectoryPersistence.java.tmpl` | `security/model/` | shared (default impl; uses the `JCustosStoragePair`'s app-side `EmbeddedStorageManager`; lifecycle owned by the pair, V00.74.20+) |
| `InMemoryUserDirectoryPersistence.java.tmpl` | `security/model/` | shared (test seam) |
| `PersistentUserDirectory.java.tmpl` | `security/model/` (REPLACES `InMemoryUserDirectory`) | shared (takes `UserDirectoryPersistence` + `PasswordHasher` via ctor; never replaces an account and persists the id high-water mark, SB38) |
| `UserDirectoryProvider.java.tmpl` | OVERWRITE | shared (IODH-lazy; resolves dir via `AppStoragePaths.userDirectoryDir()`) |
| `SessionStoreProvider.java.tmpl` | OVERWRITE | NEW (delegates to storage, wrapped in a `SweepingSessionStore`, SL110) |
| `PersistenceBootstrapExtension.java.tmpl` | `security/bootstrap/` | NEW (store-backed audit, sessions and login throttle, SL099) |
| `BootstrapHandler.java.tmpl` | `handlers/` | NEW |
| `RestServer.java.tmpl` | OVERWRITE | NEW (adds `.audit/.sessions storeBacked` + setup route + bootstrap guard; `.logout(...)`, `.discoverHandlers(...)`, `requireNoErrors`, banner that points to the token file, SL099/SL100) |
| `services-BootstrapExtension.tmpl` | **APPEND** to `src/main/resources/META-INF/services/{{BASE_PACKAGE}}.security.bootstrap.BootstrapExtension` (deduplicated union) | registers `PersistenceBootstrapExtension` - without it the store-backed layer never runs (SL087) |

## Pitfalls

### Setup endpoint must precede the auth-protected ones in the Router

The 503 bootstrap-required guard kicks in for every route *except*
`POST /api/setup`. The template orders the routes so the setup
endpoint is registered first; do not reorder.

### Token file permissions

The token file (`AppStoragePaths.bootstrapTokenFile()`, below `jcustos-store/`) is a plaintext file containing a
one-time admin grant. `FileBootstrapTokenStore` writes it with `rw-------`
and, since jCustos 00.87.00 (SL004), only reads it from and writes it to a
directory that belongs to the server user (or `root`) and is not writable by
group or others; a missing directory is created `rwx------`. A token in a
shared directory is ignored and the start fails with
`bootstrap/token-dir-untrusted` - `chmod 700` the directory. A start that
finds an administrator deletes a token file that is still there (SL002).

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
- Sequential test runs share state: a "create admin" test leaks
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

## Behind a reverse proxy (SB37)

The replaced `RestServer.java.tmpl` keeps the layer-1 wiring of the
client address: `-Djcustos.demo.trusted-proxies=<proxy addresses>`
(comma-separated IP literals or CIDR ranges) registers
`ClientAddressResolver.trustedProxies(...)`, so the per-address login
limit of `AuthHandler` and the audit trail use the address the proxy
forwards in `X-Forwarded-For` - provided the proxy writes that header
itself. Each proxy listed must append the address it saw to
`X-Forwarded-For` or replace the header
(`docs/security/deployment/reverse-proxy.md`; SB27, SC117): a proxy that
passes the client's header on unchanged lets the client choose the
address that is counted and audited. Without the property the server
registers `ClientAddressResolver.remoteAddress()` and logs a warning:
behind a proxy every client then shares the proxy's address and one
login bucket. An invalid entry refuses the start. The same applies to
the hardening layer, which keeps this `RestServer`.

## Slow and oversized requests (SB78)

The replaced `RestServer.java.tmpl` keeps the layer-1 protection
against slow clients (00.85.00): every exchange runs on a virtual
thread of its own (`server.setExecutor(...)` - the JDK default runs
every handler on the single dispatcher thread), every blocking step on
the connection has the budget `RestServer.REQUEST_DEADLINE` (10 s,
`RequestDeadline` from layer 1), `main` sets
`-Dsun.net.httpserver.maxReqTime=10` unless it is set (the JDK has no
request time limit by default), and the layer-1 `Router` reads at most
64 KiB of body. The bootstrap guard writes its `503` within the same
budget. Without this, one `POST /api/setup` or `POST /api/auth/login`
that announced a body and held it back blocked every other request,
the setup of the first administrator included. The server binds to the
loopback interface only. The same applies to the hardening layer,
which keeps this `RestServer`. Applications rendered before 00.85.00
take over `RestServer`, the layer-1 `Router` and `RequestDeadline`.

With parallel handlers, `PersistentUserDirectory` derives no key while
holding its lock (RF07, 00.85.00): `addUser`, `createUser` and
`changePassword` check the name or id under the lock, hash outside it
and check again before they save. A password change is saved only for
the account it was asked for: one deleted meanwhile, or deleted and
added again under the same id, answers 404 and is neither revived nor
given the new password. A login that replaces an outdated hash derives
it outside the lock and saves it only over the hash it verified. Only
the save itself runs under the lock, so what is in effect is what is
stored (SB77); `UserCreated` and `PasswordChanged` are audited once the
lock is released. Applications rendered from an earlier 00.85.00
snapshot take over `PersistentUserDirectory`.

## Long field values (NB05)

`BootstrapHandler` reads the body with the layer-1 `Json.parseFlat`,
which reads strings character by character since 00.85.00 (until
00.84.30 a value of some 4 000 characters overflowed the stack and the
connection closed without an answer). `POST /api/setup` answers 400
for a user name, name or e-mail address longer than
`Json.MAX_FIELD_LENGTH` (256) characters and for a user name with a
control character; the bootstrap token is not consumed and stays
valid. Applications rendered before 00.85.00 take over `Json`
(layer 1) and `BootstrapHandler`.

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

## Account uniqueness across restarts (SB38)

`PersistentUserDirectory` follows the layer-1 contract of
`UserDirectory`: a user name or id in use is refused
(`UserDirectoryError.USERNAME_TAKEN` / `ID_TAKEN`, `POST /api/users`
answers 409), and the directory itself refuses to delete the last
administrator or take the `ADMIN` role from them. Up to 00.84.20 a
`POST /api/users` with the only administrator's name replaced that
account, `hasAnyAdministrator()` turned false, the bootstrap guard
answered 503 on every route and `/api/setup` refused the consumed
token - the API stayed down until a restart.

`createUser` takes the id from a high-water mark that never goes down.
The directory passes it with every snapshot to
`UserDirectoryPersistence.save(snapshot, highestIssuedId)` and reads it
back with `loadHighestIssuedId()`; `EclipseStoreUserDirectoryPersistence`
keeps it in `AppUsersRoot.highestIssuedId` and stores it together with
the users in one commit. A storage written before 00.84.30 loads `0`
for the new field, and the directory starts from the highest stored id.
Both methods are `default` methods: a custom persistence written for an
earlier version keeps compiling, but only remembers the mark across
restarts once it overrides them.

`PersistentUserDirectory` also keeps the layer-1 credential version per
account (SB38-C): it is drawn anew when an account is loaded or added and
after every password change that was saved, and dropped after a saved
deletion; a change whose save fails leaves it as it was. It lives in
memory only - the tokens it guards do not survive a restart either - so
the stored format is unchanged.

## A change that cannot be stored is not applied (SB77)

Every mutator of `PersistentUserDirectory` (`createUser`, `addUser`,
`registerWithHashedPassword`, `changePassword`, `deleteUser`,
`assignRole`, `revokeRole` and the hash upgrade after a login) applies
its change to a copy, saves the copy and only then puts it in place.
When `UserDirectoryPersistence.save` throws - a full disk, an I/O
error, a closed storage, or the `java.lang.Error` a start without
`--add-exports java.base/jdk.internal.misc=ALL-UNNAMED` produces - the
directory stays exactly as it was, logs the failure at `ERROR` and
rethrows it; the endpoint answers 500. Up to 00.84.30 the change stayed
in memory: a revoked `ADMIN` role was gone until the next restart and
then came back, a retry of `DELETE /api/users/{id}/roles/ADMIN`
answered 200 without saving anything, a retry of `DELETE /api/users/{id}`
answered 404, and a first administrator existed only in memory, so the
setup guard was lifted. Now a retry runs the change again.
`EclipseStoreUserDirectoryPersistence` also puts its root back when the
commit fails, so `load()` in the same process returns the stored state.
`UsersHandler.delete` revokes the account's tokens even when the
deletion cannot be stored: the administrator meant to remove the
account. Projects generated from an earlier version: take
`PersistentUserDirectory.java.tmpl` and
`EclipseStoreUserDirectoryPersistence.java.tmpl` again, together with
`UsersHandler.java.tmpl` of `jcustos-rest` (or of `jcustos-rest-hardening`).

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
  (the hardening layer adds its `PasswordPreflight`).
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
