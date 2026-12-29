---
name: jcustos-rest
description: Battle-tested integration of jCustos (V00.73+) into a JDK-`HttpServer`-based REST application. Minimal stack — V00.73 fluent `RestSecurity.bootstrap()` + `@JCustosAutoService`-registered `AuthenticationService` / `AuthorizationService` + in-memory user directory (fixed-password demo accounts only behind a development switch) + in-memory `TokenStore` for Bearer tokens + 4 endpoint groups (auth, audit, sessions, users). Use PROACTIVELY when the project shows REST signals (`HttpServer`, `HttpHandler`, `com.sun.net.httpserver`, JAX-RS, `@Produces`, `@Consumes`) AND the user mentions jCustos, integrate jCustos REST, secure my REST API, `RestSecurity.bootstrap`, `RestSubjectResolver`, `RestAuthorizationFilter`, `RestRequest`, `RestResponse`, `BearerTokenExtractor`, "add auth to my REST server", "minimum viable REST auth", "/api/auth/login + token". Provides POM patch (`jCustos-rest`, `jCustos-dx-rest`, `jakarta.servlet-api`), 15 ready-to-render templates (User + Credentials + UserDirectory + TokenStore + JSON helper + Router + 4 handler groups), opt-in development seed (`-Djcustos.demo.insecure-seed-accounts=true`), Bearer-token-based session management, problem+JSON error bodies. Does NOT cover OpenAPI metadata, CORS configuration, refresh tokens, API keys, rate limiting (all available since V00.72 — see `jCustos-dx-rest.openApiMetadata(...)` / `.cors(...)` and the V00.70 token / rate-limit services), nor OAuth2 / OIDC / JWT-bearer resource-server validation (the released V00.76–V00.79 identity stack — a separate skill), and does NOT cover token-based first-admin bootstrap or persistence — those are the `jcustos-rest-persistence` skill.
metadata:
  jcustos-version: "00.87.00"
---

# jCustos ↦ REST — full integration

Drops the jCustos security stack into a JDK-`HttpServer`-based
REST app. End state: a running server with:

- an in-memory user directory that starts **empty**; the fixed-password
  accounts admin/admin and user/user exist only with
  `-Djcustos.demo.insecure-seed-accounts=true`, and the server refuses
  that switch outside `DEVELOPMENT` mode
- a server bound to the loopback interface only, deny-by-default on;
  the reverse proxy in front of it is named in
  `-Djcustos.demo.trusted-proxies` (SB37, see "Login protocol")
- `POST /api/auth/login` returns a Bearer token — the only response
  that ever carries one
- `POST /api/auth/logout` revokes it
- `GET /api/whoami` returns the current subject
- `GET /api/audit` (`@RequiresPermission("audit:read")`)
- `GET /api/sessions`, `DELETE /api/sessions/{ref}` (`@RequiresPermission("admin:sessions")`;
  a session is named by its `SessionRef`, `sref-…`, never by its token)
- `GET /api/users`, `POST /api/users`, `DELETE /api/users/{id}`, `PUT /api/users/{id}/password`, `POST /api/users/{id}/roles/{role}`, `DELETE /api/users/{id}/roles/{role}` (`@RequiresPermission("admin:roles")`)

Audit + sessions are in-memory (ring buffer + map). Layer 2
(`jcustos-rest-persistence`) swaps in Eclipse-Store; Layer 3
(`jcustos-rest-hardening`) adds Argon2id + drift detection.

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

## How to use this skill

1. **Read the user's brief.** Default slots: package, port (8080).
2. **Echo extracted slots back** in one block.
3. **Apply the POM patch** (4 deps: jCustos-rest, jCustos-dx-rest,
   autoservice-annotations, jakarta.servlet-api).
4. **Render every template** in `references/` with substitutions.
5. **Run** `./mvnw -pl <module> -am compile` then
   `./mvnw -pl <module> exec:java -Dexec.mainClass="<base>.RestServer"`.
6. **Verify**: start with `-Djcustos.demo.insecure-seed-accounts=true`, then
   `curl -X POST -d '{"username":"admin","password":"admin"}'
   http://127.0.0.1:8080/api/auth/login` returns a token.

## Slots

| Slot | Example | Default |
|---|---|---|
| `{{BASE_PACKAGE}}` | `com.acme.api` | — |
| `{{BASE_PATH}}` | `com/acme/api` | derived from package |
| `{{SUBJECT_TYPE}}` | `User`, `Account` | `User` |
| `{{SUBJECT_PREFIX}}` | `My`, `App`, empty | `My` |
| `{{ADMIN_USERNAME}}` / `{{ADMIN_PASSWORD}}` | `admin / admin` | |
| `{{USER_USERNAME}}` / `{{USER_PASSWORD}}` | `user / user` | |
| `{{BOOTSTRAP_PROFILE}}` | `DEVELOPMENT`, `PRODUCTION`, `STRICT` | `DEVELOPMENT` |
| `{{REST_PORT}}` | `8080`, `9000` | `8080` |

## Template targets

| Template | Target |
|---|---|
| `pom-snippet.xml.tmpl` | merge into `pom.xml`; take `com.svenruppert:core` through `jCustos-core` (no version of your own) and declare the application's SLF4J backend yourself - jCustos ships no provider (SC032) |
| `Subject.java.tmpl` | `{{BASE_PATH}}/security/model/{{SUBJECT_TYPE}}.java` |
| `Credentials.java.tmpl` | `{{BASE_PATH}}/security/model/Credentials.java` - keep the override of `toString()` that masks the password; log the user name, never the record, the password or a string built from them (SL071, CWE-532) |
| `UserDirectory.java.tmpl` | `{{BASE_PATH}}/security/model/UserDirectory.java` |
| `UserDirectoryError.java.tmpl` | `{{BASE_PATH}}/security/model/UserDirectoryError.java` |
| `VerifiedLogin.java.tmpl` | `{{BASE_PATH}}/security/model/VerifiedLogin.java` |
| `InMemoryUserDirectory.java.tmpl` | `{{BASE_PATH}}/security/model/InMemoryUserDirectory.java` |
| `UserDirectoryProvider.java.tmpl` | `{{BASE_PATH}}/security/model/UserDirectoryProvider.java` |
| `AuthorizationRole.java.tmpl` | `{{BASE_PATH}}/security/roles/AuthorizationRole.java` |
| `AppPermission.java.tmpl` | `{{BASE_PATH}}/security/permissions/AppPermission.java` |
| `AuthenticationService.java.tmpl` | `{{BASE_PATH}}/security/services/{{SUBJECT_PREFIX}}AuthenticationService.java` |
| `AuthorizationService.java.tmpl` | `{{BASE_PATH}}/security/services/{{SUBJECT_PREFIX}}AuthorizationService.java` |
| `TokenStore.java.tmpl` | `{{BASE_PATH}}/security/TokenStore.java` |
| `TokenLogoutService.java.tmpl` | `{{BASE_PATH}}/security/TokenLogoutService.java` |
| `SessionStoreProvider.java.tmpl` | `{{BASE_PATH}}/security/SessionStoreProvider.java` |
| `MyRestSubjectResolver.java.tmpl` | `{{BASE_PATH}}/security/{{SUBJECT_PREFIX}}RestSubjectResolver.java` |
| `Json.java.tmpl` | `{{BASE_PATH}}/Json.java` |
| `Router.java.tmpl` | `{{BASE_PATH}}/Router.java` |
| `RequestDeadline.java.tmpl` | `{{BASE_PATH}}/RequestDeadline.java` |
| `AuthHandler.java.tmpl` | `{{BASE_PATH}}/handlers/AuthHandler.java` |
| `AuditHandler.java.tmpl` | `{{BASE_PATH}}/handlers/AuditHandler.java` |
| `SessionsHandler.java.tmpl` | `{{BASE_PATH}}/handlers/SessionsHandler.java` |
| `UsersHandler.java.tmpl` | `{{BASE_PATH}}/handlers/UsersHandler.java` |
| `RestServer.java.tmpl` | `{{BASE_PATH}}/RestServer.java` |
| `BootstrapExtension.java.tmpl` | `{{BASE_PATH}}/security/bootstrap/BootstrapExtension.java` |
| `BootstrapBuilder.java.tmpl` | `{{BASE_PATH}}/security/bootstrap/BootstrapBuilder.java` (applies every registered extension and logs each with its `order()`, SL087) |
| `DefaultBootstrapExtension.java.tmpl` | `{{BASE_PATH}}/security/bootstrap/DefaultBootstrapExtension.java` |
| `services-BootstrapExtension.tmpl` | `src/main/resources/META-INF/services/{{BASE_PACKAGE}}.security.bootstrap.BootstrapExtension` (later layers **APPEND** their extension) |

## Key design choices

- **JDK `HttpServer` only.** No Jetty / Spring / JAX-RS to keep the
  surface tiny. Real deployments swap the server, but the
  `RestSubjectResolver` + handlers stay.
- **One slow client stops nobody (SB78, 00.85.00).** The JDK
  `HttpServer` runs every handler on its single dispatcher thread
  unless an executor is set, and the JDK sets no time limit for
  reading a request (`sun.net.httpserver.maxReqTime` defaults to
  unlimited). With both defaults, one connection that announces a
  login body and holds it back blocks login, revocation, user
  management and the audit query for every client. So `RestServer`
  runs every exchange on a virtual thread of its own
  (`server.setExecutor(...)`), binds to the loopback interface only,
  and gives every blocking step of a handler on its connection -
  reading the body, writing the answer, the drain on close - a total
  budget of `RestServer.REQUEST_DEADLINE` (10 s; `RequestDeadline`
  interrupts the handler thread and the connection closes, however
  steadily bytes trickle in). `main` also sets
  `-Dsun.net.httpserver.maxReqTime=10` unless the operator set it; the
  property is read once per JVM and applies to every JDK HTTP server
  in it. `Router.readBody` reads at most `Router.MAX_BODY_BYTES`
  (64 KiB): a declared `Content-Length` above it is answered with 413
  before a body byte is read, a chunked body past it with 413 as well,
  and a malformed or contradictory `Content-Length` with 400; these
  answers close the connection. Handlers now run in parallel: the user
  directory decides every check-and-change under its own lock (SB38),
  but derives no key while holding it (RF07, 00.85.00) - `addUser`,
  `createUser` and `changePassword` check the name or id under the lock,
  hash outside it and check again before they store, so a user creation
  or password change does not hold up every login for a KDF run. A
  password change is stored only for the account it was asked for: one
  deleted meanwhile, or deleted and added again under the same id,
  answers 404. Applications rendered from an earlier 00.85.00 snapshot
  take over `InMemoryUserDirectory`. The `Router` keeps the request's
  state in exchange attributes, which the JDK keeps per exchange -
  `RestServer.start` refuses `-Djdk.httpserver.attributes=context`,
  which would share them.
  Applications rendered before 00.85.00 take over `RestServer`,
  `Router` and the new `RequestDeadline` from this version, or set an
  executor, a request time limit and a body limit in their own server.
- **Long JSON values (NB05, 00.85.00).** `Json.parseFlat` reads the
  body character by character, without a regular expression and
  without recursion; nested objects and arrays are skipped with an
  explicit bracket stack. Until 00.84.30 a regex with a recursive
  alternation read the strings, and a value of some 4 000 characters
  threw `StackOverflowError` in the request thread - the connection
  closed without an answer. A body that is not one flat JSON object
  (duplicate key, unknown escape, raw control character, trailing
  content) gives an empty map, which the handlers answer with 400. A
  `\u` escape takes ASCII hex digits only, as RFC 8259 demands (RF11,
  00.85.00): `Character.digit`, which the first NB05 reader used, also
  reads fullwidth and other Unicode digits, so
  `"ad\u<U+0660><U+0660><U+0666><U+0661>"` became `ada` there while a
  gateway following the RFC saw a malformed string. The
  handlers bound user names and display names to
  `Json.MAX_FIELD_LENGTH` (256) characters and refuse a user name with
  a control character (400), as `demo-rest` does (SB74): at login
  before the login-attempt policy sees the name, and at user creation.
  Passwords stay bounded by the 64-KiB body only. A display name may
  still hold control characters; `Json.encode` therefore writes every
  character below U+0020 escaped (`\n`, `\r`, `\t`, otherwise
  `\u00XX`), so the strict readers - `parseFlat` here and in the
  `jcustos-vaadin-rest-client` skill - read every answer the server
  writes, `/api/whoami` included. Applications rendered before 00.85.00
  take over `Json`, `AuthHandler` and `UsersHandler`.
- **Bearer-token sessions.** Login returns 32 random bytes as hex;
  the `TokenStore` keeps only the token's SHA-256 → user **id**,
  security-version snapshot, creation and last-activity time. The
  resolver loads the user on every request, so a deleted user or a
  revoked role takes effect for open tokens at once (JS-SEC-132).
  Logout removes the mapping. Every session is named by
  `SessionRef.of(token)` — audit events, session records, the admin
  endpoint — never by the token (JS-SEC-117).
- **A bounded token store (SL110, 00.87.00).** The `TokenStore` sweeps
  itself at most once a minute at login and on every `GET /api/sessions`:
  a token past its 12-hour lifetime or one the session policy no longer
  rates active is removed even when it is never presented again. An
  account holds at most `MAX_SESSIONS_PER_USER` (10) sessions - the next
  login ends the oldest - and the store at most `MAX_SESSIONS` (100 000);
  a login beyond that answers 503 with `Retry-After`. Every removal ends
  the `SessionRecord` of the login: an expiry marks it `EXPIRED`, a
  revocation `REVOKED`. `SessionStoreProvider` wraps the store in a
  `SweepingSessionStore`, and `RestServer` of the persistence layer marks
  the `ACTIVE` records of an earlier run `EXPIRED` at start-up
  (`expireOrphanedRecords()`). `GET /api/sessions` lists only live
  sessions. Applications rendered before 00.87.00 take over `TokenStore`,
  `SessionStoreProvider` and `AuthHandler`.
- **One password rule for every account (SL091, 00.87.00).**
  `UsersHandler.create` and `changePassword` validate the password with
  `BootstrapBuilder.accountPasswordPolicy()`: at least
  `BootstrapBuilder.MIN_PASSWORD_LENGTH` (12) code points, plus every
  check a `BootstrapExtension` adds through `accountPasswordPolicy(base)`.
  A refused password answers 422 with the reason. The first administrator
  of the persistence layer is held to the same length
  (`BootstrapBuilder.firstAdministratorPasswordPolicy()`). Until 00.87.00
  the user API accepted any password, the empty one included.
- **Permission annotations on handler methods.** Routes name a
  `public static` handler method; the `Router` hands it to
  `RestAuthorizationFilter.authorizeAndHandle(request, response, handler,
  method, handlerClass)` (JS-SEC-114), which evaluates the annotation,
  audits the decision and renders refusals; no per-handler
  `if (!subject.hasPerm) { return 403; }`. Routes are path patterns
  (`/api/users/{id}/roles/{role}`), the most specific wins, and a
  duplicate route key fails at start-up.
- **A restriction wins over `@PublicRoute` (SL105, 00.87.00).** Each
  `Router.Route` carries the `Access` the authorisation filter decides
  for it - `RESTRICTED` when a restriction applies to the method
  (`RestAuthorizationFilter.isRestricted`), `PUBLIC` only without one -
  so a `@PublicRoute` on a handler class no longer skips the drift
  filter and the activity recording for a restricted method of that
  class. `Router.handlerDiscovery(routes)` hands the route table to
  `.discoverHandlers(...)`: with deny-by-default on, a method that is
  neither restricted nor public is an ERROR at start-up instead of
  `deny-by-default/discovery-disabled`.
- **Every header line reaches the library.** The `Router` refuses a
  repeated `Authorization`, `X-Api-Key` or `Cookie` header with 400
  before anything runs and builds the `RestRequest` with
  `RestHeaderLines` (JS-SEC-113).
- **One correlation id per request, guard first.** The `Router` runs
  guard, filters and handler inside `RestAuditCorrelation.call(...)`,
  so the login handler's own `LoginSucceeded` and the version filter's
  `SessionStale` carry the same `corr=` as the filters' events (R5).
  Its first step is a `RestOriginGuard` installed with
  `.originGuard(...)` - a no-op in this bearer-token skill, the CSRF
  protection once the session moves into a cookie.
- **Per-request session checks.** `MyRestSubjectResolver` reports
  session metadata (idle / absolute lifetime), the version snapshot
  (drift, layer 3) and `resolveSessionId`; the login saves a
  `SessionRecord` under the `SessionRef`, and a record set to
  `REVOKED` ends the session on its next request (JS-SEC-131). Keep all
  three overrides: a resolver written as a lambda, or one that drops
  `resolveSessionMetadata` / `resolveJCustosVersionContext`, leaves
  lifetime or drift unchecked, and since 00.84.30 the bootstrap reports
  that as `rest/session-lifetime-inert` / `rest/security-version-inert`
  (WARNING in DEVELOPMENT and COMMUNITY_DEFAULTS, ERROR in PRODUCTION
  and STRICT, SB60). Since 00.87.00 (SC015) the lifetime finding also
  appears without `.sessions(...)`, because the secure default policy
  applies; an application whose tokens expire on their own declares
  `.sessions(s -> s.lifetimeBoundByToken())` instead (INFO
  `rest/session-lifetime-delegated`). Since 00.87.00 (SC081) a resolver
  without `resolveSessionId` next to `.storeBacked(...)` is reported as
  `rest/session-revocation-inert` with the same severity, so STRICT
  refuses to start. Since 00.87.00 (SC079) `RestAuthorizationFilter` and
  `RestAuthenticationFilter` refuse a drifted session themselves; the
  `RestJCustosVersionFilter` of the router stays, it is no longer the
  only place the drift is checked.
- **Record activity only for an accepted request (SB33, SB39, 00.84.30).**
  `resolveSessionMetadata` only reads: it returns `lastActivityAt` as it
  stood before the request and asks the registered `SessionPolicy` about
  that view; an expired session is revoked there (token and
  `SessionRecord`) and refused by the filter, so the retry with the same
  token is refused as well. The activity is recorded by the `Router`
  inside the filter's handler callback, on a restricted route, before
  the handler runs (`TokenStore.touch`, which itself leaves a session the
  policy rates expired untouched). Recording it while the session is
  resolved runs before the authorisation decision: the request refused
  for idleness then refreshes the session, and a request refused with
  `403` extends it. Applications generated before 00.84.30 take over the
  changes in `Router`, `MyRestSubjectResolver` and `TokenStore` by hand.
- **Login protocol.** `AuthHandler.login` runs a per-address rate
  limit, then `beforeAttempt` and exactly one of `confirmSuccess`,
  `recordFailure`, `abandonAttempt` on the registered
  `LoginAttemptPolicy`. An unknown name costs one KDF run; a
  verification shed under load answers 503, not 401 (JS-SEC-126); a
  check that throws counts as a failed attempt and answers 401.
  Every 401 goes through the published decision mapper and carries
  `WWW-Authenticate` (JS-SEC-086).
- **Client address behind a proxy (SB37, 00.84.30).** The login rate
  limit (60 attempts a minute, valid ones included) and every
  `LoginFailed` / `LoginSucceeded` key on the client address that
  `RestClientAddress.resolve(...)` returns, so `RestServer` always
  passes `.clientAddress(...)` explicitly: with
  `-Djcustos.demo.trusted-proxies=127.0.0.1,::1` (comma-separated IP
  literals or CIDR ranges) it registers
  `ClientAddressResolver.trustedProxies(...)` and honours
  `X-Forwarded-For` from exactly those peers; without the property it
  registers `ClientAddressResolver.remoteAddress()` and logs a warning.
  Behind a reverse proxy the property is mandatory: otherwise every
  client has the proxy's address, all of them share one bucket, and an
  anonymous sender at one request a second answers every sign-in with
  429. An entry that is neither an IP literal nor a CIDR range makes
  `RestServer.start` fail with `IllegalArgumentException`; there is no
  fallback to the connection peer. Each proxy listed must append the
  address it saw to `X-Forwarded-For` or replace the header
  (`docs/security/deployment/reverse-proxy.md`). Applications rendered
  from an earlier version of this skill add the
  `.clientAddress(ClientAddressResolver.trustedProxies(...))` line to
  their own `RestServer`.
- **Every account change names its administrator (SL113, CWE-778,
  00.87.00).** `UserDirectory.createUser`, `deleteUser`, `assignRole` and
  `revokeRole` take the subject id of the acting administrator as last
  parameter (`actorId`) and audit it as `createdBy`, `deletedBy`,
  `assignedBy` and `revokedBy`; `UsersHandler` passes `subject.subjectId()`
  of the subject the authorisation filter checked. `UserCreated` and
  `UserDeleted` name the account by user name, `RoleAssigned` and
  `RoleRevoked` by its id - the event types of `jCustos-core` define it so,
  and the id is never reissued. A `null` actor means "anonymous or system":
  only the start accounts of `addUser` carry it. The signatures without
  `actorId` remain as deprecated `default` methods that pass `null`, for
  the system path only. Until 00.86.00 all four events carried `null`, and
  two administrators could not be told apart in the audit trail. Projects
  rendered from an earlier skill version add the parameter to their own
  directory and handler.
- **One account per canonical name (SC113, 00.87.00).** The directory
  keys its accounts by `SubjectKeyCanonicalizer.defaults()` (NFKC, lower
  case, trimmed) - the canonicaliser the default login throttle counts
  on (JS-SEC-123). `Alice`, `alice ` or a full-width `alice` next to
  `alice` is refused as `USERNAME_TAKEN`, and `ALICE` with the right
  password signs in to `alice`; the account keeps its registered spelling
  for display and audit events. Until 00.86.00 names were compared
  exactly: a second account `Alice` shared the failure counter of `alice`,
  and its owner reset that counter with every sign-in, so a guesser never
  reached the lockout. A throttle with a canonicaliser of its own needs
  the directory constructor that takes the same instance. Projects
  rendered from an earlier skill version take the template again.
- **An account is never replaced (SB38, 00.84.30).** `UserDirectory`
  refuses a user name or an id that is already in use and answers with
  `Result<User, UserDirectoryError>` (`USERNAME_TAKEN`, `ID_TAKEN`,
  `UNKNOWN_USER`, `LAST_ADMINISTRATOR`); a refused change writes and
  audits nothing. `createUser(username, password, name, roles)` assigns
  the id from a counter the directory advances under its own lock and
  never lowers, so an id is not issued twice and an old token cannot
  point at a new account. `POST /api/users` with a name in use answers
  `409 {"error":"user already exists"}`, the existing account, its hash
  and its tokens untouched. The directory itself refuses to delete the
  last administrator or to take the `ADMIN` role from them, so no handler
  can forget the rule; `UsersHandler` keeps its own check as an early
  409. A compromised account is reset with `PUT /api/users/{id}/password`
  (`{"password":"..."}`), which keeps the id, writes `PasswordChanged`
  and revokes the account's tokens, or by deleting it - never by
  creating it again. Up to 00.84.20 a second `POST /api/users` with the
  same name replaced the account in the list while the old record kept
  resolving its open tokens; with the only administrator's name it
  removed the last administrator, which in the persistence layer turns
  on the bootstrap guard (503 on every route). Applications rendered
  from an earlier version of this skill take over `UserDirectory`,
  `UserDirectoryError`, `InMemoryUserDirectory`, `UsersHandler` and the
  route line in `RestServer`.
- **A password change or deletion wins over a running login (SB38-C,
  00.85.00).** The directory keeps a credential version per account: a
  fresh value from a directory-wide counter when the account is added and
  on every password change, none after a deletion; a role change and the
  replacement of an outdated hash keep it. `verifyCredentials(...)`
  reads the hash and the version together and returns a
  `VerifiedLogin(user, credentialVersion)`; `findByCredentials` stays as
  a default method. After it has issued the token, `AuthHandler.login`
  asks `isCredentialVersionCurrent(verified)`; if the password was changed
  or the account deleted while the key derivation was running, it revokes
  the token and the session record it has just created, audits
  `LoginFailed` with `AuthHandler.CREDENTIALS_CHANGED_REASON` and answers
  401. A change after that question ends the token through
  `revokeAllOf`, so no order leaves a token alive. Up to 00.84.30 such a
  login received its token after the `revokeAllOf` of the change and kept
  it for its whole lifetime. A custom directory replaces
  `findByCredentials` with `verifyCredentials` and adds
  `isCredentialVersionCurrent`; applications rendered from an earlier
  version take over `UserDirectory`, `VerifiedLogin`,
  `InMemoryUserDirectory` and `AuthHandler`.
- **A failed deletion still ends the tokens (SB77, 00.85.00).** A
  `DELETE /api/users/{id}` whose deletion the directory cannot store -
  with the persistence layer, a full disk or a closed storage - answers
  500 and leaves the account in place, but `UsersHandler.delete` revokes
  the account's tokens all the same: the administrator meant to remove
  the account. A retry deletes it. Applications rendered from an earlier
  version take over `UsersHandler`.
- **Credential audit events (SB19, 00.84.30).** `InMemoryUserDirectory`
  verifies through `ConstantCostCredentialCheck.verify(...)` with the
  `CredentialAuditPublisher` from
  `JCustosServiceResolver.findCredentialAuditPublisher()`, which the
  bootstrap registers over the configured audit service unless
  `.audit(a -> a.credentialEvents(false))` is set. Each attempt writes
  `CredentialVerificationSucceeded` or `CredentialVerificationFailed`
  (with the internal type), and a replaced outdated hash writes
  `CredentialRehashed`; the credential playbooks count these events.
- **Lifting a targeted lockout.** Anybody who knows a user name can
  lock that account, and a correct password does not lift a lockout in
  force. Since 00.84.30 the policy's `LoginAttemptAdministration`
  (`LoginAttemptAdministration.of(policy)`) lists lockouts and unlocks
  an account, audited as `RoleRevoked` with the caller as `revokedBy`
  (SB07). `jCustos-rest` ships the handler for it:
  `new RestLockoutAdministrationHandler(admin, subjectResolver)
  .guardedBy(new RestAuthorizationFilter(subjectResolver))`, mounted at
  a path such as `/admin/lockouts` - `GET` lists (JSON), `POST
  ?user=admin` or `?address=...` lifts. The class carries
  `@RequiresPermission(LoginAttemptAdministration.PERMISSION)`
  (`admin:lockouts`); without it the filter answers 403. The unlock is
  attributed to the resolved subject. Since 00.87.00 (SC013) the
  handler keeps the caller to a tenant: the two-argument constructor
  serves `TenantId.DEFAULT` only (single-tenant installations); a
  multi-tenant application passes a `RestTenantResolver`, for example
  `RestTenantResolver.of(userOf, subjectIdResolver)`, as third
  argument, and an operator console over every tenant uses
  `RestLockoutAdministrationHandler.allTenants(admin, subjectResolver)`
  explicitly. Another tenant is `403 lockout/tenant-mismatch`; with a
  `RestTenantResolver` a caller resolved to `TenantId.DEFAULT` (an
  administrator the `SubjectIdResolver` does not map) is
  `403 lockout/tenant-unresolved` - the two-argument constructor is the
  only scope that accepts the default tenant. Procedure:
  `docs/security/deployment/cluster.md`, "Emergency procedure: a locked
  account".
- **Errors as plain text.** Production swaps the body strategy via
  `.errorBodies(new ProblemJsonErrorBodyStrategy())` in the bootstrap
  chain — that's a `jCustos-dx-rest` one-liner.

## Pitfalls

### `jakarta.servlet-api` provided

Same as the Vaadin skill: `RestJCustosVersionContext` and other
internals reference servlet-api types via type-only paths. Without
`jakarta.servlet-api` in `provided` scope the compiler stops on
`HttpSessionBindingListener` or similar.

### `PRODUCTION` / `STRICT` profiles

The demo runs `DEVELOPMENT`. A `PRODUCTION` or `STRICT` bootstrap needs a
`LogoutService`; `RestServer` registers `TokenLogoutService` with
`.logout(...)` since 00.87.00 (SL099), and `POST /api/auth/logout` runs
through it (token revoked, record deleted, `LogoutPerformed` audited). The
session lifetimes are set explicitly in `DefaultBootstrapExtension`
(30 minutes idle, 12 hours absolute), and the route table goes to
`.discoverHandlers(...)`. The development seed switch is refused outside
`DEVELOPMENT`. An in-memory layer keeps the in-memory login throttle; the
persistence layer contributes a store-backed one through
`BootstrapExtension.loginAttemptPolicy()`.

### Token theft is not addressed

Bearer tokens are not bound to client IP or device. A leaked token
grants access until logout, revocation, or the session policy's idle
(30 min) / absolute (12 h) lifetime ends it. For real
deployments add device binding or move to short-lived JWT +
refresh-token flow (`jCustos-rest`'s `TokenService` shipping in
V00.71).

### Refresh and remember-me tokens do not check the account

`TokenService` and `StoreBackedRememberMeService` judge a token by its
record only (SB08). Without a sign-in gate a disabled, locked or
compromised account keeps rotating its refresh token - every rotation
sets a new expiry, so without end - and keeps redeeming its
remember-me cookie. Build the services with
`.withSignInGate(new CredentialStatusSignInGate(credentialStore))`, or
check the account in the refresh handler before a pair goes out, and
wire `RevokingCredentialChangeListener` into
`CredentialLifecycleService.withCredentialChangeListener(...)` (and
`MassCredentialStatusChange`), so that disabling an account revokes
its tokens at once. A service registered through `.refreshTokens(...)`
without a gate is reported as `dx/refresh-tokens-without-account-check`.
The same holds for API keys (SC007, 00.87.00): `ApiKeyAuthenticationService`
judges a key by its record only, so a key without an expiry of a disabled
account authenticates for good. Build it with
`.withSignInGate(new CredentialStatusSignInGate(credentialStore))` and add
`.apiKeys(apiKeyStore)` to the `RevokingCredentialChangeListener`; a
service registered through `.apiKeys(...)` without a gate is reported as
`dx/api-keys-without-account-check`.
With a second factor over REST (`RestSecondFactorTokens`, SC016, 00.87.00)
add `.pendingSignIns(interimTokens)` to the listener as well: a password
change or reset between the password step and the second factor then
retires the interim token. Build `RestSecondFactorTokens` and the
`TokenService` of `.signIn(...)` on the same `Clock`; the handlers issue
the pair for the instant of the password step, so the revocation mark
refuses it even without that step.
Since 00.87.00 add `.sessions(new StoreBackedSubjectSessionRegistry(sessionStore))`
(SC047: the session records become `REVOKED`, so the session-store check
refuses them without a version filter), `.stepUp(stepUpService)` (SC046:
the step-up proofs go with every change) and, with security keys,
`.enrolmentLinks(enrolmentLinkStore)` (SC045: a disabled or compromised
account loses its open enrolment links). A second security key needs a
step-up with the first one (SC049).
`demo-rest` (`DemoRestServer`) shows both halves.

### Cookie sessions need the origin guard

The skill authenticates with bearer tokens, which a browser never sends
on its own: no CSRF exposure, nothing to configure. If you move the
session into a cookie, every state-changing route becomes reachable
from any page the user visits. Install the guard -
`.originGuard(RestOriginGuard.sameOrigin())`, behind a proxy with
`.withAllowedOrigins(Set.of("https://app.example"))` - and keep the
`Router`'s first step. A same-origin guard expects `https` origins (plain
`http` only for a loopback host); a deployment that browsers reach over
plain `http` on another host adds `.withScheme("http")`. Credentialed CORS
without a guard is reported as `rest/credentialed-cors-without-origin-guard`,
a credentialed CORS origin the guard refuses as
`rest/credentialed-cors-origin-not-accepted`. Background and the interplay
with `SameSite`: `docs/security/csrf.md`.

### Second factors are opt-in (00.86.00)

The templates render a password login with bearer tokens only. jCustos
00.86.00 serves security keys and passkeys over REST
(`jCustos-webauthn-rest`, `WebAuthnRestHandler`, below
`/auth/webauthn`) and TOTP (`TotpRestHandler` in `jCustos-rest`, below
`/auth/totp` and `/admin/second-factors/totp`) - experimental. When the
user asks for a second factor, follow `docs/dx/5-minute-setup-rest.md`
("Security keys over REST", "TOTP over REST") and keep these rules:

- **The password login hands out an interim token, not a pair**, when
  the account needs a second factor:
  `RestSecondFactorTokens.issue(...)` and `writeChallenge(response,
  issued, EnumSet.of(SignInPath.SECURITY_KEY, SignInPath.TOTP))`. The
  pair comes from `POST /auth/webauthn/authentication` or
  `POST /auth/totp/verify`. In the templates this is `AuthHandler`.
- **The handlers issue jCustos tokens.** The pair of a key or TOTP
  sign-in comes from jCustos `TokenService` (`.signIn(tokenService)`),
  not from the skill's own `TokenStore`, which issues opaque tokens
  itself. Either move the login to `TokenService`, or let the sign-in
  hook record the issued access token where `MyRestSubjectResolver`
  looks tokens up. The hook (`.onSignIn(...)`, required with `signIn`)
  opens the application's session of the pair and answers its
  `SessionId`; a failing hook revokes the refresh token and answers
  `503`, and the client never sees the pair.
- **Proofs follow the session id.** The refresh endpoint maps the new
  access token to the same session id, or moves the proofs with
  `RestAuthenticationAssurance.rekey(...)`; otherwise the first rotation
  loses them and fresh-proof routes refuse.
- **One assurance store** for the handlers, the step-up service and
  `new RestAuthenticationAssurance(assurances, subjects,
  tenant).install()`, so `requireFreshProof` routes see the proofs.
- **Account gate on every path.** `SignInPathPolicies` with
  `signInGate(new CredentialStatusSignInGate(credentialStore))`, one
  store per path; without it a locked account still signs in with its
  key (`webauthn/sign-in-gate-allow-all`).
- **Origin guard first.** Every endpoint runs a `RestOriginGuard`;
  configure the public origin, and refuse requests without `Origin` and
  `Sec-Fetch-Site` if only browsers call the API.
- **Refusals stay uniform.** `401 webauthn/assertion-rejected` and
  `401 totp/rejected` for every refused factor; only throttling (`429`)
  and outages (`503`) are told apart. Do not add detail to them.
- **Several nodes need affinity:** interim tokens
  (`RestSecondFactorTokens.inMemory()`), pending ceremonies and the
  enrolment sessions of a redeemed link are kept per node
  (`docs/operations/second-factors.md`).
- **Tests** over a real loopback `HttpServer` with the
  `webauthn4j-test` emulator, as the `jCustos-webauthn-rest` tests do -
  no mocks.

### Audit-sink at scale

The default ring buffer holds 256 events. The `/api/audit` endpoint
returns everything in JSON in one shot — fine for demo, ruinous at
production scale. Layer 2 (`jcustos-rest-persistence`) swaps to
`EclipseStoreAuditEventStore` with pagination support.
