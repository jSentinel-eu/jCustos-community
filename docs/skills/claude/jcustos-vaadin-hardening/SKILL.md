---
name: jcustos-vaadin-hardening
description: Layer-3 follow-up to `jcustos-vaadin` (and optionally `jcustos-vaadin-persistence`) — wires the V00.71 production-hardening features: modern password hashing via Argon2id (`BouncyCastleHashingServices.modern()` from `jCustos-crypto-bc`), optional HIBP password-leak check (`HaveIBeenPwnedCompromisedPasswordChecker` from `jCustos-credentials-hibp`), and Phase-4c JCustos-version drift detection (`JCustosVersionStore` + `JCustosVersionEnforcerListener`) so revoking a role mid-session forces the affected user back to the login view on the next navigation. Prerequisite: a project that already ran `jcustos-vaadin`. Use PROACTIVELY when the user mentions Argon2id, modern crypto, bcrypt, scrypt, BouncyCastle hashing, password upgrade, compromised password, HIBP, k-anonymity, "production crypto", "swap PBKDF2 for Argon2id", drift detection, `JCustosVersion`, session invalidation on role change, "revoke session immediately", `JCustosVersionEnforcer`, `JCustosVersionEnforcerListener`, "kick user out on role revoke", "stale subject", compliance hardening, "production-ready jCustos", "V00.71 features". File-level signals: an existing `JCustosBootstrapInitListener.java` with `.credentials(c -> c.hashing(PasswordHashingServices.defaults()))` (PBKDF2 default that this skill replaces); an `AdminRolesView` that mutates roles but doesn't bump version (this skill adds the call); absence of `META-INF/services/eu.jsentinel.jcustos.session.JCustosVersionStore`. Adds 1 dependency (`jCustos-crypto-bc`) and, with `HIBP_ENABLED=true`, a second (`jCustos-credentials-hibp`) with the `HibpPreflight` template, 5 new templates (`PasswordPreflight`, `PreflightPasswordPolicy`, `VersionBumper`, `HardeningBootstrapExtension`, `SubjectIdResolverImpl`), 1 replacement template (`AdminRolesView` calls `VersionBumper.bump(user)` after every role mutation). The bootstrap chain is extended via the layer-1 `BootstrapExtension` SPI — no overwrite of `JCustosBootstrapInitListener.java`. Order with `jcustos-vaadin-persistence` is irrelevant, 3 new META-INF/services entries (`JCustosVersionStore`, `SubjectIdResolver`, `PasswordPolicy`). Does NOT cover token-based first-admin bootstrap or storage persistence — those are the layer-2 `jcustos-vaadin-persistence` skill; does NOT cover API keys / refresh tokens / rate limiting (shipped as the V00.70 account-lifecycle / token / rate-limit services) or OAuth2 / OIDC federation (the released V00.76–V00.79 identity stack: `jCustos-jwt` / `-oauth2` / `-identity-oidc`, vendor profiles, DPoP, mTLS) — both out of this hashing + drift hardening skill's scope.
metadata:
  jcustos-version: "00.87.00"
---

# jCustos hardening — layer 3

Additive layer on top of `jcustos-vaadin` (and optionally on top of
`jcustos-vaadin-persistence`). Lifts the security stack from "demo-grade
defaults" to "V00.71 production hardening" in three concerns:

1. **Modern password hashing** — PBKDF2 → Argon2id. Stored hashes
   created under the old profile auto-migrate on next successful
   login (`RehashDecisionEngine` flags them as
   `ALGORITHM_DEPRECATED`).
2. **HIBP password-leak check (opt-in at setup / password change)**
   — k-anonymity range API call. Plain password never leaves the
   JVM; only the first 5 SHA-1 hex chars are transmitted.
3. **Phase-4c drift detection** — when an admin revokes or grants a
   role, the affected user's session ends and the browser is sent to
   `{{SUBJECT_PREFIX}}LoginView`: at once over `@Push`, because the
   version store is registered as an `ObservableJCustosVersionStore`
   (R8, JS-SEC-167), otherwise with the user's next request. No more
   "this user keeps using a role we just revoked until they log out."
   The layer-1 listener's `VaadinJCustosStarter.serviceInit(event, ...)`
   installs the check and the proactive reaction for the store this layer
   registers — there is no init listener of its own any more
   (JS-SEC-168). The bootstrap must run before that call in the same
   listener, or the proactive reaction is left out; a store without the
   check is reported as `vaadin/version-enforcer-missing` (SB91). Since 00.84.30 the layer-1 role administration already
   ends the affected user's sessions and the authorisation service reads
   the roles from the directory on every check (SB31); the version check
   of this layer also reaches sessions the inventory does not list and
   changes that bump the version outside the role administration. A
   session the inventory does not list is still not revocable from
   `/admin/sessions`: the login view of layer 2 undoes a login whose
   session record cannot be written (`session-not-recorded`, SL106, SL090)
   rather than let it run unlisted.
4. **PRODUCTION profile** — render the layer-1
   `JCustosBootstrapInitListener` with `{{BOOTSTRAP_PROFILE}}` =
   `productionDefaults` (JS-SEC-137). Together with the layer-1
   `denyByDefault(true)` and `.logout(...)` the bootstrap then reports
   no error; anything missing later surfaces as an error instead of
   being suppressed. With this profile the application refuses to
   start while `-Djcustos.demo.insecureDemoAccounts=true` is set
   (SL065): remove the development switch from the start script and
   apply the persistence layer (token flow, first administrator)
   before the first deployment.

**The hashing service is the one the directory uses.** The layer-1 and
layer-2 user directories and the first-administrator setup hash and
verify through `ConfiguredHashingService`, which resolves
`JCustosServiceResolver.credentialHashingService()` on every call — the
service `contributeCredentials(c -> c.hashing(BouncyCastleHashingServices.modern()))`
configures. New hashes are therefore Argon2id, older envelopes are
upgraded on the next successful login, and the administrator the setup
creates can log in (JS-SEC-134). A directory built on the legacy slot
`JCustosServiceResolver.passwordHashingService()` never sees
`.hashing(...)`: it keeps writing PBKDF2 and cannot read the setup's
envelope.

**The first administrator passes the preflight.** `PreflightPasswordPolicy`
(minimum length, local blocklist, HIBP) is registered in
`META-INF/services/eu.jsentinel.jcustos.bootstrap.PasswordPolicy`; the
persistence layer's `BootstrapWiring` applies it to the setup, so
`password` or `12345678` are refused for the most privileged account,
not only in the role administration.

**Every later account passes the preflight in the directory.** Since
00.87.00 (SL066, CWE-521) `HardeningBootstrapExtension.accountPasswordPolicy(base)`
returns `PreflightPasswordPolicy.forAccounts(base)`: the minimum length of
`BootstrapBuilder.MIN_PASSWORD_LENGTH` (12), then the block list and the
HIBP range query with `CheckFailurePolicy.WARN`. `UserDirectory.createUser`
applies it, so the "New user" dialog no longer calls
`PasswordPreflight.isAcceptable(...)` itself. Until 00.86.00 it did, without
any minimum length: a password of two characters passed whenever the
breach check did not answer. `PreflightPasswordPolicy.MIN_LENGTH` follows
`BootstrapBuilder.MIN_PASSWORD_LENGTH` (12; 8 before).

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

1. **Verify the prerequisite** — `jcustos-vaadin` is present
   (`JCustosBootstrapInitListener.java`, `AdminRolesView.java`
   exist).
2. **Apply the POM patch** — adds 2 dependencies.
3. **Add 5 new templates** under their target paths.
4. **Replace 1 existing template** (only `AdminRolesView` now — bootstrap goes through the additive Extension SPI) — `JCustosBootstrapInitListener`
   gets new bootstrap calls, `AdminRolesView` calls the bumper.
5. **Add 3 META-INF/services entries** — `JCustosVersionStore`,
   `SubjectIdResolver` and `PasswordPolicy`.
6. **Verify**: compile, run, log in as admin, revoke a role on
   another logged-in user → that user's browser is sent to `/login`
   without a click (with `@Push`; otherwise on the next click).

## Reading the brief — slots

| Slot | Example | Default if missing |
|---|---|---|
| `{{HIBP_ENABLED}}` | `true`, `false` | `false` (opt-in: requires network egress to `api.pwnedpasswords.com`) |

`{{BASE_PACKAGE}}`, `{{SUBJECT_TYPE}}`, `{{SUBJECT_PREFIX}}` are
inherited from the previous skill output.

**The HIBP switch (SL088, since 00.87.00).** `{{HIBP_ENABLED}}` is rendered into
`PasswordPreflight` as `static final boolean HIBP_ENABLED`. With `false` render neither
`HibpPreflight.java.tmpl` nor `pom-snippet-hibp.xml.tmpl`: the preflight is the local list
alone, compiles without `jCustos-credentials-hibp` and sends nothing to
`api.pwnedpasswords.com`. With `true` render both; `PasswordPreflight` loads `HibpPreflight` by
its fixed name and refuses to load (`hibp/preflight-layer-missing`) when it is missing, rather
than dropping the check. Until 00.86.00 the switch existed only in comments: every rendering
queried the API, and leaving out the dependency as documented broke the build. A project
rendered with `false` from an earlier version re-renders `PasswordPreflight` and drops the
`jCustos-credentials-hibp` dependency.

## What changes from `jcustos-vaadin`

| File | Change |
|---|---|
| `pom.xml` | + `jCustos-crypto-bc` + (if HIBP) `jCustos-credentials-hibp` |
| `security/bootstrap/HardeningBootstrapExtension.java` (NEW) | implements `BootstrapExtension` SPI from layer 1; `contributeCredentials(c)` calls `c.hashing(BouncyCastleHashingServices.modern())`; `contributeSessions(s)` wires `securityVersion` - the SPI-registered store wrapped in an `ObservableJCustosVersionStore` (R8) - and `subjectIdResolver` via `JCustosServiceResolver.find...`. Picked up by `BootstrapBuilder.apply(...)` at runtime — **no overwrite of the layer-1 listener.** The layer-1 listener's `VaadinJCustosStarter.serviceInit(...)` then installs `JCustosVersionEnforcerListener` and `VaadinJCustosVersionChangeBridge` |
| `security/services/SubjectIdResolverImpl.java` | **NEW** — implements `SubjectIdResolver<{{SUBJECT_TYPE}}>`; returns `SubjectId.of(user.id().toString())` |
| `security/services/VersionBumper.java` | **NEW** — `VersionBumper.bump(user)` increments the per-subject version on role change, through the registered (observable) store |
| `security/services/PasswordPreflight.java` | **NEW** — local blocklist + (optional, `HIBP_ENABLED`, the range query in `HibpPreflight.java`) HIBP check; applied to every new account through the directory's account policy (`PreflightPasswordPolicy.forAccounts`, `screenAccount`) and, through `PreflightPasswordPolicy`, to the first-administrator setup. local list and HIBP combined by `CompositeCompromisedPasswordChecker`, local first. `-Djcustos.demo.hibpEndpoint=<url>` points the range query at a mirror (HTTPS, or HTTP on loopback with `-Djcustos.dev=true`) |
| `security/services/PreflightPasswordPolicy.java` | **NEW** — `PasswordPolicy` for the first-administrator setup: minimum length + `PasswordPreflight`; `forAccounts(base)` is the account policy of the user directory (SL066) |
| `META-INF/services/eu.jsentinel.jcustos.bootstrap.PasswordPolicy` | **NEW** — points at `PreflightPasswordPolicy` |
| `views/admin/AdminRolesView.java` | `assignRole / revokeRole / deleteUser` now call `VersionBumper.bump(user)` after the mutation; like the layer-1 view, every change passes the signed-in administrator as `actorId` and is refused without one (SL114) |
| `META-INF/services/eu.jsentinel.jcustos.session.JCustosVersionStore` | **NEW** — `eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore` |
| `META-INF/services/eu.jsentinel.jcustos.authorization.api.SubjectIdResolver` | **NEW** — points at `SubjectIdResolverImpl` |

## POM patch

`pom-snippet.xml.tmpl` always, `pom-snippet-hibp.xml.tmpl` only if `{{HIBP_ENABLED}} = true`:

```xml
<dependency>
    <groupId>eu.jsentinel</groupId>
    <artifactId>jCustos-crypto-bc</artifactId>
    <version>${jcustos.version}</version>
</dependency>
<!-- pom-snippet-hibp.xml.tmpl, only if {{HIBP_ENABLED}} = true -->
<dependency>
    <groupId>eu.jsentinel</groupId>
    <artifactId>jCustos-credentials-hibp</artifactId>
    <version>${jcustos.version}</version>
</dependency>
```

## Rendering templates

| Template | Target |
|---|---|
| `pom-snippet.xml.tmpl` | merge into `pom.xml` (`jCustos-crypto-bc`) |
| `pom-snippet-hibp.xml.tmpl` | merge into `pom.xml` only if `{{HIBP_ENABLED}}=true` (`jCustos-credentials-hibp`, SL088) |
| `SubjectIdResolverImpl.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/services/SubjectIdResolverImpl.java` |
| `VersionBumper.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/services/VersionBumper.java` |
| `PasswordPreflight.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/services/PasswordPreflight.java` |
| `HibpPreflight.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/services/HibpPreflight.java`, only if `{{HIBP_ENABLED}}=true` (SL088) |
| `PreflightPasswordPolicy.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/services/PreflightPasswordPolicy.java` |
| `services-PasswordPolicy.tmpl` | `src/main/resources/META-INF/services/eu.jsentinel.jcustos.bootstrap.PasswordPolicy` |
| `HardeningBootstrapExtension.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/bootstrap/HardeningBootstrapExtension.java` |
| `services-BootstrapExtension.tmpl` | **APPEND** lines to `src/main/resources/META-INF/services/{{BASE_PACKAGE}}.security.bootstrap.BootstrapExtension` (deduplicated union with existing content) |
| `AdminRolesView.java.tmpl` | OVERWRITE existing |
| `services-JCustosVersionStore.tmpl` | `src/main/resources/META-INF/services/eu.jsentinel.jcustos.session.JCustosVersionStore` |
| `services-SubjectIdResolver.tmpl` | `src/main/resources/META-INF/services/eu.jsentinel.jcustos.authorization.api.SubjectIdResolver` |

**Render the whole set (SL087).** Since 00.87.00 `HardeningBootstrapExtension` refuses to start
with an `IllegalStateException` when `services-JCustosVersionStore.tmpl` or
`services-SubjectIdResolver.tmpl` was not rendered: without them no role change, password change
or deletion ends a running session, and until 00.86.00 the layer then ran as if it were applied.
`BootstrapBuilder` names every applied extension with its order on INFO
(`security/bootstrap-extensions`), and `VersionBumper` logs `security/version-store-missing` on
ERROR when a bump finds no store. A project rendered from an earlier version of this table lacks
`services-BootstrapExtension.tmpl`: add its line, or the layer never runs.

## Drift-detection flow

```
LoginView.checkCredentials → success
  → captureJCustosVersionSnapshot() (framework)
    → reads InMemoryJCustosVersionStore.current(key) for (tenant=DEFAULT, subject=userId)
    → stores snapshot in VaadinSession via VaadinJCustosVersionContext

Admin → /admin/roles → revokes role from user X
  → AdminRolesView calls VersionBumper.bump(user X)
    → InMemoryJCustosVersionStore.increment(key) → +1

    → ObservableJCustosVersionStore notifies VaadinJCustosVersionChangeBridge
      → ui.access(...) on every open UI of user X
        → snapshot != current → subject dropped, audit SessionStale,
          UI sent to {{SUBJECT_PREFIX}}LoginView over @Push, session closed

User X without push, or on another node, clicks or navigates
  → JCustosVersionEnforcerListener (request handler / beforeEnter)
    → snapshot != current → session ended, reroute to {{SUBJECT_PREFIX}}LoginView
      (on a navigation too since 00.84.30, SB63: the Vaadin session is closed and
      the HTTP session invalidated, so every other tab of the session receives
      session-expired instead of living on as an anonymous one)
    → audit SessionStale event
```

Result: user X is forced to re-authenticate - at once with push, on the
next click without. New session captures fresh snapshot — they see the
updated role set. The observable store is node-local: a cluster that
shares one version store reacts at once on the node that made the change
and on the next request everywhere else.

## Verification checklist

1. `./mvnw -pl <module> -am compile` — green.
2. `./mvnw -pl <module> jetty:run`.
3. Open `http://localhost:8080/login` — log in as admin (browser A).
4. In a private window (browser B), log in as `user`.
5. In browser A → `/admin/roles` → assign `ADMIN` to `user`.
6. In browser B → do nothing. **Expected:** B is sent to `/login`
   without a click (the demo application uses `@Push`). After
   re-login, the welcome page shows the ADMIN badge.
7. Check `/audit` — a `SessionStale` event appears for browser B.
8. (If HIBP enabled) try setting `Password1!` in any password field
   wired through `PasswordPreflight`. **Expected:** rejection
   message "this password is on a known-bad list".
9. Hash inspection: look at the rendered admin user's password hash
   on disk (persistence skill) or in memory. **Expected:** the envelope
   carries `alg=Argon2id` (`$pwh$v=1$ct=PASSWORD$alg=Argon2id$…`), not
   PBKDF2.
10. First administrator (with the persistence skill): set up with
    `password123` → refused; set up with a strong password → you can log
    in with it.
11. Security response headers (SL080): `curl -sI http://localhost:8080/`
    shows `Content-Security-Policy: frame-ancestors 'none'`,
    `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and
    `Referrer-Policy: no-referrer`. No `jcustos.security-headers.*`
    parameter switches one off; behind the proxy, the proxy adds
    `Strict-Transport-Security` and no second frame header
    (`docs/security/deployment/reverse-proxy.md`).

## Pitfalls

### The audit logger needs INFO (SB67)

Production logging configurations often raise the root logger or
`eu.jsentinel` to WARN. The audit stream of `.audit(a -> a.logging())` and
of `DefaultCompositeAuditService` writes at INFO to the logger
`eu.jsentinel.jcustos.audit`, and next to the in-memory ring buffer it is
the only durable record unless `.storeBacked(...)` is set. Keep INFO on
for that logger and give it its own appender, so a root threshold does not
reach it, for example in Logback:

```xml
<logger name="eu.jsentinel.jcustos.audit" level="INFO" additivity="false">
  <appender-ref ref="AUDIT"/>
</logger>
```

Since 00.85.00 the sink notices a disabled INFO level (SB67, CWE-778): it
counts the dropped events, logs `audit/logging-sink-disabled` at WARN at
most once a minute and, when INFO comes back, writes one
`audit/logging-sink-enabled` line with the size of the gap into the audit
stream. The bootstrap reports the state as `audit/logging-sink-disabled` -
without `.storeBacked(...)` an ERROR in STRICT, which refuses the start,
otherwise a WARNING.

### No raw values of input fields in the log (SL089)

`LoginView.username()` returns what the client sent, line breaks and
control characters included; the field's maximum length is a client-side
hint only. A log line such as `logger().info("Login failed for user {}",
username())` lets an anonymous visitor forge log lines (CWE-117), and a
password typed into the user-name field lands in the log (CWE-532). Log the
event without the name (`logger().info("Login throttled")`); the library's
audit events (`LoginFailed`, `BruteForceLimitReached`) already record the
name filtered. Where a value is needed for troubleshooting, pass it through
`LogFieldScrubber.scrub(...)` and log it at DEBUG - and never in
`checkCredentials()`, where it is not yet certain that the value is a user
name. The rule holds for every input field, not only the login form.

### Session persistence or replication needs `.storeBacked(...)` (SC097)

A container that persists HTTP sessions across a restart, or replicates
them to another node, hands the Vaadin session back without a
session-init event. Since 00.87.00 such a restored session is ended by
"sign out everywhere" or a revocation at its next checked request on the
node that holds it, from a bounded list of that JVM; without a session
store, logouts on other nodes never reach it. The list holds no login time:
for 24 hours after "sign out everywhere", a session of the same subject that
was signed in again on another node and is restored here by a failover is
ended once as well (fail closed); the user signs in again. With session
persistence or replication always configure `.sessions(s -> s.storeBacked(...))`.

### The core listeners must survive packaging (SC103)

Every hardening listener of this skill relies on the core listeners of
`jCustos-vaadin` (`AuthorizationListener`, `SessionLifetimeListener`,
`RetiredSessionIdGuard`, `ApplicationServiceInitListener`), which are
registered only through its `META-INF/services` file. A shaded or assembled
jar that keeps the application's file of the same name instead loses them:
no route is authorised, no session lifetime or revocation is checked. Merge
the service files when packaging and check the jar with
`unzip -p app.jar META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener`.
Since 00.87.00 STRICT refuses the start with `vaadin/core-listener-missing`,
and the starter's guard refuses every navigation.

### Drift detection requires BOTH SPIs

`JCustosVersionStore` + `SubjectIdResolver` must BOTH be SPI-registered
or the snapshot-capture in `LoginView` silently no-ops. Symptom: roles
revoked mid-session don't kick anyone — the user just keeps going.
This skill registers both; do not delete either META-INF entry.

### `VersionBumper.bump(...)` must run *after* the directory mutation

`AdminRolesView` calls `assignRole` / `revokeRole` / `deleteUser` THEN
calls `VersionBumper.bump(user)`. Reversed order means: the bumper
reads the version, the mutation happens, but the bumped version is
based on the pre-mutation read — race-free because the increment is
atomic, but logically odd. Keep the order. A deletion the directory
cannot store (SB77) bumps the version all the same - the administrator
meant to remove the account - and then lets the failure reach the error
handler.

### New accounts never reuse an id (RF10)

The bump reaches the sessions of the account the view changes. A
session it misses - the account was removed through the directory API
or another tool - still names its old id. Since 00.84.30 the Create
dialog of `AdminRolesView.java.tmpl` takes the id from
`UserDirectory.createUser`, never "highest id in the list + 1", so such
a session never resolves to the roles of an account created later (see
"User ids are never issued twice" in `jcustos-vaadin`). Projects
generated from an earlier version: take `AdminRolesView.java.tmpl` of
this skill again, together with the directory templates named there.

### The last administrator stays (SB38-B)

Since 00.85.00 the directory refuses to delete the last account with the
`ADMIN` role or to revoke that role from it (see "The last administrator
stays" in `jcustos-vaadin`). `AdminRolesView.java.tmpl` of this skill
shows the refusal as a warning and does not call `VersionBumper.bump`,
because nothing changed. Projects generated from an earlier version:
take `AdminRolesView.java.tmpl` of this skill again, together with the
directory templates named there.

### A bump during the login is seen by the login itself (SB40)

The snapshot is captured after the login has bound the user. A role
revoked and bumped in between raised the version *before* the snapshot,
so the drift detection never calls that session stale. Since 00.84.30
the persistence templates close the gap: the directory reads the
account again after the key derivation, the login view binds the user
of that one read, and `navigateToApp` - after the snapshot - reads it
once more and binds the current record or ends the session of a deleted
account. A change after that read is caught by the snapshot. Keep these
templates when you adopt this layer; see "Login against a concurrent
deletion or revocation" in `jcustos-vaadin-persistence`.

### Disabling or locking an account does not bump by itself (SB20)

`VersionBumper.bump(user)` covers role and directory mutations in the
admin views. Moving an account to `COMPROMISED`, `DISABLED` or `LOCKED`
through `CredentialLifecycleService.transition(...)` or
`MassCredentialStatusChange.forceAllToStatus(...)` only blocks the next
password sign-in: without a listener the user's Vaadin session keeps its
security version and stays signed in, and remember-me or refresh tokens
keep working. Build the services the admin code uses with
`.withCredentialChangeListener(RevokingCredentialChangeListener.builder()
.versionStore(versionStore).rememberMe(...).refreshTokens(...).build())`
(the version bump ends the session through the drift check) and, when
password reset is enabled, `.withResetTokenStore(resetTokenStore)` so that
open reset links die with `DISABLED` and `COMPROMISED`. Since 00.87.00
add `.stepUp(stepUpService)` (SC046: no step-up proof outlives a
credential change) and, with security keys, `.enrolmentLinks(
enrolmentLinkStore)` (SC045: the enrolment links die with `DISABLED` and
`COMPROMISED`) to the listener. A further security key needs a
confirmation with a registered key, TOTP or a recovery code (SC049);
pass `otherSecondFactors(OtherSecondFactors.totp(totpStore))` to the
ceremony service builder when TOTP is offered. Without that
wiring, call `VersionBumper.bump(user)` after the status change and revoke
the tokens by hand - see
`docs/security/credentials/playbooks/account-takeover.md`. Neither a status
change nor a password reset removes security keys, passkeys, TOTP or
recovery codes the attacker enrolled: reset the second factors and revoke
API keys and grants (step 3a of the playbook) before the account returns
to `ACTIVE`.

### Sign out everywhere

With the `SubjectIdResolverImpl` of this skill registered,
`JCustosServiceResolver.logoutService().logout(SubjectId.of(id),
LogoutScope.AllSessionsOfSubject)` ends every session of that user on
the node at once - the caller's own session included, which is sent to
the login route (since 00.84.30, SB26). Add
`.sessions(s -> s.storeBacked(sessionStore))` (layer 2) so that every
other node refuses those sessions as well: the user's records are kept
as `REVOKED`. Use it after a password change or for an administrator's
forced logout. Without resolver and store the call throws
`IllegalStateException`, and the bootstrap reports
`logout/all-sessions-ineffective`; a call that finds no session of the
user logs `logout/all-sessions-nothing-ended`, and one that finds no
record of the user in the session store logs
`logout/all-sessions-store-revoked-nothing` (check the tenant). In a
multi-tenant application call
`VaadinLogoutService.logoutAllSessions(SubjectId.of(id), tenant)`: it
revokes the records of that tenant and leaves the same id of another
tenant alone. Before 00.84.30 it ended nothing and still audited a
`LogoutPerformed`. Since 00.87.00 (SC110) the Eclipse-Store session
store - and since RF08 `InMemorySessionStore` as well - holds at most
64 records per account and lets a revoked record make room once its
session is past the absolute lifetime, so one account that signs out
everywhere cannot block the sign-in of others; its own new session is
refused with `persistence/session-store-subject-quota-exceeded`
(`sessions/in-memory-store-subject-quota-exceeded` for the in-memory
store) - log that refusal where the login view saves its record.

### HIBP needs network egress

The HIBP checker makes a `GET https://api.pwnedpasswords.com/range/<5-hex-prefix>`
on every check. Behind a corporate firewall this hangs without a
proxy. The template uses `Duration.ofSeconds(5)` as the request
timeout — failure to reach HIBP returns `CheckFailed`. Since 00.87.00
(SL095) the template decides it per path:

- `PasswordPreflight.screenAccount(...)` (every account the directory
  creates, through `PreflightPasswordPolicy.forAccounts`) and
  `isAcceptable(...)` (password changes) build the `CompositeCompromisedPasswordChecker` with
  `CheckFailurePolicy.WARN` - the recommended default: the password counts
  as not listed, so a network outage does not block legitimate password
  changes, and every failed query is logged at WARN as
  `credential/compromised-check-failed`.
- The first administrator (`PreflightPasswordPolicy`) is screened with
  `CheckFailurePolicy.BLOCK` (`PasswordPreflight.screenFirstAdministrator`)
  and refused with "try again later" while the check is unavailable; the
  setup can be repeated.
- `CheckFailurePolicy.ALLOW`, the template's choice up to 00.86.00, needs a
  stated reason.

The inline block list also carries typical weak passwords of twelve and
more characters (`password1234`, `qwertyqwerty`, ...), which pass every
length rule; it only illustrates the layer - load a real list with
`LocalBlocklistCompromisedPasswordChecker.fromFile(...)`.
Since 00.87.00 (SL034) an outage is not silent under `ALLOW` either:
`credential/compromised-check-failed` and the checker's own
`hibp/range-status`, `hibp/range-rate-limited` or `hibp/range-unreachable`
appear at WARN at most once a minute, the screen answers
`ACCEPTED_UNCHECKED`, and the password services audit
`CompromisedPasswordCheckFailed`.

Since 00.85.00 (SB70) only a well-formed range response counts as a
verdict: status `200`, a `Content-Type` of `text/plain` (or none), every
line `SUFFIX:COUNT` and at least 100 entries, which a padded response
always has. A block page from a TLS-intercepting egress proxy, or the
index page of a mirror that does not know the path, is a `CheckFailed`
(`MALFORMED_RESPONSE`, logged as `hibp/malformed-range-response`) rather
than a silent "clean". If `-Djcustos.demo.hibpEndpoint` points at a mirror
that does not pad its responses, wire the checker with
`usingJdkHttpClient(endpoint, timeout, 1)`.
The mirror URI must be a plain base URI: absolute, with a host, without
user info, query or fragment - anything else is refused with
`hibp/endpoint-shape` at start-up (since 00.87.00, SL038). A missing
trailing `/` is added, so `https://hibp.internal/range` queries
`https://hibp.internal/range/<prefix>`.

### Argon2id is intentionally slow

Argon2id with the modern profile defaults targets ~250 ms per hash.
Login throughput drops compared to PBKDF2-100k. Adjust via
`Argon2idDefaults` overrides if your hardware can't sustain it; do
not weaken below `iterations=2, memory=64 MiB`.

Argon2id also needs memory: 64 MiB per derivation, weighed as 80 MiB
with its working structures. Since 00.84.30 the KDF limiter bounds the
memory of concurrent derivations to half of the heap (SB21, CWE-400):
on a 512 MiB heap it runs three at a time and answers further logins
with `TEMPORARILY_UNAVAILABLE` after 250 ms instead of running out of
memory, and the bootstrap reports `credentials/kdf-budget-exceeds-heap`
(WARNING). Size the heap after
`heap >= baseline + concurrent KDF runs x 1.25 x 64 MiB` (sixteen
concurrent logins: 1.25 GiB above the baseline), or hand the bootstrap
`BouncyCastleHashingServices.modern(BouncyCastleHashingServices.modernPolicy(),
new SemaphoreKdfExecutionLimiter(new KdfResourceBudget(n, Duration.ofMillis(250))))`
with an `n` the heap carries.

### Mixed-algorithm verification

Existing PBKDF2 hashes (created under `jcustos-vaadin`) still
verify under `BouncyCastleHashingServices.modern()` — the registry
keeps all four providers (PBKDF2, bcrypt, scrypt, Argon2id) on the
verification path. The rehash engine upgrades them silently on the
next successful login. Production deployments with millions of stale
PBKDF2 hashes can budget the transition by enabling the modern
profile and waiting one login cycle per user.

Since 00.84.30 every evaluated login waits for the pipeline's
verification time floor (SB18, CWE-208): an unknown user, an account
still on PBKDF2 and an account on Argon2id answer a wrong password after
the same time. The floor is calibrated at start-up against every
algorithm the policy accepts; under `modernPolicy()` that includes
bcrypt and scrypt, so on a typical developer machine logins take
roughly 300 ms instead of about 110 ms. If your stored hashes only use
PBKDF2 and Argon2id, pass an explicit floor sized to the slower of the
two as measured on your hardware, for example:
`BouncyCastleHashingServices.modern(policy, limiter, pepper, VerificationCostFloor.of(Duration.ofMillis(150)))`.
The wait releases the KDF permit first; on platform-thread pools allow
for logins that hold a thread up to the floor. Where user enumeration
matters, force the rehash of dormant accounts rather than relying on
the floor for a long migration.

Since 00.84.30 a stored hash below the policy's *minimum* parameters
verifies and is rehashed on that login (SB24, CWE-703): `minimumParameters`
bound new hashes only, stored hashes must merely reach the primitive's
absolute floor (scrypt `N >= 2^10`, Argon2id `m >= 8 * p`, bcrypt cost
`>= 4`, PBKDF2 `>= 1000` iterations). Keep the rehash-on-login code of the
template (`needsRehash` after `Verified`, then compare-and-swap): it is
what moves an old scrypt `N = 2^15` or a 16 MiB Argon2id hash to the
current defaults. The pipeline reports each such login as
`VERIFICATION_SUCCEEDED_BELOW_MINIMUM` (observer `onAuditEvent`, log key
`credential/verified-below-policy-minimum`). A policy whose defaults lie
outside its own bounds is refused at start-up; do not lower a template
policy's minimum below its default.

Raising `policyVersion` with rehash-on-login is only conditionally
reversible (SB25): once a login has rehashed an account under the new
version, a node on the previous policy must still verify that hash. By
default it refuses it as `INVALID_CREDENTIALS` (`rejectNewerPolicyVersions`
defaults to `true`, as in 00.84.20 and earlier). Since 00.84.30 it verifies
the hash when its policy sets `rejectNewerPolicyVersions(false)` and
accepts the new algorithm and parameters. In a cluster, first roll out a
policy with `rejectNewerPolicyVersions(false)` that accepts the new
parameters (raised maximum, added algorithm) but still prefers the old
ones, and increment the version only once every node runs it. A refusal for the newer version alone shows up as
`VERIFICATION_FAILED_NEWER_POLICY_VERSION` in the WARN line
`credential/verification-system-failure`, with both version numbers - throttled
per type and key since 00.87.00, at most one line a minute with `suppressedSinceLastLine`
(SC038).

### `Q_ADMIN` / `NERD` / `NOBODY` roles not bumped

`VersionBumper.bump(user)` knows nothing about which role changed —
it just increments the version. Any role mutation triggers the
drift, including roles whose absence would not affect the user's
access. That is intentional: an admin who revokes anything wants
that user out, full stop.

### Second factors in a hardened project (00.86.00)

The templates of this layer render no second factor. When a hardened
project adds security keys, passkeys or TOTP (see `jcustos-vaadin`,
"Second factors are opt-in (00.86.00)", and
`docs/dx/5-minute-setup-vaadin.md`), these rules of the hardening layer
apply on top:

- **`STRICT` refuses a misconfigured second factor.** `.securityKeys(...)`
  reports its findings with codes from `SecurityKeyDiagnosticCodes`; in
  `STRICT` every `ERROR` stops the start. The ones a hardened project
  meets first: `webauthn/no-version-store` (this layer registers the
  version store - keep it), `webauthn/sign-in-gate-allow-all` (configure
  `SignInPathPolicies` with `signInGate(new
  CredentialStatusSignInGate(credentialStore))`, so that a locked,
  disabled or compromised account is refused on the key, TOTP and
  recovery-code paths as well), `webauthn/in-memory-store` (persistent
  key, account-state and TOTP stores, and for recovery codes
  `storage.recoveryCodeStore(policy.recoveryCodeCount())`, named in the
  bundle with `.recoveryCodes(...)`) and `webauthn/config-keys-ignored`
  (build the configuration from `WebAuthnConfigurationKeys`).
- **Role changes go through the version-raising store.** Next to the
  `VersionBumper` of this layer, `.securityKeys(...)` wraps the role
  store in a `VersionBumpingRoleAssignmentStore`: change roles only
  through `WebAuthnServices.registered().orElseThrow().roleStore()`, so
  a grant ends the subject's sessions and starts the enrolment period.
- **One store per sign-in path.** `SignInPathPolicies` refuses one
  `LoginAttemptStore` for two paths; a password lockout must not lock
  the key, and failed TOTP codes must not lock the password.
- **Secrets stay out of the source.** TOTP sealing keys come from an
  owner-only key directory (`AesGcmTotpSecretCipher.fromDirectory`), as
  the pepper does; never from a literal or a versioned file.
- **Points of no return.** The first key, TOTP credential, recovery code
  or single-use token written into an Eclipse-Store storage makes
  00.85.00 refuse it. Tell the user to back the storage up before the
  first start with 00.86.00.
- **Operations.** RP ID and origins, TOTP keys, the emergency PUK
  (`jcustos-admin`), session affinity and the alarms are covered by
  `docs/operations/second-factors.md`; add its checklist to the
  project's README.
- **Step-up for sensitive views.** Protect administration views with a
  `requireFreshProof` policy and install the `StepUpGuard`
  (`jCustos-vaadin-starter`) with a `StepUpDialog`
  (`jCustos-webauthn-vaadin`): the user confirms with a key or TOTP
  instead of being refused. A step-up whose refused keys reach the
  lockout ends the session.

## What this skill deliberately does NOT cover

- **API keys / refresh tokens / rate limiting** — shipped as the V00.70
  account-lifecycle / token / rate-limit services; out of this skill's
  hashing + drift scope.
- **OAuth2 / OIDC federation (SSO login with Keycloak / Entra / Auth0 /
  Okta / Google / GitHub)** — the released V00.76–V00.79 identity stack
  (`jCustos-jwt` / `-oauth2` / `-identity-oidc`, vendor profiles, DPoP,
  mTLS, PAR/JAR/JWE); belongs in a dedicated identity skill, not here.
- **Tenant-scoped policies** — single-tenant only.
- **Persistent JCustosVersionStore** — when combined with
  `jcustos-vaadin-persistence`, swap the META-INF/services entry to point
  at `EclipseStoreJCustosVersionStore` via a custom provider class
  (manual one-line edit; not templated).
- **Multi-factor authentication templates** — no template renders a
  second factor; since 00.86.00 the hardening rules for it are listed in
  "Second factors in a hardened project (00.86.00)" above.
