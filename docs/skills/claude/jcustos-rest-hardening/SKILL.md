---
name: jcustos-rest-hardening
description: Layer-3 follow-up to `jcustos-rest` (and optionally `jcustos-rest-persistence`) — wires the V00.71 production-hardening features for REST: modern password hashing via Argon2id (`BouncyCastleHashingServices.modern()`), optional HIBP password-leak check, and Phase-4c JCustos-version drift detection via `RestJCustosVersionFilter` so revoking a role mid-session forces the affected user back to /api/auth/login on the next request (the existing token starts returning 401). Prerequisite: a project that already ran `jcustos-rest`. Use PROACTIVELY when the user mentions Argon2id REST, modern crypto REST, HIBP REST, drift detection REST, `RestJCustosVersionFilter`, "kick REST client out on role revoke", "production-ready REST jCustos", "REST V00.71 features". Adds 1 dependency (`jCustos-crypto-bc`) and, with `HIBP_ENABLED=true`, a second (`jCustos-credentials-hibp`) with the `HibpPreflight` template, 4 new templates (`PasswordPreflight`, `VersionBumper`, `SubjectIdResolverImpl`, `DriftDetection` wiring), 2 replacement templates (`RestServer` swaps hashing + wires `.sessions(.securityVersion(...))` + integrates the `RestJCustosVersionFilter` ahead of every protected handler, `UsersHandler` calls `VersionBumper.bump(user)` after role mutations), 2 new META-INF/services entries.
metadata:
  jcustos-version: "00.87.00"
---

# jCustos REST hardening — layer 3

REST-side equivalent of `jcustos-vaadin-hardening`. Replaces
PBKDF2 with Argon2id, adds an optional HIBP leak check, and wires
the V00.71 `RestJCustosVersionFilter` so an admin revoking a role
forces every open Bearer token for that user to start returning 401
on the next request — no logout-and-relogin needed.

Argon2id is really used (JS-SEC-134): the user directory and the
first-admin bootstrap hash through
`JCustosServiceResolver.credentialHashingService()`, the pipeline that
`.credentials(c -> c.hashing(BouncyCastleHashingServices.modern()))`
sets. Older hashes verify and are replaced on the next successful
login. `PasswordPreflight` also applies to the first administrator,
through `HardeningBootstrapExtension.initialAdminPasswordPolicy(...)`.
Tests replace the online check with
`PasswordPreflight.useOnlineChecker(...)`.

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

## Slots

| Slot | Default |
|---|---|
| `{{HIBP_ENABLED}}` | `false` (opt-in: requires network egress to `api.pwnedpasswords.com`) |
| `{{BOOTSTRAP_PROFILE}}` | `STRICT` (never `DEVELOPMENT`) |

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

Render `RestServer.java` of the persistence layer with
`{{BOOTSTRAP_PROFILE}}` = `STRICT` (SL099, CWE-1188, since 00.87.00): an
ERROR finding refuses the start with `JCustosBootstrapException`, and
`RestServer.requireNoErrors` refuses it in every other mode, too. The
tested reference `demo-jcustos-rest-hardening` is that rendering, with
`{{REST_PORT}}` = `8083`; `HardeningSkillTemplateParityTest` keeps both
equal. The chain the persistence layer renders is `STRICT`-ready:
`.logout(new TokenLogoutService())`, a store-backed login throttle
(`PersistenceBootstrapExtension.loginAttemptPolicy()`), explicit session
lifetimes and `.discoverHandlers(Router.handlerDiscovery(routes))`. Up to
00.86.00 the hardening layer inherited `DEVELOPMENT`, where the missing
logout service and the in-memory throttle are only warnings, and the same
wiring did not start in `STRICT`.

## Templates

| Template | Target | Source |
|---|---|---|
| `pom-snippet.xml.tmpl` | merge | shared with vaadin-hardening (`jCustos-crypto-bc` only) |
| `pom-snippet-hibp.xml.tmpl` | merge only if `{{HIBP_ENABLED}}=true` | shared (`jCustos-credentials-hibp`, SL088) |
| `SubjectIdResolverImpl.java.tmpl` | `security/services/` | shared |
| `VersionBumper.java.tmpl` | `security/services/` | shared |
| `PasswordPreflight.java.tmpl` | `security/services/` | shared |
| `HibpPreflight.java.tmpl` | `security/services/`, only if `{{HIBP_ENABLED}}=true` | shared (the HIBP range query, SL088) |
| `HardeningBootstrapExtension.java.tmpl` | `security/bootstrap/` | NEW (Argon2id + securityVersion + preflight for the first admin and, through `accountPasswordPolicy`, for every account) |
| `UsersHandler.java.tmpl` | OVERWRITE | NEW (VersionBumper.bump after every change to an existing account; `BootstrapBuilder.accountPasswordPolicy()` - length rule and preflight - on create and password change) |
| `services-BootstrapExtension.tmpl` | **APPEND** lines to `src/main/resources/META-INF/services/{{BASE_PACKAGE}}.security.bootstrap.BootstrapExtension` (deduplicated union with existing content) | registers `HardeningBootstrapExtension` - without it layer 3 never runs (SL087) |
| `services-JCustosVersionStore.tmpl` | `src/main/resources/META-INF/services/eu.jsentinel.jcustos.session.JCustosVersionStore` | shared |
| `services-SubjectIdResolver.tmpl` | META-INF/services | shared |

**Render the whole set (SL087).** Since 00.87.00 `HardeningBootstrapExtension` refuses to start
with an `IllegalStateException` when `services-JCustosVersionStore.tmpl` or
`services-SubjectIdResolver.tmpl` was not rendered: without them no role change, password change
or deletion ends a running session, and until 00.86.00 the layer then ran as if it were applied.
`BootstrapBuilder` names every applied extension with its order on INFO
(`security/bootstrap-extensions`), and `VersionBumper` logs `security/version-store-missing` on
ERROR when a bump finds no store. A project rendered from an earlier version of this table lacks
`services-BootstrapExtension.tmpl`: add its line, or the layer never runs.

## Breach check unavailable (SL095)

`PasswordPreflight` decides a failed HIBP query per path (since 00.87.00):
`policy(...)` - the account policy `HardeningBootstrapExtension` contributes,
which `UsersHandler` applies on account creation and password change - and
`isAcceptable(...)` use `CheckFailurePolicy.WARN` - the
recommended default; the password counts as not listed and every failure is
logged at WARN as `credential/compromised-check-failed`. The first
administrator goes through `firstAdministratorPolicy(...)` with
`CheckFailurePolicy.BLOCK` and is refused with
`PasswordPreflight.RETRY_LATER_REASON` while the check is unavailable; the
set-up can be repeated. `CheckFailurePolicy.ALLOW`, the template's choice up
to 00.86.00, needs a stated reason. The inline block list also carries
typical weak passwords of twelve and more characters (`password1234`,
`qwertyqwerty`, ...), which pass the length rule; it only illustrates the
layer - load a real list with
`LocalBlocklistCompromisedPasswordChecker.fromFile(...)`.

## Drift flow

```
Admin POST /api/users/{id}/roles/{role}
  → UsersHandler.assignRole → directory.assignRole(...) → VersionBumper.bump(user)
    → InMemoryJCustosVersionStore.increment(key) → +1
User makes any request
  → RestJCustosVersionFilter compares snapshot vs current
    → mismatch → 401 + audit SessionStale event
```

## Creating and resetting accounts (SB38)

The hardening `UsersHandler` keeps the layer-1 rules: `POST /api/users`
with a user name in use answers `409 {"error":"user already exists"}`
and leaves the existing account, its hash and its tokens alone; the
directory assigns the id and refuses to drop the last administrator.
`create` bumps no version - the new account has a fresh id and no
session. `PUT /api/users/{id}/password` runs the password through
`BootstrapBuilder.accountPasswordPolicy()` - at least twelve code points,
then `PasswordPreflight` (422 on refusal, SL091) - keeps the id, then calls
`VersionBumper.bump(user)` and `TokenStore.INSTANCE.revokeAllOf(id)`:
the account's open token is gone and answers 401 on its next request.
A login that was checking the old password at that moment gets no
token either (SB38-C): the layer-1 `AuthHandler` re-checks the
account's credential version after issuing the token and revokes it -
the version snapshot such a login takes after the bump would not have
made it stale.
Reset a compromised account this way or by deleting it, never by
creating it again. A `DELETE /api/users/{id}` that the directory cannot
store answers 500 and leaves the account in place, but still revokes its
tokens and bumps its version (SB77): the administrator meant to remove
the account.

## Account shutdown and tokens (SB08)

The version bump covers sessions that carry a security version. Refresh
and remember-me tokens need their own wiring once the project uses
`TokenService` or `StoreBackedRememberMeService`: give both services
`.withSignInGate(new CredentialStatusSignInGate(credentialStore))`
(issue, rotation and validation refuse a `DISABLED`, `LOCKED`,
`COMPROMISED`, `MUST_CHANGE` or `RESET_PENDING` account, fail closed;
a credential-store outage refuses the renewal without revoking the
subject's tokens, RF04),
and build the `CredentialLifecycleService` that disables accounts with
`.withCredentialChangeListener(RevokingCredentialChangeListener.builder()
.versionStore(...).refreshTokens(...).rememberMe(...).build())`, so the
change revokes the tokens and bumps the version in one step. Without the
gate the services do not look at the account at all. API keys follow the
same pattern since 00.87.00 (SC007): `ApiKeyAuthenticationService
.withSignInGate(...)` and `.apiKeys(apiKeyStore)` on the listener builder.
With a second factor over REST add `.pendingSignIns(interimTokens)` too
(SC016, 00.87.00): a change then retires the open interim tokens of the
subject, so a password step taken before a reset cannot be finished
after it. Keep `RestSecondFactorTokens` and `TokenService` on one `Clock`.
Since 00.87.00 the listener also takes `.sessions(new
StoreBackedSubjectSessionRegistry(sessionStore))` (SC047, session records
`REVOKED`), `.stepUp(stepUpService)` (SC046, assurances removed on every
cause) and `.enrolmentLinks(enrolmentLinkStore)` (SC045, links withdrawn
after `DISABLED` and `COMPROMISED`); wire all three.

**A status change alone revokes nothing (SB20).** Moving an account to
`COMPROMISED`, `DISABLED` or `LOCKED` through `CredentialLifecycleService`
or `MassCredentialStatusChange` only blocks the next password sign-in;
without the listener, sessions, remember-me and refresh tokens issued
before stay valid until they expire. Also pass
`.withResetTokenStore(resetTokenStore)` to both services when the project
uses `PasswordResetService`: open reset links are then retired after
`DISABLED` and `COMPROMISED` and cannot be redeemed once the account is
re-enabled. Incident steps, including revoking by hand
(`JCustosVersionStore.increment`, `StoreBackedRememberMeService.revokeAll`,
`TokenService.revokeAll`, `ResetTokenStore.retireOpenTokens`), are in the
playbook `docs/security/credentials/playbooks/account-takeover.md`. Neither a
status change nor a password reset removes security keys, passkeys, TOTP or
recovery codes the attacker enrolled: reset the second factors and revoke
API keys and grants (step 3a of the playbook) before the account returns
to `ACTIVE`.

**Password change and reset are audited (SB23).** Since 00.84.30
`PasswordChangeService` publishes `PasswordChanged` or
`PasswordChangeRejected` (with the reason) for every call, and
`credential.reset.PasswordResetService` publishes `PasswordResetRejected`
for every refused request and failed consume. Pass the project's audit
service with `.withAuditService(audit)` to the change service (without it
the events go to `JCustosServiceResolver.securityAuditService()`). The
reset refusals are bundled to at most one event a second per reason,
account and selector: schedule `publishDueRefusalAudit()` once a minute and
call `flushRefusalAudit()` on shutdown, or the last held-back counts are
lost. Keep answering every refusal with the same generic response - the
reason belongs in the audit trail, not in the HTTP answer. Since 00.85.00
(NB04-1) a full reset-token store is such a refusal too: `issue` returns
`Blocked` and audits the reason `CAPACITY_EXCEEDED` instead of throwing
`IllegalStateException`, so drop any `catch` that turned that exception
into a server error.

## Refresh-token store size (SB05)

Every rotation keeps the consumed refresh token as the replay anchor and
adds its successor, so the store grows by one record per refresh until the
refresh-token lifetime (30 days by default) has passed. Since 00.84.30
`InMemoryRefreshTokenStore` is bounded - 100 000 records by default,
`new InMemoryRefreshTokenStore(maxEntries)` for another bound - drops
expired records first and the oldest record after that, and sheds up to
eight expired records whenever it stores a new one. Watch for two warnings:
`authentication/refresh-token-store-capacity` (the bound is reached) and
`authentication/refresh-token-replay-anchor-evicted` (a rotated, unexpired
token was dropped; a replay of it is then refused as unknown instead of
revoking its successors). Either raise the bound or shorten the
refresh-token lifetime. A custom `RefreshTokenStore` without its own bound
needs a scheduled `TokenService.purgeExpired()` - jCustos schedules none.
The bound is global: a client that refreshes in a tight loop fills it with
its own anchors and then pushes out other users' tokens, so put a rate
limit on the refresh endpoint as well.

## Refresh-token and remember-me stores of your own (SC055)

Since 00.87.00 `RefreshTokenStore` (`rotate`, `saveUnlessInvalidated`, the
marking `deleteBySubject`) and `RememberMeTokenStore` (additionally
`markRotated`, `findRotated`) have no default methods: implement them
atomically - one transaction or one lock shared with the marking
`deleteBySubject` - and run `RefreshTokenStoreContract` /
`RememberMeTokenStoreContract` against the store. A store that extends
`LegacyRefreshTokenStore` or `LegacyRememberMeTokenStore` keeps the former,
non-atomic behaviour: a logout everywhere that races a rotation can be lost,
and without a trail a replayed remember-me token is not recognised. The
services log `authentication/legacy-refresh-store-not-atomic`,
`authentication/legacy-remember-me-store-not-atomic` and
`authentication/legacy-remember-me-store-no-trail` once per store class, and
the bootstrap reports such a refresh-token store as
`dx/refresh-tokens-store-not-atomic` (an ERROR in STRICT).

## Parallel requests (SB78)

Since 00.85.00 the `RestServer` of layers 1 and 2, which this layer
keeps, runs every exchange on a virtual thread of its own and bounds
every blocking step on the connection (`RestServer.REQUEST_DEADLINE`,
10 s) and every body (64 KiB). Until then the JDK default executor ran
all handlers on one dispatcher thread: one held-back login body blocked
every other request, and every Argon2id derivation and every HIBP lookup
of `PasswordPreflight` held up all other requests while it ran. Logins
now run in parallel, so the KDF limiter below and the login-attempt policy's
credential-check gate decide how many derivations run at once. The
`PersistentUserDirectory` of layer 2 derives no key under its lock (RF07),
so a user creation, a password change or a rehash on login does not make
other logins wait.

## Long field values (NB05)

The replaced `UsersHandler.java.tmpl` keeps the layer-1 bounds (00.85.00):
`POST /api/users` answers 400 for a user name or name longer than
`Json.MAX_FIELD_LENGTH` (256) characters and for a user name with a control
character, before `PasswordPreflight` runs. `Json.parseFlat` of layer 1 reads
strings character by character; until 00.84.30 a value of some 4 000
characters overflowed the stack and the connection closed without an answer.
Applications rendered before 00.85.00 take over `Json` (layer 1) and this
`UsersHandler`.

## Audit log level (SB67)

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

## Heap for Argon2id (SB21)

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

## Login time floor (SB18)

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

## Raising KDF minimums (SB24)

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

## Second factors in a hardened project (00.86.00)

The templates of this layer render no second factor. When a hardened
REST project adds security keys, passkeys or TOTP (see `jcustos-rest`,
"Second factors are opt-in (00.86.00)", and
`docs/dx/5-minute-setup-rest.md`), these rules of the hardening layer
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
- **The withholding holds on REST (00.87.00, SC014).** The
  `RestAuthorizationFilter` restricts the subject the resolver reports:
  a key-requiring role - from the registered service, a token claim or
  a directory - is taken out, with its permissions, while the session
  holds no key proof, and the request is refused (`403`). Install the
  `RestAuthenticationAssurance` over the store the sign-in records the
  proofs in; without it every requiring role stays withheld.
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
- **Refuse clients without browser headers** where only browsers call
  the API: `RestOriginGuard.sameOrigin().withAllowedOrigins(...)
  .withMissingHeaders(RestOriginGuard.MissingHeaders.REFUSE)` for
  `WebAuthnRestHandler` and `TotpRestHandler`.
- **Revoke the session record on a step-up lockout.** Register the
  `SessionStore` with `RestSessionRevocation.useSessionStore(...)`, so
  that `401 totp/session-ended` also revokes the record.

## Pitfall

The `RestJCustosVersionFilter` reads the snapshot from the token
metadata. Layer-1's `TokenStore` records the snapshot at login time
whenever a `JCustosVersionStore` is registered, and the layer-1
`Router` runs the filter when one is — layer 3 only registers the
store (`services-JCustosVersionStore.tmpl`, `.securityVersion(...)`).

## One length rule for every account (SL091)

Up to 00.86.00 the hardening `UsersHandler` ran only the preflight: an
empty password, or one of eleven characters that no list names, was
accepted for every account the user API created or changed, while the
first administrator had to have twelve. Since 00.87.00 both paths start
from `BootstrapBuilder.MIN_PASSWORD_LENGTH` (12 code points): the user API
through `BootstrapBuilder.accountPasswordPolicy()`, the first administrator
through `BootstrapBuilder.firstAdministratorPasswordPolicy()`. The length
rule holds while the breach check is unavailable; only the breach check
itself follows `CheckFailurePolicy.WARN` for accounts and `BLOCK` for the
first administrator (decision SL095-D1). Applications rendered before
00.87.00 take over `UsersHandler`, `BootstrapBuilder`, `BootstrapExtension`
and `HardeningBootstrapExtension`.
