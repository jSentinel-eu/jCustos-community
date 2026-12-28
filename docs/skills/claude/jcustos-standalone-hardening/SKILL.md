---
name: jcustos-standalone-hardening
description: Layer-3 follow-up to the `jcustos-standalone` skill — Argon2id hashing + optional HIBP + Phase-4c drift detection wired into the CLI's bootstrap chain. Drift detection in standalone is best-effort because the CLI's lifetime is usually one session; the bumper still runs on role mutations and the version store keeps state for the session. Prerequisite: a project that already ran `jcustos-standalone`. Adds 1 dep (`jCustos-crypto-bc`) and, with `HIBP_ENABLED=true`, a second (`jCustos-credentials-hibp`) with the `HibpPreflight` template, 4 new templates (`SubjectIdResolverImpl`, `VersionBumper`, `PasswordPreflight`, `Main` delta) + 2 META-INF/services.
metadata:
  jcustos-version: "00.87.00"
---

# jCustos Standalone hardening — layer 3

Argon2id + HIBP + drift for the CLI. Drift detection in standalone
is mostly latent — single-session CLIs rarely trigger it — but
wiring it consistently across all three adapters keeps the surface
uniform.

Argon2id is really used (JS-SEC-134): the user directory and the
first-admin bootstrap hash through
`JCustosServiceResolver.credentialHashingService()`. `PasswordPreflight`
applies to the first administrator through
`HardeningBootstrapExtension.initialAdminPasswordPolicy(...)`, and since
00.87.00 (SL061) to every account `UserDirectory.addUser` creates: the hook
feeds `BootstrapBuilder.accountPasswordPolicy()`, the directory's policy,
which the first-administrator bootstrap shares. A policy given to the
directory's constructor goes on top of it and cannot remove the preflight,
for the first administrator neither. A password that
fails it comes back as `PasswordRejected` with the generic
`PasswordPreflight.REJECTION_REASON`. Tests switch the online check off with
`PasswordPreflight.useOnlineChecker(NoOpCompromisedPasswordChecker.INSTANCE)`;
the local block list stays on.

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

## Templates

| Template | Source |
|---|---|
| `pom-snippet.xml.tmpl` | shared (`jCustos-crypto-bc` only) |
| `pom-snippet-hibp.xml.tmpl` | shared; merge only if `{{HIBP_ENABLED}}=true` (`jCustos-credentials-hibp`, SL088) |
| `SubjectIdResolverImpl.java.tmpl` | shared |
| `VersionBumper.java.tmpl` | shared |
| `PasswordPreflight.java.tmpl` | shared |
| `HibpPreflight.java.tmpl` | shared; render only if `{{HIBP_ENABLED}}=true` (the HIBP range query, SL088) |
| `HardeningBootstrapExtension.java.tmpl` | NEW — `BouncyCastleHashingServices.modern()` + sessions.securityVersion(...) + preflight for the first admin (`firstAdministratorPolicy`, `BLOCK`, SL095); contributes no login throttle, so the store-backed one of the persistence layer stays in force (SB80) |
| `services-BootstrapExtension.tmpl` | **APPEND** lines to `src/main/resources/META-INF/services/{{BASE_PACKAGE}}.security.bootstrap.BootstrapExtension` (deduplicated union with existing content); registers `HardeningBootstrapExtension` - without it layer 3 never runs (SL087) |
| `services-JCustosVersionStore.tmpl` | `src/main/resources/META-INF/services/eu.jsentinel.jcustos.session.JCustosVersionStore` (shared) |
| `services-SubjectIdResolver.tmpl` | shared |

**Render the whole set (SL087).** Since 00.87.00 `HardeningBootstrapExtension` refuses to start
with an `IllegalStateException` when `services-JCustosVersionStore.tmpl` or
`services-SubjectIdResolver.tmpl` was not rendered: without them no role change, password change
or deletion ends a running session, and until 00.86.00 the layer then ran as if it were applied.
`BootstrapBuilder` names every applied extension with its order on INFO
(`security/bootstrap-extensions`), and `VersionBumper` logs `security/version-store-missing` on
ERROR when a bump finds no store. A project rendered from an earlier version of this table lacks
`services-BootstrapExtension.tmpl`: add its line, or the layer never runs.

## Slots

This layer overrides one slot of the base skill `jcustos-standalone`:

| Slot | Value in this layer |
|---|---|
| `{{BOOTSTRAP_PROFILE}}` | `STRICT` (never `DEVELOPMENT`) |

Render `Main.java` of the persistence layer (or of the base layer) with
`{{BOOTSTRAP_PROFILE}}` = `STRICT` (SL086, CWE-1188, since 00.87.00): a
finding of severity ERROR - a `NoopLoginAttemptPolicy` registered later, a
missing logout service - refuses the start with `JCustosBootstrapException`.
`Main.installSecurity()` also refuses a runtime with an ERROR in any other
mode (`requireNoErrors`), so `PRODUCTION` does not turn the refusal into a
log line. The `Main` template registers the `LogoutService` that `STRICT`
requires (`logout/missing-service`, decision SA24):
`.logout(new SubjectClearingLogoutService<>(SubjectStores.subjectStore(), ...))`,
and `loginFlow.logout()` hands every end of the session to it, which audits
`LogoutPerformed` (SL092). Up to 00.86.00 the hardening layer inherited
`DEVELOPMENT`, where those findings are only warnings.

## Breach check unavailable (SL095)

`PasswordPreflight` decides a failed HIBP query per path (since 00.87.00):
`isAcceptable(...)` and `policy(...)` use `CheckFailurePolicy.WARN` - the
recommended default; the password counts as not listed and every failure is
logged at WARN as `credential/compromised-check-failed`. The first
administrator goes through `firstAdministratorPolicy(...)` with
`CheckFailurePolicy.BLOCK` and is refused with
`PasswordPreflight.RETRY_LATER_REASON` while the check is unavailable; the
set-up can be repeated. Because the hook feeds the account policy (SL061),
every account the directory creates follows that rule too (decision
SL095-D1). `CheckFailurePolicy.ALLOW`, the template's choice up to 00.86.00,
needs a stated reason. The inline block list carries typical weak passwords
of twelve and more characters as well (`password1234`, `qwertyqwerty`, ...);
with the minimum length of twelve the short entries never match. It only
illustrates the layer - load a real list with
`LocalBlocklistCompromisedPasswordChecker.fromFile(...)`.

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
