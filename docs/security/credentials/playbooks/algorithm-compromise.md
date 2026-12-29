# Playbook — Hashing Algorithm Compromise

Status: draft — V00.71.00
CWE: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm),
CWE-693 (Protection Mechanism Failure)

## Trigger

- A vendor advisory or NIST notice retires the password-hashing
  algorithm currently in use (PBKDF2-HMAC-SHA-256 minimum cost,
  Argon2id, bcrypt or scrypt).
- A practical attack against the algorithm is published.
- An audit identifies that the deployment's configured parameters
  fall below the current recommendation.

## Pre-conditions

- `jCustos-core` is at V00.71.00 or later (envelope carries
  `alg=`, `prov=` and `pol=` markers). Releases before 00.81.10
  were published as `com.svenruppert.jsentinel:jSentinel-core`;
  the version count is the same.
- The deployment runs verifications regularly enough that a
  transparent rehash window of weeks-to-months is acceptable. If
  faster turnaround is required, see step 3.

## Response

### 1. Decide the replacement

- Identify the new algorithm and parameters: PBKDF2 with higher
  iteration count, Argon2id with larger {m,t,p}, or a switch
  between PBKDF2 / Argon2id / bcrypt / scrypt.
- If the replacement requires `jCustos-crypto-bc` and the module
  is not yet on the classpath, plan the dependency change.

### 2. Update the policy

- Increment `PasswordHashPolicy.policyVersion`.
- Mark the old algorithm-id or old parameter set as deprecated in
  the policy. The `RehashDecisionEngine` emits
  `RehashDecision.Required(RehashReason.ALGORITHM_DEPRECATED)`
  or `RehashReason.PARAMETERS_OUTDATED` accordingly.
- Deploy the updated policy.

**Clusters and rollbacks: roll out in two stages (SB25).** The first
login after the increment rehashes the account under the new policy
version and parameters. A node that still runs the previous policy -
the old half of a rolling deployment, or every node after a rollback -
then has to verify that hash. By default it refuses it as
`INVALID_CREDENTIALS`, indistinguishable from a wrong password for the
user: newer policy versions are rejected by default
(`rejectNewerPolicyVersions` is `true`, as in every release up to
00.84.20). It also refuses it when it runs a jCustos release up to
00.84.20, or when the new algorithm or parameters lie outside its
policy's bounds. In a cluster, and wherever a rollback must stay
possible:

1. **Stage 1 - accept.** Roll out a release on jCustos 00.84.30 or later
   whose policy still prefers the current algorithm, parameters and
   `policyVersion`, but already accepts the new ones: set
   `rejectNewerPolicyVersions(false)` on the policy builder, add the new
   algorithm with `addAcceptableAlgorithm` and raise the maximum
   parameters so that the new values fit. Nothing is rehashed yet.
2. **Stage 2 - prefer.** Once every node runs stage 1, roll out the
   policy that increments `policyVersion` and prefers the new algorithm
   or parameters. A rollback to stage 1 is now safe: stage 1 verifies
   the rehashed credentials (and, with lower defaults on the same
   algorithm, leaves them alone; with another preferred algorithm it
   rehashes them back).

Since 00.84.30 a refusal caused by the newer version alone is reported
internally as `VERIFICATION_FAILED_NEWER_POLICY_VERSION`, and the WARN line
`credential/verification-system-failure` names the envelope's and the
active policy version, so a lock-out by a rollback can be told apart from
a wave of wrong passwords. Since 00.87.00 (SC038) the line is throttled per
stored policy version and provider: the first one appears at once, then at
most one a minute with the number suppressed in `suppressedSinceLastLine`;
the same holds for `UNKNOWN_PROVIDER` and the other system-side failures
after a provider was removed. Count affected accounts from the audit event
`CredentialVerificationFailed`, not from the WARN lines. Turning the refusal off is an explicit
decision: leave `rejectNewerPolicyVersions` at its default `true` where no
node may accept a hash from a policy it does not know. With `false`, a
single version can still be refused with `rejectPolicyVersion(n)`.

**Raising a parameter minimum (SB24, since 00.84.30).** The policy's
`minimumParameters` bound newly written hashes. A stored hash below a
raised minimum still verifies, as long as it is not below the absolute
floor of the primitive (scrypt `N >= 2^10`, Argon2id `m >= 8 * p` KiB,
bcrypt cost `>= 4`, PBKDF2 `>= 1000` iterations, salt `>= 8` bytes,
derived key `>= 16` bytes, unless the policy's own minimum is lower), and
`needsRehash` answers `PARAMETERS_OUTDATED`, so the next login rehashes
it. The pipeline reports each such verification as
`VERIFICATION_SUCCEEDED_BELOW_MINIMUM` to its
`CredentialVerificationObserver` (`onAuditEvent`) and in the INFO log
line `credential/verified-below-policy-minimum`; count those to follow the
migration. Set `rejectBelowMinimumOnVerify(true)` on the policy only if
weak legacy hashes must no longer be accepted - the affected accounts
then need a password reset. The policy's defaults for the preferred
algorithm must lie inside its own bounds; `DefaultPasswordHashPolicy` and
`DefaultPasswordHashingService` refuse anything else at construction.
Releases 00.75.20 to 00.84.20 rejected stored hashes below the minimum as
a wrong password, so the migration R044 promised for scrypt hashes with
the pre-00.75.20 default `N = 2^15` and for Argon2id hashes under 19 MiB
never happened; accounts locked out by those failures must be unlocked.

**The shipped minimums follow OWASP (SC043, since 00.87.00).** The
minimum maps of the reference policies are the OWASP Password Storage
Cheat Sheet values: Argon2id `t >= 2` with `m >= 19456` KiB (until
00.87.00 `t >= 1`, which let `t=1` with 19 MiB through, below every OWASP
row), scrypt `r >= 8` with `N >= 2^17` (until 00.87.00 `r >= 4`), PBKDF2-
HMAC-SHA256 `i >= 600000` (until 00.87.00 `210000`, the value for
HMAC-SHA512), bcrypt cost `>= 10` (unchanged). Stored hashes between the
old and the new minimum keep verifying and are now reported as
`VERIFICATION_SUCCEEDED_BELOW_MINIMUM`; under a policy with
`rejectBelowMinimumOnVerify(true)` they are **refused**, and those accounts
need a password reset. `Pbkdf2ParameterCalibrator` no longer returns a
profile below `Pbkdf2Defaults.MIN_ITERATIONS`. A policy whose defaults of
the preferred algorithm lie below the OWASP table - possible only when its
minimum is lowered as well - is logged once at construction as the WARN
line `credential/kdf-below-owasp-baseline`
(`PasswordHashParameterValidator.baselineAdvisory`); it is not refused.

### 3. Re-encode

The framework rehashes transparently on every successful
verification. Two acceleration paths exist:

- **Wait-and-decay** — every successful login pulls the user into
  the new policy. Acceptable when the user base is highly active.
- **Force rotation** — mark every credential as
  `MUST_CHANGE` via the mass-status-change helper. Use this when
  the previous algorithm was actively broken (CWE-327) rather
  than merely deprecated.

**Timing during the migration (SB18, since 00.84.30).** While old and
new hashes coexist, `DefaultPasswordHashingService` pads every evaluated
verification to its `VerificationCostFloor`, so an unmigrated account, an
account on older parameters and an unknown user name answer a wrong
password after the same time. The floor is calibrated at start-up against
every registered provider whose algorithm the policy accepts, at the
policy's default parameters; it does not cover stored parameters *above*
the defaults (for example after the defaults were lowered), which are
reported as `credential/verification-floor-exceeded`. Raise the floor with
`VerificationCostFloor.of(Duration)` in that case. Where user enumeration
matters, do not rely on the floor alone for a long-running migration:
force the rehash of dormant accounts (password reset / `MUST_CHANGE`) so
that the mixed stock disappears. Releases 00.82.00 to 00.84.20 claimed a
cost floor (BL05) that in fact added a second KDF run to unmigrated
accounts and made them *more* recognisable.

### 4. Validate

**Precondition (SB19):** the counts below exist only when the login
path publishes credential events. Until 00.84.20 nothing in jCustos did
(the `CredentialAuditPublisher` was never constructed), so every query
here returned zero. Since 00.84.30 the DX bootstrap registers a
publisher over the audit service in effect - one built by `.audit(...)`
or one registered through `META-INF/services` or
`JCustosServiceResolver.setJCustosAuditService(...)` - unless
`.audit(a -> a.credentialEvents(false))` is set, and the login code must
pass it to
`ConstantCostCredentialCheck.verify(storedHash, password, pipeline,
publisher, username, clientAddress)` - the reference demos and skill
templates do. Check before you rely on the numbers:

- **Plausibility check:** is the number of `CredentialVerificationSucceeded`
  events of the last 24 hours greater than zero (while `LoginSucceeded`
  is)? If not, the audit path is broken - the algorithm is not unused.
  Do not decommission anything on an empty result.

- Audit query: count `CredentialVerificationSucceeded` events
  carrying `algorithm = <new>` and `algorithm = <old>` over time.
- The post-rotation acceptance criterion is "no successful
  verification under the old algorithm for {N} days".

### 5. Decommission

- **Emergency PUK and recovery codes first (since 00.87.00, SC003).**
  The break-glass PUK is hashed by the same pipeline but used only in
  an emergency, so it is never rehashed and never appears in the audit
  query above; unused recovery codes are re-hashed only when they are
  regenerated. Before the algorithm is dropped or its maximum
  parameters are lowered, use the PUK of every tenant once ("PUK
  suspected to be known" in `docs/operations/second-factors.md`) and
  let holders regenerate their recovery codes. A PUK left under a
  dropped algorithm or above the new maximum is refused as
  `emergency/puk-unverifiable` (exit code 5, not counted as a wrong
  PUK).
- **Scan the credential store before you drop the algorithm
  (SC034).** The audit query of step 4 sees only accounts that sign
  in; a dormant account still under the old algorithm never shows up
  there. Over the user names in scope, decode each stored hash with
  `PasswordHashCodec.DEFAULT.decode(record.encodedHash())` and check
  `envelope().algorithm()`, as step 4 of `pepper-compromise.md` does for
  the pepper key id. Drop the algorithm only when no envelope carries
  it, or when the remaining accounts have deliberately been sent to the
  reset flow: after the drop their owners can neither sign in nor change
  the password, because the change verifies the current password first.
- Drop the deprecated algorithm from the policy entirely.
- Any envelope still using it will fail verification cleanly and
  fall to the dummy KDF path, preserving observational
  equivalence with unknown-user lookups (CWE-203).

## Rollback boundary

Rolling back the policy version *upgrade* is only conditionally
reversible (see `rollback-boundaries.md`). Before the first rehash it is
harmless. Afterwards the previous policy must verify the rehashed
envelopes: that holds only if the previous release runs jCustos 00.84.30
or later, its policy sets `rejectNewerPolicyVersions(false)` (the default
`true` refuses newer versions) and accepts the new algorithm and
parameters - which is exactly what stage 1 of the two-stage roll-out
above provides. Otherwise every account that logged in
under the new policy fails with `INVALID_CREDENTIALS` until the new policy
is deployed again. Until 00.84.30 this section claimed the upgrade could
always be rolled back (SB25). You **cannot** roll back individual
envelopes once a verification has rehashed them.

## Operator checklist

- [ ] Decide new algorithm + parameters.
- [ ] In a cluster or where a rollback must stay possible: first roll
      out a policy (on jCustos 00.84.30 or later) with
      `rejectNewerPolicyVersions(false)` that accepts the new algorithm
      and parameters but still prefers the old ones, on every node
      (SB25).
- [ ] Increment `policyVersion`; mark old algorithm deprecated.
- [ ] Deploy the new policy.
- [ ] Watch for `VERIFICATION_FAILED_NEWER_POLICY_VERSION` in the
      `credential/verification-system-failure` WARN lines; it means a
      node refuses hashes of the new policy version. The line appears
      at most once a minute per stored version, with
      `suppressedSinceLastLine` (SC038).
- [ ] Optionally force `MUST_CHANGE` via the mass helper, with
      `EmergencyPolicyOverride.Reason.ALGORITHM_COMPROMISE`.
- [ ] Track the rehash audit stream until the old-algorithm count
      reaches zero, then scan the credential store for envelopes that
      still carry the old algorithm (SC034).
- [ ] Replace the emergency PUK of every tenant and let holders
      regenerate their recovery codes (SC003).
- [ ] Drop the deprecated algorithm class from the policy.
- [ ] Post-incident review.

## What the framework does not do

- It does **not** decide when an algorithm is unsafe — that is an
  operator / NIST / vendor judgement.
- It does **not** publish notices.
- It does **not** auto-upgrade parameters on its own — the
  `Pbkdf2ParameterCalibrator` is an opt-in operator tool.
