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

- `jSentinel-core` is at V00.71.00 or later (envelope carries
  `alg=`, `prov=` and `pol=` markers).
- The deployment runs verifications regularly enough that a
  transparent rehash window of weeks-to-months is acceptable. If
  faster turnaround is required, see step 3.

## Response

### 1. Decide the replacement

- Identify the new algorithm and parameters: PBKDF2 with higher
  iteration count, Argon2id with larger {m,t,p}, or a switch
  between PBKDF2 / Argon2id / bcrypt / scrypt.
- If the replacement requires `jSentinel-crypto-bc` and the module
  is not yet on the classpath, plan the dependency change.

### 2. Update the policy

- Increment `PasswordHashPolicy.policyVersion`.
- Mark the old algorithm-id or old parameter set as deprecated in
  the policy. The `RehashDecisionEngine` emits
  `RehashDecision.Required(RehashReason.ALGORITHM_DEPRECATED)`
  or `RehashReason.PARAMETERS_OUTDATED` accordingly.
- Deploy the updated policy.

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

- Drop the deprecated algorithm from the policy entirely.
- Any envelope still using it will fail verification cleanly and
  fall to the dummy KDF path, preserving observational
  equivalence with unknown-user lookups (CWE-203).

## Rollback boundary

You can roll back the policy version *upgrade* — the old
algorithm classes remain present and can verify legacy envelopes.
You **cannot** roll back individual envelopes once a verification
has rehashed them.

## Operator checklist

- [ ] Decide new algorithm + parameters.
- [ ] Increment `policyVersion`; mark old algorithm deprecated.
- [ ] Deploy the new policy.
- [ ] Optionally force `MUST_CHANGE` via the mass helper, with
      `EmergencyPolicyOverride.Reason.ALGORITHM_COMPROMISE`.
- [ ] Track the rehash audit stream until the old-algorithm count
      reaches zero.
- [ ] Drop the deprecated algorithm class from the policy.
- [ ] Post-incident review.

## What the framework does not do

- It does **not** decide when an algorithm is unsafe — that is an
  operator / NIST / vendor judgement.
- It does **not** publish notices.
- It does **not** auto-upgrade parameters on its own — the
  `Pbkdf2ParameterCalibrator` is an opt-in operator tool.
