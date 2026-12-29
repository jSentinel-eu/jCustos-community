# Playbook — Pepper Compromise

Status: revised — V00.87.00 (SC034, SL051, SC178; first draft V00.71.00)
CWE: CWE-320 (Key Management Errors), CWE-522 (Insufficiently
Protected Credentials), CWE-778 (Insufficient Logging)

## Trigger

One or more of:

- The pepper-key store / HSM is suspected breached.
- A backup containing the pepper key was exfiltrated or leaked.
- Audit logs show pepper-key access from an unexpected principal.
- A staff member with pepper-key access has departed under
  irregular circumstances.

## Pre-conditions

The deployment uses a `PepperService` implementation that supports
key rotation, that is one that holds a new active key and the old key
side by side. `InMemoryPepperService`, `FilePepperService` and
`KeyStorePepperService` do; an operator-supplied HSM-backed
implementation must (see `../standards/pkcs11-hsm-pepper-key.md`).

## Response

**Do not remove the suspected key at the start.** Where the hashes may
have leaked as well, shut the accounts at the start instead (step 1,
branch (b)). Removing a pepper key before the hashes peppered with it
have been re-encoded or reset is a one-way step for every one of them (see "Pepper key destruction" in
`rollback-boundaries.md`). Up to 00.87.00 step 1 and the checklist of
this playbook told operators to do exactly that (SC034). From the moment
the key is gone, `PepperService.containsKey(keyId)` no longer reports it
(until 00.84: `resolve(keyId)` no longer returned it), and for every
account whose stored hash is peppered with it:

- a sign-in with the right password runs the dummy KDF and is answered
  like a wrong password - `INVALID_CREDENTIALS`, audited as
  `CredentialVerificationFailed` with the internal type
  `VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY`, not "temporarily
  unavailable" - so the caller counts a failed attempt and the
  brute-force lock-out follows after a few of them;
- the attempts log a WARN line
  `credential/verification-system-failure` with the pepper key id:
  since 00.87.00 (SC038) the first one at once and then at most one line
  a minute per pepper key id, with the number suppressed since the
  previous line in `suppressedSinceLastLine` (up to 00.86.00 one line per
  attempt, a noise that hid real system failures in the same channel).
  Counts per account come from the audit event
  `CredentialVerificationFailed`, not from the WARN line;
- nothing is ever re-encoded, because only a successful verification
  yields the password for the new hash;
- the password change refuses the current password
  (`CurrentPasswordRejected`), also under `MUST_CHANGE`;
- the reset flow is the only way back, and its check that the new
  password differs from the stored one (SB22, `SAME_AS_CURRENT`) can no
  longer verify against the old hash: a user may set the possibly
  leaked password again.

`PepperCompromisePlaybookTest` (`jCustos-core`) pins this behaviour for
both branches below; if it fails, this playbook no longer describes the
product.

### 1. Contain and decide (minutes)

- Confirm `JCustosAuditService` is forwarding events to your
  long-term audit sink. Pepper-compromise response writes a
  significant audit volume; the runbook is unusable without it.
- **Precondition (SB19):** the audit events this playbook relies on
  exist only when the login path publishes credential events - until
  00.84.20 nothing in jCustos did. Since 00.84.30 the DX bootstrap
  registers a `CredentialAuditPublisher` over the audit service in
  effect - built by `.audit(...)` or registered through
  `META-INF/services` or `JCustosServiceResolver.setJCustosAuditService(...)`
  - unless `.credentialEvents(false)` is set, and the login code passes
  it to `ConstantCostCredentialCheck.verify(..., publisher, username,
  clientAddress)`. Plausibility check: is the number of
  `CredentialVerificationSucceeded` events of the last 24 hours greater
  than zero? If not, the audit path is broken; follow the rotation by
  the WARN lines instead, and fix the wiring before you read progress
  from the audit stream.
- **Decide which incident you have.** Both branches rotate the same
  way; they differ in what happens to the accounts.
  - **(a) The pepper key leaked on its own; the password hashes are not
    affected.** Re-encoding protects the accounts: an attacker holding
    the old key but not the hashes gains nothing once every hash is
    peppered with the new key. Generate a new key, make it the active
    one and keep the old key **verify-only**, then restart:

    ```java
    // key files, for instance /run/secrets
    FilePepperService.fromDirectory(dir)
        .activeKeyId("pepper-new")
        .retiredKeyId("pepper-old")   // still verifies; needsRehash reports PEPPER_KEY_ROTATED
        .load();

    // PKCS12 file or PKCS#11 token
    KeyStorePepperService.fromPkcs12(path, password)
        .activeAlias("pepper-new")
        .retiredAlias("pepper-old")
        .load();

    // keys supplied by the application
    InMemoryPepperService.builder()
        .addKey("pepper-new", newKey)
        .addKey("pepper-old", oldKey)
        .activeKeyId("pepper-new")
        .build();
    ```

    Every hash not yet re-encoded stays exposed to an offline attack
    should the hash stock leak later. Complete the re-encoding promptly
    (step 3 (a)) and switch to branch (b) at the first sign that the
    hashes are affected too.
  - **(b) The pepper key leaked together with the password hashes, or
    that cannot be ruled out.** Re-encoding protects nothing: the
    attacker cracks the hashes offline and signs in with the password.
    **Shut every affected account first, within these minutes and
    before the restart that loads the new key set.** As long as an
    account is still `ACTIVE` and its old key verifies, an attacker who
    cracked its hash signs in with the right password - and that
    sign-in even re-encodes the hash under the new key, so the
    re-encoding hides the takeover instead of stopping it. Force
    `COMPROMISED` with revocation; the mass change reads and writes
    only the status, so it needs no particular key set:

    ```java
    MassCredentialStatusChange.Report report =
        new MassCredentialStatusChange(credentialStore, auditService, clock)
            .withCredentialChangeListener(revokingListener) // sessions, remember-me, refresh tokens
            .withResetTokenStore(resetTokenStore)           // outstanding reset links
            .forceAllToStatus(usernames, CredentialStatus.COMPROMISED,
                new EmergencyPolicyOverride(incidentId,
                    EmergencyPolicyOverride.Reason.PEPPER_COMPROMISE,
                    now, expiresAt, operator));
    ```

    Check the report before you go on: `changed()` plus
    `alreadyAtTarget()` must cover every user name, a run with
    `stale()` accounts is repeated for them, and every
    `revocationFailures()` is followed up as described in
    `account-takeover.md`. Only then rotate exactly as in branch (a) -
    new key active, old key verify-only - and restart.
    Keep the old key verify-only during the whole reset phase (step
    3 (b)), so that the reset flow recognises and refuses the leaked
    password (SB22, `SAME_AS_CURRENT`). That is safe because a
    `COMPROMISED` credential - and the `RESET_PENDING` it moves to when
    the reset link is issued - admits no sign-in whatever password is
    presented: `CredentialLifecycleService.decide` answers
    `COMPROMISED` with `BlockedPermanent` and `RESET_PENDING` with
    `ResetInProgress`, and `CredentialStatusSignInGate` refuses the
    renewal of remember-me and refresh tokens for both. Remove the key
    only once the resets are complete or a documented deadline has
    passed (step 4).

### 2. Rotate — check the key set (minutes — hours)

- After step 1 the `PepperService` holds the new key as the **active**
  reference and the old key **verify-only** for the rotation window, so
  existing verifications can still re-derive and rehash. Do not
  generate a second new key here.
- Every node of a cluster must load the same key set; a node without the
  old key answers its accounts as described at the top of this section.
- Check that verifications still succeed
  (`CredentialVerificationSucceeded` with `pepperKeyIdPresent=true`;
  no credential audit event names a key id, so the audit stream cannot
  show which key a verification used) and that the rotation took
  effect: `PepperService.activeKeyId()` reports the new id on every
  node, and a `PepperKeyUsageScan` over a few accounts that signed in
  after the restart lists them under the new id
  (`scan(recentlySignedIn, "pepper-new").accountsOnKey()`, see step 4).
  `rehashRequired=true` in `CredentialVerificationSucceeded` shows that
  re-encoding is under way; it says nothing about which key.
- **Emergency PUK (since 00.87.00, SC003).** The PUK of the
  break-glass access (`jcustos-admin emergency-enrolment`) is hashed
  by the same pipeline but used only in an emergency, so it is never
  re-encoded on its own. While the old key is still readable, use
  the PUK of every tenant once ("PUK suspected to be known" in
  `docs/operations/second-factors.md`: run the emergency enrolment,
  let the link expire, store the replacement PUK); the replacement
  is hashed under the new key. Recovery codes are re-hashed only
  when they are regenerated: have their holders regenerate them in
  the same window. In branch (b) do this in any case: the PUK hashes
  leaked with the rest.
- In branch (b) the accounts have been `COMPROMISED` since step 1;
  this step and the PUK replacement run while they admit no sign-in.
  Branch (b) continues with step 3 (b).

### 3. Re-encode or reset (hours — days)

Which half of this step applies follows from the decision in step 1.

#### 3 (a) Pepper key leaked on its own: re-encode

The credential pipeline already supports transparent re-encoding:

- On every successful verification, `RehashDecisionEngine` emits
  `RehashDecision.Required(RehashReason.PEPPER_KEY_ROTATED)`.
- The change-flow callers re-hash with the new active pepper key
  and CAS-update the store.

For deployments that cannot wait for organic re-encoding (large
user base, idle accounts):

- Use `MassCredentialStatusChange.forceAllToStatus(...,
  CredentialStatus.MUST_CHANGE, override)` to mark every account
  as needing a credential refresh. This works only while the old key
  is still verify-only: the owner signs in with the current password
  and changes it.
- The override record carries
  `EmergencyPolicyOverride.Reason.PEPPER_COMPROMISE` so every
  status change is auditable as part of the same incident. Its window
  has to cover the run - an expired override is refused (since
  V00.87.00, SL037) - and the run's `CredentialMassStatusChanged`
  records the operator who authorised it and the window.
- Since V00.84.00 a failing audit sink no longer stops the run
  (JS-SEC-077): the helper goes on with the remaining accounts, and
  the returned `Report.auditFailures()` counts the status changes
  whose audit event was lost. A non-zero count means the incident
  record has to be completed from the report, not from the audit
  stream.
- `MUST_CHANGE` revokes nothing: sessions and tokens stay valid,
  and the owner signs in to change the password.

#### 3 (b) Pepper key leaked with the hashes: reset

- The accounts were shut in step 1: `MassCredentialStatusChange.forceAllToStatus(...,
  CredentialStatus.COMPROMISED, override)` with
  `EmergencyPolicyOverride.Reason.PEPPER_COMPROMISE`, together with the
  revocation of sessions, remember-me and refresh tokens and reset links
  (`withCredentialChangeListener(...)` and `withResetTokenStore(...)`,
  since V00.84.30; `Report.revocationFailures()` counts the accounts
  where it failed, see `account-takeover.md`). If that has not happened
  yet, do it now, before anything else in this step - and before any
  node loads the old key again.
- Start the reset flow for the accounts. The reset writes the new
  password under the new active key, and - because the old key is
  still verify-only - refuses a new password equal to the leaked one
  (`PasswordResetRejected` with `SAME_AS_CURRENT`).
- Plan the reset capacity and the notification of users before the
  mass change; notification belongs in the consuming application.

### 4. Decommission the old key (after the store scan is clean)

- **Criterion: a scan of the credential store, not the audit stream.**
  No credential audit event carries a pepper key id, and "no further
  verifications with the old key id" would be reached too early anyway:
  dormant accounts never sign in and stay under the old key. Since
  00.87.00 (SC178) `PepperKeyUsageScan` reads the record of every user
  name - the same list the mass change receives - and decodes the key
  id of its envelope:

  ```java
  PepperKeyUsageScan.Report report =
      new PepperKeyUsageScan(credentialStore).scan(usernames, "pepper-old");
  // report.toString(): counts only - onKey, onOtherKey, unpeppered, notFound, undecodable
  ```

  `report.accountsOnKey()` lists the accounts still under the old key;
  hand exactly these to `forceAllToStatus(...)` (`MUST_CHANGE` in branch
  (a), the reset in branch (b)). A malformed or legacy record does not
  stop the scan: it is counted in `undecodable()` and listed in
  `accountsUndecodable()`. Treat each such record as "still old" and
  deal with it - reset, or re-enrolment - before the key is removed.
  Remove the old key only when `report.clean()` holds (no record on the
  key, none undecodable), or when every account left has deliberately
  been sent to the reset flow and its owner notified. The scan only
  reads; a failure of the store is not caught, so an interrupted scan
  never looks clean.
- **Do not count progress by rehash reason.** Neither `needsRehash` nor
  the `CredentialRehashed` events tell which key a hash carries:
  `RehashDecisionEngine` reports one dominant reason and checks
  `PEPPER_KEY_ROTATED` last, after `ALGORITHM_DEPRECATED`,
  `POLICY_VERSION_OUTDATED`, `PARAMETERS_OUTDATED` and the provider
  hint. A rehash that was due for one of those reasons as well moved the
  account off the old key but is reported under the other reason, so a
  count of `PEPPER_KEY_ROTATED` events understates the progress. Measure
  it with the scan.
- The emergency PUK and unused recovery codes are not in the
  credential store: replace them first (step 2). A PUK left under a
  removed key is refused as `emergency/puk-unverifiable` (exit code 5,
  not counted as a wrong PUK); restore the old key read-only or follow
  "PUK lost" in `docs/operations/second-factors.md`.
- **The password history is not in the credential store either.** With
  `withPasswordHistory(...)` on the password change or the reset,
  `PasswordHistoryService.check` verifies every retained entry through
  the same pipeline, and history entries are never re-encoded. An entry
  under a removed key (or one the policy refuses, see below) is not a
  mismatch: the history check becomes indeterminate, the password change
  answers `VerificationUnavailable` and the reset
  `PasswordResetRejected` with `UNAVAILABLE` - for an account whose
  stored hash is already under the new key, too, and for the reset this
  playbook sends accounts to. The entry never ages out, because no new
  password can be recorded. Scan the history store as well, over the
  same user names (`historyStore.recent(name, policy.retainLast())`,
  then `decode(entry.encodedHash()).envelope().pepperKeyId()` as above),
  and purge the entries under the old key in the backing storage of the
  store before the key is removed - `PasswordHistoryStore` has no delete
  method, and `InMemoryPasswordHistoryStore` loses its entries on a
  restart. Purging gives up the reuse check against those passwords;
  that is the price of removing the key.
- Then remove the old key from the key source and, where it lives in an
  HSM, disable it there. Every account still under it is from now on in
  the state described at the top of this section: answered as
  `INVALID_CREDENTIALS`, counted as a failed attempt, logged at WARN,
  no password change, no reuse check in the reset. The dummy KDF
  preserves observational equivalence to unknown-user lookups
  (CWE-203). Destroying the key material is a one-way step
  (`rollback-boundaries.md`, "Pepper key destruction").
- Archive the old key id and the rotation timestamps in the
  incident record. Do **not** archive the key material.
- **Refusing the old key without destroying it (since 00.87.00,
  SL051).** Instead of removing the old key at once, a policy built
  with `acceptPepperKeyId("pepper-new")` refuses every stored hash that
  names any other key id - like a wrong password, reported internally
  as `VERIFICATION_FAILED_PEPPER_KEY_NOT_ACCEPTED` - while the key
  material stays in the key source. For the accounts concerned this has
  the same consequences as the removal described above (no sign-in, no
  password change, no reuse check in the reset), but it can be undone by
  dropping the restriction. The pipeline refuses a policy whose accepted
  key ids do not contain the active key. The restriction refuses
  password-history entries and emergency PUKs under the old key in the
  same way: scan and purge the history store as described above before
  switching it on, or every account with such an entry can no longer
  change or reset its password.

## Making the pepper mandatory (since 00.87.00, SL051)

Without a setting in the policy the stored envelope decides whether the
pepper applies: a hash without a pepper key id verifies as a plain KDF
hash even while a pepper is active, and is reported for a rehash
(`PEPPER_KEY_ROTATED`). That keeps hashes written before the pepper was
introduced working, but it also means that anyone who can write to the
credential store without holding the pepper key can plant a hash
without a pepper for a password of their choice. Close that path once
the stock is migrated:

1. **Introduce the pepper.** Load the key set and wire the pepper into
   the pipeline; new and rehashed hashes carry the active key id.
2. **Migrate the stock.** Every successful sign-in re-encodes its hash
   under the pepper. For dormant accounts, scan the credential store as
   in step 4 for envelopes without a pepper key id
   (`decoded.envelope().pepperKeyId().isEmpty()`) and force `MUST_CHANGE`
   or the reset flow for them. Replace the emergency PUKs (step 2): a PUK
   hashed before the pepper was introduced carries none. With
   `withPasswordHistory(...)`, scan the password-history store too
   (`historyStore.recent(name, policy.retainLast())`, the same
   `pepperKeyId().isEmpty()` test on each `entry.encodedHash()`): history
   entries are never re-encoded, neither by a sign-in nor by a reset, so
   every entry written before the pepper stays without one. Purge those
   entries in the backing storage of the store (the SPI has no delete
   method) before step 3, accepting that the reuse check no longer knows
   those passwords.
3. **Switch the pepper to mandatory.** Build the policy with
   `requirePepper(true)` (`DefaultPasswordHashPolicy.Builder`, or
   `pepperRequired()` in an own `PasswordHashPolicy`). From then on a
   stored hash without a pepper is refused like a wrong password,
   reported internally as `VERIFICATION_FAILED_PEPPER_REQUIRED` with a
   WARN line `credential/verification-system-failure`, and an emergency
   PUK without one is reported as unverifiable. A password-history entry
   without one is refused too, which makes the history check
   indeterminate: the password change of that account answers
   `VerificationUnavailable`, its reset `PasswordResetRejected` with
   `UNAVAILABLE` - the forced reset of step 2 included - and the entry
   never ages out, because no new password can be recorded. Switch the
   setting on only once the scans of the credential store, the emergency
   PUKs and the history store are all clean. The pipeline refuses the
   policy at construction when the pepper service has no active key.
   DX applications build the pipeline with
   `BouncyCastleHashingServices.modern(policy, limiter, pepper)` or
   `PasswordHashingServices.defaults(policy, limiter, pepper)` and hand
   it over with `.hashing(...)`; `.pepper(...)` with `.modern()` or
   `.pbkdf2Defaults()` uses the shipped policies, which do not require
   the pepper.
4. **After a rotation,** restrict the accepted key ids
   (`acceptPepperKeyId(...)`) as described in step 4 once the old key
   is to be refused - again only after the credential store, the
   emergency PUKs and the password history carry no hash under the old
   key.

The setting is a policy change, not a key operation: switching it off
again restores the previous behaviour.

## Rollback boundary

You cannot roll back the **rotation** itself — once rehashing has
re-encoded credentials under the new key, the old key cannot decode
them. Rollback is only meaningful in the narrow window before any
account has been rehashed.

Restoring the old key **verify-only** is not a rollback and stays
possible as long as the key material exists. An operator who removed
the key at the start of an incident (the order this playbook gave until
00.87.00) can load it again as `retiredKeyId` / `retiredAlias` next to
the new active key. What follows depends on the branch of step 1:

- **(a) Key alone:** load it again; re-encoding, `MUST_CHANGE`, the
  password change and the reuse check of the reset work again from then
  on.
- **(b) Key with the hashes, or not ruled out:** the removed key is what
  currently keeps an attacker with a cracked hash out. First force
  `COMPROMISED` with revocation for every account under the old key, as
  in step 1 (b), and check the report; only then load the key again, and
  only for the reuse check of the reset. Loading it before the accounts
  are `COMPROMISED` lets every cracked password sign in again.

## Operator checklist

- [ ] Confirm the audit sink and the SB19 plausibility check.
- [ ] Decide the incident: (a) pepper key alone, or (b) pepper key
      together with the password hashes (or not ruled out).
- [ ] (b) only, at once and before any restart: force `COMPROMISED`
      with revocation (`withCredentialChangeListener`,
      `withResetTokenStore`) for every affected account and check the
      report (`changed`, `alreadyAtTarget`, `stale`,
      `revocationFailures`).
- [ ] Generate the new pepper key inside the HSM / pepper store.
- [ ] Load the new key as active and keep the old key verify-only
      (`retiredKeyId` / `retiredAlias`, or both keys in
      `InMemoryPepperService`); restart every node with the same key
      set. Do **not** remove the old key yet.
- [ ] Verify that new verifications carry `pepperKeyIdPresent=true`
      (`CredentialVerificationSucceeded` audit - it names no key id),
      that `PepperService.activeKeyId()` reports the new id on every
      node, and that `PepperKeyUsageScan` lists a sample of accounts
      signed in after the restart under the new id (step 2).
- [ ] Replace the emergency PUK of every tenant and let holders
      regenerate their recovery codes while the old key is still
      readable.
- [ ] (a) Optionally force `MUST_CHANGE` for the affected scope via the
      `MassCredentialStatusChange` helper.
      (b) Start the resets of the accounts shut right after the
      decision.
- [ ] Scan the credential store with `PepperKeyUsageScan` for envelopes
      that still carry the old key id; follow up `accountsOnKey()` and
      `accountsUndecodable()` until `clean()` holds (step 4). Do not
      read the progress from `CredentialRehashed` reasons.
- [ ] With `withPasswordHistory(...)`: scan the password-history store
      for entries under the old key id and purge them (step 4); they
      are never re-encoded and otherwise block password change and
      reset of the account.
- [ ] Only then remove the old key, knowing that every account still
      under it can no longer sign in, change its password or have its
      old password recognised in the reset.
- [ ] File post-incident review using
      `audit-review-checklist.md`.

## What the framework does not do

- It does **not** detect pepper-key compromise — that is an HSM /
  audit-pipeline concern.
- It does **not** automatically force MUST_CHANGE or COMPROMISED — the
  operator invokes the mass-change helper explicitly.
- It does **not** scan the credential store on its own — the operator
  runs `PepperKeyUsageScan` (step 4) over the user names, which the
  `CredentialStore` contract cannot enumerate.
- It does **not** record a pepper key id in any audit event —
  `CredentialVerificationSucceeded` carries `pepperKeyIdPresent` only.
- It does **not** notify users — notification belongs in the
  consuming application.
