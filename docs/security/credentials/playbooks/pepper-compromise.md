# Playbook — Pepper Compromise

Status: revised — V00.87.00 (SC034; first draft V00.71.00)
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
- every such attempt logs a WARN line
  `credential/verification-system-failure` with the pepper key id, a
  noise that hides real system failures in the same channel;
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
  the audit event names no key id) and that a freshly written envelope
  carries the new key id (`pepperKeyId()`, read as in the scan of
  step 4).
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
  status change is auditable as part of the same incident.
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
  "No further verifications with the old key id" is never reliably
  reached for dormant accounts. Over the same list of user names the
  mass change receives, read each record and check the key id of its
  envelope:

  ```java
  List<String> stillOld = usernames.stream()
      .filter(name -> credentialStore.findByUsername(name)
          .map(record -> PasswordHashCodec.DEFAULT.decode(record.encodedHash()))
          .flatMap(decoded -> decoded.envelope().pepperKeyId())
          .filter("pepper-old"::equals)
          .isPresent())
      .toList();
  ```

  `decode` throws `PasswordHashFormatException` on a malformed or
  legacy record, so the scan stops at the first one. Count every such
  record as "still old" and deal with it - reset, or re-enrolment -
  before the key is removed; do not skip it to get the scan through.
  Remove the old key only when `stillOld` is empty, or when every
  account left in it has deliberately been sent to the reset flow and
  its owner notified. Do not count with `needsRehash`: it reports
  earlier reasons (`ALGORITHM_DEPRECATED`, `POLICY_VERSION_OUTDATED` and
  others) before `PEPPER_KEY_ROTATED`, so it does not tell which key a
  hash carries.
- The emergency PUK and unused recovery codes are not in the
  credential store: replace them first (step 2). A PUK left under a
  removed key is refused as `emergency/puk-unverifiable` (exit code 5,
  not counted as a wrong PUK); restore the old key read-only or follow
  "PUK lost" in `docs/operations/second-factors.md`.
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
      (`CredentialVerificationSucceeded` audit) and that a freshly
      written envelope carries the new key id (`pepperKeyId()`, as in
      the scan of step 4).
- [ ] Replace the emergency PUK of every tenant and let holders
      regenerate their recovery codes while the old key is still
      readable.
- [ ] (a) Optionally force `MUST_CHANGE` for the affected scope via the
      `MassCredentialStatusChange` helper.
      (b) Start the resets of the accounts shut right after the
      decision.
- [ ] Scan the credential store for envelopes that still carry the old
      key id (step 4).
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
- It does **not** scan the credential store for the old key id — the
  operator runs the scan of step 4.
- It does **not** notify users — notification belongs in the
  consuming application.
