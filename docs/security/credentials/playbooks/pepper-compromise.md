# Playbook — Pepper Compromise

Status: draft — V00.71.00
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
key rotation. The default `InMemoryPepperService` does; an
operator-supplied HSM-backed implementation must (see
`../standards/pkcs11-hsm-pepper-key.md`).

## Response

### 1. Contain (minutes)

- Remove the suspected pepper key from the key source (PKCS12 file,
  key store or key file directory) and restart with a new active key.
  From this point `PepperService.containsKey(keyId)` no longer reports
  the old key (until 00.84: `resolve(keyId)` no longer returned it):
  verifications of hashes peppered with it fall back to the
  dummy KDF, are answered like a wrong password and are audited as
  `CredentialVerificationFailed` with the internal type
  `VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY`; the pipeline also logs each
  one at WARN as `credential/verification-system-failure` with the
  pepper key id.
- **Precondition (SB19):** that audit event exists only when the login
  path publishes credential events - until 00.84.20 nothing in jCustos
  did. Since 00.84.30 the DX bootstrap registers a
  `CredentialAuditPublisher` over the audit service in effect - built by
  `.audit(...)` or registered through `META-INF/services` or
  `JCustosServiceResolver.setJCustosAuditService(...)` - unless
  `.credentialEvents(false)` is set, and the login code passes it to
  `ConstantCostCredentialCheck.verify(..., publisher, username,
  clientAddress)`. Plausibility check: is the number of
  `CredentialVerificationSucceeded` events of the last 24 hours greater
  than zero? If not, the audit path is broken; follow the rotation by
  the WARN lines instead, and fix the wiring before you read progress
  from the audit stream.
- Confirm `JCustosAuditService` is forwarding events to your
  long-term audit sink. Pepper-compromise response writes a
  significant audit volume; the runbook is unusable without it.

### 2. Rotate (minutes — hours)

- Generate a new pepper key inside the HSM / pepper store.
- Update the `PepperService` configuration so the new key becomes
  the **active** reference.
- The old key remains available **read-only** for the rotation
  window so existing verifications can still re-derive and rehash.
- **Emergency PUK (since 00.87.00, SC003).** The PUK of the
  break-glass access (`jcustos-admin emergency-enrolment`) is hashed
  by the same pipeline but used only in an emergency, so it is never
  re-encoded on its own. While the old key is still readable, use
  the PUK of every tenant once ("PUK suspected to be known" in
  `docs/operations/second-factors.md`: run the emergency enrolment,
  let the link expire, store the replacement PUK); the replacement
  is hashed under the new key. Recovery codes are re-hashed only
  when they are regenerated: have their holders regenerate them in
  the same window.

### 3. Re-encode (hours — days)

The credential pipeline already supports transparent re-encoding:

- On every successful verification, `RehashDecisionEngine` emits
  `RehashDecision.Required(RehashReason.PEPPER_KEY_ROTATED)`.
- The change-flow callers re-hash with the new active pepper key
  and CAS-update the store.

For deployments that cannot wait for organic re-encoding (large
user base, idle accounts):

- Use `MassCredentialStatusChange.forceAllToStatus(...,
  CredentialStatus.MUST_CHANGE, override)` to mark every account
  as needing a credential refresh.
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
  and the owner signs in to change the password. If the pepper was
  compromised together with the password hashes and accounts may
  already be taken over, shut them with `COMPROMISED` instead and
  revoke their sessions, remember-me and refresh tokens and reset
  links as described in `account-takeover.md` (since V00.84.30 the
  helper does that with `withCredentialChangeListener(...)` and
  `withResetTokenStore(...)`; `Report.revocationFailures()` counts
  the accounts where it failed).

### 4. Decommission the old key (after re-encoding completes)

- Wait until audit shows no further verifications using the old
  pepper key id. The emergency PUK and unused recovery codes never
  show up in that evaluation: replace them first (step 2). A PUK
  left under a removed key is refused as
  `emergency/puk-unverifiable` (exit code 5, not counted as a wrong
  PUK); restore the old key read-only or follow "PUK lost" in
  `docs/operations/second-factors.md`.
- Disable the old key entirely in the HSM. Verifications that still
  reference it after this point are guaranteed to fail — the dummy
  KDF preserves observational equivalence to unknown-user lookups
  (CWE-203).
- Archive the old key id and the rotation timestamps in the
  incident record. Do **not** archive the key material.

## Rollback boundary

You cannot roll back the **rotation** itself — once rehashing has
re-encoded credentials under the new key, the old key cannot decode
them. Rollback is only meaningful in the narrow window before any
account has been rehashed.

## Operator checklist

- [ ] Disable suspected pepper key.
- [ ] Generate new pepper key inside the HSM.
- [ ] Update `PepperService` active reference.
- [ ] Verify that new verifications carry `pepperKeyIdPresent=true`
      with the new id (`CredentialVerificationSucceeded` audit).
- [ ] (Optional) Force MUST_CHANGE for affected scope via the
      `MassCredentialStatusChange` helper.
- [ ] Replace the emergency PUK of every tenant and let holders
      regenerate their recovery codes while the old key is still
      readable.
- [ ] Decommission old key after re-encoding completes.
- [ ] File post-incident review using
      `audit-review-checklist.md`.

## What the framework does not do

- It does **not** detect pepper-key compromise — that is an HSM /
  audit-pipeline concern.
- It does **not** automatically force MUST_CHANGE — the operator
  invokes the mass-change helper explicitly.
- It does **not** notify users — notification belongs in the
  consuming application.
