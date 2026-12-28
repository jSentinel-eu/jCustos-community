# Rollback Boundaries

Status: draft — V00.71.00
CWE: CWE-693 (Protection Mechanism Failure), CWE-1391 (Use of
Weak Credentials)

## Why this document exists

Credential incident response sometimes goes wrong. Operators
reach for "undo" reflexively, and some undo paths in the
credential pipeline are themselves dangerous. This document
lists what is reversible, what is conditionally reversible, and
what is permanently one-way.

## Reversible

| Action                              | How to roll back                                       |
|-------------------------------------|--------------------------------------------------------|
| `EmergencyPolicyOverride` registration | Stop using the override record; no state change resulted from instantiating it. |
| `AbuseDecision.Block` throttle      | Wait for the window to expire, or restart with a tighter window.        |
| Provider downgrade (pin previous version) | Re-pin the affected dependency; SBOM diff verifies the change.    |
| `MUST_CHANGE` status flip           | Operator-issued `CredentialLifecycleService` transition back to `ACTIVE`. Rare; needs an audit-recorded justification. Never for a credential that was `COMPROMISED`: since V00.84.00 `COMPROMISED` cannot return to `ACTIVE` without a new secret (JS-SEC-076, JS-SEC-161) — the transition is refused with `SECRET_ROTATION_REQUIRED`, and the password change refuses with `ResetRequired`, so only a completed reset leads such a credential back to `ACTIVE`. |

## Conditionally reversible

These actions are reversible only within a *window* and only if
no downstream operation has consumed the new state.

| Action                       | Window                                                            |
|------------------------------|-------------------------------------------------------------------|
| Pepper key rotation          | Until **any** credential has been rehashed under the new key. After the first rehash, the old key cannot re-derive the new envelope's HMAC tag. |
| Algorithm deprecation        | Until **any** credential has been rehashed under the new algorithm. |
| Policy version increment     | Until **any** credential has been rehashed under the new policy version. After the first rehash, a node running the previous policy rejects that credential as `INVALID_CREDENTIALS` unless all three hold: it runs jCustos 00.84.30 or later, its policy sets `rejectNewerPolicyVersions(false)` (the default `true` refuses every newer version), and its policy accepts the new algorithm and parameters (a raised iteration count above its maximum, or an algorithm it does not accept, is still refused). Since 00.84.30 (SB25) a refusal for the newer version alone is reported internally as `VERIFICATION_FAILED_NEWER_POLICY_VERSION` with a WARN line naming both versions; a refusal for the parameters remains `VERIFICATION_FAILED_INVALID_PARAMETERS`. Releases up to 00.84.20 refuse every newer envelope. The same applies to the old nodes of a rolling deployment; see the two-stage roll-out in `algorithm-compromise.md`. |
| Token (reset / API key) bulk invalidation | Until the new token issuance has been published. Once a user has obtained a new token, the old digest cannot be restored without re-issuance. |
| Framework downgrade from V00.84.00 | Until V00.84.00 writes the first bcrypt hash — a rehash at login, a new or changed password: its envelope carries `term=1`, which no earlier release can verify (JS-SEC-133), and until the Eclipse-Store storage is first opened and converted to the 00.84.00 layout (`persistence/storage-layout-migrated`), which no earlier release can open (JS-SEC-125). Back up the storage directory before the upgrade. |
| Framework downgrade from V00.85.00 | Until the Eclipse-Store storage is first opened by V00.85.00 while it holds rate-limit buckets: they are converted to the layout of chunks (`persistence/rate-limit-layout-migrated`, SB85), which no earlier release can read. Back up the storage directory before the upgrade. |
| Framework downgrade from V00.86.00 | Until the Eclipse-Store storage holds a table of single-use tokens (ER07-B.3). Opening the storage with V00.86.00 and using it through the deprecated account-lifecycle stores does not create one; the storage stays readable for V00.85.00. A table is created by the first use of the new stores: when `singleUseTokenStore(...)` first works on the purpose of open password-reset or e-mail verification links of the account lifecycle (it moves them out of the earlier table, `persistence/single-use-tokens-adopted`), when it issues a token, or when `resetTokenStore()` issues a reset link. From then on V00.85.00 refuses to open the storage ("Missing runtime type"), because it lacks the stored types; the moved links are no longer in the earlier table either. Back up the storage directory before switching to the new stores. The same holds for TOTP credentials (T2): the first call of `totpCredentialStore()` creates only an empty table, which V00.85.00 still opens; the first credential stored through it adds a type V00.85.00 does not know, and from then on V00.85.00 refuses the storage. Likewise for the security-key and assurance stores (S7): the first call of `webAuthnCredentialStore()`, `securityKeyAccountStateStore()` or `authenticationAssuranceStore()` creates only an empty table; the first key, account state or session assurance stored through them is the one-way step. |

## One-way (no rollback)

These actions cannot be undone. Operators must be certain before
executing them.

- **Pepper key destruction.** Once an HSM key has been
  destroyed (not merely disabled), every envelope produced under
  it is permanently unverifiable. The credential is effectively
  reset to no-password state and the user must re-enrol. During a
  pepper incident keep the old key verify-only until the store scan
  finds no envelope under it - where the hashes may have leaked too,
  only once the affected accounts are `COMPROMISED`;
  `pepper-compromise.md` (step 1, the decision between key alone and
  key with hashes, and step 4) gives the order. Until 00.87.00 that playbook removed the key first
  (SC034).
- **Credential hash deletion** (admin force-reset that overwrites
  the stored envelope). The previous envelope is gone; the user
  must re-enrol through the reset flow.
- **TOTP key destruction** (since V00.86.00). The TOTP secrets are
  stored only sealed with AES-256-GCM (`AesGcmTotpSecretCipher`).
  Once the key a secret was sealed with is destroyed, that secret
  cannot be opened again (`totp/cipher-unknown-key`) and the account
  has to enrol in TOTP again. Rotate by adding a new active key and
  keeping the old one as retired until every secret has been
  re-sealed (`needsReseal`, `TotpCredentialStore.reseal`).
- **Audit log retention purge.** Once an audit retention boundary
  has dropped events, they cannot be recovered. Time-bounded
  incident review must complete before purge.
- **Selector compromise.** Reset / API-key selectors are
  one-shot in the V00.71 design. Once a selector is used or
  marked consumed, the next attempt with the same value will
  fail — by design (CWE-294 / CWE-640).

## Anti-patterns

The following appear safe but are not:

- "Re-upload the database from yesterday." This rolls every CAS
  state back, including legitimate rehashes that happened
  between the backup and the rollback. Users whose credentials
  rehashed in that window will see their fresh envelope
  reverted; a subsequent successful login will rehash them
  again. The audit trail is left inconsistent.
- "Restore the pepper key from the backup." If the backup is
  outside the HSM, it is by definition not the HSM-protected
  key — this is a confidentiality escalation, not a rollback.
- "Disable the abuse detector to clear the queue." Disabling
  the detector lifts the throttle on the legitimate attacker.

## Decision rule

If a recovery step is conditionally reversible or one-way, the
operator must:

1. Confirm a written `EmergencyPolicyOverride` exists for the
   incident, with a window that covers the step: since V00.87.00
   (SL037) `MassCredentialStatusChange.forceAllToStatus` refuses an
   override whose window has ended or not yet begun.
2. Get a second operator sign-off in the incident record. The
   framework carries only the override's `authorisedBy` into the
   audit stream (in `CredentialMassStatusChanged`); the second
   sign-off is recorded outside the framework.
3. Snapshot the audit log up to the present moment before acting.
4. Document the expected post-state and the success criterion.

## What the framework does not enforce

- The framework does not refuse one-way actions.
- The framework does not require multi-operator sign-off.

These are organisational controls. The framework provides the
audit hooks that make those controls auditable; the controls
themselves live in the consuming organisation.
