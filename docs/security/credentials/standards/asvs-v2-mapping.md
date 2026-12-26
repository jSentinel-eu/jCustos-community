# OWASP ASVS V2 — Authentication Mapping

Status: draft — V00.71.00, updated for V00.86.00 (V2.2, V2.6,
V2.8, V2.9)
Source: OWASP ASVS 4.0.3 / V2 (Authentication Verification
Requirements)

## How to read this table

Each row links an ASVS requirement to:

- the framework features that contribute to it (PWH IDs from
  `Konzept-V00.71.00.md` and the feature list; MFA IDs of
  V00.86.00 in `traceability-matrix.md`, section MFA),
- the implementation status,
- and pointers to tests / docs.

Status legend:

| Symbol | Meaning                                                         |
|:------:|-----------------------------------------------------------------|
|  ✅   | Implemented and tested (V00.71.00 unless a release is named).    |
|  ⚙️   | Operator action required — framework provides the hook only.  |
|  📄   | Documentation-only deliverable.                                 |
|  ❌   | Out of scope or deferred — see `gaps.md`.                       |

The table is not a certification statement. It documents how the
framework supports an operator's ASVS effort; meeting the
requirements is a deployment-level concern.

## V2.1 Password Security Requirements

| ASVS req. | Summary                                                         | Status | Maps to | Notes |
|----------:|------------------------------------------------------------------|:------:|---------|-------|
| 2.1.1     | Min 12 characters                                                | ✅ | PWH-B1 / PasswordInputPolicy | `PasswordInputPolicy.asvsLevel1()`, which `defaults()` returns, enforces 12 code points (since 00.87.00; 8 before). |
| 2.1.2     | Max ≥ 128 characters                                             | ✅ | PWH-B1 | Defaults to 1024-char max. |
| 2.1.3     | Truncation disallowed                                            | ✅ | PWH-A4 / PasswordNormalizer | Nothing is truncated; bcrypt refuses more than 71 UTF-8 bytes before any KDF run (SL032). NFKC can change the length, so the length is checked on the normalised form. |
| 2.1.4     | Allow all printable Unicode                                      | ✅ | PWH-A4 | NFKC normalisation, applied before hashing and verifying since 00.87.00 (SL045). |
| 2.1.5     | Account password change supported                                | ✅ | PWH-C2 / PasswordChangeService | Atomic, re-auth required. |
| 2.1.6     | Compromised password check on set / change                        | ✅ | PWH-F1…F6 | Local blocklist + optional HIBP module. |
| 2.1.7     | Compromised check uses k-anonymity                                | ✅ | PWH-F3 | `jSentinel-credentials-hibp` uses SHA-1 5-char prefix. |
| 2.1.8     | Password strength feedback                                        | ⚙️ | PWH-F2 | SPI present; estimator selection is operator's. |
| 2.1.9     | No composition rules                                              | ✅ | PWH-B1 | Default policy has no composition rule. |
| 2.1.10    | No periodic forced rotation                                       | ⚙️ | PWH-C5 | Framework does not schedule rotation; operator opt-in. |
| 2.1.11    | Paste allowed (browser concern)                                   | ⚙️ | n/a | UI layer. |
| 2.1.12    | Show / hide toggle                                                | ⚙️ | n/a | UI layer. |

## V2.2 General Authenticator Requirements

| ASVS req. | Summary                                                         | Status | Maps to | Notes |
|----------:|------------------------------------------------------------------|:------:|---------|-------|
| 2.2.1     | Anti-automation / lockout (CWE-307)                              | ✅ | PWH-K1 / AbuseDetectionService + InMemoryAbuseDetectionService | Sliding-window, per-username + per-IP. |
| 2.2.2     | Notify on lockout                                                | ⚙️ | PWH-K1 | Audit event published; notification is operator's. |
| 2.2.3     | Notify after updates to authentication details                    | ⚙️ | PWH-G1, MFA-S9 | Password history hook present (`PasswordHistoryService`). Since V00.86.00 key, TOTP and recovery-code changes are audited and, with a configured `JCustosNotificationSender`, notified (open point 16; finding `webauthn/requiring-role-without-notification-sender` without one). |
| 2.2.4     | Impersonation resistance against phishing                         | ✅ V00.86.00 / ⚙️ | MFA-S1, MFA-S4b, MFA-S10a | Security keys and passkeys check origin and RP ID hash against the configured relying party. Which roles must use them is the operator's policy (`SecurityKeyRequirement`); TOTP and recovery codes are not phishing-resistant. |
| 2.2.5     | Centralised authenticator validation                             | ✅ | PWH-A1 / PasswordHashingService | Single facade. |
| 2.2.6     | Replay resistance (OTP devices, cryptographic authenticators, look-up codes) | ✅ V00.86.00 | MFA-S1, MFA-T1, MFA-S8 | Single-use, bound challenges with signature counter; TOTP accepted only for a step after the last accepted one; recovery codes consumed atomically. |
| 2.2.7     | Intent to authenticate (OTP entry, button press on a FIDO key)    | ✅ V00.86.00 | MFA-S1, MFA-T1 | User presence (UP) is required for every assertion; TOTP needs the code typed in. Intent confirmation for business operations stays with the application (`requireFreshProof` step-up, MFA-S5a). |

## V2.3 Authenticator Lifecycle

| ASVS req. | Summary                                                         | Status | Maps to | Notes |
|----------:|------------------------------------------------------------------|:------:|---------|-------|
| 2.3.1     | System-generated initial password is single-use                  | ✅ | PWH-C5 | `CredentialStatus.MUST_CHANGE` enforced; the new secret must differ from the current one (since 00.84.30, SB22): `PasswordChangeService` answers `NewPasswordRejected(SAME_AS_CURRENT)`, `PasswordResetService` fails the consume. |
| 2.3.2     | Time-limited initial password                                    | ⚙️ | PWH-C5 | Window is operator-configurable. |
| 2.3.3     | Renewal / replacement guarantees                                  | ✅ | PWH-C3 / PasswordResetService | Selector/verifier, single-use. |

## V2.4 Credential Storage

| ASVS req. | Summary                                                         | Status | Maps to | Notes |
|----------:|------------------------------------------------------------------|:------:|---------|-------|
| 2.4.1     | Pepper required                                                  | ✅ | PWH-E1 / PepperService | HMAC-SHA-256 post-KDF. |
| 2.4.2     | Argon2id with operator-tunable parameters                        | ✅ | PWH-D2 | `jSentinel-crypto-bc` opt-in. |
| 2.4.3     | bcrypt as fallback                                               | ✅ | PWH-D3 | `jSentinel-crypto-bc`. |
| 2.4.4     | PBKDF2 if FIPS required                                          | ✅ | PWH-D1 | Default JDK-only. |
| 2.4.5     | scrypt allowed                                                    | ✅ | PWH-D4 | `jSentinel-crypto-bc`. |

## V2.5 Credential Recovery

| ASVS req. | Summary                                                         | Status | Maps to | Notes |
|----------:|------------------------------------------------------------------|:------:|---------|-------|
| 2.5.1     | Initial / reset password must be changed                         | ✅ | PWH-C5 | `MUST_CHANGE`; a change or reset that writes the current secret again is refused (since 00.84.30, SB22). |
| 2.5.2     | Forgotten password mechanism is one-step                         | ✅ | PWH-C3 | `PasswordResetService`. |
| 2.5.3     | Recovery does not reveal password                                | ✅ | PWH-C4 | Tokens are selector/verifier, never plain. |
| 2.5.4     | Default / well-known accounts not enabled                        | ⚙️ | n/a | Operator scope. |
| 2.5.5     | Recovery uses out-of-band channel                                | ⚙️ | n/a | Operator scope. |
| 2.5.6     | Recovery does not require shared secret answers                  | ✅ | n/a | Framework provides none. |
| 2.5.7     | Recovery URL is single-use, short-lived                          | ✅ | PWH-C4 | Configurable TTL; CAS consumption. |

## V2.6 Look-up Secret Verifier (recovery codes, since V00.86.00)

| ASVS req. | Summary                                                         | Status | Maps to | Notes |
|----------:|------------------------------------------------------------------|:------:|---------|-------|
| 2.6.1     | Look-up secrets usable only once                                  | ✅ | MFA-S8, MFA-ER07-B.1 | Atomic `claim` on the single-use token core; a new generation retires the old one (`RETIRE_ON_ISSUE`). |
| 2.6.2     | Sufficient randomness, or salted and hashed with an approved one-way function | ✅ | MFA-S8 | 16 Crockford Base32 characters (about 80 bits) from `SecureRandom`, hashed with the password pipeline (salted KDF and pepper). |
| 2.6.3     | Resistant to offline attacks                                      | ✅ | MFA-S8 | KDF with cost floor; one KDF run per check, a dummy run for an unknown selector; not offered to roles with a hardware requirement (WebAuthn-5). |

## V2.7 Out-of-Band Verifier

Not in scope. No SMS, e-mail or push OTP is offered (V00.86.00
included). Tracked in `gaps.md`.

## V2.8 One-Time Verifier (TOTP, since V00.86.00)

| ASVS req. | Summary                                                         | Status | Maps to | Notes |
|----------:|------------------------------------------------------------------|:------:|---------|-------|
| 2.8.1     | Time-based OTPs have a defined lifetime                           | ✅ | MFA-T1 | 30-second step, window ±1 step (±30 s), fixed in `TotpParameters`; a window of ±2 cannot be configured. |
| 2.8.2     | Symmetric keys used to verify OTPs are highly protected           | ✅ / ⚙️ | MFA-T2 | Secrets sealed with AES-256-GCM, associated data bind tenant, account and enrolment; the sealing key comes from an owner-only key directory (decision TOTP-3 a). Keeping the key apart from the storage is the operator's (`docs/operations/second-factors.md`); a PKCS#11 key is a later stage. |
| 2.8.3     | Approved cryptographic algorithms                                 | ✅ | MFA-T1 | RFC 6238 over JCA `HmacSHA1`/`HmacSHA256`/`HmacSHA512`, no third-party library; secrets of at least 16 bytes from `SecureRandom`. |
| 2.8.4     | A time-based OTP can be used only once within the validity period | ✅ | MFA-T1, MFA-T2 | Accepted only for a step after `lastAcceptedStep`, stored by compare-and-set; the same code twice, or an older window code after a newer one, is refused. |
| 2.8.5     | A re-used OTP is logged and rejected, with a notification to the holder | ✅ / ⚙️ | MFA-T3 | Refused as `totp/replay`, counted against the TOTP path and audited (`TotpRejected`); the notification of the holder needs a `JCustosNotificationSender`. |
| 2.8.6     | A physical OTP generator can be revoked                           | ✅ | MFA-T3 | Holder removal and administrative reset (`TotpAdministration.reset`, four-eyes rule, fresh proof, reason) remove the credential and notify the `CredentialChangeListener` (`TOTP_RESET`). Since 00.87.00 (SC009) the reset requires the listener and fails closed: without one it is refused, a failed revocation reports `Unavailable`, and the step-up assurances of the account are removed, so the sessions and tokens obtained with the revoked generator end. |
| 2.8.7     | Biometric authenticators only as secondary factor                 | ⚙️ | n/a | jCustos verifies no biometrics itself; a key's user verification (PIN or biometric) is reported by the authenticator. |

## V2.9 Cryptographic Verifier (WebAuthn / FIDO2, since V00.86.00)

| ASVS req. | Summary                                                         | Status | Maps to | Notes |
|----------:|------------------------------------------------------------------|:------:|---------|-------|
| 2.9.1     | Cryptographic keys used in verification are stored securely       | ✅ | MFA-S1, MFA-S7 | The verifier stores only public keys; private keys stay in the authenticator. Attested hardware (`AcceptedKeyClass.AttestedHardware`, BE = 0, trust anchor and AAGUID allow list) for roles that require it. |
| 2.9.2     | Challenge nonce of at least 64 bits, statistically unique         | ✅ | MFA-S1, MFA-S2b | 32-byte challenge from `SecureRandom`, single use, bound to ceremony kind, session or transaction, account and RP ID, 2-minute lifetime. |
| 2.9.3     | Approved cryptographic algorithms                                 | ✅ | MFA-S1 | Signature verification by webauthn4j 0.32.0 (the relying party offers ES256, EdDSA and RS256, in that order); `android-safetynet` refused, `fido-u2f` refused for attested hardware. |

## V2.10 Service Authentication (machine-to-machine)

| ASVS req. | Summary                                                         | Status | Maps to | Notes |
|----------:|------------------------------------------------------------------|:------:|---------|-------|
| 2.10.1    | Service accounts cannot use user-style passwords                 | ✅ | PWH-T1 | API keys (selector/verifier) are first-class. |
| 2.10.2    | Service credentials rotated periodically                         | ⚙️ | PWH-T2 | Hook available; cadence is operator's. |
| 2.10.3    | Service credentials stored hashed                                | ✅ | PWH-T1 | `TokenDigestService` SHA-256. |

## Maintenance

When a new feature ID (PWH-x) is added to the implementation
plan, its row here is updated. Removing a feature triggers a row
flip to ❌ and an entry in `gaps.md`.
