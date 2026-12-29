# OWASP ASVS V2 — Authentication Mapping

Status: V00.71.00, updated for V00.86.00 (V2.2, V2.6, V2.8, V2.9);
re-derived from ASVS 4.0.3 in V00.87.00 (SC170, SC171)
Source: OWASP ASVS 4.0.3 / V2 (Authentication Verification
Requirements), tag `v4.0.3`, `0x11-V2-Authentication.md`

## How to read this table

Each row links an ASVS requirement to:

- the framework features that contribute to it (PWH IDs from
  `Konzept-V00.71.00.md` and the feature list; MFA IDs of
  V00.86.00 in `traceability-matrix.md`, section MFA),
- the implementation status,
- and pointers to tests / docs.

The number and the summary of each row are taken from the ASVS
4.0.3 text, shortened; the status is assessed against the code and
the defaults the framework ships. Up to V00.86.00 several rows of
V2.1, V2.2, V2.3, V2.4, V2.5 and V2.10 carried the text of another
requirement under their number; V00.87.00 rebuilt them (SC170).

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
| 2.1.1     | User-set passwords are at least 12 characters                     | ✅ | PWH-B1 / PasswordInputPolicy | `PasswordInputPolicy.asvsLevel1()`, which `defaults()` returns, enforces 12 code points (since 00.87.00; 8 before). The policy applies where the change and reset services and the application's registration validate with it. |
| 2.1.2     | Passwords of at least 64 characters permitted, more than 128 denied | ⚙️ | PWH-B1 / PasswordInputPolicy | `defaults()` permits up to 1024 UTF-16 code units and so meets only the first half: longer passwords are not denied (a deliberate deviation, NIST SP 800-63B permits long passphrases; `gaps.md`). `PasswordInputPolicy.asvsWithUpperBound()` (since 00.87.00) denies more than 128. |
| 2.1.3     | Password truncation is not performed                              | ✅ | PWH-A4 / PasswordNormalizer | Nothing is truncated; bcrypt refuses more than 71 UTF-8 bytes before any KDF run (SL032). NFKC can change the length, so the length is checked on the normalised form. Consecutive spaces are kept, not collapsed. |
| 2.1.4     | Any printable Unicode character is permitted                      | ✅ | PWH-A4 | NFKC normalisation, applied before hashing and verifying since 00.87.00 (SL045). |
| 2.1.5     | Users can change their password                                   | ✅ | PWH-C2 / PasswordChangeService | Atomic, re-auth required. |
| 2.1.6     | Password change requires the current and the new password         | ✅ | PWH-C2 / PasswordChangeService | The change command carries the current password, which is verified before the new one is accepted; a wrong current password costs the same KDF run as an unknown account (`verifyAgainstNothing`). |
| 2.1.7     | Passwords set at registration, login and change are checked against breached passwords | ❌ | PWH-F1…F6 | Checked when a password is set, changed or reset (`CompromisedPasswordScreen` in `PasswordChangeService` and `PasswordResetService`); registration is covered where the application calls the same screen. **Not checked at login**: `CompromisedPasswordPolicy.checkOnLogin` has no effect and is deprecated for removal since 00.87.00 (SL035), a policy that sets it logs `credential/compromised-check-on-login-not-supported`. Local blocklist plus optional `jCustos-credentials-hibp`, which sends only the 5-character SHA-1 prefix (k-anonymity). `gaps.md`. |
| 2.1.8     | A password strength meter is provided                             | ⚙️ | PWH-F2 | SPI present; estimator selection is operator's. |
| 2.1.9     | No password composition rules                                     | ✅ | PWH-B1 | Default policy has no composition rule. |
| 2.1.10    | No periodic rotation or password history requirements             | ⚙️ | PWH-C5, PWH-G1 | Framework does not schedule rotation. Password history (`withPasswordHistory`) is opt-in; switching it on is a deviation from this requirement and the operator's choice. |
| 2.1.11    | Paste, browser password helpers and password managers permitted   | ⚙️ | n/a | UI layer. |
| 2.1.12    | The user can view the masked password or the last typed character | ⚙️ | n/a | UI layer. |

## V2.2 General Authenticator Requirements

| ASVS req. | Summary                                                         | Status | Maps to | Notes |
|----------:|------------------------------------------------------------------|:------:|---------|-------|
| 2.2.1     | Anti-automation against credential testing, brute force and lockout attacks (CWE-307) | ✅ | PWH-K1 / AbuseDetectionService + InMemoryAbuseDetectionService | Sliding-window, per-username + per-IP. A lockout is audited; notifying the holder is the operator's. |
| 2.2.2     | Weak authenticators (SMS, e-mail) only as secondary verification  | ✅ | n/a | jCustos offers no SMS or e-mail OTP (V2.7 not in scope); e-mail carries only the reset and verification links of V2.5. |
| 2.2.3     | Notify after updates to authentication details                    | ⚙️ | PWH-G1, MFA-S9 | Password history hook present (`PasswordHistoryService`). Since V00.86.00 key, TOTP and recovery-code changes are audited and, with a configured `JCustosNotificationSender`, notified (open point 16; finding `webauthn/requiring-role-without-notification-sender` without one). |
| 2.2.4     | Impersonation resistance against phishing                         | ✅ V00.86.00 / ⚙️ | MFA-S1, MFA-S4b, MFA-S10a | Security keys and passkeys check origin and RP ID hash against the configured relying party. Which roles must use them is the operator's policy (`SecurityKeyRequirement`); TOTP and recovery codes are not phishing-resistant. |
| 2.2.5     | Mutually authenticated TLS between a separate CSP and the application | ⚙️ | n/a | Transport between an identity provider and the application is the deployment's; `mtls-setup.md` describes client-certificate TLS. |
| 2.2.6     | Replay resistance (OTP devices, cryptographic authenticators, look-up codes) | ✅ V00.86.00 | MFA-S1, MFA-T1, MFA-S8 | Single-use, bound challenges with signature counter; TOTP accepted only for a step after the last accepted one; recovery codes consumed atomically. |
| 2.2.7     | Intent to authenticate (OTP entry, button press on a FIDO key)    | ✅ V00.86.00 | MFA-S1, MFA-T1 | User presence (UP) is required for every assertion; TOTP needs the code typed in. Intent confirmation for business operations stays with the application (`requireFreshProof` step-up, MFA-S5a). |

## V2.3 Authenticator Lifecycle

| ASVS req. | Summary                                                         | Status | Maps to | Notes |
|----------:|------------------------------------------------------------------|:------:|---------|-------|
| 2.3.1     | System-generated initial passwords or activation codes are random, at least 6 characters, expire soon and do not become the long-term password | ✅ / ⚙️ | PWH-C3, PWH-C5, MFA-S6 | jCustos generates no initial passwords. Its activation secrets (reset tokens, enrolment links) come from `SecureRandom`, are single-use and expire (configurable TTL). An initial password the operator sets is kept from becoming the long-term one by `CredentialStatus.MUST_CHANGE`; the new secret must differ from the current one (since 00.84.30, SB22): `PasswordChangeService` answers `NewPasswordRejected(SAME_AS_CURRENT)`, `PasswordResetService` fails the consume. How long an operator-set initial password stays valid is the operator's. |
| 2.3.2     | Enrolment and use of user-provided devices (U2F, FIDO) supported  | ✅ V00.86.00 | MFA-S1, MFA-S4c | Security keys and passkeys over WebAuthn, enrolled by the holder (self-service) or through an enrolment link. |
| 2.3.3     | Renewal instructions sent in time for time-bound authenticators   | ❌ | n/a | jCustos issues no time-bound authenticators that need renewal by the holder (passwords do not expire, keys and TOTP have no expiry date); nothing is sent. |

## V2.4 Credential Storage

| ASVS req. | Summary                                                         | Status | Maps to | Notes |
|----------:|------------------------------------------------------------------|:------:|---------|-------|
| 2.4.1     | Passwords stored salted and hashed with an approved one-way KDF, resistant to offline attacks | ✅ | PWH-A1, PWH-D1…D5 | PBKDF2-HMAC-SHA-256 by default (JDK only, `PasswordHashingServices.defaults()`); Argon2id, bcrypt and scrypt opt-in through `jCustos-crypto-bc` (`BouncyCastleHashingServices.modern()`). One facade, `PasswordHashingService`, hashes and verifies. |
| 2.4.2     | Salt of at least 32 bits, unique per credential                   | ✅ | PWH-D1…D4 | A fresh random salt per hash from `SecureRandom`: 16 bytes (128 bits) by default for PBKDF2, Argon2id and scrypt, never fewer than 12 bytes for new hashes; bcrypt has its fixed 16-byte salt. Stored in the envelope next to the hash. |
| 2.4.3     | PBKDF2 iteration count as large as the server allows, typically at least 100 000 | ✅ | PWH-D1 | 600 000 iterations of PBKDF2-HMAC-SHA-256 by default and as the floor for new hashes (`Pbkdf2Defaults.referencePolicy()`); a stored hash below the floor still verifies and is reported for a rehash (`needsRehash`, SB24). |
| 2.4.4     | bcrypt work factor as large as the server allows, at least 10     | ✅ | PWH-D3 | Cost 12 by default, at least 10 for new hashes (`BcryptDefaults`); a stored hash between 4 and 9 still verifies and is reported for a rehash. |
| 2.4.5     | An additional KDF iteration with a secret salt (pepper), stored apart from the hashes | ⚙️ | PWH-E1, PWH-E2, PWH-D7 / PepperService | Opt-in: HMAC-SHA-256 after the KDF with `.pepper(PepperService)` next to `.modern()` or `.pbkdf2Defaults()`, or `PasswordHashingServices.defaults(policy, limiter, pepper)` / `BouncyCastleHashingServices.modern(pepper)`. Every factory defaults to `NoOpPepperService`; since 00.87.00 the DX bootstrap reports `credentials/no-pepper` when it builds a pipeline without one (SC171). Store the key apart from the hashes (`KeyStorePepperService`, `pkcs11-hsm-pepper-key.md`). |

## V2.5 Credential Recovery

| ASVS req. | Summary                                                         | Status | Maps to | Notes |
|----------:|------------------------------------------------------------------|:------:|---------|-------|
| 2.5.1     | A system-generated activation or recovery secret is not sent in clear text | ⚙️ | PWH-C3 | The framework hands the reset token to the configured sender; the channel and its encryption are the operator's. The token is single-use and expires. |
| 2.5.2     | No password hints or knowledge-based authentication ("secret questions") | ✅ | n/a | Framework provides none. |
| 2.5.3     | Recovery does not reveal the current password                     | ✅ | PWH-C4 | Tokens are selector/verifier, never plain; the current password is stored only as a hash. |
| 2.5.4     | No shared or default accounts ("root", "admin", "sa")             | ⚙️ | n/a | The framework ships no account; the initial administrator is created by the operator. |
| 2.5.5     | The user is notified when an authentication factor is changed or replaced | ✅ V00.86.00 / ⚙️ | MFA-S9, PWH-G1 | Key, TOTP and recovery-code changes are audited and, with a configured `JCustosNotificationSender`, notified (finding `webauthn/requiring-role-without-notification-sender` without one). |
| 2.5.6     | Forgotten-password and other recovery paths use a secure recovery mechanism | ✅ / ⚙️ | PWH-C3, PWH-C4, MFA-ER07-B.2 | `PasswordResetService`: selector/verifier token, single-use (atomic consumption on the single-use core), configurable TTL. Delivering the link is the operator's. |
| 2.5.7     | Lost OTP or MFA factors: identity proofing at the level of enrolment | ⚙️ | MFA-S6, MFA-T3 | The administrative reset of keys and TOTP requires a second administrator, a fresh proof and a reason (four-eyes rule); proofing the holder's identity before it is the operator's. |

## V2.6 Look-up Secret Verifier (recovery codes, since V00.86.00)

| ASVS req. | Summary                                                         | Status | Maps to | Notes |
|----------:|------------------------------------------------------------------|:------:|---------|-------|
| 2.6.1     | Look-up secrets usable only once                                  | ✅ | MFA-S8, MFA-ER07-B.1 | Atomic `claim` on the single-use token core; a new generation retires the old one (`RETIRE_ON_ISSUE`). |
| 2.6.2     | Sufficient randomness, or salted and hashed with an approved one-way function | ✅ | MFA-S8 | 16 Crockford Base32 characters (about 80 bits) from `SecureRandom`, hashed with the password pipeline (salted KDF, and the pepper when the pipeline is built with one - every factory defaults to no pepper, SC171). |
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

## V2.10 Service Authentication

| ASVS req. | Summary                                                         | Status | Maps to | Notes |
|----------:|------------------------------------------------------------------|:------:|---------|-------|
| 2.10.1    | Intra-service secrets do not rely on unchanging credentials such as passwords, API keys or shared privileged accounts | ⚙️ | PWH-T1, PWH-T2 | The framework's API keys are exactly such unchanging bearer credentials; rotation hooks exist, a cadence does not. For service-to-service authentication use client-certificate TLS (`mtls-setup.md`) or short-lived tokens. |
| 2.10.2    | A service account used with passwords is not a default credential | ⚙️ | n/a | The framework ships no service account and no default credential. |
| 2.10.3    | Service passwords are protected against offline recovery          | ✅ | PWH-T1 | API keys are high-entropy secrets stored only as SHA-256 digests (`TokenDigestService`, selector/verifier); passwords go through the password pipeline (V2.4). |
| 2.10.4    | Secrets, API keys and database credentials are managed securely, not in source code | ⚙️ | PWH-E2, MFA-T2 | The framework's source holds no secret; its keys come from key stores and owner-only key directories (`KeyStorePepperService`, TOTP sealing keys). Managing the deployment's own secrets is the operator's. |

## Maintenance

Number and summary of every row come from the ASVS 4.0.3 text, not
from memory; `CredentialStandardsMappingTest` (jCustos-core) checks
them against the requirement list in its test resources
(`standards/asvs-4.0.3-v2.tsv`) and checks the stated defaults
against the code. When a new feature ID (PWH-x, MFA-x) is added to
the implementation plan, its row here is updated. Removing a feature
triggers a row flip to ❌ and an entry in `gaps.md`. A move to ASVS
5.0 re-derives this document from scratch.
