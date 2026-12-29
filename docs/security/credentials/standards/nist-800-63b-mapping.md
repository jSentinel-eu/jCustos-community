# NIST SP 800-63B — Authentication and Lifecycle Mapping

Status: V00.71.00, updated for V00.86.00 (look-up secrets, OTP and
cryptographic authenticators, verifier impersonation); §6, §7 and §8
re-derived from SP 800-63B-3 in V00.87.00 (SC170, SC171)
Source: NIST SP 800-63B-3 (Digital Identity Guidelines —
Authentication and Lifecycle Management)

## Position

`jSentinel` is not certified to any assurance level
under NIST SP 800-63B. The mapping below records which
requirements at AAL1 are supported by framework features and
which are deployment-level concerns. Since V00.86.00 the
framework also offers the second factors that AAL2 asks for
(look-up secrets, OTP authenticators, cryptographic
authenticators) and the verifier impersonation resistance that
AAL3 asks for (security keys); reaching an assurance level
remains a property of the deployment, its role policy and its
proofing.

Section numbers follow SP 800-63B-3. Up to V00.85.00 this
document listed verifier-compromise resistance as §5.2.5 and
verifier impersonation resistance as §5.2.8; the standard numbers
them §5.2.7 and §5.2.5, corrected below.

Status legend identical to `asvs-v2-mapping.md`.

## §5.1.1 Memorized Secrets

| §       | Requirement                                                            | Status | Maps to                        | Notes |
|---------|------------------------------------------------------------------------|:------:|---------------------------------|-------|
| 5.1.1.2 | Min 8 characters; ASVS V2 minimum is stricter                          | ✅ | PWH-B1 / PasswordInputPolicy    | `PasswordInputPolicy.defaults()` = `asvsLevel1()`: at least 12 code points of the normalised form (since 00.87.00; 8 before). |
| 5.1.1.2 | ≥ 64 characters supported                                              | ✅ | PWH-B1                          | Up to 1024 by default. |
| 5.1.1.2 | All Unicode characters accepted; trimming forbidden                    | ✅ | PWH-A4 / PasswordNormalizer     | NFKC normalisation (`PasswordInputPolicy.defaults()`), applied before hashing and verifying since 00.87.00; hashes written before keep verifying and are rewritten on the next sign-in (SL045-D2). |
| 5.1.1.2 | Compromised password check against breach data                          | ✅ | PWH-F1…F6                       | Local + optional HIBP. |
| 5.1.1.2 | Composition rules SHOULD NOT be imposed                                | ✅ | PWH-B1                          | No composition rule in defaults. |
| 5.1.1.2 | Memorized-secret hints SHALL NOT be stored                              | ✅ | n/a                             | Framework provides no hint mechanism. |
| 5.1.1.2 | Knowledge-based authentication SHALL NOT be used                       | ✅ | n/a                             | Framework provides none. |
| 5.1.1.2 | Periodic rotation SHALL NOT be required                                | ⚙️ | PWH-C5                          | Framework does not schedule rotation. |
| 5.1.1.2 | Rate limiting on online attacks (§5.2.2)                               | ✅ | PWH-K1 / AbuseDetectionService  | Multi-dimensional sliding window. |
| 5.1.1.2 | Storage salted and hashed with an approved KDF                         | ✅ | PWH-D1…D5                       | PBKDF2-HMAC-SHA-256 default (600 000 iterations, 16-byte salt); Argon2id / bcrypt / scrypt opt-in. |
| 5.1.1.2 | Additional keyed hash with a secret salt (pepper) SHOULD be performed  | ⚙️ | PWH-E1                          | Opt-in HMAC-SHA-256 after the KDF (`.pepper(PepperService)`); every factory defaults to `NoOpPepperService`, the DX bootstrap reports `credentials/no-pepper` since 00.87.00 (SC171). |

## §5.1.2 Look-Up Secrets (recovery codes, since V00.86.00)

| §       | Requirement                                                            | Status | Maps to                        | Notes |
|---------|------------------------------------------------------------------------|:------:|---------------------------------|-------|
| 5.1.2.1 | Secrets from an approved random generator, at least 20 bits each        | ✅ | MFA-S8                          | About 80 bits each (16 Crockford Base32 characters, `SecureRandom`). |
| 5.1.2.2 | Stored salted and hashed (approved KDF)                                 | ✅ | MFA-S8                          | Password pipeline: salted KDF, and the pepper when the pipeline is built with one (SC171); envelope type `RECOVERY_CODE`. |
| 5.1.2.2 | Each secret used once                                                   | ✅ | MFA-S8, MFA-ER07-B.1            | Atomic claim; a new generation retires all open codes. |
| 5.1.2.2 | Rate limiting                                                           | ✅ | MFA-S3                          | Own counter `SignInPath.RECOVERY_CODE` per account; `RECOVERY_CODE` in the abuse detection per address. |

## §5.1.4 / §5.1.5 OTP Authenticators (TOTP, since V00.86.00)

| §       | Requirement                                                            | Status | Maps to                        | Notes |
|---------|------------------------------------------------------------------------|:------:|---------------------------------|-------|
| 5.1.4.1 | Secret key at least 112 bits; approved block cipher or hash             | ✅ | MFA-T1                          | 20, 32 or 64 bytes for SHA-1, SHA-256, SHA-512 (RFC 6238); at least 16 bytes accepted. |
| 5.1.4.1 | Time-based nonce changes at least every 2 minutes                       | ✅ | MFA-T1                          | 30-second step, window ±1 step. |
| 5.1.4.2 | Secret protected at the verifier                                        | ✅ / ⚙️ | MFA-T2                     | AES-256-GCM sealing with account-bound associated data; the key's custody is the operator's. |
| 5.1.4.2 | Each OTP accepted once                                                  | ✅ | MFA-T1, MFA-T2                  | `lastAcceptedStep` advanced by compare-and-set. |
| 5.1.4.2 | Rate limiting                                                           | ✅ | MFA-S3, MFA-T3                  | 5 failures per account in 15 minutes on `SignInPath.TOTP`, independent of the password. |
| 5.1.5   | Multi-factor OTP device (activation factor on the device)               | ⚙️ | n/a                             | An authenticator app counts as a single-factor OTP device; together with the password it forms a multi-factor authentication. |

## §5.1.7 / §5.1.9 Cryptographic Devices (security keys, since V00.86.00)

§5.1.7 covers single-factor and §5.1.9 multi-factor cryptographic devices; the verifier
requirements of §5.1.9.2 refer to those of §5.1.7.2. Synced passkeys (backup-eligible
credentials) are not cryptographic devices; SP 800-63B-3 would treat them as cryptographic
software (§5.1.6 / §5.1.8), which this mapping does not cover.

| §       | Requirement                                                            | Status | Maps to                        | Notes |
|---------|------------------------------------------------------------------------|:------:|---------------------------------|-------|
| 5.1.7.1 | Secret key protected in the device and not exportable                   | ⚙️ | MFA-S1, MFA-S2a                 | A property of the authenticator; a role can demand device-bound keys (`AcceptedKeyClass`, backup-eligible flag refused) and attested models (AAGUID allowlist). |
| 5.1.7.2 | Challenge nonce of at least 64 bits, used once                          | ✅ | MFA-S1, MFA-S2b                 | 32 bytes, single use, 2 minutes. |
| 5.1.9.1 | Activation factor (multi-factor device)                                 | ✅ | MFA-S1, MFA-S2a                 | User verification required for roles with a requirement and for every passwordless sign-in; the UV flag is checked at the server. |
| 5.1.9.1 | Rate limiting of the activation factor                                  | ⚙️ | n/a                             | The authenticator limits PIN attempts (Nitrokey 3: PIN retry counter). |

## §5.2.2 Rate Limiting (Online Attacks)

| §       | Requirement                                                            | Status | Maps to                        | Notes |
|---------|------------------------------------------------------------------------|:------:|---------------------------------|-------|
| 5.2.2   | Limit consecutive failed attempts                                       | ✅ | PWH-K1                          | Per-username + per-IP windows. |
| 5.2.2   | Exponential delay or lockout                                            | ✅ | PWH-K1                          | `AbuseDecision.Delay` + `Block`. |
| 5.2.2   | CAPTCHA SHOULD be considered                                            | ⚙️ | n/a                             | Application-layer concern. |

## §5.2.7 Verifier-Compromise Resistance

| §       | Requirement                                                            | Status | Maps to                        | Notes |
|---------|------------------------------------------------------------------------|:------:|---------------------------------|-------|
| 5.2.7   | Verifier compromise yields salted iterated hash                         | ✅ | PWH-D1                          | PBKDF2-HMAC-SHA-256 default. |
| 5.2.7   | Pepper (additional secret), stored separately from the password store  | ⚙️ | PWH-E1, PWH-E2                  | Opt-in, see §5.1.1.2; `PepperService` SPI, `KeyStorePepperService`, HSM path documented (`pkcs11-hsm-pepper-key.md`). |

## §5.2.5 Verifier Impersonation Resistance (since V00.86.00)

| §       | Requirement                                                            | Status | Maps to                        | Notes |
|---------|------------------------------------------------------------------------|:------:|---------------------------------|-------|
| 5.2.5   | Authenticator output bound to the verifier's identity                   | ✅ | MFA-S1, MFA-S4b, MFA-S10a, MFA-S11a | Origin in the client data and RP ID hash checked against the configured RP ID and origins, never against request headers; `crossOrigin` refused. Security keys and passkeys only - passwords, TOTP and recovery codes are not impersonation-resistant. |
| 5.2.5   | Required for AAL3                                                       | ⚙️ | MFA-S2a                         | Which roles need a key (`SecurityKeyRequirement.REQUIRED`, `AcceptedKeyClass`) is the operator's policy. |

## §5.2.8 Replay Resistance and §5.2.9 Authentication Intent (since V00.86.00)

| §       | Requirement                                                            | Status | Maps to                        | Notes |
|---------|------------------------------------------------------------------------|:------:|---------------------------------|-------|
| 5.2.8   | Replay resistance                                                       | ✅ | MFA-S1, MFA-T1, MFA-S8          | Single-use challenges and signature counter; TOTP step barrier; single-use recovery codes. |
| 5.2.9   | Authentication intent                                                   | ✅ | MFA-S1, MFA-T1                  | User presence on every assertion; a typed TOTP code. |

## §6 Authenticator Lifecycle Management

SP 800-63B-3 numbers §6.1 Authenticator Binding (6.1.1 Binding at
Enrollment; 6.1.2 Post-Enrollment Binding with 6.1.2.1 to 6.1.2.3;
6.1.3 Binding to a Subscriber-provided Authenticator; 6.1.4 Renewal),
§6.2 Loss, Theft, Damage and Unauthorized Duplication, §6.3
Expiration and §6.4 Invalidation. Up to V00.86.00 this table used
6.1.2.4, 6.1.2.6 and 6.1.5, which do not exist.

| §       | Requirement                                                            | Status | Maps to                        | Notes |
|---------|------------------------------------------------------------------------|:------:|---------------------------------|-------|
| 6.1.1   | Binding at enrolment to the proofed subscriber                         | ⚙️ | n/a                             | Identity proofing and the binding of the first authenticator are the application's. |
| 6.1.2.1 | Binding an additional authenticator at the existing AAL               | ✅ V00.86.00 | MFA-S4c, MFA-S5a, MFA-T3 | Adding a key, TOTP or recovery codes requires a fresh proof of the existing factors (step-up). |
| 6.1.2.3 | Replacement of a lost authentication factor                            | ⚙️ | MFA-S6, MFA-T3                  | Administrative reset with the four-eyes rule, fresh proof and reason; an enrolment link for the new key. Proofing the holder is the operator's. |
| 6.1.3   | Binding to a subscriber-provided authenticator                         | ✅ V00.86.00 | MFA-S1, MFA-S4c          | Security keys and passkeys the holder brings, registered over WebAuthn. |
| 6.1.4   | Renewal                                                                | ⚙️ | PWH-C2                          | Password change with re-authentication (`PasswordChangeService`); no authenticator of the framework expires. |
| 6.2     | Loss, theft, damage, duplication: suspend, revoke or destroy           | ✅ / ⚙️ | PWH-C5, MFA-S6, MFA-T3   | `LOCKED` / `COMPROMISED` states, key removal and reset, TOTP reset (`account-takeover.md`, step 3a). |
| 6.4     | Invalidation of an authenticator                                       | ✅ | PWH-C5 / CredentialLifecycleService | `LOCKED` / `DISABLED` / `COMPROMISED` states; removed keys and TOTP credentials; retired recovery codes. |

Initial credentials have no own section in SP 800-63B-3:
`MUST_CHANGE` (PWH-C5, the new secret must differ from the current one
since 00.84.30, SB22) and the TTL of an initial password (operator's)
are mapped to ASVS 2.3.1.

## §7 Session Management

| §       | Requirement                                                            | Status | Maps to                        | Notes |
|---------|------------------------------------------------------------------------|:------:|---------------------------------|-------|
| 7.2     | Reauthentication                                                       | ✅ V00.86.00 / ⚙️ | MFA-S5a, MFA-S5b | `requireFreshProof` and step-up requirements demand a fresh proof for chosen operations; the reauthentication intervals per AAL are the operator's policy. |

The session bindings of §7.1 (cookies, access tokens) are covered by
the session documentation, not by this credential mapping.

## Records without a section in SP 800-63B-3

SP 800-63B-3 has no "Audit and Records" section (§7 is Session
Management, §7.1.1 Browser Cookies). Up to V00.86.00 this document
listed the audit rows under "§7.1.1"; they carry no number now.

| Topic                                   | Status | Maps to                        | Notes |
|-----------------------------------------|:------:|---------------------------------|-------|
| Subscriber actions recorded             | ✅ | PWH-N1 / JSentinelAuditService  | `LoginSucceeded`, `LoginFailed`, etc. |
| Verifier actions recorded               | ✅ | PWH-N1                          | `CredentialVerification*` events. |
| Records retain enough detail for audit  | ⚙️ | PWH-N3                          | Retention is operator-configured. |

## §8 Threats and Security Considerations

§8.1 Authenticator Threats is a table (8-1) without subsections; up to
V00.86.00 this document numbered its rows 8.1.1 to 8.1.6. The threats
are named as in table 8-1.

| §   | Threat (table 8-1)                       | Status | Maps to                        | Notes |
|-----|-------------------------------------------|:------:|---------------------------------|-------|
| 8.1 | Eavesdropping                             | ⚙️ | n/a                             | TLS is operator scope. |
| 8.1 | Offline cracking                          | ✅ / ⚙️ | PWH-D1…D5, PWH-E1        | Salted KDF with cost floors; the pepper is opt-in (§5.1.1.2). |
| 8.1 | Online guessing                           | ✅ | PWH-K1                          | Abuse detector. |
| 8.1 | Endpoint compromise                       | ❌ | n/a                             | Beyond framework scope. |
| 8.1 | Phishing or pharming                      | ✅ V00.86.00 / ⚙️ | MFA-S1, MFA-S2a, MFA-S4b, MFA-S10a | Security keys and passkeys are bound to the verifier (§5.2.5); resisted where the role policy requires them. Passwords, TOTP and recovery codes are phishable. |
| 8.1 | Unauthorized binding                      | ✅ V00.86.00 | MFA-S5a, MFA-S6        | Adding a factor requires a fresh proof; administrative binding the four-eyes rule. |

Replay of tokens (single-use selector/verifier, PWH-T2) is covered by
§5.2.8.

## Maintenance

When NIST 800-63 revisions land (4.x, etc.), this document is
re-derived from scratch rather than patched in place. The
current revision is 800-63B-3. Section numbers are taken from the
standard's text; `CredentialStandardsMappingTest` (jCustos-core)
checks them against the section list in its test resources
(`standards/nist-800-63b-3-sections.tsv`).
