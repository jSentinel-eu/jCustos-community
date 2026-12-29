# Gaps and Deferred Items

Status: V00.71.00, updated for V00.86.00 (one-time and
cryptographic verifiers, verifier impersonation resistance);
references re-derived from ASVS 4.0.3 and SP 800-63B-3 in V00.87.00
(SC170, SC171)

This document is the **honest counterpart** of the ASVS / NIST
mappings. Every requirement that the framework does not satisfy
has a row here so reviewers can see the boundary between
"implemented" and "not yet" without reading every other
document. Rows that a release closed stay in the table with the
release that closed them.

## Glossary

- **Out of scope**: The requirement does not belong inside a
  credential framework. Examples: TLS configuration, UX flows,
  organisational policy.
- **Deferred**: Planned but not in V00.71.00. Tracked against a
  future minor version.
- **Operator-only**: The framework provides no automation; the
  requirement is satisfied by the consuming application or the
  operator's runbook.

## Gaps with planned remediation

| Source | Requirement                                                              | Status   | Target version |
|--------|--------------------------------------------------------------------------|----------|----------------|
| ASVS 2.7 | Out-of-band verifier (SMS / email OTP, push)                            | Deferred | TBD — no committed version; 00.86.00 deliberately ships no SMS or e-mail OTP |
| ASVS 2.1.7 | Breached-password check at login (set, change and reset are checked) | Deferred: `CompromisedPasswordPolicy.checkOnLogin` has no effect and is deprecated for removal since 00.87.00 (SL035); a policy that sets it logs `credential/compromised-check-on-login-not-supported`. A password that entered a breach corpus after it was set stays in use until it is changed | TBD — no committed version |
| ASVS 2.1.2 | Passwords of more than 128 characters denied | Deliberate deviation of `PasswordInputPolicy.defaults()` (up to 1024, NIST SP 800-63B permits long passphrases); `PasswordInputPolicy.asvsWithUpperBound()` (since 00.87.00, SC170) denies more than 128 | — (operator opt-in) |
| ASVS 2.1.1 | Minimum 12 characters | ✅ V00.87.00 (SL047): `defaults()` = `asvsLevel1()`, 12 code points; 8 up to 00.86.00 while the mappings claimed 12 | — |
| ASVS 2.1.4 | Unicode normalisation of the hashed form | ✅ V00.87.00 (SL045): NFKC applied before hashing and verifying; up to 00.86.00 `PasswordNormalizer` had no caller while the mappings claimed NFKC | — |
| ASVS 2.4.5 | Pepper (secret salt) by default | Opt-in: every factory defaults to `NoOpPepperService`; the DX bootstrap reports `credentials/no-pepper` since 00.87.00 (SC171) | — (operator opt-in) |
| ASVS 2.3.3 | Renewal instructions for time-bound authenticators | Not offered: no authenticator of the framework expires | — |
| ASVS 2.8 | One-time verifier (TOTP / HOTP)                                          | ✅ V00.86.00 (T1–T5): RFC 6238 TOTP, window ±1 step, replay barrier per account, secrets sealed with AES-256-GCM. HOTP (counter-based) is not offered. Residual: the sealing key lives in the JVM (key directory or environment, decision TOTP-3 a); a PKCS#11 key is a later stage | — |
| ASVS 2.9 | Cryptographic verifier (WebAuthn / FIDO2)                                | ✅ V00.86.00 (S1–S12): security keys and passkeys on webauthn4j 0.32.0, as second factor, passwordless and for step-up; attestation against configured trust anchors and AAGUID allow lists for roles with a hardware requirement. Residuals: see "Documented limitations" (FIDO MDS, ceremony-store capacity, password sign-in cannot be switched off) | — |
| NIST 5.2.5 | Verifier impersonation resistance                                       | ✅ V00.86.00 (S1, S4b, S10a, S11a): the origin and RP ID hash of every WebAuthn answer are checked against the configured RP ID and origins (never request headers), `crossOrigin` is refused. Holds only for security keys and passkeys: passwords, TOTP and recovery codes remain phishable | — |
| Architecture-WebAuthn 11 (13) | FIDO Metadata Service (MDS3) BLOB read from a file, with signature and expiry check | Deferred: not implemented in V00.86.00; a key class asking for MDS is refused at registration (`webauthn/mds-not-available`) | TBD — follow-up item |
| Architecture-WebAuthn 3.3 | Switching the password sign-in off for passwordless accounts (`disablePasswordSignIn`) | Deferred: the account state carries `passwordSignInDisabled`, the password path does not honour it in V00.86.00 (S4c) | TBD — follow-up item |
| Decision item S4b-D3 | Global start limit of WebAuthn ceremonies above the ceremony store's capacity | Open: requests from about a hundred client addresses can fill the store (10 000 per node) within the 2-minute challenge lifetime; new ceremonies are then refused (denial of service, nothing granted). Recommendation (c): a capacity budget of its own | Decision with the maintainer; operator mitigation in `docs/operations/second-factors.md` |
| Konzept V00.71 §10 | Optional foreign hash import for brownfield migration            | Deferred | V00.71 Prompt 036 (still open) |
| Konzept V00.71 §3 | Password strength estimator implementation (zxcvbn-style)         | Deferred | TBD — no committed version |
| V00.74 Framework Feedback §1 | App-side persistence has no extension slot in `EclipseStoreJCustosStorage`; consumers run a parallel `EmbeddedStorageManager` with hand-managed lifecycle (or, in current skill scaffolding, fall back to JDK `ObjectOutputStream` on a `.ser` file — the latter is rejected by `serialization-policy.md`) | Deferred | V00.74.20 — Storage-Pair (Option B), see `Konzept-V00.74.20.md` |
| JS-SEC-009 (V00.79.30) | Mixed-algorithm timing side channel — during a lazy KDF migration the anti-enumeration dummy KDF runs the *preferred* algorithm, so a wrong-password attempt against an existing-but-unmigrated user can be timing-distinguishable (leaks "existing & unmigrated"). | Mitigated in V00.84.30 (SB18): every evaluated verification is padded to a calibrated `VerificationCostFloor` covering other algorithms, other providers and older parameters. The V00.82.00 fix (BL05) was incomplete — it added a second KDF run instead of equalising the cost. Residual: stored parameters above the policy defaults overrun the floor (`credential/verification-floor-exceeded`). A slow pepper source (network HSM, KMS) whose round trip exceeded the ten per cent margin made existing accounts slower than unknown ones and answered them differently during an outage; since V00.87.00 (SC006) the dummy path asks the pepper source too and the floor is calibrated with its round trip | Operator: raise the floor via `VerificationCostFloor.of(Duration)` if warned; force the rehash of dormant accounts where enumeration matters |

## Operator-only items

These items are listed in ASVS / NIST but cannot be satisfied
by the framework alone — the consuming application or the
operator is responsible.

| Source | Requirement                                                  |
|--------|--------------------------------------------------------------|
| ASVS 2.2.4 | Phishing resistance — since V00.86.00 provided by security keys and passkeys; whether a role requires them (`SecurityKeyRequirement`, `AcceptedKeyClass`) is the operator's policy |
| ASVS 2.2.7 | Intent confirmation for sensitive operations             |
| ASVS 2.5.6 | Recovery uses a secure mechanism — delivering the reset link is the operator's |
| ASVS 2.3.1 | Time-limited initial password (TTL of an operator-set initial password is the operator's) |
| NIST 6.1.1 | Binding at enrolment to the proofed subscriber            |
| NIST 8.1 (Eavesdropping) | TLS / transport eavesdropping                  |
| NIST 8.1 (Phishing or pharming) | Phishing / pharming resistance — as ASVS 2.2.4: available with security keys since V00.86.00, required only where the role policy says so |
| ASVS 2.5.7 | Identity proofing before replacing a lost MFA factor       |
| ASVS 2.10.1, 2.10.4 | Service-to-service credentials that do not rely on unchanging API keys; secret management of the deployment |
| Architecture-WebAuthn 11 (14) | Several nodes: pending ceremonies, session assurance and interim tokens are volatile per node; session affinity or shared stores (`docs/operations/second-factors.md`) |
| Architecture-WebAuthn 8 | Safekeeping, testing and replacement of the emergency PUK (`jcustos-admin`) |
| TOTP-3 a | Provisioning, rotation and backup of the TOTP sealing keys, apart from the storage |
| ASVS 2.1.10 | No periodic forced rotation (framework does not impose; operator may) |

## Out of scope

These items will not be implemented inside `jCustos`
regardless of release. The framework is not the right place.

- Audit log retention enforcement (the audit sink decides).
- CAPTCHA selection and integration (UX concern).
- Email / SMS delivery for OTP and reset notifications.
- Identity proofing (NIST SP 800-63A).
- Threat-intel feed integration beyond HIBP-style k-anonymity.

## Documented limitations

Even within scope, V00.71.00 has known limitations:

| Area       | Limitation                                                                 | Mitigation |
|------------|----------------------------------------------------------------------------|------------|
| Pepper     | Until V00.84.x every source handed key bytes to the JVM. Since V00.85.00 no source hands out key bytes, and a PKCS#11 token computes the HMAC itself (store mode, the default of `KeyStorePepperService.fromKeyStore`); the PKCS12, file and in-memory sources still hold the key in the JVM, the length of a key that never leaves the token cannot be checked (the operator confirms it with `confirmKeyLength`), and after a token was re-inserted or the provider re-initialised the key handles must be reloaded by a restart | `KeyStorePepperService` in store mode with a non-extractable token key and `requireStoreComputation()`, otherwise PKCS12, an extractable PKCS#11 key (`copyKeys()`) or `FilePepperService` — see `pkcs11-hsm-pepper-key.md`. |
| Compromise check | `LocalBlocklist` requires operator-maintained list                    | Pair with `jCustos-credentials-hibp` for breach-corpus check. |
| Rate limiting | `InMemoryAbuseDetectionService` does not survive a JVM restart         | Persist counters via a custom `AbuseDetectionService` impl. |
| WebAuthn timing | The dummy-key check (Architecture-WebAuthn 6.7) equalises the signature check of an unknown credential id, but a known key still costs more (rule lookup, admission, store access); the response time is not constant (V00.86.00, S4b) | Throttle the passwordless start and finish per address (`WEBAUTHN_PASSWORDLESS_START` since V00.87.00 - `WEBAUTHN_CEREMONY_START` with an own policy that names no limit for it -, `WEBAUTHN_ASSERTION`); revisit if an enumeration of credential ids matters. |
| Recovery codes and TOTP set-up in Vaadin | Until the holder closes the panel, the shown recovery codes, enrolment link, QR markup and manual TOTP key stay as strings in the session's server-side component state and are serialised with it where sessions are persisted or replicated (V00.86.00, S6, S8, T4) | Do not persist or replicate Vaadin sessions to an untrusted store; the panels remove the texts on "Done", cancel and detach. |
| FIDO MDS | No metadata service in V00.86.00 | Keep AAGUID allow lists and trust anchors current by hand (`docs/security/webauthn/nitrokey-3.md`). |
| Password history | History compares re-derived hashes per attempt; bounded cost via `retainLast`. Since V00.84.00 an entry that cannot be verified — limiter saturated, algorithm retired, pepper key gone — is `PasswordHistoryCheck.Indeterminate`, and `evaluate(...)` rejects the change instead of allowing it (JS-SEC-126) | Tune `retainLast`; disable for low-assurance services. After an algorithm or pepper migration, resolve unverifiable entries; `check(...)` names the reason. |
| HIBP module | Optional; requires outbound HTTPS                                        | Air-gapped deployments use local blocklist only.   |
| Error reporting | `InitialAdminBootstrapService.createInitialAdmin(...)` swallows the underlying `RuntimeException`; same Catch-and-generic-Error pattern is repeated in `RoleAssignmentService`, `PasswordResetTokenService`, `EmailVerificationTokenService`, `RememberMeTokenService` | Reported in V00.74 Framework Feedback §2; lift in V00.74.10 via `Result`-extension with `Throwable cause` + `HasLogger`-discipline WARN log. |
| Credential metrics and tenant SPIs | `CredentialJCustosMetrics` / `CredentialMetricEvent` (PWH-M1) and `TenantCredentialContext`, `TenantAwarePasswordHashPolicyResolver`, `TenantAwarePepperReferenceResolver` (PWH-R1..R3) ship as SPI types only: no code of the framework publishes a metric event, accepts a metrics sink or calls the resolvers. Every tenant is hashed with the one `PasswordHashPolicy` and the one `PepperService` of the hashing service, and the credential pipeline emits no metrics. The release notes of V00.71.00 listed them as delivered; the traceability matrix marked them ✅ until V00.86.00 (SL117, CWE-684, CWE-778) | Separate per-tenant policies or peppers need one `DefaultPasswordHashingService` per tenant, chosen by the application; signals of the credential pipeline come from its audit events (`JCustosAuditService`). Wiring or removal is decision SL117-D1. |
| Abuse-pattern monitor | `AbusePatternMonitor` (PWH-K2) ships as a building block: no code of the framework builds it, calls `observe(...)` or publishes its `AbusePatternSignal`s - neither the DX bootstraps nor `withAbuseDetection(...)` of the reset, verification and change services - and no `AuditEvent` type carries them. Pattern detection of password spraying, credential stuffing and reset bursts therefore exists only where the integrator wires it. The playbooks `reset-abuse.md` and `audit-review-checklist.md` relied on its signals in the audit trail until V00.87.00 (SC182, CWE-778, decision SC182-D1) | Detect floods from the events jCustos publishes (`RateLimitExceeded`, `PasswordResetRejected`, `LoginFailed`); or build the monitor next to the `AbuseDetectionService`, feed it every attempt and give it a sink that writes to the audit trail or metrics. Delivering the monitor wired, with an audit event of its own, is option (b) of SC182-D1. |
| UI hint surface | `PasswordPolicy` has no length / attribute getter; consumers duplicate the minimum length in UI helper text + server policy | Reported in V00.74 Framework Feedback §3; lift in V00.74.10 via `default OptionalInt minLength()` on `PasswordPolicy`. |

## Tracking

Each gap row that has a target version is mirrored as an item
in the tracker. When a row lands in an implementation plan, the
corresponding entry here flips from "Deferred" to "✅" with the
release, and the feature gets its rows in
`traceability-matrix.md` (V00.86.00: section MFA).
