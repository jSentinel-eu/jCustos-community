# PWH Feature-ID Traceability Matrix

Status: V00.71.00, section MFA added for V00.86.00; standards column
re-derived from ASVS 4.0.3 and SP 800-63B-3 in V00.87.00 (SC170, SC171)

Each PWH feature ID from the V00.71 implementation plan, and each
MFA work package of V00.86.00 (section MFA), is mapped to:

- the implementing modules / classes,
- the tests that exercise it,
- the standards rows it satisfies,
- and the relevant CWEs.

Status legend identical to `asvs-v2-mapping.md`, with one addition:
🔌 marks an SPI whose types ship and are unit-tested, but which no code
of the framework calls or registers in this release (since 00.87.00,
SL117). Such a row is no implemented control; `gaps.md` names it under
"Documented limitations".

## A — Core hashing pipeline

| ID    | Feature                                          | Status | Code                                                      | Tests                                                | Standards            | CWE       |
|-------|--------------------------------------------------|:------:|-----------------------------------------------------------|------------------------------------------------------|----------------------|-----------|
| PWH-A1 | `PasswordHashingService` facade                  | ✅ | `credential.password.PasswordHashingService`              | `DefaultPasswordHashingServiceTest`                  | ASVS 2.4.1            | CWE-287   |
| PWH-A2 | Sealed `CredentialVerificationResult`            | ✅ | `credential.password.CredentialVerificationResult`        | ditto                                                | —                    | CWE-203   |
| PWH-A3 | `$pwh$v=1$…` envelope codec                       | ✅ | `credential.password.envelope.PasswordHashCodec`          | `PasswordHashCodecTest`                              | —                    | CWE-916   |
| PWH-A4 | Input hygiene + NFKC normalisation; hashed, verified and measured in the normalised form since 00.87.00 (SL045; up to 00.86.00 the normaliser was not called); a new password must be well-formed UTF-16 since 00.87.00 (RF04: an unpaired surrogate is refused before any KDF run) | ✅ | `credential.input.PasswordNormalizer#normalizedCopy`, `credential.password.DefaultPasswordHashingService` (`withInputPolicy`), `credential.input.PasswordInputValidator` | `PasswordNormalizerTest`, `PasswordNormalisationPipelineTest`, `PasswordInputNormalisationTest`, `PasswordNormalisationEndToEndTest`, `StandardsMappingConsistencyTest`, `PasswordInputValidatorTest`, `Argon2idInputViolationTest` | NIST 5.1.1.2          | CWE-176   |

## B — Input policy

| ID    | Feature                                          | Status | Code                                                      | Tests                                                | Standards            | CWE       |
|-------|--------------------------------------------------|:------:|-----------------------------------------------------------|------------------------------------------------------|----------------------|-----------|
| PWH-B1 | `PasswordInputPolicy` (length + violations); `defaults()` = `asvsLevel1()`: 12..1024, minimum in code points (since 00.87.00, SL047; 8 before) | ✅ | `credential.input.PasswordInputPolicy/Validator`          | `PasswordInputValidatorTest`, `PasswordInputNormalisationTest`, `StandardsMappingConsistencyTest` | ASVS 2.1.1 / 2.1.2    | CWE-521   |
| PWH-B2 | Context-aware password policy; compared under `PasswordNormalizer.comparisonForm` (NFKC, `Locale.ROOT`) since 00.87.00 (SL036) | ✅ | `credential.input.ContextAwarePasswordValidator`; wired into change and reset via `withContextAwareValidation` (SL043, 00.87.00) | `ContextAwarePasswordValidatorTest`, `ContextAwarePasswordFoldingTest`, `PasswordChangeHistoryTest`, `PasswordResetHistoryTest` | ASVS 2.1.x            | CWE-521, CWE-178, CWE-176 |

## C — Lifecycle and recovery

| ID    | Feature                                          | Status | Code                                                      | Tests                                                | Standards            | CWE       |
|-------|--------------------------------------------------|:------:|-----------------------------------------------------------|------------------------------------------------------|----------------------|-----------|
| PWH-C1 | `CredentialStore` with CAS                        | ✅ | `credential.store.CredentialStore` + `InMemoryCredentialStore` | `InMemoryCredentialStoreTest`                  | —                    | CWE-362   |
| PWH-C2 | `PasswordChangeService` with re-auth              | ✅ | `credential.change.PasswordChangeService`                 | `PasswordChangeServiceTest`                          | ASVS 2.1.5, 2.1.6; NIST 6.1.4 | CWE-287   |
| PWH-C3 | `PasswordResetService` selector/verifier          | ✅ | `credential.reset.PasswordResetService`                   | `PasswordResetServiceTest`                           | ASVS 2.5.6            | CWE-640   |
| PWH-C4 | Single-use token consumption (CAS)                | ✅ | ditto                                                     | ditto                                                | ASVS 2.5.3, 2.5.6     | CWE-294   |
| PWH-C5 | `CredentialLifecycleService` + status machine     | ✅ | `credential.lifecycle.CredentialLifecycleService`         | `CredentialLifecycleServiceTest`                     | ASVS 2.3.1 / NIST 6.4 | CWE-287   |

## D — Hashing providers

| ID    | Feature                                          | Status | Code                                                      | Tests                                                | Standards            | CWE       |
|-------|--------------------------------------------------|:------:|-----------------------------------------------------------|------------------------------------------------------|----------------------|-----------|
| PWH-D1 | JDK PBKDF2 provider                               | ✅ | `credential.password.pbkdf2.Pbkdf2PasswordHashProvider`   | `Pbkdf2PasswordHashProviderTest`                     | ASVS 2.4.1–2.4.3; NIST SP 800-132 | CWE-916   |
| PWH-D2 | Argon2id (BouncyCastle)                           | ✅ | `jCustos-crypto-bc` `Argon2idPasswordHashProvider`       | `Argon2idPasswordHashProviderTest`                   | ASVS 2.4.1, 2.4.2     | CWE-916   |
| PWH-D3 | bcrypt (BouncyCastle)                             | ✅ | `jCustos-crypto-bc` `BcryptPasswordHashProvider`         | `BcryptPasswordHashProviderTest`                     | ASVS 2.4.1, 2.4.2, 2.4.4 | CWE-916   |
| PWH-D4 | scrypt (BouncyCastle)                             | ✅ | `jCustos-crypto-bc` `ScryptPasswordHashProvider`         | `ScryptPasswordHashProviderTest`                     | ASVS 2.4.1, 2.4.2     | CWE-916   |
| PWH-D5 | Modern profile factory                            | ✅ | `BouncyCastleHashingServices.modern()`                    | `ModernProfileIntegrationTest`                       | —                    | —         |
| PWH-D7 | PKCS#11 / HSM pepper key (docs only)              | 📄 | `docs/.../pkcs11-hsm-pepper-key.md`                       | n/a                                                  | ASVS 2.4.5; NIST 5.1.1.2 | CWE-320   |

## E — Pepper

| ID    | Feature                                          | Status | Code                                                      | Tests                                                | Standards            | CWE       |
|-------|--------------------------------------------------|:------:|-----------------------------------------------------------|------------------------------------------------------|----------------------|-----------|
| PWH-E1 | `PepperService` SPI + InMemory impl               | ✅ | `credential.password.pepper.*`                            | `InMemoryPepperServiceTest`, `FilePepperServiceTest`, `KeyStorePepperServiceTest`, `PepperIntegrationTest` | ASVS 2.4.5            | CWE-522   |
| PWH-E2 | Pepper rotation `RehashReason.PEPPER_KEY_ROTATED`; stock scan for the old key id | ✅ | `RehashDecisionEngine`, `PepperKeyUsageScan` | `RehashDecisionEngineTest`, `PepperCompromisePlaybookTest`, `PepperKeyUsageScanTest` | —                    | CWE-916, CWE-778 |

## F — Compromised passwords

| ID    | Feature                                          | Status | Code                                                      | Tests                                                | Standards            | CWE       |
|-------|--------------------------------------------------|:------:|-----------------------------------------------------------|------------------------------------------------------|----------------------|-----------|
| PWH-F1 | `CompromisedPasswordChecker` SPI                  | ✅ | `credential.compromised.CompromisedPasswordChecker`        | `CompromisedPasswordCoreTest`                        | ASVS 2.1.7 (set / change only) | CWE-521   |
| PWH-F2 | Strength estimation hook                          | ⚙️ | n/a                                                       | n/a                                                  | ASVS 2.1.8            | —         |
| PWH-F3 | k-anonymity HIBP module                           | ✅ | `jCustos-credentials-hibp`                                | `HaveIBeenPwnedCompromisedPasswordCheckerTest`       | ASVS 2.1.7            | CWE-359   |
| PWH-F4 | `CheckFailurePolicy` (ALLOW / WARN / BLOCK)       | ✅ | `credential.compromised.CheckFailurePolicy`                | `CompromisedPasswordCoreTest`                        | —                    | CWE-693   |
| PWH-F5 | Check on set / change only by default             | ✅ | `CompromisedPasswordPolicy.defaults()`                    | ditto                                                | ASVS 2.1.7 (not at login) | CWE-307   |
| PWH-F6 | Local blocklist as sovereign default              | ✅ | `LocalBlocklistCompromisedPasswordChecker`                 | ditto                                                | ASVS 2.1.7 (set / change only) | CWE-521   |

## G — Password history (opt-in)

| ID    | Feature                                          | Status | Code                                                      | Tests                                                | Standards            | CWE       |
|-------|--------------------------------------------------|:------:|-----------------------------------------------------------|------------------------------------------------------|----------------------|-----------|
| PWH-G1 | `PasswordHistoryService` + store SPI              | ✅ | `credential.history.*`; wired into change and reset via `withPasswordHistory`, checked after the current password is proven (SL043, 00.87.00) | `PasswordHistoryServiceTest`, `PasswordChangeHistoryTest`, `PasswordResetHistoryTest` | ASVS 2.2.3, 2.1.10 (opt-in deviation) | CWE-262   |

## J — Trust / supply chain (docs only)

| ID    | Feature                                          | Status | Doc                                                       |
|-------|--------------------------------------------------|:------:|-----------------------------------------------------------|
| PWH-J6 | JDK distribution selection                        | 📄 | `jdk-distribution-trust.md`                                |
| PWH-J7 | SBOM and provenance                                | 📄 | `sbom-and-provenance.md`                                   |
| PWH-J8 | FIPS profile boundary                              | 📄 | `fips-profile.md`                                          |

## K — Rate limit and abuse

| ID    | Feature                                          | Status | Code                                                      | Tests                                                | Standards            | CWE       |
|-------|--------------------------------------------------|:------:|-----------------------------------------------------------|------------------------------------------------------|----------------------|-----------|
| PWH-K1 | `AbuseDetectionService` + multi-dim limits        | ✅ | `credential.abuse.*`                                       | `InMemoryAbuseDetectionServiceTest`                  | ASVS 2.2.1 / NIST 5.2.2 | CWE-307 |
| PWH-K2 | Stuffing / spraying / reset detectors — building block only, wired by the integrator: neither a DX bootstrap nor `withAbuseDetection(...)` builds or feeds the monitor, its signals go only to the integrator's `signalSink`, and no audit event carries them (SC182) | 🔌 | `credential.abuse.AbusePatternMonitor`                     | `AbusePatternMonitorTest`, `AbusePatternMonitorResetByClientTest`, `AbusePatternMonitorArrivalOrderTest` | —                    | CWE-307   |

## M — Metrics

| ID    | Feature                                          | Status | Code                                                      | Tests                                                | Standards            | CWE       |
|-------|--------------------------------------------------|:------:|-----------------------------------------------------------|------------------------------------------------------|----------------------|-----------|
| PWH-M1 | `CredentialJCustosMetrics` SPI — SPI only, no consumer in this release: nothing publishes a `CredentialMetricEvent` (SL117) | 🔌 | `credential.metrics.*`                                     | `CredentialMetricEventTest`, `UnwiredCredentialSpiDocumentationTest` | —                    | CWE-778   |

## N — Audit

| ID    | Feature                                          | Status | Code                                                      | Tests                                                | Standards            | CWE       |
|-------|--------------------------------------------------|:------:|-----------------------------------------------------------|------------------------------------------------------|----------------------|-----------|
| PWH-N1 | Sealed `AuditEvent` family                        | ✅ | `audit.*`                                                  | `CredentialAuditPublisherTest`                       | — (no section in 800-63B-3) | CWE-778   |

## Q — Emergency operations

| ID    | Feature                                          | Status | Code                                                      | Tests                                                | Standards            | CWE       |
|-------|--------------------------------------------------|:------:|-----------------------------------------------------------|------------------------------------------------------|----------------------|-----------|
| PWH-Q1…Q8 | Playbooks + EmergencyPolicyOverride            | ✅ | `credential.emergency.*` + `docs/.../playbooks/`           | `MassCredentialStatusChangeTest`                     | —                    | CWE-284   |

## R — Tenant policies

| ID    | Feature                                          | Status | Code                                                      | Tests                                                | Standards            | CWE       |
|-------|--------------------------------------------------|:------:|-----------------------------------------------------------|------------------------------------------------------|----------------------|-----------|
| PWH-R1 | `TenantCredentialContext` — SPI only, no consumer in this release: no credential operation takes it (SL117) | 🔌 | `credential.tenant.*`                                      | `TenantAwareResolverTest`, `UnwiredCredentialSpiDocumentationTest` | —                    | CWE-284   |
| PWH-R2 | Tenant-aware `PasswordHashPolicy` resolver — SPI only, no consumer in this release: one policy for every tenant (SL117) | 🔌 | ditto                                                     | ditto                                                | —                    | CWE-284   |
| PWH-R3 | Tenant-aware pepper resolver — SPI only, no consumer in this release: one pepper for every tenant (SL117) | 🔌 | ditto                                                     | ditto                                                | —                    | CWE-320   |

## S — Compliance traceability (this document)

| ID    | Feature                                          | Status | Doc                                                       |
|-------|--------------------------------------------------|:------:|-----------------------------------------------------------|
| PWH-S1 | ASVS V2 mapping                                   | 📄 | `asvs-v2-mapping.md`                                       |
| PWH-S2 | NIST SP 800-63B mapping                           | 📄 | `nist-800-63b-mapping.md`                                  |
| PWH-S3 | Traceability matrix                                | 📄 | this file                                                  |
| PWH-S4 | Gap tracking                                       | 📄 | `gaps.md`                                                  |

## T — Token / API-key

| ID    | Feature                                          | Status | Code                                                      | Tests                                                | Standards            | CWE       |
|-------|--------------------------------------------------|:------:|-----------------------------------------------------------|------------------------------------------------------|----------------------|-----------|
| PWH-T1 | `TokenDigestService` (selector/verifier)          | ✅ | `credential.token.TokenDigestService`                      | `TokenDigestServiceTest`                             | ASVS 2.10.3           | CWE-294   |
| PWH-T2 | API key / refresh token rotation hooks            | ⚙️ | `credential.token.*` consumers                             | —                                                    | ASVS 2.10.1 (partial) | CWE-321   |

## MFA — Second factors, step-up and single-use tokens (V00.86.00)

IDs are the work packages of `Implementierungsplan.md` of
V00.86.00 with the prefix `MFA-`. Code paths are relative to
`eu.jsentinel.jcustos` unless a module is named; every type is
`@ExperimentalJCustosApi`. Tests use real stores, servers and the
webauthn4j-test emulators, no mocks.

| ID    | Feature                                          | Status | Code                                                      | Tests                                                | Standards            | CWE       |
|-------|--------------------------------------------------|:------:|-----------------------------------------------------------|------------------------------------------------------|----------------------|-----------|
| MFA-ER07-B.1 | Single-use token core (atomic issue and claim, sibling rules, bounded) | ✅ | `credential.token.single.*` (`SingleUseTokenStore`, `InMemorySingleUseTokenStore`, `SingleUseTokenService`) | `InMemorySingleUseTokenStoreContractTest` (`SingleUseTokenStoreContract`), `SingleUseTokenStoreContractCatchesTenantBlindStoreTest` (SC111), `SingleUseTokenServiceTest`, `SingleUseTokenStoreContractCatchesNonAtomicStoreTest` | ASVS 2.5.6, 2.6.1 | CWE-362, CWE-640, CWE-770 |
| MFA-ER07-B.2 | Reset and e-mail verification on the single-use core | ✅ | `credential.reset.PasswordResetService`, `accountlifecycle.*` | `ResetSingleUseCoreTest`, `AccountLifecycleSingleUseCoreTest`, `ResetTokenStoreContractCatchesTwoStepConsumeTest` | ASVS 2.5.6 | CWE-362, CWE-640 |
| MFA-ER07-B.3 | Single-use tokens in Eclipse Store, adoption of open tokens | ✅ | `jCustos-persistence-eclipsestore` `EclipseStoreSingleUseTokenStore` | `EclipseStoreSingleUseTokenStoreContractTest`, `SingleUseTokenLayoutCompatibilityTest` | — | CWE-613, CWE-640 |
| MFA-S1 | WebAuthn ceremonies on webauthn4j (origin, RP ID, UV, counter, attestation); since RF12 started and finished only through `DefaultWebAuthnCeremonyService` | ✅ | `jCustos-webauthn` `WebAuthnCeremonies` (package-private verification core), `DefaultWebAuthnCeremonyService`, `WebAuthnConfiguration` | `WebAuthnCeremoniesTest`, `NitrokeyThreeAttestationTest`, `WebAuthnModuleBoundaryTest` | ASVS 2.2.4, 2.2.6, 2.3.2, 2.9.1–2.9.3; NIST 5.1.7, 5.1.9, 5.2.5, 6.1.3 | CWE-287, CWE-294, CWE-346 |
| MFA-S2a | Security-key policy, merge of role rules, multi-factor audit | ✅ | `credential.webauthn.policy.*`, `audit.MultiFactorAuditEvent` | `SecurityKeyPolicyMergeTest`, `SecurityKeyPolicyConflictsTest`, `MultiFactorAuditRecordsTest`, `MultiFactorEventsTest` | ASVS 2.2.4; NIST 5.2.5 | CWE-284, CWE-778 |
| MFA-S2b | Store SPIs for keys, account state, assurance; ceremony store | ✅ | `credential.webauthn.store.*`, `authentication.assurance.AuthenticationAssuranceStore` | `InMemoryWebAuthnCredentialStoreContractTest`, `InMemoryWebAuthnCeremonyStoreContractTest`, `WebAuthnStoreContractsCatchBrokenStoresTest` | ASVS 2.9.2 | CWE-362, CWE-384, CWE-770 |
| MFA-S3 | Separate lockout per sign-in path, administrative lock on every path | ✅ | `bruteforce.SignInPathPolicies`, `bruteforce.SignInPath` | `SignInPathPoliciesTest`, `SignInPathPoliciesConcurrencyTest`, `RestLockoutAdministrationSignInPathTest` | ASVS 2.2.1; NIST 5.2.2 | CWE-307 |
| MFA-S4a | Second-factor step of the Vaadin sign-in | ✅ | `jCustos-vaadin` `LoginView.afterCredentialsVerified`, `SecondFactorLogin`, `SecondFactorView` | `LoginViewSecondFactorBrowserlessTest`, `SecondFactorLoginBrowserlessTest` | ASVS 2.2.6 | CWE-287, CWE-384 |
| MFA-SC001 | A held second factor the merged rule does not accept refuses the Vaadin sign-in instead of completing with the password (00.87.00) | ✅ | `jCustos-vaadin` `LoginContinuation.forAccount`, `jCustos-core` `SecondFactorInventorySource.heldFactors`, `StoreSecondFactorInventorySource`, `HeldSecondFactors` | `LoginContinuationTest`, `LoginViewSecondFactorBrowserlessTest`, `StoreSecondFactorInventorySourceTest` | ASVS 2.2.6 | CWE-308, CWE-287 |
| MFA-S4b | Vaadin WebAuthn bridge, key as second factor, passwordless sign-in | ✅ | `jCustos-webauthn-vaadin` `WebAuthnBridge`, `SecurityKeyLoginSupport`; `jCustos-webauthn` `DefaultWebAuthnCeremonyService` | `SecurityKeySecondFactorBrowserlessTest`, `SecurityKeyLoginSupportBrowserlessTest`, `DefaultWebAuthnCeremonyServiceTest` | ASVS 2.2.4, 2.9; NIST 5.2.5 | CWE-287, CWE-208, CWE-770 |
| MFA-S4c | Self-service of keys, last required key refused | ✅ | `credential.webauthn.account.DefaultSecurityKeyAccountService`, `SecurityKeyManagementPanel` | `DefaultSecurityKeyAccountServiceTest`, `SecurityKeyManagementPanelBrowserlessTest` | ASVS 2.3.2, 2.5.5 | CWE-639, CWE-362 |
| MFA-S5a | Assurance, step-up requirement, `requireFreshProof` | ✅ | `authentication.assurance.StoreBackedStepUpService`, `StepUpRequirement`, `JCustosPolicies.requireFreshProof` | `StepUpRequirementTest`, `StoreBackedStepUpServiceTest`, `RequireFreshProofTest` | ASVS 2.2.7 | CWE-306, CWE-384 |
| MFA-S5b | Step-up dialog instead of refusal (Vaadin) | ✅ | `jCustos-vaadin-starter` `StepUpGuard`, `jCustos-webauthn-vaadin` `StepUpDialog` | `StepUpGuardBrowserlessTest`, `StepUpDialogBrowserlessTest` | ASVS 2.2.7 | CWE-306 |
| MFA-S5c | Role changes raise the version, roles withheld until enrolment | ✅ | `authorization.api.roles.VersionBumpingRoleAssignmentStore`, `credential.webauthn.requirement.*` | `VersionBumpingRoleAssignmentStoreTest`, `RoleWithholdingServiceTest`, `WithholdingAuthorizationServiceTest` | — | CWE-613, CWE-863 |
| MFA-S6 | Key administration with enrolment link, four-eyes rule | ✅ | `credential.webauthn.account.DefaultSecurityKeyAdministration`, `credential.webauthn.enrolment.EnrolmentLinkRedemption` | `DefaultSecurityKeyAdministrationTest`, `EnrolmentLinkRedemptionTest`, `SecurityKeyAdministrationBrowserlessTest` | ASVS 2.5.7; NIST 6.1.2.3 | CWE-367, CWE-640 |
| MFA-S7 | Eclipse-Store adapters of the security-key stores | ✅ | `jCustos-persistence-eclipsestore` (`webAuthnCredentialStore()`, `securityKeyAccountStateStore()`, `authenticationAssuranceStore()`) | `EclipseStoreWebAuthnCredentialStoreContractTest`, `SecurityKeyStoresLayoutCompatibilityTest`, `EclipseStoreSecurityKeyStoresTest` | — | CWE-362, CWE-770 |
| MFA-S8 | Recovery codes for keys and TOTP | ✅ | `credential.webauthn.recovery.*` | `DefaultRecoveryCodeServiceTest`, `RecoveryCodeFormatTest`, `RecoveryCodesPanelBrowserlessTest`, `EclipseStoreRecoveryCodeStoreTest` (SC109) | ASVS 2.6.1–2.6.3, 2.2.6; NIST 5.1.2 | CWE-204, CWE-208, CWE-294, CWE-770, CWE-799 |
| MFA-S9 | DX bootstrap `.securityKeys(...)`, diagnostics, `STRICT` | ✅ | `jCustos-dx` `SecurityKeyChecks`, `SecurityKeyDiagnosticCodes`, `WebAuthnDiagnosticContributor` | `SecurityKeyBootstrapTest`, `VaadinSecurityKeysBootstrapTest`, `RestSecurityKeysBootstrapTest`, `SecondFactorOperationsManualTest` | ASVS 2.2.3 | CWE-1188 |
| MFA-S10a | WebAuthn ceremonies over REST, interim token of the 2FA login | ✅ | `jCustos-webauthn-rest` `WebAuthnRestHandler`; `jCustos-rest` `RestSecondFactorTokens` | `WebAuthnRestSignInHttpTest`, `WebAuthnRestRegistrationHttpTest`, `RestSecondFactorTokensTest` | ASVS 2.9; NIST 5.2.5 | CWE-287, CWE-352 |
| MFA-S10b | Key management, recovery codes, enrolment and administration over REST | ✅ | `jCustos-webauthn-rest` `WebAuthnRestHandler` | `WebAuthnRestKeyManagementHttpTest`, `WebAuthnRestRecoveryHttpTest`, `WebAuthnRestAdministrationHttpTest` | ASVS 2.6, 2.3.2 | CWE-639 |
| MFA-S11a/b | Enterprise authorisation server: key after the password, passkey, consent step-up | ✅ | enterprise `jCustos-oauth2-server` (`PersonAssurance`, `Builder.securityKeys`, `Builder.passwordless`) | enterprise `jCustos-oauth2-server` tests (loopback HTTP, webauthn4j-test) | ASVS 2.2.4, 2.9; NIST 5.2.5 | CWE-287, CWE-352 |
| MFA-S12 | Emergency access for the last administrator (host CLI, PUK) | ✅ | `credential.webauthn.emergency.*`, `jCustos-admin-cli` `JCustosAdminCli`, `EmergencyAccessService` | `EmergencyAccessServiceTest`, `FileEmergencyAccessStoreContractTest`, `LocalOnlyBoundaryTest`, `EmergencyAccessOperationsManualTest` | — | CWE-284, CWE-307 |
| MFA-S13 | Documentation, operations guide, release notes | 📄 | `docs/operations/second-factors.md`, this file, `gaps.md`, `asvs-v2-mapping.md`, `nist-800-63b-mapping.md` | `SecondFactorOperationsManualTest`, `MultiFactorMigrationNotesTest`, `EmergencyAccessOperationsManualTest` | — | — |
| MFA-T1 | RFC 6238 TOTP without a third-party library | ✅ | `authentication.totp.TotpGenerator`, `TotpVerifier` | `TotpGeneratorTest` (RFC test vectors), `TotpVerifierTest` | ASVS 2.8.1, 2.8.3, 2.8.4; NIST 5.1.4 | CWE-294, CWE-208 |
| MFA-T2 | Sealed TOTP secrets, compare-and-set store | ✅ | `authentication.totp.AesGcmTotpSecretCipher`, `TotpCredentialStore` | `AesGcmTotpSecretCipherTest`, `InMemoryTotpCredentialStoreContractTest`, `EclipseStoreTotpCredentialStoreContractTest` | ASVS 2.8.2, 2.8.4 | CWE-311, CWE-362 |
| MFA-T3 | TOTP enrolment, sign-in, step-up, administrative reset | ✅ | `authentication.totp.service.*` | `TotpServicesFlowTest`, `TotpServiceBuildingBlocksTest` | ASVS 2.8.5, 2.8.6 | CWE-203, CWE-307 |
| MFA-T4 | TOTP in Vaadin (QR set-up, second factor, step-up, reset) | ✅ | `jCustos-vaadin` `totp.vaadin.*` | `TotpEnrolmentPanelBrowserlessTest`, `TotpSecondFactorBrowserlessTest`, `QrCodeTest` | ASVS 2.8 | CWE-367, CWE-532 |
| MFA-T5 | TOTP over REST | ✅ | `jCustos-rest` `TotpRestHandler` | `TotpRestEnrolmentHttpTest`, `TotpRestVerifyHttpTest`, `TotpRestAdministrationHttpTest` | ASVS 2.8 | CWE-203 |
| MFA-B1 | Assurance levels, authentication context, acr/amr vocabulary | ✅ | `authentication.assurance.AssuranceLevel`, `AuthenticationContext`, `DefaultAssuranceVocabulary` | `AuthenticationContextTest`, `DefaultAssuranceVocabularyTest` | RFC 8176 | — |
| MFA-B2 | OIDC request carries `acr_values`, `max_age`, `prompt`; enforced on the ID token | ✅ | `oauth2.api.AuthorizationCodeFlow.StartRequestParams`, `IdTokenExpectations.forRequest` | `RequestedAuthenticationFlowTest`, `OAuth2CallbackRequestedAuthenticationTest` | OIDC Core 3.1.2.1 | CWE-287, CWE-384 |
| MFA-B3 | Upstream acr/amr rated as assurance level | ✅ | `oidc.api.UpstreamAssuranceMappers`, `UpstreamAssuranceTable` | `UpstreamAssuranceTableTest`, `OidcAuthenticatedLevelAndFreshnessTest` | — | CWE-863 |
| MFA-B4 | Step-up at the identity provider, same subject only | ✅ | `jCustos-oauth2-vaadin` `FederatedStepUp`, `jCustos-identity-oidc-vaadin` `FederatedStepUpGuard` | `FederatedStepUpCallbackTest`, `FederatedStepUpGuardTest`, `OAuth2CallbackStepUpTest` | — | CWE-287, CWE-113 |
| MFA-B5/B6 | Enterprise authorisation server reads `acr_values` and carries `auth_time`/`amr`/`acr` | ✅ | enterprise `jCustos-oauth2-server` (`AuthenticationContextClaims`) | enterprise `AuthenticationRequestParametersTest` and server tests | RFC 9068 | CWE-863 |

## Maintenance

This matrix is the single source of truth for the relationship
between feature IDs, code, tests, standards, and CWEs. When a
prompt lands, its row count grows in lockstep.
