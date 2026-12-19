# jCustos V00.86.00 — MFA core: security keys and passkeys, TOTP, recovery codes, step-up and the acr/amr bridge

> **Draft (work package S13).** Test counts, mutation coverage and the results of the release gates
> (standards pass, exit review, PIT) are filled in by the closing phase. Sections marked
> *to be completed* are placeholders.

**Theme:** a second factor for jCustos applications. Security keys and passkeys (WebAuthn/FIDO2),
one-time codes from an authenticator app (TOTP) and recovery codes can be required per role, proved
again for sensitive operations (step-up), carried as `acr`/`amr` from and to OpenID providers, and
recovered by an emergency access for the last administrator. The single-use token services of the
password reset and the e-mail verification move onto a shared core on the way.

1. **Security keys and passkeys** (S1–S12): ceremonies on webauthn4j 0.32.0 for registration,
   second factor, passwordless sign-in and step-up; a per-role policy (required, required second
   factor, optional, disabled) with attested hardware for roles that need it; self-service,
   administration with enrolment links, Vaadin views, REST endpoints and a DX bootstrap that refuses
   a misconfiguration in `STRICT`.
2. **TOTP** (T1–T5): RFC 6238 without a third-party library, secrets sealed with AES-256-GCM, a replay
   barrier per account, set-up with a QR code from an own SVG encoder, sign-in, step-up and
   administrative reset in Vaadin and over REST.
3. **Recovery codes, step-up and session assurance** (S5a–S5c, S8): every sign-in records its proofs;
   policies ask for a fresh proof (`requireFreshProof`); Vaadin opens a dialog instead of refusing
   the navigation; a role with a requirement is withheld from a session that never proved the
   factor, and a role change ends the subject's sessions.
4. **acr/amr in both directions** (B1–B4; B5/B6 in the enterprise edition): assurance levels and a
   shared vocabulary; the OIDC relying party requests and enforces `acr_values`/`max_age`, rates the
   provider's `acr`/`amr` and sends a session back to its provider for a step-up.
5. **Single-use token core** (ER07-B.1–B.3): atomic issue and redemption with sibling retirement for
   reset links, verification links, challenges, enrolment links and recovery codes, also in Eclipse
   Store.

**Statement of additivity.** Everything new is opt-in and `@ExperimentalJCustosApi` with
`@since 00.86.00`; an application that does not configure a second factor signs in as before. No
security check or default was relaxed. The release breaks source compatibility where a sealed
hierarchy, an enum or a record grows, which cannot be avoided: exhaustive `switch` expressions over
`AuditEvent` and `CredentialChangeListener.Cause` (gaps G08 and G14 of the concept review) and over
`CredentialType`, `AbuseAttemptType` and `PasswordResetRejected.Reason`, and record patterns over
records that gained a component. In addition, subclasses of `LoginView` and `SecondFactorView` that
declare a method of the same name as one of the new methods must rename it. The Eclipse-Store
storage gains tables whose first use is a point of no return. All of this is described under
"Upgrading".

Community and enterprise are released together as 00.86.00. The release appears on
`repo.jsentinel.eu` on the day it is made and reaches Maven Central only with a later monthly
deploy.

## Headline change

Before 00.86.00 a verified password completed the login. Now the login view asks the application
once more, after the password and before the session id rotates:

```java
@Route("login")
public final class MyLoginView extends LoginView {

  @Override
  protected LoginContinuation afterCredentialsVerified() {
    MyUser user = (MyUser) CurrentSubject.current().orElseThrow();
    return LoginContinuation.forAccount(evaluator, inventorySource,
        TenantId.DEFAULT, SubjectId.of(user.id()), user.roleNames(), MySecondFactorView.class);
  }
}
```

The default answer, `LoginContinuation.complete()`, keeps the behaviour of 00.85.00. With a rule that
asks for a second factor, nobody is signed in, the session id does not rotate and no proof is
recorded until the second factor completes the login.

## What's new in detail

### Single-use token core (ER07-B, decisions ER07-B-1 and ER07-B-2)

| Area | Change |
|---|---|
| Core (ER07-B.1) | `credential.token.single`: `SingleUseTokenStore<R>` with the atomic operations `issueReplacingOpen` and `claim`, `SiblingRule` (`RETIRE_ON_ISSUE_AND_CLAIM`, `RETIRE_ON_ISSUE`, `NONE`), `ClaimOutcome`, `InMemorySingleUseTokenStore` (bounded, never displaces another owner's open token), `SingleUseTokenService` (throttle, constant-time verifier check, audit per purpose, `issueGeneration` for recovery codes); `SingleUseTokenStoreContract` in the testkit with race tests. |
| Services (ER07-B.2) | `credential.reset.PasswordResetService`, `accountlifecycle.PasswordResetService` and `EmailVerificationService` run on the core: redemption and sibling retirement happen in one step, two concurrent redemptions of sibling links consume exactly one, refusals are audited (`PasswordResetRejected`, new `EmailVerificationRejected`). `accountlifecycle.PasswordResetService` is deprecated (decision ER07-B-1, option a); the old account-lifecycle stores and the constructors over them were removed before the release (RF08-D3, see "Upgrading"). |
| Eclipse Store (ER07-B.3) | `EclipseStoreJCustosStorage.singleUseTokenStore(Class<R>[, int])` with one table per purpose, and `resetTokenStore()`, the first persistent `ResetTokenStore`. Open tokens of the earlier account-lifecycle tables are moved, not copied, on the first use of the matching view (decision ER07-B-2, option a, refined); `persistence/single-use-tokens-adopted` logs the result. |

### Security keys and passkeys (S1–S12)

| Area | Change |
|---|---|
| Ceremonies (S1, S4b) | New module `jCustos-webauthn` on webauthn4j 0.32.0: exact origin set, `crossOrigin` refused, RP ID hash, user presence always, user verification when required, signature counter with suspension on regression, attestation against trust anchors (`fido-u2f` refused under attested hardware, `android-safetynet` refused). `DefaultWebAuthnCeremonyService` is the operational entry point: single-use challenges bound to tenant, session or transaction and kind; volume throttle on every start; `SignInPath.SECURITY_KEY` on every assertion; a dummy key for unknown credential ids. Nitrokey 3 AAGUIDs and certificates: `docs/security/webauthn/nitrokey-3.md`. |
| Policy (S2a) | `credential.webauthn.policy`: `RoleSecurityKeyRule` (`required`, `requiredSecondFactor`, `optional`, `disabled`), `SecurityKeyPolicy` (enrolment period 7 days, step-up age 5 minutes, 10 recovery codes), `SecurityKeyPolicyEvaluator` merging the rules of all roles; a conflict fails the sign-in closed (`webauthn/policy-conflict`, `totp/policy-conflict`). |
| Audit (S2a) | 26 records in the sealed group `MultiFactorAuditEvent` and one event type each in `jCustos-events` (`MultiFactorEvents`); keys appear only as `SecurityKeyRef`, sessions as `SessionRef`. |
| Stores (S2b, S7) | `WebAuthnCredentialStore`, `SecurityKeyAccountStateStore`, `AuthenticationAssuranceStore`, the ceremony and enrolment-link stores on the single-use core, in memory and in Eclipse Store, with testkit contracts. |
| Lockout per path (S3) | `SignInPathPolicies`: one `LoginAttemptPolicy` per `SignInPath` (`PASSWORD`, `SECURITY_KEY`, `TOTP`, `RECOVERY_CODE`, `ENROLMENT_LINK`), the administrative lock reaches every path through a `SubjectSignInGate` (decision WebAuthn-6). `LockoutManagementView` and `RestLockoutAdministrationHandler` show and lift lockouts per path. |
| Vaadin (S4a–S4c, S5b, S6) | `LoginView.afterCredentialsVerified()`, `SecondFactorView`; new module `jCustos-webauthn-vaadin` with `WebAuthnBridge`, the key as second factor, the passwordless button (`SecurityKeyLoginSupport`), `SecurityKeyManagementPanel`, `StepUpDialog`, `SecurityKeyAdministrationView` and `EnrolmentLinkView`; `StepUpGuard` in `jCustos-vaadin-starter` opens the dialog instead of refusing a navigation. |
| Step-up and roles (S5a, S5c) | `StepUpRequirement`, `StoreBackedStepUpService`, `JCustosPolicies.requireFreshProof`; `VersionBumpingRoleAssignmentStore` (a role change ends the subject's sessions), `SecurityKeyRequirementTracker` (enrolment period), `RoleWithholdingService` and `WithholdingAuthorizationService` (a role with a requirement is withheld until the session proved the factor). |
| Administration (S6) | `SecurityKeyAdministration`: remove a key, reset all keys with a single-use enrolment link (24 hours), four-eyes rule, fresh proof of the administrator, mandatory reason. |
| DX (S9) | `.securityKeys(services[, config])` on the Vaadin, REST and standalone bootstraps; findings in `SecurityKeyDiagnosticCodes`, `STRICT` refuses every `ERROR`; configuration keys `jcustos.webauthn.*`. |
| REST (S10a, S10b) | New module `jCustos-webauthn-rest`: `WebAuthnRestHandler` below `/auth/webauthn` for ceremonies, key management, recovery codes, enrolment and administration; `RestSecondFactorTokens` (interim token of the 2FA login) and `RestAuthenticationAssurance` in `jCustos-rest`. |
| Emergency access (S12, decision WebAuthn-7 a) | New module `jCustos-admin-cli`: `jcustos-admin emergency-puk-setup` and `emergency-enrolment --account NAME` on the host, with a PUK stored only as a KDF hash (`EmergencyAccessStore`, `FileEmergencyAccessStore`); a 30-minute single-use enrolment link for one administrator with a hardware requirement; every issue and refusal raises an alarm. |

### TOTP (T1–T5, decisions TOTP-1 to TOTP-3)

| Area | Change |
|---|---|
| Core (T1) | `authentication.totp`: `TotpGenerator`, `TotpVerifier` (window ±1 step, constant time, replay refused), `TotpParameters` (SHA-1/256/512, 6 or 8 digits, 30-second step). |
| Secrets (T2) | `AesGcmTotpSecretCipher` (AES-256-GCM, associated data bind tenant, account and enrolment; keys from an owner-only directory or the environment, rotation with retired keys; decision TOTP-3 a), `TotpCredentialStore` with compare-and-set, in memory and in Eclipse Store. |
| Services (T3) | `TotpEnrolmentService`, `TotpVerificationService` (own counter, 5 failures in 15 minutes), `TotpAdministration` (reset with four-eyes rule). TOTP is offered only to roles whose rule accepts it, never under a hardware requirement (decision TOTP-1 a). |
| Vaadin (T4) | `TotpEnrolmentPanel` with a QR code from the own encoder `QrCode` (decision TOTP-2 a), TOTP in `SecondFactorView` and in the step-up dialog, `TotpAdministrationView`. |
| REST (T5) | `TotpRestHandler` in `jCustos-rest` below `/auth/totp` and `/admin/second-factors/totp`. |

### Recovery codes (S8, decision WebAuthn-5)

16 Crockford Base32 characters per code, hashed with the password pipeline (envelope type
`RECOVERY_CODE`), one generation at a time, shown once; usable for security keys and TOTP, never
for roles with a hardware requirement. An unknown or refused account is answered like a wrong code
after the same single KDF run.

### acr/amr bridge (B1–B4, decisions BR-1 and BR-2)

| Area | Change |
|---|---|
| Vocabulary (B1) | `AssuranceLevel` (`SINGLE_FACTOR` < `MULTI_FACTOR` < `PHISHING_RESISTANT` < `HARDWARE_BOUND`), `AuthenticationContext`, `AssuranceVocabulary` with the RFC 8176 `amr` values and the outgoing `acr` values `urn:jcustos:acr:sf`, `urn:jcustos:acr:mfa`, `phr`, `phrh` (decision BR-1 a). |
| Request (B2) | `StartRequestParams.withAcrValues/withMaxAge/withPrompt`; the requested authentication is kept with the state, and `IdTokenExpectations.forRequest(...)` enforces it on the ID token. Up to 00.85.00 the recommended `IdTokenExpectations.of(...)` enforced neither `acr` nor `max_age` (gap G17). |
| Rating (B3) | `UpstreamAssuranceMapper` with presets for Entra, Keycloak, Okta, Auth0 and Google; unknown values count as `SINGLE_FACTOR` (decision BR-2 a); `@OidcAuthenticated(minimumLevel, maxAge)`. |
| Step-up at the provider (B4) | `FederatedStepUp` and `FederatedStepUpGuard`: a session below the required level is sent back to its provider; the callback replaces the facts only for the same `iss` and `sub`, another subject ends the session (`FederatedStepUpSubjectMismatch`). REST challenges carry `acr_values`, `max_age` and `prompt` hints. |

### Mutation survivors of 00.85.00 (PIT85.1)

The 7 surviving mutants on the PKCS#11 path of `KeyStorePepperService` are dealt with: six killed,
the seventh (a null guard in `isSunPkcs11`) was equivalent and moved to where its mutant is killed.
They survived because `SoftHsmPkcs11PepperTest` ran only with a hand-configured token, which the PIT
minion does not receive. The test now provisions its own SoftHSM token wherever SoftHSM 2 is
installed (`-Djcustos.test.pkcs11.provision=false` turns that off). Only private code changed; the
WARN text for a key store without a provider of its own now reads "the key store has no provider of
its own".

| `KeyStorePepperService` (PIT, default mutators) | Killed/total | Package `credential.password.pepper` |
|---|---:|---:|
| 00.85.00, no SoftHSM | 108/128 | 78 % (226/289) |
| 00.85.00, token configured by hand | 112/128 | 80 % (230/289) |
| 00.86.00, no configuration | 119/127 | 82 % (237/288) |

## Lifecycle of a sign-in with a second factor

```text
password verified ──► afterCredentialsVerified()
                       ├─ Complete ─────────────► rotate session id, record PASSWORD proof, app
                       ├─ Refused(code) ────────► LoginFailed, session ended
                       └─ SecondFactorRequired ─► PendingSecondFactor (2 min, nobody bound)
                                                   ├─ key / TOTP / recovery code verified
                                                   │    └─► rotate, bind, record PASSWORD + factor
                                                   └─ 5 failures, expiry, other login ─► dropped
```

Later in the session a `requireFreshProof` policy asks for a proof at most five minutes old; the
step-up dialog (Vaadin) or a `401` with `WWW-Authenticate: StepUp method="HARDWARE"`/`"MFA"` (REST)
asks for it.

## What V00.86.00 does NOT do

- No SMS, e-mail or push one-time codes (ASVS V2.7); no HOTP.
- No FIDO Metadata Service: a key class asking for MDS is refused at registration
  (`webauthn/mds-not-available`); the planned reading of a BLOB from a file (open point 13) is not
  implemented.
- The password sign-in cannot be switched off for passwordless accounts: `disablePasswordSignIn` of
  the architecture is not implemented (S4c); the account state carries `passwordSignInDisabled`, but
  the password path does not honour it.
- No shared store for pending ceremonies, session assurance or interim tokens across nodes (open
  point 14): several nodes need session affinity.
- No Conditional Mediation (autofill UI) for passkeys.
- No ID token issued by the enterprise authorisation server (see the enterprise release notes).

## Known limitations

- **Ceremony-store capacity (S4b, decision item S4b-D3, open).** A node holds at most 10 000 pending
  ceremonies and 8 per session; a full store refuses new ceremonies and displaces none. The volume
  throttle blocks a client address only above 120 starts per hour and the node only above 12 000
  starts per minute - more than the store holds in its 2-minute challenge lifetime. Requests from
  about a hundred addresses can therefore fill the store, and every new ceremony on that node is
  refused until the challenges expire. Nothing is granted; it is a denial of service. The
  recommendation (c), a capacity budget of its own, is a follow-up; mitigations are in
  `docs/operations/second-factors.md`.
- **Password sign-in cannot be switched off** (S4c, see above).
- **Timing of the passwordless sign-in.** The dummy-key check equalises the signature check of an
  unknown credential id, but a known key still costs more (rule lookup, admission, store access).
- **Secrets in the Vaadin session state.** Until the holder closes the panel, shown recovery codes,
  enrolment links, the QR markup and the manual TOTP key stay as strings in the session's
  server-side component state and are serialised with it where sessions are persisted.
- **TOTP key rotation** cannot list the accounts still sealed with a retired key; keep the retired
  key until every account signed in since the rotation or was reset.
- **Failed administrative key reset is not a rollback** (S6): the link is withdrawn, but recovery
  codes already retired, keys already removed (a key store failing half-way may have removed some)
  and sessions, tokens and step-up assurances already revoked stay so; repeating the reset
  completes it.

## Decisions

Decided by the maintainer:

| Item | Question | Decided option |
|---|---|---|
| WebAuthn-V (`855a97b3`) | Version allocation of the WebAuthn feature, merge of the MFA items | (a) 00.86.00, items merged |
| WebAuthn-1 (`efab8f65`) | Which library verifies WebAuthn on the server? | webauthn4j (0.32.0) |
| WebAuthn-2 (`e063c6b2`) | How is the key used at sign-in? | Second factor as the default for roles with a requirement; passwordless and either selectable per role |
| WebAuthn-3 (`bf4cb904`) | Which keys are accepted for roles with a requirement? | Attested hardware against trust anchors and AAGUID allow list |
| WebAuthn-4 (`6a4402cf`) | First key of an account with a requirement, replacement of a lost key | Enrolment period with withheld role; administrative reset with enrolment link |
| WebAuthn-5 (`eea34e51`) | Recovery codes for the loss of all keys? | Yes, except for roles with a hardware requirement |
| WebAuthn-6 (`e7ef06be`) | Separate lockout per sign-in path? | Yes; password failures do not lock the key |
| WebAuthn-7 (`3ea45f5e`) | Emergency access for the last administrator | (a) Host command with PUK |
| WebAuthn-OP (`bf5912fa`) | Open points 3–17 of the architecture | (a) As proposed; conservative reading of 13, 14, 16, 17 |
| TOTP-1 (`e9292702`) | Combination of TOTP with keys | (a) TOTP for roles without a hardware requirement |
| B1-D4 (`4ce6b04e`) | Spelling of identifiers: `ENROLMENT` or `ENROLLMENT` | `ENROLMENT`, as the existing API |
| RF08-D2 (`0b3523ba`) | Keep the key-based `SingleUseTokenStore.claim` as a default method? | (b) Remove it; security before backward compatibility |
| RF08-D3 (`ef3d8bc8`) | Keep the deprecated account-lifecycle token-store interfaces? | (a) Remove them and everything that exists only for them |
| RF08-D1 (`076d957b`) | How is a stale claim signalled? | (a) `ClaimOutcome.Stale`, mapped to `RedeemRefusal.Unknown` by the service (no oracle towards the holder) |
| RF08-D4 (`36410b82`) | What becomes of the `ResetTokenStore` family (`credential.reset`)? | (a) Kept for now: its adapter already claims by record; a replacement SPI is a later decision |
| RF08-D5 (`4b088358`) | Keep the deprecated `accountlifecycle.PasswordResetService`? | (a) Kept until RF08-D4 is followed up |
| RF09-D1 (`11a31406`) | Is the removal epoch kept per store or per account? | (a) One counter per store, not persisted |

Implemented with option (a) of the implementation plan; the decision items are in the tracker:
ER07-B-1 (`e37105c2`, deprecate `accountlifecycle.PasswordResetService`, no removal date), ER07-B-2
(`8f8ac894`, refinement `0e2d5e77`: move open tokens of the earlier tables once), TOTP-2 (`95c484d6`,
own SVG encoder), TOTP-3 (`f2e28b8e`, sealing key configured like the pepper, PKCS#11 later), BR-1
(`a2cd5c9a`, `phr`/`phrh` plus own URNs), BR-2 (`cfa542b9`, unknown values `SINGLE_FACTOR` and a log
line). BR-3 concerns the enterprise edition.

Still open for the maintainer; each package implemented the recommended, backward-compatible
option, described in the item:

| Item | Question |
|---|---|
| S1-D1 (`2787233b`) | How is `http://localhost` admitted as a WebAuthn origin? |
| S1-D2 (`7cc3d4f1`) | Do the bans on Jackson 3 and webauthn4j also apply in test scope? |
| S1-D3 (`e496e647`) | Is `fido-u2f` accepted under attested hardware? |
| S1-D4 (`490cf89f`) | Are trust anchors bound to AAGUIDs? |
| S1-D5 (`c1948619`) | Is `android-safetynet` accepted? |
| ER07-B.1-D1 (`21dcdecf`) | When does `SingleUseTokenService` get `issueGeneration` for recovery codes? |
| ER07-B.2 (`bcf04ff4`) | Atomic redemption over the old account-lifecycle store interfaces |
| ER07-B.2 (`504960ac`) | Deprecate `credential.reset.ResetTokenStore` in 00.86.00? |
| ER07-B.2-D3 (`3b5d108c`) | Are refused B1/B2 requests (`THROTTLED`, `CAPACITY_EXCEEDED`) audited? |
| ER07-B.3-D2 (`9030e1b9`) | Does `maxEntries` apply per purpose or across purposes? |
| ER07-B.3-D3 (`4e21c240`) | Persistence of family A: Eclipse-Store `ResetTokenStore` or a constructor over `SingleUseTokenStore`? |
| B1-D1 (`64f00122`) | How does a federated login below `MULTI_FACTOR` combine with local proofs? |
| B1-D2 (`f327b63f`) | Does the standard vocabulary check the issuer in `levelOfAcr`? |
| B1-D3 (`e928d139`) | Is BE = 0 enough for `HARDWARE_BOUND` / `phrh` / `hwk`? |
| T1-D1 (`8f54f163`) | Should a TOTP step other than 30 s be configurable? |
| T2 (`1832410e`, `1bfaf825`, `7e23558d`, `a04305db`) | Public helper `SecretKeyFiles`; deviations of the `TotpCredentialStore` SPI from the sketch; environment variables as key source; the generation in the associated data |
| S2a-D5 (`d40f4942`), S2a-D6 (`013a712b`), S2a-D7 (`60a2d3eb`) | Joining the 26 records into `AuditEvent`; moving the spike types to the core; the fallback rule and `DISABLED` in the merge |
| S2a (`9d16e819`, `1ad2f386`, `88a1642c`, `ea626f4c`) | Link selectors on the event bus; correlation id on bus events; type of the AAGUID in audit records; an `OPTIONAL` rule with a hardware key class next to a `REQUIRED` rule |
| S2b (`98c05f1c`, `b0bf616e`), S2b-D3 (`6cd2af1e`), S2b-D4 (`69373561`), S2b-D5 (`62bffcfa`) | Proof for an `ENROLMENT` registration; lifetime of the session assurance against purge and failover; does finishing with a foreign binding consume the challenge; user handle unique per RP ID across tenants; number of proofs per assurance |
| S3-D2 (`5c3b1477`) to S3-D6 (`ead85e4e`), S3 (`a17fee9a`) | Gate on the password path; unlock without a path; unlock on an uncounted path; path tagging of shipped policies; default limits of the new abuse types; counting address-only failures on the key path |
| S4a-D1 (`add9caf8`), S4a-D2 (`b858826c`) | Where `SecondFactorFailedAfterPassword` is published; behaviour on a differing pending login |
| S4b-D1 (`9d44644a`), S4b-D2 (`9ad8ac3a`), S4b-D3 (`119b5a38`) | Address counter for refusals before the signature check; `CeremonyBinding.scope`; global start limit against the ceremony-store capacity (see "Known limitations") |
| S4c-D1 (`02714cab`), S4c-D2 (`d710b076`), S4c-D3 (`30baa7eb`) | Last compliant key under `REQUIRED` when TOTP meets the rule; last active key of a passwordless account under a non-required rule; replacement period while an initial deadline runs |
| S5a-D1 (`745d97cb`), S5a-D2 (`2426ff0a`) | Do stale proofs count for `minimumLevel`; tenant check in `AuthenticationAssuranceLookups.find` |
| S5b-D1 (`320a3deb`), S5b-D2 (`be4089fc`) | Lockout or load signal in the step-up dialog; does an address-only lockout end the step-up session |
| S5c-D1 (`01306e86`), S5c-D2 (`adf794d8`), S5c-D3 (`dd32487e`) | Stored `withheldRoles` never release a role; effect of the role hierarchy; race in `RoleWithholdingService.apply` |
| S6-D1 (`2701621c`), S6-D2 (`ed5c43d9`) | Existence check for the target of a reset or link; volume limit for anonymously presented links |
| S7-D1 (`9a01304c`), S7-D2 (`aefbdd7c`) | Persist the session assurance in Eclipse Store; how the session id is stored in the assurance table |
| S8-D1 (`e66c87eb`), S8-D2 (`8d7fc6ee`) | Must the generation number rise strictly; remaining account oracle through the throttle |
| S9-D1 (`33ec381b`), S9-D2 (`4f20eb5e`) | Should `bruteforce/config-keys-ignored` refuse `STRICT` too; use of the `JCustosNotificationSender` |
| S10a-D1 (`d9aab0b6`) to S10a-D4 (`e915a408`) | How a REST application gets the token pair; proofs across token rotation; the challenge for a registration without fresh proof; does a throttled second factor count as a failure |
| S10b-D1 (`8bea496d`) to S10b-D4 (`b84d081c`) | Recovery-code sign-in over REST; read-only admin queries and step-up; storage of enrolment tokens; status codes when a link is redeemed |
| T3-D1 (`bff613af`), T3-D2 (`5b61c36a`), T3-D3 (`1abda8d4`) | Fresh proof for the first TOTP when another factor exists; audit of refused resets and removals; change cause on removal and replacement |
| T4-D1 (`d6f0ca70`), T4-D2 (`3fabb3ce`) | Source of the account name in the `otpauth` URI; unify module-local secret names in the guard test |
| T5-D1 (`9248cf9f`), T5-D2 (`460f79d3`), T5-D3 (`5480c9f3`) | Sign-in hook of `/auth/totp/verify`; endpoints beyond the five of the concept; HTTP status of the refusals |
| B2-D1 (`efec414f`), B2-D2 (`ba32df75`) | Always end the Vaadin session on a refused ID token; do `prompt=login` and `max_age=0` force a current `auth_time` |
| B3-D1 (`30413017`), B3-D2 (`032e4b2c`) | Dating a `FEDERATED` proof without `auth_time`; rating in the callback view against `@OidcAuthenticated(minimumLevel)` |
| B4-D1 (`60bd958c`), B4-D2 (`64dcddb7`) | A step-up callback that no longer waits in the session; default `acr` of the two-argument guard |
| S12-D1 (`cfca2ed2`) to S12-D4 (`3159cc2a`) | Redeeming an emergency link ends sessions and tokens; reporting an uncertain PUK rotation; process user for the trust check of the file store; alarm for an emergency redemption without the required password |
| PIT85.1-D1 (`89433b25`), PIT85.1-D2 (`22f289d1`) | Run the SoftHSM test wherever SoftHSM 2 is installed; how `SOFTHSM2_CONF` reaches the library in the test JVM |

## Upgrading

Raise the jCustos modules to 00.86.00 and resolve from `repo.jsentinel.eu/releases` first. Before
deploying, check:

- **Storage: back up first (point of no return, ER07-B.3).** Opening a 00.85.00 storage with
  00.86.00 is reversible. The first use of `EclipseStoreJCustosStorage.singleUseTokenStore(...)` or
  `resetTokenStore()` stores a purpose table - it moves the open password-reset and
  e-mail-verification links out of the earlier tables - and from then on 00.85.00 can no longer open
  the storage. **Take a backup of every storage directory before the first use of
  `singleUseTokenStore(...)` or `resetTokenStore()`**, and keep it until the decision to stay on
  00.86.00 is final. The earlier tables stay in the layout; since RF08-D3 nothing but this move
  reads them.
- **Storage: further one-way steps.** The first **activated TOTP credential**
  (`totpCredentialStore()`, T2) is the rollback limit for TOTP: from then on 00.85.00 refuses the
  storage. The same holds for the first key, account state or session assurance
  (`webAuthnCredentialStore()`, `securityKeyAccountStateStore()`, `authenticationAssuranceStore()`,
  S7). Calling an accessor only creates an empty table, which 00.85.00 still opens. Rolling back to
  00.85.00 makes stored recovery codes (envelope `RECOVERY_CODE`) and emergency PUKs
  (`EMERGENCY_PUK`) unreadable; passwords are not affected. Details:
  `docs/security/credentials/playbooks/rollback-boundaries.md`.
- **Audit (G08).** `AuditEvent` permits the sealed group `MultiFactorAuditEvent` (26 records) and
  the record `EmailVerificationRejected`. An exhaustive `switch` over `AuditEvent` needs
  `case MultiFactorAuditEvent e -> ...` (or one case per record) and a case for
  `EmailVerificationRejected`. The records of the group: `SecurityKeyRegistered`,
  `SecurityKeyRegistrationRejected`, `SecurityKeyRemoved`, `SecurityKeySignInSucceeded`,
  `SecurityKeySignInFailed`, `SecondFactorFailedAfterPassword`, `SecurityKeySignCountRegressed`,
  `SecurityKeyRequirementAdded`, `SecurityKeyRequirementUnmet`, `StepUpSatisfied`,
  `RecoveryCodesGenerated`, `RecoveryCodeUsed`, `RecoveryCodeRejected`, `SecurityKeysReset`,
  `EnrolmentLinkIssued`, `EnrolmentLinkRedeemed`, `EnrolmentLinkRejected`, `EmergencyAccessIssued`,
  `EmergencyAccessRedeemed`, `EmergencyAccessRejected`, `TotpEnrolled`, `TotpEnrolmentRejected`,
  `TotpVerified`, `TotpRejected`, `TotpReset` and `FederatedStepUpSubjectMismatch`. Consumers of
  `jCustos-events` receive one new event type per record; link selectors are not forwarded to the
  bus.
- **Credential change causes (G14).** `CredentialChangeListener.Cause` gains `SECURITY_KEYS_RESET`,
  `SECURITY_KEY_REMOVED` and `TOTP_RESET` (the latter also for a removal or replacement by the
  holder). An exhaustive `switch` over it needs the three values; a listener that treats causes
  differently decides what each means for it. `RevokingCredentialChangeListener` revokes for every
  cause, the new ones included.
- **Administrative key reset needs the change listener (RF01).** `DefaultSecurityKeyAdministration.resetKeys`
  ends the account's sessions as part of the reset: after it has removed the keys it tells the
  account service's change listener (`SECURITY_KEYS_RESET`) and removes the step-up assurances of
  the account's sessions (new `StepUpService.removeAllFor`) - after the removal, so that a sign-in
  completed with a key during the reset is revoked as well. Configure the
  `DefaultSecurityKeyAccountService` with
  `withChangeListener(RevokingCredentialChangeListener.builder().versionStore(…)…failClosed().build())`.
  Without a listener (`revokesSessions()` is `false`) or for a subject without a user name, every
  reset is refused with `KeyAdministrationError.Unavailable` (REST `503`) before anything changes;
  the construction logs `webauthn/admin-reset-unavailable`. When the listener throws or the
  assurances cannot be removed, the reset reports `Unavailable` (`503`) as well, with the link
  withdrawn - but the codes and keys are already gone and sessions already revoked stay revoked
  (`webauthn/admin-reset-incomplete`; the removal is audited as `SecurityKeysReset`); repeat the
  reset. The reset sees a failure only when the listener throws: a
  `RevokingCredentialChangeListener` logs a failed step and returns normally unless it is built
  with the new `failClosed()` (which needs the `versionStore`), and a listener that revokes
  nothing, such as `CredentialChangeListener.noop()`, lets the reset complete. A custom
  `StepUpService` implements `removeAllFor`.
- **The session assurance ends with the session (RF02).** Both assurance stores
  (`InMemoryAuthenticationAssuranceStore`, `EclipseStoreJCustosStorage.authenticationAssuranceStore()`)
  drop, when they are full, the assurances that have not changed within their maximum session
  lifetime before they refuse a new session - 12 hours (`AuthenticationAssuranceStore.DEFAULT_MAX_SESSION_LIFETIME`,
  the absolute lifetime of the secure default policy) unless configured with the new
  `InMemoryAuthenticationAssuranceStore(int, Duration)` or `authenticationAssuranceStore(Duration)`;
  the Vaadin bootstrap bounds its default store by `.absoluteLifetime(...)`. An application whose
  sessions live longer names its lifetime, or a full store may drop the proofs of a live session
  (fail closed: it proves the factor again). REST: `RestAuthenticationAssurance` gains
  `endSession`, `endSessionOf`, `endAllSessionsOf`, `logoutListener()` and
  `forgetSessionOf(RestRequest)`; call `endSessionOf(request)` in your logout endpoint. The REST
  filters remove the assurance of a session they refuse as revoked or expired, and
  `OidcLogoutHandler` that of the session it logs out, when the lookup is installed.
  `VaadinLogoutService` removes the assurance at every logout (also with
  `closeVaadinSessionOnLogout=false` and `invalidateHttpSessionOnLogout=false`, where the next
  password login of the same subject used to inherit the earlier key proof) through the new
  `VaadinAuthenticationAssurance.forgetAtLogout()`, which also marks the session: when the store
  fails at logout, the rotation of the next login discards what is left
  (`RotationOutcome.DISCARDED_AFTER_LOGOUT`; exhaustive switches over `RotationOutcome` need it).
  jCustos schedules no periodic purge; the age bound of a full store replaces it, and an
  application that wants the heap back earlier calls `purgeUpdatedBefore(now - lifetime)` itself.
  `webauthn/assurance-cleanup-not-installed` is a WARNING now (was INFO); it does not refuse
  `STRICT`. Until this fix a REST deployment refused every second-factor and federated sign-in
  after 100 000 of them, and with the Eclipse-Store-backed store the outage outlived a restart.
  `AuthenticationAssuranceStoreContract` gains `newBoundedStore(int, Duration)` (default: no age
  bound, the two new cases are skipped).
- **Vaadin and REST in one JVM find their own assurance (RF03).** `AuthenticationAssuranceLookups`
  holds a registry of lookups instead of a single one: `add(lookup)`, `remove(lookup)` (both by
  identity), `addReplacing(predicate, lookup)` and `registered()` are new, and
  `PolicyContext.authenticationAssurance()` takes the first non-empty answer of the registered
  lookups, in registration order; the subject and tenant check applies to that answer as before.
  `VaadinAuthenticationAssurance.useStore` and `RestAuthenticationAssurance.install()` now add
  their lookup next to the other adapter's instead of replacing it - `install()` still replaces an
  earlier `RestAuthenticationAssurance` - and `VaadinAuthenticationAssurance.reset()` and
  `RestAuthenticationAssurance.uninstall()` remove only their own. Until this fix the adapter
  registered last won, and every `requireFreshProof` route of the other one answered
  `StepUpRequired` even after a successful step-up. `use(lookup)` keeps its meaning (replaces every
  registered lookup) and now logs a warning when it displaces a different one; `current()` answers
  the last lookup in asking order. Every change to the registry is published in one write, so a
  concurrent request never sees it empty while `use(...)` or `addReplacing(...)` swaps a lookup.
- **Multi-factor audit records on the event bus (RF04).** The 26 `MultiFactorAuditEvent`
  records, `FederatedStepUpSubjectMismatch` and the emergency access records with severity
  `CRITICAL` among them, were audited through `JCustosServiceResolver.securityAuditService()` only; nothing
  applied `MultiFactorEvents.from(...)`, so they reached the audit sinks and the integrity chain
  but no SIEM or webhook subscriber of the bus, although the `EmergencyAlarm` Javadoc said they
  did. The new `MultiFactorAuditBusBridge` (`jCustos-events`) decorates the audit service and
  publishes one bus event per record with the severity of Architecture 6.9, the `sessionRef` and
  the correlation id of the request; a failing bus is isolated and counted. A host that runs a bus
  installs it once, after its audit service is set (after the DX bootstrap):
  `MultiFactorAuditBusBridge.install(bus)` (or `install(bus, tenant)`), with
  `jcustos.events.bus.enabled=true` and a producer policy that allows
  `MultiFactorEvents.eventTypes()`. Without a configured audit service `install(...)` throws
  `IllegalStateException` (`events/mfa-bridge-no-audit`) and registers nothing, so
  `audit/noop-fallback` keeps being reported; `wrap(...)` refuses the `NoopJCustosAuditService`.
  The security-key requirement tracker and the role withholding that the DX bootstrap wires now
  look the audit service up for every record instead of capturing it at bootstrap, so their
  records reach the bridge (and an audit service set after the bootstrap) as well. A component
  that was handed a fixed audit service (constructor argument, `withAudit(...)`,
  `Builder.auditService(...)`) keeps it and needs the bridge passed explicitly; `install(...)`
  returns it. A single-service `AuditEventBusListener` built from `securityAuditService()` after
  the install audits the tenant of the wrapped service, as before. Nothing changes for hosts
  without a bus; the DX bootstrap does not create a bus and therefore does not install the
  bridge.
- **Persistent recovery codes, bounded by accounts (RF05).** The setup guide wired
  `DefaultRecoveryCodeService` over `new InMemorySingleUseTokenStore<>()`, so every code a holder
  had written down was unknown after a restart, and the only persistent route,
  `singleUseTokenStore(RecoveryCodeRecord.class)`, bounded the codes like any other token: ten codes
  per generation, valid for ten years, made account 10 001 of a default storage get no generation
  (`RecoveryCodeError.Unavailable`) for as long as the others kept theirs. The new
  `EclipseStoreJCustosStorage.recoveryCodeStore()` / `recoveryCodeStore(codesPerGeneration)` keeps
  the codes in the storage with room for the storage's bound times `codesPerGeneration` codes -
  that many accounts with a full generation each - and at most 100 open codes per account; a full
  purpose still never displaces an open code. Wire it with the configured number of codes
  (`policy.recoveryCodeCount()`) and name the same store in the bundle with
  `WebAuthnServices.Builder.recoveryCodes(...)`: the bootstrap then reports an in-memory store as
  `webauthn/in-memory-store` (ERROR in `STRICT`). An account that holds codes can replace them as
  long as no more accounts hold codes than the storage's bound and `codesPerGeneration` is at least
  the service's number of codes; neither is checked at start-up. Plan the heap for the whole
  bound: about 1.5 to 1.8 KB per code with the default envelope, about 1.5 to 1.8 GB at the
  default bound of 1 000 000 codes (`docs/operations/second-factors.md`, "Recovery codes"). The
  REST and Vaadin setup guides wire the new store. `SingleUseTokenStoreContract` runs against it
  and gains the hooks `purpose()` and `recordsOfOtherPurposes()` for record types with a single
  purpose; existing bindings are unaffected. Existing wirings keep working unchanged; the
  operations guide no longer claims the codes live in the credential store.
- **A TOTP reset is not overtaken by a confirmation in flight (RF09).** `TotpAdministration.reset`
  and the holder's `TotpEnrolmentService.remove` retired only open enrolments. A confirmation that
  had already consumed its enrolment token but not yet activated the credential went on after the
  reset and stored the new secret, although the reset had reported success and audited
  `TotpReset`. `TotpCredentialStore` now has a removal epoch: every `remove` raises
  `removalEpoch()`, also when it found nothing, and the confirmation reads it before it consumes
  the token and activates with the new `activateIfNotRemovedSince(record, epoch)`, which checks
  the epoch and replaces the credential in one atomic step. A removal in between refuses the
  activation with `TotpStoreRefusal.Stale`; the confirmation answers `EnrolmentInvalid` and is
  audited as `TotpEnrolmentRejected` with the new reason `REMOVED_DURING_CONFIRMATION`, and the
  holder starts again. The epoch is one counter per store and is not persisted; a confirmation
  that overlaps the removal of another account is refused as well (fails closed, rare).
  `TotpCredentialStoreContract` checks the epoch and a confirmation racing removals.
  **Migration:** an own `TotpCredentialStore` (new in 00.86.00) implements `removalEpoch()` and
  `activateIfNotRemovedSince(...)` and raises the epoch in `remove`; an exhaustive `switch` over
  `TotpEnrolmentRejected.Reason` needs the new value.
- **The adapter's origin is compared in canonical form (RF10).** `WebAuthnConfiguration` stores
  its origins canonicalised (scheme and host in lower case, default port left out, a trailing `/`
  accepted), but `DefaultWebAuthnCeremonyService` compared the origin of the `CeremonyBinding` -
  the one handed to `SecurityKeyCeremonies`, `WebAuthnRestHandler.builder(...)` or the
  authorisation server - as a raw string. `https://Example.org:443/` against a configured
  `https://example.org` was accepted at construction and then refused every ceremony with
  `webauthn/origin-rejected`. The service now asks the new `WebAuthnConfiguration.allowsOrigin(String)`,
  which applies the same canonicalisation before the exact comparison of scheme, host and port.
  An origin that is not configured, a different port or scheme, a subdomain, a path, a query or
  user information are refused as before; the origin the browser signed is still checked by
  webauthn4j against the configured origins. Nothing to migrate.
- **The registration and assertion limits are enforced (RF11).** `AbuseLimitsPolicy.defaults()`
  carried limits for `WEBAUTHN_REGISTRATION` (10 / 20 per user name, 30 / 120 per address and hour)
  and a failure counter per user name for `WEBAUTHN_ASSERTION`, but `DefaultWebAuthnCeremonyService`
  never admitted a registration and admitted assertions only without an account, so tuning these
  limits changed nothing. A registration finish is now admitted as `WEBAUTHN_REGISTRATION` on its
  account and client address before the attestation is verified: every finish counts, accepted
  keys included; an outage of the key store gives the admission back. Every assertion that reaches
  the security-key path of an account - second factor, step-up and passwordless - is admitted as
  `WEBAUTHN_ASSERTION` on that account (without the client address, so the per-address counter
  still counts only the passwordless refusals before the account is known): a failed signature
  check counts, a verified sign-in clears the counter. A refusal is `CeremonyError.Throttled`; the
  REST adapter answers `429 webauthn/throttled` with `Retry-After`, a refused registration is
  audited as `SecurityKeyRegistrationRejected` with the code `webauthn/throttled`. A block carries
  its block length: with the defaults, the twenty-first registration of one account within an hour
  is refused for an hour. A refusal at the step-up threshold carries the window of the limit, no
  longer one second: no ceremony can perform the additional check, so the attempt is refused and
  given back, counts nothing, and the refusal lasts until the counted events leave the window.
  With the defaults an account is therefore refused from its tenth failed signature check within
  15 minutes, with `Retry-After: 900`, for at most 15 minutes; the block threshold of 15 is not
  reached on this path. `securityKeyLockout` still reports only the lockout of the security-key
  path. Nothing to migrate; an application that shares its `AbuseDetectionService` with the
  ceremony service sees the new counters there.
- **`AbuseDetectionService.limitWindow` (RF11).** A new default method names the sliding window of
  the limit a throttle applies to an attempt type on a dimension; `InMemoryAbuseDetectionService`
  returns the window of its `AbuseLimitsPolicy`. The WebAuthn ceremony service sends it as the time
  to wait after a refusal at the step-up threshold. The default returns nothing, and the ceremony
  service then falls back on one hour. Nothing to migrate; an own implementation with configured
  limits should override it.
- **A federated step-up is audited as satisfied, and a failed one does not loop (RF16).** The
  callback of a step-up at the identity provider rotated the session and recorded the `FEDERATED`
  proof but published no `StepUpSatisfied`, so every completed federated step-up left its
  `StepUpChallenged` unpaired in the audit trail, indistinguishable from an abandoned one.
  `AbstractOAuth2CallbackView` now audits `StepUpSatisfied` once the id has rotated and the facts
  are recorded: proof `FEDERATED`, the `SessionRef` of the rotated session, and the route and
  method of the challenge, which `FederatedStepUpGuard` hands over through the new
  `FederatedStepUp.Challenge` (`begin(params, returnLocation, challenge)`,
  `redirect(ui, params, returnLocation, challenge)`); without a challenge the record names the path
  of the return location and `FEDERATED`. `OAuth2CallbackHandler.validatingStepUp` audits the same
  record once the sink took the token of a same-subject step-up (method `FEDERATED`, route = raw
  path of the `resumeTarget`, scrubbed and bounded like any caller-supplied audit value), provided `FederatedSession.subjectId(request)` names the account. Both
  audits are failure-isolated. In addition, an error answer of the provider to a step-up
  (`access_denied` after the user cancelled, `login_required`,
  `unmet_authentication_requirements`) used to forward to the error target without a trace; when
  that target required the level as well (the whole application requires MFA), the guard sent the
  browser straight back to the provider, and the user could never cancel - with a provider that
  answers at once with an error, a tight redirect loop. The failure is now remembered with the
  session, and for `FederatedStepUp.RETRY_INTERVAL` (one minute) no step-up at the provider is
  begun in it; the `AuthorizationListener` reroutes to the step-up route instead. No access check
  is relaxed. Nothing to migrate; implement `FederatedSession.subjectId` to get the REST record.
- **The return location of a federated step-up refuses encoded dot segments (`f7b881e0`).**
  `FederatedStepUp.begin` accepted `b4-target/%2e%2e/admin`: Vaadin's `Location` sees no `..`
  segment, but a browser resolves `%2e%2e` as `..` when it updates the address bar, so the user
  could land on another route of the application than the one that was checked (never on another
  host). Path segments are now percent-decoded before the check; a `.` or `..` segment, an encoded
  `/` or `\` and a malformed escape are refused. The query is not affected.
- **REST step-up hints in the provider's own `acr` vocabulary (RF17).** The `401` of
  `@OidcAuthenticated` named the jCustos `acr` values (`urn:jcustos:acr:mfa phr phrh`) whatever
  provider the session came from; a client that followed the hints against Okta, Keycloak, Entra
  or Auth0 asked for values the provider does not know, and the callback refused the provider's
  real `acr` with `403`. The mappers now offer the way back: `UpstreamAssuranceMapper.acrOf(issuer,
  level)`, `UpstreamAssuranceTable.Builder.acrForLevel(level, value)` (checked against the table's
  own rating) and `UpstreamAssuranceMappers.acrOf(issuer, level)`. The Okta preset requests
  `urn:okta:loa:2fa:any`, `phr`, `phrh`, the Auth0 preset its PAPE multi-factor `acr`, the Keycloak
  preset the values of its LoA mapping. `OidcAuthenticatedEvaluator` resolves the hints through the
  registered mapper for the session's issuer: with the Okta preset,
  `StepUp method="MFA", acr_values="urn:okta:loa:2fa:any phr phrh"`; for an issuer without a
  mapping `prompt="login"` and no `acr_values`. `FederatedStepUpRequest` no longer requests a
  stronger level on its own: when no `acr` is named for the required level itself (a Keycloak
  level several LoA values are rated at), the step-up sends `prompt=login` without `acr_values`.
  The hints stay advice; no access check changes.
  **Migration:** an application whose provider does know the jCustos values registers
  `UpstreamAssuranceMapper.standard(issuer, AssuranceVocabulary.standard())` (it names them again);
  a table of its own gets `acrForLevel` entries. The Vaadin guard can use the same way back:
  `level -> UpstreamAssuranceMappers.acrOf(issuer, level)` as `acrForLevel`.
- **A single-use claim consumes only the record whose secret was verified (RF08).**
  `SingleUseTokenService` looked a token up, verified its secret against the record it found and
  then claimed by lookup key alone, and both stores consumed whatever open record held that key at
  claim time. Lookup keys can be issued again within a purpose once their record is purged -
  recovery codes use a 20-bit selector per account - so a code of a retired generation, verified
  while its record was purged and the selector reissued, could consume the new, never-presented
  code and report success. `SingleUseTokenStore` gains the abstract
  `claim(R verified, Instant now, SiblingRule siblings)`: it compares the stored record with the
  verified one inside the atomic step (`SingleUseTokenRecords.isSameRecord`: purpose, owner,
  lookup key, issue and expiry time, verifier digest, version not older) and answers the new
  `ClaimOutcome.Stale` without changing anything when they differ. The service, the WebAuthn
  ceremony store, the in-memory and Eclipse-Store stores and the adapter of `ResetTokenStore`
  claim the verified record; the service reports a stale claim as `RedeemRefusal.Unknown` and logs
  `credential/single-use-token-claim-stale`. The key-based `claim(purpose, lookupKey, now,
  siblings)` was removed as well (RF08-D2, see the next item). `SingleUseTokenStoreContract`
  checks the sequence find, purge, reissue, claim (after `purgeExpired` and after the purge of a
  full store).
  **Migration:** a `SingleUseTokenStore` of its own implements the new method and drops its
  key-based `claim`; an exhaustive `switch` over `ClaimOutcome` needs a case for `Stale`.
- **Removed: key-based claims and the old account-lifecycle token stores (RF08-D2, RF08-D3).**
  A claim by lookup key alone, and every store interface that can only change a token by its key
  or hash, cannot bind the redemption to the record whose secret was verified (RF08): a record
  purged and issued again under the same key in between would be consumed instead. Since nothing
  of 00.86.00 has been released, the following are removed without a deprecation period
  (maintainer decisions `0b3523ba`, RF08-D2 option b, and `ef3d8bc8`, RF08-D3 option a):
  - `SingleUseTokenStore.claim(TokenPurpose purpose, String lookupKey, Instant now, SiblingRule
    siblings)`; only `claim(R verified, Instant now, SiblingRule siblings)` remains.
    `RestSecondFactorTokens` now closes a used-up interim token by claiming the record its pending
    sign-in was read from.
  - In `eu.jsentinel.jcustos.accountlifecycle`: `PasswordResetTokenStore`,
    `EmailVerificationTokenStore`, `InMemoryPasswordResetTokenStore`,
    `InMemoryEmailVerificationTokenStore`, `AccountLifecycleTokenStores` (with `asSingleUse` and
    `isAtomic`), `LegacySubjectTokenStoreAdapter`, and every constructor of `PasswordResetService`
    and `EmailVerificationService` that takes one of these stores or a `PasswordHasher` (the
    four-argument convenience constructors included). The diagnostic
    `accountlifecycle/legacy-token-store-not-atomic` is gone with them. `PasswordResetTokenRecord`
    and `EmailVerificationTokenRecord` stay: `validate` and `consume` still answer with them.
  - In `jCustos-persistence-eclipsestore`: `EclipseStoreJCustosStorage.passwordResetTokenStore()`
    and `emailVerificationTokenStore()` with their implementations and the write-through into the
    single-use tables. The storage layout is unchanged: the earlier tables stay in the root, so a
    storage written by 00.85.00 still opens, and their open, unexpired tokens are still moved into
    the single-use tables on the first use of the purpose (ER07-B-2 a).
  - In `jCustos-persistence-testkit`: `PasswordResetTokenStoreContract` and
    `EmailVerificationTokenStoreContract`. `SingleUseTokenStoreContract` claims every record it
    read with `find`; its RF08 cases are unchanged.

  `credential.reset.ResetTokenStore` with `InMemoryResetTokenStore`, `ResetTokenStores` and the
  adapter behind it stays: the reset service of the credential store has no other store yet, and
  the status before a reset (JS-SEC-121) lives there.
  **Migration:** build `accountlifecycle.PasswordResetService` and `EmailVerificationService` over
  a `SingleUseTokenStore` - `new InMemorySingleUseTokenStore<>()` or
  `EclipseStoreJCustosStorage.singleUseTokenStore(BasicSingleUseToken.class)` /
  `singleUseTokenStore(EmailVerificationToken.class)` - with the constructor
  `(store, tokenHasher, auditService, notificationSender, tenant, clock)`. A store of your own
  implements `SingleUseTokenStore` with an atomic, record-bound `claim` and runs
  `SingleUseTokenStoreContract`. A caller that held only a lookup key looks the record up and
  claims exactly that record:
  `store.find(purpose, lookupKey).map(record -> store.claim(record, now, siblings))`; an empty
  result means there is nothing to claim, as `ClaimOutcome.Unknown` did before.
- **Credential types.** `CredentialType` gains `WEBAUTHN`, `RECOVERY_CODE` and `EMERGENCY_PUK`;
  exhaustive switches need them. The password hash validator still refuses every envelope that is
  not `PASSWORD`.
- **Single-use tokens (ER07-B).** Exhaustive switches need `PasswordResetRejected.Reason.RETIRED`.
  The account-lifecycle services now audit their refusals (`PasswordResetRejected`,
  `EmailVerificationRejected`); a displaced reset link is audited as `RETIRED`; a wrong verifier is
  `VERIFIER_MISMATCH` in any state; siblings are retired when a token is redeemed. A custom
  `ResetTokenStore` that keeps the default of the new method `consumeRetiringOpenTokens` redeems in
  two steps, fails the new race cases of `ResetTokenStoreContract` and is logged once as
  `credential/legacy-reset-store-not-atomic`; override it atomically. The account-lifecycle
  services run over `InMemorySingleUseTokenStore` (or the Eclipse-Store store) only; the old stores
  and constructors were removed (RF08-D3, item above). `TokenFormat` and
  `SingleUseAuditMapper` gain default methods.
- **Lockout administration (S3).** Exhaustive switches over `AbuseAttemptType` need
  `WEBAUTHN_CEREMONY_START`, `WEBAUTHN_ASSERTION`, `WEBAUTHN_REGISTRATION`, `RECOVERY_CODE` and
  `TOTP_VERIFICATION`. Record patterns over `LockoutInfo` (now 7 components) and `UnlockOutcome`
  (now 4) need the new component; the earlier constructors remain. The REST lockout JSON gains
  `path` and `paths`. Shipped policies audit an unlock on another path than the password with the
  role `jcustos:login-lockout:<code>` / `jcustos:address-lockout:<code>`. A shipped policy can be
  bound to one path only, across all builds of `SignInPathPolicies`.
- **Step-up (S5a).** A record pattern over `PolicyDecision.StepUpRequired` has three components
  now. A step-up bridged from a fresh-proof policy carries the method `HARDWARE` or `MFA`. An adapter
  that hands over an assurance under `ATTRIBUTE_KEY` puts that assurance's subject into the access
  context; REST callers register an `AuthenticationAssuranceLookup` instead -
  `RestAccessContextFactory` drops `ATTRIBUTE_KEY` from caller attributes.
- **Vaadin login (S4a, S4b, S8, T4).** With an assurance store configured, the login records the
  `PASSWORD` proof, and `undoLogin` removes the session's assurance. Subclasses of `LoginView` that
  declare `afterCredentialsVerified`, `secondFactorTimeout` or `navigateToSecondFactor`, and of
  `SecondFactorView` that declare `recoveryCodeComponent`, `onRecoveryCodeRedeemed` or
  `totpComponent`, rename them.
- **OIDC requests (B2).** `StartRequestParams` (4 to 7 components) and `CallbackResult` (3 to 4) are
  records with new components: constructors and accessors stay compatible, record patterns need the
  new components. A custom persistent `StateStore` must keep `extra()`, or the requested
  authentication is lost. Move callbacks from `IdTokenExpectations.of(...)` to `forRequest(...)`,
  `validateIdToken` (Vaadin) or `validatingIdToken` (REST); with `validateIdToken` a refused or
  missing ID token now ends the Vaadin session (audit reason `IdTokenRefused`). A raw
  `acr_values`/`max_age` in `additionalParams` is still sent but not enforced; use the typed
  parameters.
- **OIDC assurance (B3, B4).** `@OidcAuthenticated` has two new members with defaults (only code
  implementing the annotation interface itself adds them); `VendorProfile` and `RestDecisionMapping`
  gain default methods. Without a registered `UpstreamAssuranceMapper` every federated login is
  `SINGLE_FACTOR`; a provider that sends no `auth_time` never satisfies a freshness requirement. A
  custom decision mapper that wraps `HttpStatusDecisionMapper` overrides
  `apply(decision, response, hints)` and passes the hints on. A custom `AuthorizationCodeFlow`
  returns the request's nonce in `CallbackResult.nonce()`. For a provider that does not know the
  BR-1 `acr` values, pass an `acrForLevel` to the federated step-up (for example
  `level -> UpstreamAssuranceMappers.acrOf(issuer, level)`); the REST hints follow the registered
  mapper (RF17).
- **Dependencies (S1).** Jackson 3 (`tools.jackson.*`) or webauthn4j on the compile or runtime
  path of `jCustos-core`, `-rest`, `-dx`, `-jwt`, `-oauth2`, `-events` or `-identity-oidc` now fails
  the enforcer. `jackson-dataformat-cbor` is pinned to `${jackson3.version}`, BouncyCastle to 1.86.
- **Bootstrap (S9).** `CommonJCustosBootstrap` and `RoleHierarchy` gain default methods,
  `AbstractJCustosBootstrap` the protected hook `adapterAssurance(...)`.
  `JCustosServiceResolver.resetAll()` also clears the registered `WebAuthnServices`, the
  `AuthenticationAssuranceLookup` and the `UpstreamAssuranceMappers`. With `.securityKeys(...)`,
  change roles only through `WebAuthnServices.registered().orElseThrow().roleStore()`.
- **TOTP (T3).** Call `TotpEnrolmentService.withOtherSecondFactors(...)`; with the default
  (`assumed()`, fail closed) an account with the password only cannot start its first enrolment.
- **Emergency access (S12).** Applications that redeem emergency links configure
  `EnrolmentLinkRedemption.withEmergencyRevocation(...)` **and** a change listener; without both an
  emergency link is refused.
- **Testkit (S7).** Third-party bindings of `AuthenticationAssuranceStoreContract` override
  `processScoped()` or `reopen(store)`.
- **Pepper (PIT85.1).** The WARN line and the `requireStoreComputation()` message for a key store
  without a provider of its own are worded differently; log filters on the old text need adjusting.
- **Skills.** Reinstall the skills with `scripts/install-skills.sh` from the release tag;
  installed copies of `jcustos-vaadin-oidc` report drift since B2.
- **Operations.** RP ID and origins, the TOTP sealing keys, the emergency PUK and session affinity
  are new operator duties: `docs/operations/second-factors.md`.

## Skills and documentation

Skills (`docs/skills/claude`): `jcustos-vaadin` and `jcustos-rest` gain "Second factors are opt-in
(00.86.00)"; `jcustos-vaadin-hardening` and `jcustos-rest-hardening` gain "Second factors in a
hardened project (00.86.00)"; `jcustos-vaadin-oidc` uses `validateIdToken` in its callback template
(B2) and describes `minimumLevel`, `maxAge`, the federated step-up (B3, B4) and the combination with
local second factors. No template renders a second factor.

Guides: new `docs/operations/second-factors.md` (operations: RP ID and origins, start-up findings,
TOTP keys, recovery codes, PUK, several nodes, backup and points of no return, alarms, known
limits) and `docs/security/webauthn/nitrokey-3.md`; updated `docs/dx/5-minute-setup-vaadin.md`,
`-rest.md`, `-oidc.md`, `docs/security/deployment/cluster.md`,
`docs/security/credentials/playbooks/rollback-boundaries.md`, `reset-abuse.md`,
`audit-review-checklist.md`, `sbom-and-provenance.md`, `edition-matrix.md`, README and FEATURES.
Standards: `gaps.md` closes ASVS 2.8, ASVS 2.9 and NIST 8.1.5 and records the residuals;
`asvs-v2-mapping.md` gains V2.6, V2.8 and V2.9; `nist-800-63b-mapping.md` gains §5.1.2, §5.1.4,
§5.1.5, §5.1.7, §5.1.9, §5.2.5, §5.2.8 and §5.2.9 (and corrects the numbering of §5.2.5/§5.2.7); `traceability-matrix.md`
gains section MFA.

## Release gates

**Standards pass** (HasLogger, HttpStatus, MediaType, Result, Vaadin i18n, constants) over the
delta of the window: nine findings in this edition, SP01–SP09, all repeated contract literals moved
into named constants (`821be998` … `2d3f04e6`); SP10–SP14 concern the enterprise edition. Logging,
status codes, content types, result types and translations were checked and found in order.

**Exit review** of the delivered state, every finding verified by a second reviewer who tried to
refute it: 23 confirmed findings in 19 items, RF01–RF19, all fixed in this window before the release
(none deferred). Seventeen touch this edition (RF01–RF17), RF04, RF07 and RF16 also the enterprise
edition, RF18 and RF19 only the enterprise edition. They are described with their migration notes
under *Upgrading*; the most important:

- RF01: the administrative key reset ends the account's sessions.
- RF02: the session assurance ends with the session; a full store no longer locks every sign-in.
- RF04: the multi-factor audit records reach the event bus.
- RF06/RF07: second-factor codes are checked against the pending sign-in; the failure budget of the
  interim token counts only real failures and is shared.
- RF08: a single-use claim consumes only the record whose secret was verified; the key-based claim
  and the old account-lifecycle token stores are removed (RF08-D2, RF08-D3).
- RF09: a TOTP reset is not overtaken by a confirmation in flight.
- RF11: the WebAuthn registration and assertion limits are enforced.
- RF13: emergency PUK writes are durable and atomic.


**Outstanding: Sven's manual acceptance with two Nitrokey 3** (Architecture-WebAuthn §9, steps 0-8,
on `localhost` and on an HTTPS test domain). It is Sven's step and not part of any automated gate;
the real-key test planned for S1 is its step 0:

0. The S1 walkthrough on `localhost`: registration with `packed` attestation, the AAGUID against the
   allowlist, sign-in with the PIN.
1. A role with a hardware requirement (two keys) is assigned; the sign-in leads to the enrolment.
2. Key A is registered (PIN prompt), then key B; registering A a second time is refused.
3. Sign out; sign in with A (second factor or passwordless, as configured), then with B.
4. A is removed; the account shows the missing replacement key with its deadline; sign-in with B
   works.
5. Removing B, the last key, is refused.
6. A is registered again; the password path is locked by failed attempts; the passwordless sign-in
   with A succeeds.
7. Step-up: a sensitive action opens the dialog, confirmed with B; after the maximum age it is asked
   for again.
8. An administrative lock of the account refuses the sign-in with both keys.

In addition for TOTP: enrolment with an authenticator app (scan the QR code), sign-in, and the same
code refused a second time. The enterprise consent step-up is part of the same acceptance. The
result is recorded with Sven's quote in the tracker; the release is not final without it.

## Mutation coverage

Measured with pitest-maven 1.31.0 (JUnit 5 plugin 1.2.3, default mutators, 2 threads) on every non-demo community
module with a substantial change under `src/main` in this window. The baseline is the 00.85.00 value where 00.85.00
measured the module, otherwise the last recorded measurement.

| Module | Baseline | 00.86.00 (killed/generated) | Line coverage | Against baseline |
|---|---:|---:|---:|---|
| `jCustos-core` | 83 % (00.85.00) | 83 % (8665/10381) | 90 % | flat |
| `jCustos-vaadin` | 85 % (00.85.00) | 88 % (2269/2568), first run 78 % (2012/2568) | 90 % | +3 pp (first run −7 pp) |
| `jCustos-rest` | 91 % (00.85.00) | 88 % (892/1018) | 89 % | −3 pp |
| `jCustos-persistence-eclipsestore` | 87 % (00.85.00) | 84 % (1381/1637) | 93 % | −3 pp |
| `jCustos-persistence-testkit` | 36 % (00.85.00) | 34 % (744/2214) | 98 % | −2 pp |
| `jCustos-dx` | 72 % (00.85.00) | 75 % (806/1079) | 85 % | +3 pp |
| `jCustos-identity-oidc` | 83 % (00.85.00) | 86 % (281/326) | 92 % | +3 pp |
| `jCustos-oauth2-vaadin` | 94 % (00.85.00) | 98 % (193/197), first run 83 % (164/197) | 98 % | +4 pp (first run −11 pp) |
| `jCustos-vaadin-starter` | 74 % (00.85.00) | 79 % (337/424) | 86 % | +5 pp |
| `jCustos-events` | 86 % (00.84.00) | 90 % (1129/1260) | 93 % | +4 pp |
| `jCustos-webauthn` | — | 78 % (379/488) | 86 % | first measurement |
| `jCustos-webauthn-rest` | — | 83 % (535/642) | 86 % | first measurement |
| `jCustos-webauthn-vaadin` | — | 55 % (510/919) | 78 % | first measurement |
| `jCustos-admin-cli` | — | 65 % (210/323) | 83 % | first measurement |

No module falls more than 3 pp under its baseline. The first runs of `jCustos-vaadin` and `jCustos-oauth2-vaadin`
did: both modules grew several-fold in this window (TOTP and recovery-code views, the QR encoder; the federated
step-up), and the new code was covered but not pinned. Tests were added before the release (`38a630b7`, 36 tests;
`5b048bc3`, 22 tests; no production change). The remaining survivors are equivalent mutants (mask parity and
symmetric patterns of the QR encoder, the wiping of secrets, a doubled label generator) or defensive branches that
cannot be reached through the views; they are listed in the two commit bodies. `jCustos-rest` and
`jCustos-persistence-eclipsestore` sit at the bar: their new code (TOTP and lockout handlers, the single-use tables)
grew faster than its tests. `jCustos-webauthn-vaadin` is low because its browser bridge is exercised end to end
with the authenticator emulators rather than per branch; it is a candidate for 00.87.00.

## Tests

Full clean builds of the final state (17 December 2026), counted as `<testcase>` elements of the Surefire reports:
the community reactor runs 10 431 tests in 55 modules, 52 of them skipped (the SoftHSM tests, which skip without a
configured PKCS#11 library), none failing. The enterprise reactor runs 1 101 tests in 12 modules, none failing.
New tests use real stores, servers on the loopback interface, real Eclipse-Store
storages, released 00.85.00 jars in a child JVM for the layout compatibility tests, a
self-provisioned SoftHSM token and the `webauthn4j-test` authenticator emulators; no mocking
framework is used.

## Roadmap

Follow-up candidates for 00.87.00: a capacity budget for ceremony starts (S4b-D3), switching the
password sign-in off for passwordless accounts, reading a FIDO MDS BLOB from a file, a shared store
for ceremonies and session assurance, the backup service over all storages (Backup-1), the
consolidation of the OAuth2 authorisation codes onto the single-use core, and the PIT measurability
of `LicenceCheck` (enterprise).

## Footnotes

- Concepts and plan (umbrella repository): `docs/v00.86.00/Architektur-WebAuthn.md`,
  `Konzept-ER07-B-SingleUseToken.md`, `Konzept-TOTP-und-OIDC-Bridge.md`, `Implementierungsplan.md`.
- Release item in the tracker: `clickup-86cbawybg` ("MFA-Kern").
