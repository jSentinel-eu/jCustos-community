# Playbook — Cryptographic Provider Compromise

Status: draft — V00.71.00; containment for BouncyCastle revised for
V00.87.00 (SC180)
CWE: CWE-937 (Use of Components with Known Vulnerabilities),
CWE-693 (Protection Mechanism Failure), CWE-320 (Key Management
Errors)

## Trigger

- A CVE is published against a JCA provider or against the
  BouncyCastle library used by `jCustos-crypto-bc`.
- A vendor advisory retracts a provider (revoked certification,
  validation revoked, etc.).
- A supply-chain incident affects the provider artefact (account
  takeover at the upstream repository, malicious release, etc.).

## Pre-conditions

- SBOM for the affected release is archived per
  `../standards/sbom-and-provenance.md`.
- Audit retention covers the suspected exposure window.

## Response

### 1. Identify scope (minutes)

- Locate the affected provider in the SBOM:
  - `bcprov-jdk18on` → `jCustos-crypto-bc`
  - JDK security provider → all credential operations
- Decide whether the compromise affects integrity (output is
  wrong), confidentiality (output is leakable) or availability
  (provider crashes / hangs).

### 2. Contain (minutes — hours)

- For BouncyCastle CVEs:
  - Pin the unaffected version in the consuming project's POM and
    redeploy.
  - If no fixed version is available, switch the wiring to PBKDF2
    **before** you remove the module, then remove
    `jCustos-crypto-bc` from the classpath and redeploy:
    - DX bootstrap: `.credentials(c -> c.modern().pepper(p))`
      becomes `.credentials(c -> c.pbkdf2Defaults().pepper(p))` with
      the **same** `PepperService`.
    - A pipeline you build yourself: replace
      `BouncyCastleHashingServices.modern(...)` by
      `PasswordHashingServices.defaults(Pbkdf2Defaults.referencePolicy(),
      new SemaphoreKdfExecutionLimiter(KdfResourceBudget.defaults()),
      pepper)`.
  - There is **no** automatic fallback (V00.87.00, SC180). `.modern()`
    without the module is `credentials/modern-without-bc` (ERROR):
    in STRICT the application does not start; in the other modes the
    bootstrap registers no pipeline, and
    `JCustosServiceResolver.credentialHashingService()` returns the
    PBKDF2 default pipeline **without the pepper** - every password
    set or reset in that state is stored without it. Since V00.87.00
    the bootstrap reports that as well
    (`dx/credential-pepper-recorded-not-wired`, and
    `credentials/missing-hashing` when a password change or reset
    service is recorded). Code that calls
    `BouncyCastleHashingServices` directly no longer links without the
    module (`NoClassDefFoundError`). Removing the module without
    switching the wiring is therefore an outage or a silent loss of
    the pepper, not a containment.
  - Existing Argon2id / bcrypt / scrypt envelopes then answer
    `INVALID_CREDENTIALS` (the dummy path evens out the timing); these
    accounts need the reset flow (see [reset-abuse.md](reset-abuse.md)
    for the thresholds and for the volume of reset requests to
    expect). PBKDF2 envelopes the `modern()` pipeline already wrote
    keep verifying, as long as the `policyVersion` of the PBKDF2 policy
    is not lower than that of the stored envelopes (both reference
    policies carry `policyVersion(1)`; otherwise
    `NewerPolicyVersionException`, see `rollback-boundaries.md`).
  - Return: once a fixed version is available, add the module again
    and switch back to `.modern().pepper(p)`. The PBKDF2 envelopes
    written during the incident keep verifying under
    `modernPolicy()` and are re-encoded as Argon2id at the next
    sign-in.
- For a faulty password-hash provider that has to stay registered -
  typically a second provider for an algorithm that another,
  unaffected provider also serves, under its own provider id (since
  00.87.00, SL030):
  - Leave its id out of the policy's acceptable providers (do not call
    `addAcceptableProviderId` for it, or return `false` from
    `isProviderAcceptable` in an own `PasswordHashPolicy`). Every
    stored hash that names it is then refused like a wrong password,
    reported internally as `VERIFICATION_FAILED_PROVIDER_NOT_ACCEPTED`
    with a WARN line `credential/verification-system-failure`, and the
    accounts concerned need the reset flow. Up to 00.86.00 the set had
    no effect on verification; on those releases remove the provider
    from the registry or the classpath instead.
  - The refusal applies to every hash the pipeline verifies, not only
    to the credential store. With `withPasswordHistory(...)` on the
    password change or the reset, every retained history entry is
    verified through the same pipeline and never re-encoded; an entry
    of the dropped provider makes the history check indeterminate, so
    the password change answers `VerificationUnavailable` and the reset
    `PasswordResetRejected` with `UNAVAILABLE` - the reset the accounts
    concerned need included - and the entry never ages out. Before
    dropping the provider, scan the credential store, the
    password-history store (`historyStore.recent(name,
    policy.retainLast())`, then
    `PasswordHashCodec.DEFAULT.decode(entry.encodedHash()).envelope().providerId()`)
    and the emergency PUKs for hashes of that provider, and purge the
    history entries concerned in the backing storage of the store
    (`PasswordHistoryStore` has no delete method). The same applies to
    removing the provider from the registry.
  - A provider that stays acceptable but is no longer preferred keeps
    verifying and is moved to the preferred provider on the next
    sign-in (`PROVIDER_DEPRECATED`); that is the migration path when
    the provider is not compromised but only being replaced.
- For JDK security provider CVEs:
  - Upgrade the JDK to a fixed build. Some CVEs require a JCA
    provider order change — make that change **in the JDK
    configuration**, not in framework code (the framework never
    rewrites provider order).

### 3. Detect tampering

- Compare the SBOM of the deployed release with the SBOM of the
  build artefact in the release archive. Differences require
  investigation.
- Re-verify the PGP / Sigstore signature of every framework jar
  in the deployment.

### 4. Decide on re-encoding

If the compromise affects the integrity of stored hashes
(e.g. a CVE makes the provider produce predictable salts), treat
the incident as an algorithm compromise as well — see
`algorithm-compromise.md`.

If the compromise affects only availability or confidentiality
of *future* operations, no re-encoding is needed; the patched
provider verifies existing envelopes normally.

## Rollback boundary

- Upgrading or replacing a provider is generally reversible
  (depinpoint the previous version).
- Re-encoding decisions made on top of a provider compromise are
  not — see `algorithm-compromise.md`.

## Operator checklist

- [ ] Identify the provider in the deployment SBOM.
- [ ] Decide containment: pin, remove, upgrade, or (since 00.87.00)
      drop the provider from the policy's acceptable providers. Before
      removing `jCustos-crypto-bc`, switch `.modern()` to
      `.pbkdf2Defaults()` with the same pepper (SC180).
- [ ] Before dropping or removing a provider: scan the credential
      store, the password-history store and the emergency PUKs for its
      hashes and purge the history entries concerned.
- [ ] Re-verify framework artefact signatures.
- [ ] Decide whether re-encoding is required.
- [ ] Update the operator checklist in
      `../standards/fips-profile.md` if the FIPS profile is now
      invalid.
- [ ] Post-incident review.

## What the framework does not do

- It does **not** scan the deployment for CVEs.
- It does **not** automatically upgrade dependencies.
- It does **not** verify the SBOM at runtime.
