# jCustos V00.85.00 — low findings of 2 December 2026, licence stage-2 groundwork, HSM pepper and online backup

**Theme:** close the 26 low findings of the security analysis of 2 December 2026 (SB66 to SB91), the follow-up
items NB03, NB04 and RF06 that 00.84.30 carried over, and the demo follow-ups SB30-B, SB38-B, SB38-C and NB05; add three
planned features: the bootstrap extension point that feeds the licence check of the enterprise edition (SA12-2,
decision SA12-2-D1), a pepper HMAC computed inside a PKCS#11 token (F26 follow-up) and an online backup and restore
for the Eclipse-Store storages. Most low findings are protections that only seemed to work: a decision mapper that
could turn a refusal into a pass, configuration keys that nothing read, a version check that nothing enforced, a
login throttle that a restart reset, a range check that took any HTML page for a verdict, and store contracts that
passed stores which lose revocations. SB81 concerns the enterprise licence-issuing script only, and the stage-2
licence enforcement lives in the enterprise edition; both are described in the enterprise release notes.

Four behaviour changes were decided by the maintainer before implementation (E1 for SB69, E2 for SB82, E3 for
SB66, E4 for SB38-C); they are intended and carry migration notes. Where a finding left a further design choice
open, the release first implemented the recommended option. On 11 December 2026 the maintainer decided nineteen of
these decisions (see "Open decisions"), and the follow-up items DE01 to DE04 implement those that differ from what
had been built: five pepper decisions (F26-1, F26-2, F26-3, RF05-1, RF05-2) change the pepper SPI incompatibly and
make store mode the default of `KeyStorePepperService.fromKeyStore` (DE04); a full reset-token store answers
`Blocked` (NB04-1, DE01); and in the enterprise edition modules that come up after the bootstrap are refused in
stage 2 (SA12-2-D2, DE02) and a licence is reported 30 days before it expires (SA12-2-D4, DE03). Backup-1 moves a
backup service over all storages to 00.87.00. A second exit review over this follow-up delta found seven further
points (RF08 to RF14), all fixed in this release. Four decisions remain open; the release implements their
recommended option. See the sections named and "Upgrading".

Community and enterprise are released together as 00.85.00. The release appears on `repo.jsentinel.eu` on the day
it is made and reaches Maven Central only with a later monthly deploy.

## Authorisation, tenants and OIDC

### `sameTenant` no longer matches `DEFAULT` against `DEFAULT` (SB69, CWE-1188, CWE-863, CWE-694)

`TenantId.DEFAULT` is the fallback of tenant-unaware code, but it was also the plain value `"default"`, so
`JCustosPolicies.sameTenant` matched two fallbacks: a lambda `SubjectIdResolver` together with a `ResourceRef`
built without a tenant let every subject of every tenant through, and a real tenant named `default` reached every
record stored without one. Decision E1 (`4e17fe8b`, option a): all `sameTenant(..)` overloads now treat
`TenantId.DEFAULT` on either side, and a `String` attribute holding `default` (case and surrounding whitespace
ignored), as a tenant that could not be established, and deny with the reason "tenant could not be established
(DEFAULT)". The new overloads `JCustosPolicies.sameTenantAllowingDefault(..)` (experimental) keep the previous
behaviour for single-tenant applications. `TenantId.ofExternal(String)` refuses the reserved identifier and
`TenantId.isReserved` checks the same rule; the canonical constructor and `of()` are unchanged. The three-argument
constructor of `StoreBackedRoleAuthorizationService` now yields no roles when the tenant resolver returns `null`,
instead of the `DEFAULT` roles, and logs `roles/tenant-unresolved` without the subject id. Exit review RF03: that
WARN line is written on the first occurrence and then at most once per
`TENANT_UNRESOLVED_WARNING_INTERVAL` (new public constant, one minute), with the number of occurrences in between.

**Consumers:** single-tenant applications that use `sameTenant(..)` switch to `sameTenantAllowingDefault(..)`
(same overloads), or they are now denied. Multi-tenant applications override `SubjectIdResolver.tenantFor` and
build every `ResourceRef` with a tenant. A `StoreBackedRoleAuthorizationService` whose resolver returns `null`
must return a tenant or use the single-tenant constructor. Build external tenant identifiers with
`TenantId.ofExternal(..)`.

### `@OidcAuthenticated` requires an OIDC login (SB82, CWE-863, CWE-684)

`OidcAuthenticatedEvaluator` only checked that some subject was bound, so a form login or an API key passed, and
`acrValues` read the attribute `oidc.acr`, which no shipped adapter set. Decision E2 (`9dc4139f`, option a): the new
record `FederatedLoginFacts` (issuer, acr, amr, auth time; keys `oidc.issuer`, `oidc.acr`, `oidc.amr`,
`oidc.auth_time`) is recorded with the session and copied into the access context only while its subject is bound;
caller-supplied `oidc.*` attributes are removed first. The evaluator requires a non-blank `oidc.issuer`, otherwise
it answers `Unauthenticated("OIDC authentication required")`; the annotation gains the optional member `issuers()`.
Where the facts come from:

- **Vaadin:** `VaadinFederatedLogin` keeps them on the `VaadinSession` (serialisable), bound to the subject id;
  `AbstractOAuth2CallbackView.recordFederatedLogin(ValidatedIdToken)` (new, protected final) stores them after the
  session id has rotated. They are cleared on every login, on logout and in `SessionTermination.clearIdentity`.
- **REST:** the new default method `RestSubjectResolver.resolveFederatedLoginFacts(RestRequest)` supplies them;
  `RestAccessContextFactory.create(..)` strips `oidc.*` keys from static attributes.
- **Method security:** the new default method `SubjectStore.currentFederatedLogin()` (empty by default) feeds
  `JCustosEnforcer`; `VaadinSessionSubjectStore` overrides it.

`acrValues` now compares against the `acr` the identity provider asserted. New API is experimental, all of it
additive.

**Consumers:** sessions not established by an OIDC login no longer pass `@OidcAuthenticated`. Vaadin callbacks
call `recordFederatedLogin(validatedIdToken)` in `onTokens(..)`; a hand-written callback calls
`VaadinFederatedLogin.record(FederatedLoginFacts.from(token)...)` after its own `LoginSessionRotation.afterLogin()`.
REST applications record `FederatedLoginFacts.from(validatedIdToken)` in their token sink and return them from
`resolveFederatedLoginFacts`. Method security over a store other than `VaadinSessionSubjectStore` overrides
`SubjectStore.currentFederatedLogin()`, otherwise annotated methods refuse every caller. Register a
`SubjectIdResolver`; without one the facts match only the identical subject object. Applications that used the
annotation to mean "signed in" switch to a general restriction such as `@RequiresRole`.

### A decision mapper can no longer admit a refused request (SB86, CWE-863, CWE-636)

On the annotation decision path `RestAuthorizationFilter` ran the handler whenever the `RestDecisionMapper`
returned `true`, so a mapper that wrote its 401/403 and then returned `true` opened every restriction. The handler
now runs only when the decision is `Granted` and the mapper returns `true`; `false` still vetoes a `Granted`
decision. A mapper that returns `true` for a refusal is reported as `rest/decision-mapper-admitted-denial` (at most
once a minute, naming only the mapper class and the decision type). **Consumers:** no signature changed; a mapper
that returned `true` to let a refused request through no longer has that effect.

### DPoP keeps host and port of underscore hosts in `htu` (SB83, CWE-294, CWE-345, CWE-20)

`DpopHttpUri.normalize` replaced the authority with an empty string whenever `java.net.URI` parsed the host only as
a registry-based authority — any host with an underscore, typical of Docker Compose service names — so a proof made
for one server was accepted by another that accepts the same token. Registry-based authorities are now lower-cased
and split into host and port; anything else is a failure with a fixed reason. `DpopProofGenerator.generate` throws
`IllegalArgumentException` for a relative, opaque, host-less, user-info or non-http(s) URI.
`NimbusDpopProofValidator` normalises both the request URI and the `htu` claim, refuses an `htu` longer than 8,192
characters, and runs these checks before the `jti` is recorded. **Consumers:** proofs that an older jCustos made for
an underscore host (`https:///...`) are rejected — update client and server together (proofs are fresh for 60 s,
so only requests in flight are affected). Proofs with a different host case or an explicit default port are now
accepted. `DpopValidationRequest#httpUri` must be the absolute URI the client used, not
`HttpExchange#getRequestURI()`.

## Sessions and version enforcement

### The Vaadin version enforcer runs whatever the starter order (SB91, CWE-636, CWE-613)

A `JCustosVersionStore` registered by the Vaadin bootstrap was enforced only if
`VaadinJCustosStarter.serviceInit(..)` ran after the bootstrap; when the call was missing or ran first, drift
detection was off without a word. `VaadinJCustosServiceInit.install` now always registers the enforcer listener,
which resolves the store per check (`JCustosVersionEnforcerListener.resolvingPerRequest`), and always reports
`Part.VERSION_ENFORCER`. The new experimental helper `VersionEnforcement` marks the service when the enforcer and the
change bridge are registered. The diagnostic `vaadin/version-enforcer-missing` and the INFO
`vaadin/version-enforcement-needs-listener` report a missing listener; `LoginSessionRotation` warns once per service
when a login snapshot is taken without the enforcer mark or an observable store has no change bridge. Logins are
never blocked. **Consumers:** source-compatible. Applications that attach `JCustosVersionEnforcerListener` by hand
without `register(event)` get the WARN at the first login until they call `VersionEnforcement.markRegistered(service)`
or use the starter; a hand-wired `ObservableJCustosVersionStore` without `VaadinJCustosVersionChangeBridge` gets the
bridge WARN.

### `SweepingSessionStore` no longer expires live sessions (SB71, CWE-684)

The decorator took idle time from `SessionRecord.lastActivityAt`, which no adapter updates after the login, so every
session was stored as `EXPIRED` one idle timeout after the login and a false `SessionExpired(IdleTimeout)` reached
every audit sink. The sweep now ends an `ACTIVE` record only by the absolute lifetime; if a policy still answers
idle timeout, nothing is saved or audited. The opt-in factory `SweepingSessionStore.withRecordIdleExpiry(..)`
restores the record-based idle sweep for applications that save `lastActivityAt` themselves. The Vaadin and REST
adapters still report real idle expiry against the live session. **Consumers:** records already stored as
`EXPIRED` by mistake stay until their retention ends; applications that maintain `lastActivityAt` and want the old
sweep switch to `withRecordIdleExpiry(..)`.

## Login throttling and abuse detection

### The login-throttle keys reach the default policies (SB68, CWE-684, CWE-1188, CWE-307)

No shipped code path read `security.login.attempts.*` / `SECURITY_LOGIN_ATTEMPTS_*`, so keys an operator set had no
effect and invalid values did not stop the start. The resolver default, `new InMemoryLoginAttemptPolicy()` and
`new StoreBackedLoginAttemptPolicy(store)` now take their limits from `LoginAttemptConfigurationLoader.loadLimits()`.
An invalid value makes the first resolution — and, with a DX bootstrap, `install()` — fail with
`IllegalArgumentException` naming the key. One INFO line `bruteforce/default-policy` shows the limits in force and
the names of the keys set. The new finding `bruteforce/config-keys-ignored` (WARNING, every mode) reports keys that
are set while the registered policy does not use them. `security.bootstrap.attempts.*` stays readable only through
`forBootstrap()` (decision SB68-1). **Consumers:** deployments that already set the keys now get those values;
invalid values now stop the start; `JCustosServiceResolver.loginAttemptPolicy()` can throw
`IllegalArgumentException` the first time it creates the default. Policies built in code keep ignoring the keys and
now get the finding.

### The standalone CLIs keep their login throttle across restarts (SB80, CWE-307, CWE-1188)

The persistence and hardening reference CLIs allowed one login attempt per process over an in-memory throttle, so a
CLI started once per guess was never locked. The demo SPI `BootstrapExtension` gains the default method
`loginAttemptPolicy()`; the persistence layer contributes a `StoreBackedLoginAttemptPolicy` over the storage's
`loginAttemptStore()`, so failures and lockouts survive a restart. All four CLIs prompt up to three times per start.
The new DX finding `bruteforce/in-memory-standalone` reports a standalone application whose effective policy is
in-memory (INFO in DEVELOPMENT and COMMUNITY_DEFAULTS, WARNING in PRODUCTION and STRICT; STRICT still boots). Exit
review RF02: this finding and `bruteforce/in-memory-with-shared-sessions` now also report a
`StoreBackedLoginAttemptPolicy` over a process-scoped store; `LoginAttemptStore` gains the default
`isProcessScoped()` (false; `InMemoryLoginAttemptStore` answers true) and `StoreBackedLoginAttemptPolicy` the
experimental `isStoreProcessScoped()`. **Consumers:** a test that expects an empty warning list for a standalone
bootstrap passes `.bruteForce(..)` with a store-backed policy over a durable store; authors of a custom store or
decorator that keeps counters on the heap override `isProcessScoped()` to return true.

### Abuse-detection counter keys are bounded (RF06 from 00.84.30, CWE-770, CWE-400)

The follow-up to SB06 planned in 00.84.30 (commit d355aa54). `InMemoryAbuseDetectionService` kept user name, client
address and tenant exactly as given, so a custom canonicaliser or a header-derived address could hold 64-KiB keys
per counter. User names and tenants are now bounded to 256 code units (over-long texts become a digest key, so they
still count separately) and addresses to 80 (trimmed, lower-cased), as in `InMemoryLoginAttemptPolicy`; a full table
of 100 000 counters holds at most about 104 MiB of key text. **Behaviour change:** addresses that differ only in
case or surrounding whitespace now share one counter, and the subject of a `CLIENT_ADDRESS` `RateLimitExceeded`
event is the address as counted. Counting is stricter, never looser; no migration is needed.

## Credentials and password reset

### A new reset link retires the open ones atomically (NB04, CWE-362, CWE-640)

`PasswordResetService.issueAdmitted` retired the account's open links and saved the new one in two unlocked store
calls, so parallel requests left several links open. The new `ResetTokenStore.replaceOpenTokens(ResetTokenRecord)`
(returns `Result<Integer, ResetTokenCapacityExceeded>`; experimental record) makes the new record the account's only
`ISSUED` token and checks capacity in the same step. `InMemoryResetTokenStore` implements it under one lock; the
default method for third-party stores saves first and then expires the others, so at most one link stays open. The
new `ResetTokenStoreContract` in the persistence testkit checks the semantics, including 16 real threads.

**Consumers:** custom stores override `replaceOpenTokens` atomically and run the contract.

### A full reset-token store answers `Blocked` and is audited (DE01, decision NB04-1 option b, CWE-203, CWE-770)

When `ResetTokenStore.replaceOpenTokens` refused with `ResetTokenCapacityExceeded`,
`credential.reset.PasswordResetService.issue` threw `IllegalStateException` with the code
`credential/reset-token-store-capacity-exceeded`. Adapters typically answered it with a server error, which differed
from the generic answer to every other refusal and told the caller that the account exists and held no open link.
Decided on 11 December 2026 (option b): `issue` now returns `ResetTokenCreationResult.Blocked.INSTANCE`, the same
variant as a throttled request or a disabled account, retires nothing and audits `PasswordResetRejected` with the
new reason `CAPACITY_EXCEEDED` (appended at the end of the enum, `@since 00.85.00`). The event is bundled per reason,
account and selector like every other reason. With a throttle configured the request still counts as a failed
attempt, as it did when it threw. `ResetTokenCreationResult` gains no variant.

**Consumers - migration:** callers of `credential.reset.PasswordResetService.issue` remove any
`catch (IllegalStateException)` that matched the capacity code - the exception is no longer thrown for a full
store - and answer `Blocked` with their generic response, as they already do for the other variants. An exhaustive
`switch` over `PasswordResetRejected.Reason` needs a branch for `CAPACITY_EXCEEDED`; alerting on a full store
watches that audit reason instead of the exception. The `accountlifecycle.PasswordResetService` path, which
`demo-rest` uses, already answered a full store with `TokenRequestRefusal.CapacityExceeded` and is unchanged; no
demo or skill template caught the exception, so none needs re-rendering. The reset-abuse playbook and the
audit-review checklist name the new reason.

### HIBP accepts only well-formed range responses (SB70, CWE-636, CWE-754, CWE-20)

Every non-empty 2xx body without the candidate's suffix produced `Clean`, including HTML block pages of
TLS-intercepting proxies, under `failClosed()` too. The JDK path now accepts only status 200 with a `text/plain`
(or missing) `Content-Type`; every line of every body must be `[0-9A-Fa-f]{35}:[0-9]{1,19}`, and the whole body is
validated. A response with fewer than `DEFAULT_MIN_RANGE_ENTRIES` (100) entries is malformed; the new overload
`usingJdkHttpClient(URI, Duration, int minEntries)` serves mirrors without padding. Failures are
`CheckFailed(MALFORMED_RESPONSE)` (UNAVAILABLE under BLOCK) with a WARN `hibp/malformed-range-response` that never
shows the body. **Consumers:** API compatible. Wire unpadded mirrors with `usingJdkHttpClient(endpoint, timeout, 1)`;
range API test stubs must send padded bodies.

### The pepper HMAC is computed where the key is kept; no key byte leaves a pepper source (F26 follow-up, DE04)

Until 00.84.x `PepperService` handed out key bytes (`resolve(keyId)`) and the HMAC ran in the JVM, so
`KeyStorePepperService` refused keys created with `CKA_EXTRACTABLE=false`. The maintainer decided on 11 December
2026:

- **F26-1 (c), breaking:** `PepperService` has the three abstract methods `activeKeyId()`, `containsKey(keyId)`
  and `mac(keyId, input)` (returning `Result<byte[], PepperMacFailure>`); `resolve(keyId)` is removed. A
  `PepperReference` is the record `(keyId, PepperMac mac)`: the constructor `PepperReference(String, byte[])`,
  the accessor `key()`, `copyKey()`, the factory `computedBy(..)` and `computedBySource()` are removed. The
  pipeline (`PepperApplicator`, `DefaultPasswordHashingService`, the PBKDF2, Argon2id, bcrypt and scrypt
  providers, `PasswordChangeService`, `PasswordHistoryCheck`) asks the source for the tag only.
- **F26-2 (c), changed default:** `KeyStorePepperService.fromKeyStore(..)` starts in store mode: the service keeps
  key handles, computes a trial HMAC per key at `load()` and lets the key store's provider compute every tag — with
  `SunPKCS11` the token itself (`CKM_SHA256_HMAC`). The new `Builder.copyKeys()` restores the copy mode of 00.84;
  `computeInStore()` names store mode explicitly. `fromPkcs12(..)` stays in copy mode, because the JDK's PKCS12 key
  store holds its keys on the heap anyway.
- **F26-3 (c), fail closed:** store mode cannot read the length of a key that never leaves its token. The operator
  confirms it with `Builder.confirmKeyLength(bits)` (at least 256, `KeyStorePepperService.MIN_KEY_BITS`); without it
  `load()` fails in store mode before the store is read. The value is recorded in the `pepper/keys-loaded` line, not
  verified. It replaces the length check only for a key that never leaves its token; a key the store releases is
  still measured (RF08, see below). Copy mode keeps its own length check.
- **RF05-1 (b):** the opt-in `Builder.requireStoreComputation()` (off by default) makes `load()` fail when the tag
  would be computed in the JVM instead of logging WARN `pepper/keystore-hmac-in-jvm`.
- **RF05-2 (c):** `computesInStore()` answers true only for a `PKCS11` key store whose own provider is the JDK's
  `SunPKCS11` (its class from `jdk.crypto.cryptoki`, not merely a provider of that name) and computed every trial
  HMAC, or for a key store whose own provider the operator declared with `Builder.trustTokenProvider(name)` — a
  vendor's HSM provider. Every other case (no `HmacSHA256` in the store's provider, a software key store, a
  provider that only calls its store `PKCS11`) logs WARN `pepper/keystore-hmac-in-jvm` and is reported as computed
  in the JVM. The provider that computed a key's trial HMAC is pinned for every later tag.

Hashes are unchanged: the tag is the same HMAC-SHA-256 as in 00.84, so stored hashes verify in either mode. A token
that cannot compute a tag fails closed: verification answers `TEMPORARILY_UNAVAILABLE` with the new
`InternalAuditEventType.VERIFICATION_FAILED_PEPPER_UNAVAILABLE`, `hash(..)` throws `PepperUnavailableException`, a
password change is refused — never "wrong password" and never a hash without pepper. Handles are taken once at
`load()`; after a token is re-inserted the application must restart. New public members are
`@ExperimentalJCustosApi` with `@since 00.85.00`.

**Acceptance:** `SoftHsmPkcs11PepperTest` ran against SoftHSM 2.7.0 through `SunPKCS11` on 11 December 2026 (not
skipped): store mode by default, the refused load without length confirmation, copy mode refusing the
non-extractable key, `requireStoreComputation()` accepting the token, tags equal to the JVM HMAC, and
`TEMPORARILY_UNAVAILABLE` after a logout; since RF08 also an extractable token key, a short one refused despite
`confirmKeyLength(256)` and a kept handle that caches no key value. It still skips without `-Djcustos.test.pkcs11.library` and
`-Djcustos.test.pkcs11.pin` (or `JCUSTOS_TEST_PKCS11_LIBRARY`/`_PIN`). Guide:
`docs/security/credentials/standards/pkcs11-hsm-pepper-key.md`.

**Consumers — migration:**

- A custom `PepperService` that implemented `resolve(keyId)`: implement `containsKey(keyId)` and
  `mac(keyId, input)` instead. A source that holds key bytes loads them into an `InMemoryPepperService`
  (`withActiveKey(..)` or `builder()`) and delegates both methods to it; `FilePepperService` does exactly that.
- Callers of `PepperService.resolve(..)`: there is no replacement that returns key bytes; use
  `containsKey(keyId)` to test for a key and `mac(keyId, input)` for the tag.
- `new PepperReference(keyId, keyBytes)`: build `new PepperReference(keyId, input -> source.mac(keyId, input))`
  over a source that holds the key. `PepperReference.computedBy(keyId, mac)` becomes
  `new PepperReference(keyId, mac)`; record patterns have the two components `keyId` and `mac`.
- `KeyStorePepperService.fromKeyStore(..)` without `computeInStore()`: either add `.copyKeys()` to keep the copy
  mode of 00.84 (extractable keys only), or add `.confirmKeyLength(256)` (or the provisioned length) to adopt store
  mode; without one of them `load()` fails with `pepper/keystore-rejected: store mode cannot check the length of a
  key that never leaves its token; …`. A key shorter than 32 bytes that the store releases stays refused in store
  mode, as it was in the copy mode of 00.84 (RF08). Users of `computeInStore()` add `.confirmKeyLength(256)`.
  `fromPkcs12(..)` needs no change; it stays in copy mode.
- Store mode over a key store that is not a `SunPKCS11` token now logs WARN `pepper/keystore-hmac-in-jvm`; add
  `.copyKeys()` where copy mode was intended, or `.trustTokenProvider(name)` for a vendor HSM provider. Add
  `.requireStoreComputation()` to make `load()` refuse any computation of the tag in the JVM.
- Exhaustive switches over `InternalAuditEventType` need `VERIFICATION_FAILED_PEPPER_UNAVAILABLE`.

### Store mode measures the pepper keys a key store releases (RF08, CWE-316)

With store mode as the default of `fromKeyStore`, the operator's `confirmKeyLength` had become the only length check,
also for keys the JVM can read anyway. A 16-byte key that 00.84 refused in copy mode loaded once
`.confirmKeyLength(256)` was added, which relaxed an existing check. `Builder.load()` now checks the length of
every named key before the trial HMAC. A key the store releases — every key of a software key store (JCEKS, PKCS12,
BCFKS, BKS) and an extractable PKCS#11 key — is read once (format `RAW`, value from `getEncoded()`), its copy zeroed
at once, and refused when it is shorter than `PepperReference.MIN_KEY_BYTES` (32) with the copy-mode message
(`has N bytes; a pepper key needs at least 32`), whatever length was confirmed. A key that releases nothing
(`getEncoded()` returns `null`, another format, or the provider throws) is not read, and `confirmKeyLength` stays
its only length statement (F26-3 unchanged).

The value is read from a second key object fetched for the check and then dropped, never from the handle the
service keeps: `SunPKCS11` creates a new key object per lookup and caches an extractable key's value in the object
that was asked for it, without ever clearing it. Measuring the kept handle would have left the value on the heap
until shutdown while the token computes every tag (CWE-316); a SoftHSM run reproduced this before the fix. The
cache in the dropped object cannot be zeroed and stays on the heap until it is collected, as with every load in copy
mode. The `pepper/keys-loaded` line now says how each length was established ("key length read once at load and
checked", "confirmed by the operator, not checked", or a mix), and says "no key byte is read" only when none was.
The refusal without confirmation reads `store mode cannot check the length of a key that never leaves its token; …`.

**Consumers:** no API change. Store-mode loads over key stores whose keys the JVM can read refuse keys shorter
than 32 bytes, as copy mode and 00.84 did. Only the wording of the refusal for a missing length confirmation and of
the store-mode `pepper/keys-loaded` line changed; log filters that match the old text adapt. A store-mode load fetches
each named entry twice (one extra `getEntry` per key, which decrypts a software-store entry again).

### The pipeline refuses a pepper tag of the wrong length (RF09)

Since a `PepperService` computes the tag itself (F26-1), the pipeline no longer got the 32 bytes of HMAC-SHA-256 for
free: a custom source that answered with a truncated tag (one byte, a hex prefix) produced hashes against which one
wrong password in 256 verified. `PepperApplicator` gains the public constant `TAG_BYTES` (32, experimental,
`@since 00.85.00`) and accepts a successful `mac` only at exactly that length; any other tag is zeroed and refused
with `PepperApplicationException("pepper tag has the wrong length")`. `DefaultPasswordHashingService` records such a
tag as `PepperMacFailure.KEY_REJECTED` (DEBUG `credential/pepper-tag-wrong-length`, scrubbed key id only): `hash(..)`
throws `IllegalStateException`, and verification answers `Failed`/`INVALID_CREDENTIALS` with
`VERIFICATION_FAILED_PROVIDER_ERROR`, never a match and never a mismatch, also behind a provider that reports errors
as `NotMatched`. The shipped sources always answer with 32 bytes; the Javadoc of `PepperMac` and `PepperService`
states the length.

**Consumers:** API compatible (one added constant). A custom `PepperService` returns exactly 32 bytes from `mac`.
`hash(..)` with an unknown or refused active pepper key, or a tag of the wrong length, now throws
`IllegalStateException` (the provider's exception as its cause) instead of the provider's own exception (for PBKDF2
the package-private `Pbkdf2ProviderException`); callers that catch `RuntimeException` are unaffected.

### A stale catch comment in `TrackedPepperMac` (RF10)

The comment in `DefaultPasswordHashingService.TrackedPepperMac.mac` still named resolve-only sources, which F26-1
removed. It now describes a source that throws instead of answering `UNAVAILABLE`. Comment only; behaviour, API and
documentation are unchanged.

## Audit

### The unbounded in-memory audit store is flagged at boot (SB66, CWE-770, CWE-400)

`InMemoryAuditEventStore` was recommended for production although it keeps every audit event — many of which an
unauthenticated request can trigger — on the heap until `purgeOlderThan` runs. Decision E3 (`472a87a9`, option a):
the DX bootstrap reports `audit/in-memory-store-unbounded` when `.storeBacked(..)` receives an unbounded
`InMemoryAuditEventStore` — WARNING in PRODUCTION, ERROR in STRICT (the start is refused), nothing in the other
modes. The new constructor `InMemoryAuditEventStore(int maxEntries)` bounds the store (oldest envelope evicted
across tenants, `evictedCount()`, `capacity()`, a rate-limited WARN `audit/in-memory-store-evicting`); a bounded
store does not trigger the finding. The Javadoc now describes the store as meant for tests and demos.
**Consumers:** STRICT with `.audit(a -> a.storeBacked(new InMemoryAuditEventStore()))` no longer starts; use a
persistent `AuditEventStore` with a scheduled `purgeOlderThan`, or `new InMemoryAuditEventStore(maxEntries)`. Stores
wired without the DX bootstrap are not checked.

### An audit logging sink with INFO disabled is reported (SB67, CWE-778)

A WARN threshold on the root logger, on `eu.jsentinel` or on `eu.jsentinel.jcustos.audit` silently dropped every
audit line, and in the default composition that logger is the only durable audit channel. `LoggingAuditSink` now
checks `isInfoEnabled()` at construction and before every event, counts suppressed events and logs
`audit/logging-sink-disabled` at most once a minute; when INFO returns, one `audit/logging-sink-enabled` line states
the gap. New API: `LoggingAuditSink.isEffective()` and `suppressedEvents()`,
`DefaultCompositeAuditService.loggingSink()` and `isLoggingEffective()` (experimental). The bootstrap reports
`audit/logging-sink-disabled` — ERROR in STRICT and WARNING otherwise without `.storeBacked(..)`, WARNING in every
mode with it. **Consumers:** enable INFO for `eu.jsentinel.jcustos.audit` or add `.storeBacked(..)`; in STRICT a start
with the audit logger below INFO and no store-backed audit is refused.

## Storage, backup and restore

### Foreign or exposed Eclipse-Store content is refused (SB84, CWE-283, CWE-345, CWE-732)

`StorageTreeHardening.requireOwnerOnly` restricted an existing directory of the process user to 0700 and adopted its
content, even when group or others could write it until start-up, and restricted files without an owner check. The
strict openers (`EclipseStoreJCustosStorage`, `JCustosStorageFactory` and the enterprise event and audit-chain
storages) now refuse, before changing any permission: a group- or other-writable directory that already holds a
storage; entries of another user, symbolic links, second hard links and non-regular entries inside a channel; and
type dictionaries, channel directories or files that group or others can write and reach through the storage
directory (for example 0664 files in a 0755 directory). An open but empty directory is still restricted and used.
Stores created by jCustos (0700) are never affected. Exit review RF01: the legacy layouts that place a half at `"."`
(`StorageLayout(".", "users")`, `("fw", ".")`) first ran the lenient parent hardening and so restricted and adopted
a parent holding 0664 files; the strict check now runs first there, and a parent that is a symbolic link is refused.
This also covers candidate SBK274.

**Operators:** a refusal is an `IllegalStateException` with the existing storage-permissions codes. Check the
content once, `chown -R` to the application user if needed, `chmod -R go-rwx` the tree, `chmod 700` the directory
and restart. Deployment tools that reset the mode to 2775 must stop doing so. With a `"."` layout, configure the
target of a symbolic link instead of the link.

### Rate-limit events are stored in chunks (SB85, CWE-770, CWE-400, CWE-407)

The Eclipse-Store rate-limit store wrote all events of a key again on every admitted request: filling a window of
10 000 events wrote 401 MB. `EclipseStoreJCustosRoot.RateLimitBucket` now stores its events in chunks of at most 64
(decision SB85); in-order inserts write only the last chunk, pruning removes whole leading chunks or moves a head
offset. Measured: 3.6 MB to fill the window (was 401 MB), 0.45 MB for 1 000 admissions in a full window (was about
80 MB). The sliding-window semantics are unchanged, and so is the public API. Buckets written by 00.84.x are
converted once when the storage is opened, under the write lock in one transaction, logging
`persistence/rate-limit-layout-migrated`.

> **Warning:** once a storage holding rate-limit buckets has been opened by 00.85.00, no earlier release can read
> its rate-limit store. **Back up the storage directory before upgrading.** A downgrade after the upgrade is not
> supported (see the "downgrade from V00.85.00" row in `docs/security/credentials/playbooks/rollback-boundaries.md`).

### Online backup and restore for Eclipse-Store storages (decision E5)

The new experimental helper `StorageBackup` holds one hardened online backup: Eclipse Store's full backup into a
target checked like a storage directory (the SB57 checks: link, type and owner first, empty target, 0700 before the
export, exported files without group or other rights, checked again afterwards). New: a target inside a storage
directory, the directory itself, or one containing it is refused with `persistence/backup-target-in-storage`.
`backupTo(Path)` exists on `EclipseStoreJCustosStorage` and `JCustosStoragePair` (both halves, so the user
directory the persistence skills keep in the app half is included), and in the enterprise event and audit-chain
storages. A single storage runs the backup under its read/write lock: reads go on, writes wait.
`issueFullBackup(Path)` keeps its signature and delegates to `backupTo`. Restore is `openAt` on the backup; a
backup written by the same user passes the SB84 checks. Exit review RF04: a pair backup keeps the owner-only marker
`.jcustos-backup-in-progress` in its target while it runs and reports any failure after writing has started as
`persistence/storage-pair-backup-incomplete`; every jCustos storage open refuses a directory that holds the marker.
Guide: `docs/operations/backup-and-restore.md` (online and offline backup, restore, the incomplete pair backup, a
user directory kept in a storage of its own). A service that backs up all storages in one call is not part of this
release: decision Backup-1 (option c) plans it as a feature for 00.87.00, designed together with encryption and
retention of the backups.

**Consumers:** `issueFullBackup(Path)` now refuses a target inside the storage directory or containing it. Discard a
target left by a failed backup and repeat into a new directory; do not close the pair while a backup runs.

## Store contracts (persistence testkit)

These contracts are the acceptance tests for third-party stores. All shipped stores pass without code changes.

### `ApiKeyStoreContract`: a revocation survives `markUsed` (SB87, CWE-362, CWE-613)

Three new default tests check that `markUsed` keeps a revocation and touches nothing but `lastUsedAt`, sequentially
and under 200 concurrent rounds. The `ApiKeyStore` SPI Javadoc states the rule. **Third-party stores** whose
`markUsed` writes back the whole record now fail the contract.

### `CredentialStoreContract`: status and hash writes race (SB88, CWE-362, CWE-1068)

New tests race `updateStatusIfCurrent(ACTIVE -> COMPROMISED)` against `updateHashIfCurrent` and
`replaceSecretIfCurrent` over 200 rounds, plus one-winner tests for the status and secret operations. The new public
helper `race(int, IntFunction<Callable<T>>)` is available to bindings. **Third-party stores** that write back a stale
row image now fail; add a version guard (`WHERE version = ?`, `@Version`) or use column updates.

### Bounded stores must keep lockouts and revocations (SB89, CWE-307, CWE-613, CWE-770)

`LoginAttemptStoreContract` and `SessionStoreContract` gain the hook `newBoundedStore(int)`; the new tests check that
a bounded store keeps live lockouts against a key spray, refuses a new key when full of lockouts, keeps `REVOKED`
session records and evicts `EXPIRED` before `ACTIVE`. The default of all three hooks, including
`RateLimitStoreContract.newBoundedStore`, now fails the capacity tests with a message naming the hook; an explicit
`Optional.empty()` declares an unbounded store and skips them (decision `9b7c90cd`, option b).

**Third-party bindings** of `AtomicLoginAttemptStoreContract` and `SessionStoreContract`, and
`RateLimitStoreContract` bindings whose store keeps blocks, must override `newBoundedStore(int)` (a bounded
instance, or `Optional.empty()`). For `RateLimitStoreContract` this reverses the silent skip of 00.84.00. Bounded
stores whose eviction ignores lockout or revocation status, and bounded login stores that refuse new keys while
holding evictable unlocked counters, now fail.

### `RefreshTokenFamilyStoreContract`: durable revocation, unknown families (SB90, CWE-613, CWE-636)

New tests: revocations survive `reopen`, an unknown family is refused and not created, and `recordIssued` after a
revocation starts the family afresh (decision SB90-3, option a). The new default method `processScoped()` (false)
declares a store that keeps nothing across a restart; if `reopen` returns the same instance or `null` and
`processScoped()` is false, the restart tests fail. A durable reference binding
`FileBackedRefreshTokenFamilyStore` is included. **Third-party bindings** override `reopen` or `processScoped()`;
stores that keep revocations only in memory or upsert unknown families now fail.

## Bootstrap extension point and licence enforcement (SA12-2)

Decision SA12-2-D1 (option a): the bootstrap mode reaches the enterprise licence check through a community SPI.
`eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapExtension` (experimental) is discovered with `ServiceLoader` and
called by `install()` of the standalone, REST and Vaadin bootstraps (the Vaadin starter profiles included) after
their own findings and before the STRICT gate. An extension sees the mode and an unmodifiable copy of the findings;
it can add findings or refuse the start in any mode, never remove or weaken one. A broken extension becomes
`bootstrap/extension-load-failure` or `bootstrap/extension-failed` (ERROR in PRODUCTION and STRICT, WARNING
otherwise); a refusal without findings becomes `bootstrap/extension-refused`. Without a registered extension nothing
changes.

The enterprise licence module registers such an extension. The format-2 issuing tool and the stage-2 enforcement
code ship, but `LicenseEnforcementStage` stays at stage 1 (warnings only) until the maintainer issues licences and
switches the stage. With the enterprise licence module on the class path and no licence installed,
`JCustosRuntime.healthCheck()` now reports DEGRADED and `summary()` counts one more warning. The stage-2 behaviour
and its release-note text are in `jCustos-enterprise/docs/operations/licence-enforcement.md` and the enterprise
release notes. SB81 (`issue-licence.sh` builds the issuing tool only from the signed release tag, CWE-427, CWE-829)
is an operator note in the enterprise release notes. The follow-up items DE02 (enterprise modules that come up after
the bootstrap are refused in stage 2, decision SA12-2-D2 option b), DE03 (a warning from 30 days before a licence
expires, decision SA12-2-D4 options a and c), RF12, RF13 and RF14 change only the enterprise edition and are
described in its release notes.

### `JCustosRuntime.healthCheck()` is a snapshot of `install()` (RF14)

The Javadoc of `JCustosRuntime.healthCheck()` now states what it always did: the classification comes from the
findings collected once at `install()` and is not checked again. A finding that arises later, such as the warning
ahead of a licence expiry once its period begins, does not appear, and one resolved since (a renewed licence) stays
until the next bootstrap. A status judged anew on every probe needs a health check that runs its indicators each
time, such as `JCustosHealthCheck` of the enterprise monitoring module. The REST 5-minute setup says the same about
`/health`. Javadoc and documentation only; behaviour is unchanged.

## Demos and skill templates

These changes touch demo and skill-template code only; no library API changed. Projects generated from the skills
take the named files again.

- **SB73 and NB03 (CWE-306, CWE-640, CWE-200, CWE-203, CWE-770):** `demo-rest` no longer hands token pairs to
  anonymous callers — `POST /api/auth/token/issue` sits behind the authentication filter and issues only for the
  signed-in subject (403 for another subject) — and `POST /api/password-reset/request` always answers the generic
  body; the token goes to the notification channel (`DemoNotificationOutbox`, masked in the log). The development
  switch `-Djcustos.demo.insecure-reset-token-echo=true` brings it back with a start-up warning, off by default
  (decision SB73-NB03). The public routes get a per-address limit (60 a minute per route group, 429 with
  Retry-After), a 64-KiB body limit and a 256-character `subjectId` limit; expired refresh tokens and reset links are
  purged every five minutes. **Migration:** callers of `/api/auth/token/issue` sign in first and send the bearer
  token or an API key; integration tests read the reset token from the notification channel, or set the switch on a
  throw-away instance.
- **SB74 (CWE-400, CWE-770, CWE-1188):** in `demo-rest` each exchange runs on its own virtual thread with a 10-s
  budget per blocking step (`DemoRequestDeadline`; `main()` presets `sun.net.httpserver.maxReqTime=10`, JVM-wide,
  unless set), the route is chosen before any body byte is read, a declared `Content-Length` above 64 KiB gets 413
  and a malformed one 400, and user names, display names and titles over 256 characters get 400 (decision SB74-1).
  Key derivation runs outside the store monitor. Exit review RF06: a login takes its security-version snapshot
  before it reads the account, so a demotion or deletion during the login makes the token stale at once; a failing
  version store is handled like a failed credential check.
- **SB78 (CWE-400, CWE-770):** the REST skill demos and the `jcustos-rest` and `jcustos-rest-persistence`
  templates follow the SB74 shape (`RequestDeadline`, new template `RequestDeadline.java.tmpl`; `Router` gains the
  public `MAX_BODY_BYTES` and `RequestBodyTooLargeException`). A body over 64 KiB gets 413, a connection step over
  10 s is cut off, and `-Djdk.httpserver.attributes=context` refuses the start. No connection limit is set (decision
  SB78-A). Exit review RF07: user creation, password changes and rehash-on-login derive keys outside the directory
  lock; a password change refuses with 404 when the account was deleted, or deleted and re-added, meanwhile.
  **Migration:** applications rendered from older templates take over `RestServer`, `Router`, `RequestDeadline` and
  `InMemoryUserDirectory`/`PersistentUserDirectory`, or set an executor, a request deadline and a body limit
  themselves.
- **SB75 and SB30-B (CWE-703, CWE-645, CWE-755):** `demo-vaadin-rest-client` no longer reports a backend 429, 503,
  other status, 200 without token or transport error as a wrong password; the new case
  `LoginResult.Unavailable(retryAfter, reason)` replaces `TransportError` and makes the login throw
  `CredentialVerificationUnavailableException`. 401 and 400 still count. **Migration:** copied code handles
  `LoginResult.Unavailable` instead of `TransportError` and throws that exception for 429/5xx/transport errors
  without catching or wrapping it.
- **SB76 (CWE-613, CWE-672, CWE-863):** `demo-vaadin-rest-client` ends the Vaadin session when the backend answers
  401 (`BackendSessionGuard`) and revalidates the cached user with `GET /api/me` before navigations to protected
  routes and on in-view actions, at most once per `demo.backend.revalidate-interval` (default `PT30S`). An
  unreachable backend refuses the navigation and keeps the session (decision SB76).
- **SB72 (CWE-613, CWE-684, CWE-522):** the login view of `demo-jcustos-vaadin-rest-client` records the session
  (keyed by `SessionRef`, never the raw id), so session administration and revocation work. **Migration:**
  applications built from this reference that use a session store add the same `onSessionRotated` hook.
- **SB79 (CWE-613):** in the `jcustos-vaadin-rest-client` skill and its reference demo, ending a session revokes the
  backend bearer token (new templates `BackendRevokingLogoutService` and `BackendRevocationInitListener`, a
  `logoutService(..)` snippet). **Migration:** render the two new classes, take `logout()`, `revoke(String)`,
  `currentToken()` and `tokenOf(VaadinSession)` from the template, apply the snippet and add
  `<base package>.security.bootstrap.BackendRevocationInitListener` to
  `META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener`.
- **SB77 (CWE-460, CWE-755):** `PersistentUserDirectory` (six demos, three templates) saves the next state before
  it applies it; after a persistence failure the directory is exactly as before, so a revoked role or a deleted
  account does not return after a restart. **Migration:** take `PersistentUserDirectory`,
  `EclipseStoreUserDirectoryPersistence` and `UsersHandler`/`AdminRolesView` again.
- **SB38-B (CWE-694, CWE-754):** the Vaadin skill demos and `demo-vaadin` no longer replace an account and refuse
  to delete the last administrator or revoke its ADMIN role. **Migration:** `deleteUser`, `assignRole` and
  `revokeRole` return `Result<User, UserDirectoryError>` (new values `UNKNOWN_USER`, `LAST_ADMINISTRATOR`) instead of
  `void`; custom directories change the return types (`DemoUserDirectory` also implements `createUser` and
  `highestIssuedId`). A `demo-vaadin` `addUser` with a name or id in use now throws.
- **SB38-C (CWE-367):** in the REST skill demos a login that checked the old password while the password was
  changed or the account deleted no longer gets a token (decision E4, option 1: a credential version per account,
  re-checked after the token is issued; new record `VerifiedLogin`). **Migration:** the demo/template
  `UserDirectory` gains `verifyCredentials` and `isCredentialVersionCurrent`; custom implementations replace their
  `findByCredentials` override with `verifyCredentials`; rendered applications take over `UserDirectory`,
  `VerifiedLogin`, `InMemoryUserDirectory` or `PersistentUserDirectory`, and `AuthHandler`.
- **NB05 and RF11:** the JSON readers of the REST skill demos; see the two sections below.
- **SB80:** the four standalone CLIs prompt up to three times per start; see "Login throttling".

### The REST skill demos read JSON strings without a regular expression (NB05, CWE-674, CWE-400, CWE-770)

`Json.parseFlat` in the REST skill demos (`demo-jcustos-rest`, `-persistence`, `-hardening`, identical
to the template apart from the package line) and the `jcustos-rest` template, and `RestBackendClient.parseFlat` in
`demo-jcustos-vaadin-rest-client` and its template, used a regular expression with a recursive alternation. A JSON
string of some 4 000 characters threw `StackOverflowError` in the request thread; the `Router` catches only
`RuntimeException`, so the JDK `HttpServer` closed the connection without an answer. Both readers now read the body
in one pass, character by character, without recursion; nested objects and arrays are skipped with an explicit
bracket stack, and escapes, `\uXXXX` included, are decoded. `Json.parseFlat` gives an empty map, answered with 400,
for a body that is not one flat JSON object (duplicate key, unknown escape, raw control character, trailing
content, not an object); members with a number, boolean, `null`, object or array value are skipped, and strings
inside nested values are no longer read into the map. `RestBackendClient.parseFlat` is lenient on scalars, skips
lists and gives an empty map on malformed input.

The handlers bound user names, display names and - at `/api/setup` - e-mail addresses to the new
`Json.MAX_FIELD_LENGTH` (256) characters (`boundedName`, `boundedField`, `@since 00.85.00`) and refuse a user name with
a control character, with 400, as `demo-rest` does (SB74), before the login-attempt policy, `PasswordPreflight` or the
bootstrap token see them; a refused `/api/setup` does not consume the bootstrap token. Passwords stay bounded by the
64-KiB body. Because both readers refuse raw control characters, both writers escape them: `Json.encode` writes every
character below U+0020 as `\n`, `\r`, `\t` or `\u00XX` (a display name may hold one, and `/api/whoami` stays
readable for the REST client), and `RestBackendClient.escape` does the same in the login body (a password with a tab
is read, not refused with 400 and counted as a failed attempt).

**Migration (demo and template code only, no library API change):** applications rendered from older templates
take over `Json`, `AuthHandler`, `UsersHandler`, `BootstrapHandler` and `RestBackendClient.parseFlat` and `escape`.
Clients that sent nested objects to be read as flat members send them flat; a duplicate key makes the body invalid;
user names and display names over 256 characters and user names with control characters get 400; clients escape
control characters inside JSON strings.

### The REST skill demos accept only ASCII hex digits in `\u` escapes (RF11, CWE-20, CWE-436)

The NB05 readers decoded `\uXXXX` with `Character.digit(c, 16)`, which also accepts Unicode decimal digits and
fullwidth letters: `ad\u` followed by the Arabic-Indic digits U+0660 U+0660 U+0666 U+0661 was read as `ada`, and
`\u` followed by the fullwidth digits U+FF10 U+FF10 U+FF14 U+FF11 and then `dmin` as `Admin`. A reader that
follows RFC 8259 in front of the demo, such as a gateway, a WAF or a logging proxy, would see a different string.
All six readers (the `Json.java.tmpl` template and its three rendered demo copies, the `RestBackendClient.java.tmpl`
template and the `demo-jcustos-vaadin-rest-client` copy) now take a private `hexDigit(char)` that accepts ASCII
`0-9`, `a-f` and `A-F` only; anything else makes the body malformed, so `parseFlat` returns an empty map.
`BoundedJson` in `jCustos-core` received the same fix earlier (RF26).

**Migration:** no API change. Applications rendered from the skills take over `hexDigit` and `readEscape` from the
templates, together with the NB05 reader.

## Skills and documentation

The skill sources under `docs/skills/claude` changed in this release for twelve of the thirteen `jcustos-*` skills
(all but `jcustos-migration`) — among them SB75 (pointer to the sealed login result in
`jcustos-vaadin-rest-client`), SB78 (`jcustos-rest`, `jcustos-rest-persistence`,
`jcustos-rest-hardening`), SB79 (`jcustos-vaadin-rest-client`), NB05 (`jcustos-rest`, `jcustos-rest-persistence`,
`jcustos-rest-hardening`, `jcustos-vaadin-rest-client`), RF11 (`jcustos-rest`, `jcustos-vaadin-rest-client`), DE01
(`jcustos-rest-hardening`), and SB38-C, SB77, SB80, SB82, SB83, SB84, SB91,
SB70, SB67, RF02, RF07, RF01 and the backup sections of the three persistence skills. Every `SKILL.md` carries
`metadata.jcustos-version: "00.85.00"`. Installed copies are updated by the maintainer with
`scripts/install-skills.sh` from a checkout at the release tag; `--check` reports drift.

Updated guides: `docs/operations/backup-and-restore.md` (new),
`docs/security/credentials/standards/pkcs11-hsm-pepper-key.md`, `docs/security/deployment/cluster.md`,
`docs/editions/migrating-to-the-enterprise-edition.md`, the 5-minute setups, `rollback-boundaries.md`, README and
FEATURES; with the follow-up items also `docs/security/credentials/standards/gaps.md` and the playbooks
`pepper-compromise.md`, `reset-abuse.md` and `audit-review-checklist.md`.

## Release gates

**Standards pass.** New and changed sources of the window in both editions were checked against the standing rules
(commit c36e6966): SP01 `MediaType` constants instead of `Content-Type` literals in five tests; SP02 the standalone
CLI `login()` methods return `Optional<User>` instead of `null`; SP03 `RateLimitBucket.oldestEvent()` and
`newestEvent()` return `Optional<Instant>` (no stored field changed); SP04 the DPoP `htu` mismatch details, SP05 the
demo login reasons and SP06 the dev-mode property name in tests are named constants. HasLogger and HttpStatus were
already compliant; the enterprise edition was already compliant. Behaviour is unchanged.

**Exit review.** Reviewers read this window's delta of both editions; a second reviewer tried to refute each
finding. Of 12 raw findings, 5 were refuted and 7 confirmed (RF01 medium, RF02 to RF07 low), all on delivered paths
and all fixed in this cycle:

- RF01 (4e91da5b): `"."` storage layouts refuse untrusted parent content and symbolic-link parents (SB84).
- RF02 (7aade848): store-backed login throttles over process-scoped stores are reported (SB80).
- RF03 (97fa0970): the `roles/tenant-unresolved` WARN line is rate-limited (SB69).
- RF04 (65f33e67): an unfinished pair backup is reported and marked, and the marked directory refused on open.
- RF05 (e65e63d6): the pepper store mode reports a fallback to a JVM HMAC truthfully (F26).
- RF06 (fcc9d920): `demo-rest` takes the login version snapshot before the account read (SB74).
- RF07 (65158fc7): the REST skill demos derive keys outside the user directory lock (SB38-C, SB78).

The earlier commit d355aa54 is the planned item RF06 from 00.84.30 (abuse-detection key bounds), unrelated to the
exit-review RF06 of this release.

**Follow-up standards pass.** The Java sources changed by the follow-up items (49 community and 30 enterprise files)
were checked against the same standing rules. HasLogger, HttpStatus, MediaType and the named-constants rule were
already met; Vaadin i18n does not apply. The `Result` rule led to two changes in the enterprise edition, SP07 and
SP08 (commit `45e3420`): a private and a package-private method of the licence check return `Optional` instead of
`null`. The community edition needed no change. Behaviour and public API are unchanged.

**Second exit review (follow-up delta).** Reviewers read the delta of the follow-up items DE01 to DE04 and NB05 in
both editions; a second reviewer tried to refute each finding. Of 11 raw findings, 4 were refuted and 7 confirmed
(RF08 to RF14, none critical), all fixed in this cycle; none was moved to 00.86.00:

- RF08 (db277cda): store mode measures the pepper keys a key store releases (DE04).
- RF09 (4ea91757): the pipeline refuses a pepper tag of the wrong length (DE04).
- RF10 (e2714e17): a stale catch comment in `TrackedPepperMac` (DE04).
- RF11 (53ac663b): the REST skill demos accept only ASCII hex digits in `\u` escapes (NB05).
- RF12 (enterprise `7479969`): a module whose first activation races a bootstrap is checked in that bootstrap's
  mode (DE02).
- RF13 (enterprise `2694575`): a module refused after the bootstrap carries the expiry warning (DE03).
- RF14 (enterprise `1d4cfbc`, community 0b66e549): the health probes carry the licence expiry findings;
  `JCustosRuntime.healthCheck()` is documented as a snapshot of `install()` (DE03).

Refuted, with the reason:

- A full reset-token store is visible only as a bundled audit event: the intended consequence of decision NB04-1
  (option b); the reset-abuse playbook and the audit-review checklist were adapted.
- The release notes promise that `issue` never throws for a full store: the statement is qualified in the text,
  and the behaviour is pinned by the store contract in the persistence testkit.
- A module whose check after the bootstrap gave no coverage verdict (an expired licence, a failed check) counts as
  having come up for good: the decided behaviour (SA12-2-D4), not a way around the check.
- The webhook publisher leaves the `HttpClient` it has already built unclosed when stage 2 refuses it: not
  reachable in stage 1; hardening it belongs to the switch to stage 2.

## Mutation coverage

Measured with pitest-maven 1.25.5 (JUnit 5 plugin 1.2.3, default mutators) on every non-demo community module with
a change under `src/main` in this window. The baseline is the 00.84.30 value where 00.84.30 measured the module,
otherwise the last recorded measurement (00.84.00).

| Module | Baseline | 00.85.00 (killed/generated) | Line coverage | Against baseline |
|---|---:|---:|---:|---|
| `jCustos-core` | 83 % (00.84.30) | 83 % (5211/6292) | 90 % | flat |
| `jCustos-vaadin` | 87 % (00.84.30) | 85 % (966/1136) | 87 % | −2 pp |
| `jCustos-rest` | 95 % (00.84.00) | 91 % (473/518) | 93 % | **−4 pp** |
| `jCustos-standalone` | 96 % (00.84.00) | 95 % (53/56) | 95 % | −1 pp |
| `jCustos-persistence-eclipsestore` | 87 % (00.84.00) | 87 % (979/1120) | 93 % | flat |
| `jCustos-persistence-testkit` | — | 36 % (565/1568) | 98 % | first measurement |
| `jCustos-crypto-bc` | 67 % (00.84.00) | 70 % (179/254) | 92 % | +3 pp |
| `jCustos-credentials-hibp` | 63 % (00.84.00) | 87 % (116/133) | 91 % | +24 pp |
| `jCustos-dx` | 68 % (00.84.00) | 72 % (656/908) | 85 % | +4 pp |
| `jCustos-dx-vaadin` | 85 % (00.84.00) | 87 % (133/153) | 85 % | +2 pp |
| `jCustos-dx-rest` | 89 % (00.84.00) | 91 % (133/146) | 92 % | +2 pp |
| `jCustos-dx-standalone` | 100 % (00.84.00) | 96 % (64/67) | 93 % | **−4 pp** |
| `jCustos-dpop` | 70 % (00.84.00) | 79 % (112/142) | 80 % | +9 pp |
| `jCustos-identity-oidc` | 83 % (00.84.00) | 83 % (191/229) | 91 % | flat |
| `jCustos-identity-oidc-vaadin` | 90 % (00.84.00) | 93 % (66/71) | 90 % | +3 pp |
| `jCustos-oauth2-vaadin` | 93 % (00.84.00) | 94 % (30/32), first run 81 % (26/32) | 98 % | +1 pp (first run −12 pp) |
| `jCustos-vaadin-starter` | 74 % (00.84.00) | 74 % (223/302) | 81 % | flat |

Against 00.84.30, the two modules measured there stay within the 3-pp bar. Two modules fall more than 3 pp under
their last recorded value, which for them is 00.84.00, so the drop spans 00.84.10 to 00.85.00; neither drop comes
from this window's changes:

- `jCustos-oauth2-vaadin` was first measured at 81 % (26/32, line coverage 87 %), −12 pp: the four surviving and
  uncovered mutants in `AbstractOAuth2CallbackView` all sat on lines this window added with SB82
  (`recordFederatedLogin` without coverage, the `recordPendingFacts()` call in `beforeEnter` survived, the failure
  branch of `recordPendingFacts` without coverage). Tests were added after that first measurement (PIT01,
  `OAuth2CallbackFederatedLoginTest`: the recorded facts, their replacement, a token without `iss`, and the failure
  branch with its logged reason); the re-run measures 94 % (30/32, line coverage 98 %). The two remaining survivors
  are in `VaadinSessionStateStore`, which this window did not change.
- `jCustos-rest` −4 pp: 23 of the 45 non-killed mutants are in `RestLockoutAdministrationHandler`, added in 00.84.30
  (SB07); four more are in `RestAuthorizationFilter` audit lines from 00.84.x, not in this window's changes.
- `jCustos-dx-standalone` −4 pp: the three survivors are in `StandaloneThreadPropagationContext`, which this window
  did not change.

`jCustos-persistence-testkit` was measured for the first time; its main sources are the store contracts, whose
assertions only a faulty store can kill, so the low score at 98 % line coverage is structural and not a baseline.
The enterprise modules are reported in the enterprise release notes.

**Follow-up items.** A scoped run with the same tools and options (2 threads) measured the production code the
follow-up items DE01, DE04 and RF08 to RF10 changed in `jCustos-core`, with the tests of `credential.*`; a
cross-check with the whole `jCustos-core` test set gave identical numbers.

| Scope (`jCustos-core`) | Follow-up (killed/generated) | Line coverage |
|---|---:|---:|
| `credential.password.pepper.*` | 78 % (226/289) | 86 % (552/645) |
| `credential.reset.*` | 75 % (173/230) | 92 % (431/466) |
| `credential.password.DefaultPasswordHashingService` | 89 % (81/91) | 91 % (239/264) |
| `audit.PasswordResetRejected` | no mutants | — |
| **Total** | **79 % (480/610)** | **89 % (1222/1375)** |
| Mutants on lines the follow-up added or changed | 89 % (55/62) | — |

There is no earlier value for these packages; the module value of 83 % above covers a different scope and is not a
baseline. The seven mutants on follow-up lines that were not killed all sit on the PKCS#11 token path of
`KeyStorePepperService` (the `SunPKCS11` check, the store-mode condition in `loadHandles`, the measurement of a
released key and the zeroing of its copy, which no test can observe). Only `SoftHsmPkcs11PepperTest` exercises
that path, and it skips without a configured PKCS#11 library; the SoftHSM acceptance run itself passed (see F26).
The lower-scoring classes `PepperSourceFiles`, `InMemoryResetTokenStore` and `ResetTokenStore` were not changed by the
follow-up. `jCustos-dx` was not measured again, because its follow-up change is Javadoc only; NB05 and RF11 change
demo and template code, which is not measured.

## Tests

Full clean builds of the final state, the follow-up items included: the community reactor runs 7562 tests, 52 of
them skipped — among them the SoftHSM tests, which skip without a configured PKCS#11 library — and none fails.
`SoftHsmPkcs11PepperTest` passed separately against SoftHSM 2.7.0 on 11 December 2026 (not skipped). The enterprise
reactor runs 928 tests; the only failure, `IssuingClasspathPinsTest.pinsMatchTheBuild`, compares the issuing pins
with the `jCustos-core` jar of the current build and passes once the pins are regenerated in the release step after
the community deploy (SB81, see the enterprise release notes). Before the finalize commit the counts were 7512
(51 skipped) and 900. Counted as `<testcase>` elements of the Surefire reports. New regression tests use real
stores, servers, storages and key stores; no mocking framework is used.

## Open decisions

The maintainer decided the following nineteen decision items on 11 December 2026. Each is implemented as decided;
where the decision differed from the option first implemented, a follow-up item (DE01 to DE04) changed the code.

| Item | Question | Decided option |
|---|---|---|
| SB68-1 | How should the keys `security.bootstrap.attempts.*` take effect? | (a) Read only through `LoginAttemptConfigurationLoader.forBootstrap()`, documented; `bootstrapKeysSet()` prepares a later finding |
| NB04-1 | Full reset-token store: keep the exception or answer `Blocked`? | (b) `issue` answers `Blocked` and audits `PasswordResetRejected` with `CAPACITY_EXCEEDED` (DE01) |
| SB73-NB03 | Should `demo-rest` still return the reset token behind a development switch? | (a) Switch kept, off by default, with a start-up warning |
| SB74-1 | Which deadline and thread mechanism bounds slow requests in `demo-rest`? | (a) Own budget per blocking step plus a virtual thread per exchange; `maxReqTime` preset in `main()` only |
| SB78-A | Should the REST skill demos limit concurrent connections or requests? | (a) No limit; deadlines and body limit only |
| SB85 | How large are the chunks of the Eclipse-Store rate-limit events? | (a) 64 events per chunk |
| SB87-3 | Should `ApiKeyAuthenticationService` re-read the record after `markUsed` and refuse a key revoked meanwhile? | (a) No; the contract and the SPI Javadoc suffice |
| SB89 (`9b7c90cd`) | How does a contract binding declare its store's bound: abstract hook or failing default? | (b) A default that fails the capacity tests with a named message; source-compatible |
| SB90-3 | `recordIssued` for a revoked family id: restart of the family or permanent block? | (a) The family starts afresh; old hashes stay invalid |
| SB76 | How does `demo-vaadin-rest-client` react to an unreachable backend on revalidation? | (a) Refuse the navigation, keep the session |
| Backup-1 | Does jCustos need a backup service over all storages and a finding for the backup target? | (c) A feature item for 00.87.00, designed together with encryption and retention; until then `backupTo` per storage and pair as shipped |
| SA12-2-D2 | Stage 2: do enterprise modules that come up after the bootstrap refuse to start? | (b) Yes: after a bootstrap, a module the licence does not cover is refused only in the enforcing stage 2, outside DEVELOPMENT; stage 1 and DEVELOPMENT keep the warning (DE02, enterprise) |
| SA12-2-D3 | Stage 2: how does DEVELOPMENT behave without a licence? | (a) DEVELOPMENT stays a warning (enterprise) |
| SA12-2-D4 | Stage 2: is there a grace period after a licence expires? | (a) and (c): no grace period, and a warning from 30 days before the expiry (DE03, enterprise) |
| RF05-1 | Should the pepper store mode refuse a fallback to an HMAC in the JVM? | (b) Opt-in `Builder.requireStoreComputation()`, off by default |
| RF05-2 | Which key stores count as computing the tag in the store (`computesInStore()`)? | (c) A `PKCS11` key store of the JDK's `SunPKCS11`, and a key store whose provider the operator names with `Builder.trustTokenProvider(name)` |
| F26-1 | Which form does the new pepper SPI take? | (c) `containsKey(keyId)` and `mac(keyId, input)` replace `resolve(keyId)`; no key byte leaves a pepper source (breaking, DE04) |
| F26-2 | How is the pepper store mode chosen? | (c) Store mode is the default of `fromKeyStore(..)`, `copyKeys()` restores copy mode; `fromPkcs12(..)` stays in copy mode (DE04) |
| F26-3 | How is the minimum length of a key that never leaves its token checked? | (c) The operator confirms it with `Builder.confirmKeyLength(bits)` (at least 256); without it store mode fails closed (DE04) |

Still open for the maintainer; the release implements the recommended option named. All four concern the
enterprise edition:

| Item | Question | Implemented option |
|---|---|---|
| DE02-1 | Stage 2: is the mode of a bootstrap the licence check refused remembered for later modules? | (a) No; only a bootstrap the check let start is remembered |
| DE02-2 | Stage 2: may the health check fail over the licence? | (a) No; `JCustosHealthCheck` reports a licence refusal as a warning finding (DEGRADED) and never throws |
| DE03-1 | Does the warning ahead of a licence expiry count as a WARNING (health DEGRADED for 30 days) or as INFO? | (a) WARNING |
| RF14-1 (`f7d2f11d`) | Which licence findings does `JCustosHealthCheck` carry itself on every probe? | (a) `enterprise/license-expiring` and `enterprise/license-expired`; the other licence findings stay with `DiagnosticsHealthIndicator` |

## Known limitations / not in this release

- **Licence stage 2:** the code ships, the switch does not; `LicenseEnforcementStage` stays at stage 1 until the
  maintainer issues licences and switches it (enterprise). The refusal of uncovered modules after the bootstrap
  (DE02) is part of that stage and therefore not active in 00.85.00.
- **`KeyStorePepperService.fromPkcs12(..)` stays in copy mode:** decision F26-2 (option c) makes store mode the
  default of `fromKeyStore(..)` only. The JDK's PKCS12 key store holds its keys on the heap anyway, so store mode
  would protect nothing there.
- **Backup service:** a service that backs up all storages in one call is planned as a feature for 00.87.00
  (decision Backup-1, option c); until then each storage and pair is backed up with `backupTo(Path)`.
- **SBK283:** the `reopen`/`processScoped()` pattern of SB90 is not yet applied to the other store contracts, so
  their restart behaviour is not pinned.
- **SB66 retention sweep:** a built-in scheduled purge for the in-memory audit store is not part of this release;
  it is suggested for 00.87.00.
- **SBK274** is closed by RF01.

## Upgrading

Raise the jCustos modules to 00.85.00 and resolve from `repo.jsentinel.eu/releases` first; Maven Central receives
this release only with a later monthly deploy. Before deploying, check:

- **Storage (warning):** back up every Eclipse-Store storage directory before the upgrade. Opening a storage with
  rate-limit buckets converts them once (SB85); no earlier release can read its rate-limit store afterwards, and a
  downgrade is not supported. Storages whose directory or entries are group- or other-writable, owned by another
  user, linked or hard-linked are now refused (SB84; with `"."` layouts also the parent, RF01); fix the permissions
  as described under SB84. A directory holding `.jcustos-backup-in-progress` is refused (RF04);
  `issueFullBackup(Path)` refuses a target inside the storage (Backup).
- **Tenants (SB69, decision E1):** single-tenant `sameTenant(..)` users switch to `sameTenantAllowingDefault(..)`;
  multi-tenant applications set `SubjectIdResolver.tenantFor` and build `ResourceRef` with a tenant; role services
  with a `null`-returning tenant resolver return a tenant or use the single-tenant constructor; external tenant ids
  go through `TenantId.ofExternal(..)`.
- **OIDC (SB82, decision E2):** record the federated login facts (Vaadin callback `recordFederatedLogin`, REST
  `resolveFederatedLoginFacts`, custom `SubjectStore.currentFederatedLogin()`), register a `SubjectIdResolver`, and
  replace `@OidcAuthenticated` used as "signed in" by a general restriction. Re-render the `jcustos-vaadin-oidc`
  callback template.
- **Audit (SB66 decision E3, SB67):** STRICT refuses an unbounded `InMemoryAuditEventStore` passed to
  `.storeBacked(..)` (PRODUCTION warns) and an audit logger below INFO without store-backed audit; enable INFO for
  `eu.jsentinel.jcustos.audit` and use a persistent store with a scheduled purge or a bounded in-memory store.
- **Login throttle (SB68, SB80, RF02):** keys `security.login.attempts.*` now take effect and invalid values stop
  the start; code-built policies get `bruteforce/config-keys-ignored`; standalone applications over an in-memory or
  process-scoped throttle get `bruteforce/in-memory-standalone`; custom heap-only login stores override
  `isProcessScoped()`.
- **REST (SB86):** a decision mapper's `true` no longer admits a refused request.
- **DPoP (SB83):** update client and server together; pass the absolute request URI to the validator.
- **HIBP (SB70):** wire unpadded mirrors with `usingJdkHttpClient(endpoint, timeout, 1)`; pad test stubs.
- **Sessions (SB71, SB91):** `SweepingSessionStore` no longer idle-expires records — use `withRecordIdleExpiry(..)`
  if you maintain `lastActivityAt`; hand-wired Vaadin version enforcers call
  `VersionEnforcement.markRegistered(service)` or use the starter.
- **Reset tokens (NB04; DE01, decision NB04-1):** custom `ResetTokenStore`s override `replaceOpenTokens`
  atomically and run `ResetTokenStoreContract`. A full store no longer makes
  `credential.reset.PasswordResetService.issue` throw `IllegalStateException`; it returns `Blocked` and audits
  `PasswordResetRejected` with `CAPACITY_EXCEEDED`. Remove catches of the capacity code, answer `Blocked` with the
  generic response, add the reason to exhaustive switches and let alerting on a full store watch that audit reason.
- **Pepper SPI (F26-1, DE04, breaking):** `PepperService.resolve(keyId)` is removed; custom sources implement
  `containsKey(keyId)` and `mac(keyId, input)` (a source that holds key bytes delegates to an
  `InMemoryPepperService`, as `FilePepperService` does), and callers of `resolve` use `containsKey` and `mac`; no
  replacement returns key bytes. `PepperReference` is the record `(keyId, PepperMac mac)`: the constructor
  `PepperReference(String, byte[])`, `key()`, `copyKey()`, `computedBy(..)` and `computedBySource()` are removed;
  build `new PepperReference(keyId, input -> source.mac(keyId, input))`, and `computedBy(keyId, mac)` becomes
  `new PepperReference(keyId, mac)`. Exhaustive switches over `InternalAuditEventType` need
  `VERIFICATION_FAILED_PEPPER_UNAVAILABLE`.
- **Pepper key stores (F26-2, F26-3, RF05-1, RF05-2, DE04):** `KeyStorePepperService.fromKeyStore(..)` starts in
  store mode. Add `.confirmKeyLength(256)` (or the provisioned length, at least `MIN_KEY_BITS`) to adopt it, or
  `.copyKeys()` to keep the copy mode of 00.84; without either, `load()` fails. Users of `computeInStore()` add
  `.confirmKeyLength(256)`; `fromPkcs12(..)` needs no change. Over a key store that is not a `SunPKCS11` token,
  store mode logs WARN `pepper/keystore-hmac-in-jvm`: name a vendor HSM provider with `.trustTokenProvider(name)`,
  and add `.requireStoreComputation()` to refuse any computation in the JVM (combined with `.copyKeys()`, `load()`
  fails).
- **Pepper key length in store mode (RF08):** a key the store releases (software key stores, extractable PKCS#11
  keys) and that is shorter than 32 bytes is refused despite `confirmKeyLength`, as in copy mode. The refusal for a
  missing confirmation and the store-mode `pepper/keys-loaded` line are worded differently; each named entry is
  fetched twice at `load()`.
- **Pepper tag length (RF09):** a custom `PepperService` answers `mac` with exactly 32 bytes
  (`PepperApplicator.TAG_BYTES`); any other length is refused, `hash(..)` throws `IllegalStateException` and
  verification answers `VERIFICATION_FAILED_PROVIDER_ERROR`. `hash(..)` with an unknown or refused active pepper key
  now throws `IllegalStateException` instead of the provider's own exception (for PBKDF2 the package-private
  `Pbkdf2ProviderException`); callers that catch `RuntimeException` are unaffected.
- **Store contracts (SB87 to SB90):** third-party `ApiKeyStore`s make `markUsed` touch only `lastUsedAt`, atomically
  with `revoke`; `CredentialStore`s use a version guard or column updates; bindings of
  `AtomicLoginAttemptStoreContract`, `SessionStoreContract` and block-keeping `RateLimitStoreContract` override
  `newBoundedStore(int)`; bindings of `RefreshTokenFamilyStoreContract` override `reopen` or `processScoped()`.
- **Abuse detection (RF06 from 00.84.30):** client addresses differing only in case or whitespace share a counter.
- **Bootstrap extensions (SA12-2):** with the enterprise licence module present and no licence installed, the
  runtime reports DEGRADED and one more warning; tests asserting an empty runtime warning list account for it.
  `JCustosRuntime.healthCheck()` is a snapshot of `install()` (RF14); probe with a health check that runs its
  indicators each time. See the enterprise release notes for the licence (DE02: refusal of uncovered modules after
  the bootstrap, only in stage 2; DE03: the expiry warning from 30 days ahead; RF14: the health probes carry it) and
  for SB81 (issuing licences only from the signed release tag).
- **Demos and skills:** callers of `demo-rest` `/api/auth/token/issue` sign in first, and tests read reset tokens
  from the notification channel (SB73/NB03); bodies over 64 KiB get 413 and fields over 256 characters 400 (SB74,
  SB78, NB05); re-render the files named under "Demos and skill templates" (SB38-B, SB38-C, SB72, SB75, SB77, SB78,
  SB79, RF07, NB05, RF11); reinstall the skills with `scripts/install-skills.sh` from the release tag.
- **Skill demo JSON (NB05, RF11):** the readers of the REST skill demos no longer lift strings out of nested values,
  refuse a duplicate key, a raw control character and a `\u` escape with other than ASCII hex digits (empty map,
  400), and refuse user names with control characters; clients send flat members and escape control characters
  inside JSON strings.
