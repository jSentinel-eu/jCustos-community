# jCustos V00.84.30 — hardening release for the medium findings of 2 December 2026

**Theme:** close the 60 medium findings of the security analysis of 2 December 2026 (SB02 to SB47 and SB52 to
SB65). Most of them are incomplete earlier fixes or protections that were documented but not wired: annotation
scanning that let a method through, sessions and tokens that survived a logout, an account shut-down or a role
change, throttles that a burst or a full table switched off, audit events that were promised but never written,
and storage that a second process could open. The low findings SB66 to SB91 stay in the backlog; their allocation
to a release is still open. SB45 concerns the enterprise audit chain only and is described in the enterprise
release notes.

Where a finding left a design choice open, this release implements the recommended backward-compatible option.
These decisions remain open for the maintainer; a later release may change the behaviour where one of them is
decided differently. The sections below say where a choice was made.

Community and enterprise are released together as 00.84.30. The release appears on `repo.jsentinel.eu` on the day
it is made and reaches Maven Central with a later monthly deploy.

## Authorisation and annotation scanning

### `@Secured` wrappers evaluate `@RequiresPolicy` like `SecuredProxy` (SB11, CWE-863, CWE-778)

The `jCustos-processor` lowered `@RequiresPolicy` into `JCustosEnforcer.requirePolicy(name)`, which evaluated the
policy with operation `invoke` and the policy name as resource and audited nothing. A policy built on
`ContextPredicates.operationEquals(..)` therefore never matched in a wrapper: `denyIf(operationEquals("purge"))`
let `purge()` through. Wrappers now call `JCustosEnforcer.enforce(Method, Class)`, as `SecuredProxy` does; the
policy sees the method name as operation, and every evaluation publishes one `PolicyEvaluated`. New overload
`RequiresPolicyEvaluator.evaluate(AccessContext, String)`.

### Method-level authorisation decisions are audited (SB13, CWE-778)

Denials on the method-security path (`JCustosEnforcer`, `SecuredProxy`, generated wrappers, `PermissionGuard`)
only threw `AccessDeniedException`; probing for rights through service methods left no trace.
`JCustosEnforcer.enforce` now publishes one `AccessGranted` or `AccessDenied` per decision (route
`<FQCN>#<method>`, reason keys as in `RestAuthorizationFilter`); `require*` checks, `PermissionGuard` and policy
denials publish `AccessDenied`; a configuration error is audited as `Misconfigured:<exception class>` and rethrown.
The processor no longer lowers `@RequiresRole`, `@RequiresPermission`, `@RequiresAllPermissions` and
`@RequiresAnyPermission` natively; every wrapped method goes through `enforce(Method, Class)`. An audit failure
never changes a decision. Exit review RF03: `PermissionGuard` attributes a denial to the checked subject, not to
the bound caller, and records no subject id when it cannot tell.

**Consumers (SB11, SB13):** recompile applications that use `@Secured` so the wrappers are regenerated; wrappers
compiled earlier keep the old context until then. In a regenerated wrapper a policy sees the method name as
operation and the `@Secured` class's simple name as resource name. Audit sinks receive noticeably more events
(one per wrapper call, plus refused explicit checks) — tell operators with volume-limited sinks or SIEM licences
billed by event count. The `AccessDeniedException` message of a regenerated wrapper is now the evaluator's (for
example "Missing required role"); decisions are unchanged.

### Conflicting restrictions from supertypes are rejected (SB12, CWE-863)

The scanner took the first restriction it found walking superclass and interfaces, so `DocumentService extends
DocumentReader(@RequiresRole USER), DocumentAdmin(@RequiresRole ADMIN)` opened `DocumentAdmin#purge` to USER, and
reordering the `extends` list changed the authorisation silently. `JCustosAnnotationScanner` now collects the
restrictions of all supertypes and throws `IllegalStateException` naming both sources when they differ. Proxy
calls, REST requests and navigations fail closed; start-up discovery logs a WARN naming the handler or route and
continues (recommended option of the open design decision).

### Repeated restriction annotations are rejected (SB14, CWE-862)

A `@Repeatable` restriction written twice is stored by javac as a container that carries no `@JCustosAnnotation`,
so the element counted as unrestricted — adding a second `@RequiresScope` removed the protection altogether. The
scanner now throws `IllegalStateException` for such a container (also inside a composed annotation), and the
processor reports `processing/multiple-security-annotations`. Combining repeated restrictions conjunctively is
not implemented; that decision remains open.

### Generic contract restrictions reach inherited implementations (SB15, CWE-862, incomplete fix of JS-SEC-114)

A restriction on `Sink<T>#accept(T)` was lost when the handler inherited `accept(String)` from a base class that
does not implement `Sink`, so the method was served to every caller. The scanner now considers the bridge methods
of every type on the walk. Handlers of this shape now demand the role declared on the contract (401/403), and the
`dx-rest` start-up check no longer lists them as open by omission.

### `sameTenant` checks the tenant a resource is stored under (SB16, CWE-639, CWE-863, incomplete fix of ER02)

`JCustosPolicies.sameTenant` trusted the tenant a `ResourceRef` claims, which a router usually takes from the
request; `@RequiresPolicy` paths also passed empty `resourceAttributes`. `ResourceResolver` gains the default
methods `resolve(ResourceRef)` and `tenantOf(T)`, `ResourceResolverRegistry` gains `resolveTenant(ResourceRef)`
with the new sealed result `StoredTenant` (experimental). A stored tenant that differs from the claimed one is
denied, an id the registered resolver does not know is denied, and `RequiresPolicyEvaluator` now passes the
resolved attributes (plus the stored tenant) to the policy. New overload `sameTenant(.., TenantEvidence)` with
`STORED_REQUIRED`, and `JCustosEnforcer.requirePolicy(policyName, resourceType, resourceName, operation,
ResourceRef)`. Exit review RF02: the WARN lines of a failing resolver or audit sink log the exception class only
and scrub and bound request-supplied ids and policy names.

**Consumers:** resolvers in multi-tenant applications implement `tenantOf`; resolvers whose ids are unique only
within a tenant also override `resolve(ResourceRef)`. On the `@RequiresPolicy` path a `ResourceRef` is now
resolved, so each evaluation costs one resolver call.

### The processor refuses restrictions not retained at run time (SB43, CWE-862, CWE-693)

A consumer restriction declared without `@Retention(RUNTIME)` — as README and FEATURES showed it — produced a
guarded wrapper at compile time and nothing at run time, so every caller passed. The build now fails with
`processing/restriction-not-runtime-retained`. **Consumers:** add `@Retention(RetentionPolicy.RUNTIME)` to the
annotation, and for a composed annotation also to the restriction it carries.

### The build fails when a `@Secured` wrapper is not written (SB44, CWE-862, CWE-390, CWE-636)

When the wrapper name was already taken (a hand-written or stale class, two `@Secured` classes with the same
`@ProxyName`), the processor swallowed the `FilerException`, javac compiled the existing class without guards, and
the wrapper index still listed the methods as secured. The processor now reports `processing/wrapper-not-written`;
index rows are committed only after a successful write and name the wrapper actually written.
`WrapperIndexReader` reports `processor/wrapper-not-generated` and `processor/wrapper-missing-guarded-methods`.
**Consumers:** remove the class of that name, do not add generated sources as a source folder, build with `clean`,
or give each `@Secured` class its own `@ProxyName`. A normal Maven rebuild without `clean` is unaffected.

**Consumers (SB12, SB14):** a type that inherits two different restrictions declares its own; repeated
restriction annotations are combined into one annotation with an array attribute. Until then the affected
elements are refused at run time.

## Sessions, navigation and bootstrap diagnostics

### A denied error view no longer renders the restricted layout (SB62, CWE-636, CWE-285)

When an application error view carried a restriction or sat in a restricted layout, a denied error navigation
rerouted to itself and Vaadin built the view inside the layout the visitor was denied. The access-decision mapper
now throws the new `DeniedErrorNavigationException` (experimental) before any chain element is created, and the
Vaadin bootstrap reports `vaadin/error-view-restricted` (WARNING; ERROR in STRICT and PRODUCTION). Denied
visitors now see Vaadin's built-in error page; the audit records the denials and Vaadin logs one ERROR line
(recommended option of the open design decision). **Consumers:** put error views in an unrestricted layout or in
none.

### An ending found during navigation ends the whole session (SB63, CWE-613, CWE-285)

On idle timeout, exceeded absolute lifetime or security-version drift the navigation listeners removed only the
subject and forwarded the current UI, so another tab of the same session kept using its restricted view. Every
ending now closes the Vaadin session and invalidates the HTTP session. `VaadinLogoutGateway` gains the default
method `closeOtherUis(String)`; `VaadinLogoutService` calls it when it keeps the Vaadin session. **Consumers:**
other tabs get session-expired and application session attributes are lost; custom gateways implement
`closeOtherUis` to benefit.

### Components denied in HIDE mode are disabled as well (SB64, CWE-602, CWE-285)

A `Tab` bound with `SecuredUi.component(tab)` in HIDE mode was hidden but enabled, so a client could select it and
`TabSheet` attached the denied content. HIDE now disables before it hides, a binding whose re-evaluation throws is
disabled and hidden, and `PolicyVisibility` disables too. **Consumers:** a component denied in HIDE mode reports
`isEnabled() == false`; bind the content of a `TabSheet` with the same requirement as its tab.

### Pre-login UIs and requests under the retired session id do not survive the login (SB65, CWE-384, CWE-613) — partial

`changeSessionId()` keeps the `HttpSession` object, and with it every UI and push connection made under a planted
id. `LoginSessionRotation` now disconnects, closes and removes every other UI once the id has changed; a UI that
cannot be removed fails the rotation closed. A second `SessionInvalidated` with the new reason
`PreLoginUisDetached` records the detach; `Outcome` gains `detachedUis`. The new listener `RetiredSessionIdGuard`
(experimental, registered through `META-INF/services`) refuses requests that can create a UI and push handshakes
that present a retired id (403, or session-expired for push). **Known gap:** the end-to-end test over a real
WebSocket client (embedded Jetty, JSR-356) is not delivered and is carried over. **Consumers:** a record pattern
over `LoginSessionRotation.Outcome` needs the fifth component; applications that filter service-loaded
`VaadinServiceInitListener`s keep `RetiredSessionIdGuard`. Other pre-login tabs reload, the logging-in tab
reconnects push once, and `v-r=init` requests and eager page loads hold the session lock until request end.

### Session policies that inherit `evaluate` are diagnosed (SB28, CWE-684, CWE-613, CWE-636)

No adapter calls `SessionPolicy.beforeNavigation`; they all call `evaluate(SessionMetadata)`, whose default
returns `Active`. A policy written against the class contract therefore ended no session and replaced the secure
default. The new `SessionPolicies` (experimental) detects such policies; the bootstrap reports
`sessions/policy-without-evaluate` (ERROR in STRICT and PRODUCTION, WARNING otherwise) and the Vaadin and REST
adapters and `SweepingSessionStore` warn once per class. Runtime behaviour is otherwise unchanged. **Consumers:**
override `evaluate`, or extend or delegate to `TimeoutSessionPolicy`; STRICT no longer boots without.

### Thread propagation stays out of shared subject stores (SB59, CWE-362, CWE-613)

With `inheritOnSubmit()` and a process-wide custom `SubjectStore`, a propagated task undid a logout or swapped an
earlier user's identity onto the next thread. `SubjectStore` gains the default `threadConfined()` (false;
`ThreadLocalSubjectStore` answers true); `InheritingExecutor` runs tasks unchanged on other stores and warns once,
and the bootstrap reports the new diagnostic code **`standalone/thread-propagation-with-shared-store`** (ERROR in
STRICT and PRODUCTION, WARNING otherwise). **Consumers:** custom per-thread stores override `threadConfined()` to
return true to keep propagation.

## Account and token revocation

### Disabled or locked accounts no longer renew tokens (SB08, CWE-613, CWE-285)

`TokenService` and `StoreBackedRememberMeService` judged a token only by its record, and status changes revoked
nothing, so a stolen refresh token outlived an account shut-down indefinitely. New `SubjectSignInGate`
(experimental, default `allowAll()`) and `CredentialStatusSignInGate`; both services gain `withSignInGate(..)`. A
refused renewal revokes all of the subject's tokens and is audited (`REFRESH_TOKEN_ACCOUNT_INACTIVE`,
`RememberMeAccountInactive`). `CredentialChangeListener.Cause` gains `ACCOUNT_DISABLED`, `ACCOUNT_LOCKED` and
`ACCOUNT_COMPROMISED`; `CredentialLifecycleService` and `MassCredentialStatusChange` notify a listener on these
moves, and `RevokingCredentialChangeListener` revokes as for a password change. The bootstrap warns
`dx/refresh-tokens-without-account-check`. Exit review RF04: a gate that cannot decide (for example a store
timeout) refuses only the renewal at hand and revokes nothing; `SubjectSignInGate` gains the default
`judge(..)`, and `issue()` throws `authentication/sign-in-gate-unavailable`.

**Consumers:** exhaustive switches over `CredentialChangeListener.Cause` and `InternalAuditEventType` need new
branches; a record pattern over `MassCredentialStatusChange.Report` needs the seventh component
`revocationFailures`. Without a gate and a listener the services behave as before — configure both.

### Refresh-token family revocation fails closed when the walk is incomplete (SB09, CWE-613, CWE-294, CWE-754)

A replay or logout walked the `replacedByHash` chain for at most 10 000 hops and gave up silently on a missing
successor, so a thief who rotated more often kept a valid head token. An incomplete walk (hop limit, cycle,
missing successor) now revokes every refresh token of the subject in the tenant, logs
`authentication/refresh-token-family-walk-incomplete` and audits `REFRESH_TOKEN_FAMILY_WALK_INCOMPLETE`; the replay
audit is published even when the revocation fails. In these rare cases the subject's other devices are signed out
too. Steps 3 and 4 of the finding — a family id with an atomic `revokeFamily`, and an absolute family lifetime —
need a record change and a storage migration and are planned for 00.85.00.

### Disabling an account retires its reset links (SB20, CWE-613, CWE-284, CWE-640)

`CredentialLifecycleService` and `MassCredentialStatusChange` gain `withResetTokenStore(..)`; a move to DISABLED or
COMPROMISED retires the open reset links (LOCKED keeps them). A new playbook `account-takeover.md` describes how to
revoke what an account already holds. Exit review RF05: a reset request that races with such a move and stores its
link after the retirement now retires exactly that link and answers `Blocked`.

### "Log out everywhere" ends sessions (SB26, CWE-613, CWE-684, CWE-778) and registries revoke by status (SB29, CWE-613)

`logout(subject, AllSessionsOfSubject)` ended no session with the documented Vaadin wiring and still audited
`LogoutPerformed` with no session id. `VaadinSessionRevocation.terminateAllOf(..)` is new; `VaadinLogoutService`
revokes the subject's store records for all nodes, ends the live sessions on this node (the caller's included,
with a redirect) and audits one `LogoutPerformed` per session. Without resolver, store, application registry and
listener the call throws `IllegalStateException`; a call that ends nothing logs
`logout/all-sessions-nothing-ended`, and the bootstrap warns `logout/all-sessions-ineffective`.
`StoreBackedSubjectSessionRegistry` never deletes a record: `clearAll` and `unregister` mark records REVOKED
(EXPIRED ones included), so no node can revive them. Exit review RF01: `terminateAllOf` counts sessions ended or
pending, not checked; new `logoutAllSessions(SubjectId, TenantId)` and warning
`logout/all-sessions-store-revoked-nothing`.

**Consumers:** revoked records stay in the store until the `SweepingSessionStore` retention sweep removes them;
admin views show them as REVOKED, and an unregistered id cannot be registered again. Code that expected no records
after `clearAll` must be adapted.

## Abuse detection and throttling

### Abuse detection admits atomically (SB02, CWE-367, CWE-362, CWE-307, CWE-799)

`evaluate` counted nothing, so 50 parallel reset requests for one account passed 24 to 33 times instead of 6.
`AbuseDetectionService` gains `admit`, `complete` and `abandon` (experimental defaults);
`InMemoryAbuseDetectionService` decides and reserves in one step, and `PasswordResetService` and `demo-rest` use the
new flow. A `RequireAdditionalCheck` decision reserves a place too (recommended option of the open design
decision). **Consumers:** `evaluate` is a read-only peek; switch custom adapters to `admit`/`complete`/`abandon`,
let custom implementations override `admit` atomically, and do not mix the flows for one attempt.

### Abuse counters are hard-bounded and fail closed when full (SB03, CWE-770, CWE-307, CWE-400)

Expired blocks counted as protected for ever, so a table full of stale blocks evicted every fresh counter and let
all new keys through. Counters now live in a hard-bounded table whose protection ends by the clock; when every
entry is protected, new keys are blocked and the phase is audited once as `RateLimitExceeded` with scope
`abuse/counters-capacity-exceeded`. `BoundedAttemptTable` moves to `eu.jsentinel.jcustos.util` (public, internal).

### User-name counters are kept per tenant (SB04, CWE-653, CWE-307, CWE-645)

`alice@acme` and `alice@evil` shared one counter, so a failure in one tenant locked the account out in every
other, and a success in an attacker's tenant cleared the victim's failures. The `USERNAME` key now includes the
tenant; `CLIENT_ADDRESS` counters stay across tenants. Running counts are lost once on upgrade.

### `InMemoryRefreshTokenStore` is bounded (SB05, CWE-770, CWE-400)

One user refreshing in a loop grew the heap until `OutOfMemoryError`. The store now holds at most 100 000 records
by default (new constructor `InMemoryRefreshTokenStore(int maxEntries)`), evicts expired records first and sheds
up to 8 expired records on each insertion. New warnings `authentication/refresh-token-store-capacity` and
`authentication/refresh-token-replay-anchor-evicted`. `RefreshTokenStoreContract` gains `newBoundedStore(int)`.
**Consumers:** installations with more valid or anchored refresh tokens pass a higher bound.

### Login-throttle keys are bounded in length (SB06, CWE-770, CWE-400)

Throttle tables capped the number of keys but not their length; a user-name spray could fill about 933 MiB.
`SubjectKeyCanonicalizer.MAX_KEY_LENGTH` (256) and `boundedKey(..)` hash longer keys to `overlong-sha256:…`; both
login policies apply it to any canonicaliser, and `AddressBucket.boundedText` bounds address text to 80.
**Consumers:** with `exact()`, a name longer than 256 code units now gets a digest key; `LoginAttemptKey` throws
`IllegalArgumentException` for an over-long user id (> 265) or address (> 80).

### Operators can see and lift targeted lockouts (SB07, CWE-645)

Anyone who knew a user name could keep an account locked, and no shipped policy offered a way out short of a
restart. New experimental `LoginAttemptAdministration` (`lockoutOf`, `lockouts`, `unlock`, `unlockAddress`,
permission `admin:lockouts`), implemented by both login policies; `LoginAttemptStore` gains the defaults
`resetAccount` and `lockedKeys`. New `LockoutManagementView` (Vaadin, texts under `jcustos.lockout.*`, constants
`LockoutManagementView.KEY_*`) and `RestLockoutAdministrationHandler` (REST, 401/403 through
`RestAuthorizationFilter`). Each unlock is audited as `RoleRevoked` with role `jcustos:login-lockout` or
`jcustos:address-lockout` (backward-compatible option; the sealed `AuditEvent` hierarchy is unchanged).
**Consumers:** third-party stores that run `AtomicLoginAttemptStoreContract` override `resetAccount` and
`lockedKeys`; dashboards that count `RoleRevoked` filter out the two reserved roles; offer the REST handler behind
a cookie session only with `RestOriginGuard`.

### Rate-limit policies no longer share buckets (SB10, CWE-799, CWE-693)

A burst policy (20/min) and a long-term policy (100/h) on one store and key purged each other's events: 515 instead
of 100 admissions an hour. `InMemoryRateLimitPolicy` keeps its buckets under a namespace derived from its
configuration (`storeKey(..)`, `withPolicyId(..)`), refuses scopes starting with `#p:` or `#throttled:`, and both
shipped stores warn `ratelimit/bucket-shared-by-windows`. `RateLimitStore` gains the default
`purgeOlderThan(String, Instant)`. **Consumers:** Eclipse-Store buckets under the old keys age out — every limit
and running block starts afresh once; code that reads the store directly uses `policy.storeKey(key)`;
third-party stores override `purgeOlderThan(String, Instant)` or `purgesByScopePrefix()` in the contract test.

### Token requests are throttled and links replaced atomically (SB17, CWE-799, CWE-640, CWE-770)

An unauthenticated caller could retire a subject's open reset or verification link by repeated requests, or fill
the token store with invented subjects. `PasswordResetService` and `EmailVerificationService` (account lifecycle)
gain `withAbuseDetection(..)` and a `request(.., clientAddress)` overload that returns
`Result<IssuedToken, TokenRequestRefusal>`; the token stores gain an atomic `replaceForSubject(..)` that never loses
an open link. **`AbuseAttemptType` gains `VERIFICATION_REQUEST`: exhaustive switch expressions over
`AbuseAttemptType` no longer compile until they handle it.** **Consumers:** custom token stores override
`replaceForSubject`; the old `request` overloads throw on a refusal (`<namespace>-capacity-exceeded` on a full
store).

## KDF and credentials

### A verification time floor replaces the additive KDF cost floor (SB18, CWE-208, CWE-203)

Unmigrated accounts cost "legacy KDF + preferred KDF" and hashes on older parameters were faster than the dummy
path, so both could be told apart from unknown user names by response time (incomplete fix of BL05). The new
`VerificationCostFloor` (experimental) is calibrated at construction — three verifications per accepted provider,
largest median plus 10 % — and every evaluated verification waits until that floor; each real verification runs
exactly one KDF. `DummyVerificationContext.NON_PREFERRED_ALGORITHM_COST_FLOOR` is deprecated for removal.
**Consumers:** logins get slower: because the floor calibrates against all accepted algorithms, `modern()` rose from
about 115 ms to about 310 ms on the development machine. Calibration adds about 2–3 s to start-up. Threads wait up
to the floor after releasing the KDF permit; review platform-thread pool sizes. Tests that count provider
verifications reset their counters after construction. The calibration scope remains an open decision.

### The KDF limiter accounts for memory (SB21, CWE-400, CWE-770)

The limiter counted calls, so 16 concurrent anonymous Argon2id runs (64 MiB each) killed a 512 MiB JVM.
`KdfResourceBudget` gains `maxMemoryBytes` (default half the heap), `KdfExecutionLimiter` the default
`acquire(ResourceEstimate)`, and `SemaphoreKdfExecutionLimiter` weighs each run by its memory. The bootstrap reports
`credentials/kdf-budget-exceeds-heap`. **Consumers:** a record pattern over `KdfResourceBudget` needs the third
component; custom limiters override `acquire(ResourceEstimate)`. On small heaps fewer KDF runs execute at once
(three on 512 MiB), and the surplus is refused with `TEMPORARILY_UNAVAILABLE`.

### The stored password is refused as the new password (SB22, CWE-620)

A change with current == new cleared `MUST_CHANGE`, and a reset that wrote the leaked password again returned a
COMPROMISED credential to ACTIVE. `PasswordChangeService` compares the plaintexts in constant time after verifying
the current password; `PasswordResetService.consume` verifies the new password against the stored hash (one extra
KDF run) and retires the link after five such refusals. **Consumers:** `PasswordInputViolation` gains
`SAME_AS_CURRENT`; exhaustive switches need a branch.

### Hashes below a raised parameter minimum verify and are rehashed (SB24, CWE-703, CWE-440, CWE-645, incomplete fix of R044)

Hashes stored below the floors R044 raised failed as a wrong password, so affected accounts locked out instead of
being rehashed. Stored envelopes are now checked against `min(policy minimum, absolute floor)`, verify, raise
`VERIFICATION_SUCCEEDED_BELOW_MINIMUM` and are rehashed. `PasswordHashPolicy.rejectBelowMinimumOnVerify()` restores
the old strictness; inconsistent policies are refused at construction (`PasswordHashPolicyConsistency`).

### Newer password-hash policy versions stay rejected by default (SB25, CWE-693, CWE-703)

A hash with a newer policy version was refused exactly like a wrong password, so rolling back a policy version
increment, or a node still on the old policy during a rolling deployment, locked out every account rehashed in the
meantime. Newer versions stay rejected by default — the backward-compatible option — but the refusal is now
distinguishable: `NewerPolicyVersionException` (the only permitted subclass of the now sealed
`PasswordHashValidationException`) is reported internally as `VERIFICATION_FAILED_NEWER_POLICY_VERSION` with a WARN
line under `credential/verification-system-failure`; the public outcome is still `INVALID_CREDENTIALS`. The new
`rejectNewerPolicyVersions(false)` on the policy builder lets a node accept a newer envelope whose algorithm and
parameters fit its active bounds. The playbooks describe a two-stage roll-out: set `rejectNewerPolicyVersions(false)`
on the older nodes first, then raise the policy version. **Consumers:** a policy version increment is now listed
as "conditionally reversible"; plan a roll-back across one with this switch.

## Audit and events

### Credential audit events are written on the password path (SB19, CWE-778, CWE-223, CWE-684)

Nothing in jCustos constructed `CredentialAuditPublisher`, so `CredentialVerificationSucceeded`,
`CredentialVerificationFailed` and `CredentialRehashed` were never written. The DX bootstrap now registers a
publisher over the audit service in effect (unless `credentialEvents(false)`); `DefaultPasswordHashingService`
reports each outcome to a `CredentialVerificationObserver` and logs system-side failures as
`credential/verification-system-failure`. **Consumers:** `CredentialVerificationResult.Failed` has a third record
component; one credential event per login is written in addition to `LoginSucceeded`/`LoginFailed`; own login code
switches to the `ConstantCostCredentialCheck.verify(.., publisher, username, clientAddress)` overload.

### Password changes and refused reset steps are audited (SB23, CWE-778, CWE-223, CWE-779)

Three new `AuditEvent` records: `PasswordChanged`, `PasswordChangeRejected` and `PasswordResetRejected`. Every path
of `PasswordChangeService.change` publishes one event; refused reset requests and consumes are bundled per reason
through `RefusalAuditThrottle`. **Consumers:** exhaustive switches over `AuditEvent` need three more branches.
Products using `credential.reset.PasswordResetService` schedule `publishDueRefusalAudit()` and call
`flushRefusalAudit()` on shutdown.

### Audit bridge events go to their own tenant's trail (SB52, CWE-668, CWE-778)

`AuditEventBusListener` sent every tenant's events to the one wired audit service. New `AuditServiceResolver`
and the factories `AuditEventBusListener.resolving(..)` and `forTenant(..)`; an unresolved tenant's event is
dropped, counted and logged as `events/audit-tenant-unresolved`, never recorded elsewhere. **Consumers:** the
single-service constructors now audit only their bound tenant; multi-tenant hosts switch to `resolving` or
`forTenant`.

### Envelopes reach store and taps in sequence (SB53, CWE-362, CWE-754)

Concurrent publishes could append and fan out sequence n+1 before n, which a strict consumer treated as a gap and
then as a permanent violation. `DefaultJCustosEventBus.publish` now seals, appends and fans out under a striped
per-tenant lock (64 stripes). **Consumers:** taps must hand off rather than block and must not publish
synchronously from `onEnvelope`; a producer id is served by exactly one `PublishPipeline` per sequence store.
Exit review RF09: the guides no longer claim that the SIEM tap queues — `SiemEventExporter` writes synchronously
under a global write lock — and say that the OpenTelemetry tap queues only behind a `BatchLogRecordProcessor`.

### Envelope fields are bounded at publish and encode (SB54, CWE-754, CWE-1284)

An identifier longer than 256 code units was signed and sent but refused on decode, leaving a hole in the sequence.
New `EnvelopeFieldLimits` (experimental, `boundOrHash`, `loggable`); `PublishPipeline` refuses over-long fields
with `field-too-long` before a sequence is reserved, and `EnvelopeWireCodec.encode` applies the same bound.
**Consumers:** installations with longer identifiers set the same larger bound on producer, every consumer codec,
the exporters and `boundOrHash`.

### Rejections of authenticated envelopes are throttled (SB55, CWE-770, CWE-779, CWE-400)

Anyone holding a copy of a signed envelope could resubmit it without a key and raise a CRITICAL
`ReplayDetectedEvent` with alert and audit entry each time. `ConsumeFailureHandler` gains a budget per kind, tenant
and producer (20 per minute) and reports a repeated envelope once per window, followed by a summary.

## Storage and backup

### Persistent audit chain: lazy chunks, limits and roll-over (SB46, SB47)

The Eclipse-Store audit chain of `jCustos-audit-integrity` is an enterprise module; see the enterprise release
notes. FEATURES.md lists the new limits and the roll-over.

### Storage directories are locked against a second process (SB58, CWE-667, CWE-362)

Eclipse Store wrote no lock file, so a second process (overlapping rolling update, second replica, maintenance
tool) could open a running security store and the two diverged. The new `StorageDirectoryLock` (experimental) takes
an exclusive lock on `<dir>/.jcustos.lock` before the storage starts; a held directory is refused with
`persistence/storage-in-use`, a lock that cannot be taken with `persistence/storage-lock-failed`, and write
failures log `persistence/storage-diverged`. The enterprise storages use the same lock. **Consumers:** deployments
with overlapping instances (RollingUpdate, blue/green) switch to Recreate or a StatefulSet with one replica, run
maintenance tools only while the application is stopped, and use local volumes. `.jcustos.lock` stays in the
directory.

### Backups check their target whatever it holds (SB57, CWE-367, CWE-276, CWE-530, incomplete fix of JS-SEC-136)

`issueFullBackup` checked link, type and owner only for a target that looked empty, and a race between two looks
could export the security store into an unchecked directory. The target is now always checked first, the export
writes to the checked real path, and a target opened up during the export fails afterwards. **Consumers:** a
non-empty target that is a link, not a directory or owned by another user fails with
`persistence/backup-permissions` instead of `StorageExceptionBackupFullBackupTargetNotEmpty`.

## REST, OIDC and token propagation

### Proxy preconditions for the client address are stated (SB27, CWE-348, CWE-290)

The reverse-proxy guide said nginx needs no configuration; a bare `proxy_pass` passes the client's own
`X-Forwarded-For` on, and with Jetty's `ForwardedRequestCustomizer` (Topology B) the leftmost, forgeable entry wins.
Documentation, Javadoc and a gate check now state the preconditions. No code change. **Operators:** behind nginx in
Topology A set `proxy_set_header X-Forwarded-For $remote_addr;` (or `$proxy_add_x_forwarded_for` on an inner proxy)
in every location block; in Topology B the outermost proxy must replace the header (nginx `$remote_addr`, HAProxy
`http-request set-header X-Forwarded-For %[src]`). Repeat the curl check through the proxy with a forged header.

> **Correction (00.87.00, SC185).** In Topology B replacing `X-Forwarded-For` is not enough: the
> customizer also reads `X-Forwarded-Host`, `X-Forwarded-Proto`, `Proxy-auth-cert` and
> `Proxy-ssl-id`. See Topology B of `reverse-proxy.md` in 00.87.00.

### `.oauth2(..)` and `.oidc(..)` are reported as recorded, not wired (SB41, CWE-684, CWE-358)

No shipped module reads the configuration these blocks record, yet it was listed as a running service. Every
non-empty block now ends in `dx/oauth2-recorded-not-wired` or `dx/oidc-recorded-not-wired` (ERROR in STRICT,
WARNING otherwise); plain-http endpoints and issuers are errors (`oauth2/endpoint-not-https`,
`oidc/issuer-not-https`). `OAuth2ClientConfig.pkceRequired()` and `refreshTokenRotation()` are deprecated for
removal (no effect). **Consumers:** STRICT bootstraps that call `.oauth2(..)` or `.oidc(..)` no longer start — pass
the values to your own flow construction; `runtime.services()` no longer contains `bootstrap-oauth2` and
`bootstrap-oidc`. Erratum to the 00.78.00 release notes: the integrator sets the `aud` check on the validator; the
bootstrap does not wire it.

### JWT expectations beside a pre-built validator are refused (SB42, CWE-345, CWE-684)

`.jwt(j -> j.validator(v))` silently dropped issuer, audience, token type and algorithm settings given beside it.
Mixing the two shapes now throws `jwt/conflicting-validator-config`, and the bootstrap reports
`jwt/expectations-ignored-with-validator`. **Consumers:** move the expectations into the validator's
`ClaimExpectations`/`JwtValidatorSpec`, or use the `.jwksUri(..)` shape.

### REST session checks: inert wiring reported, absolute lifetime enforced (SB60, CWE-613, CWE-1188, CWE-684)

The REST bootstrap reported session lifetime and security-version drift as wired when the resolver could not
supply them. New codes `rest/session-lifetime-inert` and `rest/security-version-inert` (ERROR in PRODUCTION and
STRICT); without resolver metadata the filters enforce the policy's absolute lifetime against the session record.
**Consumers:** override `resolveSessionMetadata`/`resolveJCustosVersionContext` or remove the unused configuration;
sessions without resolver metadata now end after the absolute lifetime (12 h by default).

### The REST credential slot is scoped to each request (SB61, CWE-488, CWE-441, CWE-226)

A request without a usable bearer ran with whatever credential the pooled worker thread still held, so
`@PropagateToken` calls could forward an earlier user's token for an anonymous caller. `RestTokenCredentialFilter`
clears the slot on entry; the new `RestCredentialSlotScope` (experimental) restores the slot after the REST filters,
`RestJCustosVersionFilter.allow` and `RestSessionRevocation.allow`. **Consumers:** code that binds a credential from
another source before the filter binds inside the handler or `runWithCredential`; bindings made by a resolver during
the filters no longer outlive them.

### Nested `@PropagateToken` calls get their own scope (SB56, CWE-441, CWE-522, incomplete fix of SA51)

A nested call whose strategy resolved no header sent the enclosing call's header; one with its own header threw.
New `OutboundHeaderContext.open(Optional<HeaderValue>)` returns a nested scope; `PropagatingProxy` and generated
`<Type>Propagating` wrappers use it. **Consumers:** recompile to regenerate `<Type>Propagating` wrappers.

## Demos

These changes touch demo and skill-template code only; no library API changed. Projects generated from the skills
take the named files again.

- **SB30 (CWE-307, CWE-645, CWE-703):** the REST-client demo no longer counts a backend 429, 5xx or transport error
  as a wrong password; it throws `CredentialVerificationUnavailableException`. Copied login code distinguishes
  401/400 from the rest.
- **SB31 (CWE-613, CWE-863):** in the Vaadin skill demos, role changes and deletions end the user's sessions, and
  roles are looked up on every check. Exit review RF10: user ids are issued from a high-water mark that never goes
  down, so a deleted user's id is never reissued; `UserDirectory` gains `createUser` and `highestIssuedId`.
- **SB32 (CWE-613, CWE-269):** `demo-rest` revokes API keys (held and issued) on deletion, demotion or account
  shut-down, caps their lifetime at 90 days and intersects key scopes with the role's.
- **SB33 (CWE-613, CWE-770):** an idle-expired demo REST session stays expired; expired tokens are swept at login.
- **SB34 (CWE-645, CWE-307, CWE-778):** the Vaadin tier forwards the browser address to `demo-rest`, which trusts it
  only from `-Djcustos.demo.rest.trusted-proxies`; the tier throttles per address.
- **SB37 (CWE-348, CWE-307, CWE-645):** the REST skill demos register their client-address resolver
  (`-Djcustos.demo.trusted-proxies`) and warn without it. Applications rendered from earlier templates add
  `.clientAddress(ClientAddressResolver.trustedProxies("<proxy address>"))` when behind a proxy.
- **SB38 (CWE-694, CWE-613, CWE-754):** the REST skill demos refuse duplicate accounts and protect the last
  administrator; new `PUT /api/users/{id}/password`.
- **SB39 (CWE-613):** only an accepted request extends a demo REST session; `TokenStore.touch` returns `boolean`
  and is called after the authorisation filter. Exit review RF12: the FEATURES entry of SB33 now describes this
  rule. Applications generated from the `jcustos-rest` templates copy the Router, subject-resolver and
  `TokenStore` changes by hand.
- **SB40 (CWE-367, CWE-362):** in the Vaadin skill demos, a deletion or role revocation wins over a login running at
  the same time.

## Skills and documentation

### Skill install script with version marks (SB35, CWE-1104, CWE-1188)

Hand-copied skills drifted from the repository unnoticed. The new `scripts/install-skills.sh` installs the
`jcustos-*` skills into `${CLAUDE_SKILLS_DIR:-$HOME/.claude/skills}` with a stamp file per skill (version, tag,
commit, SHA-256 manifest); `--check` reports drift, `--check-versions` and `--set-version` maintain the version
marks. Every `SKILL.md` carries `metadata.jcustos-version` and a step 0 that compares it with the project. The gate
and the deploy scripts refuse mismatched marks. **Consumers:** replace installed skills once with
`scripts/install-skills.sh` from a checkout at the release tag in use, and again with every release.

### The OIDC skill keeps the client secret out of generated sources (SB36, CWE-798, CWE-540)

The `jcustos-vaadin-oidc` skill asked for the client secret and rendered it as a string literal. It now reads the
secret at run time from an owner-only file (`-D<prefix>.oidc.client-secret-file` or `OIDC_CLIENT_SECRET_FILE`) or
from `OIDC_CLIENT_SECRET`. Exit review RF11: the template no longer recommends mounting a Kubernetes secret
directly — its checks refuse such mounts — and documents an init-container copy and the writable `java.io.tmpdir`
precondition. **Consumers:** re-render `OidcClients`, `OidcClientAuth` and `OidcBootstrapExtension`, use
`OidcClients.get().clientAuthentication()`, rotate the secret at the identity provider and clean the Git history.

## Release gates

**Standards pass.** New and changed sources of this window were checked against the standing rules (HasLogger,
HttpStatus, MediaType, Result, Vaadin i18n, named constants; commit fc9c7de4). Tests assert `HttpStatus` and
`MediaType` values instead of literals; a timing test logs through HasLogger; several helpers return `Optional` or
read a `Result` failure directly instead of using `null`; `LockoutManagementView` takes every text through
`VaadinTranslations` under public `KEY_*` constants (`jcustos.lockout.*`) with English fallbacks;
`RestLockoutAdministrationHandler` names its JSON fields and HTTP methods as constants. Behaviour is unchanged.

**Exit review.** Four reviewers read this window's delta of both editions; a second reviewer tried to refute each
finding. Of 20 findings, 12 were confirmed and 8 refuted. Eleven are fixed in this release:

- RF01: "log out everywhere" counts sessions ended rather than checked, warns when it ended nothing, and can be
  scoped to a tenant per call.
- RF02: policy WARN lines log the exception class only and scrub and bound request-supplied ids.
- RF03: `PermissionGuard` denials name the checked subject, not the bound caller.
- RF04: a sign-in gate that cannot decide refuses the renewal without revoking the subject's tokens.
- RF05: a reset link stored while the account is being shut down is retired.
- RF07 (enterprise): the checkpointer remembers a failed base and resumes behind the last verified page instead of
  re-walking all checkpoints on every due append.
- RF08 (enterprise): range reads of the chunked audit chain release the chunks they loaded.
- RF09: the guides describe the SIEM tap as synchronous and the OpenTelemetry tap as dependent on the SDK processor.
- RF10: the Vaadin skill demos never reissue a user id.
- RF11: the OIDC skill no longer recommends direct Kubernetes secret mounts.
- RF12: the FEATURES entry of SB33 matches the SB39 activity rule.

RF06 (no length bound on `InMemoryAbuseDetectionService` keys produced by custom canonicalisers; low, not on a
delivered path) is deferred to 00.85.00.

## Mutation coverage

Measured with pitest-maven 1.25.5 (JUnit 5 plugin 1.2.3, default mutators) on the modules this window changed.

| Module | 00.84.20 | 00.84.30 (killed/generated) | Line coverage | Against 00.84.20 |
|---|---:|---:|---:|---|
| `jCustos-core` | 83 % | 83 % (4994/6024) | 90 % | flat |
| `jCustos-oauth2` | 80 % | 80 % (207/258) | 91 % | flat |
| `jCustos-vaadin` | 85 % | 87 % (957/1094) | 89 % | +2 pp |

No module fell more than 3 pp under its baseline. `jCustos-vaadin` first measured 81 % (883/1094) after the hardening changes; new Browserless tests for `LockoutManagementView`, `SessionManagementView`, the retired-session-id guard and the logout-all pipeline (7308c201) raised it to 87 %.

## Tests

The community reactor runs 6907 tests in 51 modules, 46 of them skipped; the enterprise reactor runs 861 tests in
12 modules. None fails. Counted as `<testcase>` elements of the Surefire reports.

## Upgrading

Raise the jCustos modules to 00.84.30 and resolve from `repo.jsentinel.eu/releases` first. Recompile applications
that use `@Secured` or `@PropagateToken` so the wrappers are regenerated. Before deploying, check:

- **Exhaustive switches** over `AbuseAttemptType` (`VERIFICATION_REQUEST`), `AuditEvent` (`PasswordChanged`,
  `PasswordChangeRejected`, `PasswordResetRejected`), `InternalAuditEventType` (four new constants),
  `CredentialChangeListener.Cause` (three new values) and `PasswordInputViolation` (`SAME_AS_CURRENT`).
- **Record patterns** over `CredentialVerificationResult.Failed`, `KdfResourceBudget`,
  `MassCredentialStatusChange.Report` and `LoginSessionRotation.Outcome`, which gained components.
- **Builds and boots that now fail:** restriction annotations without `@Retention(RUNTIME)`, wrapper names already
  taken, repeated or conflicting restrictions, JWT expectations beside a pre-built validator, and in STRICT mode
  `.oauth2(..)`/`.oidc(..)`, session policies that inherit `evaluate`, inert REST session checks and thread
  propagation over a shared subject store.
- **Operations:** one process per storage directory; logins take at least the calibrated floor and start-up runs
  the calibration; rate-limit buckets and abuse counters start afresh once; audit sinks receive more events;
  configure your reverse proxy as described under SB27.
- **Account shut-down:** configure a `SubjectSignInGate` and a `RevokingCredentialChangeListener` (and a reset
  token store) so that disabling an account ends its tokens, sessions and reset links.
- **Skills:** reinstall with `scripts/install-skills.sh` and re-render the files named in the Demos and Skills
  sections.
