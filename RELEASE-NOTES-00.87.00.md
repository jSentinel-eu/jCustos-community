# jCustos V00.87.00 — Identity and sessions

> **Draft.** This file collects the entries of the items delivered in the 00.87.00 window. Theme,
> headline change, test counts, mutation coverage and the results of the release gates (standards
> pass, exit review, PIT) are filled in by the closing phase. Sections marked *to be completed* are
> placeholders.

**Theme:** *to be completed.*

Community and enterprise are released together as 00.87.00. The release appears on
`repo.jsentinel.eu` on the day it is made and reaches Maven Central only with a later monthly
deploy.

## What's new in detail

### Policy combinators pass the child's decision on (ER39, decisions ER39-D1 and ER39-D2)

| Area | Change |
|---|---|
| `JCustosPolicies.allOf` (CWE-684) | The combined policy no longer reduces every child decision other than `Allowed` to `Denied("not all child policies passed")`. The first `Denied` of a child is answered unchanged, with the child's reason; without one, the first `StepUpRequired` is answered unchanged - method, reason and `requirement()` - so `@RequiresPolicy`, `JCustosEnforcer.requirePolicy` and the REST filter start the step-up (`401` with `WWW-Authenticate: StepUp method="..."`) instead of refusing with `403`. A `Denied` takes precedence over a `StepUpRequired` regardless of the order of the children (ER39-D1, option b), as a deny rule does over a step-up rule inside one policy. |
| `JCustosPolicies.anyOf` | The first `Allowed` still wins. Without one, the first `StepUpRequired` of a child is answered unchanged, since the step-up can still satisfy the combination (ER39-D2, option b); only when every child denies is the answer `Denied("no child policy passed")`, as before. |
| Both combinators | Each child is evaluated at most once per evaluation; `allOf` stops at the first `Denied`. A `null` child is refused when the policy is built (`NullPointerException`) instead of failing at the first evaluation. `JCustosPolicies.anonymous(...)` opens a combined policy as before; the flags of its children are still not consulted. The implementation is the package-private `CompositePolicy`; `Policy` stays sealed. |

### Login-attempt counters expire on every store (ER55, decision ER55-D1)

| Area | Change |
|---|---|
| `LoginAttemptStore` SPI defaults (CWE-684) | The default `completeFailure` now applies the window of `AttemptLimits`, as `InMemoryLoginAttemptStore` and the Eclipse-Store adapter have done since 00.84.00: a counter whose last failure lies a full `window` back and that holds no live lockout is reset before the failure is counted. Until now a store that implements only `recordFailure`, `failureCount`, `lastFailureAt` and `reset` never forgot a counter: failures added up over months, and once a key had been locked, every further single failure locked it again. A lockout longer than the window is not cut short. |
| Window semantics, documented once (ER55-D1, option b) | On the store path the window is an inactivity window anchored at the last failure; failures closer together add up however long the chain grows, and a lockout does not restart the count - with a `window` longer than `initialLockout`, one further failure after a lockout locks the key again, the flat lockout's stand-in for progressive backoff. `InMemoryLoginAttemptPolicy` keeps its fixed window from the first failure and restarts the count at every lockout. `LoginAttemptConfiguration`, `LoginAttemptLimits.AddressLimit`, `LoginAttemptStore.AttemptLimits`, `StoreBackedLoginAttemptPolicy`, `InMemoryLoginAttemptStore` and `docs/security/deployment/cluster.md` now state this consistently; they previously described a "rolling window" that neither policy implemented. |
| `LoginAttemptStoreContract` (testkit) | Seven `ER55` tests hold every store, the SPI defaults included, to the window: an outdated counter is forgotten by the next failure, also once a lockout and the window are over, a slow chain closer than the window still locks, a lockout within the window keeps the count, a lockout longer than the window holds, the ER55 acceptance through the store-backed policy (defaults 5/15 min/15 min: five failures at T0, one at T0+16 min, the account stays open), and failures from one address spaced beyond the address window never lock it. |

### Password minimum length counts Unicode code points (PWLEN, decisions PWLEN-D1 and PWLEN-D2)

| Area | Change |
|---|---|
| `MinimumLengthPasswordPolicy` (CWE-521) | The minimum length is now counted in Unicode code points (`Character.codePointCount`), as NIST SP 800-63B-4 §3.1.1.2 requires, instead of in UTF-16 code units (`char[].length`). A character outside the Basic Multilingual Plane, such as the emoji U+1F600, counts once instead of twice; an unpaired surrogate counts once. Until now a password of eight such emoji (16 code units) met a minimum of 15, also during the set-up of the first administrator (`InitialAdminBootstrapService`). The violation message and `minLength()` are unchanged. |
| `PasswordInputValidator` (CWE-521, PWLEN-D1, option a) | The same correction for password change (`PasswordChangeService`), password reset (`PasswordResetService`) and `ContextAwarePasswordValidator`: `PasswordInputPolicy.minLengthChars` is compared with the number of code points, so four emoji no longer meet the minimum (8 up to 00.86.00, 12 since SL047). `maxLengthChars` stays counted in UTF-16 code units; it bounds the work of normalisation and key derivation (CWE-400), and in code units it is the stricter bound. |
| `PasswordPolicy.minLength()` | The Javadoc states that the hint is a number of code points, and that client-side checks counting UTF-16 code units (HTML `minlength`, Vaadin `PasswordField.setMinLength`) may accept a password the server rejects. |
| Unicode normalisation (PWLEN-D2, option a) | Not part of this change; it was left to a separate item. That item is SL045 in this release: change, reset and the hashing pipeline now count and hash the NFKC form - see "Passwords are normalised before they are measured, hashed and verified" below. The bootstrap path (`MinimumLengthPasswordPolicy`) still counts the password as entered. |

### `SecuredProxy.requireAllowed` no longer guesses between overloads (ER41)

| Area | Change |
|---|---|
| `SecuredProxy.requireAllowed(Class, String)` (CWE-863) | The method name must identify exactly one method declared by the class; bridge and synthetic methods are left out. A name with several overloads is now refused with `IllegalArgumentException` ("Ambiguous method name ... pass the parameter types") and nothing is enforced. Until now the first method in the unspecified order of `Class.getDeclaredMethods()` was checked, so when only one overload carried `@RequiresPermission` or `@RequiresRole`, whether the guard applied depended on the JVM: the call could pass for any subject. |
| `SecuredProxy.requireAllowed(Class, String, Class<?>...)` (new, experimental) | Resolves the method by name and parameter types with `Class.getDeclaredMethod` and enforces it as the two-argument variant does; an unknown signature or a bridge method is refused with `IllegalArgumentException` naming the signature. For the overload without parameters, pass `new Class<?>[0]`. |

### The bootstrap set-up records its completion (ER38, decisions ER38-D1 to ER38-D3)

| Area | Change |
|---|---|
| `BootstrapStateTracker` (new, experimental) | Shared contract of the two bootstrap-state services (`bootstrapRequired()`, `hasAdministrator()`, `mode()`, `recordCompletion()`, ER38-D1, option b). `BootstrapStateService` and `StoreBackedBootstrapStateService` implement it; `BootstrapStartup.initializeIfRequired` and both constructors of `InitialAdminBootstrapService` now take a `BootstrapStateTracker`, so the store-backed service can finally drive the set-up. Until now both accepted only the final class `BootstrapStateService`, and the `BootstrapState` that `EclipseStoreBootstrapStateStore` persists was never written. |
| `InitialAdminBootstrapService` (CWE-284) | Once the administrator has been persisted, the service calls `recordCompletion()` before it invalidates the token. If writing the record fails, the administrator stays created, a warning is logged and the result is still `Created`. After a `Created` result the same instance answers every further call with `AlreadyInitialized`, even if the administrator store is emptied later and a token is planted again. |
| `BootstrapStateService(adminStore, mode, stateStore, tenant, clock)` (new, experimental) | Keeps a durable completion record in the given `BootstrapStateStore` alongside the administrator store. Once the completion is recorded, `bootstrapRequired()` stays `false` even when no administrator is left (ER38-D2, option a): losing or deleting the last administrator no longer silently re-opens the token flow at the next start. `completionRecorded()` reports the record. `BootstrapStartup` records the completion when the tracker reports an administrator, so an installation set up before 00.87.00 and started through this service gains the record at its first start; a failure to write it is logged and does not stop the start. The two-argument constructor behaves as before: `recordCompletion()` does nothing and the administrator store alone decides, so the protection is opt-in for own wiring. |
| Demo wiring and skills (CWE-284) | The persistence demos `demo-jcustos-vaadin-persistence`, `demo-jcustos-rest-persistence` and `demo-jcustos-standalone-persistence`, the three `-hardening` variants built on them, and the `BootstrapWiring` templates of the skills `jcustos-vaadin-persistence`, `jcustos-rest-persistence` and `jcustos-standalone-persistence` now build `BootstrapStateService` with the bootstrap-state store of the framework storage (`JCustosStorageProvider.framework().bootstrapStateStore()`; `JCustosStorageProvider.storage().bootstrapStateStore()` in `demo-jcustos-vaadin-hardening`, which still holds the framework storage alone), `TenantId.DEFAULT` and `Clock.systemUTC()`. Until now they used the two-argument constructor, so the record was never written there either. The three `SKILL.md` files describe the record, the deliberate reset and the upgrade path. `demo-vaadin` and `demo-rest` keep their in-memory stores and the two-argument constructor: nothing they hold survives a restart, so a record would protect nothing. |
| `StoreBackedBootstrapStateService` on an existing installation | `hasAdministrator()` reports the completion record, not the administrator accounts. Started through `BootstrapStartup`, an installation set up before 00.87.00 therefore writes no record and receives a fresh token at every start (written to the token file in `PERSISTENT_FILE` mode); the token cannot create a second administrator, because `InitialAdminBootstrapService` also checks the administrator store. The Javadoc of `BootstrapStartup` and of the service says so and recommends `BootstrapStateService` with a store for such installations. |
| `StoreBackedBootstrapStateService.reset()` (CWE-778) | Every call now publishes the new audit event `BootstrapStateReset` (`tenant`, `recordRemoved`) through the configured audit service and logs a warning, whether or not a record existed (ER38-D3, option a). A failing audit sink does not stop the reset. `LoggingAuditSink`, `AuditQuery` (no subject) and the demo audit views know the new event. |
| Tests | `BootstrapCompletionRecordTest` (core) covers the ER38 acceptance - `InitialAdminBootstrapService` with `StoreBackedBootstrapStateService` and `InMemoryBootstrapStateStore` reports `state().adminCreated()` after `Created` - as well as the combined service, the fail-closed paths and the audited reset. `EclipseStoreBootstrapStateRestartTest` shows that the record survives a close and reopen of the storage and that the reopened installation generates no token without an administrator. `BootstrapCompletionRestartTest` (`demo-jcustos-standalone-persistence`) restarts the demo CLI on the same storage directory: with an empty user directory the set-up is not offered and no token is emitted, an audited reset re-opens it, and an installation with an administrator but without the record gains it at the next start. |

### Audit failures are reported instead of swallowed (ER33, decision ER33-D1)

| Area | Change |
|---|---|
| `SafeAuditPublisher` (new, experimental, CWE-778) | Shared guard of the audit producers in `jCustos-core`. `publish(sink, event)` and `publish(sink, () -> event)` never throw; a `RuntimeException` of the sink, of the resolver (`null` sink) or - in the `Supplier` form - of the event's constructor is counted and logged as WARN `audit/sink-failure` - at most once a minute per producer, with the number of failures so far, the event type, the producing class and the exception class - never a field value of the event, and not the exception message, which a sink may fill with them (ER33-D1, option a). |
| `RateLimitedWarning` (new, experimental, CWE-779) | The once-per-interval limiter behind every WARN this item adds (`audit/sink-failure`, `authentication/api-key-mark-used-failed`, `logout/listener-failed`): the first occurrence is reported, the rest of the interval is counted but not logged, and the next warning carries the count so far. Takes an optional monotonic time source. |
| Producers that dropped a failing sink without a trace | `ApiKeyAuthenticationService` (`ApiKeyUsed`, `ApiKeyDenied`), `TokenService` (`TokenRotated`, refused rotations as `CredentialVerificationFailed`), `InMemoryAbuseDetectionService` and `InMemoryRateLimitPolicy` (`RateLimitExceeded`), `CredentialLifecycleService` (`CredentialStatusChanged`), `SubjectClearingLogoutService` (`LogoutPerformed`), `JCustosVersionEnforcer` (`SessionStale`), `SweepingSessionStore` (`SessionExpired`), `TimeoutSessionPolicy` (`SessionCreated`, `SessionExpired`, `SessionInvalidated`), `StaticActionAuthorizationService` (`ActionDenied`) and `InitialAdminBootstrapService` (`BootstrapAdminCreated`, `BootstrapTokenRejected`) now publish through it, each in the `Supplier` form, so an event constructor that rejects a field is reported instead of escaping - a sweep, a session decision or the reset-link retirement and shutdown notification after a credential transition go on. `SweepingSessionStore`, `TimeoutSessionPolicy` and `CredentialLifecycleService` derive the event's fields before the guard, as until now; only the constructor and the sink run inside it. Their decisions are unchanged: a failing sink still never turns a denial into a grant or the reverse. The login attempt policies keep their own key `bruteforce/audit-sink-failed` (JS-SEC-123). |
| `ApiKeyAuthenticationService` | A failing `ApiKeyStore.markUsed` still leaves the authentication successful, but is now logged as WARN `authentication/api-key-mark-used-failed` (`MARK_USED_FAILED_CODE`), rate-limited like the sink failures, with the first eight characters of the key hash and the exception class only - `lastUsedAt` is stale in the store until the next successful use. |
| `SubjectClearingLogoutService` | A `LogoutListener` that throws is logged as WARN `logout/listener-failed` (`LISTENER_FAILED`) with the listener class, the scope, the number of listener failures so far and the exception class - without the subject id, the session id or the exception message (SB26). The line is rate-limited like the sink failures, at most once a minute per service, because any authenticated user can trigger a logout and a permanently broken listener would otherwise write one line per listener and session of every logout (CWE-779). Such a listener may not have ended the session it was told about. The remaining listeners are still notified. |
| `StoreBackedJCustosAuditService.query` (CWE-755, CWE-532) | Keeps the `JCustosAuditService` contract: a `RuntimeException` of `AuditEventStore.query` is logged as WARN `audit/store-query-failure` (`STORE_QUERY_FAILURE_CODE`) with the store class and the exception class only - no message and no stack trace, because a JDBC or Eclipse-Store store may echo the query and with it the subject filter (ER33-D1) - and the answer is an empty list. Until now the exception reached the caller, an audit view for example. A `null` query is still rejected. The append-failure key is now available as `STORE_APPEND_FAILURE_CODE`; the line itself is unchanged. |
| Tests | `SafeAuditPublisherTest` covers the guard (no payload in the line, rate limit including the next warning once the interval has passed, event that cannot be built, resolver fallback); `RateLimitedWarningTest` drives the shared limiter on a controllable time source. Each producer listed above has a regression test with a throwing sink that asserts the unchanged decision and exactly one `audit/sink-failure` line naming the event type without payload values or exception message; `StoreBackedJCustosAuditServiceTest` covers the query path with a store whose message echoes the subject filter, which stays out of the line, `ApiKeyAuthenticationServiceTest` the `markUsed` failure, `SubjectClearingLogoutServiceTest` the listener failure and its rate limit over repeated logouts. |

### The process-global Vaadin holders refuse a conflicting configuration (ER43, decisions ER43-D1 and ER43-D2)

| Area | Change |
|---|---|
| `VaadinSecurity.bootstrap().install()` (CWE-1108) | Before it changes any process-global state, `install()` checks the Vaadin holders it is about to publish into. A second bootstrap in the same JVM with a different session store, a different session-management requirement or a different `errorView`, `afterLoginRoute` or `passwordResetRoute` now throws `IllegalStateException`, and the first application keeps its configuration - including the login route and every other service the refused bootstrap would have registered. Until now the second bootstrap replaced the values silently, and `/session-management` of the first application listed the sessions of the second. Installing the same configuration again (an equal store, an equal requirement, equal route hints) still succeeds. This is the R06 protection the standalone and REST holders have had since 00.76.10. |
| `SessionManagementContext.publish` | Process-global and conflict-protected: a store, revoke handler or requirement that is not `equals` to the published one (a store or handler without its own `equals` is compared by identity) throws `IllegalStateException` and changes neither this holder nor `VaadinSessionRevocation`; for an equal one the first instances stay. Publishing and `reset()` are serialised. The new `requireCompatible(store, revoke, requirement)` (experimental) performs the check without publishing. |
| `VaadinRouteContext.publishErrorView` / `publishAfterLoginRoute` / `publishPasswordResetRoute` | An equal value is idempotent; a different value throws `IllegalStateException` and the first stays. A `null` argument is now refused with `NullPointerException`, as the Javadoc always required. The new `requireCompatible(errorView, afterLoginRoute, passwordResetRoute)` (experimental) checks without publishing; a `null` argument is not checked. |
| `VaadinSessionRevocation.useSessionStore` | A store that is not `equals` to the registered one throws `IllegalStateException`; an equal store is idempotent and the registered instance stays. `useSessionStore(null)` still switches the per-request check off, and now logs a warning when a store was registered, so the check is never lost without a trace. The new `requireCompatibleSessionStore(store)` (experimental) checks without registering. |
| `LoginListeners.setLoginListener` | Installing a different listener while one is cached - set programmatically or already loaded through the `ServiceLoader` - throws `IllegalStateException`; the same (or an equal) listener is idempotent. `reset()` or `setLoginListener(null)` clear the cache as before. |
| Eclipse-Store session store | `EclipseStoreJCustosStorage.sessionStore()` still returns a new view on every call; views onto the same storage are now `equals`, so an application that passes `storage.sessionStore()` to each bootstrap is not refused as a conflict. |
| Tests | `VaadinHolderConflictBootstrapTest` (`jCustos-dx-vaadin`) runs two real `install()` calls with two in-memory session stores in one JVM: the second fails, the first store stays visible through `VaadinSessionRevocation.findSessionStore()`, the requirement and the login route stay; the same configuration twice and a re-init after `reset()` succeed; route hints and a store registered by hand are covered as well. `VaadinHolderConflictTest`, `VaadinSessionRevocationStoreConflictTest` and `LoginListenersCacheTest` cover the holders directly, `EclipseStoreSessionStoreViewEqualityTest` the equality of the store views. |

### A refused bootstrap leaves no process-wide state behind (ER46, decisions ER46-D1 and ER46-D2)

| Area | Change |
|---|---|
| `RestSecurity.bootstrap().install()` (CWE-665) | Runs as a transaction. When it throws - the `STRICT` gate, a `JCustosBootstrapExtension` that refuses the start, or any other `RuntimeException` - it puts back every process-wide holder it published into: the services and flags of `JCustosServiceResolver` (authentication, authorisation, audit, session policy, deny-by-default, hashers, registries, route names, propagation, JWT validator), the `WebAuthnServices` registration, the OAuth2, OIDC and security-key diagnostic holders, and the REST holders `RestDecisionContext`, `RestCorsContext`, `RestOpenApiContext`, `RestOriginGuard` and `RestSessionRevocation` (store and required-record flag). Until now a refused `STRICT` start left a half-configured JVM behind the exception: the decision mapper was published, the authentication service replaced, deny-by-default switched on. A failing restore is attached to the thrown exception as suppressed. Not undone: policies or resource resolvers registered into a registry instance that existed before `install()`, and what an extension publishes on its own. The rollback does not close the window between a publication and the throw - requests must not be served before `install()` has returned. |
| CORS conflict | A `.cors(...)` configuration that differs from the one already published in the process-global `RestCorsContext` is now checked before anything is published and refused in every mode with `JCustosBootstrapException` carrying the ERROR finding `cors/conflicting-configuration`, instead of the holder's `IllegalStateException` escaping halfway through `install()`. An equal configuration is still accepted; the credentialed wildcard that `PRODUCTION` does not publish does not conflict. `RestCorsContext.publish` itself still throws `IllegalStateException`. |
| `JCustosContext.snapshot()` / `restore(Snapshot)` (new, experimental) | Capture and restore every slot of a context - the slots `resetAll()` clears. A snapshot is opaque, holds references rather than copies, and is restored only into the context it was taken from (`IllegalArgumentException` otherwise). `JCustosResetAllGuardTest` now also fails the build when a slot is added to the context without being captured. |
| `AbstractJCustosBootstrap.installAtomically(Supplier)` / `captureAdapterState()` (internal) | The shared rollback template and the hook through which an adapter adds its own holders. The REST bootstrap uses it; since SL119 the Vaadin and standalone bootstraps do as well (see "A refused Vaadin or standalone bootstrap leaves no state behind" below). |
| Tests | `RestStrictInstallRollbackTest` (`jCustos-dx-rest`) runs real bootstraps: a refused `STRICT` start with mapper, CORS, OpenAPI metadata, origin guard, session store, session policy and deny-by-default configured restores every holder to its prior value; a conflicting CORS configuration is refused with `JCustosBootstrapException` in every mode and changes nothing; an equal one is no conflict; a green `STRICT` start still publishes everything. `InstallAtomicallyTest` (`jCustos-dx`) covers the template over the shared configuration pass, including a failing restore. `JCustosResetAllGuardTest` gains three snapshot tests. |

### Optional services, resource resolvers and discovery documents keep their failure contracts (ER32, decision ER32-D1)

| Area | Change |
|---|---|
| DX bootstraps (`RestSecurity`, `VaadinSecurity`, `StandaloneSecurity`; CWE-703, CWE-755, CWE-778, CWE-613) | An optional service registered more than once through `META-INF/services` and not configured explicitly refuses the start in every mode with `JCustosBootstrapException` and the ERROR `ambiguous-<concern>` - `ambiguous-audit-service`, `ambiguous-login-attempt-policy`, `ambiguous-session-policy`, `ambiguous-password-hasher`, `ambiguous-credential-hashing-service`, `ambiguous-client-address-resolver`, `ambiguous-logout-service`, `ambiguous-policy-registry`, `ambiguous-resource-resolver-registry`, `ambiguous-role-hierarchy`, `ambiguous-subject-id-resolver`, `ambiguous-version-store` (ER32-D1, option c, like `cors/conflicting-configuration`). The finding names the registered implementations, and the configuration pass finishes first, so every ambiguity is listed at once. Until now part of these registrations already refused the start in every mode, but with the raw `IllegalStateException` of the resolver out of `install()`: the login-throttle and logout checks (`bruteforce/noop-policy`, `logout/missing-service`) threw for an ambiguous `LoginAttemptPolicy` or `LogoutService`, the audit configuration for several `JCustosAuditService`s, and depending on the configuration `.policies(...)` for several `PolicyRegistry`s, `.securityKeys(...)` for several `RoleHierarchy`s, `.sessions(s -> s.securityVersion(...))` for several `SubjectIdResolver`s and a composed session policy for several audit services. The remaining registrations let the application start, and the accessor threw only at the first audit event, login or request. A service set through the bootstrap or `JCustosServiceResolver` still wins over the registrations and is not reported. The REST bootstrap rolls the refused start back (ER46), and since SL119 the Vaadin and standalone bootstraps do as well. |
| `JCustosContext` / `JCustosServiceResolver` accessors | Javadoc only: `securityAuditService()`, `loginAttemptPolicy()`, `sessionPolicy()`, `passwordHashingService()`, `credentialHashingService()`, `clientAddressResolver()`, `logoutService()`, `policyRegistry()`, `resourceResolverRegistry()` and `roleHierarchy()` no longer claim to never throw; they document the `IllegalStateException` for several registrations and the refused start. Behaviour unchanged. |
| `WebAuthnDiagnosticContributor` (CWE-755) | With several registered `RoleHierarchy` implementations the contributor reports `ambiguous-role-hierarchy` and runs the security-key checks without role inheritance, instead of failing as a whole with `diagnostics/contributor-failure`. |
| `InMemoryResourceResolverRegistry.resolveAttributes` (CWE-755, CWE-532) | Keeps the never-throws contract of `ResourceResolverRegistry` when the application's `ResourceResolver` throws in `resolve`, `tenantOf` or `attributes`: the answer is empty, so `ResourcePredicates.ownerMatchesSubject` and `resourceAttributeEquals` deny and `RequiresPolicyEvaluator` answers `Forbidden` instead of passing the exception to the adapter (a `500` instead of a `403`). The WARN line names the resource type, scrubbed and bounded, and the exception class only - no message and no resource id. |
| `HttpOidcDiscoveryClient.discover` (CWE-20, CWE-319) | Every endpoint member of the discovery document - `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `userinfo_endpoint`, `end_session_endpoint`, `introspection_endpoint`, `revocation_endpoint`, `device_authorization_endpoint` - must be a valid URI that `EndpointSecurity.requireHttps` accepts, the rule the issuer already followed: `https` with a host, plain `http` only to a loopback host with `-Djcustos.dev=true`. Otherwise the answer is `OAuth2Error.MalformedResponse` with `invalid <member> in discovery document` or `non-https <member> in discovery document`; the value is not echoed. Until now an invalid URI escaped as `IllegalArgumentException`, and plain-`http` or relative endpoints were accepted. |
| `HttpDeviceAuthorizationClient.requestDeviceCode` (CWE-20, CWE-319) | The same rule for `verification_uri` and `verification_uri_complete`, the addresses the user is sent to: an invalid or non-`https` value gives `MalformedResponse` (`invalid <member> in device-authorization response` / `non-https <member> in device-authorization response`) instead of an `IllegalArgumentException` or a plain-`http` address handed to the user. |
| Tests | `RestBootstrapAmbiguousRegistrationTest` (`jCustos-dx-rest`) registers two real implementations of each of the twelve SPIs through a `META-INF/services` directory on a context class loader: the start is refused with `JCustosBootstrapException` and the ERROR naming both in `DEVELOPMENT`, `PRODUCTION`, `COMMUNITY_DEFAULTS` and `STRICT`; explicit `.audit(...)` and `.policies(p -> p.registry(...))` are not reported; the conditional paths that used to throw the raw exception - `.policies(p -> p.register(...))` with two registries, `.sessions(s -> s.securityVersion(...))` with two subject id resolvers, a composed session policy and `.audit(a -> a.credentialEvents(false))` with two audit services - refuse the start in every mode. `SecurityKeyAmbiguousRoleHierarchyTest` (`jCustos-dx`) does the same for `.securityKeys(...)` with two role hierarchies and drives the WebAuthn contributor. `NoSubjectIdResolverFindingTest` (`jCustos-dx-vaadin`) refuses two subject id resolvers in `STRICT` and `DEVELOPMENT`. `InMemoryResourceResolverRegistryTest` covers resolvers that throw in each step; `PolicyFailureLogHygieneTest` runs `ownerMatchesSubject` over a throwing resolver through `RequiresPolicyEvaluator` (`Forbidden`, no message, no id in the registry's line) and now drives the evaluator's own guard with an application registry that throws. `HttpOidcDiscoveryClientTest` and `HttpDeviceGrantTest` run real JDK `HttpServer` stubs answering invalid, relative, `ftp` and plain-`http` endpoints. |

### `RestResponse.header` is abstract (ER48, decision ER48-D1)

| Area | Change |
|---|---|
| `RestResponse.header(String, String)` (CWE-693, breaking) | No longer a default method that did nothing: the method is abstract, and every `RestResponse` must write the header to the HTTP response (ER48-D1, option a). Until now an adapter that did not override it compiled and ran, and silently answered a `401` without the RFC 7235 `WWW-Authenticate` challenge - `StepUp` from `HttpStatusDecisionMapper`, `TotpRestHandler` and `WebAuthnRestHandler`, `SessionStale` from `RestJCustosVersionFilter`, `Bearer` for an unauthenticated request - so a client could not see that a step-up was asked for. `Retry-After` of throttled requests, `Cache-Control: no-store` of the second-factor and lockout-administration answers and their `Allow` and `Content-Type` were lost the same way. An adapter without the method no longer compiles. An adapter compiled against 00.86.00 or earlier still loads, but fails with `AbstractMethodError` at the first header it is asked to write, so it fails closed instead of answering without the challenge. |
| Demo, skill templates and shipped adapters | Unchanged: `DemoHttpResponse`, the `Router` of the REST skill demos and the enterprise adapters already implemented the method. The test fixtures of `jCustos-rest`, `jCustos-dx-rest`, `jCustos-oauth2-rest`, `jCustos-identity-oidc-rest` and `demo-rest` that relied on the default now record their headers. |
| Tests | `RestResponseHeaderContractTest` (`jCustos-rest`) asserts that the method is abstract, drives `HttpStatusDecisionMapper` with an adapter generated with the class-file API as the bytecode of a 00.86.00 adapter (status and body only) - a step-up and an unauthenticated decision end in `AbstractMethodError`, a granted request still passes - and shows over a real JDK `HttpServer` on loopback that a `401` carries `WWW-Authenticate: StepUp method="MFA"` and `Bearer`. |

### The Entra profile keeps app roles, directory roles and groups apart (ER53, decision ER53-D1)

| Area | Change |
|---|---|
| `EntraProfile.RolesMapper` (CWE-269, OWASP A01) | The three role sources of an Entra ID token no longer share one unqualified role space. App roles from `roles`, which the owner of the application defines and assigns, stay unqualified (`admin`); directory roles from `wids` are emitted as `wid:<template-id>` and group memberships from `groups` as `group:<object-id>`. Until now all three were merged unqualified, so a group or directory role whose identifier equalled an app role name satisfied `@RequiresRole` for that app role - in a default tenant every user may create security groups, and a tenant that emits group names instead of object ids made this a privilege escalation. A token with `roles=["admin"]` and `groups=["admin"]` now maps to `{admin, group:admin}`, and a token with only `groups=["admin"]` no longer satisfies `@RequiresRole("admin")`. This is the separation the Keycloak profile received with JS-SEC-042. There is no opt-in for the former flat merging (ER53-D1, option a). Blank and non-string array entries are skipped; until now a blank entry made the mapper throw `IllegalArgumentException`. |
| `EntraProfile.RolesMapper.DIRECTORY_ROLE_PREFIX`, `GROUP_PREFIX` (new, experimental) | The namespaces `wid:` and `group:` as constants, for applications that build the role names of their checks. |
| Documentation | The class Javadoc, `docs/dx/5-minute-setup-oidc.md`, the skill `jcustos-vaadin-oidc` and the Javadoc of `VendorProfileOidcExample` describe the namespaces. |
| Tests | `EntraProfileTest` maps real ID-token claim sets and evaluates `@RequiresRole("admin")` with `RequiresRoleEvaluator`: a group or a directory role named `admin` is `Forbidden`, the app role `admin` is `Granted`; missing, wrong-typed and blank claims give no roles. |

### Several registered token credential stores are reported (ER50, decision ER50-D1)

| Area | Change |
|---|---|
| DX bootstraps (`RestSecurity`, `VaadinSecurity`, `StandaloneSecurity`; CWE-392, OWASP A05) | When no store is passed through `.propagation(p -> p.credentialStore(...))` and more than one `TokenCredentialStore` is registered through `META-INF/services` - `jCustos-vaadin`, `jCustos-rest` and `jCustos-standalone` each register one, so two adapter modules on one classpath are enough - the bootstrap reports `propagation/credential-store-ambiguous`, naming the registered implementations: WARNING, ERROR in `STRICT` (ER50-D1, option a, the severity of `propagation/missing-credential-store`). No store is set, as before. Until now the resolver's `IllegalStateException` was swallowed without a finding, so even `STRICT` started with token propagation silently inactive; every `@PropagateToken` call then failed with that exception. An explicit `.propagation(p -> p.credentialStore(...))` or a store set through `JCustosServiceResolver` still wins and is not reported. |
| `PropagationDiagnosticContributor` (`jCustos-propagation`) | Reports the same ambiguity as `propagation/credential-store-ambiguous`, naming the implementations, instead of the generic `propagation/rule-failed`. |
| Tests | `PropagationAmbiguousStoreTest` (`jCustos-dx`) registers two real stores through a `META-INF/services` directory on a context class loader and runs the shared configuration pass: `STRICT` refuses the start with the ERROR as its only error, the other modes start with the WARNING and set no store, an explicit store is not reported in any mode, and a single registration stays the `spi-default`. `RestPropagationAmbiguousStoreTest` (`jCustos-dx-rest`) adds one store next to the REST adapter's own registration and drives `RestSecurity.bootstrap()`. `PropagationDiagnosticContributorTest` covers the contributor with two registrations. |

### Refresh tokens and client secrets of the OIDC clients are typed secrets (ER54, decision ER54-D1)

| Area | Change |
|---|---|
| `TokenResponse.refreshToken()` (CWE-316, breaking) | Returns `Optional<SecretValue>` instead of `Optional<String>` (ER54-D1, option a). The refresh token is the long-lived credential of a token response; it is now held in the type of a client secret and can be zeroed with `destroy()` once the caller no longer needs it. `HttpTokenEndpointClient` and with it `DeviceTokenPoller` and `HttpAuthorizationCodeFlow` fill it as a `SecretValue`; the ID token stays a `String`, as it goes straight to the ID-token validator. `toString()` still masks all three tokens. |
| `RefreshTokenRotator` | `registerInitial(String, SecretValue)` is new (experimental); the `String` overload is deprecated and delegates to it. Both the presented and the newly issued token are hashed from a UTF-8 copy that is zeroed afterwards; the `SecretValue` the caller passes in or receives is not destroyed. |
| `ClientCredentialsStrategy`, `TokenExchangeStrategy` (`jCustos-propagation-oidc`) | New constructors and `ClientCredentialsStrategy.forClient(URI, ClientAuthentication)` (experimental) take the client authentication as a `ClientAuthentication`, so the secret is a `SecretValue` from the start, and every authentication of the shared form-POST applies: `client_secret_post`, `client_secret_basic`, `client_secret_jwt`, `private_key_jwt` or a public client. The constructors with a `String` secret are deprecated and keep working. |
| Default HTTP clients (CWE-400) | The convenience constructors of both strategies, the deprecated ones included, use an HTTP client with a connect timeout of 10 seconds (`OAuth2FormPost.TIMEOUT`) that follows no redirect; until now `HttpClient.newHttpClient()` left the connection attempt to an unreachable token endpoint to the operating system. The same applies to `DeviceCodeDemo` (`demo-standalone`) and to the `OidcClients` template of the skill `jcustos-vaadin-oidc`. |
| Tests | `StrategyClientAuthenticationTest` (`jCustos-propagation-oidc`) runs both strategies built with a `SecretValue` against a real JDK `HttpServer` on loopback and checks the `client_secret_post` body, the `client_secret_basic` header, the cache key and the connect timeout of every convenience constructor. `RefreshTokenRotatorTest` rotates with the returned `SecretValue` and with a `registerInitial(String, SecretValue)` registration through a replay round against the real `InMemoryRefreshTokenFamilyStore`; `HttpTokenEndpointClientTest` checks the typed refresh token; `DeviceCodeDemoTest` and `OidcClientAuthSkillTemplateTest` check the connect timeout of the demo and of the rendered template. |

### Concurrent refreshes with the same token no longer revoke the family (ER52, decision ER52-D1)

| Area | Change |
|---|---|
| `RefreshTokenRotator.rotate` (CWE-362) | Calls that present the same refresh token for the same family while one of them is in flight are coalesced (ER52-D1, option a): the first runs the reuse pre-check, the token-endpoint call and the rotation, the others wait for it and receive the same outcome. Until now two requests of one client - two browser tabs, say - both passed `detectReuse`; an authorisation server that tolerates reuse within a grace period (Keycloak, Auth0) answered both, and the second `consumeAndRotate` saw a stale hash and revoked the whole family, logging the user out. The token endpoint is now called once; an error result or an exception of the call in flight reaches every waiting caller, and nothing is rotated. Each caller receives its own `SecretValue` copy of the new refresh token, so destroying one does not destroy another's (ER54); the copy the rotator keeps for the waiting callers is destroyed once all of them have taken theirs. No API or SPI change. |
| Reuse detection (BCP 9700 §4.13.2) | Unchanged outside the flight: the coalescing is no grace period. Once the call in flight has finished, a token presented again is a replay, is not forwarded to the authorisation server and revokes the family as before. A replay that arrives during the one token-endpoint call in flight cannot be told apart from a second tab and receives the same tokens. |
| Limit | The coalescing works within one JVM and one `RefreshTokenRotator` instance. Relying parties running several nodes against a shared `RefreshTokenFamilyStore` need sticky sessions for concurrent refreshes of one family to meet on the same node; otherwise the family is still revoked, fail-closed. The class Javadoc and `docs/security/deployment/cluster.md` say so. |
| Tests | `RefreshTokenRotatorConcurrencyTest` drives the real `HttpTokenEndpointClient` against a JDK `HttpServer` on loopback that tolerates reuse and holds each request until both callers are inside `rotate`: both succeed with the same new token, the endpoint is called once, the family stays alive and the coalesced token rotates on; a replay of the old token after the flight still revokes the family without reaching the endpoint; an `invalid_grant` answer reaches both callers without a revoke; an exception of the endpoint (a JDK dynamic proxy around the real client) is thrown to both and leaves the token current. All four fail without the fix. |

### Exception texts in the WARN lines of the event bus stay on one line (ER58)

| Area | Change |
|---|---|
| `jCustos-events` WARN lines (CWE-117, OWASP A09) | The text of the exception a listener, an observability listener, an envelope publisher, an alert sink, an audit sink or the observability publisher of the `DeadLetterRecorder` throws is now passed through `LogFieldScrubber.scrubMessage` before it is logged: `events/listener-failed`, `events/observability-listener-failed`, `events/envelope-publisher-failed` (`DefaultJCustosEventBus`), `events/alert-sink-failed` (`JCustosAlertPublisher`), `events/audit-sink-failed` (`AuditEventBusListener`) and `events/deadletter-event-failed` (`DeadLetterRecorder`). Such a text may quote attacker-influenced input, for example an envelope id from the REST publish; a CR/LF in it could forge a second log line. Control, separator and format characters become `?`; plain spaces stay. The envelope id in these lines was already scrubbed. |
| Compatibility | The log codes and the wording are unchanged; only line-unsafe characters in the exception text are replaced. No API or wire change. |
| Tests | `FailureLogLineTest` (`jCustos-events`) runs a real bus with a throwing listener, a throwing observability listener and a throwing envelope tap; `DeadLetterRecorderTest`, `JCustosAlertPublisherTest` and `AuditEventBusListenerTenantTest` cover the other three lines. Each failure carries `a\r\nFORGED`; the tests read the real log output and assert one line with `?` in place of CR and LF. |

### The login rotation is tested end to end over a real WebSocket (SB65 carry-over, decision SB65-U-D1)

| Area | Change |
|---|---|
| `jCustos-vaadin-it` (new, test-only) | Closes the gap that the 00.84.30 notes listed as carried over for SB65 (CWE-384, CWE-613): `PreLoginUiRotationEndToEndTest` runs the session-id rotation of a login on embedded Jetty 12.1.15 (ee11) with JSR-356 WebSocket on the loopback interface, Vaadin in production mode with Atmosphere's `JSR356Endpoint`, and jCustos wired through `VaadinSecurity.bootstrap()`. The clients are `java.net.http.HttpClient` and `java.net.http.WebSocket`; they send what the Vaadin client engine sends (`v-r=init`, UIDL, Atmosphere's WebSocket transport). No frontend bundle is built: the tests never load the client engine. |
| Scenarios | An attacker opens a UI and a push WebSocket under a planted cookie, the victim logs in with the same cookie: the victim receives a rotated cookie and reaches the protected view, while the attacker's UI leaves the session, its socket is closed, its navigation over that socket and over XHR never creates the protected view, and the audit shows exactly one `PreLoginUisDetached` event for the planted id. With the rotated cookie the victim's push reconnects and receives pushes. A `v-r=init` and a push handshake that resolved the session under the planted id while the login held the session lock are refused by `RetiredSessionIdGuard` (`403`, and session expired over the socket); no UI is created and no transport is attached to the logged-in UI. |
| Coverage | Run against `jCustos-vaadin` with the detachment of the pre-login UIs disabled, the attacker's navigation over the WebSocket reaches the protected view; with the retired-id check disabled, the queued init is served with a CSRF token and the queued handshake is not refused. Both runs fail; the released code passes. |
| Build and release | The module contains test sources only, is neither installed nor deployed and is left out of PIT. `scripts/lib/reactor.py` treats every module whose directory ends in `-it` as a test-only module: it is not publishable, needs no BOM entry and is excluded from the release builds like the demos (SB65-U-D1, option a). No API or runtime change. |

### Passwordless ceremonies have a capacity budget of their own (WA-CAP, decisions S4b-D3, WA-CAP-D1 and WA-CAP-D2)

| Area | Change |
|---|---|
| Ceremony store (CWE-770) | `WebAuthnCeremonyStore` keeps the unauthenticated passwordless sign-in under the new purpose `TokenPurpose.WEBAUTHN_PASSWORDLESS_CEREMONY` (`webauthn-passwordless-ceremony`) and every ceremony of a known account - registration, second factor, step-up, enrolment - under `WEBAUTHN_CEREMONY` (`purposeOf(CeremonyKind)`, experimental). The new constructor `WebAuthnCeremonyStore(accountStore, passwordlessStore, ttl, clock, random)` (experimental) gives each budget a store of its own; `inMemory(Clock)` and the default store of `DefaultWebAuthnCeremonyService` use it. Until now one store held both, so about a hundred addresses opening passwordless ceremonies could fill it, and every second factor and step-up on that node was refused until the challenges expired (S4b-D3, option c). A passwordless ceremony is now unknown when it is presented as another kind, and the reverse. The bound per binding applies within each budget (WA-CAP-D2, option a). |
| `WebAuthnConfiguration` | New record component `maxPendingPasswordlessCeremonies`, the passwordless budget within `maxPendingCeremonies` (default 4 000 of 10 000, `DEFAULT_MAX_PENDING_PASSWORDLESS_CEREMONIES`); `maxPendingAccountCeremonies()` names the rest (default 6 000). `Builder.passwordlessCapacity(int)` sets it; without it the builder derives 40 percent of the total (`WebAuthnCeremonyStore.defaultPasswordlessBudget(int)`). A configuration needs `1 <= passwordless < total`, so a total of 1 is refused with `webauthn/invalid-capacity`. All new members are experimental. |
| Throttle (CWE-770) | New attempt type `AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START`, a volume counter on every dimension. `DefaultWebAuthnCeremonyService` admits the passwordless start with it when the throttle names a limit for it per client address and globally (`AbuseDetectionService.limitWindow`); otherwise - an own `AbuseLimitsPolicy` written before 00.87.00, a throttle without `limitWindow` - it stays `WEBAUTHN_CEREMONY_START`, so no existing configuration throttles less than before. Anonymous starts can no longer trip the global block of the starts of signed-in accounts, also not per client address (WA-CAP-D2, option a). |
| `AbuseLimitsPolicy.defaults()` | `WEBAUTHN_PASSWORDLESS_START`: 30 / 120 per client address and hour, 500 / 2 000 globally per minute. `WEBAUTHN_CEREMONY_START` globally: 750 / 3 000 per minute instead of 3 000 / 12 000 (WA-CAP-D1, option b). Two minutes of either global block fit into its budget (2 000 x 2 = 4 000, 3 000 x 2 = 6 000), so the throttle refuses before the budget is full. The new constants `CEREMONY_START_GLOBAL_BLOCK`, `PASSWORDLESS_START_GLOBAL_BLOCK` and `CEREMONY_START_GLOBAL_WINDOW` are experimental. |
| Eclipse Store | `EclipseStoreJCustosStorage.webAuthnCeremonyStore(Clock)` keeps the two purposes in tables of their own, each bounded by the entry bound of the storage. The stored shape is unchanged (a new purpose is a new key of the single-use table). |
| Tests | `WebAuthnCeremonyStoreBudgetTest` (core) covers the purposes, the derived budget, both directions of a full budget, the kind separation, a passwordless record stored before 00.87.00 and the clean-up of both budgets. `WebAuthnCeremonyStoreContract` (testkit) gained `passwordlessHasAPurposeOfItsOwn` and `budgetsAreApart` (with the new optional `newBoundedTokenStore(int, int)`), run against the in-memory store and the Eclipse Store. `DefaultWebAuthnCeremonyServiceTest` shows that anonymous starts that fill the passwordless budget or reach its global block leave the second factor and the step-up of a real account open, that an incomplete or failing throttle keeps the shared counting, and that the default global limits fit the default budgets. |

### The security policy states the supported versions; a secret scan guards the tree (SA45, decisions SA45-D1, SA45-D2 and SA45-D3)

| Area | Change |
|---|---|
| `SECURITY.md`, supported versions (CWE-1059) | The table still named 00.84.x as the only supported line, so the published 00.85.00 called itself unsupported. It now states the rule decided for 00.84.00 - the newest minor line is supported, the line before it receives critical fixes for three months after its successor, an announced window is never shortened - and lists 00.87.x as supported, 00.86.x and 00.85.x with critical fixes until three months after their successor, 00.84.x until 12 March 2027 and 00.83.x until 19 February 2027 (SA45-D1, option a). Until the supported line is released, the newest released line keeps full support. The list of published versions names 00.84.00 on Maven Central and the versions only on `repo.jsentinel.eu` so far; the reporting address stays `sven@jsentinel.eu` until a role address is set up (SA45-D2, option a). |
| Release key | `SECURITY.md`, `docs/security/release-verification.md` and `scripts/lib/release-common.sh` no longer announce a dedicated release key "for 00.85.00": key `4CCC ... 0CF3` signs every release until a dedicated key is announced, certified by it. |
| `scripts/security-policy.py` (new) | Checks a `SECURITY.md`: the required sections, and a "Supported versions" table that marks exactly the minor line of the given version as `supported` and names no newer line. A critical-fix release of an older line (for example 00.86.10 after 00.87.00) passes when its line is marked `critical fixes only`, exactly one newer line is `supported` and no row names a line beyond that one, so its tag states the same support as the newest release (SA45-D3, option a; the script cannot tell whether that newer line has been released). Headings and rows inside fenced code blocks are ignored. The gate runs it in `preflight` (the sections are now listed once, in `scripts/lib/release-common.sh`); `deploy-jsentinel.sh` and `clean-bundle-for-central.sh` refuse a release whose policy fails it. |
| `scripts/secret-scan.py` (new, CWE-538, CWE-798) | Scans every tracked file for private keys with key material, GitHub, GitLab, AWS, Slack, npm, Forgejo and ClickUp tokens, signed JWTs, credentials in URLs and literal passwords in Maven settings files, and reports every file over 1 MiB. Findings are printed redacted (four characters and the length). A private key is found also where it is pasted into source or configuration: indented in a Java text block or a YAML block scalar, as one string literal with `\n`, as concatenated literals or as a list of quoted lines; a header without key material stays no finding. Accepted findings live in `scripts/secret-scan-allowlist.txt`, each with a reason and pinned with `count=<n>` to the number of findings it accepts, so a further value in an allowlisted file is reported. New gate stage `secrets`; the release scripts refuse on a finding. Standard library only; not a replacement for gitleaks: it reads no history, and a file with a NUL byte in its first 8 KiB gets the size check only, so binary key material (keystores, DER keys) is kept out by `.gitignore` alone. |
| `scripts/hooks/pre-commit` (new, opt-in) | Runs the scan on the staged content and refuses the commit on a finding or when the scan cannot run. Enabled per clone with `git config core.hooksPath scripts/hooks` (described in `CONTRIBUTING.md`). |
| Tests | `scripts/tests` (38 tests, run by the gate's `preflight`) builds throw-away git repositories: a planted key - as a PEM file, in a single string literal, in a Java text block, in a YAML block scalar, as concatenated literals, as a JSON list of lines and with armour headers - a 2 MiB blob and each token format make the scan fail without printing the value; a header next to code that encodes the key at run time passes; a pinned allowlist entry reports a further value; the index is scanned in hook mode, the hook refuses a commit. A synthetic policy whose table is left on an older line, has two supported lines or names a newer one makes the policy check fail; a critical-fix release of an older line passes with exactly one newer supported line and fails without it; a `# comment` or a table row inside a fenced code block counts neither as a heading nor as a row. That the committed `SECURITY.md` of 00.86.00 fails the check for 00.87.00 was confirmed by hand (`git show HEAD:SECURITY.md`); no test reads it. |

### The published release key is tied to the pinned one (SA42, remediation point 5)

| Area | Change |
|---|---|
| Trust anchor (CWE-345, CWE-494) | Nothing tied the fingerprint users compare a signature with to the key the release scripts sign with: a change of `JC_DEFAULT_RELEASE_KEY_FINGERPRINT` (or of `JCUSTOS_RELEASE_KEY_FINGERPRINT` in the environment) left `SECURITY.md` and `docs/security/release-verification.md` on the old key without notice, so a genuine release would no longer verify, and a document changed to a foreign key would make a forged one look genuine. `scripts/security-policy.py` gained `--release-key <fingerprint>`: the document has to name that fingerprint outside fenced code blocks, contiguous or in the groups of four gpg prints, on one line; a longer hex run that merely contains it does not count, and an old key named next to the new one during a change of keys is allowed. Without `--version` the script checks only the sections and the key, so it covers other documents too. |
| Gate and release scripts | `jc_security_policy` (`scripts/lib/release-common.sh`) now checks `SECURITY.md`, `README.md` and `docs/security/release-verification.md` (list `JC_RELEASE_KEY_DOCUMENTS`) against `JCUSTOS_RELEASE_KEY_FINGERPRINT`. The gate (`preflight`), `deploy-jsentinel.sh` and `clean-bundle-for-central.sh` refuse a tree in which one of them does not name the key they sign with. |
| Documentation | `README.md` names the fingerprint next to the dependency coordinates. `SECURITY.md` and `docs/security/release-verification.md` name the further places it is published: the README, the page `https://jsentinel.eu/docs/release-verification/` and, as its `Encryption` key, `https://jsentinel.eu/.well-known/security.txt` (RFC 9116). The website is not part of the repository; the release scripts cannot check it. |
| Tests | `scripts/tests/test_security_policy.py` (now 24 tests, 48 in `scripts/tests`): the fingerprint in the grouping gpg prints, contiguous and in lower case passes; a document naming another key, only a fenced command line, a longer hex run, a fingerprint with one group missing and a policy without the key fail; both keys during a change of keys pass; a malformed `--release-key` and a call with neither `--version` nor `--release-key` are usage errors. All of them fail against the script of 00.86.00. |

### The gate runs the static analysis and probes a consumer (SA44, decision SA44-D1)

| Area | Change |
|---|---|
| Stage `sast` of `scripts/gate.sh` (CWE-1053) | The SpotBugs and FindSecBugs profile `static-analysis` existed since 00.76.10, but nothing ran it: on develop it reported 61 findings in 14 library modules. The gate now runs it over every library module after the build and fails when a module did not run the `spotbugs-gate` check or reports a finding that `config/spotbugs/spotbugs-exclude.xml` does not name. |
| `config/spotbugs/spotbugs-exclude.xml` | `UNSAFE_HASH_EQUALS` is no longer excluded for every class. Each of its 13 hits was reviewed: the comparisons of a presented refresh-token hash with the stored one in `InMemoryRefreshTokenFamilyStore` (`consumeAndRotate`, `detectReuse`, `classify`, `Family.rotateTo`) now run in constant time (CWE-208); the remaining ones compare no presented value with a secret (the algorithm identifier of a PBKDF2 hash, the JWS algorithm name, the argument check that a successor does not reuse the old hash, the compare-and-set of the credential store) and are excluded per class and method with that reason, as are a linear failure-code pattern (`REDOS`) and the public calibration input of `VerificationCostFloor`. The 45 other findings present on develop are listed per class and method or field as an unreviewed baseline (SA44-D1, option a) and are open work: among them `AT_NONATOMIC_OPERATIONS_ON_SHARED_VARIABLE` in `StepUpGuard`, `NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE` in `WebAuthnCeremonies` and the `SE_*` findings of the Vaadin components. A new finding anywhere else breaks the gate. |
| Filter and resource paths | The SpotBugs filter, the licence resolver and the Javadoc resources were addressed through `${maven.multiModuleProjectDirectory}`, which is the umbrella directory when the build starts there, so the filter was not found. They now use `${project.rootDirectory}`, the directory of the reactor's `.mvn`. |
| Enforcer | Two executions in the parent: `enforce-release-dependencies` (`requireReleaseDeps`, only when the version is a release; covers the reactor's own modules and the parent) and `enforce-dependency-convergence` (`dependencyConvergence`, every module). The only divergence, JSpecify 1.0.1 against 1.0.0 (Vaadin Flow against Reactor), is settled with a pin in `<dependencyManagement>`. The gate's `enforcer` stage counts both. |
| Stage `consumer` of `scripts/gate.sh`, `scripts/consumer-probe.py` (new) | Installs `jCustos-bom`, the parent and `jCustos-core` into a throw-away local repository and resolves a consumer that imports the BOM with the Maven wrapper and with Maven 3.9 (`JCUSTOS_MAVEN3`, or `mvn` on the PATH). It fails when the BOM manages a third-party artefact, imports another BOM or has a parent, when the published parent names a repository other than Maven Central and `repo.jsentinel.eu` or enables snapshots, when the consumer does not resolve, or when a Jackson version below the floors of `ban-vulnerable-jackson` arrives. Pre-releases and versions that the two Maven generations resolve differently are reported as WARN. The first run reports one: with Maven 3.9 a consumer of `jCustos-core` receives `org.slf4j:slf4j-simple:2.1.0-alpha1` (Maven 4: 2.0.17) at compile scope, through `com.svenruppert:core`; settled in this release by SC032, which also turns a pre-release into a failure. |
| Weekly update report | `version-number-rules.xml` is active again (`rulesUri`, also from the umbrella directory), so `versions:display-dependency-updates` no longer proposes alpha, beta, milestone and release-candidate versions. `.forgejo/workflows/dependency-updates.yml` (new) runs the report weekly, informative, as the replacement for the Dependabot pull requests of the mirror; like `verify.yml` it has not run on a runner yet. |
| Tests | `scripts/tests/test_consumer_probe.py` (17 tests, 65 in `scripts/tests`): a BOM with a foreign entry, an import or a parent, a foreign or look-alike repository host, a repository with snapshots, Jackson below a floor (also its release candidate) fail; pre-releases and divergent resolutions are reported; without a Maven command or installed artefacts the probe does not run. `InMemoryRefreshTokenFamilyStoreTest` checks that the constant-time comparison is as exact as `String#equals`, lone surrogates included. Checked by hand: removing one of the new exclude entries makes the `sast` stage fail; a release-versioned project below the parent that depends on a SNAPSHOT is refused by `requireReleaseDeps`; without the JSpecify pin `dependencyConvergence` fails in `jCustos-vaadin`. |

### The CI workflows can run on a runner and keep their rules; nightly mutation testing (SA44-F, decisions SA44-F-D1 and SA44-F-D2)

| Area | Change |
|---|---|
| `.forgejo/workflows/verify.yml`, `dependency-updates.yml` | The container image is pinned by the digest of its image index (`eclipse-temurin:26.0.2.1_1-jdk-resolute@sha256:f42e54e2…`, read from Docker Hub on 2026-12-25) instead of the movable tag `26-jdk`. The checkout no longer assumes an anonymously readable repository - neither repository on git.jsentinel.eu is - and authenticates with the token Forgejo issues for the job, named in the checkout step only and handed to git through `GIT_CONFIG_*` variables, so it is neither on a command line nor in `.git/config` (SA44-F-D1, option a). Naming it in one step does not keep it from the others: Forgejo also puts the job token into the environment of every step (`FORGEJO_TOKEN` and its alias `GITHUB_TOKEN`), and it is not read-only - Forgejo documents read-only access for pull requests from forks alone, so on a push it can write to the repository. Every script therefore begins with `unset FORGEJO_TOKEN GITHUB_TOKEN GITEA_TOKEN ACTIONS_RUNTIME_TOKEN ACTIONS_ID_TOKEN_REQUEST_TOKEN`, and the build is started with `exec`, which replaces the step's shell and with it the copy of the token in that shell's initial environment (`/proc/<pid>/environ`, readable by every process of the same user). What the runner itself keeps inside the job container is outside the workflow's control. The comment that everything is resolved from Maven Central is corrected: the POMs name `repo.jsentinel.eu/releases` first and Maven Central second. `perl` (for `shasum`) is installed explicitly. Still open, on the Forgejo instance: the runner and its label, and `verify / gate` as a required check of `develop`. |
| `.forgejo/workflows/mutation.yml`, `scripts/mutation.sh` (new) | PIT over every library module once a night, not on the pull-request path and not a required check: install without tests, `mutationCoverage` per module against its own classes, then the summary below. Locally: `scripts/mutation.sh [<module>...]`. |
| `scripts/pit-summary.py` (new) | One line per module (classes, mutations, killed, survived, no coverage, share detected). Fails when PIT mutated no class under `eu.jsentinel.` or a class outside it, and reports "not run" without any report: until 00.84.00 the PIT target named `com.svenruppert.*`, and every run passed without mutating anything. Pass or fail is decided on the total, so a module whose target alone is wrong does not fail the run; a module with test sources in which PIT mutated no class, or a module named on the command line that has no report, is reported as a `WARN` line. |
| Stage `preflight` of `scripts/gate.sh`, `scripts/workflow-policy.py` (new) | Checks the workflows on every gate run: `verify.yml`, `mutation.yml` and `dependency-updates.yml` exist; no step uses an action; every image is pinned by digest; top-level permissions are read-only and no permission is `write`; no `pull_request_target`; every job has `timeout-minutes`; no `${{ }}` expression inside a script and none reading `github.event` or `github.head_ref`; the only secret is the job token, named in the `env:` of one step that does not run `./mvnw` or a script of `scripts/`; every script is a block that begins with the `unset` of the token variables and mentions them nowhere else; a line that runs the build starts with `exec` and holds that one command; a step that holds a secret does not touch `GITHUB_ENV`, `GITHUB_OUTPUT`, `GITHUB_PATH`, `GITHUB_STATE` or their `FORGEJO_` and `GITEA_` forms, which hand values to the later steps. Until now the rules of the design were only comments in the workflow files. |
| Dependabot on the GitHub mirror | The alerts stay on as a second source next to the OSV stage; the pull requests, which cannot be merged on the mirror, are switched off, and the open alerts are looked through before every release (`docs/security/release-verification.md`, SA44-F-D2, option c). The switch on GitHub is the maintainer's. |
| Tests | `scripts/tests/test_workflow_policy.py` (39 tests) and `scripts/tests/test_pit_summary.py` (13 tests), 117 in `scripts/tests`: an image by tag, by the short `container:` form or with a truncated digest, an action, `pull_request_target` (also in an inline trigger list), missing or write permissions, a job without timeout, an expression in a run block, an inline run or a shell comment of a script, an event field passed through `env:`, a secret that is not allowed, `github.token`, a secret for the whole job or given to the build step, a missing required workflow, a script without the leading `unset`, with an incomplete one or with one after another command, an inline run of the build, a build without `exec` or with a further command on its line, a script that reads a token variable and a step holding a secret that writes to an env file fail - among them the probe of the follow-up review, which passed the policy before (the checkout appends the token to `GITHUB_ENV`, the build sends `$FORGEJO_TOKEN` with `curl`); the workflows of this repository pass with the arguments the gate uses (read from `scripts/gate.sh`). Reports without any mutation, with a class outside the package or unreadable fail; no report means not run; the newest timestamped report counts; a module with test sources but no mutated class, or selected without a report, warns, one without test sources does not; the PIT target in `pom.xml` is the project package. The policy fails against the workflows as they were before this change (unpinned image) and against those of the first version of this change (no `unset`, the build not started with `exec`; 12 findings). Run by hand: `scripts/mutation.sh jCustos-credentials-hibp` mutates 2 classes, 136 mutations, 87 % detected. |

### The in-memory `jti` store evicts in logarithmic time (ER37, decision ER37-D1)

| Area | Change |
|---|---|
| `InMemoryJtiStore` (CWE-407) | The store now keeps an index of its entries ordered by expiry next to the digest map. On a full store `record` no longer scans every entry twice while holding the monitor: purging the expired entries and evicting the soonest-to-expire one cost `O(log n)` per entry, and each expired entry is purged exactly once. Until now a flood of fresh DPoP proofs or logout tokens against a full store of 100 000 entries cost a linear scan per call and throttled every check of the JVM that shares the store to a few hundred per second. The SHA-256 digest of the `jti` is computed before the lock is taken. The eviction order is unchanged - expired entries first, then the soonest expiry (R012) - and so is the residual risk of a sustained flood on a single JVM (JS-SEC-008): a production resource server still needs a shared store. |
| Capacity | The default capacity is `CapacityBound.DEFAULT_MAX_ENTRIES` (100 000, unchanged), and a capacity below one is refused by `CapacityBound.requirePositiveCapacity` - still with `IllegalArgumentException`, now with the message `capacity must be >= 1, was <n>`. `InMemoryJtiStore.DEFAULT_MAX_ENTRIES` is deprecated for removal and is an alias of `CapacityBound.DEFAULT_MAX_ENTRIES` (ER37-D1, option a). |
| Tests | `InMemoryJtiStoreCapacityTest` (`jCustos-core`) fills a real store to 100 000 live entries and records 100 000 more within a bound of five seconds (the linear scan exceeded it); the acceptance bound of one second runs with `-Djcustos.timing=true`. Further tests cover the purge of expired entries before a live one is evicted, an index that stays in step with the map when an expired `jti` is recorded again a thousand times, the replay detection after evictions and the refused capacity. |

### The subject store is a slot of the context (ER36)

| Area | Change |
|---|---|
| `JCustosContext` (CWE-1041) | The `SubjectStore` is now a slot of the context like every other SPI service, with `subjectStore()`, `findSubjectStore()` and `setSubjectStore(SubjectStore)` (new, experimental). An isolated context (`JCustosContext.createIsolated()`) owns its own store; until now every context shared the one process-wide cache in `SubjectStores`. `resetAll()` of a context clears its store, and `snapshot()` / `restore(Snapshot)` capture it. |
| `SubjectStores` | A stateless facade over the slot of the default context (`JCustosServiceResolver.current()`); the signatures are unchanged. `SubjectStores.reset()` still clears the subject store only. `JCustosServiceResolver.resetAll()` clears it through the default context. |
| Refused REST bootstrap (ER46) | Because the snapshot of the default context now holds the subject store, a refused `RestSecurity.bootstrap().install()` also puts back the store it found. |
| Resolver helpers | The single-service lookup (`requireSingleService`, `findSingleService` and their error messages) has one home, `JCustosContext`; the verbatim copy in `JCustosServiceResolver` is removed. Both were package-private. |
| Tests | `SubjectStoresTest` (`jCustos-core`): two isolated contexts keep their own stores, a store set through the facade is not visible to an isolated context and vice versa, the facade reads and writes the default context, `SubjectStores.reset()` clears no other slot, `resetAll()` of an isolated context leaves the default store alone, a restored snapshot puts the store back, an ambiguous registration is refused, and `SubjectStores` declares no static state. `JCustosResetAllGuardTest` covers the new slot through its reflection guards. |

### One projection names the principal of every audit event (ER34, decision ER34-D1)

| Area | Change |
|---|---|
| `LoggingAuditSink` line (CWE-1041), log-format change | The account an event is about is always the first field after `type=` and always named `subject=`. Until now the same principal was written as `user=` (`LoginSucceeded`, `LoginFailed`, `BruteForceLimitReached`, `CredentialVerificationSucceeded`, `CredentialVerificationFailed`, `CredentialRehashed`, `CredentialStatusChanged`), `username=` (`UserCreated`, `UserDeleted`, `BootstrapAdminCreated`) or `subject=` (every other record), so a SIEM parser needed three rules for one concept. `RateLimitExceeded` now writes `subject=` before `scope=`. Every other key, the order of the other fields, `sessionRef=`, the scrubbing of every value and the trailing `corr=` are unchanged; `BootstrapTokenRejected` and `BootstrapStateReset` still carry no principal. For login and credential events `subject=` holds the name the attempt was made for, not a proven identity - `type=` tells them apart. |
| `AuditEventFields` (new, package-private) | The single, exhaustive `switch` over every `AuditEvent` record that yields the principal and the ordered fields; the `MultiFactorAuditEvent` group contributes its `auditFields()`. `LoggingAuditSink` writes the line from it and `AuditQuery.matches` takes the principal from it, so `forSubject(p)` selects exactly the events whose line names `subject=p`. The two separate `switch` statements over every record (`LoggingAuditSink.format`, `AuditQuery.subjectIdOf`) are gone; a new record needs one case in one place. Which component counts as the principal is unchanged, so `AuditQuery` answers as before. Not API: the public signatures of `LoggingAuditSink` and `AuditQuery` are unchanged. |
| Not part of this change (ER34-D1, option a) | `AuditEnvelope.tenant` still does not reach the line: `AuditSink.accept` receives only the `AuditEvent`, and carrying the envelope needs a change of the SPI, which is left to the separate item ER34-F. |
| Tests | `AuditEventFieldsTest` holds one instance of every permitted record, checked for completeness against the sealed hierarchy (36 classic records and the 26 of the group): `forSubject(p).matches(e) == AuditEventFields.of(e).principal().equals(Optional.of(p))`, the principal is the first field and is named `subject`, every line carries at most one principal key and it is `subject=`, no line carries `user=` or `username=`, and the line is the projection in order, scrubbed. `LoggingAuditSinkTest`, `LoggingAuditSinkAllVariantsTest` and `LogFieldScrubberTest` assert `subject=` where they asserted `user=` or `username=`. |

### Operation visibility and permission-based access follow the enforcement matchers (ER35, decision ER35-D1)

| Area | Change |
|---|---|
| `OperationVisibilityService` (CWE-710), behaviour change | Roles are now matched with `RoleMatcher.containsAllImplied` under the registered `RoleHierarchy`, permissions with `PermissionMatcher.containsAll`. The ALL/ALL semantics are unchanged and now stated in the Javadoc: every required role must be held or inherited, every required permission held or covered by a terminal wildcard. Until now both comparisons were exact, so a subject holding `doc:*`, or `ADMIN` under a hierarchy `ADMIN -> EDITOR`, did not see an operation requiring `doc:read` or `EDITOR` that `@RequiresPermission`, `@RequiresRole` and `JCustosEnforcer` admit. `GET /api/operations` of `demo-rest` therefore lists such operations now. The registered hierarchy is looked up at every check, so one registered after construction is honoured. |
| `OperationVisibilityService(SecuredOperationRegistry, RoleHierarchy)` (new, experimental) | Uses the given hierarchy instead of the registered one; `null` is refused with `NullPointerException`. |
| `RoleMatcher.containsAllImplied` (new, experimental) | Hierarchy-aware ALL matching of roles; an empty requirement is satisfied vacuously, as in `PermissionMatcher.containsAll`, so callers that must not grant on it reject it themselves. A `null` hierarchy throws `NullPointerException`. |
| `PermissionBasedAccessEvaluator` (experimental) | Matches with `PermissionMatcher.containsAny` (ANY semantics, stated in the Javadoc), as `@RequiresAnyPermission` does, so a wildcard holder is admitted where only an exact grant was before; `doc:*` still does not cover `docs:read`. Without an active subject or with an empty requirement access is denied without consulting the authorization service (the empty requirement was already denied); an authorization service answering no permission collection is denied instead of failing with `NullPointerException`. |
| Not part of this change (ER35-D1, option b) | `PermissionGuard`, `SecuredVisibility`, `SecureRouteEvaluator` and `SubjectPredicates` still compare exactly; they are handled by their own items (SL023, SL025, SC063). `PermissionGuard`, `SecuredVisibility` and `SubjectPredicates` follow in this release (SL023, SL025, below). |
| Tests | `MatcherParityTest` (`jCustos-core`) holds `@RequiresPermission`, `@RequiresAnyPermission`, a concrete `PermissionBasedAccessEvaluator`, `OperationVisibilityService` and `JCustosEnforcer` to the same answer for granted `{doc:*}` and required `doc:read`, for `docs:read`, for an exact grant and for an empty subject, and `@RequiresRole`, `OperationVisibilityService` and `JCustosEnforcer` for `StaticRoleHierarchy` `ADMIN -> EDITOR` in both directions. `OperationVisibilityServiceTest`, `PermissionBasedAccessEvaluatorTest` and `RoleMatcherContainsAllImpliedTest` cover the ALL/ANY semantics, the fail-closed paths and the late lookup of the hierarchy. |

### The remember-me checkbox of the login view is offered explicitly (ER44, decision ER44-D1)

| Area | Change |
|---|---|
| `LoginView` remember-me checkbox (CWE-684), visible change | The checkbox is hidden unless the view overrides `offerRememberMe()` to answer `true` (ER44-D1, option a). Until now it was always shown, but nothing read it: the form promised a function that did not exist. The field, `CB_REMEMBER_ME_ID` and `KEY_REMEMBER_ME` stay. The view asks `offerRememberMe()` when it is attached and again at every login; an override that throws offers nothing. |
| `LoginView.rememberMe()`, `offerRememberMe()`, `onRememberMe(SubjectId)` (new, experimental) | `rememberMe()` answers `true` only when the checkbox is offered and ticked; a value sent for the hidden checkbox does not count. `onRememberMe(SubjectId)` is called once with the id of the `SubjectIdResolver` when such a login has fully completed - after the `LoginAttemptPolicy` confirmed it, the session id rotated and the password proof was recorded, right before `navigateToApp()`. Wrong credentials, a lockout before or after the check, a refused continuation and a session id that cannot be rotated never reach it. An exception of the hook is logged with its class only and does not undo the login. The Javadoc recommends `StoreBackedRememberMeService` with `withSignInGate(...)` (SB08) and an `HttpOnly`, `Secure`, `SameSite` cookie. |
| Second factor | A login that waits for its second factor carries the wish in the `SecondFactorLogin` state, next to the subject and outside the `PendingSecondFactor` record. `SecondFactorView.onRememberMe(SubjectId)` (new, experimental) is called once the second factor has completed the login, before its `navigateToApp()` - never after the password step alone, nor for a failed, expired or replaced login. `SecondFactorLogin.begin(username, factors, timeout, rememberMe)` (new, experimental) carries the wish for a form that does not extend `LoginView`; the three-argument `begin` carries none. A pending login serialised before 00.87.00 reads as not remembered. |
| Tests | `LoginViewRememberMeBrowserlessTest` covers the hidden and the offered checkbox, a throwing `offerRememberMe`, the hook once with the resolver id after the rotation and before `navigateToApp`, no hook without the tick, on wrong credentials, a lockout before and after the check, a refused continuation and a failed rotation, a throwing hook that leaves the login completed, and on the second-factor path no hook after the password step, the second-factor view's hook once after the factor, no hook for a failed factor or without the tick, and a wish that stays with its own pending login. `LoginViewTest.rememberMeConfigured` asserts the hidden default; `LoginViewTranslationBrowserlessTest` offers the checkbox to check its label. |

### The shipped test fixtures are thread-safe (ER49, with SBK218)

| Area | Change |
|---|---|
| `FakeAuthorizationService` (`jCustos-test`, CWE-362) | Roles and permissions of all subjects are held in one `ConcurrentHashMap`, one immutable entry per subject. `put` replaces roles and permissions in a single atomic step; `putRoles` and `putPermissions` update their half atomically and never lose a concurrent update of the other half. Until now two `HashMap`s backed the fake, and consumers configuring it from parallel tests could lose entries or corrupt the maps (R040 had only converted `FakeAuthenticationService`). `rolesFor(null)` and `permissionsFor(null)` still answer empty. `clear()` is not atomic with respect to concurrent writers. |
| `InMemorySubjectStore` (`jCustos-test`, CWE-362) | Backed by a `ConcurrentHashMap` instead of a `HashMap`; the Javadoc no longer calls it thread-unsafe on purpose. It still holds one slot per subject type shared by every thread - it is not thread-local. `setCurrentSubject` now refuses a `null` subject or subject type with `NullPointerException` ("subject must not be null"), as the `SubjectStore` contract and `VaadinSessionSubjectStore` already do; `deleteCurrentSubject(null)` is refused as well. |
| `RecordingAuditSink` (`jCustos-test`, CWE-362, SBK218) | Records into a `CopyOnWriteArrayList`. `events()` and `query(...)` remain a read-only live view; iterating or streaming it works on a snapshot, so a test that reads while other threads publish no longer meets a `ConcurrentModificationException`, and no event is lost. `single(...)` checks and reports one consistent snapshot. Every publication copies the list, which suits the event counts of a test. |
| `MockClock` (`jCustos-test-oidc`, CWE-362) | `advance` is atomic (`AtomicReference.updateAndGet`): concurrent advances add up, and each call returns the instant its own advance produced. Until now two threads could read the same instant and one advance was lost. `get` and `set` are unchanged for callers. |
| Tests | `FakeAuthorizationServiceTest` (8 threads x 1 000 subjects with `putRoles`, `putPermissions` and interleaved `rolesFor`, and one shared subject updated from both halves), `InMemorySubjectStoreTest` (parallel set, get and delete over 240 subject types in 25 rounds, the `null` refusals), `RecordingAuditSinkTest` (8 threads x 5 000 publishes while a reader iterates `events()`, `all(...)` and `query(...)`: 40 000 events in per-thread publication order, no exception) and the new `MockClockTest` (8 threads x 5 000 advances of one second end at start + 40 000 s with 40 000 distinct return values). Each concurrent test starts its threads behind a `CountDownLatch` and fails against the previous implementations. |

### The UI-attached Vaadin listeners survive Java serialisation (ER42, decisions ER42-D1 and ER42-D2)

| Area | Change |
|---|---|
| `AuthorizationListener` (CWE-579) | The listener is registered on every UI and travels with the Vaadin session when the container persists or replicates it. Its collaborators - the annotation scanner with its `Method`-keyed cache, the restriction resolver, the context factory and the decision mapper - are now transient and rebuilt on deserialisation; a deserialised listener decides as the original. Until now serialising a UI failed with `NotSerializableException` (`VaadinAccessContextFactory`). |
| `LoginListener` (CWE-579) | `ApplicationServiceInitListener` registers the application's login listener on every UI. Its collaborators - the decision service, the restriction resolver with its annotation scanner, the decision mapper - are now transient and rebuilt on deserialisation; a deserialised listener sends a visitor to the same place as the original. Until now serialising a UI of an application with a login listener - the normal jCustos set-up - failed with `NotSerializableException` (`VaadinNavigationAccessDecisionMapper`). Fields an application's subclass adds must be serialisable or transient themselves. |
| `SessionLifetimeListener` (CWE-579) | The clock is written with the listener when the concrete clock is serialisable - every `java.time` clock, fixed or system, is - and restored on deserialisation; a clock that cannot be serialised is replaced by `Clock.systemUTC()`. Until now the transient clock was `null` after deserialisation and every navigation, UIDL request and push message of the session failed with a `NullPointerException`. |
| `JCustosVersionEnforcerListener` (CWE-579, ER42-D1, option a) | The listener itself stays not serialisable - its enforcer is not. `register(ServiceInitEvent)` now attaches a small serialisable navigation check to every UI instead of the listener; the check carries the listener's priority (`Integer.MAX_VALUE`) and runs the listener while the UI lives on the node it was created on. After deserialisation it finds the listeners registered on the current `VaadinService` again and runs each of them, so a drifted session is still refused on navigation on the node the session moved to. A node without a registered listener checks nothing, as its request handlers do, and logs one WARN line. An application that attaches the listener itself to a UI cannot serialise that UI; it registers through `register(...)` instead. `BackendSnapshotRevalidator` of `demo-vaadin-rest-client` holds only a `Duration` and is serialisable already. |
| `VaadinJCustosVersionChangeBridge` (CWE-579) | `track(UI)` - called for every UI when the bridge is registered, which the starter does whenever the version store is an `ObservableJCustosVersionStore` - attached a lambda that captured the bridge, and the bridge holds the enforcer and the tracked UIs; serialising such a UI failed with `NotSerializableException`. It now attaches a small serialisable tracker that holds the bridge only transiently. After deserialisation the tracker finds the bridges registered through `register(...)` on the node the UI moved to, and the UI is tracked there again from its next navigation; until then the per-request check covers its session, as for a login that has not navigated yet. A bridge used only through `track(UI)`, without `register(...)`, does not pick up deserialised UIs. |
| Still not serialisable (ER42-D2) | ER42 covers the listeners a UI holds. The values jCustos keeps in the `VaadinSession` are not covered: the security-version snapshot that a login records (`VaadinJCustosVersionContext.Snapshot`) is not serialisable, so a session after such a login still cannot be persisted or replicated; the other session attributes (subject, token credential, second-factor, federated-login and assurance state) are not reviewed for it. Whether and how they become serialisable - and whether credentials may be written to a session store at all - is decision ER42-D2 and a separate item. Until then, keep session persistence and session replication switched off, or use sticky sessions without replication. |
| Tests | `ListenerSerializationTest` serialises a real UI of a real `VaadinServletService` with the authorisation, lifetime and login listeners, the version check and the change bridge (with an observable store, as the starter wires it) registered, round-trips each listener and runs the deserialised ones against real events: the authorisation and login listeners deny a restricted route without a subject as the originals do and let a bound subject through, the tracker of a deserialised UI finds the registered bridge and tracks the UI again at its next navigation, the lifetime listener stamps the activity with its restored fixed clock and falls back to the system clock for an unserialisable one, and the version check of a deserialised UI refuses a drifted session with `SessionStale`. Without the fix the round trips fail with `NotSerializableException` (`VaadinAccessContextFactory`, `VaadinNavigationAccessDecisionMapper`, `VaadinJCustosVersionChangeBridge`) and the lifetime check with `NullPointerException`. |

### The atomic operations of the sequence store have no default (ER60)

| Area | Change |
|---|---|
| `JCustosEventSequenceStore` (`jCustos-events`, CWE-362, breaking for implementors) | `reserveNext`, `compareAndAdvance` and `releaseReservation` are abstract. Until now they were `default` methods that composed `lastSequence` and `updateSequence` - a separate read and write. A third-party store that implemented only those two primitives compiled, and two publishers for the same tenant and producer could then reserve the same sequence (R011), a consumer could lose an advance to a concurrent one (R016), and a hand-back could reissue a number another publisher had just reserved (JS-SEC-108). Each implementation now states how it makes the three operations indivisible. A store compiled against 00.86.00 or earlier still loads, but fails with `AbstractMethodError` at its first reservation, consume-side advance or hand-back, so it fails closed instead of reserving or advancing non-atomically. `resetSequence` keeps its default, a single `updateSequence` write. |
| `SequenceStoreContract` (`jCustos-events-testkit`) | Unchanged in content; its Javadoc and the package documentation of `eu.jsentinel.jcustos.events.sequence` now state that every `JCustosEventSequenceStore` implementation must run the contract in its own tests. Only the contract shows whether a store's own implementation is atomic under contention. |
| Shipped stores and callers | Unchanged: `InMemorySequenceStore` and the Eclipse-Store store of the enterprise edition already implemented the three operations atomically and pass the contract. `PublishPipeline`, `ConsumePipeline` and `WebhookEventPublisher` call the store as before. The `RacingSequenceStore` test double of `ConsumePipelineCommitOrderTest`, which relied on the default `releaseReservation`, now delegates it to the real store. |
| Tests | `SequenceStoreAtomicOperationsTest` (`jCustos-events`) asserts that the three operations are abstract and `resetSequence` is not, and drives a store generated with the class-file API as the bytecode of a 00.86.00 store (`lastSequence` and `updateSequence` only): each of the three operations ends in `AbstractMethodError`. Without the fix the reflection checks fail and the generated store reserves, advances and hands back through the non-atomic defaults. |

### One whitelist for both reflection canonicalisers; envelopes carry the request's correlation id (ER59 with F24, decisions ER59-D1 and ER59-D2)

| Area | Change |
|---|---|
| `CanonicalLeafRenderer` (new, experimental, `jCustos-events`, CWE-1041) | The one whitelist of value types a canonicalised record may contain, and the one rendering of its leaves: `String` verbatim, `Boolean`, `Character` and every `Number` with `toString()`, an enum with `name()` (never an overridden `toString()`), `Instant` and `Duration` in ISO-8601. Everything else - arrays, collections, `Optional`, `UUID`, arbitrary objects - is refused; `renderLeaf` answers a `Result` with the refused class. `isCanonicalizable(Class)` applies the same whitelist to a declared type, following records and sealed interfaces. `RecordReflectionCanonicalizer` and the enterprise `AuditEventCanonicalizer` now take their leaves from it, so a value has the same text in an event payload and in an audit chain entry; each keeps its own framing of nested records, which is part of formats already signed and chained. |
| `RecordReflectionCanonicalizer` | Accepts `Instant` and `Duration` components, top level and nested, which it refused with `PayloadCodecException` until now (audit records carry both). The payload bytes of every event it accepted before are unchanged, so existing signatures keep verifying and no payload schema bump is needed. The refusal message now lists the two types. |
| `PublishPipeline` (F24, follow-up of R5 / JS-SEC-066) | An event published on a thread inside an `AuditCorrelation` scope is signed with the correlation id of that request - the id its audit records and audit lines (`corr=`) carry - instead of a random one, so envelope, audit entry and proxy line can be joined. The id is read when the event is prepared, on the publishing thread. Outside a scope, inside `AuditCorrelation.withoutCorrelation`, or when the request id is longer than the pipeline's field bound (SB54), the envelope keeps a random id. The id is covered by the signature as before; the wire format is unchanged. |
| Tests | `CanonicalLeafRendererTest` pins the leaf texts and refusals. `CanonicalWhitelistArchitectureTest` walks every record of the sealed `AuditEvent` hierarchy, sub-groups included, and every record of `eu.jsentinel.jcustos.events.types` through `isCanonicalizable`, and canonicalises a generated sample of each event record; a new record with a component outside the whitelist fails the build. `RecordReflectionCanonicalizerTest` adds the temporal components and a golden payload whose bytes were captured before the change. `PublishPipelineCorrelationTest` publishes inside and outside a scope, through the pipeline and the bus, checks the signature and the wire round trip, and the fallback for an over-long request id. Without the fix the temporal test fails with `PayloadCodecException` and the correlation tests find a random id. |

### The bootstrap findings and service sources are typed (ER47, decision ER47-D1)

| Area | Change |
|---|---|
| `FindingCode` and `GateClass` (new, internal, `jCustos-dx`, CWE-1068) | Every finding of the shared DX bootstrap now comes from one enumeration, `FindingCode`, that pairs its wire code with a gate class - and, for the findings that have a milder form (a plain-`http` endpoint the dev flag admits, a disabled logging sink beside a store, a KDF budget below half the heap), a second one. `GateClass` is the one table that turns the bootstrap mode into a severity, or into no finding: `FATAL`, `BROKEN`, `DEVELOPMENT_ONLY`, `UNSAFE`, `NOT_DURABLE`, `PRODUCTION_RISK`, `PRODUCTION_ADVISORY`, `PRODUCTION_NOTICE`, `ADVISORY` and `NOTE`. Until now 16 call sites each carried their own copy of the mode switch, and several had drifted apart in shape (ER06); they all take the severity from the table now. The security-key findings (`SecurityKeyChecks`) and the bootstrap-extension findings use the same classes, and so do the gated findings of the REST, Vaadin and standalone adapters. |
| `ServiceSource` (new, internal, `jCustos-dx`) | The source strings of `JCustosRuntime.services()` (`bootstrap-explicit`, `bootstrap-default`, `spi-registered`, `bootstrap-strategy:<name>`, ...) come from one enumeration in the shared bootstrap and in the three adapters instead of free text at each registration. |
| Behaviour | Unchanged. Every wire code, every source string and every severity in every mode is the one of 00.86.00; the mapping was checked call site by call site. No check is relaxed. `RegisteredJCustosService` and `JCustosBootstrapWarning` keep their components. |
| Not in this release (ER47-D1, option b) | Splitting `AbstractJCustosBootstrap` into one package-private `XConfigurationApplier` per configuration pass, the second part of ER47, follows as an item of its own. It changes no behaviour; the source of the drift is removed by the gate table. The findings that only an adapter emits keep their codes as constants of that adapter and are not yet in `FindingCode`. |
| Tests | `FindingCodeGateTableTest` iterates every `FindingCode` constant and checks its wire code and its severity in every mode, and that of its milder form, against a table written out by hand; it also checks that every code is unique and that no milder form is graver. `GateClassTest` pins the table of the gate classes, `ServiceSourceTest` the source strings and their detail separators. `FindingCodeEmissionTest` runs real configuration passes in every mode and finds each emitted finding with the severity of its `FindingCode`. `BootstrapGateLiteralScanTest` scans the production sources of `jCustos-dx`, `jCustos-dx-rest`, `jCustos-dx-vaadin` and `jCustos-dx-standalone`: no `bootstrap-...` source literal outside `ServiceSource`, no switch over the mode outside `GateClass`, and no severity chosen by a ternary. Without the change the scan finds the literals and the copied switches, and the table tests do not compile. The existing bootstrap tests of the four modules pass unchanged. |

### Password-policy outcomes, response status and endpoint codes follow the standing rules (ER40)

| Area | Change |
|---|---|
| `PasswordPolicy.PasswordPolicyResult` (breaking) | No longer a record of a `boolean` and a nullable reason, but a sealed interface with two cases: `Ok`, which carries no reason, and `Violation(String reason)`, whose reason is never `null` or blank (the compact constructor throws `NullPointerException` or `IllegalArgumentException`). Until now `ok().reason()` answered `null`, and every caller that showed the reason had to guard against it. The factories `ok()` and `violation(String)` and the predicate `valid()` remain, so policies and callers that only branch on the outcome compile unchanged; a `switch` over the two cases is exhaustive without a `default`. `InitialAdminBootstrapService` takes the reason from the `Violation` it matches and, as before, fails when a policy returns no outcome at all. |
| `PasswordPolicyResult.Ok`, `PasswordPolicyResult.Violation` (new, experimental) | The two cases as records. |
| `RestResponse.status(HttpStatus)` (new, experimental, `jCustos-rest`) | A default method that delegates to `status(int)` with `HttpStatus.code()`, so callers pass the constant instead of its code; `null` is refused. Adapters implement `status(int)` as before and need no change, also when compiled against an older version. The handlers of `jCustos-rest`, `jCustos-oauth2-rest`, `jCustos-identity-oidc-rest`, `jCustos-webauthn-rest` and `demo-rest` use it; the status codes they answer are unchanged. |
| `OAuth2Error.EndpointError`, `JCustosPropagationException` | Keep the status as the raw `int` the endpoint sent: a remote endpoint may answer with any three-digit code, and `HttpStatus.fromCode` throws for a code the enum does not know, which would turn an unusual refusal into an exception on the error path. The Javadoc says so. `knownStatus()` (new, experimental) answers the matching `HttpStatus`, or empty for an unknown code and, for the propagation exception, for a failure before any response (`0`). |
| Not changed | The named stream loggers (audit and metrics lines) stay as they are; they are not hand-rolled class loggers. The demos and skill templates that show a bootstrap refusal read `InitialAdminCreationResult.PasswordPolicyViolation`, whose shape is unchanged. |
| Tests | `MinimumLengthPasswordPolicyTest` checks that `ok()` is an `Ok` without a reason component or accessor, that a violation keeps its reason and refuses `null`, empty and blank reasons, that the type permits exactly `Ok` and `Violation`, and drives an exhaustive `switch` without `default` over real policy outcomes. `RestResponseStatusOverloadTest` (`jCustos-rest`) checks that the overload is a default method, that it records `429` through `status(int)` and refuses `null`, and that a throttled answer of `RestThrottleResponses` arrives as `429` with `Retry-After` over a real JDK `HttpServer` on loopback. `OAuth2ApiTest` and `JCustosPropagationExceptionStatusTest` (`jCustos-propagation-oidc`) map known codes and keep `599` and `0` without a typed view. Without the change the tests do not compile. |

### The session inventory is translatable (ER45)

| Area | Change |
|---|---|
| `SessionManagementView` (`jCustos-vaadin`) | Every text of the view now comes from the application's `I18NProvider` (for example `vaadin-i18n/translations_de.properties`), as the texts of `LoginView` have done since 00.84.20 and those of `LockoutManagementView` since 00.84.30: the heading, the explanation, the eight column headers, the caption of the Revoke button and the status names. A key without a translation shows the English text of 00.86.00, so an application without translations sees no change; the `/session-management` route of `jCustos-dx-vaadin` inherits the texts. The view follows `UI.setLocale`, the rows included. The locale hook sits on the heading, so the public type does not gain `LocaleChangeObserver`. Tenant, subject, the `SessionRef` reference, timestamps and version are data and are not translated. |
| Translation keys (new, experimental) | `SessionManagementView.KEY_TITLE` (`jcustos.sessions.title`), `KEY_DESCRIPTION`, `KEY_COLUMN_TENANT`, `KEY_COLUMN_SUBJECT`, `KEY_COLUMN_SESSION_ID`, `KEY_COLUMN_STATUS`, `KEY_COLUMN_CREATED_AT`, `KEY_COLUMN_LAST_ACTIVITY`, `KEY_COLUMN_VERSION`, `KEY_COLUMN_ACTION` (`jcustos.sessions.column.*`), `KEY_REVOKE` (`jcustos.sessions.revoke`) and `KEY_STATUS_PREFIX` (`jcustos.sessions.status.` followed by `active`, `expired` or `revoked`). None takes a parameter. The table of keys and fallbacks is in `docs/dx/5-minute-setup-vaadin.md`. |
| Tests | `SessionManagementViewBrowserlessTest` shows the German heading, explanation, headers, status names and Revoke caption over Vaadin's `DefaultI18NProvider` and the test bundles, the English fallback for every key the French bundle leaves out, the switch to German and back through `UI.setLocale` after the view is shown, and the documented key names; the existing English assertions now run under an explicit English UI. Without the change the tests do not compile. |

### The Vaadin sign-in no longer drops a held second factor (SC001, decision SC001-D1)

| Area | Change |
|---|---|
| `LoginContinuation.forAccount` (`jCustos-vaadin`, CWE-308, CWE-287) | An account that holds a second factor its merged security-key rule does not accept after the password is now refused with the new code `second-factor/held-factor-not-accepted` (`LoginContinuation.HELD_FACTOR_NOT_ACCEPTED`) instead of completing with the password alone (SC001-D1, option b). Typical cases: an account protected by TOTP or a synced passkey receives a role with a hardware requirement (`RoleSecurityKeyRule.required`), a tightened AAGUID allow list or a `DeviceBound` key class no longer recognises its key, or the merged rule is passwordless. Until now such an account answered `Complete`: its enrolled factor was silently switched off at the Vaadin sign-in, and every role without a requirement was usable with the password alone. `LoginView` audits the refusal as `LoginFailed` with `Login refused after the credential check: second-factor/held-factor-not-accepted`. `Complete` remains for a `DISABLED` rule and for an account that holds no second factor at all (the enrolment case); the roles with a requirement stay withheld then, as before. |
| `forAccount(rule, inventory, held, view)` (new, experimental) | The decision with every held factor passed in. The former `forAccount(rule, inventory, view)` is deprecated: it cannot tell the enrolment case from a held but unaccepted factor and now fails closed - an account without an accepted factor is refused, never let in. |
| `SecondFactorInventorySource.heldFactors(tenant, subject)` (new, experimental, `jCustos-core`) | Every second factor the account holds, whatever the rule accepts. `StoreSecondFactorInventorySource` counts the active keys of its RP ID of any key class and the TOTP credential. The `default` answers `HeldSecondFactors.assumedHeld()` (fail closed), so a source that only implements `inventoryOf` - a lambda, for instance - never lets an account fall back to the password. A `heldFactors` that throws or answers `null` refuses the login with `second-factor/undecidable`. `inventoryOf` and `SecondFactorInventory` are unchanged; role withholding, the requirement tracker, TOTP removal and the authorisation server keep their rule-filtered count. |
| `HeldSecondFactors` (new, experimental, `jCustos-core`) | Record of the active keys and the TOTP flag, with `none()`, `assumedHeld()` and `holdsAny()`. |
| Not part of this change | Asking for the held factor as an interim proof (option a of SC001-D1) would need TOTP and the key ceremony to accept factors a hardware rule refuses; it is not implemented. The expiry of the enrolment period at the sign-in is item SC004, the role hierarchy at the sign-in item SC094, the fresh password proof for key registration item SC049. |
| Tests | `LoginContinuationTest` drives the real evaluator and the real `StoreSecondFactorInventorySource` over in-memory stores with synthetic accounts: TOTP under `{USER, ADMIN}`, a synced passkey and a device-bound key of another model under `{USER, ADMIN}` and two keys under a passwordless rule are refused; an account without a factor still completes; the controls `{USER}` and `{USER, EDITOR}` still ask for TOTP; a lambda source, a throwing and a `null` `heldFactors` fail closed; the deprecated overload refuses. The table row `{ADMIN}, no key, TOTP`, which expected `Complete`, now expects the refusal. `LoginViewSecondFactorBrowserlessTest` signs carol (TOTP, `ADMIN` with a hardware requirement) in with the password alone: the application is not reached, no subject stays bound, no proof is recorded and `LoginFailed` names the code; dave (no factor, `ADMIN`) still signs in to enrol. `StoreSecondFactorInventorySourceTest` covers `heldFactors` and its fail-closed default. Without the change the tests do not compile; under the former decision the refusal cases answer `Complete`. |

### Only a person keeps a Vaadin session alive (SC018, decision SC018-D1)

| Area | Change |
|---|---|
| `SessionLifetimeListener` (`jCustos-vaadin`, CWE-613) | The idle timeout of the `SessionPolicy` now counts only signals that need a person: a navigation the browser starts (a page load or reload, a router link, back and forward, a client-side navigation - `NavigationTrigger` `PAGE_LOAD`, `REFRESH`, `ROUTER_LINK`, `HISTORY`, `CLIENT_SIDE`), user input in a UI - `pointerdown`, `keydown` and `input` on the UI's root element (`body`), trusted events only (`event.isTrusted`), throttled to one message every 30 seconds, also while a modal dialog makes the rest of the UI inert - and the new hook below. No request counts merely by arriving, over XHR or over the push channel. Until 00.86.00 every UIDL message other than the poll itself counted: the `confirmUpdate` acknowledgement a `Grid`, `TreeGrid`, `ComboBox` or `VirtualList` sends after a data refresh, triggered by a poll or by a push, kept an unattended session open until its absolute lifetime. A navigation the server starts - `UI.navigate`, a forward or reroute, an error view, `UI.refreshCurrentRoute` - is checked but no longer counts: from a poll listener or from `ui.access`, as in a kiosk dashboard that rotates between views, it kept the session alive; a `UI.navigate` behind a click or a key press is already counted by that input. One exception remains: `Page.reload()` or `Page.setLocation(...)` from server code makes the browser load the page, which cannot be told apart from a reload by the user and counts. The mouse wheel does not count (SC018-D1). The absolute lifetime, the revocation check and every other check of the listener are unchanged. |
| `SessionLifetimeListener.recordUserActivity(VaadinSession)` (new, experimental) | Records user activity for input that does not bubble to `body` (a component that stops propagation, a custom client channel). Requires the session lock (`IllegalStateException` otherwise) and returns `false` without stamping anything when no subject is bound, no lifetime listener is registered or the session is already due to end - it never revives an ending session. |
| `SessionManagementView` | The documentation of the auto-refresh now states that a refresh by poll or push no longer extends the administrator's session. |
| Tests | `AutomaticMessagesPipelineTest` drives the real Vaadin request pipeline (`RequestPipeline`, strict lock checking) with a real `Grid`: a refresh by poll and the acknowledgement over XHR, a refresh by push acknowledged over XHR and over the WebSocket path, all past the idle timeout, end the session; trusted input of each kind keeps it alive, untrusted input does not; input in a real modal `Dialog` counts while the view behind it stays inert; `recordUserActivity` requires the lock and extends, and rejects `null`. `SessionLifetimePipelineTest` now interacts through input, and `pushMessage_withoutInput_isNoActivity` replaces the former expectation that a push message counts. `SessionLifetimeListenerTest` checks every `NavigationTrigger`: a router link past half the idle timeout extends the session, a `UI.navigate` or a forward does not, and a server-side navigation past the idle timeout still ends it; `AutomaticMessagesPipelineTest.serverNavigationFromPoll_isNoActivity` rotates a view by `UI.navigate` from a real poll listener until the idle timeout ends the session. Without the change seven of the nine new tests and `pushMessage_withoutInput_isNoActivity` fail. |

### The security version is bound at the password step (SC020, decision SC020-D1)

| Area | Change |
|---|---|
| `SecondFactorLogin` (`jCustos-vaadin`, CWE-367, CWE-613) | `begin` reads the security version of the account when its password was verified and keeps it with the pending login; `complete` reads it again. A password reset, a lockout, a revoked role or any other raise of the version while the second factor is pending now refuses the completion with `second-factor/credential-changed` (`SecondFactorLogin.CREDENTIAL_CHANGED`): nothing is bound, the session id does not rotate, no proof is recorded, `SecondFactorFailedAfterPassword` names the code, and the pending login is used up. A version store that fails at `begin` or `complete`, or a pending login without a version while a store is configured, refuses with `second-factor/version-unavailable` (`VERSION_UNAVAILABLE`). Until 00.86.00 the snapshot was taken only at the completion, so the change was absorbed into the new session and the drift check never ended it. Without a version store nothing changes. |
| `LoginSessionRotation.afterLogin(hook, expected)` (new, experimental) | Records `expected` - the version read when the credential was verified - as the session's snapshot instead of reading the store at the rotation, so a raise between the check and the rotation is drift the first request of the session finds. `afterLogin(hook)` keeps its behaviour. `securityVersionOfBoundSubject()` (new, experimental) reads the version of the bound subject. |
| `LoginView` | Reads the version as soon as `checkCredentials()` has bound the subject and passes it on to the second factor or to the rotation. The new experimental hook `versionKeyOf(username)` (default: empty) lets an application name the key before the check; the view then reads the version before the check as well and refuses the login with `login/credential-changed` (`LoginView.CREDENTIAL_CHANGED`) when it rose during the check, and with `login/version-key-mismatch` when the key named before the check is not the one of the bound subject (SC020-D1). |
| `SecondFactorView` | New hook `refreshBoundSubject()` (default `true`) after a completed login; an answer of `false` or an exception ends the session (`SessionInvalidated` with `SubjectRefreshRefused`) and calls `reactOnSecondFactorRefused` with `second-factor/subject-refresh-refused` instead of entering the application. |
| `AbstractOAuth2CallbackView` (`jCustos-oauth2-vaadin`), `SecurityKeyLoginSupport` (`jCustos-webauthn-vaadin`) | Read the version right after binding the subject and pass it to `afterLogin`, so every login path records the version of its own proof. |
| Not part of this change | Dropping pending second-factor logins in the credential-change listener (step 7 of the finding) is not implemented: the completion check covers the case. A pending login stored by 00.86.00 holds no version and is refused once after the upgrade when a version store is configured. |
| Tests | `SecondFactorLoginVersionBindingBrowserlessTest` drives the real `SecondFactorLogin` with the real `InMemoryJCustosVersionStore`, `RevokingCredentialChangeListener`, `VersionBumpingRoleAssignmentStore` and `JCustosVersionEnforcer`: a password reset and a revoked role while pending refuse the completion, a store that fails at `begin` or `complete` (a JDK proxy) and a store registered after `begin` refuse, and without a change the snapshot is the version of `begin` and a later reset is drift. `LoginViewSecondFactorBrowserlessTest` covers the raise right after the check, the reset while pending through the real views and the refused subject refresh; `LoginViewJCustosVersionCaptureTest` covers the snapshot of the check and the `versionKeyOf` hook. `TotpSecondFactorBrowserlessTest` runs the case end to end with the real `TotpVerificationService`: a password reset through `RevokingCredentialChangeListener` between the password step and a valid code refuses the login with `second-factor/credential-changed`, nothing is bound and no TOTP proof is recorded; without a change the snapshot is the version of the password step. `OAuth2CallbackSessionRotationTest` raises the version after `onTokens` bound the subject, during the rotation: the first navigation of the new session ends with `SessionStale` through the real `JCustosVersionEnforcerListener` and reaches the error target. `SecurityKeyLoginSupportBrowserlessTest` shows the same for the passkey sign-in: the snapshot is the version of the key proof, and a raise during the rotation is drift. Without the change twelve of these tests fail, and the OAuth2 and passkey drift tests fail when the callback or the key login passes no version to `afterLogin`. In the hardening demo, `LoginRaceBrowserlessTest.revokeBeforeTheSnapshot` (SB40) now expects the secure outcome: a role revoked between binding and rotation is drift, the session ends with `SessionStale`, where it used to stay open with the re-read record. |

### Session management stays within the administrator's tenant (SC019 with SL216, decision SC019-D1)

| Area | Change |
|---|---|
| `SessionManagementView` (`jCustos-vaadin`, CWE-639, CWE-668) | Every constructor without a scope now limits the view to `SessionManagementScope.currentTenant()`, the tenant the registered `SubjectIdResolver` names for the signed-in administrator: the grid lists `SessionStore.findByTenant(tenant)`, and `revokeIfAllowed` re-reads the record from the store and refuses it - callback not run, `AccessDenied` with `session-management:tenant-mismatch` (`REASON_TENANT_MISMATCH`) - when the stored record is missing or belongs to another tenant. When no tenant can be resolved the grid stays empty, a notice says so and every revoke is refused. Until 00.86.00 an administrator whose role was granted in one tenant saw and revoked the sessions of every tenant. The grid lists at most `MAX_LISTED_SESSIONS` (500) records, with a notice when more exist; it sorts before it cuts (`LISTING_ORDER`, new, experimental): `ACTIVE` first, then `EXPIRED`, then `REVOKED`, each newest first. A store lists the oldest record first and keeps terminal records for its retention, so the newest live sessions - the ones to revoke during an incident - stay listed and revocable. A refused revoke is now audited under the acting administrator (SL216); `AccessDenied` has no field for the target session, so its reference goes to the WARN line. |
| `SessionManagementScope` (new, experimental) | `currentTenant()`, `allTenants()` for an operator who manages every tenant, and `of(lookup)` for an application's own tenant lookup (an empty answer, `null` or an exception count as no tenant). New four-argument constructor `SessionManagementView(store, revoke, requirement, scope)`; `scope()` returns it. |
| New texts (experimental) | `KEY_DESCRIPTION_TENANT` (`jcustos.sessions.description.tenant`, the explanation of the default scope), `KEY_TENANT_UNRESOLVED` and `KEY_TRUNCATED` (one parameter); `KEY_DESCRIPTION` is now the explanation of a view over every tenant. |
| `SessionStore.findByTenant(TenantId)` (new, experimental, `jCustos-core`) | The records of one tenant; the default filters `findAll()`. `InMemorySessionStore`, `SweepingSessionStore` (swept like `findAll`) and `EclipseStoreSessionStore` override it; `SessionStoreContract` checks it with `findByTenantReturnsOnlyThatTenant`. |
| `jCustos-dx-vaadin` | `sessionManagementView(requirement, scope)` (new, experimental); `sessionManagementView(requirement)` publishes `currentTenant()`. `SessionManagementContext` carries the scope (`publish` and `requireCompatible` overloads, `scope()`, reset with the rest; a second bootstrap with another scope is refused as in ER43). `SessionManagementAccess` refuses the navigation with `session-management:tenant-unresolved` when the scope is a tenant scope and the tenant cannot be resolved. `allTenants()` is reported as the WARNING `session-management-view-all-tenants`. The Javadoc of `SessionManagementRoute` no longer says that Revoke removes the record; it marks it `REVOKED`. |
| Demos and skill template | The `SessionsView` of the four Vaadin demos and of the `jcustos-vaadin` skill template pass the scope explicitly and describe Revoke correctly. |
| Not part of this change | The sibling `LockoutManagementView` (step 7 of the finding) still lists and unlocks the lockouts of every tenant; it depends on SC008 (lockout counters without a tenant) and stays open as item SC019-F1 (`200d139f`). The diagnostic for a resolver that maps to several tenants while the scope is `allTenants()` reports the explicit choice only. |
| Tests | `SessionManagementViewTenantScopeTest` (real `InMemorySessionStore`, a real `SubjectIdResolver` with two tenants, the Vaadin subject store): the acme administrator sees the two acme rows and no beta row, revoking the beta record is refused and audited, an acme record is revoked, a grid row whose stored record moved to beta is refused, a missing record is refused, `allTenants()` lists and revokes all three, an unresolvable tenant shows an empty grid and refuses, an own lookup is honoured and a throwing one fails closed, the grid is capped, a recent `ACTIVE` record that the store lists behind 600 terminal ones is the first row and is revoked by its Revoke button, a sweeping store answers per tenant, the scope survives serialisation. `SessionManagementTenantScopeBrowserlessTest` drives the real bootstrap and `/session-management`: two rows, the Revoke click ends the acme session only, `allTenants()` shows three rows and the warning, an unresolvable tenant refuses the navigation. `SessionManagementAccessTest` covers the new refusal, `allTenants()` and the scope conflict. The existing view tests now sign an administrator in, as on a route. With the tenant handling switched off ten of these tests fail. |

### Credential changes are revoked in the tenant of the account (SC002, decision SC002-D1)

| Area | Change |
|---|---|
| `CredentialChangeListener` (`jCustos-core`, CWE-613, CWE-668) | New `default` method `credentialChanged(TenantId, username, cause, at)` (experimental). The services that take the tenant per call - `TotpAdministration.reset`, `TotpEnrolmentService.remove` and the replacement of a TOTP credential, `DefaultSecurityKeyAdministration.resetKeys` and `removeKey`, the owner's key removal in `DefaultSecurityKeyAccountService` and `EnrolmentLinkRedemption.redeem` - now report the change with the tenant of the account. Until 00.86.00 the listener received no tenant, so `RevokingCredentialChangeListener` raised the security version and revoked the tokens of its builder tenant (by default `TenantId.DEFAULT`) - for an account of any other tenant the sessions and tokens obtained with the old factor stayed valid. The `default` passes the change on to the three-argument method and warns once per listener class for a tenant other than `DEFAULT` (`credential/change-tenant-ignored`). New `noop()` and `composite(...)` (experimental). |
| `RevokingCredentialChangeListener` | Raises the version of `(tenant of the change, subject)` and revokes the tokens of that tenant: with a service registered for the tenant (`Builder.refreshTokens(TenantId, TokenService)`, `rememberMe(TenantId, StoreBackedRememberMeService)`, new), otherwise with the general service through its store; services registered per tenant, none for the tenant of the change and no general one is a failed step (`failClosed()` throws; `resetKeys` and the emergency redemption answer `Unavailable`). `subjectResolver(BiFunction<TenantId, String, SubjectId>)` (new) resolves the subject per tenant. The builder tenant applies only to the calls without a tenant (password and account-lifecycle services), which are unchanged. |
| `TokenService`, `StoreBackedRememberMeService` | `revokeAll(TenantId, SubjectId)` and `tenant()` (new, experimental). |
| `withUsernameResolver(BiFunction<TenantId, SubjectId, String>)` | New on the four services above, so the user name of the change can depend on the tenant. |
| Docs and demo | `FEATURES.md`, the account-takeover playbook, the two DX guides and the `TotpAdministrationView` Javadoc describe the tenant; `DemoRestServer` combines its listeners with `composite`. |
| Tests | `SecondFactorChangeTenantTest` (11) and `TotpChangeTenantTest` (3) drive the real services, the real `RevokingCredentialChangeListener`, `InMemoryJCustosVersionStore`, `TokenService` over `InMemoryRefreshTokenStore` and the remember-me service with two tenants and synthetic accounts: a reset, a removal, a replacement and a link redemption in `acme` raise the version and revoke the tokens in `acme` and leave `DEFAULT` untouched; a listener without a service for the tenant fails closed; a three-argument listener receives the change and is warned about once. `DefaultSecurityKeyAdministrationTest`, `EmergencyLinkRedemptionTest` and `EnrolmentLinkRedemptionTest` gained the tenant cases. Without the change the new tests do not compile. |

### An unverifiable emergency PUK is no longer counted as a wrong one (SC003, decisions SC003-D1 and SC003-D2)

| Area | Change |
|---|---|
| `EmergencyPukHasher.check(SecretValue, Optional<String>)` (new, experimental, `jCustos-core`, CWE-703, CWE-645) | Returns the sealed `PukCheck` (new, experimental): `Match`, `Mismatch` or `Unverifiable(reason, pepperKeyId)`. A stored hash the current password pipeline cannot verify - unknown pepper key, retired algorithm or provider, a newer policy version, unsupported format or parameters, a decode or provider error - is `Unverifiable` with its `InternalAuditEventType`; an empty stored value stays `Mismatch`, a foreign envelope is `Unverifiable(DECODE_ERROR)`. Until 00.86.00 `matches` answered `false` for all of them, so every emergency attempt after a pepper rotation or an algorithm retirement counted as a wrong PUK and locked the host out for 24 hours although the right PUK was typed. `matches` is deprecated. |
| `EmergencyAccessService` (`jCustos-admin-cli`) | `Unverifiable` refuses the attempt with the new `EmergencyAccessError.PukUnverifiable(reason, pepperKeyId)` (code `emergency/puk-unverifiable`) and the audit reason `EmergencyAccessRejected.Reason.PUK_UNVERIFIABLE`, logs a WARN with tenant, type and pepper key id, and counts no failure. A wrong PUK still counts and locks out as before; a right one issues the link as before. |
| `JCustosAdminCli` | The refusal names the reason and the pepper key and points to "PUK lost" in the operations guide; exit code 5 (`EXIT_UNAVAILABLE`). |
| Docs | `docs/operations/second-factors.md`: exit code 5 also for `emergency/puk-unverifiable`, the steps for it, "PUK lost" extended (remove the counter lines as well when the host is already locked out, SC003-D1), and a new paragraph "Before a pepper key or an algorithm is retired". The playbooks `pepper-compromise.md` and `algorithm-compromise.md` name the PUK in their steps and checklists. `FEATURES.md` rows of the hasher, the service and the CLI. |
| Not part of this change | A start check that reports an unverifiable PUK before the emergency (SC003-D2) is recommended as an item of its own. The sibling in `DefaultRecoveryCodeService` - a recovery code the pipeline can no longer verify counts as a failure on `SignInPath.RECOVERY_CODE` - is not changed here; the playbooks already tell holders to regenerate their codes. |
| Tests | `EmergencyPukHasherTest` (7 new) tells match, mismatch and nothing stored apart, and checks a removed pepper key and a lowered maximum against a second real pipeline, a foreign or broken envelope, a wrong PUK under a rotated pepper (still unverifiable), a shed check and the whitelist of unverifiable reasons. `EmergencyAccessServiceUnverifiablePukTest` (6, new) runs the real service with three real pipelines and the real stores: six attempts against an unverifiable hash count no failure and never lock out, each is audited `PUK_UNVERIFIABLE`; the controls - a wrong PUK locks out, a right PUK issues the link - pass unchanged. With the whitelist of unverifiable reasons switched off three of the six service tests fail. |

### The enrolment period ends the password window of the first enrolment (SC004, decision SC004-D1)

| Area | Change |
|---|---|
| `DefaultWebAuthnCeremonyService.startRegistration` (`jCustos-webauthn`, CWE-287, CWE-841) | Under a required rule a `REGISTRATION` from a session of an account whose status is `EnrolmentOverdue` - the enrolment period has ended, or no deadline was recorded - opens only with a fresh `SECURITY_KEY` proof of the session (or a `TOTP` proof where the rule accepts TOTP). Otherwise it is refused with the new `CeremonyError.EnrolmentPeriodEnded` (`webauthn/enrolment-period-ended`) and `SecurityKeyRequirementUnmet(ENROLMENT_OVERDUE)` is published. Until 00.86.00 the deadline changed only the reason of the withheld roles: a session that proved only the password registered the first key of a privileged account at any time after the period. An `ENROLMENT` through an enrolment link is not affected and is the way for an account with nothing enrolled. The status comes from the new `Builder.enrolmentStatus(SecurityKeyPolicyEvaluator)`, otherwise from the evaluator of `SecurityKeyRules.of(...)`, otherwise from an empty policy (fail closed). A store failure answers `Unavailable`. |
| `FreshProofCheck` (`jCustos-webauthn`) | New `default` method `hasFreshProof(tenant, subject, binding, maxAge, now, Set<ProofMethod> accepted)` (experimental); `fromAssuranceStore` implements it, the `default` of an own implementation answers `false` (fail closed). |
| `AccountKeyStatus.EnrolmentOverdue(active, minimum)` (`jCustos-core`) | The record now carries the compliant keys and the minimum; `nothingEnrolled()` is `active == 0`. `DefaultSecurityKeyPolicyEvaluator.statusOf` fills them. The no-argument constructor is deprecated and means `(0, 1)`. |
| `AccountKeys` | `mayAddKeys()` is `false` for an overdue account with nothing enrolled; `overdueWithKeys()` (new, experimental) names the replacement case of Architecture 5.6. The panel and the REST field `mayAddKeys` follow. |
| `TotpEnrolmentService.withEnrolmentStatus(SecurityKeyAccountService)` (new, experimental) | With a status source the first TOTP enrolment of an account without any second factor is refused after the period (`NotAllowedForAccount`, audited `TotpEnrolmentRejected` with the new reason `ENROLMENT_OVERDUE`); a failing source answers `Unavailable`. Without a status source the behaviour is unchanged - harmless only with the default `OtherSecondFactors.assumed()`. |
| `LoginContinuation.forAccount(evaluator, inventorySource, accountStateStore, rpId, clock, tenant, subject, roles, view)` (new, experimental, `jCustos-vaadin`) | Reads the deadline and refuses an account without any second factor under a required rule once its period has ended or when no deadline is recorded, with `webauthn/enrolment-overdue` (`LoginContinuation.ENROLMENT_OVERDUE`; SC004-D1, option a). During the period it still completes, and an account with an accepted factor is asked for it as before. The variants without the account states cannot tell the period and keep completing. The Javadoc of `RoleWithholding.accountStatus` describes the reaction. |
| `SecurityKeyManagementPanel` (`jCustos-webauthn-vaadin`) | **Add** is disabled for an overdue account with nothing enrolled (text `jcustos.webauthn.keys.overdue`); an overdue account with some keys sees the new text `jcustos.webauthn.keys.overdue-with-keys` (`KEY_OVERDUE_WITH_KEYS`, two parameters) and is asked to confirm with one of its keys when the service answers `EnrolmentPeriodEnded`. |
| `WebAuthnRestHandler`, `AccountEndpoints` (`jCustos-webauthn-rest`) | `EnrolmentPeriodEnded` answers `403 webauthn/enrolment-period-ended`; the `standing` `ENROLMENT_OVERDUE` carries `active` and `minimum`. |
| Docs | `FEATURES.md`, both DX guides (TOTP wiring with `withEnrolmentStatus`, the login helper, the REST status, the text table), the `jcustos-vaadin` skill guide, `README.md` and the architecture (5.1). |
| Tests | `OverdueRegistrationGateTest` (9, new; real ceremony service, real in-memory stores and assurance store): a password-only session is refused after the period and without a deadline, the period still opens it, a rule without a requirement and an enrolment link are not affected, the replacement with one key needs a key proof, a TOTP rule accepts a TOTP proof but not a recovery code, a stale key proof is refused, and an application rule without an evaluator fails closed. `TotpOverdueEnrolmentTest` (6, new) runs `TotpEnrolmentService` with `DefaultSecurityKeyAccountService` over the in-memory stores. `DefaultSecurityKeyAccountServiceTest.OverdueSelfService` (4) covers `mayAddKeys` and `overdueWithKeys`. `SecurityKeyManagementPanelBrowserlessTest` (3 new) shows the disabled button, the replacement text and the key proof. `WebAuthnRestOverdueRegistrationHttpTest` (4, new) runs the handler on a loopback JDK `HttpServer`: `403 webauthn/enrolment-period-ended` and `"mayAddKeys":false` beside `ENROLMENT_OVERDUE`. `LoginContinuationTest` (6 new) covers the login refusal, the period, the replacement case and a failing store. With the gate of the ceremony service switched off six of the nine gate tests fail, with the TOTP gate three of six, with the login refusal two of six. |

### The emergency PUK is never read with the terminal's echo on (SC005)

| Area | Change |
|---|---|
| `PukReader.terminal()` (`jCustos-admin-cli`, CWE-549, CWE-200) | Without a console the reader now answers `PukReader.NO_TERMINAL` ("no terminal for a hidden prompt: ...") and reads nothing. Under JDK 26 `System.console()` is `null` as soon as standard output is redirected (`| tee emergency.txt`, `> grant.txt`), although the operator still types on the terminal; until 00.86.00 the reader then fell back to one line of standard input with the terminal's echo on, so the emergency PUK appeared in plain text on the screen, in the scrollback and in tmux, `script` or SSH session recordings - and stayed valid whenever the command ended before the PUK was replaced (wrong account name, attempt limit, malformed PUK, store unavailable). |
| `PukReader.terminalOrStandardInput()` (new, experimental) | The console without echo when there is one, otherwise one line of standard input after the notice `PukReader.NOT_HIDDEN_NOTICE` on standard error - for automated runs that pipe the PUK in. |
| `JCustosAdminCli` | New option `--puk-input terminal\|stdin` of `emergency-enrolment` (default `terminal`). `emergency-enrolment` without a console refuses with exit code 2 before anything is checked or counted. A `--puk-input` value other than `terminal` or `stdin` is refused like `--puk` - without echoing the value, which may be the PUK itself - and `--puk-input` is refused for `emergency-puk-setup`. When the new PUK goes to a standard output that is no terminal, the command points to `--puk-output file` on standard error. New constructor and `launch(...)` variant with a second reader for `--puk-input stdin` (experimental); `main` wires `terminal()` and `terminalOrStandardInput()`. The existing constructor and `launch(...)` read with the one given reader whatever `--puk-input` says. |
| `demo-rest` CLI (`CliCommandLoop`) | The warning "(input will be visible)" for secrets typed without a console goes to standard error instead of standard output, where a redirection hid it from the operator; new constructor with a prompt stream. |
| Docs | `docs/operations/second-factors.md`: do not redirect standard output, keep the new PUK with `--puk-output file`, `--puk-input stdin` only for automated runs, exit code 2 for the refusal; `FEATURES.md` row of the CLI. |
| Tests | `PukReaderTest` (3, new) refuses without a console and leaves standard input untouched, and reads with `stdin` allowed after the notice. `PukReaderPtyTest` (2, new; Linux and macOS, skipped without `python3`) runs the real `JCustosAdminCli.main` in a child JVM on a pseudo-terminal: with standard output redirected to a file the transcript of the terminal never contains the typed PUK and the exit code is 2; without the redirection the PUK is read without echo and reaches the service. `JCustosAdminCliTest` (5 new): `--puk-input` never carries the PUK, only for the enrolment, the refusal without a console counts nothing, a piped PUK with `--puk-input stdin` issues the link, the hint on a redirected output. `EmergencyAccessOperationsManualTest` holds the guide to the option and the warning; `CliCommandLoopSecretPromptTest` (`demo-rest`, new) runs the demo CLI against a loopback JDK `HttpServer`. With the old fallback restored, four of the reader and CLI tests fail. |

### The dummy path asks the pepper source too (SC006, decision SC006-D1)

| Area | Change |
|---|---|
| `DefaultPasswordHashingService` (`jCustos-core`, CWE-204, CWE-203, CWE-208) | With an active pepper key every dummy run - `verifyAgainstNothing`, a stored hash rejected before the KDF (damaged envelope, unknown provider, parameters outside the policy, newer policy version) and a stored hash whose pepper key the source does not hold - lets the pepper source compute one tag, as a real verification of a peppered hash does. During an outage of the source (`PepperMacFailure.UNAVAILABLE` or an exception of the source) every one of them now answers `TEMPORARILY_UNAVAILABLE` / `VERIFICATION_FAILED_PEPPER_UNAVAILABLE`. Until 00.86.00 only an existing account did, while an unknown name answered `INVALID_CREDENTIALS`: on a PKCS#11 token in store mode, a network HSM or a KMS every login attempt during an outage told whether the name existed, and the lockout counted only the attempts against unknown names; with a slow source an existing account also answered later by the round trip. A stored hash without a pepper key, verified while a pepper is active, is followed by one discarded tag of the active key, so it answers alike as well (SC006-D1, option a). Without an active pepper key nothing changes. |
| `DummyVerificationService.runDummyKdf(password, context, Optional<PepperReference>)` (new `default` method, experimental) | Hands the dummy run the reference of the active pepper key; `DefaultDummyVerificationService` applies it to the KDF output and lets `PepperUnavailableException` through. The default calls the two-argument method; for such an implementation the pipeline requests the tag itself, so own dummy services keep the dependency on the source without a change. |
| `VerificationCostFloor.calibrate(..., Optional<PepperReference>)` and the variant with clock and pacer (new, experimental) | The pipeline calibrates the floor with the active pepper key, so the floor covers the KDF plus the round trip of the source (`1 + CALIBRATION_RUNS` tags per accepted provider at construction). A source that cannot compute the tag at start-up is measured without the pepper and reported as `credential/verification-floor-pepper-uncalibrated` at WARN, instead of skipping the provider. The WARN `credential/verification-floor-exceeded` names a slow pepper source as a possible cause. The existing signatures calibrate without a pepper, as before. |
| Callers | `ConstantCostCredentialCheck`, `RecoveryCodeFormat.absorbUnknown`, `EmergencyPukHasher.check` and the login flows need no change: an unknown account, selector or missing PUK now throws `CredentialVerificationUnavailableException` during an outage, like a known one, and is not counted. |
| Docs | Javadoc of `PasswordHashingService.verifyAgainstNothing`, `ConstantCostCredentialCheck`, `DefaultPasswordHashingService`, `DummyVerificationService` and `VerificationCostFloor`; `docs/security/credentials/standards/pkcs11-hsm-pepper-key.md` ("Token unreachable": same answer for unknown accounts, one tag per login attempt, the floor includes the round trip), `gaps.md` (JS-SEC-009 residual), `FEATURES.md`. |
| Tests | `PepperOutageAccountOracleTest` (9, new; real PBKDF2 and `InMemoryPepperService` behind an outage switch): a known and an unknown account answer alike during an outage of either kind, also through `ConstantCostCredentialCheck` and `CredentialVerificationUnavailableException`; a damaged hash, a hash with an unknown key and a missing hash answer alike; the dummy path asks exactly one tag and none without a pepper; a dummy service with only the old method still depends on the source; a hash without a pepper answers alike (SC006-D1); the floor calibrated on a test clock grows by the round trip plus ten per cent; the pipeline calibrates with the active key; an unavailable source at start-up still yields a floor. `SoftHsmPkcs11PepperTest` checks the unknown account against a real PKCS#11 token after the logout. `PepperRoundTripTimingTest` (opt-in, `-Djcustos.timing=true`) measures it on the wall clock with a 60 ms round trip. With the old dummy path restored, seven of the nine new tests, the SoftHSM test and the timing test fail. |

### API keys end with the account (SC007, decisions SC007-D1 and SC007-D2)

| Area | Change |
|---|---|
| `ApiKeyAuthenticationService` (`jCustos-core`, CWE-613, CWE-285) | New `withSignInGate(SubjectSignInGate)` and `checksAccountState()` (experimental), as on `TokenService`. With `new CredentialStatusSignInGate(credentialStore)` every use of a key asks the account: a key of a disabled, locked or compromised account - and, until the account is active again, of one in `MUST_CHANGE` or `RESET_PENDING` (SC007-D1, option a) - is denied with the new `ApiKeyDenied` reason `AccountInactive` (`REASON_ACCOUNT_INACTIVE`), without revoking it. A credential store that cannot be read refuses the key without that audit reason (RF04). Without a gate the record alone decides, as before; until 00.86.00 a key without an expiry of a closed account authenticated for good. |
| `RevokingCredentialChangeListener` | New step `Builder.apiKeys(ApiKeyStore)` and `apiKeys(ApiKeyStore, Set<Cause>)`, accessor `revokesApiKeys()`, constant `DEFAULT_API_KEY_CAUSES`: after `ACCOUNT_DISABLED`, `ACCOUNT_LOCKED` and `ACCOUNT_COMPROMISED` (SC007-D2, option a; the overload adds further causes) every key of `ApiKeyStore.listBySubject(tenant of the change, subject)` that is not revoked is revoked. The step counts in the "revoked nothing" diagnosis and fails closed with the step `api-key` named. |
| `jCustos-dx` | New WARNING `dx/api-keys-without-account-check` (advisory) for `.apiKeys(service)` without a sign-in gate. |
| `demo-rest` | The API-key service is gated by `CredentialStatusSignInGate`, the shipped listener revokes the keys the account holds; the demo's own listener keeps only the keys the account issued for other subjects. A key whose account is gone is now refused by the gate (`AccountInactive`) before the resolver's `SubjectRemoved` check, which stays as a second line (`DemoApiKeyRevocationTest`). |
| Docs | `docs/security/credentials/playbooks/account-takeover.md` (pre-conditions, wiring table, checks, revoking by hand, checklist), `FEATURES.md`, `README.md`, the skills `jcustos-rest` and `jcustos-rest-hardening`, Javadoc of `SignInPath` and `SubjectSignInGate`. |
| Tests | `ApiKeyAccountShutdownTest` (12, new; real credential, API-key and version stores): the gate denies a key of a `DISABLED`, `LOCKED` or `COMPROMISED` account without revoking it; the listener step revokes the keys for each of the three; `MassCredentialStatusChange` revokes the keys of both accounts; an unreadable credential store refuses without `AccountInactive` and revokes nothing; `MUST_CHANGE` and `RESET_PENDING` revoke nothing and deny until `ACTIVE`; a password change keeps the keys by default and revokes them with the cause configured; the diagnosis counts the step and a failing key store fails closed. `DirectServiceBootstrapTest` (+1) and `FindingCodeGateTableTest` cover the new finding. |

### Two-factor counters are kept per tenant (SC008, decision SC008-D1)

| Area | Change |
|---|---|
| `LoginAttemptContext` (`jCustos-core`, CWE-307, CWE-639) | New component `tenant` (last; `null` becomes `TenantId.DEFAULT`), the four-argument constructor and `now(username, address, session)` stay and use `TenantId.DEFAULT`; new `now(TenantId, ...)` and `withTenant(TenantId)` (experimental). |
| `SignInPathPolicies` | Every call sets the tenant of the account into the context before the policy counts it, so the counters of the security key, TOTP, recovery code and enrolment link paths are keyed on tenant, user name and address. Until 00.86.00 the tenant reached only the sign-in gate: a success of `alice` in one tenant cleared the failures of `alice` in another, and five failures of `admin` in one tenant locked `admin` in every other. Two different tenants in argument and context (neither the default) are refused with `IllegalArgumentException`; the services answer `Unavailable`. New `peek(path, context, tenant)`, `recordFailure(path, context, tenant, reason)`, `abandonAttempt(path, context, tenant)` and `keyedContext(context, tenant)` (experimental). |
| `InMemoryLoginAttemptPolicy` | User-name and (user, address) counters keyed on tenant records; the tenant text bounded at the new `MAX_TENANT_KEY_LENGTH` (256, digest key beyond). The address counter stays shared by all tenants. `LockoutInfo` reports the tenant of the key (address lockouts `default`); `lockoutOf` and `unlock` act in the tenant given. |
| `StoreBackedLoginAttemptPolicy` | Tuple and account keys carry the context tenant (a default context keeps the constructor tenant; the address key stays on the constructor tenant). A policy built for `TenantId.DEFAULT` serves every tenant, a policy built for another tenant refuses a context of a third tenant before it writes a key (SC008-D1, option a). `LoginAttemptKey` and persisted keys are unchanged. `LoginAttemptAdministrationTest` now checks the `ForeignTenant` refusal with a policy bound to a tenant and, for a default policy, that an unlock in another tenant lifts nothing. |
| Services and adapters | `TotpVerificationService`, `TotpEnrolmentService`, `DefaultRecoveryCodeService`, `EnrolmentLinkRedemption` and `DefaultWebAuthnCeremonyService` key every count of an attempt on the account's tenant. New `TotpVerificationService.lockout(TenantId, LoginAttemptContext)`; `lockout(LoginAttemptContext)` is deprecated. `TotpRestHandler` and `TotpStepUpForm` ask with the tenant. |
| Docs | Javadoc of `LoginAttemptPolicy` (tenant rule for own policies), `LoginAttemptContext`, `LockoutInfo` and both policies; `FEATURES.md`; `docs/operations/second-factors.md` ("Counters of several tenants"); `docs/security/deployment/cluster.md`. |
| Tests | `SignInPathPoliciesTenantIsolationTest` (11, new; parametrised over the in-memory and the store-backed policy): a success in `evil` leaves the four failures of `alice@acme` and the fifth locks; five failures of `admin@evil` leave `admin@acme` admitted, the administration lists and lifts per tenant; `(a/b, c)` and `(a, b/c)` do not collide; the default tenant is unchanged; a 10 000-character tenant stays within the key bound; a policy bound to `acme` refuses `evil` and writes nothing; argument and context mismatch is refused. `TotpTenantIsolationTest` (4, new; real enrolment and verification services): rounds of four wrong codes for `alice@acme` and one valid code for `alice@evil` end in `Throttled` on the sixth try; five failures of `admin@evil` leave `admin@acme` signing in, `lockout(tenant, ...)` answers per tenant; one tenant still locks after five; a mismatching context is `Unavailable`. |

### A TOTP reset revokes the holder's sessions and step-ups (SC009, decisions SC009-D1 and SC009-D2)

| Area | Change |
|---|---|
| `TotpAdministration` (`jCustos-core`, CWE-613, CWE-287) | `reset` now requires a change listener (`withChangeListener(...)`); without one it answers `Unavailable` and changes nothing, logging `totp/admin-unavailable`. The revocation runs after the removal and before the success: a failing listener or a failing removal of the holder's step-up assurances (`StepUpService.removeAllFor`) answers `Unavailable` and logs ERROR `totp/admin-reset-incomplete` - the credential stays removed, a repeat revokes again. A reset that finds nothing to remove still publishes `TotpReset` and tells the listener before it answers `NotEnrolled` (SC009-D1, option a), so a repeat after a failed revocation finishes it. New `revokesSessions()`; a `RevokingCredentialChangeListener` that does not fail closed or ends no sessions is logged as INFO `totp/admin-reset-not-fail-closed`. Until 00.86.00 the reset ended neither the sessions nor the step-up assurances of the holder, so an attacker who had enrolled the factor kept the session he took over. |
| `TotpEnrolmentService` | The holder's removal answers `Unavailable` with ERROR `totp/removal-incomplete` when the listener fails; the credential stays removed (SC009-D2, option b). A failing listener after a replacement is logged as ERROR `totp/replacement-revocation-failed`, the replacement stays successful. |
| `TotpRestHandler`, `TotpAdministrationView` | Log WARN `totp/admin-reset-unavailable` at build time when the administration does not revoke sessions; the reset of such an administration answers `503` (REST) or the "cannot be reset at the moment" message (Vaadin). |
| Docs | Javadoc of `TotpAdministration`, `TotpEnrolmentService`, `RevokingCredentialChangeListener` and `StepUpService.removeAllFor`; `docs/dx/5-minute-setup-rest.md` and `5-minute-setup-vaadin.md` wire the listener; `FEATURES.md`, `README.md`, `asvs-v2-mapping.md` (2.8.6). |
| Tests | `TotpAdministrationRevocationTest` (8, new; real stores, a fail-closed listener over a version store, JDK proxies for the failing parts): no listener refuses; a blank user name refuses; a failing version store answers `Unavailable` and the repeat answers `NotEnrolled` and revokes; a throwing listener and a failing assurance removal answer `Unavailable`; a working listener ends the version, the refresh token and the step-up assurance; the holder's removal with a failing and a working listener. `TotpRestAdministrationHttpTest` (+3) over the JDK HTTP server: `503` for a failed revocation and without a listener, and a reset ends the attacker's refresh token, version and assurance. `TotpAdministrationViewStatesBrowserlessTest` (+2). `TotpServicesFlowTest` expects the `TotpReset` of a reset without credential. |

### A reference that denotes nothing no longer slips past a deny rule (SC010, decisions SC010-D1 and SC010-D2)

| Area | Change |
|---|---|
| `RequiresPolicyEvaluator` (`jCustos-core`, CWE-863, CWE-639, CWE-636) | A `ResourceRef` whose tenant contradicts the tenant its resolver declares for the stored resource is answered with `Forbidden` and the new reason `resource-tenant-mismatch` (`REASON_RESOURCE_TENANT_MISMATCH`), one the registered resolver does not know, fails on or cannot read the attributes of with `resource-not-found` (`REASON_RESOURCE_NOT_FOUND`, SC010-D2, option a) - both before the policy runs and with a `PolicyEvaluated(Denied)` event; neither reason names the stored tenant. Up to 00.86.00 the policy ran with empty `resourceAttributes`, so a `denyIf(..)` rule over resource attributes (archived, legal hold, classification) did not apply and a role-based allow rule granted: an editor could edit an archived document of her own tenant by naming another tenant in the request. A reference of a type no resolver answers for reaches the policy as before. The same holds for `@RequiresPolicy` on every adapter and for `JCustosEnforcer.requirePolicy(.., ResourceRef)`. This completes SB16 (00.84.30), whose release note "a stored tenant that differs from the claimed one is denied" held only for `allowIf(..)` and `sameTenant(..)`, and closes the fail-open path of a throwing resolver (cf. ER32). |
| `ResourceResolution` (new, experimental) | Sealed `Resolved` / `Unresolved` / `NoReference`, built by `ResourceResolution.of(ref)` from one `resolveTenant` and one `resolveAttributes` call, failing closed. The evaluator resolves the reference once per decision and hands the result over under `ResourceResolution.ATTRIBUTE_KEY` in the access attributes, replacing a value the caller put there (SC010-D1, option b); the new `PolicyContext.resourceResolution()` reads it, or resolves a hand-built context on demand. `ResourcePredicates` and `JCustosPolicies.sameTenant(..)` read the same answer, so the predicates of one policy no longer ask the resolver one after another. |
| `PolicyBuilder` | New `denyIfUnresolved()` (constant `REASON_RESOURCE_UNRESOLVED = "resource-unresolved"`): denies when the context's reference does not resolve and leaves a context without a reference alone. For policies that are also evaluated outside `@RequiresPolicy` - a direct `PolicyRegistry.evaluate(..)`, `PolicyVisibility`, `@SecureRoute`, own registries. |
| Docs | Javadoc of `PolicyBuilder.denyIf`, `ContextPredicates.resourceAttributeEquals`, `ResourcePredicates`, `ResourceResolver`, `ResourceResolverRegistry.resolveAttributes`, `InMemoryResourceResolverRegistry`, `RequiresPolicyEvaluator`, `PolicyContext` and `JCustosEnforcer.requirePolicy(.., ResourceRef)` no longer claim that an unresolved reference is denied in general: `false` denies only inside `allowIf(..)`. `FEATURES.md`, `README.md`. |
| Tests | `RequiresPolicyEvaluatorTest.UnresolvedReferences` (8, new; real registries, resolver over a map): another, an invented and the `DEFAULT` tenant are `Forbidden(resource-tenant-mismatch)` audited as `Denied` for a deny rule over `ContextPredicates` and over `ResourcePredicates`, an unknown id `resource-not-found`, the own tenant meets the deny rule, an open document is granted; a resolver without `tenantOf` and the allow-form policy behave as before; one decision asks the resolver twice; a resolution handed in by the caller is replaced. `JCustosEnforcerUnresolvedResourceTest` (2, new), `ResourceResolutionTest` (6, new; `denyIfUnresolved` on hand-built contexts), `RestDenyRulePolicyHttpTest` (3, new; JDK `HttpServer` on loopback: `PUT` on the archived acme document naming `globex` answers `403`, the handler does not run, one audited denial). `PolicyFailureLogHygieneTest` and `contradictingReferenceIsRefusedBeforeThePolicy` adjusted to the refusal before the policy. |

### The emergency access is audited in the tenant it acts in (SC011, decisions SC011-D1 and SC011-D2)

| Area | Change |
|---|---|
| `EmergencyAccessBackend.audit(TenantId)` (new, experimental, `jCustos-admin-cli`, CWE-778, CWE-212, CWE-668) | The audit service of the tenant the host command acts in (`--tenant`, otherwise `defaultTenant()`). The default returns `audit()`, so existing backends compile and behave as before; a multi-tenant application overrides it and returns the tenant's own `StoreBackedJCustosAuditService`, audit-to-bus bridge or audit chain. Until 00.86.00 the command wired the one service of `audit()` for every tenant: with `--tenant tenant-b` the `EmergencyAccessIssued` and every `EmergencyAccessRejected` of tenant-b - PUK guesses included - landed in the trail of the backend's tenant, and the trail, chain and event stream of tenant-b held no record of its emergency access. |
| `EmergencyAccessService.withTenantAudit(Function<TenantId, JCustosAuditService>)` (new, experimental) | Resolves the audit service per record for the tenant of the call; `withAudit(...)` keeps one service for every tenant. A resolution that throws or answers `null` is logged at WARN as `emergency/audit-unresolved` (`AUDIT_UNRESOLVED`, record type and exception class only); the alarm is raised and the outcome of the command is unchanged, as for a failing sink. `JCustosAdminCli` wires `withTenantAudit(backend::audit)`. |
| `EnrolmentLinkRedemption.withTenantAudit(Function<TenantId, JCustosAuditService>)` (new, experimental, `jCustos-core`) | The same for the redemption in the application: `EnrolmentLinkRedeemed`, `EnrolmentLinkRejected`, `EmergencyAccessRedeemed` and `EmergencyAccessRejected` go to the audit service of the tenant the link is presented in; an unresolved service is logged as `webauthn/enrolment-audit-unresolved` (`AUDIT_UNRESOLVED`). |
| `EmergencyAccessIssued`, `EmergencyAccessRejected`, `EmergencyAccessRedeemed` (`jCustos-core`) | New optional last record component `tenant` (blank stored as `null`), written by the host command and the redemption and rendered as the last audit field `tenant` - the principal stays first under `subject`, the former fields keep their order - so that a shared sink (`LoggingAuditSink`, a single audit service, a SIEM export) attributes the records as well. The former canonical constructors remain as secondary constructors without a tenant (for `EmergencyAccessRejected` the four- and the five-argument form). A record without a tenant keeps the bytes of its payload-2 chain entry, because `null` components are omitted. |
| Not part of this change | The bus bridge `MultiFactorAuditBusBridge` keeps the tenant it was built for (SC011-D1, option a); with `audit(TenantId)` the backend returns the bridge of the right tenant. The other producers of multi-factor records with one audit service - `DefaultRecoveryCodeService`, `SecurityKeyRequirementTracker`, `RoleWithholdingService`, `DefaultSecurityKeyAccountService`, `StoreBackedStepUpService` and the TOTP services - are not changed here (SC011-D2, option b): an application can build them per tenant with `withAudit(...)`; they follow with RF04-D4 and RF04-D5. For the bus, SC022 below has since made the bridge resolve the tenant per record. |
| Docs | `docs/operations/second-factors.md`: paragraph "Several tenants" of the emergency access; Javadoc of `EmergencyAccessBackend`, `EmergencyAlarm`, `EmergencyAccessService` and `EnrolmentLinkRedemption`; `docs/security/credentials/playbooks/audit-review-checklist.md`: check `tenant=` of the `EmergencyAccess*` records against the trail; `FEATURES.md` rows of the record group, the redemption, the service and the CLI. |
| Tests | `JCustosAdminCliTenantAuditTest` (3, new; two real `StoreBackedJCustosAuditService`s over one `InMemoryAuditEventStore`, the real file store, real PBKDF2, the real command line): set-up, a wrong PUK and the issue with `--tenant tenant-b` land in the trail of tenant-b only and carry `tenant=tenant-b`, the trail of tenant-a stays empty, the alarm names tenant-b; a backend without `audit(TenantId)` keeps its one service and the records name tenant-b; a throwing `audit(TenantId)` changes neither exit codes nor alarms and logs `emergency/audit-unresolved` without PUK or token. With the former wiring (`withAudit(backend.audit())`) restored, two of the three fail; the third fails without the record component. `EnrolmentLinkRedemptionTenantAuditTest` (3, new): redemption and replay of a tenant-b link are audited in tenant-b only, a shared service learns the tenant from the record, an unresolved service changes no outcome. `EmergencyAccessRecordTenantTest` (2, new): the former constructors carry no tenant field, the tenant is the last field, a blank one is `null`. `EmergencyTestBackend` records the tenant of every alarm and every resolved audit service. In the enterprise edition `EmergencyAccessTenantCanonicalisationTest` (2, new) pins the payload-2 bytes with and without the tenant. |

### Default methods of a wrapped interface run through the proxy (SC012 with SB56, decisions SC012-D1, SC012-D2 and SC012-D3)

| Area | Change |
|---|---|
| `PropagatingProxy` (`jCustos-propagation`, CWE-441, CWE-522) | A default method of the wrapped interface that the implementation does not override now runs on the proxy (`InvocationHandler.invokeDefault`) inside the scope of its own header, so the methods it calls through `this` go through the proxy again, each with its own annotation, strategy and scope. Up to 00.86.00 its body ran on the implementation: with `@PropagateToken(audience = "orders")` on the interface, `@PropagateToken(audience = "crm")` on `enrich()` and a `default loadEnriched()` calling `load()` and `enrich()`, the CRM service received the orders token although `PassThroughStrategy` refuses it there (JS-SEC-151), and no `propagation/audience-mismatch` was logged for the inner call. This completes SB56 (00.84.30), which covered nested gateways and calls through `this` in the generated `<Type>Propagating` wrapper but not default methods on the proxy path. An unannotated default method on an interface without an interface-level annotation now hands its inner annotated calls their headers; before, they received none. A default method the implementation overrides runs on the implementation, as before. |
| Default method the proxy cannot run (SC012-D1, option a) | When the implementation implements a sub-interface that overrides the default method with a default of its own, the proxy - which implements only the wrapped interface - cannot run that body. It runs on the implementation inside an empty scope: neither the body nor its calls through `this` see a header, neither the method's own nor an enclosing one. `PropagatingProxy` logs WARN `propagation/default-method-not-intercepted` (`DEFAULT_METHOD_NOT_INTERCEPTED`, new, experimental) once per interface and method. An interface the proxy cannot access (package-private in another package) fails every call before a body runs, default methods included, as it already did for every other method. |
| `SecuredProxy` (`jCustos-standalone`, CWE-863, sibling of SC012, SC012-D2, option a) | The same dispatch for the authorisation proxy: a default method is checked with its own restriction and then runs on the proxy, so a `@RequiresRole("ADMIN") deleteAll()` called through `this` from a `@RequiresRole("USER") default reset()` is checked and refused for a `USER`. Up to 00.86.00 the body ran on the implementation and `deleteAll()` ran unchecked; without deny-by-default an unannotated default method was a way around every restriction of the methods it called. A default method the implementation overrides in a sub-interface the proxy does not implement is refused with `IllegalStateException` after its own check, since its inner calls could not be checked (SC012-D1, option a). |
| Delegate that is itself a JDK dynamic proxy (SC012-D3, option a, CWE-863, CWE-522) | A JDK proxy class implements every method as final and non-default and runs a default body with its own proxy as `this`, so stacking the two proxies - or putting either over a metrics or logging proxy - left the outer one blind to the inner calls: `SecuredProxy` over `PropagatingProxy` let a `USER` reach `@RequiresRole("ADMIN") deleteAll()` through `@RequiresRole("USER") default reset()`, and `PropagatingProxy` over `SecuredProxy` sent the orders token to the crm-annotated `deleteAll()` without logging `propagation/audience-mismatch`. Both now fail closed when the delegate is a JDK proxy and the method is a default method: `PropagatingProxy` calls the delegate inside an empty scope and logs `propagation/default-method-not-intercepted` once per interface and method, `SecuredProxy` throws `IllegalStateException` after its own check. Neither runs the body on the outer proxy, since that would skip the inner proxy's handling of the default method itself - for an inner `SecuredProxy` its check. Methods that are not defaults are handled as before. `PropagatingProxy.wrap(I.class, SecuredProxy.wrap(I.class, impl))` keeps every check; its default methods run without a propagated header. A hand-written decorator or a class-based proxy that overrides a default method and forwards it to another proxy cannot be told apart from an ordinary override and is documented as a limit. |
| Not part of this change | Calls an implementation class makes to its own methods through `this`, without a default method in between, never reach a JDK dynamic proxy; both proxies document this limit. For concrete classes the generated `<Type>Propagating` and `<Type>Secured` wrappers cover it. |
| Docs | Javadoc of `PropagatingProxy` and `SecuredProxy`; `docs/dx/5-minute-setup-propagation.md`, section 4 (default methods and the three limits: sub-interface override, proxy or decorator delegate, calls inside a class); `README.md` (`SecuredProxy`, stacking order); `FEATURES.md` (`SecuredProxy.wrap`). |
| Tests | `PropagatingProxyDefaultMethodTest` (6, new; two JDK `HttpServer`s on loopback recording the `Authorization` header, the real store, `PassThroughStrategy` and proxy, the WARN lines captured from the log): the default method's call to a refused audience sends no header and logs `propagation/audience-mismatch`; an unannotated default method hands each inner call its own header; an override runs once on the delegate; an exception of the body arrives unchanged and the enclosing header is bound again; a default overridden in a sub-interface runs without any header and is reported once; an inherited default of a super-interface behaves as in the first case. Against the former proxy five of the six fail. A seventh test (SC012-D3) puts a plain forwarding JDK proxy between the proxy and the implementation: the default method sends no header to either service and is reported once, a method that is not a default keeps its header; it fails without the proxy-delegate guard. `PropagatingProxyInaccessibleDefaultMethodTest` (1, new) pins that a default method of a package-private interface in another package fails before its body runs and no service receives a request. `SecuredProxyDefaultMethodTest` (5, new; the real `ThreadLocalSubjectStore`, in-memory authentication and authorisation over a role table): a `USER` calling `reset()` is refused at `deleteAll()` and its implementation never runs, an `ADMIN` passes both checks, deny-by-default refuses an unannotated default method, an override runs on the delegate, a default overridden in a sub-interface is refused; against the former proxy two fail. Two further tests (SC012-D3) put a forwarding JDK proxy in between: a default method is refused with `IllegalStateException` and `deleteAll()` never runs, while other methods are checked and delegated; under deny-by-default the default method's own check still refuses first. `SecuredProxyStackedPropagatingProxyTest` (4, new; both real proxies, the real token store and `PassThroughStrategy`, `jCustos-propagation` as a test-scoped dependency of `jCustos-standalone`): secured over propagating refuses `reset()` for a `USER` and for an `ADMIN` and still checks and propagates `load()`; propagating over secured sends no orders token to `deleteAll()` for an `ADMIN` and logs `propagation/default-method-not-intercepted`, and keeps the inner checks of `reset()` and `deleteAll()`. Without the guard four of the six SC012-D3 tests in `jCustos-standalone` fail, the other two pin that no inner check is lost. |

### Lockout administration stays within the administrator's tenant (SC013 with SC019-F1, decisions SC013-D1 and SC013-D2)

| Area | Change |
|---|---|
| `LoginAttemptAdministration` (`jCustos-core`, CWE-639, CWE-668) | New defaults `lockouts(TenantId, limit)` and `lockouts(SignInPath, TenantId, limit)` list the lockouts of one tenant; the limit counts that tenant's lockouts alone, so lockouts of other tenants sharing a store no longer crowd them out. `separatesTenants()` (default `false`) reports whether every `LockoutInfo` carries the real tenant; `InMemoryLoginAttemptPolicy`, `StoreBackedLoginAttemptPolicy` and `SignInPathAdministration` answer `true` and override the listing. All new, experimental. |
| `LoginAttemptStore.lockedKeys(now, limit, accountLimits, addressLimits, tenant)` (new, experimental) | The locked keys of one tenant. The default pages through the four-argument method; `InMemoryLoginAttemptStore` and `EclipseStoreLoginAttemptStore` filter while they walk the store. |
| Address lockouts | An address counter belongs to the tenant it is listed under: the in-memory policy shares it among all tenants and lists it under `default`, the store-backed policy under the tenant of its constructor. `unlockAddress` now refuses any other tenant with `lockout/foreign-tenant`; until 00.86.00 an administrator of any tenant lifted the shared address counter. |
| `RestLockoutAdministrationHandler` (`jCustos-rest`) | Every request is kept to the caller's tenant: a `GET` lists only that tenant, a request without `tenant` acts in it, a `tenant` naming another tenant is refused with `403` `lockout/tenant-mismatch`, a caller whose tenant cannot be established with `403` `lockout/tenant-unresolved`; both are audited as `AccessDenied` (`lockout-administration:tenant-mismatch`, `lockout-administration:tenant-unresolved`). New three-argument constructor with a `RestTenantResolver` (new, experimental: `defaultTenant()`, `of(user, subjectIdResolver)`). In that scope a caller the resolver names `TenantId.DEFAULT` for - the tenant `SubjectIdResolver.tenantFor` gives a user it does not map - is refused with `403` `lockout/tenant-unresolved` as well, as `JCustosPolicies.sameTenant` treats the default tenant (SB69, SC013-D2 option a): otherwise an unmapped administrator would list and lift the shared address lockouts, and over a tenant-blind administration every tenant's counters. The two-argument constructor is the explicit single-tenant scope, the counterpart of `sameTenantAllowingDefault`, and the only one that accepts `TenantId.DEFAULT`; `allTenants(admin, subjects)` is the explicit operator console over every tenant, `isAllTenants()` reports it. An administration that does not report `separatesTenants()` is therefore served in the single-tenant scope only. |
| `LockoutManagementView` (`jCustos-vaadin`) | Takes the `SessionManagementScope` of the session-management view (SC019-D1): every constructor without a scope uses `currentTenant()`, the grid lists `lockouts(tenant, 500)`, and Unlock refuses a row of another tenant (`AccessDenied` with `lockout-management:tenant-mismatch`, `REASON_TENANT_MISMATCH`). Without a resolvable tenant the grid stays empty and a notice says so (`jcustos.lockout.tenant-unresolved`). Under `currentTenant()` and `of(...)` an administrator of `TenantId.DEFAULT` counts as unresolved (SB69, SC013-D2 option a): empty grid, notice, every unlock refused and audited. New `SessionManagementScope.currentTenantAllowingDefault()` and `allowsDefaultTenant()` (`@since 00.87.00`) are the explicit single-tenant scope that accepts the default tenant; a tenant-blind administration is shown in it only. `SessionManagementView` treats both current-tenant scopes alike (SC019-D1). New constructor `(administration, requirement, scope)`, `scope()`, texts `jcustos.lockout.description.tenant` and `jcustos.lockout.status.refused-tenant` (English fallbacks in the code, as for the other keys of the view). This closes item SC019-F1 (`200d139f`). |
| Not part of this change | `tenantOf` of `RestLockoutAdministrationHandler` still builds the tenant of the `tenant` parameter with `TenantId.of`; the switch to `ofExternal` (step 6 of the finding) has no security effect and is left open. |
| Docs | `docs/security/deployment/cluster.md` (emergency procedure, tenant scope), `FEATURES.md`, skills `jcustos-rest` and `jcustos-vaadin`, Javadoc of the types above. |
| Tests | `LoginAttemptAdministrationTenantListingTest` (5; real stores, a JDK dynamic proxy for the paging default): a bound policy is not crowded out by 200 lockouts of another tenant, the shared address counter is listed and lifted under `default` only. `RestLockoutAdministrationTenantScopeHttpTest` (6; JDK `HttpServer` on loopback, shared `InMemoryLoginAttemptStore`, two bound policies): another tenant is refused and audited, the own tenant is listed and lifted, `allTenants()` keeps the operator case, an unresolvable tenant, a caller of the default tenant (`GET`, `GET ?tenant=default`, both `POST` forms: `403` `lockout/tenant-unresolved`, four audited denials, `bob@beta` stays locked) and a tenant-blind administration are refused, the two-argument single-tenant scope serves the default tenant over the tenant-blind administration. `LockoutManagementViewTenantScopeBrowserlessTest` (8): the acme administrator sees only acme rows, cannot lift `bob@beta`, lifts the own row through the Unlock button, an unresolvable tenant shows an empty grid, an administrator of the default tenant is refused under `currentTenant()` and an own lookup naming the default tenant, `currentTenantAllowingDefault()` lists and lifts the default tenant and still refuses another, `allTenants()` lists both. The single-tenant view tests (`LockoutManagementViewBrowserlessTest`, `LockoutManagementViewSignInPathBrowserlessTest`, `LockoutManagementViewTest`, `LockoutManagementRouteBrowserlessTest`) now pass `currentTenantAllowingDefault()`; with the former default they find no row. With the tenant scope switched off four of the HTTP tests fail; with the limit applied before the tenant filter the crowding test fails. |

### The REST filter applies the security-key role withholding (SC014, decision SC014-D1)

| Area | Change |
|---|---|
| `RestAuthorizationFilter` (`jCustos-rest`, CWE-863, CWE-308, CWE-684) | When the registered authorization service is a `WithholdingAuthorizationService` - `.securityKeys(...)` with a key-requiring role - the subject the `RestSubjectResolver` reports is restricted before anything is decided on it: a role withheld in the request's session goes, and its permissions with it, whatever source the resolver read the roles from. The request is then refused like any request without the role (`403`, SC014-D1 option a). Until 00.86.00 the filter decided on the resolver's roles unchanged: a resolver that took `admin` from a token claim reached a key-protected endpoint with a password session, while bootstrap and diagnostics reported the withholding as wired. The assurance is the one the installed `RestAuthenticationAssurance` finds for the request's session and subject; without one every requiring role stays withheld (fail closed). |
| Request scope | Subject resolution, the session checks, the restriction and the evaluation now run in one `RestAuthenticationAssurance.withRequest` scope; the handler runs after it has closed. A resolver that reads its roles through the registered service sees the proofs of its session. |
| `WithholdingAuthorizationService.restrict(JCustosSubject, TenantId, Optional<AuthenticationAssurance>)` and `restrict(JCustosSubject, TenantId)` (new, `jCustos-core`) | The decision of `rolesFor`/`permissionsFor` for a subject an adapter built itself; all three share one private decision. |
| `RestAuthenticationAssurance.ofCurrentRequest()` (new, experimental) and the REST bootstrap | The REST bootstrap now supplies this source to the withholding when `k.currentAssurance(...)` is not given, so `install()` no longer reports `webauthn/withholding-without-assurance` for REST; the proofs stay in the application's store. Whether a `RestAuthenticationAssurance` is installed is known only at runtime, so `WebAuthnDiagnosticContributor` asks whenever the diagnostics run and reports the code (advisory) while none is installed - every key-requiring role then stays withheld. The adapter hook `AdapterAssurance` and `SecurityKeyCheckInputs.Snapshot` (internal API of `jCustos-dx`) gained the component that answers this; their former constructors remain. |
| Not part of this change | `WebAuthnRestHandler`, `TotpRestHandler` and `RestAuthenticationFilter` resolve the subject for self-service or presence checks only and were not changed; the standalone facade decides through `CurrentSubject` and is covered by the decorator already. |
| Docs | `docs/dx/5-minute-setup-rest.md` (bootstrap table, JWT sketch), `FEATURES.md`, Javadoc of `RestAuthorizationFilter`, `RestSubjectResolver` and `WithholdingAuthorizationService`, skill `jcustos-rest-hardening`, template `MyRestSubjectResolver.java.tmpl`. |
| Tests | `RestSecurityKeysWithholdingHttpTest` (5; real STRICT bootstrap, Eclipse-Store storage in a temporary directory, real bundle requiring a Nitrokey for `admin`, JDK `HttpServer` on loopback, the ceremony service a refusing JDK dynamic proxy): claim roles with a password session are refused and the handler does not run, claim roles with password and key proof and two keys are granted, service roles see the request in scope, a permission goes with the withheld role, an uninstalled lookup fails closed. Without the restriction three of them fail. `WithholdingAuthorizationServiceTest.restrictSubjectBuiltElsewhere`; `RestSecurityKeysBootstrapTest.noAssuranceSource` now asserts the absence of the warning at `install()`, `diagnosticsNameAMissingRestAssurance` that the diagnostics report it while no `RestAuthenticationAssurance` is installed and drop it once one is, and `explicitSourceKeepsTheDiagnosticsSilent` that an explicit `.currentAssurance(...)` is not reported. |

### The REST bootstrap checks the secure session default without `.sessions(...)` (SC015, decision SC015-D1)

| Area | Change |
|---|---|
| `RestSecurity.bootstrap()` (`jCustos-dx-rest`, CWE-613, CWE-1188) | `rest/session-lifetime-inert` is now reported without `.sessions(...)` and for an empty `.sessions(s -> {})` as well: the resolver's secure default policy (30 min idle, 12 h absolute) is in effect, and a resolver without `resolveSessionMetadata` - every lambda resolver - leaves it inert. ERROR in PRODUCTION and STRICT, WARNING otherwise, as SB60. A policy counts as in effect unless `.policy(NoopSessionPolicy)` is configured or the resolver answers a `NoopSessionPolicy`; a session store is no longer a precondition. Until 00.86.00 such an application started in STRICT without a finding and reported `HEALTHY`. The hint no longer offers "remove the session lifetime configuration"; the hint of `rest/session-revocation-inert` says that dropping `.storeBacked(...)` means no revocation. |
| `SessionBootstrap.lifetimeBoundByToken()` (new, experimental, `jCustos-dx`) | Declares that the tokens carry their own lifetime: the REST bootstrap reports the INFO `rest/session-lifetime-delegated` instead of the finding, and the policy of `JCustosServiceResolver` stays as configured (SC015-D1 option a; no automatic downgrade for `.jwt(...)`, whose `exp` does not bound the idle time). The Vaadin bootstrap reports `vaadin/session-lifetime-delegation-not-applicable` (INFO); standalone reports `standalone/sessions-not-applicable` as for every selection. |
| Docs | `docs/dx/5-minute-setup-rest.md` (resolver comment, PRODUCTION example, inert-check table), `FEATURES.md`, skill `jcustos-rest`, Javadoc of `SessionBootstrap` and `RestJCustosBootstrapImpl`. |
| Tests | `RestInertSessionChecksBootstrapTest` (17): STRICT without `.sessions(...)` and with an empty one is refused with `rest/session-lifetime-inert`, PRODUCTION reports an ERROR, a resolver with metadata is not reported, `lifetimeBoundByToken()` starts STRICT with the INFO and keeps a `TimeoutSessionPolicy` registered, `NoopSessionPolicy` still opts out, `.storeBacked(...)` with a lambda stays refused; `noSessionConfiguration_isNotReported` is replaced. Five bootstrap test classes of `jCustos-dx-rest` with lambda or metadata-less resolvers were adapted. |

### A credential change ends the pending two-step REST sign-ins (SC016, decisions SC016-D1 and SC016-D2)

| Area | Change |
|---|---|
| `TokenService.issue(SubjectId, Instant authenticatedAt)` (new, experimental, `jCustos-core`, CWE-613, CWE-367) | Issues the pair for the instant of the authentication: the refresh record carries `authenticatedAt` as `createdAt`, which the store compares with the subject's "invalid before" mark, so an authentication older than a `revokeAll` gets no pair (`authentication/refresh-token-superseded`). An instant in the future is capped at the clock, never honoured; both lifetimes still count from issuance. `issue(SubjectId)` delegates with the current instant and is right for single-step sign-ins only. JS-SEC-129 promised that "the authentication that led here predates the revocation, so no pair is handed out", but compared the instant of the call: a REST sign-in in two steps whose password step predated a password reset still got a renewable pair, and the sign-in hook opened a session at the already raised security version. No store SPI change: `RefreshTokenRecord.createdAt` is now documented as the instant of the authentication. |
| `TotpRestHandler`, `WebAuthnRestHandler` (`jCustos-rest`, `jCustos-webauthn-rest`) | `POST /auth/totp/verify`, `POST /auth/webauthn/authentication` with `interimToken` and `POST /auth/webauthn/recovery` issue the pair with the interim token's `passwordVerifiedAt`. After a password change or reset between the two steps they answer `401` (`totp/rejected` or `webauthn/assertion-rejected`, "the sign-in was refused") without a pair, and the sign-in hook does not run. The passwordless sign-in keeps `issue(subject)`. |
| `RestSecondFactorTokens.retireOpen(SubjectId)`, `retireOpen(TenantId, SubjectId)` (new, experimental) | Retire the subject's open interim tokens and their failure counts; a retired token is refused with `authentication/interim-token-rejected`, a failing store answers `authentication/interim-token-unavailable`. |
| `PendingSignInRetirer` (new SPI, experimental, `jCustos-core`) and `RevokingCredentialChangeListener.Builder.pendingSignIns(...)` (new) | After every `Cause` the listener ends the pending sign-ins of the resolved subject as the step `pending-sign-in`, in the tenant of the change or, without one, in the retirer's own tenant (SC016-D1, option a); a failure counts for `failClosed()`. `RestSecondFactorTokens` implements the SPI. The second factor is then answered `401 authentication/interim-token-rejected` before it is checked; a recovery code is not used up. |
| `TotpRestHandler.SignIn`, `WebAuthnRestHandler.SignIn` | New component `Instant authenticatedAt`: the instant of the password step, or of the key for a passwordless sign-in; a hook can compare it with the account's last change. A constructor with the three former arguments remains (SC016-D2, option a). |
| Time source | The interim tokens date the password step with their clock, the mark is set with the clock of `TokenService`: build both with the same `Clock` (the defaults both use the UTC system clock). |
| Not part of this change | The Vaadin sibling `SecondFactorLogin` (step 6 of the finding) was fixed with SC020 in this release: the version is bound at the password step. |
| Docs | `docs/dx/5-minute-setup-rest.md` (listener with `.pendingSignIns(interimTokens)`, security keys and TOTP over REST, one time source), `docs/operations/second-factors.md`, `FEATURES.md`, skills `jcustos-rest` and `jcustos-rest-hardening`, Javadoc of `TokenService`, `RefreshTokenRecord`, `RefreshTokenStore`, `RestSecondFactorTokens`, `RevokingCredentialChangeListener` and both `SignIn` records. |
| Tests | `TokenServiceAuthenticatedAtTest` (6, new; real `InMemoryRefreshTokenStore` and `Sha256TokenHasher`, an adjustable clock): an authentication before the mark is refused and nothing stored, at the mark served, the lifetimes count from issuance, a future instant is capped and does not pass a mark. `RefreshTokenStoreContract.sc016AuthenticationBeforeTheMarkIsRefused` (new) runs the case through `TokenService` against every store of the contract, the Eclipse-Store adapter included. `RevokingListenerPendingSignInTest` (12, new): every cause retires the resolved subject, the tenant of the change is passed on, an answered failure and an exception fail closed. `RestSecondFactorTokensTest` (+3): only the account's tokens in the tenant are retired together with the failure count, a shared store serves another tenant, a failing store answers unavailable. `TotpRestVerifyHttpTest.CredentialChangeBetweenSteps` (6, new; JDK `HttpServer` on loopback, real TOTP services): with `pendingSignIns` a change of each of `PASSWORD_CHANGED`, `PASSWORD_RESET`, `ACCOUNT_LOCKED`, `TOTP_RESET` answers `401 authentication/interim-token-rejected` without a pair, with the refresh-token step alone the pair is refused, and the control signs in with `authenticatedAt` equal to `passwordVerifiedAt`. `WebAuthnRestSignInHttpTest.CredentialChangeBetweenSteps` (3, new) and `WebAuthnRestRecoveryHttpTest` (+2) show the same for the key and the recovery code. With the handlers calling `issue(subject)` as before, the three refresh-token-only tests fail. The TOTP test fixture now builds `TokenService` on the fixture clock. |

### Pooled workers keep no subject after a propagated task (SC017, decision SC017-D1)

| Area | Change |
|---|---|
| `StandaloneThreadPropagationContext.wrap` (`jCustos-dx-standalone`, CWE-613, CWE-488) | With `.threadPropagation(t -> t.inheritOnSubmit())` a task that runs on a thread other than the submitter's now runs with exactly the submitter's state - its subject, or none when the submitter is anonymous - and leaves the worker without a subject on return. Up to 00.86.00 a task from an anonymous submitter ran with whatever the pooled worker still held, the `finally` re-installed the worker's earlier entry after every task, and a `logout()` inside a task was undone: a login run in the background from the anonymous UI thread left the user bound on the worker, and every later anonymous task - also after the logout and for the next person at a shared workstation - ran as that user and passed that user's authorisation checks. A task that runs on the submitting thread (direct executor, `ThreadPoolExecutor.CallerRunsPolicy`) still gets the submitter's own entry back. A store that all threads share is left untouched as since SB59. |
| No subject type (SC017-D1, option a) | Without a registered `AuthenticationService` the shipped `ThreadLocalSubjectStore` is cleared as a whole on a worker before and after the task, so the task never sees a leftover entry; another thread-confined store loses the entry under the application's subject type. |
| Token slot | The per-thread slot of `ThreadLocalTokenCredentialStore` (`jCustos-standalone`) is cleared on the worker before and after the task as well; a token bound in a background task (`StandaloneLoginFlow.bindToken`) no longer stays on the pooled thread. A store that all threads share is not cleared. |
| Diagnosis | A subject found on a worker outside a propagated task is logged once per process (WARN, "subject was bound on the pooled worker thread ... outside a propagated task"). |
| Docs | `README.md` (manual pattern with bind in `try` and remove in `finally`, background login), `FEATURES.md`, `docs/dx/5-minute-setup-standalone.md`, Javadoc of `StandaloneThreadPropagationContext`, `ThreadPropagationMode`, `ThreadPropagationBuilder` and `ThreadLocalSubjectStore`. |
| Tests | `StandaloneThreadPropagationWorkerHygieneTest` (8, new; real `ThreadLocalSubjectStore`, the real `StandaloneLoginFlow` with `FakeAuthenticationService`, JDK executors, the raw pool reading the worker's state): a background login from an anonymous thread leaves the worker clean, a foreign worker entry is neither visible nor put back, an anonymous task does not see it, a logout inside a task stays effective, a token bound in a task leaves the slot empty, the worker is cleared without an `AuthenticationService`; direct and caller-runs executors keep the submitter's own entry. Against the former wrapper six of the eight fail. `StandaloneBootstrapContractTest.inheritOnSubmit_clearsThePooledWorkersBinding` replaces `inheritOnSubmit_restoresTheWorkersOwnBinding`, which pinned the faulty restore, and fails against the former wrapper; `StandaloneJCustosBootstrapTest.threadPropagation_inheritOnSubmit_clearsWorkerBinding` is renamed. |

### A method added after the `@Secured` wrapper was generated fails the build (SC021, decisions SC021-D1 to SC021-D3)

| Area | Change |
|---|---|
| `SecuredAnnotationProcessor` (`jCustos-processor`, CWE-862, CWE-696) | The wrapper is generated from the members the `@Secured` class has in the round in which it is processed, and the filer refuses to generate it twice. Lombok inserts members while annotations are being processed - `@Getter`, `@Setter`, `@Data` and their kin in the same round when it runs after `jCustos-processor`, `@lombok.experimental.Delegate` in a later round in every order. Such a method was inherited by the wrapper without a guard and ran for every caller, also under a class-level restriction, deny-by-default or a restriction set through `onMethod_`; the build stayed green and the wrapper index listed the class as covered. Every written wrapper is now checked again in each later round and before the index is written, by erased signature: a public, overridable instance method the wrapper does not override fails the build with `processing/method-added-after-wrapper`. A method added later that the wrapper would not override anyway (excluded, protected, final) goes through the checks of a written one: `processing/unenforceable-security-annotation` under a restriction, the deny-by-default warning without one, the retention and nesting checks. Each member is reported once; the class gets no row in the wrapper index. |
| Overloads left out by the base processor (SC021-D3, option a) | The same check reports a public, overridable method that was present when the wrapper was generated but that the proxybuilder base processor left out - an overload whose parameter types print alike, such as `<T extends Number> T pick(T)` next to `<T extends CharSequence> T pick(T)` (SL125) - as `processing/method-not-wrapped`. Until now the second overload ran unguarded. |
| `PropagateTokenProcessor` (`jCustos-propagation-processor`, CWE-696, SC021-D2, option b) | The same late check for `<Type>Propagating`: a public, non-final, non-static method added after the wrapper was written is reported as a `processing/method-added-after-wrapper` **warning**. Such a method runs without the propagated header, so the downstream call is refused (fail closed); the build continues. |
| DX reader (SC021-D1, option b) | `WrapperIndexReader` is unchanged in this release; comparing the source class with the wrapper at run time needs a new index field for the deliberately excluded methods and is planned together with the signature-based index of SL125. |
| Docs | Javadoc of `SecuredAnnotationProcessor`, `PropagateTokenProcessor` and `@Secured`; `README.md`, `FEATURES.md`, `docs/dx/5-minute-setup-standalone.md` (processor order with Lombok); the `pom-snippet.xml.tmpl` of the skills `jcustos-standalone`, `jcustos-rest` and `jcustos-vaadin` and `jcustos-standalone/SKILL.md`. |
| Tests | `SecuredLateMemberProcessorTest` (8, new) and `PropagateTokenLateMemberProcessorTest` (3, new) compile with the real Lombok 1.18.42 processor (test scope) before and after the jCustos processors through the JDK compiler: Lombok after `jCustos-processor` with `@Setter` and `@Delegate` fails with both methods named and no index row; `@Delegate` fails with Lombok first as well; with Lombok first a `@Setter` is wrapped, indexed and refused for an anonymous caller (`AccessDeniedException`) while an `ADMIN` passes; `onMethod_` fails; a class without Lombok members compiles with an unchanged index row in both orders; an excluded Lombok setter is no late member, under a class-level restriction it is unenforceable; the SL125 overload fails with `processing/method-not-wrapped`. |

### Multi-factor events reach the bus under the tenant of their account (SC022, decisions SC022-D1 to SC022-D4)

| Area | Change |
|---|---|
| `AuditTenant` (new, experimental, `jCustos-core`, CWE-668, CWE-778; SC022-D1, option a) | A thread-bound scope, built like `AuditCorrelation`, that names the tenant the records published on the current thread belong to: `open(TenantId)` (try-with-resources), `run(TenantId, Runnable)`, `current()`, `withoutTenant(...)`, `resetCurrentThread()` (also called by `JCustosServiceResolver.resetAll()`). Neither `JCustosAuditService.publish(...)` nor the 26 records of `MultiFactorAuditEvent` change. |
| Producers of the multi-factor records | Publish each record inside the `AuditTenant` scope of the tenant they were called for: `DefaultSecurityKeyAccountService`, `DefaultSecurityKeyAdministration`, `SecurityKeyRequirementTracker`, `RoleWithholdingService`, `StoreBackedStepUpService`, `DefaultRecoveryCodeService`, `EnrolmentLinkRedemption`, `TotpEnrolmentService`, `TotpVerificationService`, `TotpAdministration` (`jCustos-core`), `DefaultWebAuthnCeremonyService` with the tenant of the instance (`jCustos-webauthn`), `RestSecondFactorTokens` (`jCustos-rest`), `SecondFactorLogin` (`jCustos-vaadin`) and `EmergencyAccessService` (`jCustos-admin-cli`); in the enterprise edition the OAuth 2.1 authorisation server publishes its `SecondFactorFailedAfterPassword` and `StepUpSatisfied` records in the scope of the account's tenant as well (see its release notes). A host scope around the call is overridden by the producer's own and restored afterwards. The federated step-up callbacks (`OAuth2CallbackHandler`, `AbstractOAuth2CallbackView`) know no tenant and open no scope (SC022-D2, option a); a host that knows the tenant of the request opens `AuditTenant.open(tenant)` around it. |
| `MultiFactorAuditBusBridge.installResolving(...)`, `wrapResolving(...)`, `MultiFactorTenantResolver` (new, experimental, `jCustos-events`) | The multi-tenant bridge: each record is published under the tenant the resolver names for it - `MultiFactorTenantResolver.auditTenant()` reads the producer's scope. A record whose tenant cannot be resolved (no scope, a resolver that throws or answers `null`) is never published under another tenant: it is dropped from the bus, counted (`unresolvedTenantDrops()`) and reported once per record type at WARN as `events/mfa-bridge-tenant-unresolved` (`TENANT_UNRESOLVED_CODE`, record type only); the audit trail keeps it. `isMultiTenant()` tells the two forms apart. Up to 00.86.00 the bridge put every record under the one tenant it was installed for: with a process-wide audit service bound to `tenant-a`, the failed key sign-ins, subject mismatches and emergency access records of `tenant-b` reached the SSE stream, webhooks and SIEM forwarding of `tenant-a`, and `tenant-b` received none of its alarms. |
| Single-tenant bridge (`install(bus)`, `install(bus, tenant)`, `wrap(...)`; SC022-D3, option a) | Unchanged for records of its own tenant and records without a scope. A record raised in the scope of another tenant is no longer forwarded: it is counted (`tenantMismatchDrops()`) and reported once per record type at WARN as `events/mfa-bridge-tenant-mismatch` (`TENANT_MISMATCH_CODE`, record type only, no tenant id). The guard sees only records raised in a scope: a record raised outside any scope - the federated step-up callbacks without a host scope, or a producer of the application's own that opens none - is still forwarded under the bridge's tenant, without a count and without a WARN. A multi-tenant installation therefore uses `installResolving(...)`, which drops and reports such records instead. |
| `AuditEventBusListener` | The single-service constructors refuse a multi-tenant bridge (`IllegalArgumentException`, `events/audit-listener-multi-tenant`); use `resolving(...)` or `forTenant(...)`. A single-tenant bridge is accepted as before. |
| Not part of this change (SC022-D4, option b) | The audit path: a single process-wide `StoreBackedJCustosAuditService` still appends the records of every tenant under the tenant it is bound to, as its Javadoc states. Multi-tenant applications keep one audit service per tenant; a tenant-resolving store-backed service is a follow-up, together with RF04-D4, RF04-D5 and SC011-D2. |
| Docs | `docs/dx/5-minute-setup-eventbus.md`, section 4a (several tenants, one tenant, one ceremony service per tenant, `TenantId.DEFAULT` and `SseTenantScope.of(...)`); `docs/operations/second-factors.md` (several tenants); `FEATURES.md`; Javadoc of `MultiFactorAuditBusBridge`, `AuditEventBusListener`, `EmergencyAlarm`, `JCustosServiceResolver.resetAll()` and the package `eu.jsentinel.jcustos.events.integration`. |
| Tests | `MultiFactorAuditBusBridgeTenantTest` (8, new; real bus with signing pipeline and producer policy, one listener per tenant filtering on the event's tenant, a real store-backed audit service bound to `tenant-a`, the real `DefaultSecurityKeyAccountService` as producer): a key removal of an account of `tenant-b` reaches the listener of `tenant-b` only; the `CRITICAL` subject mismatch and a failed key sign-in of `tenant-b` reach `tenant-b` only; a record without a tenant is dropped, counted, warned once per type without field values and kept in the audit trail; a throwing or `null`-answering resolver counts as unresolved; a single-tenant bridge - also `install(bus, tenant-a)` - refuses a record of `tenant-b` and still forwards its own and unscoped records; the single-service listener refuses a multi-tenant bridge; installing again replaces the bridge. `MultiFactorAuditTenantScopeTest` (4, new) and `SecurityKeyAuditTenantScopeTest` (1, new) in `jCustos-core`: TOTP, recovery-code, step-up, requirement and removal records are published in the scope of the account's tenant, also inside a host scope of another tenant. `AuditTenantTest` (8, new). The other producers are pinned in their own modules through a sink that notes `AuditTenant.current()` at each publish (`RecordingAuditSink.tenantOf(event)`, new, experimental, `jCustos-test`): `EnrolmentLinkRedemptionTenantAuditTest`, `DefaultSecurityKeyAdministrationTest` (reset, issued link, refused self-action) and `RoleWithholdingServiceTest` (`jCustos-core`), `DefaultWebAuthnCeremonyServiceTest` (`SecurityKeySignInFailed`, the `CRITICAL` `SecurityKeySignCountRegressed`; `jCustos-webauthn`), `RestSecondFactorTokensTest` (1 new: a failure of a `tenant-b` token inside a host scope of `tenant-a` is audited in `tenant-b`, and the host scope is restored; `jCustos-rest`), `SecondFactorViewBrowserlessTest`, `SecondFactorLoginBrowserlessTest` and `SecondFactorLoginVersionBindingBrowserlessTest` (`jCustos-vaadin`) and `EmergencyAccessServiceTest` (the `CRITICAL` issued and refused records; `jCustos-admin-cli`). With the producers' scopes removed, all five producer tests of `jCustos-core` and five of the eight bridge tests fail; with the scope of `DefaultWebAuthnCeremonyService`, `RestSecondFactorTokens`, `EmergencyAccessService`, `RoleWithholdingService` or `EnrolmentLinkRedemption` set to another tenant, the tests of that module fail. In the enterprise edition `SseMultiFactorTenantTest` (1, new): a record of `tenant-b` reaches the SSE subscriber scoped to `tenant-b` only and is stored under `tenant-b` for the replay. |

### The Vaadin sign-in judges the roles a person holds through the hierarchy (SC024)

| Area | Change |
|---|---|
| `LoginContinuation.forAccount(evaluator, inventory, tenant, subject, roles, view)` and the variant with the enrolment period (`jCustos-vaadin`, CWE-287, CWE-863) | The rule is merged from the assigned roles and every role they imply under the hierarchy registered in `JCustosServiceResolver.roleHierarchy()`, read on every login - the role set `RoleMatcher` and `@RequiresRole` grant rights for, and the expansion the requirement tracker and the role withholding already applied. Before, the helper merged the assigned roles alone: a person who held `chief`, which implies `finance` with a hardware requirement, was judged by the optional fallback rule - asked for a TOTP code the hardware rule does not accept, or let in with the password after the enrolment period had ended. A hierarchy that fails refuses the login with `second-factor/undecidable`. The enterprise authorisation server's `PersonAssurance.fromSecurityKeyPolicy` with four arguments follows the same hierarchy since this release, so both sign-ins judge an account alike. |
| `AccountSecurityKeyRules.impliedRoles(assigned, hierarchy)` (new, experimental, `jCustos-core`) | The assigned roles and every role they imply, as `Result<Set<RoleName>, String>`; a hierarchy that fails, answers `null` or a `null` role is a failure (fail closed). For rules outside the requirement package that ask whether a person holds a role, such as a consent step-up of the authorisation server. |
| `RevokingCredentialChangeListener` (Javadoc, SC023) | Names the enterprise authorisation server's adapter `credentialChangeListener(...)`, which the listener does not replace, and its composition through `CredentialChangeListener.composite`. The playbook `docs/security/credentials/playbooks/account-takeover.md` lists the grants of the authorisation server in its pre-conditions, the wiring table, the checks and "What the framework does not do". |
| Tests | `LoginContinuationHierarchyTest` (5, new, `jCustos-vaadin`; `StaticRoleHierarchy` `chief -> finance` registered in the resolver, reset around each test; real evaluator): `{chief}` holding only TOTP is refused with `held-factor-not-accepted` (before: asked for TOTP), `{chief}` with a key is asked for the key alone (before: key and recovery codes), `{chief}` after the enrolment period is refused with `webauthn/enrolment-overdue` (before: `Complete`), each equal to the answer for `{finance}`; a role without an implied requirement is unchanged; a failing hierarchy is undecidable. `AccountSecurityKeyRulesImpliedRolesTest` (3, new, `jCustos-core`). |

### Envelope exporters can read the producer severity (SC030)

| Area | Change |
|---|---|
| `EnvelopeSeverity.of(envelope)` (new, experimental, `jCustos-events`, package `codec`; CWE-223, CWE-778) | Reads the `JCustosEventSeverity` the producer signed into a canonical-JSON payload, as `Result<JCustosEventSeverity, String>`. Another content type, a payload that does not decode and an unknown severity name are failures with a fixed reason (`UNSUPPORTED_CONTENT_TYPE`, `UNDECODABLE_PAYLOAD`, `UNKNOWN_SEVERITY`); no exception leaves the method and no reason quotes payload content. The envelope format and the signature base are unchanged. The enterprise SIEM (CEF, LEEF, JSON lines) and OpenTelemetry exporters use it since this release, so a `CRITICAL` multi-factor record of the `MultiFactorAuditBusBridge` is no longer exported in the lowest grade (see the enterprise release notes); a tap of your own can use it the same way. |
| Docs | `docs/dx/5-minute-setup-eventbus.md` section 4a (the severity travels in the payload; from which version the exporters honour it); Javadoc of `JCustosAlertPublisher`, `EventStreamPublisher` (SC031: no longer claims to mirror the SSE drop policy, which now closes the stream after a drop) and the package `eu.jsentinel.jcustos.events.codec`. |
| Tests | `EnvelopeSeverityTest` (11, new): every severity of a canonical payload reads back; an envelope payload built by the real canonicaliser carries the metadata severity; a foreign content type, broken and incomplete JSON, an unknown and a lower-case name are failures; a `null` envelope is refused. |

### No logging provider and no annotation libraries reach consumers (SC032)

| Area | Change |
|---|---|
| Parents (CWE-1357, CWE-778, CWE-1104) | `com.svenruppert:core` and `functional-reactive` are children of `com.svenruppert:dependencies`, which declares `slf4j-api`, `spotbugs-annotations` (with `jsr305`) and, up to 06.02.02, `slf4j-simple` for every child in compile scope. The community and the enterprise parent pinned `core` to 06.02.02 (V00.75.10), so every application that used a jCustos module received `org.slf4j:slf4j-simple` - with Maven 3.9 as the pre-release `2.1.0-alpha1`, with Maven 4 as 2.0.17 - plus `spotbugs-annotations` and `jsr305`. With the jCustos dependency declared before the logging backend, Maven 3 put `slf4j-simple` first on the class path, SLF4J bound it, and the audit stream `eu.jsentinel.jcustos.audit` went to standard error instead of the operator's audit appender. The reactor did not see it: the parent declares `slf4j-simple` in test scope and `spotbugs-annotations` as `provided`, and the nearest declaration wins, so neither the SBOMs nor `issuing-classpath.sha256` listed them. Both parents now manage `core` and `functional-reactive` at 06.02.07 (the parent's own release, property `svenruppert-core.version`) with exclusions for `slf4j-simple`, `slf4j-api`, `spotbugs-annotations` and `jsr305`; `slf4j-api` reaches every module through the parent's own declaration at 2.0.17. The pin to 06.02.02 is gone: 06.02.07 ships the same `MediaType`, `HttpStatus` and `HasLogger`. The promise of 00.84.00 (SA41, part c) that `jsr305` and `spotbugs-annotations` disappear from the consumer's class path holds from this release on. |
| `proxybuilder` side path | `proxybuilder` and `proxybuilder-annotations` inherit from `com.svenruppert:dependencies:06.02.01`, which declares `slf4j-simple` in compile scope as well. `jCustos-processor`, `jCustos-propagation-processor`, `demo-vaadin` and `demo-standalone` exclude the four artefacts there too, so a consumer that declares a processor as an ordinary dependency instead of on the annotation processor path receives no provider either. The guidance of the 00.84.00 notes for `proxybuilder-annotations` (exclude `io.dropwizard.metrics:*` and `com.squareup:javapoet`) extends to `org.slf4j:slf4j-simple`, `org.slf4j:slf4j-api`, `com.github.spotbugs:spotbugs-annotations` and `com.google.code.findbugs:jsr305`. |
| Stage `consumer` of `scripts/gate.sh`, `scripts/consumer-probe.py` | The throw-away consumer now depends on `jCustos-core`, `jCustos-rest`, `jCustos-vaadin`, `jCustos-processor` and `jCustos-propagation-processor` (option `--artifact`, repeatable; the gate installs them into the probe repository). New check `leaks`: an SLF4J provider (`slf4j-simple`, `slf4j-nop`, `slf4j-jdk14`, `slf4j-reload4j`, `log4j-slf4j2-impl`, `logback-classic`), `spotbugs-annotations` or `jsr305` at compile or runtime scope fails the stage. A third-party pre-release fails it as well; until now it was a warning. New check `exclusions`: the root POM manages `core` and `functional-reactive` with the four exclusions. New check `runtime`: a second consumer declares the same modules and, after them, Log4j 2 (`log4j-slf4j2-impl`, `log4j-core`, version `log4j.version` of the root POM) as its backend; each Maven command builds its own runtime class path (`dependency:build-classpath`, so Maven 3 depth-first and Maven 4 level by level), and on it a small main class writes one audit line through `LoggingAuditSink` under a real Log4j 2 configuration that sends `eu.jsentinel.jcustos.audit` to a file. The stage fails unless SLF4J is bound to `org.apache.logging.slf4j.Log4jLoggerFactory`, the line `AUDIT type=LoginFailed` is in the file and standard error does not report multiple SLF4J providers. Divergent resolutions of Maven 3.9 and Maven 4 stay warnings. New options `--group`, `--parent` and `--no-bom` let the enterprise gate run the same probe over its modules. |
| Documentation | `docs/security/credentials/standards/sbom-and-provenance.md` (what the reactor SBOM does not show; jCustos ships no SLF4J provider), `README.md` (dependency coordinates), the `pom-snippet.xml.tmpl` and the template table of the skills `jcustos-rest`, `jcustos-vaadin` and `jcustos-standalone` (take `com.svenruppert:core` through `jCustos-core`, declare the logging backend yourself). |
| Tests | `scripts/tests/test_consumer_probe.py` (30 tests, 130 in `scripts/tests`, run by the gate's `preflight` stage): logging providers and the two annotation libraries are leaks, `slf4j-api` is none; the consumer depends on every probed module; the root POM manages `core` and `functional-reactive` with the four exclusions, and a managed library without one of them, or not managed at all, fails - the check fails against the parents of 00.86.00 (community and enterprise); the runtime consumer declares Log4j after the jCustos modules; the evaluation of the audit probe passes for Log4j with the line in the file and fails, with all three assertions, on the output the probe gives against 00.86.00. The enterprise edition runs a copy of the probe and of these tests. Run by hand against the published 00.86.00 artefacts (`jCustos-core`, `jCustos-rest`, `jCustos-vaadin`), the extended probe fails with 15 problems: the nine of the dependency list (Maven 4: `slf4j-simple` 2.0.17, `spotbugs-annotations`, `jsr305`; Maven 3.9.9: `slf4j-simple` 2.1.0-alpha1 as a leak and as a pre-release, `spotbugs-annotations`, `jsr305`, and Jackson 3.1.7 below the floor, see SC033-D1) and, with both Maven generations, the three runtime assertions: SLF4J binds `SimpleLoggerFactory`, the audit file stays empty, standard error reports multiple providers. Contrary to the assumption in the finding, Maven 4 put `slf4j-simple` ahead of the directly declared backend as well. Against this tree, with `jCustos-core`, `jCustos-rest`, `jCustos-vaadin` and the two processors, it passes with the Maven wrapper (4.0.0-rc-5) and with Maven 3.9.9: Log4j is bound, the audit line is in the file, no second provider. |

### The Vaadin platform is raised past four published advisories (SC033, decision SC033-D1)

| Area | Change |
|---|---|
| `vaadin.version` (CWE-1395, CWE-770, CWE-79) | 25.3.3 -> 25.3.11 (`flow-server` and `flow-client` 25.3.12, `vaadin-icons-flow` 25.3.11). 25.3.3 brought Flow 25.3.4, against which OSV lists GHSA-g2p2-75pc-2pm6 (high: upload limits are not enforced for requests without a multipart body, fixed in Flow 25.3.11), GHSA-q4r3-45q2-2846 (forged parameter types and XSS through JSON objects with data-driven keys passed to `executeJs`, `callJsFunction` or `JsFunction`, fixed in Flow 25.3.11), GHSA-hcrc-q55c-m29x (`Content-Disposition` parameter injection through download file names, fixed in Flow 25.3.6) and GHSA-4j9p-q6f9-vmwg (XSS through an SVG loaded as `Icon` `src`, fixed in 25.3.6). The `vaadin-bom` import, both `vaadin-maven-plugin` entries of the parent and the plugins of the six Vaadin demos follow the property. jCustos' own code uses none of the affected functions in an exploitable way (`WebAuthnBridge` passes a plain `String` to `executeJs`); the advisories reach applications that take their Vaadin version from jCustos. |
| Enforcer | New execution `ban-vulnerable-vaadin` next to `ban-vulnerable-jackson`: `flow-server` and `flow-client` below 25.3.11, `vaadin-core` below 25.3.10 and `vaadin-icons-flow` below 25.3.6 fail the build in every module. The gate's `enforcer` stage counts it. It guards the reactor only, not the builds of consumers. |
| Jackson for consumers on Maven 3 (SC033-D1) | `jCustos-vaadin` now declares `tools.jackson.core:jackson-core` and `jackson-databind` itself (version `jackson3.version`, 3.2.4). Maven 3 applies the parent's management only within the reactor, so a consumer built with Maven 3.9 received Flow's Jackson 3.1.x while Maven 4 gave it 3.2.4; the nearer declaration hands both generations the version the module is tested with. Flow 25.3.12 asks for 3.1.8, so the pin of 3.2.4 stays above it. |
| Documentation | `README.md` (tested platform 25.3.11; consumers with their own `vaadin-bom` stay at 25.3.10 or later), `FEATURES.md`, `docs/security/csrf.md` (the CSRF statements re-checked against `flow-server` 25.3.12: `ServerRpcHandler.handleRpc`, `VaadinService.isCsrfTokenValid` with `MessageDigest.isEqual`, `PushHandler`, `StreamReceiverHandler`, `disable-xsrf-protection`). `scripts/osv-exceptions.txt` keeps no Vaadin entry: the advisories are fixed, not excepted. |
| Tests | `VaadinPlatformAdvisoryFloorTest` (4, new, `jCustos-vaadin`) reads the Flow version through `com.vaadin.flow.server.Version` and the versions of `vaadin-core` and `vaadin-icons-flow` from their Maven metadata on the real test class path and asserts the floors 25.3.11, 25.3.10 and 25.3.6; with `-Dvaadin.version=25.3.3 -Denforcer.skip=true` three of its four tests fail, and without `-Denforcer.skip` `ban-vulnerable-vaadin` stops the build of `jCustos-vaadin` at `validate`. Checked by hand (fix step 7): the production frontend bundle of `demo-vaadin` built with `vaadin-maven-plugin` 25.3.11 contains `@vaadin/icon` and `@vaadin/icons` 25.3.10 (`config/stats.json`, `npmModules`), so the SVG fix of 25.3.6 is in the bundle; a second build with the plugin found the bundle current against the `package.json` it generated ("A production mode bundle build is not needed"). |

### The pepper-compromise playbook keeps the old key until the store is re-encoded (SC034)

| Area | Change |
|---|---|
| `docs/security/credentials/playbooks/pepper-compromise.md` (CWE-1059, CWE-645) | Step 1 and the checklist no longer remove the suspected pepper key at the start. Step 1 is now a decision: (a) the key leaked on its own - new key active, old key verify-only (`FilePepperService...retiredKeyId(...)`, `KeyStorePepperService...retiredAlias(...)`, both keys in `InMemoryPepperService`), re-encoding at sign-in or through `MUST_CHANGE`; (b) the key leaked with the password hashes, or that cannot be ruled out - first, within the minutes of step 1 and before the restart, `COMPROMISED` with revocation (`withCredentialChangeListener`, `withResetTokenStore`), so that an attacker with a cracked hash cannot sign in while the old key still verifies; only then the same key set as in (a), and the old key stays verify-only during the reset phase so that the reset still refuses the leaked password (SB22, `SAME_AS_CURRENT`). The checklist puts the (b) shutdown directly after the decision, ahead of the key generation and the PUK replacement. Step 2 no longer generates a second key, step 3 is split by branch, and step 4 replaces "the audit shows no further verifications" - never reached for dormant accounts - with a scan of the credential store for envelopes that still carry the old key id; a record the codec cannot decode counts as still old. The consequences of removing the key are stated where it is removed. Until now an operator who followed the playbook locked every account under the old key out of the password sign-in: the right password was answered as `INVALID_CREDENTIALS` and counted as a failed attempt, nothing was re-encoded, the password change refused the current password even under `MUST_CHANGE`, and the reset accepted the old password again. No code and no API change. |
| Operators in a running incident | Whoever has already removed the old key can load it again as verify-only next to the new active key as long as the key material still exists. In branch (a) - the key leaked on its own - re-encoding, `MUST_CHANGE`, the password change and the reuse check of the reset work again from then on. In branch (b) - the hashes may have leaked too - the removed key is what currently keeps an attacker with a cracked hash out: first force `COMPROMISED` with revocation for every account under the old key and check the report, then load the key again, and only for the reuse check of the reset. Loading it before the accounts are `COMPROMISED` lets every cracked password sign in again. |
| Sibling documents | `rollback-boundaries.md` ("Pepper key destruction") points to the order of the playbook and keeps the old key only once the accounts are `COMPROMISED` where the hashes may have leaked; `../standards/pkcs11-hsm-pepper-key.md` ("Rotation") names the store scan and tells removing a key apart from loading it with `retiredAlias`; `algorithm-compromise.md` scans the store for the old algorithm before it is dropped (step 5 and checklist); the traceability matrix (PWH-E2) names the new test. |
| Tests | `PepperCompromisePlaybookTest` (8, new, `jCustos-core`; real PBKDF2, `InMemoryPepperService`, change and reset services, `CredentialStatusSignInGate` over an in-memory store; nested by branch (a), branch (b) and key removed): with the old key verify-only the password verifies, `needsRehash` reports `PEPPER_KEY_ROTATED`, a change and `MUST_CHANGE` re-encode under the new key and the store scan comes out clean; in branch (b) the leaked password still verifies, yet `COMPROMISED` (`BlockedPermanent`) and the `RESET_PENDING` of the reset phase neither let the lifecycle decision proceed nor the sign-in gate admit the subject, and the reset refuses the leaked password as `SAME_AS_CURRENT`; with the key removed the right password is `INVALID_CREDENTIALS` / `VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY` and not temporarily unavailable, the change is refused also under `MUST_CHANGE`, and the reset accepts the old password. The test pins the behaviour the playbook builds on; none of its assertions failed before the correction, which concerns the documentation only. `PepperRotationTest.retiredKeyIsRejected` is renamed `removedKeyIsRejected`, because "retired" means a verify-only key in the pepper sources. |

### A store failure after the consume commit no longer loses the event (SC028, decisions SC028-D1 and SC028-D2)

| Area | Change |
|---|---|
| `ConsumePipeline.verifyAndAccept(envelope, now, sink)` (new, experimental, CWE-460, CWE-703) | Runs the checks of `verify`, commits the envelope (sequence compare-and-set, then replay mark) and hands the `Valid` result to an `AcceptedEnvelopeSink` (new, experimental) in the same call. If the sink answers `Result.failure`, throws, or answers `null`, the commit is taken back: the replay mark is forgotten first, then the sequence is set back with a compare-and-set - to the value observed before the commit, or, for a fresh scope, to no value at all. The answer is `Result<JCustosEventVerificationResult, ConsumeCommitFailure>`: rejections and `Valid` are successes; `ConsumeCommitFailure` (new record, experimental) names the envelope, tenant, producer, sequence, the class of the cause - never its message - and the outcome of the undo, `ROLLED_BACK` (the producer may send the same envelope again, `retryable()`), `REPLAY_MARK_KEPT` (the replay store cannot forget; the sequence is left where it is, so later envelopes still pass) or `SEQUENCE_MOVED_ON` (a later envelope of the same producer was committed in between and is not undone). An `Error` of the sink takes the commit back and propagates. Until now a component that stored the envelope after `verify` had no way back: a failed store left the id marked and the sequence advanced, the retry was refused as `ReplayDetected`, and the event was lost. |
| `ConsumePipeline.verify` | Unchanged for every rejection and for `Valid`. If the replay store throws in `markSeen` after the sequence compare-and-set, the sequence is set back before the exception propagates, so a retry is not refused as a sequence violation. |
| `JCustosEventReplayStore.forget(envelopeId)` (new default method, experimental) | Takes a mark back; only for the undo of a commit whose envelope was not kept. The default changes nothing and answers `false`; `InMemoryReplayStore` removes the mark and its expiry entry under its lock. |
| `JCustosEventSequenceStore.compareAndClear(tenant, producer, expectedLast)` (new default method, experimental, SC028-D2, option b) | Returns a scope whose last value is `expectedLast` to its fresh state - no value, not `0`: a scope at `0` accepts only the first sequence, a fresh one everything up to `maxInitialSequence`, so setting it to `0` would refuse the retry of a first envelope above `FIRST` and lock the producer out. The default changes nothing and answers `false` (no non-atomic default, as for `compareAndAdvance`, ER60); `InMemorySequenceStore` removes the entry with a compare-and-remove. |
| Testkit | `ReplayStoreContract` checks `forget` (mark gone, other marks stay, the id can be marked again, an unknown id answers `false`, a forgotten mark leaves no expiry entry behind); `SequenceStoreContract` checks `compareAndClear` (the scope is empty afterwards and accepts a first value again, a stale expectation changes nothing, concurrent clears succeed once) and that `compareAndAdvance` sets a commit back. `supportsForget()` and `supportsCompareAndClear()` (new, default `true`) switch the checks for a store that keeps the defaults; they then assert that nothing changes. |
| Docs | `docs/dx/5-minute-setup-eventbus.md` section 5 (storing what was accepted), section 6 (the persistent stores of 00.87.00 and `purgeExpired` on earlier releases, SC027; the 503 answer and the request deadline of the bridge, SC028/SC029); `docs/operations/backup-and-restore.md` (the enterprise event storage changes its stored format in 00.87.00 - back it up before the upgrade); Javadoc of `ConsumePipeline`, the two SPIs and the new types. |
| Tests | `ConsumePipelineAcceptTest` (10, new): a refusing sink on a fresh scope and on a scope at `5` with a tolerated gap leaves `hasSeen == false` and the original sequence, and the retry is accepted; a fresh scope whose first envelope is `50` (`new SequenceValidator(100, 10)`) is empty afterwards and accepts the retry and the next envelope (the blocker of the first review of this item); a throwing sink and an `Error` of the sink; a replay store without `forget` (`REPLAY_MARK_KEPT`, sequence kept, the next envelope passes); a later envelope committed inside the sink (`SEQUENCE_MOVED_ON`); a replay store that throws in `markSeen`, through `verifyAndAccept` and through `verify`; rejections never reach the sink. `ReplayStoreWithoutForgetContractTest` and `SequenceStoreWithoutClearContractTest` (testkit) run the contracts against stores that keep the defaults. |

### Calibration profiles are written without following links and loaded only from a trusted file (SC036, decision SC036-D1)

| Area | Change |
|---|---|
| `CalibrationProfileStore.save` (CWE-59, CWE-377, CWE-732) | Writes a temporary file with a random name (`.<profile>.<random>.tmp`, `rw-------` on POSIX) next to the profile, forces it to the device and moves it over the profile in one atomic step; the directory is synchronised afterwards on POSIX, a filesystem that cannot move atomically is refused (no non-atomic fallback), and the temporary file is removed when the write fails. Missing parent directories are created `rwx------` on POSIX. A symbolic link or another non-regular entry at the profile path is refused with `IllegalStateException` (`calibration/profile-refused: ...`). Keys and values are escaped as `Properties.store` escapes them, so a value with a line break and a name with `\`, `=` or `:` survive the round trip; a non-integer parameter value is refused. Until now `save` wrote through the fixed name `<profile>.tmp` with a writer that followed a link there: another account that could write the directory could have an arbitrary file of the service account overwritten with the profile, and the link itself was then moved to the profile path. |
| `CalibrationProfileStore.load` (CWE-732, CWE-59) | Reads a profile only when it is a regular file with a single name, judged without following a link, on POSIX owned by the process user and not writable by group or others (reading may stay open - the profile is no secret), opened without following a link, compared by identity and size with the checked entry, and at most 16 KiB (`MAX_PROFILE_BYTES`) long; every `param.*` value must be an integer. A refused file ends in `IllegalStateException` with `calibration/profile-refused` (`REFUSED_CODE`); a missing file is still an `UncheckedIOException`. On a filesystem without POSIX attributes owner and permissions are not checked and a WARN line says so (JS-SEC-016). The rules are those of `PepperSourceFiles`, repeated here (decision SC036-D1, option b). |
| `CalibrationProfile.requireWithin(minimum, maximum)` (new, experimental, CWE-1284) | Checks every parameter of a profile against the bounds of the provider (for PBKDF2 `Pbkdf2Defaults.minimumParameters()` / `maximumParameters()`) and answers `Result<CalibrationProfile, String>` with a message naming algorithm, parameter, value and bound. The store stays algorithm-neutral; a policy built through `DefaultPasswordHashPolicy.builder()` with the reference minimum refuses such defaults already (SB24). |
| Docs | Javadoc of `CalibrationProfileStore` and `CalibrationProfile`; `README.md` (phase 2). |
| Tests | `CalibrationProfileStoreTest` (19, of which 11 new in `FileTrust`): a link at the old fixed temporary name is not followed (the target keeps its content, the profile is a regular `rw-------` file); a link at the profile path is refused by `save`; no temporary file remains; parent directories are `rwx------`; a profile writable by group or others is refused, a world-readable one is loaded; a link and a hard link are refused by `load`; a 64 KiB profile is refused; escaped names and values survive the round trip and a line break injects no parameter; a non-integer parameter is refused by `save` and `load`; `requireWithin` refuses `i=1` against the PBKDF2 minimum (210000 at the time; 600000 since SC043). |

### The context-aware password validator documents the copies it cannot erase (SC037, addition to SL036)

| Area | Change |
|---|---|
| `ContextAwarePasswordValidator` (CWE-226) | The comparison under NFKC and `Locale.ROOT` came with SL036. The class comment no longer promises that only zeroed copies are used: the normaliser turns the borrowed `char[]` into a `String` in the original spelling, the folded password is a `String` as well, and neither can be erased (see "JVM memory honesty" on `PasswordNormalizer`); it also names the remaining limit of the folding (`İ`, U+0130, lowers to `i` + U+0307 under `Locale.ROOT`). No behaviour change. |
| Tests | `ContextAwarePasswordFoldingTest` (+4 cases): a user name `Ivan` matches `ivan-secret-2026` and an e-mail local part `maria` matches `MARIA-x-2026-long` under `tr-TR`, `az-AZ`, `und` and `en-US`. |

### Lasting system-side verification failures are logged once a minute per key (SC038, decision SC038-D1)

| Area | Change |
|---|---|
| `DefaultPasswordHashingService` (CWE-779, CWE-400; sibling of RF03, incomplete throttling of SB19) | The WARN line `credential/verification-system-failure` of the failures that hang on a stored hash - `UNKNOWN_PEPPER_KEY`, `UNKNOWN_PROVIDER`, `UNSUPPORTED_ALGORITHM`, `UNSUPPORTED_FORMAT_VERSION`, `INVALID_PARAMETERS`, `PROVIDER_ERROR`, `PROVIDER_NOT_ACCEPTED`, `PEPPER_REQUIRED`, `PEPPER_KEY_NOT_ACCEPTED`, `DECODE_ERROR` of a given stored hash and `NEWER_POLICY_VERSION` - is throttled per failure type, provider id, pepper key id and, for a newer policy version, the stored version: the first line of each key passes at once, then at most one line a minute (decision SC038-D1, option b), and every line carries `suppressedSinceLastLine`. The table holds at most 64 keys; further keys share one overflow throttle. A shed verification and an unavailable pepper source keep their one line a second. Until now every such verification wrote a line: after the removal of a pepper key (`pepper-compromise.md`, step 1) every sign-in of every peppered account did, in the channel the playbooks tell the operator to watch. |
| `ShedLogThrottle`, `SystemFailureLogThrottle` (new, package-private) | The throttle takes its interval; the keyed table is a new internal class. No public API changes. |
| Docs | Javadoc of `DefaultPasswordHashingService` and `ShedLogThrottle`; `docs/security/credentials/playbooks/pepper-compromise.md`, `algorithm-compromise.md`, `audit-review-checklist.md`, `docs/security/credentials/standards/pkcs11-hsm-pepper-key.md`, `README.md`, `FEATURES.md`, the hardening skill templates (`docs/skills/claude/jcustos-*-hardening`). |
| Tests | `SystemFailureLogThrottleTest` (6, new; real PBKDF2 pipeline, real pepper service, fixed nano clock, `RecordingSlf4jLogger`): 300 verifications of a hash under a removed pepper key give one line, the line after the interval reports `suppressedSinceLastLine=300`; a second missing key id is logged at once; a damaged stored hash and a refused newer policy version are throttled the same way, a missing hash, a mismatch and the dummy path stay unlogged; 100 missing key ids give 65 lines (64 keys and the overflow) and none more within the interval; the table never holds more than 64 keys. Five of the six fail when the throttle lets every line through. |

### An e-mail verification link can be bound to the account's current address (SC039, decision SC039-D1)

| Area | Change |
|---|---|
| `EmailVerificationService.consume(plainToken, addressStillCurrent)` (new, experimental, CWE-863, CWE-640) | Runs the adapter's `BiPredicate<SubjectId, String>` on the open link after the token was verified and before it is consumed. A link whose address is no longer the account's - the check answers `false` or throws (fail-closed, WARN `email-verification/address-check-failed` with the exception class) - is not consumed, stays open and is audited as `EmailVerificationRejected` with the new reason `ADDRESS_CHANGED`. Until now `consume(String)` redeemed a link for any address, and a refused request for a new address (throttled, store full) left the link for the old address open: an adapter that set "verified" on the account's current address after `consume` marked an address the holder never controlled. |
| `EmailVerificationService.consume(String)` | Unchanged in behaviour, now `consume(plainToken, (subject, address) -> true)` and `@Deprecated(since = "00.87.00")` (decision SC039-D1, option a). |
| `EmailVerificationRejected.Reason.ADDRESS_CHANGED` (new) | A refused address check was mapped to `ALREADY_USED` and would have looked like a replay; it is now its own reason. |
| Adapter duty | The class comment, `revokeAll` and `request` state it: call `revokeAll(subject)` on every change of the account's address, independently of whether a link for the new address is requested; never derive "the current address is verified" from a consumed record without comparing the two. |
| Docs | Javadoc of `EmailVerificationService`, `EmailVerificationRejected`, comment on the unreachable `CheckFailed` branch of `accountlifecycle.PasswordResetService`; `docs/security/credentials/playbooks/reset-abuse.md` (section 2a), `README.md`, `FEATURES.md`. |
| Tests | `AccountLifecycleSingleUseCoreTest.Verification` (+3): after six accepted requests for `old@example.org` the request for `new@example.net` is throttled, `consume(L1, ...)` with a check for the new address is empty, `L1` still validates, no `EmailVerified` is published and the refusal is `ADDRESS_CHANGED` for `alice` and the hash of `L1`; with a check for the old address it is consumed once, the second consume is `ALREADY_USED`; `revokeAll` on an address change closes the link (`RETIRED`); a check that throws consumes nothing. |

### Redeeming an emergency link also retires recovery codes and step-up assurances (SC040, CWE-613, CWE-287, decision SC040-D1)

| Area | Change |
|---|---|
| `EnrolmentLinkRedemption` (CWE-613, CWE-287) | Redeeming an emergency enrolment link now retires every open recovery code of the account and removes its step-up assurances, besides revoking every key and notifying the credential-change listener. The order is codes, keys, listener, assurances; a failure in any step is logged as `webauthn/enrolment-unavailable`, audited as an `UNAVAILABLE` rejection and answered with `EnrolmentRedemptionError.Unavailable` (fail closed). The `emergency/access-redeemed` line counts the retired codes and the removed assurances. Until now an attacker who held a recovery code or a fresh step-up proof of the account kept it across the emergency recovery that was meant to lock him out. |
| `withStepUp(StepUpService)`, `withRecoveryCodes(RecoveryCodeService)`, `withoutRecoveryCodes()` (new, experimental) | Required for emergency links (decision SC040-D1, option a): without the step-up service and an explicit decision on recovery codes an emergency link is refused before it is consumed, and the refusal names the missing piece. Ordinary enrolment links are unchanged. |
| Docs | Javadoc of `EnrolmentLinkRedemption`, `StepUpService`, `RecoveryCodeService`, `CredentialChangeListener`, the `emergency` package and `EmergencyAccessService`; `docs/operations/second-factors.md` ("Using the PUK", step 5), `README.md`, `FEATURES.md`. |
| Tests | `EmergencyLinkRedemptionTest` (19, of which 6 new; real stores, `StoreBackedStepUpService`, `DefaultRecoveryCodeService`): a redemption removes assurances and codes; a failing assurance removal and a failing code retirement (JDK proxies) fail closed, the latter before any key is revoked; a redemption without step-up or without a decision on codes is refused before consumption; `withoutRecoveryCodes()` redeems. `FreshProofCheckEmergencyTest` (new, `jCustos-webauthn`): a fresh proof is no longer fresh after the redemption. `EnrolmentLinkRedemptionTenantAuditTest` and `JCustosAdminCliTest` wired accordingly. |

### The emergency store checks its directory and binds reads and writes to the checked file (SC041, CWE-732, CWE-59, CWE-367, decision SC041-D1)

| Area | Change |
|---|---|
| `FileEmergencyAccessStore` directory | Before the lock file is opened the directory is judged: a symbolic link or no directory is refused, as is one that belongs to another user (root excepted) or that group or others can write without the sticky bit; on POSIX without the `unix` view any group or other write is refused (fail closed). Until now the store trusted whatever directory it was given, so an account that could write it could put a PUK file of its own in place. |
| `FileEmergencyAccessStore` read and write | A read compares identity, type and size of the opened file with the checked one and reads exactly the checked size. A write creates its temporary file under a random name (`.emergency-access-<random>.tmp`) with `CREATE_NEW` and `NOFOLLOW_LINKS` and owner-only permissions, retries on a name collision, and checks before and after the atomic move that the file in place is the one it wrote; a mismatch is refused ("replaced while it was written"). Until now the fixed temporary name could be planted as a link. The rename itself cannot be guarded without pinning the directory (decision SC041-D1, option a): a swap at that instant is detected afterwards and refused, never accepted silently. |
| Docs | Javadoc of `FileEmergencyAccessStore`; `docs/operations/second-factors.md`, `docs/operations/backup-and-restore.md`, `FEATURES.md`. |
| Tests | `FileEmergencyAccessStoreDirectoryTrustTest` (7, new; real files, explicit modes): a world-writable directory is refused before a lock file exists, `01777` is accepted; `0770` is refused, `0750` and `0700` accepted; a symlinked directory is refused; a temporary file swapped for a link at the move is refused and the target stays unchanged; a link planted at a temporary name is not followed; a file swapped after the check is refused. `FileEmergencyAccessStoreTest` and `FileEmergencyAccessStoreDurabilityTest` unchanged and green. |

### A process-wide token credential store is reported, and refused in STRICT (SC042, CWE-488, CWE-668, decision SC042-D1)

| Area | Change |
|---|---|
| `ProcessWideTokenCredentialStore` (new, experimental marker) | Marks a `TokenCredentialStore` that holds one credential for the whole process. `InMemoryTokenCredentialStore` carries it; its slot is now `volatile`, and its Javadoc says plainly that it is for tests and single-user tools: in a multi-user application every user sends the token of the last sign-in, and every sign-out clears it for all. |
| DX bootstrap | `.propagation(p -> p.credentialStore(...))` and an SPI default with the marker are reported as `propagation/store-process-wide` (gate class `SECURE_DEFAULT_OFF`): ERROR in `STRICT`, where the store is not installed and the start is refused, WARNING in `PRODUCTION` and without `.mode(...)`, INFO in `DEVELOPMENT` (decision SC042-D1, option a). Until now the bootstrap installed it without a word. |
| `PropagationDiagnosticContributor` | Reports the same code for a store with the marker, and no longer calls a store without the thread-safety marker "fine" as such: only a session-bound store accessed from UI request threads is. |
| Docs | Javadoc of `InMemoryTokenCredentialStore`, `TokenCredentialStore`, `ThreadSafeTokenCredentialStore`, `PropagationBootstrap.credentialStore`, `PropagationDiagnosticContributor`; `docs/dx/5-minute-setup-propagation.md` (section 5). |
| Tests | `StandaloneProcessWideStoreBootstrapTest` (4, new; real standalone bootstrap): STRICT refuses the in-memory store, the finding being the only ERROR, and leaves it uninstalled; PRODUCTION warns, DEVELOPMENT informs; STRICT with `ThreadLocalTokenCredentialStore` starts without the finding. `PropagationDiagnosticContributorTest` (+2): the in-memory store is reported as process-wide and never as fine; a session-bound store is not process-wide and gets the reworded hint. `InMemoryTokenCredentialStoreTest` (+1): two threads share the slot. `PropagationAmbiguousStoreTest` uses a non-process-wide store for its explicit case. |

### The shipped KDF floors follow OWASP, and the calibrator honours them (SC043, CWE-916, CWE-1188, decision SC043-D1)

| Area | Change |
|---|---|
| `Argon2idDefaults.MIN_ITERATIONS` | 1 → 2: with `MIN_MEMORY_KIB = 19456` the floor is the OWASP row `m=19456, t=2, p=1`. Until now `t=1` with 19 MiB, below every OWASP row, passed. The OWASP row `t=1, m=47104` is refused by the shipped minimum as well; lower the minimum deliberately to use it (decision SC043-D1, option a). |
| `ScryptDefaults.MIN_R` | 4 → 8, the block size of every OWASP row. |
| `Pbkdf2Defaults.MIN_ITERATIONS` | 210 000 → 600 000, the OWASP value for PBKDF2-HMAC-SHA256 (210 000 is the value for HMAC-SHA512); minimum and default are now equal. |
| `Pbkdf2ParameterCalibrator` (SBK105) | The no-argument constructor starts at `DEFAULT_ITERATIONS`; the profile is bounded by `[MIN_ITERATIONS, MAX_ITERATIONS]`, so slow hardware or a short target no longer yields a profile down to 1 000 iterations. |
| `PasswordHashParameterValidator.baselineAdvisory(Map)`, `PasswordHashValidator.baselineAdvisory(PasswordHashPolicy)` (new, experimental default methods) | The shipped validators judge a parameter set against the OWASP tables (Argon2id pairs of `t` and `m`, scrypt `r=8` with the `N`/`p` rows, bcrypt cost 10, PBKDF2 600 000); `DefaultPasswordHashingService` logs defaults of the preferred algorithm below them once at construction as the WARN line `credential/kdf-below-owasp-baseline`. Never a reason to refuse the start; possible only when the minimum is lowered as well. |
| Docs | Comments of `Argon2idDefaults` and `ScryptDefaults`, Javadoc of `Pbkdf2Defaults`, `Pbkdf2ParameterCalibrator`, `Pbkdf2PasswordHasher`; `docs/security/credentials/playbooks/algorithm-compromise.md`, `FEATURES.md`. |
| Tests | `KdfOwaspFloorTest` (5, new, `jCustos-crypto-bc`): Argon2id `t=1/19456` refused, `t=2/19456` accepted, `t=1/47104` refused (the chosen variant); scrypt `r=4` refused, `r=8` accepted; a policy with Argon2id defaults `t=1/19456` under the shipped bounds is not built; the advisory follows the tables and is silent for the defaults; a deliberately lowered policy builds and is reported. `Pbkdf2OwaspFloorTest` (5, new, `jCustos-core`; real PBKDF2): `i=210000` refused and `i=600000` accepted; a stored `i=300000` hash verifies under `referencePolicy()`, raises `VERIFICATION_SUCCEEDED_BELOW_MINIMUM` and is rehashed; under `rejectBelowMinimumOnVerify(true)` it is refused; the calibrator returns `MIN_ITERATIONS` when the measurement asks for less; lowered defaults are logged at WARN, the reference policy is not. Adjusted: `Pbkdf2ParameterCalibratorTest`, `CalibrationProfileStoreTest`, `StoredHashBelowPolicyMinimumBcTest`. |

### The blocklist file is opened under integrity rules (SC044, CWE-732, CWE-59, CWE-367, decision SC044-D1)

| Area | Change |
|---|---|
| `LocalBlocklistCompromisedPasswordChecker.fromFile` | Opens the list through the new package-private `BlocklistFiles` (decision SC044-D1, option a): a regular file - a FIFO, a device, a socket or a directory is refused before it is opened, so the start cannot hang - owned by the process user or the superuser and writable by neither group nor others (`0644` and `0600` pass, `0664` and `0666` do not); its directory, and every directory that holds a symbolic link on the way, owned by the process user or the superuser and writable by group or others only with the sticky bit; a directory on a read-only mount (a Kubernetes ConfigMap volume) is exempt from the mode check. Links are resolved step by step, at most 40. The file is opened without following a link and bound to the checked one by identity and size. A refusal is an `IllegalArgumentException` starting with `blocklist/file-rejected`, naming path and rule, never a line; a missing file stays an `IOException`. A file with several names is logged as WARN `blocklist/file-has-several-names`, a filesystem without POSIX attributes as WARN `blocklist/file-trust-unchecked`. Until now the list was read through any link and from any file, so an account that could change it emptied or rewrote the check without a trace (together with SL042, which refuses an empty list). |
| Docs | Javadoc of `fromFile` (the claim about "a device that never ends" is corrected: non-regular files are refused before they are opened), `FEATURES.md`, `README.md`, the `PasswordPreflight` Javadoc of the three hardening demos and of the three hardening skill templates (`docs/skills/claude/jcustos-*-hardening`). |
| Tests | `LocalBlocklistFileTrustTest` (10, new; real files, explicit modes): a link in a world-writable directory is refused; a ConfigMap-like layout loads; `0666`/`0664` refused, `0644`/`0600` load; a `0777` directory is refused, `01777` loads; a hard link loads with the WARN line; a FIFO without a writer is refused within two seconds; `/dev/zero` is refused as not a regular file; a file of another owner and an undeterminable process user are refused; no message repeats a line. `LocalBlocklistLoaderTest` and `LocalBlocklistHardeningTest` set the list mode explicitly. |

### Shutting an account down withdraws its enrolment links (SC045, CWE-613, CWE-640, decisions SC045-D1 and SC045-D2)

| Area | Change |
|---|---|
| `RevokingCredentialChangeListener.Builder.enrolmentLinks(EnrolmentLinkStore)` (new, experimental) | After `ACCOUNT_DISABLED` and `ACCOUNT_COMPROMISED` (`DEFAULT_ENROLMENT_LINK_CAUSES`) the listener withdraws the open enrolment links of the subject, in the tenant of the change and for the subject the resolver names; a failure is the step `enrolment-links` of a fail-closed listener. The step lives in the listener, so `CredentialLifecycleService`, `MassCredentialStatusChange` and every other caller reach it (decision SC045-D2, option a). `ACCOUNT_LOCKED` and the other causes keep the links, as `LOCKED` keeps the password-reset links (SB20, decision SC045-D1, option a). Until now a link sent by a key reset before the account was disabled or marked compromised registered a key once the account was reactivated. |
| Docs | Javadoc of `RevokingCredentialChangeListener`, `CredentialLifecycleService`, `MassCredentialStatusChange`, `EnrolmentLinkStore.withdraw`; `FEATURES.md`, `docs/security/credentials/playbooks/account-takeover.md`. |
| Tests | `EnrolmentLinkWithdrawnOnShutdownTest` (12, new; real stores and services): `ACTIVE -> DISABLED -> ACTIVE` withdraws the link and the reactivated account cannot redeem it; `COMPROMISED` withdraws Alice's link and keeps Bob's; `MassCredentialStatusChange` withdraws both accounts' links; the subject resolver is honoured; `LOCKED`, `MUST_CHANGE` and the six other causes keep the link; a failing link store (JDK proxy) is reported with the step name. |

### Credential changes remove the step-up assurances (SC046, CWE-613, CWE-672)

| Area | Change |
|---|---|
| `RevokingCredentialChangeListener.Builder.stepUp(StepUpService)` (new, experimental) | After every cause the listener removes the step-up assurances of the subject (`StepUpService.removeAllFor`), last, as the administrative reset does - a proof recorded while the other steps ran goes as well. A failure is the step `step-up-assurance` of a fail-closed listener; the security version is raised regardless. `removesAssurances()` tells whether the step is configured. Until now a session that survived a password change, a reset, a lock or a key removal still met a step-up with a proof given with the old password or the revoked factor until the proof aged out. The emergency branch (`EnrolmentLinkRedemption.withStepUp`) was settled by SC040. |
| Docs | Javadoc of `RevokingCredentialChangeListener`; `FEATURES.md`, `docs/security/credentials/playbooks/account-takeover.md`, `docs/dx/5-minute-setup-rest.md`, `docs/dx/5-minute-setup-vaadin.md`, the hardening skill templates. |
| Tests | `RevokingListenerStepUpAssuranceTest` (11, new; real assurance store and `StoreBackedStepUpService`): for each of the eight causes Alice's assurance is removed and her step-up answers `Required`, Bob's stays `Satisfied`; tenant and resolver are honoured; a failing assurance store (JDK proxy) is reported and the version still raised; without the step nothing is removed. |

### Credential changes mark the session records `REVOKED` (SC047, CWE-613, decision SC047-D1)

| Area | Change |
|---|---|
| `RevokingCredentialChangeListener.Builder.sessions(SubjectSessionRegistry)` (new, experimental) | After every cause the listener calls `clearAll` of the registry - with the tenant of the change when there is one - so a `StoreBackedSubjectSessionRegistry` marks the subject's records `REVOKED`. The REST session-store check (`RestSessionRevocation`) then refuses the session at its next request even where no `RestJCustosVersionFilter` sits in the chain, and the session overview shows the truth. The step counts towards the revoked-nothing report (JS-SEC-128); a failure or a `null` answer is the step `session-records` of a fail-closed listener. `failClosed()` still needs the version store: the record step is an addition, not a replacement (decision SC047-D1, option a); `endsSessions()` keeps its meaning, `revokesSessionRecords()` is new. |
| `DefaultSecurityKeyAdministration` | Reports `webauthn/admin-reset-session-records-kept` (INFO) at construction when its revoking listener has no session-record step. |
| demo-rest | The shipped listener of `DemoRestServer` revokes the session records as well. |
| Docs | Javadoc of `RevokingCredentialChangeListener` and `DefaultSecurityKeyAdministration`; `docs/dx/5-minute-setup-rest.md`, `docs/security/credentials/playbooks/account-takeover.md`, `FEATURES.md`, the REST skill templates. |
| Tests | `RevokingListenerSessionRecordsTest` (13, new; real `InMemorySessionStore` and `StoreBackedSubjectSessionRegistry`): every cause revokes Alice's `ACTIVE` and `EXPIRED` records, not Bob's; a change with a tenant revokes in that tenant only; no record counts as an empty revocation; a failing session store (JDK proxy) and a `null` answer are reported; `failClosed()` without the version store is still refused. `RestStatusChangeRevokesSessionRecordHttpTest` (2, new, `jCustos-rest`; JDK `HttpServer` on loopback, no version filter): `200`, `ACTIVE -> COMPROMISED`, `401` with a `SessionInvalidated` of reason `Revoked`; without the step the session survives. |

### A key reset is not overtaken by an issuance in flight (SC048, CWE-362, CWE-367, decision SC048-D1)

| Area | Change |
|---|---|
| `WebAuthnCredentialStore.removalEpoch()` and `addIfNotRemovedSince(record, epoch)` (new, abstract, experimental) | Every `removeAllFor` raises the store's removal epoch, also when it finds no key; a single `remove`, `add` and `update` leave it alone. The conditional insert refuses a record with `SecurityKeyStoreRefusal.Stale` when the epoch moved on, atomically with the insert. One epoch per store, started at a random value (decision SC048-D1, option a). `InMemoryWebAuthnCredentialStore` and `EclipseStoreWebAuthnCredentialStore` implement it; the Eclipse Store keeps the epoch as working state of the process. |
| `DefaultWebAuthnCeremonyService` registration | The start reads the epoch after the admission and stores it in the ceremony (`CeremonySpec.withRemovalEpoch`, new component `CeremonyRecord.removalEpoch`); the finish stores the key only with `addIfNotRemovedSince`. A key whose ceremony began before a reset or an emergency revocation of keys is refused with the new `CeremonyError.KeysReset` (`webauthn/keys-reset`, not counted as a failed factor), logged as WARN `webauthn/registration-overtaken-by-reset` and audited as `SecurityKeyRegistrationRejected`; REST answers `410`, the Vaadin panel the "expired" text. A registration that overlaps the reset of another account is refused the same way and started again. |
| `DefaultSecurityKeyAdministration.resetKeys` | After the keys, the reset removes the step-up assurances and retires the recovery codes a second time, before the audit and the revocation. A failure of these two steps no longer skips the audit and the revocation: the reset then answers `Unavailable` after them and a repeat completes it. |
| `DefaultRecoveryCodeService.regenerate` | Checks the fresh proof once more after the generation was stored; when it no longer holds, the generation is retired, nothing is handed out, and `FreshProofRequired` (or `Unavailable`) is answered (WARN `recovery-code/generation-overtaken`). Together with the order above, a reset leaves no generation that a request admitted before or during the reset produced. Until now a regeneration admitted just before the reset stored codes after it. |
| Docs | Javadoc of `WebAuthnCredentialStore`, the two stores, `CeremonyRecord`, `CeremonySpec`, `CeremonyError`, `DefaultSecurityKeyAdministration`, `DefaultRecoveryCodeService`. |
| Tests | `WebAuthnCredentialStoreContract` (+5: `removeAllFor` raises the epoch in every case, single changes keep it, a stale epoch is refused and stores nothing, the current one behaves as `add`, a conditional add never survives a concurrent `removeAllFor`), proved against two broken stores in `WebAuthnStoreContractsCatchBrokenStoresTest` (+2) and run for both stores. `CeremonyRecordLayoutCompatibilityTest` (1, new, `jCustos-persistence-eclipsestore`): a registration ceremony stored by the released 00.86.00 artefacts in a child JVM is read back with epoch `0`, consumed once, and its key refused as `Stale`; a ceremony started afterwards registers. `SingleUseRecordLayoutGuardTest` pins the new component. `DefaultWebAuthnCeremonyServiceTest` (+4, `RegistrationAgainstReset`): a reset between start and finish refuses the key with `keys-reset` and an audit event, also for an account without keys; a single removal and a ceremony after the reset register; an unreadable epoch is `Unavailable`. `DefaultSecurityKeyAdministrationTest` (+2, `ResetAgainstInFlightIssuance`; JDK proxy over the real code store): a reset that runs between the check and the store of a generation leaves no code and refuses the request; a generation issued between the removal of the keys and the end of the reset is retired. Both fail against the code before the fix. |

### A further security key needs a proof of a second factor (SC049, CWE-308, decisions SC049-D1 and SC049-D2)

| Area | Change |
|---|---|
| `DefaultWebAuthnCeremonyService` registration from a session | An account that already holds a second factor - a usable key of this RP ID, read from the service's own key store, or what `otherSecondFactors(...)` reports - registers a further key only with a fresh proof of `HELD_FACTOR_PROOF_METHODS` (security key, TOTP, recovery code), asked through the method-aware `FreshProofCheck.hasFreshProof(..., accepted)`. The password or a federated sign-in alone opens only the first key of an account without a second factor. A failing source of the held factors counts as holding one, and a check of the application that does not implement the method-aware variant refuses every further key (fail closed, decision SC049-D1, option c). Until now a hijacked session with the password planted a persistent key of its own next to the holder's. |
| `Builder.otherSecondFactors(OtherSecondFactors)` (new, experimental), `OtherSecondFactors.totp(TotpCredentialStore)` (new, experimental) | The second factors besides the keys; default `none()`. Configure `OtherSecondFactors.totp(totpStore)`, with `.or(OtherSecondFactors.recoveryCodes(service))` where recovery codes are issued, so that an account with TOTP alone needs a TOTP proof for its first key as well. |
| Second mandatory key (decision SC049-D2, option a) | A role that requires two keys registers the second one after a step-up with the first: the panel's confirm-with-key button and the REST step-up endpoints, both present already. |
| REST | The `401 webauthn/fresh-proof-required` of a registration carries the message `MESSAGE_FRESH_PROOF_REQUIRED`; the challenge stays `StepUp method="REAUTH"`. |
| Docs | Javadoc of `DefaultWebAuthnCeremonyService`, `FreshProofCheck`, `OtherSecondFactors`, `WebAuthnRestHandler`; `docs/dx/5-minute-setup-vaadin.md`, `docs/dx/5-minute-setup-rest.md`, `FEATURES.md`, the skill templates. |
| Tests | `DefaultWebAuthnCeremonyServiceTest` (+8, `HeldFactorProof`): the first key with the password; with a key the password is refused and a key proof opens; TOTP and a recovery code count, an enrolment link does not; an old key proof is not fresh; revoked keys and keys of another account are no held factor; a configured `otherSecondFactors` source; failing sources (failure, exception, failing key store) fail closed; a method-blind check refuses a further key but opens a first one. `WebAuthnRestRegistrationHttpTest` (+1): a second key from a password session gets `401`, after a step-up with the first key over HTTP it is registered. `TotpServiceBuildingBlocksTest` (+1): `OtherSecondFactors.totp` per account and tenant, failing and `null`-answering stores are undecided. `SecurityKeyManagementPanelBrowserlessTest.addTwoKeys_withTwoKeyGuidance` now confirms with the first key before the second; the registration helpers of the webauthn tests record a key proof for a further key. |

### `TokenDigestRecord.verifierDigest()` returns a copy (SC050, CWE-495, CWE-374)

| Area | Change |
|---|---|
| `TokenDigestRecord` | The record accessor `verifierDigest()` is overridden and returns a fresh copy of the digest, like `copyVerifierDigest()`, the single-use token records (`TokenMaterial`, `BasicSingleUseToken`, `TokenFormat.MintedToken`, `RecoveryCodeRecord`, `EnrolmentLinkRecord`) and `ResetLink` already do. Until now the compiler-generated accessor handed out the internal array: code in the same process that zeroed the result after use - the pattern jCustos applies to every digest copy - or wrote into it changed the stored digest of a password-reset link in `InMemoryResetTokenStore`, which hands out the stored instance. A zeroed digest made the link unusable; a digest written in made a verifier of the caller's choice match. No shipped caller used the accessor. `equals` compares the digest with `MessageDigest.isEqual`, as the verification path does. |
| `ResetTokenStoreContract` (testkit) | New case: zeroing the digest array read from a found record leaves the stored record unchanged. |
| Docs | Javadoc of `TokenDigestRecord` (copy on construction and on every read) and of both accessors. |
| Tests | `TokenDigestRecordTest` (+3): the accessor returns a fresh array; zeroing it keeps the record verifiable; writing another token's digest into it does not make that token's verifier match. `InMemoryResetTokenStoreTest` (+1): zeroing the digest of a found record leaves the stored record verifiable. The contract case runs for the in-memory and the Eclipse Store reset-token stores. Without the change the four core cases fail. |

### Remember-me: a failing audit sink is logged with its exception class only (SC051, CWE-117, CWE-532; addition to SL019, SL052 and SL210)

| Area | Change |
|---|---|
| Cause | SL052, SL210 and SL019 of this release had already scrubbed the user names and subject ids of the WARN lines in `MassCredentialStatusChange`, `PasswordChangeService`, `PasswordResetService` and `StoreBackedRememberMeService`, and reduced the exception text of the credential lines to the class. One line still carried the message of a failing audit sink, scrubbed to one line but complete: `authentication/remember-me-replay-not-audited` and `authentication/remember-me-account-inactive-not-audited`. A sink may repeat the event, the subject id included, or its own data in that message. |
| `StoreBackedRememberMeService` | The two lines name the exception class only, as every other audit-sink failure since SB23 and ER33-D1. The line of a failing token store (`authentication/remember-me-account-inactive-revoke-failed`) keeps the scrubbed message (SL210-D1). |
| `MassCredentialStatusChange` | The WARN line of a failing audit sink during an emergency status change starts with the key `credential/mass-change-audit-failed:`, like its neighbours; the rest of the line is unchanged. |
| Tests | `RememberMeReplayLogScrubTest.failingSinkLineIsOneLine` now asserts the exception class and the absence of the sink's message (`sink down`, `secret=s3cr3t`); it fails without the change. `CredentialLogInjectionTest` covers the credential lines. |

### A WebAuthn ceremony is bound to the origin of its adapter (SC052, CWE-346, decision SC052-D1)

| Area | Change |
|---|---|
| Cause | With more than one configured origin, `DefaultWebAuthnCeremonyService` only checked that the binding's origin and the origin the browser signed were both in the configured set. An assertion signed on one configured origin - for example a public portal with an XSS flaw - finished a ceremony started through the adapter of another configured origin, such as an administration interface under the same RP ID; a ceremony started through one origin could also be finished through another with the same binding key and scope. A deployment with one origin per instance (Architecture 6.1) was not affected. |
| `WebAuthnConfiguration.configuredOrigin(String)` (new, experimental) | The canonical form of the configured origin that a spelling names (`https://Example.org:443/` gives `https://example.org`), as `Result`; `allowsOrigin` delegates to it. |
| Signed origin (gap A) | The ceremony service hands webauthn4j the canonical origin of the ceremony's binding as the only allowed origin - for registration, assertion and the dummy-key check alike. A response signed on another origin, configured or not, is refused as `webauthn/origin-rejected`. |
| `CeremonyBinding` (gap B, decision SC052-D1, option a) | The origin is part of `digest()`: a new domain `jcustos/webauthn-binding/v3` over key, scope and origin, each preceded by its length; the separate digest of an unscoped binding is gone. New `withOrigin(String)` (experimental). The service replaces the reported origin with its canonical form before it opens or consumes a ceremony, so the spellings of one origin still name one binding. A finish through another origin is refused as `webauthn/binding-mismatch` and leaves the ceremony usable for its own origin. `maxPendingPerBinding` now counts per key, scope and origin. The stored form of `CeremonyRecord` is unchanged. |
| `WebAuthnCeremonyStoreContract` (testkit) | `bindingIsTheKey` is reversed: the same binding key from another origin is another binding (`BindingMismatch`), and the ceremony stays usable. A store that compares the digest, as the shipped ones do, passes unchanged. |
| Adapters | `WebAuthnRestHandler`, `EnrolmentEndpoints`, `SecurityKeyCeremonies` and the enterprise `AuthorizationEndpoint` report one configured origin each and need no change; the origin is still never taken from a request header. |
| Docs | Javadoc of `CeremonyBinding`, `WebAuthnCeremonyStore`, `WebAuthnConfiguration`, `DefaultWebAuthnCeremonyService`, `WebAuthnRestHandler`, `SecurityKeyCeremonies`; `FEATURES.md`; Architecture WebAuthn 6.1. |
| Tests | `DefaultWebAuthnCeremonyServiceTest` (+7, `OriginOfTheCeremony`, a service with the origins `https://portal.example.com` and `https://admin.example.com`): a passwordless and a second-factor assertion signed on the portal do not finish an admin ceremony (no sign-in audited, the key unchanged), a registration signed on the admin origin does not finish a portal ceremony; a ceremony started through the admin origin is refused through the portal and then finishes through the admin origin; both origins still work on their own, a non-canonical spelling still names its origin, a foreign origin stays refused. `WebAuthnConfigurationTest` (+1, `configuredOrigin`), `WebAuthnCeremonyTypesTest` (+1: the origin narrows the digest, no split of key, scope and origin collides). Without the change four of the seven service cases fail (the three of gap A and the one of gap B). `CeremonyRecordLayoutCompatibilityTest` (SC048, Eclipse Store): a registration ceremony written by 00.86.00 is now refused as `BindingMismatch` by its own binding; the legacy mapping of the removal epoch is checked on the record read below the binding check. |

### `NewAdministrator` no longer prints the password hash and the address (SC054, CWE-532, CWE-916; addition to SL013)

| Area | Change |
|---|---|
| Cause | SL013 of this release masked `PasswordHash.toString()`. The record `NewAdministrator`, which carries the initial administrator from `InitialAdminBootstrapService` to the `AdministratorAccountStore`, still printed its components: the serialised `$pwh$` envelope with salt and derived key, and the e-mail address. A store of one's own that logged the record it was handed, or an exception message that formatted it, carried verifier material for an offline attack on the administrator password. |
| `NewAdministrator` | `toString()` prints `NewAdministrator[username=…, displayName=…, email=<present>, passwordHash=<redacted>]` (`<absent>` without an address). The components, `equals` and the stored form are unchanged. |
| Guard tests | `SecretBearingRecordToStringGuardTest` knows the component names `passwordHash` and `innerHash` and checks `NewAdministrator` in its self-check. The six names of a stored password hash (`encoded`, `encodedHash`, `storedHash`, `salt`, `passwordHash`, `innerHash`) are now in all 28 copies of the guard in the other library modules as well (decision SC054-D1); the package lists stay with decision T4-D2. |
| Tests | `NewAdministratorTest` (2, new): neither the envelope, its salt, its derived key nor the address appear in `toString()` or `String.valueOf`; an absent address prints `<absent>`. `InitialAdminBootstrapServiceTest.storedRecordPrintsNoHash` (new): the record handed to a real recording store carries the `$pwh$` envelope and prints none of it. Without the override all three cases and the guard fail. |

### Refresh-token and remember-me stores without atomic operations are a visible choice (SC055, CWE-367, CWE-613, CWE-294, decisions SC055-D1 and SC055-D2)

| Area | Change |
|---|---|
| Cause | Since 00.84.00 (JS-SEC-128, JS-SEC-129) rotation and revocation rely on atomic store operations. `RefreshTokenStore` and `RememberMeTokenStore` still shipped default methods for them that keep the races of the earlier releases - a logout everywhere that lands during a rotation or an issuance is undone - and, for remember-me, keep no rotation trail, so a stolen token presented again is not recognised. A store written for 00.83 compiled unchanged and nothing told its author. |
| `RefreshTokenStore` | `rotate`, `saveUnlessInvalidated` and the marking `deleteBySubject(tenant, subject, invalidBefore)` are abstract. **Breaking for stores of one's own** - see Upgrading. |
| `RememberMeTokenStore` | `markRotated`, `findRotated`, `rotate`, `saveUnlessInvalidated` and the marking `deleteBySubject` are abstract. **Breaking for stores of one's own** - see Upgrading. |
| `LegacyRefreshTokenStore`, `LegacyRememberMeTokenStore` (new, experimental) | The former defaults, unchanged, as abstract classes; a store that knowingly keeps the non-atomic, trail-less behaviour extends them. Static `isAtomic(store)` and, for remember-me, `keepsRotationTrail(store)` tell whether a store keeps one of their implementations (a subclass that overrides an operation itself counts as implementing it). Codes `authentication/legacy-refresh-store-not-atomic`, `authentication/legacy-remember-me-store-not-atomic`, `authentication/legacy-remember-me-store-no-trail`. |
| `TokenService`, `StoreBackedRememberMeService` | Log the codes as WARN once per store class when they are built (the line names the store class, never a token or a subject); `withSignInGate` copies do not repeat it. New `storeIsAtomic()` and, for remember-me, `storeKeepsRotationTrail()` (experimental). |
| Bootstrap | New finding `dx/refresh-tokens-store-not-atomic` for a `TokenService` registered through `.refreshTokens(...)` whose store is not atomic - gate class UNSAFE: a WARNING in COMMUNITY_DEFAULTS, DEVELOPMENT and PRODUCTION, an ERROR in STRICT (decision SC055-D2, as SL014-D1). |
| Testkit | `RefreshTokenStoreContract` and `RememberMeTokenStoreContract` gain `sc055StoreDoesNotKeepTheLegacyOperations`: a store that does not opt out with `implementsAtomicRotation()` / `implementsRotationTrail()` must not keep a legacy implementation. |
| Shipped stores | The in-memory and Eclipse Store stores implement all operations, as before; they are not reported. |
| Tests | `LegacyTokenStoreDiagnosticTest` (8, new): the eight operations are abstract; the probes tell legacy, partly overridden and fully overridden stores apart; each service reports a legacy store exactly once per class and code, also across copies, and stays quiet for the shipped stores; a legacy store still issues and rotates. Without the reports three cases fail. `TokenStoreContractsCatchLegacyAdapterTest` (2, new, testkit): the new contract case fails for a store on the adapter without the opt-out and passes for the shipped stores. `DirectServiceBootstrapTest` (+1): WARNING in PRODUCTION, ERROR in STRICT, nothing for the in-memory store. `FindingCodeGateTableTest` pins the gate row. The test stores of core and testkit that relied on the defaults extend the adapters. |

### A TOTP credential is only used for the account that it names (SC056, CWE-639, CWE-345, decision SC056-D1)

| Area | Change |
|---|---|
| Cause | `TotpVerificationService` opened the sealed secret with the associated data built from the record the store returned (`record.associatedData()`), not from the account it had asked for. A store that returned the record of another account under the key of the victim - a faulty or manipulated store, a copied storage entry - made the AES-GCM binding check that record against itself: the code of the other account signed in as the victim, and a reseal after a key rotation wrote the foreign secret under the victim. |
| `TotpVerificationService` | Checks that the returned record names exactly the requested tenant and subject; otherwise the check is refused as `Unavailable`, nothing is counted, the attempt is given back, and a WARN line with the new code `TotpCredentialStore.IDENTITY_MISMATCH_CODE` (`totp/credential-identity-mismatch`, experimental) is written without account ids. The secret is opened and resealed with the associated data of the requested identity. |
| `EclipseStoreTotpCredentialStore` | `find`, the duplicate check of `activate` and `compareAndSet` refuse a stored value that names another account than its key with an `IllegalStateException` carrying the code and log it without ids. `InMemoryTotpCredentialStore` checks the same. |
| `TotpCredentialStore` and testkit | The SPI Javadoc states the rule "identity of the record". `TotpCredentialStoreContract` asserts the identity of every returned record and gains `foreignValueUnderAnotherKeyIsNotReturned` behind the new hook `plantForeignValue(...)` (skipped where a binding cannot plant a value; the Eclipse Store binding plants one). |
| Docs | Javadoc of `TotpCredentialStore`, `TotpCredentialRecord`, `TotpSecretCipher`, `AesGcmTotpSecretCipher`; `docs/operations/second-factors.md` (key section and log table: the code is an alarm); `FEATURES.md`. |
| Tests | `TotpCredentialIdentityTest` (4, new, core): with a store that returns the record of `alice` for `bob`, sign-in and step-up are refused seven times as `Unavailable` without counting, the WARN line carries no ids, `alice` still signs in; no reseal after a key rotation; a control run over the real store. Without the change three cases fail. `EclipseStoreTotpCredentialIdentityTest` (1, new): a value of `mallory` planted under the victim's key survives a restart and is refused on every path, the slot of `mallory` still works. `TotpStoreContractCatchesBrokenStoresTest` (+1): the new contract case fails for a store that returns a planted value. |

### `LoginAttemptStore` without atomic attempt operations (SC053) - already fixed by SL014

SC053 describes the same gap as SL014: the attempt operations of `LoginAttemptStore` are abstract since this release, the former defaults are `LegacyLoginAttemptStore`, and `bruteforce/store-not-atomic` reports such a store (see the SL014 entry). No further change.

### A security-version snapshot without a tenant is refused, not filed under the default tenant (SC057, CWE-613, CWE-754, decision SC057-D1)

| Area | Change |
|---|---|
| Cause | `JCustosVersionKey` and `VaadinJCustosVersionContext.record(...)` turned a missing tenant into `TenantId.DEFAULT`. A `SubjectIdResolver` whose `tenantFor` answered `null` for an account of another tenant thus had its sessions checked against the counter of the default tenant: a password change or a revocation that raised the counter of the real tenant never ended them, while a change in the default tenant ended sessions it did not concern. |
| `JCustosVersionKey`, `VaadinJCustosVersionContext.record(...)` | Refuse a `null` tenant with a `NullPointerException` (`tenant must not be null`). |
| `JCustosVersionEnforcer` | A snapshot without a tenant is treated as stale: `SessionStale` with drift to the next version is published, and a rate-limited WARN line with the new code `JCustosVersionEnforcer.TENANT_UNRESOLVED` (`session/version-tenant-unresolved`, experimental) is written without subject id. |
| `LoginSessionRotation` | When `tenantFor` answers `null`, `afterLogin` refuses the login with `SnapshotCapture.FAILED` (the reason of SL212) and the same WARN line; `readVersionOf` answers `VERSION_UNREADABLE`. `LoginView`, the OAuth2 callback, the second-factor login and the WebAuthn login share this path. |
| `VaadinJCustosVersionChangeBridge` | A session whose subject has no tenant has no key: a version change of the default tenant no longer reaches it. |
| Docs | Javadoc of `SubjectIdResolver.tenantFor` ("never return null"), `JCustosVersionKey`, `JCustosVersionEnforcer`, `VaadinJCustosVersionContext`, `LoginSessionRotation`; the `SubjectIdResolverImpl` templates of the hardening skills and the three hardening demos rendered from them (which also gain the SC062 comment the templates already had, so `HardeningSkillTemplateParityTest` passes again); `docs/skills/claude/jcustos-vaadin-oidc/SKILL.md`; `FEATURES.md`. |
| Tests | `JCustosVersionEnforcerTest` (`nullTenantIsStale`, `realTenantStillChecked`), `InMemoryJCustosVersionStoreTest` and `VaadinJCustosVersionContextTest` (`nullTenantIsRejected`, replacing `nullTenantBecomesDefault`), `LoginViewJCustosVersionCaptureTest` (`nullTenant_refusesTheLogin`, `throwingTenantFor_refusesTheLogin`), the shared path pinned for every other caller of `afterLogin` - `SecondFactorLoginVersionBindingBrowserlessTest` (`nullTenant_refusesTheLogin`, `throwingTenantFor_refusesTheLogin`), `OAuth2CallbackSessionRotationTest` (`nullTenant_loginIsAborted`, `throwingTenantFor_loginIsAborted`) and `SecurityKeyLoginSupportBrowserlessTest` (`nullTenant_endsTheSession`, `throwingTenantFor_endsTheSession`), each with a tenant that goes missing or fails during the rotation - `VaadinJCustosVersionChangeBridgePipelineTest` (`noSnapshot_nullTenant_defaultChangeDoesNotReachTheSession`). Without the change each of the `nullTenant` cases fails. The REST counterpart (`RestJCustosVersionContext` still maps a `null` tenant onto `TenantId.DEFAULT`) is recorded as a follow-up (`c8a780b9`). |

### Live session ids no longer appear in the text form of records (SC058, CWE-532, decision SC058-D1; addition to JS-SEC-127 and SL056)

| Area | Change |
|---|---|
| Cause | `LoginSessionRotation.Outcome` (`previousSessionId`, `currentSessionId`), `VaadinJCustosVersionContext.Snapshot`, `BackChannelLogoutOutcome.Accepted` (`terminatedSessionIds`), `SessionContext`, `LoginAttemptContext`, `LogoutOutcome` and two private records printed the raw HTTP or framework session id through the generated record `toString()`. A debug line, an assertion message or an exception carrying one of them put a live session credential into the log. `SecretBearingRecordToStringGuardTest` did not know these component names. |
| Records | Written `toString()` that prints `SessionRef.of(...)` references (`sref-` and 16 hex digits; idempotent, so an id that already is a reference prints unchanged) instead of the ids: `LoginSessionRotation.Outcome`, `VaadinJCustosVersionContext.Snapshot`, `SessionLifetimeListener.Ending` (private), `BackChannelLogoutOutcome.Accepted`, `SessionContext` (also only the class of the subject and the number of attributes), `LoginAttemptContext`, `LogoutOutcome`, `InMemorySubjectSessionRegistry.Registration` (private). Accessors and `equals`/`hashCode` are unchanged. `SessionId` already masked itself (SL056). |
| Guard | `previoussessionid`, `currentsessionid` and `terminatedsessionids` are secret names in all 29 library copies of `SecretBearingRecordToStringGuardTest`; `sessionid` counts as secret in the packages `session`, `bruteforce` and `logout` of jCustos-core and `session` of jCustos-vaadin (package-bound, because audit events carry a `SessionRef` under that name). The self-checks name the new records. The package lists of the other copies follow decision T4-D2. |
| Docs | Javadoc of `LoginSessionRotation.RotationHook` and `Outcome` (the accessors and the hook arguments are live credentials); `docs/dx/5-minute-setup-oidc.md`; `docs/skills/claude/jcustos-vaadin-oidc/SKILL.md`; `FEATURES.md`. |
| Tests | `SessionIdTextFormTest` (4, new, core), `LoginSessionRotationOutcomeToStringTest` (3, new, vaadin), `LoginSessionRotationPreLoginUiTest` (`outcomeOfARealRotation_printsReferencesOnly`, which compares the printed values, because the short ids of a browserless session also occur inside the hex digits of a reference), and the two guard tests. Without the change the new tests and the guards fail. |

### A failing logout listener can reach the caller, and two silent teardown steps are logged (SC059, CWE-390, CWE-778, decision SC059-D1; completes SL057 and ER33)

| Area | Change |
|---|---|
| Already fixed | SL057 (`LogoutIncomplete`, the retry of an incomplete session, `logoutWithOutcome`) and ER33 (WARN `logout/listener-failed`) cover steps 1 to 3 of the finding. |
| `SubjectClearingLogoutService` | New opt-in `failClosed()` / `failsClosed()` (experimental): after the whole logout - every listener for every session, the audit, the retry memory - a listener failure is thrown as `IllegalStateException` starting with `logout/listener-failed` and naming the number of failed calls only. A subject-store failure is thrown first, with the listener failure attached as suppressed. The default stays non-blocking. |
| `VaadinLogoutService` | `failClosed()` / `failsClosed()` pass the choice to the core service; the teardown is unchanged and the exception follows it. The sessions the core already audited are no longer audited a second time when the core throws. The steps `token-credential` and `session-policy` no longer swallow a failure silently: WARN `logout/teardown-step-failed` with the step name and the exception class. |
| Docs | Javadoc of both services; `FEATURES.md` (`LogoutListener`, `VaadinLogoutService`). |
| Tests | `SubjectClearingLogoutFailClosedTest` (3, new, core): with a token store that is down for one session, `failClosed()` throws after both sessions were notified and audited, the message carries no id, the next logout reaches the incomplete session; the default does not throw. `VaadinLogoutServiceTest` (+3): the exception after the teardown of all sessions (one `LogoutPerformed`, not two) and of the current session; the default does not throw. Without the change the fail-closed cases fail. |

### Invisible characters no longer create a second account, and look-alike names are refused on registration (SC060, CWE-176, CWE-1007, decision SC060-D1)

| Area | Change |
|---|---|
| Cause | `SubjectKeyCanonicalizer.defaults()` kept zero-width and other format characters inside a name: `ali` + U+200B + `ce` was an account key of its own that every list showed as `alice`, with its own throttle counter. A name with a Cyrillic `a` was a second key as well, and nothing refused it at registration. The Javadoc claimed that visually identical names share one key. |
| `SubjectKeyCanonicalizer.defaults()` | Removes every Default_Ignorable_Code_Point (U+00AD, U+034F, U+061C, U+115F-1160, U+17B4-17B5, U+180B-180F, U+200B-200F, U+202A-202E, U+2060-206F, U+3164, U+FE00-FE0F, U+FEFF, U+FFA0, U+FFF0-FFF8, U+1BCA0-1BCA3, U+1D173-1D17A, U+E0000-E0FFF) and every other `Cf` character, anywhere in the name, before and after NFKC; the key stays an NFKC fixpoint. Look-alike letters of other scripts are deliberately not folded; the Javadoc says so. `exact()` is unchanged. |
| `SubjectNamePolicy`, `SubjectNameRejection` (new, experimental, `util`) | Check a name that is to be registered: `EMPTY` (empty once canonicalised), `INVALID_CHARACTER` (Cc, Cf, Co, Cn, unpaired surrogates, and every invisible character the canonicaliser removes - one shared predicate, so the variation selectors, U+034F and the Hangul fillers of the categories `Mn` and `Lo` are refused as well and never enter a stored spelling, whichever canonicaliser the store uses), `MIXED_SCRIPTS` (beyond UTS #39 "Highly Restrictive": one script, or Latin with Han and Hiragana/Katakana, Bopomofo or Hangul). Result-based; `permissive()` is the named opt-out. Single-script look-alikes need `confusables.txt` and are not detected. |
| `InMemoryCredentialStore` | `register` applies `SubjectNamePolicy.defaults()` and refuses with an `IllegalArgumentException` carrying the code, not the name; the new constructor `(canonicalizer, namePolicy)` takes another policy. Lookups never apply it. |
| `DefaultIgnorables` (new, package-private, `util`) | The one predicate for the invisible characters: the canonicaliser removes what it names, the name policy refuses it. |
| Docs | Javadoc of `SubjectKeyCanonicalizer`, `SubjectNamePolicy`, `InMemoryCredentialStore`; `FEATURES.md`. |
| Tests | `SubjectKeyCanonicalizerTest` (+4: 29 invisible characters inside and around the name, fixpoint around combining marks, Cyrillic `a` stays apart, the store finds `alice` under the invisible variant and refuses it as duplicate), `SubjectNamePolicyTest` (8, new, every non-ASCII character written as a Unicode escape; `refusesInvalidCharacters` covers U+FE0F, U+034F, U+3164, U+115F, U+FFA0, U+E0100, U+17B4 and U+180B in Latin and Hangul names, `refusesWhatTheCanonicalizerRemoves` walks every code point that `defaults()` removes from inside `alice`, `exactStoreRefusesInvisibleVariants` keeps the invisible variants out of a store keyed with `exact()`), `InMemoryLoginAttemptPolicyTest` (`invisibleCharactersShareTheCounter`: failures under four invisible variants from four addresses lock `alice`). `CredentialLogInjectionTest` registers its line-break name through `CredentialTestKit(SubjectNamePolicy.permissive())`. Without the change the canonicaliser, policy and throttle cases fail; without the shared predicate three of the policy cases fail. |

### Session durations beyond the `Instant` range (SC061) - already fixed by SL058

SC061 describes the overflow that SL058 removed: `SessionDurations.elapsedBeyond` in `SweepingSessionStore` and `TimeoutSessionPolicy`, the DX bootstrap refuses durations beyond the `Instant` range, and `SessionEvictionOrder.isRetired` compares without overflow (see the SL058 entry; `RestSweepingStoreRevocationHttpTest`, `SessionBootstrapTest`, `SessionDurationOverflowTest`). No further change.

### The subject-tenant attribute can no longer override the resolver's tenant (SC062, CWE-639, CWE-863)

| Area | Change |
|---|---|
| `JCustosPolicies.sameTenant(..)`, `sameTenantAllowingDefault(..)`, every overload (`jCustos-core`), behaviour change | A new first deny rule compares the access attribute `subjectTenantId` (`SUBJECT_TENANT_KEY`, or the key passed in) with the tenant the registered `SubjectIdResolver.tenantFor(..)` answers for the signed-in subject. When the resolver answers a real tenant - neither `TenantId.DEFAULT` nor the reserved identifier - and the attribute names another one, the policy denies with the reason `subject tenant attribute contradicts the resolved subject tenant`, visible in `PolicyEvaluated`. Until now the attribute won whenever it was set and the resolver was not asked: an application that copied the tenant of the request (subdomain, header, path) into the attribute let a user of `acme` read a document stored under `globex` by calling `globex.example.com`, although its own resolver knew the user belonged to `acme`. The attribute can now only narrow the decision. A resolver answering `DEFAULT` - a lambda, the default of the DX bootstraps - counts as "tenant unknown", so the attribute decides as before (SB69 unchanged); without a resolver or without a bound subject nothing changes either. The resolver is asked only when the attribute is set. |
| Docs | Javadoc of `sameTenant(..)` (subject side and the source the attribute must come from: the user directory, the session, a verified claim - never the request), its overloads and `sameTenantAllowingDefault(..)`, `fallsBackToDefault`, `TenantId` (a request tenant is no subject tenant) and `SubjectIdResolver.tenantFor` (a non-`DEFAULT` answer is authoritative); `FEATURES.md` (`SubjectIdResolver<U>`, `@RequiresPolicy`); the `SubjectIdResolverImpl` templates of the `jcustos-rest-hardening`, `jcustos-vaadin-hardening` and `jcustos-standalone-hardening` skills. `RELEASE-NOTES-00.84.00.md` stays as history. |
| Tests | `JCustosPoliciesTest` (+6; real `InMemorySubjectStore`, real `SubjectIdResolver`, real `InMemoryResourceResolverRegistry` over a map): alice of `acme` with the attribute `globex` on the `globex` document is denied with the conflict reason by `sameTenant("p")`, by `sameTenant(.., STORED_REQUIRED)` and by `sameTenantAllowingDefault("p")` (before: granted), and with a `TenantId` attribute as well; an agreeing attribute still grants; a lambda resolver leaves the decision to the attribute (`RestTenantPolicyHttpTest` relies on it); without a resolver the attribute decides; without an attribute the resolver path is unchanged. |

### `@SecureRoute` matches roles and permissions as the enforcer does (SC063, CWE-863)

| Area | Change |
|---|---|
| `SecureRouteEvaluator` (`jCustos-vaadin-starter`), behaviour change | `@SecureRoute(roles = ...)` is matched with `RoleMatcher.containsAnyImplied` under the `RoleHierarchy` registered in `JCustosServiceResolver.roleHierarchy()`, looked up at every navigation (any-of, as before); `@SecureRoute(permissions = ...)` with `PermissionMatcher.containsAll` (all-of, as before; `admin:*` covers `admin:lockouts`, not `administrator:x`). Until now both compared exactly, so a `SUPER_ADMIN` inheriting `ADMIN` or a holder of `admin:*` was refused a route that `@RequiresRole`/`@RequiresPermission` on the same route admit. Roles and permissions stay AND-composed. |
| Already delivered in this release | `PermissionGuard`, `SecuredVisibility` (and with it `SecuredButton`, `SecuredRouterLink`, `SecuredMenuItem`, `SecuredUi`, the TOTP, security-key, lockout and session administration views and the route `/session-management`) and `SubjectPredicates` (and with them `JCustosPolicies.ownerOrAdmin`/`anyRoleOrPermission`) follow the enforcement matchers since SL023 and SL025; `OperationVisibilityService` and `PermissionBasedAccessEvaluator` since ER35. SC063 closes the last exact matcher. |
| `demo-vaadin-rest-client` | `ProjectRoleAccessEvaluator` uses `RoleMatcher.containsAnyImplied` with the registered hierarchy instead of the exact `containsAny`, because applications copy it. |
| Docs | Javadoc of `SecureRoute`, `SecureRouteEvaluator` and `RoleHierarchy` (the list of enforcement points that run `impliedRoles`); `FEATURES.md` (`RoleHierarchy`, `PermissionMatcher`); `docs/dx/5-minute-setup-vaadin.md` (section "Guard a route"); `docs/skills/claude/jcustos-standalone/SKILL.md` (`PermissionGuard`). |
| Tests | `SecureRouteEvaluatorTest` (+4): `roles = "ADMIN"` for `SUPER_ADMIN` under `StaticRoleHierarchy` and `permissions = {"admin:lockouts", "admin:sessions"}` for `admin:*` are granted (before: forbidden), a hierarchy registered after the first evaluation is honoured, and no over-admission: `ADMIN` does not imply `SUPER_ADMIN`, `adm:*` does not cover `admin:x`, `admin:*` does not cover `administrator:x`, a role without the permission stays forbidden. `SessionManagementAccessTest` (+1, `jCustos-dx-vaadin`): `admin:*` and an inherited `ADMIN` meet the requirement of `/session-management`. `ExactMatcherScanTest` (new, `jCustos-core`): no `src/main` of a `jCustos-*` or `demo-*` module compares roles or permissions literally, except the two `hasRoleExactly`/`hasPermissionExactly` pairs. |

### A failing resolver or policy is refused, never granted (SC064, CWE-636, CWE-755; completes SC010)

| Area | Change |
|---|---|
| Already delivered by SC010 | The core of the finding - a throwing `ResourceResolver` that left a `denyIf(..)` rule over resource attributes without attributes, so that a broader allow rule granted - is closed since SC010: `RequiresPolicyEvaluator` refuses such a reference with `Forbidden("resource-not-found")` before the policy runs (decision SC010-D2, option a, instead of the `resource-unresolvable` the finding proposed). |
| `ResourceResolution.of(..)` (`jCustos-core`), behaviour change | A registry that answers "no resolver" for the tenant question - an application registry that keeps its resolvers out of `find(..)` - and then throws in `resolveAttributes`, or answers `null` there, is `Unresolved` with `resource-not-found`. Until now it counted as a type without a resolver and the policy ran with empty attributes: the remaining fail-open path of the finding. |
| `RequiresPolicyEvaluator` (`jCustos-core`), behaviour change | A policy that throws while it is evaluated - a predicate over a backend that is down - or a name-only registry whose `evaluate(..)` throws or answers `null` is refused with the new reason `policy-evaluation-failed` (`REASON_EVALUATION_FAILED`, experimental): `Forbidden` from `evaluate(..)`, `Denied` from `evaluateDecision(..)` and `previewDecision(..)`, one `PolicyEvaluated(Denied)` event, and a WARN line with the policy name scrubbed and bounded and the exception class only (RF02). Until now the exception left the evaluator, against its "never throws" contract: the adapter answered `500` and nothing was audited. `JCustosEnforcer.requirePolicy(..)` answers it with `AccessDeniedException`, `@SecureRoute(policy = ...)` with `Forbidden`. |
| `SecuredUi.requiresPolicy(..)` (`jCustos-vaadin-starter`) | A binding whose policy answers `policy-evaluation-failed` is hidden and disabled in every mode, also with `disableWhenDenied()`, and logs `secured-ui/policy-evaluation-failed` - the treatment a binding that threw on `SecuredVisibility.refreshAll(UI)` already had (SB64). A click on such a control is refused and now audited as `PolicyEvaluated(Denied)`. |
| Docs | Javadoc of `RequiresPolicyEvaluator` (class, `evaluate`, `evaluateDecision`, the new constant) and `ResourceResolution.of`; `FEATURES.md` (`@RequiresPolicy`). |
| Tests | `RequiresPolicyEvaluatorResolverFailureTest` (8, new; real `InMemoryResourceResolverRegistry` and `InMemoryPolicyRegistry`, a resolver over ids, a collecting audit sink): `boom-1` with deny rules over `ContextPredicates` and `ResourcePredicates` is `Forbidden(resource-not-found)` with one `Denied` event (c129: granted resp. thrown before SC010); the secret and the public control documents; the allow form; the policy is not consulted; an application registry that answers no resolver and then throws is refused (before: granted); a throwing policy and a name-only registry that throws or answers `null` are `Forbidden(policy-evaluation-failed)` with one `Denied` event (before: the exception escaped); `evaluateDecision` answers `Denied`. `JCustosEnforcerPolicyFailureTest` (2, new): the same through `JCustosEnforcer.requirePolicy(.., ResourceRef)` with a bound subject. `PolicyFailureLogHygieneTest.resolverFailureIsLoggedWithoutMessageAndScrubbedId` now asserts that the policy is not consulted (`Forbidden(resource-not-found)`); the WARN line is still clean. |

### The remaining audit and notification failure lines carry the exception class only and are throttled (SC065, CWE-532, CWE-117, CWE-779; completes ER33 and SL003)

| Area | Change |
|---|---|
| Already delivered | `StoreBackedJCustosAuditService`, `CompositeAuditService` and `LoggingAuditSink` (SL003), the Vaadin management views (SC088), `StoreBackedRememberMeService` (SC051) and `MassCredentialStatusChange` (SL052, SL210) already logged the exception class only, and the first three throttled their line. |
| `AuditEventBusListener` (`jCustos-events`), behaviour change | `events/audit-sink-failed` no longer carries the scrubbed exception message of the failing audit service - a store or a service of the host may quote the user name of the event in it - but the exception class and the event type only, like `events/audit-resolver-failed`, and appears at most once per `SafeAuditPublisher.WARNING_INTERVAL` (one minute) and listener, with the number of failures so far. |
| `CredentialAuditPublisher` (`jCustos-core`), behaviour change | Publishes through a `SafeAuditPublisher`: `audit/sink-failure` at most once a minute with the event type and the exception class; the stack trace is no longer logged on `DEBUG` either, because it repeats the message. |
| `PasswordResetService`, `EmailVerificationService` (`jCustos-core`, `accountlifecycle`), behaviour change | The audit publications go through a `SafeAuditPublisher` (`audit/sink-failure`, event built inside the guard). A failing `JCustosNotificationSender` is reported as the new WARN `accountlifecycle/notification-failed` with the notification kind, the number of failures so far and the exception class, at most once a minute per service. Until now both lines carried the exception with message and stack trace - a sender that renders the mail or the confirmation link into its exception wrote the plain reset or verification token into the log. |
| Deliberate difference from the finding | The finding proposed a code `accountlifecycle/audit-failed` for the publish steps; they use the shared `audit/sink-failure` of `SafeAuditPublisher` instead, so that there is one way to report a failed audit publication (ER33-D1). |
| Docs | Javadoc of `AuditEventBusListener`, `CredentialAuditPublisher` and the new package-private `NotificationDispatch`; `FEATURES.md` (Audit: the failure lines and their codes). |
| Tests | `AuditEventBusListenerTenantTest`: a service that throws with a message quoting a user name, a forged log line and a secret, under 1000 events - one line, no message, no user name, no `Throwable` handed to the logger. `PasswordResetServiceTest`, `EmailVerificationServiceTest`: a throwing audit service and a sender whose exception contains the plain token, over 51 requests - one `audit/sink-failure` and one `accountlifecycle/notification-failed` line, neither message nor token nor stack trace. `CredentialVerificationObservationTest`: five verifications over a failing service give one line without the message. |

### A refusal of the emergency host command names the host and the requested account (SC066, CWE-778, CWE-223)

| Area | Change |
|---|---|
| `EmergencyAccessRejected` (`jCustos-core`, experimental) | Two optional components `host` and `requestedAccount` after `tenant`. `host` is stored like the host of `EmergencyAccessIssued` (blank becomes `null`); `requestedAccount` is the account name the operator gave, scrubbed and cut to 128 characters - a claim, not a resolved account. `subjectId` keeps naming a resolved account only. `auditFields()` writes both before `tenant`, which stays the last field; absent values are left out, so records without them keep their fields and their chain bytes. The forms with four, five and six components remain (`host` and `requestedAccount` `null`); the redemption in the web path uses them and keeps its `sessionRef`. |
| `EmergencyAccessService` (`jCustos-admin-cli`), behaviour change | Every refusal of `issueEmergencyLink` - also `MALFORMED`, `THROTTLED`, `PUK_INVALID` and `UNAVAILABLE` before the PUK check, and `NOT_ELIGIBLE` for an account nobody has - carries the host and the requested account; the WARN `emergency/access-rejected` names the requested account as well. A name that reads as a PUK, also one with a wrong check symbol, is recorded as `<puk-shaped>` (`PUK_SHAPED_ACCOUNT`), so that a PUK typed into `--account` never reaches the log, the alarm, the SIEM or a webhook; this holds for the WARN `emergency/not-eligible: no account` as well, which until now logged the raw name - and with it a PUK that stays valid after the `NOT_ELIGIBLE` refusal. Until now the records named neither, and PUK guesses could not be tied to a node, its counter and lock-out, or to the account they aimed at. |
| `EmergencyAccessRejectedEvent` (`jCustos-events`, experimental) | Components `host` and `requestedAccount` after `correlationId`, copied from the record; the four-component constructor remains. As defence in depth the compact constructor scrubs and bounds `requestedAccount` like the record, so an event built by hand carries no control character into the canonical payload. The metadata subject stays `unknown` until the account is resolved - the requested name never becomes the subject. |
| Enterprise audit chain | No code change: a record of the host command adds `fields.host` and `fields.requestedAccount` to the payload; records without them keep their bytes. |
| Docs | Javadoc of the record, the event, `EmergencyAccessService` and `EmergencyAlarm`; `docs/operations/second-factors.md` (what to watch), `docs/security/credentials/playbooks/audit-review-checklist.md`, `FEATURES.md`. |
| Tests | `EmergencyAccessServiceTest.RefusalAttribution` (real file store, real KDF, recording audit): misread, wrong and throttled PUK, unknown account, a user store that throws (JDK proxy), a refusal after the resolution, a PUK in three spellings as the account name (record, event and the captured log), a bidi character and an over-long name; every case checks record, audit fields, alarm and bus event. The shared refusal assertion now checks the host as well. `EmergencyAccessRejectedAttributionTest` (core): field order, older forms, blank values, scrubbing and bound. `EmergencyAccessTenantCanonicalisationTest` (Enterprise): the chain payload of a host-command refusal. `MultiFactorAuditSamples` of core and events use the full form, so the existing component and canonicalisation tests cover the new components. `EmergencyAccessRejectedEventScrubTest` (events): a hand-built event is scrubbed and bounded. `EmergencyAccessRejectedLayoutCompatibilityTest` (`jCustos-persistence-eclipsestore`): a refusal stored by the released 00.86.00 in a child JVM, with its five components, loads with `tenant`, `host` and `requestedAccount` `null` and keeps its audit fields; a refusal of 00.87.00 is stored beside it and survives the reopen. |

### The bootstrap token directory as anchor of trust (SC067) - already fixed by SL004

| Area | Change |
|---|---|
| Already fixed | SL004 (commit `69a4531a`) delivered the directory rule, the second check of owner and permissions after the open, the `afterOpen` seam, the creation of a missing directory with `rwx------` and the cached process principal; `BootstrapTokenDirectoryTrustTest` covers the double swap. No change in this bundle. Not done: pinning the directory with a `SecureDirectoryStream`; the residual - the directories above the token directory are not checked - is documented in the class Javadoc. |

### Session audit records reduce a raw session id (SC068) - already fixed by SL009, two follow-ups

| Area | Change |
|---|---|
| Already fixed | SL009 (commit `be4caf1f`): the session audit records reduce a raw session id in their constructor. |
| `AuditEventMapper` (`jCustos-events`), behaviour change | A mapped `LoginSucceeded` carries no session (`sessionId` `null`) instead of the placeholder `unknown`, which the record now reduces to one and the same `SessionRef` for every mapped sign-in and so suggested a shared session. The client address keeps `unknown`. |
| `AuditEventStoreContract` (`jCustos-persistence-testkit`) | New contract test `storedSessionEventCarriesReferenceOnly`: a `LoginSucceeded` and a `SessionInvalidated` built with a raw id come back from the store with the reference only. Every store that implements the contract inherits it. |
| Enterprise `AuditEventCanonicalizer` | The comment on the reduction of `sessionId` no longer says that the Vaadin adapter passes the live session id; the reduction stays as defence in depth for stored entries of earlier releases. |
| Tests | `AuditEventBusListenerTest.mappedLoginSucceededHasNoSession`; the contract test runs in `InMemoryAuditEventStoreContractTest` and `EclipseStoreAuditEventStoreContractTest`. |

### A `@Secured` class gets no unguarded propagation wrapper (SC069, CWE-862, CWE-693, decision SC069-D1)

| Area | Change |
|---|---|
| Cause | For a class with `@Secured` and `@PropagateToken` (on the class or a method) both processors wrote a subclass: `<Type>Secured` guarded every method but propagated no token, `<Type>Propagating` propagated the token but called `super` without `JCustosEnforcer` - no restriction, no deny-by-default, no audit event, and a public no-argument constructor. A developer whose `<Type>Secured` was refused downstream for want of a token found the unguarded wrapper as the obvious fix; the build stayed green. |
| `PropagateTokenProcessor` (`jCustos-propagation-processor`), behaviour change | A target class that carries `@Secured` (compared by name, so no new dependency) is refused with the compile error `propagation/secured-target` and no wrapper is written - for the annotation on the class or a method, and for a nested class. The message names the supported way: `@PropagateToken` on an interface and `PropagatingProxy.wrap(Iface.class, new XSecured())`. Classes without `@Secured` keep their wrapper unchanged. Composing guard and propagation in `<Type>Secured` is left to a later version (decision SC069-D1). |
| Docs | Javadoc of `PropagateTokenProcessor`, `PropagatingProxy` (the compile-time wrapper is not for `@Secured` classes; the proxy runs the strategy before the delegate's guard), `Secured` and `SecuredAnnotationProcessor`; `docs/dx/5-minute-setup-propagation.md`, `FEATURES.md` (section 10b). |
| Tests | `SecuredPropagationCompositionTest` (5, new, the real processor in-process): a `@Secured` class with an annotated method, both annotations on the class, a nested `@Secured` class - each fails with `propagation/secured-target` and no `...Propagating` source; a class with `@PropagateToken` only keeps its wrapper; beside a refused class an unannotated one keeps its wrapper. Four of the five fail without the change. |

### Auth0 roles are read under the application's own namespace (SC070, CWE-1188, CWE-269, decision SC070-D1)

| Area | Change |
|---|---|
| Cause | `Auth0Profile.INSTANCE` read the roles under `https://jsentinel.eu/roles`, a namespace every jCustos application shares, and the skill template, the demo and the DX guide offered nothing else. Auth0 Actions run for every client of a tenant unless they check `event.client.client_id`, so two jCustos applications of one tenant read each other's role claims: an `admin` meant for one application granted `@RequiresRole("admin")` in the other. The constructor accepted any string. |
| `Auth0Profile` (`jCustos-identity-vendor-auth0`) | New `forNamespace(URI)` (experimental, `Result<Auth0Profile, String>`): an absolute `https` URL with a host; refused are any host under `jsentinel.eu` and hosts under `auth0.com`, `webtask.io` and `webtask.run`, which Auth0 reserves. New `rolesNamespace()`. `INSTANCE` and `DEFAULT_NAMESPACE` are `@Deprecated(since = "00.87.00", forRemoval = true)` and keep working. The public constructor applies the same check and throws `IllegalArgumentException` (decision SC070-D1). Class Javadoc rewritten: the namespace is the application's, unique per application of the tenant; Actions filter on `event.client.client_id`. |
| Skill `jcustos-vaadin-oidc` | New slot `{{VENDOR_PROFILE_EXPR}}` in `OidcClients.java.tmpl` and `OidcBootstrapExtension.java.tmpl` (so the recorded profile is the wired one): `XProfile.INSTANCE`, for Auth0 `Auth0Profile.forNamespace(URI.create("{{AUTH0_ROLES_NAMESPACE}}"))` that stops the start when the namespace is refused - no fallback to `INSTANCE`. `SKILL.md`: brief slot "Auth0 roles namespace" (default `https://<host of the redirect URI>/roles`), vendor notes. The installed copy below `~/.claude/skills` is not part of the repository and is refreshed by the next skill installation. |
| Demo, docs | `VendorProfileOidcExample` (`demo-jcustos-vaadin`) builds the Auth0 profile with `https://<host of the redirect URI>/roles`; `docs/dx/5-minute-setup-oidc.md` (profile table and a paragraph on the namespace), `jcustos-migration/SKILL.md`, `FEATURES.md`. |
| Tests | `Auth0ProfileTest` (+3): an own namespace ignores a claim under the shared one and reads its own; `forNamespace` refuses the shared, reserved, relative, `http`, hostless and `urn:` namespaces and `null`; the constructor refuses `"x"`, a tenant domain, the shared and an `http` namespace. `Auth0ProfileAssurancePresetTest` uses `forNamespace`. `VendorProfileSkillTemplateTest` (3, new, `jCustos-identity-oidc-vaadin`): the rendered Auth0 templates carry the namespace and no `Auth0Profile.INSTANCE` and compile; Keycloak keeps `INSTANCE`. `VendorProfileOidcExampleTest` (+1). |

### Request objects refuse `request` and `request_uri` (SC071) - otherwise already fixed by SL182

| Area | Change |
|---|---|
| Already fixed | SL182 (commit `6136810a`): `iat`, `nbf`, `exp` and a 128-bit `jti`, `typ: oauth-authz-req+jwt` through the new `JwtSigner.sign(claims, key, type)`, the reserved claims and a foreign `client_id` refused. |
| `AuthorizationRequestSigner` (`jCustos-oauth2`, experimental), behaviour change | Follow-up: parameters named `request` or `request_uri` are refused with `IllegalArgumentException` as well; RFC 9101 §4 forbids them inside a request object. |
| Docs, tests | Class Javadoc, `docs/dx/5-minute-setup-oidc.md`, `jcustos-vaadin-oidc-hardening/SKILL.md`; `AuthorizationRequestSignerTest.reservedClaimsAreRefused` covers both names. |

### A GitHub account id is bound to its GitHub instance (SC072, CWE-694, CWE-290, decision SC072-D1)

| Area | Change |
|---|---|
| Cause | `GitHubProfile` replaces the issuer-prefixed subject mapper and keyed the subject as `github#<id>` for every instance. GitHub account ids are unique per instance only - every GitHub Enterprise Server numbers its accounts independently - so with github.com and a server, or two servers, account 57 of one and account 57 of the other became one subject with the same local roles and data. |
| `GitHubProfile` (`jCustos-identity-vendor-github`) | New `forHost(String)` (experimental): the profile of one Enterprise Server, subject id `github@<host>#<id>`; the host is DNS labels with an optional port, lower-cased, and contains neither `#` nor `@`, so the encoding stays injective (R-EXIT-1). `github.com` and `api.github.com` are refused - they use `INSTANCE`, which keeps `github#<id>` for github.com. New `host()`. When the id token handed to the mapper carries an `iss`, its host must be the profile's (`github.com` or `api.github.com` for `INSTANCE`); another or an unreadable issuer is refused with `IllegalArgumentException` (decision SC072-D1). Without `iss` nothing changes. |
| `VendorProfile.subjectMapper()` (core) | Javadoc: a replacing mapper binds the subject id to the issuing instance. |
| Docs | Class Javadoc; `docs/dx/5-minute-setup-oidc.md` (profile table, paragraph), `jcustos-vaadin-oidc/SKILL.md` (slot `{{GITHUB_HOST}}`, `GitHubProfile.forHost(...)` through `{{VENDOR_PROFILE_EXPR}}`), `FEATURES.md`. |
| Tests | `GitHubProfileTest` (+7): github.com unchanged; a server separated from github.com and two servers from each other, with and without UserInfo; host normalisation and port; 15 refused hosts; the issuer check for `forHost` and `INSTANCE`; a role stored in a real `InMemoryRoleAssignmentStore` for the github.com subject does not reach the server account with the same id. `VendorProfileSkillTemplateTest` renders and compiles `GitHubProfile.forHost(...)`. |

### Token introspection keeps active and inactive decisions apart and bundles concurrent look-ups (SC073, CWE-400, CWE-770, decision SC073-D1)

| Area | Change |
|---|---|
| Cause | The Javadoc of `HttpIntrospectionClient` promised a bounded LRU map, but the map kept insertion order: an entry was evicted 4 096 insertions later however often it had been read. Inactive decisions of unknown tokens - which any anonymous caller can send - took the same 4 096 places and pushed the active entries of real users out; N concurrent look-ups of one uncached token made N calls to the authorisation server; an expired entry stayed in the map. |
| `HttpIntrospectionClient` (`jCustos-oauth2`), behaviour change | Active decisions in a least-recently-used map (`DEFAULT_MAX_ENTRIES`, 4 096), each until `min(now + TTL, exp)` as before (JS-SEC-006); inactive decisions in a separate map (`DEFAULT_MAX_NEGATIVE_ENTRIES`, 1 024) for at most `DEFAULT_NEGATIVE_TTL_MILLIS` (30 seconds, concept V00.77 §8.3) instead of 60. Expired entries are removed when read, an already expired active result is not stored. Single flight per token hash: the waiting callers receive the leader's result, an endpoint error included, which is not cached; they wait at most twice `OAuth2FormPost.TIMEOUT`. New six-argument constructor with TTL and both bounds (`@since 00.87.00`); the existing constructors keep their defaults. No limit on concurrent introspections of different tokens (decision SC073-D1). |
| Docs | Class Javadoc and constants; `FEATURES.md`. |
| Tests | `HttpIntrospectionClientCacheTest` (8, new, real JDK `HttpServer` on loopback counting the calls per token): 5 000 unknown tokens leave an active entry that is read in between cached (one call; before: two); LRU order with four entries; 16 concurrent look-ups make one call (before: 16) and share a 503; the inactive bound and TTL; inactive entries never take active places; the bounds are checked. `HttpIntrospectionRevocationTest` unchanged. |

### The OIDC session registry keeps other users reachable when it is full (SC074, CWE-770, CWE-613, decision SC074-D1)

| Area | Change |
|---|---|
| Cause | `InMemorySessionRegistry` evicted the oldest registration of the whole registry once its bound was reached. A user who signed in often enough - or a script with one account - displaced the sessions of every other subject, whose back-channel and front-channel logout then found nothing to terminate. `terminate` also walked every entry. |
| `InMemorySessionRegistry` (`jCustos-identity-oidc`), behaviour change | At most `DEFAULT_MAX_SESSIONS_PER_SUBJECT` (64) sessions per subject, at most 100 000 in total. A subject at its own bound displaces only its own oldest session; a full registry refuses the new registration and touches no other entry. New two-argument constructor `(maxSessions, maxSessionsPerSubject)` (`@since 00.87.00`); the one-argument constructor caps the per-subject bound at `min(64, maxSessions)`. Refusals and displacements log one WARN line per code and minute with the bound and the suppressed count, never a session id or subject. `terminate` removes exactly the matched entries. |
| `SessionRegistry` (`jCustos-core`), new API | `tryRegister(...)` returns `Result<SessionRegistration, SessionRegistryRefusal>` (`@ExperimentalJCustosApi`, `@since 00.87.00`); `SessionRegistration.displacedSessionId()` names a displaced own session, `SessionRegistryRefusal.CAPACITY_EXCEEDED` is `oidc/session-registry-capacity-exceeded`. The default implementation calls `register` and reports success, so existing implementations compile unchanged. `register` throws `IllegalStateException` with that code when the registry refuses (decision SC074-D1). |
| Testkit | `SessionRegistryContract` (`jCustos-persistence-testkit`): termination by `sid` and subject, unregister, a foreign session survives a flood, a full registry refuses; `newBoundedRegistry(int, int)` must be bound (SB89). |
| Skill | `jcustos-vaadin-oidc-hardening`: `VaadinBackChannelSessionRegistry` registers through `tryRegister`, ends a displaced session (revocation, then invalidation) and invalidates a refused one; the static `register(..., WrappedSession)` returns the `Result`. |
| Docs | Javadoc of `SessionRegistry`, `InMemorySessionRegistry`; `docs/dx/5-minute-setup-oidc.md`; skill `SKILL.md`; `FEATURES.md`. |
| Tests | `InMemorySessionRegistryCapacityTest` (8, new; a known id moved to a subject at its bound displaces that subject's oldest), `InMemorySessionRegistryContractTest` (5, new), `InMemorySessionRegistryTest` (bounded registrations through `tryRegister`), `LogoutHardeningTest.subjectFloodKeepsVictimReachable` (real `BackChannelLogoutReceiver`), `BackChannelRegistrySkillTemplateTest` (refused and displaced sessions are invalidated). |

### The token-exchange cache holds its bound under concurrent writes (SC075, CWE-367)

| Area | Change |
|---|---|
| Cause | `InMemoryTokenExchangeCache` checked the size and evicted in separate steps on a concurrent map, so parallel `put` calls overshot the bound without limit, and eviction scanned the whole map. |
| `InMemoryTokenExchangeCache` (`jCustos-propagation-oidc`), behaviour change | `get`, `put` and `clear` are synchronised; an expiry index orders the entries. At the bound the expired entries are dropped first, then the entry expiring soonest. `put` rejects `null` key, value and expiry. |
| `TokenExchangeCache` | Javadoc: implementations must be thread-safe. |
| Docs | Javadoc; `docs/dx/5-minute-setup-propagation.md`; `FEATURES.md`. |
| Tests | `InMemoryTokenExchangeCacheConcurrencyTest` (new): 16 threads with 2 000 keys each keep exactly the bound (repeated 20 times); default bound; expired first, soonest expiry next; overwrite; concurrent `get`/`put`/`clear`; end to end through `TokenExchangeStrategy`. |

### Propagation strategies check the type of the token they forward (SC077, CWE-20, CWE-522, decision SC077-D1)

| Area | Change |
|---|---|
| Cause | `TokenExchangeStrategy` and `ClientCredentialsStrategy` forwarded whatever `access_token` the endpoint returned as a bearer header and cached it, whether `token_type` said `Bearer` or `DPoP` and whether `issued_token_type` named a refresh token or an id token. The exchange did not ask for an access token either. |
| `TokenExchangeStrategy`, `ClientCredentialsStrategy` (`jCustos-propagation-oidc`), behaviour change | The exchange sends `requested_token_type=urn:ietf:params:oauth:token-type:access_token` (RFC 8693 §2.1) and refuses an `issued_token_type` other than `access_token` or `jwt`. Both strategies refuse a `token_type` other than `Bearer` (case-insensitive, RFC 6749 §7.1). A type field that is present but no JSON string (`null`, a number, an array, an object) is refused like a wrong value, and an issued `jwt` is accepted only with an explicit `token_type` of `Bearer` (RFC 8693 §3: a JWT is not necessarily an access token). A refused token is neither forwarded nor cached; the messages carry no token and no received type. A response that leaves a field out entirely is accepted and logged once per strategy as a WARN (`propagation/token-type-unconfirmed`, host and field only); whether that becomes an error later is decision SC077-D1. |
| `JsonResponse` (`jCustos-propagation-oidc`), removed | The class was deprecated since 00.84.00 and unused; use `BoundedJson`. |
| Docs | Class Javadoc; `docs/dx/5-minute-setup-propagation.md` (section 7 uses `ClientAuthentication`); `FEATURES.md`. |
| Tests | `TokenTypeVerificationTest` (12, new, real JDK `HttpServer` token endpoint): requested type sent; refresh token, id token, DPoP and SAML refused and not cached; `token_type` as `null`, number, array or object and `issued_token_type` as array or `null` refused and not cached, for both strategies; a `jwt` without `token_type` refused; lower-case `bearer` and `jwt` with `Bearer` accepted; missing fields accepted with one warning; a cached token is still served. |

### The private_key_jwt signer is never chosen by class-path order (SC076, CWE-427, decision SC076-D1)

| Area | Change |
|---|---|
| Cause | `JwtSigners` took the first `JwtSigner` the service loader found and memoised it in a holder class - including the absence of one. A second provider on the class path received the client's private key without notice; a first call on a thread whose context class loader could not see `jCustos-jwt` disabled `private_key_jwt` until restart; a broken registration surfaced as `ExceptionInInitializerError`, then `NoClassDefFoundError`. |
| `JwtSigners` / `OAuth2FormPost` (`jCustos-core`), behaviour change | The candidates are collected without instantiation (thread context class loader, then the loader of `JwtSigner`; one per class name). Exactly one is used and remembered; none is `oauth2/no-jwt-signer`, more than one `oauth2/jwt-signer-ambiguous` naming them, a broken registration `oauth2/jwt-signer-unloadable` - each an `IllegalStateException`, no request is sent, nothing negative is remembered. |
| `AbstractJCustosBootstrap` (`jCustos-dx`), behaviour change | Two or more `JwtValidatorFactory` implementations are the ERROR `jwt/factory-ambiguous` (new `FindingCode`, all modes), and no validator is installed. |
| `JwtDiagnosticContributor` (`jCustos-jwt`) | Reports `oauth2/jwt-signer-ambiguous` with the class names when more than one signer is visible. |
| Docs | Javadoc of `JwtSigners`, `OAuth2FormPost.post`, `JwtDiagnosticContributor`, `FindingCode`; `FEATURES.md`. An explicit signer per client (`PrivateKeyJwt.withSigner`) is deferred (decision SC076-D1). |
| Tests | `JwtSignerResolutionTest` (6, new, `jCustos-core` loaded afresh per case, real `NimbusJwtSigner`, a second real signer, JDK `HttpServer`): two providers refused without a request or a `sign` call; no remembered failure, the second call signs a verifiable RS256 assertion; a broken registration reported on each call; one provider signs; the diagnostic, pinned to the code the core producer throws. `JwtBootstrapTest` (+2): two factories ambiguous, one factory registered twice is used. `OAuth2FormPostTest.privateKeyJwtWithoutSigner` unchanged. |

### Methods without @PropagateToken no longer send an enclosing call's token (SC078, CWE-441, decision SC078-D1)

| Area | Change |
|---|---|
| Cause | A gateway method without `@PropagateToken` ran without a scope. Called from inside the annotated call of another gateway on the same thread, its HTTP client sent the enclosing call's token to its own service - although an annotated method with a refused audience sent nothing since SB56. |
| `PropagatingProxy` (`jCustos-propagation`), behaviour change | An unannotated method runs in an empty `OutboundHeaderContext` scope; the enclosing header is restored afterwards, also after a throw. `Object` methods go straight through. |
| `PropagateTokenProcessor` (`jCustos-propagation-processor`), behaviour change | The generated `<Type>Propagating` opens its scopes with itself as owner. An unannotated override calls `super` directly only when the innermost scope belongs to the same wrapper instance (a call through `this` from an annotated method); otherwise it runs in an empty scope. Takes effect when the consumer recompiles. |
| `OutboundHeaderContext` (`jCustos-core`), new API | `open(Optional<HeaderValue>, Object owner)` and `isInnermostScopeOwnedBy(Object)` (`@ExperimentalJCustosApi`, `@since 00.87.00`); a scope restores the enclosing owner when it closes. |
| Docs | Javadoc of `OutboundHeaderContext`, `PropagatingProxy`, `PropagateTokenProcessor`; `docs/dx/5-minute-setup-propagation.md` section 4; `FEATURES.md`. |
| Tests | `PropagatingProxyNestedCallTest.nestedUnannotatedCall_sendsNoHeader` (two JDK `HttpServer`s, real store and `PassThroughStrategy`); `PropagateTokenProcessorUnannotatedNestedCallTest` (4, new, wrapper generated in-process): `this` delegation keeps the header, another wrapper instance and a foreign scope send none, the outer header is restored after a throw, a direct call sends none. |

### The REST filters refuse a session whose security version drifted (SC079, CWE-613, decision SC079-D1)

| Area | Change |
|---|---|
| Cause | Only `RestJCustosVersionFilter` compared a session's security version with the store. The bootstrap does not install it, `.securityVersion(...)` only registers the store, and the bootstrap diagnostic told the application to put the filter into the chain itself. A request chain of `RestAuthenticationFilter` and `RestAuthorizationFilter` alone served a session whose roles had been withdrawn until its token expired. |
| `RestAuthorizationFilter`, `RestAuthenticationFilter` (`jCustos-rest`), behaviour change | When a `JCustosVersionStore` is registered with `JCustosServiceResolver` and the resolver supplies a `RestJCustosVersionContext`, both filters check the drift themselves: after the revocation and lifetime checks, before the role check. A drifted session is answered `401` with `WWW-Authenticate: SessionStale` through the published decision mapper and audited as `SessionStale`, as by `RestJCustosVersionFilter`. The resolver's context is asked first, so a chain without a version context pays no store lookup. A `RestJCustosVersionFilter` in front stays possible and optional; its refusal stops the chain, so a drift is audited once. |
| Bootstrap (`jCustos-dx-rest`) | The message and fix of `rest/security-version-inert` no longer ask for a `RestJCustosVersionFilter`; the finding itself is unchanged. |
| Docs | Javadoc of `RestAuthorizationFilter`, `RestAuthenticationFilter`, `RestJCustosVersionFilter` and `SessionBootstrap`; `docs/dx/5-minute-setup-rest.md` (table of the resolver methods); `docs/skills/claude/jcustos-rest/SKILL.md`; `FEATURES.md`. |
| Tests | `RestVersionDriftHttpTest` (9, new, loopback `HttpServer`, real `InMemoryJCustosVersionStore`): a drifted session is refused by a chain with only `RestAuthorizationFilter` and by one with only `RestAuthenticationFilter`; with `RestJCustosVersionFilter` in front exactly one `SessionStale`; a current session passes every chain; without a registered store nothing is checked. Without the change the two single-filter cases serve the drifted session. |

### The strict revocation mode refuses while the session store is down (SC084, CWE-636, CWE-613, decisions SC084-D1, SC084-D2)

| Area | Change |
|---|---|
| Cause | A `SessionStore` whose `findById` threw switched the REST revocation check off in every mode - also with `requireRecord(true)`, whose Javadoc and `docs/security/deployment/cluster.md` promise that a session id without a record is refused on every node. A revoked session's token was served for the length of the outage, and for a resolver without `SessionMetadata` the SB60 lifetime fallback to the record was lost with it. No setting refused instead. `VaadinSessionRevocation` behaved the same and wrote one WARN line per checked request. |
| `StoreFailurePolicy` (`jCustos-core`, `eu.jsentinel.jcustos.session`), new API | Experimental enum, `@since 00.87.00`: `PROCEED` (skip the check, the request goes on) and `REFUSE` (refuse the request, audit `SessionInvalidated(StoreUnavailable)`). Shared by both adapters. |
| `RestSessionRevocation` (`jCustos-rest`), behaviour change | New `onStoreFailure(StoreFailurePolicy)` and `storeFailurePolicy()`; `reset()` clears the explicit policy. Without an explicit policy the default mode keeps `PROCEED` (JS-SEC-131, unchanged) and `requireRecord(true)` implies `REFUSE` (SC084-D1); an explicit policy takes precedence. With `REFUSE` all three filters and `allow(...)` answer through the decision mapper with `Unauthenticated(session-store-unavailable)` (`DECISION_REASON_STORE_UNAVAILABLE`) - `401` with the configured challenge - and audit `SessionInvalidated` with `REASON_STORE_UNAVAILABLE` (`StoreUnavailable`), bundled per session reference by `RestRefusalAudit` (SC084-D2). The session's assurance is kept: the session is not known to have ended. The WARN line `rest/session-revocation-store-failed` names the policy applied and, with `PROCEED`, that the record-based lifetime check is skipped too. |
| `VaadinSessionRevocation` (`jCustos-vaadin`), new API | `onStoreFailure(StoreFailurePolicy)` and `storeFailurePolicy()`, default `PROCEED` (unchanged). With `REFUSE` a client message, a push message, a download, an upload or a navigation of a session with a bound subject ends the session as a revocation does (subject dropped, `SessionInvalidated(StoreUnavailable)`, Vaadin session closed, HTTP session invalidated). The WARN line is written at most once per minute with the number of failures so far, instead of once per request. |
| Docs | Javadoc of `RestSessionRevocation`, `RestSessionLifetime`, `VaadinSessionRevocation` and `SessionLifetimeListener`; `docs/security/deployment/cluster.md`; `docs/dx/5-minute-setup-rest.md`; `README.md` and `FEATURES.md` (revocation rows). |
| Tests | `RestSessionRevocationStoreFailureTest` (10, new; a real `InMemorySessionStore` behind a JDK proxy that throws on demand, one case over a loopback `HttpServer`): the policy resolution; `requireRecord(true)` with the store answering is unchanged; with the store down `ACTIVE`, `REVOKED` and unknown ids are refused with `401` and the reason `session-store-unavailable`, through the authentication, authorisation and version filter; three refusals give one `SessionInvalidated(StoreUnavailable)` at once and a count of three after the flush; the assurance survives; `PROCEED` serves and counts the warning; the default mode is unchanged; a resolver without metadata is served past the absolute lifetime with `PROCEED` and refused with `REFUSE`. `VaadinSessionStoreFailurePipelineTest` (4, new): with `REFUSE` a client message and a push message end the session and the RPC does not run; with `PROCEED` ten client messages are served and the warning writes at most one line. Without the change the strict mode serves the revoked session while the store is down, and no Vaadin session can be ended. |

### A drifted REST session loses its step-up assurance (SC083, CWE-613)

| Area | Change |
|---|---|
| Cause | `RestJCustosVersionFilter` refused a drifted session but left its entry in the assurance store: the bounded store held it until its age bound, and a proof given before the role change stayed attached to the session reference. |
| `RestJCustosVersionFilter`, `RestAuthorizationFilter`, `RestAuthenticationFilter` | A refusal for drift calls `RestAuthenticationAssurance.forgetSessionOf(request)`, as the revocation and lifetime checks do since RF02. Without an installed assurance lookup nothing changes. |
| Already covered | The removal of the assurances on a credential change (step 4 of the finding) is the `RevokingCredentialChangeListener.Builder.stepUp(StepUpService)` step of SC046. |
| Tests | `RestVersionDriftHttpTest`: the version filter and both filters remove the assurance of a drifted session, a current session keeps it, a store without installed lookup is left alone. |

### An inert session revocation stops STRICT (SC081, CWE-613, CWE-1188)

| Area | Change |
|---|---|
| Cause | `.sessions(s -> s.storeBacked(store))` with a `RestSubjectResolver` that keeps the default `resolveSessionId` revokes nothing - the filters cannot name the session - but `rest/session-revocation-inert` was a WARNING in every mode, unlike its siblings `rest/session-lifetime-inert` and `rest/security-version-inert`. STRICT and PRODUCTION started with revocation switched off. |
| `RestJCustosBootstrapImpl` (`jCustos-dx-rest`), behaviour change | `rest/session-revocation-inert` follows the same gate class as the other two inert session checks: a WARNING in DEVELOPMENT and COMMUNITY_DEFAULTS, an ERROR in PRODUCTION and STRICT, so STRICT refuses the start. |
| Docs | Javadoc of the diagnostic code and of `SessionBootstrap`; `docs/dx/5-minute-setup-rest.md`; `docs/skills/claude/jcustos-rest/SKILL.md`; `FEATURES.md` (diagnostics table). |
| Tests | `RestInertSessionChecksBootstrapTest` (4 new cases): a resolver without `resolveSessionId` fails STRICT, is an ERROR in PRODUCTION and a WARNING in DEVELOPMENT and COMMUNITY_DEFAULTS; a resolver with it starts STRICT. `RestSessionRevocationBootstrapTest.resolverWithoutSessionIds_isReportedAsInert` now names its mode. Without the change STRICT starts. |

### A refusal by exception is audited (SC082, CWE-778)

| Area | Change |
|---|---|
| Cause | A request refused because its decision could not be taken left no audit event: an evaluator that threw, a restriction that could not be resolved (two restrictions on one method, SB12) or a subject resolver that threw escaped `RestAuthorizationFilter` as an exception; the Vaadin `AuthorizationListener` did the same for a restriction that could not be resolved and for a failure while the access context was built. An attacker probing a misconfigured handler left no trace in the SIEM. |
| `RestAuthorizationFilter` (`jCustos-rest`) | Such a failure is audited as `AccessDenied` with `Misconfigured:<exception class>` (route: the scrubbed request path; an anonymous refusal is bundled by `RestRefusalAudit`, SL206), then the exception reaches the caller unchanged. A failing audit sink does not replace the original exception. An exception of the handler after a granted decision is no refusal and leaves none. The restriction is now resolved inside the request scope, so an installed `RestOriginGuard` refuses a cross-origin request to a misconfigured handler with its `403` before the restriction is looked at. |
| `AuthorizationListener` (`jCustos-vaadin`) | A restriction that cannot be resolved is handled like a failing evaluator (SC095): logged with a reference, audited as `Misconfigured:<exception class>` with the simple class name of the view as route, denied with a `NavigationCheckFailedException`. A failure while the access context is built is audited the same way and then rethrown. |
| Docs | Javadoc of both classes; `docs/dx/5-minute-setup-vaadin.md` ("An access check that fails"); `FEATURES.md` (`AccessDenied` row). |
| Tests | `RestAuthorizationFilterMisconfiguredAuditHttpTest` (8, new, loopback): a throwing evaluator, an ambiguous restriction, a throwing resolver, the subject id of a signed-in caller, a throwing handler without refusal, a throwing sink keeps the original exception, a reason without the exception message, a route scrubbed of `%0A`. `AuthorizationListenerMisconfiguredAuditBrowserlessTest` (3, new, production mode): two restrictions on a view, a throwing evaluator, an ordinary denial without `Misconfigured`. `RestAmbiguousRestrictionHttpTest` now also checks the audit. Without the change the refusals by exception leave no event. |

### A revocation mark outlives the session it revokes (SC080, CWE-613; completes SL059)

| Area | Change |
|---|---|
| Cause | SL059 anchored the retention of a `REVOKED` record at the revocation, but a retention shorter than the absolute lifetime still removed the mark while the token was valid, and a node that never saw the session served it again. The TOTP and WebAuthn step-up handlers read the system clock for the anchor, not the clock of the store and policy. |
| `SweepingSessionStore` (`jCustos-core`), behaviour change | A `REVOKED` record is deleted only when the retention counted from the revocation has passed **and** the policy answers `AbsoluteLifetimeExceeded` for its `createdAt`; the mark is kept at least until `max(revocation + retention, login + absolute lifetime)`. A policy that judges no lifetime - one that inherits the default `evaluate` (SB28) or `NoopSessionPolicy` - keeps the retention alone, so the store stays bounded. `EXPIRED` records keep the retention alone. The warning `sessions/terminal-retention-below-lifetime` now says that `REVOKED` records are kept until the lifetime ends. |
| `TotpRestHandler.Builder.clock(Clock)` (`jCustos-rest`), `WebAuthnRestHandler.Builder.clock(Clock)` (`jCustos-webauthn-rest`), new API | `@ExperimentalJCustosApi`, `@since 00.87.00`, default `Clock.systemUTC()`: the instant of the session end after a failed step-up (and, for WebAuthn, a foreign assurance) and, for WebAuthn, of the enrolment sessions. |
| Docs | Javadoc of `SweepingSessionStore`, `RestSessionRevocation` and `EclipseStoreSessionStore.REVOKED_RETENTION`; `docs/security/deployment/cluster.md` (new bullet "A revocation outlives the session it revokes"); `FEATURES.md` (`SessionStore` row). |
| Tests | `SweepingSessionStoreRevokedRetentionTest` (4, new): revoked two hours after the login with 1 h retention and 8 h lifetime, the mark stays until the lifetime ends; a late revocation keeps its retention; `EXPIRED` and a policy without lifetime keep the retention alone. `RestSweepingStoreRevocationHttpTest.shortRetention_markOutlivesTheRetention` (fresh node, `401` at 3 h and 7 h 59 min). `TotpRestStepUpRetentionHttpTest` (3, new) and `WebAuthnRestStepUpRetentionHttpTest` (3, new): the `REVOKED` record carries the instant of the handler clock (lockout and foreign assurance). `RevocationRetentionAnchorTest`, `SessionDurationOverflowTest` and `StoreBackedRegistryRevokeByStatusTest` follow the longer retention. Without the change the mark is gone after one hour. |

### The abuse detection counts an IPv6 client for its /64 (SL033)

| Area | Change |
|---|---|
| `InMemoryAbuseDetectionService` (CWE-799, CWE-307; sibling of F22 / JS-SEC-062) | The key of the `CLIENT_ADDRESS` dimension is `AddressBucket.of(address, ipv6PrefixLength)`, as in the address counters of the login policies since 00.84.00: an IPv6 address counts for its network prefix, /64 by default, written in RFC 5952 form (`2001:db8:0:1::/64`); an IPv4 address, an IPv4-mapped one included, stays exact; brackets and port are dropped; text that is no IP literal stays the bounded text of RF06. Until now every address of a /64 had a budget of its own, so one IPv6 host that picked a new source address for every request was never held back by the per-address limits of `AbuseLimitsPolicy.defaults()` - the only default limits on how many accounts one client may touch (reset requests, sign-ins, single-use tokens, enrolment links, WebAuthn ceremonies). The `subjectId` of a `CLIENT_ADDRESS` `RateLimitExceeded` event is the bucket. |
| New constructor | `InMemoryAbuseDetectionService(policy, audit, maxEntries, canonicalizer, ipv6PrefixLength)` (`@since 00.87.00`); the length runs from `LoginAttemptLimits.MIN_IPV6_PREFIX_LENGTH` (32) to `MAX_IPV6_PREFIX_LENGTH` (128), anything else is refused with `IllegalArgumentException`. The three existing constructors use `LoginAttemptLimits.DEFAULT_IPV6_PREFIX_LENGTH` (64). |
| Docs | Javadoc of `InMemoryAbuseDetectionService`, `AbuseLimitsPolicy.defaults()` and `AddressBucket`; `docs/security/credentials/playbooks/reset-abuse.md` (section "Throttle"), `docs/security/deployment/cluster.md` (abuse detection per node). |
| Tests | `InMemoryAbuseDetectionServiceIpv6PrefixTest` (7, new, `jCustos-core`): 400 reset requests for 400 accounts from 400 addresses of one /64 - 30 pass, the block event names `2001:db8:0:1::/64`; two /64 keep two budgets; five spellings of one address share a counter; IPv4 stays exact and an IPv4-mapped address shares its counter; /128 restores one budget per address, /48 joins two /64, a length outside 32 to 128 is refused; an address text of 10 000 characters keeps a bounded key; the same through a real `PasswordResetService`. `DemoLoginIpv6PrefixTest` (1, new, `demo-rest`): 200 sign-ins for 200 accounts through a trusted loopback proxy, each with another `X-Forwarded-For` of one /64 - 120 reach the password check, 80 are answered `429`. Six of the seven core tests fail against the code before the fix. |

### The pattern monitor forgets a purged key completely (SL048, also closes SC035)

| Area | Change |
|---|---|
| `AbusePatternMonitor` (CWE-770, CWE-401; incomplete fix of ER11 / JS-SEC-078, sibling of SA18 (b)) | Each table keeps its keys and their order of arrival in one insertion-ordered map under one lock, as `InMemoryRateLimitStore` does since SA18 (b). `purgeIdle` and the bound remove a key together with its place in the order. Until now the order lived in a separate queue that only the bound shortened: with the retention sweep the Javadoc recommends, the tables stayed below `maxTrackedKeys` and the queues kept every user name and client address ever seen for the life of the process (measured: 100 000 queue entries with `maxTrackedKeys` 1 000 and empty tables), and a stale queue entry could evict a key that had just been tracked anew, so a pattern in progress was forgotten. An observation that races with the purge or the eviction of its key tracks the key anew instead of writing into a window nobody reads. Constructors, `observe`, `purgeIdle` and `snapshotCardinalities` keep their signatures and meaning. |
| Tests | `AbusePatternMonitorArrivalOrderTest` (3, new): 500 rounds of 500 new keys per table, each followed by `purgeIdle(now + 2 h)` - the order never holds more than the bound and is empty after each purge; a key purged and tracked anew is not evicted by its stale place and its fifth reset request still signals (fails against the code before the fix); eight threads observe while another purges - the bound holds at every check, nothing throws, and each of 400 clients crosses the spraying threshold exactly once. |

### The pattern monitor detects reset abuse per client (SL049)

| Area | Change |
|---|---|
| `AbusePatternMonitor` (CWE-778, CWE-693) | `RESET_REQUEST` feeds a second detector keyed by the client: one client that requests resets for `resetAbuseDistinctUsersPerClient` distinct user names within `resetAbuseClientWindow` (default 10 per hour) raises `RESET_ABUSE` with `distinctTargets` = the number of those names. The client counts in its address bucket (IPv6 per /64, as in SL033); a request without a user name counts as a target of its own. The class description, `AbusePattern.RESET_ABUSE` and the playbook promised this detection, but until now the monitor counted per user name only, so a client that asked once for each of many accounts raised no signal. The per-user-name detector is unchanged and still reports `distinctTargets` 1. The client table is bounded by `maxTrackedKeys` and purged by `purgeIdle` like the others. |
| `AbusePatternMonitor.Config` | Two new components, `resetAbuseDistinctUsersPerClient` (0 disables) and `resetAbuseClientWindow`; new constants `DEFAULT_RESET_ABUSE_DISTINCT_USERS_PER_CLIENT` (10) and `DEFAULT_RESET_ABUSE_CLIENT_WINDOW` (1 h), experimental. The six-argument constructor stays and takes these defaults; `Config.defaults()` contains them. |
| Docs | Javadoc of `AbusePatternMonitor`, `AbusePattern.RESET_ABUSE` and `AbusePatternSignal.distinctTargets`; `docs/security/credentials/playbooks/reset-abuse.md` ("Trigger": what `distinctTargets` 1 and above 1 mean). |
| Tests | `AbusePatternMonitorResetByClientTest` (9, new): ten requests from `127.0.0.1` for `u0` to `u9` raise exactly one signal with `distinctTargets` 10; from ten loopback addresses none; ten sources of one /64 count as one client; five requests for `alice` still give `distinctTargets` 1; threshold 0 disables the detector, and nine requests without a user name plus one with it reach the threshold; the window expires; with `maxTrackedKeys` 2 three clients leave two; the six-argument `Config` takes the defaults; over a JDK `HttpServer` on loopback with the real `InMemoryAbuseDetectionService` and `AbuseLimitsPolicy.defaults()`, the tenth reset request for ten names from one client raises the signal while every decision of the address throttle is still `Allow`. Two of them, run against the monitor before the fix, fail. |

### A block lasts its `blockLen`; `retryAfter` is the exact wait (SL026, decisions SL026-D1 and SL026-D2)

| Area | Change |
|---|---|
| `InMemoryAbuseDetectionService` (CWE-684, CWE-307) | A block lasts until the count of its key has fallen below `blockAt` **and** at least `blockLen` has passed since the counted events reached `blockAt` - whichever comes later (decision SL026-D1, option a). `AbuseDecision.Block.retryAfter()` is the exact time until then, so it shrinks as the clock moves on and an attempt at the announced instant is admitted; the counter is protected from eviction until then. Until now `blockLen` was only reported as the wait, and every block ended when the count fell below `blockAt`: a limit of five failures a minute with a block of one hour let 240 guesses an hour through, and `RESET_CONSUME` per client address in `AbuseLimitsPolicy.defaults()` announced 30 minutes but ended after 15 at the latest; where `blockLen` was shorter than the window the announced wait was too short instead. With the defaults every limit whose `blockLen` equals its window - `LOGIN`, `PASSWORD_CHANGE` and the second factors per username, the reset, verification and registration limits, the global WebAuthn starts - now blocks for at least one full window from the moment the threshold is reached, so account lockouts get longer (see "Upgrading"). The block starts with the event that reaches the threshold; an admission that is given back - abandoned, or refused by another dimension - takes that event and the block it started back. A success reported through `recordOutcome` ends a block, as clearing the count did; one reported through `complete` does not (SB02). |
| Across dimensions (decision SL026-D2, option a) | When several dimensions block, `admit` and `evaluate` return the longest wait; a block on a counted key beats a capacity block (SB03) and is audited. After the first block `admit` only reads the remaining dimensions, so an untracked key there is no capacity refusal. Until now the first dimension in enum order won, with its `blockLen`. A capacity block reports the `blockLen` of its dimension, or the window when the limit has no block threshold. |
| Sorted counters (CWE-407) | Both instant sequences of a counter - events and reservations - are kept sorted on insert. Callers take the instant of an attempt before the service lock, so two concurrent attempts can arrive in swapped order; the later instants at the tail are taken off, the new one is added and they are put back - a displacement of a few entries. The purge, the run-out of a block and the protection therefore stay linear in the walk from the nearer end, whatever the order of arrival; a counter of the global WebAuthn start limit (3 000 events) costs as much with one inversion as without. |
| `AbuseLimitsPolicy.Limit` (CWE-1284) | The compact constructor refuses a non-positive `delayLen` when `delayAt > 0` and a non-positive `blockLen` when `blockAt > 0` with `IllegalArgumentException`; a duration of a disabled step may be zero. Until now such a limit failed only when its threshold was first reached under load (`AbuseDecision.Block` rejects a non-positive wait). |
| Docs | Javadoc of `InMemoryAbuseDetectionService` (class, `admit`, `Counter`), `AbuseLimitsPolicy.Limit` and `defaults()`, `AbuseDecision.Block`; Javadoc of `DefaultWebAuthnCeremonyService` (`jCustos-webauthn`: a throttled ceremony carries the time until the block ends); `FEATURES.md`; `docs/security/credentials/playbooks/reset-abuse.md` (including the longer capacity phase), `docs/security/deployment/cluster.md`. |
| Tests | `InMemoryAbuseDetectionServiceBlockDurationTest` (12, new, `jCustos-core`): five failures in five seconds under a one-minute window and a one-hour block are still blocked at +61 s and +59 min, with the exact and shrinking wait, through `admit`/`complete` and through `evaluate`/`recordOutcome`, and admitted at the announced instant; a `blockLen` shorter than the window leaves the count in charge, to the nanosecond; an abandoned admission takes back the hour-long block it started; zero and negative durations at active thresholds are refused; a capacity block without a block threshold reports its window; two blocking dimensions give the longer wait; a counted block beats a capacity block of two hours and is audited; after a block an untracked key raises no capacity event; for every block of `AbuseLimitsPolicy.defaults()` the announced wait ends exactly when the next attempt is admitted; a start that arrives out of order on the global ceremony-start counter of 3 000 keeps it sorted, the oldest start leaves first and the wait is exact; 2 000 blocked decisions on that counter cost at most five times as much with one inversion as without (loose timing bound). The out-of-order test fails when the insert does not sort. `DemoLoginRetryAfterTest` (1, new, `demo-rest`, acceptance 6): end to end over a JDK `HttpServer` on loopback (port 0) with the real `DemoHandlers.login` and `InMemoryAbuseDetectionService` (`LOGIN` per username blocked from the second failure, window 2 s, `blockLen` 5 s), the blocked account is answered `429` with a `Retry-After` between 1 and 5 seconds; an attempt one second before the earliest end of the block - long after the window - is still `429` with a wait no longer than the first, and an attempt once the announced wait has passed signs in with `200`; it fails with the window semantics of 00.86.00. `AbuseSubjectKeyTest`, `InMemoryAbuseDetectionServiceTest` and `InMemoryAbuseDetectionServiceAuditThrottleTest` pass unchanged. |

### The pattern monitor rate-limits its signals, survives its sink, counts accounts and keeps a bounded state (SL027, SL028, SL029, decisions SL027-D1 and SL027-D2)

| Area | Change |
|---|---|
| Signals (SL027, CWE-779) | Each detector raises at most one signal per key within `Config.signalCooldown()` (default one minute; `Duration.ZERO` signals every observation at or above the threshold, as before). The observations held back are counted into the next signal as `AbusePatternSignal.suppressedSinceLast()`. The cool-down runs from the latest signal of a key whatever its count does in between (decision SL027-D2, option a): a key that falls below the threshold and reaches it again within the cool-down is counted, not signalled, so a count swinging around the threshold does not set the rate of the alarms; a count still held back when the key then stays below the threshold, or leaves its table, is not reported - the key raised its signal within the last cool-down already. Until now every observation at or above the threshold raised a signal: a burst of 1 000 sprayed names raised 993, each with a recount of the whole window. |
| Sink (SL027, CWE-755) | `observe` hands each signal to the sink on its own; a sink that throws neither reaches the caller - the sign-in or reset path - nor hides the other signal of the same call. Failures are counted and logged at most once a minute as `abuse/pattern-sink-failure` (`AbusePatternMonitor.SINK_FAILURE_CODE`, experimental), naming the class of the exception only. `observe` still returns every signal raised. |
| Spraying of successful sign-ins (decision SL027-D1, option b) | Successful sign-ins still count for `PASSWORD_SPRAYING`, so a sprayer who hits one right password is not hidden; `Config.sprayingFailuresOnly(true)` counts failures only, for deployments where many accounts sign in from one address. |
| Accounts (SL028, CWE-178) | User names pass a `SubjectKeyCanonicalizer` - the new constructor `AbusePatternMonitor(config, sink, maxTrackedKeys, canonicalizer)`, `@since 00.87.00`; the others use `SubjectKeyCanonicalizer.defaults()` - and are counted together with the tenant, as `InMemoryAbuseDetectionService` counts them: `alice`, `ALICE`, ` alice` and `ａｌｉｃｅ` are one account, `alice` of two tenants two. Until now every spelling was an account of its own, so stuffing and reset abuse spread over spellings stayed below the thresholds, and one user who typed a name in eight ways looked like a sprayer. |
| State (SL029, CWE-359, CWE-770, CWE-407) | Keys and targets are kept as 16-byte HMAC-SHA-256 tags under a key drawn when the instance is built, never as user names or addresses, and take the same room whatever the length of the input. A distinct-target detector keeps at most twice its threshold of targets per key, each with the instant it was last seen (the least recently seen makes room); the per-account reset detector keeps the latest instants up to its threshold, sorted on insert; the attempts of a window are counted in 32 time buckets. The cost of an observation is therefore bounded by the configuration, not by the rate of the requests. Until now every observation of a window was kept in clear - although the class description promised hashed targets - and recounted under the key's lock, so a burst cost the square of its length. |
| `AbusePatternMonitor.Config` | Two new components, `signalCooldown` and `sprayingFailuresOnly`; constant `DEFAULT_SIGNAL_COOLDOWN` (one minute) and the withers `withSignalCooldown(Duration)` and `withSprayingFailuresOnly(boolean)`, experimental. The eight- and six-argument constructors stay and take the defaults. |
| `AbusePatternSignal` | New component `suppressedSinceLast` (not negative); the five-argument constructor stays and passes `0`. `distinctTargets` is at most twice the threshold; `attempts` may include attempts from up to a 31st of the window before it. |
| Docs | Javadoc of `AbusePatternMonitor`, `AbusePatternSignal` and `AbuseAttemptContext` (consumers canonicalise the user name); `FEATURES.md`; `docs/security/credentials/playbooks/reset-abuse.md` ("Trigger"), `docs/security/deployment/cluster.md`. |
| Tests | `AbusePatternMonitorBoundsTest` (21, new, `jCustos-core`): 1 000 sprayed names raise one signal, the next after the cool-down carries 992 suppressed observations, 1 001 attempts and 16 targets; the same for the other detectors - credential stuffing of one account from 100 clients (one signal, then 95 suppressed, 101 attempts, 10 targets), 100 reset requests for one account (one signal, then 95 suppressed, `distinctTargets` 1) and one client requesting resets for 100 accounts (one signal, then 90 suppressed, 20 targets); a count that falls below the threshold and reaches it again within the cool-down raises no second signal, and the next signal after the cool-down carries that crossing (SL027-D2); a cool-down of zero signals every observation; a throwing sink is contained, its failures counted and the state kept; a sink that throws for spraying still receives the stuffing signal of the same call; `sprayingFailuresOnly`; five spellings of `alice` from five clients are stuffing and five resets under five spellings reset abuse, eight spellings from one client are no spraying, `SubjectKeyCanonicalizer.exact()` keeps them apart, two tenants are two accounts, and the monitor agrees with an `InMemoryCredentialStore` built with the same canonicaliser; 10 000 names keep 16 targets and 10 000 resets (some out of order) five instants; a late reset still counts; tags are 32 hexadecimal digits for a name of 100 000 characters and differ between instances; the cost of 1 000 observations does not grow over 20 000; 16 threads stay bounded and raise one signal; `maxTrackedKeys` still bounds each table. The existing monitor tests pass unchanged. |

### Password history and context-aware rules in change and reset (SL043, decision SL043-D1)

| Area | Change |
|---|---|
| `PasswordChangeService.withPasswordHistory(history, policy)` (new, experimental, CWE-521, CWE-203) | The change checks the new password against the `PasswordHistoryService` - only after the current password has verified, so the history is no oracle for the passwords an account used before and costs no KDF run on an unproven request. An earlier password is refused with `NewPasswordRejected(REUSED)` and audited as `NEW_PASSWORD_REJECTED` with violation `REUSED`; a history that cannot be verified (KDF shed, retired provider) is answered `VerificationUnavailable` and nothing is written. After the write the new envelope is recorded under the name of the stored record, whatever spelling the command used; a failure to record it is logged as `credential/change-history-not-recorded` and the change stays successful. Until now the history had to be wired by hand in front of `change`, where it answered before the current password was proven. |
| `PasswordChangeService.withContextAwareValidation(validator, contextOf)` (new, experimental, CWE-521) | Applies the `ContextAwarePasswordValidator` with the `PasswordContext` that `contextOf` builds from the stored record, together with the structural check and before any KDF run. A context that cannot be built (`contextOf` throws or answers `null`) fails closed with `VerificationUnavailable`. |
| `PasswordResetService.withPasswordHistory(...)`, `withContextAwareValidation(...)` (new, experimental) | The same two checks for the reset, on the open link before it is claimed, so a refused password leaves the link usable. A reused password is refused and audited as `PasswordResetRejected` with the new reason `REUSED_PASSWORD`; such refusals share the bound of `MAX_SAME_SECRET_REFUSALS` (5) with the same-secret refusals of SB22, after which the link is retired. A context-rule refusal is audited as `NEW_PASSWORD_REJECTED`. Until now a reset bypassed both checks entirely. |
| `PasswordResetConsumeResult.Succeeded` (breaking, SL043-D1, option a) | Now a record `Succeeded(String username)` naming the account whose password was set, so the caller can record it or start a session; the singleton `Succeeded.INSTANCE` is gone. |
| `PasswordInputViolation.REUSED`, `PasswordResetRejected.Reason.REUSED_PASSWORD` (new constants) | See "Upgrading" for exhaustive switches. |
| `PasswordHistoryService`, `PasswordChangeCommand` | The Javadoc names `withPasswordHistory` as the supported route and warns against calling `check` before the verification; `PasswordChangeCommand.username` must come from the authenticated session. |
| Docs | `docs/security/credentials/standards/traceability-matrix.md` (PWH-B2, PWH-G1). |
| Tests | `PasswordChangeHistoryTest` (7, new): a wrong current password with an earlier password as the new one runs exactly one verification and is answered `CurrentPasswordRejected`; the right one gives `REUSED` with the hash unchanged; a new password is recorded under the record's name, also for the command spelling `ALICE`; an orphaned entry gives `VerificationUnavailable`; the context rules run without a KDF run; a context that cannot be built fails closed; without the seams nothing changes. `PasswordResetHistoryTest` (5, new): a reused password leaves the link `ISSUED` and audits `REUSED_PASSWORD`, another password then succeeds as `Succeeded("alice")` and joins the history; the record's name is used for a link requested as `ALICE`; the context rule; five reuse refusals retire the link; without the seams nothing changes. |

### The password change is throttled; the reset consume per client (SL046, decisions SL046-D1 and SL046-D2)

| Area | Change |
|---|---|
| `PasswordChangeService.withAbuseDetection(abuse)` (new, experimental, CWE-307, CWE-799) | Applies the shipped `PASSWORD_CHANGE` limit of `AbuseLimitsPolicy.defaults()` - per account, three failures delay and six block within 15 minutes; until now that limit was applied nowhere. The attempt is admitted before any KDF run, keyed by the name of the stored record (an unknown name by the command's name). A wrong current password and an unknown name count as failures; a verified current password counts as a success and clears the counter; a blocked or reset-requiring credential, a refused new password and a verification the KDF limiter shed are not counted. An exception between admission and outcome counts as a failure (XR09-6). A blocked attempt is answered `VerificationUnavailable` without a KDF run - decision SL046-D1, option a: no new result variant - and audited as `PasswordChangeRejected` with the new reason `THROTTLED`. |
| `PasswordChangeService.change(command, clientAddress)` (new, experimental) | Passes the client address to the throttle; `change(command)` passes none. |
| Uniform cost (CWE-208) | An unknown user name, a blocked credential and one that requires a reset now cost one dummy KDF run (`verifyAgainstNothing`), like a wrong password; until now they were answered without one, so the response time told an attacker whether the name existed. |
| `PasswordResetService.consume(wireToken, newPassword, clientAddress)` (new, experimental, CWE-799) | With `withAbuseDetection`, the consume is admitted per client address against the `RESET_CONSUME` limit (decision SL046-D2, option a) - 30 within 15 minutes - before the token is parsed; a refused consume reads nothing, runs no KDF and is audited as `PasswordResetRejected` with reason `THROTTLED` and an empty subject. `consume(wireToken, newPassword)` passes no address and is not limited, as before. |
| DX | The warnings `dx/credential-change-recorded-not-wired` and `dx/credential-reset-recorded-not-wired` recommend `withAbuseDetection(...)`. |
| Tests | `PasswordChangeThrottleTest` (8, new): six wrong current passwords, then the seventh attempt - even with the right password - is `VerificationUnavailable` without a KDF run and audited `THROTTLED`; spellings of the account share a counter; after the window the right password succeeds and the success clears the counter; shed verifications are not counted; unknown names are counted; without the seam nothing is throttled; an unknown name, a `LOCKED` and a `MUST_CHANGE` credential each cost exactly one KDF run; over a JDK `HttpServer` on loopback, with the user name taken from a server-side session, the seventh wrong request and a right one after it are answered `429` and change nothing. `ResetConsumeThrottleTest` (2, new): thirty guessed links from one address, then a valid link from it is refused without a KDF run and audited `THROTTLED`, while another address redeems it; without an address nothing is counted. |

### Credential WARN lines scrub the user name and the exception text (SL052)

| Area | Change |
|---|---|
| `LogFieldScrubber.scrubCause(Throwable)` (new, experimental, CWE-117) | `scrubMessage(failure.toString())` in one call, for the text of a caught exception in a log line. |
| `PasswordChangeService`, `PasswordResetService`, `MassCredentialStatusChange`, `SingleUseTokenService`, `CredentialLifecycleService`, `RevokingCredentialChangeListener` | Every WARN line that reports a failed listener, store, audit sink or throttle passes the exception text through `scrubCause` and the user name through `scrub`. Until now four of them - `credential/change-listener-failed`, `credential/change-reset-links-not-retired`, `credential/reset-listener-failed` and the audit-sink line of the emergency status change - wrote both raw, so a user name or an exception message with a line break forged a second log line; the same held for the exception text in the other lines listed. The event keys and the order of the fields are unchanged; a line break, `U+2028` or another control character now appears as `?`. |
| Tests | `CredentialLogInjectionTest` (4, new): with the user name `x\r\nFORGED LINE` and the exception text `boom\nFORGED AGAIN`, each of the four lines appears exactly once, carries `x??FORGED?LINE` and `boom?FORGED?AGAIN`, no carriage return or line separator reaches the log, and the operation succeeds; all four fail with an unscrubbed `scrubCause`. `CredentialLogArgumentsGuardTest` (2, new): a source guard over `eu.jsentinel.jcustos.credential` refuses a `toString()`, `getMessage()` or `getLocalizedMessage()` of a catch parameter inside a log call; it found the three remaining lines in `CredentialLifecycleService` and `RevokingCredentialChangeListener`. |

### A failed compromised-password check is visible and audited (SL034, decision SL034-D1)

| Area | Change |
|---|---|
| `CompromisedPasswordScreen.Outcome.ACCEPTED_UNCHECKED` (new constant, CWE-778, CWE-636) | A check without a verdict that the policy lets pass (`ALLOW`, `WARN`) is `ACCEPTED_UNCHECKED`; until now it was `ACCEPTED`, like a clean check, so a caller could neither count nor report it. A composite under `ALLOW` or `WARN` that counted a failed checker as clean is `ACCEPTED_UNCHECKED` as well. The decision to accept is unchanged. |
| `CompromisedPasswordScreen.assess(password)`, `CompromisedPasswordScreen.Screening` (new, experimental) | The outcome with the failure reason and the simple class name of the checker that gave no verdict; `screen(password)` returns `assess(password).outcome()`. |
| `CompromisedPasswordCheckFailed` (new audit event, experimental) | `PasswordChangeService` and `PasswordResetService` publish it for every check without a verdict: subject, `FailureReason`, the effective `CheckFailurePolicy`, the checker class and whether the password was accepted - no password, hash or prefix. Until now a change after a failed check appeared in the audit like a checked one. `AuditEventFields` and `LoggingAuditSink` project the fields `reason`, `policy`, `checker` and `accepted`. |
| `CheckFailurePolicy.ALLOW` (behaviour change, log only) | `CompromisedPasswordScreen` and `CompositeCompromisedPasswordChecker` log `credential/compromised-check-failed` at WARN for the first failure and then at most once a minute, with the number of failed checks so far; until now `ALLOW` logged at debug level only. `WARN` keeps logging every failure. `CompromisedPasswordPolicy.defaults()` stays `ALLOW` (decision SL034-D1). |
| `HaveIBeenPwnedCompromisedPasswordChecker` (log only) | A non-2xx status other than `429` (`hibp/range-status`), a `429` (`hibp/range-rate-limited`), a transport failure or timeout (`hibp/range-unreachable`) and an unexpected exception (`hibp/range-check-failed`) are logged at WARN with the status or the exception class - never a message, prefix or body - each kind at most once a minute. Until now only a malformed range response was logged. |
| `PasswordResetService` | Treats `ACCEPTED_UNCHECKED` as accepted, as it treated a failed check under `ALLOW` before; any outcome other than `LISTED` and the two accepted ones remains "could not check". |
| Docs | `demo-rest` explains the choice of `CheckFailurePolicy` for an online checker; `FEATURES.md`, `README.md`, the Vaadin hardening skill. |
| Tests | `CompromisedPasswordVisibilityTest` (7, new): a failing checker under `defaults()` is `ACCEPTED_UNCHECKED` with reason `NETWORK`, a clean one `ACCEPTED`; a composite under `ALLOW` names the failed checker; 1 000 failures over 1 000 seconds write 17 WARN lines, the last with the count 961, none with a password; the composite throttles likewise while `WARN` logs every failure. `PasswordChangeCompromisedPasswordTest`, `PasswordResetCompromisedPasswordTest` (+2 each): exactly one `CompromisedPasswordCheckFailed` (`NETWORK` or `TIMEOUT`, `ALLOW`, accepted) for a failing checker, none for a clean one, one not accepted under `BLOCK`; the reset under `ALLOW` succeeds. `AuditEventFieldsTest`, `LoggingAuditSinkAllVariantsTest`: the new event. `HaveIBeenPwnedEndpointShapeTest` (7, new, JDK `HttpServer` on loopback): a `503`, a `429` and a closed port each write one WARN line without the prefix. |

### `checkOnLogin` has no effect and is deprecated for removal (SL035, decision SL035-D1)

| Area | Change |
|---|---|
| `CompromisedPasswordPolicy.checkOnLogin()` (deprecated for removal, CWE-440) | No flow of jCustos ever read the component; a policy built with `true` behaved exactly like one built with `false`, while the record's Javadoc described it as a switch. The accessor is `@Deprecated(since = "00.87.00", forRemoval = true)`; the Javadoc of the record and of `CompromisedPasswordChecker` states that the library never checks at login. The three-argument constructor stays source-compatible until the component is removed. |
| `CompromisedPasswordScreen` | Logs `credential/compromised-check-on-login-not-supported` at WARN when it is built with `checkOnLogin = true`, so an existing configuration is noticed. |
| Tests | `CompromisedPasswordVisibilityTest`: one WARN line for `(true, true, BLOCK)`, none for `(true, false, BLOCK)`; the accessor carries `@Deprecated(since = "00.87.00", forRemoval = true)`. |

### The HIBP endpoint is a plain base URI; the prefix is appended (SL038, decision SL038-D1)

| Area | Change |
|---|---|
| `HaveIBeenPwnedCompromisedPasswordChecker.usingJdkHttpClient(...)` (behaviour change, CWE-20, CWE-636) | The endpoint must be absolute, name a host and carry no user info, query or fragment; otherwise `IllegalArgumentException` with `hibp/endpoint-shape` (the message does not repeat the URI). A path without a trailing `/` gets one (decision SL038-D1, option a), and the request URI is the base followed by the five hex characters. Until now `URI.resolve` replaced the last segment of a path without a trailing slash - `https://hibp.internal/range` queried `https://hibp.internal/5BAA6` - and dropped a query or fragment without notice; the mirror's 404 then turned every check into a silent `NETWORK` failure under `ALLOW`. `DEFAULT_ENDPOINT` is unchanged. |
| Docs | Javadoc of both factories and of `DEFAULT_ENDPOINT`, `demo-jcustos-vaadin-hardening` (`HIBP_ENDPOINT_PROPERTY`), the Vaadin hardening skill, `FEATURES.md`. |
| Tests | `HaveIBeenPwnedEndpointShapeTest` (7, new): over a loopback mirror that answers only `/mirror/range/<PREFIX>`, the endpoints `.../mirror/range/` and `.../mirror/range` both query that path and give a verdict; a query, a fragment or user info is refused before any request; a `404` is `CheckFailed(NETWORK)` with WARN `hibp/range-status`, and the screen under `defaults()` answers `ACCEPTED_UNCHECKED`; `DEFAULT_ENDPOINT` still yields `https://api.pwnedpasswords.com/range/5BAA6`. |

### The local blocklist strips the candidate like its entries (SL041)

| Area | Change |
|---|---|
| `LocalBlocklistCompromisedPasswordChecker.check` (behaviour change, CWE-521) | The candidate is folded (NFKC, lower case) and then stripped of surrounding whitespace, like the entries - as the class documentation already promised. Until now only the entries were stripped, so `"password "` or a tab before `password` passed a list that held `password`. Entries are now stripped after the folding as well, so a no-break space around an entry or a candidate is removed too. Whitespace inside a password stays significant. No stored password changes; the check applies when a password is set. |
| Tests | `LocalBlocklistHardeningTest`: a trailing or leading space, a tab, a trailing no-break space and the full-width spelling with a trailing space are listed, `"pass word"` is not. `PasswordChangeCompromisedPasswordTest`: a change to a listed password with a trailing space is refused as `COMPROMISED` and the stored hash stays. |

### The local blocklist reports what it loaded and refuses an empty list (SL042, decision SL042-D1)

| Area | Change |
|---|---|
| `LocalBlocklistCompromisedPasswordChecker.fromFile`, `fromLines` (behaviour change, CWE-636, CWE-778) | A list without entries - an empty file, comments only, a truncated download - is refused with `IllegalArgumentException` `blocklist/empty`. Until now it became a checker that listed no password, without any notice. Every load logs `blocklist/loaded: N entries from L lines (C comments, B blank)` at INFO - never a line of the list. |
| `BlocklistLoadOptions` (new, experimental); `fromFile(path, options)`, `fromLines(lines, options)` (new) | `allowEmpty()` loads an empty list on purpose; `rawLines()` reads every non-blank line as an entry, with no comments and no escape - for a leak list taken over unchanged. |
| `\#` at the start of a line (new) | In the default mode a line that starts with `\#` is an entry that starts with `#`; `# ...` stays a comment. |
| `size()` (now public, experimental) | The number of distinct folded entries, for health checks and diagnostics. |
| `CompromisedPasswordScreen` | Logs `credential/compromised-blocklist-empty` at WARN when it is built over a local blocklist without entries, also inside a composite. A diagnostic of the DX bootstrap is not part of this change, because the bootstrap does not see the screen. |
| Tests | `LocalBlocklistLoaderTest`: an empty file, a file of comments and an empty stream are refused with `blocklist/empty` (replaces "an empty list lists nothing"); `allowEmpty()` loads them. `LocalBlocklistHardeningTest` (6, new): the escape and the raw mode; the INFO line names the counts and no entry; the screen warns once for an empty list, alone and inside a composite. `BlocklistSizeVisibilityTest` (1, new): `size()` is readable from another package. |

### A new password the algorithm cannot hash is refused before any KDF run (SL032, decision SL032-D1)

| Area | Change |
|---|---|
| `PasswordChangeService`, `PasswordResetService` (behaviour change, CWE-203, CWE-755) | A new password the preferred hash provider cannot take is refused as `NewPasswordRejected(violation)` before the current password is verified, and by the reset before the link is redeemed (`Failed`; the link stays usable). Until now bcrypt refused a new password of more than 71 UTF-8 bytes or with U+0000 only inside `hash`, after the current password had been verified: a wrong guess answered `CurrentPasswordRejected`, a right one an unchecked exception (HTTP 500 in an adapter) - an oracle for the current password - and a reset ended in an exception with the link still open. A provider that refuses only inside `hash` now ends in the same orderly refusal as well. |
| `PasswordHashProvider.inputViolation(char[])`, `PasswordHashingService.inputViolation(char[])` and `inputViolation(SecretValue)` (new default methods, experimental) | Ask, without running a KDF, whether a password can be hashed; the default answers that every password can. `DefaultPasswordHashingService` asks the preferred provider with the normalised form (SL045). `BcryptPasswordHashProvider` reports an empty password (`TOO_SHORT`), U+0000 (`CONTAINS_CONTROL_CHARACTER`) and more than 71 UTF-8 bytes (`TOO_LONG`), exactly what its `hash` refuses. |
| `PasswordNotRepresentableException` (new, experimental) | Common supertype of the refusals of `hash`, carrying the `PasswordInputViolation`. The three bcrypt exceptions (`BcryptInputTooLongException`, `BcryptEmptyPasswordException`, `BcryptNulCharacterException`) now extend it instead of `RuntimeException` directly; they remain unchecked, and a `catch (RuntimeException e)` still catches them. |
| `BcryptDefaults.inputPolicy()` (new, experimental) | The default input policy with the maximum set to the bcrypt limit of 71, for an application that also wants the length hint of its form to match. |
| Tests | `UnrepresentablePasswordTest` (4, new, core): a right and a wrong guess of the current password get the same `NewPasswordRejected` without a key derivation; a provider without the pre-check ends in `NewPasswordRejected` and `Failed`; the reset link stays `ISSUED` and then sets a valid password. `BcryptInputViolationTest` (6, new, crypto-bc): the pre-check agrees with `hash` for empty, NUL, 71/72 bytes, two- and four-byte characters and unpaired surrogates; change with 72 bytes and with NUL answers both guesses alike without a KDF permit; the reset keeps its link; the pre-check sees the normalised form. |

### The context-aware checks no longer depend on the default locale (SL036)

| Area | Change |
|---|---|
| `ContextAwarePasswordValidator` (behaviour change, CWE-178, CWE-176, CWE-521) | The password and every needle (user name, e-mail local part and domain, forbidden terms) are compared under `PasswordNormalizer.comparisonForm`: NFKC and `toLowerCase(Locale.ROOT)`. Until now both sides were lower-cased with the default locale and not normalised: under `tr` or `az` an upper-case `I` became a dotless `ı`, so `ADMIN-...` passed for the user `admin`, and a full-width or ligature spelling (`ａｄｍｉｎ`, `proﬁt`) passed for `admin` or `profit`. A needle that folds to blank text refuses nothing. |
| `PasswordContext` | The Javadoc of `forbiddenTerms` states the folding. |
| Tests | `ContextAwarePasswordFoldingTest` (14, new): under `tr-TR`, `az-AZ`, `en-US` and the root locale an upper-case user name or term is found, full-width and ligature spellings are found in both directions, an upper-case e-mail domain is found, an unrelated passphrase is accepted, and a term that folds to a space refuses nothing. |

### Passwords are normalised before they are measured, hashed and verified (SL045, decisions SL045-D1 and SL045-D2)

| Area | Change |
|---|---|
| `DefaultPasswordHashingService` (behaviour change, CWE-176) | `hash` and `verify` apply the normalisation of the input policy (default NFKC) before the KDF. Until now `PasswordNormalizer` was called nowhere in the pipeline: a password set in NFD (as some macOS input methods produce it) did not verify when typed in NFC, and the documented NFKC never applied. A password that is already in normal form - every ASCII password - takes exactly the path it took before. |
| Hashes written before 00.87.00 (SL045-D2, option a) | When the input as entered is not in normal form, `verify` derives both forms under one permit of double weight, on the real path as on the dummy paths, so the time does not tell which form matched (CWE-208). A hash that matches only the form as entered verifies; `needsRehash` then answers `Required(INPUT_NOT_NORMALISED)` once, so the usual rehash on sign-in rewrites it in the normalised form. The note of that match is kept in memory (at most 1024 hashes); after a restart the next such sign-in sets it again. |
| `RehashReason.INPUT_NOT_NORMALISED` (new, experimental) | The reason for the rehash above. |
| `DefaultPasswordHashingService.withInputPolicy(PasswordInputPolicy)`, `inputPolicy()` (new, experimental) | Set the normalisation the pipeline applies; use the policy that the change and reset services validate with. A policy with normalisation switched off restores the old hashing of the input as entered. |
| `PasswordInputValidator` | The minimum, the maximum and the control-character check are applied to the normalised form, which is what is hashed; the maximum also to the input as entered, so normalisation never runs on oversized input. |
| `PasswordNormalizer.normalizedCopy(char[], PasswordInputPolicy)` (new, experimental) | The normalised copy the pipeline and the validator use; the caller zeroes it. |
| `PasswordChangeService` | `SAME_AS_CURRENT` compares the normalised forms, so the NFD spelling of the current password is the same secret. |
| `PasswordInputPolicy.defaults()` (behaviour change, SL045-D1, option a) | Normalisation form NFKC, as documented, instead of NFC. |
| Tests | `PasswordNormalisationPipelineTest` (11, new): NFC and NFD verify each other, full-width ASCII verifies under NFKC, switched off they do not; a legacy raw-form hash verifies, asks for `INPUT_NOT_NORMALISED` once and verifies both spellings after the rehash; ASCII costs one derivation at single weight, two forms two derivations under one permit of double weight, on the real and on both dummy paths. `PasswordInputNormalisationTest` (8, new): the validator measures the normalised form. `PasswordNormalisationEndToEndTest` (4, new): change and reset through the real stores. |

### The default input policy follows ASVS level 1 (SL047, decision SL047-D1)

| Area | Change |
|---|---|
| `PasswordInputPolicy.defaults()` (behaviour change, CWE-521) | Minimum 12 code points instead of 8, maximum 1024, NFKC, control characters allowed. The NIST and ASVS mappings and the traceability matrix claimed a 12-character default all along; the code had 8. |
| `PasswordInputPolicy.asvsLevel1()` (new, experimental) | The named policy of ASVS V2.1.1; `defaults()` returns it. |
| Standards mappings | `nist-800-63b-mapping.md`, `asvs-v2-mapping.md` and `traceability-matrix.md` name `asvsLevel1()`, the code-point count, the NFKC form and the version since which they apply. |
| `demo-vaadin` `SetupView` | Uses `asvsLevel1()` explicitly. |
| Tests | `StandardsMappingConsistencyTest` (2, new): the minimum and the form the mappings state are those of `asvsLevel1()` and `defaults()`. `PasswordInputNormalisationTest`: `asvsLevel1()` refuses 11 code points and accepts 12; `MinimumLengthPasswordPolicy` and `PasswordInputValidator` agree on emoji and unpaired surrogates. `PasswordNormalisationEndToEndTest`: a change to four U+1F600 or eleven ASCII characters is `TOO_SHORT` and leaves the hash unchanged. `PasswordInputValidatorTest`, `ContextAwarePasswordValidatorTest`, both compromised-password tests, `CompromisedPasswordServicesOverHibpTest` (jCustos-credentials-hibp) and the demo `SetupViewBrowserlessTest` use passwords of 12 code points or more. |

### Notification attributes are printed from an allow-list (SL040, decision SL040-D1)

| Area | Change |
|---|---|
| `JCustosNotification.toString()`, `LoggingNotificationSender` (behaviour change, CWE-532) | Only the values of the framework keys `email` and `expiresAt` are printed; every other attribute value is masked as `***`, with its key still shown. Until now only keys containing `token`, `secret` or `password` were masked, so a reset link under `resetUrl` or a one-time code under `otp` or `code` that an application placed in the map appeared in clear text in every string form and in the `NOTIFY` line. The notifications the framework itself sends were masked before and are unchanged. |
| `JCustosNotification.isDisplayableAttribute(String)` (new, experimental) | The single rule both places use; keys are compared exactly. |
| `JCustosNotification.isSensitiveAttribute(String)` (behaviour change) | Kept, now `!isDisplayableAttribute(key)`: it answers `true` for every key other than `email` and `expiresAt`, and for `null`. |
| `JCustosNotification.ATTRIBUTE_TOKEN_PLAIN`, `ATTRIBUTE_EMAIL`, `ATTRIBUTE_EXPIRES_AT` (new) | The stable attribute keys as constants; `PasswordResetService` and `EmailVerificationService` use them. |
| Javadoc | `JCustosNotification` no longer suggests the attribute map as the place for a ready-made reset link and names `tokenPlain` as the only key under which the framework places a secret; `LoggingNotificationSender` states the allow-list. |
| Tests | `LoggingNotificationSenderTest` (3, new): `toString()` and the `NOTIFY` line mask `resetUrl`, `otp` and `tokenPlain` and keep `expiresAt`; a reset issued through `PasswordResetService` with the real `LoggingNotificationSender` never logs its plain token. `SecretRecordToStringTest.notificationMasksBySharedRule` follows the allow-list (an unknown key such as `link` or `locale` is masked, `email` and `expiresAt` are not). |

### The metrics and tenant SPIs of the credential pipeline are documented as unwired (SL117, decision SL117-D1)

| Area | Change |
|---|---|
| `traceability-matrix.md` (documentation fix, CWE-684, CWE-778) | PWH-M1 (`CredentialJCustosMetrics`, previously under the old name `CredentialJSentinelMetrics`) and PWH-R1..R3 (`TenantCredentialContext`, the tenant-aware policy and pepper resolvers) are marked 🔌 "SPI only, no consumer in this release" instead of ✅. No code of the framework publishes a `CredentialMetricEvent`, accepts a metrics sink or calls the resolvers: every tenant is hashed with the one policy and the one pepper of the hashing service. The release notes of 00.71.00 stay unchanged. |
| `gaps.md` | A documented limitation for the five types, with the workaround: one `DefaultPasswordHashingService` per tenant where policies or peppers must differ. |
| Javadoc | `CredentialJCustosMetrics`, `CredentialMetricEvent`, `TenantCredentialContext`, `TenantAwarePasswordHashPolicyResolver` and `TenantAwarePepperReferenceResolver` state that the framework does not call them; the wording "emitted by security-core", "register" and "the credential pipeline proceeds" is gone. No signature changes. |
| Follow-up | Wiring (metrics and per-tenant hashing) or removal is open as decision SL117-D1; 00.87.00 corrects the documentation only. |
| Tests | `UnwiredCredentialSpiDocumentationTest` (4, new): the four rows carry 🔌 and name SL117, PWH-M1 names the existing type, `gaps.md` lists all five types, and a scan of the compiled main classes finds no reference to them outside their own packages - once one appears, the test asks for the matrix to be revisited. |

### `SecretValue` access and destruction are mutually exclusive (SL050)

| Area | Change |
|---|---|
| `SecretValue` (behaviour change for concurrent use only, CWE-362, CWE-367) | `asChars()`, `asUtf8Bytes()` and `destroy()`/`close()` share a private lock, and `destroy()` sets the flag before it zeroes the storage. A reader racing a `close()` on another thread now gets either the complete content or `IllegalStateException`; until now it could get a partly or wholly zeroed copy without an exception - with a password change on a worker thread, the hash of a string of U+0000 could be stored. `isDestroyed()`, `length()` and `toString()` stay lock-free. Single-threaded use is unchanged. |
| Javadoc | A section on concurrency in the class Javadoc. |
| Tests | `SecretValueTest` (3, new): 2 000 rounds each of `asChars()` and `asUtf8Bytes()` against `close()` on two platform threads over 64 Ki characters never yield a copy with U+0000 or `0x00` (the unfixed class handed out more than a thousand per run); both accessors throw after `close()`, a second `close()` is a no-op. |

### A new secret is written over the record that was judged (SL044)

| Area | Change |
|---|---|
| `CredentialStore.replaceSecretIfUnchanged(CredentialRecord witness, String newEncodedHash, Instant when)` (new default method, experimental) | Writes a new secret only if the stored record is still `witness`, compared as a whole, version included - the counterpart of `updateStatusIfUnchanged`. The default delegates to `replaceSecretIfCurrent` (hash only), which suffices for a store with `recordsSecretRotation() == false`. `InMemoryCredentialStore` implements it. |
| `PasswordChangeService`, `PasswordResetService` (behaviour change, CWE-367, CWE-362, CWE-620) | Both write the new secret through `replaceSecretIfUnchanged` with the record they judged. Until now the hash was the only witness, and a status change leaves the hash alone: an administrator's `ACTIVE -> COMPROMISED -> DISABLED` (or `-> MUST_CHANGE`) that landed while a change with the leaked password computed its two hashes was overwritten - the attacker's password was stored, the compromise marker cleared, and a later re-enable or the forced change brought the account back to `ACTIVE`. Now any change of the record since it was read ends the change in `Conflict` and the reset in `UPDATE_CONFLICT` (the link stays spent); the hash and the marker are kept. |
| `CredentialStore.replaceSecretIfCurrent` Javadoc | Not for callers that judged the record before the write. |
| `CredentialStoreContract` (jCustos-persistence-testkit) | Two new cases for stores that keep the rotation proof: a record whose status went `ACTIVE -> COMPROMISED -> DISABLED` after it was read refuses the new secret as `Stale` and keeps hash and marker; 16 concurrent new secrets over one judged record have exactly one winner. |
| Tests | `SecretWriteWitnessRaceTest` (4, new, core): with a delegating decorator around the real store that runs the administrator's two steps just before the write, the change ends in `Conflict` (DISABLED: re-enabling is refused with `SECRET_ROTATION_REQUIRED`; MUST_CHANGE: the leaked password then gets `ResetRequired`) and the reset in `UPDATE_CONFLICT` with the link spent; without the interleaving both succeed and record the rotation. `CredentialStoreContractCatchesHashWitnessTest` (1, new, testkit): a store that inherits the hash-only default fails the new contract case and passes the others. |

### The policy's acceptable providers are enforced on verify (SL030, decision SL030-D1)

| Area | Change |
|---|---|
| `DefaultPasswordHashValidator` (behaviour change, CWE-684, CWE-1059) | A stored hash whose provider is not in `PasswordHashPolicy.acceptableProviderIds()` is refused with the new `ProviderNotAcceptedException`. Until now the set had no effect on verification although the policy documented it as a rule for it: every registered provider - with `PasswordHashProviderRegistry.fromServiceLoader()` every provider on the class path - verified the hashes that named it, and `addAcceptableProviderId` only fed a plausibility check of the preferred provider. A provider that is accepted but not preferred still verifies and is reported `PROVIDER_DEPRECATED` as before. The gate (and the two of SL051) runs after the format, policy-version and parameter checks, so an envelope those checks refuse keeps its classification of 00.86.00 (`VERIFICATION_FAILED_NEWER_POLICY_VERSION`, `VERIFICATION_FAILED_INVALID_PARAMETERS`) even when its provider is not accepted either. |
| `DefaultPasswordHashingService` | The refusal runs the dummy KDF, answers `INVALID_CREDENTIALS` and is reported internally as the new `InternalAuditEventType.VERIFICATION_FAILED_PROVIDER_NOT_ACCEPTED`, with a WARN line `credential/verification-system-failure`. A provider that is not registered at all stays `VERIFICATION_FAILED_UNKNOWN_PROVIDER`, listed or not. |
| Shipped policies | `BouncyCastleHashingServices.modernPolicy()`, `Pbkdf2Defaults.referencePolicy()`, `Argon2idDefaults`, `BcryptDefaults` and `ScryptDefaults` already list every provider they verify with; their behaviour is unchanged. |
| Password history | `PasswordHistoryService.check` verifies every retained entry through the same pipeline, and history entries are never rehashed. An entry of a provider the policy does not accept is not a mismatch: the check is `Indeterminate`, so `PasswordChangeService` answers `VerificationUnavailable` and `PasswordResetService` `PasswordResetRejected` with `UNAVAILABLE` for that account (fail-closed, JS-SEC-126), and the entry never ages out because no new password is recorded. |
| Javadoc and playbook | `PasswordHashPolicy.isProviderAcceptable`, `acceptableProviderIds` and `DefaultPasswordHashPolicy.Builder.addAcceptableProviderId` state the enforcement and name the password history and the emergency PUKs next to the credential store; `provider-compromise.md` names the policy as a containment step for a faulty provider that has to stay registered and asks for a scan of the credential store, the password-history store and the PUKs, with the history entries concerned purged, before the provider is dropped. |
| Tests | `PolicyAcceptanceGatesTest.ProviderAcceptance` (4, new): with the real JDK provider and a second real PBKDF2 provider under another id, a hash of the second provider under a policy listing only `pbkdf2-jdk` fails with exactly one dummy run, verifies and is reported `PROVIDER_DEPRECATED` once the provider is added, and an unregistered id stays an unknown provider. `PolicyAcceptanceGatesTest.ProviderAcceptance.newerPolicyVersionKeepsItsClassification` (1, new): an unregistered, unlisted provider on a newer policy version is still `VERIFICATION_FAILED_NEWER_POLICY_VERSION`. `DefaultPasswordHashValidatorTest`: `unknownProviderIsNotAValidatorConcern` is replaced by two cases for the gate; `acceptanceGatesRunAfterTheOtherChecks` (1, new) pins the order. |

### A policy can require the pepper and restrict its keys (SL051, decision SL051-D1)

| Area | Change |
|---|---|
| `PasswordHashPolicy.pepperRequired()`, `acceptedPepperKeyIds()` (new default methods, experimental; CWE-757, CWE-345, CWE-916) | Until now the stored envelope alone decided whether the pepper applied: a hash without a `pep` field verified as a plain KDF hash although a pepper was active, so a store could never be closed for unpeppered hashes, and anyone with write access to the credential store but not to the pepper key could plant such a hash. With `pepperRequired()` a hash without a pepper is refused on verify; a non-empty `acceptedPepperKeyIds()` refuses every other pepper key id, so a retired key can be refused without deleting it. Defaults `false` and empty: without the settings the behaviour is unchanged (an unpeppered hash verifies and is reported `PEPPER_KEY_ROTATED`). |
| `DefaultPasswordHashPolicy.Builder.requirePepper(boolean)`, `acceptPepperKeyId(String)` (new, experimental) | Set the two values. |
| `DefaultPasswordHashValidator`, `DefaultPasswordHashingService` | The validator throws the new `PepperRequiredException` or `PepperKeyNotAcceptedException`; the pipeline runs the dummy KDF with the new `DummyVerificationContext.PEPPER_NOT_ACCEPTED`, answers `INVALID_CREDENTIALS` and reports the new internal types `VERIFICATION_FAILED_PEPPER_REQUIRED` and `VERIFICATION_FAILED_PEPPER_KEY_NOT_ACCEPTED` with a WARN line. The constructors refuse a policy that requires a pepper while the pepper service has no active key, or whose accepted key ids do not contain the active key (`IllegalStateException`), because every hash written would be refused. The check runs once, against the key active at construction; the shipped pepper services never change their active key, an own `PepperService` that does is not checked again. |
| `EmergencyPukHasher.UNVERIFIABLE_REASONS` | Contains the three new refusals of the policy (with SL030), so an emergency PUK stored without a pepper under `requirePepper(true)` is reported as unverifiable, not counted as a wrong PUK. |
| Password history | The settings apply to every hash the pipeline verifies, the retained entries of `PasswordHistoryService` included, which are never rehashed. A history entry without a pepper under `requirePepper(true)`, or under a key outside `acceptPepperKeyId(...)`, makes the history check `Indeterminate`: the password change of that account answers `VerificationUnavailable`, its reset `PasswordResetRejected` with `UNAVAILABLE` (fail-closed), and the entry never ages out. The Javadoc of `pepperRequired()`, `acceptedPepperKeyIds()`, `requirePepper` and `acceptPepperKeyId` says so. |
| Playbook | `pepper-compromise.md` describes the migration order: introduce the pepper, migrate or reset the stock and scan the credential store, the emergency PUKs and the password-history store, purge the history entries without a pepper, then switch `requirePepper(true)` on and, after a rotation, restrict the accepted keys under the same condition. Step 4 (removing the old key) and the checklist name the history scan as well. |
| Follow-up | A DX shortcut (`.pepper(service, PepperMode.REQUIRED)` or a diagnostic "pepper active but not required") is not part of this release (SL051-D1); DX applications that need the setting build the pipeline with `BouncyCastleHashingServices.modern(policy, limiter, pepper)` or `PasswordHashingServices.defaults(policy, limiter, pepper)` and hand it over with `.hashing(...)`. |
| Tests | `PolicyAcceptanceGatesTest.RequiredPepper` (6, new): with a real `InMemoryPepperService`, an unpeppered hash is refused under `requirePepper(true)` with exactly one dummy run, a hash peppered with the active key verifies without rehash, without the setting the unpeppered hash still verifies and is reported `PEPPER_KEY_ROTATED`, a hash with a still held key outside `acceptPepperKeyId("k2")` is refused through the dummy path, the constructor refuses unsatisfiable settings, and on a hand-driven clock the `PEPPER_REQUIRED` refusal waits for the same deadline (start + floor) as a peppered verification with the right and with a wrong password, with the dummy KDF on the refusal only. `DefaultPasswordHashValidatorTest` (3, new) covers the validator. `InternalAuditEventTypeOrderTest` pins the three constants appended for SL030 and SL051. |

### Services built from one pepper builder no longer share their keys (SL039, decision SL039-D1)

| Area | Change |
|---|---|
| `InMemoryPepperService.Builder.build()` (CWE-664, CWE-374) | Every built service gets its own copies of the keys. Until now `build()` copied the map but not the arrays, so all services of one builder shared the key bytes: `wipe()` on one of them left the others computing the pepper HMAC with 32 zero bytes under the real key id, without an error - peppered logins failed, and new hashes carried a publicly known pepper key. |
| `FilePepperService`, `KeyStorePepperService` (copy mode) | The builder's copies are zeroed after every load, the successful one included, so no second copy of the key material stays on the heap. |
| Javadoc | `InMemoryPepperService.wipe()`, `Builder` and `Builder.wipe()` describe the ownership of the copies. A wiped service keeps its `activeKeyId()`, so hashing through it fails instead of silently writing hashes without a pepper (optional step 5 of the finding deliberately not taken). |
| Tests | `InMemoryPepperServiceTest` (2, new): two services of one builder, one wiped - the other answers the same tag as before and not that of a zero key; wiping the builder after `build()` leaves the service intact. `FilePepperServiceTest` and `KeyStorePepperServiceTest` (1 each, new): a successful load leaves no copy in the builder. `PolicyAcceptanceGatesTest.SharedPepperBuilder` (1, new): end to end through `DefaultPasswordHashingService`, a hash written before the wipe still verifies, and one written after it does not verify against a zero key under the same key id. |

### Sign-ins without a user name no longer share one lock (SL010, decision SL010-D1)

| Area | Change |
|---|---|
| `InMemoryLoginAttemptPolicy`, `StoreBackedLoginAttemptPolicy` (CWE-645, CWE-307) | An attempt without a user name - `null`, blank, or blank once canonicalised (one rule for both policies, also with a canonicaliser that does not trim, such as `SubjectKeyCanonicalizer.exact()`) - is counted on the pair of name and client address and on the address counter only, no longer on an account counter. Until now every such attempt landed on one account (the empty key of the in-memory policy, the account `-` of the store-backed one), so five failed token or device sign-ins from anywhere locked every sign-in without a user name. The store-backed policy writes the tuple under the reserved user id `LoginAttemptKey.ANONYMOUS_USER_ID` (`#anonymous`, new, experimental) and writes no account key; `lockouts()` reports such a lockout with an empty user name, and `unlock("")` - and in both policies `unlock` of a name that is blank once canonicalised - answers `InvalidTarget`. |
| `unlockAddress(...)` of both policies | Also lifts the counter of the nameless attempts from that address (the pair shown with an empty user name) in the tenant of the call - `TenantId.DEFAULT` for the in-memory policy, the tenant of the constructor for the store-backed one -, also with the address counter off; `keysReset` counts it. Without that, such a lockout could only expire. Give the address as `lockouts()` shows it; nameless pairs of other tenants expire with their lockout. |
| Neither name nor address (SL010-D1) | With no client address either, nothing tells attempts apart: they still share one counter (fail-closed - no existing throttle is relaxed), and the policy logs `bruteforce/unattributable-attempt` once. Register a `ClientAddressResolver`, or pass a device or key id as user name. |
| Javadoc | `LoginAttemptContext`, both policies and `StandaloneLoginFlow` describe the rule; `StandaloneLoginFlow` recommends a device or key id as user name for token sign-ins. |
| Tests | `LoginAttemptWithoutUsernameTest` (new, parameterised over both policies): five nameless failures from five addresses leave a sixth address open, six attempts in flight from six addresses are admitted, a lockout of one address does not reach another address or `alice`, the address limit still catches a nameless spray, the unattributable case stays locked, the store-backed policy writes no account key, a blank name stays nameless under `SubjectKeyCanonicalizer.exact()`, a name the canonicaliser empties is nameless and refused by `unlock`, and `unlockAddress` lifts a locked nameless pair. `StandaloneLoginFlowHardeningTest`: five invalid nameless tokens from other addresses do not lock a valid one. |

### A flood of throwaway names no longer resets a login counter (SL012, decisions SL012-D1 and SL012-D2)

| Area | Change |
|---|---|
| `BoundedAttemptTable` (internal, CWE-307, CWE-770) | A second eviction class: `put(..., retainLonger, now)` marks an entry that is to be evicted only after every unprotected entry without the mark; both classes keep the order of the last write. A table full of marked entries still evicts the oldest of them, so the bound holds. A third constructor argument, the eviction listener, is told about every entry the bound evicts, with its state, and not about expired or removed ones. |
| `InMemoryLoginAttemptPolicy`, `InMemoryLoginAttemptStore` (CWE-307) | A counter one failure short of its threshold (`failures >= failureThreshold - 1`) and the lockout level the in-memory policy keeps for one `maxLockout` after a lockout ended are marked. Until now the bound evicted the unprotected entry written longest ago, whatever it held: a flood of `maxEntries` failed logins with throwaway names - half as many through `StoreBackedLoginAttemptPolicy`, whose tuple and account keys share the store's one table - reset the counter of an account four guesses into the threshold, round after round, and kept the progressive lockout on its first level. |
| Eviction signal (new) | An eviction of a counter that still held failures or a lockout level is counted, logged as WARN `bruteforce/counter-evicted` at most once a minute with the count and the table bound - no user name, no address -, and audited as `RateLimitExceeded` with the scope `LoginAttemptPolicy.AUDIT_SCOPE_COUNTER_EVICTED` (`login:counter-evicted`, new, experimental), bundled once a second. |
| New-key budget per address (SL012-D1, option a), behaviour change | One client address may create at most a quarter of `maxEntries` new counter keys per failure window, and at least 16 (the in-memory policy: (user, address) keys; the store: `(tenant, user, address)` tuple keys - the account key is reserved only after its tuple was admitted). An IPv6 address is counted on its /64 prefix, in the in-memory policy on the prefix of `LoginAttemptLimits.perAddress()` when the address counter is on. A further attempt that would create a key is answered with `LockedOut` until the window of the address ends and audited with the scope `LoginAttemptPolicy.AUDIT_SCOPE_NEW_KEY_BUDGET` (`login:new-key-budget`, new, experimental; subject: the address bucket, limit: the budget). Keys that exist, and other addresses, are not affected; an attempt without a client address is not charged. The budget is on by default and has no switch. |
| `LoginAttemptStore.AttemptStatus` (SL012-D2, option a), experimental API | New component `refusalAudited` and factory `blockedAndAudited(failures, blockedUntil)`; the two-argument constructor, `open` and `blocked` set it to `false`. `InMemoryLoginAttemptStore` - also inside the Eclipse-Store adapter - answers a budget refusal with it after auditing the refusal itself, and `StoreBackedLoginAttemptPolicy` then publishes no `login:lockout` event for the throwaway name. |
| `InMemoryLoginAttemptStore.flushRefusalAudit(Instant)` (new, experimental) | Publishes the counts the store holds back - failures not recorded, budget refusals, evictions - for a store that is shut down. |
| `InMemoryAbuseDetectionService` (sibling) | A counter one event short of its block threshold is marked as well. The abuse detection has no budget and no eviction signal of its own; its `CLIENT_ADDRESS` dimension already counts a flood from one address on one counter. |
| Javadoc | `BoundedAttemptTable`, both login classes, `LoginAttemptPolicy` and the abuse detection describe the order, the remaining limit under pressure, the signal and the budget. |
| Tests | `LoginAttemptEvictionOrderTest` (new): four failures, a flood of 200 names from 200 addresses, the fifth failure locks - in-memory policy and store-backed policy over `InMemoryLoginAttemptStore(200)`; a lockout, its end, a flood of 400 names, and the second lockout lasts twice the first; a store full of near-threshold counters evicts the oldest; one WARN line per minute and the audited count equal to the counted evictions; an address past its budget is refused for the rest of its window while another address and an existing key are not, audited under `login:new-key-budget` and not as a lockout; one /64 shares a budget; the store's budget refusal is audited once (`storeBudgetRefusalIsAuditedOnce`); the `AttemptStatus` flag. `BoundedAttemptTableTest`: the two classes, the bound with only marked entries, lapsed protection and the listener. `AtomicLoginAttemptStoreContract.sl012CounterBelowThresholdSurvivesAKeySpray` (testkit): every bounded atomic store keeps a counter one failure short of its threshold through a spray of three times its bound. Without the eviction class the three flood tests and the contract case fail. `EclipseStoreLoginAttemptHardeningTest.lockoutSurvivesRestart` sprays from addresses of its own: from the victim's address the budget now refuses the spray, and then the victim's returning login, until the window of the address ends. |

### `PasswordHash.toString()` no longer prints the hash and the salt (SL013)

| Area | Change |
|---|---|
| `PasswordHash` (CWE-532, CWE-916) | The record printed its components, the encoded hash with salt and derived key included, so every log line or exception message that formatted a `PasswordHash` carried verifier material for an offline attack. `toString()` now prints `PasswordHash[algorithm=…, encoded=<redacted>, parameters={…}]`; of the parameters only the iteration count is shown, every other value - a salt, a pepper key id, parameters of a future algorithm - as `<redacted>`. `serialize()`, `parse()` and verification are unchanged. |
| Tests | `PasswordHashTest` (3, new): neither the encoded hash nor its salt appear in `toString()`, `String.valueOf` or an exception message, a parsed hash round-trips, unknown parameters are masked. `SecretBearingRecordToStringGuardTest` knows the component names `encoded`, `encodedHash`, `storedHash` and `salt`, and `parameters` in the package `authentication`; with the override removed it fails for `PasswordHash`. |

### The attempt operations of `LoginAttemptStore` are abstract (SL014, decision SL014-D1)

| Area | Change |
|---|---|
| `LoginAttemptStore` (CWE-367, CWE-307) | `tryBeginAttempt`, `completeFailure`, `completeSuccess` and `abandonAttempt` have no default any more. A store that implemented only the four counter methods used to inherit defaults that reserve nothing - fifty parallel guesses were all evaluated against a threshold of five (JS-SEC-123) and a late success lifted a lockout another node had set (JS-SEC-122) - without any signal. The shipped stores implement all four atomically, as before. |
| `LegacyLoginAttemptStore` (new, experimental) | The former defaults, unchanged apart from an overflow guard on the lockout end, as an abstract class: a store that knowingly keeps the non-atomic behaviour extends it. Its Javadoc spells out what it does not guarantee. |
| `StoreBackedLoginAttemptPolicy.isStoreAtomic()` (new, experimental) | `false` for a store that extends `LegacyLoginAttemptStore`; the policy logs `bruteforce/store-not-atomic` once when it is built. |
| Bootstrap | New finding `bruteforce/store-not-atomic` (`StoreBackedLoginAttemptPolicy.STORE_NOT_ATOMIC_CODE`, new, experimental) - gate class UNSAFE: a WARNING in COMMUNITY_DEFAULTS, DEVELOPMENT and PRODUCTION, an ERROR in STRICT, on every adapter - for a registered `StoreBackedLoginAttemptPolicy` over such a store. The finding asked for an ERROR in PRODUCTION as well; decision SL014-D1 keeps PRODUCTION at WARNING, so that a product with a store that extends `LegacyLoginAttemptStore` on purpose still starts in PRODUCTION, while STRICT refuses it. |
| Documentation | `docs/security/deployment/cluster.md` (requirements for a store of several nodes, finding table), the Javadoc of the store, the policy, the in-memory store and the testkit contracts. |
| Tests | `LoginAttemptStoreAtomicityChoiceTest` (4, new): the four operations are abstract, the adapter admits six attempts in flight against a threshold of five while sequential failures still lock, the in-memory store refuses the sixth, `isStoreAtomic()` tells the two apart. `LoginThrottleScopeBootstrapTest` (2, new): the finding in every mode and on every adapter kind of the shared configuration pass, and not for the shipped stores. `RestStoreNotAtomicBootstrapTest` (3, new, `jCustos-dx-rest`): through the real `RestSecurity.bootstrap()`, STRICT refuses to start with the finding as ERROR, PRODUCTION starts with it as WARNING, the shipped in-memory store starts STRICT without it. The counter-only test stores of core and testkit extend the adapter. |

### `ApiKeyDenied` is bundled per key and second (SL011)

| Area | Change |
|---|---|
| `ApiKeyAuthenticationService` (CWE-779, CWE-400) | A request with a made-up API key needs no authentication, and every one of them published an `ApiKeyDenied`, so a client could fill a bounded audit sink, an event store or the audit chain at its own pace. The refusals are now throttled with `RefusalAuditThrottle`, as `RateLimitExceeded` and `PasswordResetRejected` are: per reason at most one event per key and second. An unknown key is counted under the client address, every other reason (`Revoked`, `Expired`, `ForeignTenant`, `AccountInactive`) under the key hash, so it stays attributed to its subject. The first refusal of a key is published at once with the hash of the presented key; an event that bundles two or more refusals of unknown keys carries `ApiKeyDenied.UNATTRIBUTED_KEY_HASH` instead, since those requests presented different keys, while a bundle of a known key keeps its hash and subject. At most 1 024 keys per reason are tracked, beyond that the refusals are counted in one aggregate event. Held-back counts are published by the next refusal of the key, by the first call a second after the previous sweep (at most 256 events on the request thread), by `publishDueRefusalAudit()` and, at shutdown, by `flushRefusalAudit()` (both new). A copy from `withSignInGate` shares the counts. |
| `ApiKeyAuthenticationService.authenticate(String plainKey, String clientAddress)` (new, experimental) | Counts unknown keys per client address; `authenticate(String)` counts them under one collective key. New constants `REASON_UNKNOWN`, `REASON_FOREIGN_TENANT`, `REASON_REVOKED`, `REASON_EXPIRED`, `MAX_TRACKED_REFUSAL_KEYS`. |
| `ApiKeyDenied` | New component `Integer refusals`: the count of a bundle of two or more refusals, `null` for a single refusal - the constructor stores `1` as `null` and refuses values below one; the four-argument constructor remains. New `refusalCount()` (experimental) answers the count, `1` for `null`. A single refusal therefore keeps the shape of 00.86.00: the payload-2 bytes of the enterprise audit chain are unchanged for it, and an event chained before the upgrade and read back by the Eclipse-Store adapter without the component (`refusals() == null`) is not reported as a content mismatch by the chain/store cross-check. An event that stands for the refusals of several unknown keys carries `ApiKeyDenied.UNATTRIBUTED_KEY_HASH` (`-`) and an empty subject. `AuditEventFields` exports `refusals` for a bundle only. |
| `demo-rest` | `DemoSubjectResolver` passes the client address of `RestClientAddress.resolve` and bundles its own `SubjectRemoved` refusals the same way; `DemoRestServer.stop()` publishes the counts still held. |
| Tests | `ApiKeyDeniedAuditThrottleTest` (7, new): 1 000 unknown keys within a second give at most two events whose `refusalCount()` sum to 1 000, the next interval publishes at once with the unattributed hash for the bundle of unknown keys, a bundle of a revoked key keeps its hash and subject, one refusal is stored as `null`, two revoked keys are counted apart with their subject, client addresses are bundled apart and the aggregate beyond the bound loses no refusal, the sweep runs on the request thread. `DemoApiKeyDeniedFloodTest` (new, loopback `HttpServer`): 500 random keys are answered with 401, the audit holds at most a few `ApiKeyDenied` whose refusals sum to 500, and a valid key is still accepted. `ApiKeyDeniedCanonicalisationTest` (enterprise, 4, new) pins the payload-2 bytes of a four-argument `ApiKeyDenied` against those of 00.86.00. |

### Login audit events carry a bounded user name (SL015, decision SL015-D1)

| Area | Change |
|---|---|
| `SubjectKeyCanonicalizer.boundedForAudit(String)` (new, experimental; CWE-770, CWE-779, CWE-532) | A user name of at most 256 characters (`MAX_RAW_LENGTH`) is returned unchanged; a longer one as its first 128 characters (`AUDIT_PREFIX_LENGTH`), `...` (`AUDIT_OVERLONG_SEPARATOR`) and the digest key `overlong-sha256:<hex>` the throttle counts it under - at most 211 characters, without splitting a surrogate pair. Until now the throttle bounded its keys since SB06, but `LoginFailed` and `BruteForceLimitReached` carried the name as entered, so one failed login could put megabytes - or a password typed into the wrong field - into every audit sink. |
| `LoginFailureAudit`, `StandaloneLoginFlow`, `LoginView` | Every shipped policy, the standalone flow (`LoginFailed` of a lockout in flight, `LoginSucceeded`) and the undo path of the Vaadin view publish the bounded name. |
| `LoginView` | The field's maximum length was a browser hint only. A longer value sent by a manipulated request is now refused on the server like wrong credentials: the failure is recorded with the policy and `reactOnFailedLogin()` is called, without running `checkCredentials()`. |
| Tests | `LoginFailureAuditUsernameBoundTest` (3, new): a name of 1 000 000 characters is bounded in the events of the in-memory, the store-backed and the no-op policy, ends with the throttle key and stays below 5 × 356 characters in total over five failures; the lockout event is bounded; short names and names at the bound are kept and a surrogate pair is not split. `LoginViewOverlongUsernameBrowserlessTest` (3, new) and `StandaloneLoginFlowHardeningTest` (1, new). |

### Throttle table keys are ordered (SL016)

| Area | Change |
|---|---|
| `LoginAttemptKey`, `InMemoryLoginAttemptPolicy` (CWE-407) | The keys of the throttle tables did not implement `Comparable`, so names with one hash code - easy to generate, `"az"` and `"b["` collide - turned a bucket of a `HashMap` into a list and every lookup into a linear search under the table's lock. `LoginAttemptKey` (and the internal keys of the in-memory policy) now implement `Comparable` consistently with `equals`, so the JDK turns such a bucket into a tree with logarithmic lookups. |
| `BoundedAttemptTable` (internal API) | The key type is bounded `K extends Comparable<? super K>`. |
| Tests | `LoginAttemptKeyCollisionTest` (new): 20 000 distinct canonical names with one hash code; `compareTo` is consistent with `equals` and antisymmetric; filling either policy with them and measuring 2 000 further lookups stays within a factor of 10 of distinct names. |

### Rate-limit scopes are bounded (SL017)

| Area | Change |
|---|---|
| `RateLimitKey` (CWE-770) | The scope of a key - which carries the subject the caller names, often a user name or an address the client chooses - had no length bound, so one request with a scope of a million characters left an entry of that size in the store and in the audit throttle, and the entry count of a bounded store was no bound on its memory. A scope of more than `MAX_SCOPE_LENGTH` (256) characters is now replaced by a fixed-size form: the namespace head of an `InMemoryRateLimitPolicy` (`#p:<id>\|`) is kept, so `purgeOlderThan` by namespace still matches, then the dimension up to the first `:` when it is at most `MAX_KEPT_DIMENSION_LENGTH` (64) characters, then `overlong-sha256:` and the SHA-256 digest of the rest. Two different long scopes stay distinct; a scope up to 256 characters is unchanged; the bound is idempotent. |
| `InMemoryRateLimitPolicy.withPolicyId` | Refuses a policy id whose namespace would exceed `RateLimitKey.MAX_NAMESPACE_LENGTH` (256) with `IllegalArgumentException`. |
| `RateLimitStore`, `RateLimitStoreContract` | The SPI Javadoc names the bound; the contract checks that overlong scopes stay bounded and apart and that the bound is exact. |
| Tests | `RateLimitKeyScopeBoundTest` (new, eight tests including a loopback HTTP server and 1 000 scopes of 100 000 characters each); two new `RateLimitStoreContract` cases, bound to the in-memory, primitives-only and Eclipse-Store stores. |

### Refused sign-in attempts are audited (SL018)

| Area | Change |
|---|---|
| `InMemoryLoginAttemptPolicy`, `StoreBackedLoginAttemptPolicy` (CWE-778) | An attempt that `beforeAttempt` refused - during an account or address lockout, or because the policy's table was full - left no audit event; only the failures that caused the lockout did, so a password-spraying burst against a locked account was invisible. Such refusals now publish `RateLimitExceeded` with the new scopes `LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT` (`login:lockout`) and `AUDIT_SCOPE_CAPACITY` (`login:capacity`); a failure the full in-memory table cannot record publishes `AUDIT_SCOPE_FAILURE_NOT_RECORDED` (`login:failure-not-recorded`). The events are throttled like the other throttle events: at most one a second per scope, tenant and subject, `eventsInWindow` counts the refusals it stands for, and the events are published outside the policy's locks; a failing audit sink never changes the decision. |
| New API | `flushRefusalAudit()` on both policies publishes the counts held back (call it on shutdown); `InMemoryLoginAttemptStore(int, Consumer, JCustosAuditService)` reports failures its full table cannot record. |
| Tests | `LoginRefusalAuditTest` (new, 13 tests over both policies: 1 001 refusals give two events whose counts sum to 1 001, address lockout, saturation, failing sink, sweep and flush, capacity, unrecorded failures); `StandaloneLoginRefusalAuditTest` (new, loopback HTTP server: 50 refused requests during a lockout give one event at once and a count of 50 after the flush). |

### Remember-me log lines scrub the subject and exception texts (SL019)

| Area | Change |
|---|---|
| `StoreBackedRememberMeService`, `SignInGateAnswer`, `TokenService` (CWE-117) | The replay warning wrote the subject id of the replayed token unchanged, and three warnings wrote the text of a store or sink exception with `toString()`; a subject id or message with a line break or a Unicode line separator forged a further log line. They now pass through `LogFieldScrubber.scrub` and `scrubCause`. |
| Tests | `RememberMeReplayLogScrubTest` (new, six tests with U+000A, U+000D, U+2028 and U+0085); `CredentialLogArgumentsGuardTest` checks the log calls of the authentication package for raw exception text. |

### Signing out with a rotated-away remember-me cookie ends the remembered sign-in (SL020)

| Area | Change |
|---|---|
| `StoreBackedRememberMeService.revoke(String)` (CWE-613) | A sign-out names the cookie the browser held when it sent the request. When a rotation in a parallel tab had exchanged it a moment before, `revoke` found no live token, returned `false`, and the successor stayed valid until it expired - the remember-me counterpart of JS-SEC-129. `revoke` now follows the rotation trail from the presented token to the live head of the chain (bounded by `MAX_REVOKE_HOPS`, re-reading the store at each step, only within the service's tenant and subject) and revokes it. When a trail names no successor - a trail written before 00.87.00, or a store that does not record it - or the chain breaks, it revokes every remember-me token of the subject in the tenant and logs `authentication/remember-me-revoke-chain-incomplete` (fail closed). |
| `RememberMeTokenStore.RotatedToken` | Has a third component `successorHash` (nullable) and `successor()`; the two-argument constructor remains. `rotate` of `InMemoryRememberMeTokenStore` and `EclipseStoreRememberMeTokenStore` records the successor; `markRotated` leaves none. A storage written by 00.86.00 opens unchanged; its trails read back without a successor. |
| Tests | `RememberMeRevokeAfterRotationTest` (new: one and two rotations, 200 rounds of a racing rotation and sign-out, a latch-ordered round, the fallback with another subject and another tenant untouched, a foreign tenant's chain); `EclipseStoreRememberMeTrailRestartTest` (new, across a restart); `RememberMeTrailLayoutCompatibilityTest` (new, a storage written by the released 00.86.00); `RememberMeTokenStoreContract.sl020RotationTrailNamesTheSuccessor`. |

### Contracts for the replay stores (SL197)

| Area | Change |
|---|---|
| `jCustos-persistence-testkit` (CWE-362, CWE-693) | `JtiStore`, `NonceStore` and `StateStore` carry a single-use decision under concurrency, and a multi-node installation replaces them with shared implementations, but the testkit had no contract for them while README, FEATURES and the cluster guide described it as covering every store. New `JtiStoreContract`, `NonceStoreContract` and `StateStoreContract` (binding: `newStore(Clock)`): the sequential rules, the expiry, a replacing `bind`, `clear`, and a race of sixteen threads on one key that requires exactly one success. |
| Bindings | `InMemoryJtiStore`, `InMemoryNonceStore` (testkit) and `JdkInMemoryStateStore` (`jCustos-oauth2`). `ReplayStoreContractsCatchTwoStepStoresTest` proves that a store which reads and then writes or deletes passes the sequential cases and fails the race. |
| Documentation | README, FEATURES and `docs/security/deployment/cluster.md` name the contracts that exist instead of claiming one for every SPI. |

### A restriction bound to a class that is no evaluator is refused (SL021, decision SL021-D1)

| Area | Change |
|---|---|
| `@JCustosAnnotation` (CWE-1188, CWE-862), new attribute, experimental | `kind()` with `JCustosAnnotation.Kind.RESTRICTION` (default) and `ADVICE`. A binding declared `ADVICE` restricts nothing; every other binding must name an `AccessEvaluator` or an `AuthorizationEvaluator`. |
| `JCustosAnnotationScanner`, behaviour change | From 00.84.00 every binding to a class that is not an evaluator was taken for "no restriction", so a restriction annotation bound to the wrong class left its element open and kept deny-by-default from applying. Such a binding now raises `IllegalStateException` naming the annotation and the bound class - written on the element, inherited from the class or carried by a composed annotation. The REST filter answers the request with the exception (500 through the application's error mapping), `RouteRestrictionResolver` refuses the navigation, and the REST handler discovery warns at start-up. |
| `@Secured` processor | A misbound restriction on the class, a method or inside a composed annotation fails the compilation with `processing/restriction-without-evaluator`. A binding declared `ADVICE` is ignored as before. |
| `@PropagateToken` | Declares `kind = Kind.ADVICE`; its behaviour is unchanged. |
| Tests | `JCustosAnnotationScannerTest` (misbound on class, method, inherited and composed; advice and `@PropagateToken` stay no restriction), `SecuredAnnotationProcessorTest` (three compile cases), `RestMisboundRestrictionHttpTest` (real `HttpServer` on loopback: the misbound handler is never reached, with or without deny-by-default; an advice-only handler follows deny-by-default) `RouteRestrictionResolverTest` (view and layout) and `MisboundRestrictionBrowserlessTest` (Browserless navigation through the real router: a misbound view or layout is never instantiated and answered with the internal-error view, with or without deny-by-default; an advice-only view follows deny-by-default). |

### Service lookups ask the class loader of jCustos when the context loader sees nothing (SL022)

| Area | Change |
|---|---|
| `JCustosContext` (CWE-665), behaviour change | Every `ServiceLoader` lookup asks the thread-context class loader first and, when that loader finds no registration and is not the loader of jCustos, the loader of jCustos. A first lookup on a thread whose context loader does not see the application (a JDK-internal or pooled thread) used to fix a fallback for the life of the process, so a registered `RoleHierarchy`, `ClientAddressResolver`, `LoginAttemptPolicy`, `PolicyRegistry` or `SubjectIdResolver` was never used. A fallback chosen for want of a registration is now replaced by a registration found later under another loader (WARN `spi/late-registration`), and a fallback taken under a foreign loader is announced once per slot (WARN `spi/fallback-under-foreign-loader`). An empty result is remembered per context loader, so the lookups do not repeat on every call; while a default is in force, the accessors answer from a lock-free hint for the context loader asked last and take the lock of the remembered lookups only when the loader changes. A service set explicitly is never replaced: the setters of the defaulted slots set the value and clear the default mark under the lock that guards replacing a default, so a concurrent lookup cannot exchange an explicit choice - not even when it is the same instance as the default (`NoopRoleHierarchy.INSTANCE`, `DefaultClientAddressResolver.INSTANCE`). |
| Tests | `JCustosContextClassLoaderTest`: a first lookup on a platform-loader thread followed by one under a loader with `META-INF/services` entries, an isolated copy of jCustos asked under a foreign loader, the single announcement, an explicitly set service, the default singleton set explicitly while it is in force, a remembered empty lookup forgotten by a setter, and end to end a real `HttpServer` on loopback behind a simulated proxy: after a first lookup on the common pool, failed logins from two `X-Forwarded-For` addresses keep separate address counters of a real `InMemoryLoginAttemptPolicy`. |

### `PermissionGuard` and `SecuredVisibility` match as the enforcer does (SL023, decision SL023-D1)

| Area | Change |
|---|---|
| `PermissionGuard` (CWE-710), behaviour change | `hasPermission`/`requirePermission` match with `PermissionMatcher` (terminal wildcard: `doc:*` covers `doc:delete`, not `docs:read`), `hasRole`/`requireRole` through the registered `RoleHierarchy`, looked up at every check - the rules of `JCustosEnforcer`, `@RequiresPermission` and `@RequiresRole`. A subject the enforcement admits used to be refused here and audited as denied. Without wildcards and without a hierarchy nothing changes. |
| `PermissionGuard.hasPermissionExactly`, `hasRoleExactly` (new, experimental) | The literal comparison, for a rule that needs it. |
| `SecuredVisibility.isAllowed`, `SecuredButton` and the other secured components | Required roles and permissions through `PermissionGuard`, so a component is shown to the subjects the enforcement admits. |
| Tests | `MatcherParityTest` now holds `PermissionGuard`, `SubjectPredicates`, `JCustosPolicies.anyRoleOrPermission` and `ownerOrAdmin` to the enforcer's answer; `PermissionGuardMatchingTest`; `SecuredVisibilityTest` (wildcard, hierarchy). |

### One policy per name and one resolver per resource type (SL024, decision SL024-D1)

| Area | Change |
|---|---|
| `InMemoryPolicyRegistry`, `InMemoryResourceResolverRegistry` (CWE-694), behaviour change | `register(...)` refuses a policy whose name is taken, or a resolver whose resource type is taken, with `IllegalStateException`; the entry registered first stays. Until now the second silently replaced the first - two `JCustosPolicies.ownerOrAdmin(...)` policies of one resource type exchanged the rule in force and its anonymous flag. |
| `replace(...)` (new, experimental) | The deliberate exchange, logged as WARN `policy/replaced` or `policy/resource-resolver-replaced`; answers the replaced entry. |
| `PolicyRegistry`, `ResourceResolverRegistry` | The SPI contract asks implementations to refuse a duplicate instead of prescribing the replacement. |
| `PolicyRegistry.evaluate(name, context)`, contract change of the experimental SPI | The enforcement paths (`@RequiresPolicy`, `JCustosEnforcer.requirePolicy(...)`) evaluate the policy `find(...)` returns directly and call `evaluate(name, context)` only when `find(...)` does not answer. Logic a custom registry adds in `evaluate` - decoration, audit, tenant scoping - no longer runs for a policy its `find(...)` returns. |
| DX bootstrap (decision SL024-D2) | `.policies(...)` reports a name configured twice, or one the active registry holds already, as `policies/duplicate-policy`, and a resource type with two resolvers as `policies/duplicate-resource-resolver`. In DEVELOPMENT and COMMUNITY_DEFAULTS this is a WARNING: the first stays in force and the second is not registered. In STRICT and PRODUCTION it is an ERROR and the start is refused (`JCustosBootstrapException`) before any policy or resolver of `.policies(...)` is registered - otherwise the order of registration decided which rule applied, and a weaker policy registered first under the application's name stayed in force. The same `Policy` or resolver instance once more - a second `install()` with the same configuration, two adapter bootstraps sharing the default context - is no collision and is skipped without a finding. |
| `JCustosPolicies.namedOwnerOrAdmin(policyName, resourceType, ownerAttribute, adminRoles...)` (new, experimental) | An owner-or-admin policy under a name of the caller's choice. A method of its own rather than an overload, because a varargs overload would silently capture existing three-string calls. |
| `RequiresPolicyEvaluator` (CWE-367) | Reads the policy once through `find(...)`, so its anonymous flag and its rules come from the same instance; a registry whose `find(...)` knows nothing keeps evaluating by name. An anonymous request reaches a found policy only when both the policy's `allowsAnonymous()` and the registry's `allowsAnonymous(name)` say yes, so a registry that keeps the anonymous release in an allow-list of its own still refuses. |
| Tests | `InMemoryPolicyRegistryTest` (refusal, `replace`, the scenario of the finding: a second `ownerOrAdmin("document", "ownerId", "ROLE_SUPPORT")` is refused, `ROLE_ADMIN` keeps access, `ROLE_SUPPORT` gains none, the anonymous flag is unchanged; the WARN line `policy/replaced` read from the logging backend), `InMemoryResourceResolverRegistryTest` (refusal, `replace`, WARN line `policy/resource-resolver-replaced`), `RequiresPolicyEvaluatorTest` (exchanges between flag and rules; a name-only registry; a registry whose `allowsAnonymous` override refuses an opted-in policy; `evaluate(name, context)` is not called for a found policy), `PolicyBootstrapTest` (duplicates in DEVELOPMENT, STRICT and PRODUCTION; nothing registered on a refused start; the same instances installed again), `RestDuplicatePolicyHttpTest` (real `RestSecurity.bootstrap()` and `HttpServer` on loopback: PRODUCTION refuses the start, DEVELOPMENT keeps the first policy - `ROLE_ADMIN` 200, `ROLE_SUPPORT` 403, anonymous 401 -, `namedOwnerOrAdmin` keeps both rules), `FindingCodeGateTableTest`. |

### Policy predicates match roles and permissions as the enforcer does (SL025, decision SL025-D1)

| Area | Change |
|---|---|
| `SubjectPredicates.hasRole`, `hasAnyRole`, `hasPermission` (CWE-863), behaviour change | Roles through the registered `RoleHierarchy`, looked up at evaluation time, permissions with terminal wildcards - in `allowIf` as in `denyIf`. An exclusion `denyIf(hasRole("ROLE_EDITOR"))` used to miss an administrator who inherits `ROLE_EDITOR`, and `denyIf(hasPermission("doc:read"))` a holder of `doc:*`. `JCustosPolicies.ownerOrAdmin` and `anyRoleOrPermission` follow. |
| `SubjectPredicates.hasRoleExactly`, `hasPermissionExactly` (new) | The literal comparison. |
| Tests | `SubjectPredicatesMatchingTest` (exclusions through hierarchy and wildcard, late hierarchy, exact variants, the factories) and `MatcherParityTest`. |

### The standalone bootstrap reports the subject store in force (SL172, decision SL172-D1)

| Area | Change |
|---|---|
| `StandaloneSecurity.bootstrap()` (CWE-684, CWE-392), behaviour change | Without `.subjectStore(...)` the bootstrap used to list a `ThreadLocalSubjectStore` it never installed, as `bootstrap-default`, and ran the SB59 check against it. It now leaves a store set before `install()` in place and lists it with the source `pre-set`, lists the store registered through `META-INF/services` as `spi-registered`, and reports no registration as `missing-subject-store` and several as `ambiguous-subject-store` - ERROR in every mode, so STRICT refuses the start instead of the first login failing. The SB59 finding `standalone/thread-propagation-with-shared-store` is checked against the store in force, so a shared pre-set store with `inheritOnSubmit()` is reported. |
| `SubjectStores.configuredSubjectStore()`, `JCustosContext.configuredSubjectStore()` (new, experimental) | The store the context holds, without a `ServiceLoader` lookup and without caching. |
| Tests | `StandaloneSubjectStoreReportTest` (pre-set, SB59 in DEVELOPMENT and STRICT, two registrations, the single registration, a login end to end, no registration in an isolated copy of jCustos) and `StandaloneJCustosBootstrapTest`. |

### A logout whose listener failed is audited as incomplete and can be repeated (SL057, decision SL057-D1)

| Area | Change |
|---|---|
| `LogoutIncomplete` (new audit event, experimental, CWE-778, CWE-390), behaviour change | `SubjectClearingLogoutService` audits a session for which at least one `LogoutListener` threw as `LogoutIncomplete` (`subjectId`, the session reference, `scope`, `failedListeners`) instead of `LogoutPerformed`. Until now every session was audited as logged out, whatever its listeners did - the revocation of a token the application issued itself, for example. A `CurrentSession` logout with a failing listener is audited the same way, with a `null` session. `AuditEventFields` projects the new field `failedListeners`. |
| `SubjectClearingLogoutService` (CWE-390) | The registry is still cleared first, so a `StoreBackedSubjectSessionRegistry` revokes the framework session on every node without waiting for the listeners. A session a listener failed for is remembered by the service instance - at most `MAX_INCOMPLETE_SUBJECTS` (10,000) subjects, the oldest is forgotten with the rate-limited WARN `logout/incomplete-forgotten` (`INCOMPLETE_FORGOTTEN`) - and the next `AllSessionsOfSubject` logout of the subject notifies the listeners for it again; until now the registry had already forgotten it and the teardown could not be repeated through the service. The memory does not survive a restart and is not shared between nodes. A listener may therefore be called more than once for a session. |
| `SubjectClearingLogoutService.logoutWithOutcome(SubjectId, LogoutScope)`, `LogoutOutcome` (new, experimental) | `logout(...)` runs through it. The outcome lists the session ids every listener handled, those that are incomplete, and the number of listener calls that threw. The ids are those the registry handed out; do not log them. |
| Documentation | `LogoutListener` and `SubjectClearingLogoutService` describe the logging, the audit and the repeat; README and FEATURES list the new event. |
| Tests | `SubjectClearingLogoutIncompleteTest`: two sessions, a listener standing for an unreachable token store that throws for one - `LogoutIncomplete` for it, `LogoutPerformed` for the other, one WARN without subject, session or exception message; a second logout reaches the listener again, a third no longer; the same over a `StoreBackedSubjectSessionRegistry`, whose record is `REVOKED` after the first call; the `CurrentSession` case and the session reference in the event. `SubjectClearingLogoutServiceTest` (ER33 case) now expects the sink failure for `LogoutIncomplete`. |

### Session durations beyond the time line no longer overflow (SL058, decision SL058-D1)

| Area | Change |
|---|---|
| `SweepingSessionStore` (CWE-190, CWE-636) | The retention of terminal records is compared without `Instant.plus`. A retention of `ChronoUnit.FOREVER.getDuration()` or `Duration.ofSeconds(Long.MAX_VALUE)` keeps `REVOKED` and `EXPIRED` records for good. Until now every read of such a record threw `ArithmeticException`; the REST and Vaadin adapters treat a throwing store as unreachable (JS-SEC-131) and skipped the revocation check for exactly the revoked sessions. Every value that worked before behaves as before. |
| `TimeoutSessionPolicy` (CWE-190) | `evaluate` and `beforeNavigation` compare idle timeout and absolute lifetime the same way; a duration beyond the time line is a limit that is never reached. Until now every check with it threw, and the adapters refused every request. |
| DX `.sessions(...)`, behaviour change | `.timeout(...)` and `.absoluteLifetime(...)` beyond the span from the epoch to `Instant.MAX` are refused as `sessions/invalid-timeout` (ERROR in every mode), as the message - "a positive, finite Duration" - always promised; until now only positivity was checked. |
| Tests | `SessionDurationOverflowTest` (both sentinel values, with and without the idle opt-in, a clock ten thousand years ahead, the purge of a finite retention to the nanosecond, the comparison against the sum), `RestSweepingStoreRevocationHttpTest` (a revoked session in a store with retention `FOREVER` is answered with 401 on a fresh node over a JDK `HttpServer`, the active one is served), `SessionBootstrapTest` (both sentinel values refused, the longest finite lifetime boots). |

### A revocation mark is kept for the retention counted from the revocation (SL059)

| Area | Change |
|---|---|
| `SessionRecord.revokedAt(Instant)` (new, experimental, CWE-613) | The status `REVOKED` with `lastActivityAt` moved to the instant of the revocation when that lies later - the anchor from which `SweepingSessionStore` counts the retention. `StoreBackedSubjectSessionRegistry` and `VaadinSessionRevocation` use it in place of their own copies of that logic. |
| `TotpRestHandler`, `WebAuthnRestHandler` (session end), incomplete fix of XR01 | Revoke through `revokedAt(now)`. Until now they saved `withStatus(REVOKED)`, which kept the instant of the login; with a retention shorter than the age of the session the first read deleted the mark, and a node that never saw the session served its token again until it expired. The demo `SessionsHandler` of `demo-jcustos-rest`, `-hardening` and `-persistence` and the `jcustos-rest` skill template do the same. |
| `SweepingSessionStore.save`, behaviour change | A record that reaches the store as `REVOKED` or `EXPIRED` while the stored one does not have that status yet is anchored at the current instant of the store's clock, so application code that still writes `withStatus(REVOKED)` keeps its mark for the full retention. Saving a terminal record again with the status it has does not extend it. |
| `SweepingSessionStore` constructors | A retention shorter than the absolute lifetime of a `TimeoutSessionPolicy` is logged once as WARN `sessions/terminal-retention-below-lifetime` (`RETENTION_BELOW_LIFETIME`). |
| Tests | `RevocationRetentionAnchorTest` (retention 1 h, lifetime 8 h, revocation at T0 + 2 h through `withStatus`, `revokedAt` and the registry: the mark is read at T0 + 2 h 59 min and gone after T0 + 3 h; a second save does not extend it; the warning; a scan of every main source and skill template of the repository for `.withStatus(REVOKED)`), `RestSweepingStoreRevocationHttpTest` (the late revocation is refused with 401 on a fresh node). |

### The in-memory session store and registry are bounded; the sweep runs on write (SL053, decision SL053-D1)

| Area | Change |
|---|---|
| `InMemorySessionStore` (CWE-770, CWE-613), behaviour change | Holds at most `maxEntries` records (`CapacityBound.DEFAULT_MAX_ENTRIES`, 100,000, by default; new constructors `(int)` and `(int, Clock)`, `maxEntries()`, `evictionCount()`). A save beyond the bound evicts a retired record first - `EXPIRED`, or `REVOKED` longer than `SessionEvictionOrder.REVOKED_RETENTION` (30 days) ago -, then the oldest `ACTIVE` one, logged as WARN `sessions/in-memory-store-evicted` at most once a minute. A `REVOKED` record within its retention is never evicted: when only such records are left, the save is refused with `IllegalStateException` and the code `sessions/in-memory-store-capacity-exceeded` (`CAPACITY_EXCEEDED_CODE`). Until now every login added a record that was never removed. |
| `SessionEvictionOrder` (new, experimental) | The one rule which records a bounded session store may evict and which first, shared by `InMemorySessionStore` and the Eclipse-Store session store. |
| `SweepingSessionStore`, behaviour change | `save` sweeps expired and outdated terminal records at most once per `SAVE_SWEEP_INTERVAL` (one minute); a failing sweep is logged as WARN `sessions/save-sweep-failed` and does not fail the save. `sweepAll()` (new, experimental) sweeps every record at once and returns how many were expired or deleted. Until now the sweep ran only when a record was read. |
| `InMemorySubjectSessionRegistry` (CWE-770), behaviour change | At most `DEFAULT_MAX_SESSIONS_PER_SUBJECT` (1,000) registrations per principal and `CapacityBound.DEFAULT_MAX_ENTRIES` in all (constructor `(TenantId, int, int)`); beyond them the oldest registration of the principal, or of the registry, is forgotten, counted (`evictionCount()`) and logged as WARN `session-registry/evicted` without subject or session id. A forgotten registration is no longer reached by a logout of all sessions; the session itself is not ended. |
| Follow-ups (SL053-D1, option a) | The bootstrap does not wrap a registered store; deleting the records of the demo and skill-template session stores on session end and a bound for the REST demo token store are separate items. |
| Tests | `InMemorySessionStoreBoundTest` (200,000 saves against a bound of 1,000, a revocation that survives the flood, a store full of revocations refuses, the eviction order, the sweep on write and `sweepAll`), `SubjectSessionRegistryTenantAndBoundTest` (one session per subject with a total bound of two over five registrations - `sessionsOf`, `clearAll` and `evictionCount` -, fifty rounds of registrations past the total bound, the per-subject and the total bound), the bounded-store case of `SessionStoreContract` for `InMemorySessionStore`. |

### Resetting a security version raises it (SL054, decision SL054-D1)

| Area | Change |
|---|---|
| `JCustosVersionStore.reset`, `InMemoryJCustosVersionStore`, `EclipseStoreJCustosVersionStore`, `ObservableJCustosVersionStore` (CWE-613, CWE-367), behaviour change | `reset(key)` raises the version like `increment(key)` instead of returning it to `JCustosVersion.INITIAL`. A session that took its snapshot at version 1, was invalidated at version 2 and saw a reset before its next check matched again and was served (an ABA case); the version is now monotonic, so a refused snapshot stays refused. `ObservableJCustosVersionStore` notifies the stored version. |
| `JCustosVersionStore.isProcessScoped()` (new, experimental) | `true` for `InMemoryJCustosVersionStore` - its versions end with the process, so the snapshots of sessions that outlive it on another store are judged against a fresh counter - and delegated by `ObservableJCustosVersionStore`; `false` by default. |
| `JCustosVersionStoreContract` (testkit), stricter tests | `sl054ResetRaisesTheVersion`, `sl054ResetOfUnknownKeyInvalidatesInitial`, `sl054ResetNeverRevivesARefusedSnapshot`, `sl054ResetHasNoAba` and `sl054RefusedSnapshotStaysRefusedAcrossRestart` replace the tests that pinned the old reset; `sl199` expects the reset version after the restart. The Eclipse-Store binding runs the restart case over a reopened storage. |
| Tests | `InMemoryJCustosVersionStoreTest`, `JCustosVersionCheckTest` (`resetDoesNotReviveRefusedSnapshot`), `ObservableJCustosVersionStoreTest`. |

### Ending all sessions stays within the tenant (SL055, decision SL055-D1)

| Area | Change |
|---|---|
| `SubjectSessionRegistry` (CWE-668), experimental API | New default methods `register`, `unregister`, `sessionsOf` and `clearAll` with a `TenantId`; for `TenantId.DEFAULT` they delegate to the methods without one, any other tenant is refused with `UnsupportedOperationException`, so a registry of your own that knows no tenants fails instead of ending the sessions of every tenant. |
| `InMemorySubjectSessionRegistry`, behaviour change | Keyed by principal - tenant and subject id - and bound to a tenant (`TenantId.DEFAULT`, or the one of the new constructor). Until now `clearAll(admin)` ended the registrations of `admin` in every tenant. A tenant-scoped `clearAll`/`sessionsOf` that meets registrations of the same subject id under the bound tenant logs WARN `session-registry/registered-under-bound-tenant` at most once a minute, with both tenants and without the subject id; it does not end them (SL055-D1, option a). |
| `StoreBackedSubjectSessionRegistry`, behaviour change | Bound to the tenant of its constructor; the tenant overloads address another one. A record is only refreshed, revoked, listed or cleared for the tenant it carries: `register` replaces an `ACTIVE` record of another tenant by one of its own, `unregister` leaves it untouched - both log WARN `session-registry/foreign-tenant-record` -, and a `REVOKED` record blocks its id in every tenant, as before. Until now `register` for `beta` refreshed a record of `acme` and kept it under `acme`, and `unregister` revoked it across the boundary. |
| `LogoutService`, `SubjectClearingLogoutService`, `NoopLogoutService`, `VaadinLogoutService` | `logout(TenantId, SubjectId, LogoutScope)` (new default, experimental) and `SubjectClearingLogoutService.logoutWithOutcome(TenantId, ...)`; the default refuses `AllSessionsOfSubject` for a tenant other than `DEFAULT`. `VaadinLogoutService.logoutAllSessions(subject, tenant)` clears the application registry for that tenant, and still revokes the session records of that tenant when the registry refuses, rethrowing its failure afterwards. Remembered incomplete logouts are kept per principal. |
| Tests | `SubjectSessionRegistryTenantAndBoundTest` (two tenants with one subject id in both registries, the takeover and the refused revocation of a foreign record, the warnings, the logout overloads and the refusing defaults), `VaadinLogoutServiceTest` (`logoutAllSessions(admin, beta)` leaves `acme/admin` registered; a tenant-less registry refuses while the store record of `beta` is revoked). |

### The session registry warns about a raw session id (SL056, decision SL056-D1)

| Area | Change |
|---|---|
| `StoreBackedSubjectSessionRegistry` (CWE-312, JS-SEC-117) | The first `register` with an id that is not a `SessionRef` reference logs WARN `session-registry/raw-session-id` once per instance, naming only the reference of the id; the store and the record are unchanged (SL056-D1, option a). The registry keeps what it is given in a store that may be durable, so the id must be a reference, never the credential of the session. |
| `SessionId.toString()`, behaviour change | Prints `SessionId[ref=sref-...]`, the reference, instead of the value. |
| Javadoc | `SubjectSessionRegistry`, `LogoutListener` and `SessionId` say that a session id passed to the registry is a non-secret reference. |
| Tests | `SubjectSessionRegistryTenantAndBoundTest` (the warning once and without the raw value, a revocation stays final, `toString`, the Javadoc of the three types). |

### Trusted proxy ranges are accepted in canonical notation only (SL060)

| Area | Change |
|---|---|
| `ClientAddressResolver.trustedProxies(...)`, `TrustedProxyClientAddressResolver` (CWE-348, CWE-1286), behaviour change | An entry must be canonical: IPv4 as four decimal parts without leading zeros, no port, a prefix length of 1 or more and no bit set beyond it; an IPv6 address may stand in brackets. Anything else throws `IllegalArgumentException` with the expected form (`use 172.16.0.0/12`). Until now `172.16/12` was read without an error as the public range `172.0.0.0/12` - the intended proxy was not trusted, a foreign range was - `10.0.0.7/8` silently trusted `10.0.0.0/8`, and `/0` trusted every peer to set `X-Forwarded-For`, which decides the client address for throttling, abuse detection and audit, and the adoption of `X-Request-ID`. |
| Peer addresses and `X-Forwarded-For` entries | The parser is strict as its description always claimed: the `inet_aton` short forms (`10.1`, `127.1`, `010.0.0.1`) and a non-numeric port are no IP literal any more. A short-form `X-Forwarded-For` entry from a trusted proxy is malformed, and the peer address is used. `AddressBucket` keeps such a text as bounded text; `EndpointSecurity.isLoopbackHost("127.1")` is `false`. |
| Diagnosis | `TrustedProxyClientAddressResolver.toString()` lists the ranges in force (`[172.16.0.0/12]`) instead of the configured texts; the REST demos and the `jcustos-rest` and `jcustos-rest-persistence` skill templates log the resolver at start-up instead of the property values. `docs/security/deployment/reverse-proxy.md` documents the notation. |
| Tests | `AddressRangeStrictTest` (short forms, leading zeros, host bits, `/0`, ports and signs refused, messages with the canonical form, `toString` of the range in force, the strict literals, the resolver over `172.16.0.0/12`, a short-form header entry, an end-to-end run over a JDK `HttpServer` on loopback whose forwarded address keys the bucket, and `127/8` refused); `AddressRangeTest` now expects `/0` to be refused. |

### The first-administrator set-up is audited with the client address (SL001, decision SL001-D1)

| Area | Change |
|---|---|
| `CreateInitialAdminCommand` (CWE-778, CWE-223), source change | A sixth component `clientAddress` (may be `null`). The five-argument constructor stays and passes `null`, so existing callers compile unchanged; a record pattern with five components needs the sixth. `toString()` shows the address and still masks the token and the password (JS-SEC-127). |
| `InitialAdminBootstrapService` | The address of the command reaches `BootstrapTokenRejected` and `BootstrapAdminCreated`; until now both always carried `null`. A set-up that presented a valid token and then failed at the user name, the password policy or an internal error (hashing, persisting) now leaves an event as well; until now it left none, so somebody holding the token could probe the endpoint without a trace. |
| `BootstrapSetupRejected` (new audit event, experimental) | `reason` (`InvalidUsername`, `PasswordPolicyViolation`, `InternalError`) and `clientAddress`; never the user name or the password (SL001-D1, option a: a rejected token and a rejected set-up with a valid token are told apart). `AuditEventFields` projects `reason` and `client`; `AuditQuery` finds no subject in it. |
| `BootstrapTokenRejected` | The Javadoc names the reasons that are reported - `Unknown`, `Mismatch`, `Expired` - instead of `AlreadyUsed` and `Malformed`, which never were. |
| Demos and skills | `demo-rest`, `demo-jcustos-rest-persistence`, `demo-jcustos-rest-hardening` and the `BootstrapHandler` template pass `RestClientAddress.resolve(request)`; `demo-vaadin`, `demo-jcustos-vaadin-persistence`, `demo-jcustos-vaadin-hardening` and the `SetupView` template pass `VaadinClientAddress.current()`. The standalone demos read the token from the console and keep `null`. The demo audit views and the demo-rest audit endpoint show the new events. |
| Tests | `InitialAdminBootstrapClientAddressTest`: a wrong token gives one `BootstrapTokenRejected(Mismatch)` with `203.0.113.9`, success `BootstrapAdminCreated` with it, a password below the policy, an invalid user name and a throwing administrator store each exactly one `BootstrapSetupRejected` with the address and without the user name; the five-argument command yields events without an address; `toString` shows the address only. `BootstrapSetupAuditHttpTest` (`demo-jcustos-rest-persistence`): the demo's `RestServer` on loopback behind the trusted proxy `127.0.0.1`, three requests with `X-Forwarded-For: 203.0.113.9` - a wrong token (`401`, `BootstrapTokenRejected`), a password below the policy (`422`, one `BootstrapSetupRejected` without the user name) and the set-up (`201`, `BootstrapAdminCreated`) - each carry the address. `SetupClientAddressBrowserlessTest` (`demo-jcustos-vaadin-persistence`): the real `SetupView` in Browserless, the harness request from `127.0.0.1` trusted as a proxy with `X-Forwarded-For` set - `BootstrapTokenRejected`, `BootstrapSetupRejected` and `BootstrapAdminCreated` carry the forwarded address; with the five-argument command in the view the test fails. `SetupViewBrowserlessTest` (`demo-vaadin`) checks the same for a wrong token and the set-up. |

### A bootstrap token that outlived the set-up is removed at the start (SL002, decision SL002-D1)

| Area | Change |
|---|---|
| `BootstrapStartup.initializeIfRequired` (CWE-613, CWE-459), behaviour change | When no set-up is open - an administrator exists, the completion is recorded, or the mode is `DISABLED` - a token that is still stored is removed, logged at WARN as `bootstrap/stale-token-removed` (`STALE_TOKEN_REMOVED_CODE`, without the value) and audited as the new event `BootstrapTokenDiscarded` (`reason` `StaleAfterSetup`, SL002-D1, option a). A token file the store does not trust counts as well. If the removal fails in `PERSISTENT_FILE`, the start aborts with an `IllegalStateException`; in the other modes it is logged. Until now the start returned before it looked at the token store, and a token left behind by a failed `invalidate()`, a crash or an administrator created by another route became valid again once no administrator was left. |
| Already in 00.87.00 (ER38) | Steps 2 and 3 of the finding - the instance stays closed after `Created`, and the completion is recorded durably - were delivered by ER38. |
| Tests | `BootstrapStaleTokenStartupTest`: a start after an administrator appeared deletes the token file and audits the removal, and the old token is `InvalidBootstrapToken` after the last administrator is gone; the in-memory store; nothing to remove; a read-only token directory aborts a `PERSISTENT_FILE` start; another mode only logs. `BootstrapTokenFileHttpTest` (`demo-jcustos-rest-persistence`), end to end: the demo's `BootstrapWiring` with the real `FileBootstrapTokenStore` behind its `RestServer` on loopback; an administrator created by another route, a restart that removes the token file and audits `BootstrapTokenDiscarded`, then the user data lost and the completion record removed - the next start issues a new token, and `POST /api/setup` with the old one is `401` and creates no administrator. |

### Audit store and sink failures are counted and throttled (SL003)

| Area | Change |
|---|---|
| `StoreBackedJCustosAuditService.publish` (CWE-779, CWE-117), behaviour change | `audit/store-append-failure` is logged at most once a minute (`SafeAuditPublisher.WARNING_INTERVAL`) with the number of events not persisted so far, the store class, the event type and the exception class - no exception message and no stack trace, which may echo the event (decision ER33-D1). Until now every lost event wrote its own WARN line with `ex.toString()` and a stack trace: 1000 anonymous failed logins during a store outage gave about 850 KB of log, and a store that echoed the event let a user name with a line break forge an `AUDIT` line. `failureCount()` (new, experimental) reports the lost events. |
| `CompositeAuditService`, `LoggingAuditSink` | The same for a throwing extra sink (`audit/sink-failure`, counted per sink, `failureCount()` over all sinks; the ring buffer still receives every event) and for an audit logger that throws (`failureCount()`; lines suppressed by a disabled INFO level stay in `suppressedEvents()`). |
| `LoginFailureAudit` | Delegates its counting and throttling to `RateLimitedWarning`, the helper `SafeAuditPublisher` uses, so there is one implementation; the `bruteforce/audit-sink-failed` line is unchanged. |
| Count in the line, deliberate difference from the finding | The line carries the running total of lost events, not the number since the previous line that the finding proposed. It is the count `audit/sink-failure` has carried since ER33 and the value of `failureCount()`; the difference between two lines gives the number in between. |
| Tests | `AuditFailureThrottlingTest`: 1000 `LoginFailed` events, one of them with a forged `AUDIT` line in the user name, against a store and a sink that echo the event in their exception: one WARN line, a count of 1000, no line break, no user name, no message, no throwable; one more line with the total after a minute; a throwing audit logger (JDK proxy). `StoreBackedJCustosAuditServiceTest` now expects the exception class instead of its message. |

### The bootstrap token is read from and written to a private directory only (SL004)

| Area | Change |
|---|---|
| `FileBootstrapTokenStore` (CWE-367, CWE-732), behaviour change | On POSIX the directory of the token file must belong to the process user or `root` and must not be writable by group or others; a symbolic link in its place must belong to one of them. `load()` treats a token in any other directory as absent and logs `bootstrap/token-dir-untrusted` (`TOKEN_DIR_UNTRUSTED_CODE`); `save()` refuses with `IllegalStateException`, so `BootstrapStartup` fails. A missing directory is created with `rwx------`. Until now the directory was never examined, and somebody allowed to rename entries in it could swap a planted file in between the trust check and the read and swap the real one back before the identity was compared again (incomplete fix of JS-SEC-130). |
| Check after the open | Owner and permissions are judged again together with the identity, so a file replaced in between is not read, also one that reuses the inode number. The process principal is resolved once per store instead of at every `load()`. The class Javadoc states the property the store now guarantees; `docs/v00.50.00/bootstrap.md` states that the token directory must be private. |
| Tests | `BootstrapTokenDirectoryTrustTest`: a world- and a group-writable directory (token ignored, no token value in the WARN line, `save()` and the start refused), a private directory (token adopted), a missing directory (created `rwx------`), permissions opened up after the open on the same inode (not adopted), and two threads swapping a planted file in and out for 0.5 s (the planted token is never returned). `BootstrapTokenFileHttpTest` (`demo-jcustos-rest-persistence`), end to end: after the start the token directory is opened up to `rwxrwxrwx` and the token file replaced with a planted one; `POST /api/setup` with the planted token is `401` (`BootstrapTokenRejected`, `Unknown`) and creates no administrator; with the directory private again the same file is adopted, so the refusal comes from the directory test. The test fixtures of `demo-vaadin`, `demo-jcustos-vaadin-persistence` and `demo-jcustos-vaadin-hardening` keep their token file in a private temporary directory instead of the shared temporary directory, which is refused on systems where it is world-writable. |

### The bootstrap service takes its token lifetime from the configuration (SL005)

| Area | Change |
|---|---|
| `InitialAdminBootstrapService(..., BootstrapConfiguration)` and `(..., BootstrapConfiguration, Clock)` (new, experimental, CWE-613) | Take the lifetime from `BootstrapConfiguration.tokenValidity()`, that is from `security.bootstrap.token.ttl`, the value `BootstrapStartup` uses. |
| Five-argument constructor, deprecation | `@Deprecated(since = "00.87.00", forRemoval = true)`: it fixes the lifetime at 24 hours whatever is configured. With `PT15M` the service still accepted a token for 24 hours; with `PT48H` it rejected a token the start kept handing out. The constructor with a `Duration` documents that the value must be the configuration's. |
| `BootstrapStartup.initializeIfRequired(..., Clock)` (new, experimental) | Judges the age of a stored token on the given clock instead of `Instant.now()`, so the start and the service decide alike. |
| Demos and skills | `demo-rest`, `demo-vaadin`, the six skill demos and the three `BootstrapWiring` templates build the service from the configuration. `FEATURES.md` gave the default lifetime as 60 minutes; it is 24 hours (`PT24H`). |
| Tests | `BootstrapTokenLifetimeTest`: `PT15M` rejects a token one hour old as `Expired`, `PT48H` keeps and accepts one 30 hours old, start and service agree one second below and above `PT1M`, `PT15M`, `PT24H` and `PT48H`, and no main source or skill template of the repository calls the five-argument constructor. |

### Every audit line carries the time of its event (SL006)

| Area | Change |
|---|---|
| `LoggingAuditSink` (CWE-778, CWE-223), format extension | Every line carries `ts=<instant>` - `AuditEvent.timestamp()` as ISO-8601 in UTC, for example `ts=2026-01-02T03:04:05Z` - after the fields of the record and before `corr=`; the key is `LoggingAuditSink.TIMESTAMP_FIELD` (new, experimental). Until now the line relied on the logging backend for its time, and slf4j-simple in its default configuration - the backend of every demo - writes none, so the durable audit channel recorded no time at all. The fields before `ts=` keep their positions and `corr=` stays the last field, so evaluations that split the line into `key=value` pairs or read `corr=` at the end keep working. `MultiFactorAuditEvent.auditFields()` still leaves the timestamp out; the sink writes it. |
| Documentation | The Javadoc of the sink and of the projection, `FEATURES.md` and the README name the field; the README recommends `org.slf4j.simpleLogger.showDateTime=true` or a Logback pattern with `%d` for the time of logging as well. |
| Tests | `LoggingAuditSinkTimestampTest`: every permitted record - the classic ones and the `MultiFactorAuditEvent` group - writes `ts=` exactly once with its own timestamp, immediately before `corr=`, and the rest of the line is the former one; fractional seconds are kept. `DefaultCompositeAuditServiceWarnLevelTest` forks a JVM with slf4j-simple in its default configuration: the backend writes no date, and the `RoleAssigned` line ends with the fixed instant of the event. The exact-line expectations of `AuditEventFieldsTest`, `LoggingAuditSinkTest` and `RememberMeReplayAuditTest` now include the field. |

### Audit fields a client chooses are bounded (SL007, decision SL007-D1)

| Area | Change |
|---|---|
| `AuditFieldLimits` (new, experimental, CWE-770, CWE-779) | `MAX_FIELD_LENGTH` (1024 code units) and `bound(String)`: a longer value becomes its start followed by `~(len=<original length>)`, 1024 code units in all, without splitting a surrogate pair; a value within the bound is returned as it is. Bounding is idempotent. |
| Records a client fills without signing in, behaviour change | The compact constructors of `LoginSucceeded`, `LoginFailed`, `BruteForceLimitReached`, `AccessGranted`, `AccessDenied`, `StepUpChallenged` and `SessionStale` bound their text components (user name, client address, subject, route, reason). The ring buffer, the audit store, the integrity chain and every other sink therefore hold the bounded value, whoever produced the event (SL007-D1, option a). Until now only the login throttles (SL015) and the password paths (SB23) bounded at the source; the route of `AccessGranted`/`AccessDenied` - the request path a client chose - and records an application produces itself were kept at any length. 1024 lies above the 256 characters the login throttles accept, so no user name they count is changed. |
| `LoggingAuditSink`, fallback | Every field is bounded the same way after scrubbing, so no record can inflate the line and the fields behind an over-long one - `ts=` and `corr=` included - survive a collector that drops long lines. |
| Tests | `AuditFieldLimitsTest`: the rules of `bound`, every bounded record component, the counter-check that a short value is the same instance, a 2 MB user name through a real `CompositeAuditService` with ring buffer and logging sink (a line under 4 KB that ends with `client=`, `reason=`, `ts=` and `corr=`; the held `LoginFailed` bounded), a 100 KB route in the `InMemoryAuditEventStore` behind `StoreBackedJCustosAuditService`, and the sink fallback for a record without a bound of its own. `RestAuditRouteBoundTest` (`jCustos-rest`): an anonymous request with a 100 KB path through the real `RestAuthenticationFilter` - the `AccessDenied` in the ring buffer and in the store carries the bounded route; an ordinary path is kept. |

### The ring buffer keeps administrative events and counts what it evicts (SL008, decision SL008-D1)

| Area | Change |
|---|---|
| `RingBufferAuditSink` (CWE-778, CWE-770), behaviour change | Administrative changes - `RoleAssigned`, `RoleRevoked`, `UserCreated`, `UserDeleted`, `BootstrapAdminCreated`, `BootstrapStateReset` and `CredentialStatusChanged` (`isPrivileged(...)`, new) - are kept in a buffer of their own, `DEFAULT_PRIVILEGED_CAPACITY` (256) slots by default, `RingBufferAuditSink(capacity, privilegedCapacity)` (new); request-driven events can no longer push them out. `query()` merges both buffers in the order the events arrived, oldest first, as before; `size()` counts both. `SessionInvalidated` stays in the general buffer, because every sign-in rotates the session (SL008-D1, option a). Until now 256 refused logins removed an earlier `RoleAssigned` from the audit view without a trace. |
| Eviction counters (new, experimental) | `evictedCount()` and `evictedUpTo()` (the latest event time among the evicted events) tell a view how much of the history is missing; `clear()` resets them. The first eviction, and from then on at most one a minute, is logged at WARN as `audit/ring-buffer-evicting` (`EVICTING_CODE`), with counts only and no field value. `CompositeAuditService.ringBuffer()` and `DefaultCompositeAuditService.ringBuffer()` give access to them. |
| DX bootstrap: `audit/volatile-only` (new finding) | A composed audit service with neither `.logging()` nor `.storeBacked(...)` - `.audit(a -> a.ringBuffer(n))` alone - is reported: a WARNING in `PRODUCTION`, an ERROR in `STRICT`, nothing in the development modes. The remedies of `audit/noop-fallback` and `audit/missing-service` no longer offer `.ringBuffer(n)` on its own. |
| Not part of this change | The DX option `.ringBuffer(n, adminCapacity)` proposed by the finding; the constructor covers the need, and the DX option can follow. |
| Tests | `RingBufferAuditSinkEvictionTest`: one `RoleAssigned` and then 10 000 `LoginFailed` - the `RoleAssigned` is still found by `query`, `evictedCount()` and `evictedUpTo()` are exact; arrival order across both buffers, independent eviction, the classification, `clear()`, one throttled WARN line without user name or address and a second after the interval, and the counter through `DefaultCompositeAuditService`. `AuditVolatileOnlyDiagnosticTest` (`jCustos-dx`): WARNING in PRODUCTION, ERROR and refused start in STRICT, no finding with `.logging()` or a bounded store or in DEVELOPMENT, and the two remedy texts. `AuditInMemoryStoreDiagnosticTest` composes its ring buffer with `.logging()`. |

### Session audit records reduce a raw session id themselves (SL009)

| Area | Change |
|---|---|
| `LoginSucceeded`, `SessionCreated`, `LogoutPerformed`, `LogoutIncomplete`, `SessionExpired`, `SessionInvalidated`, `SessionStale` (JS-SEC-117, CWE-532, CWE-522), behaviour change | The compact constructor stores `SessionRef.ofNullable(sessionId)`: `sessionId()` is always a reference, also when an application's own producer - typically its `AuthenticationService` - passes the servlet session id or a bearer token. Until now the records kept what they were given; only the logging sink and the integrity chain reduced, and the ring buffer, the audit store and every other sink held the raw credential. `SessionRef.of` is idempotent, so producers that already reduce are unaffected; the producers shipped with the library, the demos and the skill templates all did. |
| Javadoc | `LoginSucceeded` no longer asks for "the session identifier opened for the subject" but, like the other records, for its `SessionRef`, and says that the constructor reduces a raw value. The class Javadoc of `SessionRef` states that the records reduce and that the integrity chain has done so since JS-SEC-160. |
| Tests | `SessionIdReductionTest`: each of the seven records maps a raw synthetic id to `SessionRef.of(raw)` and keeps a reference and `null` unchanged; an architecture check rebuilds every permitted `AuditEvent` record with a `sessionId` or `sessionRef` component through its canonical constructor with a raw value and fails for any record that keeps it; end to end, a `LoginSucceeded` with a raw id shows the same reference in the ring buffer, the `InMemoryAuditEventStore` and the audit line, and the raw value nowhere. `EclipseStoreAuditSessionRefTest` (`jCustos-persistence-eclipsestore`): the same record through the real store-backed service into the Eclipse-Store audit store carries the reference after a restart. |

### Request objects expire, carry a `jti` and their own type (SL182)

| Area | Change |
|---|---|
| `AuthorizationRequestSigner` (`jCustos-oauth2`, experimental, CWE-294, CWE-345), behaviour change | Every RFC 9101 request object carries `iat` and `nbf` (the time of signing), `exp` (plus the lifetime: `DEFAULT_LIFETIME`, 60 seconds; the new five-argument constructor takes a `Clock` and a lifetime of at most `MAX_LIFETIME`, 10 minutes) as epoch seconds and a random 128-bit `jti`, and it is signed with the header `typ: oauth-authz-req+jwt` (`REQUEST_OBJECT_TYPE`, RFC 9101 §10.8, RFC 8725 §3.11). Up to 00.86.00 a request object had neither lifetime nor identifier - a copy from a browser history or an access log stayed valid as long as the key - and shared the type `JWT` with the `private_key_jwt` client assertions of the same key. Parameters named `iss`, `aud`, `exp`, `nbf`, `iat`, `jti` or `sub`, and a `client_id` other than the configured one, are refused with `IllegalArgumentException`; a caller could not add `exp` before, because the parameters are strings and the claims set refused them. |
| `JwtSigner.sign(claims, key, type)` (core SPI, new `default`, experimental) | Signs with a given `typ` header; `NimbusJwtSigner` implements it (`jwt-signing/invalid-type` for a blank type or one with white space or a non-printable character), `sign(claims, key)` keeps `typ: JWT`. The `default` throws `UnsupportedOperationException`, so an own signer written before 00.87.00 still compiles and a caller asking for a type never gets an untyped JWS. |
| Documentation | Class Javadoc, `docs/dx/5-minute-setup-oidc.md` and the `jcustos-vaadin-oidc-hardening` skill: lifetime, `jti`, type, the reserved claims; prefer PAR to sending the object by value; do not share the key with `private_key_jwt` unless the authorisation server checks `typ`. |
| Tests | `AuthorizationRequestSignerTest` (real RSA key, real `NimbusJwtSigner` and `NimbusJwtValidator`, fixed clock): the type is accepted by a validator expecting `oauth-authz-req+jwt` and refused by one expecting `JWT`; `iat`, `nbf` and `exp` are JSON numbers with `exp - iat` the lifetime and `nbf == iat`; the default lifetime is 60 seconds; two objects carry different `jti` of at least 128 bits; an object past lifetime plus skew is `Expired`; the reserved names and a foreign `client_id` raise `IllegalArgumentException`; lifetimes of zero, below zero and above 10 minutes are refused; `sign(claims, key)` still writes `typ: JWT`, and a signer without the typed method raises `UnsupportedOperationException`. |

### Clock-skew leeway and DPoP freshness window are bounded (SL184, decision SL184-D1)

| Area | Change |
|---|---|
| `JoseLimits` (core, experimental) | New bounds `MAX_CLOCK_SKEW` (5 minutes), `MAX_DPOP_PROOF_AGE` (5 minutes) and `MAX_DPOP_FUTURE_SKEW` (60 seconds). |
| `ClockSkewPolicy`, `IdTokenExpectations` (CWE-613, CWE-1284), behaviour change | The leeway must lie between zero and `MAX_CLOCK_SKEW`; a longer one raises `IllegalArgumentException` in the constructor (SL184-D1, option a). Up to 00.86.00 `Duration.ofHours(12)` or `Duration.ofDays(30)` were accepted, and `NimbusJwtValidator` kept every expired token valid for that long. `IdTokenExpectations` refused only `null` and now refuses a negative skew too. The presets (`STRICT` 5 s, `DEFAULT` 30 s, `LENIENT` 2 min, `IdTokenExpectations.DEFAULT_CLOCK_SKEW` 60 s) are unchanged. |
| DX: `.jwt(j -> j.clockSkew(...))` | A leeway outside the range is refused at configuration time with `IllegalArgumentException`, in every mode, before `install()` builds a validator; until now the bootstrap reported a missing issuer or audience but never an excessive skew. |
| `NimbusDpopProofValidator` (`jCustos-dpop`, experimental) | `maxAge` must be positive and at most `MAX_DPOP_PROOF_AGE`, `maxFutureSkew` between zero and `MAX_DPOP_FUTURE_SKEW`; the window decides how long a captured proof stays acceptable and how long its `jti` must be retained, which an entry-bounded `JtiStore` cannot promise for hours. The defaults (60 s, 5 s) are unchanged. |
| Tests | `ClockSkewBoundsTest` (core): 12 hours, 30 days, 30 minutes and the bound plus one nanosecond are refused, the bound, zero and the presets accepted; `IdTokenExpectations` refuses -1 s and 12 hours. `DpopWindowBoundsTest`: `maxAge` of -60 s, 0, 10 days and the bound plus 1 s and `maxFutureSkew` of -1 s, 1 day and the bound plus 1 s are refused; with 60 s / 5 s a proof signed with a fresh EC key 66 s ago is `ProofExpired` and one of 30 s ago accepted (real `InMemoryJtiStore`). `RestJwtValidatorExpectationsBootstrapTest` (`jCustos-dx-rest`, loopback JWKS on a JDK `HttpServer`): STRICT with `.clockSkew(12 hours)` is refused and installs no validator, 30 seconds installs one, and a validator with `MAX_CLOCK_SKEW` refuses a token that expired ten minutes ago as `Expired`. |

### Foreign OAuth2 error values are kept only in the RFC grammar (SL190)

| Area | Change |
|---|---|
| `OAuth2Error.ProtocolError`, `OAuth2Error.AuthorizationDenied` (core, CWE-117, CWE-20), behaviour change | The compact constructors keep the `error` value only when it consists of `%x21 / %x23-5B / %x5D-7E` (RFC 6749 §5.2 without the space) and has at most `MAX_ERROR_CODE_LENGTH` (64) characters; any other value becomes `INVALID_ERROR_CODE` (`invalid_error_code`, new constants, experimental). `code()`, `message()`, `oauthError()` and `toString()` therefore stay single-line and bounded. Up to 00.86.00 a token endpoint - or anybody calling the redirect URI with `error=` before the `state` is checked - put line breaks and kilobytes into `code()`, which the Javadoc called stable, and into the generated `toString()`. The standard codes (`invalid_grant`, `access_denied`, `authorization_pending`, `slow_down` …) are kept, so `DeviceTokenPoller` branches as before. `AuthorizationDenied` now refuses `null`. |
| `StateInvalid`, `NetworkError`, `MalformedResponse` | Written `toString()` methods print the detail through `LogFieldScrubber.scrubMessage`; `NetworkError.message()` does the same for the kind. |
| Javadoc | `OAuth2Error`, `ProtocolError`, `AuthorizationDenied` and `OAuth2TokenFailedEvent.errorCode` state the normalisation. |
| Tests | `OAuth2RecordToStringTest` (core): the grammar, the length bound, the standard codes, `null`, and the scrubbed details. `OAuth2ForeignValueToStringTest` (`jCustos-oauth2`, token endpoint on a loopback JDK `HttpServer`, real `HttpTokenEndpointClient`, `HttpAuthorizationCodeFlow` and `JdkInMemoryStateStore`): `{"error":"invalid_grant\r\nFORGED…"}` yields a `code()` matching `^oauth2/protocol-error:[\x21\x23-\x5B\x5D-\x7E]{1,64}$`, a 100 000-character value a code of at most 86 characters, `invalid_grant` stays unchanged; a callback with `state=x` and `error=access_denied\r\nFORGED` plus 5000 characters gives an `AuthorizationDenied` whose `toString()` is one line under 200 characters, and a plain `access_denied` is kept. The record guard below covers `oauthError` and `detail`. |

### OAuth2 and OIDC records no longer print state, nonce or personal data (SL194)

| Area | Change |
|---|---|
| `AuthorizationCodeFlow.AuthorizationRequest` (core, CWE-532), behaviour change of `toString()` | Prints scheme, host and path of `redirectTo` - no query, which carried `state`, `nonce` and `code_challenge` - and `stateKey=***`. |
| `StartRequestParams`, `CallbackResult`, `ValidatedIdToken` | `nonce` (and `sessionState`) appear as `***` or `<none>`; `StartRequestParams` shows only the names of `additionalParams` (a `login_hint` is personal data - a step beyond the finding, which kept the other components visible); `CallbackResult` prints the tokens through the masking `TokenResponse.toString()`. |
| `LogoutRequest` | The `state` is masked like the `id_token_hint`. |
| `UserInfoResponse` (CWE-359) | Prints the subject and the sorted claim names, never the claim values. |
| `IntrospectionResult` | Prints `active`, the number of scopes and audiences, expiry, issue time, token type and issuer; `username`, `clientId` and `jti` only as present or absent. |
| `BackChannelLogoutToken` | Prints the issuer and whether `sub` and `sid` are present; `jwtId=***`. |
| `SecretBearingRecordToStringGuardTest` (core) | The OAuth2 and OIDC packages add `statekey`, `state`, `nonce`, `claims`, `username`, `sid` and `sessionstate`, the OAuth2 package also `oautherror` and `detail` (SL190), so a new record with such a component cannot keep the generated `toString()`. The module-local copies of the guard keep their lists until decision T4-D2 settles one shared list. |
| Tests | The extended guard failed for all eleven records before the change. `OAuth2RecordToStringTest` (core) checks each description with synthetic values. Through the real clients: `HttpAuthorizationCodeFlow.startRequest` with a synthetic nonce gives an `AuthorizationRequest` whose `toString()` holds neither state nor nonce nor `code_challenge=`; an introspection against a loopback `HttpServer` holds neither user name nor client id nor `jti` (`OAuth2ForeignValueToStringTest`); a UserInfo fetch with synthetic `email`, `phone_number` and `birthdate` names the claims but holds none of their values (`HttpUserInfoClientTest`, `jCustos-identity-oidc`). |

### Argon2id zeroes the UTF-8 copy of the password (SL031)

| Area | Change |
|---|---|
| `Argon2idPasswordHashProvider` (`jCustos-crypto-bc`, CWE-226, CWE-316) | The provider encodes the password into a UTF-8 buffer it owns, hands it to `Argon2BytesGenerator.generateBytes(byte[], byte[])` and zeroes it in a `finally` after every derivation - on success, on a mismatch and when the generator refuses its parameters. Up to 00.86.00 the `char[]` went to Bouncy Castle's `PasswordConverter.UTF8`, which left an unzeroed copy of the plain-text password on the heap at every `hash()` and `verify()`. The new package-private `Argon2idPasswordEncoder` measures the exact length first, so no oversized buffer is allocated, and refuses an unpaired surrogate before any allocation, as Bouncy Castle did (`IllegalStateException` in `hash`, `ProviderError` in `verify`). The bytes are identical to the former converter's, so stored hashes stay valid; no migration. |
| Tests | `Argon2idPasswordBufferTest` (9): three hashes produced by 00.86.00 (ASCII, umlauts with the euro sign, a surrogate pair) still verify and are reproduced bit for bit; 2000 random passwords encode exactly like `PasswordConverter.UTF8`; the owned buffer is all zeroes after `hash`, a matching and a mismatching `verify` and a generator refusal (`p = 0`); an unpaired surrogate is refused before any buffer is allocated. |

### Federated logins, refused callbacks and back-channel logouts are audited (SL183, decisions SL183-D1 to D3)

| Area | Change |
|---|---|
| `FederatedLoginAudit` (`jCustos-oauth2`, new, experimental, CWE-778, CWE-352) | The audit trail of the federated sign-in, shared by the adapters through `shared()`. A refused callback is a `LoginFailed` with an empty user name, the client address and a fixed reason (`oauth2/callback-refused`, `oauth2/binding-mismatch`, `oauth2/state-invalid`, `oauth2/issuer-mismatch`, `oauth2/authorization-denied`, `oauth2/token-endpoint`, `oauth2/id-token-<code>`, `oauth2/step-up-expired`, `oauth2/rotation-failed`) - never a value of the request. Refusals pass a `RefusalAuditThrottle` per reason and client address (one event a second, 10 000 keys): further refusals become one `RateLimitExceeded` with the scope `oauth2:<reason>` and the count, beyond the key bound one aggregate `oauth2:federated-refusals` (SL183-D2, option a: existing audit events, no new variant). A completed login is a `LoginSucceeded`; logout tokens are `AccessDenied` on `oidc/backchannel-logout` or one `SessionInvalidated` (`BackChannelLogout`) per ended session. A failing sink never changes an answer. |
| `OAuth2CallbackHandler` (`jCustos-oauth2-rest`), behaviour change | Audits every refusal - repeated parameters, the missing binding cookie (now also a WARN `oauth2/binding-mismatch` at most once a minute, without values), every error of the flow, a refused ID token - and every completed login, also a validated login outside a step-up. The account and the session come from the `FederatedSession`, else from the new `default` methods `subjectId(RestRequest)` and `sessionId(RestRequest)` of `TokenSink` and `ValidatedTokenSink` (SL183-D1, option a); without an account the login is not audited and `oauth2/login-unaudited` is logged, at most once a minute. Up to 00.86.00 only the step-up was audited. |
| `AbstractOAuth2CallbackView` (`jCustos-oauth2-vaadin`), behaviour change | Every forward to the error target is a `LoginFailed` with the reasons above; a completed login that is no step-up is a `LoginSucceeded` with the subject `onTokens` bound and the reference of the rotated session. New `protected federatedLoginAudit()` (experimental) to keep the counts of a route apart. |
| `BackChannelLogoutReceiver` (`jCustos-identity-oidc`), behaviour change | Audits every accepted and refused token as above, logs `oidc/backchannel-logout-accepted` (INFO, number of sessions) and `oidc/backchannel-logout-rejected` (DEBUG, validator code); new constructor with a `FederatedLoginAudit`. Until now the class had neither a logger nor an audit call. |
| `OAuth2StateInvalidEvent`, `IdTokenValidationFailedEvent`, `OidcLoginSucceededEvent` (`jCustos-events`) | Deprecated for removal (SL183-D3, option a): no component has ever published them, so listeners and metrics built on them never fired. The Javadoc names the audit events that replace them; the Javadoc of `MetricsEventBusListener` (Enterprise) no longer claims that a federated login reaches the bus as `LoginSucceededEvent`. |
| Documentation | `docs/dx/5-minute-setup-oidc.md` (reasons, throttling, a sink naming the account, the back-channel events) and the audit review checklist (count federated logins apart; a rise of `oauth2/binding-mismatch` or `oauth2/issuer-mismatch` is an attack signal). |
| Tests | `OAuth2CallbackHandlerAuditTest` (11; real `HttpAuthorizationCodeFlow`, `JdkInMemoryStateStore` and ID tokens of the loopback `StubIdentityProvider`, a loopback JDK `HttpServer` answering 500 as token endpoint): one `LoginFailed` each for a missing binding cookie (the state stays usable), a repeated state, a consumed state, a foreign `iss`, `error=access_denied`, a failing token endpoint and an ID token for another audience; a valid callback gives one `LoginSucceeded` with the account and `SessionRef.of(session)`; no event carries state, code, cookie or raw session id; 1000 refused callbacks give at most two events before the flush and account for all 1000 refusals after it. 10 of the 11 fail against the 00.86.00 handler. `OAuth2CallbackSessionRotationTest` (Vaadin) adds `LoginSucceeded` with the rotated session's reference and `LoginFailed` for an unknown state, a foreign issuer, a repeated state and a failed rotation (5 fail against the former view). `BackChannelLogoutAuditTest` (5; real RSA-signed logout tokens, `NimbusJwtValidator`, `InMemoryJtiStore`, `InMemorySessionRegistry`): two ended sessions give two `SessionInvalidated`, a refused and a replayed token one `AccessDenied` each, 200 forged tokens one `AccessDenied` plus one `RateLimitExceeded` counting 199, and a failing audit service changes no outcome. |

### Front-channel logout: the documentation no longer calls the issuer check a protection (SL185)

| Area | Change |
|---|---|
| `FrontChannelLogoutEndpoint` (`jCustos-identity-oidc`, CWE-306, CWE-352), Javadoc and behaviour change | The class Javadoc states that the endpoint is not authenticated, that `iss` is public and only discards requests for another OP, and that anybody who knows a `sid` can end the matching session; it recommends the back channel. A request without `sid` is now refused before the `SessionRegistry` is called (secure tightening; an own registry no longer sees `terminate(issuer, empty, empty)`). |
| Correction of the 00.79.10 release notes | `RELEASE-NOTES-00.79.10.md` (lines 71-73) said that "a forged issuer is a silent no-op (an attacker cannot force-logout via a spoofed `iss`)". The issuer is not secret, so the comparison is no protection against a forced logout: it only filters requests meant for another OP. The file is left as released; this entry corrects it. |
| Documentation | `docs/dx/5-minute-setup-oidc.md` and the `jcustos-vaadin-oidc-hardening` skill: prefer the back channel, the front-channel caveat. |
| Tests | `LogoutHardeningTest.frontChannelWithoutSid`: a request with the trusted issuer and no `sid` ends neither of two registered sessions and never reaches the registry. |

### The JWKS single flight is released after an `Error` (SL186)

| Area | Change |
|---|---|
| `HttpJwksClient` (`jCustos-jwt`, CWE-400, CWE-460, CWE-833), behaviour change | The refresh leader frees the single-flight slot and completes the shared future in a `finally`, also when the fetch ends in an `Error` (an `OutOfMemoryError` while reading or parsing the body) or the clock throws; the waiting callers receive a failed `JwksRefreshResult`, the negative-cache window opens as after any failed refresh, and the leader rethrows the `Error`. Up to 00.86.00 a single such failure left the slot occupied for good: every later lookup that needed a refresh, and every operator call of `refreshOnce()`, waited until the process was restarted. A caller waiting on another caller's refresh waits at most the HTTP timeout plus five seconds, then counts it as failed and logs `jwks/refresh-wait-timeout`; an interrupt is restored. |
| Tests | `HttpJwksClientSingleFlightTest` (5; JWKS on a loopback JDK `HttpServer`): a throwing clock, an `Error` in the fetch (the negative window holds, a refresh 31 s later succeeds, an operator refresh succeeds), 16 concurrent lookups share one fetch, and a follower gives up after the bounded wait. |

### mTLS presents the configured alias only (SL187)

| Area | Change |
|---|---|
| `MutualTls.sslContext` (`jCustos-oauth2`, CWE-287, CWE-684), behaviour change | The key managers are bound to the alias of `MutualTlsClientConfig`: an exportable entry is copied alone into an in-memory PKCS#12 store, any other key store is wrapped in a key manager that offers only that alias (server-side methods return `null`). If neither works the call fails with `IllegalStateException` `oauth2/mtls-alias-ambiguous`. Up to 00.86.00 the alias was only checked to exist; with several key entries the JDK key manager chose by the server's CA list and could present another client's certificate. The caller's key store is not modified; the password copy is zeroed. |
| Documentation | `MutualTls` and `MutualTlsClientConfig` Javadoc, `mtls-setup.md` (constraint and checklist), `fips-profile.md` (a non-exportable HSM key uses the alias-pinned key manager). |
| Tests | `MutualTlsTest` (8; generated PKCS#12 store with two client entries, TLS handshake on loopback): the configured alias is presented even when the server trusts both, there is no fallback to the other entry when the server trusts only that one, and the caller's key store keeps both entries. The first two fail against the 00.86.00 code. |

### JWE decoding ends in a `Result`, also for hand-written headers (SL188)

| Area | Change |
|---|---|
| `NimbusJweDecoder` (`jCustos-jwt`, experimental, CWE-248, CWE-755), security fix | Nimbus builds the `JWEHeader` while parsing and throws unchecked exceptions for hand-written headers: a `NullPointerException` for a missing `enc`, an `IllegalArgumentException` for `alg: none`, a negative `p2c` or an `epk` that is a symmetric or private key. The decoder now guards the parse and every header access up to the decryption and returns `JweDecodingError.Malformed` without echoing the input, as the `JweDecoder` contract has always promised ("returned, never thrown"). |
| `JweUnwrappingJwtValidator` (`jCustos-jwt`, experimental) | Wraps the call of the composed `JweDecoder` and of the inner validator: a `RuntimeException` becomes `JwtValidationError.MalformedJwt`, also for a foreign decoder - the sibling of the JS-SEC-149 block in `NimbusJwtValidator`. Up to 00.86.00 a 34-character anonymous `logout_token` (`eyJhbGciOiJSU0EtT0FFUC0yNTYifQ....`) turned the documented back-channel-logout endpoint into an HTTP 500 with a stack trace per request. |
| `DefaultLogoutTokenValidator`, `DefaultIdTokenValidator` (`jCustos-identity-oidc`) | A `RuntimeException` of the composed `JwtValidator` is a `JwtInvalid` (`MalformedJwt`), as `RestTokenCredentialFilter` already treated it. |
| Tests | `JoseCompactRobustnessTest` (`jCustos-jwt`, real RSA keys, real Nimbus encryption and signing): the four headers of the finding with filled and with empty segments give an error `Result` from the decoder and `MalformedJwt` or `UnsupportedAlgorithm` from the decorator over a real `NimbusJwtValidator`; `.AAAA.AAAA.AAAA.AAAA` and `....` likewise; a decoder that throws is contained; a fixed-seed sweep of 3000 headers built from the registered JWE header names with wrong types and values never throws; a valid JWE(JWS) still validates. `OidcResultContractRegressionTest` (`jCustos-identity-oidc`): `BackChannelLogoutReceiver` over `DefaultLogoutTokenValidator`, the JWE decorator and a real `InMemorySessionRegistry` answers `Rejected`; end to end, a back-channel-logout endpoint on a loopback JDK `HttpServer` answers the anonymous token with 400, not 500; a throwing `JwtValidator` is a `JwtInvalid` in both OIDC validators. |

### A signed or encrypted token is accepted in one spelling only (SL189, decision SL189-D1)

| Area | Change |
|---|---|
| `JoseLimits.isCanonicalCompact(String, int)` (core, new, experimental, CWE-347, CWE-20) | A compact JWS or JWE is canonical when it has the expected number of segments, consists of base64url characters and dots only (no padding, no white space, no other character, RFC 7515 §2) and has no empty segment - except the encrypted key of a JWE (`dir`, `ECDH-ES`, RFC 7516 §7.1). The segment counts are the new public constants `JoseLimits.JWS_SEGMENTS` (3) and `JoseLimits.JWE_SEGMENTS` (5), which the parsers pass instead of bare numbers. |
| `NimbusJwtValidator`, `JweUnwrappingJwtValidator`, `NimbusJweDecoder` (`jCustos-jwt`), `NimbusDpopProofValidator` (`jCustos-dpop`), behaviour change | A value that is not canonical is `MalformedJwt` / `Malformed` / `ProofMalformed` before the key lookup and before the JOSE library parses it. The library skips characters outside the alphabet and trims white space, so up to 00.86.00 `token + "!"`, `token + "="`, `" " + token` and a `*` inside the signature validated with the same claims under a different raw value; everything keyed on that value - `ValidatedJwt.compact()`, the cache of `TokenExchangeStrategy` - was no function of the token. `NimbusJwtValidator` reads the header first, so an unsecured token (`alg: none`, empty signature) keeps its code `jwt/algorithm-none-attempted`. |
| `RestTokenCredentialFilter` (`jCustos-rest`), behaviour change | A bearer value with the segment count of a compact JWS or JWE (three or five parts) that is not canonical is not bound at all: the handler runs with an empty slot, as for a request without a bearer token, with or without a validator (SL189-D1, option a; DEBUG `propagation/inbound-token-not-canonical`). Up to 00.86.00 a value the validator refused was bound as a `BearerToken` - forwardable, without an expiry - so `token + "!"`, `token + "!!"` and so on each reached `TokenExchangeStrategy` under a raw value of its own and cost one exchange request; the holder of one valid token forced a token exchange per request. Opaque tokens of another shape are bound as before. |
| `ValidatedJwt` (core, Javadoc) | `compact()` is the canonical spelling when it comes from a jCustos validator and is safe to use as a key. |
| Tests | `JoseLimitsCanonicalCompactTest` (core, 22 cases): empty segments, two consecutive dots, `+` and `/`, padding, white space, wrong segment counts, the empty JWE encrypted key. `JoseCompactRobustnessTest` (`jCustos-jwt`): the issued JWS is accepted and its `compact()` unchanged; `token + "="`, `"!"`, `"~~~"`, `"ä"`, a leading blank, a trailing tab and a `*` inside the signature are `MalformedJwt`; the same for a real JWE through the decorator and the decoder; a `dir` JWE with an empty encrypted key passes the check and is refused by the allow-list. `DpopCanonicalProofTest` (`jCustos-dpop`, fresh EC key): the same spellings of a valid proof are `ProofMalformed`. `RestTokenCredentialFilterExchangeVariantsTest` (`jCustos-rest`, 7; the real filter, the real `NimbusJwtValidator` with a generated RSA key, the real `TokenExchangeStrategy` and `InMemoryTokenExchangeCache`, a counting token endpoint on a loopback JDK `HttpServer`): the issued token is bound as `OidcAccessToken` and exchanged once; `token!`, `token!!`, `token=`, `token==`, `token~~~`, `token~~~~~~` and a `*` inside the signature are not bound, the handler runs with an empty slot and the token endpoint stays at one request; the issued spelling is still answered from the cache; without a validator a variant is not bound either and a canonical value is bound as a `BearerToken`; an opaque token with `~`, `+`, `/` and `=` is bound and exchanged as before. The variants fail against the code without the filter change. |

### Time values from server responses stay in the `Result` channel (SL191)

| Area | Change |
|---|---|
| `BoundedJson` (core, internal, experimental, CWE-190, CWE-248) | New bounded readers `boundedSeconds(object, key, min, max)` and `epochSecond(object, key)` with `MAX_LIFETIME_SECONDS` (ten years) and `MAX_EPOCH_SECOND` (`9999-12-31T23:59:59Z`), plus `isEpochSecondInRange(long)`; an integer outside the range is a failure naming the member, never the value. `OAuth2Json.lifetimeSeconds` and `OAuth2Json.epochSecond` pass them through. |
| `HttpTokenEndpointClient` (`jCustos-oauth2`), behaviour change | An `expires_in` below zero or above ten years is `OAuth2Error.MalformedResponse("expires_in out of range")`. Up to 00.86.00 a value near `Long.MAX_VALUE` threw an `ArithmeticException` out of `Instant.plusSeconds`, through `AuthorizationCodeFlow.handleCallback`, and ended the login callback with a server error after the single-use `state` was consumed; the callback now answers the documented 400. An `ArithmeticException` or `DateTimeException` of any later field is a `MalformedResponse` as well (back-stop). |
| `HttpDeviceAuthorizationClient` (`jCustos-oauth2`), behaviour change | `expires_in` and `interval` of the device-authorization response must lie between zero and ten years; outside that range `requestDeviceCode` returns `OAuth2Error.MalformedResponse` naming the member, never the value. Up to 00.86.00 an `expires_in` near `Long.MAX_VALUE` threw an `ArithmeticException` or `DateTimeException` out of `requestDeviceCode`, a negative one gave a device code that had already expired, and a negative `interval` threw an `IllegalArgumentException` from `DeviceAuthorizationResponse` (the ER32 site the SL191 remedy named). Without the members the defaults apply as before (600 s, 5 s). |
| `HttpIntrospectionClient` (`jCustos-oauth2`), behaviour change, fail closed | An `exp` or `iat` outside 1970..9999 makes the response inactive, like a body that is no well-formed JSON (JS-SEC-098); the inactive decision is cached as usual. The cache deadline is computed with saturating arithmetic. Up to 00.86.00 `"exp": 9223372036854775807` threw a `DateTimeException` and `"exp": 31556889864403199` an `ArithmeticException` out of `introspect(...)` - on every call, because nothing was cached. |
| `DefaultIdTokenValidator` (`jCustos-identity-oidc`), behaviour change | A signed `auth_time` outside 1970..9999 is `JwtInvalid(ClaimInvalid("claims/auth-time-out-of-range"))`, with or without a `max_age` expectation, because `ValidatedIdToken.authTime()` hands it out either way; RF15 had made only the `max_age` deadline saturating, and its comment now says so. An `ArithmeticException` or `DateTimeException` of any later time check is a claim failure (back-stop). A fractional `auth_time` is truncated as before (RFC 7519 permits a non-integer NumericDate). |
| `BoundedTokenHttp` (`jCustos-propagation-oidc`) | A minted token's `expires_in` above `MAX_LIFETIME_SECONDS` falls back to the short default, like a negative one, so the strategies' expiry arithmetic cannot overflow. |
| Tests | `BoundedJsonTimeValueTest` (core): lower bound, upper bound, bound + 1, `Long.MIN_VALUE`, `Long.MAX_VALUE`, absent members, no value in the reason. `ServerTimeValueBoundsTest` (`jCustos-oauth2`, loopback JDK `HttpServer`): `expires_in` of `Long.MAX_VALUE`, -1 and ten years plus one second are `MalformedResponse`, 3600 gives `now + 3600 s`; the device-authorization client answers the same three `expires_in` values and an `interval` of `Long.MAX_VALUE` or -1 with `MalformedResponse` (the reason does not contain the value), takes `expires_in` 900 and `interval` 7 over and keeps the defaults without them; introspection with the three values of the finding and `exp: -1` is inactive on the first and the second call without an exception, `exp` = `9999-12-31T23:59:59Z` stays active. `OAuth2CallbackTimeValueTest` (`jCustos-oauth2-rest`, real `HttpAuthorizationCodeFlow` and `JdkInMemoryStateStore`): the callback answers 400 with the generic body and the sink sees nothing. `OidcResultContractRegressionTest` (`jCustos-identity-oidc`): `auth_time` of `Long.MAX_VALUE` without `max_age`, and of `Long.MAX_VALUE`, -1 and `Long.MIN_VALUE` with it, is the claim failure; a valid `auth_time` within `max_age` is accepted. |

### Shared token caches keep strategies apart (SL192)

| Area | Change |
|---|---|
| `ClientCredentialsStrategy`, `TokenExchangeStrategy` (`jCustos-propagation-oidc`, CWE-488, CWE-269), behaviour change | The cache keys are derived from every input that determines the minted token - kind of strategy, token endpoint, client id, audience, scope, for client credentials the strategy name, for a token exchange the SHA-256 digest of the subject token - in a length-prefixed encoding, hashed with SHA-256 (`cc:<hex>` / `tx:<hex>`, new package-private `CacheKeys`). Up to 00.86.00 the keys were `clientId|audience|scope` and `sha256(subject)|audience`: two strategies sharing one `TokenExchangeCache` for two issuers or tenant realms with the same client id sent tenant A's token to tenant B's service without asking B's token endpoint, and audience `a|b` collided with audience `a` plus scope `b|`. No key holds a token or a client id in clear text (R023 kept). |
| `TokenExchangeCache` (Javadoc) | Keys are opaque; one instance may be shared by several strategies; entries written under the former keys are not found again. |
| Tests | `StrategyCacheIsolationAndExpiryTest` (`jCustos-propagation-oidc`, two counting token endpoints on a loopback JDK `HttpServer`, a real shared `InMemoryTokenExchangeCache`): two `ClientCredentialsStrategy` instances with client id `backend` send `TOKEN-A` and `TOKEN-B` and hit their own entry on the second call (one request per endpoint); the same for two `TokenExchangeStrategy` instances with different clients and endpoints and the same subject token; `a|b` and `a` + `b|` are two requests; every recorded key matches `(cc|tx):[0-9a-f]{64}` and holds neither subject token nor client id. |

### An expired subject token is no longer exchanged or served from the cache (SL193)

| Area | Change |
|---|---|
| `TokenExchangeStrategy` (`jCustos-propagation-oidc`, CWE-613, CWE-672), behaviour change | When the inbound credential's `expiresAt()` is known and has passed, `resolve` throws `JCustosPropagationException` (status 0, `subject token expired`) before the cache and the token endpoint are consulted. A cache entry expires at the earlier of `now + expires_in` and the subject token's expiry. Up to 00.86.00 a credential kept in a `VaadinSessionTokenCredentialStore` was exchanged once and the exchanged token was forwarded from the cache for its whole lifetime - an hour after a five-minute access token had expired, and after the account had been blocked at the identity provider. A credential without a known expiry (`new BearerToken(value)`) behaves as before. |
| `TokenExchangeStrategy(URI, ClientAuthentication, HttpClient, TokenExchangeCache, Clock)` (new) | The clock decides the expiry and stamps the cache entry; pass the clock of the `InMemoryTokenExchangeCache` so both read one time base (up to 00.86.00 the strategy wrote with the system clock while the cache read with its own). The other constructors use `Clock.systemUTC()`. The message of the exception is the new public constant `TokenExchangeStrategy.SUBJECT_TOKEN_EXPIRED`. |
| `PassThroughStrategy` (core), behaviour change | A token whose known expiry has passed is not forwarded: `resolve` returns empty and logs `propagation/inbound-token-expired` (WARN, once per call site). The downstream service refused such a token anyway; a token without a known expiry is forwarded as before. |
| `VaadinSessionTokenCredentialStore` (`jCustos-vaadin`, Javadoc) | The store does not check the expiry; bind credentials with it, for instance through `OidcAccessToken.fromValidated(...)`. |
| Tests | `StrategyCacheIsolationAndExpiryTest`: a subject token valid for 300 s is exchanged once; 301 s later `resolve` throws `subject token expired` and the token endpoint is not asked again; the entry written with `expires_in` 3600 expires with the subject token after 300 s; a `BearerToken` without expiry is still exchanged and served from the cache 30 minutes later. `PassThroughExpiryTest` (core): a token that expired a minute ago yields no header, one valid for another hour and one without expiry are forwarded. `VaadinSessionCredentialExpiryBrowserlessTest` (`jCustos-vaadin`, 2, Browserless with a real `VaadinSession`, the real `VaadinSessionTokenCredentialStore`, `TokenExchangeStrategy` and `InMemoryTokenExchangeCache` on one test clock, a counting token endpoint on a loopback JDK `HttpServer`): a credential valid for five minutes is bound into the session; a button of a view propagates the call, the first click exchanges it, the second is answered from the cache; 301 s after binding the click fails with `JCustosPropagationException` (`subject token expired`, status 0) although the credential is still in the session, and the token endpoint stays at one request; a renewed credential bound into the same session is exchanged again. |

### REST refusals without credentials are audited in bundles (SL206, decisions SL206-D1, SL206-D2)

| Area | Change |
|---|---|
| `AccessDenied`, `SessionInvalidated`, `SessionExpired` (core, CWE-779, CWE-400), source-compatible | A fifth component `Integer refusals` and the new experimental `refusalCount()`, as `ApiKeyDenied` received with SL011 (SL206-D1, option a): `null` stands for one refusal and the constructor stores `1` as `null`; a value below 1 is refused. The four-argument constructors remain. A single refusal keeps the shape of 00.86.00 - the sink line names no `refusals` field and payload 2 of the enterprise audit chain keeps its bytes; a bundle names `refusals=<n>`. |
| `RestRefusalAudit` (`jCustos-rest`, new, experimental) | Bundles the refusals a client can cause at its own pace: per event type, reason, client address (`RestClientAddress`), session reference or subject, and sink, the first refusal of an interval (`RefusalAuditThrottle.INTERVAL`, one second) is published at once with its route, the rest of the interval is counted and published as one event without route (SL206-D2, option a). At most 1 024 keys are tracked; beyond that, and beyond 64 reasons per event type, refusals go into one aggregate event per type. Due counts are published by the next refusal of the key, by a sweep at most once per interval (at most 256 events), or by `RestRefusalAudit.publishDue()` and `flushAll()` - call `flushAll()` on shutdown, the counts live in memory. |
| `RestAuthenticationFilter`, `RestOriginGuard`, `RestAuthorizationFilter`, `RestSessionRevocation` (`jCustos-rest`), behaviour change | The anonymous `AccessDenied` of the authentication filter, the origin guard and the authorization filter (`Unauthenticated:*` without a subject), the `SessionInvalidated` of a revoked session and the `SessionExpired` of the filters go through `RestRefusalAudit`. Up to 00.86.00 each refusal was one event: 1 000 requests without credentials wrote 1 000 events, displaced the evidence of the ring buffer and could saturate a slow sink. Refusals of a known subject (`Forbidden`, `SessionStale`, a granted request) stay one event per request. |
| Tests | `RestRefusalAuditHttpTest` (`jCustos-rest`, 7, loopback JDK `HttpServer`, the real filters, a real `RingBufferAuditSink`, a movable clock): 1 000 anonymous requests on the authentication and on the authorization filter give one event at once with the route and, after the interval, a second without route, summing to 1 000; the same for 1 000 cross-origin requests with the guard installed and for 1 000 requests with a revoked session; three `Forbidden` refusals of a subject stay three events; the evidence event written before the flood is still in the ring and nothing was evicted; 100 client addresses with a bound of eight keys give at most nine events, keep eight keys and lose no refusal after `flushAll()`. `BundledRefusalRecordsTest` (core): 1 is stored as `null`, values below 1 are refused, `refusals` appears in the fields of a bundle only. `RefusalBundleCanonicalisationTest` (`jCustos-audit-integrity`, enterprise): payload 2 of a single refusal equals the bytes and fields of the record declared in 00.86.00; a bundle names `fields.refusals`. The six existing REST tests that counted events per request now flush and sum `refusalCount()`. |

### Every REST producer records the request path scrubbed and bounded (SL207, decision SL207-D1)

| Area | Change |
|---|---|
| `RestAuthenticationFilter`, `RestOriginGuard` (`jCustos-rest`, CWE-117, CWE-116), behaviour change | The route of their `AccessDenied` is the request path passed through `LogFieldScrubber.scrub` and bounded to 1 024 characters (`AuditFieldLimits.bound`), in the spelling the authorization filter has used since JS-SEC-031 (new package-private `RestAuditRoutes`). Up to 00.86.00 the two recorded the decoded path as the client sent it: CR, LF, spaces and U+2028 reached a sink without its own masking and could forge an audit line. |
| `JCustosVersionEnforcer` (core), behaviour change | `SessionStale.route` is recorded scrubbed (SL207-D1, option a: at the producer), so the route of `RestJCustosVersionFilter` and of every other caller of `enforce` is clean before the record is built. |
| `AccessDenied`, `SessionStale` (core, Javadoc) | The library producers deliver the route scrubbed; a producer of the application scrubs it itself. |
| Tests | `RestAuditRouteScrubHttpTest` (`jCustos-rest`, 5, loopback JDK `HttpServer`, the real authorization filter, authentication filter, origin guard and version filter with a real `JCustosVersionEnforcer` over an `InMemoryJCustosVersionStore` with a drifted version): paths with `%0d%0a`, `%20`, `%E2%80%A8`/`%E2%80%A9` and 5 000 characters reach all four events without CR, LF, space or a Unicode separator, at most 1 024 characters long and in one spelling; `/api/orders/42` stays unchanged. Without the fix four of the five cases fail. `JCustosVersionEnforcerTest` (core): a route with CR, LF, spaces and U+2028 is recorded with `?` in their place. |

### The OpenAPI metadata describes the rule the runtime applies (SL205, decision SL205-D1)

| Area | Change |
|---|---|
| `OperationSecurity` (`jCustos-rest`, new, experimental, CWE-1068, CWE-684) | One entry per operation: signature (`find(java.lang.String)`), method name, `Access` (`RESTRICTED`, `RESTRICTED_NOT_EXPORTABLE`, `PUBLIC`, `UNRESTRICTED`, `INVALID`), the one `JCustosRequirement` of a restricted operation and the type of the restriction annotation in force. |
| `HandlerJCustosMetadata` (`jCustos-rest`), source-compatible | A fourth component `operations`, keyed by `OperationSecurity.signatureOf(Method)`, and `operation(Method)` (SL205-D1, option a). The three-argument constructor remains. `classLevel()` and `methods()` keep listing the annotations as written, for information only. The Javadoc no longer says that class and method annotations combine with AND - the runtime never did that. |
| `OpenApiJCustosMetadataGenerator` (`jCustos-rest`), behaviour change | Builds `operations` from `getMethods()` (inherited methods included, as the DX handler discovery sees them) with the lookups of `RestAuthorizationFilter`: `JCustosAnnotationScanner.scan(method, handlerClass)` and the new `RestAuthorizationFilter.isDeclaredPublic(Method, Class)` (public, experimental). A method restriction therefore replaces the class restriction, `@PublicRoute` opens a method of a restricted class, an inherited method carries the class restriction, an override carries the restriction of the declaration it implements, overloads have keys of their own, and two restrictions on one element are `INVALID`. `@ProtectedBy` and custom restriction annotations are `RESTRICTED_NOT_EXPORTABLE`, never open. Up to 00.86.00 a security section built from the metadata showed `report()` as "ADMIN and report:read" (the runtime admits `report:read` alone), a `@PublicRoute` method of a restricted class as protected, and inherited or overriding restricted methods as open. |
| `JCustosRequirement` (Javadoc) | Requirements do not compose; one restriction applies per operation. |
| Tests | `OpenApiMetadataRuntimeConsistencyHttpTest` (`jCustos-rest`, 13, loopback JDK `HttpServer`, the real filter and scanner): for every operation of five fixture handlers an anonymous caller and the subjects "ADMIN only", "`report:read` only" and "both" are sent, and the status and the handler counter must match the exported rule; the four cases of the finding, overloads, an inherited and an overriding method, `@ProtectedBy`, two restrictions on one element (`INVALID`, the filter throws) and deny-by-default (`UNRESTRICTED` refused, `PUBLIC` served). `OpenApiJCustosMetadataGeneratorTest`: the former test that documented AND composition now asserts `INVALID`; replacement, unannotated handlers and the invariants of `OperationSecurity`. |

### Module descriptions of the vendor and adapter modules promise only what the code does (SL195)

| Area | Change |
|---|---|
| `jCustos-identity-vendor-google`, `-entra`, `-github`, `-keycloak`, `-okta`, `-auth0` (`pom.xml`, CWE-1059, CWE-684) | The `<description>` shown by Maven Central, `repo.jsentinel.eu` and the IDEs names what the profile maps and, where the former text claimed more, what it does **not** do. **The vendor profiles do not check `email_verified`, do not restrict the Google hosted domain `hd`, do not enforce PKCE and have no multi-tenant issuer handling for Entra `common`/`organizations`; Keycloak reads no group claim and grants no `account` audience tolerance; Okta filters no `okta:*` claims.** The GitHub profile keys the subject on the immutable numeric account id; `login` and `name` are display names only (JS-SEC-039) - the former text named them as subject sources. Applications that link federated logins to local accounts by e-mail address check `email_verified` themselves. |
| `jCustos-identity-oidc-rest`, `jCustos-identity-oidc-vaadin` (`pom.xml`, `package-info.java`) | The texts name the content of the modules (logout handler; logout route, session registry clean-up, `FederatedStepUpGuard`) and `JCustosEnforcer` in core as the place where `@OidcAuthenticated` is evaluated; the former texts named an evaluator and a login-listener integration the modules do not contain. |
| `jCustos-oauth2` (`pom.xml`) | The comments no longer name registrations and an SPI implementation the module does not contain. `GoogleProfile` (Javadoc) says what the profile does not check. |
| Tests | `ModuleDescriptionClaimsTest` (`jCustos-identity-vendor-github`, 10): parses the real POMs of the nine modules with the JDK XML parser and reads their sources under `src/main/java`; a claim term (`email_verified`, PKCE, multi-tenant issuer, `okta:*`, audience tolerance, group membership, subject source, `OidcAuthenticated` evaluator, login-listener) passes only negated or when a main source carries the evidence; type names in descriptions and POM comments must exist. A counter-check rejects each of the seven descriptions of 00.86.00. `GitHubProfileTest`: a UserInfo with `login`, `name` and `email` but without a numeric id is refused, as the description now states. |

### Alert sinks keep alert fields out of their exception texts (SL155)

| Area | Change |
|---|---|
| `JCustosAlertSink` (Javadoc, CWE-117) | The scrubbing of the WARN `events/alert-sink-failed` shipped with ER58 (`662e2d62`), and the exception class only in the audit-service WARN with SL003 (`69a4531a`); the Javadoc now states that the WARN line reduces a sink's exception message to one line and that a sink should not put alert fields into its exception texts. No code change. |

### Dead letters of unauthenticated envelopes are recognised as keyless noise (SL156)

| Area | Change |
|---|---|
| `DeadLetteredEvent` (`jCustos-events`, CWE-400) | New optional last component `unauthenticated` (`Boolean`, `TRUE` or `null`) and accessor `envelopeUnauthenticated()` (experimental, `@since 00.87.00`). `DeadLetterRecorder` sets it when the envelope was never authenticated. A `null` flag is left out of the canonical form, so a dead letter of an authenticated envelope signs and chains byte for byte as in 00.86.00. The three-argument constructor remains. |
| `SelfObservabilityEvents.isUnauthenticatedRejection` | Also answers `true` for a `DeadLetteredEvent` with the flag, except for `PRODUCER_NOT_ALLOWED` (a key holder signing in another producer's name stays visible, XR10-D2). Until now the dead-letter twin of every keyless rejection passed the filter of alert channels and the audit chain, so a flood of junk envelopes under a dead-lettering policy reached both. The classification reads the flag, never the `unverified:` prefix or the tenant. |
| Tests | `UnauthenticatedRejectionFloodTest` (six more): dead letters of unknown keys, invalid signatures, revoked and expired keys are keyless noise and reach no filtered alert publisher; an authenticated envelope and a key-not-authorised one are not; the id prefix alone classifies nothing. `DeadLetteredEventCanonicalFormTest`: the canonical bytes equal those of the 00.86.00 release; with the flag the attribute `unauthenticated` is signed. |

### The dead-letter contract declares its bound and races `storeOrMerge` (SL157)

| Area | Change |
|---|---|
| `DeadLetterStoreContract` (`jCustos-events-testkit`, CWE-1068) | The optional hook `newDeadLetterStore(int)`, whose absence skipped the capacity check silently, is replaced by `newBoundedStore(int maxOpenRecords, long maxRetainedBytes)`. Its default **fails** with a message naming the hook; a store that is unbounded by design returns `Optional.empty()`, which skips the bound checks visibly. New checks: `byteBudgetBoundsRetainedVolume` (SL158) and `storeOrMergeIsAtomicUnderContention` (eight threads, one rejection, exactly one open record per round). |
| Tests | `DeadLetterStoreContractBoundTest`: the undeclared hook fails, `Optional.empty()` is skipped, `null` fails, a store bounded by count only fails the byte budget, and a store inheriting the non-atomic default `storeOrMerge` fails the contention check. |

### The dead-letter store bounds the volume of its records (SL158, decision SL158-D1)

| Area | Change |
|---|---|
| `InMemoryDeadLetterStore` (`jCustos-events`, CWE-770) | Besides the number of open records (1 000) the store bounds their volume: `DEFAULT_MAX_RETAINED_BYTES` (16 MiB), new constructor `(capacity, maxRetainedBytes)`. The oldest records are evicted until both bounds hold. A single record larger than the whole budget is not kept; it is counted (`oversizedCount()`), logged as a throttled WARN `events/dead-letter-oversized`, and its rejection is still announced as `DeadLettered`. New accessors `maxRetainedBytes()`, `retainedBytes()`. Until now 1 000 envelopes of the bridge's body limit could hold about a gigabyte. |
| `JCustosEventDeadLetter` | New `retainedBytes()` (experimental): payload, signature and two bytes per character of the text fields. |
| `JCustosEventDeadLetterStore` (Javadoc) | `store` requires a volume bound of every implementation. |
| Tests | `DeadLetterFloodTest` (two more): 1 000 signed, expired 512 KiB envelopes through the real consume pipeline and failure handler stay within the budget at every step, the newest is kept; an oversized record is counted, not kept, and evicts nothing. The contract check of SL157. |

### A rotated-out key verifies for a grace window only (SL159, decision SL159-D1)

| Area | Change |
|---|---|
| `InMemoryKeyManagement` (`jCustos-events`, CWE-324, CWE-672) | `rotate(newKeyId)` keeps the previous key `ACCEPTED_FOR_VERIFICATION` for `DEFAULT_ROTATION_GRACE` (one hour, experimental) and reports it `EXPIRED` afterwards; the consume pipeline then rejects its envelopes as `KeyExpired`. New `rotate(newKeyId, grace)`; `Duration.ZERO` retires the old key at once. `rotate` refuses a key id the manager has used before - the current one, a rotated-out or a revoked one - so a revoked key cannot become active again. New constructors with a `Supplier<Instant>` clock. Until now a rotated-out key, and with it a leaked one, verified for the life of the process. |
| `KeyStatus` (Javadoc) | `ACCEPTED_FOR_VERIFICATION` and `EXPIRED` describe the window. |
| Tests | `KeyRotationGraceTest` (5): envelopes signed with the stolen previous key verify inside the window and are rejected as `KeyExpired` after it; `revoke` ends the window at once; the default of one hour; one window per generation; reused ids and a negative grace refused without changing the state. |

### The in-memory sequence store holds a bounded number of scopes (SL160)

| Area | Change |
|---|---|
| `InMemorySequenceStore` (`jCustos-events`, CWE-770) | At most `CapacityBound.DEFAULT_MAX_ENTRIES` (100 000) `(tenant, producer)` scopes, new constructor `(capacity)`, accessors `capacity()` and `size()`. A full store refuses a *new* scope - `compareAndAdvance` answers `false`, so the consumer rejects the envelope as `SequenceViolation` without marking it seen; `reserveNext` and `updateSequence` throw `IllegalStateException` with `events/sequence-store-capacity-exceeded` - and logs the code once at WARN. It never evicts a scope, which would accept its first sequence again. Removing a scope frees its slot. Until now a key holder whose producer is allowed for any tenant could open a scope per invented tenant without limit. |
| `JCustosEventSequenceStore` (Javadoc), event-bus guide | The capacity contract; the guide recommends `allowForTenant` where the tenants of a producer are known. |
| Tests | `InMemorySequenceStoreCapacityTest` (4): every path refuses a new scope when full and keeps the known ones; removals free slots; 16 threads creating 1 000 scopes fill exactly 100; the default bound. `SequenceScopeFloodTest` (2): 100 invented tenants through the real consume pipeline, the 101st rejected without a replay mark, a known scope continuing; a publish beyond the bound fails without using up a sequence. |

### A PKCS12 key can be revoked and its store reloaded at runtime (SL161)

| Area | Change |
|---|---|
| `JdkKeyStoreKeyManagement` (`jCustos-events`, CWE-299, CWE-693) | New `revoke(KeyId)`, `withRevokedKeys(Set<KeyId>)` and `reload(Path, char[])` (experimental). A revoked key reports `REVOKED`, vouches for no producer (`mayVerify` false), and its envelopes are rejected as `KeyRevoked`; a revoked current signing key throws `KeyAccessException` before a sequence is reserved. `reload` loads the new file completely and then swaps it in; a file that cannot be read keeps the old store and throws `KeyAccessException`. Revocations and reloads are shared by every instance derived with `withProducerBinding` or `withRevokedKeys`, and a reload does not lift a revocation. Each call reads the store once, so a verification sees one state of it. Until now the class knew no revoked state and read its file once, so a compromised key verified until a restart. |
| `InMemoryKeyManagement` | `mayVerify` is `false` for a revoked key as well as for an expired one. |
| Event-bus and audit-integrity guides | The procedure for a compromised key: revoke in the running process, replace the file, reload; never `KeyStore.deleteEntry`. |
| Tests | `JdkKeyStoreRevocationTest` (6): with the real two-producer PKCS12 store, a revoked key's envelopes are `KeyRevoked` while another producer's stay `Valid`, replay and sequence store untouched; derived instances share the revocation; a revoked current key cannot sign; a reload removes a key and keeps a revocation; a broken file or a wrong password keeps the old store; 8 threads verifying during 41 reloads see only `Valid` or a fail-closed rejection, and `UnknownKey` after the last one. Enterprise `JdkKeyStoreRevocationAuditTest` (2): batch and checkpoints signed under the bound PKCS12 key verify and are refused as `KeyRevoked` / `KEY_REVOKED` after the revocation; the revoked instance cannot sign again, and a new instance under the successor alias with `withRevokedKeys` signs the batch anew. |

### The key-management contract checks the producer binding and the key states (SL162)

| Area | Change |
|---|---|
| `KeyManagementContract` (`jCustos-events-testkit`, CWE-1068) | New abstract `boundProducer()` and `foreignProducer()` (record `ProducerBinding`) and optional hooks `revokeKey`, `rotateOutKey`, `expireKey`. New checks: the current key may verify for its bound producer and not for a foreign one, an unknown key for nobody, `null` arguments are refused, and a revoked, rotated-out or expired key reports `REVOKED`, `ACCEPTED_FOR_VERIFICATION` or `EXPIRED`. A hook a binding does not provide skips its check. Until now the contract passed for a resolver whose `mayVerify` let every trusted key sign for every producer. |
| `JCustosEventVerificationKeyResolver` (Javadoc) | An overriding `mayVerify` is to be proven with the contract. |
| Tests | `InMemoryKeyManagementContractTest` and the new `JdkKeyStoreKeyManagementContractTest` (10 each; the PKCS12 binding has no expiry hook). `KeyManagementContractCatchesOpenBindingTest` (3): a resolver that answers `mayVerify` with `true` and reports a revoked key as accepted fails the foreign, unknown and revoked checks. |

### The payload digest of a signed envelope is bound to an allow-list (SL163, decision SL163-D1)

| Area | Change |
|---|---|
| `PayloadHashAlgorithm` (`jCustos-events`, CWE-327, CWE-328) | New constants `SHA_384`, `SHA_512`, `SHA3_256`, `SHA3_384`, `SHA3_512` and `DEFAULT_ALLOWED` (the six SHA-2 and SHA-3 digests, compared by exact name; experimental). |
| `PublishPipeline`, `ConsumePipeline` | Both check the digest against an allow-list, `DEFAULT_ALLOWED` unless one of the new constructors ending in `Set<PayloadHashAlgorithm>` names another (an empty list is refused). A publish pipeline with another digest is refused at construction (`IllegalArgumentException`); a consumer rejects such an envelope as `InvalidSignature` with `REASON_UNSUPPORTED_PAYLOAD_HASH_ALGORITHM` before it computes a hash or touches its stores. New accessor `ConsumePipeline.allowedPayloadHashAlgorithms()`. Until now the consumer accepted any digest the JDK offered, MD5 and SHA-1 included, so the signature covered a collision-weak binding of the payload. |
| Tests | `PayloadDigestAllowListTest` (8): envelopes bound with MD5, SHA-1 and MD2 by a deliberately extended producer are refused by a default consumer without a replay mark or sequence advance, the producer's regular envelope is accepted afterwards; SHA-256 and SHA-512 are `Valid`; an MD5 envelope decoded from the wire is refused; MD5, `SHA256` and `sha-256` are refused at construction; a consumer that knowingly allows MD5 accepts it; the default and the empty list. |

### Replay protection holds per tenant and producer (SL164)

| Area | Change |
|---|---|
| `JCustosEventReplayStore` (`jCustos-events`, CWE-694, CWE-345) | New default methods `markSeen`, `hasSeen` and `forget` with tenant and producer, and `scopedId` (experimental): the hex SHA-256 over the length-prefixed tenant, producer and envelope id. Every store, own ones included, gets the scope without a change. The scoped `hasSeen` also reads the bare envelope id, so an envelope that 00.86.00 or earlier marked stays a replay after the upgrade; it only reads, because the pipelines of 00.87.00 write scoped marks only. |
| `PublishPipeline`, `ConsumePipeline` | Mark, look up and forget envelopes under their tenant and producer. Until now a bound, policy-conforming producer could sign its own envelope under the id of another producer's envelope, deliver it first and have the genuine one - a session revocation, for instance - rejected as `ReplayDetected`; under `REJECT` the stream of that producer then stopped. |
| Tests | `ReplayScopeTest` (5): with the real two-producer PKCS12 store, an envelope under a borrowed id does not suppress the genuine one, the stream goes on, a real redelivery is still a replay; the same id in two tenants; a pipeline pair on one store recognises its own envelope; an envelope marked under its bare id as by 00.86.00 is a replay for a consumer with `ACCEPT_WITH_WARNING` and the sequence already at the envelope; `scopedId` is deterministic, 64 hex digits and separates `a`/`bc` from `ab`/`c`. Enterprise `EclipseStoreReplayScopeTest` (3): the same on the persistent store, across a restart, the bare mark of 00.86.00 included. Existing bus tests now ask the store under the scope. |

### The replay contract checks atomicity, a second node and a restart (SL165)

| Area | Change |
|---|---|
| `ReplayStoreContract` (`jCustos-events-testkit`, CWE-367, CWE-1068) | New checks: 32 threads marking one id in 8 rounds produce exactly one winner per round; `null` arguments are refused; `purgeExpired` keeps a mark until its expiry and drops it one millisecond later; the scope of SL164, and that a bare mark of 00.86.00 is seen under every origin while a scoped mark is no bare one. Optional hooks `secondNodeStore(store)` and `reopen(store)`: a second store over the same storage sees the mark and races atomically with the first, and a reopened store still knows the mark. Until now a store that checked and marked in two steps passed the contract. |
| `JCustosEventReplayStore` (Javadoc) | The contract is the acceptance test of a store. |
| Tests | `ReplayStoreContractCatchesCheckThenActTest` (3): a check-then-act store passes the sequential checks and fails the contention check; the optional checks are skipped without hooks. Enterprise `EclipseStoreReplayStoreContractTest` provides both hooks. |

### The Javadoc of `SessionRevokedEvent` no longer promises a consumer (SL166, decision SL166-D1)

| Area | Change |
|---|---|
| `SessionRevokedEvent` (`jCustos-events`, Javadoc, CWE-613) | States that jCustos ships no consumer that ends sessions, and how a host ends them: match `SessionRef.of(id)` against `sessionId()`, for example through `VaadinSessionRevocation.terminate`, and only for an envelope the consume pipeline verified. Until now the Javadoc said the Vaadin adapter ended the UI session; no shipped component subscribes to the event. |
| Event-bus guide | The listener example says that it only logs; a second example ends the session through `VaadinSessionRevocation.terminate` with `eu.jsentinel.jcustos.session.SessionId`. |
| `jCustos-vaadin` (`pom.xml`, test scope) | `jCustos-events` as a test dependency, for the test below; no production dependency. |
| Tests | `SessionRevokedListenerPipelineTest` (`jCustos-vaadin`, 3): the documented listener, subscribed on a real `DefaultJCustosEventBus`, ends the matching live Vaadin session through the real `VaadinSessionRevocation` - the session is closed, `SessionInvalidated` is audited under the reference and the next RPC is refused; an event for an unknown reference and one without a session end nothing. No shipped component subscribes to the event; a bridge that ends sessions is left to a later version (decision SL166-D1). |

### The signature-algorithm contract checks forgery resistance (SL167)

| Area | Change |
|---|---|
| `SignatureAlgorithmContract` (`jCustos-events-testkit`, CWE-347) | Five new checks: a signature does not verify under the public key of another key pair (`foreignKeyFails`, on one instance after a successful verification, so a key cached from an earlier call is caught); an empty signature, a signature of the real length filled with zero bytes and the DER encoding of `r = s = 0` (CVE-2022-21449) return `false`; a valid signature over other data does not verify; a public key of another algorithm yields `false` or `SignatureOperationException`, never `true`. New optional hooks `foreignKeyPair()` and `keyOfOtherAlgorithm()` (experimental) for algorithms whose keys come from a hardware module; the defaults generate fresh keys (P-256 for a non-EC algorithm, Ed25519 for an EC one). Until now the contract checked a round trip, one tampered payload and four garbage bytes, so an algorithm that accepted a forged signature passed it. |
| `SignatureAlgorithm`, `SignatureAlgorithms` (Javadoc) | A provider contributed through `ServiceLoader`, above all one that replaces a built-in in `discover()`, is to pass the contract before it is deployed. |
| Event-bus guide | Section 5 says the same. |
| Tests | `Ed25519SignatureAlgorithmContractTest` and `EcdsaP256SignatureAlgorithmContractTest` (9 each) pass the new checks with the JDK algorithms. `SignatureAlgorithmContractCatchesForgeryTest` (4): three real, deliberately faulty algorithms delegating to Ed25519 - one accepts 64 zero bytes, one verifies against the first key it saw, one accepts an empty signature - pass the four checks of 00.86.00 and fail exactly the new check of their fault. The test calls the contract's default methods directly on each faulty binding rather than running it under the JUnit `EngineTestKit`; it proves each check catches its fault in the same way and needs no further test dependency. |

### The wire codec reads strict JSON and known fields only (SL168)

| Area | Change |
|---|---|
| `EnvelopeWireCodec.decode` (`jCustos-events`, CWE-436, CWE-20) | Refuses a field named twice, a field it does not write, a `causationId` that is not a string, and a payload or signature that is not canonical, padded Base64. The parser underneath accepts the RFC 8259 grammar only: the four JSON white-space characters, no raw control character U+0000 to U+001F inside a string, `\u` escapes with four ASCII hex digits and no sign, numbers of ASCII digits without a leading zero. The error names fields, positions and lengths, never a part of a value (an unknown field name is scrubbed and cut to 128 characters). Up to 00.86.00 the last of two equal keys won, unknown fields were ignored and raw control characters in strings, Unicode white space and digits, signed escapes and leading zeros were read - so a gateway, archive or SIEM in front of or beside the bridge that read the raw body differently saw other values than the ones verified, or unsigned fields beside a valid signature. Within jCustos the signature was never bypassed. Every wire form `encode` writes decodes as before. |
| Event-bus guide | Section 2 describes the strict decoding. |
| Tests | `WireJsonTest` (+3): sixteen inputs outside the grammar (duplicate key, Arabic-Indic digits, leading zeros, signed and non-ASCII escapes, U+2003, U+001F, U+000B, U+3000 between tokens, a raw TAB, U+0001, LINE FEED and NUL inside a string value and a raw TAB inside a key) are `EventWireException` without the value in the message; every character U+0000 to U+001F raw inside a string is refused with its position, escaped it still parses, and the writer escapes all of them; valid JSON with the four white-space characters, escapes, `0` and `-0` still parses. `EnvelopeWireHardeningTest` (+2): twelve altered forms of a real Ed25519-signed envelope - duplicate `tenantId`, Unicode digits and leading zeros in `sequence`, `\u+061`, U+2003, U+001F, a raw TAB and a raw U+0001 in `correlationId`, an unknown field, a numeric `causationId`, Base64 without padding and with non-zero trailing bits - are decode errors under 200 characters naming no value; the original still decodes, equals the signed envelope and verifies; a string `causationId` is read as before. Enterprise `EventPublishStrictWireHttpTest`: at `POST /api/events` a duplicate `tenantId`, an unknown field and a raw TAB in `correlationId` are `400 Malformed envelope`, nothing is published, and the untouched envelope is accepted afterwards. |

### Decode errors are short and quote no value (SL169)

| Area | Change |
|---|---|
| `WireJson` (`jCustos-events`, CWE-779, CWE-770) | A number token longer than 20 characters (19 digits and a sign) is refused before it is copied, as `number out of range: <length> characters`, without the digits and without a cause. A shorter token that still overflows is reported as `number out of range at <position>`, also without digits and cause, and an invalid escape as `invalid escape at <position>` instead of with the escaped character. Up to 00.86.00 the message carried the whole digit run, twice with the cause, so one request of 1 MiB produced a WARN line of 1 MiB at the bridge (`events-rest/publish-malformed`); JS-SEC-104 had bounded the textual fields only. |
| `EnvelopeWireCodec.decode` | An `occurredAt`, `issuedAt` or `expiresAt` that is not an ISO-8601 instant is reported as `field '<name>' is not an ISO-8601 instant`; up to 00.86.00 the `DateTimeParseException` quoted up to 64 characters of the value. A negative `sequence` is reported as `field 'sequence' must not be negative` instead of with its value. The error text is cut to 256 characters after scrubbing, without splitting a surrogate pair, so no message can carry the body into the error channel. Of the body, an error now quotes only the name of an unknown field, scrubbed and bounded. |
| Tests | `WireJsonTest.numberTooLongNamesOnlyTheLength`: a million digits give the length only and no cause, 21 characters are refused by length, `Long.MIN_VALUE` is still read. `WireJsonTest` (+1, one reworked): a 20-digit overflow is `number out of range at 5` without a cause (the former `numberOverflowKeepsCause` asserted the cause), an invalid escape names its position. `EnvelopeWireHardeningTest` (+3, one reworked): a broken instant of 73 characters, a negative `sequence`, a 20-digit overflow, an invalid escape and a raw TAB after a long text give the field or position without any part of the value; `decodeErrorIsOneLine` (JS-SEC-110) checks the one-line scrubbing through an unknown field name, since a broken instant is no longer quoted; a bare million-digit number and a signed envelope whose `sequence` has 1 MiB of digits give errors under 200 characters without a run of 21 digits; the error bound and its surrogate-safe cut. Enterprise `EventPublishStrictWireHttpTest`: a body of a million digits is `400`, and its WARN line on the real `slf4j-simple` output is shorter than 300 characters. |

### A producer binding is refused for a key id the store does not list exactly (SL170, decision SL170-D1)

| Area | Change |
|---|---|
| `JdkKeyStoreKeyManagement.withProducerBinding` (`jCustos-events`, CWE-178, CWE-754) | Throws `IllegalArgumentException` for a key id that `KeyStore.aliases()` does not list in exactly this spelling at the time of the call; the message names the key id and that PKCS12 keeps aliases in lower case. Up to 00.86.00 the binding was accepted and never read, because `mayVerify` consults the bindings only for an exactly listed alias: an empty set under `Vaadin-Client`, meant to retire the key `vaadin-client`, left it vouching for producer `vaadin-client`. A successor key that arrives with `reload` is bound after the reload (decision SL170-D1, option a). |
| Event-bus guide | Section 5 states the exact spelling and the order "reload, then bind". |
| Tests | `ProducerKeyBindingTest` (+3, real two-producer PKCS12 store): `Vaadin-Client` and `no-such-alias` are refused, the message names the key id and the lower-case rule; an empty binding under `vaadin-client` makes `mayVerify` false for every producer, and a real consume pipeline answers a `vaadin-client` envelope with `KeyNotAuthorizedForProducer` while `rest-primary` stays `Valid`. |

### The token contracts race revocation against rotation and guarded saves (SL198)

| Area | Change |
|---|---|
| `RefreshTokenStoreContract` (`jCustos-persistence-testkit`, CWE-362, CWE-613) | New `revocationAndRotationDoNotInterleave`: 200 rounds of `rotate` racing the marking `deleteBySubject(tenant, subject, now)`; neither the old record nor the successor may survive. Up to 00.86.00 only `RememberMeTokenStoreContract` had this race, so a refresh-token store that checks the old record and then writes the successor passed while a sign-out everywhere could leave the successor alive. New `revocationAndGuardedSaveDoNotInterleave` in both token contracts: 200 rounds of `saveUnlessInvalidated` of a record created a millisecond before the mark, racing the marking `deleteBySubject`; the record must not be stored. The class Javadoc names the concurrency cases covered. |
| Tests | `TokenStoreContractsCatchTwoStepRevocationTest` (new): a refresh-token and a remember-me store whose atomic operations check, pause and then write pass every sequential test of those operations and fail the new races. |

### The role, version and audit contracts check concurrent writes (SL200)

| Area | Change |
|---|---|
| `RoleAssignmentStoreContract` (`jCustos-persistence-testkit`, CWE-362) | New `revocationSurvivesConcurrentAssignment`: in 50 rounds `revokeRole(ADMIN)` races `assignRole(VIEWER)` on one key; the result is exactly `{VIEWER}`. New `concurrentAssignmentsAreAllKept`: 16 concurrent `assignRole` calls of different roles all report `true` and are all kept. Up to 00.86.00 a store that reads the role set, changes the copy and writes it back passed, and could bring a revoked `ADMIN` back. |
| `JCustosVersionStoreContract` | New `concurrentIncrementsAreDistinct`: 16 concurrent `increment` calls return the versions 1 to 16 and leave 16 as current. A read-add-write store hands two sessions the same version, so a credential change meant to invalidate one of them does not. |
| `AuditEventStoreContract` | New `concurrentAppendsAreAllKept`: 16 concurrent appends get distinct ids and the query returns all 16. |
| Tests | `ConcurrencyContractsCatchReadModifyWriteStoresTest` (new): three read-modify-write stores without a lock pass the sequential tests of their contract and fail the new races. |

### The older store contracts restart the store (SL199, decision SL199-D1)

| Area | Change |
|---|---|
| Nine contracts (`jCustos-persistence-testkit`, CWE-693, CWE-636), new hooks, experimental | `LoginAttemptStoreContract`, `RateLimitStoreContract`, `RefreshTokenStoreContract`, `RememberMeTokenStoreContract`, `SessionStoreContract`, `RoleAssignmentStoreContract`, `ApiKeyStoreContract`, `CredentialStoreContract` and `JCustosVersionStoreContract` take the SB90 pattern: `reopen(store)` (default: the store itself) and `processScoped()` (default `false`). Each restart test reads through `StoreRestart.requireRestarted` and fails with the SB90 message when a binding declares neither. Up to 00.86.00 these contracts had no restart test, so a store meant to be durable that kept lockouts, blocks, invalid-before marks, revocations or versions only in process memory passed them all, although the SPIs promise that this state survives a restart. |
| New restart tests | An account and an address lockout are still in force and end on time, an operator unlock stays in force (`LoginAttempt`); a full window still refuses and a block still holds (`RateLimit`); the invalid-before mark still refuses an older record, deleted tokens stay deleted and a rotation stays spent (`RefreshToken`, `RememberMe` with its trail); a revoked session, role or key stays revoked (`Session`, `RoleAssignment`, `ApiKey`); a `COMPROMISED` status keeps its `compromisedSince` (`Credential`); the version does not fall back (`JCustosVersion`). |
| Shared backend | `sl199SecondNodeIsASharedBackend` in `LoginAttemptStoreContract` and `RateLimitStoreContract` is aborted with "not a shared backend" while `secondNodeStore(store)` returns the store itself, and otherwise checks that node B sees what node A recorded. The JS-SEC-166 two-node tests still run against one instance (SL199-D1, option a), so their atomicity check within a JVM is kept. |
| Bindings | The Eclipse-Store bindings override `reopen`: they close the storage and open it again at the same directory (`EclipseStoreContractTestBase.restart`). The in-memory and test bindings of the testkit return `true` from `processScoped()`. The module-internal `EclipseStore*RestartTest` classes stay as additional coverage. |
| Tests | `RestartContractsCatchVolatileStateTest` (new) with `ForgetfulRestartBackend`: a real in-memory store behind a JDK proxy whose logged calls are played into a fresh store on `reopen`, except the calls whose effect a faulty store would cache. With nothing forgotten the restart tests pass; with the lockout, unlock, block, mark, revocation, compromise or increment forgotten they fail; a binding without a hook fails with `StoreRestart.UNDECLARED`; the shared-backend tests are aborted for one instance. |

### A write the Eclipse-Store security store cannot store is taken back, unless it only restricts (SL196, decision SL196-D1)

| Area | Change |
|---|---|
| `EclipseStoreJCustosStorage` (`jCustos-persistence-eclipsestore`, CWE-460), behaviour change | When the transaction of a mutation fails - full or read-only volume, I/O error, a storage directory changed from outside (SB58), a manager that was shut down - a mutation that grants, or that both grants and takes away, is taken back before the exception reaches the caller: a role assignment, a new or refreshed session, a new API key, refresh or remember-me token, the issue of a single-use token or reset link, a rotation, a registration, an operator unlock of login attempts (`reset`, `resetAccount`). The stores answer with the state before it, and its objects are no longer noted, so no later write of another store makes it durable. Up to 00.86.00 every failed mutation stayed in force in memory ("A failed store keeps the objects for the next attempt") and was stored by whichever write succeeded next - an `assignRole(ADMIN)` reported as failed took effect at once and became durable with the next anonymous rate-limit event. A mutation that only takes access away - a failed login, a rate-limit event or block, a revocation, a deletion, a security-version bump, the removal of expired entries, the claim of a single-use token or reset link - keeps restricting in this process and is stored with the next successful write, as before (decision SL196-D1, option c): taking it back would lift a lockout or a revocation, or reopen a burnt token, exactly while the storage cannot write. A claim only closes the token; what it grants, the caller grants after the claim has returned, so a failed claim grants nothing. `RestSecondFactorTokens` burns an interim token through `claim` when a failed factor cannot be counted, and swallows the failure: the token stays closed, and the bound of `MAX_FAILURES` holds while the volume is full. Kept as well, because they lift no lockout and grant nothing: the successful login (which never lifts a live lockout), the abandoned attempt and the operator overview of the login-attempt store, and an audit append, which is often the evidence of a restriction that is kept. A taken-back mutation is logged at ERROR level with `persistence/write-rolled-back`. |
| `StoredTable`, `StoredLog`, `SingleUsePurposeTable`, adapters | Preserve each stored object before they change it, once per operation, through a `WriteJournal`; the facade restores those objects in reverse order and the tables rebuild their indexes, the login-attempt store puts the counters of the keys an unlock touched back into its working state - every other key keeps its attempts in flight - and the security-key stores rebuild their indexes from the restored data. After a taken-back mutation of a table, its order of use (the least recently used rate-limit key) follows the insertion order again, as after a restart. |
| Tests | `EclipseStoreFailedCommitTest` (new; a real manager behind a JDK proxy whose commits fail on demand, and a manager that was really shut down): a failed `assignRole` is gone in memory and absent on disk after a later successful write of the rate-limit store; after a shutdown a new role, API key and session are gone while a revocation and a failed login keep restricting until the restart and none of it reaches the disk; a failed revocation is kept and stored with the next write, also when a failing grant follows it; a session that evicted another to make room is taken back with the eviction, in the original order; a failed rotation leaves the old refresh token active and no successor; a failed rate-limit purge is taken back, a failed audit append is kept and stored with the next write; a single-use token and a reset link claimed while the commit fails stay closed, also after the reopen; a failed operator overview, abandoned attempt or success keeps the attempts in flight of every other key; a failed `resetAccount` and `reset` are taken back for the account they touched and leave the attempts in flight of other keys alone. `RestSecondFactorTokensFailedCommitTest` (`jCustos-dx-rest`, new): the real `RestSecondFactorTokens` over the Eclipse-Store single-use store - a failed factor that cannot be counted while every commit fails burns the interim token, and ten further `peek` and `redeem` calls are refused, in memory and after the reopen; the `SecondFactorFailedAfterPassword` envelope is kept and stored. `CommitFailingStorages` (test jar of `jCustos-persistence-eclipsestore`) opens a storage over the failing manager for other modules. |

### Storage files are owner-only from the first byte, also those created while the storage runs (SL201)

| Area | Change |
|---|---|
| `StorageTreeHardening.startOwnerOnly` (`jCustos-persistence-eclipsestore`, CWE-276, CWE-732), new, experimental | Starts Eclipse Store at a checked storage directory with a storage writer that restricts every data and transaction file to its owner before the first byte is written into it, and restricts what the start created; a file that cannot be restricted is not written into and the storage stops. Up to 00.86.00 the files were restricted once, right after the start: the data file Eclipse Store switches to at about 8 MB, and the files of the housekeeping, kept the process umask (`rw-r--r--` under `022`) until the next start, so that copies and archives of a running installation carried session handles and token hashes readable for group and others. The Javadoc of `StorageTreeHardening` and the 00.84.00 note "the data files lose their rights for group and others" promised more than that. The Javadoc now describes what holds; the statement of the 00.84.00 notes is corrected by this entry, the historic notes stay as they were published. |
| `EclipseStoreJCustosStorage`, `JCustosStorageFactory` (both halves of a `JCustosStoragePair`) | Start through `startOwnerOnly`; `close()` restricts the storage files of every locked directory once more after the shutdown (fallback for a file created without the writer; a failure is a warning). No API change; existing storages are restricted at the next start as before. |
| Tests | `EclipseStoreStorageExposureTest`: the security store, the app half of a pair and a storage started by `startOwnerOnly` write until Eclipse Store has switched to a second data file; no entry carries a right for group or others while the storage runs and after `close()`. Skipped where the umask already keeps group and others out. Without the writer the three tests fail on `channel_0_2.dat`. |

### Storage hardening on a filesystem without POSIX attributes is reported, and checked where it can be (SL202, decision SL202-D1)

| Area | Change |
|---|---|
| `StorageTreeHardening` (`jCustos-persistence-eclipsestore`, CWE-276, CWE-778), behaviour change | On a filesystem without the `posix` attribute view - Windows/NTFS, exFAT and FAT media, some CIFS and container mounts - every check of the storage tree used to be skipped without a word. Now the storage directory and a backup target are still resolved to their real path and refused with `persistence/storage-permissions` (`persistence/backup-permissions`) when they are a symbolic link, not a directory or, where the filesystem offers the `owner` view, belong to another user than the process user or the owner a file created by the process gets - probed in the temporary directory of the process (`java.io.tmpdir`), never in the directory in question, so that a backup target of another account stays untouched. A directory jCustos creates gets an ACL with one ALLOW entry for its owner, inherited by files and directories, where the filesystem offers the `acl` view. When owner-only access cannot be established - no ACL view, or an ACL entry that allows another principal - a WARN line `<code>-unenforced` (`persistence/storage-permissions-unenforced`, `persistence/backup-permissions-unenforced`) names the directory, once per directory and process. The entry checks of SB84 still need the POSIX attributes. |
| `StorageTreeHardening.STRICT_PERMISSIONS_PROPERTY`, `UNENFORCED_SUFFIX`, new, experimental | The system property `jcustos.persistence.storage.strictPermissions=true` makes `requireOwnerOnlyDirectory` and the backup refuse such a directory instead of reporting it (decision SL202-D1, option a: off by default, so that existing Windows installations keep starting). |
| Tests | `StorageTreeNonPosixTest` (new) on the real JDK zip filesystem, which offers only the `basic` and `zip` views: one `-unenforced` warning for `hardenOwnerOnly` and `requireOwnerOnlyDirectory` together, also for a backup target; a file is refused; on POSIX nothing is reported and an open directory is restricted, a written one refused, as before; with the strict switch the strict check refuses. The ACL path is checked on the source only, there is no Windows CI. |

### The storage directory is judged after it is resolved; links on the configured path are verified (SL203, decision SL203-D1)

| Area | Change |
|---|---|
| `StorageTreeHardening.requireOwnerOnlyDirectory` (`jCustos-persistence-eclipsestore`, CWE-367, CWE-59), behaviour change | Up to 00.86.00 type, owner and permissions were judged at the configured path, which was resolved only afterwards; a link above the storage directory swapped in between handed over a directory nobody had checked, and an empty directory of another user passed. Now the configured path is checked for a link at its last element and for its owner without changing anything, then resolved once, and type, owner, permissions and content are judged and restricted on the real directory - the one returned and opened, as the backup path (SB57) already did. A storage path whose resolved target belongs to another user or cannot be made owner-only is refused with `persistence/storage-permissions`. |
| `StorageTreeHardening.configuredChainProblem`, ancestors | The configured path is resolved once more the way the operating system resolves it - element by element, without normalising it first, each symbolic link read and replaced by its target (relative to the directory that holds it, or absolute), at most 40 links - and every directory a name is looked up in on the way and that is not on the real path is verified like the ancestors of the real path (owner the process user or `root`, not writable for group or others without the sticky bit). This covers the holder of a link named on the configured path, the holder of a link reached inside the target of another link (`home/data -> open/link2 -> safe`), and a directory that a later `..` leaves again; an operator path such as `/srv/open/link/../store` is judged where the system leads it, not at the lexical `/srv/open/store`. Such a directory lets another user re-point the storage before a restart - to an empty directory, which loses revocations and lockouts - and escaped the ancestor check. It is reported with a warning, or refused with `jcustos.persistence.storage.strictPermissions=true` (decision SL203-D1, option a). The ancestor checks use the principal of the caller's check. |
| `StorageLayout`, behaviour change | `".."` and every other name made of dots only besides `"."` are refused with `IllegalArgumentException`; they led out of the parent. |
| Tests | `StorageTreeLinkHardeningTest`: a real directory that belongs to another principal than the configured path is refused with "belongs to"; a link in a world-writable directory is reported, and refused with the strict switch; so is a link reached inside the target of another link, absolute or relative, whose holder others may write (two-hop chain); `..` after a link is resolved from the link's target; a directory left again by `..` in a link target is verified; no report for a link in an owner-only directory or a path without links; the RF01 refusal of a linked parent with the layout `"."` holds; an ordinary directory keeps an entry across a reopen. `StorageLayoutTest`: `".."` is refused. `StorageTreeAdoptionTest` follows the new order in which the principal is asked. |

### The refresh-token contract checks that `deleteBySubject` stays in its tenant (SL204)

| Area | Change |
|---|---|
| `RefreshTokenStoreContract` (`jCustos-persistence-testkit`, CWE-653), stricter test | New `deleteBySubjectTenantScoped`: the same subject in the default tenant and in `acme`, active and replaced; deleting in one tenant counts and removes only its records, in both directions. `invalidBeforeMarkRefusesOlderRecords` stores a record of the subject in `acme` before the marking `deleteBySubject` and requires it afterwards. New `token(hash, tenant, subject)`. Up to 00.86.00 every record of the contract lived in the default tenant until after the deletion, so a store whose `DELETE` filtered on the subject alone passed and could sign the namesakes of another tenant out. |
| Tests | `RefreshTokenStoreContractCatchesTenantBlindDeletionTest` (new): a real `InMemoryRefreshTokenStore` behind a store that deletes the subject in every tenant fails both tests; the in-memory store passes them. The Eclipse-Store binding passes them. |

### Navigation errors show a reference instead of their root cause (SL213, decision SL213-D1)

| Area | Change |
|---|---|
| `JCustosInternalErrorView` (`jCustos-vaadin-starter`, new, experimental, CWE-209) | The error view for an exception thrown while a view is created or entered - constructor, `beforeEnter`, `setParameter`, a `BeforeEnterListener`. Such an exception never reaches the session's `JCustosErrorHandler`; Vaadin's router showed its `InternalServerError`, which writes the root cause into the page in production mode as well, and the stack trace outside it. The new view logs `Unhandled navigation error, reference <16 Base32 characters>` at ERROR with the stack trace, shows the reference text of `JCustosErrorHandler` (`jcustos.error.reference`) and nothing of the exception, and answers 500. It extends `InternalServerError` and carries Vaadin's default-handler marker, so an error view of the application for `Exception` takes precedence, also in a container that scans the class path. `install(ServiceInitEvent)` registers it in place of `InternalServerError` and returns a `Result` with the codes `starter/error-view-routes-absent`, `starter/error-view-own-view` and `starter/error-view-registration-failed`. |
| `VaadinJCustosServiceInit` (`jCustos-vaadin-starter`), behaviour change | New part `Part.ERROR_VIEW`, installed by `VaadinJCustosStarter.serviceInit(...)` when `InternalServerError` is the error view for `java.lang.Exception`; an error view of the application is kept and the start log names the part as skipped. `Options` gains the component `errorView` and `withoutErrorView()`; the two-argument constructor remains and keeps the view. |
| `JCustosErrorHandler`, `package-info` | The Javadoc names both paths - the session handler for listeners and `UI.access`, the error view for the navigation. |
| Documentation | `docs/dx/5-minute-setup-vaadin.md`: the part table, the error section and the translation key. |
| Tests | `JCustosInternalErrorViewBrowserlessTest` (9; browserless service with a real router and `InternalServerError` among the error routes, installed through `VaadinJCustosStarter.serviceInit`): a throwing constructor, `beforeEnter` (leaking cause) and `setParameter`, each with `productionMode` true and false, show the reference sentence only - no secret, no address, no SQL, no "root cause" - and the log carries the shown reference and the stack trace; `withoutErrorView()` leaves `InternalServerError`, which shows the secret (control); an error view of the application is kept. `VaadinJCustosServiceInitTest`: `ERROR_VIEW` among the parts, `withoutErrorView()`, a second call, the former `Options` constructor. |

### A login whose security-version snapshot cannot be recorded is refused (SL212, decision SL212-D1)

| Area | Change |
|---|---|
| `LoginSessionRotation` (`jCustos-vaadin`), behaviour change, fail closed (CWE-636, CWE-613) | With a `JCustosVersionStore` and a `SubjectIdResolver` registered, an exception of the resolver, the store or the recording during `afterLogin(...)` was logged with its message and the login stood without a snapshot; the drift check passes a session without one, so a later revocation of the account's rights never reached it. Now `afterLogin` ends the session - assurance forgotten, subject, snapshot and token credential cleared, `SessionInvalidated` with the new reason `REASON_SNAPSHOT_CAPTURE_FAILED` (`SnapshotCaptureFailed`), Vaadin session closed, HTTP session invalidated - and reports it in the `Outcome`. The failure is logged with its exception class only (SL210). |
| `LoginSessionRotation.Outcome`, `SnapshotCapture` (new, experimental) | `Outcome` gains the component `snapshotCapture` (`CAPTURED`, `NOT_CONFIGURED`, `NO_SUBJECT`, `FAILED`) and `snapshotCaptureFailed()`; the four- and five-argument constructors remain and report `NOT_CONFIGURED`. New `captureMissingSnapshot()` records the snapshot of the current session when it has none. |
| `LoginView`, `SecondFactorLogin`, `AbstractOAuth2CallbackView`, `SecurityKeyLoginSupport`, behaviour change | Refuse the login when the snapshot capture failed: `LoginView` calls `reactOnFailedLogin()`, `SecondFactorLogin.complete` returns the new code `second-factor/snapshot-capture-failed`, the OAuth2 callback audits `LoginFailed` with the new `FederatedLoginAudit.REASON_SNAPSHOT_CAPTURE_FAILED` (`oauth2/version-snapshot-failed`) and forwards to `errorTarget()`, the passkey login refuses with `webauthn/snapshot-capture-failed`. |
| `JCustosVersionEnforcerListener`, behaviour change | A session with a subject but without a snapshot is no longer passed while drift detection is configured: the check records the missing snapshot - on navigation, client message, push message, download and heartbeat - and, when that fails, audits `SessionInvalidated(SnapshotCaptureFailed)` and ends the session as on a drift. Without a registered store or resolver, or without a subject, such a session passes as before; a session without a subject passes before the store and the resolver are looked up, so a lookup that throws (an ambiguous `SubjectIdResolver` registration) never ends an anonymous session or its login page. Limit: the snapshot recorded then is the version of that request, so a revocation between the binding of the subject and its first checked request is not seen as drift - only later ones are. Such sessions used to pass for good; to see the earlier revocation as well, bind subjects through `afterLogin(hook, expected)` with the version read at the credential check, or register an `ObservableJCustosVersionStore` with the `VaadinJCustosVersionChangeBridge`. |
| `VaadinJCustosVersionChangeBridge`, behaviour change | A change of a subject's version reaches its sessions without a snapshot: with a registered version store they are ended (audited as above) instead of only having their components refreshed. |
| Tests | `LoginViewJCustosVersionCaptureTest`: a throwing resolver refuses the login and logs the class only (replaces the test that asserted the login stood); a store that is unreachable at the login refuses it, the next login with the store back succeeds; the `Outcome` constructors; `captureMissingSnapshot` in all four outcomes. `SecondFactorLoginVersionBindingBrowserlessTest`: a resolver failing after the rotation refuses the completion with `SNAPSHOT_CAPTURE_FAILED`; the same in `OAuth2CallbackSessionRotationTest` (`LoginFailed` with `oauth2/version-snapshot-failed`, error target reached) and `SecurityKeyLoginSupportBrowserlessTest` (`webauthn/snapshot-capture-failed`). `JCustosVersionEnforcerPipelineTest` (real request path): a session without a snapshot is ended on its next client message and on a navigation while the store fails; with the store available the snapshot is recorded and a later drift found; without a registered store it passes; an anonymous session passes a client message, a heartbeat and a navigation while the `SubjectIdResolver` lookup throws (two registrations through a real class loader), with nothing audited and the session open. `VaadinJCustosVersionChangeBridgePipelineTest`: a store registered after the session was opened, a version change ends the session without a snapshot. A real in-memory store whose reads fail on demand (`InterruptibleVersionStore`) stands for the unreachable database. |

### A heartbeat ends an expired, revoked or drifted session (SL211, decision SL211-D1)

| Area | Change |
|---|---|
| `SessionTermination` (`jCustos-vaadin`), behaviour change (CWE-613) | The heartbeat (`v-r=heartbeat`) is no longer among the unchecked request types. A tab that only receives server push sends nothing else, so a dashboard or wall screen outlived its idle timeout, its absolute lifetime, a security-version drift and a revocation made on another node. A heartbeat of an ended session is answered with `403` and `Session expired`, uncached - Vaadin's own answer, on which the client shows its session-expired notice. |
| `SessionLifetimeListener`, `JCustosVersionEnforcerListener` | Check the heartbeat, which is no activity: it never moves the idle timer (SC018). The delay is at most one heartbeat interval (Vaadin's default: five minutes). No server-side timer (SL211-D1). |
| Documentation | `docs/dx/5-minute-setup-vaadin.md`: views that only receive push. |
| Tests | `SessionLifetimePipelineTest` (real request path): heartbeats inside the idle timeout are answered normally but do not keep the session alive - the heartbeat after 36 minutes without a user message ends it (`SessionExpired(IdleTimeout)`, `403`); a heartbeat past the absolute lifetime ends the session; a record marked `REVOKED` in the store ends the session on its next heartbeat. `JCustosVersionEnforcerPipelineTest`: a heartbeat of a drifted session ends it with `SessionStale`. The former test `heartbeat_isIgnored`, which asserted the old behaviour, is replaced. |

### Exceptions of the login view, the lockout view and the credential services are logged with their class (SL210, decision SL210-D1)

| Area | Change |
|---|---|
| `LoginView` (`jCustos-vaadin`), CWE-532 | `reactOnLockedOut`, a failing `LoginAttemptPolicy.abandonAttempt` and the undoing of a login logged `exception.toString()` - with the message, which a policy or reaction may fill with the user name typed into the form, a password typed into the user name field included. Now the class only. |
| `LockoutManagementView`, `PasswordResetService` (`jCustos-core`), `LoginSessionRotation` | The same for a failing audit of a refused unlock, for `completeAttempt`/`abandonAttempt` of the reset (until now scrubbed, still with the message) and for the snapshot capture. `SessionManagementView` was corrected with SC018 (commit `60e5f44b`). |
| Package `eu.jsentinel.jcustos.credential` (`jCustos-core`), CWE-532, CWE-209 | Every WARN line that reported `LogFieldScrubber.scrubCause(failure)` - the message on one line, but complete (SL052) - reports the class only (SL210-D1): `PasswordChangeService` (history, rotation, reset links, listener, context, throttle), `PasswordResetService` (history, rotation, listener, context), `SingleUseTokenService` (audit, throttle), `CredentialLifecycleService`, `MassCredentialStatusChange`, `RevokingCredentialChangeListener`. The message of a history store, a reset-link store, a throttle or a change listener may repeat the account, the requested address or the secret it was given. `CredentialAuditPublisher` logs a failing audit sink with its class at WARN and the stack trace at DEBUG (until now the exception, message included, at WARN). `CredentialStatusSignInGate.judge` fails with the exception class instead of `toString()`; `maySignIn` logged that text unscrubbed. `Pbkdf2PasswordHashProvider` passes `getMessage()` into its own exception and result, not into a log call; it is unchanged. The package `eu.jsentinel.jcustos.authentication` keeps the SL052 rule (`scrubCause`); it is outside the scope of SL210. |
| Tests | `LoginViewExceptionClassOnlyLogBrowserlessTest` (3; browserless `LoginView`, a real policy whose `abandonAttempt` quotes the key): a deferred check, an unavailable credential store and a lockout with a throwing reaction log the class and not the typed secret. `VaadinLogArgumentsGuardTest`: a source guard over `jCustos-vaadin` that refuses `toString()`, `getMessage()`, `getLocalizedMessage()` and `scrubCause(` of a caught exception and a trailing exception argument at INFO, WARN or ERROR in log calls, with a self-test. `CredentialLogArgumentsGuardTest` (SL052) holds the credential package to the same rule - `scrubCause(` and a trailing exception at INFO, WARN or ERROR refused - and keeps the SL052 rule for the authentication package; self-test for both modes. `CredentialLogInjectionTest`: the four WARN lines carry the scrubbed name and the exception class, and no longer the exception text, scrubbed or not. |

### The OIDC logout logs a refused or failed redirect with a reason code (SL208)

| Area | Change |
|---|---|
| `AbstractOidcLogoutView` (`jCustos-identity-oidc-vaadin`), CWE-117, CWE-532 | The WARN line of a redirect that could not be computed carried `exception.toString()`: the message of an application's `logoutRequest()`, `endSessionEndpoint()` or `initiator()` can quote the ID token or a request parameter, line breaks included, and the refusal of the initiator named the refused target. Now the line names the new constant `LOG_LOGOUT_REDIRECT_FAILED` (`oidc/logout-redirect-failed`) with the exception class, or `LOG_LOGOUT_REDIRECT_REFUSED` (`oidc/logout-redirect-refused`) for a refused target without repeating it. The local logout is unchanged. |
| `PostLogoutRedirectRefusedException` (`jCustos-core`, new, experimental) | Thrown by `RpInitiatedLogoutInitiator` for a refused `post_logout_redirect_uri`; it extends `IllegalArgumentException`, so callers that catch that type are unaffected. |
| Tests | `OidcLogoutViewTest`: a throwing `logoutRequest()` with a token and a forged line, a target that `URI.create` refuses, a throwing `endSessionEndpoint()` and `initiator()`, and the default initiator refusing an attacker's target - the log carries the code and the class, never the token, the forged line or the target. `RpInitiatedLogoutRedirectValidationTest` pins the exception type. |

### OIDC skill templates: an error page without a flow, a back-channel teardown through the library (SL094, decision SL094-D1)

| Area | Change |
|---|---|
| Skill `jcustos-vaadin-oidc` (CWE-799) | New template `OidcLoginErrorView.java.tmpl` (`@Route("login-error")`, `@PublicRoute`): a message and a "Sign in again" button, no flow started by itself. `OidcCallbackView.errorTarget()` returns it; until now it returned `"login"`, whose `beforeEnter` starts the next authorization request, so a refused callback looped between the application and the provider. |
| Skill `jcustos-vaadin-oidc-hardening` (CWE-613, CWE-778) | `VaadinBackChannelSessionRegistry.terminate` ends each session through `VaadinSessionRevocation.terminate(SessionId.of(ref), null)` - identity cleared under the session lock, `SessionInvalidated` audited, session closed and destroyed - and falls back to `WrappedSession.invalidate()` for a session the `SessionLifetimeListener` does not track; failures are logged with their class instead of being swallowed (SL094-D1). |
| Library | The audit of federated logins, refused callbacks and back-channel logouts (points 1 to 3 of the finding) came with SL183 (commit `6d24dd2c`). |
| Migration | Both `SKILL.md` files describe the change for projects rendered earlier. |
| Tests | `OidcErrorTargetSkillTemplateTest` (3): the callback's error target is the error page, not the route of the view that starts the flow; the error page is public and starts no flow; the registry ends sessions through `VaadinSessionRevocation` and swallows nothing. |

### A throwing `onTokens` ends the session of the OAuth2 callback (SL214)

| Area | Change |
|---|---|
| `AbstractOAuth2CallbackView` (`jCustos-oauth2-vaadin`), CWE-384, CWE-460 | A `RuntimeException` from `onTokens` - `validateIdToken(...).getOrThrow()` included - reached Vaadin's error view and left a subject that `onTokens` had already bound on the pre-login session id, outside rotation, audit and policy. Now the view ends the session as for a refused ID token (`VaadinSessionRevocation`, `SessionInvalidated` with the new constant `REASON_ON_TOKENS_FAILED` = `OnTokensFailed`; if that fails, the HTTP session is invalidated), logs the exception class only, audits `LoginFailed` with the new `FederatedLoginAudit.REASON_ON_TOKENS_FAILED` (`oauth2/on-tokens-failed`) and forwards to `errorTarget()`. |
| Tests | `OAuth2CallbackSessionRotationTest`: a throwing `onTokens` after and before binding a subject and `getOrThrow()` on a refused ID token - session ended, no subject, no rotation, error target, no message in the log. |

### Refused session revocations and unlocks name actor and target (SL216)

| Area | Change |
|---|---|
| `SessionManagementView`, `LockoutManagementView` (`jCustos-vaadin`), `TotpAdministrationView`, `SecurityKeyAdministrationView`, CWE-778 | The `AccessDenied` of a refused revocation or unlock named neither who tried it nor what it was aimed at. The subject id is now the acting subject (new `SecuredVisibility.actingSubjectId()`: the bound subject of the assurance, otherwise the resolved id of the current subject; a failing resolver gives none and still refuses), and the reason carries the target: `<reason> target=<SessionRef>` for a session, `<reason> target=<path>/<tenant>/account:<user>` or `.../address:<address>` for a lockout, scrubbed with `LogFieldScrubber`. The raw session id never appears. |
| Tests | `SessionManagementViewTest`, `LockoutManagementViewTest` and the tenant-scope tests: actor and target of each refusal, a forged line in a user name, a throwing `SubjectIdResolver`. |

### `@SecureRoute(policy)` and `SecuredUi` policy clicks are audited as `PolicyEvaluated` (SL218)

| Area | Change |
|---|---|
| `RequiresPolicyEvaluator` (`jCustos-core`), CWE-778 | New experimental `evaluateDecision(context, policy)` returns the raw `PolicyDecision` (with the `StepUpRequirement` of a fresh-proof policy) and writes the `PolicyEvaluated` event, on the path of `@RequiresPolicy` (subject check, resource resolution, policy read once); `previewDecision(..)` decides alike without the event; `publishDecision(..)` writes the event of a decision an adapter took itself. `evaluate(..)` delegates to the same path. The lookup of the audit sink fails as quietly as the sink. |
| `SecureRouteEvaluator` (`jCustos-vaadin-starter`) | `@SecureRoute(policy = ...)` ran the registry itself and wrote no `PolicyEvaluated`; now each evaluation writes one, an unknown policy as `Denied`. New experimental `preview(..)` returns a `Preview` whose `publishAudit()` writes the event of the decision taken, without running the policy again. |
| `StepUpGuard`, `SecuredUi`, `PolicyVisibility` | The step-up guard evaluates through `preview(..)` and writes the event only when it holds the navigation for the step-up itself, so a navigation is audited once. The click of `SecuredUi.action(..).requiresPolicy(..)` writes one `PolicyEvaluated` (also without a subject, `no-subject`, and for an unknown policy) and the policy sees the operation `click`; the visibility evaluation on attach and refresh writes none and keeps the operation `evaluate`. |
| Tests | `SecureRouteEvaluatorAuditTest` (6): one event per evaluation, unknown policy, deferred and once-only `publishAudit`, parity with `@RequiresPolicy`, a throwing sink. `StepUpGuardBrowserlessTest`: one event per navigation with and without the guard. `SecuredUiActionBrowserlessTest`: click audited with operation `click`, no event from rendering, no subject, unknown policy. `RequiresPolicyEvaluatorTest.RawDecision` (4). |

### The Vaadin OAuth2 callback binds `state` to a `__Host-` cookie (SL220, decision SL220-D1)

| Area | Change |
|---|---|
| `VaadinCallbackBinding` (`jCustos-oauth2-vaadin`, new, experimental), CWE-352, CWE-565 | The pending `state` lived in the `VaadinSession` only, and the session follows the container's session cookie, which a sibling subdomain can plant: the attacker's own pending login completed in the victim's browser (login CSRF), as JS-SEC-120 had shown for REST. The new class writes `__Host-JCustosOAuth2State` (base64url SHA-256 of `state`; `Secure; HttpOnly; SameSite=Lax; Path=/`, no `Domain`, `Max-Age` = state TTL), checks it (exactly one cookie, constant-time comparison) and deletes it. |
| `VaadinSessionStateStore` | `bind(..)` writes the binding cookie to the current response (decision SL220-D1), so the standard wiring and `FederatedStepUp` need no code; without an HTTP response it logs `oauth2/state-binding-unavailable`. |
| `AbstractOAuth2CallbackView` | Refuses a callback without exactly one matching cookie before the step-up is taken and before the flow consumes the state: WARN `oauth2/state-unbound` (no state or cookie value), `LoginFailed` with `oauth2/binding-mismatch`, forward to `errorTarget()`; the state stays usable for the browser that started the login. Deletes the cookie once the flow accepted the callback. New `protected boolean userAgentBindingRequired()` (default `true`) switches the check off for a binding of one's own and logs `oauth2/state-unbound` once a minute. |
| Documentation | Javadoc of `OAuth2CallbackHandler` (claimed the session binding was enough), `docs/security/csrf.md` (new row for the Vaadin callback), skills `jcustos-vaadin-oidc` and `jcustos-vaadin-oidc-hardening`. Not done: a bootstrap diagnostic for a view that switches the binding off (the runtime WARN covers it). |
| Tests | `OAuth2CallbackSessionRotationTest` (6 new, real flow, real store, `StubIdentityProvider` on loopback): the session without the cookie is refused and the state still completes afterwards; the matching cookie completes and is deleted; two cookies in either order and the cookie of another state are refused; the opt-out completes and warns at most once; the attributes of the `Set-Cookie`. The callback tests of `jCustos-oauth2-vaadin` and `jCustos-identity-oidc-vaadin` carry the cookie like a browser (`BrowserCookieJar`, a decorator of the real store). |

### The default logout target lives below context path and servlet prefix (SL221)

| Area | Change |
|---|---|
| `VaadinLoginRoute` (`jCustos-vaadin`, new, experimental), CWE-601 | `loginLocation()`: `contextPath + servletPrefix + "/" + loginRouteName()` for the current request (the prefix of a path mapping such as `/ui/*`), the bare route name without a request. |
| `VaadinLogoutService`, `AbstractOidcLogoutView` | The convenience constructors of `VaadinLogoutService` sent the browser to `"/" + loginRouteName()`, which leaves the application when it is deployed under a context path or a servlet prefix; they and `AbstractOidcLogoutView.localLogoutTarget()` now use `VaadinLoginRoute.loginLocation()`, and the OIDC view resolves the target before it tears the session down. An explicit target is passed on unchanged. |
| Demos | `demo-vaadin` and `demo-vaadin-rest-client` pass the route name instead of `"/" + route`. |
| Tests | `VaadinLogoutServiceContextPathTest` (new): context path, servlet prefix, root, default mapping, both scopes, explicit target, through the real gateway. `OidcLogoutViewTest`: the servlet prefix and parity with `VaadinLogoutService`. |

### `@Secured` classes cannot be registered or instantiated past their wrapper unnoticed (SL118, decisions SL118-D1 and SL118-D2)

| Area | Change |
|---|---|
| `JCustosAutoServiceProcessor` (`jCustos-autoservice-processor`), CWE-862 | `@JCustosAutoService` on a class that carries `@Secured` is a compile error, rule `autoservice/secured-source-registered`, and no `META-INF/services` entry is written (SL118-D1, option a). Until now the processor registered the source class, so `ServiceLoader` instantiated the unguarded class instead of `<Type>Secured`, and every restriction annotation of the class was bypassed. The annotation is recognised by its qualified name; the processor has no new dependency. |
| `SecuredAnnotationProcessor` (`jCustos-processor`), CWE-862 | A public constructor of a non-abstract `@Secured` class - declared or the implicit default constructor - is reported as `processing/source-class-instantiable`: a WARNING, an ERROR with the new processor option `-Ajcustos.secured.strictConstruction=true` (SL118-D2, option a). The generated wrapper keeps public constructors when the source declares them `protected`, so `new <Type>Secured()` still compiles from other packages. |
| `Secured`, README, `docs/dx/before-after-spi-files.md`, `docs/dx/5-minute-setup-standalone.md` | Recommend `protected` constructors on `@Secured` classes and a hand-written services entry for `<Type>Secured`. |
| Demos | `MemberDirectory` (`demo-standalone`) and `DemoAuditOperations` (`demo-vaadin`) have `protected` constructors. |
| Tests | `JCustosAutoServiceProcessorTest`: a `@Secured` class fails compilation and writes no services file, the rule code, an unsecured class is still registered. `SecuredSourceClassInstantiableTest` (new): declared and implicit public constructors warn, the strict option turns the warning into an error, a `protected` constructor is no finding and the wrapper is instantiable from another package, the option is supported. `SecuredAnnotationProcessorTest` ignores the new warning where it checked for "no warnings". |

### A refused Vaadin or standalone bootstrap leaves no state behind (SL119, follows ER46-D1)

| Area | Change |
|---|---|
| `VaadinSecurity.bootstrap().install()`, `StandaloneSecurity.bootstrap().install()` (CWE-665, CWE-636) | Run through `installAtomically(...)` like the REST bootstrap since ER46 (transaction with rollback, ER46-D1 option a). When `install()` throws - the `STRICT` gate, a refusing `JCustosBootstrapExtension` or any other `RuntimeException` - the services and flags of `JCustosServiceResolver` are put back, so a refused second start no longer leaves deny-by-default switched off, the login throttling off or the audit on a no-op. Until now the configuration pass published first and the gate threw afterwards. |
| Vaadin holders | Put back as well: `SessionManagementContext` (reset when the refused start published it), the session store of `VaadinSessionRevocation`, the error view, after-login and step-up hints of `VaadinRouteContext`, and the store of `VaadinAuthenticationAssurance`. Not undone: a session-destroy listener the start registered with the servlet container. `SessionManagementContext.isPublished()` is new (experimental). |
| Standalone holders | Put back: the default strategy of `StandaloneThreadPropagationContext` and the configuration of `StandaloneInteractiveLoginContext`. |
| Tests | `VaadinStrictInstallRollbackTest`, `StandaloneStrictInstallRollbackTest` (new): a green first installation, a refused `STRICT` second start with deny-by-default off, a no-op throttle and a no-op audit; afterwards the resolver and the holders hold the first installation's values, and holders published before `install()` are restored rather than cleared. |

### A bootstrap without a mode is told so, and `COMMUNITY_DEFAULTS` is no development mode (SL120, decision SL120-D1)

| Area | Change |
|---|---|
| `bootstrap/mode-defaulted` (new, CWE-1188) | A bootstrap whose `.mode(...)` was not called runs as `COMMUNITY_DEFAULTS` and now reports a WARNING `bootstrap/mode-defaulted` (and logs it once through `HasLogger`), with the fix "Call .mode(JCustosBootstrapMode.PRODUCTION) or .mode(JCustosBootstrapMode.DEVELOPMENT)". `BootstrapState` records whether a mode was set. An explicit `.mode(COMMUNITY_DEFAULTS)` is not reported. |
| `authorization/allow-by-omission` | Reported in every mode: WARNING in `COMMUNITY_DEFAULTS` and `PRODUCTION`, INFO in `DEVELOPMENT`, ERROR in `STRICT` (new gate class `SECURE_DEFAULT_OFF`). Until now a bootstrap without `.mode(...)` did not report it at all. |
| Development-only relaxations | `COMMUNITY_DEFAULTS` rates the relaxations behind `-Djcustos.dev=true` like `PRODUCTION` (SL120-D1, option a): `jwks/uri-not-https`, `oauth2/endpoint-not-https` and `oidc/issuer-not-https` to a loopback host, PKCE and nonce switched off - ERROR instead of INFO. A plain-http security-key origin to a non-loopback host (`webauthn/insecure-origin`, new gate class `INSECURE_TRANSPORT`) is an ERROR instead of a WARNING. `DEVELOPMENT` is the only lenient mode. `GateClass` now has a column of its own for `COMMUNITY_DEFAULTS`; the other gate classes keep the development severity. |
| `JCustosBootstrapMode`, `SecurityKeyDiagnosticCodes`, `docs/dx/5-minute-setup-rest.md` ("Choose a mode"), README | Describe `COMMUNITY_DEFAULTS` as the defaulted mode that reports departures from the secure defaults without refusing the start, and `DEVELOPMENT` as the explicitly lenient one. |
| Tests | `SecureDefaultDiagnosticsBootstrapTest` (new): without a mode both findings are WARNINGs and health is `DEGRADED`; `DEVELOPMENT` reports allow-by-omission as INFO and no defaulted mode; `PRODUCTION` with deny-by-default reports neither; allow-by-omission per mode. `GateClassTest`, `FindingCodeGateTableTest` with the new column and rows; `JwtBootstrapTest`, `RestDenyByDefaultDiscoveryTest`, `RestJCustosBootstrapTest`, `StandaloneJCustosBootstrapTest` follow the new severities. |

### Explicit no-op audit services and session policies are reported (SL121, decision SL121-D1)

| Area | Change |
|---|---|
| `audit/noop-service` (new, CWE-778) | A `NoopJCustosAuditService` passed to `.audit(a -> a.securityAuditService(...))` is reported: a WARNING, an ERROR in `PRODUCTION` and `STRICT` - `STRICT` refuses to start - the gate of `bruteforce/noop-policy`. Until now only the path without `.audit(...)` was reported (`audit/noop-fallback`); the explicit no-op passed `STRICT`. The registration source stays `bootstrap-explicit`. |
| `sessions/noop-policy` (new, CWE-613) | A `NoopSessionPolicy` in force on the Vaadin and REST adapters - passed to `.sessions(s -> s.policy(...))`, set through `JCustosServiceResolver.setSessionPolicy(...)` or registered through `META-INF/services`, with or without `.sessions(...)` - is reported with the same gate. The standalone adapter has no session model and is not checked (SL121-D1, option a). `rest/session-lifetime-inert` keeps excluding the no-op, which the new finding covers. |
| `sessions/no-timeout-policy` (INFO) | Only reported when the policy in force is the resolver's secure default; its message is built from `TimeoutSessionPolicy.Config.defaults()`. Until now it claimed "the secure default applies" while a `NoopSessionPolicy` from the resolver or `META-INF/services` was in force. |
| Tests | `SecureDefaultDiagnosticsBootstrapTest` (new): the explicit no-op audit per mode, a real audit is no finding, the no-op session policy per mode on REST and Vaadin, through the resolver, through a `META-INF/services` file in a class loader of its own (also without `.sessions(...)`), standalone not checked, and the counter-check with the secure default. `VaadinNoopProtectionsBootstrapTest` and `RestNoopAuditServiceBootstrapTest` (new): `STRICT` refuses, `PRODUCTION` reports ERROR, `DEVELOPMENT` WARNING. `RestInertSessionChecksBootstrapTest`: the no-op opt-out is `sessions/noop-policy` and refused in `STRICT`. |

### The public health probe carries the status only (SL123, decision SL123-D1)

| Area | Change |
|---|---|
| `JCustosRuntime.toStatusMap()` / `toStatusJson()` / `STATUS_KEY` (new, experimental), CWE-497, CWE-200 | The view for a public probe: `{"status":"HEALTHY"}` (or `DEGRADED`, `FAILED`) and nothing else - no class name, no finding code, message or suggested fix, no service count, no mode (SL123-D1, option a). |
| Javadoc of `log()`, `toMap()`, `toJson()`, `healthCheck()`, `HealthStatus` | The full report names the security services and the switched-off protections and is for operators only, behind a permission check. `healthCheck()` and `HealthStatus` are no longer called "the canonical `/health` endpoint" type. |
| `docs/dx/5-minute-setup-rest.md`, `decision-table.md`, Vaadin and standalone guides | The REST guide shows two handlers: `/health` with `@PublicRoute` writing `toStatusJson()`, and `/health/details` with `@RequiresPermission("ops:health")` writing `toJson()`. The guide's handler now uses the real `RestResponse` API (`status`, `header`, `body`). |
| Tests | `PublicHealthStatusViewTest` (new, `jCustos-dx`): a runtime from a real configuration pass with findings of all three severities, `bruteforce/noop-policy` among them; the status JSON contains no class name, code, message, suggested fix or mode. `RestHealthEndpointGuideHttpTest` (new, `jCustos-dx-rest`): the guide's handlers behind the real `RestAuthorizationFilter` on a JDK `HttpServer` on loopback, with deny-by-default and with allow-by-omission - anonymous `/health` gets the status only, `/health/details` answers 401 anonymously, 403 without and 200 with the permission. |

### Policies and resolvers in force are listed in the report (SL124, follows SL024)

| Area | Change |
|---|---|
| `JCustosRuntime.services()` (`jCustos-dx`), CWE-694, CWE-863 | Every policy and resource resolver of `.policies(...)` in force after `install()` is listed with its implementation class, the source `bootstrap-policy:<name>` or `bootstrap-resolver:<resourceType>` (new `ServiceSource.POLICY` and `RESOURCE_RESOLVER`). Until now only external registries appeared, so the report did not say which rule decides a name. A colliding second registration - refused since SL024 as `policies/duplicate-policy` / `policies/duplicate-resource-resolver` - is not listed; the same instance installed again is listed once. |
| `PolicyBootstrap`, `applyPolicyConfiguration` | Javadoc names the new report entries. The duplicate detection, the refusal in `STRICT` and `PRODUCTION`, and the deliberate exchange through `InMemoryPolicyRegistry.replace(...)` are those of SL024 (decisions SL024-D1, SL024-D2); a `PolicyBootstrap.replace(...)` is not added. A `JCustosBootstrapExtension` cannot register policies, so the cross-extension case of the finding is the "already held in the active registry" case. |
| Tests | `PolicyBootstrapTest`: policies and resolver in force are listed once with their implementation; a colliding second policy is not listed; a re-installed instance is listed once. `ServiceSourceTest` with the two new sources. |

### An overload the proxybuilder base processor merges stops the wrapper from being written (SL125, follows SC021-D3, decision SL125-D1)

| Area | Change |
|---|---|
| `SecuredAnnotationProcessor` (`jCustos-processor`), CWE-862, CWE-697 | Before the wrapper source is created, the methods actually generated are compared with every public, overridable method of the type closure (erased signatures). An overload the base processor drops - its duplicate detection compares printed parameter types, so `<T extends Number> T pick(T)` and `<T extends CharSequence> T pick(T)` look alike - is `processing/method-not-wrapped`, and no `<Type>Secured` is written at all; since SC021 the error came after the wrapper had been written. Covers a colliding overload in a superclass and an unannotated overload, which deny-by-default cannot reach when it is not overridden. |
| Javadoc of `notWrappedBecause` | No longer claims to mirror the whole base filter: the duplicate detection is not mirrored, the coverage check compares the generated methods. |
| Not changed (SL125-D1, option b) | The wrapper index keeps method names; a signature-based index is planned with the DX reader of SC021-D1. The root cause lies in proxybuilder 00.11.01 (`MethodIdentifier`); the `proxyBuilderVersion` of `@GeneratedByProxyBuilder`, set by the base processor, was `00.11.00` up to SL122 and now names the real version, as the index already did (see SL122 below). |
| Tests | `SecuredLateMemberProcessorTest`: the sibling overloads fail with one `processing/method-not-wrapped` and leave no `PickerSecured.java`; an overload in a superclass and an unannotated overload fail alike; overloads with distinct parameter types (`pick(Integer)`, `pick(String)`) compile, both are overridden by the wrapper and both refuse an anonymous caller with `AccessDeniedException`. |

### Generated wrappers are reproducible: no time stamp, the real proxybuilder version (SL122, decision SL122-D1)

| Area | Change |
|---|---|
| `SecuredAnnotationProcessor` (`jCustos-processor`), CWE-1104, behaviour change | The run-time retained `@GeneratedByProxyBuilder` marker the proxybuilder base processor puts on every wrapper is rewritten before the wrapper is written: `date` is left out (the element's default `""`), and `proxyBuilderVersion` names the version of the base processor read from the Maven metadata of its jar - the value the wrapper index already carried - instead of the literal `00.11.00` of `proxybuilder-annotations` 00.11.01. `processor`, `sourceClass` and `comments` are unchanged. Up to 00.86.00 every compilation wrote its wall-clock time into each wrapper class file, so no two builds of a jar with `@Secured` classes were alike and a rebuild could not confirm the classes that carry the checks. No processor option for a date (SL122-D1). |
| `scripts/gate.sh` | The optional stage `reproducibility` compares `demo-standalone`, a module whose jar carries generated wrappers, next to the libraries, so a time stamp returning to the wrappers fails the stage. |
| Documentation | Class Javadoc of `SecuredAnnotationProcessor`; `docs/security/release-verification.md` ("Rebuilding a release"). |
| Not in this release | The root cause lies in `com.svenruppert:proxybuilder` (`BasicAnnotationProcessor.createAnnotationSpecGenerated`, `ProxyBuilderVersion.VERSION`); the fix there is a separate upstream change, after which the rewrite stays as a safeguard. |
| Tests | `SecuredWrapperReproducibilityTest` (2, real `javac`): a fixture compiled twice into two output directories more than a second apart gives byte-identical wrapper sources and class files (SHA-256); the marker of the loaded wrapper has an empty `date()` and the `proxyBuilderVersion` of the POM. Both fail without the rewrite. |

### `.storeBacked(null)` is reported as `sessions/missing-store` (SL126, decision SL126-D1)

| Area | Change |
|---|---|
| `SessionState`, `applySessionConfiguration` (`jCustos-dx`), CWE-636, CWE-613 | `.sessions(s -> s.storeBacked(null))` is recorded as requested and reported as the ERROR `sessions/missing-store` (".storeBacked(null) is not a valid session configuration."), and `STRICT` refuses the start. Until now a `null` store counted as no selection at all and passed every mode, while neither `RestSessionRevocation` nor `VaadinSessionRevocation` received a store - the revocation check of JS-SEC-131 stayed unwired without a word. A `null` store next to `.policy(...)` or `.securityVersion(...)` is reported too. |
| Only the store is skipped (decision SL126-D1) | `PRODUCTION`, `COMMUNITY_DEFAULTS` and `DEVELOPMENT` start despite the ERROR. There a custom `.policy(...)`, the `JCustosVersionStore` of `.securityVersion(...)` (security-version drift detection) and the `.subjectIdResolver(...)` of the same configuration are still wired, as in 00.86, so the application does not fall back to the resolver default policy or lose drift detection. A `.timeout(...)` next to `.storeBacked(null)` without a policy has nothing to be composed into, as in 00.86, and gives a single `sessions/missing-store`. |
| `SessionBootstrap.storeBacked(SessionStore)`, `SessionBootstrapImpl` | Javadoc states the finding and what is still wired. |
| Tests | `SessionBootstrapTest`: `STRICT` throws; `PRODUCTION` with `.storeBacked(null).timeout(...)` reports exactly one ERROR and composes neither store nor policy (Vaadin and REST kinds); in `PRODUCTION`, `COMMUNITY_DEFAULTS` and `DEVELOPMENT` a `null` store next to a policy, a version store and a subject id resolver is reported once while all three stay wired and no store is listed; a `null` store next to a version store alone is reported and the version store is set; a real store and an empty `.sessions(s -> {})` are no finding. `RestSessionRevocationBootstrapTest`: through `RestSecurity.bootstrap()`, `PRODUCTION` reports the ERROR and wires no `RestSessionRevocation`, a policy next to the `null` store stays in force, `STRICT` refuses. |

### The `.timeout(...)` session policy resolves the audit service per event (SL127, follows JS-SEC-080)

| Area | Change |
|---|---|
| `AbstractJCustosBootstrap.buildTimeoutSessionPolicy` (`jCustos-dx`), CWE-778 | The `TimeoutSessionPolicy` built for `.timeout(...)` / `.absoluteLifetime(...)` no longer captures the audit service found at `install()` - or a private `NoopJCustosAuditService` when none was visible. It resolves `JCustosServiceResolver.securityAuditService()` on every event, like `TimeoutSessionPolicy.secureDefault(...)`. An audit service set or replaced after `install()` (a hash-chain wrapper, a store opened late) now receives `SessionCreated`, `SessionExpired` and `SessionInvalidated`; a missing one is announced by the resolver. With `.audit(...)` in the same bootstrap nothing changes. |
| Tests | `SessionBootstrapTest`: an audit service set after `install()` receives `SessionCreated`, a second one replacing it receives the next event and the first none; `.audit(...)` unchanged; the built policy and the resolver default publish the same events. |

### `StandaloneLoginFlow.logout()` reaches the `LogoutService` and is audited (SL178)

| Area | Change |
|---|---|
| `StandaloneLoginFlow.logout()` (`jCustos-standalone`), CWE-778 | With a bound subject the flow calls the registered `LogoutService` with `LogoutScope.CurrentSession` - the service the bootstrap requires in `STRICT` and `PRODUCTION` (`logout/missing-service`) - so its `LogoutListener`s run and `LogoutPerformed` is published. Without a service the flow publishes `LogoutPerformed` itself. A service that throws is logged with its class as `standalone/logout-service-failed` (new constant `LOGOUT_SERVICE_FAILED`, experimental), and the flow publishes `LogoutIncomplete` (the failed service counts as one failed listener), so the audit trail shows that the teardown may be incomplete. In every case the subject binding and the token slot are cleared afterwards - also when reading the bound subject throws (logged as `standalone/logout-subject-lookup-failed`, new constant `LOGOUT_SUBJECT_LOOKUP_FAILED`, experimental, and treated as no bound subject) and the token slot also when removing the binding throws. Without a bound subject nothing is called or audited, so a second `logout()` writes no second event. Until now the flow bypassed the service: no listener ran and no logout was audited, while the report named the service as configured. |
| README, `FEATURES.md`, standalone demos, skill templates | README describes the new flow; `FEATURES.md` names `StandaloneLoginFlow` as a source of `LogoutPerformed`; the four standalone demos and the `Main.java.tmpl` templates of the `jcustos-standalone` and `jcustos-standalone-persistence` skills note what `loginFlow.logout()` triggers. |
| Tests | `StandaloneLoginFlowLogoutAuditTest` (new): with a `SubjectClearingLogoutService` one `LogoutPerformed` (subject, `CurrentSession`), the listener once, store and token slot empty; without a service the flow's own event; no event without a login and none for a second logout; a throwing service leaves no binding and no token and is audited as `LogoutIncomplete`, not as `LogoutPerformed`; a `SubjectStore` whose lookup throws still has its binding removed and the token slot cleared. `StandaloneLogoutAuditBootstrapTest` (new, `jCustos-dx-standalone`): through `StandaloneSecurity.bootstrap().logout(...)`, login and `loginFlow.logout()` give one `LoginSucceeded`, one `LogoutPerformed` and one listener call. Demo tests: `DemoAppCliTest` and `DemoStandaloneJCustosTest` (`demo-standalone`), `StandaloneSkillDemoTest` (`demo-jcustos-standalone`) and `StandaloneSetupTest` (`demo-jcustos-standalone-hardening`, `demo-jcustos-standalone-persistence`) check that the audit contains `LogoutPerformed` after `loginFlow.logout()`. |

### A denied navigation is answered with 403 by the configured or the starter's access-denied view (SL209, decision SL209-D1)

| Area | Change |
|---|---|
| `JCustosAccessDeniedView` (`jCustos-vaadin-starter`, new, experimental, CWE-684, CWE-209, CWE-778) | The error view for `SecurityException`, the exception the authorisation listener reroutes a denied navigation with. Until 00.87.00 jCustos registered none, so the error view for `java.lang.Exception` answered every denial - Vaadin's `InternalServerError` or, since SL213, `JCustosInternalErrorView` - with status 500 and an ERROR line; a signed-in visitor could fill the error log and the 500 statistics at will by opening a route he may not see. The new view answers 403, shows the text of `jcustos.error.access-denied` (fallback "You do not have access to this page.") and nothing of the exception, and logs one WARN line without the exception and the location; the listener has audited the denial already. It carries Vaadin's default-handler marker, no restriction and no layout. `install(ServiceInitEvent, boolean)` returns a `Result` with the codes `starter/access-denied-view-routes-absent`, `starter/access-denied-view-own-view`, `vaadin/error-view-conflict`, `starter/access-denied-view-not-wanted` and `starter/access-denied-view-registration-failed`. |
| `VaadinJCustosServiceInit` (`jCustos-vaadin-starter`), behaviour change | New part `Part.ACCESS_DENIED_VIEW`: `VaadinJCustosStarter.serviceInit(...)` registers the view of `.errorView(...)` for `SecurityException`, or `JCustosAccessDeniedView` when none is configured. An error view of the application for `SecurityException` is kept; if it differs from the configured one, the start log says `vaadin/error-view-conflict`. `Options` gains the component `accessDeniedView` and `withoutAccessDeniedView()` (a configured view is registered all the same); the former constructors remain and keep the view. |
| `VaadinJCustosBootstrap.errorView(Class)` (`jCustos-dx-vaadin`), behaviour change | The class must be a non-abstract `Component` implementing `HasErrorParameter<SecurityException>`; another class is refused with `IllegalArgumentException` when the option is set. Until 00.87.00 the value was published to `VaadinRouteContext`, listed as the service `bootstrap-error-view` and never read. A restricted configured view is reported as `vaadin/error-view-restricted` (SB62) although the starter registers it only after `install()`. |
| `VaadinRouteContext` (`jCustos-dx-vaadin`) | `publishErrorView` checks the class the same way; new `requireSecurityErrorView(Class)` (experimental). `publishAfterLoginRoute`, `publishPasswordResetRoute`, `afterLoginRoute()` and `passwordResetRoute()` are deprecated for removal. The Javadoc no longer claims that the starter reads the after-login route. |
| `VaadinJCustosBootstrap.afterLoginRoute(String)`, `passwordResetRoute(String)`, deprecated for removal | Nothing in jCustos reads the two routes (decision SL209-D1, option b: no new redirect logic, and `LoginView` in `jCustos-vaadin` cannot read a holder of `jCustos-dx-vaadin`). They are no longer listed among the services (`bootstrap-after-login=...`, `bootstrap-password-reset=...`); `install()` reports `vaadin/route-hint-not-consumed` instead - WARNING, ERROR in `STRICT`. The value is still published for application code that reads it. |
| Documentation | `docs/dx/5-minute-setup-vaadin.md`: the part table and the section "Denied navigation". |
| Tests | `JCustosAccessDeniedViewBrowserlessTest` (5, new; browserless service with a real router, `InternalServerError` among the error routes, the real `AuthorizationListener`, a real bootstrap and a subject with the role `USER` on a route that requires `ADMIN`): the view of `.errorView(...)` is shown; without one `JCustosAccessDeniedView` with its text, no exception text, a WARN and no ERROR line, status 403; with `withoutAccessDeniedView()` the denial ends in `JCustosInternalErrorView` as before (control); an error view of the application is kept, with `vaadin/error-view-conflict` for a different configured one. `VaadinJCustosBootstrapTest`: both route hints are reported and not listed, `STRICT` refuses them, `.errorView(...)` refuses a non-view, an error view for `Exception`, an abstract view and a plain class, a restricted configured view is reported. `VaadinJCustosServiceInitTest`: the part, `withoutAccessDeniedView()`, the former `Options` constructors. The holder tests use real access-denied views. |

### Every bootstrap finding is logged, also when the application discards the runtime (SL215)

| Area | Change |
|---|---|
| `AbstractJCustosBootstrap.installAtomically` (`jCustos-dx`; Vaadin, REST and standalone), behaviour change, CWE-778, CWE-1188 | `install()` logs each finding on the level of its severity - ERROR as `error`, WARNING as `warn`, INFO as `debug` - as `jCustos bootstrap (<mode>) [<severity>] <code>: <message> Fix: <fix>`, then one summary line at INFO (`JCustosRuntime.summary()`). A start refused with `JCustosBootstrapException` logs its findings and `jCustos bootstrap (<mode>): start refused | ...` at ERROR before the exception leaves `install()`, so the reason is in the log also when the exception is swallowed. Until 00.87.00 the findings reached only the returned `JCustosRuntime`; in `PRODUCTION`, which starts with errors by contract, an application that discarded the runtime - as the Javadoc example of `VaadinJCustosStarter.serviceInit(...)` did - started without a single line about them. `bootstrap/mode-defaulted` (SL120) is logged once, with the others. New protected `logFindings(List, JCustosBootstrapMode)` and the constant `FINDINGS_LOG_PREFIX`. |
| `JCustosBootstrapMode`, `ProductionDefaults`, `VaadinJCustosStarter` Javadoc | State that the findings are always logged; the `serviceInit` example keeps the runtime and evaluates it. |
| Documentation | `docs/dx/5-minute-setup-vaadin.md`: the bootstrap example no longer logs `runtime.log()` itself and evaluates the health instead. |
| Tests | `VaadinBootstrapFindingsLogTest` (4, new; real bootstrap, slf4j-simple output on `System.err`): in `PRODUCTION` with the session inventory without a requirement and without a logout service `install()` returns, and each ERROR finding (`session-management-view-without-requirement`, `logout/missing-service`, ...) is exactly one ERROR line, plus one summary line; in `STRICT` the ERROR lines and the refusal line are logged before the exception; in `DEVELOPMENT` the same finding is a WARN line; the starter Javadoc example keeps the runtime. `StandaloneBootstrapFindingsLogTest` and `RestBootstrapFindingsLogTest` (2 each, new): the same for the two other adapters. |

### The standalone diagnostics report the login throttling in force (SL173)

| Area | Change |
|---|---|
| `StandaloneDiagnosticContributor` (`jCustos-dx-standalone`), behaviour change, CWE-392, CWE-684 | `JCustosDiagnostics.inspect()` no longer lists `MissingRecommendedService(LoginAttemptPolicy)` when no policy is registered through `META-INF/services`: since 00.84.00 (JS-SEC-124) the resolver throttles with an `InMemoryLoginAttemptPolicy` in that case, and the entry - whose hint `.loginAttemptPolicy(...)` could not remove it - was a permanent false alarm. Instead the contributor reports the `ServiceWarning` `bruteforce/noop-policy` (the code of the bootstrap report) when the effective policy is `NoopLoginAttemptPolicy`, registered through `META-INF/services` or set through `.bruteForce(...)` / `JCustosServiceResolver.setLoginAttemptPolicy(...)`; until now that state passed `inspect()` without a word. Several registrations are reported as `ambiguous-login-attempt-policy` instead of a contributor failure. |
| `JCustosContext.isLoginThrottlingDisabled()` / `JCustosServiceResolver.isLoginThrottlingDisabled()` (`jCustos-core`) | While no policy is held, a registration is judged by its type (`ServiceLoader.Provider#type()`) and no longer instantiated, so the diagnostics run stays free of constructor side effects as `JCustosDiagnostics` promises. A provider in a named module that declares a public static `provider()` factory is the exception: its type is the class declaring the factory, so it is still instantiated, and a factory returning a `NoopLoginAttemptPolicy` is still reported. Two registrations still throw `IllegalStateException`, naming both. |
| Tests | `StandaloneDiagnosticContributorTest` (real `ServiceLoader` over a temporary `META-INF/services` directory as context class loader): nothing registered gives neither entry nor warning; a Noop service file, a Noop through the bootstrap and a Noop through the resolver give one warning each; a throttling policy through `.bruteForce(...)` gives none, also over a Noop registration; a registered policy whose constructor counts is never instantiated; two registrations are `ambiguous-login-attempt-policy`. `LoginThrottlingDisabledLookupTest` (`jCustos-core`) holds the type-only lookup and the recognition of a `provider()` factory in a named module (`java.base`'s `SelectorProvider`), which a class-path class with such a method is not. |

### Holder conflicts of the standalone bootstrap are findings (SL174, decision SL174-D1)

| Area | Change |
|---|---|
| `StandaloneSecurity.bootstrap().install()` (`jCustos-dx-standalone`), behaviour change, CWE-665 | A strategy for `.threadPropagation(...)` or a configuration for `.interactiveLogin(...)` that differs from the one the process-global `StandaloneThreadPropagationContext` or `StandaloneInteractiveLoginContext` already holds from an earlier bootstrap in the JVM is checked before anything is published into the holders and reported as `standalone/thread-propagation-conflict` or `standalone/interactive-login-conflict` - an ERROR in every mode. The start is refused in every mode with `JCustosBootstrapException` carrying the findings (decision SL174-D1, option a, like ER32-D1); the value already held stays in force, and the rollback of SL119 puts back everything else. Until 00.87.00 the second start failed inside `publish(...)` with a bare `IllegalStateException` without findings. An equal strategy or configuration is still idempotent. The rollback of a refused `STRICT` start itself has been in place since SL119. |
| Tests | `StandaloneHolderConflictTest` (new; real stores and holders): a refused `STRICT` start with a shared `InMemorySubjectStore`, `denyByDefault(true)` and `inheritOnSubmit()` reports `standalone/thread-propagation-with-shared-store` and leaves authentication, deny-by-default, both holders and the subject store as they were; a corrected second start succeeds; a different strategy after a first `none()` start is `standalone/thread-propagation-conflict` in every mode and keeps the first strategy; a different interactive-login configuration is `standalone/interactive-login-conflict`; an equal strategy is no conflict; `DEVELOPMENT` installs the shared-store combination with a WARNING. |

### `SecuredProxy.wrap` refuses restrictions it would not enforce (SL175)

| Area | Change |
|---|---|
| `SecuredProxy.wrap(Class, Object)` (`jCustos-standalone`), behaviour change, CWE-862 | The proxy checks every call against the interface method and the interface, never against the delegate. A `@RequiresRole`, `@RequiresPermission` or other `@JCustosAnnotation` restriction on the implementation class, one of its superclasses, an implementing method, or another interface of the delegate - a sub-interface of the wrapped interface restricted class-level, or a restricted default method of such a sub-interface that supplies the body - was skipped without a word, and without deny-by-default the method was open to every caller. `wrap` now compares, for every interface method, the restriction the delegate side declares for it - the method's own, otherwise the one of each delegate-side class and of each other interface that has the method as a member - with the one the proxy enforces, and refuses the delegate with `IllegalArgumentException` naming the class or interface, the method and the annotation - the run-time counterpart of `processing/unenforceable-security-annotation` of the `@Secured` processor. A delegate that repeats the interface's restrictions, class-level and per method, is allowed; a lambda, a hidden or synthetic class and a JDK dynamic proxy are not examined. A `null` delegate is refused with `NullPointerException` when the proxy is built instead of at the first call. |
| `JCustosAnnotationScanner.scanOwn(AnnotatedElement)` (`jCustos-core`, new, experimental) | The restriction an element declares itself, directly or composed, without anything it inherits. |
| README | The `SecuredProxy` section states that the interface method and the interface are scanned, not the implementation, and that restrictions on the delegate are refused. |
| Tests | `SecuredTest` (`jCustos-standalone`): a class-level restriction on the delegate, one on the implementing method only, one inherited from a delegate superclass, a different one than on the interface, a class-level restriction on a sub-interface the delegate implements and a restricted default method of a sub-interface that runs for the delegate are refused at `wrap`; the same restriction on both sides is wrapped and denies an anonymous call; a delegate that mirrors an interface with a class-level `USER` and a method-level `ADMIN` is wrapped and enforces both, while a mirror that misses the method-level `ADMIN` is refused for that method only; the restriction of an unrelated interface of the delegate does not count for the wrapped methods; a lambda and an annotation-free delegate are unaffected; deny-by-default still refuses an unannotated method. `JCustosAnnotationScannerTest`: `scanOwn` ignores inherited restrictions. |

### Failing audit services of the standalone login and the audit tee are reported (SL176, follows ER33)

| Area | Change |
|---|---|
| `StandaloneLoginFlow` (`jCustos-standalone`), CWE-778, CWE-755 | `LoginSucceeded`, the `LoginFailed` of a lockout while the attempt was in flight, `LogoutPerformed` and `LogoutIncomplete` go through a `SafeAuditPublisher`. A `RuntimeException` of the audit service still does not change the login or logout result, but is counted and logged on WARN as `audit/sink-failure` with the event type and the exception class - no event field, no user name, no exception message. Until 00.87.00 it was dropped without a trace. |
| `TeeingJCustosAuditService` (`jCustos-dx`, internal), CWE-778 | The tee the bootstrap builds for a store-backed service with sink-only siblings publishes to the primary and to each sibling through its own `SafeAuditPublisher`; a failing service is logged as `audit/sink-failure` naming its class, and the remaining services still receive the event. |
| Tests | `StandaloneLoginFlowTest`: a real audit service that throws `IllegalStateException("secret-detail")` leaves the login successful and the subject bound, and produces exactly one WARN line with `LoginSucceeded` and the exception class but neither the user name nor the message; the same for the `LoginFailed` of a lockout in flight. `TeeingJCustosAuditServiceTest` (new, `jCustos-dx`): a throwing primary and a throwing sibling give one line each, the healthy sibling (`RingBufferAuditSink` behind `CompositeAuditService`) keeps the event, nothing propagates. |

### A successful standalone login clears the token of the previous subject (SL177)

| Area | Change |
|---|---|
| `StandaloneLoginFlow.login(...)` (`jCustos-standalone`), CWE-441, CWE-613 | On the success path the flow clears the token credential slot of the thread before it binds the new subject, as `logout()` already did. A second successful login on the same thread without a logout in between - another user taking over a CLI process, or a line-protocol server reusing the thread for the next connection - no longer forwards the previous user's bearer token through `@PropagateToken` or `PropagatingProxy` on behalf of the new one. A rejected, locked-out (also locked while in flight), deferred or unverifiable login leaves subject and slot unchanged. |
| Javadoc | `StandaloneLoginFlow.bindToken(...)` states the lifetime of the binding (until the next successful login or logout on the thread; bind after `login(...)`); `ThreadLocalTokenCredentialStore` and `TokenCredentialStore` say that the standalone slot is cleared on every successful login and on logout. |
| Tests | `StandaloneLoginFlowRebindTest` (new): with the real `ThreadLocalTokenCredentialStore`, `InMemoryLoginAttemptPolicy` and an in-memory user table, `login(alice)`, `bindToken`, `login(bob)` leaves the slot empty and `bob` bound; a rejected, a locked-out, a locked-in-flight and an unverifiable login of `bob` keep `alice` and her token; with only the SPI-discovered store the login runs through and clears it. End to end, a JDK `HttpServer` on loopback behind a real `PropagatingProxy` sees alice's token, then no `Authorization` header after bob's login, then bob's token after `bindToken(bob)`. Three of the cases fail without the fix. |

### A logout ends subject bindings on every thread; `SubjectBinding` for pooled workers (SL179, decision SL179-D1)

| Area | Change |
|---|---|
| `SubjectBinding` (`jCustos-standalone`, new, experimental), CWE-613, CWE-226 | `runAs(subject, type, runnable)`, `callAs(subject, type, callable)` and `wrap(subject, type, runnable)` bind a subject for the duration of a task and, in a `finally` block - also when the task throws - restore the thread's previous binding or remove the subject. With the per-thread `ThreadLocalTokenCredentialStore` the token slot is empty during a task that runs as another subject and is restored afterwards. A logout during the task leaves the thread without subject and token. A store that all threads share is not written (`standalone/subject-binding-shared-store`, logged once per process). The building block for handing work to a pooled thread without the DX thread propagation. |
| `ThreadLocalSubjectStore` (`jCustos-standalone`), CWE-613 | Every binding remembers the logout epoch of the store; `currentSubject(...)` ignores a binding of an earlier epoch. The new `invalidateAll()` starts a new epoch, and `StandaloneLoginFlow.logout()` calls it when `logoutEndsEveryThread()` is `true` - the default. A subject a task left bound on a pooled worker is therefore no longer seen after the user logged out on another thread; a later task without a binding of its own is refused instead of running as the logged-out user. `ThreadLocalSubjectStore.perThreadLogout()` (new, experimental) keeps the earlier per-thread logout for applications that sign in a different user on each thread. |
| README section 4, `FEATURES.md`, Javadoc | README section 4 and the Javadoc of `ThreadLocalSubjectStore` name `SubjectBinding` as the way without the DX wrapper, require `deleteCurrentSubject` in a `finally` block for a hand-made binding, and describe the logout across threads and the opt-out. |
| Tests | `SubjectBindingTest` (new): `wrap` binds for the task only and the next task on the same worker sees no subject, also after a task that throws; an existing binding is restored; `callAs` returns and passes a checked exception on; the token slot belongs to the subject; a logout during the task restores nothing; a shared store is not written; a binding left on the worker by a bare `setCurrentSubject` is gone after `flow.logout()` on the main thread and a `@RequiresRole("ADMIN")` call through `SecuredProxy` on the worker is refused; `perThreadLogout()` keeps the other thread's binding; `invalidateAll()` ends earlier bindings only; README section 4 and the Javadoc carry the cleanup and the helper. |

### `@WithJCustosSubject` is found on enclosing classes and superclasses (SL180)

| Area | Change |
|---|---|
| `JCustosTestExtension`, `WithJCustosSubject` (`jCustos-test`), CWE-440 | The extension searches the test method first (a composed annotation that carries `@WithJCustosSubject` counts), then the test class with its superclasses and interfaces, then the enclosing classes of a `@Nested` class from the innermost to the outermost (`AnnotationSupport.findAnnotation`). `WithJCustosSubject` is `@Inherited` and may annotate a composed annotation (`ElementType.ANNOTATION_TYPE`). Until now a class-level annotation on an enclosing class or an abstract base class was not seen, the test ran without a subject, and a negative check such as `assertThrows(AccessDeniedException.class, ...)` passed for the wrong reason. Without any annotation the extension logs `test/no-subject-declared` on DEBUG (new constant `NO_SUBJECT_DECLARED`, experimental). |
| Tests | `WithJCustosSubjectHierarchyTest` (new): scenarios run through the real Jupiter engine (`EngineTestKit`) - a `@Nested` class of an annotated class and a subclass of an annotated abstract base run as the declared subject and are refused an admin operation for the missing role, not for a missing subject; a method annotation in a `@Nested` class wins; in a doubly nested class the innermost annotated level wins and without one the outermost applies; a composed annotation is honoured; a class without annotation stays anonymous and nothing is bound after the test. Five of the six fail against the previous extension. |

### API-key issue and revocation are audited, `GET /api/admin/api-keys` lists the keys (SL073, decisions SL073-D1 and SL073-D2)

| Area | Change |
|---|---|
| `ApiKeyIssued`, `ApiKeyRevoked` (`jCustos-core`, new, experimental), CWE-778 | Two new records of the sealed `AuditEvent` hierarchy. `ApiKeyIssued` carries tenant, subject, issuing account, key name, the scopes (sorted, space-separated), the expiry and the first eight characters of the key hash (`KEY_HASH_PREFIX_LENGTH`, `hashPrefixOf(...)`); the constructor cuts a longer value to that prefix, so the full hash - the store's lookup key - never reaches an audit log. `ApiKeyRevoked` carries subject, the account behind the revocation, key name, hash prefix and a `Reason` (`MANUAL`, `SUBJECT_REMOVED`, `ISSUER_RIGHTS_LOST`, `ACCOUNT_SHUT`, `MINT_RACE`). `AuditEventFields` projects both (subject, `by`), so `LoggingAuditSink` writes a line and `AuditQuery.forSubject` finds them; `RingBufferAuditSink` counts both as privileged, so ordinary traffic cannot push them out. |
| `demo-rest` (CWE-778, CWE-1053) | `POST /api/admin/api-keys` publishes `ApiKeyIssued` as soon as the key is stored, before the post-save re-check, so every `ApiKeyRevoked` in the trail follows the issue of its key: a key the re-check revokes is published as `ApiKeyRevoked` `MINT_RACE` (the request still answers `409`), a key a concurrent deletion or demotion revoked first carries that change's reason. `POST /api/admin/api-keys/revoke` publishes `ApiKeyRevoked` `MANUAL` with the caller only when the call actually revoked the key - a repeated call stays `200` and publishes nothing. Deleting or demoting an account and shutting an account publish one `ApiKeyRevoked` per key revoked (`SUBJECT_REMOVED`, `ISSUER_RIGHTS_LOST`, `ACCOUNT_SHUT`). The events go through `SafeAuditPublisher`: a failing sink never changes the answer or stops a revocation. New `GET /api/admin/api-keys` (`admin:roles`) lists name, subject, scopes, creation, last use, expiry, revocation, issuing account and `keyHash` - never the plain key; expired keys are purged first, and the housekeeping thread purges them every five minutes as well. The listing walks `DemoApiKeyIndex`, whose entry is registered before the key is saved (SB32): a listing that runs in between skips the key and keeps its entry, and entries leave the index only once the expiry recorded with them has passed (`DemoApiKeyIndex.purgeExpired`, run with the store's purge). Otherwise a listing racing a mint would leave a key that is never listed and that the deletion or demotion of its issuer no longer revokes. `GET /api/audit` renders both events; the audit views of `demo-vaadin` and `demo-vaadin-rest-client` show them. |
| Tests | `ApiKeyLifecycleEventsTest` (new, `jCustos-core`): both records are permitted subclasses; the prefix is the first eight characters, a full hash is cut to it and a blank prefix or tenant is refused; the audit line names subject, key name, prefix, scopes, expiry and issuer but not the full hash; the revocation line carries its reason; both are privileged in the ring buffer and found by subject. `DemoApiKeyLifecycleAuditTest` (new, `demo-rest`, real server on loopback): an issued key is exactly one `ApiKeyIssued` without plain key or full hash; the listing shows the key with its issuer and without its plain value, `403` for an editor, `405` for another method; a manual revocation is one `ApiKeyRevoked` `MANUAL` and a repeated call adds none; deleting the issuing administrator revokes each of its keys with `ISSUER_RIGHTS_LOST` and the listing shows them revoked; a listing between the registration of a key in the index and its save keeps the entry, the key is listed once saved and is revoked with `ISSUER_RIGHTS_LOST` when its issuer is deleted; the index drops an entry only once its recorded expiry has passed, never one without expiry. `AuditEventFieldsTest` covers the two new records. |

### demo-rest starts `STRICT` with deny-by-default and enumerated handlers (SL074, decisions SL074-D1 and SL074-D2)

| Area | Change |
|---|---|
| `DemoRestServer` (`demo-rest`), CWE-862, CWE-1188, behaviour change | The bootstrap now runs in `STRICT` mode (`DEFAULT_BOOTSTRAP_MODE`, new, experimental) with `.denyByDefault(true)`, a `DemoAuthenticationService` and a `DemoAuthorizationService` over the demo's user store and role mapping, the REST adapter's `ThreadLocalTokenCredentialStore` named explicitly (a classpath with a second adapter no longer leaves it unset, `propagation/credential-store-ambiguous`), and `.discoverHandlers(new ClassScanningRestHandlerDiscovery(DemoHandlers.class, DemoBootstrapHandlers.class))`. A public handler method without a restriction or `@PublicRoute` is the ERROR `deny-by-default/unannotated-handler` and refuses the start. Until 00.86.00 the demo started in `DEVELOPMENT` mode without a handler list, so the check never ran and the example scaffolds copy showed the lenient wiring. `-Djcustos.demo.rest.bootstrap-mode` (`BOOTSTRAP_MODE_PROPERTY`, new, experimental) chooses another mode; an unknown value refuses the start, `DEVELOPMENT` logs a warning. |
| `DemoHandlers`, `DemoBootstrapHandlers` | The eight routes anybody may call (`login`, `jwtDemo`, the two password-reset routes, refresh-token rotation and revocation, bootstrap status and initial administrator) carry `@PublicRoute`. The four routes the router authenticates without a permission (`me`, `operations`, `logout`, `issueTokenPair`) carry `@PublicRoute` as well; the router keeps checking the sign-in (`RestAuthenticationFilter.requireAuthenticated`). Three helper methods that were public only by accident are package-private now. |
| Tests | `DemoDenyByDefaultStartupTest` (new): the default start is `STRICT`, has no ERROR finding and switches deny-by-default on; an extra handler class with one unprotected method refuses the start with `JCustosBootstrapException` naming the method; the same unannotated method, routed through the authorisation filter without being enumerated (`DemoHttpRouter.AdditionalRoute`, package-private test seam), answers `401` to an anonymous `HttpClient` call and `403` to `viewer` and to `admin`, and never runs; no shipped handler is open by omission and exactly the twelve routes above are declared public; the mode property parses blank, known and unknown values. The whole `demo-rest` suite runs under the strict start. In `demo-vaadin-rest-client`, whose tests embed the backend in the Vaadin JVM, `BackendSessionTestSupport.startBackend()` wipes the process-global resolver after the start, as between two tests. |

### The demo CLI asks for the login password on its own prompt (SL075)

| Area | Change |
|---|---|
| `CliCommandLoop` (`demo-rest`), CWE-549, CWE-214, behaviour change | `login <username>` asks for the password through `Console.readPassword` without echo, or - without a console - reads it from the next line after the "(input will be visible)" warning on the prompt stream. The password no longer travels on the command line, so it is neither echoed nor kept in a terminal history, and it may contain spaces. The former form `login <username> <password>` prints `LOGIN_USAGE` (new, experimental) and sends no request. The password array is cleared after the request. README and `docs/v00.50.00/demo-rest.md` show the new form. |
| Tests | `CliLoginPasswordPromptTest` (new, real server on loopback): `login viewer` with the password on the next line signs in and warns on the prompt stream; the old form prints the usage and sends no request (counted by a loopback JDK `HttpServer`); a password with spaces signs in; the help names `login <username>` without a password argument. |

### The last administrator of demo-rest cannot be deleted or demoted (SL076)

| Area | Change |
|---|---|
| `DemoUserStore` (`demo-rest`), CWE-269 (context CWE-841), API change | `deleteUser(String)` now returns `Result<DemoUser, DemoUserStoreError>` and `setRole(String, DemoRole)` returns `Result<RoleChange, DemoUserStoreError>` (both experimental); `DemoUserStoreError` (new) is `UNKNOWN_USER` or `LAST_ADMINISTRATOR`, `RoleChange` (new) carries the account and whether the role changed. The check that another `ROLE_ADMIN` remains runs under the store's monitor together with the change, so two administrators removing each other at once cannot both succeed. A refused change publishes no audit event. |
| `DemoHandlers` (`demo-rest`) | `DELETE /api/admin/users/{name}` and `PUT /api/admin/users/{name}` answer `409` with a plain-text reason when the account is the last administrator - before any security-version bump, key revocation or document removal, so the caller's token stays valid. The body is plain text like every other refusal of the demo, not the JSON form `{"error":"..."}` the finding suggested. Until now the last administrator could delete or demote itself and the instance was left without anybody holding `admin:roles`. |
| Tests | `DemoLastAdministratorTest` (new, real server per test): the only administrator gets `409` for deletion and demotion and keeps role and token; with two administrators the first change succeeds and the change of the remaining one is `409`; an API key with `admin:roles` cannot remove the last administrator either; two administrators deleting each other in parallel leave at least one. `DemoUserStoreLastAdministratorTest` (new): the store refuses with `LAST_ADMINISTRATOR` and publishes neither `UserDeleted` nor `RoleRevoked`; unknown names are `UNKNOWN_USER`; an unchanged role is a success without change; accounts without `ROLE_ADMIN` are never held back. |

### demo-rest checks Host, Origin and Content-Type of every request (SL077, decisions SL077-D1 and SL077-D2)

| Area | Change |
|---|---|
| `DemoHttpRouter` (`demo-rest`), CWE-350, CWE-352, CWE-1385, behaviour change | The loopback binding keeps other machines out, but not requests a browser on the same machine sends on behalf of a foreign page. Every request now passes three checks before routing and before any throttle or store is touched. The `Host` header must occur exactly once and name `localhost`, `127.0.0.1` or `[::1]` (any case) with the server's own port - a missing port counts as 80 - or one of the names listed in `-Djcustos.demo.rest.allowed-hosts` (`DemoRestServer.ALLOWED_HOSTS_PROPERTY`, new, experimental; comma-separated, compared with the whole header): any other `Host` is `421`, which closes DNS rebinding. Then the `RestOriginGuard` the bootstrap installs (`.originGuard(RestOriginGuard.sameOrigin())`, new in the demo's wiring; same-origin as fallback for a router built without the bootstrap) refuses a foreign `Origin` or `Sec-Fetch-Site: cross-site` with `403` and audits `AccessDenied` with reason `csrf:origin-mismatch`. Last, a route that reads a body refuses a body without `Content-Type: application/json` (parameters allowed) with `415`, so a cross-site `text/plain` form post - which needs no CORS preflight - never reaches a handler. A `POST` without body may omit the header (decision SL077-D1). Until 00.86.00 a foreign page could lock the seed accounts by `text/plain` logins and probe the bootstrap. |
| `HttpDemoBackendClient` (`demo-vaadin-rest-client`) | `415` maps to `BackendException.Kind.BadRequest`. The client, the CLI and the tests already sent `application/json` with every body and `localhost`/`127.0.0.1` as host. |
| Skill templates | The `jcustos-rest*` scaffolds still teach only the origin guard; extending them with the host check and the `Content-Type` requirement is follow-up work (decision SL077-D2). |
| Tests | `DemoBrowserRequestGuardTest` (new, real server on loopback, raw sockets, a recording JDK proxy around the real login and bootstrap throttles, the store-backed audit service): a foreign `Host` is `421` and the body does not reveal `bootstrapRequired`; a foreign `Origin` is `403` with one `AccessDenied` `csrf:origin-mismatch` and no throttle call; a `text/plain` login is `415`; every public `POST` route refuses foreign host, foreign origin and `text/plain` and a body without `Content-Type`; `127.0.0.1`, `localhost` and `LOCALHOST` with the right port, the own origin and `GET` status keep working; twenty cross-site `text/plain` logins lock nobody out; unit checks of `hostAccepted` (ports, IPv6, repeated header, allowed hosts) and `jsonOrNoBody`. Existing raw-socket tests send `Host` with the port, `DemoTrustedProxiesTest` sends `Content-Type`. |

### demo JSON is parsed with a depth limit; a failing handler still gets an answer (SL079)

| Area | Change |
|---|---|
| `DemoJson` (`demo-rest-shared`), CWE-674, CWE-20, behaviour change | `decodeObject` refuses nesting deeper than `MAX_DEPTH` (32, new, experimental), input longer than `MAX_INPUT_LENGTH` (4 MiB, new, experimental), data after the top-level object, a repeated key and a truncated escape with `IllegalArgumentException`. Until 00.86.00 sixty thousand `[` under the 64 KiB body limit ended the recursive parser in a `StackOverflowError`, and the parser accepted trailing data and let a later duplicate key win. |
| `DemoBootstrapHandlers` (`demo-rest`), CWE-755 | The reservation of the bootstrap throttle is abandoned in a `finally` unless the attempt was reported as success or failure, so an `Error` out of the body handling no longer leaks one of the three attempts of `strictBootstrap`. |
| `DemoHttpRouter` (`demo-rest`), CWE-755, CWE-209 | A `RuntimeException` or an `Error` out of a handler is answered with `500` and logged at WARN with method and the class of the throwable only - never its message; an `Error` is rethrown after the answer. Before, an `Error` left the client without any answer. |
| `HttpDemoBackendClient` (`demo-vaadin-rest-client`) | An answer the decoder refuses is a `BackendException` of kind `ServerError` with message `unreadable_body` instead of an unchecked exception of the parser. |
| Tests | `DemoJsonTest` (new, `demo-rest-shared`): 10 000 nested arrays on the main thread and 60 000 on a virtual thread are an `IllegalArgumentException`, depth 32 is accepted and 33 refused, trailing data, duplicate keys, over-long and malformed input are refused, trailing white space and round trips still work. `DemoNestedJsonTest` (new, `demo-rest`, real server): three nested bootstrap bodies are `400` each and the fourth, well-formed request with the right token still creates the administrator under `strictBootstrap`; nested login bodies are a complete `400` and the server keeps serving; repeated and trailing members are `400`; a handler throwing `StackOverflowError` answers `500`, and the log line names the class but not the message. `HttpDemoBackendClientUserPathTest` covers the client against a loopback JDK `HttpServer` answering 60 000 brackets. |

### demo-rest creates accounts under the bootstrap's password and name rules (SL097)

| Area | Change |
|---|---|
| `UsernameRule` (`jCustos-core`, new, experimental) | The user-name rule of the initial-admin bootstrap as public API: `isValid` (1 to `MAX_LENGTH` = 64 characters of `[A-Za-z0-9._-]`), `canonical` (lower case, `Locale.ROOT`) and `VIOLATION_MESSAGE`. `InitialAdminBootstrapService` uses it; its behaviour and message are unchanged. |
| `DemoHandlers` (`demo-rest`), CWE-521, CWE-20, behaviour change | `POST /api/admin/users` applies `UsernameRule` and the password policy the bootstrap applies - one shared `MinimumLengthPasswordPolicy` of eight code points (`DemoHandlers.DEFAULT_MIN_PASSWORD_LENGTH`), handed to `InitialAdminBootstrapService` as well - and answers `400` before any hashing or store access. Until 00.86.00 an administrator could create `ops` with the password `x`, a name with spaces, control characters or URI characters, and 256-character names. |
| `DemoUserStore` (`demo-rest`), CWE-1289, behaviour change | `create` and `register` refuse a name that differs from an existing one only by case (`409` through the REST API); names are stored and signed in as given. |
| Tests | `DemoCreateUserRulesTest` (new, real server, administrator created through the persistent bootstrap): passwords of one and seven characters are `400` and create nothing, twelve characters are created and sign in; next to `admin`, `Admin` and `ADMIN` are `409`, `admin `, 65 characters and a line break are `400`; the bootstrap and `createUser` refuse the same short password. `DemoUserStoreCanonicalNameTest` (new): case twins are refused by `create` and `register`, distinct names keep their case. `UsernameRuleTest` (new, `jCustos-core`). `DemoRestServerTest`, `DemoSlowClientTest` use passwords and names within the rules. |

### The REST client encodes the user name in the path (SL112)

| Area | Change |
|---|---|
| `HttpDemoBackendClient` (`demo-vaadin-rest-client`), CWE-116, CWE-74 | `setUserRole` and `deleteUser` send the name as one percent-encoded path segment (`userPath`, UTF-8, space as `%20`), so `?`, `#`, `%`, `/` and white space are data. Until 00.86.00 deleting `bob?x` deleted `bob`, and a name with a space threw an `IllegalArgumentException` from `URI.create` that the views did not catch; a request URI that still cannot be built is now a `BackendException` of kind `BadRequest` (`invalid_request_uri`). |
| `AdminRolesView` (`demo-vaadin-rest-client`) | The "New user" dialog checks the name against `UsernameRule` and says so before sending. The server side of the allow-list is SL097. |
| `DemoRestServer.userStore()` (`demo-rest`, new, experimental) | Test seam: tests of the clients bring in accounts with names an earlier store may hold. |
| Tests | `HttpDemoBackendClientUserPathTest` (new, real embedded server): for `bob?x`, `bob#x`, `bob%3Fx`, `evil admin`, `bob/x` and `bob+x` role change and deletion hit exactly that account and leave `bob` untouched; the encoded paths; `createUser` with URI characters is `BadRequest` and creates nothing; an unbuildable request URI is a `BackendException`; the hostile-decoder case of SL079. |

### The demo role administration names who made each change (SL063)

| Area | Change |
|---|---|
| `DemoUserDirectory` (`demo-vaadin`), CWE-778, API change | `createUser`, `addUser`, `deleteUser`, `assignRole` and `revokeRole` take the actor as `SubjectId`; a `null` actor is refused with `NullPointerException` before anything changes. The signatures without an actor are deprecated (`@Deprecated(since = "00.87.00")`) and record `system:unattributed`; the demo accounts are created by `system:demo-seed` (`SYSTEM_UNATTRIBUTED`, `SYSTEM_DEMO_SEED`). Until 00.86.00 every `UserCreated`, `UserDeleted`, `RoleAssigned` and `RoleRevoked` of the demo carried `null` as actor, and two administrators could not be told apart in the audit trail. |
| `InMemoryDemoUserDirectory` (`demo-vaadin`) | Passes the actor's value into `createdBy`, `deletedBy`, `assignedBy` and `revokedBy`. An audit service that throws still does not block the change, but the failure is now logged as a warning (event type and exception class only) instead of being dropped. |
| `AdminRolesView` (`demo-vaadin`) | Resolves the signed-in administrator through `DemoSubjectIdResolver` and passes it to every change; without a signed-in subject the view warns and changes nothing. |
| Tests | `InMemoryDemoUserDirectoryActorTest` (new): the seed actor, the four actors of create, assign, revoke and delete, a `null` actor changes nothing and writes no event, the deprecated signatures record `system:unattributed`, a failing audit service does not block. `AdminRolesViewActorAndPasswordBrowserlessTest` (new, Browserless over the real directory): two administrators are told apart, delete names the confirming administrator, no signed-in subject means no change. `AdminRolesViewBrowserlessTest` asserts `assignedBy`. |

### New demo accounts run through the setup's password chain (SL064)

| Area | Change |
|---|---|
| `DemoPasswordPreflight` (`demo-vaadin`, new, experimental), CWE-521 | The demo's password chain as one building block: `ContextAwarePasswordValidator` with `PasswordInputPolicy.asvsLevel1()` (user name, e-mail address and a display name of four or more characters are forbidden terms), the local block list of known-bad passwords (the refusal never names the list) and `MinimumLengthPasswordPolicy` with `MINIMUM_LENGTH` = 8. `SetupView` and `BootstrapWiring` use it, so the first administrator and every further account share one rule; the setup now also refuses a password that contains the display name. |
| `InMemoryDemoUserDirectory.createUser` (`demo-vaadin`), behaviour change | Checks the user name first, then the password; a refused password answers the new `UserDirectoryError.PASSWORD_REJECTED` and nothing is hashed or written. `addUser` stays without a policy and is meant for the demo accounts and tests. Until 00.86.00 the dialog "New user" accepted every non-empty password, also for further administrators (`x`, `password123`). |
| `AdminRolesView` (`demo-vaadin`) | The dialog runs the preflight before creating, shows the reason, stays open and clears the password field after every attempt. A refusal of the directory says "the password was rejected" instead of "the username is already taken". |
| Tests | `InMemoryDemoUserDirectoryPasswordPolicyTest` (new): seven weak passwords create nothing and write no event, a strong one creates an account that signs in, a taken name stays `USERNAME_TAKEN`, the refusal never quotes the password. `AdminRolesViewActorAndPasswordBrowserlessTest`: `x` for a new administrator is refused in the dialog, which stays open with a cleared password field; a strong password creates the account. `AccountUniquenessBrowserlessTest` and `AdminRolesViewExtendedBrowserlessTest` use passwords within the rule. |

### The REST client demos refuse a remote backend over plain HTTP (SL067)

| Area | Change |
|---|---|
| `BackendConfig` (`demo-vaadin-rest-client`), CWE-319, CWE-522, behaviour change | The base URL is checked when the configuration is built: `https`, or `http` only to a loopback host (`EndpointSecurity.isLoopbackHost`), with a host and without user information, query or fragment; anything else is an `IllegalArgumentException` before the first login sends a password. The exception for a test network is explicit: `-Ddemo.backend.allow-insecure-http=true` or `DEMO_BACKEND_ALLOW_INSECURE_HTTP=true` admits a remote `http` URL with a warning; the other checks stay. `BackendConfig` has a fourth component `allowInsecureHttp`; the three-argument constructor keeps it `false`. |
| `RestBackendClient` (`demo-jcustos-vaadin-rest-client`) and the template of the `jcustos-vaadin-rest-client` skill | The same rule for the backend address; the exception is `-Djcustos.demo.backend.allow-insecure-http=true` in the demo; the template knows no exception. |
| Tests | `BackendConfigTransportTest` (new): refused and accepted addresses, the environment path, the exception with its warning and with the other checks kept, a loopback login against the real `DemoRestServer`. `RestBackendClientLoginTest`: refused addresses send no login, the exception admits a remote `http` URL. `HttpDemoBackendClientUserPathTest`: an address that is no URI is now refused when the configuration is built (`invalidUriIsRefusedUpFront`). |

### The audit service of META-INF/services is no longer displaced silently (SL068)

| Area | Change |
|---|---|
| `AbstractJCustosBootstrap` (`jCustos-dx`), CWE-778, CWE-684 | When `.audit(...)` installs an audit service of another type than one registered through `META-INF/services`, the bootstrap reports `audit/registered-service-displaced` (new `FindingCode.AUDIT_REGISTERED_SERVICE_DISPLACED`, gate class `UNSAFE`: WARNING, ERROR in `STRICT`), naming the displaced and the installed type. The registered class passed through `.securityAuditService(...)` is not reported. The registrations are read as provider types; none is instantiated. They are looked up under the class loaders the resolver uses (`JCustosContext.services`, SL022): the thread-context class loader first and, when it finds nothing, the class loader of jCustos, so a bootstrap on a thread whose context class loader is the system or the platform loader still sees a registration in `WEB-INF/lib`. |
| `BootstrapServiceInitListener` (`demo-vaadin`) | Calls no `.audit(...)` any more, so the registered `DemoCompositeAuditService` - a store bounded to 10,000 events plus the logging sink, the pipeline `AuditView` describes - is the audit service in effect. Until 00.86.00 `.audit(a -> a.ringBuffer(256).logging())` replaced it with a ring buffer of 256 events without a word. |
| Tests | `AuditRegisteredServiceDisplacedDiagnosticTest` (new, `jCustos-dx`, a real services file on a real class loader): a composition is reported once as WARNING and refuses `STRICT`; the registered class passed explicitly, no `.audit(...)`, and no registration are not reported. `RegisteredProviderTypesTest` (new, `jCustos-dx`, real services files on real class loaders): a platform or `null` context class loader falls back to the class loader of jCustos, a context class loader that finds a registration wins, nothing registered and an unreadable services file are empty. `FindingCodeGateTableTest` lists the code. `DemoDefaultsBrowserlessTest`: after the demo's bootstrap the resolver holds `DemoCompositeAuditService` with its capacity of 10,000. |

### Vaadin applications send security response headers (SL080, decisions SL080-D1 and SL080-D2)

| Area | Change |
|---|---|
| `SecurityHeaders`, `SecurityHeadersFilter`, `SecurityHeadersInitializer` (`jCustos-vaadin`, new, experimental), CWE-1021, CWE-693, behaviour change | The initialiser is registered through `META-INF/services/jakarta.servlet.ServletContainerInitializer` and adds the filter `jcustos-security-headers` on `/*` for every dispatcher type, before the filters of `web.xml`. Every response - pages, UIDL and heartbeat, static resources, error pages - carries `Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. A header the response already carries is left alone. `jcustos.security-headers.frame-ancestors` sets the source list (and derives `X-Frame-Options`: `'self'` is `SAMEORIGIN`, a foreign origin sends none), `jcustos.security-headers.<header name>` replaces a single value, `off` switches a header off and is logged once as `security-headers/disabled`; a value with a control character refuses the start. Read from `<context-param>`, then from the system property; the settings apply to the whole application. `SecurityHeaders.applied()` (new, experimental) answers the configuration in effect, recorded by the initialiser or by a `SecurityHeadersFilter` built without fixed headers when the container initialises it. Until 00.86.00 no Vaadin interface of jCustos set any of these headers, and an administrative view could be framed by a page of the same site. |
| `VaadinJCustosBootstrapImpl` (`jCustos-dx-vaadin`), decision SL080-D2 | A header switched off by configuration is reported in the runtime diagnostics (`JCustosRuntime.warnings()` and `log()`) as `vaadin/security-headers-disabled`, naming the headers and their keys; gate class `SECURE_DEFAULT_OFF`: INFO in `DEVELOPMENT`, WARNING in `COMMUNITY_DEFAULTS` and `PRODUCTION`, ERROR in `STRICT`. A changed value - `frame-ancestors 'self'`, another `Referrer-Policy` - is no switch-off and is not reported. When neither the initialiser nor a configuring filter has run, nothing is reported. |
| Demos and templates | `demo-vaadin`, `demo-vaadin-rest-client`, the `demo-jcustos-vaadin*` modules and `web.xml.tmpl` of the `jcustos-vaadin` skill document the filter. The container runs the initialiser from `META-INF/services` whatever `metadata-complete` says - that attribute only switches off the annotation and web-fragment scanning; only a jar left out by an `<absolute-ordering>` is skipped, and the descriptors declare none. The `jcustos-vaadin`, `jcustos-vaadin-hardening` and `jcustos-vaadin-oidc-hardening` skills carry a check. |
| Documentation | `docs/security/deployment/reverse-proxy.md`, "Security response headers": `Strict-Transport-Security` at the TLS-terminating proxy, no second frame header with another value, Spring Boot registers the filter itself; `reverse-proxy-embedded-jetty.md` section 8. |
| Tests | `SecurityHeadersTest` (new, `jCustos-vaadin`, servlet objects as JDK dynamic proxies): defaults, `frame-ancestors 'self'` and a foreign origin, `off` for one header, single values, control characters refused, the filter sets the headers and keeps an existing one, the configuration order, the registration on `/*` for every dispatcher type, the warning once per header, nothing registered when everything is off. `SecurityHeadersEndToEndTest` (new, `jCustos-vaadin-it`, real Jetty on the loopback interface): the bootstrap page, two routes, a static resource, an unknown path, a UIDL and a heartbeat request each carry the four headers, `X-Frame-Options` exactly once. `SecurityHeadersWiringTest` (new, `demo-vaadin`, `demo-vaadin-rest-client` and the four `demo-jcustos-vaadin*` modules generated from the `jcustos-vaadin` skills): the initialiser is on the class path, the descriptor declares no `<absolute-ordering>` and switches nothing off. `VaadinSecurityHeadersDisabledFindingTest` (new, `jCustos-dx-vaadin`, the real initialiser and the real bootstrap): a header switched off is one WARNING in `PRODUCTION` naming header and key and appears in `log()`, `frame-ancestors=off` names both frame headers, INFO in `DEVELOPMENT`, ERROR and a refused start in `STRICT`, changed values and the defaults are not reported. `SecurityHeadersTest` additionally checks `SecurityHeaders.applied()` after the initialiser, after a configuring filter, with a filter of `web.xml` under the same name and before any start. `EmbeddedVaadinServer` of `jCustos-vaadin-it` adds the initialisers of jCustos as it finds them through `META-INF/services`, not by hand. |
| Known gaps (tests) | No test lets a container discover the initialiser itself: the embedded Jetty of `jCustos-vaadin-it` is a `ServletContextHandler` without annotation scanning, so the services file is read through `ServiceLoader` and the initialisers are added from there; a `WebAppContext` with the annotations module is not a dependency of the module. `GET /admin/roles` with a signed-in synthetic administrator (acceptance step 1) and a response of a running application generated from the `jcustos-vaadin` skill (acceptance step 5) are not checked end to end; the wiring tests of the demos and the end-to-end test of the bootstrap page, the routes, UIDL, heartbeat, a static resource and an unknown path cover the filter that serves those responses. |

### Secret-bearing records of the Vaadin demos mask their secrets in `toString()` (SL072)

| Area | Change |
|---|---|
| `Credentials` (`demo-vaadin`, `demo-vaadin-rest-client`, the four `demo-jcustos-vaadin*` modules, `Credentials.java.tmpl` of the `jcustos-vaadin` skill), `LoginResult.Authenticated`, `BootstrapAdminRequest` (`demo-vaadin-rest-client`), CWE-532 | `toString()` prints `***` for the password, the bearer token and the bootstrap token; user name, display name and e-mail address stay. Until 00.86.00 the generated record `toString()` wrote them in plain text into any log line or exception message that formatted the record. |
| Tests | `SecretBearingRecordToStringGuardTest` (new in `demo-vaadin` and `demo-vaadin-rest-client`, the class-file check of `jCustos-rest`): no record with a secret component uses the generated `toString()`. `CredentialsToStringTest`, `SecretBearingRecordsToStringTest` (new) with synthetic values; `HttpDemoBackendClientTest.loginResultMasksToken` against the real demo server. |

### An empty role list in the Vaadin demos means "signed in", never "anyone" (SL084)

| Area | Change |
|---|---|
| `MyRoleAccessEvaluator` (`demo-vaadin`), `RoleAccessEvaluator` (the four `demo-jcustos-vaadin*` modules, `RoleAccessEvaluator.java.tmpl` of the `jcustos-vaadin` skill), CWE-863, behaviour change | The subject is looked up before the role list is read, as `RoleBasedAccessEvaluator` does since JS-SEC-011: an anonymous visitor of a route whose role list is empty - `@VisibleFor({})`, or a custom `@JCustosAnnotation` whose `value()` defaults to `{}` - is sent to the login view; any signed-in subject is admitted. Until 00.86.00 the evaluators granted an empty list before they looked for a subject. |
| `MySessionAccessor` (`demo-vaadin`), behaviour change | `isCurrentUserAuthorizedFor(...)` answers `false` without a signed-in subject and for a `null` or empty role array, also for a subject with every role; the new `isAuthenticated()` is the explicit "signed in" check. `MainView` adds the always-visible "Demo Useless" tab without a check. |
| Tests | `MyRoleAccessEvaluatorTest`, `MySessionAccessorTest` (empty list anonymous and signed in, `isAuthenticated`); `RoleAccessEvaluatorTest` (new in the four `demo-jcustos-vaadin*` modules); `EmptyVisibleForBrowserlessTest` (new, `demo-vaadin`): an anonymous visitor of a `@VisibleFor({})` route ends on the login view, after a real login the route is shown. `SkillTemplateParityTest` checks the evaluator template. |

### The Vaadin demos log no raw user name (SL089)

| Area | Change |
|---|---|
| `MyLoginView` (`demo-vaadin`, `demo-vaadin-rest-client`), CWE-117, CWE-532 | The log lines of a failed, throttled or unchecked login carry no user name any more ("Login failed", "Login throttled", "Login could not be checked by the backend"). Until 00.86.00 the raw value of the user-name field was logged: a line break in it forged a log line, and a password typed into the field landed in the log. |
| `LoginView.username()` (`jCustos-vaadin`), Javadoc | States that the value is unvalidated client input and must not be logged raw; `LogFieldScrubber.scrub(...)` or a line without the name. |
| `jcustos-vaadin-hardening` skill | New pitfall "No raw values of input fields in the log". |
| Tests | `LoginLogLinesBrowserlessTest` (new in `demo-vaadin` and `demo-vaadin-rest-client`, the real login view and, for the REST client, the real `DemoRestServer` on the loopback interface; the log is read from the test binding on `System.err`): a user name with a line break forges no line, a password in the user-name field reaches no log line of the demo, also once the attempts are throttled and when the backend cannot be reached. |

### Administrators of the demo grant and revoke only within their own rights (SL098)

| Area | Change |
|---|---|
| `AdminRolesView` (`demo-vaadin`), CWE-269, CWE-863, behaviour change | Every change is checked against the current directory records of the signed-in administrator and of the target account - never against the copy the grid row captured at its last refresh, so an account promoted in another session meanwhile is judged by its new roles, and an account that is gone is not changed: a role may be granted or revoked only when its permissions lie within the administrator's own (`MyAuthorizationService.permissionsOf`), an account may be changed or deleted only when its rights do not exceed the administrator's, and no administrator changes or deletes their own account. A refusal changes nothing, shows the reason and is audited as `ActionDenied` (`admin:roles:assign:<ROLE>`, `admin:roles:revoke:<ROLE>`, `admin:users:create:<ROLE>`, `admin:users:delete`). The role lists of the grid and of the dialog "New user" offer only the grantable roles. Until 00.86.00 a `Q_ADMIN`, who holds `admin:roles` and `admin:sessions` but not `audit:purge`, could grant `ADMIN` to themselves or to anybody, create administrators and delete or demote every other administrator. |
| `MyAuthorizationService.permissionsOf(Set)` (`demo-vaadin`, new) | The permissions of a set of roles, the same mapping `permissionsFor` uses. |
| Tests | `AdminRolesViewAuthorityBrowserlessTest` (new, the real directory and the real view): a `Q_ADMIN` grants `ADMIN` neither to themselves nor to others, creates no administrator and neither demotes nor deletes an administrator; `NERD` stays grantable; an administrator grants `ADMIN` to another account but cannot change their own; the role lists; an account promoted to `ADMIN` directly in the directory after the grid was rendered is neither demoted nor deleted through the stale row (`qAdminCannotChangeAnAccountPromotedBehindTheView`). `AccountUniquenessBrowserlessTest`: changes of the own row are refused; the directory still refuses to remove the last administrator (`directoryKeepsTheLastAdministrator`). |
| Skill templates | Checked: the demos generated from the `jcustos-vaadin*` skills know `ADMIN` and `USER` only, and only `ADMIN` holds `admin:roles`; no change needed. |

### The session inventory of the Vaadin demos follows sign-out and session end (SL106)

| Area | Change |
|---|---|
| `MainView`, `BootstrapServiceInitListener`, `DemoSessionStoreProvider` (`demo-vaadin`), CWE-613, CWE-770 | Sign-out removes the session's record, and a session-destroy listener, registered for every Vaadin service, removes the `ACTIVE` record of a session the container ends (idle timeout, invalidation); a `REVOKED` record stays, so every node that shares the store keeps refusing the session. The record id is kept in the Vaadin session. The store is a `SweepingSessionStore` over `TimeoutSessionPolicy.secureDefault("login")`: a record past the absolute lifetime of 12 hours reads as `EXPIRED`, a terminal record is dropped after 30 days. Until 00.86.00 every login left an `ACTIVE` record in `/admin/sessions` for the lifetime of the JVM. |
| `MyLoginView` (`demo-vaadin`, the four `demo-jcustos-vaadin*` modules, `MyLoginView.java.tmpl` of the `jcustos-vaadin` and `jcustos-vaadin-persistence` skills), CWE-390, behaviour change | A login whose record cannot be saved is undone: the session ends with the reason `session-not-recorded` (`REASON_SESSION_NOT_RECORDED`, new), a WARN line names the exception class only - never its message or the session id - and the login view shows the refusal. Until 00.86.00 the failure was swallowed (in `demo-jcustos-vaadin-rest-client` logged), and the session stayed signed in where no administrator could revoke it. |
| `SessionStoreProvider` (`demo-jcustos-vaadin`, `demo-jcustos-vaadin-rest-client`, `SessionStoreProvider.java.tmpl` of the `jcustos-vaadin` skill) | The same sweeping store over the in-memory store. |
| Tests | `SessionInventoryLifecycleBrowserlessTest` (new, `demo-vaadin`, the real login view, the real sign-out and the demo's destroy listener): one `ACTIVE` record after a login, none after sign-out, ten rounds do not grow the store, the destroy path removes the record, a store whose `save` fails ends the session with its own reason and logs the exception class only. `DemoSessionStoreProviderTest` (new): the store sweeps, a record older than the absolute lifetime reads as `EXPIRED`; on a store built like the shared one with a clock the test moves, a `REVOKED` record is still read one minute before the 30-day retention ends and is gone one second after it, and an `EXPIRED` record is dropped once the retention has passed. `SessionNotRecordedBrowserlessTest` (new, `demo-jcustos-vaadin-hardening` and `demo-jcustos-vaadin-persistence`, the real login view and a real Eclipse-Store storage with a session store of two records full of fresh revocations, which refuses a new session with `persistence/session-store-capacity-exceeded`): the login is undone with `session-not-recorded`, no subject stays bound, the WARN line names the exception class only and not the session id. `SkillTemplateParityTest` (`demo-jcustos-vaadin`) checks the store template. |
| `DemoSessionStoreProvider` (`demo-vaadin`) | The store can no longer be replaced from outside the package: the test seam is package-private and reached from the test sources only, so application code copied from the demo cannot swap the inventory store - logins recorded in a swapped store would land where the per-request revocation check never looks. The store is built on one clock for the lifetime policy and the sweep (`TimeoutSessionPolicy.Config.defaults("login")` on the system UTC clock, the same thresholds as `secureDefault("login")`). |
| Known gaps | The demos generated from the skills did not yet remove the record at sign-out or session end; SL107 closes this for `demo-jcustos-vaadin`, `demo-jcustos-vaadin-persistence` and `demo-jcustos-vaadin-hardening` (see below), `demo-jcustos-vaadin-rest-client` keeps the sweep only. The undo of a login whose record cannot be saved is tested at run time in `demo-vaadin`, `demo-jcustos-vaadin-hardening` and `demo-jcustos-vaadin-persistence`, but not in `demo-jcustos-vaadin` and `demo-jcustos-vaadin-rest-client`: their in-memory store cannot fail and offers no seam to replace it, and the reference code is not to teach one (decision SL106-D1). Both gaps are carried over as SL106-F1. |

### The Vaadin demos track the session by the cookie alone (SL111)

| Area | Change |
|---|---|
| `web.xml` (`demo-vaadin`, `demo-vaadin-rest-client`, the four `demo-jcustos-vaadin*` modules, `web.xml.tmpl` of the `jcustos-vaadin` skill), CWE-598, CWE-384 | `<session-config>` declares `<tracking-mode>COOKIE</tracking-mode>`. Until 00.86.00 the container also accepted a session id from the URL (`;jsessionid=...`): it could leak through access logs and `Referer` headers, and a link could make a first request run in a session the sender knew. The login rotation already kept such an id out of the signed-in session. |
| `jcustos-vaadin` skill | Names the cookie-only tracking and, for an existing descriptor, the element to merge into `<session-config>`. Installed copies of the skill reach the change only through a new installation (SB35). |
| Tests | `SessionCookieConfigTest` (all six demos): exactly one `<tracking-mode>`, `COOKIE`, inside `<session-config>`. `SessionTrackingModeJettyTest` (new, `demo-vaadin`, an embedded Jetty 12.1 ee11 on the loopback interface deploying the real descriptor; `jetty-ee11-webapp` is a new test dependency): the effective tracking modes are `[COOKIE]`, a request without a cookie that names a known id in its URL gets a new session and a cookie for it. Without the element both tests fail (`[COOKIE, URL]`, the known session is joined). `SkillTemplateParityTest` (`demo-jcustos-vaadin`) checks `web.xml.tmpl` against the demo's descriptor. |

### The session inventory of the Vaadin skill demos follows sign-out and session end (SL107, decision SL107-D1)

| Area | Change |
|---|---|
| `SessionInventory` (new in `demo-jcustos-vaadin`, `demo-jcustos-vaadin-persistence`, `demo-jcustos-vaadin-hardening`; `SessionInventory.java.tmpl` of the `jcustos-vaadin` skill), CWE-613, CWE-770, behaviour change | The login view notes the id of the session's record in the Vaadin session; "Sign out" in `MainLayout` removes the `ACTIVE` record before it calls the logout service, and `JCustosBootstrapInitListener` registers a session-destroy listener for every Vaadin service that removes the `ACTIVE` record of a session the container ends (idle timeout, invalidation). A `REVOKED` record - an administrator's revocation - stays, so every node that shares the store keeps refusing the session. A sign-out deletes the record instead of marking it `REVOKED` (decision SL107-D1): the Eclipse-Store session store never evicts a `REVOKED` record within its 30-day retention, and a mark per sign-out would let any signed-in user fill the store until every new login is refused. A store that fails at sign-out is logged with the exception class and does not stop the logout. Until 00.86.00 an ended session stayed `ACTIVE` in `/admin/sessions` for good, and the in-memory store of the base demo grew with every login. |
| `SessionStoreProvider` (`demo-jcustos-vaadin-persistence`, `demo-jcustos-vaadin-hardening`, `SessionStoreProvider.java.tmpl` of the `jcustos-vaadin-persistence` skill), CWE-613, behaviour change | One `SweepingSessionStore` over `TimeoutSessionPolicy.secureDefault("login")` per storage, the same instance for the bootstrap, the per-request revocation check and `/admin/sessions`. Until 00.86.00 these demos ran the Eclipse-Store session store without a sweep: no record ever turned `EXPIRED`, also not one a restart left behind. The Javadoc no longer says that no decorating store is needed without naming the sweep. |
| `MyLoginView`, `MainLayout`, `JCustosBootstrapInitListener` (the three demos; the templates `MyLoginView.java.tmpl` of `jcustos-vaadin` and `jcustos-vaadin-persistence`, `MainLayout.java.tmpl` and `JSentinelBootstrapInitListener.java.tmpl` of `jcustos-vaadin`) | The three calls into `SessionInventory`. |
| Skills | `jcustos-vaadin` and `jcustos-vaadin-persistence` describe the inventory rule and the swept store. Installed copies of the skills reach the change only through a new installation (SB35). |
| Tests | `SessionInventoryBrowserlessTest` (new in the three demos; the real login view, the layout's real sign-out with the real `VaadinLogoutService`, the demo's store and the destroy listener the demo registers; for the Eclipse-Store demos a real storage in a temporary directory): one `ACTIVE` record after a login, its id noted in the session; none after sign-out; ten rounds do not grow the store; the destroy path removes the record; a `REVOKED` record stays; a record past the absolute lifetime reads as `EXPIRED`; the provider hands out one `SweepingSessionStore`, the one the revocation check reads. Without the change the sign-out, ten-rounds and destroy cases fail, and in the Eclipse-Store demos the sweep and wiring cases as well. `SkillTemplateParityTest` checks `SessionInventory.java.tmpl`, `MainLayout.java.tmpl`, `JSentinelBootstrapInitListener.java.tmpl` (base demo) and the persistence `SessionStoreProvider.java.tmpl`. |
| Known gaps | `demo-vaadin` deletes the record as well (SL106); `demo-jcustos-vaadin-rest-client` still relies on the sweep alone (SL106-F1). A library-side end of the record in `VaadinLogoutService` (option c of SL107-D1) is not part of this release. |

### The role administration of the Vaadin skill demos audits the acting administrator (SL114)

| Area | Change |
|---|---|
| `UserDirectory` (`demo-jcustos-vaadin`, shared by `demo-jcustos-vaadin-persistence` and `demo-jcustos-vaadin-hardening`; `UserDirectory.java.tmpl` of the `jcustos-vaadin` skill), CWE-778, CWE-223, API change of the reference code | `createUser`, `deleteUser`, `assignRole` and `revokeRole` take the subject id of the acting administrator as a last parameter `actorId`. The signatures without it remain as deprecated `default` methods that pass `null` and are meant for the system path only. |
| `InMemoryUserDirectory`, `PersistentUserDirectory` (the three demos, `InMemoryUserDirectory.java.tmpl`, `PersistentUserDirectory.java.tmpl`), behaviour change | `UserCreated.createdBy`, `UserDeleted.deletedBy`, `RoleAssigned.assignedBy` and `RoleRevoked.revokedBy` carry that id. The start accounts of `addUser` are the only accounts audited with the actor `null` ("anonymous or system" in the contract of `jCustos-core`). Until 00.86.00 all four events carried `null`, so two administrators could not be told apart in the audit trail. |
| `AdminRolesView` (the three demos, `AdminRolesView.java.tmpl` of `jcustos-vaadin` and `jcustos-vaadin-hardening`), behaviour change | Reads the signed-in administrator once per action and passes the id on; without a signed-in subject the change is refused with `NO_ACTING_ADMINISTRATOR` (new) and nothing is written or audited. |
| `AuditView` (the four `demo-jcustos-vaadin*` modules, `AuditView.java.tmpl`) | The detail column shows the actor of all four events (`by=...`, `-` for the system); until 00.86.00 only `UserDeleted` showed one. |
| Tests | `AdminActorAuditBrowserlessTest` (new in the three demos; a real login, the real `AdminRolesView` and directory, the recording audit sink of `jCustos-test`): create, assign, revoke and delete by the administrator with id 1 carry `"1"`, the same changes by a second administrator carry `"2"`; without a signed-in subject the view refuses create, assign, revoke and delete, leaves the accounts as they were and audits nothing; a start account of `addUser` is audited with `createdBy == null`. Without the change the actors are `null`. `SkillTemplateParityTest` checks `AuditView.java.tmpl`; the directory and view templates were checked before. |
| Known gaps | The REST and standalone siblings named in the finding (`demo-jcustos-rest-persistence`, `demo-jcustos-rest-hardening`, `demo-jcustos-standalone`, `demo-jcustos-standalone-persistence`, `demo-rest`) were not part of this bundle; SL113 (below) closes them. |

### The session-tracking guides name the cookie-only mode (SL116)

| Area | Change |
|---|---|
| `docs/dx/5-minute-setup-vaadin.md`, `docs/security/deployment/reverse-proxy-embedded-jetty.md`, CWE-598, CWE-384 | The section on the session cookie adds `<tracking-mode>COOKIE</tracking-mode>` and says why; the embedded-Jetty snippet adds `sessions.setSessionTrackingModes(EnumSet.of(SessionTrackingMode.COOKIE))`, and the `curl` check gains a second request that sends the live id issued by the first response as `;jsessionid=<id>`, without a cookie, and must get a different id. An invented id would not do: Jetty adopts a requested id only when a session with that id exists (`DefaultSessionIdManager.newSessionId`), so a server with URL tracking still on would pass such a check; with the live id it answers with the id from the URL. The descriptors of the six demos and the `web.xml.tmpl` of the `jcustos-vaadin` skill have carried the element since SL111 (see above); SL116 found the same gap and adds the guides. |

### The standalone skill directories create accounts under the password policy and never replace one (SL061, SL062, decision SL061-D1)

| Area | Change |
|---|---|
| `UserDirectory.addUser` (`demo-jcustos-standalone`, `-persistence`, `-hardening` and the templates of `jcustos-standalone` and `jcustos-standalone-persistence`), CWE-521, CWE-694, API change | `addUser(String, char[], User)` (new) and `addUser(String, String, User)` return `Result<User, PasswordRejected>` (experimental) instead of `void`. The password has to pass the directory's `passwordPolicy()` (new, experimental) - by default `BootstrapBuilder.accountPasswordPolicy()` (new, experimental): at least `BootstrapBuilder.MIN_PASSWORD_LENGTH` (12, new, experimental) code points, passed through every extension's `initialAdminPasswordPolicy(...)` hook, in the hardening layer including the `PasswordPreflight`. A refusal is `Result.failure(PasswordRejected)` (new record, experimental) with the policy's reason; nothing is stored and no `UserCreated` is written. The `char[]` is overwritten in every case. Until 00.86.00 any password was taken, "a" and "admin" included, and only the first administrator went through the policy. |
| Same classes, CWE-694 (context CWE-639), behaviour change | `addUser` and `registerWithHashedPassword` throw `IllegalStateException` for a user name in use and for an id at or below `highestIssuedId()` (new, experimental): an account is never replaced, and the id of a deleted account never comes back. Until 00.86.00 a second `addUser` replaced password and roles of the account and still audited a `UserCreated`. The persistent directory saves the mark with the accounts (`UserDirectoryPersistence.save(snapshot, highestIssuedId)`, `loadHighestIssuedId()`, default methods, new, experimental; `AppUsersRoot.highestIssuedId`); a storage written before 00.87.00 starts from its highest stored id. `AdministratorAccountStoreImpl` takes the first administrator's id above the mark (at least 1000) instead of from a counter that began at 1000 in every process. The development seed of `InMemoryUserDirectory` stores its fixed-password accounts past the policy, as before. |
| `BootstrapBuilder.accountPasswordPolicy(PasswordPolicy)` (new, experimental), the constructors of `InMemoryUserDirectory` and `PersistentUserDirectory` that take a `PasswordPolicy` (new, experimental), CWE-521 | An application rule goes on top of the account policy, never in its place: a password has to be at least twelve code points long and pass the rule, and the result runs through every extension's `initialAdminPasswordPolicy(...)` hook, so in the hardening layer the `PasswordPreflight` with its block list and breach check (JS-SEC-134) applies whatever rule the application passes. A policy that already is an account policy is not wrapped twice. A rule can therefore tighten the policy, never loosen it. |
| `BootstrapWiring` (persistence and hardening, `BootstrapWiring.java.tmpl`) | The first-administrator bootstrap uses `BootstrapBuilder.accountPasswordPolicy(directory.passwordPolicy())`, so the first administrator and every later account follow one rule, and the floor of twelve code points and every extension's checks - the `PasswordPreflight` in the hardening layer - hold for the first administrator even when a directory answers a weaker policy. Until 00.86.00 the bootstrap used `initialAdminPasswordPolicy(new MinimumLengthPasswordPolicy(12))`; that rule stays the floor. |
| `PasswordPreflight` (`demo-jcustos-standalone-hardening`, `-rest-hardening`, `-vaadin-hardening` and their templates) | The class comment names the paths that really run the preflight: in the standalone layer `addUser` through the directory policy and the first administrator; in REST `UsersHandler` (create, password change) and the first administrator; in Vaadin the "New user" dialog and the setup through `PreflightPasswordPolicy`. It no longer claims to check every new or changed password. |
| Tests | `AccountContractTest` (new, `demo-jcustos-standalone`): a five- and an eleven-character password are refused, twelve characters are accepted; a refusal stores nothing, issues no id and writes no `UserCreated`; a long password is hashed, verifies and is audited once; a policy given to the constructor applies and its reason does not name the password; both `char[]` are zeroed; an existing name, an id in use, below the mark or of a deleted account is refused with the original account unchanged; `registerWithHashedPassword` refuses the same; the seed still works. `PersistentAccountContractTest` (new, persistence and hardening): the same over the persistent directory, the mark survives a restart over Eclipse Store, a failed save does not move it, the first administrator's id lies above it; in the hardening layer "administrator" is refused with `PasswordPreflight.REJECTION_REASON`. `AccountContractTest` also shows that a rule given to the constructor that takes anything keeps the twelve-code-point floor and that a stricter one raises the length hint. `FirstAdministratorPolicyFloorTest` (new, hardening) drives the real bootstrap chain over a real framework storage: with a directory built with a rule that takes anything, "administrator" is refused as first administrator with `PasswordPreflight.REJECTION_REASON` and a seven-character password by the floor; a stricter directory rule applies on top; a directory that answers a policy taking anything (a JDK dynamic proxy over the real directory) cannot lower the bar either. `EclipseStoreUserDirectoryPersistenceLegacyLayoutTest` (new, persistence and hardening) compiles the `AppUsersRoot` of 00.86.00 without `highestIssuedId`, stores it with a real Eclipse-Store storage and opens it with the current classes: the root is taken over, the mark loads as 0, the directory starts from the highest stored id and refuses it, and the first save writes the mark. `UserDirectoryAddUserTest` (`demo-standalone`) checks that roles and display name stay after a refused takeover and that the takeover password does not sign in. `SkillTemplateFindingsTest` (new, `demo-jcustos-standalone-persistence`) reads the templates and the six `PasswordPreflight` copies. The hardening tests that create accounts switch the online check off. |

### The audit command of the standalone skill CLIs is checked by `audit:read` and bounded (SL069, decision SL069-D1)

| Area | Change |
|---|---|
| `Main` (`demo-jcustos-standalone`, `-persistence`, `-hardening`, `Main.java.tmpl` of `jcustos-standalone` and `jcustos-standalone-persistence`), CWE-863, CWE-778, CWE-770, behaviour change | `audit` reads through `AuditReader` (new interface, experimental, `@RequiresPermission("audit:read")`), wrapped with `SecuredProxy.wrap(AuditReader.class, new SecurityAuditReader())` (new, experimental). The installed role table decides who reads the audit, and a refusal is audited as `AccessDenied` on `AuditReader#recent`. The command shows the newest `Main.AUDIT_LIMIT` (50, new) events of the last hour (`SecurityAuditReader.RECENT_WINDOW`), listed oldest first: the reader queries the window without a count limit and keeps its end, because the audit stores answer oldest first and stop at the first `limit` matches - a query limit would hide the event just written once more than 50 fall within the hour. Until 00.86.00 `Main` compared the role name with `"ADMIN"` inline, so a refusal was not audited and a changed role table was not honoured, and it listed the whole retained history through `AuditQuery.all()`. |
| Tests | `AuditCommandTest` (new, `demo-jcustos-standalone`): `USER` is refused with the permission named and one `AccessDenied` on the reader; `ADMIN` lists at most 50 events with more than 50 retained; with a role table of the test's own `USER` reads and `ADMIN` is refused; the reader returns at most `limit` events, none outside the window, and refuses `limit < 1`; with 70 events in the window the reader keeps the newest 50, the event just written last, listed oldest first; no `Main` of the three demos and no template compares a role name inline or reads `AuditQuery.all()`. |

### demo-standalone starts with deny-by-default; its `addUser` never replaces an account (SL078, SL062)

| Area | Change |
|---|---|
| `DemoApp` (`demo-standalone`), CWE-862, CWE-1188, behaviour change | The bootstrap sets `.denyByDefault(true)`. A method of a secured type without a security annotation is refused with `AccessDeniedException` ("Denied by default") and audited, instead of running for every caller, signed in or not; a method meant to be open carries `@PublicRoute`. The bootstrap moved into the package-private `installSecurity()`, which `main` calls. Until 00.86.00 the demo started without the switch, and in `DEVELOPMENT` mode not even `authorization/allow-by-omission` said so. All methods of `LibraryService` and `MemberDirectory` are annotated, so the CLI behaves as before. |
| `UserDirectory` (`demo-standalone`), CWE-694 | `addUser` throws `IllegalStateException` for a user name in use instead of replacing password and roles; the temporary `char[]` is overwritten. The seed stays idempotent. |
| Tests | `DemoAppDenyByDefaultTest` (new): the installed stack has deny-by-default on; an unannotated method of a test interface is refused anonymously and for `admin`; a `@PublicRoute` method runs; the annotated library commands work. Without `.denyByDefault(true)` two of the four tests fail. `UserDirectoryAddUserTest` (new): a second `addUser` with the same name is refused and the hash stays. |

### A user storage with a foreign root refuses the start (SL082)

| Area | Change |
|---|---|
| `EclipseStoreUserDirectoryPersistence` (`demo-jcustos-standalone-persistence`, `-standalone-hardening`, `-rest-persistence`, `-rest-hardening`, `-vaadin-persistence`, `-vaadin-hardening` and the templates of `jcustos-standalone-persistence`, `jcustos-rest-persistence`, `jcustos-vaadin-persistence`), CWE-665, CWE-636, behaviour change | A storage without a root gets a new `AppUsersRoot`; an `AppUsersRoot` is taken over; a root of any other type throws `IllegalStateException` with `FOREIGN_ROOT_CODE` (`persistence/foreign-root`, new, experimental - the code of the framework storage since SA36), the class name of the root found (never its content) and "Nothing was changed."; the storage is not written. The Vaadin hardening variant, which opens its own storage, shuts it down and releases the directory lock before it throws. Until 00.86.00 such a root was replaced by an empty user directory and stored: every account - or the data of another application - was gone, and the first-administrator setup was offered again. |
| Skills | `jcustos-standalone-persistence`, `jcustos-rest-persistence` and `jcustos-vaadin-persistence` describe the refusal; `jcustos-standalone`, `jcustos-standalone-persistence` and `jcustos-standalone-hardening` describe the account contract and the audit command. |
| Tests | `EclipseStoreUserDirectoryPersistenceForeignRootTest` (new, all six modules, real Eclipse-Store storages in a temporary directory): a stored `ArrayList` root is refused with code, type and "Nothing was changed", the message does not contain the stored content, and the root is unchanged after reopening; in `demo-jcustos-vaadin-hardening` a second attempt fails on the root again, not on the lock; an empty storage gets a new directory, and an existing one is taken over with its accounts and its mark. |

### The standalone reference CLIs start in STRICT and evaluate the runtime (SL086, decisions SL086-D1, SL086-D2)

| Area | Change |
|---|---|
| `Main` of `demo-jcustos-standalone-hardening` and `demo-jcustos-standalone-persistence`, CWE-1188, behaviour change | `Main.MODE` is `STRICT`: a finding of severity ERROR - a `NoopLoginAttemptPolicy` registered later, a missing logout service - refuses the start with `JCustosBootstrapException`. `installSecurity()` also refuses a runtime that carries an ERROR finding in any other mode (`requireNoErrors`, `IllegalStateException` starting with `security bootstrap reported ERROR findings, start refused: ` and naming the codes), so `PRODUCTION` no longer turns the refusal into a log line. Until 00.86.00 both references ran in `DEVELOPMENT`, where those findings were only warnings, and returned the runtime without looking at it. |
| `demo-jcustos-standalone`, `demo-standalone` | Stay in `DEVELOPMENT` for local try-outs; the Javadoc of `MODE` says that the mode is not fit for production. `demo-jcustos-standalone` and the `jcustos-standalone` template refuse a runtime with an ERROR finding as well; `demo-standalone` does not evaluate the runtime. |
| Skills | `jcustos-standalone-hardening/SKILL.md` gains a Slots section: the layer renders `Main.java.tmpl` with `{{BOOTSTRAP_PROFILE}}` = `STRICT`. `jcustos-standalone/SKILL.md` notes that `DEVELOPMENT` is the default of the base layer only. `jcustos-standalone-persistence/SKILL.md` says that this layer, rendered alone, inherits `DEVELOPMENT` from the base layer while the tested reference runs in `STRICT`, and recommends `STRICT` outside local try-outs. Both `Main.java.tmpl` templates carry `requireNoErrors`. |
| Not part of this change (SL086-D1, option b) | The REST references (`demo-jcustos-rest-hardening`, `-rest-persistence`) still start in `DEVELOPMENT`; a REST `LogoutService` needs its own design and follows as a separate item. The ignored `.sessions(...)` contributions of the standalone layer (INFO `standalone/sessions-not-applicable`) are left in place. |
| Tests | `ReferenceCliFindingsTest` (new, `demo-jcustos-standalone-hardening` and `-persistence`, real Eclipse-Store storage in a temporary directory, the real `Main`): the reference starts in `STRICT` without an ERROR finding; a real `PRODUCTION` start without a logout service is refused by `requireNoErrors`; the chain of `installSecurity()` (`BootstrapBuilder.apply` with the store-backed throttle of the persistence extension) with a `NoopLoginAttemptPolicy` added later refuses the start with `bruteforce/noop-policy`; a `NoopLoginAttemptPolicy` registered in `JCustosServiceResolver` before `Main.installSecurity()` does not survive the start, because the reference sets its own `StoreBackedLoginAttemptPolicy` explicitly (decision SL086-D2). With `DEVELOPMENT` and without the logout registration three of the tests fail. |

### The standalone reference CLIs register a logout service (SL092)

| Area | Change |
|---|---|
| `Main` of the four standalone demos, `DemoApp` of `demo-standalone`, both `Main.java.tmpl` templates, CWE-778, CWE-613 | The bootstrap registers `.logout(new SubjectClearingLogoutService<>(SubjectStores.subjectStore(), ...))`, so the start no longer reports `logout/missing-service` (an ERROR in `STRICT` and `PRODUCTION`), and `loginFlow.logout()` (SL178) reaches the service, which audits `LogoutPerformed`. The command loop runs in `try`/`finally`: the session ends on `quit`, at the end of the input and when the loop is aborted by a failure. |
| Tests | `ReferenceCliFindingsTest` (hardening, persistence) and `BaseCliFindingsTest` (new, `demo-jcustos-standalone`): a `SubjectClearingLogoutService` is registered; after `quit` and after the end of the input the audit holds exactly one `LoginSucceeded` followed by exactly one `LogoutPerformed`, and no subject stays bound; a reader that fails after the login still ends the session. `DemoAppFindingsTest` (7, new, `demo-standalone`, the real `DemoApp.installSecurity()`): a `SubjectClearingLogoutService` is registered and `logout/missing-service` is absent; `quit`, the end of the input and a reader that fails after the login each reach the registered service exactly once (counted through a JDK dynamic proxy around it, since without a registered service the login flow audits `LogoutPerformed` itself) and leave one `LogoutPerformed`; a failed login ends without a logout. Without the `.logout(...)` registration four of these tests fail, without the `finally` two. |

### The standalone reference CLIs read secrets without echo, into `char[]` (SL108, decision SL108-D1)

| Area | Change |
|---|---|
| `SecretPrompt` (`jCustos-dx-standalone`, new, experimental), CWE-549, CWE-226 | Reads a secret for a CLI. `terminal(in, out)` reads through `Console.readPassword` without echo and refuses without a terminal (`standalone/secret-prompt-no-terminal`) without reading a line; `terminalOrVisibleInput(in, out)` falls back to the given reader and says so in the prompt (` (input will be visible): `); `visibleInput(in, out)` is for tests. `read(label)` answers `Result<char[], String>`: the line is read character by character into a `char[]` of at most `MAX_SECRET_LENGTH` (1024) characters without an intermediate `String`; a longer line is refused (`standalone/secret-prompt-too-long`) and skipped, the end of the input is `standalone/secret-prompt-end-of-input`, a failing reader `standalone/secret-prompt-read-failed` without its message. `System.console()` counts only when `isTerminal()` is true. |
| `Main` / `DemoApp` of the standalone demos and templates, behaviour change | The login password, the setup token and the first administrator's password are read through `SecretPrompt` and overwritten with `\0` after use. Without a terminal - input piped in - the CLI refuses to read a secret unless `-Djcustos.demo.visible-secret-input=true` is set. The one-time setup token is still handed to `CreateInitialAdminCommand` as a `String`, which the command requires; the token is spent by that call. In the persistence and hardening references `Main.createInitialAdmin(token, username, password)` (package-private, also in the `jcustos-standalone-persistence` template) builds the command and overwrites both arrays before it returns, whatever the outcome; a `char[]` overload of the command could follow later. |
| `Credentials` of the four standalone demos and of the `jcustos-standalone` template, breaking for code copied from the skill | `record Credentials(String username, char[] password)` with a `toString()` that masks the password; the user directories compare against `password().clone()`. Until 00.86.00 the password was a `String`, echoed on the terminal and kept in the heap until the next garbage collection. |
| Tests | `SecretPromptTest` (8, new, `jCustos-dx-standalone`): no terminal refuses without reading, the terminal factory refuses in the test fork, visible input announces itself and reads exactly one line, the last line without line break and an empty line, end of input, the bound (exactly 1024 accepted, 1025 refused and the rest of the line skipped), a failing reader without its message. `ReferenceCliFindingsTest` and `BaseCliFindingsTest`: `Credentials` has a `char[]` password component and a masked `toString()`; the array handed to the user directory (seen through a JDK dynamic proxy around the real directory) is all `\0` after the login; a piped start without the switch reads no password line. `ReferenceCliFindingsTest` (hardening, persistence) also creates a first administrator on a fresh storage through `Main.createInitialAdmin`: the token and the password array are all `\0` afterwards - also after a refused, too short password - and the login with that password succeeds. `DemoAppFindingsTest` (`demo-standalone`) does the same for `DemoApp`: `Credentials` has a `char[]` component, the array handed to the authentication service (seen through a JDK dynamic proxy around the real `DemoAuthenticationService`) is all `\0` after a successful and after a rejected login, and the two-argument constructor without the switch reads no password line. The CLI tests construct `Main` / `DemoApp` with `SecretPrompt.visibleInput(...)`. Typing on a real terminal is not covered by an automated test. |

### The hardening preflight no longer passes a failed breach check silently (SL095, decision SL095-D1)

| Area | Change |
|---|---|
| `PasswordPreflight` of `demo-jcustos-standalone-hardening`, `-rest-hardening`, `-vaadin-hardening` and the three `PasswordPreflight.java.tmpl` templates, CWE-636, CWE-778, behaviour change | `isAcceptable(...)` and `policy(...)` build the composite with `CheckFailurePolicy.WARN` instead of `ALLOW`: a password the HIBP query could not judge still counts as not listed, and every failure is logged at WARN as `credential/compromised-check-failed` (under `ALLOW` the first failure and then at most one a minute, SL034). |
| First administrator, CWE-521, CWE-636 | Is screened with `CheckFailurePolicy.BLOCK` and refused while the check is unavailable: `PasswordPreflight.firstAdministratorPolicy(PasswordPolicy)` (new, standalone and REST, with `RETRY_LATER_REASON`) behind `HardeningBootstrapExtension.initialAdminPasswordPolicy`, and `PasswordPreflight.screenFirstAdministrator(char[])` (new, Vaadin) behind `PreflightPasswordPolicy`, which answers `RETRY_LATER` and no longer copies the password into a `String`. In the standalone layer the hook feeds the account policy (SL061), so every account the directory creates follows that rule (SL095-D1, option a). Until 00.86.00 the most privileged account was created on the length rule alone during an outage. |
| Inline block list, CWE-521 | Also lists typical weak passwords of twelve and more characters (`password1234`, `qwertyqwerty`, `123456789012`, `passwordpassword`, `administrator123`, `letmeinletmein`, ...); with the minimum length of twelve the short entries never matched. The list still only illustrates the layer. |
| Skills | `jcustos-standalone-hardening`, `jcustos-rest-hardening` and `jcustos-vaadin-hardening` describe the two paths; `ALLOW` needs a stated reason. |
| Tests | `PasswordPreflightBreachCheckTest` (new, all three hardening modules; the HIBP range API is a JDK `HttpServer` on loopback answering `503`, in front of it the real `HaveIBeenPwnedCompromisedPasswordChecker`): every failed check is one WARN line and the password passes the account path; the first administrator is refused with the retry reason; listed passwords are refused, also the long ones, without a network query. With `ALLOW` restored the two outage tests fail. End to end, during an outage of the same loopback range API: `ReferenceCliFindingsTest` (`demo-jcustos-standalone-hardening`) runs the real set-up of `Main` - `BootstrapWiring`, `HardeningBootstrapExtension`, the Eclipse-Store directory - and `FirstAdministratorBreachCheckOutageTest` (2, new, `demo-jcustos-rest-hardening`) `POST /api/setup` against the real `RestServer` on loopback: the set-up is refused with `RETRY_LATER_REASON` (`422` over REST), the store holds no administrator and the set-up stays open; once the check answers, the same token and password create the administrator. With `PasswordPreflight.policy(base)` back in `HardeningBootstrapExtension` these tests fail. `SkillTemplateFindingsTest` (`demo-jcustos-standalone-persistence`) checks that no preflight source or template contains `CheckFailurePolicy.ALLOW`, the first-administrator wiring of the templates, the `Main` and `Credentials` templates (SL086, SL092, SL108), and that the persistence `Main` template rendered with `STRICT` is the code of the tested reference. |

### The REST references start in `PRODUCTION` / `STRICT` with a logout service and a persistent login throttle (SL099)

| Area | Change |
|---|---|
| `RestServer` of `demo-jcustos-rest-hardening` and `demo-jcustos-rest-persistence`, the `jcustos-rest-persistence` template `RestServer.java.tmpl`, CWE-1188, CWE-307, behaviour change | `RestServer.MODE` is `STRICT` in the hardening reference and `PRODUCTION` in the persistence reference (the template's `{{BOOTSTRAP_PROFILE}}`). `start(...)` refuses a runtime with an ERROR finding in every mode (`requireNoErrors`, `IllegalStateException` starting with `RestServer.STARTUP_REFUSED`, new, experimental, naming the codes). A weaker mode for a local try-out is chosen by name with `-Djcustos.demo.bootstrap-mode=<mode>` (`RestServer.BOOTSTRAP_MODE_PROPERTY`, new, experimental); an unknown value refuses the start. `RestServer.runtime()` (new, experimental) returns the installed runtime. Until 00.86.00 both references ran in `DEVELOPMENT`, where the findings below were only warnings, and the same wiring did not start in `STRICT`. |
| `TokenLogoutService` (new, experimental, all three REST demos and the `jcustos-rest` template `TokenLogoutService.java.tmpl`), `AuthHandler.logout`, CWE-613 | The `LogoutService` of the bearer-token sessions, registered by all three `RestServer`s with `.logout(...)`: `CurrentSession` ends the token bound with `TokenLogoutService.inSessionOf(token, ...)`, `AllSessionsOfSubject` every token of the subject; each ended session's record is deleted, `LogoutPerformed` audited and every `LogoutListener` told. `POST /api/auth/logout` runs through the registered service and revokes the token afterwards in a `finally` block: a registered service that throws fails the logout with `500`, yet the token is revoked. `logout/missing-service` is gone. |
| `BootstrapExtension.loginAttemptPolicy()` (new hook, experimental), `BootstrapBuilder.apply`, `PersistenceBootstrapExtension` (REST persistence and hardening), CWE-307 | The highest-order extension that contributes a login throttle wins and goes to `.bruteForce(...)`. The persistence layer contributes a `StoreBackedLoginAttemptPolicy` over the framework storage's `loginAttemptStore()`, so a lockout survives a restart and `bruteforce/in-memory-with-shared-sessions` is gone. `PersistenceBootstrapExtension.useClock(Clock)` is a test seam. |
| `DefaultBootstrapExtension` (all three REST demos), `Router.handlerDiscovery(List)` (new, experimental) | The session lifetimes are set explicitly (`SESSION_IDLE_TIMEOUT`, 30 minutes, new; absolute `TokenStore.MAX_TOKEN_LIFETIME`), so `sessions/no-timeout-policy` is gone. The route table goes to `.discoverHandlers(...)`: a handler method that is neither restricted nor `@PublicRoute` is an ERROR at start-up instead of `deny-by-default/discovery-disabled` (the library's `ClassScanningRestHandlerDiscovery` skips the static handler methods of these demos). |
| Skills | `jcustos-rest-hardening/SKILL.md` gains the slot `{{BOOTSTRAP_PROFILE}}` = `STRICT`, `jcustos-rest-persistence/SKILL.md` the slot with `PRODUCTION`; `jcustos-rest/SKILL.md` describes the logout service, the explicit lifetimes and the discovery. This completes the REST part that SL086-D1 left open. |
| Tests | `HardenedReferenceStartupTest` (new, `demo-jcustos-rest-hardening`) and `PersistenceReferenceStartupTest` (new, `demo-jcustos-rest-persistence`), each with a real Eclipse-Store storage in a temporary directory and the real `RestServer` on loopback: the reference installs in its mode without `logout/missing-service`, `bruteforce/in-memory-with-shared-sessions`, `sessions/no-timeout-policy` and `deny-by-default/discovery-disabled`, with a `TokenLogoutService` and a `StoreBackedLoginAttemptPolicy` in the resolver; in `STRICT` the same chain without `.logout(...)` throws `JCustosBootstrapException` with `logout/missing-service`; five failed logins lock the account, and after a restart over the same storage the correct password still gets `429` with `Retry-After`; `POST /api/auth/logout` reaches a listener of the registered service, the old token answers `401`, the session record is deleted and `LogoutPerformed` is audited; the mode property accepts a mode by name and refuses an unknown one. `AccountPasswordAndSessionBoundsTest` (`demo-jcustos-rest`, real server on loopback): with a registered `LogoutService` that throws, `POST /api/auth/logout` answers `500` and the old token answers `401`. `HardeningSkillTemplateParityTest` renders `RestServer.java.tmpl`, `PersistenceBootstrapExtension.java.tmpl`, `SessionStoreProvider.java.tmpl` and `BootstrapWiring.java.tmpl` of `jcustos-rest-persistence` with `STRICT` and port 8083 to the hardening sources; `PersistenceSkillTemplateParityTest` renders them with `PRODUCTION`. With `DEVELOPMENT` or without the registrations the startup tests fail. |

### The REST user API holds every account to the length rule of the first administrator (SL091)

| Area | Change |
|---|---|
| `UsersHandler` of `demo-jcustos-rest`, `-rest-persistence`, `-rest-hardening` and the templates `jcustos-rest/references/UsersHandler.java.tmpl`, `jcustos-rest-hardening/references/UsersHandler.java.tmpl`, CWE-521, behaviour change | `POST /api/users` and `PUT /api/users/{id}/password` validate the password with `BootstrapBuilder.accountPasswordPolicy()` (new, experimental) and answer `422` with the reason when it is refused; nothing is created or changed. The policy is `MinimumLengthPasswordPolicy(BootstrapBuilder.MIN_PASSWORD_LENGTH)` (12 code points, new constant, experimental) passed through every extension's `BootstrapExtension.accountPasswordPolicy(PasswordPolicy)` (new hook, experimental). The copy of the password the check sees is overwritten afterwards. Until 00.86.00 the base and persistence layers accepted any password, the empty one included, and the hardening layer ran only the block list and the breach check. |
| `HardeningBootstrapExtension`, `PasswordPreflight` (REST hardening) | The extension contributes `PasswordPreflight.policy(base)` as the account policy, with `CheckFailurePolicy.WARN` (decision SL095-D1), so the length rule runs first and holds during a breach-check outage. The Javadoc of `PasswordPreflight` no longer claims that the first-administrator bootstrap uses `policy(...)`. |
| `BootstrapWiring` (REST persistence and hardening), `BootstrapBuilder.firstAdministratorPasswordPolicy()` (new, experimental) | The first administrator starts from the same constant: `MIN_ADMIN_PASSWORD_LENGTH` is `BootstrapBuilder.MIN_PASSWORD_LENGTH`. The default of `BootstrapExtension.initialAdminPasswordPolicy(base)` applies the extension's account hook, so a layer that adds checks for every account adds them for the first administrator too. |
| Not part of this change | A check in the user directory itself (`createUser`, `changePassword`) for code that bypasses `UsersHandler` - the REST directories take a password hasher, not a policy. |
| Tests | `AccountPasswordAndSessionBoundsTest` (new, `demo-jcustos-rest`, real server on loopback): an empty and an eleven-character password are refused with `422` on create and on change, no account is created and the old password still works; twelve characters are accepted; eleven emoji (22 `char`s) are refused, twelve accepted. `HardenedReferenceStartupTest` (`demo-jcustos-rest-hardening`): the same over the Eclipse-Store directory; while the online check answers `CheckFailed`, an eleven-character password is still refused and a twelve-character one created; account policy, first-administrator policy and `MIN_ADMIN_PASSWORD_LENGTH` report the same minimum. `RestSkillDemoSecurityTest` (hardening) checks the block list with `password1234`, which passes the length rule. |

### The REST start banner points to the token file; the bootstrap Javadoc says what is printed (SL100)

| Area | Change |
|---|---|
| `RestServer.main` of `demo-jcustos-rest-persistence`, `-rest-hardening` and the template, CWE-532 | The banner reads `RestServer.FIRST_START_HINT` and `SETUP_HINT` (new, experimental): the token is in the file named above, readable by the service user only; its value goes to `POST /api/setup`. `RestServer.launch(port, out)` starts the server and prints the banner. Until 00.86.00 the banner said "Look on stdout for the bootstrap token", while `FileBootstrapTokenOutput` prints only the path - and pointed operators to the console output of the token. |
| `BootstrapWiring` Javadoc of the six persistence and hardening demos (REST, standalone, Vaadin) and the three `BootstrapWiring.java.tmpl` templates | The token is persisted to the token file (REST, standalone: `AppStoragePaths.bootstrapTokenFile()` in the framework sub-directory of the storage) and only the path is printed; `ConsoleBootstrapTokenOutput` prints the token itself and is meant for local development only. |
| `jcustos-vaadin-persistence/SKILL.md`, `jcustos-rest-persistence/SKILL.md`, `PersistenceBootstrapExtension` Javadoc of `demo-jcustos-vaadin-persistence`, `-vaadin-hardening` and the `jcustos-vaadin-persistence` template | They say the same: the token is written to the token file, and stdout or the start-up banner shows only the path. The verification block of `jcustos-vaadin-persistence/SKILL.md` no longer reads "bootstrap token on stdout" but points to the token file. |
| POM descriptions, `PasswordPreflight` | The `<description>` of the three REST demos names their real scope (no default accounts in persistence and hardening; the seed accounts of `demo-jcustos-rest` only behind the development switch). The unresolved slot rest "(if true=true)" in the `PasswordPreflight` of the three hardening demos is gone; the templates and `pom-snippet.xml.tmpl` render "online check enabled: true" instead. The Javadoc of the persistence and hardening `RestServer` no longer mentions seed accounts. |
| Tests | `HardenedReferenceStartupTest` and `PersistenceReferenceStartupTest`: with a real `FileBootstrapTokenStore` and `FileBootstrapTokenOutput` in a temporary directory and `System.out` captured, the start prints the absolute path of the token file and never the token value, the banner names the file, and `POST /api/setup` with the value from the file creates the administrator. `BootstrapTokenTextScanTest` (new, `demo-jcustos-rest-persistence`) finds none of "prints both the path and the token", "Look on stdout for the bootstrap token", "token on stdout", "lands on stdout", "stdout / token file", "stdout / the token file", "console banner / token file" and "true=true" in any demo source, skill template or `SKILL.md`. |

### A `@PublicRoute` handler class no longer skips the drift check for its restricted methods (SL105)

| Area | Change |
|---|---|
| `Router` of the three REST demos and `jcustos-rest/references/Router.java.tmpl`, CWE-613, CWE-285, behaviour change | `Router.Route` carries an `Access` (new enum, experimental: `RESTRICTED`, `PUBLIC`, `OPEN_BY_OMISSION`), decided once when the route is built with the authorisation filter's own lookups: a restriction on the method wins, `@PublicRoute` counts only without one. The drift filter and the activity recording (SB39) run for every restricted route. Until 00.86.00 the router counted `@PublicRoute` on the handler class first, so a stale token kept working on a restricted method of such a class. |
| `RestAuthorizationFilter.isRestricted(Method, Class)` (new, experimental, `jCustos-rest`) | Tells whether a restriction applies to a handler method as it runs on the handler class, with the scanner the filter uses. |
| Tests | `HardenedReferenceStartupTest` (`demo-jcustos-rest-hardening`, real version store and filters on a JDK `HttpServer`): on a `@PublicRoute` class, the restricted method answers `401` without a token, `200` with a fresh one (and records the activity), and `401` with `WWW-Authenticate: SessionStale` after a role assignment, with `SessionStale` audited; the unrestricted method stays public. `AccountPasswordAndSessionBoundsTest` (`demo-jcustos-rest`): the three access values and the discovery of a method that is neither restricted nor public. |

### The REST token store is bounded and ends the session records (SL110)

| Area | Change |
|---|---|
| `TokenStore` of the three REST demos and the template, CWE-770, CWE-459, behaviour change | `issue(...)` sweeps at most once per `SWEEP_INTERVAL` (one minute, new) and `all()` on every call: an entry past `MAX_TOKEN_LIFETIME` or not rated active by the session policy is removed. An account holds at most `MAX_SESSIONS_PER_USER` (10, new) sessions; the next login revokes the oldest. The store holds at most `MAX_SESSIONS` (`CapacityBound.DEFAULT_MAX_ENTRIES`, new); a login beyond that throws `IllegalStateException` with `CAPACITY_EXCEEDED` (`rest/token-store-capacity-exceeded`, new), which `AuthHandler.login` answers with `503` and `Retry-After`. Every removal runs through one method that marks the session record `EXPIRED` or `REVOKED`. The per-account index behind the cap, `sessionsOf` and `revokeAllOf` changes only inside atomic `compute` sections of its map, and `revokeAllOf` is synchronised with `issue`, so a login while the account's last session ends (a logout, an expiry) is never left out of the index: `revokeAllOf` after a password change or an account deletion reaches it, and the cap counts it. `all()` - `GET /api/sessions` - lists only live sessions; `sessionsOf(userId)` and `expireOrphanedRecords()` are new (experimental). Until 00.86.00 a token that was never presented again stayed in the heap for the life of the JVM, and its record stayed `ACTIVE`. |
| `SessionStoreProvider` of the three REST demos and both templates; `RestServer` (persistence, hardening) | The store is wrapped in a `SweepingSessionStore` over the session policy the resolver holds. The start marks the `ACTIVE` records of an earlier run `EXPIRED` (`TokenStore.expireOrphanedRecords()`); a session store shared by several nodes needs a node-aware clean-up instead. |
| Tests | `AccountPasswordAndSessionBoundsTest` (new, `demo-jcustos-rest`, the real `TokenStore` and session store, time through `useClock` with real clocks): three tokens, 13 hours later a fourth login - `all()` holds only the new one, the old references are gone from both maps and their records `EXPIRED`; an idle session is not listed by `GET /api/sessions` and its record is `EXPIRED`; the eleventh session of an account ends the first (`REVOKED`); `MAX_SESSIONS` live sessions refuse the next with `CAPACITY_EXCEEDED`; an orphaned `ACTIVE` record is marked `EXPIRED`, a live one stays; `revokeAllOf` marks the records `REVOKED`; in 20,000 rounds of a logout of an account's only session running at the same moment as a new login of that account on two threads, the new session is listed by `sessionsOf` and ended by `revokeAllOf` (before the fix the new token dropped out of the index within a few hundred rounds, or the login failed with a `NullPointerException`). `PersistenceReferenceStartupTest` (`demo-jcustos-rest-persistence`): after a restart over the same Eclipse-Store storage no record of the earlier run is `ACTIVE`. |

### Every account the Vaadin role administration creates passes a password policy (SL066, decision SL066-D1)

| Area | Change |
|---|---|
| `UserDirectory.createUser` of `demo-jcustos-vaadin`, `-vaadin-persistence`, `-vaadin-hardening` (`InMemoryUserDirectory`, `PersistentUserDirectory`) and the templates `UserDirectory.java.tmpl`, `InMemoryUserDirectory.java.tmpl` (`jcustos-vaadin`), `PersistentUserDirectory.java.tmpl` (`jcustos-vaadin-persistence`), CWE-521, behaviour change | The directory validates the password with its `passwordPolicy()` (new, experimental) before anything is hashed and answers `UserDirectoryError.PASSWORD_POLICY_VIOLATION` (new) when it is refused; nothing is stored, no id is issued and nothing is audited. The check runs before the directory's lock is taken, as the breach check may wait for the network, and the `char[]` copy it sees is overwritten afterwards. `addUser` stays the internal path of fixed start accounts and applies no policy. Until 00.86.00 the "New user" dialog took any password that was not empty: `x9` became a user account and `a1` an administrator account. |
| `BootstrapBuilder`, `BootstrapExtension` (the three Vaadin demos, `jcustos-vaadin` templates) | `BootstrapBuilder.MIN_PASSWORD_LENGTH` (12 code points, new constant, experimental) and `BootstrapBuilder.accountPasswordPolicy()` (new, experimental): `MinimumLengthPasswordPolicy(12)` passed through every extension's `BootstrapExtension.accountPasswordPolicy(PasswordPolicy)` (new default hook, experimental), as in the REST and standalone skills (SL061, SL091). |
| `HardeningBootstrapExtension`, `PreflightPasswordPolicy`, `PasswordPreflight` (`demo-jcustos-vaadin-hardening`, `jcustos-vaadin-hardening` templates) | The extension contributes `PreflightPasswordPolicy.forAccounts(base)` (new, experimental): the length rule first, then the block list and the HIBP range query through `PasswordPreflight.screenAccount(char[])` (new, experimental) with `CheckFailurePolicy.WARN` (decision SL095-D1); a listed password is refused with `PreflightPasswordPolicy.REJECTED`. `AdminRolesView` no longer calls `PasswordPreflight.isAcceptable` itself. |
| First administrator (`BootstrapWiring` of the persistence and hardening demos, `PreflightPasswordPolicy.MIN_LENGTH`), behaviour change | `DEFAULT_MIN_PASSWORD_LENGTH` and `PreflightPasswordPolicy.MIN_LENGTH` are `BootstrapBuilder.MIN_PASSWORD_LENGTH` (12; 8 before), so the set-up and the role administration follow one length rule (decision SL066-D1, option b). |
| `AdminRolesView` (both variants, both templates) | The password field shows "At least 12 characters." as helper text; a refusal names the minimum length when the password is too short, otherwise one general text that never names the list that matched (CWE-209). `reportRefusal` covers the new error. |
| Skills | `jcustos-vaadin/SKILL.md`, `jcustos-vaadin-persistence/SKILL.md` and `jcustos-vaadin-hardening/SKILL.md` describe the account policy, the hook and the new floor. |
| Tests | `AccountPasswordPolicyBrowserlessTest` (new in the three demos), in the real `AdminRolesView` after a real login: `x9` as `USER` and `a1` as `ADMIN` are refused with a notice and no account is created; a password of twelve characters or more creates an account that logs in; the dialog shows the minimum length; the directory itself refuses `x9` with `PASSWORD_POLICY_VIOLATION` and issues no id; six emoji (twelve `char`s) and eleven characters are refused, twelve accepted. In the hardening demo against a loopback range API (`LoopbackHibp`, new test helper): a listed password of 25 characters is refused with `REJECTED`, `password1234` from the local list is refused, a short password never reaches the range API, and with the range API unreachable `a1` is still refused while a strong password is accepted. `FirstAdministratorBrowserlessTest` checks the block list with `password1234`, which passes the new length rule. `SkillTemplateParityTest` renders the changed templates to the demo sources. |

### `StoredUser` and the REST `Credentials` mask their secrets in `toString()` (SL070, with SL072)

| Area | Change |
|---|---|
| `Credentials` of `demo-jcustos-rest`, `-rest-persistence`, `-rest-hardening` and `jcustos-rest/references/Credentials.java.tmpl`, CWE-532 | `toString()` prints `password=***`; the user name stays. |
| `StoredUser` (top level in the six persistence and hardening demos of the Vaadin, REST and standalone skills, and the three `StoredUser.java.tmpl`), the private `StoredUser` of `InMemoryUserDirectory` (`demo-jcustos-vaadin`, `-rest`, `-standalone` and their templates), `InMemoryDemoUserDirectory.StoredUser` (`demo-vaadin`), `UserDirectory.Stored` (`demo-standalone`), CWE-532, CWE-312 | `toString()` prints `passwordHash=***`. Until 00.86.00 the generated record `toString()` wrote the password hash - salt and derived bytes included - into any log line or exception message that formatted the record; SL072 had covered the Vaadin `Credentials` only. |
| Tests | `SecretBearingRecordToStringGuardTest` (new in `demo-jcustos-vaadin`, `-vaadin-persistence`, `-vaadin-hardening`, `-vaadin-rest-client`, `-rest`, `-rest-persistence`, `-rest-hardening`, `-standalone`, `-standalone-persistence`, `-standalone-hardening` and `demo-standalone`): no record of the module with a secret component (`password`, `passwordHash`, `token`, `secret` …) uses the generated `toString()`, and each such record, built with a synthetic secret, does not print it. The guards of `demo-vaadin` and `demo-vaadin-rest-client` also recognise `passwordHash`. |

### The user store of the Vaadin hardening demo is owner-only (SL085, decision SL085-D1)

| Area | Change |
|---|---|
| `EclipseStoreUserDirectoryPersistence` (`demo-jcustos-vaadin-hardening`), CWE-276, CWE-59, behaviour change | The storage directory goes through `StorageTreeHardening.requireOwnerOnlyDirectory` (mode `0700`, no symbolic link, no foreign owner), the storage starts with `StorageTreeHardening.startOwnerOnly` (files `0600`), and `close()` restricts the files again. An existing store with wider modes is restricted when it is opened. A refusal is an `IllegalStateException` starting with `EclipseStoreUserDirectoryPersistence.STORAGE_PERMISSIONS_CODE` (new, experimental, `persistence/storage-permissions`). The path stays where it was (decision SL085-D1, option b: no data migration). Until 00.86.00 user names, password hashes and roles were written with the process's default modes and through a symbolic link. |
| Tests | `EclipseStoreUserDirectoryPersistencePermissionsTest` (new, POSIX only): a new store under a `0755` parent is owner-only before and after a real login; a store with modes `0755`/`0644` becomes owner-only when opened; a symbolic link as the storage directory is refused and its target stays empty; the code matches the library's. |

### Emergency status changes check the override window and leave a run summary (SL037, decision SL037-D1)

| Area | Change |
|---|---|
| `MassCredentialStatusChange.forceAllToStatus`, CWE-672, behaviour change | The `EmergencyPolicyOverride` must be in effect at the moment of the run (`effectiveFrom <= now < effectiveTo`); an expired or not yet effective override is refused with an `IllegalStateException` before any account is touched, and a WARN line `credential/mass-change-override-not-in-effect` names the incident and the window (decision SL037-D1, option a). Until 00.86.00 the window was recorded but never checked, so an override of a closed incident could still lock or re-enable every listed account. |
| `EmergencyPolicyOverride.isInEffectAt(Instant)` (new, experimental) | The window check on the record: start inclusive, end exclusive. The Javadoc states that `authorisedBy` is declared by the caller and not signed. |
| `CredentialMassStatusChanged` (new `AuditEvent` record, experimental), CWE-778 | After every accepted run one summary event carries the incident id, the reason, the operator (`authorisedBy`), the window, the target status and the counts of the `Report` (changed, already at target, not found, stale, rotation required, audit failures, revocation failures). The operator and incident texts are scrubbed and bounded to 128 characters. The event has no principal; `AuditEventFields` lists it among those records, `RingBufferAuditSink` treats it as privileged. A refused summary counts as one more `auditFailures`. Until 00.86.00 the per-account `CredentialStatusChanged` events named neither the incident nor the operator, and a run without changes left no trace at all. |
| Demos and playbooks | `demo-rest`, `demo-vaadin` and `demo-vaadin-rest-client` show the new event in their audit views. The playbooks `audit-review-checklist.md`, `rollback-boundaries.md`, `account-takeover.md` and `pepper-compromise.md` name the summary event and the window rule. |
| Tests | `MassCredentialStatusChangeOverrideTest` (new): the summary names incident, reason, operator, window and counts; an expired and a future override are refused and nothing changes; the end of the window is refused and its start accepted; a refused summary is counted; a long operator id with control characters is scrubbed and bounded. `MassCredentialStatusChangeTest` counts the summary event; `AuditEventFieldsTest` covers the new record. |

### The Vaadin skill seeds its demo accounts in development mode only (SL065, decision SL065-D1)

| Area | Change |
|---|---|
| `JCustosBootstrapInitListener`, `InMemoryUserDirectory` (`demo-jcustos-vaadin`, `jcustos-vaadin` templates), CWE-1188, CWE-798, behaviour change | `-Djcustos.demo.insecureDemoAccounts=true` is refused outside `DEVELOPMENT`: the listener checks the preferred mode of the starter profile before the install and the mode of the running runtime after it, and stops the start with an `IllegalStateException` (`... is a development switch and is refused in <mode> mode`). The directory no longer seeds `admin/admin` and `user/user` in its constructor; the listener calls `seedInsecureDemoAccounts()` (new, idempotent) after the mode check. Until 00.86.00 a build switched to `productionDefaults()` or `strictDefaults()` still created both accounts when the property was set. |
| Switch names | The Vaadin family keeps `jcustos.demo.insecureDemoAccounts`, the REST family `jcustos.demo.insecure-seed-accounts` (decision SL065-D1, option b). |
| Skills | `jcustos-vaadin/SKILL.md` and `jcustos-vaadin-hardening/SKILL.md` describe the binding of the switch to the mode. |
| Tests | `InsecureDemoAccountsModeBrowserlessTest` (new): production and strict refuse the switch, the directory of the provider starts empty, development seeds the two accounts once, and without the switch development and production start without accounts. `DemoDefaultsBrowserlessTest` checks that the constructor no longer seeds. `SkillTemplateParityTest` renders the changed templates. |

### The skill templates mask the password of `Credentials` and say so (SL071)

| Area | Change |
|---|---|
| `Credentials.java.tmpl` (`jcustos-rest`, `jcustos-standalone`, `jcustos-vaadin`), CWE-532 | The masked `toString()` came with SL070, SL072 and SL086 (commits `656a2598`, `cb432c98`, `8e8cabc1`). New: the template table of the three base skills tells the reader to keep the override and to log the user name, never the record or the password. |
| Tests | `SkillTemplateSecretRecordTest` (new in `demo-jcustos-rest`): every record of a `*.java.tmpl` with a secret-bearing component declares `toString()`, and the three `Credentials.java.tmpl`, rendered and compiled with the JDK compiler, print the user name but not a synthetic password. |

### The bootstrap texts name the token file and only the file (SL081, with SL100)

| Area | Change |
|---|---|
| `Main` (`demo-jcustos-standalone-persistence`, `-standalone-hardening`, `Main.java.tmpl`), CWE-532 | The set-up prompt reads "Bootstrap token (read it from `<absolute path>`)"; until 00.86.00 it pointed to "the startup log" as well, which never carries the token. |
| `SetupView` (`demo-jcustos-vaadin-persistence`, `-vaadin-hardening`, `SetupView.java.tmpl`) | The hint names the absolute path of `BootstrapWiring.DEFAULT_TOKEN_FILE`; "printed on the server console" is gone. |
| `BootstrapWiring` (REST and standalone persistence and hardening demos, both templates), skill slot tables | The Javadoc refers to `AppStoragePaths.bootstrapTokenFile()`, which lies below `jcustos-store/`; the slot `BOOTSTRAP_TOKEN_FILE` of `jcustos-rest-persistence` and `jcustos-standalone-persistence` is documented as derived from it. The Vaadin persistence skill names its default with the jCustos directory name. |
| Tests | `BootstrapTokenTextScanTest` rejects "startup log", "server console" and the token paths without `jcustos-store/`, and checks the two slot rows. |

### The skill template sets are complete and the hardening layer refuses to run half-wired (SL087)

| Area | Change |
|---|---|
| Template names | `services-JSentinelVersionStore.tmpl` is now `services-JCustosVersionStore.tmpl` (three hardening skills), `JSentinelStorageProvider.java.tmpl` is `JCustosStorageProvider.java.tmpl` (three persistence skills), `JSentinelBootstrapInitListener.java.tmpl` is `JCustosBootstrapInitListener.java.tmpl` (`jcustos-vaadin`). Until 00.86.00 the tables named the new names while the files carried the old ones. |
| Template tables, CWE-636 | Every table names exactly the files of its `references` directory: `services-BootstrapExtension.tmpl` (APPEND) in the REST and standalone hardening and persistence layers, the bootstrap templates of `jcustos-rest` and `jcustos-standalone`, `AppStoragePaths.java.tmpl` of `jcustos-vaadin-persistence`. A project rendered from the old tables missed the registration of `HardeningBootstrapExtension` or `PersistenceBootstrapExtension`, and the layer did not run. |
| `HardeningBootstrapExtension` (three hardening demos and templates), behaviour change | `contributeSessions` refuses the start with an `IllegalStateException` (`MISSING_VERSION_STORE`, `MISSING_SUBJECT_ID_RESOLVER`, new constants) when no `JCustosVersionStore` or no `SubjectIdResolver` is registered; until 00.86.00 it skipped the binding silently and no role change ended a session. |
| `BootstrapBuilder` (all nine skill demos, three templates), `VersionBumper` (hardening) | `BootstrapBuilder` logs the applied extensions with their order on INFO (`APPLIED_EXTENSIONS_CODE` = `security/bootstrap-extensions`, new, experimental), and WARN when there is none. `VersionBumper.bump` logs ERROR `security/version-store-missing` (`MISSING_STORE_CODE`) when it finds no store. |
| Tests | `SkillTemplateSetConformityTest` (new in `demo-jcustos-rest`): per skill, table and `references` agree, no template carries the jSentinel name, and every shipped `...BootstrapExtension.java.tmpl` is registered in its `services-BootstrapExtension.tmpl`. `HardeningRegistrationTest` (new in the three hardening demos): a missing store and a missing resolver are refused with nothing bound, both are bound when present, and the demo registers store, resolver and extension. The parity tests render the changed templates. |

### The online breach check of the hardening skills is a switch (SL088)

| Area | Change |
|---|---|
| `PasswordPreflight.java.tmpl` (`jcustos-rest-hardening`, `jcustos-vaadin-hardening`, `jcustos-standalone-hardening`), CWE-684, CWE-201, behaviour change | The slot `HIBP_ENABLED` now decides whether the online check exists: `HIBP_ENABLED = false` renders a preflight with the local blocklist only, which neither references nor loads `jCustos-credentials-hibp`. Until 00.86.00 the slot only appeared in a comment, the REST template even carried the literal `true`, and every rendering sent password prefixes to the HIBP range API. With `true` the template loads the new `HibpPreflight` by name and refuses the class initialisation with `hibp/preflight-layer-missing` when it is missing, rather than fall back silently to the local check. |
| `HibpPreflight.java.tmpl` (new, three hardening skills), `pom-snippet-hibp.xml.tmpl` (new) | The only class that refers to `HaveIBeenPwnedCompromisedPasswordChecker`; rendered, with the dependency snippet `pom-snippet-hibp.xml.tmpl`, only when `HIBP_ENABLED = true`. `pom-snippet.xml.tmpl` names `jCustos-crypto-bc` alone. |
| Skills, demos | The three SKILL.md files describe the switch, its templates and the migration. The three hardening demos are rendered with `true` and carry `HibpPreflight`. |
| Tests | `HibpSwitchSkillTemplateTest` (new in `demo-jcustos-rest-hardening`): rendered with `false`, the preflight compiles and runs on a class path without `jCustos-credentials-hibp` and sends no query to a loopback range API; rendered with `true` without `HibpPreflight`, the class initialisation fails with `hibp/preflight-layer-missing`; with both classes one query reaches the loopback API and a listed password is refused. The parity tests of the three hardening demos cover both templates. |

### The back-channel session registry of the Vaadin OIDC hardening skill is cleaned up and bounded (SL093)

| Area | Change |
|---|---|
| `VaadinBackChannelSessionRegistry.java.tmpl`, CWE-401, CWE-770 | The registry is bounded by `CapacityBound.DEFAULT_MAX_ENTRIES` and evicts the oldest registration from both of its indexes under one lock. Until 00.86.00 its map of wrapped sessions grew with every login and only the index was ever cleaned. |
| `BackChannelLogoutInitListener.java.tmpl` | Registers a `VaadinSessionRegistryCleanup` over the registry as session-destroy listener, so a destroyed session leaves both indexes. |
| `jcustos-vaadin-oidc-hardening/SKILL.md` | The callback registers the session in `onSessionRotated(...)`, after the session id rotation; registering in `onTokens(...)` recorded the pre-rotation id. |
| Tests | `BackChannelRegistrySkillTemplateTest` (new in `jCustos-identity-oidc-vaadin`): a destroyed session leaves both indexes, the bound keeps the newest entries and the evicted one is no longer terminated, and the listener, registry and SKILL.md carry the wiring. |

### The persistence skills keep the store out of the project (SL096, decision SL096-D1)

| Area | Change |
|---|---|
| `AppStoragePaths.java.tmpl` (three persistence skills) and the REST and standalone persistence and hardening demos, CWE-538, CWE-1188, behaviour change | New `requireSafeBaseDir(JCustosBootstrapMode)`: a relative storage base - the built-in default `./data/...` - is refused in `PRODUCTION` and `STRICT` with `storage/base-dir-relative`, naming `-Dapp.storage.dir`, and logged at WARN in every other mode; a base inside a git work tree is logged at WARN in every mode (`storage/base-dir-in-work-tree`) (decision SL096-D1, option a). `RestServer.start` and `Main.installSecurity` call it before the bootstrap. Until 00.86.00 the store, with password hashes, session and audit records and the bootstrap token, lay below the working directory and nothing kept it out of a commit. |
| `JCustosStorageProvider.java.tmpl` (`jcustos-vaadin-persistence`) | Calls `requireSafeBaseDir(null)`: the mode is not known when the store opens, so the Vaadin skill only warns. |
| Skills | The three persistence SKILL.md files gain the step "Keep the store out of version control": `.gitignore` lines for the store and `*.token`, an absolute `-Dapp.storage.dir` outside the project (and, for Vaadin, the WAR and the web root), and a check for a store committed before 00.87.00. |
| Demo builds | The four REST and standalone persistence and hardening demos set `app.storage.dir` to `${project.build.directory}/test-data` in Surefire; their tests no longer write `./data/...` into the module directory. |
| Tests | `StorageBaseLocationTest` (new in `demo-jcustos-rest-persistence`): a relative base and the built-in default are refused in `PRODUCTION` and `STRICT`, `DEVELOPMENT` warns, a base below a `.git` directory warns, an absolute base outside a work tree starts quietly, and the three skills carry the step and the calls. |

### The Vaadin skills say why a login without a session record is undone (SL090)

| Area | Change |
|---|---|
| `jcustos-vaadin-persistence/SKILL.md`, `jcustos-vaadin-hardening/SKILL.md`, CWE-390, CWE-778 | The undo of a login whose session record cannot be written came with SL106 (commit `01778582`). New: both skills explain that a session without a record is neither listed nor revocable and that copies take over `recordSession` and `onSessionRotated`. |
| Tests | `SessionRecordFailureSiblingsTest` (new in `demo-jcustos-vaadin-persistence`): the five Vaadin demo login views and both templates log the exception class, never the message, and end the unrecorded session; the persistence skill carries the explanation. |

### The role check of the Vaadin skill demos counts the role hierarchy (SL104)

| Area | Change |
|---|---|
| `RoleAccessEvaluator` (the four `demo-jcustos-vaadin*` modules, `RoleAccessEvaluator.java.tmpl` of the `jcustos-vaadin` skill), JS-SEC-011, CWE-863, behaviour change | The required roles are matched with `RoleMatcher.containsAnyImplied(...)` against `JCustosServiceResolver.roleHierarchy()`, as `RoleBasedAccessEvaluator` does: a subject whose role implies a required role is admitted. Until 00.86.00 the names were compared literally, so a configured `RoleHierarchy` had no effect on `@VisibleFor` routes. Without a hierarchy the answer is unchanged. The check of the subject before the role list came with SL084 (commit `01778582`). |
| `VisibleFor` (the four demos, `VisibleFor.java.tmpl`) | The Javadoc states the hierarchy matching and that an empty list means any signed-in subject, never anyone; a public route uses `@PublicRoute`. |
| `jcustos-vaadin/SKILL.md` | The section on an empty role list names the hierarchy matching. |
| Tests | `RoleAccessEvaluatorTest` (four demos): an implied role is granted, a hierarchy grants only what it implies. `VisibleForNavigationBrowserlessTest` (new, `demo-jcustos-vaadin`; real navigation, real directory and authorisation service): an anonymous visitor of a `@VisibleFor({})` route ends on the login view, a signed-in user reaches it; a user is refused an `ADMIN` route without a hierarchy and reaches it with one that implies `ADMIN`. `SkillTemplateParityTest` checks `VisibleFor.java.tmpl` in the three layer modules and both templates in `demo-jcustos-vaadin-rest-client`. Without the change the two hierarchy tests fail. |

### The REST and standalone skill directories and demo-rest audit the acting administrator (SL113, decisions SL113-D1 and SL113-D2)

| Area | Change |
|---|---|
| `UserDirectory` (`demo-jcustos-rest`, shared by `demo-jcustos-rest-persistence` and `demo-jcustos-rest-hardening`; `UserDirectory.java.tmpl` of the `jcustos-rest` skill), CWE-778, API change of the reference code | `createUser`, `deleteUser`, `assignRole` and `revokeRole` take the subject id of the acting administrator as a last parameter `actorId`, as SL114 did for the Vaadin skills. The signatures without it remain as deprecated `default` methods that pass `null`, for the system path only. |
| `InMemoryUserDirectory`, `PersistentUserDirectory` (the three REST demos, `InMemoryUserDirectory.java.tmpl`, `PersistentUserDirectory.java.tmpl` of `jcustos-rest-persistence`), behaviour change | `UserCreated.createdBy`, `UserDeleted.deletedBy`, `RoleAssigned.assignedBy` and `RoleRevoked.revokedBy` carry that id. The start accounts of `addUser` are the only accounts audited with the actor `null` ("anonymous or system" in the contract of `jCustos-core`). |
| `UsersHandler` (the three REST demos, `UsersHandler.java.tmpl` of `jcustos-rest` and `jcustos-rest-hardening`), behaviour change | Passes `subject.subjectId()` of the subject the authorisation filter checked. |
| `UserDirectory`, `InMemoryUserDirectory`, `PersistentUserDirectory` (`demo-jcustos-standalone`, `-persistence`, `-hardening`; the templates of `jcustos-standalone` and `jcustos-standalone-persistence`), API change of the reference code | `addUser(String, char[], User, String)`, `deleteUser(Long, String)`, `assignRole(Long, AuthorizationRole, String)` and `revokeRole(Long, AuthorizationRole, String)` are new and audit the actor; `addUser(String, char[], User)` is the system's path, the old `deleteUser`, `assignRole` and `revokeRole` are deprecated `default` methods that pass `null`. The CLIs of the demos have no administration command, so no caller changes. |
| `DemoUserStore`, `DemoHandlers` (`demo-rest`), behaviour change | `create`, `deleteUser` and `setRole` take the actor; `POST`, `PUT` and `DELETE` on `/api/admin/users` pass the caller's subject id - in this demo the user name (SB32). The signatures without an actor remain (`deleteUser` and `setRole` deprecated); `register` stays the system's path. |
| Decisions | SL113-D1: the actor is an explicit parameter, as in SL114, not read implicitly from a subject store. SL113-D2: the events keep the contract of `jCustos-core` - `UserCreated` and `UserDeleted` name the account by user name, `RoleAssigned` and `RoleRevoked` by subject id (the account's id in the skill demos, the user name in `demo-rest`); the interface Javadoc states it. |
| `jcustos-rest/SKILL.md`, `jcustos-standalone/SKILL.md` | Name the actor parameter and the naming of the account in the four events. |
| Tests | `AdministratorActorAuditTest` (new in the three REST demos; real `HttpServer` on loopback, real directory, the `StoreBackedJCustosAuditService` of `jCustos-core`): create, assign, revoke and delete over HTTP by the first administrator carry its id, by a second administrator that one's id; a system account is audited without an actor; the directory audits the given actor and the deprecated signatures the system; the source holds no fixed `null` actor. `AdministratorActorAuditTest` (new in the three standalone demos): the same lifecycle against the directory, two actors told apart, the signatures without an actor audit `null`, the seed accounts of `demo-jcustos-standalone` without an actor. `DemoAdministratorActorAuditTest` (new, `demo-rest`; real `DemoRestServer`, events read through `GET /api/audit`): the changes of `admin` and of a second administrator carry their names. Without the change the actors are `null`. The parity tests check the rendered templates. |
| Known gaps | An event that names the account by id and one that names it by user name cannot be joined from the trail alone; a combined field would need new fields in the `jCustos-core` records (option (c) of SL113-D2, left for a later version). |

### The Vaadin skill bootstrap refuses to start without its services (SL115)

| Area | Change |
|---|---|
| `JCustosBootstrapInitListener` (the four `demo-jcustos-vaadin*` modules, `JCustosBootstrapInitListener.java.tmpl` of the `jcustos-vaadin` skill), CWE-636, behaviour change | The listener loads `AuthenticationService` and `AuthorizationService` through `ServiceLoader` and requires exactly one implementation of each. With none it throws `IllegalStateException` naming the service and the usual cause (the order of `jCustos-autoservice-processor` and `jCustos-autoservice-annotations` in `<annotationProcessorPaths>`, the generated `META-INF/services` entry, a shade plugin without `ServicesResourceTransformer`); with more than one it names them all. Until 00.86.00 it returned silently, the application started without deny-by-default and without the role check of the skill. |
| `JCustosBootstrapInitListener` (the four demos), behaviour change | The start runs under a lock and is marked done only after it succeeded, so a failed start is retried by the next service initialisation instead of being skipped. `demo-jcustos-vaadin-persistence` and `demo-jcustos-vaadin-rest-client` gain the same `bootstrapOnce()` as the other two. |
| `jcustos-vaadin/SKILL.md` | The pitfall on the annotation-processor order names the refusal. |
| Tests | `BootstrapServiceDiscoveryBrowserlessTest` (new in the four demos; a real class loader that hides the services file, or one that adds a second implementation): a missing `AuthenticationService` or `AuthorizationService` and two implementations are refused with a message that names the service, deny-by-default stays off; after the failure the start is not marked done, and with the services back it succeeds and turns deny-by-default on; the source holds no silent fallback. Without the change the start returns silently and the tests fail. |

### A REST request no longer audits under the id of an orphaned Vaadin request (SC087, addition to RF01 of 00.84.00, JS-SEC-066, CWE-488, CWE-778)

| Area | Change |
|---|---|
| Cause | A Vaadin request refused by an interceptor registered after `VaadinAuditCorrelation` never reaches `requestEnd`, so its correlation scope stayed open on the worker thread until the next Vaadin request (the RF01 fallback). A REST request served on the same thread in the meantime took that scope over: its `AccessDenied` was filed under the refused request's id. The statement in the 00.84.00 notes that the scope never outlives its request held for Vaadin requests only. |
| `AuditCorrelation.ScopeOrigin` (new, experimental) | Every scope records who opened it - `APPLICATION` (`open`, `openFor(view)`), `REST_REQUEST` or `VAADIN_REQUEST` (`openFor(view, origin)`); `currentOrigin()` reports the origin of the current scope. |
| `RestAuditCorrelation` | `run` and `call` take over an open `APPLICATION` or `REST_REQUEST` scope as before. Inside a `VAADIN_REQUEST` scope they open a nested scope with an id of their own, restore the Vaadin scope afterwards and log WARN `audit/correlation-scope-foreign` (`FOREIGN_SCOPE_CODE`) once per JVM, without an id. |
| `VaadinAuditCorrelationRequestListener` (new, experimental) | A `ServletRequestListener` that closes the scope of a Vaadin request when the container ends the servlet request - also when `requestEnd` never came. Registered by the new `VaadinAuditCorrelationInitializer` through `META-INF/services/jakarta.servlet.ServletContainerInitializer`. On another thread it only removes the request attribute. The RF01 fallback stays in place. |
| `VaadinAuditCorrelation` | Logs WARN `audit/correlation-listener-missing` (`LISTENER_MISSING_CODE`) once per JVM when it sees an HTTP request the listener has not marked, so a container without initialiser scanning is noticed. |
| Tests | `VaadinRestCorrelationIsolationTest` (surefire execution `vaadin-and-rest-in-one-jvm`): a refused Vaadin request followed by an unauthenticated REST request on the same thread - the `AccessDenied` carries an id of its own, with and without the listener; the application and REST scopes are still taken over. `VaadinAuditCorrelationTest` covers the listener, the origin, the missing-listener warning and the initialiser; `RestAuditCorrelationTest` the nested scope and the one-time warning; `AuditCorrelationTest` the origins. |

### Producers of the Vaadin adapter report a failed audit sink (SC088, addition to ER33)

| Area | Change |
|---|---|
| Cause | ER33 moved the core producers onto `SafeAuditPublisher`; the Vaadin adapter, the OIDC logout view and the management views still wrapped `publish(...)` in a `catch` that dropped the event without a trace. |
| Call sites | `AuthorizationListener` (`AccessGranted`, `AccessDenied`, `StepUpChallenged`), `LoginView` (`LoginFailed` of an undone login), `LoginSessionRotation` and `VaadinSessionRevocation` (`SessionInvalidated`), `SessionLifetimeListener` (`SessionExpired`), `VaadinLogoutService` and `AbstractOidcLogoutView` (`LogoutPerformed`), `LockoutManagementView` and `SessionManagementView` (refused unlock and revoke) now publish through `SafeAuditPublisher` in the `Supplier` form: the decision is unchanged - a navigation, a logout, a revocation or a session end still goes on - but every lost event is counted and reported as WARN `audit/sink-failure`, at most once a minute per producer. |
| Tests | `AuditPublishSwallowScanTest` (jCustos-core) fails on any `publish(...)` in a `src/main/java` of a `jCustos-*` module that is followed by a `catch` holding only comments, and pins the call sites above by name: none of them may again wrap a `publish(...)` in a `try` with a `catch (RuntimeException ...)` of its own - the shape of the OIDC logout view (publish inside an `if`) and of the management views (a `catch` that logs), which the first pattern does not see. A throwing sink (an audit service whose `publish` fails) is tested at every call site in its existing test class - the granted navigation, the step-up reroute (`AccessDenied` and `StepUpChallenged`), the login undone by a lockout during the check, the rotation after login, the idle-session end, the revocation, the logout of all sessions from the session store, the federated logout, the refused unlock and the refused revoke: each asserts the unchanged outcome and the loss counted by the site's publisher. The WARN line and the rule that it never carries the exception message are covered once in `SafeAuditPublisherTest`. |
| Known gaps (open point SC088-D1) | The finding also names the demos and the skill templates. They are not migrated in this bundle: 22 sites in `demo-jcustos-rest*`, `demo-jcustos-standalone*`, `demo-jcustos-vaadin*`, `demo-rest`, `demo-vaadin` and `demo-vaadin-rest-client`, and eight templates below `docs/skills/claude/*/references/*.java.tmpl` (`AuthHandler`, `InMemoryUserDirectory`, `PersistentUserDirectory`, `AuthenticationService`), still drop a failed publish in an empty `catch`; code copied from them inherits that. The scan covers `jCustos-*` modules only. The migration, the skill version markers and a scan over `demo-*` and the templates are carried over as SC088-F1 within 00.87.00. |

### `developmentDefaults()` in a Vaadin production build is reported (SC089, CWE-1188)

| Area | Change |
|---|---|
| Cause | `VaadinJCustosStarter.developmentDefaults()` downgrades the bootstrap diagnostics; a production build of the application that kept it started without a hint. |
| `VaadinJCustosBootstrapImpl` | In `DEVELOPMENT` mode the bootstrap compares with Vaadin's production mode. If Vaadin runs in production mode it reports the WARNING `bootstrap/development-mode-in-production` with the fix "use `productionDefaults()` or `strictDefaults()`, or `.mode(JCustosBootstrapMode.PRODUCTION)`". Without a current Vaadin service it trusts the system property `vaadin.productionMode` only when it says `true`; otherwise - absent or `false`, as Vaadin can still take production mode from the build information or a servlet init parameter - it reports INFO `bootstrap/production-mode-check-unavailable` and leaves the check to the service initialisation. Like every bootstrap warning it is logged at start and lowers the health to `DEGRADED`; monitoring that expects `HEALTHY` fires for such applications, which is intended. Nothing is refused: the mode stays what the application chose. |
| `VaadinProductionModeCheck` (new, experimental) | Detects the production mode of the current service, or without one a `vaadin.productionMode` of `true`, and carries the pending check. |
| `VaadinJCustosStarter.serviceInit` | Repeats a pending check once on the starting service and logs WARN `starter/development-mode-in-production` (`VaadinJCustosServiceInit.DEVELOPMENT_MODE_IN_PRODUCTION`) when it runs in production mode. The installed parts are unchanged. |
| Tests | `DevelopmentModeInProductionTest` (jCustos-dx-vaadin) for the combinations of bootstrap mode and Vaadin mode, including a `vaadin.productionMode=false` without a service that keeps the check pending; `DevelopmentDefaultsInProductionTest` (jCustos-vaadin-starter) for the repeated check in the service initialisation. |

### The enrolment link carries its token in the fragment (SC090, CWE-598, CWE-532)

| Area | Change |
|---|---|
| Cause | `EnrolmentLinkView` took the token from the query parameter `token`. By the time `beforeEnter` removed it with `history.replaceState`, the browser had sent `GET /enrolment?token=...`: every reverse proxy and every active request log of the container had recorded it, the init request of Vaadin carried it again (`query=`), and same-origin sub-resources loaded before the removal sent it in their `Referer`. The comment promised protection against "logs" that the code could not give. |
| `EnrolmentLinkView.linkUrl(routeUrl, token)` (new, experimental) | Builds the fragment form `<routeUrl>#token=<URL-encoded token>`; a route URL that already carries a fragment or a blank argument is refused with `IllegalArgumentException`. A browser sends the fragment neither in the request line nor in a `Referer`. New constants `FRAGMENT_PARAMETER` and `MAX_FRAGMENT_TOKEN_LENGTH` (512, as the REST endpoint of the enrolment link). |
| `EnrolmentLinkView` | Without a token in the query the page sends one script to the browser that reads `location.hash`, removes the fragment from the address and the history at once (`history.replaceState(history.state, '', pathname + search)`) and answers it; the token reaches the server in the body of that answer. Only `token=<value>` is accepted, URL-decoded and at most 512 characters long; anything else, and a fragment that arrives after a link was entered, is ignored. The query form of 00.86.00 is still accepted, so that links already sent keep working until they expire: `QUERY_PARAMETER` is deprecated for removal, and the first query token per JVM logs WARN "enrolment link token arrived in the query string; it reaches access logs - issue links in the fragment form" without the token. The comment and the class Javadoc now name the actual scope. |
| `EnrolmentLinkResponseHeaders` (new, experimental) | A `VaadinServiceInitListener` of `jCustos-webauthn-vaadin`, registered through `META-INF/services`, with an `IndexHtmlRequestListener`: when the path of the bootstrap page resolves to a subclass of `EnrolmentLinkView`, the answer carries `Referrer-Policy: no-referrer` and `Cache-Control: no-store`, and the document head `<meta name="referrer" content="no-referrer">` - also where an application relaxed the global `SecurityHeaders` policy. Other routes are unchanged. |
| Hooks | The Javadoc of `SecurityKeyAdministrationView.enrolmentUrlOf` and `EmergencyAccessBackend.enrolmentUrlOf` describes the fragment form; the example uses `linkUrl(...)`. `jcustos-admin-cli emergency-enrolment` prints a warning on standard error when the backend returns a URL with `token` in its query (the warning does not repeat the URL). |
| Docs | `docs/dx/5-minute-setup-vaadin.md` (the example `enrolmentUrlOf`), `FEATURES.md` (`EnrolmentLinkView`). |
| Tests | `EnrolmentLinkFragmentBrowserlessTest` (new): `linkUrl` produces no query and the encoded token in the fragment; the page asks the browser for the fragment, the script removes it with `history.replaceState`, and the answer `#token=...` inspects the link without consuming it; `#other=x`, an empty or overlong token, a second parameter and a malformed encoding are ignored without a check of the link store; a late fragment changes nothing; the deprecated query form still works and reads no fragment; the bootstrap page of the enrolment route carries the two headers and the meta element, other paths do not. `SecurityKeyAdministrationBrowserlessTest`, `AdministrationFixture`, `EmergencyTestBackend` and `JCustosAdminCliTest` use the fragment form; `JCustosAdminCliTokenInQueryTest` covers the detection of the query form. Without the change the tests fail: `linkUrl`, the fragment script and the headers are missing. A transport test over a real HTTP server (the request line without the token) is not part of this change. |

### The lockout and session views check the listing and are guarded by default (SC092, CWE-306, CWE-862, decisions SC092-D1, SC092-D2)

| Area | Change |
|---|---|
| Cause | `LockoutManagementView` and `SessionManagementView` checked their `Requirement` only for unlock and revoke, and the constructors without a requirement passed `Requirement.none()`. A subclass that forgot its route annotation, with deny-by-default off, listed every lockout or session of the tenant - user names, client addresses, session references - to any visitor. |
| `LockoutManagementView` | The class carries `@RequiresPermission(LoginAttemptAdministration.PERMISSION)` (`admin:lockouts`); a subclass without a restriction of its own inherits it, a subclass with its own (for example `@RequiresRole("ops")`) keeps its rule. New `DEFAULT_REQUIREMENT` (experimental): that permission; the one-argument constructor uses it instead of no requirement. `refresh()` checks the requirement before it lists: without it the grid stays empty, the notice `jcustos.lockout.listing-refused` ("You lack the permission to see the lockouts.") appears, and one `AccessDenied` with `REASON_REQUIREMENT_NOT_MET target=listing` and the acting subject is audited per view (SC092-D1). A rights lookup that throws refuses the listing. |
| `SessionManagementView` | The same with the new `PERMISSION` = `admin:sessions` and `DEFAULT_REQUIREMENT` (experimental): class annotation `@RequiresPermission(SessionManagementView.PERMISSION)` (SC092-D2), every constructor without a `Requirement` uses `DEFAULT_REQUIREMENT`, the listing is checked, notice `jcustos.sessions.listing-refused` ("You lack the permission to see the sessions."), `AccessDenied` with `target=listing` once per view. |
| `SessionManagementRoute` (`jCustos-dx-vaadin`) | Without a configured requirement it falls back to `SessionManagementView.DEFAULT_REQUIREMENT` instead of `Requirement.none()`; its own `@ProtectedBy` keeps precedence at the navigation. |
| `Requirement.none()` | Remains the explicit choice of an application that guards the route itself; with it the listing and the actions are not checked, as before. |
| Demos and skill | The four `demo-jcustos-vaadin*` `SessionsView` and the template `SessionsView.java.tmpl` pass `DEFAULT_REQUIREMENT` and annotate with `SessionManagementView.PERMISSION`; `demo-vaadin` `AdminSessionsView` uses the constant. `jcustos-vaadin/SKILL.md`, `docs/dx/5-minute-setup-vaadin.md` (key table) and `FEATURES.md` describe the guard. |
| Tests | `AdminViewDefaultGuardTest` (new): an anonymous visitor and an account without the permission see empty grids, unlock and revoke nothing, and each refusal - listing and action - is audited with the acting subject (or none); an operator with both permissions lists, unlocks and revokes; an explicit permission requirement guards the listing with one audit across refreshes; `Requirement.none()` still lists; a throwing rights lookup refuses; the annotation scanner sees the inherited permission on plain subclasses and the own rule of an annotated one. The existing view tests bind the permission in their set-up and filter refusals by target. Without the change the new tests fail: the default constructors list to everyone. |

### A failing access check no longer writes its internals into the page (SC095, CWE-209, CWE-497)

| Area | Change |
|---|---|
| Cause | An evaluator - its instantiation, the evaluator itself or a policy or resolver it consults - that threw while `AuthorizationListener` checked a navigation escaped the listener, and Vaadin's `InternalServerError` - in production mode as well - wrote its message into the page. A `RerouteToError` decision with an error type without an accessible no-argument constructor chained the `NoSuchMethodException` as the cause, or let "Unable to create an instance of '<class>'" escape; the page then showed class names and modifiers. |
| `AuthorizationListener` | A check that throws is caught per restriction: the listener logs `Access check for <path> failed, reference <reference>` at ERROR with the stack trace, audits `AccessDenied` with `Misconfigured:<exception class>` and denies the navigation with a `NavigationCheckFailedException` that carries only the reference. Building the access context stays outside (XR05). |
| `NavigationCheckFailedException`, `ErrorReference` (`jCustos-vaadin`, new, experimental) | A `SecurityException` with the message "Access check failed, reference <reference>", no cause, and `reference()`; `ErrorReference.newReference()` draws the 16 Base32 characters `JCustosErrorHandler` uses, now shared. |
| `VaadinAccessDecisionMapper` | An error type that cannot be instantiated is answered with the generic denial (`SecurityException` "Access denied", the error view for `SecurityException`), with a WARN line naming the type. |
| Starter | `JCustosAccessDeniedView` shows the reference text of `jcustos.error.reference` for a `NavigationCheckFailedException` (status 403), `JCustosInternalErrorView` the same with 500; the reference on the page is the one in the log. |
| Docs | `docs/dx/5-minute-setup-vaadin.md` (new paragraph "An access check that fails"). |
| Tests | `NavigationFailureDisclosureBrowserlessTest` (new, production mode, Vaadin's `InternalServerError`): a throwing evaluator, a throwing evaluator constructor and an error type with a private constructor, with and without a message - nothing of the exception in the page, the reference in page and log match, the stack trace is logged, `AccessDenied` carries `Misconfigured:java.lang.IllegalStateException`. `JCustosInternalErrorViewBrowserlessTest.failingAccessCheck_showsTheListenersReference` (starter, both modes). `VaadinAccessDecisionMapperTest.rerouteToErrorInstantiationFallback` now expects the generic denial without a cause. Without the change the new tests fail. |

### One audit vocabulary for every adapter (SC096, CWE-778, decision SC096-D1)

| Area | Change |
|---|---|
| Cause | The same refusal was audited under different reasons: the method security wrote deny-by-default as `DeniedByDefault:no-annotation` and no `StepUpChallenged`; the Vaadin navigation wrote an anonymous refusal of an `AuthorizationEvaluator` as `Reroute:<login route>`, deny-by-default as `Error:SecurityException` for every visitor, and an empty reason as `Forbidden` without the colon (a `null` reason ended in a `NullPointerException`). SIEM rules written for one adapter missed the events of the others. |
| `AuthorizationAuditReasons` (`jCustos-core`, new, experimental) | The vocabulary in one place: `reasonOf(AuthorizationDecision)` (`Unauthenticated:`, `Forbidden:`, `StepUpRequired:` with the decision's reason; an empty or missing reason keeps the colon), `denyByDefault(boolean subjectPresent)` (`Forbidden:` or `Unauthenticated:` + `deny-by-default:no-security-annotation`), `misconfigured(Throwable)` (`Misconfigured:<class>`) and `eventsOf(...)` (`AccessGranted`, or `AccessDenied` plus `StepUpChallenged` for a step-up). |
| Adapters | `AuthorizationListener`, `RestAuthorizationFilter`, `JCustosEnforcer`/`MethodSecurityAudit` and `EventsRestGuard` (enterprise) use it. The method security now audits `StepUpChallenged` as well. `MethodSecurityAudit.REASON_DENIED_BY_DEFAULT` is removed (it was package-internal). |
| Docs | `FEATURES.md` (`AccessDenied` row). |
| Tests | `AuthorizationAuditReasonsTest` (new), `AuthorizationAuditVocabularyBrowserlessTest` (new: anonymous `@RequiresRole`, deny-by-default anonymous and signed in, `Forbidden("")`, `Forbidden(null)`, step-up), `JCustosEnforcerAuditTest` (anonymous deny-by-default, step-up with `StepUpChallenged`), adjusted `JCustosEnforcerPolicyAuditTest` and `AuthorizationListenerNavigationTest`. Without the change five of the six Vaadin cases and the new enforcer cases fail. |

### A restored session of a logged-out subject ends at its first request (SC097, CWE-613, decision SC097-D1)

| Area | Change |
|---|---|
| Cause | A container that persists HTTP sessions across a restart, or replicates them, hands the `VaadinSession` back without a session-init event. The session was not among the live sessions of `VaadinSessionRevocation`, so `terminateAllOf(...)` (`AllSessionsOfSubject`) and `terminate(...)` did not reach it; without a session store the logged-out subject went on working. Since ER42 makes the listeners serialisable, this case is real in production mode. |
| `VaadinSessionRevocation` | Both calls also note the revocation in a bounded list of this JVM (24 hours, at most 10 000 entries, the oldest dropped first with one warning). `SessionLifetimeListener` calls the new package-internal `adoptIfUntracked(...)` on every checked request - client message, push message, download, upload, navigation: an untracked session whose reference or whose subject (tenant rule of RF01) was revoked meanwhile is ended as an expired one with `SessionInvalidated` (`Revoked` or `LogoutAllSessions`); otherwise it is tracked from then on. The session is tracked before the list is read, so a logout on another thread either is noted before the read or reaches the session through the live sessions. A resolver that fails while a logout is noted ends the session (XR05). The return value of `terminateAllOf` does not count the list (RF01). The list holds no login time: a session of the same subject that was signed in after the logout on another node and is restored here within the 24 hours is ended once as well (fail closed); the user signs in again. |
| `VaadinLogoutService` | The warning `logout/all-sessions-nothing-ended` names restored sessions; Javadoc of `terminate`, `terminateAllOf` and the service. |
| Docs | `docs/security/deployment/cluster.md`, `docs/dx/5-minute-setup-vaadin.md` ("Sign out everywhere"), `jcustos-vaadin-hardening/SKILL.md`, `FEATURES.md`: with session persistence or replication configure `.sessions(s -> s.storeBacked(...))`. |
| Tests | `RestoredSessionRevocationPipelineTest` (new, real `VaadinServletService` and `SessionLifetimeListener`; the restored state is the session after `untrack`): logout and revocation before the first request, the push path, adoption followed by an immediate logout, a logout that runs on another thread while the adoption reads the list, another subject and another tenant, a failing resolver, retention and the bound. Without the change seven of the eight cases fail; with the list read before the session is tracked, the interleaving case fails. |

### The security key checks no key for an expired or replaced login (SC098, CWE-696, CWE-778, sibling of RF06, decision SC098-D1)

| Area | Change |
|---|---|
| Cause | `SecurityKeySecondFactor` did not ask whether the pending login was still the session's live one. A key used after the login expired, or after another tab replaced it, was verified: its sign count advanced, the security-key path was confirmed and `SecurityKeySignInSucceeded` audited - for a login that could never complete. |
| `SecurityKeySecondFactor` | New five-argument constructor with a `BooleanSupplier stillPending` (since 00.87.00); the four-argument constructor asks `SecondFactorLogin.stillPending(pending)`. The check runs before the ceremony starts and again before the browser's answer is checked; on `false` no challenge is issued, no answer is checked, and the message `SecurityKeyMessages.LOGIN_EXPIRED` (new, `jcustos.webauthn.second-factor.login-expired`, "The sign-in has expired. Please sign in again.") is shown. `SecurityKeySecondFactorView` passes `confirmStillPending`, which refuses the login as for TOTP and recovery codes. |
| Docs | Javadoc of `SecondFactorView.confirmStillPending` and `SecondFactorLogin.stillPending` (adapters whose check has lasting or audited side effects), `FEATURES.md`, key table in `docs/dx/5-minute-setup-vaadin.md`; the German text of the new key in the test translations of `jCustos-webauthn-vaadin` next to the other `jcustos.webauthn.*` keys. |
| Tests | `SecurityKeySecondFactorBrowserlessTest`: an expired login issues no challenge, leaves the sign count and audits nothing; a login replaced while the key was asked checks no answer and is refused with `PENDING_MISMATCH`; a standalone component built with four arguments shows `LOGIN_EXPIRED`; a `null` check is refused. Without the check three cases fail. |

### The logout of the current session takes the session down whatever a step throws (SC099, CWE-460, CWE-613, sibling of SA47, decision SC099-D1)

| Area | Change |
|---|---|
| Cause | `VaadinLogoutService.logout(..., CurrentSession)` ran its steps as a plain sequence: a subject store, a listener, a route supplier or a gateway that threw skipped every later step - the subject could stay bound, the HTTP session valid and the Vaadin session open - while `SessionInvalidated("Logout")` had already been audited as the first step. `SubjectClearingLogoutService` skipped its listeners and `LogoutPerformed` when the store failed, and `DefaultVaadinLogoutGateway.invalidateHttpSession()` threw on a session a listener had invalidated, before the Vaadin session was closed. |
| `VaadinLogoutService` | Every step from the core logout on is guarded on its own (WARN `logout/teardown-step-failed` with the step name and the exception class, never the message or the subject id); a failed core logout is followed by a second delete in the store and `CurrentSubject.clear()`. New order: redirect, other UIs or Vaadin session closed, HTTP session invalidated, then `SessionPolicy.onLogout` (`SessionInvalidated`). The first failure is rethrown after the teardown, later ones attached as suppressed, with WARN `logout/teardown-incomplete` naming the failed steps. New constants `TEARDOWN_STEP_FAILED` and `TEARDOWN_INCOMPLETE` (experimental). `forgetAtLogout()` stays before the core (RF02). |
| `SubjectClearingLogoutService` (`jCustos-core`) | A store that fails no longer stops the listeners or the audit; its exception is rethrown afterwards. New constant `SUBJECT_STORE_FAILED` (experimental). |
| `DefaultVaadinLogoutGateway` | `invalidateHttpSession()` and `closeVaadinSession()` never throw; an already invalidated session is ignored, other failures are logged with the class. `VaadinLogoutGateway` documents the contract. |
| Docs | Javadoc of `VaadinLogoutService` and `VaadinLogoutGateway`, `FEATURES.md`. |
| Tests | `VaadinLogoutServiceTest` (store, redirect, invalidation and several failing steps), `VaadinLogoutTeardownTest` (new, the shipped gateway and `VaadinSessionSubjectStore` on a servlet session that refuses a second `invalidate()`, a JDK proxy), `SubjectClearingLogoutServiceTest.currentSession_storeFails_listenersAndAuditStillRun`. Without the change the seven new Vaadin cases fail. |

## Decisions

Implemented with the recommended option; the decision items are in the tracker and await the
maintainer's confirmation:

| Item | Question | Implemented option |
|---|---|---|
| ER39-D1 (`9526832c`) | Which decision does `allOf` answer when one child asks for a step-up and another denies? | (b) `Denied` takes precedence over `StepUpRequired` |
| ER39-D2 (`aabe6a61`) | Does `anyOf` answer a child's `StepUpRequired` when no child allows? | (b) Yes, the first one, unchanged |
| ER55-D1 (`280db2eb`) | Which window semantics does the store path (`StoreBackedLoginAttemptPolicy`) follow? | (b) Inactivity window on every store, SPI defaults included; the re-lock within the window stays |
| PWLEN-D1 (`5f564321`) | Does `PasswordInputValidator` count the minimum length in code points as well? | (a) Yes, within PWLEN; the maximum stays counted in UTF-16 code units |
| PWLEN-D2 (`a7820d4d`) | Is Unicode normalisation before counting and hashing handled as a separate topic? | (a) Yes, a separate item; PWLEN counts without normalising |
| ER38-D1 (`869c3890`) | Which form does the shared contract of the two bootstrap-state services take? | (b) A new interface `BootstrapStateTracker`; `BootstrapStateService` stays a class |
| ER38-D2 (`1a639856`) | May losing the last administrator re-open the set-up when a completion is recorded? | (a) No, the record wins; an audited `reset()` re-opens it |
| ER38-D3 (`19eff207`) | Is resetting the bootstrap state audited? | (a) Yes, with the new event `BootstrapStateReset` |
| ER33-D1 (`8038db13`) | Does the WARN line of a failed audit publication carry the exception message? | (a) No, the exception class only; a sink may echo event values in its message |
| ER43-D1 (`999f329c`) | Do the process-global Vaadin holders get the R06 conflict protection, or does the configuration move to the `VaadinContext`? | (a) Conflict protection in the process-global holders; R038 stays |
| ER43-D2 (`8c4a9222`) | Does the Vaadin bootstrap report a holder conflict as an exception or as an ERROR finding? | (a) The holder's `IllegalStateException`, checked before any global state changes |
| ER46-D1 (`21c302f8`) | How does `RestSecurity.bootstrap().install()` avoid leaving a half-configured JVM behind a refused start? | (a) Install as a transaction with rollback (snapshot and restore), not a two-phase plan |
| ER46-D2 (`efadb8d6`) | Which exception refuses a conflicting CORS configuration in the REST bootstrap? | (b) `JCustosBootstrapException` with the ERROR finding `cors/conflicting-configuration`, in every mode |
| ER32-D1 (`99dece82`) | With which severity does the DX bootstrap report an ambiguous registration of an optional service? | (c) Refuse the start in every mode with `JCustosBootstrapException`; option (a) would have let `PRODUCTION` start where the raw exception refused it before (corrected after review) |
| ER48-D1 (`75f78af8`) | May the default of `RestResponse.header` be dropped in the minor 00.87.00 as a breaking change? | (a) Yes, `header` is abstract; checked when the adapter is compiled, an older binary fails with `AbstractMethodError` |
| ER53-D1 (`bdb31682`) | Does `EntraProfile.RolesMapper` offer an opt-in for the former flat merging of `roles`, `wids` and `groups`? | (a) No; app roles stay unqualified, directory roles and groups are namespaced `wid:` and `group:` |
| ER50-D1 (`dd55be2f`) | With which severity does the DX bootstrap report several registered `TokenCredentialStore` implementations? | (a) WARNING, ERROR in `STRICT`, like `propagation/missing-credential-store`; the calls that need the store fail closed |
| ER54-D1 (`510a4605`) | How is `TokenResponse.refreshToken()` typed, although `TokenResponse` is stable API since 00.83.00? | (a) `Optional<SecretValue>` as the record component, a breaking change with a migration note |
| ER52-D1 (`daf768dc`) | How does `RefreshTokenRotator` handle concurrent refreshes with the same token without giving up reuse detection? | (a) Single-flight coalescing per family and token hash while the call is in flight; no grace period afterwards, in one JVM only |
| SB65-U-D1 (`7deecab2`) | Where does the end-to-end test of the login rotation on embedded Jetty live? | (a) A test-only module `jCustos-vaadin-it`; `reactor.py` treats `-it` modules as not publishable |
| S4b-D3 (`119b5a38`, from 00.86.00) | How is the global limit of the WebAuthn ceremony starts matched to the capacity of the ceremony store? | (c) A capacity budget of its own for the passwordless ceremonies |
| WA-CAP-D1 (`28d74ff9`) | Is the global limit of the starts of a known account matched to the remaining budget as well? | (b) Yes, 750 / 3 000 per minute for a budget of 6 000 |
| WA-CAP-D2 (`80b1ed8c`) | Do the limits per client address and per binding count passwordless starts and those of a known account together? | (a) Apart, per budget; an own policy without limits for the new type keeps the shared counting |
| SA45-D1 (`dfeeb4f3`) | Which support windows does `SECURITY.md` state for 00.86.x, 00.85.x, 00.84.x and 00.83.x? | (a) The rule of 00.84.00 continued; no announced window is shortened |
| SA45-D2 (`87cba0df`) | Does `sven@jsentinel.eu` stay the reporting address, or does a role address take over? | (a) `sven@jsentinel.eu` stays until a role address is set up and tested |
| SA45-D3 (`1d9a34f2`) | How does `scripts/security-policy.py` check a critical-fix release of an older line? | (a) A maintenance mode read from the table: the release's line marked `critical fixes only`, exactly one newer line `supported`, no row beyond it; whether that newer line has been released is not checked (documented limit) |
| SA44-D1 (`6a6a83ac`) | How does the static analysis become a blocking stage although the profile already reports findings on develop? | (a) Blocking stage; `UNSAFE_HASH_EQUALS` reviewed hit by hit, the other findings listed per class and method as an unreviewed baseline for a follow-up item |
| SA44-F-D1 (`6da9861e`) | How do the CI runs read repositories that git.jsentinel.eu does not serve anonymously? | (a) The job token for the run's own repository, named in the checkout step only, the variables the runner puts it under unset in every script; the enterprise run reads the community with a read-only token of its own |
| SA44-F-D2 (`2667ad04`) | How are the Dependabot reports of the GitHub mirror handled? | (c) Alerts stay on and are looked through before every release; the pull requests are switched off; the OSV stage stays the binding check |
| ER37-D1 (`bf2cf05c`) | Is `InMemoryJtiStore.DEFAULT_MAX_ENTRIES` removed in 00.87.00 or deprecated first? | (a) Deprecated for removal, as an alias of `CapacityBound.DEFAULT_MAX_ENTRIES` |
| ER34-D1 (`63869c03`) | Does the tenant (`AuditEnvelope.tenant`) reach the audit line within ER34? | (a) No, a separate item (ER34-F); ER34 changes no public signature |
| ER35-D1 (`73754fdb`) | Are the other exact matchers (`PermissionGuard`, `SecuredVisibility`, `SecureRouteEvaluator`, `SubjectPredicates`) aligned within ER35? | (b) No, they keep their own items SL023, SL025 and SC063 |
| ER44-D1 (`5a377147`) | Is the unwired remember-me checkbox of `LoginView` hidden behind a hook, or removed? | (a) Hidden by default, offered with `offerRememberMe()` and wired through `onRememberMe(SubjectId)`; the public constants stay |
| ER42-D1 (`bccc254d`) | Is `JCustosVersionEnforcerListener` made serialisable within ER42, or handled as a separate item? | (a) Within ER42: a serialisable navigation check per UI that finds the registered listener again after deserialisation |
| ER42-D2 (`bacbad48`) | Are the session attributes of jCustos (version snapshot and others) made serialisable within ER42, or handled as a separate item? | (a) A separate item; ER42 stays with the listeners a UI holds, and the release notes and the serialisation policy name the remaining limit |
| ER59-D1 (`a682bbcd`) | Must both reflection canonicalisers produce byte-identical documents, or byte-identical leaves? | (a) Identical leaves through `CanonicalLeafRenderer`; each keeps its framing, so payload 1, payload 2 and event payloads stay byte-stable |
| ER59-D2 (`339cd91c`) | What does the publish pipeline do with a request correlation id longer than its field bound? | (a) A random id, as outside a request; the event is published and leaves no sequence hole |
| ER47-D1 (`84154667`) | Is `AbstractJCustosBootstrap` split into `ConfigurationApplier` classes within ER47? | (b) No; ER47 delivers the typed findings, the gate table and the tests, the split follows as an item of its own |
| SC001-D1 (`13ed81b0`) | How does the Vaadin sign-in answer when the account holds a second factor its merged rule does not accept? | (b) Refuse with `second-factor/held-factor-not-accepted`; the held factor is not asked for as an interim proof, so no check of TOTP or the key ceremony is relaxed |
| SC018-D1 (`196cd311`) | Does the mouse wheel count as user activity for the idle timeout? | (a) No; an application that wants scrolling to count calls `SessionLifetimeListener.recordUserActivity` from its own listener |
| SC020-D1 (`a37359f4`) | Does `LoginView` get a hook within SC020 that reads the security version before the credential check? | (a) Yes, `versionKeyOf(username)`, empty by default; without it the version is read as soon as the check has bound the subject |
| SC019-D1 (`f6afdac0`) | Which tenant scope does `SessionManagementView` use when none is given? | (a) The signed-in administrator's tenant (`currentTenant()`); every tenant only with an explicit `allTenants()` |
| SC002-D1 (`eacc9c9d`) | In which tenant does `RevokingCredentialChangeListener` revoke tokens and raise the security version? | (a) In the tenant of the change, with services registered per tenant or the general service; no service for the tenant is a failed step |
| SC003-D1 (`3128427c`) | How is a 24-hour emergency lockout lifted that already exists after "PUK lost"? | (a) Documentation only: the operations guide tells the operator to remove the counter lines as well; `installPuk` does not reset the throttle |
| SC003-D2 (`59849ad1`) | Should the emergency access check at start-up whether the stored PUK hash can still be verified? | (a) Yes, as an item of its own; within SC003 the operations guide describes the check before a key or an algorithm is retired |
| SC006-D1 (`0916d4f4`) | How does the pipeline answer a stored hash without a pepper while a pepper is active and its source is unavailable? | (a) One discarded tag of the active key; an outage answers `TEMPORARILY_UNAVAILABLE` as for every other account, so accounts not yet rehashed under the pepper cannot sign in during an outage either |
| SC004-D1 (`000e5b70`) | How does the Vaadin sign-in answer an account without a second factor after its enrolment period? | (a) Refuse with `webauthn/enrolment-overdue` in the new variant of `forAccount` with the account states; an account with an accepted factor is asked for it as before |
| SC009-D1 (`09133a01`) | What does a TOTP reset do that finds no credential? | (a) It publishes `TotpReset` and tells the listener before it answers `NotEnrolled`, so a repeat after a failed revocation finishes it |
| SC009-D2 (`7d0abb10`) | How does the holder's own TOTP removal answer a failing listener? | (b) `Unavailable` with ERROR `totp/removal-incomplete`; the credential stays removed |
| SC007-D1 (`2d748b42`) | Does the API-key path refuse `MUST_CHANGE` and `RESET_PENDING`? | (a) Yes, through the shipped `CredentialStatusSignInGate`: denied until the account is active again, not revoked |
| SC007-D2 (`503b4d4f`) | For which causes does the API-key step of the listener revoke? | (a) `ACCOUNT_DISABLED`, `ACCOUNT_LOCKED`, `ACCOUNT_COMPROMISED` by default; `apiKeys(store, causes)` adds further causes |
| SC008-D1 (`f48079a0`) | Does a `StoreBackedLoginAttemptPolicy` built for `TenantId.DEFAULT` serve every tenant? | (a) Yes, its administration acts per tenant; a policy bound to another tenant refuses a third tenant, fail closed |
| SC010-D1 (`b0ba1927`) | How does the single resolution of a `ResourceRef` reach the predicates of the policy? | (b) As a companion object under `ResourceResolution.ATTRIBUTE_KEY` in the access attributes, read through `PolicyContext.resourceResolution()`; the record signature of `PolicyContext` stays unchanged |
| SC010-D2 (`c9861a82`) | Does the `@RequiresPolicy` path refuse a reference the resolver does not know before the policy runs? | (a) Yes, `Forbidden(resource-not-found)`, also for a throwing resolver and unreadable attributes |
| SC011-D1 (`15748ddc`) | Which tenant does `MultiFactorAuditBusBridge` set when an emergency access record carries a tenant of its own? | (a) The tenant the bridge was built for, unchanged; the backend returns the bridge of the right tenant through `audit(TenantId)`, and the record names its tenant in the field `tenant` |
| SC011-D2 (`a4f4695d`) | Are the other producers of multi-factor records with one audit service switched to the resolution per tenant within SC011? | (b) No: the host command and the redemption are fixed now; the web services, which an application can build per tenant, follow with RF04-D4 and RF04-D5 |
| SC012-D1 (`80bba538`) | How do `PropagatingProxy` and `SecuredProxy` close when a default method cannot run on the proxy? | (a) `PropagatingProxy` runs the body on the delegate in an empty scope and logs `propagation/default-method-not-intercepted` once; `SecuredProxy` refuses with `IllegalStateException`; no deep reflection into the consumer's package |
| SC012-D2 (`66220be3`) | Is the sibling in `SecuredProxy` fixed within SC012 or tracked as an item of its own? | (a) Fixed within SC012 and listed separately in these notes |
| SC012-D3 (`00cece89`) | How do `PropagatingProxy` and `SecuredProxy` handle a default method when the delegate is itself a JDK dynamic proxy? | (a) Fail closed: `PropagatingProxy` calls the delegate in an empty scope and logs `propagation/default-method-not-intercepted`, `SecuredProxy` throws `IllegalStateException` after its own check; hand-written forwarding decorators are documented as a limit |
| SC013-D1 (`5531cbba`) | Which tenant scope do the lockout administrations use when none is given? | (a) The caller's tenant (`currentTenant()`, REST: `TenantId.DEFAULT` or a `RestTenantResolver`); every tenant only with an explicit `allTenants()` |
| SC013-D2 (`a7047c1c`) | How do the tenant-scoped lockout administrations treat a caller of `TenantId.DEFAULT`? | (a) As unresolved, fail closed (SB69); the explicit single-tenant scopes - REST two-argument constructor, `SessionManagementScope.currentTenantAllowingDefault()` - accept it; `SessionManagementView` unchanged |
| SC014-D1 (`57bd4d8f`) | How does the REST filter answer a request that fails only on a withheld key-requiring role? | (a) `403` as for any missing role; no second evaluation, no hint that the account holds the role |
| SC015-D1 (`a0a594fd`) | How does a REST application declare that its tokens bound the lifetime, and is `.jwt(...)` downgraded automatically? | (a) `SessionBootstrap.lifetimeBoundByToken()` with the INFO `rest/session-lifetime-delegated`; no automatic downgrade for `.jwt(...)` |
| SC016-D1 (`c133e29c`) | In which tenant does the listener end pending sign-ins? | (a) `PendingSignInRetirer` has two abstract methods: the retirer's own tenant for a change without one, the tenant of the change otherwise |
| SC016-D2 (`147e0ff7`) | How do the `SignIn` records of the REST handlers stay compatible after the new component `authenticatedAt`? | (a) A constructor with the three former arguments remains and sets `authenticatedAt` to the instant of construction; the handlers use the canonical one |
| SC017-D1 (`e22c71ef`) | How does the propagating executor behave when no subject type can be resolved? | (a) It clears the shipped `ThreadLocalSubjectStore` on a worker before and after the task; documenting the precondition alone would fail open |
| SC021-D1 (`17764969`) | Is the coverage check in the DX reader (an index field for excluded methods) part of SC021? | (b) No, planned together with the signature-based index of SL125; the processor check closes the gap for every new build |
| SC021-D2 (`da465461`) | Does `PropagateTokenProcessor` report a method added after its wrapper as an error or a warning? | (b) A warning with the same key, because a missing header fails closed |
| SC021-D3 (`d6808da8`) | Does the late check also report a method that was present but left out by the base processor (SL125)? | (a) Yes, as the error `processing/method-not-wrapped` |
| SC022-D1 (`b8934a5b`) | How does `MultiFactorAuditBusBridge` learn the tenant of a multi-factor record? | (a) A thread-bound scope `AuditTenant` that the producers open around every publish; records and `JCustosAuditService` unchanged |
| SC022-D2 (`e56106a8`) | Which tenant do the records of the federated step-up callbacks get? | (a) The tenant of a host scope around the request; without one the multi-tenant bridge drops, counts and reports them; no resolver in the callbacks |
| SC022-D3 (`c618578e`) | How does the single-tenant bridge treat a record raised in the scope of another tenant? | (a) Not forwarded, counted (`tenantMismatchDrops()`) and warned once per record type |
| SC022-D4 (`4854cf84`) | Is the audit path (a tenant-resolving `StoreBackedJCustosAuditService`) fixed within SC022? | (b) No, a follow-up together with RF04-D4, RF04-D5 and SC011-D2 |
| SC033-D1 (`a06b3889`) | How do consumers of `jCustos-vaadin` built with Maven 3.9 receive the pinned Jackson 3 version? | (a) `jCustos-vaadin` declares `jackson-core` and `jackson-databind` itself, managed at `jackson3.version`; the consumer probe stays strict |
| SC028-D1 (`b1ca3c81`) | Does the publish endpoint record an envelope the event store could not take as a dead letter? | (b) No; a log line and a counter, the producer retries the unchanged envelope (enterprise) |
| SC028-D2 (`2c0f93dc`) | How does the undo return a fresh sequence scope to its fresh state? | (b) A new SPI method `compareAndClear` with a non-writing default `false`; the shipped stores implement it atomically |
| SL033-D1 (`2e744a99`) | Where is the IPv6 prefix length of the `CLIENT_ADDRESS` dimension of `InMemoryAbuseDetectionService` configured? | (a) A fifth constructor parameter, default 64 for the existing constructors |
| SL049-D1 (`e142364e`) | How does the per-client reset detector count IPv6 addresses and requests without a user name? | (a) Per address bucket (IPv6 per /64); every request without a user name is a target of its own |
| SL026-D1 (`929a45ae`) | How long does a block of `InMemoryAbuseDetectionService` last, and what does `retryAfter` report? | (a) At least `blockLen` from reaching `blockAt` and until the count falls below it; `retryAfter` is the exact time until then |
| SL026-D2 (`b8201d5e`) | Which block wins when several dimensions block, or one is a capacity block? | (a) A counted block beats a capacity block; between two of a kind the longer wait; after the first block the other dimensions are only read |
| SL027-D1 (`f95d0aea`) | Do successful sign-ins still count for `PASSWORD_SPRAYING`? | (b) Yes, with the switch `Config.sprayingFailuresOnly` (default `false`) |
| SL027-D2 (`d422471a`) | Does the cool-down of a key end when its count falls below the threshold? | (a) No: the cool-down runs from the latest signal of the key whatever the count does; a new crossing within it is counted, and a count still held back when the key stays below the threshold is not reported - the documentation says so |
| SL043-D1 (`de319dac`) | How does a caller learn the account after a successful reset, now that the history is recorded under the record's name? | (a) `PasswordResetConsumeResult.Succeeded` becomes a record `Succeeded(String username)`; `Succeeded.INSTANCE` is removed |
| SL046-D1 (`ca46d23d`) | How does `PasswordChangeService` answer a throttled change? | (a) `VerificationUnavailable` ("try again later"), audited as `PasswordChangeRejected` with reason `THROTTLED`; no new result variant |
| SL046-D2 (`cee459da`) | Is the shipped `RESET_CONSUME` limit applied to the consume of reset links? | (a) Yes, per client address through the new `consume(wireToken, newPassword, clientAddress)` when the service has a throttle |
| SL034-D1 (`596c4cf3`) | How do callers and the audit tell a check without a verdict under `ALLOW` from a clean one? | (a) `Outcome.ACCEPTED_UNCHECKED`, `assess(...)` with the reason, a throttled WARN line under `ALLOW` and the audit event `CompromisedPasswordCheckFailed`; `defaults()` stays `ALLOW` |
| SL035-D1 (`34cbb7d6`) | Is the ineffective `checkOnLogin` withdrawn, or is a check at login implemented? | (a) Withdrawn: deprecated for removal, Javadoc corrected, WARN when it is set |
| SL038-D1 (`72cefde5`) | Is a mirror endpoint without a trailing slash normalised or refused? | (a) Normalised; query, fragment, user info and a missing host are refused |
| SL042-D1 (`feddaa52`) | Is an empty blocklist refused, and how are entries that start with `#` loaded? | (a) Refused with `blocklist/empty` unless `allowEmpty()`; escape `\#` and `rawLines()`; load report at INFO; `size()` public |
| SL032-D1 (`b2508f8e`) | Which violation does a password the provider cannot hash carry? | (a) The existing constants `TOO_LONG`, `TOO_SHORT`, `CONTAINS_CONTROL_CHARACTER`; no new constant |
| SL045-D1 (`73cd1f9c`) | Which normalisation form does the default policy use? | (a) NFKC, as documented |
| SL045-D2 (`5ea83748`) | How do hashes written before the normalisation keep verifying? | (a) Both forms are derived when they differ; a match of the form as entered is rehashed through `INPUT_NOT_NORMALISED`; a marker in the envelope (b) is left for later |
| SL047-D1 (`b7dc3814`) | Is the default minimum raised to 12 or only a named ASVS policy added? | (a) Both: `defaults()` returns `asvsLevel1()` with a minimum of 12 |
| SL040-D1 (`090aa4b2`) | Which attribute values of a `JCustosNotification` may appear in logs and `toString()`? | (a) `email` and `expiresAt`, compared exactly; every other value is masked |
| SL117-D1 (`791153f9`) | Are the metrics SPI and the tenant resolvers of the credential pipeline wired, removed or only documented for now? | (c) Documentation corrected in 00.87.00 (matrix 🔌, `gaps.md`, Javadoc, documentation test); wiring planned as a later feature |
| SL030-D1 (`f9f767cc`) | Is the policy's set of acceptable providers enforced on verify or documented as without effect? | (a) Enforced: `ProviderNotAcceptedException`, `VERIFICATION_FAILED_PROVIDER_NOT_ACCEPTED`; no switch to turn the enforcement off |
| SL039-D1 (`7e900802`) | Does `InMemoryPepperService.Builder` clone the keys per service or allow a single `build()` only? | (a) Clone per service; the key sources zero the builder's copies after every load; no "wiped" flag on `activeKeyId()` |
| SL051-D1 (`3d5e763e`) | Which parts of a mandatory pepper go into 00.87.00? | (a) `pepperRequired()` and `acceptedPepperKeyIds()` in the policy, enforced by validator and pipeline, construction check, playbook; the DX shortcut follows later |
| SL010-D1 (`a78f8bd4`) | How are sign-ins without a user name and without a client address counted? | (b) They keep sharing one counter (fail-closed) and the policy logs `bruteforce/unattributable-attempt` once |
| SL010-D2 (`aba09721`) | How is a lockout of nameless attempts from one address lifted? | (a) `unlockAddress(...)` resets the nameless pair of that address as well, in the tenant of the call; no new API. |
| SL011-D1 (`1d5ac062`) | How do the `ApiKeyDenied` entries chained before the upgrade keep verifying? | (a) `refusals` is a nullable `Integer`, `null` for a single refusal, read through `refusalCount()`; payload 2 of a single refusal keeps the bytes of 00.86.00. |
| SL012-D1 (`f754973c`) | Do the in-memory login tables limit the new keys one client address may create? | (a) A budget derived from the capacity - a quarter of `maxEntries`, at least 16, per address (IPv6 per /64) and window -, on by default |
| SL012-D2 (`0c72eccf`) | How does `StoreBackedLoginAttemptPolicy` learn that the store has audited a budget refusal already? | (a) The new component `refusalAudited` of `AttemptStatus` with the factory `blockedAndAudited` |
| SL011-D2 (`abde2596`) | Which key hash does a bundle of unknown keys from one client address carry? | (a) `UNATTRIBUTED_KEY_HASH` and an empty subject once it stands for more than one refusal. |
| SL014-D1 (`79fcf438`) | How is a `LoginAttemptStore` without atomic attempt operations handled? | (a) The four operations are abstract; the former defaults are `LegacyLoginAttemptStore`, reported by `isStoreAtomic()`, a WARN line and the finding `bruteforce/store-not-atomic` - a WARNING in PRODUCTION, an ERROR in STRICT only, although the finding asked for an ERROR in PRODUCTION as well |
| SL015-D1 (`53d59a60`) | From which length and in which form is the user name of login audit events bounded? | (a) Unchanged up to 256 characters, beyond that 128 characters, `...` and the throttle's digest key; `LoginView` refuses such a name on the server |

| SL021-D1 (`c9256c2e`) | How is a binding through `@JCustosAnnotation` marked as no restriction? | (a) An attribute `kind()` with `RESTRICTION` (default) and `ADVICE`; a restriction without an evaluator is refused |
| SL023-D1 (`d1ecfe47`) | Do `PermissionGuard` and `SecuredVisibility` match wildcards and the role hierarchy as the enforcer does? | (a) Yes; `hasPermissionExactly` and `hasRoleExactly` keep the literal comparison |
| SL024-D1 (`ef40ee25`) | What happens to a second policy name or resource type in the registry? | (a) Refused, the first stays; `replace(...)` for the deliberate exchange; bootstrap findings `policies/duplicate-*`; `namedOwnerOrAdmin(...)` |
| SL024-D2 (`00d13b0f`) | Does a duplicate policy or resolver refuse the start in PRODUCTION too? | (a) Yes, in STRICT and PRODUCTION, before anything is registered; WARNING in DEVELOPMENT and COMMUNITY_DEFAULTS |
| SL025-D1 (`8f129a34`) | Do the `SubjectPredicates` match the hierarchy and wildcards, in `denyIf` too? | (a) Yes; `hasRoleExactly` and `hasPermissionExactly` keep the literal comparison |
| SL172-D1 (`bf37f6ad`) | How does the standalone bootstrap report the subject store without `.subjectStore(...)`? | (a) The store in force as `pre-set` or `spi-registered`; `missing-subject-store` and `ambiguous-subject-store` as ERROR in every mode |
| SL057-D1 (`a59df511`) | How is a logout whose listener failed audited, and how can it be repeated? | (a) The new event `LogoutIncomplete` and a bounded memory in the service; the registry is still cleared first |
| SL053-D1 (`de96a8d4`) | How are the in-memory session store and registry bounded? | (a) Bounded store and registry, sweep on write; no wrapping by the bootstrap, the demo and template stores follow separately |
| SL054-D1 (`156c8786`) | How is the ABA case of a reset security version closed? | (b) `reset` raises the version; `isProcessScoped()` marks the in-memory store, documented |
| SL055-D1 (`5130d625`) | What happens with registrations under the bound tenant when all sessions of a subject are ended for another tenant? | (a) A rate-limited warning without the subject id; nothing is ended across the tenant boundary |
| SL056-D1 (`2a138397`) | How does the registry deal with a raw session id? | (a) The store stays unchanged; one warning per instance, `SessionId.toString()` shows the reference |
| SL058-D1 (`aa2b6140`) | How are durations beyond the time line, such as `ChronoUnit.FOREVER`, handled? | (a) Core compares without overflow, such a value never ends; the DX bootstrap refuses it as `sessions/invalid-timeout` |
| SL001-D1 (`85ba2d8c`) | Which audit event records a set-up rejected after a valid token? | (a) The new event `BootstrapSetupRejected` (`reason`, `clientAddress`) |
| SL002-D1 (`daf3bbf8`) | How is the removal of a stale bootstrap token at the start audited? | (a) The new event `BootstrapTokenDiscarded` (`reason` `StaleAfterSetup`) plus the WARN `bootstrap/stale-token-removed` |
| SL007-D1 (`cc2b4a71`) | Where and how far are over-long audit fields bounded? | (a) In the constructors of the records a client fills and, as a fallback, in `LoggingAuditSink`; one bound of 1024 characters with a length marker |
| SL008-D1 (`9d86e7a5`) | How does the ring buffer protect administrative events, and how strict is `audit/volatile-only`? | (a) A separate buffer for administrative changes without `SessionInvalidated`, 256 slots by default, merged in arrival order; `audit/volatile-only` WARNING in PRODUCTION, ERROR in STRICT |
| SL184-D1 (`738e007b`) | Is the bound of the clock-skew leeway enforced in the constructor of `ClockSkewPolicy` or only reported by the DX bootstrap? | (a) In the constructor, at most 5 minutes; `.clockSkew(...)` refuses beyond it at configuration time; `IdTokenExpectations` and the DPoP window are bounded as well |
| SL183-D1 (`e11fe347`) | Where does the REST callback take the account and session of `LoginSucceeded` from? | (a) The `FederatedSession` first, else new `default` methods `subjectId`/`sessionId` of the sinks; without an account no event, a rate-limited WARN `oauth2/login-unaudited` |
| SL183-D2 (`02c46908`) | Which events record refused callbacks and back-channel logouts, and how is a flood bounded? | (a) Existing audit events (`LoginFailed`, `RateLimitExceeded`, `AccessDenied`, `SessionInvalidated`), throttled per reason and client address with `RefusalAuditThrottle` (1 s, 10 000 keys) |
| SL183-D3 (`eb3fd278`) | What happens to the three event types no component publishes? | (a) Deprecated for removal, Javadoc names the audit events that replace them; the Enterprise metrics Javadoc corrected |
| SL189-D1 (`4cfe737b`) | Does `RestTokenCredentialFilter` still bind a non-canonical spelling of a JWS or JWE as a `BearerToken`? | (a) No, never, with or without a validator; the handler runs with an empty slot. Opaque tokens of another shape are bound as before |
| SL206-D1 (`455f2985`) | Which record carries the count of a bundle of REST refusals? | (a) An optional component `refusals` in `AccessDenied`, `SessionInvalidated` and `SessionExpired`, as in `ApiKeyDenied`; `null` for one refusal |
| SL206-D2 (`4a590c21`) | Under which key are REST refusals bundled, and which route does a bundle carry? | (a) Event type, reason, client address or session reference, and sink; the first event of an interval keeps its route, the later ones carry none |
| SL205-D1 (`94aa782b`) | How does the OpenAPI metadata describe the effective rule per operation? | (a) A new component `operations` keyed by signature with `OperationSecurity`; `classLevel()` and `methods()` stay as information, the three-argument constructor remains |
| SL207-D1 (`412a1ade`) | Where is the route of `SessionStale` scrubbed? | (a) At the producer, `JCustosVersionEnforcer` |
| SL158-D1 (`bfe2705b`) | How does the dead-letter store treat a record larger than its whole byte budget? | (b) Not kept, but counted and logged; its `DeadLettered` event is still published. A truncated entry (option a) can follow later |
| SL159-D1 (`d5bab9b8`) | Which status has a rotated-out key of `InMemoryKeyManagement` after its grace window? | (a) `EXPIRED`, still resolvable, so envelopes are rejected as `KeyExpired`; default window one hour |
| SL163-D1 (`85f6c22f`) | With which result does the consume pipeline reject a payload digest outside the allow-list? | (b) `InvalidSignature("unsupported payload hash algorithm")`, as for an unregistered signature algorithm; no new variant of the sealed result |
| SL166-D1 (`65ef5bc6`) | Does 00.87.00 ship a bridge that ends Vaadin sessions on `SessionRevokedEvent`, or only correct the promise? | (b) Correct the Javadoc and the guide and document a listener that ends the session; a bridge can follow as a feature |
| SL170-D1 (`1a13c921`) | Does `withProducerBinding` refuse every key id the key store does not list in exactly this spelling, one not loaded yet included? | (a) Yes, every one; a successor key is bound after the reload that brings it. The optional alias check in the constructor is not added |
| SL196-D1 (`5c94ebf2`) | What does the Eclipse-Store security store hold in memory when the commit of a mutation fails? | (c) Mutations that grant, or grant and take away, are taken back; mutations that only take access away - the claim of a single-use token included - keep restricting and are stored with the next successful write, as do audit appends and the login-attempt operations that cannot lift a lockout |
| SL199-D1 (`d0db091e`) | How does the contract show that `secondNodeStore` returns the store itself? | (a) A test of its own, aborted with "not a shared backend"; the JS-SEC-166 tests keep running against the one instance |
| SL202-D1 (`baa55d5b`) | How far does the storage hardening reach on a filesystem without POSIX attributes, and is the strict switch on by default? | (a) Warning once per directory, link, type and owner checks, an owner-only ACL for new directories; `jcustos.persistence.storage.strictPermissions` refuses instead, off by default |
| SL203-D1 (`116c22c3`) | Does an unsafe directory on the path of the storage refuse the start? | (a) A warning by default, a refusal with `jcustos.persistence.storage.strictPermissions=true` |
| SL094-D1 (`639487cd`) | How does the back-channel registry of the hardening skill end a session? | (a) Through `VaadinSessionRevocation.terminate(SessionId.of(ref), null)`, falling back to `WrappedSession.invalidate()`; failures logged with their class |
| SL210-D1 (`0721b95a`) | Does the rule "log the class of a caught exception only" hold for the credential package of `jCustos-core` as well? | (a) Yes: `scrubCause` and a trailing exception at INFO, WARN or ERROR are refused there; the authentication package keeps the SL052 rule |
| SL211-D1 (`6ee7c7a0`) | How are views that only receive push held to the session limits? | (a) The heartbeat is checked but is no activity; no server-side timer |
| SL212-D1 (`8f8e856a`) | What happens when the security-version snapshot of a login cannot be recorded? | (a) Fail closed: the login is refused and the session ended; the drift check records a missing snapshot or ends the session; the bridge ends a session without a snapshot on a version change |
| SL213-D1 (`c1af9117`) | How does the starter keep exception messages of the navigation out of the page? | (a) `JCustosInternalErrorView`, registered in place of Vaadin's `InternalServerError` only; `Part.ERROR_VIEW` and `Options.withoutErrorView()` |
| SL118-D1 (`75b7deb9`) | How does the autoservice processor treat `@JCustosAutoService` on a `@Secured` class? | (a) A compile error `autoservice/secured-source-registered`, no services entry; a redirect to `<Type>Secured` can follow as a feature |
| SL118-D2 (`215acb7c`) | Which constructors of a `@Secured` class does `processing/source-class-instantiable` report, and how strictly? | (a) Every public one, the implicit default constructor included; a WARNING, an ERROR with `-Ajcustos.secured.strictConstruction=true` |
| SL120-D1 (`946ddc6a`) | Which findings does `COMMUNITY_DEFAULTS` rate like `PRODUCTION`? | (a) The departures from secure defaults only: development-only relaxations, allow-by-omission, an insecure security-key origin; plus `bootstrap/mode-defaulted` |
| SL121-D1 (`d726a467`) | Does `sessions/noop-policy` apply to the standalone adapter? | (a) No, to Vaadin and REST only; the standalone adapter has no session model |
| SL123-D1 (`49df6090`) | What does the public status view of the bootstrap report contain? | (a) The overall status only, no counts |
| SL125-D1 (`b05a2e40`) | Does the wrapper index list guarded methods with erased parameter types in 00.87.00? | (b) No, planned with the DX reader of SC021-D1; the compile-time coverage check already refuses a merged overload |
| SL126-D1 (`f8353163`) | What does the bootstrap wire next to `sessions/missing-store` for `.storeBacked(null)`? | (a) Only the store is skipped; policy, version store and subject id resolver stay wired |
| SL220-D1 (`b6da0f34`) | Where does the Vaadin adapter set the binding cookie, and is the binding required by default? | (a) Automatically in `VaadinSessionStateStore.bind(..)`, required by default; opt-out `userAgentBindingRequired()` |
| SL209-D1 (`699beff6`) | How are `errorView`, `afterLoginRoute` and `passwordResetRoute` of the Vaadin bootstrap treated - wired or withdrawn? | (b) `errorView` is wired (registered for `SecurityException`, the starter's `JCustosAccessDeniedView` with 403 as default); the two routes are deprecated and reported as `vaadin/route-hint-not-consumed` |
| SL175-D1 (`e529ddee`) | Which other interfaces of the delegate does `SecuredProxy.wrap` examine for restrictions it would not enforce? | (a) Method-level restrictions and default methods on every other interface of the delegate count; a class-level restriction of an interface counts only for the methods that interface declares or inherits |
| SL174-D1 (`e7535468`) | How does the standalone bootstrap report a conflict with its process-global holders? | (a) As the ERROR `standalone/thread-propagation-conflict` / `standalone/interactive-login-conflict`, refusing the start with `JCustosBootstrapException` in every mode, like ER32-D1 |
| SL179-D1 (`1dd81a34`) | Does `StandaloneLoginFlow.logout()` end the subject bindings of a `ThreadLocalSubjectStore` on every thread? | (a) Yes, by default through a logout epoch; `ThreadLocalSubjectStore.perThreadLogout()` keeps the per-thread logout |
| SL073-D1 (`56681d01`) | Where does `GET /api/admin/api-keys` take the keys from, and how much of the hash do the audit events carry? | (a) From the demo's `DemoApiKeyIndex`, no new `ApiKeyStore` method; the events carry the first eight characters of the hash, the listing the full `keyHash` for the revocation |
| SL073-D2 (`2bd83797`) | When does `createApiKey` publish `ApiKeyIssued`? | (a) Right after the key is stored, before the post-save re-check, so every `ApiKeyRevoked` follows the issue of its key |
| SL074-D1 (`ca38b188`) | How are the demo-rest routes classified that need a sign-in but no permission? | (a) `@PublicRoute`; the router keeps checking the sign-in with `RestAuthenticationFilter.requireAuthenticated` |
| SL074-D2 (`1e0a2b85`) | Which bootstrap mode does demo-rest start in without configuration? | (a) `STRICT`; `-Djcustos.demo.rest.bootstrap-mode` chooses another, an unknown value refuses the start |
| SL077-D1 (`a98a1a86`) | Does demo-rest require `Content-Type: application/json` for a `POST` without body as well? | (a) Only for requests with a body; a `POST` without body may omit the header, a stated foreign type is refused |
| SL077-D2 (`22f34aae`) | Are the `jcustos-rest*` skill templates extended with host check and `Content-Type` requirement in this bundle? | (a) No, as separate follow-up work; demo-rest itself is fixed |
| SL080-D1 (`08db637f`) | Through which mechanism does jCustos-vaadin set the security response headers? | (a) A servlet filter registered by a `ServletContainerInitializer` of jCustos-vaadin, on by default, per header configurable or switched off; Spring Boot registers the public filter itself |
| SL080-D2 (`1b289a63`) | With which severity does the Vaadin bootstrap report a security response header switched off? | (a) Gate class `SECURE_DEFAULT_OFF`: INFO in `DEVELOPMENT`, WARNING in `COMMUNITY_DEFAULTS` and `PRODUCTION`, ERROR in `STRICT`; in `STRICT` a proxy replaces the headers instead of the application switching them off |
| SL061-D1 (`0d61cf29`) | How does `UserDirectory.addUser` of the standalone skill demos report a refused password? | (a) `Result<User, PasswordRejected>` for the policy, `IllegalStateException` for a name in use or a used id |
| SL069-D1 (`0f7b5aa9`) | How is the audit query of the CLI command `audit` bounded? | (a) The last hour and at most 50 events, oldest first; a "newest first" order of `AuditQuery` would be an API change of its own |
| SL086-D1 (`555d7f9a`) | Are the REST references switched to `STRICT` in the same bundle as the standalone ones? | (b) No; a separate item for the REST siblings with their own `LogoutService` (recommended, proposed) |
| SL086-D2 (`97e61eb1`) | How is acceptance 2 of SL086 (a `NoopLoginAttemptPolicy` registered in the resolver before `installSecurity()` refuses the start) tested, given that the reference sets its own throttle explicitly? | (a) Two tests: the resolver registration is replaced by the reference's store-backed throttle, and the reference chain with a `Noop` added later is refused in `STRICT` (recommended, proposed) |
| SL095-D1 (`eb70ca4e`) | How does the hardening preflight treat a failed breach check? | (a) `WARN` for accounts and password changes, `BLOCK` for the first administrator - in the standalone layer for every account through SL061 (recommended, proposed) |
| SL108-D1 (`3b92e01d`) | Where does the echo-free secret input of the standalone CLIs live? | (a) A library class `SecretPrompt` in `jCustos-dx-standalone` (recommended, proposed) |
| SL066-D1 (`3c168db1`) | Which minimum length applies to accounts the role administration of the Vaadin skill demos creates? | (b) 12 code points for every account and the first administrator, as in REST and standalone (recommended, proposed) |
| SL085-D1 (`6817a607`) | How is the user store of the Vaadin hardening demo restricted to its owner? | (b) Hardened in place with `StorageTreeHardening`, no move to `JCustosStoragePair` and no data migration (recommended, proposed) |
| SL037-D1 (`89609e57`) | In which form does `forceAllToStatus` refuse an override outside its window? | (a) An `IllegalStateException` before any account is changed (recommended, proposed) |
| SL065-D1 (`a3d05f2e`) | Is the name of the development switch for seed accounts unified across the demo families? | (b) No, both names stay; the refusal outside `DEVELOPMENT` is enforced and tested in every family (recommended, proposed) |
| SL096-D1 (`4e99b4f9`) | How strictly does `AppStoragePaths` check where the store lives? | (a) A relative base is refused in `PRODUCTION` and `STRICT` and warned about otherwise; a base inside a git work tree is warned about in every mode (recommended, proposed) |
| SL113-D1 (`2b68d74d`) | How do the REST and standalone directories and `demo-rest` learn the acting administrator? | (a) An explicit `actorId` parameter, as in SL114; the signatures without it remain deprecated for the system path |
| SL113-D2 (`8f4e54de`) | Which identifier names the account in the four account events? | (a) The contract of `jCustos-core`: the user name in `UserCreated` / `UserDeleted`, the subject id in `RoleAssigned` / `RoleRevoked`, documented in the interface |
| SL122-D1 (`646eeee7`) | Does the processor take a date for the `@GeneratedByProxyBuilder` marker through an option, or does the field stay empty? | (a) Empty, no option; an option can be added later without a break |
| SC088-D1 (`cdb0d6c9`) | Are the demos and the skill templates moved onto `SafeAuditPublisher` in the SC088 bundle or in a follow-up item of 00.87.00? | (a) A follow-up item SC088-F1 (`fe1f9d20`) within 00.87.00; the library is migrated, the gap is an open point (recommended, proposed) |
| SC092-D1 (`32d9f942`) | Where do `LockoutManagementView` and `SessionManagementView` check the listing, and is a refused listing audited? | (a) In `refresh()`, the first fill stays in the constructor; one `AccessDenied` (`target=listing`) per view (recommended, proposed) |
| SC092-D2 (`0aeccd6a`) | Do the two views also carry their permission as a class annotation? | (a) Yes, `@RequiresPermission` on both base classes; a subclass's own restriction wins (recommended, proposed) |
| SC096-D1 (`57b0f027`) | Which audit reason applies to deny-by-default and to empty reasons on every adapter? | (a) One vocabulary after the REST model on every adapter, in `AuthorizationAuditReasons` (recommended, proposed) |
| SC097-D1 (`ef33ae33`) | Does the list of pending revocations for restored sessions appear as a number of its own in a diagnosis? | (a) No, log lines only; no new public API (recommended, proposed) |
| SC098-D1 (`25f964bd`) | Which message does the security key show when the pending login is no longer valid? | (a) A new key `jcustos.webauthn.second-factor.login-expired`, the text of the TOTP and recovery-code components (recommended, proposed) |
| SC099-D1 (`314e41bc`) | How is an incomplete teardown of a current-session logout reported? | (a) The WARN line `logout/teardown-incomplete` with the failed steps; no new audit event (recommended, proposed) |
| SC036-D1 (`f6740d1a`) | Are the file rules of the calibration profile moved into a shared helper or repeated in `CalibrationProfileStore`? | (b) Repeated in the store, as for the bootstrap token file and the storage tree; merging the copies is a refactoring of its own (recommended, proposed) |
| SC038-D1 (`af2dfb5f`) | Which interval applies to the throttled line of lasting system-side verification failures? | (b) One minute per key for the states that hang on a stored hash; a shed and an unavailable pepper source keep one second (recommended, proposed) |
| SC039-D1 (`c8867aee`) | Is `EmailVerificationService.consume(String)` without an address check deprecated? | (a) Yes, `@Deprecated(since = "00.87.00")`, not for removal; a flow without an account address passes `(subject, address) -> true` (recommended, proposed) |
| SC040-D1 (`db29e60e`) | How do the step-up service and the recovery codes reach the emergency redemption? | (a) Own methods `withStepUp`, `withRecoveryCodes`, `withoutRecoveryCodes`; an emergency link without them is refused before consumption (recommended, proposed) |
| SC041-D1 (`6fd11f71`) | Do the directory rule and the identity binding suffice for `FileEmergencyAccessStore`, or is the directory pinned as well? | (a) Directory rule plus binding of reads and writes; a swap at the instant of the rename is detected afterwards and refused (recommended, proposed) |
| SC042-D1 (`fbaca77d`) | How strictly does the bootstrap report a process-wide token credential store? | (a) `SECURE_DEFAULT_OFF`: ERROR in STRICT (not installed), WARNING in PRODUCTION and without a mode, INFO in DEVELOPMENT (recommended, proposed) |
| SC043-D1 (`924ac569`) | Argon2id floor: a single limit `t >= 2` or the OWASP table in the validator? | (a) `MIN_ITERATIONS = 2`; the OWASP table only as the advisory `credential/kdf-below-owasp-baseline` (recommended, proposed) |
| SC044-D1 (`64f5ecbd`) | A reader of its own for the blocklist or a shared trusted-file helper; are hard links refused? | (a) Package-private `BlocklistFiles`, rules repeated; hard links logged as WARN (recommended, proposed) |
| SC045-D1 (`b12c698e`) | Does `LOCKED` withdraw the open enrolment links as well? | (a) No, as for the reset links (SB20); `DISABLED` and `COMPROMISED` withdraw them (recommended, proposed) |
| SC045-D2 (`9347e0e1`) | Where are the links withdrawn: in the revoking listener or in the status services? | (a) A step of `RevokingCredentialChangeListener` (recommended, proposed) |
| SC047-D1 (`9b9e99c4`) | Does the session-record step alone satisfy `failClosed()`? | (a) No, the version store stays required; the step is an addition (recommended, proposed) |
| SC048-D1 (`0e921cec`) | Which shape has the removal epoch of the key store? | (a) One epoch per store, raised by `removeAllFor`, random start, stored in the ceremony (recommended, proposed) |
| SC049-D1 (`3cf6a7a9`) | How does the ceremony service learn that an account holds a second factor? | (c) It reads the keys itself and asks `otherSecondFactors(...)` for the rest; method-aware fresh-proof check, fail closed (recommended, proposed) |
| SC049-D2 (`e108e56e`) | How does an account that needs two keys register the second? | (a) After a step-up with the first key (recommended, proposed) |
| SC052-D1 (`ff3856f8`) | Where is a WebAuthn ceremony bound to the origin of its adapter? | (a) The canonical origin is part of the binding digest; the stored form stays (recommended, proposed) |
| SC054-D1 (`e2f77887`) | Are the names of a stored password hash taken into all 28 copies of the guard test now? | (a) Yes, now; the package lists stay with T4-D2 (recommended, proposed) |
| SC055-D1 (`d0382cf4`) | How are refresh-token and remember-me stores without atomic operations made visible? | (a) The operations are abstract; the former defaults are `LegacyRefreshTokenStore` / `LegacyRememberMeTokenStore`, reported once per store class and in the bootstrap (recommended, proposed) |
| SC055-D2 (`ad158d3f`) | Which severity has `dx/refresh-tokens-store-not-atomic`? | (a) Gate class UNSAFE: a WARNING, an ERROR in STRICT, as SL014-D1 (recommended, proposed) |
| SC056-D1 (`7284a02f`) | Is a TOTP record that names another account only logged, or audited as well? | (a) A WARN line with `totp/credential-identity-mismatch` only, no new audit event (recommended, proposed) |
| SC057-D1 (`70e64725`) | Is a missing tenant of a security-version snapshot mapped onto the default tenant or refused? | (b) Refused: NPE in the key, stale session in the enforcer, refused login (recommended, proposed) |
| SC058-D1 (`dfa9c164`) | Is the toString guard extended now with package-bound session-id names, or with T4-D2? | (a) Now, in all copies for the new names and package-bound in core and vaadin (recommended, proposed) |
| SC059-D1 (`fbee869f`) | Does a failing `LogoutListener` reach the caller by default? | (a) Non-blocking by default, opt-in `failClosed()` (recommended, proposed) |
| SC060-D1 (`bcf8ee41`) | Does `InMemoryCredentialStore` apply the name policy by default? | (a) Yes, with `SubjectNamePolicy.permissive()` as opt-out (recommended, proposed) |
| SC069-D1 (`889c1809`) | Is `@PropagateToken` on a `@Secured` class refused, or are guard and propagation composed in `<Type>Secured`? | (a) Refused with `propagation/secured-target`; the composition is a later feature (recommended, proposed) |
| SC070-D1 (`22a28a71`) | Does the public constructor `Auth0Profile(String)` check its namespace as `forNamespace` does? | (a) Yes, `https` only, `IllegalArgumentException` (recommended, proposed) |
| SC072-D1 (`9ce7f8b4`) | Does the GitHub mapper compare a present `iss` for `INSTANCE` with github.com as well? | (a) Yes, for `INSTANCE` (`github.com`, `api.github.com`) and `forHost` (recommended, proposed) |
| SC073-D1 (`60ca691a`) | Does `HttpIntrospectionClient` limit concurrent introspections with a semaphore? | (a) No; single flight and separate caches, throttling belongs in front of the resource server (recommended, proposed) |
| SC074-D1 (`465131a2`) | What does `register(...)` do when the full `InMemorySessionRegistry` refuses? | (a) Throw `IllegalStateException` with `oidc/session-registry-capacity-exceeded`; `tryRegister` returns the refusal as `Result` (recommended, proposed) |
| SC076-D1 (`847e682a`) | Is an explicit `JwtSigner` per client (`PrivateKeyJwt.withSigner`) added now? | (b) Deferred; two providers fail closed with `oauth2/jwt-signer-ambiguous` (recommended, proposed) |
| SC077-D1 (`2ba4bd02`) | Is a response without `token_type` or `issued_token_type` refused in future? | (c) Not in 00.87.00 (an absent field is accepted with one WARN, every explicit foreign or non-string value is refused); strict by default from 00.88.00 with an explicit opt-out (recommended, proposed) |
| SC078-D1 (`7db5dda0`) | Which header does an unannotated method of a propagation wrapper see? | (c) None, except through `this` from an annotated method of the same generated wrapper instance (scope owner) (recommended, proposed) |
| SC084-D1 (`027d5c99`) | Does the strict mode `requireRecord(true)` refuse a REST request while the `SessionStore` fails, without a further setting? | (a) Yes, `requireRecord(true)` implies `StoreFailurePolicy.REFUSE`; an explicit `onStoreFailure(...)` takes precedence (recommended, proposed) |
| SC084-D2 (`5027163e`) | Which audit event does a request refused because of a failed `SessionStore` leave? | (a) `SessionInvalidated` with the reason `StoreUnavailable`, bundled per session reference by `RestRefusalAudit`; the assurance is kept (recommended, proposed) |
| SC079-D1 (`184fd7c6`) | Where is the security-version drift of a REST session checked when no `RestJCustosVersionFilter` is in the chain? | (c) In `RestAuthorizationFilter` and `RestAuthenticationFilter` themselves, after revocation and lifetime; the version filter stays optional (recommended, proposed) |

## Upgrading

Raise the jCustos modules to 00.87.00 and resolve from `repo.jsentinel.eu/releases` first. Before
deploying, check:

- **Correlation of Vaadin requests (SC087), behaviour change.** `VaadinAuditCorrelationRequestListener`
  is registered by a `ServletContainerInitializer`. An embedded Jetty `ServletContextHandler`
  without initialiser scanning does not run it: register the listener yourself
  (`context.addEventListener(new VaadinAuditCorrelationRequestListener())`), otherwise the WARN
  `audit/correlation-listener-missing` appears once and the RF01 fallback stays in charge. A REST
  request served inside a Vaadin request's scope now audits under an id of its own; correlations
  that relied on the shared id end there.
- **`developmentDefaults()` in production (SC089), behaviour change.** A production build that
  still uses `VaadinJCustosStarter.developmentDefaults()` now reports the WARNING
  `bootstrap/development-mode-in-production`, so `JCustosRuntime.healthCheck()` answers
  `DEGRADED` instead of `HEALTHY`: monitoring or a readiness probe that expects `HEALTHY` fires
  for such an application. When the bootstrap ran before the Vaadin service, the service
  initialisation logs WARN `starter/development-mode-in-production` instead. Switch to
  `productionDefaults()` or `strictDefaults()`; the start itself is not refused.
- **Lockout and session views guarded by default (SC092), behaviour change.** The constructors
  of `LockoutManagementView` without a `Requirement` now require `admin:lockouts`, those of
  `SessionManagementView` `admin:sessions` (`DEFAULT_REQUIREMENT`), and the requirement guards
  the listing too: an administrator without the permission sees an empty grid and a notice, and
  an `AccessDenied` with `target=listing` is audited. Both base classes carry
  `@RequiresPermission`, which a subclass without a restriction of its own inherits at the
  navigation. Grant the permission to your administrators - an application that used
  `admin:sessions` already needs nothing more -, or declare the rule of your choice on the
  subclass and pass it as the `Requirement`; `Requirement.none()` remains the explicit opt-out
  for a route guarded otherwise. Add translations for `jcustos.lockout.listing-refused` and
  `jcustos.sessions.listing-refused`.
- **Enrolment links in the fragment form (SC090), deprecation.** Integrators who build
  enrolment links with `?token=` should switch to `EnrolmentLinkView.linkUrl(routeUrl, token)`
  (`#token=`) in `SecurityKeyAdministrationView.enrolmentUrlOf` and
  `EmergencyAccessBackend.enrolmentUrlOf`; the query form is still accepted but deprecated
  (`EnrolmentLinkView.QUERY_PARAMETER`, for removal), logs a warning once per JVM, and
  `jcustos-admin-cli` warns about it. The enrolment page now answers with
  `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.

- **The marker of generated wrappers (SL122), behaviour change.** Code that reads
  `GeneratedByProxyBuilder.date()` from a wrapper at run time now gets `""`;
  `proxyBuilderVersion()` returns the proxybuilder version actually used (`00.11.01`) instead of
  `00.11.00`. Rebuild once: wrappers of the same source are then byte-identical between builds.

- **The store contracts restart the store (SL199), breaking for store implementors.** A binding
  of `LoginAttemptStoreContract`, `RateLimitStoreContract`, `RefreshTokenStoreContract`,
  `RememberMeTokenStoreContract`, `SessionStoreContract`, `RoleAssignmentStoreContract`,
  `ApiKeyStoreContract`, `CredentialStoreContract` or `JCustosVersionStoreContract` that
  overrides neither `reopen(store)` nor `processScoped()` now fails the new restart tests with
  the SB90 message. A durable store overrides `reopen`: close the store and return a new
  instance over the same storage. A store that lives as long as its process returns `true`
  from `processScoped()`. The tests `sl199SecondNodeIsASharedBackend` are reported as aborted
  until `secondNodeStore(store)` returns a second client of the same backend.
- **The token, role, version and audit contracts race concurrent writes (SL198, SL200),
  stricter tests.** A store whose `rotate` or `saveUnlessInvalidated` checks and then writes in
  two steps, or whose `assignRole`, `revokeRole`, `increment` or `append` reads, changes and
  writes back without a lock or a compare-and-set, now fails. Make the operation one atomic step
  (a transaction with a row lock, a conditional update or a version column).
- **A failed write of the Eclipse-Store security store is taken back (SL196), behaviour change.**
  When `EclipseStoreJCustosStorage` cannot store a role assignment, a new session, key or token,
  a rotation or an operator unlock of login attempts, the operation throws as before, and now
  its change is gone in memory as well. Code that caught the exception and relied on the
  change being in force anyway (for instance by reading it back) repeats the operation
  instead. Revocations, failed logins, rate-limit events and blocks, claims of single-use
  tokens and reset links and audit appends keep their effect in this process after a failed
  write, as before. Alerts that watch the ERROR line `persistence/storage-diverged` add
  `persistence/write-rolled-back`.
- **The storage directory is judged after it is resolved (SL203), behaviour change.** A storage
  path that leads through a symbolic link to a directory of another user, or to one that cannot
  be made owner-only, is now refused with `persistence/storage-permissions`; up to 00.86.00 only
  the configured path was judged. A path that leads through a symbolic link held by a directory
  that someone else can write earns a new warning - also a link reached inside the target of
  another link, and a path with `..` after a link, which is judged where the system leads it:
  configure the real directory instead.
  `new StorageLayout("..", …)` throws. Operators who want the open refused for such a path, and
  on filesystems without POSIX permissions, set `-Djcustos.persistence.storage.strictPermissions=true`.
- **Filesystems without POSIX permissions (SL202), behaviour change.** On Windows, exFAT, FAT,
  CIFS and similar mounts the storage directory and the backup target are now refused when they
  are a symbolic link, not a directory, or belong to another account; a new directory gets an
  owner-only ACL; and a WARN line `persistence/storage-permissions-unenforced` or
  `persistence/backup-permissions-unenforced` reports a directory whose access cannot be limited
  to its owner. Hand the directory to the service account and restrict its ACL; configure the
  real path rather than a junction or link.
- **Storage files are written owner-only (SL201).** No action needed: existing storages are
  restricted at the next start as before, and every file written afterwards is owner-only.
  Until the update is deployed, copy or archive a running installation only with the rights
  kept (`cp -p`, `rsync -p`, `tar -p`).
- **`RefreshTokenStoreContract` checks the tenant of `deleteBySubject` (SL204), stricter test
  for store implementors.** A refresh-token store whose `deleteBySubject` ignores the tenant now
  fails `deleteBySubjectTenantScoped` and `invalidBeforeMarkRefusesOlderRecords`. Filter the
  deletion on tenant and subject.
- **`DeadLetteredEvent` has a fourth component (SL156), source change.** Record patterns that
  deconstruct `DeadLetteredEvent` add `unauthenticated`; the three-argument constructor remains.
  The canonical form of a dead letter about an authenticated envelope is unchanged. Alert
  channels and audit chains that filter with `SelfObservabilityEvents.isUnauthenticatedRejection`
  no longer receive the dead letters of keyless envelopes.
- **`DeadLetterStoreContract` changed its hook (SL157), breaking for store implementors.**
  `newDeadLetterStore(int)` is gone; override `newBoundedStore(int maxOpenRecords, long
  maxRetainedBytes)` and return the store bounded by both, or `Optional.empty()` for a store that
  is unbounded by design. Without an override the bound checks fail. The new contention check
  fails a store that inherits the default `storeOrMerge`: implement it as one atomic step.
- **Dead-letter stores bound the volume of their records (SL158), behaviour change.** The
  in-memory store keeps at most 16 MiB of open records besides their number and evicts the
  oldest; a single record above the budget is not kept but counted (`oversizedCount()`). Raise the
  budget with `new InMemoryDeadLetterStore(capacity, maxRetainedBytes)` together with the body
  limit of the transport if such envelopes must be kept. Own stores bound their volume as well
  (`JCustosEventDeadLetterStore.store`).
- **A rotated-out key expires (SL159), behaviour change.** After
  `InMemoryKeyManagement.rotate(newKeyId)` the previous key verifies for one hour, then its
  envelopes are rejected as `KeyExpired`. Consumers that still receive envelopes of the old
  generation later (queues, retries, delayed replicas) pass a longer window to
  `rotate(newKeyId, grace)`. `rotate` refuses a key id used before; rotate to a fresh id.
- **The in-memory sequence store is bounded (SL160), behaviour change.** It holds 100 000
  `(tenant, producer)` scopes; beyond that a new scope is refused (consume: `SequenceViolation`,
  publish: `IllegalStateException` with `events/sequence-store-capacity-exceeded`) while known
  ones go on. A consumer serving more scopes passes a larger capacity to
  `new InMemorySequenceStore(capacity)`; grant producers their tenants with `allowForTenant`
  where they are known.
- **`JdkKeyStoreKeyManagement` knows revocation (SL161), behaviour change.** A key revoked with
  `revoke` or `withRevokedKeys` is `REVOKED` and its envelopes, batches and checkpoints are
  refused; revoking the current signing key stops publishing. Nothing changes for an
  installation that revokes nothing. Replace `KeyStore.deleteEntry` on a passed-in store, if
  you used it, with `revoke` and `reload`.
- **`KeyManagementContract` has two abstract hooks (SL162), breaking for implementors.** A
  binding of the contract implements `boundProducer()` and `foreignProducer()`, for example
  `return new ProducerBinding(EventProducerId.of("rest-service"), TenantId.of("acme"));` for the
  producer the current key is bound to and one it is not. Override `revokeKey`, `rotateOutKey` and
  `expireKey` where the key management can do so; without them those checks are skipped. A
  resolver whose `mayVerify` admits every producer now fails the contract.
- **Payload digests are bound to an allow-list (SL163), breaking.** A `PublishPipeline` with MD5,
  SHA-1 or a name outside `PayloadHashAlgorithm.DEFAULT_ALLOWED` - an alias such as `"SHA256"`
  as well - is refused at construction; switch the producer to `SHA_256`. A consumer rejects such
  envelopes as `InvalidSignature` (previously an unknown name was a `PayloadHashMismatch`), and
  stored envelopes bound with such a digest no longer verify. Extend the list with the
  constructors ending in `Set<PayloadHashAlgorithm>` only knowingly, and on producer and consumer
  alike.
- **Replay marks are scoped per tenant and producer (SL164), behaviour change.** The pipelines
  mark envelopes under a key derived from tenant, producer and envelope id. Marks a persistent
  store wrote under 00.86.00 or earlier keep working: the scoped `hasSeen` also reads the bare id,
  so an envelope consumed before the upgrade is still refused as `ReplayDetected` if it is
  redelivered within its acceptance window - also under `SequenceViolationStrategy.ACCEPT_WITH_WARNING`,
  where the sequence check lets a duplicate through and the replay store is the only defence. The
  bare marks lapse with the acceptance window (at most one hour by default); new marks are scoped
  only. Own replay stores need no change - if one overrides `hasSeen(tenant, producer, id)`, it
  keeps asking the bare id as well until no mark of 00.86.00 can be left. Code that calls
  `hasSeen(id)` on a store the pipelines wrote to asks `hasSeen(tenant, producer, id)` instead.
- **`ReplayStoreContract` checks atomicity (SL165), breaking for implementors.** A store whose
  `markSeen` checks and marks in two steps now fails `markSeenIsAtomicUnderContention`; make it
  one atomic step. Persistent or shared stores override `reopen` and `secondNodeStore` so that
  the restart and second-node checks run.
- **`SessionRevokedEvent` ends no session by itself (SL166), documentation.** Up to and including
  00.86.00 no shipped component ended sessions on `SessionRevokedEvent`, although its Javadoc
  said so. Hosts that relied on it register a listener that calls
  `VaadinSessionRevocation.terminate` for verified events (see the event-bus guide).
- **`SignatureAlgorithmContract` checks forgery resistance (SL167), may turn bindings red.** A
  binding of an own `SignatureAlgorithm` runs five more checks. One that fails now reveals an
  algorithm that accepts a forged signature - fix the algorithm, not the test. Algorithms whose
  keys come from a hardware module override `foreignKeyPair()` and `keyOfOtherAlgorithm()`.
- **The wire codec decodes strictly (SL168), behaviour change.** `EnvelopeWireCodec.decode` - and
  with it the enterprise bridge, which answers `400` - refuses a field named twice, a field the
  codec does not write, a non-string `causationId`, a raw control character U+0000 to U+001F
  inside a string, Unicode white space or digits, signed `\u` escapes, numbers with a leading
  zero, and payload or signature in Base64 without padding or
  with non-zero trailing bits. Wire forms written by `EnvelopeWireCodec.encode` are unaffected.
  A foreign producer that writes the wire form itself sends exactly the fields of `encode`, each
  once, as plain JSON with padded Base64.
- **Decode errors quote no value (SL169), message change.** A number of more than 20 characters
  is reported as `number out of range: <length> characters`, a shorter one that overflows as
  `number out of range at <position>`, an invalid escape as `invalid escape at <position>`, a
  broken instant as `field '<name>' is not an ISO-8601 instant` and a negative sequence as
  `field 'sequence' must not be negative`; `EventWireException` carries no JDK cause for them any
  more. Every `decode` error is at most 256 characters long. Code that matched the old wording
  (`number out of range: <digits>`, `DateTimeParseException: Text '...'`, `invalid escape \x`)
  adapts.
- **`withProducerBinding` refuses an unknown key id (SL170), behaviour change.** A binding for a
  key id the PKCS12 store does not list in exactly this spelling throws
  `IllegalArgumentException` at set-up; such a binding never applied. Spell the key id as
  `keytool -list` shows the alias (lower case for PKCS12), and bind a successor key after the
  `reload` that brings it.
- **Abuse detection counts IPv6 per /64 (SL033), behaviour change.** `InMemoryAbuseDetectionService`
  counts the `CLIENT_ADDRESS` dimension per address bucket: every IPv6 address of one /64 now
  draws on one budget, so several hosts behind one /64 - a company network, a carrier-grade
  gateway - share the per-address limits. Raise those limits in your `AbuseLimitsPolicy` if
  legitimate traffic reaches them, or pass a longer prefix to the new five-argument constructor;
  `128` restores one budget per address (not recommended: one host then escapes the limits). Use
  the same length as the `AddressLimit` of your login policy. Audit evaluations that read the
  `subjectId` of a `CLIENT_ADDRESS` `RateLimitExceeded` event as an exact address now see the
  bucket (`2001:db8:0:1::/64`). The counters live in memory, so no data migration is needed. A
  custom `AbuseDetectionService` should key its address counters with `AddressBucket.of` too.
- **`AbusePatternMonitor.Config` has two more components (SL049), source change.** The canonical
  constructor takes eight arguments; the six-argument constructor remains and enables the new
  per-client reset detector with 10 distinct user names per hour. Code that deconstructs `Config`
  in a record pattern adds the two components `resetAbuseDistinctUsersPerClient` and
  `resetAbuseClientWindow`. Alerting on `RESET_ABUSE` now also receives signals with
  `distinctTargets` above 1 - one client across many accounts; pass `0` as threshold to keep the
  per-user-name detection only.
- **Blocks last their `blockLen`; `retryAfter` is the time until the block ends (SL026), behaviour
  change.** A block of `InMemoryAbuseDetectionService` lasts at least `blockLen` from the moment
  the threshold was reached, even when the counted events leave the window earlier. With
  `AbuseLimitsPolicy.defaults()` **account lockouts get longer**: every default limit whose
  `blockLen` equals its window now blocks for at least one full window from the moment the
  threshold is reached - `LOGIN` per username (15 minutes), `PASSWORD_CHANGE` per username
  (15 minutes), `TOTP_VERIFICATION`, `RECOVERY_CODE` and `WEBAUTHN_ASSERTION` per username
  (15 minutes), `RESET_REQUEST` and `VERIFICATION_REQUEST` per username and per client address
  (one hour), `WEBAUTHN_REGISTRATION` per username (one hour) and the global WebAuthn start
  limits (one minute). Until now such a block ended as soon as the oldest counted event left the
  window: 15 `LOGIN` failures spread over 14 minutes gave a block of about one minute; it is now
  15 minutes. The `RESET_CONSUME` block per client address grows from at most 15 to 30 minutes.
  The limits whose `blockLen` is shorter than the window (`LOGIN` and the WebAuthn and
  second-factor attempts per client address) keep their behaviour - the count decides, up to one
  window. Tell support and users that a locked account stays locked for the full period, and
  give a limit a shorter `blockLen` in an own policy if that is not intended; an own policy with a
  `blockLen` longer than its window now blocks that long as well. A counter is protected from
  eviction until its block ends, so with a `blockLen` longer than the window a table full of
  blocked keys refuses new keys for up to that `blockLen` (capacity phase, see the class
  description of `InMemoryAbuseDetectionService`); size `maxEntries` for it. `AbuseDecision.Block.retryAfter()` is no longer the
  constant `blockLen` but the remaining time, shrinking with the clock: code or tests that
  compared it with `blockLen` compare it with the time until the block ends. When several
  dimensions block, the longest wait is returned, so the reported `dimension` may differ from the
  first blocking one in enum order.
- **`AbuseLimitsPolicy.Limit` refuses zero durations at active thresholds (SL026), source and
  behaviour change.** `new Limit(window, delayAt, stepUpAt, blockAt, delayLen, blockLen)` throws
  `IllegalArgumentException` when `delayAt > 0` and `delayLen` is not positive, or `blockAt > 0`
  and `blockLen` is not positive. Such a limit failed at the first block before; give the step a
  positive duration or set its threshold to `0`.
- **`AbusePatternMonitor` raises fewer signals and counts accounts (SL027, SL028, SL029), behaviour
  change.** At most one signal per detector and key a minute; add `suppressedSinceLast` to each
  signal when you count observations, or pass `Config.withSignalCooldown(Duration.ZERO)` to
  restore a signal per observation. User names are canonicalised and counted with the tenant -
  build the monitor with the `SubjectKeyCanonicalizer` of your credential store through the new
  four-argument constructor if it is not `defaults()`. `distinctTargets` is at most twice the
  threshold, and `attempts` is counted in buckets. A throwing sink no longer propagates out of
  `observe`; alert on `abuse/pattern-sink-failure` instead.
- **`AbusePatternMonitor.Config` and `AbusePatternSignal` have more components (SL027), source
  change.** `Config` takes ten components (`signalCooldown`, `sprayingFailuresOnly`), the signal
  six (`suppressedSinceLast`); the previous constructors remain. Code that deconstructs either in
  a record pattern adds the new components.

- **`PasswordResetConsumeResult.Succeeded` names the account (SL043, decision SL043-D1), breaking
  change.** `Succeeded` is a record `Succeeded(String username)`; `Succeeded.INSTANCE` is removed.
  Replace `result == Succeeded.INSTANCE` and `assertSame(Succeeded.INSTANCE, result)` with
  `result instanceof PasswordResetConsumeResult.Succeeded` (or `case Succeeded succeeded` in a
  switch); `succeeded.username()` is the name of the stored record.
- **New enum constants (SL043, SL046), source change for exhaustive switches.**
  `PasswordInputViolation.REUSED`, `PasswordChangeRejected.Reason.THROTTLED` and
  `PasswordResetRejected.Reason.REUSED_PASSWORD` are new; a `switch` over these enums without a
  `default` branch must handle them. Audit evaluations may now see them.
- **Password history and context rules (SL043), behaviour change on opt-in.** An application that
  checked the history in front of `PasswordChangeService.change` should drop that call and wire
  `withPasswordHistory(...)` instead: the manual check answered before the current password was
  proven. Wire the same seams into `PasswordResetService`, which until now applied neither.
- **`CompromisedPasswordScreen.Outcome.ACCEPTED_UNCHECKED` and the audit event
  `CompromisedPasswordCheckFailed` (SL034), source change for exhaustive switches.** A `switch`
  over `Outcome` or over `AuditEvent` without a `default` branch must handle the new constant and
  the new record. A caller that compared `screen(...)` with `ACCEPTED` and treated everything else
  as a refusal now refuses a password whose check failed under `ALLOW` or `WARN`; accept
  `ACCEPTED_UNCHECKED` where that is intended. Expect WARN lines
  `credential/compromised-check-failed` (under `ALLOW` at most one a minute) and, with the HIBP
  module, `hibp/range-status`, `hibp/range-rate-limited`, `hibp/range-unreachable` and
  `hibp/range-check-failed` where an outage used to be silent.
- **`CompromisedPasswordPolicy.checkOnLogin()` is deprecated for removal (SL035).** It never had
  an effect; build policies with `false` and screen at login in the application if required. A
  screen over a policy with `true` now logs `credential/compromised-check-on-login-not-supported`.
- **HIBP mirror endpoints are validated (SL038), behaviour change.** An endpoint with user info, a
  query or a fragment is refused at start-up with `hibp/endpoint-shape`: give the mirror's base
  URI without them. A path without a trailing `/` now queries `<path>/<prefix>` instead of
  replacing the last path segment; check that the mirror serves that path.
- **The local blocklist strips the candidate (SL041), behaviour change.** A password that differs
  from a listed one only by surrounding whitespace (a no-break space included) is now reported as
  listed. No stored password needs a migration.
- **An empty local blocklist is refused (SL042), behaviour change.** `fromFile` and `fromLines` throw
  `IllegalArgumentException` `blocklist/empty` for a list without entries; an installation that loads an empty or comments-only file on purpose passes
  `BlocklistLoadOptions.defaults().allowEmpty()`. A line that starts with `\#` is now the entry
  `#...` instead of the entry `\#...`; load a leak list that contains such lines verbatim with
  `BlocklistLoadOptions.defaults().rawLines()`.
- **Throttling the change and the reset consume (SL046), behaviour change on opt-in.** Wire
  `withAbuseDetection(...)` into `PasswordChangeService` and pass the client address to the new
  overloads `change(command, clientAddress)` and `consume(wireToken, newPassword, clientAddress)`.
  A throttled change answers `VerificationUnavailable`; map it to `429` or `503` with a retry hint.
  Take `PasswordChangeCommand.username` from the authenticated session.
- **Uniform cost of the password change (SL046), behaviour change.** An unknown user name, a
  blocked credential and one that requires a reset now cost one KDF run each, like a wrong
  password. Under the KDF limiter an unknown name whose dummy run is shed is now answered
  `VerificationUnavailable` instead of `NotFound`.
- **Log lines (SL052).** Line breaks and control characters in the user names and exception texts
  of the credential WARN lines are written as `?`; log parsers that matched the raw exception text
  of these lines see the scrubbed form.
- **Acceptable providers are enforced (SL030, decision SL030-D1), breaking behaviour change for
  own policies.** A stored hash whose provider is not listed in the policy is now refused like a
  wrong password (`VERIFICATION_FAILED_PROVIDER_NOT_ACCEPTED`, WARN
  `credential/verification-system-failure`). The shipped policies list all their providers. A
  policy built with `DefaultPasswordHashPolicy.builder()` must call `addAcceptableProviderId(...)`
  for every provider whose existing hashes are to keep verifying - a provider registered through
  `PasswordHashProviderRegistry.fromServiceLoader()` or under an id of your own in particular;
  otherwise those accounts are refused after the upgrade. An own `PasswordHashPolicy`
  implementation must return every such provider from `isProviderAcceptable`. Before deploying,
  compare the provider ids in the stored hashes (`PasswordHashCodec.DEFAULT.decode(hash)
  .envelope().providerId()`) with the policy - in the credential store, in the emergency PUKs and,
  with `withPasswordHistory(...)`, in the password-history store
  (`PasswordHistoryStore.recent(name, retainLast)`). History entries are verified through the same
  pipeline and never rehashed: an entry of a provider the policy does not list makes the history
  check indeterminate, so the account can no longer change (`VerificationUnavailable`) or reset
  (`UNAVAILABLE`) its password, and the entry never ages out. List the provider, or purge such
  entries in the backing storage of the store before the upgrade. There is no switch to turn the
  check off. The gate runs after the policy-version and parameter checks, so hashes those checks
  refused keep their internal classification.
- **Mandatory pepper (SL051, decision SL051-D1), opt-in.** `requirePepper(true)` and
  `acceptPepperKeyId(...)` change nothing until they are set. Switch `requirePepper(true)` on only
  once every stored hash carries a pepper: hashes without one - and emergency PUKs stored without
  one - are refused from then on and need a password reset or a new PUK. That includes the
  password history: with `withPasswordHistory(...)` every retained entry is verified through the
  same pipeline and never rehashed, so an entry written before the pepper makes the history check
  indeterminate, and the password change (`VerificationUnavailable`) and the reset (`UNAVAILABLE`)
  of that account fail - the forced reset of the migration included; the entry never ages out.
  Scan the history store for entries without a pepper key id and purge them before switching the
  setting on; the same holds for entries under a key outside `acceptPepperKeyId(...)` after a
  rotation (`pepper-compromise.md`). The construction check runs once; an own `PepperService`
  whose active key changes at runtime must keep it among the accepted ids. A pipeline whose pepper
  service has no active key, or whose active key is not among the accepted ones, is refused at
  construction. New enum constants: `InternalAuditEventType.VERIFICATION_FAILED_PROVIDER_NOT_ACCEPTED`,
  `VERIFICATION_FAILED_PEPPER_REQUIRED`, `VERIFICATION_FAILED_PEPPER_KEY_NOT_ACCEPTED` (appended,
  persisted audit storages keep their ordinals) and `DummyVerificationContext.PEPPER_NOT_ACCEPTED`;
  a `switch` over these enums without a `default` branch must handle them.
  `PasswordHashValidationException` permits three more subclasses.
- **Pepper builders (SL039).** No action needed. Code that built several services from one
  `InMemoryPepperService.Builder` and relied on `wipe()` of one service zeroing the others no
  longer gets that effect; wipe each service.

- **Own replay and sequence stores (SC028), new SPI methods.** `JCustosEventReplayStore.forget`
  and `JCustosEventSequenceStore.compareAndClear` are default methods that change nothing; a
  store of your own compiles and behaves as before, but `ConsumePipeline.verifyAndAccept` cannot
  take a failed commit back on it and reports `REPLAY_MARK_KEPT` (no `forget`) or keeps a fresh
  scope at its new value (no `compareAndClear`). Implement both atomically and run the testkit
  contracts. A transport that stores accepted envelopes after `verify` should move the store into
  the sink of `verifyAndAccept`.

- **The Vaadin sign-in follows the registered role hierarchy (SC024), behaviour change.**
  `LoginContinuation.forAccount(...)` merges the security-key rule over the roles an account holds
  through the hierarchy of `JCustosServiceResolver.roleHierarchy()`. An account that inherits a
  role with a hardware requirement is now asked for a key alone - and refused when it holds only
  TOTP - and, with the enrolment-period variant, refused once the period has ended. Make sure such
  accounts have a compliant key; an application that passed already expanded roles sees no change.

- **Lockout administration per tenant (SC013), behaviour and source change.** `new
  RestLockoutAdministrationHandler(admin, subjects)` now serves `TenantId.DEFAULT` only - the
  explicit single-tenant scope; a multi-tenant application passes a `RestTenantResolver` as third
  argument, an operator console over every tenant uses
  `RestLockoutAdministrationHandler.allTenants(admin, subjects)`. With a `RestTenantResolver` a
  caller resolved to `TenantId.DEFAULT` - every administrator `SubjectIdResolver.tenantFor` does
  not map - is refused with `403` `lockout/tenant-unresolved`; map the administrators to their
  tenants. A `LockoutManagementView` built without a scope shows only the signed-in
  administrator's tenant and treats `TenantId.DEFAULT` as unresolved: **a single-tenant Vaadin
  application, where every administrator is of the default tenant, now sees an empty grid and the
  notice `jcustos.lockout.tenant-unresolved`** - pass
  `SessionManagementScope.currentTenantAllowingDefault()` to the constructor
  `(administration, requirement, scope)`. Pass `SessionManagementScope.allTenants()` for an
  operator view. `unlockAddress` refuses a tenant
  other than the one the address counter is listed under (`lockout/foreign-tenant`). A call
  `lockouts(null, limit)` on `LoginAttemptAdministration` is now ambiguous at compile time; cast the
  `null` (`(SignInPath) null`). An own `LoginAttemptAdministration` keeps working for the default
  tenant; override `separatesTenants()` and `lockouts(TenantId, int)` to serve other tenants.
- **Security-key withholding on REST (SC014), behaviour change.** With `.securityKeys(...)` and a
  key-requiring role, a REST resolver that sets roles from a token claim or a directory loses that
  role - and its permissions - in sessions without a key proof: such requests are now refused with
  `403` (intended). Install a `RestAuthenticationAssurance` over the store your sign-in records the
  proofs in; without one every requiring role stays withheld. `install()` no longer reports
  `webauthn/withholding-without-assurance` for REST; the diagnostics report it while no
  `RestAuthenticationAssurance` is installed.
- **REST session lifetime without `.sessions(...)` (SC015), behaviour change.** A REST application
  whose resolver does not override `resolveSessionMetadata` - every lambda resolver - is now
  reported with `rest/session-lifetime-inert` also without `.sessions(...)`: STRICT refuses to
  start, PRODUCTION reports `Health.FAILED`. Implement `resolveSessionMetadata` in a resolver class,
  or declare `.sessions(s -> s.lifetimeBoundByToken())` when your tokens expire on their own.
  `SessionBootstrap` gained an abstract method; an own implementation of the interface has to add
  it.
- **Two-step REST sign-in after a credential change (SC016), behaviour and source change.** A
  password change or reset - or with `.pendingSignIns(...)` any credential change - between the
  password step and the second factor now ends the sign-in: `401` without a pair, the sign-in hook
  does not run; the client signs in again. Add `.pendingSignIns(interimTokens)` to every
  `RevokingCredentialChangeListener` of your credential services and build `RestSecondFactorTokens`
  and `TokenService` on the same `Clock`: an interim-token clock that runs behind the token
  service's clock dates the password step earlier and can refuse a sign-in right after a
  revocation, one that runs ahead is capped. `TotpRestHandler.SignIn` and
  `WebAuthnRestHandler.SignIn` gained the component `authenticatedAt`: code that deconstructs them
  with a record pattern of three components must add the fourth; construction with three
  arguments still compiles. A custom `RefreshTokenStore` must compare the record's `createdAt` with
  its mark, as the contract has said since 00.84.00, never its own clock.
- **Lombok and `@Secured` classes (SC021), behaviour change.** A module that runs Lombok after
  `jCustos-processor`, or uses `@lombok.experimental.Delegate` on a `@Secured` class, no longer
  builds: every public method Lombok adds after the wrapper was generated is reported with
  `processing/method-added-after-wrapper`. Until now these methods ran unguarded on the wrapper.
  List `lombok` before `jCustos-processor` in `<annotationProcessorPaths>` (with discovery through
  the class path, put the Lombok jar first); replace `@Delegate` on a `@Secured` class with
  written-out delegating methods, or protect an interface through `SecuredProxy.wrap(...)`. A
  `@Secured` class with two overloads whose parameter types differ only in the bounds of a type
  variable now fails with `processing/method-not-wrapped`; rename one of them or guard the call
  through `JCustosEnforcer`. `jCustos-propagation-processor` reports a method added after its
  wrapper as a warning with the same key; list Lombok first there as well. The public API is
  unchanged.
- **Multi-factor audit bus bridge and tenants (SC022), behaviour change.** A multi-tenant
  installation that forwards the multi-factor records to the bus replaces
  `MultiFactorAuditBusBridge.install(bus)` / `install(bus, tenant)` with
  `MultiFactorAuditBusBridge.installResolving(bus, MultiFactorTenantResolver.auditTenant())`, and
  builds its `AuditEventBusListener` with `resolving(...)` or `forTenant(...)` - the single-service
  constructor now refuses a multi-tenant bridge. Events forwarded before the upgrade carry the
  tenant the bridge was installed for; review the streams and SIEM records of that tenant for
  events of other tenants. The single-tenant bridge no longer forwards a record that its producer
  raised for another tenant (WARN `events/mfa-bridge-tenant-mismatch`, `tenantMismatchDrops()`):
  an installation with one tenant whose services are called with a tenant other than the one of
  the bridge - for example a bridge on `TenantId.DEFAULT` over accounts of `acme` - installs the
  bridge for that tenant (`install(bus, acme)`) or switches to `installResolving(...)`.
  `StepUpSatisfied` from the OIDC bridge and `FederatedStepUpSubjectMismatch` carry no tenant
  unless the host opens `AuditTenant.open(tenant)` around the callback request; the multi-tenant
  bridge reports them as `events/mfa-bridge-tenant-unresolved`. Producers of own multi-factor
  records publish inside `AuditTenant.run(tenant, ...)` to reach the multi-tenant bridge. A
  single-tenant bridge does not detect a record raised outside any scope: it still forwards it
  under its own tenant without a WARN, so the mismatch WARN is no proof that a multi-tenant
  installation keeps its tenants apart - use `installResolving(...)` there.
- **Pooled workers under `inheritOnSubmit()` (SC017), behaviour change.** A pooled thread no longer
  keeps an entry of its own after a task submitted through `StandaloneThreadPropagationContext.wrap`
  (with `.threadPropagation(t -> t.inheritOnSubmit())`): an application that binds a lasting
  identity, such as a service account, on a pool thread and uses the same pool through `wrap(...)`
  loses that binding after the first wrapped task, and a wrapped task from an anonymous thread runs
  anonymously. Bind such an identity inside the task (bind in `try`, remove in `finally`) or use an
  unwrapped executor of its own. A login run in the background returns its subject in
  `LoginResult.Success`; bind it on the UI thread. The public signatures are unchanged.
- **Policy combinators (ER39), behaviour change.** A policy built with `JCustosPolicies.allOf` or
  `anyOf` whose children ask for a step-up (`requireMfa`, `requireStepUp`, `requireFreshProof`,
  `stepUpRequiredIf`) now answers `StepUpRequired` where it answered `Denied` before: REST clients
  receive `401` with a `StepUp` challenge instead of `403`, `@SecureRoute(policy = ...)` leads to the
  step-up instead of refusing the navigation, `PolicyVisibility` shows a component whose combined
  policy carries a fresh-proof requirement and asks for the step-up on click, and
  `JCustosEnforcer.requirePolicy` throws with `requires step-up: method=...` instead of
  `denied: ...`. Access is still granted only when every child of `allOf`
  (or one child of `anyOf`) allows. The `Denied` reason of `allOf` is now the reason of the
  denying child; code, tests or log analyses that match the text `not all child policies passed`
  must match the child's reason instead. `anyOf` keeps `no child policy passed`. A `null` among the
  children now fails when `allOf`/`anyOf` is called. The public signatures are unchanged.
- **Login-attempt stores on the SPI defaults (ER55), behaviour change.** A custom
  `LoginAttemptStore` that does not override `completeFailure` now forgets a counter once its last
  failure lies a full `window` back and no lockout is in force, instead of keeping it for good. A
  key that such a store has locked once is therefore no longer locked again by a single failure
  weeks later. Nothing changes for `InMemoryLoginAttemptStore`, the Eclipse-Store adapter or a
  store that overrides the atomic operations; the stored format is unchanged. A store that wants
  the old, never-expiring counters has to override `completeFailure` - not recommended. The public
  signatures are unchanged.
- **Password minimum length in code points (PWLEN), behaviour change.** `MinimumLengthPasswordPolicy`
  and `PasswordInputValidator` count the minimum length in Unicode code points instead of UTF-16
  code units. A new password that contains characters outside the Basic Multilingual Plane (emoji,
  many CJK extension characters, historic scripts) now counts as shorter and may be refused where
  it was accepted before; passwords made only of BMP characters are counted as before. Only the
  acceptance of a password when it is set changes: stored hashes, logins with existing passwords
  and the maximum length (`PasswordInputPolicy.maxLengthChars`, still UTF-16 code units) are not
  affected. Client-side pre-checks that count UTF-16 code units, such as the HTML `minlength`
  attribute, remain more lenient than the server; show the server's violation to the user. Code
  or tests that relied on a supplementary-character password passing at fewer code points than the
  minimum must use a longer password. The public signatures are unchanged.
- **`SecuredProxy.requireAllowed` with an overloaded name (ER41), behaviour change.**
  `requireAllowed(Class, methodName)` now throws `IllegalArgumentException` when the class declares
  more than one method of that name, instead of checking whichever came first. Callers whose name
  is unique see no change. For an overloaded name, call
  `requireAllowed(Class, methodName, parameterTypes...)` with the parameter types of the method to
  guard, for example `requireAllowed(MyOps.class, "rename", String.class)`; for the overload without
  parameters, pass `new Class<?>[0]`. The two-argument signature is unchanged.
- **Bootstrap-state contract (ER38), API change.** `BootstrapStartup.initializeIfRequired` and the
  constructors of `InitialAdminBootstrapService` take a `BootstrapStateTracker` instead of a
  `BootstrapStateService`. Code that passes a `BootstrapStateService` compiles unchanged but has to
  be recompiled against 00.87.00, as the method descriptors changed. An `InitialAdminBootstrapService`
  instance that has created the administrator now answers `AlreadyInitialized` to every further
  call instead of checking the token again; create a new instance for a deliberate re-bootstrap.
  The protection is opt-in for own wiring: to keep the set-up closed after the last administrator
  is lost, build `BootstrapStateService` with a `BootstrapStateStore` (for example
  `EclipseStoreJCustosStorage.bootstrapStateStore()`), as the persistence demos and the
  persistence skill templates now do; code generated from an earlier skill version must be
  changed the same way. On an existing installation that already has an administrator,
  `BootstrapStartup` writes the record at the first start on 00.87.00 - but only through
  `BootstrapStateService`. Do not switch such an installation to
  `StoreBackedBootstrapStateService` without the record: it would receive a fresh, unusable
  token at every start; call `markCompleted()` once first. Once the record exists, deleting the
  administrator rows no longer forces a re-bootstrap; re-open the set-up deliberately with
  `StoreBackedBootstrapStateService.reset()` on the same store, or delete the whole storage
  directory.
- **Audit failures are logged (ER33), behaviour change.** `StoreBackedJCustosAuditService.query`
  no longer throws when its `AuditEventStore` fails; it answers an empty list and logs WARN
  `audit/store-query-failure`. Code that caught the store's exception around `query` to show an
  error must check for the WARN line or query the store directly; an empty answer is not proof that
  nothing was recorded. The core producers named above, `ApiKeyAuthenticationService` on a failing
  `markUsed` and `SubjectClearingLogoutService` on a failing listener now write WARN lines
  (`audit/sink-failure`, `authentication/api-key-mark-used-failed`, `logout/listener-failed`) where
  they were silent; alerting on these keys is recommended. The public signatures are unchanged;
  `SafeAuditPublisher`, `RateLimitedWarning` and the new key constants are additions.
- **Process-global Vaadin holders (ER43), behaviour change.** A second `VaadinSecurity.bootstrap()
  .install()` in the same JVM whose session store, session-management requirement or route hints
  differ from the first now throws `IllegalStateException` instead of replacing the first
  configuration; so do `SessionManagementContext.publish`, the `VaadinRouteContext.publish...`
  methods, `VaadinSessionRevocation.useSessionStore` and `LoginListeners.setLoginListener` when they
  would replace a different value. Applications that bootstrap once per JVM, or install an equal
  configuration again, see no change; a custom `SessionStore` that a factory creates anew for each
  bootstrap is compared by identity unless it implements `equals`. Code or tests that re-bootstrap on purpose with other values
  must clear the holders first: `SessionManagementContext.reset()` (which also switches the
  revocation check off), `VaadinRouteContext.reset()`, `VaadinSessionRevocation.useSessionStore(null)`
  and `LoginListeners.reset()`. Code that published a custom revoke handler over the bootstrap's
  configuration must call `SessionManagementContext.reset()` before its own `publish`. Passing
  `null` to a `VaadinRouteContext.publish...` method now throws `NullPointerException`; use
  `reset()` to clear. Several web applications in one servlet container with a shared class
  loader cannot hold different Vaadin configurations; deploy them with separate class loaders
  (the default of Jetty and Tomcat) or in separate JVMs. The public signatures are unchanged;
  the three `requireCompatible...` methods are additions. Wire formats are not affected.
- **Refused REST bootstrap (ER46), behaviour change.** A `RestSecurity.bootstrap().install()`
  that throws now restores the process-wide state it found, so code that relied on services or
  holders published by a failed `install()` - typically a test that catches the
  `JCustosBootstrapException` and then inspects `JCustosServiceResolver` or `RestDecisionContext` -
  sees the values from before the call. A `.cors(...)` configuration that conflicts with the one
  already in `RestCorsContext` is now refused with `JCustosBootstrapException`
  (`cors/conflicting-configuration`) in every mode instead of `IllegalStateException`; both are
  `RuntimeException`s, but a `catch (IllegalStateException ...)` around `install()` no longer
  catches it - catch `JCustosBootstrapException` or `RuntimeException`. `RestCorsContext.publish`
  called directly still throws `IllegalStateException`. Do not serve requests before `install()`
  has returned. The public signatures are unchanged; `JCustosContext.snapshot()` and
  `restore(Snapshot)` are additions.
- **New audit event `BootstrapStateReset` (ER38), source change.** `AuditEvent` permits one more
  record. An exhaustive `switch` over `AuditEvent` without a `default` branch needs a case for
  `BootstrapStateReset`; the event carries no subject.
- **`RestResponse.header` is abstract (ER48), breaking API change.** A custom `RestResponse`
  that does not implement `header(String, String)` no longer compiles. Implement it so that it
  sets the header on the HTTP response, for example
  `exchange.getResponseHeaders().set(name, value)` for the JDK `HttpServer` or
  `servletResponse.setHeader(name, value)` for a servlet container; do not implement it as an
  empty method - that would bring back the silent loss of the `WWW-Authenticate` challenge,
  `Retry-After` and `Cache-Control: no-store` this change removes. Test fixtures that do not
  inspect headers can keep them in a map. A REST adapter compiled against 00.86.00 or earlier
  and not recompiled fails with `AbstractMethodError` at the first header (every `401`, every
  throttled answer, the second-factor endpoints): recompile it against 00.87.00. Adapters that
  already implemented the method see no change.
- **Ambiguous registrations, resolvers and discovery documents (ER32), behaviour change.** A
  DX bootstrap that finds an optional service registered more than once through
  `META-INF/services`, and configured neither through the bootstrap nor through
  `JCustosServiceResolver`, now refuses the start in every mode - `DEVELOPMENT`, `PRODUCTION`,
  `COMMUNITY_DEFAULTS` and `STRICT` - with `JCustosBootstrapException` carrying the ERROR
  `ambiguous-<concern>`. For an ambiguous `JCustosAuditService`, `LoginAttemptPolicy` or
  `LogoutService` the start already failed in every mode, with a raw `IllegalStateException`;
  code that caught that exception around `install()` now catches `JCustosBootstrapException`.
  The same holds, depending on the configuration, for several `PolicyRegistry`,
  `RoleHierarchy` or `SubjectIdResolver` registrations. Applications with several
  `SessionPolicy`, `PasswordHasher`, `PasswordHashingService`, `ClientAddressResolver`,
  `ResourceResolverRegistry` or `JCustosVersionStore` registrations (or the conditional cases
  above without the triggering configuration) started before, with a service that threw on
  every use; they no longer start. Remove all but one registration or configure the service
  explicitly: `.audit(a -> a.securityAuditService(...))`, `.bruteForce(...)`,
  `.sessions(s -> s.policy(...))`, `.sessions(s -> s.subjectIdResolver(...))`,
  `.sessions(s -> s.securityVersion(...))`, `.credentials(c -> c.passwordHasher(...))`,
  `.credentials(c -> c.hashing(...))`, `.clientAddress(...)`, `.logout(...)`,
  `.policies(p -> p.registry(...))`, `.policies(p -> p.resourceRegistry(...))`,
  `.roles(r -> r.hierarchy(...))`. `InMemoryResourceResolverRegistry.resolveAttributes` answers
  empty instead of rethrowing a resolver's exception, so a request whose resource cannot be
  resolved is denied with `403` rather than failing with `500`; code that caught the
  resolver's exception around a policy check sees a denial and a WARN line instead. An OIDC
  discovery document that names a plain-`http`, relative or otherwise invalid endpoint, and a
  device-authorization response with such a `verification_uri` or
  `verification_uri_complete`, are now refused with `OAuth2Error.MalformedResponse`; local
  stubs on `127.0.0.1` or `localhost` keep working with `-Djcustos.dev=true`. Fix the
  provider's metadata to use `https`. The public signatures are unchanged.
- **Entra role namespaces (ER53), behaviour change.** `EntraProfile.RolesMapper` emits directory
  roles from `wids` as `wid:<template-id>` and groups from `groups` as `group:<object-id>`; app
  roles from `roles` are unchanged. An application that checks a group object id, a group name
  or a directory-role template id as a bare role name - `@RequiresRole("6f1e2a3b-...")`,
  `@SecureRoute(roles = ...)`, `JCustosEnforcer.requireRole`, a `RoleHierarchy` entry or a stored
  role assignment - no longer matches after the upgrade and denies access. Change such names to
  `group:<id>` or `wid:<id>` (`EntraProfile.RolesMapper.GROUP_PREFIX`,
  `DIRECTORY_ROLE_PREFIX`), or, where a directory group should grant an app role, assign the app
  role to that group in Entra instead, so that it arrives in `roles`. A flat merging is not
  offered (ER53-D1); an application that really needs it has to supply its own
  `ClaimsToRolesMapper` - not recommended, as it reopens CWE-269. The public signatures are
  unchanged.
- **Several registered token credential stores (ER50), behaviour change.** A `STRICT` bootstrap
  with two adapter modules on the classpath (for example `jCustos-vaadin` and `jCustos-rest`),
  and therefore two registered `TokenCredentialStore` implementations, and without
  `.propagation(p -> p.credentialStore(...))` now refuses to start with
  `JCustosBootstrapException` and the ERROR `propagation/credential-store-ambiguous`; it used to
  start with token propagation silently inactive. `DEVELOPMENT`, `PRODUCTION` and
  `COMMUNITY_DEFAULTS` start as before and report the WARNING. Pass the store the application
  propagates from explicitly, for example
  `.propagation(p -> p.credentialStore(new VaadinSessionTokenCredentialStore()))` as
  `demo-jcustos-vaadin-rest-client` does, or keep only one adapter's registration. Code that
  matched `propagation/rule-failed` in the diagnostic report for this case must match
  `propagation/credential-store-ambiguous`. The public signatures are unchanged.
- **Typed refresh token (ER54), breaking API change.** `TokenResponse.refreshToken()` returns
  `Optional<SecretValue>` instead of `Optional<String>`, and the canonical constructor of
  `TokenResponse` takes an `Optional<SecretValue>`. Code that reads the refresh token no longer
  compiles; read it with `asChars()` and zero the array after use, pass the `SecretValue` on as it
  is (`TokenEndpointClient.refresh`, `RefreshTokenRotator.rotate` and
  `RefreshTokenRotator.registerInitial(String, SecretValue)` take one), and call `destroy()` once
  the token is no longer needed. Where a `String` is unavoidable, for example to store the token,
  use `new String(secret.asChars())`. Code that builds a `TokenResponse` itself, typically a test,
  wraps the value with `SecretValue.ofString(...)`. The erased signatures are unchanged, so code
  compiled against 00.86.00 still links, but fails with `ClassCastException` where it takes a
  `String` out of the `Optional`: recompile it. Deprecated, still
  working: `RefreshTokenRotator.registerInitial(String, String)` and the constructors of
  `ClientCredentialsStrategy` and `TokenExchangeStrategy` that take the client secret as a
  `String`; move to the `ClientAuthentication` overloads, for example
  `ClientCredentialsStrategy.forClient(endpoint, new ClientAuthentication.ClientSecretPost(id, SecretValue.ofChars(secret)))`.
  The convenience constructors of the two strategies now give up connecting to the token endpoint
  after 10 seconds; the time bound of the whole exchange is unchanged.
- **Passwordless capacity budget (WA-CAP), behaviour and API change.** With the defaults a node
  holds 4 000 pending passwordless ceremonies and 6 000 of known accounts instead of 10 000 for
  all; the global block of `WEBAUTHN_CEREMONY_START` falls from 12 000 to 3 000 starts per minute,
  and the passwordless start is blocked above 2 000 per minute. A node with more legitimate load
  raises `WebAuthnConfiguration.Builder.capacity(...)` and `passwordlessCapacity(...)` together
  with the global limits of its own `AbuseLimitsPolicy`. Per client address the passwordless start
  and the starts of a known account now count apart (each 120 per hour). An own `AbuseLimitsPolicy`
  that names no limit for `WEBAUTHN_PASSWORDLESS_START` per client address and globally keeps
  counting the passwordless start as `WEBAUTHN_CEREMONY_START`; add limits for the new type to
  separate them. An exhaustive `switch` over `AbuseAttemptType` needs a branch for
  `WEBAUTHN_PASSWORDLESS_START`. Code that calls the canonical constructor of
  `WebAuthnConfiguration` passes the new component `maxPendingPasswordlessCeremonies` after
  `maxPendingPerBinding`; use the builder instead. `capacity(1, 1)` is refused. A
  `WebAuthnCeremonyStore` built with the single-store constructor keeps both purposes in that
  store: an `InMemorySingleUseTokenStore` then still shares its total bound - pass two stores to
  separate the budgets. A passwordless ceremony opened before the upgrade is not found by its
  finish afterwards; it expires within two minutes and the user starts again.
- **`InMemoryJtiStore.DEFAULT_MAX_ENTRIES` (ER37), deprecation.** The constant is deprecated for
  removal; use `CapacityBound.DEFAULT_MAX_ENTRIES`, which has the same value. Code that asserts the
  message of the `IllegalArgumentException` for a capacity below one now reads
  `capacity must be >= 1, was <n>`. The behaviour of the store and its eviction order are unchanged.
- **Subject store per context (ER36), behaviour change.** `JCustosContext.resetAll()` on the
  default context (`JCustosServiceResolver.current().resetAll()`) now also clears the store set
  through `SubjectStores.setSubjectStore(...)`; set it again after such a reset. An isolated context
  no longer sees the store of the default context: install one with
  `context.setSubjectStore(...)`. Enforcement (`CurrentSubject`, the adapters) still reads the
  default context only. The public signatures of `SubjectStores` are unchanged.
- **Release key in the published documents (SA42).** Whoever builds releases with a key of their own
  (`JCUSTOS_RELEASE_KEY_FINGERPRINT`) has to name that fingerprint in `SECURITY.md`, `README.md` and
  `docs/security/release-verification.md` as well; the release scripts refuse otherwise.
- **Projects that inherit `jCustos-community-parent` (SA44), stricter build.** Consumers that only
  import `jCustos-bom` or depend on the modules are not affected. A project that uses the community
  parent as its own parent now runs `requireReleaseDeps` (its release builds fail on a SNAPSHOT
  dependency) and `dependencyConvergence` (two paths asking for different versions of an artefact
  fail the build; settle them with a pin in `<dependencyManagement>`), and inherits the pin of
  `org.jspecify:jspecify` 1.0.1.
- **Supported versions (SA45).** With 00.87.00 the line 00.87.x is the supported one; 00.86.x and
  00.85.x receive critical fixes only, each until three months after the release of its successor,
  00.84.x until 12 March 2027 and 00.83.x until 19 February 2027 (`SECURITY.md`). Plan the move to
  00.87.x within that window.
- **Operation visibility (ER35), behaviour change.** `OperationVisibilityService` - and with it
  `GET /api/operations` of `demo-rest` - now shows operations that a wildcard permission
  (`doc:*`) or a role inherited through the registered `RoleHierarchy` allows, as enforcement
  already admitted them. Clients that rely on the shorter list to hide controls see more entries
  for such subjects; enforcement is unchanged. A subclass of `PermissionBasedAccessEvaluator`
  admits wildcard holders and no longer calls the authorization service without an active
  subject. The public signatures are unchanged; a constructor and `RoleMatcher.containsAllImplied`
  are added.
- **Audit line field names (ER34), log-format change.** The `LoggingAuditSink` line names the
  principal `subject=` for every event. Lines of `LoginSucceeded`, `LoginFailed`,
  `BruteForceLimitReached` and the four `Credential*` events no longer carry `user=`, those of
  `UserCreated`, `UserDeleted` and `BootstrapAdminCreated` no longer carry `username=`; in
  `RateLimitExceeded` `subject=` now precedes `scope=`. Adjust SIEM parsers, saved searches,
  alert rules and log-based dashboards that match `user=` or `username=` on audit lines to match
  `subject=` (keep the old keys only for archives written before 00.87.00), and distinguish an
  attempted login name from an authenticated subject by `type=`. Parsers that depend on the
  position of `scope=` in `RateLimitExceeded` must read it by key. Java code is not affected:
  the events, `AuditQuery` and its answers, and the public signatures are unchanged.
- **Remember-me checkbox of the login view (ER44), visible change.** The checkbox of `LoginView` is
  no longer shown by default; it never had an effect. Nothing changes for logins. An application
  that wants to offer remember-me overrides `offerRememberMe()` to answer `true` and implements
  `onRememberMe(SubjectId)` - and, when logins may need a second factor,
  `SecondFactorView.onRememberMe(SubjectId)` - for example by issuing a token with
  `StoreBackedRememberMeService.issue(...)` on a service built with `withSignInGate(...)` and
  setting it as an `HttpOnly`, `Secure`, `SameSite` cookie. UI tests that look the checkbox up by
  `CB_REMEMBER_ME_ID` as a visible component must offer it first. The public signatures are
  unchanged; `rememberMe()`, `offerRememberMe()`, the two `onRememberMe` hooks and the
  four-argument `SecondFactorLogin.begin` are additions.
- **`InMemorySubjectStore` refuses `null` (ER49), behaviour change in a test fixture.**
  `setCurrentSubject(null, type)` used to store an empty slot, so `currentSubject(type)` answered
  empty afterwards; it now throws `NullPointerException`, as the `SubjectStore` contract requires.
  Tests that clear a subject that way call `deleteCurrentSubject(type)` instead.
  `deleteCurrentSubject(null)` now throws as well. The other fixture changes of ER49 are
  internal; the public signatures of `FakeAuthorizationService`, `InMemorySubjectStore`,
  `RecordingAuditSink` and `MockClock` are unchanged.
- **Serialisable UI listeners (ER42), behaviour change.** The jCustos listeners a UI holds -
  `AuthorizationListener`, `SessionLifetimeListener`, the application's `LoginListener`, a
  `JCustosVersionEnforcerListener` registered through `register(...)` and the UI tracking of a
  `VaadinJCustosVersionChangeBridge` - no longer prevent the UI from being serialised; no
  configuration is needed. **This does not yet make session persistence or replication work:**
  the security-version snapshot a login stores in the `VaadinSession` is not serialisable, and the
  other session attributes are not reviewed for it (ER42-D2, separate item). Keep session
  persistence and replication switched off until then. Code that looks for the
  `JCustosVersionEnforcerListener` instance among the `BeforeEnterListener`s of a UI finds the new
  navigation check in its place, and the bridge's after-navigation listener is now a named
  tracker instead of a lambda. A `LoginListener` subclass must keep its own fields serialisable
  or transient. For the version check and the change bridge to work after a session has moved,
  every node registers both with `register(...)`; a node without the listener logs a WARN line
  and does not check the security version on navigation. The public signatures are unchanged.
- **Correlation id of signed envelopes (ER59, F24), behaviour change.** Events published during a
  request now carry the request's correlation id in `correlationId` instead of a random UUID;
  consumers, SIEM formatters and the OpenTelemetry publisher show that id. Several envelopes of
  one request therefore share a correlation id - use `envelopeId` or `eventId` where one value per
  envelope is needed. The request id comes from `X-Request-ID` only when a trusted proxy sends it
  (`[A-Za-z0-9._:-]{1,128}`), as for the audit records. The wire format and the public signatures
  are unchanged.
- **Canonicaliser accepts `Instant` and `Duration` (ER59), behaviour change.** An application event
  record with such a component is now published instead of being refused with
  `PayloadCodecException`; nothing changes for events that were accepted before.
- **Sequence store operations are abstract (ER60), breaking API change for implementors.** A
  custom `JCustosEventSequenceStore` that does not implement `reserveNext`, `compareAndAdvance`
  and `releaseReservation` no longer compiles. Implement each of them as one indivisible step
  per tenant and producer - for example with `ConcurrentHashMap.compute`, `replace(key, old,
  new)` and `remove(key, value)` as `InMemorySequenceStore` does, or under one write lock or
  transaction for a persistent store; do not implement them as a `lastSequence` read followed
  by `updateSequence`, which would bring back the race this change removes. Then run
  `SequenceStoreContract` from `jCustos-events-testkit` against the store. A store compiled
  against 00.86.00 or earlier and not recompiled fails with `AbstractMethodError` at the first
  publish or consumed envelope: recompile it against 00.87.00. Applications that only use the
  shipped stores, and code that only calls the store, see no change.
- **Internal bootstrap types (ER47), internal API change.** Applications are not affected: the
  wire codes of the bootstrap findings, the source strings of `JCustosRuntime.services()` and
  every severity are unchanged. Code that used the internal package `eu.jsentinel.jcustos.dx.internal`
  directly - which is not supported - has to adapt: `SecurityKeyChecks.Gravity` is replaced by
  `GateClass`, and `SecurityKeyChecks.Finding.gravity()` by `gate()`; the protected constant
  `AbstractJCustosBootstrap.SOURCE_SPI_REGISTERED` is removed, use
  `ServiceSource.SPI_REGISTERED.value()`. Tooling that matches finding codes keeps working; the
  codes are now listed in `FindingCode`.
- **`PasswordPolicyResult` is a sealed interface (ER40), breaking API change.** Code that called
  `reason()` on a `PasswordPolicyResult` no longer compiles: match the `Violation` and read its
  reason, for example `if (result instanceof PasswordPolicyResult.Violation(String reason))` or
  a `switch` over `Ok` and `Violation`. The reason of a violation is never `null` any more, so
  null checks on it can go. A policy that called `violation(null)` or `violation("")` now fails
  with `NullPointerException` or `IllegalArgumentException`: give it a reason the person who
  chose the password can act on, without echoing the password. Code that reads the record
  components through reflection or deconstructs the former record pattern
  `PasswordPolicyResult(boolean valid, String reason)` has to switch to the two cases. Policies
  that return `ok()` and `violation(...)` and callers that only use `valid()` see no change.
- **Vaadin sign-in with a held but unaccepted second factor (SC001), behaviour change.** An
  application that answers `LoginView.afterCredentialsVerified()` with
  `LoginContinuation.forAccount(evaluator, inventorySource, ...)` now refuses an account that
  holds a TOTP credential or a key its merged rule does not accept - after it received a role
  with a hardware requirement, after a tightened allow list, or under a passwordless rule -
  instead of letting it in with the password alone. Such a person cannot sign in at the Vaadin
  login until a compliant key is enrolled through an enrolment link issued by an administrator,
  or the role is taken back; check the `LoginFailed` events with
  `second-factor/held-factor-not-accepted` after the upgrade. Accounts without any second factor
  still sign in to enrol. A custom `SecondFactorInventorySource` must override the new
  `heldFactors(tenant, subject)`: without it every account counts as holding a factor, so an
  account without an accepted factor - the enrolment case included - is refused.
  `StoreSecondFactorInventorySource` overrides it. `forAccount(rule, inventory, view)` is
  deprecated and fails closed in the same way; call
  `forAccount(rule, inventory, heldFactors, view)` instead. Installations whose `LoginView` does
  not call `forAccount` (the default of `VaadinSecurity.bootstrap()`) see no change.
- **Vaadin idle timeout counts user input only (SC018), behaviour change.** Polls, push updates
  and the acknowledgements a `Grid`, `TreeGrid`, `ComboBox` or `VirtualList` sends after a
  refresh no longer extend a session. A dashboard or kiosk view that refreshes itself and is
  watched without input now runs into the idle timeout, also when it rotates between views by
  `UI.navigate` from a poll listener, a timer or `ui.access`: a navigation the server starts no
  longer counts, only one the browser starts. Lengthen the idle timeout of its `SessionPolicy`
  if that is intended. Reloading the page from server code (`Page.reload()`) still counts,
  because it cannot be told apart from a reload by the user; do not use it to keep an
  unattended view signed in. An application whose input does not bubble to `body`
  (a component that stops propagation, a custom client channel) must call
  `SessionLifetimeListener.recordUserActivity(VaadinSession)` under the session lock for it.
- **Security version bound at the password step (SC020), behaviour change.** A password reset,
  a lockout or a revoked role while a second factor is pending now refuses the completion with
  `second-factor/credential-changed`; the person signs in again. A pending second-factor login
  that was started before the upgrade holds no version and is refused once with
  `second-factor/version-unavailable` when a `JCustosVersionStore` is configured. A failing
  version store now refuses the second factor instead of completing it without a snapshot. A
  `SecondFactorView` subclass that shows its own texts for `reactOnSecondFactorRefused` should
  handle the new codes `second-factor/credential-changed`, `/version-unavailable` and
  `/subject-refresh-refused`; the shipped view returns to the login view for each of them.
- **Session management limited to the administrator's tenant (SC019), behaviour change.**
  `SessionManagementView` built with its two- or three-argument constructor, and the
  `/session-management` route of `sessionManagementView(requirement)`, now list and revoke the
  sessions of the signed-in administrator's tenant only. Single-tenant applications see no
  change: administrator and records carry `TenantId.DEFAULT`. A view or route that is opened
  without a signed-in subject, or whose `SubjectIdResolver` answers no tenant, now shows no
  sessions (the route refuses with `session-management:tenant-unresolved`). An operator view
  that manages every tenant must opt in with `SessionManagementScope.allTenants()` - the
  four-argument constructor or `sessionManagementView(requirement, scope)` - and the bootstrap
  then reports `session-management-view-all-tenants`. The description below the heading is now
  the key `jcustos.sessions.description.tenant`; translations of `jcustos.sessions.description`
  are shown for `allTenants()` only. The grid lists at most 500 records, the `ACTIVE` ones first and the newest first (it listed every record in store order before); a translation of `jcustos.sessions.truncated` should say so. A custom
  `SessionStore` should override `findByTenant` when `findAll` is expensive.
- **Credential changes carry the tenant (SC002), behaviour change.** TOTP resets and removals,
  key resets and removals and enrolment-link redemptions now raise the security version and
  revoke the tokens of the account's own tenant. An application that serves several tenants with
  one `RevokingCredentialChangeListener` should register its token and remember-me services per
  tenant (`refreshTokens(TenantId, TokenService)`, `rememberMe(TenantId, ...)`) or keep one
  general service whose store holds every tenant; with services registered per tenant and none
  for the tenant of a change the revocation fails closed (`resetKeys` and the emergency
  redemption answer `Unavailable`). A custom `CredentialChangeListener` that implements only the
  three-argument method keeps working and is warned about once per class
  (`credential/change-tenant-ignored`) for a tenant other than `DEFAULT`; override
  `credentialChanged(TenantId, username, cause, at)`.
- **Unverifiable emergency PUK (SC003), behaviour change.** After a pepper rotation or an
  algorithm retirement the admin CLI refuses the emergency access with
  `emergency/puk-unverifiable` (exit code 5) instead of counting a wrong PUK; the throttle is not
  touched. Restore the old pepper key or algorithm read-only, or follow "PUK lost" in
  `docs/operations/second-factors.md`; a host already locked out by such attempts before the
  upgrade needs its counter lines removed as well (SC003-D1). `EmergencyAccessError` is sealed:
  an exhaustive `switch` needs a case for `PukUnverifiable`, and one over
  `EmergencyAccessRejected.Reason` for `PUK_UNVERIFIABLE`. `EmergencyPukHasher.matches` is
  deprecated; call `check(...)`.
- **Enrolment period enforced (SC004), behaviour change and breaking API change of
  experimental types.** After the enrolment period of a required rule a session that proved
  only the password can no longer register a key (`403 webauthn/enrolment-period-ended` over
  REST, the panel's **Add** disabled) nor - with `withEnrolmentStatus(...)` - set up TOTP; an
  enrolment link opens it, and an account that still holds a key confirms with it first. A
  **missing deadline counts as ended**: accounts that received a role with a requirement before
  the `SecurityKeyRequirementTracker` was wired, or whose deadline could not be stored, lose the
  self-service enrolment at once. Before the upgrade, find such accounts (status
  `EnrolmentOverdue` with no deadline) and either set the deadline with
  `SecurityKeyAccountState.withRequirement(since, deadline)` from a maintenance script or issue
  enrolment links. `CeremonyError` is sealed: an exhaustive `switch` needs a case for
  `EnrolmentPeriodEnded`. `AccountKeyStatus.EnrolmentOverdue` now has the components `active` and
  `minimum`; `new EnrolmentOverdue()` is deprecated. An own `FreshProofCheck` - a lambda
  included - answers `false` to the new method-aware `hasFreshProof` until it overrides it, so an
  overdue account cannot register or replace a key through it; test fixtures that confirm every
  proof with a lambda need an implementation of both methods (as the fixtures of
  `jCustos-webauthn`, `jCustos-webauthn-vaadin` and the authorisation server now have). Installations that configure `OtherSecondFactors.securityKeys(...)`
  or `recoveryCodes(...)` for `TotpEnrolmentService` should add
  `withEnrolmentStatus(securityKeyAccountService)`. A `LoginView` that wants the sign-in refused
  after the period (SC004-D1) calls the new `LoginContinuation.forAccount` variant with the
  account state store; such an account then needs an enrolment link to sign in again. Add a
  translation for `jcustos.webauthn.keys.overdue-with-keys`.
- **Emergency PUK without a console (SC005), behaviour change.** `jcustos-admin
  emergency-enrolment` with a redirected standard output (`| tee`, `> file`) now refuses with
  exit code 2 (`no terminal for a hidden prompt`) instead of reading the PUK visibly; run it
  with standard output on the terminal and keep the new PUK with
  `--puk-output file --puk-file PATH`. Scripts that pipe the PUK into `emergency-enrolment`
  add `--puk-input stdin`. `PukReader.terminal()` no longer falls back to standard input
  silently; code that wants that calls `PukReader.terminalOrStandardInput()` or
  `PukReader.from(System.in, System.err)`.
- **Pepper outage answers alike for every account (SC006), behaviour change.** With an active
  pepper key whose source can fail (PKCS#11 token in store mode, HSM, KMS), an unknown user
  name, a damaged stored hash, a hash with an unknown pepper key and a hash written without a
  pepper answer `TEMPORARILY_UNAVAILABLE` during an outage instead of `INVALID_CREDENTIALS`:
  login flows answer "try again later" (503 in the REST demos) for every name and count no
  failed attempt for anyone while the source is down, and accounts not yet rehashed under the
  pepper cannot sign in during an outage either (SC006-D1). Audit and observers
  (`CredentialVerificationObserver`, `CredentialVerificationFailed`) report
  `VERIFICATION_FAILED_PEPPER_UNAVAILABLE` instead of `VERIFICATION_DUMMY_PATH` for unknown
  accounts during an outage; adjust evaluations that count `VERIFICATION_DUMMY_PATH`. Every
  login attempt for an unknown name now costs one tag computation on the pepper source, bounded
  by the `KdfExecutionLimiter`; plan the capacity of the HSM or KMS accordingly. The calibrated
  floor rises by about the round trip plus ten per cent, and the calibration asks the source
  for `1 + CALIBRATION_RUNS` tags per provider at start-up. The public API stays compatible:
  only a `default` method and overloads are added.
- **TOTP reset needs a change listener (SC009), behaviour change.** `TotpAdministration.reset`
  without `withChangeListener(...)` now answers `Unavailable` and changes nothing; wire the
  same `RevokingCredentialChangeListener` (with a version store and `failClosed()`) as for the
  enrolment service. A reset whose revocation fails answers `Unavailable` (REST `503`) although
  the credential is already removed - repeat it; the repeat answers `NotEnrolled` and revokes
  again. A reset without credential now publishes `TotpReset`. The holder's own removal answers
  `Unavailable` when its listener fails. `TotpRestHandler` and `TotpAdministrationView` log
  `totp/admin-reset-unavailable` at start when the administration has no listener.
- **API keys and the account state (SC007), additive.** Nothing changes until you wire it.
  Installations that authenticate API keys build `ApiKeyAuthenticationService` with
  `.withSignInGate(new CredentialStatusSignInGate(credentialStore))` and add
  `.apiKeys(apiKeyStore)` to the `RevokingCredentialChangeListener` of the
  `CredentialLifecycleService` and of `MassCredentialStatusChange`; the DX bootstrap warns with
  `dx/api-keys-without-account-check` until the gate is wired. With the gate, a key of an account
  in `MUST_CHANGE` or `RESET_PENDING` is denied until the account is active again; evaluations of
  `ApiKeyDenied` see the new reason `AccountInactive`.
- **Two-factor counters per tenant (SC008), behaviour change.** `LoginAttemptContext` has a fifth
  component `tenant`; code that deconstructs the record (`LoginAttemptContext(var u, ...)`) or
  compares contexts with `equals` must take it into account, constructors and `now(...)` stay
  source-compatible. Installations that pass several tenants for one account name to one
  `SignInPathPolicies` now get one budget per tenant; the lockout administration lists the
  in-memory lockouts under their tenant instead of `default` and lifts only the tenant given. A
  `StoreBackedLoginAttemptPolicy` built for `TenantId.DEFAULT` now serves every tenant, one built
  for another tenant refuses contexts of a third tenant (`IllegalArgumentException`, services
  answer `Unavailable`). Own `LoginAttemptPolicy` implementations should take
  `LoginAttemptContext.tenant()` into their account keys. Replace
  `TotpVerificationService.lockout(attempt)` (deprecated) with `lockout(tenant, attempt)`.
- **Unresolved resource references on the policy path (SC010), behaviour change.** On
  `@RequiresPolicy` and `JCustosEnforcer.requirePolicy(.., ResourceRef)` a `ResourceRef` whose
  claimed tenant differs from the stored one, or whose id the registered resolver does not know
  (or fails on), now ends with `Forbidden` (`resource-tenant-mismatch`, `resource-not-found`)
  before the policy runs; REST answers `403`, the enforcer throws `AccessDeniedException`.
  Endpoints that carry a reference to a resource that does not exist yet - a `PUT` that creates
  it, say - must leave the reference out or use a policy without a resource. Applications that
  build references with the two-argument constructor (`TenantId.DEFAULT`) while their resolver
  declares real tenants through `tenantOf(..)` are now refused and must put the tenant into the
  reference. Policies with `sameTenant(..)` still deny such references; only the reason in the
  decision and in `PolicyEvaluated` changes (formerly the reason of the tenant check, now
  `resource-tenant-mismatch` or `resource-not-found`) - adjust log analyses that match the old
  text. Do not render these reasons to clients: they tell an id that exists in another tenant
  from one that does not exist (the shipped REST mappers do not render them). Policies evaluated
  outside `@RequiresPolicy` (a direct `PolicyRegistry.evaluate(..)`, `PolicyVisibility`,
  `@SecureRoute`) are unchanged; add `PolicyBuilder.denyIfUnresolved()` to those that combine a
  deny rule over resource attributes with an allow rule that does not need the resource. A
  `ResourceResolution` under `ResourceResolution.ATTRIBUTE_KEY` that the caller puts into the
  access attributes is replaced by the evaluator. The public signatures are unchanged; the API
  is added to.
- **Emergency access audited per tenant (SC011), behaviour change and source change.** The host
  command `jcustos-admin` and `EnrolmentLinkRedemption.withTenantAudit(...)` audit every record
  in the audit service of the tenant they act in. A backend that does not override the new
  `EmergencyAccessBackend.audit(TenantId)` keeps writing to `audit()`, as before; an application
  that binds its audit path per tenant - a `StoreBackedJCustosAuditService`, an audit-to-bus
  bridge or an audit chain per tenant - must override `audit(TenantId)` and return the service of
  the tenant named, and should wire its redemption with `withTenantAudit(...)`. Records of
  emergency accesses made with `--tenant` before the upgrade are in the trail of the backend's
  default tenant; review them there. `EmergencyAccessIssued`, `EmergencyAccessRejected` and
  `EmergencyAccessRedeemed` have a new last record component `tenant`, written as the last audit
  field `tenant=` when it is set: constructor calls stay valid, but code that deconstructs the
  records positionally (`case EmergencyAccessIssued(var t, var s, var sel, var exp, var host)`)
  must add the component. The audit line of these records ends with the new field `tenant=`;
  `subject=` stays the first field. Chain entries written before the upgrade keep their bytes
  and still verify.
- **Default methods of wrapped interfaces (SC012), behaviour change.** A default method of an
  interface wrapped with `PropagatingProxy.wrap` or `SecuredProxy.wrap` that the implementation
  does not override now runs on the proxy, so the methods it calls through `this` are handled
  with their own annotations. With `PropagatingProxy` an inner call now receives the header of
  its own strategy - and none where that strategy refuses - instead of inheriting the header of
  the default method; if an inner call relied on the inherited header, annotate the inner method
  with the matching audience or strategy. With `SecuredProxy` an inner call is now checked with
  its own restriction and may throw `AccessDeniedException` where it ran before; grant the role
  or permission, or restrict the default method accordingly. Where the implementation implements
  a sub-interface that overrides the default method, `PropagatingProxy` runs that body without
  any header and logs `propagation/default-method-not-intercepted`, and `SecuredProxy` throws
  `IllegalStateException`: wrap the implementation with the sub-interface, or override the
  method in the implementation class. Where the delegate is itself a JDK dynamic proxy - the two
  jCustos proxies stacked, or either over a metrics or logging proxy - a default method now
  reaches it without any header (`PropagatingProxy`, WARN `propagation/default-method-not-intercepted`)
  or is refused with `IllegalStateException` after its own check (`SecuredProxy`), where before
  the inner proxy ran it and the outer proxy missed its inner calls (SC012-D3). Stack the two as
  `PropagatingProxy.wrap(I.class, SecuredProxy.wrap(I.class, impl))` to keep every check, wrap
  the implementation directly where default methods need headers, and do not place a
  hand-written decorator that forwards default methods between a jCustos proxy and the
  implementation. The public signatures are unchanged; no recompilation is needed.
- **No `slf4j-simple`, `spotbugs-annotations` or `jsr305` from jCustos any more (SC032), class-path
  change.** Up to 00.86.00 every jCustos module brought `org.slf4j:slf4j-simple` (with Maven 3.9
  in the pre-release `2.1.0-alpha1`), `com.github.spotbugs:spotbugs-annotations` and
  `com.google.code.findbugs:jsr305` along through `com.svenruppert:core`. They no longer arrive.
  An application that logged through that `slf4j-simple` without declaring a backend now gets
  SLF4J's no-operation fallback and a warning at start-up: declare the backend you want
  (`log4j-slf4j2-impl`, `logback-classic`, or `slf4j-simple` itself, at 2.0.17). An application
  that compiles against the SpotBugs or `javax.annotation` annotations declares them itself,
  preferably as `provided`. Do not declare `com.svenruppert:core` or `functional-reactive`
  yourself; take them transitively through `jCustos-core`, which carries the exclusions
  (`jCustos-bom` manages jCustos artefacts only, so a declaration without a version does not
  resolve). If you need to declare them, give them the same exclusions. Applications
  that already declared their own backend lose the "multiple SLF4J providers" warning and, built
  with Maven 3, the risk that `slf4j-simple` took the audit logger `eu.jsentinel.jcustos.audit`.
- **Vaadin 25.3.11 (SC033), dependency change.** Applications that take their Vaadin version from
  jCustos receive 25.3.11 (Flow 25.3.12) instead of 25.3.3. Applications that import
  `com.vaadin:vaadin-bom` themselves raise it to 25.3.10 or later as well - GHSA-g2p2-75pc-2pm6
  (upload limits), GHSA-q4r3-45q2-2846, GHSA-hcrc-q55c-m29x and GHSA-4j9p-q6f9-vmwg affect every
  earlier 25.3 release - and rebuild the frontend bundle, which takes `@vaadin/icon` from the
  plugin version. With Maven 3.9, a consumer of `jCustos-vaadin` now receives Jackson 3 at 3.2.4
  (the version jCustos is tested with) instead of Flow's 3.1.x. The jCustos API is unchanged.
- **Password input defaults and normalisation (SL045, SL047, SL032), behaviour change.**
  `PasswordInputPolicy.defaults()` now requires 12 code points instead of 8 and normalises with
  NFKC instead of NFC; `DefaultPasswordHashingService` applies that normalisation in `hash` and
  `verify`. Stored hashes keep verifying: ASCII passwords are unaffected, and a hash of a
  non-normalised spelling verifies and is rewritten through the usual rehash on sign-in (a
  `needsRehash` answer `Required(INPUT_NOT_NORMALISED)`). Until it has been rewritten, a sign-in
  with a non-normalised spelling costs two key derivations. A new password between 8 and 11 code
  points is now refused as `TOO_SHORT`; pass `new PasswordInputPolicy(8, ...)` if you must keep the
  old minimum (not recommended), and update form hints such as `minlength`. A policy with
  normalisation switched off and `withInputPolicy(...)` restore the old hashing of the input as
  entered. Code that switches over `RehashReason` handles the new constant
  `INPUT_NOT_NORMALISED`. Under a bcrypt policy a new password of more than 71 UTF-8 bytes or with
  U+0000 is now `NewPasswordRejected` (change) or `Failed` (reset) instead of an exception; code
  that caught `BcryptInputTooLongException` and its siblings around the services can drop that. A custom
  `PasswordHashProvider` with input it cannot hash should implement `inputViolation` and throw a
  `PasswordNotRepresentableException`; a `PasswordHashingService` wrapper should forward
  `inputViolation`. Context-aware checks fold with `Locale.ROOT` and NFKC, so passwords containing
  a compatibility spelling of the user name or of a forbidden term are now refused.
- **Notification attributes are masked unless allowed (SL040), behaviour change.**
  `JCustosNotification.toString()` and `LoggingNotificationSender` print the values of `email`
  and `expiresAt` only; any key of your own now shows as `key=***`. If a log line of yours needs
  a non-secret attribute of your own, write it there yourself. `isSensitiveAttribute(key)` now
  answers `true` for every other key (and for `null`); code that used it to decide what to print
  keeps working and prints less. Do not place a ready-made reset link in the map for logging: it
  is masked like the plain token under `tokenPlain`.
- **New secrets are written over the judged record (SL044), behaviour change.** A password change
  or a reset consume whose credential record changed in any way since it was read - most notably
  a status change by an administrator - now fails with `Conflict` or `UPDATE_CONFLICT` instead of
  writing. Clients retry as for any other conflict. A custom `CredentialStore` with
  `recordsSecretRotation() == true` must override the new
  `replaceSecretIfUnchanged(witness, newEncodedHash, when)` and compare the whole record,
  version included, as `updateStatusIfUnchanged` does; the default compares the hash only and
  leaves the race open. Run `CredentialStoreContract` against it: the new case
  `newSecretComparesTheWholeRecord` fails for a store that inherits the default.
- **`SecretValue` (SL050).** Accessors and `destroy()` are now mutually exclusive; a thread that
  closes a secret another thread is copying waits for the copy. Nothing to change.
- **Credential metrics and tenant SPIs (SL117), documentation only.** The traceability matrix no
  longer lists PWH-M1 and PWH-R1..R3 as implemented controls; if a compliance document of yours
  cites them, update it. Per-tenant hash policies or peppers need one hashing service per tenant.
- **Sign-ins without a user name are no longer counted on one account (SL010, decision
  SL010-D1), behaviour change.** Token or device sign-ins that pass no user name now lock only
  their pair of name and client address (and the address counter), not each other. Counters the
  store-backed policy kept under the account `-` are no longer read and expire with their
  window; a tuple key now uses the reserved user id `#anonymous`. Without a client address as
  well, such attempts still share one counter, and `bruteforce/unattributable-attempt` is logged:
  register a `ClientAddressResolver` or pass a device or key id as user name. A blank name counts
  as no name also under a canonicaliser that does not trim; `unlock` of a name that is blank once
  canonicalised answers `InvalidTarget`. A lockout of nameless attempts from one address is
  lifted with `unlockAddress(...)` for that address, which now resets that pair as well.
- **A flood of throwaway names no longer evicts near-threshold counters; a budget of new keys per
  address (SL012, decisions SL012-D1 and SL012-D2), behaviour change.** `InMemoryLoginAttemptPolicy`
  and `InMemoryLoginAttemptStore` answer `LockedOut` to an attempt that would create a new counter
  key once its client address has created a quarter of `maxEntries` (at least 16) new keys within
  the failure window; the refusal ends with the window of the address and is audited as
  `login:new-key-budget`. With the default bound that is 25,000 new names per address and window;
  a small `maxEntries` behind a large NAT can reach it - raise `maxEntries`, or put the address
  counter in front with a resolver that sees the real client. Alert on the WARN
  `bruteforce/counter-evicted` and the audit scope `login:counter-evicted`: the tables were full
  and a counter with failures was evicted. `LoginAttemptStore.AttemptStatus` has a third
  component, `refusalAudited`: code that calls the canonical constructor or deconstructs the
  record with a two-component pattern uses `AttemptStatus.blocked`/`open` or the two-argument
  constructor, which stay. A bounded atomic store of your own now has to pass
  `AtomicLoginAttemptStoreContract.sl012CounterBelowThresholdSurvivesAKeySpray`: evict counters
  near their threshold last.
- **`PasswordHash.toString()` masks the hash (SL013), behaviour change.** Code or tests that
  parsed the `toString()` text of a `PasswordHash` use `serialize()` instead.
- **The attempt operations of `LoginAttemptStore` are abstract (SL014, decision SL014-D1),
  breaking change.** A `LoginAttemptStore` of your own that does not implement `tryBeginAttempt`,
  `completeFailure`, `completeSuccess` and `abandonAttempt` no longer compiles. Implement them,
  each as one atomic step per key, and run `AtomicLoginAttemptStoreContract` from
  `jCustos-persistence-testkit` against the store. To keep the former, non-atomic behaviour for
  now, extend `LegacyLoginAttemptStore` instead of implementing the interface: the policy then
  logs `bruteforce/store-not-atomic`, and the bootstrap reports the finding of the same name -
  a WARNING in PRODUCTION and the development modes, an ERROR in STRICT, so a STRICT start
  fails until the store is atomic.
- **`ApiKeyDenied` events are bundled per key and second (SL011), breaking change for record
  patterns.** `ApiKeyDenied` has a fifth component `refusals`; the four-argument constructor
  remains, but a record pattern `ApiKeyDenied(var t, var s, var h, var r)` must name the fifth
  component, which is an `Integer` and `null` for a single refusal. Audit evaluations that count
  refusals sum `refusalCount()` (never unbox `refusals()`) instead of counting events, and treat
  `keyHash` `-` as "several keys". Events stored by the Eclipse-Store adapter before the upgrade
  are read back with `refusals() == null` and `refusalCount() == 1`; their payload in the
  enterprise audit chain is unchanged, so the chain/store cross-check stays clean for them. In
  log lines and `AuditEventFields`, `refusals` appears for a bundle only: count a line without
  it as one. Pass the client
  address to `authenticate(plainKey, clientAddress)`, schedule `publishDueRefusalAudit()` (for
  instance once a minute) and call `flushRefusalAudit()` at shutdown.
- **Login audit events carry a bounded user name (SL015, decision SL015-D1), behaviour change.**
  A user name longer than 256 characters appears in `LoginFailed`, `BruteForceLimitReached` and
  the `LoginSucceeded` of `StandaloneLoginFlow` as its first 128 characters, `...` and the digest
  key `overlong-sha256:<hex>`; search such names by the digest. `LoginView` refuses a longer name
  without running `checkCredentials()`. Existing audit entries are unchanged.
- **Throttle keys are `Comparable` (SL016), source change.** `LoginAttemptKey` implements
  `Comparable<LoginAttemptKey>`; nothing to change unless code of yours relied on it not doing
  so.
- **Rate-limit scopes longer than 256 characters are stored as a digest (SL017), behaviour
  change.** A `RateLimitKey` whose scope is longer than 256 characters keeps its policy namespace
  and short dimension and replaces the rest by `overlong-sha256:<hex>`; audit events and store
  keys of such scopes show that form, search them by the digest. Buckets of longer scopes that a
  persistent store wrote before the upgrade are no longer matched and age out with the next
  purge. `InMemoryRateLimitPolicy.withPolicyId` refuses an id of more than 249 characters.
- **Refused sign-in attempts publish `RateLimitExceeded` (SL018), behaviour change.** Audit
  filters and alerts see the new scopes `login:lockout`, `login:capacity` and
  `login:failure-not-recorded`; sum their `eventsInWindow` instead of counting events. Call
  `flushRefusalAudit()` of your login-attempt policy on shutdown, next to the other audit
  flushes, or the counts held back at that moment are lost.
- **Remember-me log lines are scrubbed (SL019), behaviour change.** Log searches for a subject id
  or exception text with control or separator characters find them replaced by `?`.
- **`revoke(cookie)` of a remember-me token reaches its successor (SL020), behaviour change.** A
  sign-out with a cookie that a rotation exchanged a moment before now revokes the newer token;
  where the chain cannot be followed - for trails written before the upgrade - it revokes every
  remember-me token of the subject in the tenant, so the user signs in again on their other
  devices. A custom `RememberMeTokenStore` should record the successor in `rotate`
  (`new RotatedToken(old, now, successor.tokenHash())`); without it every such sign-out takes the
  subject-wide path. Code that deconstructs `RotatedToken` in a record pattern adds the third
  component.
- **Bind the replay-store contracts (SL197).** A custom `JtiStore`, `NonceStore` or `StateStore`
  - in particular a shared one for several nodes - should implement `JtiStoreContract`,
  `NonceStoreContract` or `StateStoreContract` in a test class.
- **Misbound restrictions are refused (SL021), behaviour and build change.** An annotation of
  yours whose `@JCustosAnnotation` names a class that is neither an `AccessEvaluator` nor an
  `AuthorizationEvaluator` now fails the `@Secured` compilation with
  `processing/restriction-without-evaluator`, and the scanner refuses the elements it sits on with
  `IllegalStateException`. If the annotation is meant to restrict, bind it to an evaluator; if it
  carries information for another component, declare
  `@JCustosAnnotation(value = ..., kind = JCustosAnnotation.Kind.ADVICE)`.
- **Late service registrations are picked up (SL022), behaviour change.** A fallback chosen on a
  thread whose context class loader did not see your registration is replaced once the
  registration is found; the WARN lines `spi/late-registration` and
  `spi/fallback-under-foreign-loader` name the slot. Nothing to change unless you relied on the
  fallback.
- **`PermissionGuard`, `SecuredVisibility` and `SubjectPredicates` match wildcards and the role
  hierarchy (SL023, SL025), behaviour change.** Subjects holding `resource:*` or a role that
  inherits the required one are now admitted by `hasPermission`/`hasRole`, the
  `require...` guards and the secured components, and caught by `denyIf(hasRole(...))` and
  `denyIf(hasPermission(...))`. Where a rule needs the literal comparison, switch to
  `hasPermissionExactly`/`hasRoleExactly`.
- **A duplicate policy name or resource type is refused (SL024), behaviour change.**
  `InMemoryPolicyRegistry.register` and `InMemoryResourceResolverRegistry.register` throw
  `IllegalStateException` for a taken name or type, and `.policies(...)` reports the collision
  as `policies/duplicate-policy` or `policies/duplicate-resource-resolver`. In STRICT and
  PRODUCTION the collision is an ERROR and **refuses the start** (SL024-D2); in DEVELOPMENT and
  COMMUNITY_DEFAULTS it is a WARNING and the first entry stays. Give the second policy a name of
  its own - `JCustosPolicies.namedOwnerOrAdmin(...)` for a second owner-or-admin policy of one
  resource type - or call `replace(...)` where the exchange is intended. A custom registry should
  refuse duplicates as well. Re-installation: a second `install()` in the same JVM, or two
  adapter bootstraps sharing the default context, may pass the same `Policy` and resolver
  instances again without a finding; building the policies afresh for the second `install()`
  (a new `JCustosPolicies.ownerOrAdmin(...)` call) creates new instances under the taken names
  and is reported - keep the instances, or reset the context (`JCustosServiceResolver.resetAll()`)
  between the installations.
- **`PolicyRegistry.evaluate(name, context)` is bypassed for a found policy (SL024), contract
  change of an experimental SPI.** `@RequiresPolicy` and `JCustosEnforcer.requirePolicy(...)`
  evaluate the instance `find(name)` returns directly, so its anonymous flag and its rules come
  from one object; `evaluate(name, context)` runs only when `find(name)` does not answer. A
  custom registry that decorates, audits or scopes the policy in `evaluate` returns the decorated
  policy from `find(...)` instead, or answers `find(...)` with `Optional.empty()` to keep the
  path through `evaluate`. The registry's `allowsAnonymous(name)` is still asked and must agree
  with the policy's own flag before an anonymous request reaches the policy.
- **The standalone bootstrap reports the subject store in force (SL172), behaviour change.**
  Without `.subjectStore(...)` the `SubjectStore` entry of `JCustosRuntime.services()` names the
  store the resolver hands out, with the source `pre-set` or `spi-registered` instead of
  `bootstrap-default`; tools reading that value need adjusting. A class path with two
  `SubjectStore` registrations (for example `jCustos-standalone` and `jCustos-vaadin`) is
  reported as `ambiguous-subject-store` and refuses a STRICT start: pass the store to
  `.subjectStore(...)` or remove one registration.
- **The in-memory session store and registry are bounded (SL053, decision SL053-D1), behaviour
  change.** `InMemorySessionStore` keeps at most 100,000 records by default and evicts retired,
  then the oldest active ones; when only revocations within their 30-day retention are left, a save
  throws `IllegalStateException` with `sessions/in-memory-store-capacity-exceeded`, so a login
  fails instead of a revocation being forgotten. `SweepingSessionStore.save` now sweeps once a
  minute; a test that counts records after saves sees expired ones gone. `InMemorySubjectSessionRegistry`
  keeps at most 1,000 registrations per subject: an application that registers more per subject
  passes a larger bound to the new constructor. Watch `sessions/in-memory-store-evicted` and
  `session-registry/evicted`.
- **A reset raises the security version (SL054, decision SL054-D1), behaviour change, stricter
  tests.** `JCustosVersionStore.reset(key)` no longer returns to `JCustosVersion.INITIAL`; a
  session whose snapshot predates the reset is refused, also when the reset happened right after
  an invalidation. Code that compared a version with `INITIAL` after a reset compares with the
  value `current(key)` returns. A version store of your own implements `reset` as an increment,
  or it fails the new `sl054` tests of `JCustosVersionStoreContract`; a store that lives only as
  long as its process overrides `isProcessScoped()` to return `true`.
- **Ending all sessions stays within the tenant (SL055, decision SL055-D1), behaviour change.**
  `InMemorySubjectSessionRegistry.clearAll(subject)` and the store-backed registry act only on the
  tenant the registry is bound to (`TenantId.DEFAULT` unless the constructor names another). A
  multi-tenant application registers through `register(tenant, subject, id)` and ends through
  `clearAll(tenant, subject)`, `LogoutService.logout(tenant, subject, scope)` or
  `VaadinLogoutService.logoutAllSessions(subject, tenant)`. Registrations made without a tenant on
  behalf of another tenant are not reached by those calls - the warning
  `session-registry/registered-under-bound-tenant` points at them; move them to the tenant
  overloads. A `SubjectSessionRegistry` or `LogoutService` of your own that serves tenants
  overrides the new tenant methods; the defaults refuse every tenant but `DEFAULT` with
  `UnsupportedOperationException`. A store-backed record of another tenant under the same session
  id is replaced on `register` and left alone on `unregister`.
- **Register session references, not raw ids (SL056, decision SL056-D1).** Pass
  `SessionRef.of(id)` (or an id that is already a reference) to
  `StoreBackedSubjectSessionRegistry.register`; a raw id is still stored, and logged once as
  `session-registry/raw-session-id`. `SessionId.toString()` prints the reference: code that used
  it as the value calls `value()`.
- **A logout whose listener failed is audited as `LogoutIncomplete` (SL057), behaviour change
  and new `AuditEvent` variant.** `SubjectClearingLogoutService` no longer audits such a session
  as `LogoutPerformed`. Evaluations that count `LogoutPerformed` as a completed teardown now see
  the failures separately; alert on `LogoutIncomplete`. An exhaustive `switch` over `AuditEvent`
  needs a case for `LogoutIncomplete`. A listener can be called again for a session on the next
  logout of all sessions of the subject: make it idempotent.
- **`.sessions(...)` refuses durations beyond the time line (SL058), behaviour change.**
  `.timeout(ChronoUnit.FOREVER.getDuration())` or `.absoluteLifetime(Duration.ofSeconds(Long.MAX_VALUE))`
  is an ERROR (`sessions/invalid-timeout`) in every mode and refuses the start. Such a value made
  every session check throw until now; choose a finite lifetime.
- **Terminal session records are anchored at the revocation (SL059), behaviour change.**
  `SweepingSessionStore.save` moves `lastActivityAt` of a record that turns `REVOKED` or
  `EXPIRED` to the current instant, and the shipped revocations use `SessionRecord.revokedAt`;
  such records are kept up to one retention longer than before. Code that revokes by status
  should call `record.revokedAt(now)` instead of `record.withStatus(SessionStatus.REVOKED)`. Keep
  the retention at least as long as the absolute session lifetime; a shorter one is logged as
  `sessions/terminal-retention-below-lifetime`.
- **Trusted proxies in canonical notation only (SL060), behaviour change, fail closed.** Entries
  such as `172.16/12`, `192.168/16`, `10/8`, `010.0.0.0/8`, `10.0.0.7/8`, `10.0.0.1:80` or a
  prefix of `/0` now throw `IllegalArgumentException` when the resolver is built, so the
  application does not start. Write `172.16.0.0/12`, `192.168.0.0/16`, `10.0.0.0/8`, or the
  single address. These entries never meant what they said: the short forms were read as
  public ranges. Peer addresses and `X-Forwarded-For` entries in short form are no longer IP
  literals; a trusted proxy that writes such entries yields its own address as the client.
- **Set-up audit with the client address (SL001, decision SL001-D1), new `AuditEvent` variant
  and record component.** `CreateInitialAdminCommand` has a sixth component `clientAddress`; the
  five-argument constructor remains, but a record pattern needs six components. Pass the address
  your adapter resolved (`RestClientAddress.resolve(request)`, `VaadinClientAddress.current()`).
  A set-up rejected after a valid token is audited as the new `BootstrapSetupRejected`: alert on
  it, the caller holds the token. An exhaustive `switch` over `AuditEvent` needs a case for it.
- **Stale bootstrap tokens are removed at the start (SL002, decision SL002-D1), behaviour change,
  fail closed.** A start that finds an administrator or a recorded completion deletes a token
  file that is still present and audits `BootstrapTokenDiscarded` (a further case for an
  exhaustive `switch`). If the file cannot be deleted in `PERSISTENT_FILE` mode, the start
  aborts: with a read-only token path, remove the file before the update.
- **Audit failure lines are throttled (SL003), behaviour change for log evaluations.**
  `audit/store-append-failure` and `audit/sink-failure` appear at most once a minute per store
  or sink, with the number of lost events in the line and without exception message and stack
  trace. Evaluations that counted one line per lost event read the number in the line or
  `failureCount()` on `StoreBackedJCustosAuditService`, `CompositeAuditService` and
  `LoggingAuditSink` instead.
- **The bootstrap token directory must be private (SL004), behaviour change, fail closed.** On
  POSIX, a `PERSISTENT_FILE` token in a directory that is group- or world-writable, or that
  belongs to another user than the process user or `root`, is no longer adopted, and no token is
  written there: the start fails with `IllegalStateException` (`bootstrap/token-dir-untrusted`).
  Restrict the directory to the process user (`chmod 700`) or move
  `security.bootstrap.token.file` into a private directory; a shared directory such as `/tmp` is
  refused.
- **Build `InitialAdminBootstrapService` from the `BootstrapConfiguration` (SL005), deprecation.**
  The five-argument constructor ignores `security.bootstrap.token.ttl` and is deprecated for
  removal; use `new InitialAdminBootstrapService(state, tokens, admins, hashing, policy, config)`
  (optionally with a `Clock`, which then also goes to
  `BootstrapStartup.initializeIfRequired(..., config, clock)`).
- **Audit lines carry `ts=` (SL006), format extension.** Every `LoggingAuditSink` line has the
  field `ts=<ISO-8601 instant>` right before `corr=` (or at the end outside a request). Parsers
  that split the line into `key=value` pairs need no change; a parser that expected the record's
  last field at the end of a line without `corr=` now finds `ts=` there.
- **Audit fields are bounded (SL007, decision SL007-D1), behaviour change.** A text component of
  `LoginSucceeded`, `LoginFailed`, `BruteForceLimitReached`, `AccessGranted`, `AccessDenied`,
  `StepUpChallenged` or `SessionStale` longer than 1024 characters is stored cut, ending with
  `~(len=<original length>)`, and every field of an audit line is cut the same way. Evaluations
  that rely on complete values beyond 1024 characters - request paths in particular - must
  allow for the marker. Records read back from an existing store keep what was stored.
- **The ring buffer keeps administrative events apart (SL008, decision SL008-D1), behaviour
  change.** `query()` on a `RingBufferAuditSink`, a `CompositeAuditService` or a
  `DefaultCompositeAuditService` can now return up to `capacity() + privilegedCapacity()` events;
  code that assumed at most `capacity()` uses `size()`. Expect the WARN line
  `audit/ring-buffer-evicting` once the buffer is full.
- **`.audit(a -> a.ringBuffer(n))` alone is reported (SL008), STRICT refuses the start.** Add a
  durable sink: `.audit(a -> a.ringBuffer(n).logging())` (with INFO enabled for
  `eu.jsentinel.jcustos.audit`) or `.storeBacked(...)`. PRODUCTION reports a WARNING
  `audit/volatile-only`.
- **`sessionId()` of the session audit records is always a reference (SL009), behaviour change.**
  `LoginSucceeded`, `SessionCreated`, `LogoutPerformed`, `LogoutIncomplete`, `SessionExpired`,
  `SessionInvalidated` and `SessionStale` reduce a raw id in their constructor. Code that compares
  the component with a raw session id compares with `SessionRef.of(id)` instead. Records read back
  from an existing audit store (Eclipse-Store bypasses the constructor) keep their former content:
  entries written before 00.87.00 by a producer that passed raw ids may still hold them; purge
  them with `purgeOlderThan` once their retention has passed, or export and re-import the store.
- **Request objects expire and are typed (SL182), behaviour change.** `AuthorizationRequestSigner`
  adds `iat`, `nbf`, `exp` (60 seconds by default, at most 10 minutes) and `jti`, and signs with
  `typ: oauth-authz-req+jwt`. Send the object right after signing; an authorisation server that
  insists on `typ: JWT` (rare) refuses it. Parameters named `iss`, `aud`, `exp`, `nbf`, `iat`,
  `jti` or `sub`, or a different `client_id`, now raise `IllegalArgumentException`. An own
  `JwtSigner` used with the class must implement `sign(claims, key, type)`, or signing raises
  `UnsupportedOperationException`.
- **Clock-skew leeway at most 5 minutes; DPoP window bounded (SL184, decision SL184-D1),
  behaviour change, fail closed.** `new ClockSkewPolicy(...)`, `.jwt(j -> j.clockSkew(...))` and
  `IdTokenExpectations` refuse a leeway above 5 minutes (and below zero) with
  `IllegalArgumentException`; `NimbusDpopProofValidator` refuses a `maxAge` that is not positive
  or above 5 minutes and a `maxFutureSkew` below zero or above 60 seconds. Fix drifting clocks
  with time synchronisation (NTP) instead of a wider window; check for a unit mistake such as
  `Duration.ofMinutes(30)` where 30 seconds were meant.
- **Foreign OAuth2 error values are normalised (SL190), behaviour change.** A token endpoint or
  callback `error` outside the RFC 6749 §5.2 grammar, or longer than 64 characters, appears as
  `invalid_error_code` in `oauthError()` and `code()` (`oauth2/protocol-error:invalid_error_code`).
  Code that branches on such non-standard values sees the replacement; the standard codes are
  unchanged. `new OAuth2Error.AuthorizationDenied(null)` now throws `NullPointerException`.
- **`toString()` of OAuth2 and OIDC records changed (SL190, SL194).** `AuthorizationRequest`,
  `StartRequestParams`, `CallbackResult`, `LogoutRequest`, `UserInfoResponse`,
  `IntrospectionResult`, `ValidatedIdToken`, `BackChannelLogoutToken` and the `OAuth2Error`
  variants print masked descriptions. Accessors and components are unchanged; tests or log
  parsers that compared the former text must be adapted, and diagnostics that need a claim value
  read it through the accessor.
- **Argon2id zeroes its password copy (SL031).** No action: stored hashes verify unchanged.
- **Federated logins and refused callbacks appear in the audit (SL183, decisions SL183-D1 to
  D3), behaviour change.** The OAuth2 callbacks (REST and Vaadin) publish `LoginFailed` (user name
  empty, reason `oauth2/...`), `RateLimitExceeded` (scope `oauth2:...`) and `LoginSucceeded`;
  the Back-Channel Logout receiver publishes `AccessDenied` (route `oidc/backchannel-logout`) and
  `SessionInvalidated` (`BackChannelLogout`). Alerting and login-failure baselines that count
  `LoginFailed` now include federated refusals - filter by the `oauth2/` reason if they must stay
  apart. Over REST, implement `subjectId(RestRequest)` (and `sessionId`) in your sink or
  `FederatedSession`, or the login is not audited and `oauth2/login-unaudited` is logged. Code
  that asserted an empty audit after a refused Vaadin callback sees one `LoginFailed`.
  `OAuth2StateInvalidEvent`, `IdTokenValidationFailedEvent` and `OidcLoginSucceededEvent` are
  deprecated for removal; they were never published, so move listeners to the audit events.
- **Front-channel logout without `sid` is refused (SL185), behaviour change.** It no longer
  reaches `SessionRegistry.terminate`. Prefer the back channel: a front-channel `sid` is enough
  to end a session.
- **JWKS refresh after an `Error` (SL186).** No action. A key lookup that waits on another
  caller's refresh now gives up after the HTTP timeout plus five seconds instead of waiting
  indefinitely.
- **mTLS presents only the configured alias (SL187), behaviour change, fail closed.** With
  several key entries in the store, `MutualTls.sslContext` presents the entry named in
  `MutualTlsClientConfig` and never another one; a configuration that relied on the JDK picking
  a different entry now fails the handshake - name the right alias. A store whose key is neither
  exportable nor usable through the key manager raises `oauth2/mtls-alias-ambiguous`.
- **Hand-written JWE headers are refused, not thrown (SL188).** No action: `NimbusJweDecoder`,
  `JweUnwrappingJwtValidator` and the OIDC validators return the documented error instead of an
  exception; a back-channel-logout endpoint answers such a token with 400.
- **Compact JOSE values must be canonical (SL189), behaviour change, fail closed.**
  `NimbusJwtValidator`, `JweUnwrappingJwtValidator`, `NimbusJweDecoder` and
  `NimbusDpopProofValidator` refuse a token or proof with surrounding white space, `=` padding or
  any character outside base64url and the dots. A correctly issued token is not affected; a caller
  that passes a value with surrounding white space trims it first (on the REST path
  `BearerTokenExtractor` already does). `ValidatedJwt.compact()` is now safe as a key.
  `RestTokenCredentialFilter` no longer binds such a value: a handler behind it sees an empty
  credential slot and propagates nothing (SL189-D1). An opaque access token that happens to have
  exactly two or four dots and contains a character outside base64url (`~`, `+`, `/`, `=`) is
  treated the same way; an authorisation server issuing such tokens is not known to us - report
  one if you have it.
- **Out-of-range time values from servers are errors (SL191), behaviour change.** A token response
  with `expires_in` below zero or above ten years is `MalformedResponse`, and so is a
  device-authorization response with such an `expires_in` or `interval`; an introspection response
  with `exp` or `iat` outside 1970..9999 is inactive - an authorisation server that marks a token
  as never expiring with `exp = Long.MAX_VALUE` is refused at the resource server and must omit
  `exp` instead; an ID token with such an `auth_time` is refused with
  `claims/auth-time-out-of-range`. Code that caught a `RuntimeException` around these calls
  receives the error value instead.
- **Token-cache keys changed (SL192).** No action. A custom `TokenExchangeCache` sees opaque keys
  (`cc:<hex>`, `tx:<hex>`) and may be shared by several strategies; entries a persistent or
  distributed cache holds from an earlier version are not found again, and the strategies fetch
  new tokens once.
- **Expired subject tokens are not exchanged (SL193), behaviour change.** An application that
  keeps a credential with a known expiry in a session store (`VaadinSessionTokenCredentialStore`)
  and propagates it with `@PropagateToken(strategy = "exchange")` receives a
  `JCustosPropagationException` (`subject token expired`) once the credential has expired, instead
  of a cached exchanged token - renew the credential (refresh or sign in again) and bind it anew.
  `PassThroughStrategy` sends no `Authorization` header for such a credential (WARN
  `propagation/inbound-token-expired`) instead of one the downstream service refuses; test
  fixtures that bind synthetic tokens with a fixed `exp` in the past must date it into the future.
  Credentials bound without an expiry behave as before. Tests with a manipulated clock pass the
  same `Clock` to the new five-argument constructor and to `InMemoryTokenExchangeCache`.

- **REST refusals without credentials are audited in bundles (SL206), behaviour change.**
  Dashboards, alerts and tests that count `AccessDenied`, `SessionInvalidated` or
  `SessionExpired` events from `jCustos-rest` sum `refusalCount()` (or the sink field
  `refusals`, absent for one refusal) instead of counting events. Only the first refusal of a
  client in a second carries its route; the bundle that follows carries none. Call
  `RestRefusalAudit.flushAll()` on shutdown, and schedule `RestRefusalAudit.publishDue()` (for
  instance once a minute) when a quiet system must report the last counts of a burst without a
  further request. Code that deconstructs the three records in a record pattern adds the fifth
  component `refusals`; the four-argument constructors remain.
- **The audit route of the REST filters is scrubbed (SL207), behaviour change.** The route of
  `AccessDenied` from `RestAuthenticationFilter` and `RestOriginGuard` and of `SessionStale` is
  the request path with control characters, white space and Unicode separators replaced by `?`,
  bounded to 1 024 characters - as the authorization filter has written it since JS-SEC-031.
  Searches for a route with a space or an encoded line break match the `?` spelling.
- **OpenAPI security sections are built from `operations` (SL205), behaviour change.** Code that
  builds the `security` section of an OpenAPI document from `HandlerJCustosMetadata.classLevel()`
  and `methods()` switches to `operations()` and regenerates the documents: the former lists are
  the annotations as written, not the rule in force. Operations marked `INVALID` are not served by
  the filter; `RESTRICTED_NOT_EXPORTABLE` names a restriction the generator cannot translate.
  Code that deconstructs `HandlerJCustosMetadata` in a record pattern adds the fourth component.
- **Vendor profiles check no `email_verified` (SL195), documentation.** The module descriptions
  of 00.86.00 and earlier claimed strict `email_verified`, a PKCE requirement, multi-tenant issuer
  handling, an `okta:*` filter and GitHub `login` as subject source. No vendor profile ever did
  any of it (PKCE is a switch of the OAuth2 flow, `pkceRequired`, not of a profile). Review account-linking code that relied on those texts: check `email_verified`
  and the hosted domain in your own mapping, and key GitHub accounts on the numeric id.
- **A login whose security-version snapshot cannot be recorded is refused (SL212), behaviour
  change, fail closed.** With a `JCustosVersionStore` and a `SubjectIdResolver` registered, a
  store or resolver that fails during the login now refuses it and ends the session
  (`SessionInvalidated` with `SnapshotCaptureFailed`; OAuth2 `oauth2/version-snapshot-failed`,
  second factor `second-factor/snapshot-capture-failed`, passkey `webauthn/snapshot-capture-failed`)
  instead of letting a session without a snapshot through. An unreachable version store therefore
  blocks logins - monitor it like the credential store. A session that has a subject but no
  snapshot - one an application bound without the login flow - is now given a snapshot on its
  next request, or ended when that fails. Code that deconstructs `LoginSessionRotation.Outcome`
  in a record pattern adds the sixth component `snapshotCapture`; the constructors remain.
- **A heartbeat ends an expired, revoked or drifted session (SL211), behaviour change.** A tab
  that is left open without interaction - a dashboard updated by `@Push` - now ends at its idle
  timeout, at the latest one heartbeat interval later, instead of staying signed in for as long as
  it is open. Give a monitor view that must stay signed in a longer idle timeout in its
  `SessionPolicy`; load balancers and proxies that pass heartbeats see `403` for ended sessions.
- **Navigation errors show a reference page (SL213), behaviour change.**
  `VaadinJCustosStarter.serviceInit(...)` replaces Vaadin's `InternalServerError` with
  `JCustosInternalErrorView`: an exception while a view is entered shows the reference text, not
  its root cause, and the stack trace is in the log under the reference. Applications with their
  own error view for `Exception` keep it. Tests or monitors that look for the text "There was an
  exception while trying to navigate" look for the reference instead; to keep Vaadin's view, pass
  `Options.defaults().withoutErrorView()`. `VaadinJCustosServiceInit.Part` gains `ERROR_VIEW`: an
  exhaustive `switch` over it adds a case; code that deconstructs `Options` in a record pattern
  adds the component `errorView` (the two-argument constructor remains).
- **Logout redirect failures are logged with a reason code (SL208).** Alert rules on the WARN text
  "the end-session redirect could not be computed" with the exception message match
  `oidc/logout-redirect-failed` (with the exception class) or `oidc/logout-redirect-refused`
  instead. `RpInitiatedLogoutInitiator` throws `PostLogoutRedirectRefusedException`, a subclass of
  `IllegalArgumentException`.
- **WARN lines of the login view, the lockout view and the credential services lose the
  exception message (SL210).** Searches for the text of an exception thrown by a
  `LoginAttemptPolicy`, a `reactOnLockedOut` override, a change or reset listener, a history or
  reset-link store, a throttle or an audit sink search for its class. A failing credential audit
  sink is logged with its class at WARN; its stack trace is at DEBUG. The failure text of
  `CredentialStatusSignInGate.judge` is the exception class.
- **OIDC skill templates (SL094).** Projects rendered from `jcustos-vaadin-oidc` before 00.87.00
  render `OidcLoginErrorView` and return `OidcLoginErrorView.ROUTE` from `errorTarget()`; projects
  rendered from `jcustos-vaadin-oidc-hardening` take the new `terminate(...)` of
  `VaadinBackChannelSessionRegistry`. Both `SKILL.md` files describe the change.
- **A throwing `onTokens` ends the session (SL214).** An `onTokens` that throws to abandon a
  login no longer reaches Vaadin's error view: the session is ended and the browser forwarded to
  `errorTarget()`. Alerts on the `SessionInvalidated` reason look for `OnTokensFailed`, those on
  `LoginFailed` for `oauth2/on-tokens-failed`.
- **Refused revocations and unlocks carry actor and target (SL216).** The reason of the
  `AccessDenied` is now `<reason> target=<...>`; evaluations that compared it with
  `REASON_REQUIREMENT_NOT_MET` or `REASON_TENANT_MISMATCH` compare the prefix. The subject id is
  set where it used to be empty.
- **More `PolicyEvaluated` events (SL218).** `@SecureRoute(policy = ...)` writes one per
  navigation and the click of a `SecuredUi` policy action one per click; dashboards that count
  policy decisions see these paths for the first time. A policy that distinguishes operations sees
  `click` for the click and `evaluate` for the visibility. `SecureRouteEvaluator.preview(..)` is
  new; the guard writes the event only when it holds the navigation.
- **The Vaadin OAuth2 callback requires the `__Host-JCustosOAuth2State` cookie (SL220).**
  Applications with `VaadinSessionStateStore` need no change; logins in progress during the update
  fail once and can be restarted. Serve the login over HTTPS (browsers accept the `Secure` cookie
  over plain HTTP only on `localhost`) and start it from a request with an HTTP response (not over
  a pure WebSocket transport). A `StateStore` of one's own calls
  `VaadinCallbackBinding.bind(state, ttl)` after `startRequest(..)`. Tests that drive the callback
  without a browser carry the cookie from the response into the next request. A deliberately
  different binding overrides `userAgentBindingRequired()` with `false`.
- **The default logout target carries context path and servlet prefix (SL221).** Applications
  under a context path or a servlet prefix such as `/ui/*` land on their own login route after a
  logout. Without a current request the convenience constructors of `VaadinLogoutService` pass the
  bare route name (`login`, not `/login`). Explicit targets are unchanged; a target written as
  `"/" + route` still ignores the context path and is better passed as the route name.
- **`@Secured` and `@JCustosAutoService` no longer go together (SL118), breaking for builds that
  combine them.** Such a build now fails with `autoservice/secured-source-registered` - it used to
  register the unguarded class. Remove `@JCustosAutoService` from the class and write the services
  entry for `<Type>Secured` by hand. Public constructors of `@Secured` classes produce the warning
  `processing/source-class-instantiable`; declare them `protected` (the wrapper stays public). A
  build with `-Werror` fails until then.
- **A refused Vaadin or standalone start changes nothing (SL119).** Code that relied on the
  partial configuration of a refused `install()` - for example a retry that expected the
  resolver to be set already - sees the state from before the call.
- **Choose a mode (SL120).** A bootstrap without `.mode(...)` reports `bootstrap/mode-defaulted`
  and, without `.denyByDefault(true)`, `authorization/allow-by-omission` as WARNINGs: health is
  `DEGRADED` instead of `HEALTHY`, and monitoring that checks for `HEALTHY` must be adapted. The
  start is not refused. Call `.mode(JCustosBootstrapMode.PRODUCTION)` with `.denyByDefault(true)`
  and `@PublicRoute` on public entry points. A local setup that relies on `-Djcustos.dev=true`
  (loopback http for JWKS, OAuth2 or OIDC, PKCE or nonce off) must call
  `.mode(JCustosBootstrapMode.DEVELOPMENT)`; without it these are ERRORs now.
- **Explicit no-ops are refused in STRICT (SL121), breaking for STRICT applications that use
  them.** `.audit(a -> a.securityAuditService(NoopJCustosAuditService.INSTANCE))`
  (`audit/noop-service`) and a `NoopSessionPolicy` in force (`sessions/noop-policy`, Vaadin and
  REST) refuse a `STRICT` start and are an ERROR in `PRODUCTION`. Configure a real audit trail
  (`.audit(a -> a.logging())` or `.storeBacked(...)`) and remove the no-op session policy to get
  the secure default, or run the setup in `.mode(JCustosBootstrapMode.DEVELOPMENT)`.
- **Public `/health` handlers write the status only (SL123).** A handler that serves
  `runtime.toJson()`, `toMap()` or `healthCheck().findings()` to unauthenticated callers discloses
  the security configuration. Write `runtime.toStatusJson()` there and move the full report behind
  `@RequiresPermission(...)`, as `docs/dx/5-minute-setup-rest.md` shows.
- **`.storeBacked(null)` is refused (SL126), breaking for applications that pass a `null` session
  store.** `sessions/missing-store` is an ERROR: `STRICT` refuses the start; the other modes start,
  skip the store and wire the policy, version store and subject id resolver of `.sessions(...)` as
  before. Pass the real `SessionStore`, opened before the bootstrap runs.
- **Standalone logout calls the `LogoutService` (SL178), behaviour change.** `loginFlow.logout()`
  now calls the registered `LogoutService` and its listeners, or audits `LogoutPerformed` itself.
  Remove an own `JCustosServiceResolver.logoutService().logout(...)` after `flow.logout()`; it
  would audit the logout twice. A `LogoutService` that throws is audited as `LogoutIncomplete`;
  audit consumers that only know `LogoutPerformed` should handle that type as well.
- **A merged `@Secured` overload writes no wrapper (SL125).** A build that already failed with
  `processing/method-not-wrapped` since SC021 now also leaves no `<Type>Secured` source; rename
  one overload or guard the call through `JCustosEnforcer`.
- **A denied Vaadin navigation answers 403 instead of 500 (SL209), behaviour change.** With
  `VaadinJCustosStarter.serviceInit(...)` a denial shows `JCustosAccessDeniedView` (or the view of
  `.errorView(...)`) with status 403 and a WARN line, no longer the error view for `Exception` with
  500 and an ERROR line. Adapt monitoring rules that counted denials as 500s; an application error
  view for `SecurityException` is kept, `Options.defaults().withoutAccessDeniedView()` keeps the
  former behaviour.
- **`.errorView(...)` accepts only an access-denied view (SL209), breaking for applications that
  pass another class.** Pass a non-abstract component implementing
  `HasErrorParameter<SecurityException>`; the same holds for `VaadinRouteContext.publishErrorView`.
- **`.afterLoginRoute(...)` and `.passwordResetRoute(...)` are deprecated (SL209), breaking for
  STRICT applications that use them.** Nothing read them; `install()` reports
  `vaadin/route-hint-not-consumed`, an ERROR in `STRICT`. Implement `navigateToApp()` of the
  `LoginView` subclass, link the password-reset view from the login view and remove both calls.
- **Bootstrap findings are logged (SL215).** `install()` now writes every finding and a summary to
  the log. An application that logs `runtime.log()` itself sees the findings twice; remove its own
  line or keep it for the full service list.
- **`SecuredProxy.wrap` refuses restrictions on the delegate (SL175), breaking for applications
  that annotate the implementation.** A restriction on the implementation class, a superclass, an
  implementing method or a sub-interface the implementation implements (class-level, or on a
  default method that supplies the body) was never enforced by the proxy; `wrap` now throws
  `IllegalArgumentException` naming it. Move the annotations to the wrapped interface (or its
  methods), or wrap the delegate with the sub-interface. A delegate that repeats the interface's
  restrictions exactly is still accepted; a delegate whose restriction for a method differs from
  the interface's is refused even where the interface's own restriction already protected that
  method, because the two restrictions disagree.
- **Standalone holder conflicts are a `JCustosBootstrapException` (SL174), breaking for code that
  catches `IllegalStateException`.** A second `StandaloneSecurity.bootstrap().install()` in one
  JVM with a different `.threadPropagation(...)` or `.interactiveLogin(...)` is refused in every
  mode with `JCustosBootstrapException` and the finding `standalone/thread-propagation-conflict` or
  `standalone/interactive-login-conflict`. Catch `JCustosBootstrapException`, or call `reset()` on
  the holder before an intentional re-init.
- **`inspect()` no longer lists a missing `LoginAttemptPolicy` (SL173).** Health gates that
  filtered the entry `MissingRecommendedService(LoginAttemptPolicy)` can drop the filter; a gate
  that reacts to warnings now fires on `bruteforce/noop-policy` when throttling is switched off.
- **Failing audit services appear on WARN (SL176).** An own `JCustosAuditService` that throws
  during a standalone login or behind the bootstrap's audit tee is now logged as
  `audit/sink-failure`; the login result is unchanged.
- **A successful standalone login clears the token slot (SL177), behaviour change.**
  `StandaloneLoginFlow.login(...)` now clears the thread's token credential slot when it binds a
  new subject. An application that bound a token before `login(...)` loses that binding; bind the
  token after `login(...)` has returned `Success`, as documented.
- **A standalone logout reaches every thread (SL179), behaviour change.** With the default
  `ThreadLocalSubjectStore`, `loginFlow.logout()` ends the subject bindings of all threads, not only
  of the calling one. An application that signs in a different user on each of its threads (a
  socket or line-protocol server) and must keep the other sign-ins installs
  `SubjectStores.setSubjectStore(ThreadLocalSubjectStore.perThreadLogout())`. Bind subjects on
  pooled workers with `SubjectBinding.wrap(...)`, `runAs(...)` or `callAs(...)`.
- **`@WithJCustosSubject` reaches `@Nested` classes and subclasses (SL180), behaviour change.**
  Tests in `@Nested` classes of an annotated class, and tests inherited from an annotated base
  class, now run with the declared subject. A negative check that passed only because no subject
  was bound can turn red; it then reveals a rule that grants more than the test claims.
- **New `AuditEvent` records (SL073), API change.** `ApiKeyIssued` and `ApiKeyRevoked` join the
  sealed `AuditEvent` hierarchy. An exhaustive `switch` over `AuditEvent` without a `default` branch
  no longer compiles until it handles both; sinks that forward events generically need no change.
- **demo-rest starts `STRICT` with deny-by-default (SL074), behaviour change.** A handler class
  copied from the demo needs a restriction or `@PublicRoute` on every public method, otherwise the
  start is refused with `deny-by-default/unannotated-handler`. Routes that only need a sign-in carry
  `@PublicRoute` and are authenticated by the router. For a throw-away local instance,
  `-Djcustos.demo.rest.bootstrap-mode=DEVELOPMENT` restores the lenient start.
- **demo CLI: `login <username>` (SL075), behaviour change.** The password is asked for on its own
  prompt. Scripts that called `login <username> <password>` pass the password on the line after
  the command instead; the old form prints the usage and sends nothing.
- **demo-rest keeps its last administrator (SL076), API and behaviour change.**
  `DemoUserStore.deleteUser` and `setRole` return `Result<…, DemoUserStoreError>` instead of
  `boolean`; deleting or demoting the last `ROLE_ADMIN` through the REST API answers `409`. Create
  a second administrator first when the first is to go.
- **demo-rest lists API keys (SL073).** `GET /api/admin/api-keys` is new; a client that sent `GET`
  to this path and expected `404` now receives the list (with `admin:roles`) or `403`.
- **demo-rest checks Host, Origin and Content-Type (SL077), behaviour change.** Clients address
  the server as `localhost`, `127.0.0.1` or `[::1]` with its port; another name (a container
  alias, a reverse proxy) goes into `-Djcustos.demo.rest.allowed-hosts=<host:port,...>`, otherwise
  the answer is `421`. A request body needs `Content-Type: application/json` (`415` otherwise), and
  a browser request from a foreign origin is `403`.
- **demo JSON is strict (SL079), behaviour change.** `DemoJson.decodeObject` refuses nesting
  deeper than 32, input over 4 MiB, trailing data and repeated keys; demo-rest answers such bodies
  with `400`.
- **demo-rest account rules (SL097, SL112), behaviour change.** `POST /api/admin/users` needs a name
  of 1 to 64 characters of `[A-Za-z0-9._-]` and a password of at least eight characters (`400`
  otherwise); a name differing from an existing one only by case is `409`. Existing accounts keep
  their names; the REST client encodes them in the path. `UsernameRule` is new public API in
  `jCustos-core`.
- **demo-vaadin user directory takes an actor (SL063), API change.** `DemoUserDirectory.createUser`,
  `addUser`, `deleteUser`, `assignRole` and `revokeRole` have overloads with a `SubjectId` actor; a
  `null` actor is refused. The signatures without an actor are deprecated and record
  `system:unattributed`; code copied from the demo passes the signed-in administrator, for example
  `new DemoSubjectIdResolver().resolve(user)`. An own implementation of `DemoUserDirectory`
  implements the new abstract methods.
- **demo-vaadin creates accounts under the setup's password chain (SL064), behaviour change.**
  `createUser` answers `UserDirectoryError.PASSWORD_REJECTED` for a password the setup would refuse
  (fewer than twelve code points, on the block list, containing the user or display name). An
  exhaustive `switch` over `UserDirectoryError` without a `default` branch handles the new value.
- **REST client demos refuse a remote backend over plain HTTP (SL067), behaviour change.**
  `demo.backend.url` / `DEMO_BACKEND_URL` and `jcustos.demo.backend.url` must be `https`, or
  `http` to `localhost`, `127.0.0.1` or `[::1]`; user information, query and fragment are refused.
  A test network without TLS sets `-Ddemo.backend.allow-insecure-http=true` (or
  `DEMO_BACKEND_ALLOW_INSECURE_HTTP=true`) respectively `-Djcustos.demo.backend.allow-insecure-http=true`
  and accepts the warning.
- **A displaced registered audit service is reported (SL068), behaviour change.** An application
  that registers a `JCustosAuditService` through `META-INF/services` and also calls `.audit(...)`
  with a selection method now gets `audit/registered-service-displaced` - a WARNING, and in
  `STRICT` a refused start. Keep one audit configuration: remove `.audit(...)`, pass the registered
  service with `.audit(a -> a.securityAuditService(...))`, or delete the registration.
- **Vaadin responses carry security headers (SL080), behaviour change.** With jCustos-vaadin on
  the class path every response carries `Content-Security-Policy: frame-ancestors 'none'`,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. An
  application that is shown in a frame on purpose sets `jcustos.security-headers.frame-ancestors`
  (`'self'` or the framing origin) as `<context-param>` or system property; one that relied on the
  `Referer` sets `jcustos.security-headers.referrer-policy` (for instance `same-origin`). A reverse
  proxy that sets its own frame headers either replaces the application's or the application
  switches them off with `off`. A header switched off is reported by `VaadinSecurity.bootstrap()`
  as `vaadin/security-headers-disabled`, and in `STRICT` it refuses the start (SL080-D2): there,
  let the proxy replace the headers (`proxy_hide_header` plus `add_header`) instead. Spring Boot
  with an embedded Tomcat does not run library initialisers: register `SecurityHeadersFilter`
  (no-argument constructor) as a filter bean there. `metadata-complete` does not stop the
  initialiser; a `web.xml` whose `<absolute-ordering>` leaves the jCustos-vaadin jar out does, and
  registers the filter itself as `jcustos-security-headers`.
- **Empty role lists in code copied from the Vaadin demos (SL084), behaviour change.** A copy of
  `MyRoleAccessEvaluator` or of the skill's `RoleAccessEvaluator` moves the subject check above the
  empty-list check, so `@VisibleFor({})` admits signed-in subjects only. A copy of
  `MySessionAccessor.isCurrentUserAuthorizedFor` answers `false` for an empty or `null` list; use
  `isAuthenticated()` where "signed in" is meant, and show content for everyone without a check.
- **Role administration of demo-vaadin within the administrator's own rights (SL098), behaviour
  change.** A `Q_ADMIN` can no longer grant, revoke or create `ADMIN`, nor change or delete an
  account with more rights than their own, and no administrator changes their own account -
  another administrator does that. Code copied from `AdminRolesView` takes over the check of the
  fresh directory records of the administrator and of the target account before every change.
- **Session inventory of the Vaadin demos (SL106), behaviour change.** Signed-out and ended sessions
  disappear from `/admin/sessions`, and a login whose session record cannot be saved ends at once
  with `session-not-recorded`. Code copied from the demo removes the record at sign-out and on
  session destroy, wraps its store in a `SweepingSessionStore` and no longer swallows a failing
  `save`.
- **Cookie-only session tracking (SL111), behaviour change.** Applications that took over the
  descriptor of a demo or of the `jcustos-vaadin` skill add `<tracking-mode>COOKIE</tracking-mode>`
  after `<cookie-config>` inside `<session-config>`. Clients without cookies can no longer carry
  the session in the URL; Vaadin needs the cookie anyway.
- **Session inventory of the Vaadin skill demos (SL107), behaviour change.** In applications
  generated from the `jcustos-vaadin*` skills, signed-out and ended sessions disappear from
  `/admin/sessions`. Take `SessionInventory.java.tmpl` and the new `MyLoginView`, `MainLayout` and
  `JCustosBootstrapInitListener` templates, or add the three calls to your copies; with the
  persistence layer wrap the session store once in a `SweepingSessionStore` and hand the same
  instance to the bootstrap and to `SessionsView`. Records that a former run left `ACTIVE` read as
  `EXPIRED` once their absolute lifetime (12 h) is over and are dropped 30 days later.
- **Actor of the role administration in the Vaadin skill demos (SL114), API change of the
  reference code.** `UserDirectory.createUser`, `deleteUser`, `assignRole` and `revokeRole` take a
  last parameter `actorId`; the old signatures still compile as deprecated `default` methods that
  audit the system as actor. A directory of your own implements the new signatures and passes
  `actorId` into `createdBy`, `deletedBy`, `assignedBy` and `revokedBy`; an admin view of your own
  passes the signed-in administrator's subject id and refuses the change without one.
- **Actor of the account changes in the REST and standalone skills and in demo-rest (SL113), API
  change of the reference code.** `UserDirectory.createUser` (REST) / `addUser` (standalone),
  `deleteUser`, `assignRole` and `revokeRole` take a last parameter `actorId`; `DemoUserStore`
  `create`, `deleteUser` and `setRole` take the actor as well. The old signatures still compile
  and audit the system as actor; `deleteUser`, `assignRole`, `revokeRole` and `setRole` without
  the actor are deprecated. A directory of your own implements the new signatures and passes
  `actorId` into `createdBy`, `deletedBy`, `assignedBy` and `revokedBy`; a handler of your own
  passes `subject.subjectId()` of the checked subject. Audit queries that looked for these
  events with `createdBy == null` now find only system accounts.
- **Role hierarchy in the Vaadin skill demos (SL104), behaviour change.** With a `RoleHierarchy`
  configured (`JCustosServiceResolver.setRoleHierarchy(...)`), `@VisibleFor` admits a subject
  whose role implies a required role. Applications rendered from an earlier skill version take
  the new `RoleAccessEvaluator.java.tmpl` or switch their copy to
  `RoleMatcher.containsAnyImplied(...)`. Check that the hierarchy grants only what it should; an
  application without a hierarchy sees no change.
- **Start of the Vaadin skill bootstrap (SL115), behaviour change.** An application whose
  `AuthenticationService` or `AuthorizationService` is not registered in `META-INF/services` - in
  most cases because `jCustos-autoservice-annotations` comes before `jCustos-autoservice-processor`
  in `<annotationProcessorPaths>`, or because a shade plugin drops the services files - no
  longer starts: the first service initialisation throws `IllegalStateException` naming the
  service. Until 00.86.00 such an application started without deny-by-default. Fix the build
  as the message says; two implementations of one service are refused as well, keep one.
- **Embedded Jetty and other guides (SL116).** An application that sets up Jetty's
  `SessionHandler` in code adds `setSessionTrackingModes(EnumSet.of(SessionTrackingMode.COOKIE))`;
  the `web.xml` route is the SL111 entry above.
- **Accounts of the standalone skill directories (SL061, SL062), breaking for code copied from
  the skill.** `UserDirectory.addUser` returns `Result<User, PasswordRejected>`; check it - a
  refused password stores nothing. Passwords shorter than twelve code points, and in the
  hardening layer passwords on the block list, are refused. Where the application has a rule of
  its own, pass it to the directory's constructor: it goes on top of the account policy and can
  only tighten it - twelve code points and the `PasswordPreflight` stay, for the first
  administrator too. A user name in use or an id at
  or below `highestIssuedId()` throws `IllegalStateException`; change existing accounts through
  `assignRole` / `revokeRole` and pick new ids above the mark. An own `UserDirectory`
  implementation adds `highestIssuedId()` and `passwordPolicy()`; an own
  `UserDirectoryPersistence` keeps working and should override `save(snapshot, highestIssuedId)`
  and `loadHighestIssuedId()` so the mark survives a restart.
- **The `audit` command of the standalone skill CLIs (SL069), behaviour change.** It goes through
  `audit:read` of the role table, shows the newest 50 events of the last hour and audits refusals.
  Projects generated from the skill take `Main.java.tmpl`, `AuditReader.java.tmpl` and
  `SecurityAuditReader.java.tmpl` again.
- **demo-standalone starts with deny-by-default (SL078), behaviour change.** A method added to a
  secured type of the demo without a security annotation is refused; annotate it, or mark it
  `@PublicRoute` when it is meant to be open.
- **A user storage with a foreign root refuses the start (SL082), behaviour change.** When the
  start fails with `persistence/foreign-root`, the configured directory holds data of something
  else; point the application at its own user storage. Do not delete the foreign root to get
  past the refusal - it is not the application's data.
- **The standalone hardening and persistence references start in `STRICT` (SL086), behaviour
  change.** A start with an ERROR finding is refused, also in `PRODUCTION`
  (`Main.requireNoErrors`). Projects generated from `jcustos-standalone-hardening` render
  `Main.java.tmpl` with `{{BOOTSTRAP_PROFILE}}` = `STRICT` and register a `LogoutService`; fix the
  reported findings instead of lowering the mode. A project generated from
  `jcustos-standalone-persistence` alone inherits `DEVELOPMENT` from the base layer; set
  `STRICT` there as well unless it is a local try-out.
- **The standalone CLIs register a `SubjectClearingLogoutService` (SL092).** Projects generated
  from the skills take `Main.java.tmpl` again; an own `.logout(...)` replaces it.
- **`Credentials` of the standalone skill carries the password as `char[]` (SL108), breaking for
  code copied from the skill.** Pass `password.toCharArray()` and compare with the array; overwrite
  it after use. Secrets are read through `SecretPrompt`; a CLI fed through a pipe needs
  `-Djcustos.demo.visible-secret-input=true` (the secret is then visible), tests construct `Main`
  with `SecretPrompt.visibleInput(reader, out)`.
- **The hardening `PasswordPreflight` no longer fails open silently (SL095), behaviour change.**
  Copied preflights replace `CheckFailurePolicy.ALLOW` with `WARN`; the first administrator goes
  through `firstAdministratorPolicy(...)` (standalone, REST) or `screenFirstAdministrator(...)`
  (Vaadin) and is refused with "try again later" while the breach check is unavailable - in the
  standalone layer every account the directory creates. Monitoring sees one WARN line
  `credential/compromised-check-failed` per failed check.
- **The REST persistence and hardening references start in `PRODUCTION` / `STRICT` (SL099),
  behaviour change.** Copies switched to `STRICT` take over `TokenLogoutService` and register it
  with `.logout(...)`, the `loginAttemptPolicy()` hook of `BootstrapExtension` with the
  store-backed throttle of `PersistenceBootstrapExtension`, the explicit session lifetimes of
  `DefaultBootstrapExtension`, `Router.handlerDiscovery(routes)` with `.discoverHandlers(...)` and
  `RestServer.requireNoErrors`. Existing in-memory lockout counters are lost with the switch
  anyway. A local try-out in `DEVELOPMENT` needs `-Djcustos.demo.bootstrap-mode=DEVELOPMENT`.
- **The REST user API refuses passwords below twelve code points (SL091), breaking for clients
  and code copied from the skill.** `POST /api/users` and `PUT /api/users/{id}/password` answer
  `422` with the reason; existing accounts keep their password until it is changed. Copies take
  over `UsersHandler`, `BootstrapBuilder` and `BootstrapExtension` (and, in the hardening layer,
  `HardeningBootstrapExtension`); a custom extension that overrides
  `initialAdminPasswordPolicy(base)` keeps its own rule for the first administrator.
- **The REST start banner (SL100).** Applications generated from `jcustos-rest-persistence`
  replace the two banner lines of `RestServer.main` ("Look on stdout for the bootstrap token")
  with the hint to the token file; the token itself is never printed.
- **A `@PublicRoute` handler class no longer exempts its restricted methods from the drift check
  (SL105), behaviour change.** A stale token gets `401 SessionStale` on such a method. Copies take
  over `Router` from the template or compute `isPublic()` as "no restriction and `@PublicRoute`".
- **The REST token store is bounded (SL110), behaviour change.** An account holds at most ten
  sessions - the eleventh login ends the oldest - and `GET /api/sessions` lists only live
  sessions. Copies take over `TokenStore`, `SessionStoreProvider`, `AuthHandler` and, in the
  persistence layer, the call of `expireOrphanedRecords()` in `RestServer.start`.
- **The Vaadin role administration refuses passwords below twelve code points (SL066), breaking
  for code copied from the skill.** `UserDirectory.createUser` answers
  `UserDirectoryError.PASSWORD_POLICY_VIOLATION`; a `switch` over `UserDirectoryError` of your own
  needs a branch for it, and a directory of your own implements `passwordPolicy()` and applies it
  in `createUser`. The first administrator of the persistence and hardening layers needs twelve
  characters as well (8 before). Existing accounts keep their password. Copies take over
  `BootstrapBuilder`, `BootstrapExtension`, `UserDirectory`, `UserDirectoryError`, the directory,
  `AdminRolesView` and, in the hardening layer, `HardeningBootstrapExtension`,
  `PreflightPasswordPolicy` and `PasswordPreflight`; an extension that overrides
  `accountPasswordPolicy(base)` must keep `base`.
- **`StoredUser` and `Credentials` print `***` for their secrets (SL070).** Code that parsed the
  record text gets the mask; copies take over the `toString()` overrides.
- **Emergency status changes refuse an override outside its window (SL037), behaviour change.**
  `MassCredentialStatusChange.forceAllToStatus` throws `IllegalStateException` for an override
  that has expired or is not yet in effect, and changes nothing; issue a new override with a
  current window. Every accepted run publishes the new `CredentialMassStatusChanged`, so an
  exhaustive `switch` over `AuditEvent` needs a branch for it, and a sink that refuses it adds
  one to `Report.auditFailures`.
- **The demo accounts of the Vaadin skill exist in development mode only (SL065), behaviour
  change.** An application generated from `jcustos-vaadin` that starts with
  `productionDefaults()` or `strictDefaults()` and `-Djcustos.demo.insecureDemoAccounts=true`
  refuses to start; drop the property. Copies take over `JCustosBootstrapInitListener` and
  `InMemoryUserDirectory`; code that relied on the constructor seeding `admin` and `user` calls
  `seedInsecureDemoAccounts()`.
- **Renamed skill templates and a fail-closed hardening layer (SL087), behaviour change.** Render
  `services-JCustosVersionStore.tmpl`, `JCustosStorageProvider.java.tmpl` and
  `JCustosBootstrapInitListener.java.tmpl` under their new names. Check that
  `META-INF/services/<base>.security.bootstrap.BootstrapExtension` of a generated project lists
  the extension of every layer it uses; the INFO line `security/bootstrap-extensions` names the
  applied ones. A hardened project without the `JCustosVersionStore` or `SubjectIdResolver`
  registration now refuses to start instead of running without session invalidation.
- **The bootstrap texts (SL081).** The standalone CLI prompt and the Vaadin `SetupView` name only
  the token file; the token itself is never printed.
- **The user store of the Vaadin hardening demo is owner-only (SL085), behaviour change.** A
  storage directory that is a symbolic link or belongs to another user is refused at the start
  with `persistence/storage-permissions`; point `USERS_STORAGE_DIR` at the real directory.
  Existing files are restricted to `0700`/`0600` on the next start.
- **The online breach check of the hardening skills follows `HIBP_ENABLED` (SL088), behaviour
  change.** A project rendered with `HIBP_ENABLED = false` re-renders `PasswordPreflight` and
  removes `jCustos-credentials-hibp`; it then sends no password prefix anywhere. A project
  rendered with `true` adds `HibpPreflight.java.tmpl` and merges `pom-snippet-hibp.xml.tmpl`,
  or the preflight refuses to load with `hibp/preflight-layer-missing`.
- **The back-channel registry of the Vaadin OIDC hardening skill (SL093).** Copies take over
  `VaadinBackChannelSessionRegistry` and `BackChannelLogoutInitListener` and move the
  `register(...)` call of the callback view from `onTokens(...)` to `onSessionRotated(...)`.
- **A relative storage base is refused in `PRODUCTION` and `STRICT` (SL096), behaviour change.**
  A REST or standalone application generated from the persistence skills that starts in one of
  these modes without `-Dapp.storage.dir` (or with a relative one) refuses to start with
  `storage/base-dir-relative`. Set `-Dapp.storage.dir` to an absolute directory outside the
  project, move the existing store there while the application is stopped, and add the store and
  `*.token` to `.gitignore`. Run `git ls-files data/` in the project: a store that was committed
  is removed from the history, and the passwords of its accounts are changed. Build setups that
  start the application in tests set `app.storage.dir` to `${project.build.directory}/test-data`.
- **Audit reasons of authorisation (SC096), behaviour change.** SIEM rules and reports that match
  `DeniedByDefault:no-annotation` (method security) now see
  `Forbidden:deny-by-default:no-security-annotation`, or `Unauthenticated:...` without a subject;
  the Vaadin navigation audits an anonymous refusal of an `AuthorizationEvaluator` as
  `Unauthenticated:<reason>` instead of `Reroute:<login route>`, deny-by-default as
  `Forbidden:deny-by-default:no-security-annotation` (signed in) or
  `Unauthenticated:deny-by-default:no-security-annotation` (anonymous) instead of
  `Error:SecurityException`, and an empty reason as `Forbidden:` instead of `Forbidden`. Rules
  that match `Reroute:<login route>` or `Error:SecurityException` for these refusals no longer
  fire; a legacy `AccessEvaluator` keeps the navigation keys (`Reroute:`, `Error:`). The method
  security audits `StepUpChallenged` next to `AccessDenied` for a step-up. Match the prefixes
  `Unauthenticated:`, `Forbidden:`, `StepUpRequired:` and `Misconfigured:` on every adapter.
- **A failing access check (SC095), behaviour change.** An evaluator that cannot be instantiated
  or throws during a navigation - itself or a policy or resolver it consults - is no longer an
  internal server error: the navigation is denied, the error view for `SecurityException` is
  shown with a reference, and `AccessDenied` with `Misconfigured:<class>` is audited. Failures
  outside the evaluator are unchanged: a subject store that throws while the access context is
  built, in `SessionLifetimeListener` or in `JCustosVersionEnforcerListener` still reaches the
  session's error handler, without `NavigationCheckFailedException` and without a
  `Misconfigured` audit. A `RerouteToError` error type needs a public no-argument
  constructor; one that cannot be instantiated is answered with the generic "Access denied".
  Error views that relied on receiving the evaluator's exception receive a
  `NavigationCheckFailedException`; the exception is in the log under the reference.
- **Logout of the current session (SC099), behaviour change.** The Vaadin session is now closed
  before the HTTP session is invalidated, and `SessionPolicy.onLogout` (`SessionInvalidated`) is
  called last. A failing step no longer stops the others; the first failure still reaches the
  caller, but only after the teardown. Custom `VaadinLogoutGateway` implementations that relied
  on `invalidateHttpSession()` running before `closeVaadinSession()` have to be checked.
- **Calibration profiles (SC036), behaviour change.** `CalibrationProfileStore.load` refuses a
  profile that is a symbolic link, has a second name, belongs to another account, is writable by
  group or others, is larger than 16 KiB or has a non-integer parameter
  (`IllegalStateException`, `calibration/profile-refused`, or `IllegalArgumentException`);
  `save` refuses a symbolic link at the profile path and writes the file `rw-------`. Give an
  existing profile to the service account with `chmod 600` (or `644`); a profile produced under
  an operator account is handed to the service account before the start. Check a loaded profile
  with `CalibrationProfile.requireWithin(...)` before it becomes the defaults of a policy.
- **System-side verification log lines (SC038), behaviour change.** `credential/verification-system-failure`
  is now throttled for every system-side outcome: at most one line a minute per failure type,
  provider id, pepper key id and stored policy version, each with `suppressedSinceLastLine`
  (sheds and an unavailable pepper source: one a second, as before). Log-based alerting that
  counted lines has to sum `suppressedSinceLastLine` or count the audit event
  `CredentialVerificationFailed`.
- **E-mail verification (SC039), new reason and deprecation.** `EmailVerificationRejected.Reason`
  has the new value `ADDRESS_CHANGED`: an exhaustive `switch` over it in own code needs a branch.
  `EmailVerificationService.consume(String)` is deprecated; consume through
  `consume(token, (subject, address) -> ...)` with a check of the account's current address and
  call `revokeAll(subject)` on every address change.
- **Emergency links (SC040), breaking change.** An `EnrolmentLinkRedemption` that redeems
  emergency links needs `.withStepUp(stepUpService)` and either
  `.withRecoveryCodes(recoveryCodeService)` or `.withoutRecoveryCodes()` besides
  `.withEmergencyRevocation(...)` and the change listener; without them an emergency link is
  refused before it is consumed and the log names the missing piece. A redemption now retires
  the account's open recovery codes and removes its step-up assurances; the user creates new
  codes after enrolling the new keys.
- **Emergency store directory (SC041), behaviour change.** `FileEmergencyAccessStore` refuses a
  directory that is a symbolic link, belongs to another user (root excepted) or that group or
  others can write without the sticky bit. Give the data directory to the service account with
  `0700`, `0750` or `0755` and configure its real path; restore backups with owner and mode.
- **Process-wide token store (SC042), behaviour change.** `InMemoryTokenCredentialStore` given to
  `.propagation(p -> p.credentialStore(...))` refuses a `STRICT` start
  (`propagation/store-process-wide`) and is a WARNING in `PRODUCTION`. Use
  `VaadinSessionTokenCredentialStore` for UI-originated calls or `ThreadLocalTokenCredentialStore`
  for REST and standalone; keep the in-memory store to tests in `DEVELOPMENT`.
- **KDF floors (SC043), breaking change.** The shipped minimum maps are raised to OWASP: Argon2id
  `t >= 2` (was 1), scrypt `r >= 8` (was 4), PBKDF2-HMAC-SHA256 `i >= 600000` (was 210 000).
  Own policies that use these maps and set defaults in between fail when they are built
  (`DefaultPasswordHashPolicy`, `DefaultPasswordHashingService`): raise the defaults, or lower the
  minimum deliberately - then `credential/kdf-below-owasp-baseline` is logged at WARN. The rehash
  on sign-in is unchanged; stored hashes between the old and the new floor now raise
  `VERIFICATION_SUCCEEDED_BELOW_MINIMUM` (expect more `credential/verified-below-policy-minimum`
  lines). **Under `rejectBelowMinimumOnVerify(true)` such hashes are refused as wrong passwords
  after the update; those accounts need a password reset** - switch the option off until they
  have signed in once, or reset them. `Pbkdf2ParameterCalibrator` no longer returns fewer than
  600 000 iterations.
- **Blocklist files (SC044), behaviour change.** `LocalBlocklistCompromisedPasswordChecker.fromFile`
  refuses a list writable by group or others, one of another owner, one in a directory group or
  others can write without the sticky bit, and anything that is not a regular file
  (`blocklist/file-rejected`). Restrict the list to `0644` or `0600`, owned by the service user or
  root, in a directory only its owner can write; a read-only mount (Kubernetes ConfigMap) is
  accepted. Whoever loads a file deliberately without these rules reads it in the application and
  passes the lines to `fromLines(...)`.
- **Enrolment links, assurances and session records in the revoking listener (SC045, SC046,
  SC047), new steps.** Add `.enrolmentLinks(enrolmentLinkStore)`, `.stepUp(stepUpService)` and,
  where sessions are checked against the session store, `.sessions(new
  StoreBackedSubjectSessionRegistry(sessionStore))` to every `RevokingCredentialChangeListener`;
  without them the links of a disabled account, the assurances of a changed account and the
  session records stay as before. With `failClosed()` a failing step now fails the change.
- **`WebAuthnCredentialStore` (SC048), breaking change.** The interface has two new abstract
  methods, `removalEpoch()` and `addIfNotRemovedSince(record, epoch)`. A store of the
  application implements them: raise the epoch in every `removeAllFor`, under the same lock as
  the removal, and compare it atomically with the insert; run `WebAuthnCredentialStoreContract`.
  `CeremonyRecord` and `CeremonySpec` have a new last component `removalEpoch` (the old
  constructors remain and pass `0`). Code that switches exhaustively over `CeremonyError` handles
  the new `KeysReset`.
- **Open registrations at the upgrade (SC048), behaviour change.** The stored shape of
  `CeremonyRecord` changed. A registration ceremony that is open while the Eclipse Store storage
  moves from 00.86.00 to 00.87.00 is read with epoch `0` and refused as `webauthn/keys-reset`;
  the holder starts it again. The same happens to a registration that is open across a restart.
  Sign-in ceremonies are not affected.
- **Key reset and recovery codes (SC048), behaviour change.** `resetKeys` now removes the
  assurances before the revocation; a failure of that removal or of the second code retirement
  answers `Unavailable` after the audit and the revocation, and a repeat completes the reset.
  `regenerate` can answer `FreshProofRequired` although the check at its start passed, when a
  reset ran meanwhile.
- **A further key needs a second factor (SC049), behaviour change.** From a session, an account
  that holds a usable key registers another one only after a fresh key, TOTP or recovery-code
  proof; the password alone is answered `webauthn/fresh-proof-required`. Offer the step-up with
  the registered key before the second registration (the Vaadin panel shows its confirm button;
  REST clients call the step-up endpoints). Configure `otherSecondFactors(OtherSecondFactors.totp(
  totpStore))` so that TOTP counts as a held factor. A custom `FreshProofCheck` must implement
  `hasFreshProof(..., Set<ProofMethod> accepted)`, otherwise every further key is refused.
- **`TokenDigestRecord.verifierDigest()` returns a copy (SC050), behaviour change.** The accessor
  now returns a fresh array on every call, like `copyVerifierDigest()`. Code that changed a
  record through the returned array no longer does; `r.verifierDigest() == r.verifierDigest()`
  is `false`.
- **Remember-me audit-sink lines (SC051).** `authentication/remember-me-replay-not-audited` and
  `authentication/remember-me-account-inactive-not-audited` name the exception class of the
  failing sink only; log searches for its message find nothing there. The emergency-change
  audit-failure line starts with `credential/mass-change-audit-failed:`.
- **WebAuthn ceremonies are bound to their origin (SC052), behaviour change.** With several
  configured origins, a ceremony is finished only through a binding of the origin it was started
  with and only with a response signed on that origin; build one `WebAuthnRestHandler` or
  `SecurityKeyCeremonies` per origin. An adapter built with one origin that serves browsers under
  another configured host name now fails with `webauthn/origin-rejected`. The binding digest
  changed: ceremonies open during the upgrade (at most `challengeTtl`, two minutes by default)
  are refused and started again. A `WebAuthnCeremonyStore` of the application that runs
  `WebAuthnCeremonyStoreContract` sees the reversed `bindingIsTheKey`; one that compares the
  digest passes unchanged.
- **Restored sessions (SC097).** With session persistence or replication, configure
  `.sessions(s -> s.storeBacked(...))`; without a store a restored session of a logged-out subject
  ends only at its next checked request on the node that holds it. For 24 hours after a logout
  of all sessions of a subject, a restored session of that subject is ended at its first request
  on this node even when it was signed in after the logout on another node; the user signs in
  again.
- **Refresh-token and remember-me stores of one's own (SC055), breaking.** `RefreshTokenStore`
  (`rotate`, `saveUnlessInvalidated`, `deleteBySubject(tenant, subject, invalidBefore)`) and
  `RememberMeTokenStore` (additionally `markRotated`, `findRotated`) have no defaults any more; a
  store that relied on them no longer compiles. Implement the operations atomically (one
  transaction or one lock with the marking `deleteBySubject`) and run `RefreshTokenStoreContract`
  / `RememberMeTokenStoreContract` against the store. To keep the former, non-atomic behaviour on
  purpose, extend `LegacyRefreshTokenStore` / `LegacyRememberMeTokenStore` instead of implementing
  the interface; the services then log `authentication/legacy-refresh-store-not-atomic`,
  `authentication/legacy-remember-me-store-not-atomic` or
  `authentication/legacy-remember-me-store-no-trail` once per store class, and a `TokenService`
  registered through `.refreshTokens(...)` is reported as `dx/refresh-tokens-store-not-atomic`
  (ERROR in STRICT). A contract test class that opts out with `implementsAtomicRotation()` or
  `implementsRotationTrail()` keeps working. The shipped stores are not affected.
- **TOTP credential stores of one's own (SC056).** `TotpCredentialStore.find` must return a
  record that names exactly the requested tenant and subject; `TotpVerificationService` refuses
  any other record as `Unavailable` and logs `totp/credential-identity-mismatch`. Treat the code
  as an alarm. A contract test class can implement `plantForeignValue(...)` to have
  `foreignValueUnderAnotherKeyIsNotReturned` run against its store.
- **A tenant is required for the security-version snapshot (SC057), behaviour change.**
  `JCustosVersionKey` and `VaadinJCustosVersionContext.record(...)` throw a
  `NullPointerException` for a `null` tenant instead of using `TenantId.DEFAULT`;
  `JCustosVersionEnforcer` treats a snapshot without a tenant as stale, and
  `LoginSessionRotation.afterLogin` refuses the login when `SubjectIdResolver.tenantFor` answers
  `null` (`session/version-tenant-unresolved` in the log). Make `tenantFor` answer
  `TenantId.DEFAULT` in a single-tenant application and the real tenant otherwise; never `null`.
- **Text form of records with session ids (SC058), behaviour change.** `toString()` of
  `LoginSessionRotation.Outcome`, `VaadinJCustosVersionContext.Snapshot`,
  `BackChannelLogoutOutcome.Accepted`, `SessionContext`, `LoginAttemptContext` and
  `LogoutOutcome` prints `SessionRef` references instead of the ids. Code that parsed the text
  form uses the accessors instead - and keeps their values out of logs. A record of one's own in
  the guarded packages with a `sessionId` component needs a written `toString()`.
- **Fail-closed logout (SC059), opt-in.** Nothing changes by default. A caller that must learn
  of a failing `LogoutListener` - an administrator ending all sessions of a compromised account -
  calls `failClosed()` on `SubjectClearingLogoutService` or `VaadinLogoutService` once, when
  wiring, and handles the `IllegalStateException` that follows the complete logout.
- **User-name keys and registration (SC060), behaviour change.** `SubjectKeyCanonicalizer.defaults()`
  removes invisible characters, so a name that differs from another only by such a character
  now maps onto the same key: persisted keys that contain one (throttle state, stored credential
  maps keyed by the canonical name) are no longer found under their old key - an account
  registered with such a character signs in under the visible spelling. Check existing names for
  `Cf` and default-ignorable characters before upgrading. `InMemoryCredentialStore.register`
  refuses names with control, format, private-use, unassigned or other invisible characters
  (every one `defaults()` removes, also variation selectors and Hangul fillers) and mixed-script
  names (`subject-name/...` in the `IllegalArgumentException`); pass
  `SubjectNamePolicy.permissive()` to the new constructor to keep registering them, and apply
  `SubjectNamePolicy.defaults()` in a credential store of one's own.
- **`sameTenant(..)`: the subject-tenant attribute must agree with the resolver (SC062),
  behaviour change.** When your `SubjectIdResolver.tenantFor(..)` answers a real tenant, an
  access attribute `subjectTenantId` that names another tenant is now denied with
  `subject tenant attribute contradicts the resolved subject tenant`. Fill the attribute only
  from a trusted source (user directory, session, verified claim), never from the subdomain, a
  header or the path - those belong into the `ResourceRef`. If a person may act in one of
  several tenants, check the membership yourself and either answer the active tenant of the
  session from `tenantFor(..)`, or keep a resolver that answers `DEFAULT` and pass the checked
  tenant in the attribute; a resolver that knows only the home tenant now refuses every other
  membership.
- **`@SecureRoute` honours wildcards and the role hierarchy (SC063), behaviour change.**
  `@SecureRoute(roles = ...)` admits a role implied under the registered `RoleHierarchy`, and
  `@SecureRoute(permissions = ...)` a terminal wildcard such as `admin:*` - as `@RequiresRole`,
  `@RequiresPermission` and `JCustosEnforcer` always did. If you relied on the exact comparison,
  for example to keep a `SUPER_ADMIN` away from a `roles = "ADMIN"` route, review the role and
  permission grants or guard the route with a policy using `SubjectPredicates.hasRoleExactly`.
- **A failing policy is a refusal (SC064), behaviour change.** A policy or a name-only
  `PolicyRegistry` that throws during the evaluation no longer propagates the exception: the
  request is refused with `policy-evaluation-failed` and audited as `Denied`. An application
  registry whose `resolveAttributes` throws or answers `null` refuses the request with
  `resource-not-found`, even when it reports no resolver for the tenant. A resolver that means
  "unknown" - or rejects an id it cannot parse - returns `Optional.empty()` instead of throwing.
- **Audit and notification failure lines (SC065), behaviour change for log evaluations.**
  `events/audit-sink-failed` no longer carries the exception message, and it, the
  `audit/sink-failure` line of `CredentialAuditPublisher` and of the account lifecycle services
  and the new `accountlifecycle/notification-failed` line (which replaces "notification sender
  failed during ... dispatch" with a stack trace) appear at most once a minute with the number of
  failures so far. The exception message and the stack trace of a failing audit service or
  notification sender are no longer logged at any level: diagnose such a failure in the store,
  service or sender itself, and keep values out of its exception messages.
- **`EmergencyAccessRejected` and `EmergencyAccessRejectedEvent` have two more components
  (SC066).** The constructors in use keep compiling. Code that deconstructs the records by
  position (`case EmergencyAccessRejected(var t, var s, var r, var ref, var n, var tenant)`)
  adds `host` and `requestedAccount`. Audit lines, SIEM rules and checks of the Enterprise chain
  see the new fields `host` and `requestedAccount` on refusals of the host command;
  `requestedAccount` is the operator's claim, not a resolved account. A refusal that 00.86.00
  stored in the Eclipse Store audit store loads unchanged, with `tenant`, `host` and
  `requestedAccount` `null`; no migration step is needed.
- **A mapped `LoginSucceeded` has no session (SC068).** `AuditEventMapper` passes `null`
  instead of `unknown` as `sessionId`; code that expected the placeholder checks for `null`.
- **`@Secured` with `@PropagateToken` on one class (SC069), build break.** Such a class fails
  the build with `propagation/secured-target`, and `<Type>Propagating` is no longer generated for
  it. Code that instantiated that wrapper ran every restricted method unguarded: put
  `@PropagateToken` on an interface the class implements and use
  `PropagatingProxy.wrap(Iface.class, new XSecured())`, or drop `@Secured` if the class really is
  public. The proxy calls the strategy before the guard refuses a caller.
- **Auth0 roles namespace (SC070), deprecation and behaviour change.** `Auth0Profile.INSTANCE` and
  `DEFAULT_NAMESPACE` are deprecated for removal; build the profile with
  `Auth0Profile.forNamespace(URI.create("https://<your-app>/roles"))` and change the Auth0 Action
  that writes `https://jsentinel.eu/roles` to the new claim in the same step - otherwise the
  application sees no roles after the switch (fail closed). Let the Action check
  `event.client.client_id`. `new Auth0Profile(String)` now throws `IllegalArgumentException` for a
  namespace that is not an absolute `https` URL or lies under `jsentinel.eu`, `auth0.com`,
  `webtask.io` or `webtask.run`.
- **Request objects (SC071).** `AuthorizationRequestSigner.sign` refuses parameters named `request`
  or `request_uri`; remove them from the map - they belong beside the request object, not in it.
- **GitHub Enterprise Server (SC072), migration for servers wired with `INSTANCE`.** Use
  `GitHubProfile.forHost("<host>")` for each Enterprise Server; github.com keeps `INSTANCE` and its
  subject ids. Subjects of a server that was wired with `INSTANCE` change from `github#<id>` to
  `github@<host>#<id>`: re-key role assignments, subject stores, session and audit references once.
  Where two instances already ran with `INSTANCE`, their merged entries cannot be split
  automatically - check them against the login source. A placeholder id token passed to the
  mapper must carry no `iss` or the instance's own; another one is now refused.
- **Introspection cache (SC073).** Inactive introspection results are cached for at most
  30 seconds instead of 60 and in a map of their own; a waiting caller of a concurrent look-up
  receives the leader's result, including an endpoint error. No code change is needed.
- **OIDC session registry (SC074).** `InMemorySessionRegistry.register(...)` throws
  `IllegalStateException` (`oidc/session-registry-capacity-exceeded`) when the registry is full
  instead of evicting another subject's session, and a subject keeps at most 64 sessions - its
  65th displaces its own oldest. Register through `tryRegister(...)` and handle the refusal (end
  the new session); a displaced session id is returned so that its HTTP session can be ended.
  **Call `unregister(sessionId)` whenever a session ends** (logout, timeout, invalidation):
  entries leave the registry only through `terminate` and `unregister`, and the old eviction no
  longer clears dead sessions, so a registry without a session-end hook fills up and then
  refuses every new login until restart. Vaadin applications wire `VaadinSessionRegistryCleanup`;
  servlet applications without Vaadin use an `HttpSessionListener` whose `sessionDestroyed`
  calls `unregister`; REST services call it where their own session store deletes or expires a
  session. The bound is deliberately fail-closed and trades availability for reachable logout:
  with the defaults about 1 563 accounts at 64 sessions each fill the registry and block all
  further logins - size `maxSessions` above the peak of concurrent sessions, lower
  `maxSessionsPerSubject` where needed and alert on `oidc/session-registry-capacity-exceeded`
  (see `docs/dx/5-minute-setup-oidc.md`).
  Projects rendered from the `jcustos-vaadin-oidc-hardening` skill re-render
  `VaadinBackChannelSessionRegistry`: its static `register(..., WrappedSession)` now returns a
  `Result`. Own `SessionRegistry` implementations compile unchanged.
- **Token-exchange cache (SC075).** No code change is needed; an own `TokenExchangeCache` must be
  thread-safe.
- **Token type of minted tokens (SC077).** A token server that returns a `token_type` other than
  `Bearer`, or an `issued_token_type` other than an access token or a JWT, now makes the
  propagation fail instead of forwarding that token; so does a type field that is `null` or no
  string, and an issued JWT without `token_type: Bearer`; a server that rejects the added
  `requested_token_type` parameter must accept it (RFC 8693). `JsonResponse` is removed: use
  `BoundedJson.parseObject`, `BoundedJson.string` and `BoundedJson.integer`.
- **JwtSigner and JwtValidatorFactory providers (SC076).** With two `JwtSigner` providers on the
  class path `private_key_jwt` fails with `oauth2/jwt-signer-ambiguous`, and two
  `JwtValidatorFactory` implementations end the `.jwt(j -> j.jwksUri(...))` bootstrap with the
  ERROR `jwt/factory-ambiguous`; remove all but one. A broken registration is reported as
  `oauth2/jwt-signer-unloadable` instead of a linkage error.
- **Unannotated gateway methods (SC078).** A method without `@PropagateToken` no longer sees the
  header of an enclosing annotated call of another gateway. Annotate a method that must send a
  token; delegation through `this` within a generated `<Type>Propagating` keeps working.
  Recompile consumers of the annotation processor.
- **REST drift check in the filters (SC079, decision SC079-D1), behaviour change.** With a
  registered `JCustosVersionStore` and a resolver that supplies `resolveJCustosVersionContext`,
  `RestAuthorizationFilter` and `RestAuthenticationFilter` answer a drifted session with `401`
  and `WWW-Authenticate: SessionStale` themselves; a chain without `RestJCustosVersionFilter`
  no longer serves it. Clients must sign in again after a role change, as with the version
  filter. The filter in front stays optional; it removes nothing.
- **A drifted session loses its assurance (SC083).** After a `SessionStale` refusal a step-up
  is needed again on the new session.
- **`rest/session-revocation-inert` is an ERROR in PRODUCTION and STRICT (SC081), behaviour
  change.** A `.storeBacked(...)` configuration with a resolver that keeps the default
  `resolveSessionId` - every lambda resolver - no longer starts in STRICT. Override
  `resolveSessionId` in a resolver class, or drop `.storeBacked(...)`.
- **Refusals by exception are audited (SC082).** A REST or Vaadin request refused because a
  restriction could not be resolved or evaluated, or a resolver threw, now leaves `AccessDenied`
  with `Misconfigured:<exception class>`; the exception still reaches the caller. SIEM rules
  counting `AccessDenied` see these events. A cross-origin request to a misconfigured REST
  handler is answered by an installed `RestOriginGuard` with `403` before the restriction is
  resolved.
- **`REVOKED` records are kept until the absolute lifetime ends (SC080), behaviour change.**
  `SweepingSessionStore` keeps a revoked record for at least
  `max(revocation + retention, login + absolute lifetime)`; a store with a short retention holds
  more records than before. Pass the clock of the store and policy to
  `TotpRestHandler.builder().clock(...)` and `WebAuthnRestHandler.builder(...).clock(...)` when it
  is not the system clock. Revoke with `record.revokedAt(now)`, never with
  `withStatus(SessionStatus.REVOKED)`.
- **The strict REST revocation mode refuses while the session store is down (SC084, decision
  SC084-D1), behaviour change.** With `RestSessionRevocation.requireRecord(true)` a
  `SessionStore` that throws now refuses every request that carries a session id - `401`, reason
  `session-store-unavailable`, audit `SessionInvalidated(StoreUnavailable)` - instead of serving
  it without the revocation check. A deployment that prefers availability over a reliable
  revocation during an outage sets `RestSessionRevocation.onStoreFailure(StoreFailurePolicy.PROCEED)`.
  The default mode (`requireRecord(false)`) and `VaadinSessionRevocation` keep `PROCEED`; choose
  `onStoreFailure(StoreFailurePolicy.REFUSE)` there for several nodes. SIEM rules on
  `SessionInvalidated` see the new reason.
