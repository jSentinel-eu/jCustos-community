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
| `PasswordInputValidator` (CWE-521, PWLEN-D1, option a) | The same correction for password change (`PasswordChangeService`), password reset (`PasswordResetService`) and `ContextAwarePasswordValidator`: `PasswordInputPolicy.minLengthChars` is compared with the number of code points, so four emoji no longer meet the default minimum of 8. `maxLengthChars` stays counted in UTF-16 code units; it bounds the work of normalisation and key derivation (CWE-400), and in code units it is the stricter bound. |
| `PasswordPolicy.minLength()` | The Javadoc states that the hint is a number of code points, and that client-side checks counting UTF-16 code units (HTML `minlength`, Vaadin `PasswordField.setMinLength`) may accept a password the server rejects. |
| Unicode normalisation (PWLEN-D2, option a) | Not part of this change: passwords are still counted and hashed as entered, on the bootstrap path as on change and reset. Normalising them (NFC/NFKC) before counting and hashing would change the input of existing hashes and is left to a separate item. |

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
| `AbstractJCustosBootstrap.installAtomically(Supplier)` / `captureAdapterState()` (internal) | The shared rollback template and the hook through which an adapter adds its own holders. The REST bootstrap uses it; the Vaadin and standalone bootstraps do not yet (SBK222, SBK237, SBK246). |
| Tests | `RestStrictInstallRollbackTest` (`jCustos-dx-rest`) runs real bootstraps: a refused `STRICT` start with mapper, CORS, OpenAPI metadata, origin guard, session store, session policy and deny-by-default configured restores every holder to its prior value; a conflicting CORS configuration is refused with `JCustosBootstrapException` in every mode and changes nothing; an equal one is no conflict; a green `STRICT` start still publishes everything. `InstallAtomicallyTest` (`jCustos-dx`) covers the template over the shared configuration pass, including a failing restore. `JCustosResetAllGuardTest` gains three snapshot tests. |

### Optional services, resource resolvers and discovery documents keep their failure contracts (ER32, decision ER32-D1)

| Area | Change |
|---|---|
| DX bootstraps (`RestSecurity`, `VaadinSecurity`, `StandaloneSecurity`; CWE-703, CWE-755, CWE-778, CWE-613) | An optional service registered more than once through `META-INF/services` and not configured explicitly refuses the start in every mode with `JCustosBootstrapException` and the ERROR `ambiguous-<concern>` - `ambiguous-audit-service`, `ambiguous-login-attempt-policy`, `ambiguous-session-policy`, `ambiguous-password-hasher`, `ambiguous-credential-hashing-service`, `ambiguous-client-address-resolver`, `ambiguous-logout-service`, `ambiguous-policy-registry`, `ambiguous-resource-resolver-registry`, `ambiguous-role-hierarchy`, `ambiguous-subject-id-resolver`, `ambiguous-version-store` (ER32-D1, option c, like `cors/conflicting-configuration`). The finding names the registered implementations, and the configuration pass finishes first, so every ambiguity is listed at once. Until now part of these registrations already refused the start in every mode, but with the raw `IllegalStateException` of the resolver out of `install()`: the login-throttle and logout checks (`bruteforce/noop-policy`, `logout/missing-service`) threw for an ambiguous `LoginAttemptPolicy` or `LogoutService`, the audit configuration for several `JCustosAuditService`s, and depending on the configuration `.policies(...)` for several `PolicyRegistry`s, `.securityKeys(...)` for several `RoleHierarchy`s, `.sessions(s -> s.securityVersion(...))` for several `SubjectIdResolver`s and a composed session policy for several audit services. The remaining registrations let the application start, and the accessor threw only at the first audit event, login or request. A service set through the bootstrap or `JCustosServiceResolver` still wins over the registrations and is not reported. The REST bootstrap rolls the refused start back (ER46); the Vaadin and standalone bootstraps leave what the configuration pass published, as for every other refused start. |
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
| Stage `consumer` of `scripts/gate.sh`, `scripts/consumer-probe.py` (new) | Installs `jCustos-bom`, the parent and `jCustos-core` into a throw-away local repository and resolves a consumer that imports the BOM with the Maven wrapper and with Maven 3.9 (`JCUSTOS_MAVEN3`, or `mvn` on the PATH). It fails when the BOM manages a third-party artefact, imports another BOM or has a parent, when the published parent names a repository other than Maven Central and `repo.jsentinel.eu` or enables snapshots, when the consumer does not resolve, or when a Jackson version below the floors of `ban-vulnerable-jackson` arrives. Pre-releases and versions that the two Maven generations resolve differently are reported as WARN. The first run reports one: with Maven 3.9 a consumer of `jCustos-core` receives `org.slf4j:slf4j-simple:2.1.0-alpha1` (Maven 4: 2.0.17) at compile scope, through `com.svenruppert:core`; to be settled in a follow-up item. |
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
| Not part of this change (ER35-D1, option b) | `PermissionGuard`, `SecuredVisibility`, `SecureRouteEvaluator` and `SubjectPredicates` still compare exactly; they are handled by their own items (SL023, SL025, SC063). |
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

## Upgrading

Raise the jCustos modules to 00.87.00 and resolve from `repo.jsentinel.eu/releases` first. Before
deploying, check:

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
