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
- **New audit event `BootstrapStateReset` (ER38), source change.** `AuditEvent` permits one more
  record. An exhaustive `switch` over `AuditEvent` without a `default` branch needs a case for
  `BootstrapStateReset`; the event carries no subject.
