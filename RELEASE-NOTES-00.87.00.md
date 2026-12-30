# jCustos V00.87.00 — Identity and sessions

**Theme:** the security debt of the earlier analyses is paid off. Every entry under "What's new in
detail" closes a finding or a legacy item - new API appears only where a fix needs it -, nearly all
of them by failing closed where the code used to fail open, guess or stay silent. The identity and session layers carry the largest
share: sign-in, credentials and their changes, tenants, session stores and registries, logout and
the audit records of all of them.

1. **Legacy items of the security hardening** (ER32–ER60, SA42, SA44, SA44-F, SA45, PWLEN, WA-CAP,
   the SB65 carry-over; decision AL-D1): policy combinators, login-attempt windows, the bootstrap
   state, audit failures, the process-global Vaadin holders, a transactional REST bootstrap, typed
   secrets in the OIDC clients, the release key, the security policy, the static analysis and the CI
   workflows.
2. **SC001–SC186**, the findings of the review areas the analysis of 2 December 2026 had left out
   (one high, 33 medium, 152 low; decision AL-D3): above all tenant boundaries, the second factor in
   the Vaadin sign-in, credential changes that end every session, token, step-up and pending sign-in,
   the emergency access and the release tooling.
3. **SL001–SL221**, the 221 confirmed low findings of that analysis, bundled per module (decision
   AL-D2): bounded stores and registries, audit lines without secrets or raw input, contracts that
   race and restart the store, and demos and skill templates that start safely.
4. **Release close**: the standards pass SP01–SP10, the exit review with the fixes RF01–RF15 and the
   mutation pass with the tests PIT87.1–PIT87.3 (see "Release gates" and "Mutation coverage").

**Compatibility.** No security check or default was relaxed. Many changes alter behaviour, and some
break source compatibility where an SPI method lost its default, a record or a sealed hierarchy grew,
or a store contract became stricter; each is marked *behaviour change* or *breaking* under
"Upgrading", with what to do.

Community and enterprise are released together as 00.87.00. The release appears on
`repo.jsentinel.eu` on the day it is made and reaches Maven Central only with a later monthly
deploy.

## Headline change

Before 00.87.00 a number of paths answered a doubtful case in the user's favour: a full store
forgot someone else's record, a failing resolver or audit sink went unnoticed, a session or token
outlived the credential that created it, an administrator reached into another tenant. They now
refuse, report or end. The changes most likely to be noticed after the upgrade:

- **Passwords**: the default policy follows ASVS level 1 with a minimum of 12 code points (SL047);
  passwords are normalised with NFKC before they are measured, hashed and verified (SL045); a new
  password the algorithm cannot hash is refused before any KDF run (SL032, RF04); the shipped KDF
  floors follow OWASP (SC043).
- **Tenants**: session management, lockout administration, credential-change revocation, two-factor
  counters and the multi-factor audit records stay within the tenant they act in (SC002, SC008,
  SC011, SC013, SC019, SC022, SL055).
- **Sessions**: the in-memory session store and registry are bounded, with a quota per account
  (SL053, SC110, RF07, RF08); a credential change ends API keys, step-up assurances, pending REST
  sign-ins and the session records (SC007, SC016, SC046, SC047); a standalone logout reaches every
  thread and the tasks queued before it (SL179, RF10); a logout whose listener failed is audited as
  `LogoutIncomplete` (SL057).
- **Abuse limits**: services that cannot pause refuse a delayed request, and the shipped limits for
  links, recovery codes and password changes are lower (SC183).
- **APIs**: `RestResponse.header` is abstract (ER48), `TokenResponse.refreshToken()` is an
  `Optional<SecretValue>` (ER54), the attempt operations of `LoginAttemptStore` and the atomic
  operations of the sequence store have no default (SL014, ER60), `PasswordPolicyResult` is sealed
  (ER40) and `PasswordResetConsumeResult.Succeeded` names the account (SL043).
- **Release tooling**: the registry release is built from the tag (SC159), and the check after the
  upload binds coordinates and bytes to the files Maven deployed (SC168, RF01).

Each of them is described with its migration note under "Upgrading".

## What's new in detail

The per-item detail of this release - every legacy item, SC finding and SL finding with what changed,
its tests and its references - is in [RELEASE-NOTES-00.87.00-DETAILS.md](RELEASE-NOTES-00.87.00-DETAILS.md).
It is kept apart because the full text exceeds the 1 MiB limit per tracked file of
`scripts/secret-scan.py` (SA45).

## Known limitations

Limits that this release documents rather than removes; each is described in its entry in
[RELEASE-NOTES-00.87.00-DETAILS.md](RELEASE-NOTES-00.87.00-DETAILS.md).

- **Session state across nodes.** The session attributes of jCustos (version snapshot and others)
  are not serialisable (ER42-D2), and a session with a signed-in user who holds a backend token is
  not either (SC184): keep session persistence and replication off, or use sticky sessions. The
  memory of incomplete logouts (SL057) and the single-flight coalescing of concurrent refreshes
  (ER52) hold within one JVM only.
- **Queued tasks after a logout** (RF10). The check relies on the logout epoch of the default
  `ThreadLocalSubjectStore`; with `perThreadLogout()` or a thread-confined store of one's own, a task
  queued before a logout still runs as the logged-out user.
- **Directories above trusted files.** `CalibrationProfileStore` does not judge the directory of a
  profile (RF06-D1), and the bootstrap token directory is checked but not pinned with a
  `SecureDirectoryStream`; the directories above it are not checked (SC067).
- **One tenant per credential layer** (SC181). The metrics SPI and the tenant resolvers of the
  credential pipeline are documented as unwired (SL117).
- **Demo gaps** (SL106-F1). `demo-jcustos-vaadin-rest-client` relies on the sweep alone to end the
  session record, and the undo of a login without a record is not tested at run time in the two
  in-memory demos.

## Decisions

Decided by the maintainer:

| Item | Question | Decided option |
|---|---|---|
| AL-D1 (`3346b65b`) | How, in which version and with which scope are the legacy items of the security hardening worked off? | (b) As a workflow, as for 00.84.30, in the 00.87.00 window, including the remainder of the analysis of 2 December 2026 that had never been reviewed |
| AL-D2 (`62eca2ed`) | How are the 221 confirmed low findings SL001–SL221 implemented? | (a) Bundled per module, all in 00.87.00 |
| AL-D3 (`fb470321`) | How are the 186 SC findings of the missing reviews implemented? | (a) Bundled and risk first: SC001 and the 33 medium findings before the SL bundles, the 152 low ones after them, all in 00.87.00 |

Still open for the maintainer: the following decision items are `proposed` in the tracker. Each was
implemented with the option shown, which is the recommended one unless the row says otherwise; the
maintainer confirms it or decides differently:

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
| RF02-D1 (`02b28b2b`) | Does `RestTokenCredentialFilter` bind a three- or five-part opaque token whose segments are not canonical base64url? | (b) Yes, unless its first segment is a JOSE header: a bit variant of a real token is not bound, an opaque token such as PASETO `v4.local` is bound as before |
| RF04-D1 (`5ac85d2b`) | Which violation does a new password with an unpaired surrogate carry, and does its refusal depend on `rejectControlCharacters`? | (a) The existing `CONTAINS_CONTROL_CHARACTER`, whatever `rejectControlCharacters` says; no new constant |
| RF07-D1 (`8a1e77e8`) | How does `InMemorySubjectSessionRegistry` report a registration refused at the total bound? | (a) `register` throws `IllegalStateException` with `session-registry-capacity-exceeded`; no `tryRegister` on the interface in this release |
| RF06-D1 (`0272ad49`) | Does `CalibrationProfileStore.save` refuse a parent directory that group or others may write without sticky bit? | (a) No directory rule in this release; the limit is documented, and a shared directory check belongs to merging the file rules (SC036-D1) |
| RF10-D1 (`ba0fb385`) | How does a task wrapped with `SubjectBinding.wrap` (or submitted through the dx propagation wrapper) behave when the user logged out before it runs? | (a) It runs anonymously for the subject type, with an empty per-thread token slot, and each such run is logged; no new exception on the worker |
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
| SC101-D1 (`3a2ae299`) | Which gate class has `jwt/audience-is-client-id`? | (b) UNSAFE: a WARNING, an ERROR in STRICT (recommended, proposed) |
| SC101-D2 (`a9f5ee50`) | Does `.tokenType("JWT")` suppress `jwt/audience-is-client-id`? | (a) No; the generic type `JWT` counts as unset, since ID tokens carry it as well (recommended, proposed) |
| SC104-D1 (`29b9a55d`) | How does the consume pipeline take back a commit that a high-water mark left unchanged or moved on a scope with a value, when `compareAndAdvance` may no longer lower? | (a) A new SPI method `compareAndSetBack` with a non-writing default `false`, implemented atomically by the shipped stores; the pipeline commits the high-water mark and takes back only what it moved (recommended, proposed) |
| SC109-D1 (`6a34fecc`) | How are the retired recovery codes of an account and the frequency of new generations bounded? | (a) The recovery-code view keeps one retired generation per account, the other purposes are unchanged; a new attempt type `RECOVERY_CODE_GENERATION` with 3 (delay) / 6 (block) per user name and hour, opted in with `withAbuseDetection` (recommended, proposed) |
| SC110-D1 (`0b653636`) | Where does the bounded session store take the absolute lifetime from that ends the retention of a revocation? | (a) From the registered session policy at runtime, with five minutes of grace and the 30 days as a fallback; a quota of 64 records per account (recommended, proposed) |
| SC079-D1 (`184fd7c6`) | Where is the security-version drift of a REST session checked when no `RestJCustosVersionFilter` is in the chain? | (c) In `RestAuthorizationFilter` and `RestAuthenticationFilter` themselves, after revocation and lifetime; the version filter stays optional (recommended, proposed) |
| SC157-D1 (`a04266c2`) | How is the Maven distribution the wrapper has already unpacked secured for a release build? | (a) The wrapper downloads it afresh into a private directory and checks it against `distributionSha256Sum` (recommended, proposed) |
| SC157-D2 (`81f7e0b8`) | How is Maven's user configuration below `~/.m2` kept away from the release build? | (a) A release is refused while `extensions.xml`, `maven-user.properties`, `maven.properties`, `maven-system.properties` or `toolchains.xml` exists there, in `HOME` and in `user.home` of the JDK (recommended, proposed) |
| SC158-D1 (`c7e9bb2d`) | How do the signing community release runs treat a fingerprint from `JCUSTOS_RELEASE_KEY_FINGERPRINT`? | (a) Refused, in a dry run as well; only `--verify-published` accepts it, with a warning (recommended, proposed) |
| SC159-D1 (`2b300549`) | Does a single build of the release tag feed both `repo.jsentinel.eu` and Maven Central? | (a) No: two isolated builds of the exported tag, compared with `--verify-published --compare` (recommended, proposed) |
| SC163-D1 (`742359a6`) | How is the npm build of the six Vaadin demos secured (SA43 step 2)? | (a) Committed lockfiles, `ciBuild`, a pinned Node.js and a binding gate stage; prepared in this release, the lockfiles follow (recommended, proposed) |
| SC167-D1 (`26ddac64`) | Is the Maven wrapper of the umbrella directory removed or aligned with the editions? | (b) Aligned: wrapper 3.3.4 with the same `distributionUrl` and `distributionSha256Sum`, checked by the gate (recommended, proposed) |
| SC113-D1 (`693af007`) | How do the reference user directories treat spellings of an account name? | (a) One account per canonical name, as the login throttle counts it; the registered spelling is kept, a storage with colliding accounts refuses the start |
| SC170-D1 (`8ffb470a`) | Is `CompromisedPasswordPolicy.checkOnLogin` implemented or marked as without effect? | (b) Marked: deprecated for removal with the WARN `credential/compromised-check-on-login-not-supported` (delivered by SL035); ASVS 2.1.7 is ❌ in the mapping and a gap |
| SC170-D2 (`712de89c`) | How does jCustos offer the length bounds of ASVS 2.1.1/2.1.2? | (a) An additional preset, `PasswordInputPolicy.asvsWithUpperBound()` (12..128); `defaults()` keeps 1024 (its minimum of 12 came with SL047) |
| SC170-D3 (`ef567289`) | Do the mappings keep ASVS 4.0.3 or move to ASVS 5.0? | (a) Keep 4.0.3 and re-derive the rows from its text |
| SC170-D4 (`9495edc2`) | Is the Unicode normalisation wired or the documentation corrected? | Wired by SL045 (NFKC before hashing and verifying); the mappings state that |
| SC171-D1 (`c46ab18d`) | Does the DX bootstrap report a pipeline without a pepper? | (a) Yes, `credentials/no-pepper` as PRODUCTION_NOTICE; an explicit `NoOpPepperService` stays silent |
| SC176-D1 (`d3972714`) | How does the JWKS fetch of the DX bootstrap keep to TLS 1.3 in the FIPS profile? | (b) `FIPS_140_3` sets `JwtValidatorSpec.tls13Only`, and the factory builds the JWKS client from `Tls13HttpClients`; an injectable `HttpClient` in the bootstrap is left for later (recommended, proposed) |
| SC178-D1 (`2c29c3ac`) | Do the credential audit events gain the pepper key id? | (a) No; the rotation is measured by the stock scan `PepperKeyUsageScan`, the events and the promise of `CredentialVerificationSucceeded` stay as they are (recommended, proposed) |
| SC181-D1 (`ff130ea8`) | Does the credential layer gain a tenant, or is its single-tenant scope documented? | (a) Document it: the credential layer serves one tenant per instance; a tenant in its keys stays a later decision (recommended, proposed) |
| SC182-D1 (`678ed2e6`) | Do the playbooks rely on `AbusePatternMonitor`, or does jCustos wire it with an audit event of its own? | (a) Correct the playbooks and the matrix: the monitor is a building block the integrator wires (recommended, proposed) |
| SC183-D1 (`e577185d`) | What do the services with `withAbuseDetection(...)` do with `AbuseDecision.Delay`, which they cannot apply? | (a) Refuse the delayed request like a blocked one and count it as a failure (recommended, proposed) |
| SC183-D2 (`a2b8c97d`) | Does `PasswordChangeService` refuse a delay as well? | (a) Yes, like the reset and verification services: `VerificationUnavailable`, audited `THROTTLED`, counted as a failure (recommended, proposed) |
| SC184-D1 (`c41f16a0`) | What happens to a pending second-factor login when the Vaadin session is serialised? | (a) Subject and backend token are `transient`; a pending login read back is dropped and the user signs in again (recommended, proposed) |
| SC065-D1 (`d4e900dc`) | Which code do the failure lines of the audit publication in `PasswordResetService` and `EmailVerificationService` carry? | The shared `audit/sink-failure` of `SafeAuditPublisher`, not a code of their own (`accountlifecycle/audit-failed`), so that a failed audit publication is reported one way (ER33-D1) |
| SC066-D1 (`d667a120`) | Where do `host` and `requestedAccount` stand in the audit fields of `EmergencyAccessRejected`, and what is recorded for an account name shaped like a PUK? | Both before `tenant`, which stays the last field, absent values left out; a PUK-shaped name is recorded as `<puk-shaped>` |
| SC067-D1 (`eb1620d7`) | Is the directory rule delivered with SL004 enough for `FileBootstrapTokenStore`, or is the directory pinned with a `SecureDirectoryStream` as well? | The rule of SL004 stays; no `SecureDirectoryStream`, the residual is documented in the class Javadoc |
| SL106-D1 (`4e189a56`) | How is the undo of a login without a session record tested in the in-memory demos `demo-jcustos-vaadin` and `demo-jcustos-vaadin-rest-client`? | (b) No store seam in reference code meant to be copied; tested at run time in the three demos whose store can fail, the gap carried over as SL106-F1 |
| SL107-D1 (`7c533a89`) | How do the Vaadin skill demos end the session record at sign-out and session end? | Sign-out and session end delete the `ACTIVE` record instead of marking it `REVOKED`; the library-side end in `VaadinLogoutService` (option c) is not part of this release |
| SP-D1 (`b6a82530`) | Are private helper methods that return `null` for success and a text for the reason of a failure moved to `Result` in 00.87.00 already? | No; they are moved to `Result` in 00.88.00, the standards pass of 00.87.00 leaves them as they are |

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
- **`findByEnvelopeId` answers any origin (RF13), nothing to do.** With replay marks scoped per
  tenant and producer, two origins may store envelopes with the same id;
  `JCustosEventEnvelopeStore.findByEnvelopeId(EventEnvelopeId)` answers the oldest one held,
  whatever its tenant. A view per tenant uses the new overload with `TenantId` and
  `EventProducerId`. A custom envelope store inherits a default for it that pages through
  `findAfter`; override it when the store has an index.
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
  the restart and second-node checks run. Since RF12 the same checks run over `markSeen`,
  `hasSeen` and `forget` with tenant and producer: a store that overrides them keeps them atomic
  and durable as well.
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
- **`AbusePatternMonitor` counts spraying and stuffing clients per address bucket (RF05),
  behaviour and source change.** An IPv6 client is counted per /64 by default, as by the address
  throttles, so rotating sources within one prefix no longer hides spraying, and several hosts of
  one /64 behind a stuffing run count as one client. Set `Config.withClientIpv6PrefixLength(int)`
  to the `ipv6PrefixLength` of your `LoginAttemptLimits.AddressLimit`; `128` counts every IPv6
  address exactly, as before (two spellings of one address are still one client). `Config` takes
  eleven components; the previous constructors remain. Code that deconstructs it in a record
  pattern adds `clientIpv6PrefixLength`.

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
  scope at its new value (no `compareAndClear`). Implement both atomically - together with
  `compareAndSetBack` (SC104, below) for a scope that had a value - and run the testkit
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
  that caught `BcryptInputTooLongException` and its siblings around the services can drop that.
  Since RF04 a new password with an unpaired surrogate is `NewPasswordRejected(CONTAINS_CONTROL_CHARACTER)`
  under every algorithm and every input policy, and `Argon2idPasswordHashProvider.hash` refuses it
  with `Argon2idUnpairedSurrogateException` instead of `IllegalStateException`: code that caught
  `IllegalStateException` around a direct `hash` call catches `PasswordNotRepresentableException`
  instead (a `catch (RuntimeException e)` still works). A custom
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
  passes a larger bound to the new constructor. Since RF07 a registration beyond its total bound
  throws `IllegalStateException` with `session-registry-capacity-exceeded` instead of forgetting
  the registration of another account: an application that fills the registry itself calls
  `unregister` whenever a session ends and sizes `maxEntries` above its peak of concurrent
  sessions. Since RF08 `InMemorySessionStore` also holds at most 64 records per account (tenant
  and subject; `InMemorySessionStore(int, int, Clock)` sets another quota): the 65th concurrent
  session of an account ends that account's oldest one, and an account whose records are
  revocations within their retention is refused a new session with `IllegalStateException`
  `sessions/in-memory-store-subject-quota-exceeded`. A test or application that keeps more
  than 64 records of one subject in the store passes a larger quota. Watch
  `sessions/in-memory-store-evicted`, `session-registry/evicted` and
  `session-registry-capacity-exceeded`.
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
  Since RF02 a segment must also be canonical base64url: no length of 1 modulo 4 and no set
  unused bit in its last character; a token issued by a conforming library is not affected.
  `RestTokenCredentialFilter` no longer binds such a value: a handler behind it sees an empty
  credential slot and propagates nothing (SL189-D1). A value of base64url characters whose
  segments are not canonical but whose first segment is no JOSE header (PASETO `v4.local.…`) is
  still bound as an opaque token (RF02-D1). An opaque access token that happens to have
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
  build with `-Werror` fails until then. `protected` constructors still let code in the same
  package and anonymous subclasses create the unguarded class (RF11): keep `@Secured` classes in a
  package without other callers, or refuse other instances in the constructor.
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
- **A task wrapped before a logout runs anonymously (RF10), behaviour change.** A task made by
  `SubjectBinding.wrap(...)` or submitted through `StandaloneThreadPropagationContext.wrap(...)`
  that runs only after the user's logout - it waited in the executor's queue - no longer runs as the
  logged-out user; it runs without the subject and its checks are refused (WARN
  `standalone/subject-binding-after-logout` / `standalone/thread-propagation-after-logout`). Wrap or
  submit such work again after the next login. The public signatures are unchanged. The check
  covers the default `ThreadLocalSubjectStore` only: an application on
  `ThreadLocalSubjectStore.perThreadLogout()` or a custom thread-confined store cancels or
  re-checks queued work on a logout itself.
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
  `save` refuses a symbolic link at the profile path and writes the file `rw-------`; since RF06
  it also refuses when another entry is put at the temporary name or the profile path during the
  write. Give an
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
- **A `JwtValidatorFactory` registration that cannot be loaded is an ERROR (SC100), behaviour
  change.** A `META-INF/services/eu.jsentinel.jcustos.jwt.api.JwtValidatorFactory` entry whose
  class is missing, whose constructor throws or whose superclass or library classes are missing
  now stops the bootstrap with `jwt/factory-unloadable` in every mode instead of a
  `ServiceConfigurationError` or `NoClassDefFoundError`; no validator is installed. Keep the
  JOSE library of `jCustos-jwt` on the class path. Remove the stale entry (a shaded jar often keeps one of a relocated library). Code
  that compares `JCustosRuntime.services()` with a fixed list sees one more entry,
  `JwtValidatorFactory`, when `.jwt(...)` uses the JWKS path.
- **New JWT findings, changed remedy (SC101, decision SC101-D1).** Every `.jwt(...)` without
  `.tokenType(...)` now reports the INFO `jwt/token-type-unset`; tests or monitoring that expect
  no finding for such a configuration see it. An audience equal to the client id of `.oidc(...)`
  or `.oauth2(...)` without `.tokenType(...)` is the WARNING `jwt/audience-is-client-id`, and
  **no longer starts in STRICT**: set the audience to the API's resource identifier, or add
  `.tokenType("at+jwt")` when the IdP marks its access tokens so. A `.tokenType("JWT")` counts as
  unset (decision SC101-D2): ID tokens carry that type as well, so it no longer silences either
  finding. The text of the suggested fix of `claims/audience-empty` changed. Token validation
  itself is unchanged.
- **`@Secured` wrappers carry `@Override` and refuse an unsubstituted inherited generic method
  (SC102), behaviour change.** A `@Secured` class that inherits a method of a generic supertype
  whose signature differs as a member of the class (`handle(T)` of `Handler<T>` in
  `Svc extends Handler<Payload>`) and does not override it now fails the compilation with
  `processing/method-not-overridden`. Override the method in the `@Secured` class with the
  substituted signature - the wrapper then wraps the override - or guard the call through
  `SecuredProxy` or `JCustosEnforcer`. Classes such as `implements Repo<String>` that override
  the method now compile. Generated sources differ by the `@Override` annotations; compare
  wrapper sources again if a build pins them.
- **Missing core listeners of `jCustos-vaadin` (SC103), behaviour change.** A Vaadin application
  whose packaging lost `jCustos-vaadin`'s `META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener`
  (fat jar without merged service files) or whose `Instantiator` leaves the service-loader
  listeners out no longer starts in STRICT (`vaadin/core-listener-missing`), reports an ERROR in
  PRODUCTION, and - with `VaadinJCustosStarter.serviceInit(...)` - refuses every navigation.
  Merge the service files (`ServicesResourceTransformer`, assembly `metaInf-services`, Gradle
  Shadow `mergeServiceFiles()`) and check the jar before deploying. A core listener registered
  a second time by hand is reported as `vaadin/core-listener-duplicate`; remove the extra
  registration. Code that compares the starter's returned `Set<Part>` sees the new
  `Part.CORE_LISTENER_GUARD`. The check creates the service-init listeners a second time through
  the `Instantiator`; keep their constructors free of side effects and do the work in
  `serviceInit`.
- **Own sequence stores (SC104), contract change.** `JCustosEventSequenceStore.compareAndAdvance`
  must never lower a sequence: throw `IllegalArgumentException` when `newSequence` is below a
  present `expectedLast`, before the compare - the extended `SequenceStoreContract` checks it.
  Implement the new `compareAndSetBack` atomically as well; without it a failed
  `verifyAndAccept` keeps a moved mark of a scope that had a value and reports
  `SEQUENCE_MOVED_ON` instead of `ROLLED_BACK`.
  Under `ACCEPT_WITH_WARNING` the stored sequence no longer drops with a repeat; monitoring that
  counted the gap reported after a roll-back sees a repeat warning instead.
- **Key-store files (SC106), behaviour change.** `JdkKeyStoreKeyManagement.loadPkcs12` and
  `reload` refuse a file that is a symbolic link, has a second name, belongs to another user or
  grants anything to group or others, is larger than 1 MiB, or has no integrity MAC, and a
  `null` or empty store password. Before deploying: `chown <service user> store.p12 && chmod 600
  store.p12`, point the configuration at the real file rather than a link, and rewrite a store
  written without a MAC (`keytool -importkeystore` with the default MAC settings). A
  `KeyStore` you load yourself and hand to the constructor is unchanged - and unchecked.
- **Unicode escapes (SC107), behaviour change.** `CanonicalJson` and `DemoJson` refuse a `\u`
  escape with a sign or with anything but four ASCII hex digits, and `CanonicalJson` refuses
  non-ASCII digits in numbers. No jCustos writer produces such a spelling. Code copied from
  `DemoJson` or from a skill template before 00.87.00 does not get the fix: replace a
  `parseInt(hex, 16)` there with an ASCII-only digit check.
- **Recovery codes (SC109), behaviour change.** The recovery-code store keeps one retired
  generation per account; a code of an older generation is refused as unknown, no longer as
  retired, and its record is gone. `AbuseAttemptType` has the new constant
  `RECOVERY_CODE_GENERATION`: an exhaustive `switch` over the enum no longer compiles until it
  handles it. Wire `DefaultRecoveryCodeService.withAbuseDetection(...)` with the application's
  `AbuseDetectionService` to limit new generations; a throttled one is answered
  `RecoveryCodeError.Throttled`, which a caller of `regenerate` that handled only
  `NotAllowedForAccount`, `FreshProofRequired` and `Unavailable` must handle as well.
- **Session store (SC110), behaviour change.** A bounded session store retires a `REVOKED`
  record at the bound once the registered session policy calls its absolute lifetime over and
  five minutes have passed since the revocation, not only after 30 days; a policy without an
  absolute lifetime keeps the 30 days. The Eclipse-Store session store holds at most 64
  records per account: the 65th concurrent session of an account ends that account's oldest
  one, and an account whose 64 records are revocations within their retention is refused a new
  session with `IllegalStateException` `persistence/session-store-subject-quota-exceeded`. A
  login that writes a session record should log that refusal rather than swallow it.
- **Testkit (SC108, SC111), contract change.** `RefreshTokenStoreContract` and
  `RememberMeTokenStoreContract` check revocations, replacements, the invalid-before mark and the
  rotation trail across `reopen`; `SingleUseTokenStoreContract` checks the tenant in
  `claim`, `retireOpen` and the owner bound. An own store that keeps that state in memory only or
  ignores the tenant there fails its binding until it is fixed.
- **Envelope store SPI (SC147, SC148), contract change.** `JCustosEventEnvelopeStore` gains the
  default methods `head()` and `retainedFrom()`. An own store that drops envelopes overrides
  both - `head()` is the position of the last stored envelope, which differs from `count()` as
  soon as envelopes have left - otherwise the SSE bridge of the enterprise edition starts a stream
  without `Last-Event-ID` at the wrong position and sends no `replay-gap` frame.
  `InMemoryEnvelopeStore()` stays unbounded; use `InMemoryEnvelopeStore(int)` in production.
- **`jCustos-bom` and the fixture modules (SC154), dependency change.** The BOM manages
  `jCustos-test`, `jCustos-test-oidc`, `jCustos-events-testkit` and `jCustos-persistence-testkit`
  in test scope. A project that declares one of them without a scope now gets it in test scope,
  which is what the modules are for. A shared test-support module that deliberately depends on a
  fixture in compile scope, so that its own users receive it, must declare
  `<scope>compile</scope>` explicitly; otherwise its users lose the fixture. A scope managed by an
  imported BOM can also apply to transitive occurrences, so check `mvn dependency:tree` of such a
  module after the upgrade. `jCustos-test-oidc` no longer brings JUnit Jupiter in compile scope;
  declare `junit-jupiter` in your own test scope as usual.
- **Release scripts (SC157, SC158), maintainers only.** `deploy-jsentinel.sh` for a release and
  `clean-bundle-for-central.sh` no longer accept Maven arguments after `--` or any of the Maven
  and JVM option variables named under SC157 above, and every run that signs refuses
  `JCUSTOS_RELEASE_KEY_FINGERPRINT`. Both also refuse a release while `~/.m2/extensions.xml`,
  `~/.m2/maven-user.properties`, `~/.m2/maven.properties`, `~/.m2/maven-system.properties` or
  `~/.m2/toolchains.xml` exists (SC157-D2), below `HOME` and below the home directory of the
  account; move such files aside for the release, a dry run lists them.
  Unset the variables before a release; a new release key is introduced by changing
  `JC_DEFAULT_RELEASE_KEY_FINGERPRINT` in `scripts/lib/release-common.sh` in a commit. The first
  release build after the upgrade downloads the Maven distribution (about 10 MB) into its work
  directory.
- **Release scripts (SC159 to SC162), maintainers only.** `deploy-jsentinel.sh` builds a release
  from `git archive` of the tag into the empty local repository
  `target/registry-release-<version>/local-repository`, so every dependency and plugin is
  downloaded again (the run takes longer, and `-C` fails on a checksum mismatch). Its log is
  `target/registry-release-<version>/deploy.log`; a snapshot deploy prints the path of a new
  private log directory instead of `$TMPDIR/jcustos-community-deploy.log`. Unset
  `MAVEN_REPO_CENTRAL` before a release. A non-empty `.git/info/attributes` stops a release;
  move it away. `--verify-published --compare` and `JCUSTOS_VERIFY_BASE_URL` accept `https://`
  only (plain `http://` on the loopback interface); a plain `http://` URL is now a usage error. `scripts/download-clickup-prompts.py` is gone; read the
  old ClickUp lists through the tracker tools.
- **Gate and release scripts (SC164 to SC168), maintainers only.** The gate refuses
  `enforcer.skip`, `enforcer.skipRules`, `enforcer.fail` and `enforcer.failIfNoRules` in the POMs,
  in `.mvn/maven.config` and `.mvn/jvm.config` and in `MAVEN_ARGS`, `MAVEN_OPTS` or `MAVEN_CONFIG`;
  unset them. It compares the installed Maven distribution with
  `.mvn/wrapper/maven-distribution.sha256`: when it reports a difference, remove the directory it
  names and run `./mvnw --version` once. A change of `distributionUrl` needs a new manifest
  (`scripts/maven-distribution.py manifest --archive <zip>`). A release signature file with two
  signatures is refused, even when one of them is a good one by the release key. A release run and
  a dry run refuse `JCUSTOS_VERIFY_BASE_URL`; keep a copy of
  `target/registry-release-<version>/jsentinel-release.manifest.txt` and pass it to
  `--verify-published --manifest` for a later check of the bytes. A test dependency on a Guava
  below 33.7.2 now fails the build. The release build of `deploy-jsentinel.sh` runs
  `install:install` before `deploy:deploy`, and its dry run installs into the private local
  repository as well; a script calling `jc_verify_published` passes that local repository instead of
  the source root (RF01).
- **One account per canonical name in the reference directories (SC113), behaviour change.**
  Projects rendered from the skills take `InMemoryUserDirectory` or `PersistentUserDirectory`
  again. Names are now compared as the login throttle compares them (NFKC, lower case, trimmed):
  `Alice` next to `alice` is refused, and `ALICE` signs in to `alice`. A persistent storage that
  already holds two such accounts refuses the start with `IllegalStateException` naming their
  account ids; rename or delete all but one account of each group with the previous version or
  the storage tools, then start again. A login throttle with a canonicaliser of its own needs the
  new directory constructor with the same instance. A custom `CredentialStore` should follow the
  rule its Javadoc now states. In `demo-rest`, `DemoUserStore.findUser`, `findByUsername` and the
  sign-in find an account under every spelling.
- **`demo-vaadin` without its services (SC116), behaviour change.** A class path without the
  generated `AuthenticationService` or `AuthorizationService` registration - an IDE build without
  the annotation processor - now fails the Vaadin service initialisation with
  `IllegalStateException` instead of starting without a security bootstrap; so does a class path
  with two registrations. `demo-vaadin-rest-client` refuses two registrations as well. Add
  `jCustos-processor` to the `annotationProcessorPaths` of the compiler plugin.
- **Behind a reverse proxy (SC117).** Before you name a proxy in `trustedProxies(...)` or
  `-Djcustos.demo.rest.trusted-proxies`, check that it appends the address it saw to
  `X-Forwarded-For` or replaces the header (nginx: `proxy_set_header X-Forwarded-For
  $remote_addr;`), see `docs/security/deployment/reverse-proxy.md`.
- **Account creation outside the directory lock in the Vaadin skills (SC119).** Projects rendered
  from `jcustos-vaadin` or `jcustos-vaadin-persistence` take `InMemoryUserDirectory.java.tmpl`
  or `PersistentUserDirectory.java.tmpl` (and `UserDirectory.java.tmpl` for the Javadoc) again,
  or move the key derivation of `createUser` and `addUser` out of the lock of their own
  directory: check the name, hash, then check the name again and draw the id under the lock. A
  `createUser` that loses a race for a name now answers `USERNAME_TAKEN` after it derived a
  hash. No signature changes.
- **`DemoUser.toString()` in `demo-rest` (SC118), behaviour change.** It prints
  `passwordHash=***`. Code that parsed the generated form for the hash has to read
  `passwordHash()` instead.
- **Password pipeline without a pepper (SC171), new finding.** `.credentials(c -> c.modern())`
  or `.pbkdf2Defaults()` without `.pepper(...)` now reports `credentials/no-pepper`: INFO in the
  development modes, WARNING in PRODUCTION and STRICT; no mode refuses the start. Tests that
  assert the complete list of findings see one more entry. Enable the pepper with
  `.pepper(KeyStorePepperService.fromKeyStore(...)...)` (key apart from the hashes,
  `pkcs11-hsm-pepper-key.md`) or opt out deliberately with `.pepper(NoOpPepperService.INSTANCE)`.
- **Standards mappings (SC170).** An assessment that took ASVS 2.1.2, 2.1.7 or 2.4.5 from the
  previous mappings as met has to re-assess them: the breach check runs on set, change and reset,
  not at login (`checkOnLogin` stays without effect); `defaults()` does not deny passwords above
  128 characters - pass `PasswordInputPolicy.asvsWithUpperBound()` to the change and reset
  services and your registration where an assessment demands it; the pepper is opt-in. The NIST
  rows of §6 to §8 carry new numbers.
- **Account takeover (SC169).** Add step 3a of `account-takeover.md` to your incident runbook:
  reset the security keys and TOTP of the account, retire its recovery codes, revoke its API keys
  and grants before it returns to `ACTIVE`.
- **Bootstrap listener copied from the README (SC173).** A listener taken from the previous
  README lacks `.denyByDefault(true)`: every route without a security annotation is public. Add
  the call and mark the public views with `@PublicRoute`; add `.logout(...)` as well.
- **FIPS profile and TLS 1.3 (SC176), behaviour change.** With
  `.jwt(j -> j.algorithmProfile(AlgorithmProfile.FIPS_140_3))` the bootstrap fetches the JWKS
  over TLS 1.3 only. A JWKS endpoint - or a TLS-terminating proxy in front of it - that offers no
  more than TLS 1.2 is now refused at the handshake, no key is found and every token fails to
  validate; enable TLS 1.3 there before you upgrade. For every other client of a FIPS deployment
  (mTLS, token, PAR, discovery, UserInfo, propagation strategies) use `MutualTls.httpClient(...)`
  or `Tls13HttpClients.newClient(...)` and the constructor that takes an `HttpClient`; a client
  built from `MutualTls.sslContext(...)` alone still negotiates TLS 1.2.
- **`JwtValidatorSpec` gains a component (SC176), API change.** The record has a fourth
  component `tls13Only`. The three-argument constructor stays and sets `false`; code that
  deconstructs the record with a record pattern, or a `JwtValidatorFactory` of your own that
  should honour the FIPS pinning, has to take the new component into account.
- **Privileged Vaadin buttons (SC175).** A button or menu item built with `SecuredUi.button(...)`
  or `SecuredUi.menuItem(...)` whose `onClick` performs a privileged action is not guarded by its
  visibility: bind it with `SecuredUi.action(component, onClick).requires…(…).bind()` instead.
- **Pepper rotation (SC178).** Replace a hand-written store scan from the playbook of 00.87.00
  pre-releases by `PepperKeyUsageScan`; remove an old pepper key only when its report is
  `clean()`.
- **Pepper key files on Windows (SC179).** Owner and permissions of pepper and TOTP key files are
  not checked on filesystems without POSIX attributes; restrict the ACLs of the key directory to
  the service account as `pkcs11-hsm-pepper-key.md` shows and treat the WARN lines with
  `JS-SEC-016` as expected. On a provider that cannot open a file without following links,
  `load()` now fails with `IllegalStateException` (`pepper/key-file-rejected`,
  `totp/cipher-key-rejected`) instead of the provider's exception.
- **`.modern()` without BouncyCastle (SC180).** Nothing changes in what is registered, but a
  start in a mode other than STRICT now also reports `dx/credential-pepper-recorded-not-wired`
  and, with a recorded password change or reset service, `credentials/missing-hashing` (an
  ERROR). To run without `jCustos-crypto-bc`, replace `.modern()` with `.pbkdf2Defaults()` and
  keep `.pepper(...)`; see `provider-compromise.md`.
- **Multi-tenant applications (SC181).** The credential layer serves one tenant per instance;
  keep a separate `CredentialStore`, `PasswordHistoryStore`, `ResetTokenStore` and services (and
  a separate `EclipseStoreJCustosStorage`) per tenant, or qualify the user name with the tenant.
  No API change.
- **Abuse-pattern monitor (SC182).** If your runbooks wait for `AbusePatternSignal` audit
  events, watch `RateLimitExceeded` and `PasswordResetRejected` instead, or wire
  `AbusePatternMonitor` yourself with a sink that records its signals.
- **Delayed requests are refused (SC183), behaviour change.** With `withAbuseDetection(...)` the
  reset and verification services, `SingleUseTokenService`, `DefaultRecoveryCodeService`,
  `EnrolmentLinkRedemption` and `PasswordChangeService` refuse `AbuseDecision.Delay` like a block
  and count it as a failure. With `AbuseLimitsPolicy.defaults()` an account gets three reset or
  verification links per hour (until 00.86.00 six), a client address ten (thirty), an account
  three recovery-code generations per hour (six), a client address ten reset or enrolment-link
  consumes in 15 minutes (thirty), and the password change three verified guesses of the current
  password in 15 minutes (six). An adapter answers the refusals as it answers a block - 429, or
  for the password change the `VerificationUnavailable` answer; it must not count a
  `VerificationUnavailable` as a wrong password. To keep the earlier limits, configure an own
  `AbuseLimitsPolicy` with `delayAt = 0` for these attempt types.
- **Session replication and a pending second factor (SC184), behaviour change.** Where Vaadin
  sessions are persisted or replicated, a user whose session moves to another node, or is
  restored after a restart, while the second-factor step is open is asked to sign in again; the
  pending state no longer travels with the session. Until 00.86.00 such a session failed to
  serialise as soon as a backend token was bound. A session with a signed-in user who holds a
  backend token is still not serialisable (see `serialization-policy.md`).
- **New `Serializable` classes (SC184).** A pull request that adds a `Serializable` class or a
  serialisation hook to a library module adds its line to
  `docs/security/credentials/standards/serialization-allowlist.txt`, or `jCustos-architecture-it`
  fails.
- **Reverse proxy in Topology B (SC185).** If Jetty's `ForwardedRequestCustomizer` is installed,
  compare the proxy with the table in `reverse-proxy.md`: behind nginx add
  `proxy_set_header X-Forwarded-Host $server_name;`, `proxy_set_header X-Forwarded-Proto $scheme;`,
  `proxy_set_header Proxy-auth-cert "";` and `proxy_set_header Proxy-ssl-id "";` to every location
  block that leads to the application; behind Caddy add `header_up -Proxy-auth-cert` and
  `header_up -Proxy-ssl-id`. Or switch the headers off at the customizer. Then run the curl check
  of "Verifying a deployment" with a forged `X-Forwarded-Host`.

## Release gates

**Standards pass** (HasLogger, HttpStatus, MediaType, Result, Vaadin i18n, constants) over the lines
the window added or changed, ten findings SP01–SP10 in both editions. In this edition (`cd604eb9`):
the test stubs and `HttpDemoBackendClient` use `HttpStatus` (SP01, SP02), the `demo-rest` tests
`MediaType` (SP04); `SessionEvictionOrder.registeredPolicy()` and the testkit hook
`EnvelopeStoreContract.newWindowedEnvelopeStore(int)` return an `Optional` instead of `null` (SP06,
SP07, both new in 00.87.00, so no released API changes); the step names of
`RevokingCredentialChangeListener`, the registered claims of `AuthorizationRequestSigner` and the 15
keys `AuditEventFields` writes for more than one record are named constants (SP08–SP10; the audit
line is byte-identical). SP03 and SP05 concern the enterprise edition. Logging (`HasLogger`) and the
Vaadin translations were checked and found in order. Private helper methods that return `null` for
success and a text for the reason of a failure stay as they are in this release; decision SP-D1
(`b6a82530`, open) moves them to `Result` in 00.88.00.

**Exit review** of the delivered state (marker item `d864285f`), every finding verified by a second
reviewer who tried to refute it: seven areas (core credentials; core sessions, authorisation, audit
and bootstrap; JOSE, OAuth2 and REST; Vaadin, WebAuthn and the processors; events, persistence and
the testkits; the enterprise edition; build, demos and documentation), 28 raw findings, 15
confirmed (one high, two medium, twelve low, all on paths this window delivered) and 13 refuted
(documented limits, already covered by a decision, or unreachable in a correctly wired
installation). All 15 were fixed in this window before the release, none was deferred to 00.88.00.
Fourteen touch this edition; RF03 concerns the enterprise edition only, and RF12, RF13 and RF14
both editions. Each is described in its entry above, next to the item it completes:

- RF01: the check after a registry upload compares with the POMs Maven installed and deployed
  (`9c2195ef`).
- RF02: JOSE segments that are not canonical base64url are refused (`14fc8fd2`).
- RF04: a new password with an unpaired surrogate is refused before any KDF run (`3cb41ddd`).
- RF05: the spraying and stuffing detectors count a client in its address bucket (`e0ca0fe9`).
- RF06: calibration profiles are written through the channel that created the temporary file, safe
  against links (`c0c39c05`).
- RF07: the session registry refuses a registration at its bound instead of forgetting another
  account's (`15f7266a`).
- RF08: `InMemorySessionStore` applies a quota per account (`6e514026`).
- RF09: a repeated logout finds the incomplete sessions through either overload (`7dde2533`).
- RF10: a task captured before a logout no longer binds the logged-out subject (`2c711dd2`).
- RF11: the guarantees of a protected constructor of a `@Secured` class are stated correctly
  (`b53259ee`).
- RF12: the replay-store contract checks the scoped methods (`8394b729`; enterprise `7f5ff6e`).
- RF13: an envelope id stored by two origins can be found per origin (`70959eb2`; enterprise
  `a643b67`).
- RF14: signatures of v5 and v6 release keys are verified (`8864cd61`; enterprise `2114910`).
- RF15: the documentation of `--compare` names every kind of file it compares (`65da7394`).

**Mutation coverage**: see below.

## Mutation coverage

Measured with pitest-maven 1.31.0 (JUnit 5 plugin 1.2.3, default mutators, 2 threads) on the code as
committed on 30 December 2026, RF01–RF15 included, on 17 community modules changed in this window
(and on six enterprise modules, see the enterprise release notes), run one at a time. The baseline is the last recorded measurement of the module.

| Module | Baseline | 00.87.00 (killed/generated) | Line coverage | Against baseline |
|---|---:|---:|---:|---|
| `jCustos-core` | 83 % (8665/10381, 00.86.00) | 83 % (10726/12863), run in 8 class partitions | 90 % (22711/25165) | flat |
| `jCustos-vaadin` | 88 % (00.86.00) | 87 % (2723/3119) | 90 % | −1 pp |
| `jCustos-rest` | 88 % (892/1018, 00.86.00) | 85 % (1041/1224) | 88 % | −3 pp |
| `jCustos-persistence-eclipsestore` | 84 % (00.86.00) | 82 % (1587/1940) | 91 % | −2 pp |
| `jCustos-persistence-testkit` | 34 % (00.86.00) | 34 % (952/2769) | 97 % | flat |
| `jCustos-events` | 90 % (00.86.00) | 89 % (1434/1613) | 94 % | −1 pp |
| `jCustos-events-testkit` | 28 % (41/144, 00.84.00) | 34 % (145/430) | 97 % | +6 pp |
| `jCustos-dx` | 75 % (00.86.00) | 78 % (1030/1328) | 89 % | +3 pp |
| `jCustos-dx-standalone` | 96 % (64/67, 00.85.00) | 96 % (186/194), first run 79 % (154/194) | 95 % | flat (first run −17 pp) |
| `jCustos-dx-vaadin` | 87 % (00.85.00) | 85 % (236/278) | 89 % | −2 pp |
| `jCustos-standalone` | 95 % (53/56, 00.85.00) | 92 % (156/169) | 96 % | −3 pp |
| `jCustos-processor` | 97 % (213/219, 00.84.00) | 94 % (358/380), first run 91 % (344/380) | 96 % | −3 pp (first run −6 pp) |
| `jCustos-propagation-oidc` | 71 % (00.84.00) | 85 % (111/131) | 96 % | +14 pp |
| `jCustos-webauthn` | 78 % (00.86.00) | 80 % (434/543) | 87 % | +2 pp |
| `jCustos-admin-cli` | 65 % (00.86.00) | 70 % (258/371) | 85 % | +5 pp |
| `jCustos-vaadin-starter` | 79 % (00.86.00) | 82 % (409/500) | 89 % | +3 pp |
| `jCustos-oauth2` | 80 % (207/258, 00.84.30) | 78 % (333/427), first run 72 % (306/427) | 89 % | −2 pp (first run −8 pp) |

`jCustos-core` ran out of heap in a single run: `.mvn/jvm.config` caps Maven at 512 MB and overrides
`MAVEN_OPTS`, and the number of mutations has grown from 10 381 to 12 863. Instead of changing the
configuration, core was measured in eight runs, each mutating one part of the classes (WebAuthn,
password, the other credential code, authentication, authorisation, audit, brute force with policy
and session, and the rest) against the full test suite. No class appears in two runs, and the eight
results add up to the figure in the table. Every other module ran in a single pass.

Four modules first fell more than 3 pp below their baselines. In each, new code from this window had
arrived without tests that pin it, and tests were added before the release - test sources only, no
production change, no mocks:

- `jCustos-dx-standalone`, 79 % against 96 %: 37 of its 40 survivors sat on lines of this window
  (the SC017 and RF10 branches of `StandaloneThreadPropagationContext.wrap`, the line reading of
  `SecretPrompt` from SC140 and the holder rollback of SL119). `StandaloneThreadPropagationBranchesTest`,
  `SecretPromptLineEdgesTest` and `StandaloneRefusedAfterPublishRollbackTest` bring it to 96 %
  (PIT87.2, `2665c320`).
- `jCustos-oauth2`, 72 % against 80 %: no test of the module ran the new `FederatedLoginAudit`.
  `FederatedLoginAuditTest` brings it to 78 % (PIT87.1, `0d64a9e6`); most of the remaining survivors
  of the window sit in the key manager of `MutualTls`, which only a non-exportable PKCS#11 key
  reaches.
- `jCustos-processor`, 91 % against 97 %: 12 survivors from this window and code from 00.85.00 and
  00.86.00 that no earlier pass had measured. `SecuredProcessorWindowRulesTest` and
  `SecuredProcessorDiagnosticDetailsTest` bring it to 94 % (PIT87.3, `6db9f66d`); the remaining 22
  survivors are equivalent or unreachable, each listed in the commit body.
- In the enterprise edition `jCustos-oauth2-server-testkit`, 63 % against 79 % (PIT87.4, see the
  enterprise release notes).

`jCustos-rest`, `jCustos-standalone` and `jCustos-processor` end at exactly −3 pp on the rounded
values, as `jCustos-rest` did in 00.86.00. Unrounded, `jCustos-processor` is 3.6 pp below its
baseline; it stays there because only equivalent or unreachable mutants survive. The low values of
`jCustos-persistence-testkit` and `jCustos-events-testkit` are those of contract suites: a removed
assertion survives as long as every store under test keeps the promise it checks, so a contract
scores low unless each assertion meets a store that breaks exactly that promise, as the enterprise
`StoreContractSingleFaultTest` now does for the authorisation-server contracts.

## Tests

Full clean builds of the final state (30 December 2026), counted as `<testcase>` elements of the Surefire reports:
the community reactor runs 14 612 tests in 58 modules, 78 of them skipped (74 store-contract cases whose
assumption the store under test does not meet, for example a capability it does not declare, and the 4 timing tests,
which run only with `-Djcustos.timing`), none failing. The enterprise reactor runs 1 851 tests in 12 modules, none
failing or skipped. The first final build stopped at `SerializationSurfaceTest`: the RF04 exception
`Argon2idPasswordHashProvider$Argon2idUnpairedSurrogateException` was missing from the serialisation allowlist; it is
now listed under shape 2 (`throwable`, no hooks), and the survey in `serialization-policy.md` counts 108 classes.

New tests use real stores, real Eclipse-Store storages in temporary directories, servers on the
loopback interface (JDK `HttpServer`, embedded Jetty), real gpg keys in a temporary `GNUPGHOME`,
released jars in a child JVM for the layout compatibility tests, JDK proxies where a failing
collaborator is needed, and the Vaadin Browserless test library; no mocking framework is used.

## Roadmap

Follow-up candidates for 00.88.00, named in the entries and decisions above:

- `Result` instead of `null` for the private helper methods of the standards pass (SP-D1).
- A tenant-resolving audit path for the remaining multi-factor producers (SC022-D4 with RF04-D4,
  RF04-D5 and SC011-D2), and the tenant in the audit line (ER34-F).
- Serialisable session attributes of jCustos (ER42-D2).
- The split of `AbstractJCustosBootstrap` into configuration appliers (ER47-D1) and the
  signature-based index of the processor, with the coverage check in the DX reader (SL125, SC021-D1).
- Wiring of the metrics SPI and the tenant resolvers of the credential pipeline (SL117-D1).
- The start-up check of the stored emergency PUK hash (SC003-D2).
- The unreviewed baseline of the static analysis (SA44-D1), and the pinning of the npm build of the
  Vaadin demos (SC163).
- The remaining demo gaps (SL106-F1) and the mutation coverage of the testkits.

## Footnotes

- Plan, continuation notes and workflows (umbrella repository): `docs/v00.87.00/`
  (`fortsetzung-altlasten.md`, `workflows/`); finding texts of the analysis of 22 December 2026 under
  `docs/analysis/security-2026-12-22/`.
- Release item in the tracker: `clickup-86cbawyck`.
