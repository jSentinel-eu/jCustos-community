# Running jCustos on several nodes

Status: 00.84.00 · JS-SEC-166, JS-SEC-012, JS-SEC-062 · CWE-307 (Improper Restriction of Excessive
Authentication Attempts)

jCustos ships no cluster store of its own: there is no JDBC, Redis or Hazelcast adapter. What it
ships are the store SPIs that a cluster needs, the policies that use them correctly, and contract
tests that a store for several nodes has to pass. This page says which state the nodes must share,
which building blocks deliberately stay on each node, what a store you write or buy has to
guarantee, and how to test it.

The short version: every counter, every single-use mark and every revocation that protects an
account or a token has to live in a store that all nodes reach. A node that keeps such state in its
own memory turns every limit into "limit × number of nodes" and every single-use token into
"once per node".

## Eclipse Store is not a cluster store

`jCustos-persistence-eclipsestore` opens an **embedded** storage: one `EmbeddedStorageManager` in
one process, on a local directory that the process owns and restricts to its own user, with reads
and writes serialised by a lock inside the JVM (`EclipseStoreJCustosStorage`). Nothing replicates
it. Use it to keep lockouts, sessions and tokens across a **restart of a single node**. For several
nodes, every store listed below needs an implementation over a service that all nodes share.

### One process per storage directory

Since 00.84.30 every jCustos storage takes an operating-system lock on its directory before Eclipse
Store starts: an exclusive lock on the file `.jcustos.lock` in the directory (`StorageDirectoryLock`,
both halves of a `JCustosStorageFactory` pair, and the Enterprise event and audit-chain storages).
A second process that opens a directory which is in use fails at start-up with
`IllegalStateException` `persistence/storage-in-use` and opens nothing; a lock that cannot be taken
at all fails with `persistence/storage-lock-failed`. `close()` releases the lock after the storage
has shut down, and the operating system releases it when the process ends, however it ends, so a
killed process leaves no stale lock behind. The file itself stays in the directory.

Up to 00.84.20 there was no such lock, although this guide said so: a second process opened a
running storage without a word, the two processes went on with diverging copies of the security
state, and the one that wrote second could store nothing any more until it was restarted — a
session revoked there stayed active in the other process.

Operating rules that follow from it:

- **No overlapping instances on one directory.** In Kubernetes use `strategy: Recreate` or a
  StatefulSet with one replica — the default `RollingUpdate` starts the new pod while the old one
  still holds the directory, and the new pod now fails to start instead of corrupting the state.
  The same holds for blue/green switches and for a service manager that starts the next process
  before the previous one has ended. A start may also wait and retry until the lock is free.
- **Maintenance tools** that use the jCustos API on a storage directory run while the application
  is stopped; against a running one they are refused.
- **Local volumes only.** The lock is an advisory lock of the operating system. It is reliable on
  local filesystems; on network filesystems (NFS, SMB) it depends on the server and the mount
  options, so do not rely on it there.
- A write that fails because the storage files changed underneath the process — something wrote
  to the directory around the lock — is logged at ERROR level as `persistence/storage-diverged`;
  restart that process on a directory only it uses.

## State the nodes must share

| SPI | What it holds | Shipped implementations | Wired through | With one instance per node |
|---|---|---|---|---|
| `LoginAttemptStore` (`eu.jsentinel.jcustos.bruteforce`) | failed-login counters and attempts in flight per tuple, account and address key | `InMemoryLoginAttemptStore`, Eclipse Store | `new StoreBackedLoginAttemptPolicy(store, ...)`, then `.bruteForce(policy)` | each node locks after its own threshold; an attacker spreads the guesses over the nodes |
| `RateLimitStore` (`eu.jsentinel.jcustos.ratelimiting`) | the events of a sliding window, throttle counts and blocks | `InMemoryRateLimitStore`, Eclipse Store | `new InMemoryRateLimitPolicy(store, audit, limit, window, clock[, escalation])`, called by your handler (`.rateLimit(...)` is recorded, not wired) | the limit applies per node |
| `SessionStore` (`eu.jsentinel.jcustos.session`) | the session inventory and its revocations (`REVOKED`) | `InMemorySessionStore`, `SweepingSessionStore` (decorator: absolute lifetime and retention; since 00.85.00 no idle expiry from the record unless built with `withRecordIdleExpiry(...)`, SB71), Eclipse Store | `.sessions(s -> s.storeBacked(store))` | a session revoked on one node lives on on the others |
| `JCustosVersionStore` (`eu.jsentinel.jcustos.session`) | the security version per subject (drift detection) | `InMemoryJCustosVersionStore`, Eclipse Store | `.sessions(s -> s.securityVersion(store))` | a role change on one node does not end the sessions on another |
| `JtiStore` (`eu.jsentinel.jcustos.replay.api`) | the `jti` of DPoP proofs and of OIDC logout tokens already seen | `InMemoryJtiStore` only ("for a single JVM only") | `new NimbusDpopProofValidator(algorithms, jtiStore, clock)`, `new DefaultLogoutTokenValidator(validator, issuer, clientId, jtiStore)` | a proof or logout token replayed to another node is accepted again |
| `StateStore` (`eu.jsentinel.jcustos.oauth2.api`) | the single-use `state` of an authorisation-code flow | `JdkInMemoryStateStore` (in process), `VaadinSessionStateStore` (in the Vaadin session) | `new HttpAuthorizationCodeFlow(config, tokenEndpoint, stateStore)` | a callback that reaches another node than the one that started the login fails |
| `JCustosEventReplayStore`, `JCustosEventSequenceStore` (`jCustos-events`) | envelopes already consumed; the last accepted sequence per tenant and producer | in-memory only | constructor parameters of `ConsumePipeline` and `PublishPipeline` | each node accepts a replayed envelope once and checks sequences on its own |

The same holds for every store that consumes a token once or rotates it: `RefreshTokenFamilyStore`
(`RefreshTokenRotator`), `RememberMeTokenStore` (`StoreBackedRememberMeService`),
the `SingleUseTokenStore` of the account-lifecycle services and `ResetTokenStore`. A single-use token
held per node can be used once on every node.
`RefreshTokenRotator` coalesces concurrent refreshes of one family with the same token only
within its own JVM (ER52); with a shared `RefreshTokenFamilyStore`, route the refreshes of one
session to the same node (sticky sessions), otherwise two concurrent refreshes on different nodes
still revoke the family.

Two notes on sessions:

- jCustos's `SessionStore` is the session **inventory and revocation list**, not the HTTP session.
  Vaadin keeps the UI state in the HTTP session of the node that serves it; run a Vaadin cluster
  with sticky sessions, as Vaadin requires anyway.
- A revocation is a record with the status `REVOKED`, not a deletion. `VaadinSessionRevocation`
  ends a session whose record is missing only on a node that saw the record on an earlier request,
  and `RestSessionRevocation` remembers the records it has seen per JVM. On several nodes, revoke
  by status (the session-management view and `VaadinSessionRevocation.revoke(...)` do), and for
  REST consider `RestSessionRevocation.requireRecord(true)`: a session id without a record is then
  refused on every node, and the application has to save the record before it hands out the
  token.
- A session store that cannot be read (SC084, since 00.87.00): what a failing `findById` means is
  the `StoreFailurePolicy` of `onStoreFailure(...)`. `PROCEED` skips the revocation check - a
  revoked session is served until the store answers again, and for a REST resolver without
  `SessionMetadata` the record's absolute lifetime is not checked either. `REFUSE` refuses the
  request (REST: `401`, reason `session-store-unavailable`) or ends the Vaadin session, audited
  as `SessionInvalidated(StoreUnavailable)`. `RestSessionRevocation.requireRecord(true)` implies
  `REFUSE` unless a policy is set explicitly; the default mode and `VaadinSessionRevocation` keep
  `PROCEED`. On several nodes that rely on revocation, set
  `onStoreFailure(StoreFailurePolicy.REFUSE)` on both adapters and keep the store highly
  available.
- Session persistence and failover (SC097, since 00.87.00): a container that persists HTTP
  sessions across a restart, or replicates them, hands the Vaadin session back without a
  session-init event. Without a session store such a restored session is ended by a logout of
  all sessions or a revocation only at its next checked request on the node that holds it (a
  bounded list of that JVM, 24 hours); logouts on other nodes reach it only through `REVOKED`
  records. The list holds no login time: for 24 hours after a logout of all sessions of a
  subject on a node, a session of that subject that was signed in later on another node and is
  restored on the first node by a failover is ended there once as well (fail closed); the user
  signs in again. With session persistence or replication always configure
  `.sessions(s -> s.storeBacked(...))`.

## The login throttle on several nodes

The resolver default, `InMemoryLoginAttemptPolicy`, keeps its counters in the memory of one node.
For several nodes, register a `StoreBackedLoginAttemptPolicy` over a shared `LoginAttemptStore`:

```java
LoginAttemptStore shared = yourSharedLoginAttemptStore();          // your adapter
LoginAttemptLimits limits = LoginAttemptLimits.defaults()
    .withAddressLimit(new LoginAttemptLimits.AddressLimit(
        50, Duration.ofHours(1), Duration.ofMinutes(30), Duration.ofHours(2)));
LoginAttemptPolicy policy = new StoreBackedLoginAttemptPolicy(shared, limits,
    TenantId.DEFAULT, Clock.systemUTC(), SubjectKeyCanonicalizer.defaults(), null);

VaadinSecurity.bootstrap()
    .bruteForce(policy)
    .clientAddress(ClientAddressResolver.trustedProxies("10.0.0.0/8"))
    .sessions(s -> s.storeBacked(yourSharedSessionStore()))
    // ...
    .install();
```

Every proxy in a trusted range must append the address it saw to `X-Forwarded-For` or replace the
header; a proxy that passes the client's header on unchanged lets the client choose its address
([reverse-proxy.md](reverse-proxy.md), Topology A).

Since 00.84.00 the store-backed policy counts every attempt on the same dimensions as the in-memory
policy (JS-SEC-166):

- the **tuple** `(tenant, user name, address)`;
- the **account**, `LoginAttemptKey.forAccount(tenant, user name)`, across all addresses - the
  user-name counter of the in-memory policy. Until 00.84.00 the store-backed policy counted the
  tuple only (JS-SEC-012), so whoever moved to it to run several nodes lost the protection against
  an attacker who changes address after every few guesses;
- the **address**, `LoginAttemptKey.forAddress(tenant, address)`, across all accounts - only with
  `LoginAttemptLimits.perAddress()` (JS-SEC-062, password spraying). The key's address is the
  bucket of `AddressLimit.bucketOf(...)`: an IPv4 address exactly, an IPv6 address per prefix of
  `ipv6PrefixLength` bits (default 64, written as `2001:db8:1:2::/64`), so all nodes derive the
  same key. The address counts failures only: it takes no reservation, and logins of different
  accounts in flight from one NAT address do not throttle each other (exit review RF03).

Since 00.87.00 (SC008, CWE-307, CWE-639) the tenant of the tuple and the account key is the
tenant of the attempt (`LoginAttemptContext.tenant()`, set by `SignInPathPolicies` from the tenant
of the account), so the accounts of one user name in several tenants count apart. A context in the
default tenant is counted in the tenant of the constructor, as before; the address key stays on
the tenant of the constructor and is shared by all tenants. A policy built for
`TenantId.DEFAULT` serves every tenant - its administration looks up, lists and lifts the lockouts
of the tenant it is asked for -, a policy built for another tenant refuses an attempt of a third
tenant with an `IllegalArgumentException` before any key is written (the services answer
`Unavailable`). Persisted keys stay valid: `LoginAttemptKey` carried the tenant before.

The account counter is always on, as it is in the in-memory policy. The consequence is the same as
there: whoever knows a user name can lock that account for `initialLockout` by failing
`failureThreshold` times, from any addresses. A successful login never lifts a lockout in force.
Since 00.84.30 an operator can see and lift such a lockout; see
[Emergency procedure: a locked account](#emergency-procedure-a-locked-account) below.

The policy keeps no state of its own. Every node asks the store, so a lockout earned through one
node refuses the account on every node, and the attempts in flight on all nodes together never
exceed the threshold of the tuple and the account key - provided the store is atomic as described
below. The address key is read before an attempt (`failureCount`, `lastFailureAt`) and written only
when one fails; the attempts from one address that were admitted before its threshold was reached
are still checked, which the credential-check gate of each node bounds. An attempt that a node
admitted but never reported, because the node failed, lapses after
`InMemoryLoginAttemptPolicy.ATTEMPT_RESERVATION_TTL` (30 seconds) and frees its slot. The lockout of
the store-backed policy is flat (`initialLockout` from the failure that reached the threshold); the
progressive backoff of the in-memory policy needs per-key history the store contract does not carry.

The `window` is anchored differently as well (ER55). The store-backed policy forgets a counter once
no failure has been recorded for a full `window` and no lockout is in force; failures closer
together add up, however long the chain grows, and the count does not restart at a lockout. With a
`window` longer than `initialLockout`, one further failure after a lockout locks the key again -
the flat lockout's stand-in for the backoff. The in-memory policy counts in a fixed window from the
first failure and restarts at every lockout. A shared store applies the rule in its atomic
operations; a store that extends `LegacyLoginAttemptStore` applies it through that class's
`completeFailure` since 00.87.00 - before that a store that kept the SPI defaults never forgot a
counter.

The tuple, the account and the address are separate store operations, not one atomic step: a
lockout of one of them that sets in between them is caught by the next attempt. A shared store
has to answer `failureCount` and `lastFailureAt` of an address key from the same state its atomic
operations write, and count a `completeFailure` for a key that has no attempt in flight without
releasing anything.

### Emergency procedure: a locked account

Since 00.84.30 (SB07, CWE-645) both shipped policies implement `LoginAttemptAdministration`
(`eu.jsentinel.jcustos.bruteforce`, experimental). Until then neither offered a way to lift a
lockout: the rightful user - an administrator included - was refused from every address until the
lockout ran out, and the attacker renewed it. With the in-memory policy's progressive backoff and
the defaults (5 failures, 15 min, doubling up to 4 h) five requests every four hours - about 30 a
day, from any addresses - keep an account locked; with the flat lockout of the store-backed policy
it takes about five requests every 15 minutes.

1. **See the lockout.** Get the administration of the resolved policy and ask it:

   ```java
   LoginAttemptAdministration admin = LoginAttemptAdministration
       .of(JCustosServiceResolver.loginAttemptPolicy())
       .orElseThrow();                                  // empty for NoopLoginAttemptPolicy
   Optional<LockoutInfo> lockout = admin.lockoutOf(TenantId.DEFAULT, "admin");
   List<LockoutInfo> all = admin.lockouts(100);         // account, (account, address), address
   List<LockoutInfo> acme = admin.lockouts(TenantId.ofExternal("acme"), 100);   // one tenant
   ```

   Since 00.87.00 (SC013) `lockouts(tenant, limit)` lists the lockouts of one tenant, and the limit
   counts that tenant's lockouts alone - lockouts of other tenants sharing the store no longer crowd
   them out. An address lockout belongs to the tenant it is listed under: the in-memory policy
   shares its address counter among all tenants and lists it under `default`, the store-backed
   policy under the tenant of its constructor; `unlockAddress` refuses any other tenant
   (`lockout/foreign-tenant`).

   `LockoutInfo` carries the canonical user name, the address or address bucket, the failures, the
   end of the lockout and - for the in-memory policy - the lockout level; no secrets. With the
   store-backed policy the overview comes from `LoginAttemptStore.lockedKeys`, which receives the
   policy's limits; a store that keeps the SPI default lists nothing, but `lockoutOf` still works.
   With the Eclipse-Store adapter the overview lists the lockouts that survived a restart straight
   away, before any login attempt has run since.

2. **Lift it.** `admin.unlock(tenant, userName, actorSubjectId)` resets the account counter and
   every (account, address) counter of the user name - failures, lockout and lockout level, so the
   next breach locks for `initialLockout` again - and keeps the attempts that are being checked at
   that moment. The user name is canonicalised as a login does. `unlockAddress(tenant, address,
   actor)` lifts an address lockout (only with an address limit) and, since 00.87.00 (SL010,
   decision SL010-D2), also the lockout of the attempts without a user name from that address -
   the entry the overview shows with an empty user name, which `unlock` cannot name (it answers
   `InvalidTarget` for a name that is blank once canonicalised); give the address as the overview
   shows it. That part works without an address limit as well. The result is a
   `Result<UnlockOutcome, UnlockError>`; the store-backed policy refuses another tenant than its own
   (`lockout/foreign-tenant`), and an unlock without an actor is refused (`lockout/missing-actor`).
   With the store-backed policy the account is lifted through `LoginAttemptStore.resetAccount`; the
   SPI default clears the account key - what the rightful user needs - and a store that can find
   the tuple keys clears those as well. A shared store should override `resetAccount` and
   `lockedKeys` as the in-memory store and the Eclipse-Store adapter do; the contract in
   `jCustos-persistence-testkit` (`AtomicLoginAttemptStoreContract`) checks both.

3. **Audit.** Every successful unlock publishes one `RoleRevoked` event - `subjectId` the canonical
   user name (or the address bucket), `role` `jcustos:login-lockout` (or `jcustos:address-lockout`),
   `revokedBy` the actor - and logs `bruteforce/lockout-lifted` at INFO with tenant, actor and the
   number of counters reset. Dashboards that count `RoleRevoked` as a change of the role model
   filter out these two reserved role names (decision `b780bf50`).

4. **Offer it to administrators.** `jCustos-vaadin` ships `LockoutManagementView`: subclass it,
   give it a route and protect the route with
   `@RequiresPermission(LoginAttemptAdministration.PERMISSION)` (`admin:lockouts`), or pass a
   `SecuredVisibility.Requirement` so that the Unlock handler re-checks the caller.
   `jCustos-rest` ships `RestLockoutAdministrationHandler`: mount it at a path of your choosing
   through `guardedBy(restAuthorizationFilter)`, which authorises every request against the
   `@RequiresPermission(LoginAttemptAdministration.PERMISSION)` the class carries - a caller
   without the permission gets `403` and the handler does not run.

   ```java
   RestHandler lockouts = new RestLockoutAdministrationHandler(admin, subjectResolver, tenants)
       .guardedBy(new RestAuthorizationFilter(subjectResolver));     // tenants: RestTenantResolver
   // GET  /admin/lockouts[?limit=100]           list (JSON array, soonest end first)
   // GET  /admin/lockouts?user=admin[&tenant=]  the lockout of one account, or []
   // POST /admin/lockouts?user=admin[&tenant=]  lift an account lockout
   // POST /admin/lockouts?address=2001:db8:1:2::/64   lift an address lockout
   ```

   The unlock is attributed to the subject the resolver reports for the request. A `POST` changes
   state: behind a cookie-based session install the `RestOriginGuard` as well.

   **Tenant scope (since 00.87.00, SC013, CWE-639).** `admin:lockouts` names no tenant, so both
   adapters keep the administrator to a tenant themselves. In a multi-tenant installation where an
   administrator of one tenant holds the permission, build the REST handler with a tenant source,
   `new RestLockoutAdministrationHandler(admin, subjectResolver, RestTenantResolver.of(userOf,
   subjectIdResolver))`: a `GET` lists the caller's tenant only, a request without `tenant` acts in
   it, a `tenant` that names another tenant is refused with `403` `lockout/tenant-mismatch`, and a
   caller whose tenant cannot be established with `403` `lockout/tenant-unresolved`; both are
   audited as `AccessDenied` (`lockout-administration:tenant-mismatch`,
   `lockout-administration:tenant-unresolved`). A caller the resolver names `TenantId.DEFAULT`
   for - every administrator `SubjectIdResolver.tenantFor` does not map - counts as unresolved as
   well (SB69, the rule of `JCustosPolicies.sameTenant`): an unmapped administrator would
   otherwise reach the default tenant and, over the in-memory policy, the address lockouts of
   every tenant. Map every administrator to the tenant they administer. The two-argument
   constructor is the explicit single-tenant scope: every caller acts in `TenantId.DEFAULT`, which
   this scope alone accepts - right for a single-tenant installation, where nothing changes, and
   never to be mounted in a multi-tenant one. An operator console over every tenant uses
   `RestLockoutAdministrationHandler.allTenants(admin, subjectResolver)`; there a `GET` without
   `tenant` lists every tenant and `tenant` picks any tenant, as every handler did until 00.86.00.
   `LockoutManagementView` takes the `SessionManagementScope` of the session-management view: every
   constructor without a scope limits it to `SessionManagementScope.currentTenant()`, which treats
   an administrator of `TenantId.DEFAULT` as unresolved in the same way (empty grid, notice, every
   unlock refused). A single-tenant application passes
   `SessionManagementScope.currentTenantAllowingDefault()` explicitly, and `allTenants()` is the
   explicit choice of an operator view. An administration of the application that does not report
   `separatesTenants()` is served in the single-tenant scopes only.

**What a restart does.** With the in-memory policy a restart forgets every counter - the lockouts
of real attackers as well - and the attacker locks the account again with `failureThreshold`
requests. With the Eclipse-Store adapter a lockout survives a restart, so a restart is no way out
at all; an unlock is written through and survives it as well.

**Limiting the damage.** The targeted lockout is a deliberate consequence of the account counter
(decision F11, JS-SEC-166). Keep `maxLockout` short where administrator accounts matter - the
in-memory policy escalates up to it -, give administrators a second account or a login path that
the public cannot reach, and watch `BruteForceLimitReached` events for repeated lockouts of the
same account.

**Separate counters per sign-in path (since 00.86.00).** `SignInPathPolicies` throttles every
sign-in path - password, security key, TOTP, recovery code, enrolment link - with a policy of its
own, so that failed passwords do not lock the passwordless sign-in with a security key, and failed
one-time passwords do not lock the password. Without configuration the paths beyond the password
get an `InMemoryLoginAttemptPolicy` each, which is per node. In a cluster give every path a
`StoreBackedLoginAttemptPolicy` over a **store of its own**; `SignInPathPolicies.Builder.build()`
refuses one store, or one policy instance, for two paths, because two paths that share counters
lock each other. Configure `signInGate(new CredentialStatusSignInGate(credentialStore))` as well:
the administrative lock (`CredentialStatus.LOCKED`, `DISABLED`, `COMPROMISED`) reaches the paths
beyond the password only through that gate. Hand `paths.administration()` to the
`LockoutManagementView` or the `RestLockoutAdministrationHandler`; it lists the lockouts of every
path, and the REST handler takes an optional `path` parameter (`password`, `security-key`, `totp`,
`recovery-code`, `enrolment-link`) to list or lift one path. An unlock without `path` lifts every
path.

## Building blocks that stay on each node

These are deliberately per node. They protect the node they run on, or they have no store SPI in
this release; their limits therefore add up across the nodes.

- **Abuse detection** (`AbuseDetectionService`, `AbusePatternMonitor`, `eu.jsentinel.jcustos.credential.abuse`).
  The shipped `InMemoryAbuseDetectionService` keeps its counters on the heap of one node, and there
  is no store SPI for it. Its counters (`AbuseDimension`: user name, client address, tenant, the
  global ceiling) are therefore per node: with `n` nodes an attacker gets `n` times the volume.
  The client-address counters count an IPv6 address for its prefix, /64 by default, like the
  address counters of the login policy (since V00.87.00, SL033); give a custom implementation
  the same bucket (`AddressBucket.of`), or a host that rotates its source address within its
  prefix escapes the address limits. `AbusePatternMonitor` counts its clients in the same
  bucket (spraying, stuffing and reset abuse per client, since V00.87.00, SL049 and RF05; prefix
  `Config.clientIpv6PrefixLength()`, /64 by default - set it to the prefix of the address limits).
  It keeps its pattern tables on the heap of one node as well; call its `purgeIdle(now)` from a retention sweep on every node. Since
  V00.87.00 (SL029) it keeps keyed tags under a key drawn per instance instead of user names and
  addresses, so the tables of two nodes cannot be merged or compared, and each node raises at
  most one signal per detector and key per cool-down (SL027) - an alert sums the signals of all
  nodes with their `suppressedSinceLast`. A block of `InMemoryAbuseDetectionService` lasts at
  least its `blockLen` on the node that counted it (SL026); the other nodes do not know of it. The account and address counters
  of the login policy above are the cluster-wide limit on password guessing. For cluster-wide abuse
  limits, implement `AbuseDetectionService` over a shared store, as its Javadoc asks of
  multi-node deployments - with an atomic `admit` (decide and count in one step of the store,
  since V00.84.30, SB02), or a concurrent burst passes more attempts than the limit - and with
  the user-name counters keyed per tenant, as the shipped implementation does since V00.84.30
  (SB04), or equal names in different tenants share one budget.
- **KDF limiter** (`SemaphoreKdfExecutionLimiter`, `KdfResourceBudget`). It bounds the hash
  computations that run at the same time **in this JVM** twice: by number (`maxConcurrent`,
  default 16) and, since V00.84.30 (SB21, CWE-400), by the working memory they hold
  (`maxMemoryBytes`, default half of the heap). Each computation weighs its provider's
  `ResourceEstimate` plus a quarter, so the modern profile's Argon2id derivation of 64 MiB counts
  as 80 MiB; a caller waits at most 250 ms for both, then the login is shed as
  `TEMPORARILY_UNAVAILABLE`. Until V00.84.30 the limiter counted calls only, and sixteen
  concurrent anonymous Argon2id logins could exhaust a 512 MiB heap. It protects this node's CPU
  and memory; sharing it would make no sense. Size the heap of each node after
  `heap >= baseline + concurrent KDF runs x 1.25 x memory per run` (modern profile:
  `16 x 80 MiB = 1.25 GiB` above the baseline for sixteen concurrent logins). With a smaller heap
  the default budget runs fewer at a time - three on 512 MiB - and the DX bootstrap reports
  `credentials/kdf-budget-exceeds-heap` (WARNING); pass an explicit `KdfResourceBudget` whose
  `maxConcurrent` matches the heap, or bound `LoginAttemptLimits.maxConcurrentCredentialChecks`.
- **Credential-check gate** (`CredentialCheckGate`, R3, JS-SEC-063). The gate of a login policy
  (`LoginAttemptLimits.maxConcurrentCredentialChecks`) holds a fixed number of permits per policy
  instance, so it bounds the concurrent credential checks of one node. The cluster as a whole runs
  up to `permits × nodes` checks; size the permits for one node.
- **Proactive reaction to a version change** (`ObservableJCustosVersionStore`, R8, JS-SEC-167). The
  decorator notifies the listeners of the node that changed the version, so only the sessions on
  that node are ended at once and only their controls refreshed. The other nodes read the new
  version from the shared `JCustosVersionStore` and end a drifted session at its next request (the
  per-request check of `JCustosVersionEnforcerListener`). Proactive delivery to every node would need
  a message bus between the nodes; this release ships none.
- **Role changes raise the version** (`VersionBumpingRoleAssignmentStore`, 00.86.00, S5c). Every
  node must change roles through the decorator, and the decorator must raise the shared
  `JCustosVersionStore`; a role changed directly on the role store of one node raises nothing,
  and a granted role would then reach the running sessions on every node. The listeners of the
  decorator (the enrolment deadline of `SecurityKeyRequirementTracker`) run on the node that made
  the change and write into the shared `SecurityKeyAccountStateStore`.

## What a store for several nodes has to guarantee

- **Every operation is atomic in the backend, for every caller.** A lock inside the JVM is not
  enough: every node has its own instance. `LoginAttemptStore.tryBeginAttempt`, `completeFailure`,
  `completeSuccess` and `abandonAttempt` each check and change one key in one step (a transaction
  with a row lock, a compare-and-set loop, a server-side script). `RateLimitStore.tryAdmit` checks
  the window and records the event in one step; `block` only ever extends a block, also when two
  nodes block at the same time. `JtiStore.record` is a set-if-absent with a lifetime, and the
  replay store's `markSeen` lets exactly one consumer win. Since 00.87.00 (SL014, CWE-367) the four
  attempt operations of `LoginAttemptStore` are abstract: a store has to implement them, or choose
  the non-atomic implementation of earlier releases explicitly by extending
  `LegacyLoginAttemptStore`. Such a store keeps working, but without reservations: parallel
  guesses on several nodes can then all be evaluated, and a late success can lift a lockout another
  node set meanwhile. `StoreBackedLoginAttemptPolicy.isStoreAtomic()` answers `false` for it, the
  policy logs `bruteforce/store-not-atomic` once, and the bootstrap reports the finding of the same
  name - a WARNING, an ERROR in `STRICT`. Before 00.87.00 these operations were `default` methods,
  and a store that implemented only the four counter methods inherited them without any signal.
- **Instants may be coarse.** A store may keep lockout ends in milliseconds or whole seconds (a JDBC
  `TIMESTAMP(3)` or `DATETIME` column). The store-backed login policy decides whether a failure
  caused the lockout it reads back within `StoreBackedLoginAttemptPolicy.STORE_INSTANT_TOLERANCE`
  (one second), so the lockout is still audited; `LoginAttemptStoreContract` checks this at
  sub-millisecond instants.
- **The time comes from the caller.** The policies pass their own clock's instant (`now`,
  `since`) to the store. The store evaluates with those instants and does not mix in a clock of its
  own; it accepts them out of order, because a node whose clock is behind reports an earlier
  instant after a node whose clock is ahead.
- **Keys are stored verbatim.** Login keys use reserved user ids - `#address`, the `#account:`
  prefix with the address `#any` - and rate-limit keys the scope prefixes `#p:` (the bucket
  namespace of an `InMemoryRateLimitPolicy`, since 00.84.30) and `#throttled:`. A store that
  rewrites, truncates or case-folds keys merges counters that must stay apart.
- **One rate-limit bucket, one window** (SB10, since 00.84.30). `tryAdmit` drops the events of a
  bucket before its `since`, so callers with different windows must not share a key; the rate-limit
  policy keeps its buckets under a namespace derived from its limit, window and escalation, so a
  burst limit and a long-term limit can share one store. A store that several policies share
  overrides `purgeOlderThan(String scopePrefix, Instant cutoff)`: the SPI default purges every
  key, and the purge of the policy with the shorter window would then remove the events of the
  longer one.
- **The store is bounded and never evicts a live lockout.** It is keyed on values an attacker
  chooses; see the `LoginAttemptStore` Javadoc for what a bounded store must do when it is full.
  Since 00.85.00 (SB89) `AtomicLoginAttemptStoreContract` checks it: a lockout survives a spray of
  new keys at the bound, every new key of the spray is still admitted because unlocked counters
  make room, and only a store full of lockouts refuses a new key.
- **A bounded session store never evicts a revocation.** A `REVOKED` record within its retention
  is what tells every node that a session is over (JS-SEC-131, CWE-613). At the bound an `EXPIRED`
  record goes first, then the oldest `ACTIVE` one; a store full of revoked records refuses the new
  session with an exception. See the `SessionStore` Javadoc; `SessionStoreContract` checks it
  since 00.85.00 (SB89).
- **A revocation outlives the session it revokes (SL059, SC080, 00.87.00).** A revocation anchors
  its record at the instant of the revocation (`SessionRecord.revokedAt(now)`; the TOTP and
  WebAuthn step-up handlers take that instant from their `clock(Clock)`). `SweepingSessionStore`
  removes a `REVOKED` record only when the retention counted from the revocation and the absolute
  lifetime of the session have both passed, so the mark is kept at least until
  `max(revocation + retention, login + absolute lifetime)`. A token must not live longer than the
  absolute lifetime of the policy; a node that never saw the session otherwise serves it again
  once the mark is gone, unless `RestSessionRevocation.requireRecord(true)` is set. Give the
  handlers, the store and the policy one clock.
- **Lockouts follow from counter, last failure and the caller's limits.** The store keeps a
  counter and a last-failure instant per key, as `LegacyLoginAttemptStore` does; a lockout restored from them
  survives a restart of the store as well.

## Clock synchronisation

The nodes' clocks decide when a window ends and when a lockout or a block runs out. A skew between
two nodes moves those moments by up to the skew, in either direction: a node whose clock is two
seconds ahead lets an account in two seconds before the others do, and a node two seconds behind
keeps it locked two seconds longer. Nothing is released early beyond the skew, and nothing stays
locked for good. Keep the nodes synchronised (NTP); the contract tests check a skew of two seconds.

## Testing a store for several nodes

`jCustos-persistence-testkit` contains the contracts a store has to pass:
`LoginAttemptStoreContract` and `AtomicLoginAttemptStoreContract` for a `LoginAttemptStore`,
`RateLimitStoreContract` for a `RateLimitStore`, `SessionStoreContract` for a `SessionStore`.
Implement the contract interface in a test class and return a fresh store from `newStore()`.

Since 00.87.00 (SL199) these contracts, and those of the refresh-token, remember-me, role,
API-key, credential and security-version stores, also restart the store: override
`reopen(store)` to close the store and return a new instance over the same backend, so the
tests can check that lockouts, blocks, invalid-before marks, revocations and versions survive.
A store that lives only as long as its process returns `true` from `processScoped()` instead; a
binding that does neither fails the restart tests. For the two-node tests, override
`secondNodeStore(store)` with a second client of the same backend: while it returns the store
itself, `sl199SecondNodeIsASharedBackend` is reported as aborted ("not a shared backend") and
the two-node tests prove atomicity within one instance only.

Since 00.86.00 (S2b) the security-key stores have contracts as well:
`WebAuthnCredentialStoreContract`, `SecurityKeyAccountStateStoreContract`,
`AuthenticationAssuranceStoreContract`, and, over a `SingleUseTokenStore`,
`WebAuthnCeremonyStoreContract` and `EnrolmentLinkStoreContract`. Registered keys and the
per-account state must be shared by every node. The pending ceremonies and the session assurance
are volatile and kept per node by default; several nodes then need session affinity, or an
application supplies shared implementations of `SingleUseTokenStore<CeremonyRecord>` and
`AuthenticationAssuranceStore` (open point 14 of the 00.86.00 architecture). A node that does
not hold the assurance of a session reads it fail-closed - no proof, every role with a
security-key requirement withheld - so a failover without affinity asks the user to prove the
factor again; it never grants a withheld role. `jCustos-persistence-eclipsestore` has adapters for all of
these stores since S7 (`webAuthnCredentialStore()`, `securityKeyAccountStateStore()`,
`authenticationAssuranceStore()`, `webAuthnCeremonyStore(Clock)`, `enrolmentLinkStore(Clock)`),
but Eclipse Store is a store of one process (see above): they make the data survive a restart,
they do not share it between nodes. A periodic `purgeUpdatedBefore` needs a cutoff
older than the longest session lifetime, because session activity does not refresh an
assurance. Since the exit review of 00.86.00 (RF02) both shipped assurance stores apply that
cutoff themselves when they are full: they drop the assurances that have not changed within
their maximum session lifetime (12 hours unless configured) before they refuse a new session; a
shared implementation of an application needs the same bound or a periodic purge.

Since 00.87.00 (SL197) the replay stores have contracts too: `JtiStoreContract` for a
`JtiStore`, `NonceStoreContract` for a `NonceStore` and `StateStoreContract` for an OAuth2
`StateStore`. A binding implements `newStore(Clock)` and returns a fresh store that reads the
time from the given clock. Besides the sequential rules - a second `record` of a `jti` within its
lifetime is a replay, `consume` hands out a bound value once and never after its lifetime, a new
`bind` replaces the old value, `clear` empties a `StateStore` - each contract races sixteen
threads against one key and requires exactly one success. A shared store that implements
`record` as a read followed by a write, or `consume` as a read followed by a delete, passes the
sequential tests and fails the race; on several nodes it would accept one DPoP proof, logout
token or callback twice. The shipped `InMemoryJtiStore`, `InMemoryNonceStore` and
`JdkInMemoryStateStore` are bound to these contracts. `VaadinSessionStateStore` keeps its entries
in one Vaadin session and is not bound; it is covered by its own tests.

The TOTP credentials (00.86.00, T2) have `TotpCredentialStoreContract`. They must be shared by
every node: the last accepted step is the replay barrier, and only a store whose
`advanceLastStep` is a compare-and-set across all nodes lets exactly one of two concurrent checks
of the same code succeed. The removal epoch of the store (RF09) must be shared the same way: a
`remove` on one node must refuse an `activateIfNotRemovedSince` on another that read the epoch
before it, or an administrator's reset can be overtaken by a confirmation running on a second
node. Every node needs the same keys of the `TotpSecretCipher`, and a key
rotation reaches all nodes before the first secret is re-sealed with the new key.

Since 00.85.00 (SB89) every binding also declares the bound of its store through
`newBoundedStore(int)`: return a fresh store of the kind under test that holds at most the given
number of keys (or records), or `Optional.empty()` for a store without a bound. The capacity tests
then check that a live lockout, a lasting rate-limit block and a revoked session record survive
the bound, and that a store full of lockouts or of revocations refuses a new entry. A binding
that keeps the default fails these tests with a message that asks for the hook;
`Optional.empty()` skips them as "store declared unbounded via newBoundedStore(int)". A store
keyed on values an attacker chooses should be bounded - a cache with LRU eviction or a table that
deletes its oldest row is exactly what the capacity tests catch, and so is a store that refuses
every new key once it is full although it could evict an unlocked counter.

Since 00.84.00 the tests whose name starts with
`JS-SEC-166` run two policies - two "nodes" - against the store:

- a lockout earned through node A refuses the account on node B, from any address;
- 2 × 24 threads on the two nodes: exactly the threshold (login) or the limit (rate limit) is
  admitted, every round;
- the attempts in flight of a node that fails lapse after the reservation lifetime;
- the throttles of both nodes count towards one block, and the block refuses on both;
- a clock skew of ±2 seconds moves the end of a lockout, a window or a block by at most two
  seconds.

By default node B uses the same store instance as node A, which only proves atomicity within one
instance. Override `secondNodeStore(store)` to return a second client of the same backend - the
way a second node would build it - so that the two nodes meet in the backend.

## Bootstrap findings

`install()` of the Vaadin and REST bootstraps reports two configurations that do not fit several
nodes (the standalone adapter has neither sessions nor client addresses):

| Code | Severity | When |
|---|---|---|
| `bruteforce/in-memory-with-shared-sessions` | WARNING in PRODUCTION and STRICT; not reported in DEVELOPMENT and COMMUNITY_DEFAULTS | sessions are store-backed (`.sessions(s -> s.storeBacked(...))`), but the effective login policy is an `InMemoryLoginAttemptPolicy` - passed to `.bruteForce(...)` or the resolver default - or, since 00.85.00 (RF02), a `StoreBackedLoginAttemptPolicy` over a process-scoped store such as `InMemoryLoginAttemptStore` |
| `bruteforce/address-limit-without-resolver` | WARNING | the effective login policy has an address limit (`LoginAttemptLimits.perAddress()`), but no `ClientAddressResolver` was passed to `.clientAddress(...)` or registered; behind a reverse proxy every client then shares the proxy's counter. Without a proxy, confirm the connection peer with `.clientAddress(ClientAddressResolver.remoteAddress())` |
| `bruteforce/store-not-atomic` (since 00.87.00, SL014) | WARNING in COMMUNITY_DEFAULTS, DEVELOPMENT and PRODUCTION; ERROR in STRICT (decision SL014-D1); on every adapter | the effective login policy is a `StoreBackedLoginAttemptPolicy` whose store extends `LegacyLoginAttemptStore` (`isStoreAtomic()` answers `false`): the store reserves no attempt, parallel guesses are all evaluated, and a late success can lift a lockout another node set meanwhile. Implement the four attempt operations atomically and run `AtomicLoginAttemptStoreContract` |

The standalone adapter has a finding of its own (SB80, since 00.85.00):
`bruteforce/in-memory-standalone` - WARNING in PRODUCTION and STRICT, INFO in the development
modes - when its effective login policy is an `InMemoryLoginAttemptPolicy`, also the resolver
default, or a `StoreBackedLoginAttemptPolicy` over a process-scoped store such as
`InMemoryLoginAttemptStore` (RF02). A CLI is usually started once per login, so heap counters never reach the threshold and
a restart forgets every lockout; pass a `StoreBackedLoginAttemptPolicy` over a persistent
`LoginAttemptStore` to `.bruteForce(...)`.

Both in-memory findings ask the store of a `StoreBackedLoginAttemptPolicy` through
`LoginAttemptStore.isProcessScoped()` (since 00.85.00). The default answers `false`, so a
third-party store is not reported; a store - or a decorator around one - that keeps its counters
on the heap only should override it and answer `true`, as `InMemoryLoginAttemptStore` does.

See also [Running jCustos behind a reverse proxy](reverse-proxy.md) for the client address that
the tuple and address counters are keyed on.
