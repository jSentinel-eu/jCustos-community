# jCustos V00.84.00 — own your security decisions

**Theme:** own your security decisions. 00.84.00 is the hardening release of the year: it
closes the findings of the security analysis of 10 November 2026 (SA01–SA61, with the exit
review XR01–XR21) and of the first full entry review over both editions (ER01–ER31), and it
delivers the requirements R1–R9 that came out of aligning the Vaadin Create 2026 talk with the
source, together with the credential-hardening backlog. One line runs through all of it: a
default fails closed, a security rule has exactly one definition, and whatever a deployment has
to decide for itself — a subject-id resolver, its trusted proxies, a pepper, an origin guard, a
shared store for several nodes — is named, reported when the application starts and documented.

Every section cites its JS-SEC identifier and CWE where one applies, and its tracker reference
(R<n> for the requirements, ER<nn> for the entry-review findings, SA<nn> and XR<nn> for the
security analysis and its exit review).

## Vaadin platform 25.3.3 (R6, release hygiene)

The reactor moves from Vaadin 25.1.1 to 25.3.3. `vaadin-core` 25.3.3 pulls
`flow-server` 25.3.4, and the platform BOM now manages Jackson 3 at 3.2.0 and the
Jackson 2 annotations at 2.22.

Two consequences for the demos:

- The six Vaadin demos no longer pin `tools.jackson.core` 3.1.4 and
  `jackson-annotations` 2.21. Those pins dated from V00.76.10, when they lifted
  Vaadin's transitive Jackson above a vulnerable version; with 25.3.3 the BOM is ahead
  of them, and a pin would now *downgrade* `jackson-databind` to 3.1.4 next to a 3.2.0
  `jackson-core`. Removing them also closes the 50 Dependabot alerts the GitHub mirror
  had accumulated — all of them Jackson in demo or test scope, none in a published
  module.
- The Jackson-2-annotations workaround for `vaadin-maven-plugin:prepare-frontend`
  (a `NoClassDefFoundError` on `JsonSerializeAs` under 25.1.1) is obsolete: the demos
  package without it.

The two remaining test-scope pins in published modules follow the same move:
`jCustos-dx` tests use `jackson-databind` 2.22.4, `jCustos-vaadin` tests use
`jackson-annotations` 2.22. Neither reaches a consumer's classpath.

Deprecations surfaced by the upgrade: none in the jCustos sources — `javac` with
`-Xlint:deprecation` over all 66 reactor projects reports no use of a deprecated Vaadin
API. The 25.3 deprecations (`VaadinService.addRpcInvocationListener`,
`addSessionLockListener`, `fireUIInitListeners`) are not called anywhere.

One test needed adapting, not the library: the browserless testkit that comes with
25.3 (`browserless-test` 25.3.2, managed by the BOM, previously 1.0.0) flushes
server-initiated focus after a tester click and reaches into the UI's session for it.
`demo-vaadin`'s sign-out test clicks a button whose handler invalidates the HTTP
session, so the flush found no session (a real browser never notices). The test now
asserts usability through the tester and fires the click server-side.

`SecuredButton`, `SecuredRouterLink`, `SecuredMenuItem`, `SessionManagementView` and
`LoginView` are covered by the existing browserless tests, which pass unchanged on
25.3.3. `VaadinService.reinitializeSession` is deprecated only from Flow 25.4 and is
handled by R1.

## The session-management route was reachable without logging in (ER01, JS-SEC-068, CWE-306)

`jCustos-dx-vaadin` ships `SessionManagementRoute` at `/session-management`, and Vaadin
registers every `@Route` class it finds on the classpath. The route carried no security
annotation, `AuthorizationListener` exempted `SessionManagementView` subclasses from
deny-by-default by type, and the STRICT route discovery excluded them for the same
reason. Once an application had called `.sessionManagementView()` with a store-backed
session configuration, any visitor could open the inventory of live sessions — tenant,
subject id, session id — and press Revoke, whose handler ran on the server without a
check of its own. A hidden button is not a security boundary; this one was not even
hidden.

The route is now protected like any consumer route, and the requirement is explicit:

- `SessionManagementRoute` carries `@ProtectedBy(SessionManagementAccess.class)`. The
  evaluator reads the requirement the bootstrap published and returns `Forbidden` when
  none was published, `Unauthenticated` without a subject, and `Granted` only for a
  subject holding every required role and permission.
- `VaadinJCustosBootstrap.sessionManagementView(SecuredVisibility.Requirement)` names
  that requirement. The parameterless overload is deprecated: it leaves the route closed
  to everyone and reports `session-management-view-without-requirement`, an error in
  PRODUCTION and STRICT and a warning in DEVELOPMENT. Secure by default, loud about it.
- `SessionManagementView` gained a three-argument constructor taking the requirement.
  Its Revoke handler re-checks the current subject before it touches the store and
  audits a refused attempt as `AccessDenied`; the two-argument constructor keeps the
  requirement empty for subclasses that carry their own annotation, as the demos do.
- The type-based exemptions in `AuthorizationListener.isDenyByDefaultExempt` and in
  `VaadinRouterSecureRouteDiscovery` are gone. Error views remain exempt.

Verified by removing it: without `@ProtectedBy` the new browserless test lets an
anonymous visitor onto the view. With it, the visitor is forwarded to the login route and
the refusal is audited; a subject without the permission is refused with
`session-management:requirement-not-met`; an administrator reaches the view and revokes
exactly one session through the grid's Revoke button. The evaluator and the bootstrap
finding have their own tests.

## `sameTenant` compared a request attribute with itself (ER02, JS-SEC-069, CWE-863)

`JCustosPolicies.sameTenant(name, subjectKey, resourceKey)` read both tenants from the
same attribute map of the `AccessContext`, and the one-argument variant passed the key
`tenantId` for both sides. Any request carrying *some* `tenantId` attribute was admitted;
neither `ResourceRef.tenant()` nor the `ResourceResolver` was consulted, although the
Javadoc promised exactly that. The existing test cemented the behaviour as the success
case. An application relying on this policy for tenant isolation had none.

The policy now compares two genuinely different sources:

- the resource tenant is `ResourceRef.tenant()` when the context carries a `ResourceRef`,
  otherwise the `resourceTenantKey` attribute (resolved resource attributes first, then
  access attributes);
- the subject tenant is the `subjectTenantKey` access attribute when the adapter or
  application set one, otherwise the tenant of the current subject through the registered
  `SubjectIdResolver.tenantFor(...)`;
- the policy denies when either side is unknown, and the constructor rejects equal keys.

`sameTenant(name)` uses `subjectTenantId` and `resourceTenantId`. Attribute values may be
`TenantId` or `String`. This changes what the one-argument variant admits — from
everything to only matching tenants — which is the point.

## A class-level restriction did not reach a Method-wired REST handler (ER03, JS-SEC-070, CWE-862)

`RestAuthorizationFilter` receives the secured element as a `Method` in the usual wiring
(the demo router and every test fixture), and `JCustosAnnotationScanner` looked only at the
method's own annotations: a `@RequiresRole` or `@RequiresPermission` on the handler *class*
yielded an empty scan. Under allow-by-omission the handler then ran unguarded; under
deny-by-default every caller was refused. Meanwhile `isPublicRoute`, the start-up check in
`ClassScanningRestHandlerDiscovery` and the OpenAPI metadata all treated the class level
as applying to every method — so the start-up check reported such a handler as protected
while the filter did not protect it. The JS-SEC-040 superclass walk covered classes, not
the method-to-class step.

The scanner now falls back from a method without a restriction of its own to the
restriction declared on (or inherited by) its declaring class; an explicit `@PublicRoute`
on the method remains the opt-out and wins over the class default. Every caller of the
scanner — the REST filter, `JCustosEnforcer`, the discovery check, the OpenAPI generator —
sees the same answer. Scanner tests cover the fallback and the opt-out; the REST filter
tests wire a class-annotated handler by `Method` and show 403 without the permission, the
handler running with it, and a `@PublicRoute` method of the protected class staying public.

## Session lifetime is enforced by default (R4, JS-SEC-065, CWE-1188)

`SessionLifetimeListener` is registered for every Vaadin application and advertises idle
and absolute-lifetime enforcement, but the resolver default behind it was
`NoopSessionPolicy`: nothing was enforced unless the application registered a policy.
00.79.40 added a warning (JS-SEC-035), 00.81.00 a bootstrap finding; the default itself
stayed inert.

`JCustosServiceResolver.sessionPolicy()` now falls back to
`TimeoutSessionPolicy.secureDefault(...)`: 30 minutes idle, 12 hours absolute lifetime,
rotation after login, login route from the resolver. `findSessionPolicy()` still reports
the default as "not configured" so diagnostics can tell a default from a registration.
`NoopSessionPolicy` remains available as the explicit opt-out, and the listener now says so
in its one-time warning. The bootstrap finding `sessions/no-timeout-policy` is an INFO in
every mode — an unconfigured lifetime is no longer a silent no-op and no longer gates
STRICT — and the policy the DX bootstrap builds takes its login route from the resolver
too.

Migration: applications that registered a `TimeoutSessionPolicy` themselves see no change.
Applications that registered nothing now end idle sessions after 30 minutes and every
session after 12 hours; configure `.sessions(s -> s.timeout(...).absoluteLifetime(...))`
or register a policy to choose other limits, or register `NoopSessionPolicy` to opt out.
Verified: with no registered policy, a navigation 31 minutes after the last activity
clears the subject, forwards to the login view and audits `SessionExpired(IdleTimeout)`.


## Client address behind a reverse proxy (R2, JS-SEC-061, CWE-348)

`LoginView` took the client address from `VaadinRequest.getRemoteAddr()`, and the demos'
authentication services did the same. Behind a reverse proxy on loopback that address is
the proxy, so every client shared one brute-force bucket; with Jetty's
`ForwardedRequestCustomizer` installed, Jetty also honoured RFC 7239 `Forwarded`,
`X-Forwarded-Server`, `X-Forwarded-Port` and `X-Proxied-Https`, none of which a plain Caddy
set-up rewrites, so an Internet client could forge the address that keys the throttle. The
REST adapter recorded no client address at all.

New in `jCustos-core`, package `eu.jsentinel.jcustos.net` (all `@ExperimentalJCustosApi`):

- `ClientAddressResolver` — SPI deciding which address identifies the client, resolved
  through `JCustosServiceResolver.clientAddressResolver()` / `findClientAddressResolver()` /
  `setClientAddressResolver(...)`, SPI-discoverable via `META-INF/services`.
- `DefaultClientAddressResolver` — the default: the connection peer, no header consulted.
- `TrustedProxyClientAddressResolver` (`ClientAddressResolver.trustedProxies(...)`) — honours
  `X-Forwarded-For` only when the peer is a configured trusted proxy (addresses or CIDR
  ranges, IPv4 and IPv6); reads the header from the right, skips trusted hops, ignores
  `Forwarded`, `X-Real-IP` and friends, falls back to the peer with a one-time `WARN` for
  untrusted peers or malformed entries. IP literals are parsed without name resolution.
- `ClientRequestView` — the transport-neutral request view the resolver works on; its
  `remoteAddress()` is an `Optional<String>` that is never blank (SP06).

Adapters: `VaadinClientAddress.current()` replaces `getRemoteAddr()` in `LoginView` and in all
Vaadin demos; `RestRequest.remoteAddress()` (an `Optional<String>`, empty by default, so existing
implementations keep compiling) exposes the peer, `RestClientAddress.resolve(request)` resolves it and
`RestAccessContextFactory` records it as attribute `clientAddress` (scrubbed). The REST demos
and the enterprise `HttpExchangeRestRequest` expose their peer; `demo-rest` drops its
`X-Demo-Remote-Addr` header hack. DX: `.clientAddress(ClientAddressResolver)` on every
bootstrap registers the resolver at `install()`.

Documentation: `docs/security/deployment/reverse-proxy.md` describes both supported
topologies — the jCustos resolver with trusted peers, or Jetty's customizer with the
`Forwarded`, `X-Proxied-Https`, `X-Forwarded-Server` and `X-Forwarded-Port` headers stripped
at the proxy (Caddy fragment included) — and what not to combine.

> **Correction (00.87.00, SC185).** The list of headers for Jetty's customizer is incomplete:
> Jetty 12 also reads `X-Forwarded-Host`, `X-Forwarded-Proto`, `Proxy-auth-cert` and
> `Proxy-ssl-id`, which set the host, the scheme and `isSecure()` of the request. See Topology B
> of `reverse-proxy.md` in 00.87.00 and its "Upgrading" note.

Migration: nothing changes for direct connections. Behind a reverse proxy call
`.clientAddress(ClientAddressResolver.trustedProxies("127.0.0.1", "::1"))` (or register the
resolver programmatically) so throttling keys on the real client again. Verified: forged
`X-Forwarded-For` and `Forwarded` from an untrusted peer leave the resolved address at the
peer; the same header from a trusted peer yields the appended client address, in core,
REST and a browserless Vaadin request alike.

## Session-id rotation without `reinitializeSession`, audited with the surviving id (R1, JS-SEC-060, CWE-384)

`LoginView` rotated the HTTP session id after login through
`VaadinService.reinitializeSession(VaadinRequest)`, which Flow deprecates for removal from
25.4 in favour of `HttpServletRequest.changeSessionId()`. The audit trail also told the story
backwards: the `SessionContext` was built before the rotation, so `TimeoutSessionPolicy.onLogin`
published `SessionCreated` with the id that was about to be retired, and `SessionInvalidated`
followed for the same id — the id that actually lived on was never recorded as created.
Applications that wrote a `SessionStore` record inside `checkCredentials()` persisted that
retired id too, so revocation by id missed the live session.

`LoginView.notifyOnLogin` now rotates first, through `changeSessionId()` on the current
`VaadinServletRequest` (the servlet session object and with it the `VaadinSession`, the bound
subject and the `JCustosVersion` snapshot stay in place; only the id changes), falls back to
`reinitializeSession` only for non-servlet transports, and only then calls
`SessionPolicy.onLogin` with a context that names the new id. `SessionCreated` therefore
carries the surviving id; `SessionInvalidated` follows for the retired id with the policy's
reason. No new audit variant was added — `AuditEvent` stays sealed at 31 permits, so exhaustive
switches in `LoggingAuditSink`, `AuditQuery` and external consumers keep compiling.

New hook `LoginView.onSessionRotated(previousSessionId, currentSessionId)` (no-op by default)
runs once per login after the rotation was audited; applications create or re-key
session-keyed state there. `SessionRecord.withSessionId(...)` and the default method
`SessionStore.rekey(from, to)` (find, save under the new id, delete the old; covered by the
`SessionStoreContract` in `jCustos-persistence-testkit`) support the re-key. The four Vaadin
demos record their inventory row from the hook instead of from `checkCredentials()`.

Migration: nothing to change for applications that do not key state by session id. If a
login view records sessions itself, move that call into `onSessionRotated(...)` or re-key with
`SessionStore.rekey(previousSessionId, currentSessionId)`. Verified under browserless Vaadin
with a real `MockRequest`: the wrapped-session id differs after login, the subject bound before
the rotation is still bound afterwards, `SessionCreated.sessionId()` equals the new id and
`SessionInvalidated.sessionId()` the old one.

## Refresh-token rotation claims before it issues; replays revoke the family (ER04, JS-SEC-071, CWE-367, CWE-294)

`TokenService.rotate` persisted the successor pair through `issue(...)` and only then marked
the old token replaced. When that compare-and-set lost against a concurrent rotation of the
same refresh token, the already persisted pair was returned anyway, so two callers presenting
one stolen token both received valid pairs, and a replay of a consumed token was refused
without any audit trace.

`rotate` now claims the old token first — `RefreshTokenStore.markReplaced` is the atomic
step — and persists the successor only after the claim succeeded; nothing is written when the
claim fails, so two concurrent rotations yield exactly one pair and exactly one successor
record. A consumed token presented again, sequentially or by losing the race, is a replay:
every still-active successor reachable through `replacedByHash` is revoked (RFC 9700 token
family revocation, so the legitimate holder signs in again) and a `CredentialVerificationFailed`
with the new classification `InternalAuditEventType.REFRESH_TOKEN_REPLAY` is emitted; the
`username` carries the subject id of the family. No new `AuditEvent` variant. The revocation
instant is clamped to the successor's `createdAt`, because the losing rotation's clock reading
can predate the winner's, and the record invariant would otherwise reject it. Operators who
prefer the broader response keep `revokeAll(subjectId)`.

Verified with two threads on a real `InMemoryRefreshTokenStore` behind a read barrier, so both
read the token as active before either claims it: exactly one `Optional` is present, the
store holds the initial record and one successor, one `TokenRotated` and one replay event are
published, and the successor is revoked.

## Legacy PBKDF2 hasher: 600 000 iterations by default, stored parameters validated (ER05, JS-SEC-072, CWE-916, CWE-400, CWE-248)

Two PBKDF2 implementations ship with two wire formats. The modern pipeline
(`Pbkdf2PasswordHashProvider`, `Pbkdf2Defaults`) uses 600 000 iterations and validates its
parameters; the legacy `Pbkdf2PasswordHasher` — still the resolver fallback behind
`JCustosServiceResolver.passwordHashingService()` and the DX `.pbkdf2Defaults()` — hashed with
120 000 iterations and took iteration count and salt from the stored hash unchecked. A stored
`pbkdf2$0$…` or an empty salt made `PBEKeySpec` throw out of `verify`, and a stored
`pbkdf2$2000000000$…` pinned a CPU core per login attempt.

`Pbkdf2PasswordHasher` now defaults to `Pbkdf2Defaults.DEFAULT_ITERATIONS` (600 000), so hashes
written with the historical default report `needsRehash` and are upgraded on the next successful
login. `verify` refuses an iteration count outside `1..Pbkdf2Defaults.MAX_ITERATIONS`, a salt
outside `MIN_SALT_LENGTH..MAX_SALT_LENGTH` bytes and an empty hash segment before any derivation
runs, and a failing derivation yields `false` rather than an exception. The constructor rejects
an iteration count outside the same range and a `null` salt source. Hashes written by the old
default (16-byte salt, 120 000 iterations) still verify.

Not changed here: the resolver fallback is still this class. Switching the default to the
modern `PasswordHashingServices.defaults()` and deprecating the legacy hasher for removal is
the follow-up the review proposed for a later release; ER06 covers the DX pipeline wiring.
Verified: `verify(x, "pbkdf2$0$<salt>$<hash>")` and `verify(x, "pbkdf2$1000$$AAAA")` return
`false` without an exception, an excessive iteration count is refused in under 50 ms, and
`new Pbkdf2PasswordHasher().hash(…)` carries 600 000 iterations.

## DX credential pipeline: `.hashing(...)` and `.modern()` are wired, inert entries are reported (ER06, JS-SEC-073, CWE-684)

The `.credentials(...)` sub-builder recorded the V00.71 pipeline — `.hashing(...)`, `.modern()`,
`.pepper(...)`, `.credentialStore(...)`, `.passwordChange(...)`, `.passwordReset(...)` — in the
bootstrap state and listed every entry in `JCustosRuntime.services()` as `bootstrap-explicit`,
the same position JS-SEC-055 corrected for `.rateLimit(...)`: no module read the state, so after
`.modern()` the application still resolved the PBKDF2 fallback while the diagnostics claimed an
active Argon2id pipeline.

`JCustosServiceResolver` gains a slot for the pipeline: `credentialHashingService()` (falls back
to `PasswordHashingServices.defaults()`), `findCredentialHashingService()` (empty for the
fallback) and `setCredentialHashingService(...)`, cleared by `resetAll()`. It is distinct from
the legacy `passwordHashingService()` accessor, which keeps returning the `PasswordHasher`. The
DX bootstrap wires `.hashing(...)`, `.modern()` and `.pbkdf2Defaults()` through that slot, so
`.modern()` really activates Argon2id for everything that resolves the pipeline. The four
entries without a consumer — pepper, credential store, password change, password reset — are
no longer listed as services; they surface as `dx/credential-<entry>-recorded-not-wired`
(WARNING, a boot failure in STRICT), each with the remedy: compose the pepper into
`.hashing(PasswordHashingServices.defaults(policy, limiter, pepper))`, hand the rest to the
application's own wiring or drop the call.

Migration: applications that read their pipeline from their own wiring keep working; those
that want the configured pipeline call `JCustosServiceResolver.credentialHashingService()`.
A STRICT application that passes `.pepper(...)`, `.credentialStore(...)`,
`.passwordChange(...)` or `.passwordReset(...)` fails to boot until the inert call is composed
or removed. Verified: `.credentials(c -> c.modern()).mode(STRICT).install()` wires a pipeline
whose fresh hash reports algorithm `Argon2id` and provider `argon2id-bc`; with the wiring
removed that test and the `.hashing(...)` / `.pbkdf2Defaults()` tests fail.

## Single-use tokens: siblings retire, stores are bounded, every reset is audited (ER07, JS-SEC-074, CWE-640, CWE-770, CWE-778)

Three single-use-token services — the account-lifecycle `PasswordResetService` and
`EmailVerificationService`, and the credential-pipeline `credential.reset.PasswordResetService`
— wrote a new record on every request and never retired the earlier ones; `consume` marked only
the token presented. An older link intercepted before the user asked again therefore reset the
password a second time after the newer link had already been used. Their in-memory stores grew
without limit over the unauthenticated forgot-password path, and the credential-pipeline
service published no audit event at all.

- **Only the newest link works.** `request`/`issue` retires every open token of the subject
  before the new one is persisted; `consume` retires the remaining siblings after the single-use
  marker is set (the consumed record itself stays as the marker). The account-lifecycle
  services use `deleteBySubject`; the credential-pipeline service uses the new
  `ResetTokenStore.findByUsername(...)` and marks siblings `EXPIRED`. Implementers of
  `ResetTokenStore` must add `findByUsername`; the in-memory store is the only one shipped.
- **Bounded in-memory stores.** `InMemoryPasswordResetTokenStore`,
  `InMemoryEmailVerificationTokenStore` and `InMemoryResetTokenStore` take a capacity
  (default `CapacityBound.DEFAULT_MAX_ENTRIES`, 100 000). A full store purges consumed and
  expired records and otherwise refuses with
  `<namespace>-capacity-exceeded`, the pattern the nonce and login-attempt stores already
  follow. The stores index tokens by subject and track the earliest expiry, so sibling
  retirement is proportional to the subject's own tokens and a full store refuses in constant
  time — the first version of this change scanned 100 000 records per request and turned the
  forgot-password path into an O(n) CPU cost, which the mass-request test exposed.
- **Audit for the credential pipeline.** `credential.reset.PasswordResetService` now publishes
  `PasswordResetRequested` and `PasswordResetCompleted`, carrying the public selector, never the
  verifier; a constructor overload takes an explicit `JCustosAuditService`, the existing one
  resolves the sink per event.

Not done here: the structural consolidation into a shared `SingleUseTokenService` /
`SingleUseTokenStore` core is a design decision recorded as a question subtask under the
V00.84.00 plan; the three services keep their shapes until Sven decides.

Behaviour change to note: `revokeAll(subject)` after two requests now removes one record, not
two, because the second request already retired the first. Verified: two requests for the same
subject, consume of the second succeeds and the first validates empty; 150 000 requests keep
the in-memory store at its bound and refuse the surplus in under a second; the audit sink sees
one `PasswordResetRequested` per issue and one `PasswordResetCompleted` per consume.

## Session registry: a reused session id no longer inherits another subject's record (ER08, JS-SEC-075, CWE-613, CWE-384)

`StoreBackedSubjectSessionRegistry.register(subject, sessionId)` refreshed any record it found
under the id, regardless of the subject or status stored in it. When a container reused a
session id, or a login landed on an id whose record was already `EXPIRED` or `REVOKED`, the
record stayed bound to the previous subject with the previous version snapshot: `clearAll(A)`
ended B's session, `sessionsOf(B)` did not know it, and drift detection compared B against A's
`JCustosVersion`.

`register` now refreshes only a record that is still the same subject's `ACTIVE` session.
Anything else — another subject, or a record that is `EXPIRED` — is replaced by a
fresh `ACTIVE` record for the registering subject with its own version snapshot. Verified:
after `register(A, sid)` and `register(B, sid)`, `sessionsOf(B)` lists the id, `sessionsOf(A)`
does not, the record carries B's version and `clearAll(A)` leaves B's session alone; a record
saved as `EXPIRED` is `ACTIVE` and listed again after the next `register`; a `REVOKED` record stays
`REVOKED` (exit review XR09-7).

## A compromised credential cannot return to ACTIVE without a new secret (ER09, JS-SEC-076, CWE-284)

The credential state machine allowed `COMPROMISED → ACTIVE` and nothing else that would
rotate the secret: no transition to `MUST_CHANGE` or `RESET_PENDING`, and
`credential.reset.PasswordResetService.issue` refused a `COMPROMISED` credential as `Blocked`.
The only way back into service re-accepted the compromised hash unchanged.

`CredentialLifecycleService` now allows `COMPROMISED → MUST_CHANGE`, `RESET_PENDING` and
`DISABLED`, and no longer `ACTIVE`; `ACTIVE` is reachable again only after the rotation. The
reset service lets a `COMPROMISED` credential start a reset — the reset is the rotation — and
the subsequent `consume` writes the new hash and moves the credential to `ACTIVE`; `DISABLED`
stays blocked because re-enabling is an administrative decision. `DISABLED` additionally gains
`MUST_CHANGE` and `RESET_PENDING` as the safer re-enable paths while `DISABLED → ACTIVE` stays
available to administrators. The incident-response bulk path (`MassCredentialStatusChange`)
writes statuses directly; since SA61 it records the compromise and does not re-enable a credential
whose compromised secret was never replaced.

Verified: `isAllowed(COMPROMISED, ACTIVE)` is `false`, `isAllowed(COMPROMISED, MUST_CHANGE)` and
`isAllowed(COMPROMISED, RESET_PENDING)` are `true`; issuing a reset for a `COMPROMISED`
credential yields `Created`, consuming it ends in `ACTIVE` with a different hash; a reset for
`MUST_CHANGE` stays `Created`, for `DISABLED` stays `Blocked`.

## Emergency status change survives a failing audit sink (ER10, JS-SEC-077, CWE-703)

`MassCredentialStatusChange.forceAllToStatus` was the one place in the credential area where
`audit.publish` was not shielded against a `RuntimeException`. If the sink failed during a
pepper-compromise run, the loop ended after the first successful update, the remaining accounts
stayed `ACTIVE`, and the operator received an exception instead of the report — fail-open on an
incident path.

The publish is now guarded: a failing sink is counted in the new `Report.auditFailures`, logged
as a `WARN` through `HasLogger`, and the loop continues. `Report` gains the fifth component; the
previous four-argument constructor remains, and `total()` still sums the four outcome buckets.
Verified: with a sink that throws on every publish and three accounts, `forceAllToStatus`
returns `changed == 3` without an exception, every account is at the target status and the
report shows three audit failures.

## Five in-memory structures bounded; rate limiting checks and records atomically (ER11, JS-SEC-078, CWE-770, CWE-367)

Five in-memory structures are filled with keys an attacker chooses — client address, username,
refresh-token family id, RP session id, OAuth2 state — and were never bounded or cleaned:
`InMemoryRateLimitStore` kept every admitted event for ever (`purgeOlderThan` is called by no
shipped module) and `InMemoryRateLimitPolicy.tryAcquire` counted and recorded in two steps, so
N parallel requests at `limit - 1` all passed; `AbusePatternMonitor` emptied its deques but never
dropped a key; `InMemoryRefreshTokenFamilyStore` remembered families and revoked ids for ever;
`InMemorySessionRegistry` had no `unregister`; `VaadinSessionStateStore` kept expired entries.
JS-SEC-030, -048 and -015 had bounded their sister classes.

- **Rate limiting.** `RateLimitStore` gains `tryAdmit(key, at, since, limit)` with an
  `Admission` result — check and record as one step. The default is the old two-step sequence
  for stores that cannot do better; `InMemoryRateLimitStore` performs it atomically per key
  under `ConcurrentHashMap.compute` and drops events older than `since` on the way, so buckets
  no longer grow beyond the window. The store is bounded (`CapacityBound.DEFAULT_MAX_ENTRIES`,
  constructor overload) and evicts the key seen first in constant amortised time.
  `InMemoryRateLimitPolicy.tryAcquire` uses `tryAdmit`.
- **Abuse monitor.** Each of the three pattern maps is bounded (constructor overload with
  `maxTrackedKeys`, default `DEFAULT_MAX_ENTRIES`), the key seen first is evicted at the bound,
  and `purgeIdle(now)` removes keys whose observations all lie outside their window.
- **Refresh-token families.** `InMemoryRefreshTokenFamilyStore` is bounded for current and
  revoked families alike and forgets a revoked id after a retention (default seven days);
  constructor overload with capacity, retention and clock.
- **OIDC session registry.** `SessionRegistry` gains `unregister(sessionId)`; the in-memory
  registry implements it, is bounded, and forgets the session registered first at the bound.
  `terminate` now drops the terminated ids from the registry entirely. The new
  `VaadinSessionRegistryCleanup` (`jCustos-identity-oidc-vaadin`) is a `SessionDestroyListener`
  that unregisters the RP session when Vaadin destroys it — register it once per service.
  Implementers of `SessionRegistry` must add `unregister`; the in-memory registry is the only
  one shipped.
- **OAuth2 state in the Vaadin session.** `VaadinSessionStateStore` drops expired entries on
  every `bind` and caps pending states per session (default 32; constructor overload); at the
  cap the state expiring soonest goes first. `pendingCount()` reports the current size.

Verified: 200 000 distinct keys keep each store within its bound; 50 threads against a limit of
10 admit exactly 10; the registry is empty after every session is unregistered; with the atomic
admission and the bound removed, the new tests fail.

## Audit lines carry a session reference, not the live session id (ER12, JS-SEC-079, CWE-532)

The Vaadin adapter fills `SessionContext.sessionId` with the value of the servlet session cookie,
`TimeoutSessionPolicy` passes it into `SessionCreated`, and `LoggingAuditSink` wrote it as
`session=…` into the INFO line — likewise for `LoginSucceeded`, `LogoutPerformed`,
`SessionExpired`, `SessionInvalidated` and `SessionStale`. Anyone who reads the audit log — log
shipping, SIEM, support — could take over a running session. Tokens and API keys already
followed the hash convention.

`LoggingAuditSink` now writes `sessionRef=`, the marker `sref-` followed by the first 16 hex
characters of the SHA-256 of the session id (`SessionRef`, JS-SEC-117): stable for correlating
events of one session, useless for hijacking. The adapters now reduce at the producer as well
(JS-SEC-117: the REST and Vaadin adapters), so their events carry the reference too;
`LoggingAuditSink.sessionRef(String)` is public so dashboards and tests can compute the
same reference. Verified with a real recording SLF4J logger: a `SessionCreated` with session id
`ABCDEF0123456789` produces a line without that substring but with a deterministic `sessionRef=`,
and two events with the same id share the reference.

## A missing audit service is announced, not silently swallowed (ER13, JS-SEC-080, CWE-778)

`JCustosServiceResolver.securityAuditService()` fell back to `NoopJCustosAuditService.INSTANCE`
without a word when no `JCustosAuditService` was registered: every `publish` succeeded and nothing
was recorded. The resolver recognised the fallback by identity only, so a
`new NoopJCustosAuditService()` — which the DX bootstrap constructs for the session policy — read
as a configured audit service. The DX bootstrap reported an empty `.audit(a -> {})` but said
nothing when `.audit(...)` was never called at all.

The first fallback now logs one WARN `audit/noop-fallback` per JVM through the shared logger;
`findJCustosAuditService()` treats any `NoopJCustosAuditService` — the shared instance or a fresh
one — as "nothing configured"; and the DX bootstrap adds `audit/noop-fallback` when neither
`.audit(...)` nor a registered service exists: an ERROR in STRICT, a WARNING in every other mode. The Noop fallback is no longer cached: a
negative `ServiceLoader` result on a thread with the wrong context class loader no longer cements
itself, and a service that becomes visible later is picked up by the next lookup.
**STRICT consumers:** a STRICT bootstrap that never configured audit now fails at `install()` —
call `.audit(a -> a.logging())` (or `.ringBuffer(n)`, `.storeBacked(...)`) or register a
`JCustosAuditService` via `META-INF/services`. Verified with isolated contexts and the real DX
adapter: no SPI yields the Noop plus exactly one warning, a repeated fallback does not warn again, a service
set afterwards wins, and
an explicitly set Noop no longer reads as configured.

## Restrictions on super-interfaces are inherited; `SecuredProxy` honours deny-by-default (ER14, JS-SEC-081, CWE-862)

`JCustosAnnotationScanner` walked only the superclass chain. An interface has no superclass, so a
sub-interface that redeclared or added methods shed the `@RequiresRole` or `@RequiresPermission`
declared on its super-interface — and `SecuredProxy.wrap(...)` guards exactly such interface
types. `JCustosEnforcer.enforce(...)` returned silently whenever no restriction was found, even
with `JCustosServiceResolver.setDenyByDefault(true)`, which the REST filter and the Vaadin
navigation listener already honoured: a proxied service was allow-by-omission while the rest of
the application was deny-by-default.

The scanner now walks the implemented interfaces after the superclass chain, in declaration
order, with the most-derived restriction still winning. Under deny-by-default the enforcer denies an
element without a restriction unless it, or its class, carries `@PublicRoute` — the same opt-out
the other adapters use. Verified through the real dynamic proxy: a method redeclared on a
sub-interface and a method declared only there are both denied without the role of the
super-interface and pass with it; with deny-by-default an unannotated method throws
`AccessDeniedException`, a `@PublicRoute` method passes, and allow-by-omission is unchanged.

## Session lifetime and version drift are enforced on every RPC, not only on navigation (ER15, JS-SEC-082, CWE-613)

`SessionLifetimeListener` and `JCustosVersionEnforcerListener` were pure `BeforeEnterListener`s.
Vaadin RPC — button clicks, grid paging, `@ClientCallable` — travels through the UIDL handler and
never reaches `beforeEnter`, so a session past its absolute lifetime or with revoked roles kept
working inside the current view for as long as the user stayed there. The reverse was true as
well: only navigations advanced the last-activity marker, so a user working in one view was
logged out as idle on the next route change.

Both listeners now also implement Vaadin's `RequestHandler`. `SessionLifetimeListener` registers
itself through `ServiceInitEvent.addRequestHandler` and evaluates the policy on every UIDL
request ahead of the framework handlers; on idle timeout or absolute lifetime it drops the
subject, audits `SessionExpired`, sends the browser to the login route (the registered
`LoginListener`'s view, otherwise the resolver's login route, with the context path) and closes
the session. The request itself is never consumed. `JCustosVersionEnforcerListener` does the same
on drift — subject dropped, snapshot cleared, `SessionStale` audited, redirect to the reroute
target, session closed; applications register the same instance via
`ServiceInitEvent.addRequestHandler(listener)` (the two demos show it). Vaadin's
`VaadinSession.getLastRequestTimestamp()`, stamped by `ServerRpcHandler` on every serviced UIDL
request, now counts as activity next to the listener's own attribute; heartbeats do not.
Verified with browserless tests that drive the handlers with the UIDL mock request the servlet
would hand over: after the absolute lifetime an RPC drops the subject, audits
`AbsoluteLifetimeExceeded` and closes the session; before expiry it keeps the subject and records
the activity; a heartbeat changes nothing; a drifted version snapshot is enforced on the RPC. A
unit test shows that a 40-minute-old RPC stamp keeps a 45-minute-old session alive under the
30-minute idle default, and that the same navigation is an idle timeout without the stamp.
Browserless component events bypass the request pipeline, which is why the tests call the
handler directly instead of clicking.

## Navigation and action audit events carry the resolver's subject id, never an identity hash or `toString()` (ER16, JS-SEC-083, CWE-778, CWE-532)

`VaadinAccessContextFactory` built the `JCustosSubject` of every navigation decision from
`subject.getClass().getSimpleName() + "@" + identityHashCode` and used `subject.toString()` as the
display name, and `StaticActionAuthorizationService` audited `ActionDenied` with the same identity
handle. `AccessGranted`, `AccessDenied`, `StepUpChallenged` and `ActionDenied` therefore carried a
value such as `DemoUser@3f2a1b` that changes per object instance and cannot be correlated with
`LoginSucceeded` or `SessionExpired`, which already go through the `SubjectIdResolver`
(JS-SEC-004). Worse, `toString()` — the PII source R019 closed elsewhere — flowed into the
`AccessContext` of every evaluator as the display name.

Both paths now derive the subject id from the registered `SubjectIdResolver`; the display name is
the same value. Without a resolver (or with a blank result) the non-PII identity handle remains —
`toString()` is never used. `StaticActionAuthorizationService` gained a third constructor argument
for an explicit `SubjectIdResolver<U>`; the two-argument constructor keeps using the registered one.
Verified with a registered resolver and a subject whose `toString()` carries a credential: the
navigation context and the `AccessGranted` event carry the resolver value without an `@` suffix, no
audit field contains the credential, and `ActionDenied.subjectId()` equals
`resolver.resolve(user).value()` for both the explicit and the registered resolver. A shared facade
for the four places that derive subject ids (session policy, lifetime listener, context factory,
action service) is the subject of ER30.

## The Vaadin bootstrap's login route is honoured; logout defaults follow it and carries the session id (ER17, JS-SEC-084, CWE-684)

`VaadinJCustosBootstrap.loginRoute(...)` was recorded and then discarded at `install()`:
`JCustosServiceResolver.setLoginRouteName` had no caller outside core, so an application with
`.loginRoute("signin")` was still sent to `login` on an unauthenticated navigation and ended in
`RouteNotFoundError`. `.subjectType(...)` and `.securedComponents()` were equally inert. The
convenience constructor of `VaadinLogoutService` redirected to a hard-coded `/login`, and the
`SessionPolicy.onLogout` notification carried `sessionId == null` although the wrapped session id
was at hand — the logout audit could not be correlated with the login.

`install()` now publishes the login route to the resolver (and lists it as
`bootstrap-login-route=…` among the registered services), so `AuthorizationListener`, the
session-lifetime listener and the logout default all send users to the configured route.
`.subjectType(...)` has a consumer: it is checked against the authentication service's subject type
and a mismatch is reported as `bootstrap/subject-type-mismatch`. `.securedComponents()` is
deprecated for removal — the secured components never needed the opt-in. `VaadinLogoutService` gained
a constructor `(SubjectStore, Class<U>, VaadinLogoutGateway)` that redirects to
`"/" + loginRouteName()` resolved at logout time; the two-argument constructor uses it with the
default gateway. `VaadinLogoutGateway` gained the default method `currentSessionId()` (the default
gateway returns the wrapped session id), and the logout service passes it into the
`SessionContext` given to `SessionPolicy.onLogout`, so `SessionInvalidated` names the session that
`SessionCreated` named. Verified: a bootstrap with `.loginRoute("signin")` yields
`loginRouteName() == "signin"` and an anonymous browserless navigation to a `@RequiresRole` route
ends on the signin view; logout through the new constructor calls `gateway.redirectTo("/signin")`;
the `SessionContext.sessionId()` handed to the policy equals the gateway's session id, which for the
default gateway is the wrapped session id.

## `denyByDefault(boolean)` on every bootstrap; STRICT and PRODUCTION report allow-by-omission (ER18, JS-SEC-085, CWE-1188)

No bootstrap builder offered a deny-by-default switch, although the resolver's Javadoc asked
production applications to turn it on at bootstrap. With the flag off the adapters' startup
cross-checks returned without a finding — in STRICT too — so a `.mode(STRICT)` application with
handler discovery booted green while every unannotated handler was public.

`CommonJCustosBootstrap` gained `denyByDefault(boolean)`; `install()` publishes the value through
`JCustosServiceResolver.setDenyByDefault` before the adapter cross-checks run and lists it as
`bootstrap-deny-by-default=…` among the registered services. When the flag is off at install time,
the bootstrap reports `authorization/allow-by-omission` — an ERROR in STRICT (the install fails), a
WARNING in PRODUCTION, nothing in the development modes. **STRICT consumers:** a STRICT bootstrap
now has to call `.denyByDefault(true)` (and mark public entry points with `@PublicRoute`) to boot.
Verified with the real REST adapter: STRICT without the switch throws with the finding, STRICT with
`.denyByDefault(true)` and fully annotated handlers boots, PRODUCTION records the warning and boots,
DEVELOPMENT stays silent.

## Every REST filter renders its 401 through the configured mapper, with a challenge and an audit event (ER19, JS-SEC-086, CWE-778)

`RestAuthenticationFilter` and `RestJCustosVersionFilter` wrote status and body themselves. A
bootstrap configured with `.errorBodies(ProblemJsonErrorBodyStrategy.INSTANCE)` or
`.decisionMapper(...)` therefore changed the answers of `RestAuthorizationFilter` only: the other
two filters kept replying with the plain text `Unauthorized`, the authentication filter sent its
401 without a `WWW-Authenticate` challenge, and an anonymous request it turned away left no audit
event at all.

All three filters now render through the mapper published to `RestDecisionContext`, falling back
to `HttpStatusDecisionMapper`. That mapper adds `WWW-Authenticate: Bearer` to every
`Unauthenticated` 401 (RFC 7235 §3.1, new constant `HttpStatusDecisionMapper.BEARER_CHALLENGE`);
the version filter replaces it with its more specific `SessionStale` challenge.
`RestAuthenticationFilter` publishes an `AccessDenied` with reason `Unauthenticated:no-subject`
for a request without a subject; an expired session keeps its `SessionExpired` event. The mapper
renders a refusal and does not decide it: neither filter runs the handler, whatever the mapper
returns. **Consumers:** clients and tests that expected a 401 without a `WWW-Authenticate` header
now see `Bearer`, and audit trails gain one `AccessDenied` per anonymous request stopped by the
authentication filter. The mapper sets the problem+json body, not the `Content-Type` header — that
remains the job of the application's response adapter. Verified with the real REST bootstrap and
the three real filters: each answers a 401 with
`{"type":"about:blank","title":"Unauthorized","status":401}`, and the audit trail holds the
`AccessDenied` and the `SessionStale` event.

## `X-Forwarded-For` on several header lines no longer lets the client choose its address (SA13, JS-SEC-113, CWE-348, CWE-290)

`TrustedProxyClientAddressResolver` reads `X-Forwarded-For` from the right, but the REST path handed
it a single-valued header map, and every shipped adapter kept only the first of several lines. A
proxy that adds its own line instead of merging — HAProxy with `option forwardfor` — was thereby
dropped, and the line the client had sent decided the address: throttle buckets, audit lines and
`ipAllowList` policies followed a forged value.

`RestRequest` gains `headerValues(String)`, `RestClientAddress` resolves through it, and the
contract of `RestRequest.headers()` now states that repeated list headers are joined with `", "`
(RFC 9110 §5.3) while a repeated `Authorization`, `X-Api-Key` or `Cookie` is rejected with `400`;
the new `RestHeaderLines` implements both for an adapter. `ClientRequestView.of(String, Map)` is
deprecated in favour of the multi-valued factory, and `BearerTokenExtractor` yields no token when
`Authorization` arrives twice. **Consumers:** an adapter that reduces headers to their first line
must be changed — override `headerValues` or build `headers()` with `RestHeaderLines.joined(...)`;
as an immediate measure let HAProxy replace the header with `http-request set-header X-Forwarded-For
%[src]` (see `docs/security/deployment/reverse-proxy.md`). Verified over a real socket against a JDK
`HttpServer`: two lines, the client's first, resolve to the proxy's value, and an `ipAllowList`
policy denies.

## Policy paths require an authenticated subject (SA57, JS-SEC-157, CWE-306, CWE-684)

`JCustosEnforcer.requirePolicy` promised an `AccessDeniedException` when no subject is bound, but
evaluated the policy with an empty subject, and `RequiresPolicyEvaluator` did the same. A policy
that looks at no subject — `JCustosPolicies.timeWindow`, `ipAllowList` — therefore admitted
anonymous callers: a route carrying only `@RequiresPolicy("business-hours")` was open to everybody
during business hours.

Both paths now answer a request without a subject as unauthenticated before the policy is consulted:
`RequiresPolicyEvaluator` returns `Unauthenticated("no-subject")`, `requirePolicy` throws. A policy
that is meant to decide anonymous requests says so explicitly, with `PolicyBuilder.allowAnonymous()`
or `JCustosPolicies.anonymous(policy)`; `Policy.allowsAnonymous()` and
`PolicyRegistry.allowsAnonymous(name)` expose the opt-in. **Consumers:** an anonymous request to a
policy-protected REST route now receives `401` with a `Bearer` challenge instead of `403`, and
deployments that relied on a subject-free policy as a public gate must opt that policy in. A custom
`PolicyRegistry` whose `find` does not return its policies overrides `allowsAnonymous(String)` to
opt in. With a subject nothing changes.

## The REST version filter records a session reference, never the bearer token (SA17, JS-SEC-117, CWE-532, CWE-522)

`RestJCustosVersionContext.sessionId` was documented as an "opaque session identifier (token,
session id, …)", and the reference resolver filled it with the raw bearer token.
`RestJCustosVersionFilter` passed it on to `JCustosVersionEnforcer`, which stores it verbatim in the
`SessionStale` event; only `LoggingAuditSink` reduced it to a reference (ER12), while the ring
buffer, store-backed audit and the integrity chain kept a credential that remains valid in the token
store after the drift.

The filter now hashes at the producer: the event carries
`RestJCustosVersionFilter.sessionReference(sessionId)`, the marker `sref-` followed by the first 16
hex characters of the SHA-256 — the value `LoggingAuditSink.sessionRef` computes. The Javadoc of `RestJCustosVersionContext`,
`JCustosVersionEnforcer` and `SessionStale` now says that the identifier must be non-secret, never
the token itself. **Consumers:** `SessionStale.sessionId` of REST events is a reference from
00.84.00 on; anything that compared it with its own session id must compute the same reference.
Verified with the real filter and the real composite audit service: after a version drift no field
of the event contains the token, and two events of one token share the reference.

## `PostLogoutRedirectValidator.allowOnly` compares the host in every case (SA19, JS-SEC-119, CWE-601, CWE-20)

`allowOnly` promised an exact comparison of scheme, host, port and path, but fell back to an empty
host when `URI.getHost()` returned `null`. That happens for names Java does not accept as a server
authority — an underscore as in `my_app.example.com` is enough — and an allow-list with such an
entry matched every other unparsable host with the same scheme and path, for instance
`https://evil_site.attacker.test/bye`.

An `http`/`https` entry without a parsable host is now refused with an `IllegalArgumentException`
when the validator is built, and a candidate without one is never allowed. URIs with user
information (`https://anything@app.example.com/bye`) are refused on both sides, and the default port
is normalised, so `https://app.example.com:443/bye` matches the entry without a port. Non-web
schemes with an unparsable host compare on the raw authority, opaque URIs on their scheme-specific
part. **Consumers:** an allow-list containing an underscore host or user information now fails at
start-up; use a name `java.net.URI` parses. The default validator `permitAll()` is unchanged.

## The OAuth2 REST callback is bound to the browser by default, and the binding cannot be weakened (SA20, JS-SEC-120, CWE-352, CWE-565)

The two-argument constructor of `OAuth2CallbackHandler` installed `CallbackStateBinding.unbound()`
and merely logged a warning: any caller presenting a still-open `state` completed the login, which
is the login CSRF the binding of 00.81.00 was introduced to stop. That constructor now binds with
`CallbackStateBinding.hostCookie()`; a callback without the `__Host-JCustosOAuth2State` cookie is
answered with a generic `400` and the single-use `state` stays unconsumed. An integration that binds
`state` itself says so by name with `OAuth2CallbackHandler.withoutUserAgentBinding(flow, sink)`, and
every handler built without a binding logs `oauth2/state-unbound`.

The cookie binding itself is tightened: `hostCookie(String)` and `hostCookieHeader(String, String)`
reject names without the `__Host-` prefix — without it the browser guarantees neither the host
binding nor `Path=/` — and a callback carrying the binding cookie twice, or several `Cookie` header
lines, does not match. **Consumers:** code that used the two-argument constructor must emit
`CallbackStateBinding.hostCookieHeader(state)` when it starts the flow, or switch to the explicitly
unbound factory; custom cookie names need the `__Host-` prefix.

## A reset request no longer locks the account (SA21, JS-SEC-121, CWE-645, CWE-640, CWE-799)

`credential.reset.PasswordResetService.issue` moved an `ACTIVE` credential to `RESET_PENDING`, and
nothing ever moved it back: anyone who knew a username could close the password login of its owner,
and every further request retired the link the owner had just received. A reset request is
unauthenticated, so it now leaves the status of a usable credential alone; the reset runs alongside
the password login until `consume` replaces the password. Only a `COMPROMISED` credential still
enters `RESET_PENDING` (JS-SEC-076), and it returns to `COMPROMISED` when its last open link lapses
— adapters trigger that check with `releaseLapsedReset(username)`.

The service gained a throttle seam, `withAbuseDetection(...)`: a request the throttle refuses issues
no token and retires no link, while an accepted request still makes the older links worthless. The
per-username counter for `RESET_REQUEST` in `InMemoryAbuseDetectionService` now counts accepted
requests instead of being cleared by them, so the documented limit (delay from the fourth, block
from the seventh request per hour) applies to existing accounts for the first time. **Consumers:**
integrations that read `RESET_PENDING` as "reset outstanding" for ordinary accounts no longer see
it; accounts that an earlier version left in `RESET_PENDING` leave it through a completed reset.
`ResetTokenStore` gained default methods a third-party store may override.

## Token-bearing records no longer print their token (SA27, JS-SEC-127, and ER21, JS-SEC-088, CWE-532)

Seven records relied on the compiler-generated `toString()` and with it printed a reusable secret
into any log line or exception message that stringified them: `HeaderValue`,
`TokenService.TokenPair`, the three `IssuedToken` records of the remember-me, password-reset and
email-verification services, `JCustosNotification` with its `tokenPlain` attribute, and
`CreateInitialAdminCommand`. All of them now mask the secret and keep the other components readable.
Which notification attributes count as secret is decided in one place,
`JCustosNotification.isSensitiveAttribute`, used by the record and by `LoggingNotificationSender`
alike. A structural test walks every record of `jCustos-core` and fails when one with a
secret-bearing component keeps the generated `toString()`, so the next record of this kind cannot
slip through.

## Password change and reset invalidate what the old password issued (SA28, JS-SEC-128, CWE-613, CWE-640, CWE-367)

A reset link issued before a password change stayed valid after it, neither flow revoked sessions or
tokens, and `consume` wrote the new hash before it claimed the token, so two requests with one link
could both write a password. `PasswordChangeService.withResetTokenStore(...)` now retires the open
links of the account after a change, and `consume` claims the token first and writes only when the
claim succeeded; a token whose claim succeeded stays spent. Both services accept an optional
`CredentialChangeListener`; the shipped `RevokingCredentialChangeListener` raises the subject's
security version and revokes its remember-me and refresh tokens.

`StoreBackedRememberMeService.rotate` exchanges a remember-me token on every use, and a token that
was already exchanged revokes all remember-me tokens of the subject when it is presented again —
with a store that records rotated tokens, which both shipped stores do (the Eclipse-Store store
since the addition further down). All of this is
additive: an application that does not configure the new collaborators behaves as before, except
that a reset token whose claim succeeded is spent even when the hash write then fails.

## A revocation during refresh-token rotation is no longer lost (SA29, JS-SEC-129, CWE-367, CWE-613)

`TokenService.rotate` checked a token, claimed it and stored its successor in three separate store
calls; a logout between check and claim was ignored, and a `revokeAll` between claim and save left
the successor alive. `RefreshTokenStore` gained an atomic `rotate(oldHash, successor, now)` that
claims only a record which is neither replaced nor revoked nor expired and stores the successor in
the same step, and `revokeAll` now leaves an "invalid before" mark that refuses tokens from
operations that started earlier. The in-memory and the Eclipse-Store implementation provide both; a
third-party store inherits default methods that keep the earlier behaviour and should override them
— the testkit contract checks the new operations (`implementsAtomicRotation()` opts out).

Revoking a token that was already rotated now also revokes its successors, and the family walk after
a replay re-reads each record after revoking it. **Consumers:** `TokenService.issue` throws an
`IllegalStateException` (`authentication/refresh-token-superseded`) in the rare case that a
`revokeAll` for the same subject overtook it; `EclipseStoreJCustosRoot` gained the field
`refreshTokenInvalidBefore`, which roots stored before 00.84.00 receive on first use.

## A planted bootstrap token file is not adopted (SA30, JS-SEC-130, CWE-345, CWE-732, CWE-613)

In `PERSISTENT_FILE` mode start-up reused whatever token file it found, and a creation instant in
the future never expired — a local user with write access to the token path could plant a token and
create the first administrator with it. `FileBootstrapTokenStore.load()` now adopts a file only when
it can have been written by the store itself: on POSIX a regular file owned by the process user with
no access for group or others, and on every platform a token in the generator's format. A rejected
file is reported with a warning and treated as absent, so start-up generates a fresh token and
replaces the file; a creation instant more than five minutes ahead counts as expired. On filesystems
without POSIX attributes owner and permissions still cannot be checked (JS-SEC-016). **Consumers:**
token files that were written by hand or provisioned with wider permissions are no longer accepted;
on a read-only mount start-up then fails when it tries to replace the file.

## The `@Secured` processor guards every restriction annotation and honours deny-by-default (SA56, JS-SEC-156, CWE-862, CWE-1068)

`SecuredAnnotationProcessor` lowered five annotations and nothing else. `@ProtectedBy` on a method
and every consumer-defined annotation that is meta-annotated with `@JCustosAnnotation` produced a
plain `super` call without a compiler message, an annotated `protected` or package-private method
was left out of the wrapper altogether, and deny-by-default had no effect, because the wrapper
called the explicit enforcer API instead of `JCustosEnforcer.enforce` — while `SecuredProxy`
enforced all of it at run time. The wrapper now routes every restriction it does not lower natively,
every restriction inherited from a superclass or an interface, and every method without a
restriction through `JCustosEnforcer.enforce(Method, Class)`; the `Method` is resolved once in a
static field, and a wrapper that cannot resolve it fails its class initialisation instead of running
unguarded.

A restriction annotation on a method the wrapper does not override — `final`, `static`, `private`,
`protected`, package-private, an `Object` method, or one excluded through `@SkipProxy` or
`excludeMethodNames` — is the compile error `processing/unenforceable-security-annotation`, and a
native and a custom restriction on one element fail with `processing/multiple-security-annotations`.
**Consumers:** builds that relied on such an annotation being ignored fail until the method is made
public or the annotation is removed; with deny-by-default switched on, un-annotated methods of a
generated wrapper are denied unless they carry `@PublicRoute`. A restriction on an interface or
superclass method that the `@Secured` class overrides without repeating it is enforced as well (see
SA59 further down). Verified by compiling, loading and
calling generated wrappers: 432 decisions over seven fixture classes are identical on the
`SecuredProxy` path and in the wrapper.

## bcrypt hashes are NUL-terminated; legacy hashes keep verifying and are rehashed (SA33, JS-SEC-133, CWE-327, CWE-521)

`BcryptPasswordHashProvider` handed the raw UTF-8 bytes of the password to Bouncy Castle's low-level
`BCrypt.generate`, without the terminating NUL byte of standard bcrypt. Blowfish repeats its key
cyclically, so `abc`, `abcabc` and `abcabcabcabc` derived the same hash: a periodic password
verified with its shortest period. New hashes append the terminator and record it in the envelope as
`term=1`; their derived bytes equal OpenBSD bcrypt (`$2a$`/`$2b$`/`$2y$`) for the same password,
salt and cost, proven against Bouncy Castle's `OpenBSDBCrypt` and published test vectors. An
envelope without `term` is a legacy hash: it still verifies in the old framing, so nobody is locked
out, and `needsRehash` reports `PARAMETERS_OUTDATED` for it under every policy whose bcrypt defaults
come from `BcryptDefaults.defaultParameters()`. `hash` now accepts at most 71 UTF-8 bytes (the
terminator takes the 72nd) and rejects the empty password and any password containing U+0000 with
dedicated exceptions; a candidate containing U+0000 never matches a new hash.

**Operators:** the weakness of an existing bcrypt hash ends only when it is rehashed, on the user's
next successful login. A policy that assembles its bcrypt default parameters by hand must add
`term=1` (`BcryptParameterNames.TERMINATOR`) to them to obtain the rehash signal. Rehash code must
expect `BcryptInputTooLongException` for a legacy password of exactly 72 bytes, and
`BcryptNulCharacterException` for one containing U+0000, and ask for a new password. Hashes written
by this release cannot be verified by an earlier one, so a rollback after users have logged in locks
those users out.

## `SecuredUi.component(...)` hides a denied component without `HasEnabled` (SA53, JS-SEC-153, CWE-636, CWE-200)

In the default HIDE mode `SecuredVisibility.apply` called `setVisible(false)` and then
`setEnabled(true)`, and for a component without `HasEnabled` the builder mapped "enabled" to
`setVisible(true)`. A denied `Composite`, custom `@Tag` component or `Icon` therefore stayed visible
to every visitor, with its content and server-side listeners. Enabling such a component is now a
no-op and disabling hides it, and the HIDE branch calls `setVisible(false)` last. Verified for a
`Composite`, a custom `@Tag` component and an `Icon`: hidden for anonymous visitors and subjects
without the role in every mode, visible for an authorised subject.

## An empty role or permission list no longer means "everyone" (SA35, JS-SEC-135, CWE-636, CWE-863)

`SecuredUi.requiresRole()` and `requiresPermission()` accepted an empty array — typically read from
configuration — and produced an empty requirement, which `SecuredVisibility` admitted for every
visitor, anonymous ones included. Both methods now reject an empty array with
`IllegalArgumentException`, and `SecuredVisibility.apply` denies every requirement when no subject
is bound. An empty `Requirement` passed directly to a secured component still admits any
authenticated subject. **Consumers:** an affordance meant for everyone needs no secured component;
code that passed an empty array now fails when the component is built instead of silently opening
it.

## A denial whose reroute target is not registered no longer renders the protected view (SA52, JS-SEC-152, CWE-636, CWE-285)

`AuthorizationListener` answered `Unauthenticated` and `StepUpRequired` with
`event.rerouteTo(route)`. Vaadin treats a reroute to an unregistered route as a no-op, so without a
view under the login route (and no `LoginListener`) or under the step-up route, the protected view
was instantiated and rendered while the audit trail recorded `AccessDenied`. Both decision mappers
now resolve the target first, and the listener enforces a post-condition: every denial that leaves
the event without a reroute or forward target ends in the error view for `SecurityException`. An
application whose login view is registered under another name keeps working, because an anonymous
visitor is forwarded to the login view of the registered `LoginListener`.

The bootstrap reports `vaadin/login-route-unresolved` and `vaadin/step-up-route-unresolved` where
the route registry is readable — a WARNING, and an ERROR in STRICT and PRODUCTION for the login
route and for an explicitly configured step-up route; the default step-up route without a view stays
a WARNING in every mode. **Consumers:** register a view under the step-up route before using step-up
policies, and publish a non-default login route with `.loginRoute(...)`. A `Reroute` marked as
forward to a route that is not a server-side route no longer becomes a client-side forward; it ends
in the error view.

## Restrictions on router layouts and composed annotations are enforced (SA54, JS-SEC-154, CWE-862)

The navigation listener scanned only the navigation target, and the scanner recognised only
annotations carrying `@JCustosAnnotation` directly. `@RequiresRole("ADMIN")` on a parent layout, or
on an annotation type such as `@AdminOnly`, compiled and protected nothing. The listener now
evaluates the restriction of every layout in the chain together with that of the target, and all of
them must grant; the scanner resolves a restriction declared on an annotation type one level deep,
with the "one restriction per element" rule unchanged. `@PublicRoute` on a view does not lift the
restriction of its layout — a public view, the login view and the step-up view have to live outside
a restricted layout.

The start-up discovery uses the same `RouteRestrictionResolver` as the listener, so a route
protected through its layout is no longer reported as un-annotated and policies referenced from
layouts are cross-checked. Composed annotations take effect in the REST and standalone adapters as
well.

## The logout-token validator enforces issuer, audience and the replay window itself (ER20, JS-SEC-087, CWE-287, CWE-294)

`DefaultLogoutTokenValidator` relied on the composed `JwtValidator` for `iss` and `aud`, while the
bootstrap permits a validator without either expectation. Whoever reused such a validator accepted
the logout token of every tenant sharing the signing keys and terminated sessions on a stranger's
request. The validator now takes the expected issuer and client id in its constructor and checks
both itself, as `DefaultIdTokenValidator` has done since JS-SEC-007; a mismatch is reported as
`JwtInvalid` with `claims/iss-mismatch` or `claims/aud-mismatch`. It also requires `exp` and `iat`,
rejects a token issued more than ten minutes ago, and remembers a `jti` until the token itself can
no longer be accepted instead of for a fixed ten minutes. **Consumers:** the constructors without
issuer and client id are deprecated and reject every token — back-channel logout stops working until
the call site moves to `new DefaultLogoutTokenValidator(jwtValidator, issuer, clientId[,
jtiStore])`; a warning `logout-token/no-expectations-configured` is logged at construction. Logout
tokens without `exp` or `iat` are no longer accepted.

## The OIDC logout adapters forward a post-logout redirect only to targets on an allowlist (ER22, JS-SEC-089, CWE-601)

`new RpInitiatedLogoutInitiator()` validated with `PostLogoutRedirectValidator.permitAll()`, and both OIDC logout adapters were built on it: `AbstractOidcLogoutView` kept such an initiator in a private field without a hook, and the two-argument constructor of `OidcLogoutHandler` fell back to it without a word. Every `post_logout_redirect_uri`, including one taken from the request, was sent to the provider, whose registration check was the only protection against an open redirect after logout; the allowlist of 00.82.00 was opt-in and could not be configured in the Vaadin view at all (SA19 hardened `allowOnly` itself, not the default). The no-argument constructor now has no allowlist: it refuses every `post_logout_redirect_uri` with the `IllegalArgumentException` an allowlist raises for a target it does not contain, and logs `oidc/logout-redirect-unvalidated` once per JVM. A logout without a `post_logout_redirect_uri` is unaffected. `AbstractOidcLogoutView` gains the hook `initiator()`, `OidcLogoutHandler` takes the initiator through its three-argument constructor, `PostLogoutRedirectValidator.permitAll()` is deprecated, and the refusal message scrubs the target, since `java.net.URI` admits format characters such as U+202E. **Consumers:** a logout that sends a `post_logout_redirect_uri` has to name it: override `initiator()` in the logout view, or pass an initiator to `OidcLogoutHandler`, with `new RpInitiatedLogoutInitiator(PostLogoutRedirectValidator.allowOnly(URI.create("https://app.example/signed-out")))`. Without that, the Vaadin view ends the local session only and sends the browser to `localLogoutTarget()`, leaving the provider session open, and `OidcLogoutHandler.handle` throws `IllegalArgumentException` instead of answering `302`. Replace calls to `permitAll()` with `allowOnly(...)`.

## A consumer accepts a signed envelope only within its own maximum acceptance window (ER27, JS-SEC-094, CWE-770)

The producer chose `expiresAt` alone: the consume pipeline only checked that an envelope had not expired, and the replay store kept its id until that instant. Anyone holding a trusted signing key — compromised or misconfigured — could therefore fill the replay store with ids valid until the year 9999. The entries outlived the key's revocation, and the store's capacity eviction then dropped legitimate ids instead, reopening in-window replays. `ConsumePipeline` now has a maximum acceptance window (`DEFAULT_MAX_ACCEPTANCE_WINDOW`, one hour). An authenticated envelope whose declared window (`expiresAt - issuedAt`) or remaining window (`expiresAt - now`) is longer is rejected as `AcceptanceWindowExceeded` before replay store or sequence are touched, so no id is remembered longer than the maximum. The rejection is reported like other authenticated rejections: an `EnvelopeRejectedEvent` with reason `acceptance-window-exceeded` under the envelope's tenant, the log code `events/acceptance-window-exceeded`, and a dead letter with reason `EXPIRED` under `ConsumeFailurePolicy.operationalDefaults()`. `SignedJCustosEventEnvelope` now refuses an `expiresAt` before `issuedAt`, and `PublishPipeline` refuses a negative time to live. **Consumers:** if your producers sign with a time to live longer than one hour, pass the maximum through the new `ConsumePipeline` constructor that ends in `Duration maxAcceptanceWindow`, and allow for clock drift. Exhaustive switches over `JCustosEventVerificationResult` and `ConsumeFailurePolicy.FailureKind` need the new case. An envelope whose `expiresAt` precedes its `issuedAt` no longer decodes. The enterprise publish endpoint answers `AcceptanceWindowExceeded` with `400`.

## `resetAll()` now returns the security context to a fresh state, including the JWT validator (ER29, JS-SEC-096, CWE-459)

`JCustosServiceResolver.resetAll()` and `JCustosContext.resetAll()` cleared every cached and installed service except the `JwtValidator` installed through `.jwt(...)` or `setJwtValidator(...)`. Because `JCustosTestExtension` calls `resetAll()` before and after every test, a validator installed in one test stayed active in the next: test outcomes depended on execution order and could be falsely green, and an application that reset the resolver before re-bootstrapping kept validating tokens with the old validator. `resetAll()` now clears the validator as well. A new reflection-based guard test fills every slot of `JCustosContext` and every static slot that `JCustosServiceResolver.resetAll()` is documented to clear, and fails the build if a reset leaves any of them populated. It also requires every process-wide mutable static in jCustos-core to be either reset or listed as a documented exception, such as the JVM-wide warn-once flags of the Noop fallbacks, which deliberately survive a reset. **Consumers:** code that calls `resetAll()` and expects the JWT validator to survive must install it again afterwards. Tests that cleared the validator by hand with `setJwtValidator(null)` keep working, and the call is no longer needed.

## The login policies can lock a client address that sprays passwords across many accounts (R3, JS-SEC-062, CWE-307)

Both shipped policies counted failures per account only: `(user name, address)` and the user name alone in `InMemoryLoginAttemptPolicy`, the `(tenant, user name, address)` tuple in `StoreBackedLoginAttemptPolicy`. One address that tried a password or two against each of many accounts therefore never reached a threshold. The new experimental `LoginAttemptLimits`, the successor of the unchanged `LoginAttemptConfiguration`, carries an optional `AddressLimit`. With it, both policies keep a third counter on the client address alone, with its own threshold, window and lockout (progressive in memory, flat in the store-backed policy). It counts failures only - logins in flight from the address are not reserved against its threshold (RF03, decision F30) - shares the capacity bound, and a live lockout is never evicted. A successful login does not reset its counter. An IPv6 client is counted per /64 prefix by default, an IPv4 client exactly (decision F22). An address lockout is audited as `BruteForceLimitReached` with an empty user name and the counted address or prefix as client address. The store-backed policy counts the address on `LoginAttemptKey.forAddress(tenant, ip)`, whose reserved user id is `#address`; user names that start with `#` are escaped by `LoginAttemptKey.accountUserId`, and the Eclipse-Store format is unchanged. `InMemoryLoginAttemptStore`, and with it the Eclipse-Store adapter, remembers the limits of account keys and address keys separately, so an address lockout restored after a restart keeps its own window. **Consumers:** nothing changes without configuration. Switch the counter on with `LoginAttemptLimits.defaults().withAddressLimit(...)` and the new `LoginAttemptLimits` constructors of both policies, or with `security.login.attempts.address.threshold` (plus `.window`, `.initial-lockout`, `.max-lockout`, `.ipv6-prefix`) and `LoginAttemptConfigurationLoader.loadLimits()`. Choose the threshold with the clients in mind that share one address, and register a `ClientAddressResolver` behind a reverse proxy, or every client shares the proxy's address. With the store-backed policy, an account whose name starts with `#` is counted on a new key after the upgrade. `StandaloneLoginFlow` applies the counter through its new `login(credentials, username, clientAddress)` (decision F23).

## Concurrent credential checks can be bounded; a login that finds every slot busy is deferred, not counted (R3, JS-SEC-063, CWE-770)

A flood of logins for many distinct accounts ran a full credential check for each one in parallel: a memory-hard KDF, a directory lookup. The KDF limiter bounded only applications that hash through the jCustos pipeline. The new default method `LoginAttemptPolicy.credentialCheckGate()` returns a `CredentialCheckGate`, unbounded by default; with `LoginAttemptLimits.maxConcurrentCredentialChecks` set, the shipped policies hand out a gate with that many permits. `LoginView` and `StandaloneLoginFlow` enter it after `beforeAttempt` and leave it as soon as `checkCredentials` has returned. When no permit becomes free within `gateWait` (default 250 ms, at most 10 s), the attempt is deferred. The credentials are not checked and the reservation is given back with `abandonAttempt`. Nothing is counted, no `LoginFailed` is written, `RateLimitExceeded` with the scope `login:credential-check` is audited at most once a second, with the number of deferrals in `eventsInWindow` (RF11), and `bruteforce/credential-check-deferred` is logged at most once a minute. `LoginView` calls the new hook `reactOnCredentialCheckDeferred(Duration)`, which defaults to `reactOnVerificationUnavailable()`. `StandaloneLoginFlow` throws the new `CredentialCheckDeferredException`, a subclass of `CredentialVerificationUnavailableException` that carries `retryAfter()`. The new `RestThrottleResponses` answers 429 with a `Retry-After` in whole seconds, rounded up. `demo-rest` and the three REST skill demos use it and run their password check inside the gate. **Consumers:** nothing changes without configuration: `withMaxConcurrentCredentialChecks(...)`, or `security.login.attempts.max-concurrent-checks`, `.gate-wait`, `.gate-retry-after` read through `LoginAttemptConfigurationLoader.loadLimits()` and handed to a policy constructor (in 00.84.x no shipped default reads these keys by itself; since 00.85.00 the resolver default and the no-argument constructors do, SB68). A REST login handler of your own enters `policy.credentialCheckGate()` the same way and answers a deferral through `RestThrottleResponses`. A view that overrides `throttleLoginAttempts()` to return `false` does not enter the gate. `CredentialVerificationUnavailableException` is no longer final. The demos now round their `Retry-After` up instead of down.

## A documented timing contract for `checkCredentials`, and a helper that costs one KDF run with or without an account (R3, JS-SEC-064, CWE-208)

`AuthenticationService.checkCredentials` said nothing about unknown accounts. The typical implementation returned at once when the user was not found, while a known account cost a full KDF run, so the response time told an attacker which user names exist. The method's Javadoc now states the contract: an unknown account costs about as much as a known account with a wrong password and gets the same answer; the difference is reduced, not made constant. The new `ConstantCostCredentialCheck.verify(Optional<String> storedHash, char[] password, PasswordHashingService)` verifies against the stored hash. When there is none, or it is blank, it runs the pipeline's dummy verification under the active policy and through the same KDF limiter. A dummy path that answers `Verified` is turned into `INVALID_CREDENTIALS`, and a shed dummy verification answers `TEMPORARILY_UNAVAILABLE`, as a shed real one does. With the Bouncy Castle modern profile, the dummy path runs Argon2id with the cost parameters of a real verification. **Consumers:** an `AuthenticationService` with its own user directory switches its password check to the helper and keeps throwing `CredentialVerificationUnavailableException` for a shed result. Nothing changes for code that does not use it.

## Audit records and audit lines name the request they belong to; `X-Request-ID` is taken only from a trusted proxy (R5, JS-SEC-066, CWE-778)

Audit events carried no request identifier, so an audit record could not be matched with the reverse proxy's log line for the same request. jCustos now decides a correlation id per request through the new `CorrelationIdResolver` SPI (`JCustosServiceResolver.correlationIdResolver()` / `findCorrelationIdResolver()` / `setCorrelationIdResolver(...)`, discoverable through `META-INF/services`, cleared by `resetAll()`; DX: `.correlationIds(resolver)` on every bootstrap). The default `TrustedPeerCorrelationIdResolver` takes `X-Request-ID` only when the connection peer is a proxy that the registered `ClientAddressResolver` trusts (new default method `ClientAddressResolver.trustsPeer`, implemented by `TrustedProxyClientAddressResolver`), only from exactly one header line and only when the value has 1 to 128 characters from `[A-Za-z0-9._:-]` (`AuditEnvelope.MAX_CORRELATION_ID_LENGTH`, `AuditEnvelope.isValidCorrelationId`); every other request gets a server-side UUID, and a client can no longer choose the id its requests are filed under. `AuditCorrelation` carries the id for the thread that serves the request: jCustos-vaadin registers `VaadinAuditCorrelation`, a request interceptor that opens the scope when a request starts and closes it when it ends, and `RestAuthenticationFilter` and `RestAuthorizationFilter` run inside `RestAuditCorrelation.run(...)`. `StoreBackedJCustosAuditService` stores the id with the envelope, and `LoggingAuditSink` ends the line with `corr=<id>`, scrubbed like every other field. Outside a request - background threads, `UI.access` from another thread, standalone applications - the field is absent and no id is invented. The in-memory and Eclipse-Store audit stores persist the id; envelopes written by earlier releases load without one. **Consumers:** `AuditEnvelope` has a fourth component, `correlationId`. The three-argument constructor remains, but record deconstruction patterns with three components no longer compile. `AuditEventStore` has a new method `append(TenantId, AuditEvent, String correlationId)`; its default drops the id, so a custom store must override it, and `AuditEventStoreContract` now fails for a store that does not. Audit lines written inside a request end with `corr=`. Behind a reverse proxy, let the proxy set the header and replace any value the client sent (Caddy: `header_up X-Request-ID {http.request.uuid}`) and register the proxy with `ClientAddressResolver.trustedProxies(...)`. Code that audits outside the REST filters, such as an application's own login handler or `RestJCustosVersionFilter`, should run inside `RestAuditCorrelation.run(...)`; a Vaadin request interceptor that an application registers from a service-init listener loaded after jCustos-vaadin audits without the id.

## Every Vaadin site derives the subject id through one facade: the resolver, else the identity handle, never `toString()` (ER30, JS-SEC-097, CWE-1041, CWE-532, CWE-778)

The sequence subject type → `SubjectStore` → current subject → roles → subject id was written out six times in the Vaadin stack (`VaadinAccessContextFactory`, `SecuredVisibility`, the starter's `PolicyVisibility`, `LoginSessionRotation`/`LoginView`, `SessionLifetimeListener`, `JCustosVersionEnforcerListener`/`SessionTermination`), with four id derivations and differing error handling. Without a `SubjectIdResolver` the policy context of `SecuredUi.requiresPolicy(...)` used `String.valueOf(user)` as subject id and display name, so a subject's `toString()` — often an e-mail address or a password hash — reached every policy; the session-rotation audit after a login carried an empty id; navigation and the lifetime listener used an identity handle. The three secured components each carried an identical private target adapter, while only `SecuredUi`'s copy had the JS-SEC-153 semantics. The new experimental `eu.jsentinel.jcustos.authorization.api.CurrentSubject` (`subjectType()`, `current()`, `currentPropagatingFailures()`, `subjectIdOf(Object)`, `currentJCustosSubject()`, `clear()`) is now used by all six sites. Its one rule: the registered resolver's value; without one — or when it fails or yields a blank value — the identity handle `SimpleClassName@identityHash`; never `toString()`, never empty. Lookups never throw and read failures as "no subject"; the session-lifetime check uses `currentPropagatingFailures()`, so an unreadable subject store still stops the request. `SecuredVisibility` resolves roles and permissions before handing out its view, so a failing `AuthorizationService` denies the affordance instead of throwing out of `apply(...)` and the secured components' constructors. The new public `eu.jsentinel.jcustos.components.ComponentTarget` replaces the four adapters. The Vaadin DX bootstrap reports `audit/no-subject-id-resolver` when no resolver can be resolved (none or several registered): a WARNING, an ERROR in STRICT; `JCustosDiagnostics.inspect()` lists it as well. **Consumers:** without a `SubjectIdResolver` the policy context of `SecuredUi.requiresPolicy(...)` now carries the identity handle instead of the subject's `toString()`, and the `SessionInvalidated` event of the session rotation after a login (`LoginView`, OAuth2 callback) the identity handle instead of an empty id. A STRICT `VaadinSecurity.bootstrap()` without a resolver now fails at `install()`; register one via `.sessions(s -> s.subjectIdResolver(...))`, `@JCustosAutoService(SubjectIdResolver.class)` or `META-INF/services`; other modes log the warning. A resolver that throws no longer fails the session-lifetime check or the rotation audit: the identity handle stands in and a WARN is logged per failure. `LoginSucceeded` is emitted by applications, not by the framework's `LoginView`; its subject id is unchanged. `SessionCreated`, `SessionExpired` and `SessionInvalidated` from `TimeoutSessionPolicy` — in every adapter — now carry the identity handle instead of an empty id without a resolver. `LoginView` removes the bound subject through `CurrentSubject.clear()` and clears the token credential even when the subject cannot be removed.

## One https rule, one form-POST, one JSON reader and one callback reader for every OAuth2 and identity module (ER31, JS-SEC-098, CWE-1041, CWE-770)

The https check of the outgoing endpoints existed six times with two rules: `HttpJwksClient` and the HIBP checker accepted plain `http` to `localhost`, `127.0.0.1` and `::1` at any time, the OAuth2 clients and the two propagation strategies only with `-Djcustos.dev=true` and only for `localhost` and `127.0.0.1`. Responses were read by three JSON readers — two top-level scanners that kept `\uXXXX` escapes raw and silently took the first of two equal keys, and one full parser — the token-endpoint POST was implemented twice, and the JOSE segment counter three times. The REST OAuth2 callback read a single-valued query map and never saw a repeated `state`, `code` or `iss`. Now `EndpointSecurity.requireHttps` (jCustos-core) is the one rule: `https` with a host, or plain `http` to a loopback host only with `-Djcustos.dev=true`; a loopback host is recognised from the URI alone, without name resolution (`localhost`, `127.0.0.0/8`, `[::1]`), so `localhost.example`, `127.0.0.1.example` or `http://localhost@host` are refused, and the message names scheme and host, no longer the full URI. `BoundedJson` (jCustos-core, internal) reads every response: at most 1 MiB, nesting at most 64 levels, a repeated key refuses the document, RFC 8259 grammar, all escapes decoded; `OAuth2Json` keeps its signatures as a facade over it. `OAuth2FormPost` — client authentication, 10-second bound, 1 MiB response cap — moved to jCustos-core (`eu.jsentinel.jcustos.oauth2.http`) and carries the requests of `HttpTokenEndpointClient`, PAR, revocation, introspection, the device grant and both propagation strategies, without a new module dependency for `jCustos-propagation-oidc`. `JoseLimits.countSegments` is the one segment counter. `AuthorizationCodeFlow.CallbackParams.fromMultiValued(Map<String, List<String>>)` is the one callback reader of the REST and the Vaadin adapter and refuses a callback that repeats `code`, `state`, `error`, `error_description`, `error_uri` or `iss` (RFC 6749 §3.1); the REST handler reads the new `RestRequest.queryParameterValues()`. The release gate gained the stage `definitions` (`scripts/single-definitions.py`), which fails when one of these rules gets a second definition in the library sources. **Consumers:** a test or local setup that points `HttpJwksClient` or the HIBP checker at a loopback `http` stub — the JWKS of `jCustos-test-oidc`'s `StubIdentityProvider` included — must now run with `-Djcustos.dev=true` (`System.setProperty("jcustos.dev", "true")` in the test, or `<systemPropertyVariables><jcustos.dev>true</jcustos.dev></systemPropertyVariables>` in Surefire); without it the constructor throws `jwks/uri-not-https` or `hibp/endpoint-not-https`. A DX bootstrap in DEVELOPMENT mode with an `http://localhost` JWKS URI now reports `jwks/uri-not-https` as an ERROR and installs no validator unless the flag is set; with the flag it stays INFO, and plain `http` to any other host is an ERROR in every mode. Never set the flag in production. With the flag, `[::1]` and every `127.x` address are accepted for all endpoints. A response that is no well-formed JSON object (trailing content, a repeated key, deeper than 64 levels, an integer beyond `long`) is now malformed: the token endpoint client reports `oauth2/malformed-response`, introspection reports the token inactive, the propagation strategies throw `JCustosPropagationException`; escaped characters in string values arrive decoded. A REST or Vaadin callback that repeats a response parameter is answered with `400` or forwarded to the error target; an own `RestRequest` adapter should override `queryParameterValues()` to report every value — the default derives it from `queryParameters()` and cannot see a repetition the adapter already collapsed. Removed: `eu.jsentinel.jcustos.oauth2.internal.OAuth2FormPost` (now `eu.jsentinel.jcustos.oauth2.http.OAuth2FormPost` in jCustos-core; `requireHttps` is `EndpointSecurity.requireHttps`), `oauth2.internal.ClientAssertions` and `oauth2.internal.JwtSigners`, `identity.oidc.internal.OidcJson` (use `BoundedJson`). `propagation.oidc.http.JsonResponse` stays as a deprecated delegate over `BoundedJson` and goes in 00.85.00. The propagation strategies now send `Accept: application/json`; a client secret without a client id is no longer sent.

## The pepper reaches Argon2id and the DX bootstrap, and keys load from a PKCS12 or PKCS#11 key store or from key files (pepper support, JS-SEC-162, CWE-916, CWE-522, CWE-276, CWE-59)

Since 00.71 the credential pipeline could pepper a hash (HMAC-SHA-256 after the KDF), but nothing
wired it: every `BouncyCastleHashingServices.modern(...)` factory fixed `NoOpPepperService`, so
peppered Argon2id needed the raw `DefaultPasswordHashingService` constructor;
`.credentials(c -> c.pepper(...))` was inert and, since ER06, reported as
`dx/credential-pepper-recorded-not-wired`, a boot failure in STRICT; and the only key source was
the heap. `BouncyCastleHashingServices.modern(PepperService)` and
`modern(policy, limiter, PepperService)` now pepper Argon2id. The DX bootstrap composes
`.pepper(p)` into the pipeline that `.modern()` or `.pbkdf2Defaults()` builds, lists it in
`JCustosRuntime.services()` and reports a pepper whose active key id does not resolve to at least
32 bytes as `credentials/pepper-active-key-unresolvable` (ERROR). Next to `.hashing(instance)` —
a finished pipeline cannot be peppered afterwards — or without any pipeline, the finding remains,
now with a text that names the case and the remedy. Two new experimental key sources:
`KeyStorePepperService` reads secret-key entries of a PKCS12 file (`fromPkcs12`) or of a key store
the application has loaded, for instance a PKCS#11 token (`fromKeyStore`); the key id is the alias,
compared character for character. `FilePepperService` reads one Base64 file per key id from a
directory such as `/run/secrets`. Both load only the key ids that are named (one active, any
number retired) and fail closed at `load()`: a missing, foreign, too wide (group or others), linked,
oversized or non-Base64 file, an entry that is not an extractable secret key, or a key shorter
than 32 bytes stops the start. Keys are held as copies and handed out as copies; no key material,
file content or password appears in a message, a log line or `toString()`.

**Consumers:** a STRICT application with `.modern()` or `.pbkdf2Defaults()` and `.pepper(...)`
boots again and hashes peppered; existing unpeppered hashes keep verifying and `needsRehash`
reports `PEPPER_KEY_ROTATED`, so they are re-encoded at the next login. `.hashing(instance)` with
`.pepper(...)` still fails in STRICT: build the instance with the pepper. Nothing changes without a
pepper. PKCS12: `keytool -genseckey -storetype PKCS12 -keystore pepper.p12 -alias pepper-2026
-keyalg HmacSHA256 -keysize 256`, then `chmod 600 pepper.p12` as the user the application runs as,
and `KeyStorePepperService.fromPkcs12(Path.of("pepper.p12"), password).activeAlias("pepper-2026").load()`;
use lower-case aliases, as PKCS12 stores them. To rotate, add `pepper-2027`, load with
`.activeAlias("pepper-2027").retiredAlias("pepper-2026")` and restart. A PKCS#11 key must be
extractable, because jCustos applies the HMAC in the JVM. Key file:
`umask 077; openssl rand -base64 32 > /run/secrets/pepper-2026`, owned by the process user with
mode 0400 or 0600, then `FilePepperService.fromDirectory(Path.of("/run/secrets")).activeKeyId("pepper-2026").load()`.
Docker Swarm secrets need the process `uid` and `mode: 0400`; Kubernetes secret volumes (symbolic
links, root-owned, group-readable) are refused, and so is an `emptyDir` itself (mode 0777): an init
container that runs as the application's user copies the key into an owner-only sub-directory of an
in-memory `emptyDir`. The recipe is in `docs/security/credentials/standards/pkcs11-hsm-pepper-key.md`
and `FilePepperServiceKubernetesRecipeTest` reproduces its directory layout (decision F25). Keep the pepper away from the password database and its backups: a lost
key makes every hash peppered with it unverifiable.

## An unhandled Vaadin error shows the user a reference; the log keeps the stack trace under it (R7, JS-SEC-067, CWE-209)

Neither `jCustos-vaadin` nor the starter installed an `ErrorHandler`. An error that escaped a listener reached Vaadin's `DefaultErrorHandler`, and applications that replaced it commonly showed `throwable.getMessage()` in a notification - SQL, file paths, account data - and lost Vaadin's forwarding of the exception to a `HasErrorParameter` view, so an `AccessDeniedException` from `JCustosEnforcer` in a click listener no longer reached the denial view. The starter now ships the experimental, opt-in `eu.jsentinel.jcustos.starter.errors.JCustosErrorHandler`. It asks `ErrorHandlerUtil.handleErrorByRedirectingToErrorView(...)` first, as Vaadin's default does; otherwise it draws a 16-character Base32 reference from `SecureRandom`, logs `Unhandled error, reference <ref>` at ERROR with the stack trace - the message format carries nothing but the reference - and shows a notification with the reference only: the translation of `jcustos.error.reference` (`{0}` is the reference) or an English text; a translation without the reference is ignored. A client that went away (`DefaultErrorHandler.SOCKET_EXCEPTIONS`) is not reported. A failure inside the handler is logged and never leaves it, and an error raised while it runs on the same thread is logged with its own reference and not shown, so the handler cannot recurse. Verified through Vaadin's own `ServerRpcHandler`: a click listener that throws with a credential in its message yields a notification whose text is exactly the reference sentence and a log line with the same reference and the stack trace; an `AccessDeniedException` from `JCustosEnforcer` in a click listener and on navigation reaches a `HasErrorParameter<AccessDeniedException>` view. **Consumers:** nothing changes until an application calls `JCustosErrorHandler.install(serviceInitEvent)` from its `VaadinServiceInitListener`; every session created afterwards gets the handler. Translate the text with `jcustos.error.reference` in the application's `vaadin-i18n/translations_*.properties`; override `showReference(UI, String)` to present the reference differently. The starter's one-call installer `VaadinJCustosStarter.serviceInit(...)` installs it by default (`Options.defaults().withoutErrorHandler()` opts out); the profiles themselves do not. The starter now declares `jakarta.servlet-api` as `provided`, like the other Vaadin modules.

## `AuthorizationListener`, `LoginListener`, the OIDC logout view and `JCustosEnforcer` read the subject through `CurrentSubject` (addition to ER30, JS-SEC-097, CWE-1041)

Three Vaadin sites still looked the subject up themselves after ER30: the authorisation listener's check whether it may forward a denied visitor to the `LoginListener`'s login view (JS-SEC-152), `LoginListener.beforeEnter`, and the teardown of `AbstractOidcLogoutView`, which also derived the subject id of `LogoutPerformed` on its own and wrote an empty one without a working `SubjectIdResolver`. All three now go through `CurrentSubject`. The authorisation listener reads through `currentPropagatingFailures()` and keeps its rule that "cannot tell" counts as bound: an unreadable subject store, or an authentication service that fails or names no subject type, ends the navigation in the error view instead of sending a visitor of unknown state to a login form. `LoginListener` reads through `current()`: an unreadable store or a failing authentication service is "no subject", so a restricted target is forwarded to the login view instead of the failure escaping the listener. The logout view audits `CurrentSubject.subjectIdOf(subject)` - the id the session policy's `SessionInvalidated` of the same logout carries - and removes the subject with `CurrentSubject.clear()`, also when it could not be read. `VaadinSessionRevocation` follows with decision F21 (see the section on revocations below). **Consumers:** without a resolver - or with one that throws or returns no id - `LogoutPerformed` from the OIDC logout route now carries the identity handle `SimpleClassName@identityHash` instead of an empty subject id, and a throwing resolver is logged at WARN. `LoginListener.beforeEnter` no longer throws when the subject store or the authentication service fails; the session-lifetime check still stops a request whose subject store cannot be read. `JCustosEnforcer` in jCustos-core, which builds the `AccessContext` of every `@RequiresPolicy` and enforced method, derived the subject id itself and fell back to `user.toString()` without a resolver; it now uses `CurrentSubject.subjectIdOf(...)` and keeps its strict lookup (a missing authentication service or subject store still denies the call). Without a resolver, policies evaluated through the enforcer now see the identity handle instead of the subject's `toString()`.

## Password change and reset refuse a listed password; blocklists load from a bounded file, and one composite asks the local list before HaveIBeenPwned (password blocklists, JS-SEC-164, ER56, CWE-521, CWE-176, CWE-400, CWE-203)

`CompromisedPasswordChecker`, `LocalBlocklistCompromisedPasswordChecker` and `CompromisedPasswordPolicy` have existed since 00.71.00, but no library component used them: `PasswordChangeService` and `PasswordResetService` set any password the structural input policy accepted, a local list could only be built from an unbounded in-memory collection and folded case only, `PasswordNormalizer` had no caller, and the three hardening demos hand-wrote the combination of local list and HIBP range query. Both services now take an optional check through `withCompromisedPasswordCheck(CompromisedPasswordChecker, CompromisedPasswordPolicy)`. It runs after the structural check and before the first KDF run. The change service answers a listed password with `NewPasswordRejected(PasswordInputViolation.COMPROMISED)`; the reset service answers `Failed` without claiming the token, so the link still works with another password. A check that cannot be carried out follows `CompromisedPasswordPolicy.onFailure()`: `ALLOW` and `WARN` (logged as `credential/compromised-check-failed`) let the password be set, `BLOCK` refuses it — the change service with `VerificationUnavailable` ("try again later"), never with `COMPROMISED`, the reset service with `Failed`. The change service now also checks the structure of the new password before it verifies the current one (ER56), so a refused new password no longer tells a caller holding a foreign session whether a guessed current password was right, and costs no KDF permit. `LocalBlocklistCompromisedPasswordChecker.fromFile(Path)` reads strict UTF-8, one password per line, skipping blank lines and `#` comments, within `MAX_FILE_BYTES` (64 MiB, also enforced while reading), `MAX_ENTRIES` (2 000 000) and `MAX_LINE_LENGTH` (256 characters); a list beyond a bound or with malformed UTF-8 is refused as a whole with an `IllegalArgumentException` whose message names the bound and never a line. `fromLines(Stream<String>)` applies the same rules to lines already read. Entries and candidates are compared in `PasswordNormalizer.comparisonForm` — NFKC, then lower case under `Locale.ROOT` — so `ＰＡＳＳＷＯＲＤ` matches `password`. `CompositeCompromisedPasswordChecker.of(CheckFailurePolicy, ...)` asks its checkers in order and returns the first hit without asking the rest; a failed, silent or throwing checker counts as clean under `ALLOW`/`WARN` and is returned as `CheckFailed` under `BLOCK`. `CompromisedPasswordScreen` is the step both services run, public for adapters that set passwords elsewhere. The hardening demos and their skill templates build their preflight from the composite. **Consumers:** `PasswordInputViolation` has the new constant `COMPROMISED`; an exhaustive `switch` over it needs a new branch. Without `withCompromisedPasswordCheck(...)` nothing is checked against a list, but `PasswordChangeService` now reports a structurally invalid new password as `NewPasswordRejected` even when the current password is wrong (before: `CurrentPasswordRejected`), and `VerificationUnavailable` can also mean "the compromised-password check was unavailable under `BLOCK`". A `LocalBlocklistCompromisedPasswordChecker` built from a collection now folds NFKC and strips Unicode whitespace. jCustos ships no list: load your own with `LocalBlocklistCompromisedPasswordChecker.fromFile(path)` — for example the NCSC "Pwned Passwords top 100 000" or a SecLists `Common-Credentials` file plus your own product, company and domain names, licence checked by you — combine it with `HaveIBeenPwnedCompromisedPasswordChecker` in `CompositeCompromisedPasswordChecker.of(policy.onFailure(), local, hibp)` and pass it with the same `CompromisedPasswordPolicy` to both services; a composite built with `ALLOW` under a `BLOCK` policy fails open and is logged as `credential/compromised-check-fails-open`. The online check now runs before the current password is verified; keep the change endpoint throttled.

## A throttled request learns when a slot frees up, and a key that keeps hitting its limit can be blocked (sliding window, JS-SEC-165, CWE-684, CWE-799)

`RateLimitDecision.Throttled.retryAfter` promised the time until the oldest event in the window leaves it, but `InMemoryRateLimitPolicy` always answered with the whole window, so a client that had spent its budget early in the window was told to wait far longer than necessary. `RateLimitStore.Admission` now carries `oldestInWindow` (an `Optional<Instant>`; the two-argument constructor remains and reports none), the in-memory and Eclipse-Store stores fill it, and the policy answers `oldest + window - now` plus one nanosecond (`InMemoryRateLimitPolicy.MIN_RETRY_AFTER`), because the window includes its start: a request at `now + retryAfter` is admitted, one a nanosecond earlier is not. A store that does not report the oldest event still yields the whole window. In addition, an opt-in escalation: `new InMemoryRateLimitPolicy(store, audit, limit, window, clock, new RateLimitEscalation(throttleThreshold, escalationWindow, blockDuration))` blocks a key once it has been throttled `throttleThreshold` times within `escalationWindow`. While the block lasts the policy answers the new `RateLimitDecision.Blocked(eventsInWindow, limit, window, retryAfter, throttledCount)`, records nothing and audits its refusals as `RateLimitExceeded` at most once a second per key, with their number in `eventsInWindow` (RF11); the throttles that caused the block are spent, and `reset` lifts it. The throttles are counted in the same store under the reserved scope prefix `#throttled:`, through `tryAdmit`, so parallel throttles cannot all stay below the threshold. Blocks are kept through the new default methods `RateLimitStore.blockedUntil(key)` and `block(key, until)`: a block only ever grows, `reset` lifts it and `purgeOlderThan` drops it once it has ended. Both shipped stores implement them atomically; the Eclipse-Store adapter keeps the block with the key's events, so it survives a restart, a blocked key is not swept as dead while its block lasts, and a storage written before opens without blocks. `RateLimitStoreContract` covers the oldest event and blocks, including concurrent `block` calls; `reportsOldestInWindow()` and `keepsBlocks()` opt a store out. Without an escalation nothing changes: `Blocked` never occurs and no block is read. **Consumers:** `RateLimitDecision` (experimental) has a third variant, so an exhaustive `switch` over it no longer compiles, and code that tests `instanceof Throttled` alone lets a `Blocked` decision through once an escalation is configured; refuse everything that is not `Allowed`, or use `RestRateLimit.respond`. `RateLimitStore.Admission` has a third component; record patterns with two components no longer compile. A third-party `RateLimitStore` keeps working without an escalation; to be used with one it must implement `blockedUntil` and `block` atomically (the defaults throw `UnsupportedOperationException`, and the policy refuses such a store at construction), and it should report `oldestInWindow` from `tryAdmit`. `Retry-After` values of throttled requests get shorter and correct: they name the moment a slot frees up instead of a whole window. `purgeOldEvents` keeps what the escalation window still covers when that is longer than the window.

## `RestRateLimit` answers a rate-limit decision with 429 and `Retry-After`, a block like a throttle (sliding window, JS-SEC-165, CWE-799)

REST handlers wrote the 429 for a rate-limit decision by hand and only for `Throttled`. `RestRateLimit.respond(decision, response)`, with an overload for a body in the application's own format, writes nothing for `Allowed` and returns `false`; for `Throttled` and `Blocked` it answers through `RestThrottleResponses` (status 429, `Retry-After` in whole seconds rounded up, at least 1, the same generic body for both) and returns `true`. `demo-rest` uses it for its per-address login limit. **Consumers:** a handler that drives a `RateLimitPolicy` writes `if (RestRateLimit.respond(policy.tryAcquire(key), response)) return;`. There is no REST filter for rate limits; `.rateLimit(...)` on the DX bootstraps stays recorded, not wired (JS-SEC-055).

## The demo's login, token and password-reset handlers audit with the request's correlation id (addition to R5, JS-SEC-066, CWE-778)

`demo-rest` dispatches its login, `/api/auth/token/*` and password-reset handlers without the REST filters, so `LoginSucceeded`, `RateLimitExceeded`, `TokenRotated`, `PasswordResetRequested` and the other events they caused were stored without a correlation id. The handlers now run inside `RestAuditCorrelation.run(...)`. **Consumers:** nothing changes; an application with its own login handler wraps it the same way.

## An opt-in origin guard refuses state-changing REST requests that a browser sends for a foreign origin (CSRF, JS-SEC-163, CWE-352)

Only the OAuth2 REST callback (SA20) and the OIDC logout (SA47) were protected against cross-site request forgery; an application whose REST session rides on a cookie had nothing, and any page a logged-in user visited could make the browser send a `POST`, `PUT`, `PATCH` or `DELETE` with that cookie. The new experimental `RestOriginGuard` (jCustos-rest) checks every request whose method is not safe (`GET`, `HEAD`, `OPTIONS` and `TRACE` pass unchecked). `Sec-Fetch-Site: same-origin` or `none` passes; otherwise the `Origin` header must name the application's own origin, taken from `Host` (a default port counts as no port), or an origin of the allowlist, compared exactly on scheme, host and port. The origin `null`, a value with a path, user information, query or fragment, and a repeated `Origin` are refused, and so is a `Sec-Fetch-Site` that names another initiator without an `Origin`. A request with neither header comes from a client that is not a browser and passes, unless `MissingHeaders.REFUSE` is set. A refusal is a `403` rendered by the published decision mapper and an `AccessDenied` with reason `csrf:origin-mismatch` that carries the request's correlation id; the handler does not run. `RestSecurity.bootstrap().originGuard(guard)` installs the guard for the process (`RestOriginGuard.install`, `installed`, `reset`) and lists it as `bootstrap-origin-guard`. A CORS configuration with `allowCredentials(true)` and no installed guard is reported as `rest/credentialed-cors-without-origin-guard`: a WARNING in PRODUCTION and STRICT, INFO otherwise. `OidcLogoutHandler` delegates its `Origin` comparison to `RestOriginGuard.originAccepted(...)`. `docs/security/csrf.md` describes the threat model, why bearer tokens and Vaadin need nothing (Vaadin checks its own CSRF token on every server round trip, push message and upload), and the interplay with `SameSite`. **Consumers:** opt-in; nothing changes until a guard is installed. To enable it, call `.originGuard(RestOriginGuard.sameOrigin())` - behind a proxy that rewrites `Host`, add `.withAllowedOrigins(Set.of(...))` with the public origin and every credentialed CORS origin, because the allowlist replaces the `Host` comparison - and run `RestOriginGuard.installed()` as the first step of your router, as the `Router` of the REST skill template does. `RestAuthenticationFilter`, `RestAuthorizationFilter` and `RestJCustosVersionFilter` also run an installed guard before their own checks; a route that passes neither the router step nor a jCustos filter is not protected. The guard is not needed for bearer tokens, does not check state changes behind `GET`, lets non-browser clients through unless `MissingHeaders.REFUSE` is set, and is no defence against script on your own origin. `OidcLogoutHandler` now also refuses an `Origin` with user information, path, query or fragment, a non-http(s) origin compared with `Host`, and an `Origin` or `Host` on several lines; its `withAllowedOrigins(...)` refuses a value with a path other than `/`. A PRODUCTION or STRICT bootstrap with credentialed CORS and no guard lists one new WARNING.

## The REST version filter audits inside the request's correlation scope, and the REST skill routers run each request in one scope (addition to R5, JS-SEC-066, CWE-778)

`RestJCustosVersionFilter.allow(...)` published its `SessionStale` and `SessionInvalidated` events outside a correlation scope, so they lacked the `corr=` that the events of the other two REST filters carry. The filter now decides inside the new `RestAuditCorrelation.call(RestRequest, Supplier<T>)`, the counterpart of `run(...)` for an action with a result; inside a scope the application opened, it uses that scope's id. The routers of the three REST skill demos and the skill's `Router` template run the origin guard, the filters and the handler inside one `RestAuditCorrelation.call(...)`. **Consumers:** the version filter's audit lines now end with `corr=`, and its stored envelopes carry the id; nothing needs to change. An application with its own router can wrap its dispatch in `RestAuditCorrelation.run(...)` or `call(...)`. `RestSessionRevocation.allow(...)`, which applications call outside the filters, opens a scope of its own as well.

## The store-backed login policy also locks an account across addresses, and nodes sharing one store act as one throttle (cluster brute-force protection, JS-SEC-166, CWE-307)

`StoreBackedLoginAttemptPolicy`, the policy whose counters live in a `LoginAttemptStore` and can therefore outlive a process or be shared between nodes, counted failures only per `(tenant, user name, address)` tuple. An attacker who changed address after every few guesses was never locked out (JS-SEC-012), so whoever moved from `InMemoryLoginAttemptPolicy` to the store-backed policy to run several nodes lost the account lockout the in-memory policy has always had. Nothing said which state the nodes must share, no test showed that two nodes on one store behave as one throttle, and a bootstrap that combined store-backed sessions with the node-local in-memory throttle reported nothing. The policy now also counts every attempt on the account key `LoginAttemptKey.forAccount(tenant, user name)` (user id `#account:` followed by the canonical name, address `#any`, `accountScoped()`), with the per-account thresholds, reservations and flat lockout. The tuple, the account and, with an address limit, the address are asked in that order; a refusal gives back the reservations already made, a lockout is audited once, and a successful login asks the account before the tuple. `LoginAttemptStoreContract` and `RateLimitStoreContract` run two policies, two nodes, on the store under test: a lockout on one node refuses on the other, 2 × 24 threads admit exactly the threshold or the limit, the reservations of a failed node lapse, the throttles of both nodes count towards one block, and a clock skew of ±2 s moves the end of a lockout, window or block by at most 2 s. The new `secondNodeStore(store)` gives the second node its own client of the same backend. The Eclipse-Store adapters pass with one adapter per node, and an account lockout survives an Eclipse-Store restart. The new guide `docs/security/deployment/cluster.md` names the stores the nodes must share, the building blocks that stay per node (abuse detection, KDF limiter, credential-check gate), what a store for several nodes must guarantee, and why Eclipse Store, an embedded single-process storage, is not a cluster store. **Consumers:** the store-backed policy now locks an account that collects `failureThreshold` failures from any addresses, for `initialLockout`. As with the in-memory policy, whoever knows a user name can lock that account, and there is no switch to turn the account counter off. Every attempt now uses two store keys (three with an address limit), so a bounded store fills twice as fast; existing tuple counters stay, and account counters start at zero. A third-party `LoginAttemptStore` must keep the new reserved keys verbatim. The Vaadin and REST bootstraps report `bruteforce/in-memory-with-shared-sessions` (WARNING in PRODUCTION and STRICT) when sessions are store-backed but the login policy is an `InMemoryLoginAttemptPolicy`, including the resolver default, and `bruteforce/address-limit-without-resolver` (WARNING) when the policy has an address limit but no `ClientAddressResolver` is registered. Without a proxy, `.clientAddress(ClientAddressResolver.remoteAddress())` confirms the connection peer. The OAuth2 and OIDC bootstrap validation now recognises a loopback redirect URI through `EndpointSecurity.isLoopbackHost`, so `http://127.0.0.2/...` and the rest of 127.0.0.0/8 are accepted like `http://127.0.0.1/...`, still without `-Djcustos.dev=true`.

## An open session ends as soon as its subject's security version changes, and the secured components of a UI can be refreshed at once (R8, JS-SEC-167, CWE-613)

`JCustosVersionStore` had no way to report a change. Since ER15 and SA55 `JCustosVersionEnforcerListener` refuses a drifted session on its next navigation, UIDL or push message or download, but between the change and that next request the open page kept showing the controls of the withdrawn roles, and a tab left open did not notice the revocation at all. The secured components evaluated their requirement only when built, when attached and on a manual `refresh()`; `SecuredUi.component(...).bind()` applied its requirement once, and nothing could re-evaluate all controls of a UI. jCustos-core now has the experimental `JCustosVersionChangeListener` and the decorator `ObservableJCustosVersionStore`: it stores through the wrapped store and then notifies its listeners on the calling thread - with the returned version after `increment`, with `INITIAL` after `reset`; a change the wrapped store refuses is not reported, and a listener that throws is logged with its class and the exception's class only, the change stands and the remaining listeners are still notified. The decorator is node-local: other nodes sharing the backing store learn of the change on their next request. jCustos-vaadin keeps a registry per UI (`SecuredBindingRegistry`, held as component data, components referenced weakly) of every secured binding - `SecuredButton`, `SecuredRouterLink`, `SecuredMenuItem` and the starter's `SecuredUi` bindings including `requiresPolicy(...)` - and `SecuredVisibility.refreshAll(UI)` evaluates all of them again, drops collected components and those now attached to another UI, and hides a component whose refresh throws. The new `VaadinJCustosVersionChangeBridge`, registered with `register(ServiceInitEvent, ObservableJCustosVersionStore)`, remembers the subject key of every UI - from the version snapshot, otherwise from the current subject and the `SubjectIdResolver` - when the UI is created and after each navigation, and on a change of that key runs `UI.access`: a session whose snapshot drifted is ended as the per-request check ends it (subject, snapshot and token credential dropped, `SessionStale` audited with the session reference and the open route, every UI of the session sent to the reroute target with `Page.setLocation` and pushed before the session is closed, the HTTP session invalidated and the session destroyed); a session that did not drift has its secured components refreshed. A session busy with a request is ended when that request releases the lock. Without push the session is ended on the server at once and the browser receives Vaadin's session-expired answer with its next request. `SecuredMenuItem` and `SecuredUi.component(...).bind()` are now evaluated again on every attach, as `SecuredButton` and `SecuredRouterLink` were. Verified through a real `VaadinServletService` with the strict lock check: an increment on a thread without any session lock ends the session of the subject without a request, with the redirect pushed while the UI was open; without push the next UIDL request is answered session-expired and its RPC does not run; a busy session ends when its request releases the lock; another subject's increment changes nothing; a session without snapshot keeps running and its secured button follows the withdrawn role. **Consumers:** opt-in. Register the version store wrapped in `ObservableJCustosVersionStore` (`.sessions(s -> s.securityVersion(new ObservableJCustosVersionStore(store)))`), change versions only through that instance, and register the bridge - `VaadinJCustosStarter.serviceInit(...)` does it when the registered store is observable; with `@Push` the user's browser leaves for the login view without a click. Call `SecuredVisibility.refreshAll(ui)` inside `ui.access(...)` after a role change that does not bump the version. A `SecuredMenuItem` or `SecuredUi.component(...)` bound earlier and attached after a role change now shows the state of the current subject. The `SessionStale` event of a proactive end is published from the thread that changed the version, or from the target session's request when it was busy, and carries that thread's correlation id, if any. demo-jcustos-vaadin-hardening registers its store observable; `VersionBumper` bumps through it.

## The production and strict profiles deny unannotated routes and find the login view, one call wires the starter's service parts, and `SecuredUi.action` checks the click (Vaadin starter, JS-SEC-168, CWE-1188)

The starter profiles set the bootstrap mode and nothing else, although `VaadinJCustosStarter`'s Javadoc promised in-memory defaults, verbose diagnostics and production behaviour: `productionDefaults()` left every unannotated route public, and a `strictDefaults()` application failed at `install()` with `authorization/allow-by-omission` until it called `.denyByDefault(true)` itself. Every application wrote its own `VaadinServiceInitListener`s for the security-version check, the reference error handler and the OIDC session-registry cleanup, and a forgotten one failed open without notice. `SecuredUi` decided what a control shows, never what its click does. `productionDefaults()` and `strictDefaults()` now also set `.denyByDefault(true)` and, when it is unambiguous, `.loginRoute(...)` - the route of the one registered `LoginView` route, or of the one the registered `LoginListener` names when several are registered; without a readable route registry the `@Route` of the `LoginListener`'s view when it names the whole path; otherwise nothing. `developmentDefaults()` sets the mode only, and all Javadoc says what the profiles do. The new `VaadinJCustosStarter.serviceInit(ServiceInitEvent, Class<? extends Component> rerouteTarget)` (with an `Options` overload, implemented by `VaadinJCustosServiceInit`) installs `JCustosVersionEnforcerListener.register(...)` when a `JCustosVersionStore` is registered, `VaadinJCustosVersionChangeBridge` when that store is an `ObservableJCustosVersionStore`, `JCustosErrorHandler.install(...)` unless `withoutErrorHandler()`, and - for a registry passed with `withOidcSessionRegistry(...)` - the OIDC module's `VaadinSessionRegistryCleanup`, loaded by name so the starter does not depend on the OIDC modules; it returns and logs the installed parts and reports each skipped one. `SecuredUi.action(component, onClick)` evaluates the requirement when bound, on attach, from `refreshAll(UI)` and again when the click arrives: a click of a subject that no longer satisfies it does not run `onClick`, re-evaluates the control at once (disabled by default, hidden with `hideWhenDenied()`), is logged as `secured-ui/action-refused` and audited as `ActionDenied`, whose action names the requirement; a check that throws refuses the click. demo-jcustos-vaadin and demo-jcustos-vaadin-hardening call the installer from their bootstrap listener; the hardening demo's `JCustosVersionInitListener` and its skill template are gone. Verified with the real bootstrap on a browserless service: production and strict set deny-by-default and the login route, STRICT with the strict profile no longer reports `authorization/allow-by-omission` while the STRICT mode alone still does, two login views without a listener leave the route alone; the installer registers exactly the parts whose prerequisites are present, the bridge unsubscribes when the service is destroyed, the OIDC cleanup forgets a destroyed session; an action whose permission was withdrawn after rendering refuses the click, disables the button and audits `ActionDenied`. **Consumers:** the production and strict profiles are stricter - an unannotated public route is denied until it carries `@PublicRoute`, and the login route follows the registered `LoginView` unless `.loginRoute(...)` is called after `.use(profile)`. Replace hand-written init listeners for the version check, the error handler and the OIDC cleanup with one `VaadinJCustosStarter.serviceInit(event, LoginView.class)` after the bootstrap's `install()`, or the parts are registered twice; pass `Options.defaults().withoutErrorHandler()` to keep an own session error handler. The proactive reaction needs the opt-in `ObservableJCustosVersionStore` (R8). Use `SecuredUi.action(...)` where a click must be refused once the permission is gone; `SecuredUi.button(...).onClick(...)` still runs whenever Vaadin delivers the click.

## Tests

The community reactor runs 5727 tests in 51 modules, 32 of them skipped; the enterprise reactor
runs 566 tests in 10 modules. None fails. Every fix of this release has a regression test that was
seen to fail with the fix disabled. The figures count the `<testcase>` elements of the Surefire
reports: the `tests` attribute of a report undercounts a class with `@Nested` tests and is not used.

**Erratum for 00.82.00 and 00.83.00.** Their release notes gave 6600+ (6610) and 6632 community
tests and 474 enterprise tests. Those totals summed every `Tests run:` line of the Maven log, where
each test class appears once and each module's summary repeats its classes, so every test was
counted twice. Measured again on fresh checkouts of the tags: 3305 community tests in 00.82.00 and
3316 in 00.83.00, 237 enterprise tests in both, none failing. The old release notes now carry a
correction next to the figures.

## Mutation coverage

From 00.81.10 to 00.83.00 the PIT filter matched nothing: `pitest-prod-classes` and
`pitest-test-classes` still named the packages from before the rename (`com.svenruppert.*`), so
`mutationCoverage` found no classes to mutate and those releases carry no measurement. Both
properties name `eu.jsentinel.jcustos.*` again. This release measures every library module anew with
the same PIT release as 00.81.00 (pitest-maven 1.25.5, JUnit 5 plugin 1.2.3, default mutators, two
threads). Three modules were raised by tests alone, without a change to main code:
`jCustos-dx-standalone` (78 → 100 %), `jCustos-autoservice-processor` (63 → 90 %) and
`jCustos-processor` (83 → 97 %; merging with an earlier wrapper index and the handling of write failures are now under
test).

| Module | 00.81.00 | 00.84.00 (killed/generated) | Line coverage | Against 00.81.00 |
|---|---:|---:|---:|---|
| `jCustos-core` | 84 % | 83 % (3907/4724) | 90 % | −1 pp |
| `jCustos-vaadin` | 80 % | 84 % (627/750) | 89 % | +4 pp |
| `jCustos-rest` | 94 % | 95 % (383/405) | 94 % | +1 pp |
| `jCustos-standalone` | — | 96 % (52/54) | 96 % | new baseline |
| `jCustos-processor` | 82 % | 97 % (213/219) | 98 % | +15 pp |
| `jCustos-persistence-eclipsestore` | — | 87 % (675/776) | 95 % | new baseline |
| `jCustos-crypto-bc` | — | 67 % (154/229) | 88 % | new baseline |
| `jCustos-credentials-hibp` | — | 63 % (52/82) | 86 % | new baseline |
| `jCustos-autoservice-processor` | — | 90 % (63/70) | 94 % | new baseline |
| `jCustos-dx` | 65 % | 68 % (541/794) | 80 % | +3 pp |
| `jCustos-dx-vaadin` | — | 85 % (103/121) | 85 % | new baseline |
| `jCustos-dx-rest` | — | 89 % (95/107) | 90 % | new baseline |
| `jCustos-dx-standalone` | — | 100 % (58/58) | 91 % | new baseline |
| `jCustos-jwt` | — | 76 % (160/210) | 83 % | new baseline |
| `jCustos-propagation` | — | 83 % (15/18) | 87 % | new baseline |
| `jCustos-oauth2` | — | 79 % (183/232) | 90 % | new baseline |
| `jCustos-identity-oidc` | — | 83 % (179/216) | 91 % | new baseline |
| `jCustos-propagation-oidc` | 63 % | 71 % (58/82) | 88 % | +8 pp |
| `jCustos-oauth2-vaadin` | — | 93 % (25/27) | 96 % | new baseline |
| `jCustos-identity-oidc-vaadin` | — | 90 % (63/70) | 90 % | new baseline |
| `jCustos-vaadin-starter` | — | 74 % (206/279) | 80 % | new baseline |
| `jCustos-propagation-processor` | — | 68 % (48/71) | 93 % | new baseline |
| `jCustos-events` | — | 86 % (755/877) | 91 % | new baseline |
| `jCustos-oauth2-rest` | 86 % | 87 % (52/60) | 97 % | +1 pp |
| `jCustos-identity-oidc-rest` | — | 100 % (10/10) | 100 % | new baseline |
| `jCustos-identity-vendor-keycloak` | — | 81 % (21/26) | 85 % | new baseline |
| `jCustos-identity-vendor-entra` | — | 100 % (10/10) | 100 % | new baseline |
| `jCustos-identity-vendor-auth0` | — | 100 % (9/9) | 100 % | new baseline |
| `jCustos-identity-vendor-okta` | — | 100 % (5/5) | 100 % | new baseline |
| `jCustos-identity-vendor-google` | — | 100 % (3/3) | 100 % | new baseline |
| `jCustos-identity-vendor-github` | — | 88 % (23/26) | 97 % | new baseline |
| `jCustos-dpop` | — | 70 % (81/116) | 76 % | new baseline |

Across the 32 library modules PIT killed 8829 of 10736 mutations (82 %). Line coverage counts the
classes PIT mutated. Before the new tests the three raised modules stood at 83 % (182/219,
processor), 63 % (44/70, autoservice-processor) and 78 % (45/58, dx-standalone).

The test fixtures are measured for information only; their contracts run in the modules that use
them: `jCustos-test` 90 % (82/91), `jCustos-test-oidc` 62 % (29/47), `jCustos-persistence-testkit`
35 % (311/888), `jCustos-events-testkit` 28 % (41/144). Not measured: `jCustos-bom` and the parent
(POMs only), `jCustos-autoservice-annotations` (one annotation type, nothing to mutate) and the
demos. `jSentinel-events-rest` (69 % in 00.81.00) now belongs to the enterprise edition.

Totals do not compare with 00.81.00, percentages do: `jCustos-core` has grown by about 40 % in
source lines since then and generates 4724 mutations instead of 2680.

**Acceptance:** no module is more than 3 percentage points below its 00.81.00 value. Only
`jCustos-core` is lower (84 → 83 %, −1 pp); the other six modules with a 00.81.00 value rose.

## The OIDC skill's logout view allowlists its post-logout target and reaches the identity provider again (RF02, JS-SEC-089, CWE-601, CWE-613)

Since ER22 the default initiator of `AbstractOidcLogoutView` refuses every `post_logout_redirect_uri`. The `OidcLogoutView` template of the `jcustos-vaadin-oidc` skill sent `OidcClients.POST_LOGOUT_URI` without overriding `initiator()`, so a generated application ended only the local session on sign-out, sent the browser to `/login` and left the provider's single-sign-on session open: the next "Login with <IdP>" on that browser signed the same user in without a password. `SKILL.md` and `docs/dx/5-minute-setup-oidc.md` promised a redirect through the provider. The template now overrides `initiator()` with `new RpInitiatedLogoutInitiator(PostLogoutRedirectValidator.allowOnly(URI.create(OidcClients.POST_LOGOUT_URI)))`, and the skill's step 4, its checklist, a new pitfall and the 5-minute guide say so. **Consumers:** an application generated from the skill before this release adds that override to its `OidcLogoutView` and registers the same URI at the provider; without it, sign-out never reaches the provider.

## RestOriginGuard compares the scheme of an Origin it checks against Host: https, or http only for a loopback host (RF24, CWE-352)

In same-origin mode the guard compared host and port of `Origin` with `Host`, but not the scheme, although its Javadoc, `docs/security/csrf.md` and these notes promised an exact comparison on scheme, host and port: `Origin: http://app.example` passed for `Host: app.example`. An attacker on the network path who answers plain `http` for the host name (no HSTS) could serve a page whose `POST` to `https://app.example` passed as same-origin with the user's cookie. A `sameOrigin()` guard now expects `https` and accepts an `http` origin only for a loopback host (`localhost`, `127.0.0.0/8`, `[::1]`), where no other machine can answer. The new `withScheme("http" | "https")` sets the scheme exactly and `scheme()` reports it; an allowlist keeps comparing each listed origin with its own scheme. `OidcLogoutHandler`, which delegates its `Origin` check to the guard, applies the same rule. **Consumers:** a cookie-session application that browsers reach over plain `http` on a host that is not a loopback host now gets `403` for state-changing requests that the guard decides by `Origin`. Configure `.originGuard(RestOriginGuard.sameOrigin().withScheme("http"))`, or name the origin with `withAllowedOrigins(...)` (for the REST OIDC logout, `OidcLogoutHandler.withAllowedOrigins(...)`). `https` deployments and local development on loopback hosts are not affected.

## Propagation strategies refuse a minted token that cannot be sent as a bearer credential before caching it, and wrap runtime failures of the HTTP client (RF25, CWE-113)

Since `BoundedJson` decodes escapes (ER31), a token response such as `"access_token":"abc\r\nX-Injected: 1"` delivered a token containing a real CR/LF. `ClientCredentialsStrategy` and `TokenExchangeStrategy` cached it for `expires_in` seconds, and every call then failed with the `IllegalArgumentException` of `HeaderValue` instead of the documented `JCustosPropagationException`. Since the move to `OAuth2FormPost`, a runtime exception of `HttpClient.send` also escaped unwrapped, where 00.83.00 had wrapped it. A minted token is now checked before it is cached: at least one character, each printable ASCII other than space (the `access-token` of RFC 6749 Appendix A.12 without the space that would end the RFC 6750 credential). Anything else is a `JCustosPropagationException` carrying the response status and no part of the token, and the next call asks the endpoint again. A runtime exception from the exchange becomes `JCustosPropagationException(0, "Token endpoint call failed: <class name>")`, with the exception as its cause. **Consumers:** a provider that issues a token containing a control character, a space or a non-ASCII character now causes one `JCustosPropagationException` when the token is minted, instead of an `IllegalArgumentException` on every call. Tokens with other printable characters are still sent.

## BoundedJson accepts only ASCII hex digits in a \u escape (RF26)

`BoundedJson` read the four digits of a `\uXXXX` escape with `Character.digit(c, 16)`, which also accepts fullwidth and other Unicode decimal digits, so `\u` followed by the fullwidth digits for `0041` decoded to `A`. The class documents the RFC 8259 grammar, whose `HEXDIG` is ASCII, and other parsers refuse such an escape. It now accepts `0-9`, `a-f` and `A-F` only and refuses the document otherwise. **Consumers:** nothing to change. A response that relied on non-ASCII digits in an escape is now malformed.

## A negative expires_in counts as absent again in the propagation strategies and in JsonResponse.expiresIn (RF27)

Up to 00.83.00 a negative `expires_in` was treated as absent. Since ER31 the propagation strategies used it as given and cached an already expired token, so every call went back to the token endpoint, and the deprecated `JsonResponse.expiresIn` returned the negative value. Both now treat a negative value as absent again: the strategies fall back to their 60-second default and `expiresIn` returns empty. Zero is still a value, and a fraction such as `3600.5` remains absent. **Consumers:** nothing to change.

## The DX JWKS check uses EndpointSecurity's https rule, and the definitions gate finds inline scheme comparisons (RF28, JS-SEC-098, CWE-1041)

The DX bootstrap compared only the scheme of `.jwt(j -> j.jwksUri(...))`. A URI such as `https:///jwks` or `https:jwks` (no host) passed, and `install()` then threw an `IllegalArgumentException` out of `HttpJwksClient` instead of reporting `jwks/uri-not-https`. The gate script `scripts/single-definitions.py` matched method names and could not see this inline copy of the rule. The bootstrap now calls `EndpointSecurity.requireHttps` and reports a refusal as `jwks/uri-not-https`, an ERROR in every mode. Plain `http` to a loopback host with `-Djcustos.dev=true` stays INFO in DEVELOPMENT and COMMUNITY_DEFAULTS and ERROR in PRODUCTION and STRICT; the bootstrap tells it apart with the new `EndpointSecurity.isHttpsEndpoint(URI)`. The `definitions` gate stage gained the rule "scheme check": a comparison of `getScheme()` or of an `http`/`https` literal outside `EndpointSecurity` fails the gate. The exceptions are the RFC 8252 redirect-URI check of the DX bootstrap, the normalisation in `PostLogoutRedirectValidator` and the `htu` normalisation in `DpopHttpUri`, each limited to the number of comparisons it contains today. **Consumers:** a JWKS URI without a host is now an ERROR finding instead of an exception from `install()`; in STRICT mode this throws `JCustosBootstrapException`, as for any ERROR.

## EndpointSecurity.isLoopbackHost accepts only host text a URI can have (RF29)

`isLoopbackHost("[::1]junk]")`, `isLoopbackHost("[127.0.0.1]")` and `isLoopbackHost(" 127.0.0.1")` returned `true`, because the literal parser cuts at the first `]` and trims. The method now refuses white space and anything that is not printable ASCII, requires brackets to enclose exactly an IPv6 literal, and refuses a `]` outside brackets. `java.net.URI` never reports such hosts, so the outgoing-endpoint rule was not affected. **Consumers:** a caller that passes untrimmed or bracketed IPv4 text now gets `false`.

## The REST bootstrap reports a credentialed CORS origin that the installed origin guard refuses (RF30, CWE-352)

`.cors(c -> c.allowedOrigins("https://partner.example").allowCredentials(true)).originGuard(RestOriginGuard.sameOrigin())` booted without a finding, yet every state-changing request from the partner was refused with `403`, because a guard that compares with `Host` accepts no other origin. The bootstrap now names every credentialed CORS origin that the installed guard does not accept, whether the guard came from `.originGuard(...)` or was installed by the application. The finding is `rest/credentialed-cors-origin-not-accepted`, a WARNING in every mode. `*` and `null` remain with `cors/wildcard-with-credentials`. The bootstrap asks the new `RestOriginGuard.acceptsCrossOrigin(String)`. **Consumers:** add the named origins to `withAllowedOrigins(...)` together with the API's own public origin, or remove them from the CORS configuration.

## The REST skill's Router and the REST demos report every value of a repeated query parameter (RF31, JS-SEC-098)

No shipped `RestRequest` adapter overrode `queryParameterValues()`. The `Router` of the `jcustos-rest` skill template, the three demos rendered from it and `DemoHttpRequest` of `demo-rest` kept the lossy default, which shows only the value the single-valued map kept, so a REST OAuth2 callback that repeated `state`, `code` or `iss` was not refused through these adapters. The template's `Router` now parses the query into all values in wire order, and `queryParameters()` keeps the last value as before. `DemoHttpRequest` carries the multi-valued query its router parses; `DemoHttpRequest.fromHeaderLines(...)` now takes the query as `Map<String, List<String>>`. **Consumers:** an application generated from the `jcustos-rest` skill before this release takes `restRequestFrom`, `parseQuery` and `lastValues` from the updated template. Your own adapters override `queryParameterValues()`, as `RestRequest` documents.

## oidc/logout-redirect-unvalidated is written at the first refused target, not at construction (RF32)

`new RpInitiatedLogoutInitiator()` logged the WARN `oidc/logout-redirect-unvalidated` once per JVM as soon as it was constructed. That included `OidcLogoutHandler(URI, resolver)` with a resolver that sends no `post_logout_redirect_uri` — the use its Javadoc recommends — and every `AbstractOidcLogoutView` with the default initiator. The WARN now appears once per JVM, when such an initiator refuses its first `post_logout_redirect_uri`. Logouts without a target log nothing. **Consumers:** correct configurations no longer produce the WARN at start-up; when it appears, it marks a target that was actually refused.

## The `RestThrottleResponses` example gives every credential-check permit back (RF04, JS-SEC-063, CWE-772)

The class comment of `RestThrottleResponses`, to which the release notes point REST integrators, tested `policy.credentialCheckGate().enter() instanceof Deferred` and dropped an `Entered` admission without closing it. A login handler copied from it kept every permit it was granted: with `maxConcurrentCredentialChecks` set, every login after that many was deferred with 429 until the process restarted. The example now takes the permit in a `switch` over `gate.enter()`, closes it in a `finally` block around the credential check and shows the outcomes: shed → `abandonAttempt`, a throwing check → `recordFailure`, a verdict → `confirmSuccess` or `recordFailure`. **Consumers:** no API change. A handler written after the old example must close the `Entered` permit in a `finally` block; the REST skill template already does.

## The store-backed login policy audits the lockouts of a store that keeps milliseconds or seconds (RF05, JS-SEC-123, JS-SEC-166, CWE-778)

`StoreBackedLoginAttemptPolicy` published `BruteForceLimitReached` only when the lockout end the store reported equalled `now + lockout` to the nanosecond. A store that keeps instants in milliseconds or whole seconds never matched, and no tuple, account or address lockout reached the audit trail. Such a store is a JDBC `TIMESTAMP(3)` or `DATETIME` column, the kind of shared store the cluster guide asks for. The policy now counts a lockout as caused by the failure just recorded when it ends no earlier than `now + lockout − StoreBackedLoginAttemptPolicy.STORE_INSTANT_TOLERANCE` (one second, a new constant). A store that keeps a live lockout instead of moving it with every failure may get a further failure within that second audited once more. `LoginAttemptStoreContract` runs two new tests at sub-millisecond instants; one of them goes through the policy and expects exactly one `BruteForceLimitReached` for the locking failure. **Consumers:** a store with coarse instants now has its lockouts audited; third-party stores run two more contract tests.

## A shed hash of the new password is "try again later", not an exception that confirms the current password (RF06, JS-SEC-126, CWE-203, CWE-703)

After the current password had verified, `PasswordChangeService` hashed the new one. When the KDF limiter shed that hash, `DefaultPasswordHashingService.KdfLimitExceededException` escaped, which the adapters answer with HTTP 500, while a wrong guess ended as `CurrentPasswordRejected`. Under KDF saturation this told a caller holding a foreign session that a guessed current password was right, without changing anything. The service now answers `PasswordChangeResult.VerificationUnavailable`, writes nothing and notifies no listener. **Consumers:** handle `VerificationUnavailable` as before ("try again later", 503 or 429); a change under load no longer throws `KdfLimitExceededException`.

## A lasting rate-limit block survives a flood of new keys at the store's bound (RF07, JS-SEC-165, CWE-770, CWE-799)

Both rate-limit stores evicted the key used least recently at their bound, blocked or not. A client that could mint keys stopped asking for its blocked key, created `maxEntries` fresh ones and found its escalation block gone; such keys are user names of a per-user scope or addresses of an IPv6 prefix. `InMemoryRateLimitStore` now keeps keys with a block apart, ordered by the end of the block. At the bound it evicts the key used least recently among those without a lasting block. Only when every tracked key has a lasting block does the one whose block ends first go; a block that has ended rejoins the order of use. The Eclipse-Store adapter evicts the same way, measured against the storage clock. `RateLimitStoreContract` has a new test, "a lasting block survives capacity pressure", and the hook `newBoundedStore(int maxKeys)`; a store without a bound keeps the default and skips the test. **Consumers:** no API change for the stores; a third-party store with a bound overrides `newBoundedStore` to run the new test. A store full of lasting blocks still makes room for a new key by dropping the block that ends first.

## Pepper key directories must belong to the process user or root and must not be writable by others; hard-linked key files are refused; key files are read from the directory that was checked (RF08, JS-SEC-162, CWE-367, CWE-59, CWE-732)

`FilePepperService` only checked that the key directory was a directory and not a symbolic link. It accepted a key file with several names (hard links) and, after opening a file, re-read its attributes through the path. A user who could write the key directory could swap a key file in between check and read, and "the file that was checked is the file that is read" held only against a single swap. `load()` now refuses a key directory that group or others can write unless its sticky bit is set, and one that belongs to anybody but the process user or the superuser; `/run/secrets` with 0755, owned by root, passes. Where the JDK offers a `SecureDirectoryStream` (Linux, macOS), the directory is opened once and its owner and mode are read from the opened directory. Every key file is then judged and opened relative to it, and the size of the opened file is compared with the checked one. A key file, and a PKCS12 file of `KeyStorePepperService`, with a link count above one is refused where the filesystem reports the count. The JDK cannot read the owner of an opened file, so a file is judged by its entry in the opened directory. The directories above the key directory are not checked, and without a `SecureDirectoryStream` (Windows) the checks run against the path. **Consumers:** a group-writable key directory (for example 0775), a directory owned by another user who is not root, or a hard-linked key file now stops the start with `pepper/key-file-rejected`. Provision the directory as 0700 or 0755, owned by the process user or root.

## A pepper load that fails part-way zeroes the keys it had already copied (RF09, JS-SEC-162, CWE-316)

When a later key of `FilePepperService` or `KeyStorePepperService` was refused, the copies of the keys loaded before it stayed unwiped on the heap in the discarded builder. Both sources now zero and forget every copy the builder holds when `load()` fails. **Consumers:** nothing to change; the load still fails closed with the same message.

## A pepper key file whose owner cannot be checked says so (SP05, JS-SEC-162, CWE-755)

When neither the `user.name` lookup nor the probe file revealed the process user, the check reported that the key file "belongs to '<owner>', not to the user this process runs as". That was wrong and pointed operators at the file. The refusal now says that the user the process runs as cannot be determined, names both failures by their exception class, and applies to the key directory as well. **Consumers:** a different message for the same refusal.

## The REST skill template and the REST demos count a credential check that throws as a failed attempt (RF10, XR09-6, CWE-307, CWE-755)

`AuthHandler.java.tmpl` of the REST skill, the three `demo-jcustos-rest*` `AuthHandler`s rendered from it and `DemoHandlers.login` of `demo-rest` gave the attempt back with `abandonAttempt` and rethrew when the credential check threw anything but `CredentialVerificationUnavailableException`. Input that made the directory lookup throw therefore bought unlimited guesses; `LoginView` and `StandaloneLoginFlow` had already been fixed for this (XR09-6). The handlers now record the failure with the reason "Credential check failed" (`CHECK_FAILED_REASON`), log the exception class only and answer 401 like wrong credentials. **Consumers:** in applications generated from the REST skill before this change, replace the `catch (RuntimeException …)` branch of `AuthHandler.login` the same way.

## `LoginAttemptKey.accountUserId` is documented as the user id of the tuple key (RF12, JS-SEC-166)

The Javadoc said the method yields the user id of the account key. It actually maps a canonical user name onto the user id of the `(tenant, user, address)` tuple key; account keys come from `forAccount(tenant, name)`. A store author who followed the old text built, for names starting with `#`, keys the policy never asks for. This is a documentation change only. **Consumers:** none.

## `InMemoryRateLimitPolicy` saturates a window beyond the timeline (RF13, CWE-190)

`tryAcquire` computed the start of the window with `now.minus(window)`. A window longer than about a billion years threw `DateTimeException` on every request, while every other computation of the class saturates. The start now saturates at `Instant.MIN`. **Consumers:** none for realistic windows.

## The HaveIBeenPwned range query has one deadline that includes the body, and the candidate's UTF-8 bytes are zeroed (RF14, JS-SEC-164, CWE-400, CWE-316)

`usingJdkHttpClient` set `HttpRequest.timeout` and read the body from an `InputStream` without a deadline of its own. On JDKs where that timeout covers only the headers, a mirror that stalled after the headers held the thread of a password change or reset. On JDK 26, where it covers the body, the expiry was reported as `NETWORK`. In addition, the password's UTF-8 bytes stayed in the buffer of `StandardCharsets.UTF_8.encode`. The checker now waits for the complete response with one deadline, the `timeout` passed in, cancels the exchange when it expires and reports `TIMEOUT`. The body of a non-2xx answer is not read, and the 1 MiB cap uses `BodyHandlers.limiting`. The candidate is encoded into one buffer, which is zeroed after hashing. **Consumers:** the `timeout` argument now bounds the whole query; a stalled body is `CheckFailed(TIMEOUT)` instead of a hang or `NETWORK`.

## A correlation scope left on a pooled thread by a refused Vaadin request is closed before the next request opens its own (RF01, addition to R5, JS-SEC-066, CWE-401, CWE-778)

Vaadin calls `requestStart` of its request interceptors outside the `try`/`finally` that calls `requestEnd`. When an interceptor that runs after `VaadinAuditCorrelation` threw there – an application's maintenance switch, tenant check or rate limiter refusing a request by throwing – the request's correlation scope stayed on the pooled container thread. Later audit events on that thread, including the `UI.access` tasks Vaadin runs at the end of a request, carried the refused request's id, and each further refusal stacked one more scope, so memory grew without bound when refusals could be triggered from outside. `VaadinAuditCorrelation` now remembers the scope it opened on the thread, closes one that is still open when the next request starts there, and reports the first such case per JVM as `audit/correlation-scope-stale`. **Consumers:** nothing to change; an application whose interceptor refuses by throwing sees the warning once, and its audit events no longer carry foreign ids. New experimental `AuditCorrelation.Scope.isOpen()`.

## A plain `java.lang.Exception` shows the reference, not Vaadin's `InternalServerError` with its root cause (RF15, addition to R7, JS-SEC-067, CWE-209)

`JCustosErrorHandler` asks `ErrorHandlerUtil` first, which redirects to the error view registered for the throwable's exact class. Vaadin registers `InternalServerError` for `java.lang.Exception`, so a throwable of exactly that class – a sneaky throw, Kotlin code, an `ErrorEvent` built by the application – was shown in `InternalServerError`. That view writes "…with the root cause '<cause>'" into the page in every mode and the stack trace outside production mode; no reference was logged or shown. The handler now skips the redirect when the target is `InternalServerError` or a subclass and reports a reference instead; error views the application registers itself are still shown. **Consumers:** a subclass of `InternalServerError` is no longer shown for a plain `Exception` while `JCustosErrorHandler` is installed; the user sees the reference notification.

## The proactive session end audits `SessionStale` with the view class, never the URL with its route parameters (RF16, addition to R8, JS-SEC-167, CWE-532, CWE-1041)

`VaadinJCustosVersionChangeBridge` recorded `SessionStale.route` as the path of the active URL, so views such as `customer/4711` or `search/<free text>` wrote route parameter values into the hash-chained audit trail, while the navigation check records the class of the target view. The bridge now records the binary class name of the view the UI shows. **Consumers:** bridge-written `SessionStale` events carry a class name such as `com.example.CustomerView` instead of a path; queries matching the old path values must match the class name, as they already do for navigation.

## The subject-id resolver is looked up once, a failing one is reported at most once a minute, and secured components no longer resolve the subject id (RF17, addition to ER30, JS-SEC-097, CWE-400, CWE-779)

`CurrentSubject.subjectIdOf(...)` looked the `SubjectIdResolver` up on every call. Without a registration each call scanned the class path. With two registrations each call scanned and threw. With a failing or ambiguous resolver each call logged a WARN. Since ER30 `SecuredVisibility` did this for every secured component on every evaluation, so 50 components meant 50 scans and 50 WARN lines per request. The lookup outcome – resolver, absence, or ambiguity (still thrown as `IllegalStateException`) – is now kept until `setSubjectIdResolver(...)` or `resetAll()`. The WARN is written at most once per resolver class every `CurrentSubject.RESOLVER_WARNING_INTERVAL_SECONDS` (60) seconds and names classes only. The new experimental `CurrentSubject.currentRolesAndPermissions()` returns the roles and permissions (`CurrentSubject.RolesAndPermissions`) without resolving the id; `SecuredVisibility.currentJCustosView()` uses it. **Consumers:** the views of `SecuredVisibility.JCustosView` are now `CurrentSubject.RolesAndPermissions`, no longer `JCustosSubject`; code that needs the id calls `CurrentSubject.currentJCustosSubject()`. A resolver added to `META-INF/services` after the first lookup is seen after `setSubjectIdResolver(null)` or `resetAll()`.

## Several secured bindings on one component combine with AND; a binding that cannot be evaluated hides the component (RF18, addition to R8, JS-SEC-167, CWE-863, CWE-636)

`SecuredBindingRegistry` refreshed each binding of a component in turn and the last verdict won. `SecuredUi.action(new SecuredButton(.., Requirement.role(ADMIN)), onClick).requiresPermission("x").bind()` showed a non-admin holding `x` an enabled button after `refreshAll`, and a binding that threw hid the component only until the next binding showed it again. Bindings on one component now combine with AND: shown and enabled only when all allow, hidden when one hides or throws, disabled when one disables. The combined verdict is applied by `refreshAll(UI)`, when a second binding is registered, and after an attach once the bindings have re-evaluated themselves. A component with one binding behaves as before. **Consumers:** a control bound to two requirements now needs both. A component's own `refresh()` still applies only its own requirement; use `SecuredVisibility.refreshAll(ui)` after a role change.

## `SecuredVisibility.refreshAll(ui)` decides on the subject of `ui`'s session and refuses to run without its session lock (RF19, addition to R8, JS-SEC-167, CWE-863)

The bindings read the subject through `VaadinSession.getCurrent()`, which was the caller's session. An administrator's request that took a user's session lock and called `refreshAll(userUi)` evaluated the user's controls against the administrator's roles and showed them. `refreshAll(ui)` now binds `ui` and its session as current while it evaluates, as `ui.access(...)` does, and restores the caller's current instances. It throws `IllegalStateException` when the calling thread does not hold `ui`'s session lock, and returns 0 for a UI without a session. **Consumers:** call it inside `ui.access(...)` or with `ui`'s session lock held, as documented; a call without the lock now fails instead of changing components unsynchronised.

## A session that drifts on navigation also drops its bound token credential (RF20, addition to JS-SEC-002, CWE-613)

On drift during navigation, `JCustosVersionEnforcerListener` dropped the subject and the version snapshot but kept the `TokenCredentialStore` entry, unlike the UIDL, push and bridge paths. The session stays open on the login view, and outbound propagation could still use the revoked user's bearer token. The navigation path now ends the identity through the same `SessionTermination.clearIdentity(...)` as the other paths. **Consumers:** nothing to change; a failure to clear the snapshot no longer stops the reroute.

## `resetAll()` also ends the calling thread's correlation scopes and outbound header; the reset guard sees thread-local state (RF21, addition to ER29, JS-SEC-096, CWE-459)

`JCustosServiceResolver.resetAll()` left the calling thread's `AuditCorrelation` scopes and an `OutboundHeaderContext` binding in place, and the ER29 guard ignored `ThreadLocal` statics. A test that leaked a scope therefore made later tests on the same thread write `corr=`, an order-dependent outcome. `resetAll()` now ends every correlation scope of the calling thread (new experimental `AuditCorrelation.resetCurrentThread()`), clears `OutboundHeaderContext` and re-arms the `CurrentSubject` warning throttle; other threads are not touched. `JCustosResetAllGuardTest` treats `ThreadLocal` statics as mutable state. `JCustosContext.resetAll()` on an isolated context is unchanged. **Consumers:** tests that relied on a scope or bound header surviving `resetAll()` must reopen it.

## `correlationIdResolver()` documents that it reports two registrations, remembers the outcome, and the warning names them (RF22, addition to R5, JS-SEC-066, CWE-778)

`JCustosContext.correlationIdResolver()` was documented "never throws" but threw `IllegalStateException` for two `CorrelationIdResolver` registrations. Nothing was cached, so every request scanned the class path, and `AuditCorrelation` warned about resolver "(unavailable)". The documentation now states the exception, and the ambiguity is remembered until `setCorrelationIdResolver(...)` or `resetAll()`, also for `findCorrelationIdResolver()`. `audit/correlation-resolver-failure` now names the registered implementations. Requests still get a server-side UUID. **Consumers:** nothing to change; register exactly one resolver.

## A UI that cannot be reached no longer stops the bridge from handling the subject's other UIs (RF23, addition to R8, JS-SEC-167, CWE-755)

`VaadinJCustosVersionChangeBridge.onChange` caught only `UIDetachedException` around `ui.access(...)`. Another runtime exception – for example from a push channel that fails while Vaadin pushes on releasing the session lock – ended the loop, and the subject's remaining UIs were neither refreshed nor ended until their next request. The bridge now logs the exception class and continues with the next UI; the per-request check still covers the skipped session. **Consumers:** nothing to change.

## The OIDC logout view logs a failing `onBeforeLogout()` with its exception class only (RF33, CWE-532)

`AbstractOidcLogoutView` logged `hookFailure.toString()` when the application's `onBeforeLogout()` threw, so the exception message – possibly naming the user, a file path or a token – reached the log. It now logs only the exception class; so does the WARN of a failed navigation to the provider, whose message could repeat the target URL with its `id_token_hint`. **Consumers:** the WARN reads "OIDC logout: onBeforeLogout() failed with <class>, the logout continues"; log details inside the hook if needed.

## The address counter counts failures only; logins in flight behind one NAT address no longer lock it (RF03, decision F30, R3, JS-SEC-062, CWE-307, CWE-799)

With an address limit, both login policies counted the attempts in flight from one address against its threshold, as they do for an account (`failures + in flight >= threshold`). With a threshold of 3, three users behind one company or mobile NAT address who logged in at the same moment made a fourth user, of another account, receive `LockedOut` for 30 seconds - the lifetime of a reservation - without a single failure. The address counter now counts failures only. `beforeAttempt` refuses while the address is locked and reserves nothing on it: `InMemoryLoginAttemptPolicy` keeps no reservation in its address map, and `StoreBackedLoginAttemptPolicy` reads the address key with `failureCount` and `lastFailureAt` instead of `tryBeginAttempt` and no longer calls `abandonAttempt` on it. The tuple and account keys keep their reservations. Attempts from one address that were admitted before its threshold was reached are still checked, so an address can collect a few failures beyond its threshold; the credential-check gate (`maxConcurrentCredentialChecks`, `gateWait`) bounds that overshoot. `LoginAttemptStore` documents that the address key is read and failed without a reservation, and `AtomicLoginAttemptStoreContract` checks that such a failure releases nothing. **Consumers:** no API change. Users behind one shared address no longer throttle each other's logins. With the store-backed policy, a failure that arrives after the address has locked moves its flat lockout and is audited again, as for any key. A third-party `LoginAttemptStore` must count a `completeFailure` for a key without an attempt in flight without letting its count of attempts in flight fall below zero, and must answer `failureCount` and `lastFailureAt` from the state its atomic operations write. After an Eclipse-Store restart, a restored address entry is protected from eviction at the capacity bound only from the first address failure on; until then its lockout is still found from the restored counter.

## The address counter counts an IPv6 client per /64 prefix, configurable from /32 to /128; IPv4 stays exact (decision F22, R3, JS-SEC-062, CWE-307)

The address counter keyed on the exact client address. An IPv6 host usually controls a whole /64 and can choose a new source address for every request, so a sprayer on IPv6 never reached the threshold. Both policies now count an IPv6 address in the bucket of its first `ipv6PrefixLength` bits, written in the canonical form of RFC 5952 as `2001:db8:1:2::/64`, and an IPv4 address exactly. An IPv4-mapped IPv6 address counts as its IPv4 address, a port and brackets are dropped, and text that is not an IP literal stays one exact bucket as before. The new experimental `eu.jsentinel.jcustos.net.AddressBucket.of(String, int)` computes the bucket and `LoginAttemptLimits.AddressLimit.bucketOf(String)` applies the limit's length, so both policies and every node derive the same key. `AddressLimit` has a new component `ipv6PrefixLength` (`DEFAULT_IPV6_PREFIX_LENGTH` 64, `MIN_IPV6_PREFIX_LENGTH` 32, `MAX_IPV6_PREFIX_LENGTH` 128, where 128 counts every address exactly) and `withIpv6PrefixLength(int)`; the four-argument constructor keeps the default. `LoginAttemptConfigurationLoader.loadLimits()` reads `security.login.attempts.address.ipv6-prefix` (`SECURITY_LOGIN_ATTEMPTS_ADDRESS_IPV6_PREFIX`) and refuses a value outside 32 to 128, or one set without the address threshold. The `(tenant, user, address)` key of the store-backed policy and the `(user, address)` counter of the in-memory policy keep the exact address. An address lockout's `BruteForceLimitReached` names the bucket. **Consumers:** with an address limit, IPv6 clients are now counted per /64; choose the threshold with the hosts of one /64 in mind, widen it with `/56` or `/48`, or set 128 for per-address counting. `AddressLimit` has a fifth record component, so deconstruction patterns with four components no longer compile. The store-backed policy writes IPv6 address keys whose address is the prefix (`2001:db8:1:2::/64`). Translation prefixes that embed IPv4 addresses, such as NAT64 or Teredo, put all clients behind one translator into one bucket.

## `StandaloneLoginFlow` takes the client address, so the address counter works for standalone servers (decision F23, R3, JS-SEC-062, CWE-307)

`StandaloneLoginFlow.login(credentials, username)` passed no client address, so a socket or line-protocol server that knows its peer could not use the address counter of the login policy. The new experimental `login(T credentials, String username, String clientAddress)` passes the address to the policy, which then counts failures from that address across all user names, and into the `LoginSucceeded` and `LoginFailed` events the flow publishes. The two-argument method delegates with `null` and behaves as before. **Consumers:** a standalone server passes the IP literal of the connection peer, for example `((InetSocketAddress) socket.getRemoteSocketAddress()).getAddress().getHostAddress()` - never a value the client sends, and not `getRemoteSocketAddress().toString()`, whose slash and port would give every connection a counter of its own. CLI and desktop applications keep the two-argument method.

## A flood of refused requests is audited once a second with its count: credential-check deferrals per gate, requests of a blocked key per key (RF11, decision F31, CWE-779)

`CredentialCheckGate` published a `RateLimitExceeded` for every deferred login, and an escalating `InMemoryRateLimitPolicy` one for every request of a blocked key. Under the very flood both exist for, the audit sink - and with it an audit chain or an event store - grew at the attacker's pace; only the log line was throttled. Both now publish at most one event a second, per gate and per key: the first refusal at once, the refusals within the following second are counted, and the first refusal one second or more after the last event publishes the next one. In these events `eventsInWindow` is the number of refusals the event stands for - those since the previous event of the same gate or key, the publishing one included - instead of the number of permits (gate) or the events in the window (blocked key); `scope`, `subjectId`, `limit` and `window` keep their meaning, and the `Blocked` decision still reports the events in the window. Time comes from the component's clock; a clock that goes back publishes at once. A burst that ends within a second of the last event is reported by the next refusal; for the rate limiter `purgeOldEvents()` also publishes every count whose second is over. The policy keeps the counts of at most 10 000 keys: a key refused for the first time while all are taken evicts the key whose last event is the oldest, if that is at least a second old, and that key's counted refusals move to the new aggregate scope `InMemoryRateLimitPolicy.UNTRACKED_KEYS_AUDIT_SCOPE` (`#throttled:untracked-keys`); when every tracked key has published within the last second, the new key is counted under that scope, again at most once a second. One policy therefore publishes at most 10 001 such events a second, however many keys a flood brings, and no refusal goes unaudited. Throttled requests, including the throttle that starts a block, are still audited one by one, and the log throttling is unchanged. **Consumers:** an audit review or alert that counts `RateLimitExceeded` events of the scope `login:credential-check` or of a blocked key now sums `eventsInWindow`, and should expect the scope `#throttled:untracked-keys`; a test that expected one event per deferral or blocked request sees one event a second. `CredentialCheckGate.deferredCount()` still counts every deferral.

## The connection peer of `ClientRequestView` and `RestRequest` is an `Optional` that is never blank (SP06, decision F28)

`ClientRequestView.remoteAddress()` and `RestRequest.remoteAddress()`, both new in this release, returned a `String` that was `null` when the transport exposed no peer, so every caller had to remember the null check. Both now return `Optional<String>`; the default of `RestRequest` returns `Optional.empty()`. The contract says the value is never blank: a transport that reports no peer, or a blank one, yields empty, never `Optional.of("")`. The factories `ClientRequestView.of(String, …)` still take the transport's nullable string and map `null` and blank to empty, and `DefaultClientAddressResolver` and `TrustedProxyClientAddressResolver` treat a blank value from a hand-written view as absent all the same. `DemoHttpRequest`, the REST demo `Router`s, the skill template `Router.java.tmpl` and the enterprise `HttpExchangeRestRequest` return the new type. **Consumers:** a `RestRequest` adapter or `ClientRequestView` implementation written against an earlier 00.84.00 snapshot that overrides `remoteAddress()` must return `Optional<String>` — `Optional.empty()` instead of `null`. Callers of `ClientRequestView.of(...)` and adapters that do not override the method change nothing; the resolved client address is the same as before.

## A revocation audits the resolver's subject id, else the session record's, else the identity handle - on every node, never an empty id while a subject is bound (ER30 follow-up, decision F21, JS-SEC-097, CWE-1041, CWE-778)

`VaadinSessionRevocation` was the last Vaadin site that derived the subject id on its own: it asked the `SubjectIdResolver` and nothing else. Without a resolver, `terminate(sessionId, recordSubjectId)` - used by `revoke(record)` and the Revoke button of the session-management view - audited the subject id of the session record, but `endCurrentSession(reason)`, which ends a login whose session id could not be rotated or that was not confirmed (`LoginView`, the OAuth2 callback), audited `SessionInvalidated` with an empty subject id, as did `terminate` without a record id; and a node that found the revoked record in the shared store on the session's next request audited the identity handle instead of the record's id. A revocation now follows one rule wherever it is carried out: the registered resolver's value; without one, or when it fails or yields a blank value, the subject id of the revoked session record, so the audit names the session under the id the session-management view shows; without a record the identity handle `SimpleClassName@identityHash`. The resolver step is the new `CurrentSubject.resolvedSubjectIdOf(Object)`, on which `subjectIdOf(Object)` now builds, so the lookup and its throttled warnings stay in one place; the two transitional helpers of the package-private `SessionTermination` are gone. Only a session with neither a bound subject nor a record id is still audited with an empty id. **Consumers:** without a resolver, `SessionInvalidated` from `endCurrentSession` (the rotation-failure and login-not-confirmed reasons of `LoginView` and the OAuth2 callback) and from `terminate(id, null)` now carries the identity handle instead of an empty subject id, and a revocation detected on the next request carries the record's subject id instead of the handle. With a resolver nothing changes. New experimental method `CurrentSubject.resolvedSubjectIdOf(Object)`: the resolver's value without the handle fallback.

## A UserInfo response with a JSON null claim is accepted; the claim counts as absent (CWE-476)

OIDC Core allows a provider to send a claim with the value `null`, such as `"middle_name": null`. `UserInfoResponse` copied its claims with `Map.copyOf`, which refuses `null` values, so `HttpUserInfoClient.fetch` ended with an uncontrolled `NullPointerException` instead of a `Result`, and the login through the UserInfo endpoint failed for every such response. The record's constructor now drops entries whose value is `null`, as `NimbusJwtValidator` does for JWT claims since SA49. Values inside a nested object or array are kept as sent, `null` included: the copy is shallow and nothing copies them again. A `null` `sub` is still a response without `sub` and reported as malformed. **Consumers:** `new UserInfoResponse(subject, claims)` no longer throws for a `null` claim value; `claims()` does not contain such a key, so `containsKey("middle_name")` is `false` and `claim("middle_name", type)` is empty. A `null` claim name still throws `NullPointerException`. Nested `null` values reach claim mappers as before; read them with type checks.

## `client_secret_basic` form-urlencodes client id and secret before Base64 (RFC 6749 §2.3.1, CWE-838)

RFC 6749 §2.3.1 encodes the client id and the client secret with `application/x-www-form-urlencoded` (Appendix B) before they are joined with `:` and Base64-encoded. Up to 00.83.00 the token endpoint client, and in this cycle `OAuth2FormPost`, joined the raw values. An authorisation server that decodes as the RFC prescribes split a client id containing `:` at the wrong place and turned `%XX`, `+` and spaces in a secret into other characters, so the client could not authenticate. Every `client_secret_basic` request of jCustos - token endpoint, PAR, revocation, introspection and device authorisation - now encodes both values with `URLEncoder` and UTF-8: a space becomes `+`, every octet outside `A-Z a-z 0-9 - . _ *` becomes `%XX`, which reproduces the example of Appendix B exactly. `*` stays unescaped and `~` becomes `%7E`; a form decoder reads both back unchanged. The propagation strategies authenticate with `client_secret_post` and are not affected. **Consumers:** credentials made of letters, digits and `- . _ *` produce the same header as before. A client id or secret with any other character is now sent encoded: a server that ignored the RFC and used the Base64-decoded text as it stands may have accepted such credentials before and rejects them now. Correct the server, choose a secret from the unchanged characters, or switch to `client_secret_post`.

## DPoP: bounded proof and `jti`, and the key binding is part of the validation (SA48, JS-SEC-148, CWE-770, CWE-345)

The DPoP proof parser was the one JOSE parser without a size limit, and a sender-chosen `jti` of any
length was kept in clear text in the `JtiStore`, whose capacity counts entries, not bytes.
`NimbusDpopProofValidator` now applies the shared 100 kB limit before parsing — the constants moved
to the new `eu.jsentinel.jcustos.jwt.api.JoseLimits` — and rejects a `jti` longer than 128
characters; `InMemoryJtiStore` records the SHA-256 of a `jti`, never the value. The validation also
covers the key binding: `DpopValidationRequest.boundTo(proof, method, uri, accessToken,
expectedJkt)` names the `cnf.jkt` of the access token, and a proof signed with any other key fails
with the new `KeyBindingMismatch` before its `jti` is recorded. Before, `boundTo` checked `ath`
only, so a thief of a DPoP-bound token could sign a proof with a key of his own. **Consumers:** the
four-argument `boundTo` is deprecated and fails closed; an exhaustive `switch` over
`DpopValidationError` needs a branch for `KeyBindingMismatch`; implementations of `JtiStore` must
keep entries of bounded size.

## JWKS: bounded trust in stale keys, key hygiene, and a `Result` for every signed token (SA49, JS-SEC-149, CWE-672, CWE-326, CWE-476)

`HttpJwksClient` kept serving the keys it held for as long as refreshes failed, so a key the issuer
had withdrawn stayed trusted while the endpoint answered with an error. It now remembers the last
successful fetch and drops the key set after 24 hours without one (configurable through a new
constructor); validation then reports `jwt/unknown-kid` and `jwks/stale-keys-dropped` is logged
once. Keys are taken from the document only if they may verify signatures: a key with a `use` other
than `sig`, with `key_ops` lacking `verify`, or an RSA key below 2048 bit is skipped, and a key that
declares an `alg` verifies only tokens of that algorithm. `NimbusJwtValidator` refuses an RSA key
below 2048 bit from any `JwksClient`, drops JSON `null` claims instead of throwing a
`NullPointerException`, and turns any late `RuntimeException` into `MalformedJwt`. **Consumers:** an
issuer that publishes only weak or encryption keys no longer validates.

## GitHub subjects are keyed on the numeric account id only; pass-through honours the declared audience (SA51, JS-SEC-151, CWE-290, CWE-441)

`GitHubProfile` promised to key a principal on GitHub's immutable numeric account id, yet accepted
any non-blank `sub` — even with the numeric `id` present. An integrator's adapter that put the
`login` into `sub` therefore produced `github#<login>`, a name that can change hands. The profile
now reads the numeric `id` first, accepts a `sub` only if it consists of digits, and throws
otherwise. `PassThroughStrategy`, the default of `@PropagateToken`, ignored the declared audience
and forwarded the caller's token unchanged to any downstream service; with a declared audience it
now forwards the token only when it is known to be issued for that audience and logs
`propagation/audience-mismatch` otherwise. A call without a declared audience keeps forwarding and
is reported once as `propagation/pass-through-without-audience`. **Consumers:**
`@PropagateToken(audience = …)` with pass-through needs an inbound credential whose audience is
known (for example `OidcAccessToken.fromValidated`) — the stock `RestTokenCredentialFilter` binds
one when a `JwtValidator` is configured, see the addition further down; use the `exchange` strategy
for a service outside the token's audience. Subjects stored as `github#<login>` no longer map.

## The authorisation-code flow binds the response to its issuer; a full state store no longer blocks every login (SA50, JS-SEC-150, CWE-346, CWE-770)

The callback of the authorisation-code flow did not know which authorisation server had answered: a
relying party that reaches several issuers through one redirect URI could be led to send the code
and the PKCE verifier of an honest server to the token endpoint of a malicious one.
`OAuth2ClientConfig` now carries an expected issuer (`withExpectedIssuer(issuer, required)`),
`CallbackParams` the `iss` parameter of the response (RFC 9207), and `OidcProviderMetadata` the
discovery flag `authorization_response_iss_parameter_supported`. `HttpAuthorizationCodeFlow` rejects
a response that names another issuer — or none, when the issuer announces the parameter — before it
consumes the state or contacts the token endpoint; the REST `OAuth2CallbackHandler` and the Vaadin
`AbstractOAuth2CallbackView` pass the parameter through, and the view refuses a response that names
several issuers.

`JdkInMemoryStateStore` and `InMemoryNonceStore` used to throw once they were full, so an anonymous
script calling the login start could make every login fail; they now evict the entry that expires
earliest and reclaim expired entries incrementally. **Consumers:** the binding is opt-in through the
configuration — with discovery metadata, `config.withExpectedIssuer(metadata.issuer(),
metadata.authorizationResponseIssParameterSupported())`; a custom callback adapter has to pass `iss`
into `CallbackParams`, and a persistent `StateStore` has to keep `StateEntry.extra`. Code that
relied on the `…-capacity-exceeded` exception no longer sees it.

## Login lockouts survive capacity pressure; the bound is hard (SA22, JS-SEC-122, CWE-307, CWE-770)

`InMemoryLoginAttemptStore` evicted the entry with the oldest failure without knowing whether it was
a live lockout, so a spray of new user names pushed a victim's lockout out of the store and
`StoreBackedLoginAttemptPolicy` let the account be guessed again. `InMemoryLoginAttemptPolicy`
spared locked entries but then had no bound at all once only locked entries remained. Both now sit
on one bounded table: a key that is locked or has an attempt in flight is never evicted, expired
state is removed through an expiry index on the next call, and the number of tracked keys never
exceeds `maxEntries`. When the table is full of live lockouts, an attempt on a further key is denied
with `LockedOut` until the first lockout ends, and `bruteforce/capacity-exhausted` is logged.
`LoginAttemptStore` gained four atomic attempt operations as `default` methods; the in-memory store
and the Eclipse-Store adapter implement them, the latter without a change to the stored format.
**Behaviour:** the store-backed policy now forgets a counter after a full `window()` without
failures, and the in-memory policy forgets a lockout level one `maxLockout` after the lockout ended.

## The login lockout is one atomic step; one key per account (SA23, JS-SEC-123, CWE-367, CWE-307, CWE-178)

`beforeAttempt` only read the counter and the failure was counted after the credential check, so
fifty parallel guesses at a threshold of five were all evaluated, and a late `recordSuccess` removed
a lockout that had set in meanwhile. The shipped policies now reserve the attempt when they allow
it: at most `failureThreshold` attempts are in flight per key, the report releases the reservation,
and one that is never reported lapses after 30 seconds. `LoginAttemptPolicy` gained `confirmSuccess`
(answers `LockedOut` instead of lifting a live lockout), `abandonAttempt` (no verdict, nothing
counted) and `peek` (look without reserving), all as `default` methods. The new
`SubjectKeyCanonicalizer` (NFKC, lower-case, trimmed by default) is used by both login policies and
by `InMemoryCredentialStore`, so `alice` and `ALICE` can no longer be two accounts sharing one
failure counter. **Migration:** every allowed `beforeAttempt` must be followed by exactly one of
`confirmSuccess`/`recordSuccess`, `recordFailure` or `abandonAttempt`; code that used
`beforeAttempt` merely to display a lockout switches to `peek`; `InMemoryCredentialStore` rejects a
second registration that differs only in spelling unless it is built with
`SubjectKeyCanonicalizer.exact()`.

## Login throttling is on by default; switching it off is announced (SA24, JS-SEC-124, CWE-1188, CWE-307)

**Behaviour change for every application that registered no `LoginAttemptPolicy`:**
`JCustosServiceResolver.loginAttemptPolicy()` no longer falls back to `NoopLoginAttemptPolicy` but
to an `InMemoryLoginAttemptPolicy` with the default thresholds — five failures within fifteen
minutes lock the key for fifteen minutes, doubling up to four hours. Until now such an application
ran without any limit on password guessing and without a line in the log. `findLoginAttemptPolicy()`
still reports the default as "not configured". Consumers who relied on no throttling must register
`NoopLoginAttemptPolicy` explicitly; doing so logs one WARN `bruteforce/noop-policy` and makes the
DX bootstrap report `bruteforce/noop-policy` — a WARNING, an ERROR in PRODUCTION and STRICT. The
`NoopLogoutService` fallback is announced once as `logout/noop-fallback` and is no longer cached,
and the bootstrap reports `logout/missing-service` with the same severities. **STRICT consumers:** a
STRICT bootstrap without `.logout(...)` or a registered `LogoutService` now fails at `install()`.

## "Could not verify" is no longer "wrong" (SA26, JS-SEC-126, CWE-703, CWE-645, CWE-636)

When the KDF limiter shed a verification, `DefaultPasswordHashingService` reported
`INVALID_CREDENTIALS`: a flood of anonymous requests that kept the permits busy made correct logins
count as failed attempts and locked the accounts behind them. Shed verifications now return
`TEMPORARILY_UNAVAILABLE`, which the type had reserved for exactly this and never produced.
`CredentialVerificationResult.temporarilyUnavailable()` and
`CredentialVerificationUnavailableException` carry the outcome through boolean contracts;
`StandaloneLoginFlow` gives the attempt back to the policy, records no failure, writes no
`LoginFailed` and lets the exception reach the caller, who answers "try again later".
`PasswordHistoryService` counted every result that was not `Verified` as "not reused", so a
saturated limiter or a retired algorithm switched the history off; the new `check(...)` returns
`Indeterminate` for such entries and `evaluate(...)` rejects the change instead of allowing it.
**Migration:** callers of `verify(...)` that record a failed attempt for every non-`Verified` result
must exclude `temporarilyUnavailable()`; after an algorithm or pepper migration a history entry that
can no longer be verified blocks a password change through `evaluate(...)` until it is resolved —
`check(...)` exposes the reason.

## The per-request session checks take the session lock, consume the request, ignore polls and cover WebSocket messages (SA55, JS-SEC-155, CWE-667, CWE-362, CWE-613)

The fix for JS-SEC-082 was itself defective. Vaadin calls a plain `RequestHandler` without the
session lock, so `SessionLifetimeListener` and `JCustosVersionEnforcerListener` read and wrote
session state unsynchronised, and with `sessionLockCheckStrategy=throw` — which Vaadin applies
outside production mode — every UIDL request ended in "Internal error". Both listeners now take the
lock for their check and, on expiry or drift, consume the request: the identity is cleared, the
Vaadin session closed, the HTTP session invalidated, and the client receives Vaadin's
session-expired message instead of having its RPC executed. Activity is tracked in the listener's
own attribute; an automatic poll (`UI.setPollInterval`) restores the previous value, so a polling
view no longer keeps an unattended session alive, and `getLastRequestTimestamp()` is no longer
consulted.

> **Correction (00.87.00, SC018):** the promise held for the poll itself only. The
> `confirmUpdate` acknowledgement a `Grid`, `TreeGrid`, `ComboBox` or `VirtualList` sends after
> a refresh triggered by the poll - or by a push - still counted as activity, so a view that
> refreshed a grid kept an unattended session alive until its absolute lifetime. Since 00.87.00
> only navigation and trusted user input count.

Both listeners are also `VaadinRequestInterceptor`s, which is the only hook Vaadin calls for
messages sent over a WebSocket-only push channel;
`JCustosVersionEnforcerListener.register(ServiceInitEvent)` wires all three entry points, and a
start-up warning points out that `Transport.WEBSOCKET` cannot rotate a session id. The tests drive
`VaadinService.handleRequest` from a thread without the session lock and with the strict lock check;
the WebSocket path is verified at the service level, not with a live Atmosphere connection.
**Consumers:** the server no longer calls `Page.setLocation(login)` on expiry — the client reloads
on the session-expired message, and `SystemMessages.sessionExpiredURL` can redirect; a listener
registered by hand needs `event.addVaadinRequestInterceptor(listener)` or the new `register(event)`.

## "Revoke" ends the session (SA31, JS-SEC-131, CWE-613, CWE-684)

Pressing Revoke in the session management only removed a record from the `SessionStore`; nothing on
the request path read it, so the revoked user kept working until a timeout, and the wiring the
Javadoc recommended logged out the administrator who clicked. The new `VaadinSessionRevocation` ends
the live session on the same node at once — subject, security-version snapshot and token credential
cleared, `SessionInvalidated` audited with the reason `Revoked`, Vaadin session closed, HTTP session
invalidated — and `SessionLifetimeListener` checks the record of the current session on every client
message and navigation, so a session revoked on another node is refused on its next request.
`SessionManagementContext.publish` registers the store for that check and makes the real termination
the default revoke of `SessionManagementRoute`. A record with the status `EXPIRED` does not end a
session: that status is derived from the lifetime policy, which the listener evaluates against the
live session itself. A store failure during the check is logged and the request proceeds.
**Consumers:** applications that pass their own revoke callback or store must call
`VaadinSessionRevocation.revoke` / `terminate` or register the store with `useSessionStore`. The
REST adapter has its own check, described in the next section but one.

## The federated login rotates the session id (SA46, JS-SEC-146, CWE-384)

`AbstractOAuth2CallbackView` bound the tokens into the session the browser had arrived with and
forwarded; only `LoginView` rotated the session id, in private code. An attacker able to plant a
session cookie in the victim's browser was therefore logged in as the victim after an OAuth2 or OIDC
login. The post-login sequence — id rotation, `SessionPolicy.onLogin`, rotation audit,
`onSessionRotated` hook, security-version snapshot — now lives in the public
`LoginSessionRotation.afterLogin(...)`, which `LoginView` and the callback view both call. The
callback view fails closed: if the id cannot be rotated, the login is undone, `SessionInvalidated`
is audited with the reason `RotationAfterLoginFailed`, the session is ended and the view forwards to
its error target. `LoginView` fails closed in the same way and calls `reactOnFailedLogin()` (exit review XR09-2); a
rotation that leaves the id unchanged is not reported and audited as a rotation.
**Consumers:** callback views that do not extend the base class must call
`LoginSessionRotation.afterLogin()` themselves.

## OIDC logout reaches the provider, always ends the local session and needs proof of intent (SA47, JS-SEC-147, CWE-613, CWE-460, CWE-352)

`AbstractOidcLogoutView` requested its redirect through `getUI()`, which is empty while a view is
being entered, so the browser never reached the provider's end-session endpoint; locally it removed
the subject only, and not even that when `endSessionEndpoint()`, `logoutRequest()` or
`onBeforeLogout()` threw. The view now redirects through the navigation event's UI and performs the
complete local teardown in a `finally` block: session policy notified, subject, token credential and
security-version snapshot cleared, `LogoutPerformed` audited, Vaadin session closed and HTTP session
invalidated. When the provider URL cannot be computed, the user is logged out locally and sent to
`localLogoutTarget()` (default: the login route) with a warning in the log.

Navigating to the route no longer logs anybody out: the logout runs only with a single-use token
bound to the session, minted by `AbstractOidcLogoutView.logoutLocation(...)`, and otherwise the view
shows a confirmation button. The REST `OidcLogoutHandler` accepts `POST` only (405 with `Allow:
POST` otherwise) and refuses a foreign `Origin` with 403; `withAllowedOrigins(...)` names the public
origins behind a proxy. **Consumers:** existing sign-out links have to be built with
`logoutLocation(...)`; the REST route has to be mapped as `POST`; `onBeforeLogout()` now runs after
the subject has been cleared, as its Javadoc always stated.

## `jCustos-bom` manages the jCustos modules and nothing else (SA39, JS-SEC-139, CWE-1104, CWE-1395)

`jCustos-bom` was a child of the community parent, so importing it also imported that parent's
complete dependency management: the Vaadin BOM and some eighty third-party pins together with their
scopes, 259 entries besides the 37 jCustos modules. An application that imported the BOM could have
its own libraries moved to older, vulnerable versions (Jackson 3.2.0 and 2.22.0, httpclient5 5.6.1)
or have a scope changed without notice. The BOM is now a stand-alone POM without a parent and
manages the 37 library and testkit modules only. **Consumers:** if your build relied on
`jCustos-bom` for the version of Vaadin, SLF4J, Log4j, JUnit or any other third-party library,
declare that version yourself or import the vendor's BOM (for Vaadin: `com.vaadin:vaadin-bom`). A
dependency without a version that the BOM used to cover now fails with "version is missing", which
names exactly the entries to add. The jCustos coordinates and versions are unchanged.

## Jackson is pinned to patched releases and the build rejects vulnerable ones (SA38, JS-SEC-138, CWE-1395, CWE-400)

The inherited parent POM managed Jackson 3 at 3.2.0. That entry took precedence over the version
Vaadin Flow asks for, so every Vaadin-facing module resolved `jackson-core` and `jackson-databind`
3.2.0, which carry nine published advisories between them, three of them rated high. The community
parent now manages both artefacts at 3.2.4, and the Jackson 2 line used in test scope at 2.22.4. A
new enforcer rule fails the build of any module in which a Jackson 3 release below 3.2.4, or a
`jackson-core` or `jackson-databind` 2.x release below 2.22.3, is resolved in any scope.
**Consumers:** applications that depend on `jCustos-vaadin` and build with Maven 4 now receive
Jackson 3.2.4 instead of 3.2.0; with Maven 3 the version declared by Vaadin Flow applies as before.
If you pin Jackson yourself, keep it at 3.1.7 or later on the 3.1 line, or 3.2.3 or later on the 3.2
line.

## Bouncy Castle 1.86 and Jetty Maven plugin 12.1.15 (SA40, JS-SEC-140, CWE-295, CWE-674, CWE-400)

`jCustos-crypto-bc` shipped Bouncy Castle 1.84, which is affected by CVE-2026-8763 (name constraints
bypassed by a trailing dot, rated critical) and CVE-2026-13506 (the ASN.1 nesting guard is reset,
rated high). jCustos itself only calls the Argon2id, bcrypt and scrypt primitives, but the jar is on
the class path of every application that uses the module. It is now 1.86. The Jetty Maven plugin
that runs the demo applications moves from 12.1.8 to 12.1.15, which removes two moderate advisories
from the build. **Consumers:** applications using `jCustos-crypto-bc` receive `bcprov-jdk18on` 1.86;
if you pin Bouncy Castle yourself, do not go below 1.85. Stored password hashes are unaffected.

## The build resolves from Maven Central only, and annotation-only artefacts no longer reach consumers (SA41, JS-SEC-141, CWE-829, CWE-494, CWE-1357, CWE-1104)

Four things are corrected. Both annotation processors depended on `proxybuilder-annotations`
00.11.00, a version that was never published, so the released processors could only be resolved on a
machine that had it installed locally; they now use 00.11.01, which is on Maven Central. The
community parent POM declared three third-party repositories, two of them with snapshots enabled,
and used one plugin without a version; every consumer resolving that POM inherited the repositories.
It now declares Maven Central only, the build no longer forces update checks, and an enforcer rule
fails the build when a repository other than Maven Central and the project's own registry or an
unversioned plugin appears. `spotbugs-annotations`, and with it `jsr305`, was a compile dependency
of every module and therefore of every consumer; it is now provided and optional. The demo
applications no longer package Dropwizard Metrics 4.1.0 and JavaPoet, which arrived through the
annotations artefact.

**Consumers:** `jsr305` and `spotbugs-annotations` disappear from your class path; add them yourself
if your own code uses them. If you wire `jCustos-processor` or `jCustos-propagation-processor` and
declare `proxybuilder-annotations`, use 00.11.01 and exclude `io.dropwizard.metrics` and
`com.squareup:javapoet` from it. Builds that relied on the Vaadin pre-release or add-on repositories
being inherited from the jCustos parent must declare them themselves.

## A trusted key now signs only for the producer it is bound to (SA01, JS-SEC-101, CWE-290, CWE-863)

The consume pipeline resolved the verification key by key id and then applied the producer policy to
the `producerId` the signer had written into the envelope itself. Any trusted key could therefore
sign in the name of any producer and any tenant: a UI process holding only its own key could publish
as the REST service. `JCustosEventVerificationKeyResolver` now has `mayVerify(keyId, producerId,
tenantId)`, and `ConsumePipeline` asks it directly after the signature verified; an envelope whose
key is not bound to the claimed producer is rejected as `KeyNotAuthorizedForProducer` without
touching replay or sequence state. `JdkKeyStoreKeyManagement` binds a key to the producer named like
its alias, or to the producers given with `withProducerBinding`; `InMemoryKeyManagement` can be
confined with a new constructor. **Consumers:** name keystore aliases after the producer id or
declare the binding explicitly. A custom key resolver inherits the default "key id equals producer
id" and rejects everything else until it overrides `mayVerify`. Code that switches exhaustively over
`JCustosEventVerificationResult` has to handle the new variant.

## Rejections of unauthenticated envelopes no longer adopt the envelope's claims and are throttled (SA04, JS-SEC-104, CWE-345, CWE-770, CWE-778)

A rejection that needs no key at all — unknown key, invalid signature, payload hash mismatch —
raised an ERROR event under the tenant the envelope claimed and with its full envelope id, once per
request. Anyone allowed to submit envelopes could fill alert channels and audit stores in a foreign
tenant's name. Such events are now raised under the system tenant, carry the claimed id as
`unverified:` plus at most 64 characters, and are limited to 20 per minute by
`ConsumeFailureHandler`, with the remainder counted in `suppressedUnauthenticatedCount()`.
`EnvelopeWireCodec` rejects textual fields longer than 256 characters. Rejections of authenticated
envelopes are reported as before. **Consumers:** dashboards that group rejection events by tenant
will see pre-authentication rejections under the system tenant. Use
`SelfObservabilityEvents.isUnauthenticatedRejection(event)` to treat them separately, and `new
EnvelopeWireCodec(n)` if your identifiers exceed 256 characters.

## A fresh sequence scope accepts only the first sequence, and verification no longer fails on a stored maximum (SA05, JS-SEC-105, CWE-190, CWE-755)

Without stored state every sequence was accepted as the baseline. One validly signed envelope with
`Long.MAX_VALUE` made the scope unusable for good, and every later `verify()` threw an
`ArithmeticException` although it is documented as total. `SequenceValidator` now accepts a fresh
scope only up to `maxInitialSequence` (default 1), compares without overflow, and `ConsumePipeline`
always returns a result. `JCustosEventSequenceStore.resetSequence` gives operators a way to restart
a scope. **Consumers:** a consumer that joins a running producer with an empty sequence store — for
instance an in-memory store after a restart — must seed the scope with `updateSequence` or configure
`new SequenceValidator(maxInitialSequence, maxTolerableGap)`; until then it rejects with
`SequenceViolation`.

## The payload must describe the event its signed envelope announces (SA07, JS-SEC-107, CWE-345, CWE-863)

The canonical payload repeats event type, event id, tenant, subject and time, but only its hash was
checked. A producer allowed to publish one harmless event type could wrap a payload saying
`RoleAssigned` for another tenant, and a consumer acting on the payload would process it.
`ConsumePipeline` now decodes the payload with the codec of its content type and compares these
fields with the envelope; a deviation, an undecodable payload or an unknown content type is rejected
as `PayloadMetadataMismatch`. `Valid` carries the checked payload. The signature base is unchanged.
**Consumers:** read the event from `Valid.payload()` instead of decoding `canonicalPayload`
yourself. Register additional codecs through the new constructor; envelopes with a content type that
has no codec are rejected. Exhaustive switches need the new variant.

## A failed publish no longer leaves a hole in the sequence, and gaps can be healed (SA08, JS-SEC-108, CWE-754, CWE-400)

The publish pipeline reserved the sequence number before canonicalisation and signing, so every
exception afterwards burnt a number; a strict consumer then rejected everything behind the hole,
permanently. The reservation now happens after canonicalisation, hashing and key access, and is
handed back (`releaseReservation`) if building or signing fails. On the consumer,
`SequenceValidator` can tolerate a bounded gap (`maxTolerableGap`, default 0); an envelope accepted
across a gap is logged as `events/sequence-anomaly-accepted` and counted. Operators can
re-synchronise a scope with `updateSequence` or `resetSequence`. **Consumers:** nothing changes by
default. Configure a tolerance if your transport can drop envelopes, and monitor
`acceptedSequenceAnomalyCount()`. Custom sequence stores should override `releaseReservation`
atomically.

## Dead-letter stores deduplicate identical rejections and bound open records (SA09, JS-SEC-109, CWE-770)

Every rejection stored the complete envelope under a new id, so one captured, expired envelope
submitted repeatedly grew the store without limit — no key required.
`JCustosEventDeadLetterStore.storeOrMerge` now folds a rejection with the same reason and identical
envelope content into the open record, and `DeadLetterRecorder` announces it once.
`InMemoryDeadLetterStore` counts repeats (`occurrences`), holds at most 1000 open records by default
and evicts the oldest (`evictedCount`, WARN `events/dead-letter-evicted`). **Consumers:** resolve
dead letters before the capacity is reached or raise it through the constructor. Custom stores
inherit a scanning default of `storeOrMerge` and should replace it with an indexed one and add their
own bound.

## Log and wire output can no longer be split by Unicode separators (SA10, JS-SEC-110, CWE-117, CWE-93)

`LogFieldScrubber` replaced ISO control characters and the ASCII space only. U+2028, U+2029 and the
non-ASCII spaces passed through, so a user name could add a line or a `key=value` field for any
processor that splits on Unicode line terminators or white space. The scrubber now also replaces
every Unicode white-space and separator character, format characters and unpaired surrogates;
`scrubMessage` does the same for free text while keeping the plain space, and `isLineUnsafe` exposes
the rule. The envelope wire JSON writes U+007F–U+009F, U+2028 and U+2029 as `\uXXXX` escapes.
**Consumers:** scrubbed log fields show `?` for more characters than before. The wire JSON of an
envelope that contains one of the listed characters differs textually but decodes to the same value
in every version, and its signature is unaffected.

## Envelope text must be well-formed; a signed `?` can no longer be swapped for a lone surrogate (SA11, JS-SEC-111, CWE-176, CWE-347)

The signature base encoded strings with `String.getBytes`, which writes `?` for an unpaired
surrogate. `a?b` and `a` + U+D800 + `b` therefore shared one signature, and an attacker on the
transport could alter a signed field containing `?` without detection. Envelopes now reject any
textual field that is not well-formed UTF-16, the wire decoder refuses such strings, and the
signature base encodes strictly; the bytes for well-formed text are unchanged. On publish, an event
whose id, type, tenant or subject is malformed is refused with `EventPublishException` (reason
`malformed-text`) and reported as `EnvelopeRejected`. **Consumers:** validate or replace unpaired
surrogates in user-supplied identifiers before building events; otherwise those events are rejected
at publish and appear as `EnvelopeRejected` with reason `malformed-text`.

## Log line and audit event show the same session reference (SA17, JS-SEC-117, CWE-532, CWE-522)

The REST version filter reduces the session identifier to a reference before the event is built, and
`LoggingAuditSink` reduced whatever it found in the event: for a REST `SessionStale` it hashed the
reference a second time, so the `sessionRef=` of the log line matched no event. The new `SessionRef`
gives a reference a recognisable form — `sref-` followed by the first 16 hex characters of the
SHA-256 — and `SessionRef.of` returns a value of that form unchanged. The sink,
`LoggingAuditSink.sessionRef`, `RestJCustosVersionFilter.sessionReference` and the REST revocation
check all use it; the event records keep their `String` component. **Consumers:** a reference is 21
characters with the `sref-` marker, in the log line and in `SessionStale.sessionId` of REST events
alike; dashboards call `SessionRef.of` to compute it. An identifier of 16 hex characters without the
marker is still hashed.

## The stock REST credential filter binds a token with a known audience (addition to SA51, JS-SEC-151, CWE-441)

Since pass-through honours the declared audience, `@PropagateToken(audience = ...)` forwarded
nothing behind `RestTokenCredentialFilter`, which bound every bearer token as a `BearerToken` of
unknown audience. The filter now keeps a credential that is already bound for the token of the
request, and otherwise validates the token through a `JwtValidator` — the one passed to the new
constructor `RestTokenCredentialFilter(store, validator)`, or the one a `.jwt(...)` bootstrap
installed — and binds `OidcAccessToken.fromValidated(...)`, whose audience is the validated `aud`
claim. Without a validator, or for a token the validator does not accept, it binds a `BearerToken`
of unknown audience as before. `PassThroughStrategy` is unchanged: a token issued for another
audience, or of unknown audience, is not forwarded to a declared one. **Consumers:** applications
with `.jwt(...)` and the stock filter get the known audience without a change, at the cost of one
more validation per request; a resolver that binds the validated token itself avoids it.

## A handler method that is inherited or overridden keeps its restriction (SA14, JS-SEC-114, CWE-862, CWE-863)

`RestAuthorizationFilter` receives a handler as a `Method`, and a `Method` names the class that
declares it. For `@RequiresRole("ADMIN") class AdminHandlers extends CrudHandlers`,
`AdminHandlers.class.getMethod("deleteAll")` is `CrudHandlers#deleteAll`: the scanner looked at the
base class, found nothing, and under allow-by-omission the endpoint was served to everybody, while
`ClassScanningRestHandlerDiscovery` reported the handler class as protected. A method that overrode
a restricted method without repeating the annotation lost the restriction in the same way. The
filter now has overloads that take the handler class, `authorizeAndHandle(request, response,
handler, method, handlerClass)`, and `JCustosAnnotationScanner.scan(Method, Class)` resolves the
method as it runs on that class: the restriction on the method, otherwise the restriction of the
handler class, otherwise the restriction on a declaration the method overrides or implements.
`@PublicRoute` remains the opt-out and is not inherited by an override.

The discovery walks every public method a handler class has, inherited ones included, and asks the
filter's own `isOpenByOmission` for the verdict, so start-up and run time decide with the same code.
**Consumers:** wire handler methods with the handler-class overload — the overloads without it
cannot see the handler class of an inherited method. An un-annotated override of a restricted method
is now restricted in every adapter, `SecuredProxy` and `@Secured` wrappers included; a restriction
on the handler class takes precedence over one on an overridden declaration. Under deny-by-default
the discovery also reports unprotected public methods a handler class inherits.

## A revoked session stops working over REST (SA31, JS-SEC-131, CWE-613)

Nothing on the REST request path read the `SessionStore`: a session whose record an administrator
had revoked was served until its token expired. With a store registered — `.sessions(s ->
s.storeBacked(...))` on `RestSecurity.bootstrap()`, or `RestSessionRevocation.useSessionStore(...)`
— and a resolver that implements the new `RestSubjectResolver.resolveSessionId`,
`RestAuthenticationFilter` and `RestAuthorizationFilter` look up the record before the handler runs.
A record with the status `REVOKED`, or a record that was seen on an earlier request and is gone,
ends the session: the request is answered as unauthenticated through the configured decision mapper
(401, `WWW-Authenticate`, problem JSON where configured), `SessionInvalidated` with the reason
`Revoked` is audited, and the handler does not run. As in the Vaadin adapter, `EXPIRED` alone does
not end a session, a store failure is logged and the request proceeds, and the check never writes
the store.

**Consumers:** nothing changes without a store or without `resolveSessionId`. Record sessions under
a non-secret key such as `SessionRef.of(token)`, never under the token. The memory of seen records
is per node and holds 10 000 sessions; deployments with several nodes revoke by status or switch on
`RestSessionRevocation.requireRecord(true)`, which refuses every session id without a record.
`.storeBacked(...)` on a REST bootstrap is no longer reported as `rest/session-store-unused`.

## The Vaadin `LoginView` consults the login-attempt policy itself (addition to SA24, JS-SEC-124, CWE-307, CWE-1188)

The throttling default of 00.84.00 did not reach an application that used the library `LoginView`
with a plain `AuthenticationService`: the view called `checkCredentials()` directly, and a limit on
password guessing existed only where the service implemented it. The view now runs the complete
protocol around `checkCredentials()` — `beforeAttempt`, then exactly one of `confirmSuccess`,
`recordFailure` or `abandonAttempt` — keyed on the typed user name and on the address of the
registered `ClientAddressResolver`. A locked-out attempt does not reach the credential check; a
`CredentialVerificationUnavailableException` gives the attempt back and counts nothing; a login the
policy refuses after the check (the key was locked meanwhile) is undone: `LoginFailed` is audited
and the session ended with the reason `LoginNotConfirmed`. New hooks: `reactOnLockedOut(lockout)`
and `reactOnVerificationUnavailable()`, both defaulting to `reactOnFailedLogin()`. **Consumers:** an
`AuthenticationService` that calls the `LoginAttemptPolicy` itself now counts every attempt twice
behind this view — remove those calls, as the in-repo demos did, or override
`throttleLoginAttempts()` to return `false` when the service must keep them.

## Abuse detection, password reset and password change act on the account, not on the spelling (addition to SA23, JS-SEC-123, CWE-178)

`InMemoryAbuseDetectionService` keyed its per-username budgets on the raw spelling, so `alice`,
`ALICE` and ` Alice ` each had a reset-request budget of their own. It now applies a
`SubjectKeyCanonicalizer` (new constructor; `defaults()` otherwise), like the login policies. The
reset and change services key what they keep for an account on the name of the record the
`CredentialStore` returned: a link requested as `ALICE` retires the link requested as `alice`, and a
password change requested as `ALICE` retires the reset links and revokes the tokens of the account
`alice` — before, both protections of JS-SEC-074 and JS-SEC-128 could be sidestepped by changing the
case of the name. **Consumers:** reset tokens and the reset audit events carry the account's
registered name; a deployment with case-sensitive names passes `SubjectKeyCanonicalizer.exact()` to
the abuse detection as it does to its store and login policy.

## A shed verification of the current password is "try again later" (addition to SA26, JS-SEC-126, CWE-703, CWE-645)

`PasswordChangeService` reported every result that was not `Verified` as `CurrentPasswordRejected`,
including a verification the KDF limiter had shed. Under load a user who typed the correct current
password was told it was wrong, and an adapter counting failed attempts locked the account. The
service now returns the new `PasswordChangeResult.VerificationUnavailable`; nothing is written, no
reset link is retired and no listener is called. **Consumers:** an exhaustive `switch` over
`PasswordChangeResult` needs a branch for the new variant; answer it with 503 or 429, count no
failure and audit no rejected password.

## A replayed remember-me token is audited (addition to SA28, JS-SEC-128, CWE-778, CWE-294)

When an already exchanged remember-me token was presented again, `StoreBackedRememberMeService`
revoked the subject's tokens and wrote a log line only. It now also publishes `SessionInvalidated`
with the reason `RememberMeTokenReplay` and no session id — the event stands for every remembered
login of the subject. The event goes to the audit service handed to the new constructor, otherwise
to the one registered with `JCustosServiceResolver`; a failing sink is logged and does not undo the
revocation. **Consumers:** nothing to change; alerting on this reason is recommended.

## Store-backed sessions are revocable without the session-management view (addition to SA31, JS-SEC-131, CWE-613)

The Vaadin bootstrap registered the `SessionStore` for the per-request revocation check only
together with `.sessionManagementView(...)`. An application that kept a session inventory but built
its own administration ran without the check, so a record revoked by another node or a tool was not
honoured. `install()` now registers the store whenever `.sessions(s -> s.storeBacked(...))` is
configured and lists it as `bootstrap-session-revocation`. **Consumers:** a record with the status
`REVOKED`, or one that was seen and then removed, now ends the session on its next request in every
such application.

## The route checks run when the bootstrap is called from `serviceInit` (addition to SA52, JS-SEC-152, CWE-636)

The documentation of `RouteNameCheck` and of `vaadin/route-check-unavailable` stated that the route
registry cannot be read during `VaadinServiceInitListener.serviceInit`. That is not so: Vaadin runs
its init listeners with the service as current instance, and a test that starts a real
`VaadinServletService` now shows the login-route check and the deny-by-default discovery working
from inside `serviceInit`. The registry is unavailable only outside a service — a
`ServletContextListener`, a `main` method. Documentation and the suggested fix were corrected; no
behaviour changed. **Consumers:** call `install()` from a `VaadinServiceInitListener` to have both
checks at start-up.

## `LoginListener` recognises a route protected through its layout (addition to SA54, JS-SEC-154)

`LoginListener` still looked at the navigation target only, so `notARestrictedTarget(...)` was
called for a route whose restriction sits on a router layout. It now uses the same
`RouteRestrictionResolver` as the authorisation listener; an anonymous visitor to such a route is
forwarded to the login view by this listener already. No security effect — the authorisation
listener denied the navigation before as well.

## `JCustosEnforcer` checks an inherited method on the class that serves the call (addition to SA14, JS-SEC-114, CWE-862)

`JCustosEnforcer.enforce(Method, Class)` — the call behind `SecuredProxy` and the generated
`@Secured` wrappers — scanned a method on the class that declares it and fell back to the class
passed in only when that found nothing. For a method the class inherits, the restriction of the base
class therefore won over the restriction of the class the call is served by. The enforcer now scans
such a method with `JCustosAnnotationScanner.scan(Method, Class)` as it runs on the class passed in,
and keeps the fallback to that class. `@PublicRoute` on a method still does not lift a class-level
restriction on this path; this differs from the REST filter, where it does, and is unchanged.
**Consumers:** a call on a subclass with a restriction of its own is decided by that restriction,
not by the base class's.

## Rate limiting admits exactly `limit` requests: atomic in the Eclipse-Store store, and equal instants count separately (SA18, JS-SEC-118, CWE-367, CWE-799, CWE-770, CWE-401)

`EclipseStoreRateLimitStore` inherited the two-step default of `tryAdmit` — count under the read
lock, record under the write lock — so parallel requests all read the counter before the first one
wrote; in the analysis 15 to 50 of 50 callers passed a limit of 10. It also kept the events of a key
in a set, which dropped every further event with the same instant: with a clock that ticks coarsely
a limit of 3 admitted 20 of 20 calls. The adapter now counts, prunes and records in one step under
the write lock and keeps the events as an ordered list. `InMemoryRateLimitStore` was rebuilt on one
lock and one map: its separate queue of keys grew with every key that was purged or reset and seen
again, a stale queue entry could evict the bucket a key had just been given anew, parallel inserts
could push the map past its bound, and events that arrived out of order were miscounted. Both stores
evict the key used least recently at the bound, so a key that is being throttled is the last
candidate instead of the first, and hold at most 10 000 events per key
(`InMemoryRateLimitStore.DEFAULT_MAX_EVENTS_PER_KEY`); at that bound `tryAdmit` refuses. The default
of `RateLimitStore.tryAdmit` now serialises its callers on the store instance.

**Consumers:** a third-party `RateLimitStore` should override `tryAdmit` with an operation that is
atomic in its backing store; `RateLimitStoreContract` gained tests for equal instants, out-of-order
events and — with real threads — atomic admission (`admitsAtomically()` opts a store out of the last
one). The eviction order of `InMemoryRateLimitStore` changed from first seen to least recently used,
and all its operations now share one lock.

## Eclipse-Store adapters write the changed entry instead of the whole store, and every request-keyed store is bounded (SA25, JS-SEC-125, CWE-770, CWE-400, CWE-407)

Each adapter kept its data in one `java.util` map and stored that map after every mutation, under
the write lock all security stores share. The n-th failed login with a new user name therefore wrote
n entries: 2 000 of them put 32 MB on the disk, 10 000 more than 1 GB, and a full disk fails every
store, revocation and lockout included. The data now lives in segmented tables (the audit events in
a chunked log): a new key writes one of 1 024 segments, a changed value its own slot, and one
operation is one transaction. The same 2 000 failed logins write under 1 MB, 10 000 about 4 MB.

The stores that are filled by requests are bounded to 100 000 entries each
(`EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE`, configurable through `openAt(Path,
int)` and `JCustosStorageFactory.openAt(Path, StorageLayout, int)`): remember-me tokens and
refresh tokens drop expired entries first and then the entry stored first; sessions drop the oldest
record that is `EXPIRED` or was revoked more than 30 days ago, then the oldest `ACTIVE` one, never a
record revoked within those 30 days — a store full of those refuses `save` with
`persistence/session-store-capacity-exceeded` (exit review XR01); password-reset and
email-verification tokens drop consumed and expired records and then refuse `save` with
`…-token-store-capacity-exceeded`, like their in-memory counterparts; rate-limit keys drop buckets
that left every window applied to them and then the key used least recently. Not bounded, by intent:
audit events (retention stays `purgeOlderThan`), role assignments, security versions, bootstrap
states, API keys and the refresh-token and remember-me "invalid before" marks.

**Consumers:** the stored layout changed. A storage written by 00.83.x or by an earlier 00.84.00
build is converted when it is first opened (`persistence/storage-layout-migrated` in the log) and
keeps every record; afterwards a release before 00.84.00 can no longer open it — back up the
directory before the upgrade. Installations with more than 100 000 concurrent sessions or live
tokens raise the bound; at the bound the oldest expired, otherwise the oldest active session record
is dropped (the Vaadin revocation check treats a dropped record it had seen as a revoked session);
revoked records are kept for 30 days.

## Backups and existing storage directories are owner-only; a foreign storage is refused instead of replaced (SA36, JS-SEC-136, CWE-276, CWE-530, CWE-732, CWE-665, CWE-754)

`issueFullBackup` wrote the copy of the security store with the process umask, usually readable for
every local user, and the owner-only hardening of JS-SEC-017/038 applied only to a directory it
created: a directory that already existed earned a warning and stayed open. On POSIX a backup target
is now created with `0700` (an existing empty one is restricted), an existing storage directory that
belongs to the process user is restricted to its owner when it is opened, and the channel
directories, data files and type dictionary lose their rights for group and others. A storage
directory or backup target that belongs to another user, or cannot be restricted, fails with
`persistence/storage-permissions` or `persistence/backup-permissions`. A storage whose root object
is not a jCustos security root used to be replaced by an empty root without a word; it now fails
start-up with `persistence/foreign-root` and is left untouched. On filesystems without POSIX
attributes owner and permissions still cannot be checked or enforced (JS-SEC-016).

**Consumers:** start-up fails where the storage directory is owned by a different user than the
process (for example a root-owned volume mount) — hand the directory to the process user.
`StorageTreeHardening.hardenOwnerOnly` keeps its signature and never throws, but now restricts an
existing directory it owns; `requireOwnerOnly` and `restrictStorageFiles` are new.

## The Eclipse-Store remember-me store recognises a replayed token, also after a restart (addition to SA28, JS-SEC-128, CWE-613, CWE-294)

`StoreBackedRememberMeService.rotate` revokes all remember-me tokens of a subject when a token that
was already exchanged is presented again — with a store that records rotated tokens.
`EclipseStoreRememberMeTokenStore` inherited the SPI defaults, so with the persistent store a stolen
and already exchanged cookie was merely "unknown" and the thief's successor token stayed valid. The
adapter now implements `markRotated` and `findRotated`: claim and trail are one step under the write
lock and one transaction, the trail is persisted, lives until the consumed token would have expired,
goes with `deleteBySubject` and `purgeExpired`, and is bounded like the other request-keyed stores.
`RememberMeTokenStoreContract` holds both shipped stores to the rotation and replay cases, including
one with 32 parallel presentations of one token. **Consumers:** a third-party `RememberMeTokenStore`
that keeps no trail overrides `implementsRotationTrail()` in its contract test to return `false`.

## The Maven wrapper verifies the distribution it downloads, and the release build no longer runs npm (SA43, JS-SEC-143, CWE-494, CWE-829)

The wrapper downloaded Maven 4.0.0-rc-5 without a checksum. The release prerequisite built the whole
reactor, so six Vaadin demos ran `npm install` without a lockfile in the same session that signed
the artefacts. The wrapper now pins the SHA-256 of the distribution, cross-checked against the
SHA-512 and the signature Apache publishes, and the wrapper scripts move to 3.3.4, whose checksum
test also works with the `sha256sum` of macOS. The release scripts build the library modules only.
**Consumers:** no change. Contributors with an older copy of `mvnw` need the 3.3.4 scripts for a
fresh download.

## Releases are built from the signed tag, signed on both registries and published with a CycloneDX SBOM (SA42, JS-SEC-142, CWE-345, CWE-494, CWE-353, CWE-1059)

The deploy script for `repo.jsentinel.eu` uploaded releases without the signing and release
profiles: no signatures, sources or Javadoc, but with test jars. The Central bundle was collected
from whatever lay in `~/.m2`, with no check of commit, tag or signatures. No release carried an SBOM
although one was configured: the plugin needs online mode, skipped every module as "not deployed",
and was bound twice. Both release scripts now require a clean working tree whose `HEAD` is the
signed tag `v<version>`, and sign with a pinned release key. The Central bundle is built from a `git
archive` of the tag into an empty local repository; every signature is verified against the pinned
key before bundling and again after the upload to `repo.jsentinel.eu`, and a manifest records tag,
commit, tool versions and the SHA-256 of every file. `project.build.outputTimestamp` makes the jars
reproducible; two builds of the same commit are compared byte for byte. The pinned release key is
`4CCC E751 C38A D66A B1DC  94D0 44A7 EECD 3701 0CF3`, the key that signed 00.81.10 to 00.83.00 on
Maven Central; `docs/security/release-verification.md` names it and where it is published. A
dedicated release key is planned for 00.85.00 and will be certified by this one.

**Consumers:** from 00.84.00 every module ships `-cyclonedx.json` and `-cyclonedx.xml` with
signatures, and `repo.jsentinel.eu` serves the same signed artefact set as Maven Central.
`-tests.jar` and `-test-sources.jar` are no longer published.
`docs/security/release-verification.md` describes how to verify signature, checksum and SBOM.

## One command verifies a commit before release: `scripts/gate.sh` (SA44, JS-SEC-144, CWE-1053)

Nothing ran the tests, the enforcer rules or a dependency check in a defined way before a release,
and nothing tied the parentless BOM to the reactor. `scripts/gate.sh` runs, without credentials, a
clean build with all tests and a check that the enforcer rules ran in every module; a comparison of
`jCustos-bom` with the reactor's version and publishable modules; SBOM generation; an OSV advisory
scan with dated exceptions that reports "not run" instead of passing when OSV is unreachable; and
optionally a byte-for-byte reproducibility check. A Forgejo workflow that runs the same gate is
prepared but not yet a required check and has not run on a runner. **Consumers:** no change.

## A security policy, and `.gitignore` keeps key material and local settings out of the repository (SA45, JS-SEC-145, CWE-538, CWE-1059)

There was no `SECURITY.md`; the only hint was a private mail address in `CONTRIBUTING.md`. The new
policy names the private reporting channels (`sven@jsentinel.eu`, encrypted with the release key,
or private vulnerability reporting on the GitHub mirror), what a report should contain, response
times (acknowledgement within three working days, first assessment within ten, a fix within 30 days
for critical and 60 days for high severity), a disclosure deadline of 90 days, the scope and the
supported versions: 00.84.x, and 00.83.x with critical fixes for three months after this release.
The nine modules that were published under the community coordinates in 00.81.10 before they moved
to the enterprise edition are end of life. Key stores, keys, signatures, environment files, local
Maven settings, local tool state and release output are now ignored; the two synthetic test key
stores of `jCustos-events` stay tracked as explicit exceptions. **Consumers:** report
vulnerabilities as `SECURITY.md` describes; plan the move from 00.83.x within three months.

## A REST skill token names a user, not a frozen copy of it, and every route has its own key (SA32, JS-SEC-132, CWE-613, CWE-672, CWE-436, CWE-284)

The three REST skill demos (`demo-jcustos-rest`, `-persistence`, `-hardening`) and the
`jcustos-rest*` skill templates bound a bearer token to the `User` record captured at login. A user
who had been deleted or had lost a role therefore kept every old permission until the server
restarted. The hardening layer's drift detection raised a security version that nothing read. The
route table placed four routes on two keys, so `DELETE /api/users/{id}/roles/{role}` deleted the
user and a role assignment never reached its handler.

The `TokenStore` now keeps only the token's SHA-256, the user id, the security-version snapshot and
the creation and activity times, and the resolver loads the user on every request. The `Router`
matches path patterns: the most specific wins, and a path with extra segments matches nothing. It
refuses a duplicate route key at start-up, runs `RestJCustosVersionFilter` whenever a version store
is registered, and authorises every request through `RestAuthorizationFilter`. The last
administrator can be neither deleted nor stripped of `ADMIN`. **Consumers:** replace the installed
skill directories first (`scripts/install-skills.sh`, added in 00.84.30; a copy installed before
this release still renders the old files, SB35), then projects generated from the skill should
re-render `Router`, `TokenStore`, `MyRestSubjectResolver`, the handlers and `RestServer`.

## The REST and standalone hardening demos hash with Argon2id, and the first administrator can log in and passes the preflight (SA34, JS-SEC-134, CWE-684, CWE-916)

The hardening demos and skills configured `BouncyCastleHashingServices.modern()`, but their user
directories read the legacy `PasswordHasher` slot and stored PBKDF2. The first-admin bootstrap
hashed with a different pipeline, so the administrator it created could not log in.
`PasswordPreflight` checked users created later but never the first administrator, and in the
standalone demo it had no caller at all. The user directories of all REST and standalone skill demos
now hash and verify through `JCustosServiceResolver.credentialHashingService()`, rehash outdated
hashes on login and run one KDF for an unknown name. `BootstrapWiring` hashes the first
administrator with the same pipeline and is built after `install()`. A new
`BootstrapExtension.initialAdminPasswordPolicy(...)` hook lets the hardening layer apply the
preflight on top of a 12-character minimum. **Consumers:** replace the installed skill directories
first (`scripts/install-skills.sh`, added in 00.84.30, SB35), then re-render the user directory,
`BootstrapWiring`, the bootstrap extensions, `PasswordPreflight` and `RestServer` / `Main`;
`UserDirectory.passwordHasher()` is now `hashingService()`. Stored PBKDF2 hashes keep verifying and
become Argon2id on the next login.

## The REST and standalone demos listen on loopback and have no fixed-password account by default (SA37, JS-SEC-137, CWE-1188, CWE-798, CWE-319, CWE-256)

The REST demos bound to every interface, the demos and skills seeded `admin/admin`-style accounts,
`demo-rest` created `admin/admin` silently when the bootstrap was disabled, and `demo-standalone`
stored passwords in clear text and compared them with `String.equals`. Every REST server now binds
to the loopback interface. Fixed-password accounts exist only with the development switch
`-Djcustos.demo.insecure-seed-accounts=true`, which is refused outside `DEVELOPMENT` mode;
`demo-rest` refuses to start in bootstrap mode `DISABLED` without that switch. `demo-standalone`
hashes through the credential pipeline. **Consumers:** start a demo with the switch to get the old
demo accounts, or create the first administrator through the bootstrap flow. Expose a demo only
behind a TLS reverse proxy.

## REST and standalone demos and skill templates follow the fixes of this release

The routers hand every header line to the library and refuse a repeated `Authorization`, `X-Api-Key`
or `Cookie` header with 400 (SA13) and authorise with the handler-class overload (SA14). A session
is named by its `SessionRef` in audit events, session records and admin endpoints; no response after
the login carries a token, and sessions are revoked by reference (SA17). The demos record each login
in a published `SessionStore` and implement `resolveSessionId`, so a `REVOKED` record ends the
session on its next request (SA31). Logins run the full login-attempt protocol behind a per-address
rate limit, run a dummy KDF for unknown names and refuse a correct password when the account was
locked during the check (SA23, SA24). A verification shed by the KDF limiter is answered with 503
and `Retry-After`, or "try again later" in the CLIs (SA26). A failed rehash keeps the login and asks
for a new password (SA33). Every 401 goes through the published decision mapper (ER19). The skill
demos run deny-by-default, and `demo-rest` wires its `LogoutService` through `.logout(...)` (SA24).
`5-minute-setup-propagation.md` names `exchange` as the regular case and explains the audience rule
of pass-through (SA51). Not covered: the password reset of `demo-rest` is token-only and does not
show the reset and change seams of SA21/SA28.

## The Vaadin hardening demo and skill hash with Argon2id, and the administrator the setup creates can log in (addition to SA34, JS-SEC-134, CWE-684, CWE-916, CWE-521)

The Vaadin hardening demo configured `BouncyCastleHashingServices.modern()`, but its user directory
hashed and verified with the legacy `passwordHashingService()`, which `.hashing(...)` never reaches;
no Argon2id hash was ever written. The first-administrator setup hashed with
`PasswordHashingServices.defaults()`, writing an envelope the directory's PBKDF2 hasher could not
read, so the administrator could never log in, and that password was checked only for a minimum
length of eight. The directories and the setup now share `ConfiguredHashingService`, which resolves
`credentialHashingService()` on every call: new hashes are Argon2id, older ones are upgraded on the
next login, and the administrator created through `SetupView` logs in. The setup applies the
`PasswordPolicy` a layer registers through `ServiceLoader`; the hardening layer registers
`PreflightPasswordPolicy` (minimum length, local blocklist, HIBP range query). **Consumers:**
projects generated from the skills replace `UserDirectory.passwordHasher()` with `hashingService()`
and construct `PersistentUserDirectory` with `ConfiguredHashingService.INSTANCE`.

## The Vaadin demos and skills start fail-closed (addition to SA37, JS-SEC-137, CWE-1188, CWE-798, CWE-1004, CWE-614)

Every Vaadin demo ran without deny-by-default, so an unannotated route was public; the hardening
demo ran in DEVELOPMENT, where configuration errors are suppressed; the layer-1 skill demo seeded
`admin/admin` and `user/user`; and no demo configured its session cookie. All Vaadin demos and
skills now bootstrap with `.denyByDefault(true)` and mark their public views `@PublicRoute`; they
register a `LogoutService` and configure no step-up route without a step-up view. The hardening demo
runs `productionDefaults()` without error findings. The layer-1 demo creates its demo accounts only
with `-Djcustos.demo.insecureDemoAccounts=true` and warns when it does. Each demo's `web.xml` gives
the session cookie an application-specific name, HttpOnly, Secure and SameSite=Lax. **Consumers:**
start `demo-jcustos-vaadin` with the switch to get the demo accounts; projects generated from the
skills need `@PublicRoute` on every view meant to be public. Some browsers do not treat
`http://localhost` as secure and drop a `Secure` cookie there.

## Vaadin demos and skill templates follow the fixes of this release

The demos record sessions after the id rotation under `SessionRef.of(id)` and key their stores the
same way (SA17); they register the store for the per-request revocation check and revoke with
`VaadinSessionRevocation::revoke`, so Revoke ends the session at the click (SA31). The library `LoginView` alone throttles logins; the skill
template no longer calls the policy (SA24). Step-up routes without a view are gone, and no public,
login, setup or step-up view sits in a restricted layout (SA52, SA54). The drift listener is wired
with `register(event)` and covers push messages (SA55). STRICT and PRODUCTION find a logout service
and a resolvable login route (SA24, SA52). `SecuredUi` uses were checked, which fixed a layout link
without a target in the REST-client skill demo (SA53, SA35). Rehash failures keep the old hash and
ask for a new password (SA33). In the OIDC skills the callback extends `AbstractOAuth2CallbackView`
and so passes `iss` and rotates the session id (SA46, SA50), the client configuration binds the
expected issuer (SA50), sign-out goes through `AbstractOidcLogoutView.logoutLocation(...)` (SA47),
the logout-token validator receives issuer and client id (ER20), DPoP validation names the expected
key thumbprint (SA48), and the OIDC templates compile again against this release.

## A denial that points to the denied view itself ends in the error view (SA58, JS-SEC-158, CWE-636, CWE-285)

Vaadin carries out a reroute or forward only when its target differs from the navigation in
progress; a target with the class and the route parameters of the navigation target is skipped, and
the navigation target is rendered. An evaluator that denied a view by sending the visitor to that
very view — a forward to the home route from the home view, a `RerouteWithParameter` with the
parameter of the current navigation, a login view that is itself the target — therefore rendered the
view it had just denied while the audit trail recorded `AccessDenied`; the post-condition of SA52
let it pass because the event carried a target. Both decision mappers now answer such a target with
the error view for `SecurityException`, `VaadinAccessDecisionMapper.hasTarget` no longer counts it,
so the post-condition of `AuthorizationListener` catches it as well, and the fail-closed fallback
clears a forward target before it reroutes. A reroute to another route, or to the same view with
other route parameters, is carried out and evaluated again on its own navigation; a layout
restriction that points to a route inside the same restricted layout therefore ends in the error
view one navigation later, without instantiating the layout.

`demo-vaadin` relied on the defect: `MyRoleAccessEvaluator` forwarded every signed-in subject
without `USER` to `MainView`, which carried `@VisibleFor(USER)` itself; `MainView`, the home of
every signed-in subject, now carries `@SecureRoute()`. The skill demos and the `jcustos-vaadin`
template forwarded a subject without the role to `DashboardView`, the very view that denied it; they
now forward to `PublicHomeView`. **Consumers:** an evaluator must name a route the denied visitor
may see — never the denied view and never a view in the same restricted layout; projects generated
from the `jcustos-vaadin` skill replace the installed skill directories first
(`scripts/install-skills.sh`, added in 00.84.30, SB35) and then re-render `RoleAccessEvaluator`.

## "Revoke" ends a session recorded under its reference at the click (addition to SA31 and SA17, JS-SEC-131, JS-SEC-117, CWE-613, CWE-522)

Since the demos keep sessions under `SessionRef.of(id)`, `VaadinSessionRevocation.terminate` and the
per-request check compared live HTTP session ids only: a revoke of such a record ended the session
on its next request at best, the demos needed a decorating `SessionReferenceStore`, and
`SessionManagementView` showed whatever the store held — the session cookie for a store with raw
ids. `terminate` now compares references, so the live id and its reference both find the session;
the per-request check looks the record up under the reference first and under the live id second;
the "Session id" column renders `SessionRef.of(...)`. Stores keyed by raw ids keep working. The
demos and skill templates drop `SessionReferenceStore` and revoke with
`VaadinSessionRevocation::revoke`: Revoke ends the session at the click on the same node, and a
record removed or marked `REVOKED` elsewhere ends it on its next request. **Consumers:** delete a
generated `SessionReferenceStore` and pass `VaadinSessionRevocation::revoke` to
`SessionManagementView`; record sessions under `SessionRef.of(id)`.

## Vaadin audit events carry the session reference, never the session id (addition to SA17, JS-SEC-117, CWE-532, CWE-522)

JS-SEC-079 reduced the session id in `LoggingAuditSink` only; the events still carried the session
cookie into ring buffers, store-backed audit, the integrity chain and custom sinks. The Vaadin
adapter now reduces at the producer: `SessionInvalidated` of a revocation, of an aborted OAuth2
login and of the login rotation; the `SessionContext` a `SessionPolicy` receives on login and
logout, so `SessionCreated` and the logout `SessionInvalidated` of `TimeoutSessionPolicy` carry the
reference; the snapshot id behind `SessionStale`; and `LogoutPerformed` of the OIDC logout view.
`VaadinSessionRegistryCleanup` unregisters the reference and the raw id, and the back-channel
registry template keys by reference. The live ids remain only where a live session has to be found:
`LoginSessionRotation.Outcome`, `onSessionRotated` and the matching inside
`VaadinSessionRevocation`. **Consumers:** `sessionId` of these Vaadin events is `sref-` followed by
16 hex characters — compare with `SessionRef.of(id)`; a custom `SessionPolicy` receives the
reference in `SessionContext.sessionId`.

## The first administrator of `demo-vaadin` can log in (addition to SA34, JS-SEC-134, CWE-684, CWE-916)

`demo-vaadin` hashed the administrator created through `SetupView` with
`PasswordHashingServices.defaults()`, while `InMemoryDemoUserDirectory` verified with the legacy
PBKDF2 `PasswordHasher`: two formats, and the administrator could never log in. The directory and
`BootstrapWiring` now share `ConfiguredHashingService`, which resolves `credentialHashingService()`
on every call; an unknown name costs one KDF run, a verification shed by the KDF limiter is "try
again later", and outdated hashes are upgraded on login. `DemoUserDirectory.passwordHasher()` is now
`hashingService()`.

## A restriction on an overridden supertype method is enforced by the `@Secured` wrapper, and a composed restriction is no longer lowered away (SA59, JS-SEC-159, CWE-862)

The SA56 notes said that a restriction on an interface or superclass method which the `@Secured`
class overrides without repeating the annotation is not enforced by the generated wrapper. Since the
scanner honours overridden declarations (SA14), the wrapper's generic guard hands the overriding
method and the `@Secured` class to `JCustosEnforcer.enforce`, so the restriction is enforced — but
nothing pinned it. The parity test now covers interface methods with `@RequiresRole`,
`@RequiresAnyPermission`, a consumer-defined restriction and a `default` method, and superclass
methods with a native, an `@ProtectedBy` and a consumer-defined restriction, each overridden without
annotation under no class-level restriction, a native, a custom and an inherited one, and with
`@PublicRoute` on the override: 948 decisions over thirteen fixture classes (after the exit-review addition of `@PropagateToken` fixtures) are identical on the
`SecuredProxy` path and in the wrapper, and the decisions for these cases are also pinned
explicitly. The run-time scanner is the reference: a class-level restriction of the `@Secured`
class, declared or inherited, takes precedence over the restriction of the overridden declaration,
and `@PublicRoute` on the overriding method opts out.

The test also found a real gap: on a class with a native class-level restriction, a method carrying
a composed restriction (`@RequiresRole("ADMIN") @interface AdminOnly`, JS-SEC-154) was guarded by
the class-level restriction only, and the wrapper granted what `SecuredProxy` denied. The processor
now resolves composed annotations one level deep, as the scanner does, and routes them through the
generic guard; methods guarded only through an overridden declaration are listed in
`META-INF/jcustos/generated-wrappers.idx`. **Consumers:** repeating the annotation on the overriding
method is no longer needed. A composed restriction on a method the wrapper does not override is the
compile error `processing/unenforceable-security-annotation`, and a composed next to a direct
restriction is `processing/multiple-security-annotations`.

## A legacy bcrypt hash is rehashed under every policy (addition to SA33, JS-SEC-133, CWE-327, CWE-521)

A policy that assembled its bcrypt defaults by hand without `term=1` never reported a legacy hash
for a rehash, so its weakness stayed. `PasswordHashProvider` has a new default method
`rehashHint(PasswordHashEnvelope)`; `DefaultPasswordHashingService.needsRehash` consults the
envelope's provider, and `RehashDecisionEngine` weighs the hint after the policy's parameter check.
`BcryptPasswordHashProvider` reports `PARAMETERS_OUTDATED` for every envelope without `term=1`. A
hint that fails is logged (`credential/rehash-hint-failed`) and ignored. **Consumers:** adding
`term=1` to hand-assembled defaults is no longer required; providers of your own can report
weaknesses only they know.

## Every library module guards its secret-bearing records (addition to SA27, JS-SEC-127, CWE-532)

The structural test for records with a secret-bearing component covered `jCustos-core` only. Every
library module now runs the same guard, with a wider naming rule (private keys, client secrets, PKCE
verifiers, DPoP proofs, ID-token hints, the authorisation code and token-endpoint response bodies in
the OAuth2/OIDC packages). It found ten records, which now mask the secret:
`AuthorizationCodeFlow.CallbackParams` (code) and `IdTokenExpectations` (access token, code, nonce)
in core, `InteractiveLoginPrompt.Credentials`, `SigningKeySnapshot` (private key),
`MutualTlsClientConfig` (key-store password), `OAuth2FormPost.Outcome` (response body),
`DpopValidationRequest` (proof and access token), `TokenExchangeCache.CachedEntry` (access token)
and `BoundedTokenHttp.Response` (response body). **Consumers:** the string form of these records no
longer shows the secret; equality is unchanged.

## Core session producers and the session bus events record a session reference (addition to SA17, JS-SEC-117, CWE-532, CWE-522)

The REST filters and the Vaadin adapter reduced the session id at the source, but the producers in
`jCustos-core` did not: `TimeoutSessionPolicy` put the id it was given into `SessionCreated`,
`SessionExpired` and `SessionInvalidated`, `SweepingSessionStore` the key of the expired record,
`SubjectClearingLogoutService` every logged-out session id into `LogoutPerformed`, and
`JCustosVersionEnforcer` its argument into `SessionStale`. All four now record
`SessionRef.ofNullable(id)`, which leaves a reference unchanged. The bus events
`SessionCreatedEvent`, `SessionExpiredEvent`, `SessionRevokedEvent` and `LogoutSucceededEvent`
reduce in their constructor, so a signed, exported or forwarded event never carries the id, whoever
produced it. Logout listeners still receive the session id. **Consumers:** `sessionId` of these
audit and bus events is a 21-character `sref-…` reference; compare with `SessionRef.of(id)`. A
consumer of `SessionRevokedEvent` that ends the session matches `SessionRef.of` of the sessions it
holds.

## A rejected login is audited once, by the login-attempt policy (addition to SA23 and SA24, JS-SEC-123, JS-SEC-124, CWE-778)

`StandaloneLoginFlow` published `LoginFailed` after `policy.recordFailure(...)`, and
`InMemoryLoginAttemptPolicy.recordFailure` published one as well, so every rejected standalone login
was audited twice; behind `StoreBackedLoginAttemptPolicy` or `NoopLoginAttemptPolicy`, the Vaadin
`LoginView` and the REST handlers, which leave the event to the policy, audited no rejected login at
all. `recordFailure` is now the single audit point: all three shipped policies publish exactly one
`LoginFailed` per call, with user name, client address and reason, and the new default method
`recordFailure(context, reason)` carries the caller's reason
(`LoginAttemptPolicy.REASON_CREDENTIALS_REJECTED`, `StandaloneLoginFlow.REASON_NO_SUBJECT`). The
flow publishes `LoginFailed` only for a login the policy refuses after the check.
`StoreBackedLoginAttemptPolicy` has a new constructor that takes the audit service. **Consumers:** a
`LoginAttemptPolicy` of your own publishes `LoginFailed` in `recordFailure`, or rejected logins
behind it go unaudited; `NoopLoginAttemptPolicy` now publishes `LoginFailed` too.

## The REST version filter refuses revoked sessions; `.storeBacked(...)` on a REST bootstrap is listed, not reported (addition to SA31, JS-SEC-131, CWE-613)

`RestJCustosVersionFilter` did not run the revocation check, so a request path that used only this
filter served a revoked session. It now runs `RestSessionRevocation` before the drift check, with
the decisions of the other two filters: `401` through the published mapper with the `Bearer`
challenge, one `SessionInvalidated` with the session reference, and the handler does not run;
`EXPIRED` does not end a session, a failing store is logged and the request proceeds, and the store
is never written. The shared bootstrap base no longer emits `rest/session-store-unused`; it lists
the store as a `SessionStore` service, and the REST bootstrap adds the revocation wiring as
`bootstrap-session-revocation`, as the Vaadin bootstrap does. **Consumers:** in front of one of the
other filters the store is read twice for a session that is not revoked.

## REST, standalone and Vaadin bootstraps accept services registered through `META-INF/services` (addition to SA24, DX)

`RestSecurity.bootstrap().install()`, `StandaloneSecurity.bootstrap().install()` and `VaadinSecurity.bootstrap().install()` read only
`.authentication(...)` and `.authorization(...)` and reported `missing-authentication-service` /
`missing-authorization-service` as ERROR although the service was registered through
`META-INF/services` — a `STRICT` bootstrap refused to start. All three now fall back to the registered
service as `JCustosServiceResolver` resolves it at run time and list it with the source
`spi-registered`; several registered implementations are the ERROR
`ambiguous-authentication-service` / `ambiguous-authorization-service`. The REST bootstrap does the
same for the `RestSubjectResolver` (`ambiguous-rest-subject-resolver`). **Consumers:** applications
that register their services with `@JCustosAutoService` no longer need the explicit calls.

## `RestDecisionContext.mapperOrDefault()` is public (addition to ER19, JS-SEC-086, CWE-778)

The seam the REST filters render a refusal through was package-private, and applications, the demos
and the enterprise bridge repeated
`RestDecisionContext.mapper().orElseGet(HttpStatusDecisionMapper::new)`. `mapperOrDefault()` is
public now, and the in-repo REST demos and the skill template use it. **Consumers:** a refusal
written by a handler of your own goes through `RestDecisionContext.mapperOrDefault().apply(decision,
response)`.

## The Vaadin demos listen on loopback, and demo-vaadin has no fixed-password account by default (addition to SA37, JS-SEC-137, CWE-1188, CWE-798, CWE-319)

`demo-vaadin` still created `user/user` and `demo/demo` on every start, and all six Vaadin demos
started through `jetty:run` listened on every network interface. `demo-vaadin` now starts without
any account: the first administrator comes from the setup flow, and the demo accounts exist only
with `-Djcustos.demo.insecureDemoAccounts=true`, the switch of the Vaadin skill demos; the demo
refuses to start with it in any mode other than `DEVELOPMENT`. The Jetty Maven plugin of every
Vaadin demo binds its connector to `127.0.0.1`; `-Djcustos.demo.http.host=<address>` binds it
elsewhere and is meant only for a TLS reverse proxy on another machine — the session cookie is
`Secure`, so a login over plain HTTP from another machine does not work. The port still follows
`-Djetty.http.port` (default 8080; `demo-vaadin-rest-client` stays on 9090). The `jcustos-vaadin`
skill's POM snippet carries the same Jetty stanza. **Consumers:** start `demo-vaadin` with the
switch to get the old demo accounts, or create the administrator through `/setup`; pass
`-Djcustos.demo.http.host` to reach a demo from another machine; the alias `-Djetty.port` no longer
sets the port.

## The Eclipse-Store session store keeps revoked sessions at its bound (addition to SA31, JS-SEC-131, CWE-613, CWE-770)

At its bound of 100 000 records the store dropped the record stored first, whatever its status, and
it never dropped expired records first. A revoked session whose record was the oldest therefore came
back on every node that had not seen the record, after a restart above all. A new session now makes
room by dropping the oldest record that is `EXPIRED`, or that was revoked more than 30 days ago, and
only then the oldest `ACTIVE` one. A revoked record within those 30 days is never dropped; a store
full of them refuses the new session with `persistence/session-store-capacity-exceeded` and logs an
error. **Consumers:** a `SessionStore.save` of a new session can now throw `IllegalStateException`
when the store is full of recent revocations; raise the bound or let a `SweepingSessionStore` retire
old records.

## Downloads, uploads and stream resources are checked like every other request (addition to SA31 and SA55, JS-SEC-131, JS-SEC-155, CWE-613)

The per-request checks of `SessionLifetimeListener` and `JCustosVersionEnforcerListener` returned
early for everything but UIDL requests, so a `DownloadHandler`, `UploadHandler` or `StreamResource`
kept serving a session past its idle timeout, a session revoked on another node and a session whose
roles had been withdrawn. Every request for a path of Vaadin's stream handler is now checked,
whatever request type it names, and so is every other typed request except heartbeat, bootstrap,
push (checked by the interceptor) and static files. An ended session's download or upload is
answered with `403 Session expired`, uncached, and the handler never runs. **Consumers:** downloads
do not count as activity for the idle timeout; request handlers an application registers itself
still check the session themselves.

## A failing check on the push channel ends the session (addition to SA31 and SA55, JS-SEC-131, JS-SEC-155, CWE-636)

On the push channel the lifetime and drift checks run in a request interceptor; a check that threw
was logged and the message was executed, while the same exception stops an XHR request. Now the
identity is cleared and the session closed, invalidated and destroyed, so the push handler drops the
message. A `SessionStore` that cannot be read still only skips the revocation check, as before.
**Consumers:** a broken session policy or security-version store logs out WebSocket-only push users
at their next message.

## Revoke leaves a revoked record, and registering cannot revive it (addition to SA31, JS-SEC-131, CWE-613, CWE-367)

`VaadinSessionRevocation.revoke` deleted the record, and a missing record ends a session only on a
node that saw it earlier, so a session revoked before its first request on another node lived on.
`revoke` now marks the record `REVOKED`, with the revocation instant as its last activity, and ends
the local session even when the store fails; `SessionManagementContext` revokes the same way.
`StoreBackedSubjectSessionRegistry.register` no longer turns a `REVOKED` record back into an
`ACTIVE` one, and its mutating methods are serialised. `VaadinSessionRevocation.reset()` is no
longer public. **Consumers:** revoked rows stay visible in `SessionManagementView` as `REVOKED`
until retention removes them; tests outside the package call `useSessionStore(null)` instead of
`reset()`.

## A login whose session id cannot be rotated is refused; rotation failures log no session id (addition to SA46 and SA17, JS-SEC-146, JS-SEC-117, CWE-384, CWE-532)

`LoginSessionRotation` resolved the session policy, rotated, notified the policy, audited and called
the hook in one `try`: a policy that could not be resolved prevented the rotation, and a throwing
`onLogin` suppressed the audit and the hook. The rotation now runs first and on its own, and audit
and hook run whatever the policy does. `LoginView`, like the OAuth2 callback, now undoes a login
whose session id did not change: `SessionInvalidated(RotationAfterLoginFailed)`, then
`reactOnFailedLogin()`. Failures are logged with their exception class only. **Consumers:** logins
over a WebSocket-only push channel (`Transport.WEBSOCKET`) are refused; use `WEBSOCKET_XHR`.

## The OIDC logout fallback honours the context path (addition to SA47, JS-SEC-147, CWE-684)

`AbstractOidcLogoutView.localLogoutTarget()` returned `"/" + loginRouteName()`, which sends an
application deployed under a context path out of its context. It now prefixes the context path of
the current request. **Consumers:** an application whose Vaadin servlet is not mapped to the context
root overrides `localLogoutTarget()`.

## A credential check that throws is a failed attempt (addition to SA26, JS-SEC-126, CWE-307, CWE-755)

`LoginView` and `StandaloneLoginFlow` treated every `RuntimeException` of the credential check as
"no verdict": the attempt was given back and nothing was counted, so input that made the check throw
could be guessed without limit. Only `CredentialVerificationUnavailableException` keeps that meaning
now; any other exception is recorded as a failed attempt (`StandaloneLoginFlow.REASON_CHECK_FAILED`)
and answered like wrong credentials, and `LoginView` also clears a subject the check had already
bound. **Consumers:** `StandaloneLoginFlow.login` returns `Rejected` instead of rethrowing such
exceptions.

## A compromised credential returns to ACTIVE only after its secret was replaced (SA61, JS-SEC-161, CWE-284, CWE-620)

ER09 (JS-SEC-076) took `COMPROMISED → ACTIVE` out of the state machine, but `COMPROMISED → DISABLED
→ ACTIVE` and `COMPROMISED → MUST_CHANGE → ACTIVE` stayed allowed, as did the detours over `LOCKED`
and `RESET_PENDING`: an administrator who disabled a compromised credential and re-enabled it later
put the compromised secret back into service unchanged. `CredentialRecord` now carries the proof of
a rotation: `compromisedSince` is set when the credential enters `COMPROMISED` and stays set through
every later status until a new secret is written, and `secretChangedAt` records that write.
`CredentialLifecycleService.transition(…, ACTIVE)` throws `InvalidStatusTransitionException` with
reason `SECRET_ROTATION_REQUIRED` while `secretRotationRequired()` holds, whatever status it comes
from, and compares the whole record, so check and write concern the same version. Password change
and reset write the new secret through the new `CredentialStore.replaceSecretIfCurrent`, which
records the change time and clears the marker in the same compare-and-swap as the hash; a rehash
keeps both. `MassCredentialStatusChange` records the compromise when it writes `COMPROMISED` and no
longer moves a credential that still holds a compromised secret to `ACTIVE`, `REHASH_REQUIRED` or
`DEPRECATED_ALGORITHM`; such credentials are counted in the new `Report.rotationRequired`.
`PasswordChangeService` no longer lets the compromised secret authorise its own replacement: while
`secretRotationRequired()` holds — typically after `COMPROMISED → MUST_CHANGE` — `change` returns
the new `PasswordChangeResult.ResetRequired` before it verifies the current password. Whoever
obtained the leak knows that password as well; accepted, it let them set a password of their own
and take the account over, and the change then counted as the rotation. The reset, which proves
possession of the recovery channel, is the only way out, and a consumed reset now returns a
`MUST_CHANGE` credential to `ACTIVE` as it already did for `RESET_PENDING`.
**Consumers:** re-enabling a credential that went through `COMPROMISED` throws until a reset has
been completed — offer `RESET_PENDING`, or `MUST_CHANGE` together with a reset link, instead. An
exhaustive `switch` over `PasswordChangeResult` needs a branch for `ResetRequired`; answer it
generically, offer the reset, and do not count it as a failed attempt.
`CredentialRecord` gained two components (the six-argument constructor stays); a record Eclipse
Store loads from a storage written before 00.84.00 has both null and is treated fail-closed. A
third-party `CredentialStore` persists both components, implements `replaceSecretIfCurrent` and
`updateStatusIfUnchanged` and returns `true` from `recordsSecretRotation()` (the new testkit
`CredentialStoreContract` checks it); for a store that keeps the defaults, `COMPROMISED → DISABLED`
and `COMPROMISED → MUST_CHANGE` are refused with `ROTATION_NOT_RECORDED`, and the only way out of
`COMPROMISED` is the reset.

## A revocation during a remember-me rotation is no longer undone, and the in-memory store is bounded (addition to SA29, JS-SEC-129, CWE-367, CWE-613, CWE-770)

`StoreBackedRememberMeService.rotate` retired the presented token and stored its successor in two
store calls, so a `revokeAll` — logout everywhere, or the revocation after a password change — that
landed between them was undone, and an `issue` that began before a `revokeAll` stored its token
after it. `RememberMeTokenStore` gained `rotate`, `saveUnlessInvalidated` and
`deleteBySubject(tenant, subject, invalidBefore)`, matching the refresh-token store: claim, trail
and successor are one step, and a subject-wide revocation leaves an "invalid before" mark that
refuses older records (a record created at the mark itself counts as newer). Both shipped stores
implement them; the Eclipse-Store store persists the marks in a new table. The in-memory store kept
its trail of rotated tokens without limit; live tokens and trail are now bounded at
`CapacityBound.DEFAULT_MAX_ENTRIES` each, expired entries first, then the oldest, with a warning.
**Consumers:** `issue` throws `IllegalStateException` with
`authentication/remember-me-token-superseded` when a `revokeAll` for the subject overtook it; a
third-party store inherits non-atomic defaults and should override them (the testkit contract checks
them, `implementsAtomicRotation()` opts out).

## An evicted replay anchor of the Eclipse-Store refresh-token store is reported; the tie at the "invalid before" mark is documented (addition to SA29, JS-SEC-129, CWE-294)

At its bound the Eclipse-Store refresh-token store drops the record stored first; a holder of a
stolen token who rotates it often enough pushes out the owner's rotated record, and when the owner
presents the token again it is merely unknown and the thief's chain is not revoked. Keeping those
records would let the same loop fill the store and refuse every sign-in, so the record is still
dropped, but every rotated, unexpired record dropped is now counted and logged as
`persistence/refresh-token-replay-anchor-evicted`. `TokenService.issue` said it refuses a token when
a `revokeAll` overtook it; a revocation stamped with the same instant does not refuse it — on
purpose, so that a sign-in right after a revocation within one clock tick works — and the Javadoc
now says so. **Consumers:** an installation that sees the warning raises the bound or shortens the
refresh-token lifetime.

## The store-backed login policy audits the lockout it causes; a failing audit sink and an unrecorded failure are reported (addition to SA22 and SA23, JS-SEC-122, JS-SEC-123, CWE-778, CWE-770)

`StoreBackedLoginAttemptPolicy.recordFailure` ignored the status the store returned, so a lockout
against a persistent store never produced `BruteForceLimitReached`; it now publishes the event when
a failure locks the key. Both policies dropped an exception of the audit sink without a trace; every
failed publication is now counted and logged as `bruteforce/audit-sink-failed`, at most once a
minute. A failure reported after its 30-second reservation had lapsed while the table was full was
lost silently; it is still not counted against the key, but it is counted and logged as
`bruteforce/failure-not-recorded`. **Consumers:** alerting on `BruteForceLimitReached` now also
covers the store-backed policy.

## A password change whose revocation finds no token is reported (addition to SA21 and SA28, JS-SEC-121, JS-SEC-128, CWE-613)

`RevokingCredentialChangeListener` derives the subject from the credential's user name; where
sessions and tokens are issued for an application user id or another spelling, the security-version
bump and both `revokeAll` calls hit nobody, and nothing was logged. The listener now logs
`credential/change-revoked-nothing` when every configured token step revoked nothing (WARN with the
default mapping, INFO with a configured `subjectResolver(...)`). **Consumers:** an application whose
tokens do not carry the user name configures `Builder.subjectResolver(...)`.

## The bootstrap token file that is checked is the file that is read (addition to SA30, JS-SEC-130, CWE-367, CWE-59)

`FileBootstrapTokenStore.load()` checked the token path without following a link and then read it
with `Files.readAllLines`, which follows one. The file is now read through a channel opened with
`NOFOLLOW_LINKS`, its identity is compared with the one the check saw, and at most
`MAX_TOKEN_FILE_BYTES` (4 096) bytes are read; anything else is rejected with
`bootstrap/token-file-rejected` and a fresh token is generated.

## A user name too long to normalise gets a bounded key (addition to SA22, JS-SEC-122, CWE-400, CWE-770)

NFKC can turn one character into eighteen (U+FDFA), so an unbounded user name cost time and memory
far beyond its own length in `SubjectKeyCanonicalizer.defaults()`. Names longer than
`MAX_RAW_LENGTH` (256 UTF-16 units) are no longer normalised; they map to `overlong-sha256:`
followed by the SHA-256 of the name. **Consumers:** a deployment with legitimate names over 256
characters supplies its own canonicaliser.

## A symbolic link as storage directory is refused, and the storage opens the directory that was checked (addition to SA36, JS-SEC-136, CWE-367, CWE-59)

`StorageTreeHardening` checked the configured storage directory after following a symbolic link, and
Eclipse Store resolved the path again when it started, so whoever could replace the link chose the
directory the store opened. A storage directory that is itself a symbolic link is now refused with
`persistence/storage-permissions`; the checked path is resolved once, and the framework and app
storages start at that real directory (new `requireOwnerOnlyDirectory`). A directory above it that
another user owns, or that group or others may write without the sticky bit, is reported with a
warning. `PasswordChangeResult.VerificationUnavailable`, `LoginAttemptStore.AttemptLimits`,
`LoginAttemptStore.AttemptStatus` and `AtomicLoginAttemptStoreContract` now carry
`@ExperimentalJCustosApi`. **Consumers:** point the storage at the directory a link targets, not at
the link.

## A sequence is no longer lost when the envelope store refuses an envelope (addition to SA08, JS-SEC-108, CWE-754)

`DefaultJCustosEventBus.publish` appended the signed envelope to the envelope store after the
publish pipeline had reserved and signed its sequence, outside the hand-back SA08 introduced; when
`append` threw, the reservation stayed and a strict consumer (`maxTolerableGap` 0, `REJECT`)
rejected every later envelope of the producer. The bus now hands the sequence back through the new
`PublishPipeline.abandon(envelope)` before the append failure propagates unchanged.
`JCustosEventEnvelopeStore.append` is documented as atomic: it stores the envelope, or it throws and
has stored nothing. **Consumers:** custom envelope stores must honour that contract.

## The `@Secured` processor reports every restriction its wrapper cannot enforce, and `@PropagateToken` is no restriction (addition to SA56 and SA59, JS-SEC-156, JS-SEC-159, CWE-862)

The processor checked only the method's own annotation when the wrapper left a method out: an
unannotated override of a restricted interface or superclass method excluded through `@SkipProxy`,
`excludeMethodNames` or a protected override compiled silently and the wrapper ran it for everyone,
and a class-level restriction on an excluded public method went unreported. Such methods are now the
compile error `processing/unenforceable-security-annotation`; an excluded public method with no
restriction at all is the warning `processing/deny-by-default-not-applied`. Scanner and processor
count only annotations that `@JCustosAnnotation` binds to an `AccessEvaluator` or
`AuthorizationEvaluator`: a class-level `@PropagateToken` used to make the enforcer fail on every
call and the wrapper leave methods unguarded under deny-by-default; it is now ignored on both paths.
A restriction composed more than one level deep used to protect nothing; it is now the compile error
`processing/nested-composed-security-annotation`, and the scanner refuses it at run time. The
wrapper index names the proxybuilder release that generated the wrapper. **Consumers:** expect new
compile errors for these cases; `@PropagateToken` next to a restriction is no longer "more than one
annotation".

## A rate limit above the store's per-key bound is refused, not capped (addition to SA18, JS-SEC-118, CWE-684, CWE-770)

`InMemoryRateLimitStore` keeps at most `maxEventsPerKey` events per key (default 10 000), so a
policy configured with a higher limit was capped without a word. `RateLimitStore` now declares its
bound (`maxEventsPerKey()`; the in-memory and Eclipse-Store stores report theirs), and
`InMemoryRateLimitPolicy` refuses a larger limit at construction. **Consumers:** lower the limit, or
construct the store with a larger bound.

## OAuth2 callback parameters and the REST version context print no secrets (addition to SA27 and SA17, JS-SEC-127, JS-SEC-117, CWE-532, CWE-117)

`AuthorizationCodeFlow.CallbackParams.toString()` printed the `state` and the freely chosen `error`,
`error_description` and `iss` values unscrubbed; the state is masked now and the three fields are
scrubbed. `RestJCustosVersionContext` printed `sessionId` — in REST usually the bearer token; it
prints the `SessionRef` now, and the jCustos-rest record guard treats a `sessionId` component as
secret-bearing.

## An inert REST revocation check is reported, and REST store outages and lost audit events are logged at most once a minute (addition to SA31, JS-SEC-131, CWE-684, CWE-613, CWE-778, CWE-779)

A REST bootstrap with `.storeBacked(...)` lists `bootstrap-session-revocation`, but with a subject
resolver that keeps the default `resolveSessionId` the check finds no session for any request; the
bootstrap now reports the WARNING `rest/session-revocation-inert`. The REST filters swallowed a
failing audit sink without a word, and the revocation check logged one WARN with the exception text
per request while the session store was down; both are now logged as `rest/audit-failed` and
`rest/session-revocation-store-failed`, at most one line per
`RestSessionRevocation.FAILURE_LOG_INTERVAL` (one minute), with exception types only. **Consumers:**
override `RestSubjectResolver.resolveSessionId(...)` or drop `.storeBacked(...)`; alert on the two
codes.

## Key-holder impersonation is reported with its key and cannot be hidden behind junk; key ids must name their alias exactly (addition to SA01 and SA04, JS-SEC-101, JS-SEC-104, CWE-778, CWE-770, CWE-178, CWE-290)

A `KeyNotAuthorizedForProducer` rejection shared the throttle budget for unsigned junk, so a key
holder could spend it with unsigned envelopes and then sign in another producer's name unreported.
These rejections now have a budget of their own (`DEFAULT_KEY_NOT_AUTHORIZED_EVENT_LIMIT` per
`DEFAULT_KEY_NOT_AUTHORIZED_EVENT_WINDOW`, `suppressedKeyNotAuthorizedCount()`), and
`EnvelopeRejectedEvent` carries the verified key id in the new `keyId` component.
`SelfObservabilityEvents.isUnauthenticatedRejection` no longer counts the reason
`key-not-authorized-for-producer`: the signature verified, so only the holder of a usable key can
cause it, and a listener that leaves keyless noise out — the enterprise audit chain — now records
the misuse. The event is still raised under the system tenant with an unverified envelope id.
`JdkKeyStoreKeyManagement` looked keys up case-insensitively (`VAADIN-CLIENT` resolved
`vaadin-client`); a key id is now accepted only if it equals an alias the store lists.
**Consumers:** the three-argument `EnvelopeRejectedEvent` constructor stays, record patterns need
the fourth component; use the lower-case aliases PKCS12 stores as key ids.

## A signed payload must be canonical (addition to SA07, JS-SEC-107, CWE-436, CWE-347)

The payload check decoded the signed payload with a parser on which the last of two equal keys wins
and did not require the canonical form, so a payload with two `tenantId` keys could be read
differently downstream. `CanonicalJson.parse` now rejects duplicate keys, and the consume pipeline
rejects a payload unless re-encoding the decoded payload reproduces the signed bytes
(`PayloadMetadataMismatch`, field `canonicalPayload`). **Consumers:** producers outside jCustos must
write exactly the canonical form; a custom `PayloadCodec` must round-trip its own output.

## Dead-letter events follow the throttle, and unverified ids are scrubbed (addition to SA09, SA04 and SA10, JS-SEC-109, JS-SEC-104, JS-SEC-110, CWE-770, CWE-345, CWE-117)

With a policy that dead-letters keyless rejections, every stored record raised a `DeadLettered`
event outside the throttle; a rejection whose report is throttled is still stored, but its event is
suppressed. The two-argument `DeadLetterRecorder.record` is deprecated and treats
`PRODUCER_NOT_ALLOWED` as unauthenticated as well. The `JCustosEventDeadLetterStore.store` Javadoc
states that a repeat is folded into the open record. `SelfObservabilityEvents.unverifiedId` now
scrubs the clipped id with `LogFieldScrubber`. **Consumers:** call `record(envelope, reason,
envelopeAuthenticated)`.

## Test hygiene: Vaadin sessions in unit tests are strongly referenced

`CurrentInstance` holds the current `VaadinSession` through a `WeakReference`. Four Vaadin
test classes bound an in-memory session and dropped their own reference to it, so a GC pause
between binding and the assertion made `VaadinSession.getCurrent()` return `null` and the
test fail intermittently. The test classes now keep the bound session in a field. No
production code changed.
