# 5-Minute Setup — REST

V00.73 fluent bootstrap for the REST adapter. The V00.72 carve-out is
gone: `.audit(...)`, `.policies(...)`, `.roles(...)` and
`.credentials(...)` are real. `.sessions(...)` on REST consumes
`SessionPolicy` / `JCustosVersionStore` / `SubjectIdResolver`, and
since 00.84.00 `.storeBacked(...)` as well: the store is handed to the
REST filters, which refuse a session whose record was revoked
(JS-SEC-131, see "Session store and revocation" below). The filters take
the session data from your `RestSubjectResolver`, whose defaults supply
none — see "What the resolver has to supply" below (SB60).

```xml
<dependency>
  <groupId>eu.jsentinel</groupId>
  <artifactId>jCustos-rest</artifactId>
  <version>${jcustos.version}</version>
</dependency>
<dependency>
  <groupId>eu.jsentinel</groupId>
  <artifactId>jCustos-dx-rest</artifactId>
  <version>${jcustos.version}</version>
</dependency>
<dependency>
  <groupId>eu.jsentinel</groupId>
  <artifactId>jCustos-autoservice-annotations</artifactId>
  <version>${jcustos.version}</version>
</dependency>
```

```xml
<annotationProcessorPaths>
  <path>
    <groupId>eu.jsentinel</groupId>
    <artifactId>jCustos-autoservice-processor</artifactId>
    <version>${jcustos.version}</version>
  </path>
  <path>
    <groupId>eu.jsentinel</groupId>
    <artifactId>jCustos-autoservice-annotations</artifactId>
    <version>${jcustos.version}</version>
  </path>
</annotationProcessorPaths>
```

```java
@JCustosAutoService(AuthenticationService.class)
public final class TokenAuth implements AuthenticationService<Token, User> { /* ... */ }

@JCustosAutoService(AuthorizationService.class)
public final class Authz implements AuthorizationService<User> { /* ... */ }

@JCustosAutoService(RestSubjectResolver.class)
public final class HeaderResolver implements RestSubjectResolver {
  @Override public Optional<JCustosSubject> resolveSubject(RestRequest request) { /* ... */ }

  // Needed unless your tokens carry their own lifetime - a lambda cannot override them:
  @Override public Optional<SessionMetadata> resolveSessionMetadata(RestRequest request) { /* createdAt, lastActivityAt */ }
  @Override public Optional<RestJCustosVersionContext> resolveJCustosVersionContext(RestRequest request) { /* version at login */ }
  @Override public Optional<SessionId> resolveSessionId(RestRequest request) { /* key of the session record */ }
}
```

```java
import eu.jsentinel.jcustos.dx.rest.bootstrap.RestSecurity;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;

var runtime = RestSecurity.bootstrap()
    .mode(JCustosBootstrapMode.PRODUCTION)
    .audit(a -> a.logging().ringBuffer(256))
    .policies(p -> p.register(myDocumentPolicy()))
    .install();
System.out.println(runtime.log());
```

Since 00.87.00 (SC015) the secure default session policy (30 min idle, 12 h absolute) counts as
in effect without `.sessions(...)` as well: a resolver without `resolveSessionMetadata` - every
lambda resolver - is reported as `rest/session-lifetime-inert`, an ERROR in PRODUCTION and STRICT.
Implement the method in a resolver class, or declare with
`.sessions(s -> s.lifetimeBoundByToken())` that your tokens carry their own lifetime (INFO
`rest/session-lifetime-delegated`; the policy of the resolver stays in effect for every other
check).

Handlers stay as before — the resolver and decision mapper auto-defaults
to `HttpStatusDecisionMapper` and a generic-strings error body strategy.
Every 401 of the three REST filters is rendered through that mapper,
with a `WWW-Authenticate: Bearer` challenge (`SessionStale` for a
drifted session) and an audit event (JS-SEC-086). A 401 your own
handler writes — a failed login, say — should go through
`RestDecisionContext.mapperOrDefault()` too, so it carries the same challenge and body.

## Adapter checklist (00.84.00)

- **Every header line.** Build `RestRequest.headers()` with
  `RestHeaderLines.joined(lines)`, override `headerValues(name)` with
  `RestHeaderLines.values(lines, name)`, and call
  `RestHeaderLines.rejectDuplicates(lines, response)` before any filter
  runs: a repeated `Authorization`, `X-Api-Key` or `Cookie` is a `400`
  (JS-SEC-113).
- **Handler class.** Call
  `authorizeAndHandle(request, response, handler, method, handlerClass)`;
  the overloads without the handler class cannot see the restriction of
  a class whose method is inherited (JS-SEC-114).
- **Session reference.** Name a session by `SessionRef.of(token)` in
  audit events, session records and admin views — never by the token
  (JS-SEC-117).
- **Login protocol.** Every allowed `beforeAttempt` is followed by
  exactly one of `confirmSuccess`, `recordFailure` or `abandonAttempt`;
  a verification the KDF limiter shed (`CredentialVerificationUnavailableException`)
  is answered with 503 or 429 and counts nothing (JS-SEC-123, -126).
  Login throttling is on by default (JS-SEC-124).
- **Deny-by-default.** `.denyByDefault(true)` and `@PublicRoute` on the
  public handlers; `STRICT` requires it, and a `LogoutService`
  (`.logout(...)`).
- **Server threads and limits (SB78).** On a JDK `HttpServer`, set an
  executor (`server.setExecutor(...)`): the default runs every handler
  on the single dispatcher thread, so one client that holds back an
  announced body blocks every other request. The JDK also sets no time
  limit for reading a request; bound every read and write on the
  connection and cap the body size (413 above the limit).

`demo-jcustos-rest` (and the `jcustos-rest` skill) shows all of it on a
JDK `HttpServer`.

## Optional sub-builders

| Sub-builder | REST behaviour |
|---|---|
| `.audit(...)` | Full — composes `LoggingAuditSink`, `RingBufferAuditSink`, `StoreBackedJCustosAuditService` as in Vaadin |
| `.policies(...)` | Full — registers policies and resource resolvers into `PolicyRegistry` |
| `.roles(...)` | `.hierarchy(...)` only (V00.73 deliberately keeps `RolePermissionMapping` out) |
| `.credentials(...)` | `.passwordHasher(...)` wires the legacy `PasswordHasher` slot; `.hashing(...)`, `.modern()` and `.pbkdf2Defaults()` wire the V00.71 pipeline into `JCustosServiceResolver.credentialHashingService()` (00.84.00, JS-SEC-073). `.pepper(...)` is composed into the pipeline of `.modern()` or `.pbkdf2Defaults()` (00.84.00; next to `.hashing(...)` it is reported as `dx/credential-pepper-recorded-not-wired`). `.credentialStore(...)`, `.passwordChange(...)` and `.passwordReset(...)` are recorded only and reported as `dx/credential-<entry>-recorded-not-wired` (WARNING; STRICT → ERROR) — hand them to your own wiring. `.modern()` requires `jCustos-crypto-bc` |
| `.sessions(...)` | `SessionPolicy` / `JCustosVersionStore` / `SubjectIdResolver`; `.storeBacked(...)` publishes the store to `RestSessionRevocation` (00.84.00, JS-SEC-131). Effective only with a resolver that overrides `resolveSessionMetadata` / `resolveJCustosVersionContext` / `resolveSessionId` — the bootstrap reports a missing one (00.84.30, SB60) |
| `.securityKeys(services, k -> ...)` | 00.86.00 (S9, experimental). Checks the `WebAuthnServices` bundle and wires it as in Vaadin (`docs/dx/5-minute-setup-vaadin.md`, "Wiring through the bootstrap"): version-raising role store with the requirement tracker, role withholding around the authorization service, registration for `WebAuthnServices.registered()`. Name the store of the recovery-code service in the bundle with `.recoveryCodes(recoveryCodeStore)`, built with `storage.recoveryCodeStore(policy.recoveryCodeCount())`: the bootstrap then reports an in-memory store under `webauthn/in-memory-store` (see "Own keys, recovery codes, enrolment links and administration"). Since 00.87.00 (SC014) the role withholding holds on REST whatever source the resolver reads the roles from: `RestAuthorizationFilter` restricts the subject the `RestSubjectResolver` reports - a role withheld in the request's session goes, its permissions with it - before any annotation is decided, so a key-requiring role from a token claim or a directory is refused (`403`) until the session holds the key proof. The session assurance is the one the `RestAuthenticationAssurance` you install finds for the request; without `k.currentAssurance(...)` the bootstrap uses it as the source of the withholding as well (`RestAuthenticationAssurance::ofCurrentRequest`), and `webauthn/withholding-without-assurance` is no longer reported for REST. Without an installed `RestAuthenticationAssurance` every role with a requirement stays withheld from every request (fail closed). Until 00.86.00 the filter decided on the resolver's roles unchanged. STRICT refuses `webauthn/rp-id-origin-mismatch`, `webauthn/insecure-origin`, `webauthn/in-memory-store`, `webauthn/required-role-without-allowlist`, `webauthn/policy-conflict`, `webauthn/sign-in-gate-allow-all` and `webauthn/config-keys-ignored`; `webauthn/mds-stale` stays a WARNING |

## Session store and revocation (00.84.00)

With `.sessions(s -> s.storeBacked(store))` and a resolver that
implements `RestSubjectResolver.resolveSessionId`, the three REST
filters — authentication, authorisation and the version filter — look
up the session record before the handler runs. A record with the status `REVOKED`, or one that was seen
on an earlier request and is gone, ends the session: 401 through the
decision mapper and a `SessionInvalidated` audit event with the reason
`Revoked`. Save the record at login under a non-secret key —
`SessionId.of(SessionRef.of(token))` — never under the token itself.
Several nodes revoke by status, or switch on
`RestSessionRevocation.requireRecord(true)`. While the store cannot be
read, the strict mode refuses every request with a session id (`401`,
`SessionInvalidated(StoreUnavailable)`, since 00.87.00, SC084); the
default mode lets them through without the revocation check. Choose
either explicitly with
`RestSessionRevocation.onStoreFailure(StoreFailurePolicy.REFUSE)` or
`...PROCEED`.

## What the resolver has to supply (00.84.30, SB60)

REST has no server-side session: the filters learn everything about the
session from the `RestSubjectResolver`, and its three session methods
answer "no data" by default. `RestSubjectResolver` is a functional
interface, so a lambda answers `resolveSubject` and nothing else.

| Configured | Resolver method | Without it | Bootstrap code |
|---|---|---|---|
| `.timeout(...)`, `.absoluteLifetime(...)`, `.policy(...)`, or `.storeBacked(...)` with the secure default | `resolveSessionMetadata` | no idle timeout; the absolute lifetime only from the `createdAt` of a record that `resolveSessionId` finds, otherwise none | `rest/session-lifetime-inert` |
| no `.sessions(...)`, or an empty `.sessions(s -> {})` - the secure default (since 00.87.00, SC015) | `resolveSessionMetadata` | no lifetime check at all - a token is served for as long as the application accepts it | `rest/session-lifetime-inert` |
| `.sessions(s -> s.lifetimeBoundByToken())` (since 00.87.00) | - | the tokens bound the lifetime; the REST filters check none | `rest/session-lifetime-delegated` (INFO) |
| `.securityVersion(...)` | `resolveJCustosVersionContext`; since 00.87.00 (SC079) `RestAuthorizationFilter` and `RestAuthenticationFilter` check the drift themselves, a `RestJCustosVersionFilter` in front is optional | no drift check — a role change does not reach existing sessions | `rest/security-version-inert` |
| `.storeBacked(...)` | `resolveSessionId` | no revocation | `rest/session-revocation-inert` |

`rest/session-lifetime-inert`, `rest/security-version-inert` and, since
00.87.00 (SC081), `rest/session-revocation-inert` are a
WARNING in DEVELOPMENT and COMMUNITY_DEFAULTS and an ERROR in PRODUCTION
and STRICT, so STRICT does not start; the message names the resolver
class and the missing method. Without `resolveSessionMetadata` the
bootstrap no longer announces "the secure default applies".

Since 00.84.30 the authentication and authorisation filters fall back to
the session record when the resolver reports no metadata: they evaluate
the registered `SessionPolicy` against the record's `createdAt`, with the
request instant as the last activity. That enforces the absolute lifetime
(12 h by default) and ends REST sessions that were served without limit
before; the idle timeout still needs `resolveSessionMetadata`, because no
adapter advances the record's `lastActivityAt`.

## Choose a mode (00.87.00, SL120)

Call `.mode(...)` on every bootstrap. Without it the bootstrap runs as
`COMMUNITY_DEFAULTS` and says so: `bootstrap/mode-defaulted` is a WARNING
in the report (and in the log), so `healthCheck()` is `DEGRADED` until a
mode is chosen. `COMMUNITY_DEFAULTS` is not a development mode any more:

| Finding | COMMUNITY_DEFAULTS | DEVELOPMENT | PRODUCTION | STRICT |
|---|---|---|---|---|
| `bootstrap/mode-defaulted` (no `.mode(...)`) | WARNING | - | - | - |
| `authorization/allow-by-omission` (no `.denyByDefault(true)`) | WARNING | INFO | WARNING | ERROR |
| development-only relaxations behind `-Djcustos.dev=true` (`jwks/uri-not-https`, `oauth2/endpoint-not-https`, `oidc/issuer-not-https` to loopback, PKCE or nonce switched off) | ERROR | INFO | ERROR | ERROR |
| plain-http security-key origin to a non-loopback host (`webauthn/insecure-origin`) | ERROR | WARNING | ERROR | ERROR |

Until 00.86.00 an application without `.mode(...)` got the development
severities: allow-by-omission was not reported at all, and the
development switch turned those relaxations into INFO. A local setup
that relies on them now calls `.mode(JCustosBootstrapMode.DEVELOPMENT)`
explicitly; everything else calls `.mode(JCustosBootstrapMode.PRODUCTION)`
and `.denyByDefault(true)`.

## STRICT mode

`mode(STRICT)` breaks on the three V00.72-to-V00.73 promotions
(`secure-route/unknown-policy`,
`session-management-view-without-session-store`,
`security-version-without-subject-id-resolver`) plus every new V00.73
sub-builder validation code (`audit/missing-service`,
`sessions/missing-store`, `credentials/modern-without-bc`, …).
Since 00.84.00 it also refuses to boot without `.denyByDefault(true)`
(`authorization/allow-by-omission`), without an audit service
(`audit/noop-fallback`) and without a `LogoutService`
(`logout/missing-service`). Since 00.87.00 (SL121) it also refuses the
explicit no-ops: `.audit(a -> a.securityAuditService(NoopJCustosAuditService.INSTANCE))`
(`audit/noop-service`) and a `NoopSessionPolicy` in force - from
`.sessions(s -> s.policy(...))`, the resolver or `META-INF/services`
(`sessions/noop-policy`); both are an ERROR in PRODUCTION and a WARNING
in DEVELOPMENT. Since 00.85.00 it also refuses an audit trail
that writes nothing: `.audit(a -> a.logging())` while INFO is disabled for
the logger `eu.jsentinel.jcustos.audit` and no `.storeBacked(...)` is set
(`audit/logging-sink-disabled`, a WARNING in the other modes). Keep INFO on
for that logger, ideally on its own appender:
`<logger name="eu.jsentinel.jcustos.audit" level="INFO" additivity="false"><appender-ref ref="AUDIT"/></logger>`. Services registered through
`META-INF/services` count: the bootstrap lists them as
`spi-registered` instead of reporting `missing-authentication-service`.

A refused start leaves nothing behind (00.87.00, ER46). When `install()`
throws - the STRICT gate, a `JCustosBootstrapExtension` that refuses, or a
`.cors(...)` configuration that differs from the one already published in the
process-global `RestCorsContext` (`cors/conflicting-configuration`, ERROR,
refused in every mode with `JCustosBootstrapException`) - the bootstrap puts
back everything it published: the services of `JCustosServiceResolver`,
deny-by-default, the decision mapper, the session store of the revocation
check, the origin guard, CORS and OpenAPI metadata. Two things are not undone:
policies or resource resolvers registered into a registry instance the
application created before `install()`, and what an extension publishes on its
own. The values are visible while `install()` runs, so do not accept requests
before it has returned.

## Programmatic health (V00.74.10, split in 00.87.00)

Health needs two endpoints. The full bootstrap report of `runtime.toJson()`
names the implementation class of every security service and every
bootstrap finding - including the protections that are switched off, such
as `bruteforce/noop-policy` ("login throttling is explicitly disabled") or
`authorization/allow-by-omission`. Served to anyone, it tells an attacker
where the installation is weak (SL123, CWE-497). So the public probe of a
load balancer writes only the status, and the report sits behind a
permission check. No JSON library is needed on the classpath; the encoder
is internal:

```java
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;

/** GET /health - for the load balancer; {"status":"HEALTHY"} and nothing else. */
@PublicRoute
public final class HealthHandler implements RestHandler {
  private final JCustosRuntime runtime;
  public HealthHandler(JCustosRuntime runtime) {
    this.runtime = runtime;
  }
  @Override public void handle(RestRequest req, RestResponse resp) {
    resp.status(runtime.healthCheck().hasErrors()
        ? HttpStatus.SERVICE_UNAVAILABLE
        : HttpStatus.OK);
    resp.header("Content-Type", MediaType.APPLICATION_JSON.withCharsetUtf8());
    resp.body(runtime.toStatusJson());
  }
}

/** GET /health/details - for operators only. */
@RequiresPermission("ops:health")
public final class HealthDetailsHandler implements RestHandler {
  private final JCustosRuntime runtime;
  public HealthDetailsHandler(JCustosRuntime runtime) {
    this.runtime = runtime;
  }
  @Override public void handle(RestRequest req, RestResponse resp) {
    resp.status(HttpStatus.OK);
    resp.header("Content-Type", MediaType.APPLICATION_JSON.withCharsetUtf8());
    resp.body(runtime.toJson());
  }
}
```

Route both through the `RestAuthorizationFilter`, for example
`filter.authorizeAndHandle(req, resp, details, HealthDetailsHandler.class)`.
The annotation protects the details handler with and without
`.denyByDefault(true)`: an anonymous caller gets 401, a caller without
`ops:health` 403. `toStatusJson()` (and `toStatusMap()`, since 00.87.00)
carries the single key `status` with `HEALTHY`, `DEGRADED` or `FAILED` -
no class name, no finding code or message, no service count and no mode.
`toMap()`, `toJson()`, `log()` and the `findings()` of `healthCheck()` are
for operators only.

The status is a snapshot of the bootstrap: `healthCheck()` classifies the
findings collected at `install()` and checks nothing again on later
requests. A finding that arises while the service runs — with the
enterprise edition, the warning 30 days before a licence expires — appears
only after the next start; the enterprise monitoring module's
`JCustosHealthCheck` judges its indicators and the licence on every probe.

`runtime.summary()` is the single-line companion for boot banners;
`runtime.toMap()` returns the same data as `toJson()` but as an
unmodifiable, insertion-ordered `Map<String, Object>` so you can route
through any serialiser already on your classpath - behind the same
permission check. All four methods are marked `@ExperimentalJCustosApi`
until V00.76; `toStatusMap()` and `toStatusJson()` are experimental since
00.87.00.

## Persistence pair (V00.74.20)

When the REST service should persist audit / sessions / application
domain data, open a `JCustosStoragePair` at startup and feed its
framework half into the bootstrap:

```java
JCustosStoragePair pair = JCustosStorageFactory.openAt(Path.of("data"));
Runtime.getRuntime().addShutdownHook(new Thread(pair::close, "jcustos-pair-close"));

RestSecurity.bootstrap()
    .audit(a    -> a.storeBacked(pair.framework().auditEventStore()))
    .sessions(s -> s.storeBacked(pair.framework().sessionStore()))
    .install();

// pair.app() holds the application's own EmbeddedStorageManager —
// use pair.app().root() / setRoot(…) / store(…) for domain data.
```

The pair's two-phase `close()` shuts app first, framework second; the
framework close-attempt always runs so the directory locks
(`.jcustos.lock`, since 00.84.30) are released even if app shutdown
throws. A second process on the same directory fails at start-up
with `persistence/storage-in-use` — run one instance per storage
directory (in Kubernetes `strategy: Recreate`).

## JWT validation (V00.76)

Add `jCustos-jwt` to the classpath and wire `.jwt(...)` to validate inbound
JWT bearer tokens against a JWKS endpoint. The DX layer never compiles against a
JOSE library — it discovers the Nimbus `JwtValidatorFactory` via `ServiceLoader`:

```java
RestSecurity.bootstrap()
    .mode(SecurityBootstrapMode.PRODUCTION)
    .jwt(j -> j
        .jwksUri(URI.create("https://idp.example/.well-known/jwks.json"))
        .algorithmProfile(AlgorithmProfile.STRICT_MODERN)  // RS256/PS256/ES256/EdDSA
        .issuer("https://idp.example/")                    // exact-match iss
        .audience("api.example")                           // any-match aud: this API, never the OIDC client id
        .tokenType("at+jwt")                               // RFC 9068 access tokens; refuses ID tokens
        .clockSkew(Duration.ofSeconds(30)))                // exp/nbf leeway, at most 5 minutes
    .install();
```

A `RestSubjectResolver` then validates the token via the resolver SPI:

```java
JwtValidator validator = JCustosServiceResolver.findJwtValidator().orElseThrow();
return new BearerTokenExtractor().extract(req)
    .flatMap(raw -> validator.validate(raw).toOptional())
    .map(validated -> {
      // optional - only for outbound token propagation (@PropagateToken)
      JCustosServiceResolver.tokenCredentialStore()
          .bind(OidcAccessToken.fromValidated(raw, validated));
      return toSubject(validated);
    });
```

Take the roles from wherever your application keeps them - the registered `AuthorizationService`
or a claim of the token. With `.securityKeys(...)` the filter takes a key-requiring role out of the
subject while the session holds no key proof, whatever the source (00.87.00, SC014).

The REST credential store is a `ThreadLocal` on the worker thread, and the
server hands that thread to the next request. A credential bound here must
therefore be gone when the request ends (SB61):

- wire `RestTokenCredentialFilter.runWithCredential(...)` as the outermost
  step of every route — or at least around every handler that propagates
  a token. A request without a usable bearer token (no `Authorization`,
  another scheme, or `Authorization` on two lines) starts its handler with
  an empty slot, and the slot is cleared when the handler returns;
- since 00.84.30 `RestAuthorizationFilter`, `RestAuthenticationFilter`,
  `RestJCustosVersionFilter.allow(...)` and `RestSessionRevocation.allow(...)`
  restore the slot to its state on entry when they return, so a token the
  resolver bound does not survive a `401`/`403` on a pooled thread;
- code of your own that asks the resolver outside these filters - a guard
  that resolves the subject once more, a background re-check - wraps the
  call in `RestCredentialSlotScope.call(() -> resolver.resolveSubject(request))`;
- code that binds anywhere else calls `.clear()` in a `finally` of the same
  request.

Restoring the entry state keeps whatever the thread held on entry. A slot
left filled by an unscoped call earlier on the thread is carried into the
handler, so every resolver call has to sit inside one of these scopes, or
inside `runWithCredential(...)`.

Notes:

- the **audience** names this API - the resource identifier your IdP puts
  into the `aud` of access tokens for it - not the OIDC client id: ID tokens
  carry the client id as `aud`, and an audience equal to it lets an ID token
  pass as a bearer token (RFC 8725 §3.12). `.tokenType("at+jwt")` checks the
  `typ` header of RFC 9068 and refuses ID tokens outright. Since 00.87.00 the
  bootstrap reports a missing `.tokenType(...)` as the INFO
  `jwt/token-type-unset`, and an audience equal to the client id of
  `.oidc(...)` or `.oauth2(...)` without `.tokenType(...)` as
  `jwt/audience-is-client-id` - a WARNING, an ERROR in STRICT (SC101).
  `.tokenType("JWT")` counts as unset: ID tokens carry `typ: JWT` as well. An
  IdP whose access tokens carry `typ: JWT` (Microsoft Entra ID v2) cannot use
  `.tokenType("at+jwt")`; it needs an application id URI of its own for the
  API, used as the audience.
- exactly **one** `JwtValidatorFactory` may be visible: two are the ERROR
  `jwt/factory-ambiguous`, a registration that cannot be loaded is
  `jwt/factory-unloadable` (a class named in `META-INF/services` that is missing,
  a constructor that throws, a missing superclass or library class), and in both
  cases no validator is installed (SC076, SC100). `runtime.services()` lists the factory in use.
- the algorithm **allow-list is mandatory** — pass `.algorithmProfile(...)` or
  `.algorithmAllowList(...)`, or STRICT/PRODUCTION reject the bootstrap
  (`jwt/no-algorithm-allow-list`). HMAC and `alg: none` are never accepted.
- a fully pre-built validator is the alternative to the `.jwksUri` path:
  `.jwt(j -> j.validator(myValidator))` (the two are mutually exclusive).
  Issuer, audience, clock skew, token type and the algorithm selection belong
  to the `.jwksUri` path: the bootstrap cannot add them to a finished
  validator, so since 00.84.30 calling any of them beside `.validator(...)`,
  in either order, raises `IllegalStateException`
  (`jwt/conflicting-validator-config`) instead of dropping them silently
  (SB42). Build the expectations into the validator itself - its
  `ClaimExpectations`, or the `JwtValidatorSpec` you pass to
  `JwtValidatorFactory` - or use the `.jwksUri` path.
- the JWKS client caches by `Cache-Control: max-age` (default 5 min), refreshes
  once on a `kid` miss (single-flight), and negative-caches endpoint failures.
  Since 00.84.00 it drops the key set after 24 hours without a successful fetch
  (`jwks/stale-keys-dropped`), skips keys that may not verify signatures (`use`
  other than `sig`, `key_ops` without `verify`) and RSA keys below 2048 bit
  (JS-SEC-149).
- a non-`https` JWKS URI is a STRICT error (`jwks/uri-not-https`).

See `demo-rest`'s `/api/jwt/demo` route for an end-to-end example.

## Security keys over REST (00.86.00, experimental)

`jCustos-webauthn-rest` serves the WebAuthn ceremonies as REST endpoints. Add the module (it
brings `jCustos-webauthn` and webauthn4j) and wire the ceremony service, the token service, the
interim tokens of the password login and the session assurance:

```java
// bounded to 100 000 sessions; a full store drops the assurances older than the session lifetime
AuthenticationAssuranceStore assurances = new InMemoryAuthenticationAssuranceStore(
    CapacityBound.DEFAULT_MAX_ENTRIES, Duration.ofHours(12));   // your absolute session lifetime
DefaultWebAuthnCeremonyService ceremonies = DefaultWebAuthnCeremonyService
    .builder(configuration, credentialStore, accountStateStore, rules)
    .signInPaths(signInPaths)                       // with a SubjectSignInGate (G07)
    .freshProof(WebAuthnRestHandler.freshProofCheck(assurances),
        DefaultWebAuthnCeremonyService.DEFAULT_FRESH_PROOF_MAX_AGE)
    .build();
RestSecondFactorTokens interimTokens = RestSecondFactorTokens.inMemory();

RestHandler webauthn = WebAuthnRestHandler.builder(ceremonies, "https://login.example.org")
    .subjectResolver(subjects)        // registration and step-up: signed-in sessions
    .signIn(tokenService)             // passwordless and second factor: the token pair
    .onSignIn(appSessions::open)      // required with signIn: the application's session of the pair
    .secondFactor(interimTokens)      // the key as second factor after the password
    .assurance(assurances)            // proofs of every sign-in; enables the step-up
    .build();
router.mount(WebAuthnRestHandler.DEFAULT_MOUNT_PATH, webauthn);  // every path below "/auth/webauthn"

// fresh-proof policies of REST routes see the proofs of the bearer session
RestAuthenticationAssurance assurance =
    new RestAuthenticationAssurance(assurances, subjects, TenantId.DEFAULT);
assurance.install();
logoutService.addListener(assurance.logoutListener());   // logout of all sessions of a subject
```

`install()` adds the REST lookup next to the lookup of a Vaadin UI in the same JVM
(`VaadinAuthenticationAssurance.useStore`), so the fresh-proof routes of both find the assurance
of their own sessions (RF03); it replaces only a `RestAuthenticationAssurance` installed before.

**The session's assurance ends with the session (RF02).** Every sign-in with a second factor, a
passkey or a federated login stores the session's proofs in the bounded assurance store, and REST
has no session-destroy event that would remove them. Remove them where the session ends:

- **Logout.** Your logout endpoint calls `assurance.endSessionOf(request)` before it withdraws the
  token (while the resolver still reports the session); for a session id you hold, call
  `assurance.endSession(sessionId)`. `assurance.logoutListener()` on your `LogoutService` covers a
  logout of all sessions of a subject (`LogoutScope.AllSessionsOfSubject`): it removes every
  assurance of the subject. `OidcLogoutHandler` removes the assurance of the request's session
  itself.
- **Revocation and lifetime.** With the lookup installed, `RestAuthenticationFilter` and
  `RestAuthorizationFilter` remove the assurance when they refuse a request because its session was
  revoked or its lifetime ran out.
- **Abandoned sessions.** A session nobody logs out of is caught by the store's age bound: when the
  store is full, it drops the assurances that have not changed within its maximum session lifetime
  (`AuthenticationAssuranceStore.DEFAULT_MAX_SESSION_LIFETIME`, 12 hours - the absolute lifetime of
  the secure default policy - unless you name another) before it refuses a new sign-in. Name the
  longest absolute lifetime your sessions may reach: a shorter one may drop the assurance of a live
  session, which then counts as holding no proof (fail closed). A store of your own without such a
  bound needs a periodic `purgeUpdatedBefore(now - lifetime)`.

Until the exit review of 00.86.00 none of this existed: after 100 000 sign-ins since the start
every further second-factor sign-in failed with `503`, and with the Eclipse-Store-backed
`authenticationAssuranceStore()` the full table outlived a restart.

The password login answers an account that needs a second factor with the interim token instead
of a token pair:

```java
interimTokens.issue(subjectId, clientAddress).fold(
    issued -> { interimTokens.writeChallenge(response, issued, EnumSet.of(SignInPath.SECURITY_KEY));
                return null; },
    unavailable -> { /* 503 */ return null; });
```

The browser then calls `POST /auth/webauthn/authentication/options` with
`{"interimToken": "..."}`, runs `navigator.credentials.get()` with the `publicKey` of the answer,
and posts `{"interimToken", "ceremonyId", "credential"}` to `/auth/webauthn/authentication`; the
answer is the token pair. Without `interimToken` the same two endpoints sign in with a passkey
alone.

**A credential change ends the pending sign-ins (SC016, 00.87.00).** An interim token stands for a
password that was right when it was issued. Give the interim tokens to every
`RevokingCredentialChangeListener` of the password, account and second-factor services with
`.pendingSignIns(interimTokens)`: a password change or reset, a locked, disabled or compromised
account and a reset second factor then retire the subject's open interim tokens, and the second
factor is answered `401 authentication/interim-token-rejected`. Independently of that, the
handlers issue the token pair for the instant of the password step
(`TokenService.issue(subject, passwordVerifiedAt)`), so a listener with `.refreshTokens(tokenService)`
- the same `TokenService` as `.signIn(...)` - refuses the pair of a sign-in whose password step
predates the revocation (`401`, no pair, the sign-in hook does not run). Both need **one time
source**: build `RestSecondFactorTokens` and `TokenService` with the same `Clock` (the defaults
both use the UTC system clock). `SignIn.authenticatedAt()` hands the hook the instant of the
password step.

```java
RevokingCredentialChangeListener revoking = RevokingCredentialChangeListener.builder()
    .versionStore(versionStore)                 // the JCustosVersionStore of .sessions(...)
    .refreshTokens(tokenService)                // the TokenService of .signIn(...)
    .pendingSignIns(interimTokens)              // 00.87.00: ends pending two-step sign-ins
    .sessions(new StoreBackedSubjectSessionRegistry(sessionStore))  // 00.87.00 (SC047)
    .stepUp(stepUp)                             // 00.87.00 (SC046): drops the step-up proofs
    .enrolmentLinks(enrolmentLinks)             // 00.87.00 (SC045): with security keys
    .build();
PasswordResetService resets = ...;              // and every other credential service:
                                                // .withCredentialChangeListener(revoking)
```

**A credential change revokes the session records, the step-up proofs and the enrolment links
(SC045, SC046, SC047, 00.87.00).** With `.sessions(...)` the listener marks the subject's records
in the session store `REVOKED`, so the session-store check refuses the session at its next request
even without a version context (`failClosed()` still needs the version store).
With `.stepUp(...)` it removes the subject's step-up assurances after every change, so a proof
given with the old password or the revoked factor no longer satisfies a step-up. With
`.enrolmentLinks(...)` it withdraws the open enrolment links when the account is disabled or
marked compromised; a lock keeps them, as it keeps the reset links.

### The sign-in hook: the application's session of a token pair

`TokenService` keeps no record of the access tokens it issues, so your resolver cannot recognise
the access token of a key sign-in by itself. The handler therefore calls the `SignInHook` of
`onSignIn(...)` after the pair is issued and before it is written to the client. The hook opens
the application's session and answers its id:

```java
final class AppSessions {
  Result<SessionId, String> open(WebAuthnRestHandler.SignIn signIn) {
    SessionId id = SessionId.of(UUID.randomUUID().toString());   // stable across refreshes
    Instant now = Instant.now();
    sessionStore.save(new SessionRecord(id, signIn.subject(), signIn.tenant(), now, now,
        JCustosVersion.INITIAL, SessionStatus.ACTIVE));            // revocation and lifetime
    accessTokens.put(signIn.pair().accessToken(), id);           // what the resolver looks up
    return Result.success(id);
  }
}
```

- The id it answers is the one your resolver's `resolveSessionId(...)` must report for requests
  that carry the access token; the proofs of the sign-in are stored under its `SessionRef`
  (`RestAuthenticationAssurance.sessionKey`).
- Save a `SessionRecord` in the `SessionStore` registered with
  `RestSessionRevocation.useSessionStore(...)`, so that revocation and session lifetime apply to
  sessions opened here as to every other one.
- Fail closed: a hook that answers a failure, throws or answers no id makes the handler revoke
  the refresh token and answer `503 webauthn/unavailable`; the client never sees the pair. When
  the proofs cannot be recorded after the hook succeeded, the hook's `abandoned(signIn, id)` is
  called, so it can remove what it recorded.
- `build()` refuses `signIn(tokens)` without `onSignIn(...)` (`IllegalStateException`).

**Refresh.** The proofs follow the session id, not the access token. Your refresh endpoint calls
`tokenService.rotate(refreshToken)` and maps the new access token to the *same* session id - then
the proofs survive every rotation. If your resolver reports the access token itself as session
id, move the proofs in the refresh endpoint:

```java
TokenService.TokenPair next = tokenService.rotate(refreshToken).orElseThrow();
RestAuthenticationAssurance.rekey(assurances,
    SessionId.of(oldAccessToken), SessionId.of(next.accessToken()));
```

Without one of the two, the proofs are lost with the first rotation (default access lifetime 15
minutes): the session then holds every key-requiring role withheld, and `requireFreshProof`
routes and the registration of a further key refuse it until the user signs in again (fail
closed, but not what you want).

What the resolver has to supply for these endpoints:

- `resolveSessionId(...)` for every signed-in request. The ceremonies of a session are bound to
  this id, and the session's assurance is stored under its `SessionRef`
  (`RestAuthenticationAssurance.sessionKey`). For a session opened by a key sign-in it is the id
  the sign-in hook answered.
- The handler's tenant is the tenant of the ceremony service, the token service and the interim
  tokens; the assurance lookup counts proofs of that tenant only.

Registering a key needs a proof at most five minutes old in the session. A session without one
gets `401 webauthn/fresh-proof-required` with `WWW-Authenticate: StepUp method="REAUTH"`: signing
in again meets it for every account, including one that registers its first key. An account that
already holds a key may run `/step-up/options` and `/step-up` instead; that key proof counts as
fresh.

After the enrolment period of a required rule (or when no deadline is recorded) the password no
longer opens the registration (SC004, 00.87.00): a session without a fresh key proof - or TOTP
proof, where the rule accepts TOTP - gets `403 webauthn/enrolment-period-ended`, and
`GET /credentials` reports `"mayAddKeys":false` for an account with nothing enrolled. Such an
account registers its first key only through an enrolment link; an account that holds a key
confirms with it through `/step-up` and then adds the missing one.

Every endpoint runs a `RestOriginGuard` first. The default compares an `Origin` header with the
configured WebAuthn origin only; like every `RestOriginGuard` it also passes requests with
`Sec-Fetch-Site: same-origin` or `none`, and requests with neither header (a client that is not a
browser) - configure `originGuard(RestOriginGuard.sameOrigin().withAllowedOrigins(Set.of(origin))
.withMissingHeaders(RestOriginGuard.MissingHeaders.REFUSE))` to refuse those. The origin the
browser signed into the credential is checked by the ceremony service in any case. Every refused
assertion is answered `401 webauthn/assertion-rejected`, a throttle `429` with `Retry-After`; a
throttle or an unavailable store does not count against the interim token. The full list of codes
is in the Javadoc of `WebAuthnRestHandler` and in `FEATURES.md` (S10a, S10b).

### Own keys, recovery codes, enrolment links and administration (S10b)

The same handler serves the account page and the administration once their services are
configured. They are the services of `jCustos-core` (also used by the Vaadin views), over the same
stores as the ceremony service and with a step-up service over the **same** assurance store - the
REST step-up records its proof there, and the services find it under the session key the handler
passes:

```java
StepUpService stepUp = new StoreBackedStepUpService(assurances);
DefaultSecurityKeyAccountService keys = new DefaultSecurityKeyAccountService(
    credentialStore, accountStateStore, evaluator, roleStore, stepUp, rpId)
    .withChangeListener(RevokingCredentialChangeListener.builder()
        .versionStore(versionStore)                 // the JCustosVersionStore of .sessions(...)
        .refreshTokens(tokenService)                // revokes in the tenant of the account;
                                                    // per tenant: .refreshTokens(tenant, service)
        .pendingSignIns(interimTokens)              // 00.87.00 (SC016): ends pending sign-ins
        .failClosed()                               // a failed revocation fails the reset
        .build());                                  // required for the reset below
SingleUseTokenStore<RecoveryCodeRecord> recoveryCodeStore =     // EclipseStoreJCustosStorage:
    storage.recoveryCodeStore(policy.recoveryCodeCount());       // survives a restart
DefaultRecoveryCodeService codes = new DefaultRecoveryCodeService(recoveryCodeStore, hashing,
    RecoveryCodeEligibility.byRoles(evaluator, roleStore), stepUp, signInPaths)
    .withCodeCount(policy.recoveryCodeCount())                   // the SecurityKeyPolicy of the rules
    .withAbuseDetection(abuseDetection);                         // 00.87.00 (SC109, SC183): a
                                                                 // fourth generation per hour
                                                                 // answers 429
EnrolmentLinkStore links = ...;                     // also given to the ceremony service:
                                                    // .enrolmentLinks(links)
EnrolmentLinkRedemption redemption = new EnrolmentLinkRedemption(links, signInPaths,
    accountStateStore, EnrolmentPasswordCheck.over(credentialStore, hashing, usernames), rpId);
DefaultSecurityKeyAdministration administration =   // a reset ends the account's sessions;
    new DefaultSecurityKeyAdministration(keys, stepUp, links, codes); // without the listener it is refused

RestHandler webauthn = WebAuthnRestHandler.builder(ceremonies, "https://login.example.org")
    // ... as above ...
    .keyManagement(keys)                            // GET/PATCH/DELETE /credentials
    .recoveryCodes(codes)                           // /recovery-codes and POST /recovery
    .usernameResolver(usernames)                    // keys the counter of the recovery path
    .enrolment(redemption)                          // /enrolment...
    .administration(administration, new RestAuthorizationFilter(subjects)) // /admin/security-keys
    .build();
```

| Request | Answer |
|---|---|
| `GET /auth/webauthn/credentials` | The own keys by `keyRef` and the standing against the rule. |
| `PATCH /auth/webauthn/credentials/{keyRef}` `{"label": "Office key"}` | The renamed key. |
| `DELETE /auth/webauthn/credentials/{keyRef}` | The removal - after a fresh second factor; `409` for the last key that meets a requirement. |
| `GET` / `POST /auth/webauthn/recovery-codes` | The remaining codes / a new generation, shown once (`201`). |
| `POST /auth/webauthn/recovery` `{"interimToken", "recoveryCode"}` | The token pair, after the password, instead of the key. |
| `POST /auth/webauthn/enrolment` `{"token", "password"?}` | An `enrolmentToken` for `/enrolment/registration/options` and `/enrolment/registration`. |
| `GET /auth/webauthn/admin/security-keys?user=alice` | The keys of `alice` (permission `admin:security-keys`). |
| `DELETE /auth/webauthn/admin/security-keys/{keyRef}?user=alice` `{"reason"}` | Removes one key of `alice`. |
| `POST /auth/webauthn/admin/security-keys/reset?user=alice` `{"reason"}` | Removes all keys and codes of `alice`, then ends its sessions, tokens and step-up assurances; the enrolment link is in the answer, once. `503` without a change listener on the account service (nothing changed), or when the listener throws or the assurances cannot be removed: then the link is withdrawn, but keys, codes and sessions already removed or revoked stay so - repeat the reset. |
| `POST /auth/webauthn/admin/security-keys/enrolment-link?user=alice` `{"reason"}` | A new link (`201`). |

- **Fresh proof.** A change that needs it and finds none is `401` with
  `WWW-Authenticate: StepUp method="MFA"` (own keys, recovery codes) or `method="HARDWARE"`
  (administration). Run `/step-up/options` and `/step-up` with a key of the session's account
  and repeat the request.
- **Administration.** Every request passes the `RestAuthorizationFilter` first; build it over the
  same resolver. An administrator never changes the own keys here (`403`); the last
  administrator has the emergency access of the architecture. Deliver the link outside the
  system; the handler keeps no copy.
- **Enrolment tokens** live in the handler's memory, per node, at most 15 minutes and never
  beyond the link. Behind a load balancer, route `/auth/webauthn/enrolment*` of one client to the
  same node (sticky sessions), or the holder redeems a new link.
- **Recovery codes after the password only.** The code replaces the key in the two-factor sign-in;
  a refused code counts against the interim token like a refused key.

**Recovery-code store.** The codes have to survive a restart: the holder wrote them down and needs
them exactly when the key is lost, typically long after the next deployment.
`recoveryCodeStore(codesPerGeneration)` keeps them in the Eclipse-Store storage and has room for as many accounts as the storage's bound
(`openAt(path, maxEntriesPerStore)`, 100 000 by default), each with a full generation, as long as
you pass the number of codes the service issues (`policy.recoveryCodeCount()`, the same value as
`.withCodeCount(...)`). A `new InMemorySingleUseTokenStore<>()` loses every code with the process
and holds 100 000 codes, that is 10 000 accounts: use it in tests only. Name the store in the
bundle as well, so that the bootstrap reports an in-memory store as `webauthn/in-memory-store`
(refused in `STRICT`):

```java
.securityKeys(ceremonies.services()
        .recoveryCodes(recoveryCodeStore)        // optional: checked for persistence
        .build(),
    k -> k.currentAssurance(...))
```

Capacity, sizing and the conditions under which a new generation always fits are described in
`docs/operations/second-factors.md`, section "Recovery codes".

## TOTP over REST (00.86.00, experimental)

`TotpRestHandler` in `jCustos-rest` serves TOTP (authenticator apps) as REST endpoints; it needs
no further module. Wire the TOTP services of `jCustos-core` - the same ones the Vaadin views use -
over a step-up service on the **same** assurance store as the handler, so that the proofs of a
sign-in or a step-up are found by the fresh-proof checks of set-up, removal and reset:

```java
AuthenticationAssuranceStore assurances = new InMemoryAuthenticationAssuranceStore(
    CapacityBound.DEFAULT_MAX_ENTRIES, Duration.ofHours(12));   // see "The session's assurance ends with the session"
TotpEligibility eligibility = TotpEligibility.byRoles(securityKeyPolicy, roleStore);
StepUpService stepUp = new StoreBackedStepUpService(assurances,
    TotpProofMethods.including(AvailableProofMethods.accepted(), totpCredentials, eligibility),
    AssuranceVocabulary.standard(), auditService, Clock.systemUTC());
RevokingCredentialChangeListener revoking = RevokingCredentialChangeListener.builder()
    .versionStore(versionStore)                 // the JCustosVersionStore of .sessions(...)
    .refreshTokens(tokenService)
    .pendingSignIns(interimTokens)              // 00.87.00 (SC016): ends pending sign-ins
    .sessions(new StoreBackedSubjectSessionRegistry(sessionStore))  // 00.87.00 (SC047)
    .stepUp(stepUp)                             // 00.87.00 (SC046)
    .failClosed()                               // a failed revocation fails the reset
    .build();
TotpEnrolmentService enrolment = new TotpEnrolmentService(totpCredentials, totpEnrolments,
    cipher, eligibility, stepUp, signInPaths, "Example Login")
    .withOtherSecondFactors(OtherSecondFactors.securityKeys(keys, rpId)
        .or(OtherSecondFactors.recoveryCodes(recoveryCodes)))
    .withEnrolmentStatus(securityKeyAccountService)    // 00.87.00: no first enrolment after the period
    .withChangeListener(revoking);              // a removal ends the sessions of a lost phone
TotpVerificationService verification =
    new TotpVerificationService(totpCredentials, cipher, eligibility, stepUp, signInPaths);
TotpAdministration administration = new TotpAdministration(totpCredentials, totpEnrolments, stepUp)
    .withChangeListener(revoking);              // required (00.87.00): without it every reset is refused

TotpRestHandler totp = TotpRestHandler.builder()
    .subjectResolver(subjects)
    .enrolment(enrolment, subject -> directory.emailOf(subject.subjectId()))  // never the subject id
    .verification(verification)
    .signIn(tokenService)
    .onSignIn(appSessions::open)          // the same hook contract as for security keys
    .secondFactor(interimTokens)
    .assurance(assurances)
    .stepUpService(stepUp)
    .administration(administration, new RestAuthorizationFilter(subjects))
    .build();
router.mount(TotpRestHandler.DEFAULT_MOUNT_PATH, totp);           // "/auth/totp"
router.mount(TotpRestHandler.DEFAULT_ADMINISTRATION_PATH, totp);  // "/admin/second-factors/totp"
```

The password login names TOTP among the factors of the interim token:
`interimTokens.writeChallenge(response, issued, EnumSet.of(SignInPath.TOTP))` (or together with
`SignInPath.SECURITY_KEY` when the account holds both). As for security keys, a password change
or reset between the password step and the code ends the sign-in: with `.pendingSignIns(interimTokens)`
in the listener the code is answered `401 authentication/interim-token-rejected`, and the pair is
issued for the instant of the password step in any case (SC016, 00.87.00; `TokenService` and
`RestSecondFactorTokens` on one time source).

| Request | Answer |
|---|---|
| `GET /auth/totp` | `{"enrolled"}` and, when set up, algorithm, digits and dates. |
| `POST /auth/totp/enrolment` `{}` | `otpauthUri` (render it as a QR code), `manualKey`, `enrolmentToken` - once. |
| `POST /auth/totp/enrolment/confirm` `{"enrolmentToken", "code"}` | `201`; a wrong code `422` and the set-up stays open. |
| `DELETE /auth/totp` | The removal, after a fresh second factor; `409` while the rule needs TOTP. |
| `POST /auth/totp/verify` `{"interimToken", "code"}` | The token pair, after the password. |
| `POST /auth/totp/step-up` `{"code"}` | `{"satisfied": true, ...}`; the session holds a fresh `TOTP` proof. |
| `GET /admin/second-factors/totp?user=alice` | The TOTP status of `alice` (permission `admin:second-factors`). |
| `POST /admin/second-factors/totp/reset?user=alice` `{"reason"}` | Removes the TOTP of `alice`, ends its sessions, refresh tokens and step-up assurances; `503` when the administration has no change listener, or when the sessions could not be revoked - repeat the reset. |

- **Fresh proof.** The first set-up of an account without a second factor accepts any fresh
  proof; without one the answer is `401` with `StepUp method="REAUTH"` (sign in again). Replacing
  or removing TOTP, and the administrative reset, need a fresh second factor: `401` with
  `StepUp method="MFA"` - confirm the session with `/auth/totp/step-up` (or a security key) and
  repeat the request.
- **Uniform refusal.** Every refused code at sign-in or step-up is `401 totp/rejected`; only a
  throttle (`429` with `Retry-After`) and a failing service (`503`) are told apart, and neither
  counts against the interim token. A step-up whose refused codes reach the lockout of the TOTP
  path ends the session (`401 totp/session-ended`); register the `SessionStore` with
  `RestSessionRevocation.useSessionStore(...)`, so that the session record is revoked as well.
- **Secrets.** The `otpauth` URI, the manual key and the enrolment token are in the answer once;
  the handler keeps no copy and logs none of them. Render the QR code in the client.
- The full list of codes is in the Javadoc of `TotpRestHandler` and in `FEATURES.md` (T5).
