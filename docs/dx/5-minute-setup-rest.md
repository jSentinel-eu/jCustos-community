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

  // Needed as soon as .sessions(...) is configured - a lambda cannot override them:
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
| `.securityKeys(services, k -> ...)` | 00.86.00 (S9, experimental). Checks the `WebAuthnServices` bundle and wires it as in Vaadin (`docs/dx/5-minute-setup-vaadin.md`, "Wiring through the bootstrap"): version-raising role store with the requirement tracker, role withholding around the authorization service, registration for `WebAuthnServices.registered()`. REST has no session assurance of its own: pass the assurance of the current request with `k.currentAssurance(...)`, otherwise every role with a requirement is withheld from every request (`webauthn/withholding-without-assurance`, WARNING). STRICT refuses `webauthn/rp-id-origin-mismatch`, `webauthn/insecure-origin`, `webauthn/in-memory-store`, `webauthn/required-role-without-allowlist`, `webauthn/policy-conflict`, `webauthn/sign-in-gate-allow-all` and `webauthn/config-keys-ignored`; `webauthn/mds-stale` stays a WARNING |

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
`RestSessionRevocation.requireRecord(true)`.

## What the resolver has to supply (00.84.30, SB60)

REST has no server-side session: the filters learn everything about the
session from the `RestSubjectResolver`, and its three session methods
answer "no data" by default. `RestSubjectResolver` is a functional
interface, so a lambda answers `resolveSubject` and nothing else.

| Configured | Resolver method | Without it | Bootstrap code |
|---|---|---|---|
| `.timeout(...)`, `.absoluteLifetime(...)`, `.policy(...)`, or `.storeBacked(...)` with the secure default | `resolveSessionMetadata` | no idle timeout; the absolute lifetime only from the `createdAt` of a record that `resolveSessionId` finds, otherwise none | `rest/session-lifetime-inert` |
| `.securityVersion(...)` | `resolveJCustosVersionContext`, plus a `RestJCustosVersionFilter` you put into the chain | no drift check — a role change does not reach existing sessions | `rest/security-version-inert` |
| `.storeBacked(...)` | `resolveSessionId` | no revocation | `rest/session-revocation-inert` |

`rest/session-lifetime-inert` and `rest/security-version-inert` are a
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
(`logout/missing-service`). Since 00.85.00 it also refuses an audit trail
that writes nothing: `.audit(a -> a.logging())` while INFO is disabled for
the logger `eu.jsentinel.jcustos.audit` and no `.storeBacked(...)` is set
(`audit/logging-sink-disabled`, a WARNING in the other modes). Keep INFO on
for that logger, ideally on its own appender:
`<logger name="eu.jsentinel.jcustos.audit" level="INFO" additivity="false"><appender-ref ref="AUDIT"/></logger>`. Services registered through
`META-INF/services` count: the bootstrap lists them as
`spi-registered` instead of reporting `missing-authentication-service`.

## Programmatic health (V00.74.10)

For a minimal `/health` REST handler, use the V00.74.10 tooling methods
on the `runtime` returned by `install()` — no JSON library on the
classpath required, the encoder is internal:

```java
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;

public final class HealthHandler implements RestHandler {
  private final JCustosRuntime runtime;
  public HealthHandler(JCustosRuntime runtime) {
    this.runtime = runtime;
  }
  @Override public void handle(RestRequest req, RestResponse resp) {
    var health = runtime.healthCheck();
    resp.setStatusCode(health.hasErrors()
        ? HttpStatus.SERVICE_UNAVAILABLE
        : HttpStatus.OK);
    resp.setContentType(MediaType.APPLICATION_JSON);
    resp.write(runtime.toJson());
  }
}
```

The status is a snapshot of the bootstrap: `healthCheck()` classifies the
findings collected at `install()` and checks nothing again on later
requests. A finding that arises while the service runs — with the
enterprise edition, the warning 30 days before a licence expires — appears
only after the next start; the enterprise monitoring module's
`JCustosHealthCheck` judges its indicators and the licence on every probe.

`runtime.summary()` is the single-line companion for boot banners;
`runtime.toMap()` returns the same data as `toJson()` but as an
unmodifiable, insertion-ordered `Map<String, Object>` so you can route
through any serialiser already on your classpath. All four methods
are marked `@ExperimentalJCustosApi` until V00.76.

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
        .audience("api.example")                           // any-match aud
        .clockSkew(Duration.ofSeconds(30)))                // exp/nbf leeway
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
