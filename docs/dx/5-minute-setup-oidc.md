# 5-Minute Setup — OpenID Connect Relying Party

This guide wires a Vaadin app to an OpenID Connect provider (Keycloak, Microsoft
Entra ID, Auth0, Okta, Google, GitHub) as a relying party, then layers on the
V00.79 hardening features. Everything here is library-only — no Spring Security,
no Jakarta Security.

> REST and standalone adapters follow the same shape via `RestSecurity.bootstrap()`
> / `StandaloneSecurity.bootstrap()`.

## 1. Minimal OIDC login

> **What `.oidc(...)` does today (SB41, 00.84.30).** The `.oidc(...)` and `.oauth2(...)`
> sub-builders **record and validate** a relying-party configuration, nothing more. No adapter
> creates a login or callback route from it, and no jCustos module builds a discovery client,
> a flow or an ID-token validator from it. The nonce flag, `max_age`, `acr_values`, the
> mappers of `.vendor(...)` and the post-logout redirect URI therefore take no effect.
> `install()` says so: it reports `dx/oidc-recorded-not-wired` (and
> `dx/oauth2-recorded-not-wired`) as a WARNING, and as an ERROR in STRICT, so **STRICT refuses
> to boot** with either sub-builder. Neither appears in `JCustosRuntime.services()` any more
> (until 00.84.30 they were listed as `bootstrap-oidc` / `bootstrap-oauth2`).

The login itself is application code: a callback view, a login route and a small wiring
class that builds the flow (see the `jcustos-vaadin-oidc` skill). The building blocks:

| Concern | Type | Module |
|---|---|---|
| Discovery | `HttpOidcDiscoveryClient` | `jCustos-identity-oidc` |
| Authorization code + PKCE (S256, always on) | `HttpAuthorizationCodeFlow` | `jCustos-oauth2` |
| ID-token validation (signature, `iss`, `aud`, `exp`, `nonce`) | `DefaultIdTokenValidator` | `jCustos-identity-oidc` |
| Callback, session-id rotation, RFC 9207 `iss` check | `AbstractOAuth2CallbackView` | `jCustos-oauth2-vaadin` |
| RP-initiated logout | `AbstractOidcLogoutView` | `jCustos-identity-oidc-vaadin` |

Your wiring class generates the nonce and passes it in `StartRequestParams`;
`HttpAuthorizationCodeFlow` sends a `nonce` only when the caller supplies one. Since 00.86.00
`StartRequestParams.withAcrValues(...)`, `withMaxAge(...)` and `withPrompt(...)` send
`acr_values`, `max_age` and `prompt`; the flow records `acr_values` and `max_age` with the state
and returns them in the `CallbackResult`. Build the ID-token expectations in your callback with
`IdTokenExpectations.forRequest(issuer, clientId, result)`: nonce, `acr` and `auth_time` are then
checked against the request that was sent. The callbacks do it for you with
`AbstractOAuth2CallbackView.validateIdToken(...)` (Vaadin) and
`OAuth2CallbackHandler.validatingIdToken(...)` (REST); a missing or refused ID token ends the
Vaadin session and forwards to the error target, and gets `403` over REST. `acr_values`/`max_age`
passed raw in
`additionalParams` are sent but not enforced. The audience (`aud`) check is set on the validator
you build, not by the bootstrap.

Since 00.87.00 both callbacks leave an audit trail (SL183). A refused callback is a
`LoginFailed` with an empty user name, the client address and a fixed reason -
`oauth2/callback-refused`, `oauth2/binding-mismatch`, `oauth2/state-invalid`,
`oauth2/issuer-mismatch`, `oauth2/authorization-denied`, `oauth2/token-endpoint`,
`oauth2/id-token-<code>` and, in the Vaadin view, `oauth2/step-up-expired` and
`oauth2/rotation-failed`; never a value of the request. Refusals are throttled per reason and
client address: one `LoginFailed` a second, the rest counted in one `RateLimitExceeded` with the
scope `oauth2:<reason>`. A completed login is a `LoginSucceeded`. The Vaadin view takes the
account from the subject `onTokens` bound; over REST name it in the sink (or the
`FederatedSession`):

```java
OAuth2CallbackHandler.validatingIdToken(flow, validator, ISSUER, CLIENT_ID,
    new OAuth2CallbackHandler.ValidatedTokenSink() {
      @Override public void accept(CallbackResult result, ValidatedIdToken token, RestRequest request) {
        sessions.signIn(request, accountFor(token));              // your mapping
      }
      @Override public Optional<String> subjectId(RestRequest request) {
        return sessions.accountOf(request);                       // for LoginSucceeded
      }
      @Override public Optional<String> sessionId(RestRequest request) {
        return sessions.idOf(request);                            // reduced to its SessionRef
      }
    });
```

Without an account the login is not audited and `oauth2/login-unaudited` is logged as a WARN, at
most once a minute.

You may keep `.oidc(...)` as a validated record of the configuration in DEVELOPMENT or
PRODUCTION. It checks the following and reports each violation as an ERROR:

```java
// The client secret is never a literal in the source code (SB36, CWE-798): read it at run
// time, here from a file readable by its owner only (for example a mounted container secret).
char[] secret = readOwnerOnlySecretFile(Path.of(System.getProperty("app.oidc.client-secret-file")));
ClientAuthentication clientAuth;
try {
  clientAuth = new ClientSecretBasic("my-rp", SecretValue.ofChars(secret));   // copies the array
} finally {
  Arrays.fill(secret, '\0');
}
JCustosRuntime runtime = VaadinSecurity.bootstrap()
    .mode(JCustosBootstrapMode.PRODUCTION)
    .oidc(o -> o
        .issuer("https://idp.example.com/realms/app")   // https, else oidc/issuer-not-https
        .clientId("my-rp")
        .scope("openid", "profile")                       // "openid" is mandatory
        .clientAuthentication(clientAuth)
        .redirectUri(URI.create("https://app.example.com/oauth2/callback")))
    .install();
// runtime.warnings() contains dx/oidc-recorded-not-wired (WARNING)
```

`readOwnerOnlySecretFile` stands for the checks the `jcustos-vaadin-oidc` skill generates in
`OidcClientAuth`: a regular file, no symbolic link, at most 4096 bytes of UTF-8, on POSIX
`rw-------` and owned by the process user, decoded into a `char[]`, one trailing line break
removed, and an `IllegalStateException` that names the property but never the value when the
file is missing or fails a check. A Docker Swarm secret with the process `uid` and `mode: 0400`
passes these checks; a key of a Kubernetes secret volume does not (a symbolic link to a file
owned by root), so copy it with an init container into an owner-only file in an `emptyDir`, as
described under *Secret files in containers* in the skill's `SKILL.md`. Where the image has no
user database entry for the uid, the owner check creates a probe file in `java.io.tmpdir`; with
a read-only root file system keep `/tmp` writable (a memory-backed `emptyDir`), or the copy is
refused. The environment variable `OIDC_CLIENT_SECRET` is the weaker alternative for platforms
without file secrets. Use `SecretValue.ofChars(...)`, not `ofString(...)`: a `String` cannot be
cleared, and a string literal stays in the class file.

`.oauth2(...)` checks the client id, the token endpoint, every configured endpoint
(`oauth2/endpoint-not-https`; plain `http` only to a loopback host with `-Djcustos.dev=true`,
and then an ERROR in PRODUCTION and STRICT) and the redirect URI.

### Callback and logout views (00.84.00)

- **Callback:** extend `AbstractOAuth2CallbackView` (`jCustos-oauth2-vaadin`). It passes the
  `iss` parameter of the response to the flow and refuses a response that names several
  issuers (RFC 9207, JS-SEC-150), and after your `onTokens(...)` it rotates the session id
  through `LoginSessionRotation.afterLogin(...)` — failing closed when the id cannot be
  rotated (JS-SEC-146, CWE-384). Since 00.84.30 that sequence also closes every other UI of
  the session and disconnects the push connections opened under the old id, and
  `RetiredSessionIdGuard` refuses the requests still carrying the old id (SB65). A callback
  that does not extend the base view must call
  `LoginSessionRotation.afterLogin()` itself and pass `iss` into `CallbackParams`. The ids
  in `LoginSessionRotation.Outcome` and in a `RotationHook` are live session credentials:
  log `outcome.toString()`, which prints `SessionRef` references only (00.87.00, SC058),
  never the accessors.
- **Login facts for `@OidcAuthenticated` (00.85.00, SB82):** in `onTokens(...)`, pass the
  validated ID token to `recordFederatedLogin(validatedIdToken)`. Once the session id has
  rotated, the view keeps issuer, `acr`, `amr` and `auth_time` with the session
  (`VaadinFederatedLogin`), bound to the subject you bound. `@OidcAuthenticated` admits only
  sessions that carry these facts, and its `acrValues` compare against their `acr`; a form
  login, an API key or remember-me is refused. A later login, a logout and every teardown of the
  session remove the facts. A callback that does not extend the base view calls
  `VaadinFederatedLogin.record(FederatedLoginFacts.from(token)...)` after its own
  `LoginSessionRotation.afterLogin()`. REST: answer
  `RestSubjectResolver.resolveFederatedLoginFacts(request)` from the session or token store your
  `TokenSink` filled. Method security (`SecuredProxy`, `@Secured` wrappers): `JCustosEnforcer`
  asks the `SubjectStore` (`currentFederatedLogin()`); the Vaadin store answers with the
  recorded facts, any other store answers empty unless you override that method, and then
  `@OidcAuthenticated` on a method refuses every caller. Register a `SubjectIdResolver`: without
  one the facts are bound to the identity of the subject object and no longer match once the
  store hands out a new instance (for example after the session was deserialised).
- **Assurance level and freshness (00.86.00, B3):** `@OidcAuthenticated(minimumLevel = ...,
  maxAge = ...)` asks for an `AssuranceLevel` (a stronger level meets a weaker requirement) and for
  an `auth_time` at most `maxAge` seconds old; either shortfall is a step-up (`HARDWARE`, `MFA` or
  `STRONG`). The level comes from the `acr`/`amr` of the login as the registered
  `UpstreamAssuranceMapper` rates them. Register one per provider, bound to its issuer:

  ```java
  UpstreamAssuranceMappers.use(
      EntraProfile.INSTANCE.assuranceMapper(issuer).orElseThrow());   // or Keycloak, Okta, Auth0, Google
  ```

  Without a mapper, and for every value the mapper does not know, the login counts as
  `SINGLE_FACTOR` (decision BR-2; unknown values are logged once). `acrValues` keeps its exact
  comparison. With an assurance store (`VaadinAuthenticationAssurance.useStore(...)`), the
  callback view also records a `FEDERATED` proof, and local proofs of the session (a security key,
  a TOTP code) are rated together with the federated login. REST:
  `RestAuthenticationAssurance.recordFederatedLogin(...)` after issuing the session. The view, the
  REST adapter and `@OidcAuthenticated` all rate with the one registered mapper (several providers:
  `UpstreamAssuranceMapper.byIssuer(...)`). A login without `auth_time` is of unknown age: its
  proof is never fresh for a step-up policy, and `maxAge` refuses it. Keycloak:
  `KeycloakProfile.assuranceTable(issuer, loaMapping)` refuses a mapping that rates the
  SSO-session `acr` `"0"` above `SINGLE_FACTOR`.
- **Step-up at the identity provider (00.86.00, B4):** install the guard once per UI, and a
  federated session that misses `minimumLevel`, `maxAge` or `acrValues` is sent back to its
  provider instead of to the step-up route; the callback returns it to the route it was going to:

  ```java
  // in a VaadinServiceInitListener
  FederatedStepUpGuard.installForEveryUi(event.getSource(),
      new FederatedStepUp(flow).forIssuer(issuer));            // optional third argument: acrForLevel
  ```

  The request carries `acr_values` (the annotation's `acrValues`, otherwise the `acr` of the
  required level and the stronger ones - by default `urn:jcustos:acr:mfa`, `phr`, `phrh`),
  `max_age` for `maxAge`, and `prompt=login` for freshness. The callback must validate with
  `validateIdToken(...)` (or call `recordFederatedLogin(...)`): it replaces the facts only when the
  new ID token names the same `iss` **and** `sub`; any other subject ends the session (audit
  `FederatedStepUpSubjectMismatch`, reason `FederatedStepUpSubjectMismatch`). The requested
  `acr_values` are enforced, so for a provider that does not know the default values pass an
  `acrForLevel` with its own values - the registered preset names them:
  `level -> UpstreamAssuranceMappers.acrOf(issuer, level)` - or `level -> Optional.empty()`,
  which sends only `prompt=login` and `max_age` (without the third argument the guard logs
  `step-up/federated-standard-vocabulary` once as a warning). A step-up answered after
  `FederatedStepUp.PENDING_TTL` (10 minutes) is refused and leaves the session as it was. A
  step-up that returns for the same subject is audited as `StepUpSatisfied` (proof `FEDERATED`,
  the route and method of the `StepUpChallenged`, the reference of the rotated session). When the
  provider answers with an error (`access_denied` after the user cancelled), no new step-up at the
  provider is begun in the session for `FederatedStepUp.RETRY_INTERVAL` (one minute): an error
  target that itself requires the level leads to the step-up route instead of back to the
  provider. REST: the `401` names the request for the client in the vocabulary of the provider
  the session came from, as the registered mapper names it (RF17) - with the Okta preset
  `WWW-Authenticate: StepUp method="MFA", acr_values="urn:okta:loa:2fa:any phr phrh"`, for an
  issuer without a mapping `StepUp method="MFA", prompt="login"` (a table of your own names its
  values with `UpstreamAssuranceTable.Builder.acrForLevel(level, value)`) - and a
  callback built with `OAuth2CallbackHandler.validatingStepUp(..., federatedSession, sink)` refuses
  (`403`) and ends a session whose step-up came back for another subject; a step-up for the same
  subject is audited as `StepUpSatisfied` when `federatedSession.subjectId(request)` names the
  account.
- **Issuer binding for hand-built flows:**
  `config.withExpectedIssuer(metadata.issuer(), metadata.authorizationResponseIssParameterSupported())`
  on the `OAuth2ClientConfig`; one redirect URI per IdP.
- **Logout:** extend `AbstractOidcLogoutView`; it ends the local session in every case and
  redirects to the provider (JS-SEC-147) — provided the `post_logout_redirect_uri` your
  `logoutRequest()` sends is allowlisted. Override `initiator()` with the target registered
  at the provider:

  ```java
  @Override
  protected LogoutInitiator initiator() {
    return new RpInitiatedLogoutInitiator(
        PostLogoutRedirectValidator.allowOnly(URI.create("https://app.example.com/")));
  }
  ```

  The default initiator has no allowlist and refuses every target (JS-SEC-089, CWE-601):
  the view then ends only the local session and sends the browser to the login route, and
  the provider's session stays open. A `logoutRequest()` without a
  `post_logout_redirect_uri` needs no override; the provider then shows its own page.
  Navigating to the route alone logs nobody out — link to it with
  `AbstractOidcLogoutView.logoutLocation(MyLogoutView.class)`, which carries a single-use
  token bound to the session. No `onBeforeLogout()` override is needed to clear the subject.
- **Deny-by-default:** login, callback and logout views carry `@PublicRoute` and live
  outside any restricted router layout (JS-SEC-154).

## 2. Vendor profiles (one line per IdP)

A `VendorProfile` bundles the IdP-specific claim mappers (roles, groups, tenant)
so you don't write each by hand. Add the vendor module and hand the profile's mappers to the
code that turns the validated ID-token claims into a subject:

```java
VendorProfile entra = EntraProfile.INSTANCE;          // roles/wids/groups → roles, tid → tenant
ClaimsToRolesMapper roles = entra.rolesMapper().orElseThrow();
ClaimsToTenantMapper tenant = entra.tenantMapper().orElseThrow();
Set<RoleName> granted = roles.mapRoles(validatedIdToken, Optional.empty());
```

The Entra profile keeps its three role sources apart (ER53, CWE-269): app roles from `roles`
stay unqualified (`admin`), directory roles from `wids` become `wid:<template-id>` and group
memberships from `groups` become `group:<object-id>` (`EntraProfile.RolesMapper.DIRECTORY_ROLE_PREFIX`,
`GROUP_PREFIX`). A group that happens to be called `admin` therefore does not satisfy
`@RequiresRole("admin")`; to authorise by group, name the namespaced role, for example
`@RequiresRole("group:6f1e2a3b-...")`.

`.oidc(o -> o.vendor(EntraProfile.INSTANCE))` only **records** the profile (SB41): no shipped
flow applies its mappers, and the bootstrap reports `dx/oidc-recorded-not-wired`.

| IdP | Module | Profile |
|---|---|---|
| Keycloak | `jCustos-identity-vendor-keycloak` | `KeycloakProfile.INSTANCE` |
| Entra ID | `jCustos-identity-vendor-entra` | `EntraProfile.INSTANCE` |
| Auth0 | `jCustos-identity-vendor-auth0` | `Auth0Profile.forNamespace(URI.create("https://<your-app>/roles"))` |
| Okta | `jCustos-identity-vendor-okta` | `OktaProfile.INSTANCE` |
| Google | `jCustos-identity-vendor-google` | `GoogleProfile.INSTANCE` |
| GitHub | `jCustos-identity-vendor-github` | github.com: `GitHubProfile.INSTANCE`; GitHub Enterprise Server: `GitHubProfile.forHost("ghes.example")`, one per host |

**Auth0: a namespace of your own** (since 00.87.00, SC070). An Auth0 Action writes the roles
under a namespace claim, and every Action of a tenant runs for every client unless it checks
`event.client.client_id`. Use a namespace URL your application controls, unique per
application of the tenant, and filter on `event.client.client_id` in the Action.
`Auth0Profile.forNamespace` refuses the shared `https://jsentinel.eu/roles`, hosts under
`auth0.com`, `webtask.io` or `webtask.run` and anything that is not an absolute `https` URL;
`Auth0Profile.INSTANCE` is deprecated - two jCustos applications of one tenant would read each
other's roles under it.

**GitHub: one profile per instance** (since 00.87.00, SC072). GitHub account ids are unique per
instance only; every Enterprise Server numbers its accounts from 1. `GitHubProfile.INSTANCE`
keys the subject as `github#<id>` and is for github.com; `GitHubProfile.forHost(host)` keys it
as `github@<host>#<id>`, so equal ids of two instances never share a subject, its roles or its
data. A placeholder id token passed to the mapper either carries no `iss` or the instance's
own.

Vendor mappers trust **signed** ID-token claims only (never an unverified UserInfo `sub`).

## 3. Hardening (V00.79)

All of the following are opt-in and composable. They are wired with direct API
today (the fluent one-liners are staged); each primitive is independently usable.

### DPoP — sender-constrained tokens (RFC 9449)

```java
JtiStore jtis = new InMemoryJtiStore();                       // replay store (B3)
DpopProofValidator dpop = new NimbusDpopProofValidator(Set.of("RS256", "ES256"), jtis, Instant::now);
// outbound: new DpopProofGenerator().generate(signingJwk, "POST", uri, Optional.of(accessToken));
```

A resource server validates a proof against the key the access token is bound to:
`DpopValidationRequest.boundTo(proof, method, uri, accessToken, expectedJkt)` with the
token's `cnf.jkt` as `expectedJkt` (JS-SEC-148). A proof signed with another key fails with
`KeyBindingMismatch` before its `jti` is recorded; the four-argument `boundTo(...)` is
deprecated and fails closed. Proofs above 100 kB (`JoseLimits`) and `jti` values above 128
characters are rejected; `InMemoryJtiStore` keeps the SHA-256 of a `jti`, never the value.
`uri` must be absolute — the scheme, host, port and path the client used, behind a reverse
proxy the outer URI, not `HttpExchange#getRequestURI()`; a relative URI fails with
`HtuMismatch` before the `jti` is recorded. Both sides of the `htu` comparison are normalised
(lower-case scheme and host, default port dropped, query and fragment removed, raw path kept).
Host names with an underscore, such as Docker Compose service names, are supported and keep
host and port; up to 00.84.x they collapsed to `https:///path`, so a proof for one such server
was accepted at another (SB83). `DpopProofGenerator.generate(...)` throws
`IllegalArgumentException` for a relative, host-less, user-info or non-http(s) URI.

### Replay stores (RFC 9449 §11 / OIDC BCL)

`InMemoryJtiStore` (single-use `jti`, soonest-to-expire eviction) and
`InMemoryNonceStore` back DPoP-proof and nonce single-use. Swap a shared
(JDBC/Redis) implementation of `JtiStore` / `NonceStore` for multi-node.

### Back-/Front-Channel Logout (OIDC BCL/FCL 1.0)

```java
SessionRegistry sessions = new InMemorySessionRegistry();
var receiver = new BackChannelLogoutReceiver(
    new DefaultLogoutTokenValidator(jwtValidator, ISSUER, CLIENT_ID, jtis), sessions);   // behind backchannel_logout_uri
// the validator checks iss, aud, exp/iat and the replay window itself (JS-SEC-087);
// the constructors without ISSUER and CLIENT_ID are deprecated and reject every token
// receiver.receive(logoutToken) → Accepted(200) / Rejected(400); never dereferences a token URL (no SSRF)
```

Since 00.87.00 the receiver audits every token (SL183): each session an accepted token ends is a
`SessionInvalidated` with the reason `BackChannelLogout`; a refused token is an `AccessDenied` on
the route `oidc/backchannel-logout` with the validator's code, throttled like the refused
callbacks (scope `oidc:backchannel-logout-rejected`).

Register each login after the session id has rotated, with `tryRegister`, and end the sessions it
names (since 00.87.00, SC074):

```java
sessions.tryRegister(ISSUER, subject, sid, sessionId).fold(
    registration -> {
      registration.displacedSessionId().ifPresent(this::endSession);  // the subject's oldest session
      return null;
    },
    refusal -> {
      endSession(sessionId);  // oidc/session-registry-capacity-exceeded: the login does not complete
      return null;
    });
```

A registry entry is what lets an IdP-initiated logout reach the session, so
`InMemorySessionRegistry` never forgets another subject's session to make room. It holds at most
`CapacityBound.DEFAULT_MAX_ENTRIES` (100 000) sessions and at most
`InMemorySessionRegistry.DEFAULT_MAX_SESSIONS_PER_SUBJECT` (64) of one subject
(`new InMemorySessionRegistry(maxSessions, maxSessionsPerSubject)` sets both). A subject at its
own bound gives up its oldest session, which `tryRegister` reports; a full registry refuses the new
session, `tryRegister` returns the refusal and `register` throws an `IllegalStateException`. Each
case logs a WARN line at most once a minute, `oidc/session-registry-subject-capacity-exceeded` and
`oidc/session-registry-capacity-exceeded`, with the bound and a count but no session id or subject.
Until 00.87.00 the registry silently forgot the session registered first, whatever its subject.

**Unregister every session when it ends.** An entry leaves the registry only through
`terminate(...)` (an IdP-initiated logout) or `unregister(sessionId)`; the registry has no
expiry of its own. Call `unregister(sessionId)` wherever a session ends - local logout, idle or
absolute timeout, invalidation after a displacement - or the registry fills with sessions that
no longer exist. Once it is full, **every new login is refused** until the application restarts.
A Vaadin application wires `VaadinSessionRegistryCleanup` (the starter does so); a servlet
application without Vaadin uses an `HttpSessionListener`; a REST service with its own session
store calls `unregister` from the code that deletes or expires a session there:

```java
// servlet container, registered in web.xml or with ServletContext.addListener(...)
public final class SessionRegistryCleanup implements HttpSessionListener {
  @Override
  public void sessionDestroyed(HttpSessionEvent event) {
    sessions.unregister(event.getSession().getId());   // also runs on timeout
  }
}
```

The bound fails closed by design: a full registry refuses the new session instead of making an
existing one unreachable for logout, so the cost is availability. With the defaults, about
1 563 accounts that each hold 64 sessions fill the registry and lock out every further login.
Size `maxSessions` above the peak of concurrent sessions, lower `maxSessionsPerSubject` when many
accounts may sign in from many devices, and alert on the WARN line
`oidc/session-registry-capacity-exceeded`.

Prefer the back channel. `FrontChannelLogoutEndpoint` handles the front-channel variant, but
that request carries no token and is not authenticated: the `iss` comparison only discards
requests for another OP, and anybody who knows a `sid` can end the matching session.

### Encrypted ID tokens — JWE (RFC 7516)

Some IdPs (e.g. Entra Conditional Access) deliver `JWE(JWS(payload))`. Wrap the
validator; the allow-list rejects `RSA1_5`/`dir` downgrades:

```java
JwtValidator idTokenValidator = new JweUnwrappingJwtValidator(
    innerValidator, new NimbusJweDecoder(JweAlgorithmAllowList.defaults()), decryptionKey);
```

### mTLS client-auth (RFC 8705)

See [`mtls-setup.md`](../security/credentials/standards/mtls-setup.md):

```java
// client key + trust anchors (null = JVM default) + TLS 1.3 only (since 00.87.00)
HttpClient http = MutualTls.httpClient(new MutualTlsClientConfig(keyStore, pw, "client"), null);
```

`HttpClient.newBuilder().sslContext(MutualTls.sslContext(...)).build()` alone negotiates
TLS 1.2 with a peer that offers nothing newer; `MutualTls.httpClient(...)` pins TLS 1.3.

### PAR + JAR (RFC 9126 / RFC 9101)

```java
var par = new HttpPushedAuthorizationRequestClient(parEndpoint, clientAuth, http);
String requestUri = par.push(authParams).getOrThrow().requestUri();
URI redirect = HttpPushedAuthorizationRequestClient.authorizationRedirect(authzEndpoint, clientId, requestUri);

String requestObject = new AuthorizationRequestSigner(new NimbusJwtSigner(), signingKey, clientId)
    .sign(authParams, issuer);    // RFC 9101 signed request object
```

Since 00.87.00 the request object carries `iat`, `nbf`, `exp` (60 seconds after signing by
default; the five-argument constructor takes a `Clock` and a lifetime of at most 10 minutes) and
a random `jti`, and its header is `typ: oauth-authz-req+jwt` (RFC 9101 §10.8). Parameters named
`iss`, `aud`, `exp`, `nbf`, `iat`, `jti` or `sub` are refused, as is a `client_id` other than the
configured one, and so are `request` and `request_uri`, which a request object must not contain
(RFC 9101 §4). Prefer PAR (`request_uri`) to sending the object by value through the browser,
where it ends up in histories and access logs; and unless the authorisation server checks the
`typ` header, do not sign request objects with the key of your `private_key_jwt` client
authentication.

## 4. FIPS

For a FIPS deployment, select `AlgorithmProfile.FIPS_140_3` on the validators,
`JweAlgorithmAllowList.fips()` for JWE, RSA-2048+/P-256 keys for DPoP/JAR, and
TLS 1.3 for every endpoint. TLS 1.3 is not the JDK default: hand jCustos only clients that
pin it — `MutualTls.httpClient(...)` for mutual TLS, `Tls13HttpClients.newClient()` for
discovery, UserInfo, token, PAR and the propagation strategies. With `FIPS_140_3` the
bootstrap pins the JWKS client itself (since 00.87.00). Full matrix:
[`fips-profile.md`](../security/credentials/standards/fips-profile.md).

## 5. STRICT mode

`JCustosBootstrapMode.STRICT` turns missing critical wiring into a startup
exception instead of a warning (e.g. `jwt/jwe-without-decryption-key`,
`oauth2/mtls-keystore-empty`, `oauth2/par-without-endpoint`). Run STRICT in CI to
catch misconfiguration before production. A STRICT bootstrap must not call `.oidc(...)` or
`.oauth2(...)`: both end in `dx/oidc-recorded-not-wired` / `dx/oauth2-recorded-not-wired`
(SB41), because a STRICT boot must not certify a configuration no flow reads. PRODUCTION
reports ERROR findings in `JCustosRuntime.warnings()` and the log but does not refuse to boot.
