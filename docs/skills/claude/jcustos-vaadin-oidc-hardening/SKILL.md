---
name: jcustos-vaadin-oidc-hardening
description: Layer-5 follow-up to `jcustos-vaadin-oidc` — adds the V00.79 deep-hardening surface to an OIDC Vaadin relying party: **JWE-encrypted ID tokens** (decrypt `JWE(JWS)` ID tokens, e.g. Entra Conditional Access, via `JweUnwrappingJwtValidator` + allow-list), **mTLS client-auth** to the token endpoint (RFC 8705, `MutualTls.httpClient` from a client KeyStore, pinned to TLS 1.3), **OIDC Back-Channel Logout 1.0** (an OP-to-RP `logout_token` endpoint that terminates the right Vaadin sessions out-of-band, via `BackChannelLogoutReceiver` + a `SessionRegistry` that captures each login's `WrappedSession`), and **DPoP** sender-constrained access tokens (RFC 9449, `DpopProofGenerator`) for outbound resource-server calls. Each feature is independently opt-in. Prerequisite: a project that already ran `jcustos-vaadin-oidc`. Use PROACTIVELY when the user mentions DPoP, sender-constrained tokens, mTLS, mutual TLS, client certificate auth, encrypted ID token, JWE, `JweUnwrappingJwtValidator`, back-channel logout, `backchannel_logout`, `logout_token`, single-logout, SLO, "log the user out when they sign out elsewhere", session termination from the IdP, `BackChannelLogoutReceiver`, `SessionRegistry`, PAR, pushed authorization request, JAR, signed request object, "FAPI", "harden my OIDC login", "production OIDC security". Adds dependencies (`jCustos-dpop` for DPoP; mTLS/JWE/back-channel reuse `jCustos-oauth2`/`jCustos-jwt`/`jCustos-identity-oidc` already on the classpath) and ~6 templates (an `OidcClients` replacement wiring JWE + mTLS, a `VaadinBackChannelSessionRegistry`, a `BackChannelLogoutHandler` request handler + its init listener, an `OidcCallbackView` replacement that registers the session, an opt-in `DpopResourceClient`). **PAR (RFC 9126) + JAR (RFC 9101) are documented, not templated** — the primitives exist but the stable `AuthorizationCodeFlow.startRequest` does not yet wire them (it owns PKCE/state), so a clean login integration needs a PAR-aware flow (framework gap, see §Framework feedback). Does NOT cover the OIDC login flow itself — that is `jcustos-vaadin-oidc`.
metadata:
  jcustos-version: "00.87.00"
---

# jCustos ↦ Vaadin Flow — OIDC deep hardening (DPoP / mTLS / JWE / Back-Channel Logout)

This skill hardens the OIDC login produced by `jcustos-vaadin-oidc` with the V00.79
security surface. Every feature is **independently opt-in** — pick what the deployment
needs; none is required for a working login.

| Feature | RFC | What it adds | Risk/effort |
|---|---|---|---|
| **JWE ID tokens** | 7516 | decrypt `JWE(JWS(payload))` ID tokens before validation | low — 1 wrap in `OidcClients` |
| **mTLS token-endpoint auth** | 8705 | present a client cert to the OP token endpoint | low — `SSLContext` on the `HttpClient` |
| **Back-Channel Logout** | OIDC BCL 1.0 | OP tells the RP to kill a user's sessions (single-logout) | **high** — endpoint + session registry |
| **DPoP** | 9449 | sender-constrained access tokens for resource-server calls | medium — opt-in outbound helper |
| **PAR / JAR** | 9126 / 9101 | push / sign the authorization request | documented only (framework gap) |

## Step 0 — check the skill against the project (SB35)

Do this before anything else, and stop when it fails:

1. `metadata.jcustos-version` in the frontmatter of this file names the
   jCustos release this skill is written for.
2. Determine the jCustos version of the target project: the
   `jcustos.version` property, else the version of its `eu.jsentinel`
   dependencies or of `jCustos-bom`. A project that does not use jCustos
   yet counts with the version it is about to receive. Compare the
   numbers and ignore a `-SNAPSHOT` suffix.
3. **The project is newer than the skill: stop.** This copy of the skill
   is out of date and renders patterns that later releases have fixed.
   Ask the user to replace the installed skill directories first, with
   `scripts/install-skills.sh` from a jCustos-community checkout at the
   project's release tag, and to confirm with
   `scripts/install-skills.sh --check`.
4. **The project is older than the skill: stop and ask** whether to raise
   the project's jCustos version first; the templates may use API that
   the older release lacks.
5. When this file is read from an installed skill directory (not from
   `docs/skills/claude/` of a jCustos checkout) and the directory holds
   no `.jcustos-skill-stamp`, the copy was not installed with
   `scripts/install-skills.sh` and nothing tells whether it has drifted.
   Say so and recommend reinstalling before rendering.

## How to use this skill

1. Confirm the prerequisite: `jcustos-vaadin-oidc` already ran (there is a
   `…/security/oidc/OidcClients.java`, `…/views/OidcCallbackView.java`, etc.).
2. Ask which hardening features the deployment needs (multi-select — see slots).
3. Render only the templates for the chosen features; merge the POM additions.
4. `mvn compile` + verify per the checklist for each enabled feature.

## Reading the brief — slots

| Slot | Needed for | Example / default |
|---|---|---|
| **Which features** | all | multi-select: JWE / mTLS / back-channel-logout / DPoP |
| **JWE decryption key** | JWE | a `PrivateKey` from the app KeyStore (alias) — the RP's registered encryption key |
| **mTLS KeyStore** | mTLS | PKCS#12 path + password + alias (the client cert registered at the OP) |
| **Back-channel path** | BCL | `/backchannel-logout` (must be registered at the OP as `backchannel_logout_uri`) |
| **Resource server origin** | DPoP | `https://api.example.com` (where DPoP-bound access tokens are presented) |
| **Algorithm profile** | JWE/DPoP | `defaults()` (RSA-OAEP-256 + A128/A256GCM) or `fips()` (RSA-OAEP-256 + A256GCM) |

## Feature 1 — JWE-encrypted ID tokens (RFC 7516)

Some IdPs deliver `id_token` as `JWE(JWS(payload))` (e.g. Entra Conditional Access).
Wrap the existing ID-token JwtValidator in `OidcClients`:

```java
// in OidcClients, when JWE is enabled:
JweDecoder decoder = new NimbusJweDecoder(JweAlgorithmAllowList.defaults()); // or .fips()
JwtValidator idJwt = new JweUnwrappingJwtValidator(baseJwtValidator, decoder, DECRYPTION_KEY);
this.idTokenValidator = new DefaultIdTokenValidator(idJwt);
```

The allow-list is enforced **before** decryption (rejects `RSA1_5`/`dir` downgrades and
`zip`-bombs); a 3-segment plain JWS passes straight through, so this is safe to enable
even if the IdP usually sends unencrypted tokens. `DECRYPTION_KEY` is the RP's private
key whose public half is registered at the OP for ID-token encryption.

## Feature 2 — mTLS client-auth to the token endpoint (RFC 8705)

Build the `OidcClients` `HttpClient` with a client certificate. mTLS is **not** a
`ClientAuthentication` variant — it's TLS-layer:

```java
// since 00.87.00: client key + trust anchors (null = JVM default) + TLS 1.3 pinned
HttpClient http = MutualTls.httpClient(new MutualTlsClientConfig(keyStore, password, alias), null);
```

Do not build the client from `MutualTls.sslContext(...)` alone: a bare `SSLContext` still
negotiates TLS 1.2 with a peer that offers nothing newer. If you build it yourself, add
`.sslParameters(MutualTls.tls13Parameters())`. For the FIPS profile every other client
(discovery, UserInfo, PAR) comes from `Tls13HttpClients.newClient()`.

Use that `http` for discovery + the token-endpoint client. If the OP publishes
`mtls_endpoint_aliases`, remap the token endpoint via
`MutualTls.endpointAlias(aliases, "token_endpoint", fallback)` (https-enforced).

## Feature 3 — OIDC Back-Channel Logout 1.0 (the meaty one)

The OP POSTs a signed `logout_token` to a fixed RP URL when the user logs out
elsewhere; the RP must terminate that user's sessions. Three pieces:

1. **`VaadinBackChannelSessionRegistry implements SessionRegistry`** — a static
   registry mapping `(issuer, sid)` → the user's `WrappedSession`, captured at login.
   `terminate(...)` ends each session through `VaadinSessionRevocation.terminate(SessionId.of(ref), null)`
   (since 00.87.00, SL094): under the session's lock the subject, the version snapshot and a
   bound token credential are cleared, `SessionInvalidated` is audited, the Vaadin session is
   closed and the HTTP session invalidated. A session the `SessionLifetimeListener` does not
   track is invalidated directly, and a failure is logged with its exception class - no silent
   `catch (RuntimeException ignored)` any more. The receiver adds `SessionInvalidated` with the
   reason `BackChannelLogout` for every ended session.

   **Cleanup and bound (SL093, CWE-401, CWE-770, since 00.87.00).** A session that ends on its
   own leaves the registry: `BackChannelLogoutInitListener` registers the library's
   `VaadinSessionRegistryCleanup` over `VaadinBackChannelSessionRegistry.instance()` as a
   session-destroy listener. The registration happens in `OidcCallbackView.onSessionRotated(...)`
   (see "Session registration" below), so the entry carries the id that survives the login and is
   the id the session is destroyed with; registered from `onTokens(...)` it would carry the id from
   before the rotation (JS-SEC-146), and the cleanup would never find it. The live sessions and the
   key index share one lock and hold the same entries. Until 00.87.00 this skill promised a cleanup on session destroy that no template wired, and the
   live sessions sat in an unbounded map for the lifetime of the JVM. **Migration:** a project
   rendered before 00.87.00 re-renders both templates and moves its `register(...)` call from
   `onTokens(...)` to `onSessionRotated(...)`.

   **Capacity (SC074, CWE-613, since 00.87.00).** The key index registers through
   `InMemorySessionRegistry.tryRegister(...)`, which never forgets the session of another
   subject: a registry entry is what lets a logout at the IdP reach the session. When one subject
   holds `InMemorySessionRegistry.DEFAULT_MAX_SESSIONS_PER_SUBJECT` (64) sessions, its oldest
   session is displaced and the registry ends it. When the registry is full
   (`CapacityBound.DEFAULT_MAX_ENTRIES` sessions), the new session is refused: the registry
   invalidates it and `register(...)` returns the refusal (`oidc/session-registry-capacity-exceeded`),
   so the login does not complete. Both cases log a throttled WARN line with their code
   (`oidc/session-registry-capacity-exceeded`, `oidc/session-registry-subject-capacity-exceeded`).
   Until 00.87.00 the session registered first was dropped, whatever its subject, and stayed valid
   but unreachable for every IdP-initiated logout. **Migration:** re-render the template; the
   static `register(...)` now returns `Result<SessionRegistration, SessionRegistryRefusal>`.

   **Migration from an earlier rendering (00.87.00, SL094):** a project that rendered this
   template before 00.87.00 replaces the body of `terminate(...)` with the one in
   `VaadinBackChannelSessionRegistry.java.tmpl`. Until then a back-channel logout invalidated
   the HTTP session without clearing the subject under the session lock, audited nothing and
   swallowed every failure.
2. **`BackChannelLogoutHandler implements RequestHandler`** — intercepts
   `POST {{BACKCHANNEL_PATH}}`, reads the `logout_token` form param, runs
   `BackChannelLogoutReceiver(new DefaultLogoutTokenValidator(logoutJwtValidator, ISSUER, CLIENT_ID, jtiStore), registry).receive(token)`,
   writes `200` for `Accepted`, `400` for `Rejected` (§2.7). It dereferences **no** URL
   from the token (no SSRF).
3. **`BackChannelLogoutInitListener implements VaadinServiceInitListener`** — registers
   the handler via `event.getSource().addRequestHandler(...)`; also registered for the
   subject store / session capture.

`OidcCallbackView` is replaced to **register the session at login**: after binding the
subject, capture `VaadinSession.getCurrent().getSession()` (the `WrappedSession`) and the
ID-token `sid` claim into the registry. The callback still extends
`AbstractOAuth2CallbackView`, which rotates the session id after `onTokens(...)`; the
rotation keeps the `WrappedSession` object, so the registered handle stays valid.

The validator checks `iss`, `aud`, `exp`/`iat` and the replay window itself (JS-SEC-087) and
needs the expected issuer and client id in its constructor; the constructors without them
are deprecated and reject every token - back-channel logout then stops working.

Security properties: the `logout_token` is fully validated (signature via JWKS, `iss`,
`aud`, the `events` back-channel-logout member, `sub`/`sid`, **`nonce` must be absent**,
`jti` single-use via `InMemoryJtiStore`) before any session is touched.

## Feature 4 — DPoP for outbound resource-server calls (RFC 9449)

If the Vaadin app calls a resource server with the access token, DPoP binds the token to
a key so a stolen token is useless without the key. Opt-in `DpopResourceClient`:

```java
String proof = new DpopProofGenerator().generate(dpopKey, "GET", resourceUri, Optional.of(accessToken));
HttpRequest req = HttpRequest.newBuilder(resourceUri)
    .header("Authorization", "DPoP " + accessToken)
    .header("DPoP", proof)
    .GET().build();
```

On the resource-server side (a server you control) the proof is validated against the
key the token is bound to: `DpopValidationRequest.boundTo(proof, method, uri, accessToken,
expectedJkt)`, where `expectedJkt` is the access token's `cnf.jkt` (JS-SEC-148). A proof
signed with any other key fails with `KeyBindingMismatch` before its `jti` is recorded.
The four-argument `boundTo(...)` without the thumbprint is deprecated and fails closed —
before 00.84.00 it checked `ath` only, so a thief of the token could sign a proof with a
key of his own. Proofs above 100 kB and `jti` values above 128 characters are rejected.
`uri` is the absolute URI the client used (scheme, host, port, path) — behind a reverse
proxy the outer URI, not `HttpExchange#getRequestURI()`; a relative URI fails with
`HtuMismatch`. Since 00.85.00 (SB83) host names with an underscore (Docker Compose service
names) keep host and port in the `htu` comparison; `generate(...)` throws
`IllegalArgumentException` for a relative, host-less, user-info or non-http(s) URI.

> The access token must itself be DPoP-bound (`cnf.jkt`) by the OP — which requires
> sending a DPoP proof to the **token endpoint**. The stable `HttpTokenEndpointClient` /
> `AuthorizationCodeFlow` do **not** attach a token-endpoint DPoP proof yet (framework
> gap). So this feature is useful today for **presenting** DPoP at a resource server you
> also control; full OP-issued DPoP binding is a V00.80 item.

## Feature 5 — PAR + JAR (documented, not templated)

The primitives exist (`HttpPushedAuthorizationRequestClient`, `AuthorizationRequestSigner`)
but the stable `AuthorizationCodeFlow.startRequest` **owns PKCE + state + nonce** and does
not call them. Re-implementing the login redirect through PAR/JAR would mean
re-implementing PKCE/state outside the flow — fragile. So this skill **documents** the
building blocks and the limitation rather than ship a broken parallel flow. Adopt PAR/JAR
when a PAR-aware `AuthorizationCodeFlow` lands (see Framework feedback). The
hand-assembly, if a team insists:

```java
var par = new HttpPushedAuthorizationRequestClient(
    parEndpoint, OidcClients.get().clientAuthentication(), http);   // secret loaded at run time, never a literal
String requestUri = par.push(authParams).getOrThrow().requestUri();   // authParams incl. code_challenge you manage
URI redirect = HttpPushedAuthorizationRequestClient.authorizationRedirect(authzEndpoint, CLIENT_ID, requestUri);
```

A request object from `AuthorizationRequestSigner` (since 00.87.00) expires 60 seconds after
signing (configurable up to 10 minutes), carries a random `jti` and the header
`typ: oauth-authz-req+jwt`; it refuses the reserved claims `iss`, `aud`, `exp`, `nbf`, `iat`,
`jti` and `sub` and the parameters `request` and `request_uri` (RFC 9101 §4). Push it through PAR rather than sending it by value.

## Templates

**Templated (new files):**

| Template | Target | Feature |
|---|---|---|
| `pom-snippet.xml.tmpl` | `pom.xml` (adds `jCustos-dpop` only when DPoP enabled) | DPoP |
| `VaadinBackChannelSessionRegistry.java.tmpl` | `…/security/oidc/VaadinBackChannelSessionRegistry.java` | BCL |
| `BackChannelLogoutHandler.java.tmpl` | `…/security/oidc/BackChannelLogoutHandler.java` | BCL |
| `BackChannelLogoutInitListener.java.tmpl` | `…/security/oidc/BackChannelLogoutInitListener.java` | BCL |
| `DpopResourceClient.java.tmpl` | `…/security/oidc/DpopResourceClient.java` | DPoP |
| `services-VaadinServiceInitListener.tmpl` | append `…BackChannelLogoutInitListener` | BCL |

**Documented manual edits (not templated — too small + would duplicate the
`jcustos-vaadin-oidc` files; same convention as `jcustos-vaadin-hardening`'s
version-store edit):**

- **JWE / mTLS** → the 2–4 line edits to `OidcClients` shown in §Feature 1 / §Feature 2
  (wrap the validator; build the `HttpClient` with the mTLS `SSLContext`). The
  back-channel handler needs `OidcClients` to also expose a **logout-token JwtValidator**
  (same JWKS, `iss`, `aud = CLIENT_ID`, `exp` not required) + the shared
  `InMemoryJtiStore` — add two getters.
- **Session registration** → in `OidcCallbackView`, keep the validated token after
  `setCurrentSubject(...)` in `onTokens(...)` (a field `private ValidatedIdToken loggedIn;`,
  `loggedIn = idToken.getOrThrow();`) and register it once the base view has rotated the session
  id (SL093):
  ```java
  @Override
  protected void onSessionRotated(String previousSessionId, String currentSessionId) {
    if (loggedIn != null) {
      boolean registered = VaadinBackChannelSessionRegistry.register(OidcClients.ISSUER,
          loggedIn.subject().orElse(""), loggedIn.jwt().claim("sid", String.class),
          VaadinSession.getCurrent().getSession()).isSuccess();
      loggedIn = null;
      if (!registered) {
        // SC074: the registry is full and has invalidated the session - the login does not complete
        throw new IllegalStateException("oidc/session-registry-capacity-exceeded");
      }
    }
  }
  ```
  Do not register in `onTokens(...)`: it runs before the rotation, and the entry would be keyed
  by an id the session no longer carries.

Substitution tokens reuse `jcustos-vaadin-oidc`'s set plus: `{{BACKCHANNEL_PATH}}`
(`/backchannel-logout`), `{{RESOURCE_ORIGIN}}`. Render only the templates for the chosen
features.

## Verification checklist (per enabled feature)

- **JWE**: a real `JWE(JWS)` ID token validates; a non-allow-listed `enc`/`alg` is
  rejected; a plain JWS still logs in.
- **mTLS**: the token request presents the client cert (the OP accepts it); without the
  cert the OP rejects. TLS 1.3 pinned.
- **Back-Channel Logout**: a valid `logout_token` POST → `200` and the user's open Vaadin
  session is invalidated on its next request; a forged / `nonce`-bearing / replayed token
  → `400`, no session touched.
- **Back-Channel Logout cleanup (SL093)**: after a sign-out or a session timeout the session
  is no longer in `VaadinBackChannelSessionRegistry` (session-destroy removes the entry);
  `BackChannelLogoutInitListener` contains `addSessionDestroyListener(new VaadinSessionRegistryCleanup(...))`.
- **DPoP**: the resource server accepts `Authorization: DPoP <token>` + a valid `DPoP`
  proof header; a missing/invalid proof is rejected.
- **Login CSRF (always, since 00.87.00, SL220)**: the login response sets
  `__Host-JCustosOAuth2State` (`Secure; HttpOnly; SameSite=Lax; Path=/`, no `Domain`); a
  callback without it, with two of them or with the cookie of another `state` lands on the error
  target with `oauth2/state-unbound`. A replacement `OidcCallbackView` keeps
  `userAgentBindingRequired()` at its default `true`.
- **Security response headers (always, since 00.87.00, SL080)**: the login view and the callback
  answer with `Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer` (filter
  `jcustos-security-headers` of jCustos-vaadin); no `jcustos.security-headers.*` parameter
  switches one off. `no-referrer` also keeps the `code` and `state` of the callback URL out of the
  `Referer` of the next request.

## Framework feedback (raise — not blocking)
This skill surfaces three integration gaps worth closing in the framework:
1. **No Vaadin Back-Channel-Logout adapter.** The endpoint + `WrappedSession`-based
   `SessionRegistry` + handler are non-trivial and re-templated per app. A
   `jCustos-identity-oidc-vaadin` `BackChannelLogoutRequestHandler` +
   `VaadinSessionRegistry` would remove ~120 lines from this skill.
2. **PAR / JAR not wired into `AuthorizationCodeFlow`.** `startRequest` owns PKCE/state,
   so PAR/JAR can't be layered without re-implementing them. A PAR/JAR-aware flow (or a
   `startRequest` overload accepting a `PushedAuthorizationRequestClient` +
   `AuthorizationRequestSigner`) is needed for a clean login integration.
3. **DPoP not wired into the token endpoint.** `HttpTokenEndpointClient` can't attach a
   token-endpoint DPoP proof, so OP-issued DPoP-bound access tokens aren't obtainable via
   the flow. A `DpopProofGenerator` hook on the token client would close it.

(Plus the `OidcLoginFlow` orchestrator noted in `jcustos-vaadin-oidc`.)

## What this skill deliberately does NOT cover
- The OIDC login flow itself — `jcustos-vaadin-oidc` (prerequisite).
- Front-Channel Logout (`FrontChannelLogoutEndpoint` exists; the back-channel variant is
  the robust default and is what this skill templates). The front-channel request is not
  authenticated: the `iss` check only discards requests for another OP, and anybody who
  knows a `sid` can end that session.
- A live resource-server example for DPoP — the helper is provided; the server side is
  out of scope.
- PAR/JAR end-to-end (documented, pending the framework gap).

## Compact recipe
1. Confirm `jcustos-vaadin-oidc` ran. Ask which features (multi-select).
2. **JWE / mTLS** (if chosen): apply the documented `OidcClients` edits (§Feature 1/2) +
   add the `logoutJwtValidator()` / `jtiStore()` getters. **Back-channel** (if chosen):
   render `VaadinBackChannelSessionRegistry` + `BackChannelLogoutHandler` +
   `BackChannelLogoutInitListener`, append the service line, and add the one-line session
   registration to `OidcCallbackView`. **DPoP** (if chosen): render `DpopResourceClient`.
3. Merge POM (`jCustos-dpop` only when DPoP enabled).
4. `mvn compile`; walk the per-feature verification checklist.
