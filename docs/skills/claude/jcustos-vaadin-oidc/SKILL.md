---
name: jcustos-vaadin-oidc
description: Layer-4 follow-up to `jcustos-vaadin` — replaces the local username/password `AuthenticationService` with **OpenID Connect federated login** (SSO) against an external IdP, using the released V00.76–V00.79 identity stack. Wires the OIDC authorization-code + PKCE flow end-to-end in a Vaadin app: a "Login with <IdP>" route that starts the flow (`AuthorizationCodeFlow.startRequest`), an `@Route("oauth2/callback")` view that exchanges the code, validates the ID token (signature/iss/aud/nonce/exp via `DefaultIdTokenValidator` + `HttpJwksClient`), maps the validated claims to a `JCustosSubject` through a one-line **vendor profile** (Keycloak / Entra / Auth0 / Okta / Google / GitHub), binds it into the Vaadin session, and an RP-initiated logout route (`AbstractOidcLogoutView`). Bootstrap is additive via the layer-1 `BootstrapExtension` SPI — `VaadinSecurity.bootstrap().oidc(o -> o.issuer(...).clientId(...).vendor(...))` — so the roles/permissions/views/audit from `jcustos-vaadin` keep working; only the *authentication source* changes from local to federated. Prerequisite: a project that already ran `jcustos-vaadin`. Use PROACTIVELY when the user mentions OIDC, OpenID Connect, SSO, single sign-on, "login with Google / Microsoft / Entra / Azure AD / Keycloak / Auth0 / Okta / GitHub", social login, federated login, identity provider, IdP, `OidcBootstrap`, `.oidc(...)`, `VaadinSecurity.bootstrap().oidc`, `IdTokenValidator`, `OidcDiscoveryClient`, vendor profile, `KeycloakProfile`, `EntraProfile`, authorization-code flow, PKCE, `/oauth2/callback`, "replace my login form with SSO", "delegate auth to Keycloak". Adds dependencies (`jCustos-identity-oidc`, `jCustos-identity-oidc-vaadin`, `jCustos-oauth2`, `jCustos-oauth2-vaadin`, `jCustos-jwt`, one `jCustos-identity-vendor-<idp>` module), ~8 templates (`OidcClients` wiring + `OidcClientAuth` for a confidential or a public client — the client secret is loaded at run time, never asked for or rendered + `OidcBootstrapExtension` + `OidcLoginView` + `OidcCallbackView` + `OidcLoginErrorView` + `OidcLogoutView` + nonce-store helper) and 1 append-safe META-INF/services entry. Does NOT cover DPoP / mTLS / PAR / JAR / JWE-encrypted-ID-tokens / back-channel logout — those are the layer-5 `jcustos-vaadin-oidc-hardening` skill (the V00.79 deep-hardening surface).
metadata:
  jcustos-version: "00.87.00"
---

# jCustos ↦ Vaadin Flow — OpenID Connect federated login (SSO)

This skill turns a `jcustos-vaadin` app's **local** username/password login into
**OIDC federated login** against an external IdP. The user clicks "Login with
&lt;IdP&gt;", is redirected to the provider, comes back to a callback route, and the
app validates the ID token and creates a `JCustosSubject` from the provider's
claims via a one-line **vendor profile**. Everything else from `jcustos-vaadin`
(roles, permissions, `@VisibleFor` / `SecuredUi`, audit + session views) is unchanged
— only the *source of identity* moves from the local `UserDirectory` to the IdP.

It is a **layer-4** skill in the same additive family as `-persistence` (layer-2) and
`-hardening` (layer-3): it contributes to the bootstrap through the layer-1
`BootstrapExtension` SPI and does **not** overwrite `JCustosBootstrapInitListener.java`.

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

1. Confirm the prerequisite: the module already ran `jcustos-vaadin` (there is a
   `…/security/bootstrap/JCustosBootstrapInitListener.java`, a `BootstrapBuilder`,
   a `BootstrapExtension` SPI, and `MyLoginView` + `MainLayout`).
2. Read the brief, extract the slots (below), ask only when >1 is missing.
3. Render the templates from `references/`, merge the POM, append the one services line.
4. Replace (or hide) the local login form with the OIDC login route.
5. Verify with `mvn compile` + a dev run against the IdP.

## The integration at a glance — the OIDC authorization-code + PKCE flow

```
 Browser            Vaadin app (this skill)                 IdP (issuer)
   │                       │                                     │
   │  GET /login           │                                     │
   │──────────────────────▶│ OidcLoginView                       │
   │                       │  flow.startRequest(nonce) ──┐        │
   │                       │  store nonce by stateKey    │        │
   │  302 → authz endpoint ◀──────────────────────────────        │
   │─────────────────────────────────────────────────────────────▶│  user authenticates
   │  302 → /oauth2/callback?code&state ◀──────────────────────────│
   │──────────────────────▶│ OidcCallbackView                     │
   │                       │  flow.handleCallback(code,state) ───▶│  token endpoint (PKCE)
   │                       │  ◀── TokenResponse(idToken, access)  │
   │                       │  validateIdToken(result, validator,   │
   │                       │      iss, aud) → forRequest(state)    │  (sig via JWKS)
   │                       │  claimsMapper.map(idToken,userInfo)   │
   │                       │  subjectStore.setCurrentSubject(subject)           │
   │  302 → /dashboard ◀───│                                       │
```

The framework provides the **primitives**; this skill provides the **orchestration
code** (the callback route + login route + the small wiring class). The DX
`.oidc(...)` builder only **records + validates** config (issuer https, clientId, scopes
must include `openid`, redirect URI https/loopback) — it does **not** create routes or
run flows, and no jCustos module reads what it recorded: the nonce flag, `max_age`,
`acr_values`, the `.vendor(...)` mappers and the post-logout redirect URI take no effect.
Since 00.84.30 `install()` says so with `dx/oidc-recorded-not-wired` — a WARNING, an
**ERROR in STRICT, so a STRICT app does not boot** with `.oidc(...)` — and no longer lists
`bootstrap-oidc` in `JCustosRuntime.services()` (SB41). Everything that takes effect lives in
the generated `OidcClients` (flow, validator, the vendor profile's mappers) and the callback
view. For a STRICT app, do not register `OidcBootstrapExtension` (leave
`wantsOidc()` false); the login works the same without it.

## Relationship to `jcustos-vaadin` (what changes)

| From `jcustos-vaadin` | After this skill |
|---|---|
| `MyAuthenticationService` (checks local `UserDirectory`) | not used for login; OIDC is the auth source. Keep it only if you also want local fallback. |
| `MyLoginView` (username/password form) | replaced by `OidcLoginView` (redirect to IdP) — or keep both and add a "Login with &lt;IdP&gt;" button |
| roles via `MyAuthorizationService` / local roles | roles come from the IdP claims via the **vendor profile**'s mappers, applied in `OidcClients` (`.vendor(...)` on the bootstrap only records it); `MyAuthorizationService` can stay as a fallback / for local-only permissions |
| `VaadinSessionSubjectStore` | unchanged — the OIDC callback binds into the same store |
| audit / sessions / `@VisibleFor` / `SecuredUi` views | unchanged |

## Reading the brief — slots to extract

| Slot | Example | Default if missing |
|---|---|---|
| **IdP vendor** | keycloak / entra / auth0 / okta / google / github | ask (drives the vendor module + `{{VENDOR_PROFILE_EXPR}}`) |
| **Auth0 roles namespace** (auth0 only) | `https://app.example.com/roles` | `https://<host of the redirect URI>/roles`; unique per application of the tenant (SC070) |
| **GitHub host** (github only) | `ghes.corp.example` for GitHub Enterprise Server | none: github.com; ask only if the brief names an Enterprise Server (SC072) |
| **Issuer URL** | `https://login.example.com/realms/app` | ask (no sensible default) |
| **Client ID** | `my-vaadin-rp` | ask |
| **Client type** | `confidential` (server-side Vaadin app, the normal case) or `public` (no secret, PKCE only) | `confidential`; check with the user only if the brief hints at a public client |
| **Redirect URI** | `https://app.example.com/oauth2/callback` | `<app base URL>/oauth2/callback` (must be registered at the IdP) |
| **Post-logout URI** | `https://app.example.com/` | app root `/` |
| **Base package** | `com.acme.bookstore` | from existing `@Route` packages |
| **App prefix** | `bookstore` | last segment of the base package, lower case |
| **Scopes** | `openid profile email` | `openid profile email` |

If >1 slot is missing, ask all in ONE `AskUserQuestion`. Issuer + clientId + vendor
are mandatory — never invent them.

**Never ask for the client secret and never write it into a generated file** (SB36,
CWE-798, CWE-540). A secret in `src/main/java` ends up in the version control, in the
constant pool of every built class file (`javap -v` prints it) and in this conversation.
Ask only for the client type; for a confidential client tell the user where to provide the
secret at run time (see *Providing the client secret at run time* below). If the user
volunteers a secret anyway, do not repeat it, do not render it, and recommend rotating it at
the IdP, since it is now in the chat history.

## Rendering templates

Every file in `references/` ends with `.tmpl`. Substitute then write.

| Token | Replace with |
|---|---|
| `{{BASE_PACKAGE}}` / `{{BASE_PATH}}` | `com.acme.bookstore` / `com/acme/bookstore` |
| `{{VENDOR}}` | `keycloak` / `entra` / `auth0` / `okta` / `google` / `github` |
| `{{VENDOR_PROFILE}}` | `KeycloakProfile` / `EntraProfile` / `Auth0Profile` / `OktaProfile` / `GoogleProfile` / `GitHubProfile` |
| `{{VENDOR_PROFILE_PKG}}` | `eu.jsentinel.jcustos.identity.vendor.<vendor>` |
| `{{VENDOR_PROFILE_EXPR}}` | `{{VENDOR_PROFILE}}.INSTANCE` for keycloak / entra / okta / google and for github.com; for auth0 `Auth0Profile.forNamespace(URI.create("{{AUTH0_ROLES_NAMESPACE}}")).fold(p -> p, reason -> { throw new IllegalStateException(reason); })`; for a GitHub Enterprise Server `GitHubProfile.forHost("{{GITHUB_HOST}}")`. Never `Auth0Profile.INSTANCE` - it reads roles under the namespace every jCustos application shares (SC070) |
| `{{AUTH0_ROLES_NAMESPACE}}` | auth0 only: the roles namespace of this application, an `https` URL it controls, such as `https://app.example.com/roles` |
| `{{GITHUB_HOST}}` | GitHub Enterprise Server only: its host, such as `ghes.corp.example` |
| `{{ISSUER}}` / `{{CLIENT_ID}}` | `https://login.example.com/realms/app` / `my-vaadin-rp` |
| `{{CLIENT_AUTH}}` | `confidential` / `public` — selects which `OidcClientAuth.{{CLIENT_AUTH}}.java.tmpl` is rendered; there is no secret token |
| `{{APP_PREFIX}}` | `bookstore` — prefix of the system property `{{APP_PREFIX}}.oidc.client-secret-file` |
| `{{REDIRECT_URI}}` / `{{POST_LOGOUT_URI}}` | `https://app.example.com/oauth2/callback` / `https://app.example.com/` |
| `{{SCOPES}}` | `"openid", "profile", "email"` (Java vararg list) |

| Template | Target | Kind |
|---|---|---|
| `pom-snippet.xml.tmpl` | merge into `pom.xml` | merge |
| `OidcClients.java.tmpl` | `…/security/oidc/OidcClients.java` (lazy singletons: discovery → metadata, flow, id-token validator, claims mapper, userinfo) | new |
| `OidcClientAuth.confidential.java.tmpl` **or** `OidcClientAuth.public.java.tmpl` (per `{{CLIENT_AUTH}}`, render exactly one) | `…/security/oidc/OidcClientAuth.java` (package-private; confidential: `ClientSecretBasic` with the secret loaded at run time, fail-closed; public: `NoneAuthentication`) | new |
| `OidcBootstrapExtension.java.tmpl` | `…/security/bootstrap/OidcBootstrapExtension.java` (`wantsOidc()=true` + `contributeOidc(o)`) | new |
| `BootstrapExtension.java.tmpl` | `…/security/bootstrap/BootstrapExtension.java` — **replacement**: add `default void contributeOidc(OidcBootstrap o) {}` + `default boolean wantsOidc() { return false; }` to the SPI the `jcustos-vaadin` skill generated | replace |
| `BootstrapBuilder.java.tmpl` | `…/security/bootstrap/BootstrapBuilder.java` — **replacement**: conditionally chain `.oidc(o -> extensions.forEach(e -> e.contributeOidc(o)))` only when `extensions.stream().anyMatch(BootstrapExtension::wantsOidc)` (calling `.oidc(noop)` would fail STRICT for a missing issuer) | replace |
| `OidcLoginView.java.tmpl` | `…/views/OidcLoginView.java` (`@Route("login")` + `@PublicRoute` — starts the flow + redirects) | new (replaces `MyLoginView`) |
| `OidcCallbackView.java.tmpl` | `…/views/OidcCallbackView.java` (`@Route("oauth2/callback")` + `@PublicRoute`, extends `AbstractOAuth2CallbackView` — passes `iss`, rotates the session id) | new |
| `OidcLoginErrorView.java.tmpl` | `…/views/OidcLoginErrorView.java` (`@Route("login-error")` + `@PublicRoute` — the `errorTarget()` of the callback; starts no flow by itself, a button leads back to `OidcLoginView`) | new (since 00.87.00, SL094) |
| `OidcLogoutView.java.tmpl` | `…/views/OidcLogoutView.java` (`@Route("logout")` + `@PublicRoute`, extends `AbstractOidcLogoutView`) | new |
| `services-BootstrapExtension.tmpl` | append `{{BASE_PACKAGE}}.security.bootstrap.OidcBootstrapExtension` to the existing `…bootstrap.BootstrapExtension` services file (append-safe) | append |

**Bootstrap mechanism (precise):** `JCustosBootstrapInitListener.java` is **not**
touched. Instead the two generated bootstrap files are replaced to teach the existing
SPI a new `contributeOidc` channel, then `OidcBootstrapExtension` (registered via
ServiceLoader) supplies the actual `.oidc(...)` config. The `wantsOidc()` guard keeps
projects that don't run this skill unaffected (no `.oidc(...)` call → no STRICT issuer
requirement). This is the same "extend the SPI, ship an extension" shape the
`-persistence` / `-hardening` layers use.

## POM patch — what to merge

Add (idempotent), reusing the existing `<jcustos.version>` property:

```xml
<dependency><groupId>eu.jsentinel</groupId><artifactId>jCustos-jwt</artifactId><version>${jcustos.version}</version></dependency>
<dependency><groupId>eu.jsentinel</groupId><artifactId>jCustos-oauth2</artifactId><version>${jcustos.version}</version></dependency>
<dependency><groupId>eu.jsentinel</groupId><artifactId>jCustos-oauth2-vaadin</artifactId><version>${jcustos.version}</version></dependency>
<dependency><groupId>eu.jsentinel</groupId><artifactId>jCustos-identity-oidc</artifactId><version>${jcustos.version}</version></dependency>
<dependency><groupId>eu.jsentinel</groupId><artifactId>jCustos-identity-oidc-vaadin</artifactId><version>${jcustos.version}</version></dependency>
<dependency><groupId>eu.jsentinel</groupId><artifactId>jCustos-identity-vendor-{{VENDOR}}</artifactId><version>${jcustos.version}</version></dependency>
```

No new annotation-processor paths (the AutoService processor from `jcustos-vaadin` is reused).

## The flow in code (what the templates implement)

1. **Wiring (`OidcClients`)** — built once, lazily, from the issuer:
   - `OidcProviderMetadata md = new HttpOidcDiscoveryClient(http).discover(URI.create(ISSUER)).getOrThrow();`
   - `ClientAuthentication clientAuth = OidcClientAuth.clientAuth();` — evaluated once, before discovery, and shared; exposed as `OidcClients.get().clientAuthentication()`
   - `var tokenClient = new HttpTokenEndpointClient(md.tokenEndpoint(), clientAuth, http);`
   - `var config = new OAuth2ClientConfig(clientAuth, Optional.of(md.authorizationEndpoint()), md.tokenEndpoint(), …, Optional.of(URI.create(REDIRECT_URI)), Set.of(SCOPES), /*pkce*/true, /*rotate*/false, Duration.ofMinutes(5)).withExpectedIssuer(md.issuer(), md.authorizationResponseIssParameterSupported());`
     — binds the authorisation response to its issuer (RFC 9207, JS-SEC-150): a response that
     names another issuer, or none when the issuer announces `iss`, is refused before the
     state is consumed or the token endpoint is called. One redirect URI per IdP.
   - `var flow = new HttpAuthorizationCodeFlow(config, tokenClient, new VaadinSessionStateStore());`
   - `var jwt = new NimbusJwtValidator(AlgorithmProfile.STRICT_MODERN.toAllowList(), new HttpJwksClient(md.jwksUri()), ClaimExpectations…(ISSUER, CLIENT_ID), Instant::now);`
   - `var idTokenValidator = new DefaultIdTokenValidator(jwt);`
   - `var claimsMapper = {{VENDOR_PROFILE_EXPR}}.subjectMapper().orElse(new DefaultClaimsToSubjectMapper(... vendor roles/permissions/tenant mappers ...));`
   - `OidcClientAuth.clientAuth()` = `new ClientSecretBasic(CLIENT_ID, SecretValue.ofChars(secret))` with the secret read at run time from a file or the environment, the intermediate `char[]` zeroed afterwards (confidential) **or** `new NoneAuthentication(CLIENT_ID)` (public; PKCE carries the proof). Never `SecretValue.ofString("…")` with a literal.
2. **Login (`OidcLoginView` @Route("login"))**:
   - `String nonce = randomUrlSafe();`
   - `var req = flow.startRequest(new StartRequestParams(Set.of(), Map.of(), Optional.of(nonce), resumeTarget));`
   - the flow keeps the nonce with the state; the callback gets it back as `CallbackResult.nonce()`
   - to require an authentication context or a recent login, add
     `.withAcrValues("…")` / `.withMaxAge(Duration.ofMinutes(…))` (and `.withPrompt(Prompt.LOGIN)`)
     to the `StartRequestParams` - never as raw `additionalParams`: only the typed parameters are
     recorded with the state and enforced on the ID token (since 00.86.00)
   - `UI.getCurrent().getPage().setLocation(req.redirectTo().toString());`
3. **Callback (`OidcCallbackView` @Route("oauth2/callback"), extends `AbstractOAuth2CallbackView`)**:
   the base view reads `code` / `state` / `error` / `iss` and refuses a response with
   several `iss` values; it calls `flow.handleCallback(new CallbackParams(code, state, error, errDesc, iss))`.
   The view implements `flow()`, `successTarget()` (`"dashboard"`), `errorTarget()`
   (`OidcLoginErrorView.ROUTE`, `"login-error"`; until 00.87.00 `"login"`, see below) and
   `onTokens(CallbackResult result)`:
   - `var idt = validateIdToken(result, idTokenValidator, ISSUER, CLIENT_ID);` — on failure bind
     nothing and return. `validateIdToken` (since 00.86.00) builds the expectations with
     `IdTokenExpectations.forRequest(ISSUER, CLIENT_ID, result)`, which takes the nonce and the
     requested `acr_values`/`max_age` from the state (`IdTokenExpectations.of(...)` checks
     neither). A missing or refused ID token (`oidc/id-token-missing`, `oidc/acr-unsatisfied`,
     `oidc/auth-time-stale`, ...) fails closed: once `onTokens` returns, the base view ends the
     session (`SessionInvalidated` with `IdTokenRefused`) and forwards to `errorTarget()` - even
     if a subject was bound. Since 00.87.00 (SL214) an exception thrown from `onTokens` - such as
     `idt.getOrThrow()` on a refused token - ends the session as well (`OnTokensFailed`)
   - optional UserInfo: `userInfoClient.fetch(result.tokens().accessToken()).toOptional()`
   - `JCustosSubject subject = claimsMapper.map(idt.getOrThrow(), userInfo);`
   - `SubjectStores.subjectStore().setCurrentSubject(subject, JCustosSubject.class);`
   - `validateIdToken` has already handed the validated token to `recordFederatedLogin(...)`
     (call it yourself only when validating without `validateIdToken`) — since 00.85.00 (SB82)
     `@OidcAuthenticated` admits only sessions that carry the facts of an OIDC login (issuer,
     `acr`, `amr`); the base view stores them after the session id has rotated, and a later login, a logout and every
     session teardown remove them. The same facts reach method security (`SecuredProxy`,
     `@Secured`) through `VaadinSessionSubjectStore.currentFederatedLogin()`. Register a
     `SubjectIdResolver`, otherwise the facts are bound to the identity of the subject object
     and no longer match once the store hands out a new instance
   - since 00.86.00 (B3) `@OidcAuthenticated(minimumLevel = ..., maxAge = ...)` rates the
     `acr`/`amr` of the login with the registered `UpstreamAssuranceMapper` (register the
     provider's preset once at start-up:
     `UpstreamAssuranceMappers.use(EntraProfile.INSTANCE.assuranceMapper(issuer).orElseThrow())`);
     without a mapper, and for unknown values, the login counts as `SINGLE_FACTOR`. With an
     assurance store the base view records a `FEDERATED` proof after the facts, rated by the
     same registered mapper (no per-view mapper; combine providers with
     `UpstreamAssuranceMapper.byIssuer(...)`); without `auth_time` that proof is never fresh
   - since 00.86.00 (B4) `validateIdToken`/`recordFederatedLogin` also keep the `iss`/`sub` of
     the token; with `FederatedStepUpGuard.installForEveryUi(service, new FederatedStepUp(flow)
     .forIssuer(issuer))` (in the `VaadinServiceInitListener`) a session that misses
     `minimumLevel`/`maxAge`/`acrValues` is sent back to the provider with `acr_values`,
     `max_age` and `prompt=login`, and the callback returns it to the route. It replaces the facts
     only for the same `iss` and `sub`; another subject ends the session
     (`FederatedStepUpSubjectMismatch`). The requested `acr_values` are enforced: for a provider
     that does not know `urn:jcustos:acr:mfa`/`phr`/`phrh`, pass an `acrForLevel` with its values
     - the registered preset names them: `level -> UpstreamAssuranceMappers.acrOf(issuer, level)`
     (RF17) - or `level -> Optional.empty()`; without it the guard logs
     `step-up/federated-standard-vocabulary` once. A step-up answered after `PENDING_TTL`
     (10 minutes) is refused before `onTokens` and leaves the session as it was. A completed
     step-up is audited as `StepUpSatisfied` (proof `FEDERATED`, paired with the
     `StepUpChallenged`); after an error answer (`access_denied`) no new step-up at the provider
     is begun in the session for `RETRY_INTERVAL` (one minute), so a guarded error target shows
     the step-up route instead of looping back to the provider
   - stash the raw ID token in the session for the logout's `id_token_hint`

   After `onTokens` the base view runs `LoginSessionRotation.afterLogin(...)`: the HTTP
   session id is rotated, the `SessionPolicy` observes the login, the rotation is audited and
   the security-version snapshot taken (JS-SEC-146, CWE-384). Since 00.84.30 it also closes
   every other UI of the session and disconnects the push connections opened under the old id,
   and `RetiredSessionIdGuard` (registered by `jCustos-vaadin` through `META-INF/services`)
   refuses the requests that still carry the old id (SB65). If the id cannot be rotated, or a UI opened before the login cannot be closed, the
   login is undone and the view forwards to `errorTarget()`. A callback that does not extend
   the base view must call `LoginSessionRotation.afterLogin()` itself and pass `iss` into
   `CallbackParams`. Since 00.87.00 the login is also refused when
   `SubjectIdResolver.tenantFor` returns `null` (SC057), and `Outcome.toString()` prints
   session references only (SC058) - but `previousSessionId()`, `currentSessionId()` and the
   ids a `RotationHook` receives are live session credentials: never log them.

   **The error target starts no flow (00.87.00, SL094, CWE-799).** `OidcLoginView` redirects to
   the IdP in its `beforeEnter`. With `errorTarget()` returning `"login"`, every refused
   callback - an IdP that answers `access_denied`, an ID token that keeps failing validation -
   started the next authorization request at once, and the browser looped between the
   application and the IdP. The callback now forwards to `OidcLoginErrorView`, which shows a
   short message and a "Sign in again" button and starts nothing by itself. The refusal is
   audited by the base view (`LoginFailed` with a fixed reason code, since SL183). **Migration
   from an earlier rendering:** render `OidcLoginErrorView.java.tmpl` and change
   `errorTarget()` in the existing `OidcCallbackView` to `return OidcLoginErrorView.ROUTE;`.
4. **Logout (`OidcLogoutView` extends `AbstractOidcLogoutView`)**: `endSessionEndpoint()` from `md.endSessionEndpoint().orElseThrow()`; `logoutRequest()` returns `new LogoutRequest(storedIdToken, Optional.of(POST_LOGOUT_URI), Optional.empty())` (`idTokenHint` is non-null — pass `""` if absent); `initiator()` returns `new RpInitiatedLogoutInitiator(PostLogoutRedirectValidator.allowOnly(URI.create(POST_LOGOUT_URI)))`, the one target the view sends (JS-SEC-089, CWE-601). The override is required: the base class's default initiator has no allowlist and refuses every `post_logout_redirect_uri`, and the view then ends only the local session, sends the browser to `/login` and leaves the IdP session open (CWE-613) — the next "Login with &lt;IdP&gt;" on that browser signs the same user in without a password. The base view ends the local session in every case — subject, token credential and snapshot cleared, `LogoutPerformed` audited, Vaadin session closed, HTTP session invalidated — and, with the allowlisted target, redirects to the provider (JS-SEC-147); no `onBeforeLogout()` override is needed. Navigating to `/logout` alone logs nobody out: every sign-out link or button uses `AbstractOidcLogoutView.logoutLocation(OidcLogoutView.class)`, which carries a single-use token bound to the session; without it the view asks for a confirmation click (CWE-352):
   ```java
   Button signOut = new Button("Sign out",
       click -> UI.getCurrent().navigate(AbstractOidcLogoutView.logoutLocation(OidcLogoutView.class)));
   ```

## Verification checklist

- [ ] `mvn -q compile` is clean.
- [ ] No generated file contains the client secret (`grep -rn` for it in `src/` finds nothing), and a confidential client finds its secret through `{{APP_PREFIX}}.oidc.client-secret-file`, `OIDC_CLIENT_SECRET_FILE` or `OIDC_CLIENT_SECRET` in the run configuration.
- [ ] The IdP has `{{REDIRECT_URI}}` registered as an allowed redirect URI (exact match).
- [ ] Scopes include `openid`.
- [ ] Dev run: clicking "Login with &lt;IdP&gt;" redirects to the IdP; after auth the browser lands on `/oauth2/callback` and then `/dashboard` with the subject's display name visible.
- [ ] Roles from the IdP show up (e.g. an admin-realm-role user sees the admin views) — proves the vendor profile mapped claims → `RoleName`s.
- [ ] The IdP has `{{POST_LOGOUT_URI}}` registered as a post-logout redirect URI (exact match), and `OidcLogoutView` overrides `initiator()` with `PostLogoutRedirectValidator.allowOnly(URI.create(OidcClients.POST_LOGOUT_URI))`.
- [ ] Logout redirects through the IdP `end_session_endpoint` and back to `{{POST_LOGOUT_URI}}`; the session subject is cleared. Landing on `/login` without passing the IdP means the target was refused (the log has a WARN that the end-session redirect could not be computed, and `oidc/logout-redirect-unvalidated` without the override): the IdP session is still open.
- [ ] A tampered/expired ID token is rejected (callback reroutes to login, not a 500).
- [ ] Only when the app uses `@OidcAuthenticated(minimumLevel = ...)` or `maxAge` (00.86.00): the provider's preset is registered once at start-up (`UpstreamAssuranceMappers.use(...)`), the log shows no `step-up/federated-standard-vocabulary` warning for a provider that does not know the jCustos `acr` values, and a session below the level is sent back to the provider and returns to the same route as the same person.

## Pitfalls

### Nonce threading
`startRequest(...)` stores the nonce with the state; `handleCallback(...)` consumes the
state single-use and returns it in `CallbackResult.nonce()` (JS-SEC-059). `validateIdToken`
builds the expectations with `IdTokenExpectations.forRequest(ISSUER, CLIENT_ID, result)` — it takes the
nonce and, since 00.86.00, the requested `acr_values`/`max_age` from the `CallbackResult`;
without it the ID-token `nonce`, `acr` and `auth_time` checks cannot run. No separate nonce
store is needed.

### Public routes outside restricted layouts
Login, callback and logout carry `@PublicRoute` (the bootstrap runs with deny-by-default)
and use no router layout: a restriction on a layout applies to every view in it
(JS-SEC-154).

### Redirect URI must match exactly
The IdP compares `redirect_uri` byte-for-byte. `https://app/oauth2/callback` ≠
`https://app/oauth2/callback/`. Register the exact `{{REDIRECT_URI}}`.

### The post-logout target needs an allowlist
Since 00.84.00 `AbstractOidcLogoutView.initiator()` defaults to an initiator without an
allowlist, which refuses every `post_logout_redirect_uri` (JS-SEC-089). The template's
`initiator()` override names `POST_LOGOUT_URI`; keep it when you edit the view, and add every
further target you send to `allowOnly(...)`. Without it the logout looks successful locally
but never reaches the IdP.

### The logout confirmation is translatable
Without a valid logout token the view shows a confirmation. Since 00.84.20 the defaults of
`confirmationMessage()` and `confirmationButtonText()` look up `jcustos.logout.confirmation.message`
(fallback "Do you want to sign out?") and `jcustos.logout.confirmation.button` (fallback
"Sign out") in the application's `I18NProvider` (constants
`AbstractOidcLogoutView.KEY_CONFIRMATION_MESSAGE` / `KEY_CONFIRMATION_BUTTON`, no parameters).
Put the translations into `vaadin-i18n/translations_<lang>.properties` rather than overriding
the two methods; an override still wins over the translation. The keys of the local
`LoginView` are listed in the `jcustos-vaadin` skill.

### https / loopback only
The DX bootstrap rejects a non-https redirect URI unless it's `localhost`/`127.0.0.1`
(dev). Production must be https.

### Public vs confidential client
A browser SPA / public client has no secret → render `OidcClientAuth.public.java.tmpl`
(`NoneAuthentication(CLIENT_ID)`) and rely on PKCE (`pkceRequired=true`, the default here).
A server-side confidential client — the normal case for a Vaadin app — renders
`OidcClientAuth.confidential.java.tmpl` (`ClientSecretBasic`). **In neither case does the
secret appear in the source code**: a confidential client loads it at run time (next
section). Never ship a secret to a public client, and never render a `ClientSecretBasic` with
an empty secret.

### Providing the client secret at run time
The confidential `OidcClientAuth` reads the secret when `OidcClients` is first built (the
first login), in this order, and refuses to start the login flow when none is usable:

1. **Secret file (recommended):** the path in the system property
   `{{APP_PREFIX}}.oidc.client-secret-file`, else in the environment variable
   `OIDC_CLIENT_SECRET_FILE`. The file must be a regular file (a symbolic link is refused), at
   most 4096 bytes of UTF-8, and on POSIX systems readable by its owner only (`rw-------` or
   `r--------`) and owned by the user the application runs as. One trailing line break is
   removed. For Docker and Kubernetes see *Secret files in containers* below: a Kubernetes
   secret volume cannot be named directly.
   ```bash
   umask 077 && printf '%s' "$SECRET_FROM_THE_IDP" > /run/secrets/oidc-client-secret
   java -D{{APP_PREFIX}}.oidc.client-secret-file=/run/secrets/oidc-client-secret -jar app.jar
   ```
2. **Environment variable `OIDC_CLIENT_SECRET`:** a weaker alternative for container
   platforms without file secrets — the environment of a process is visible to more tools
   than a file readable by its owner only.

Nothing configured, an empty value, or a file that fails a check: `clientAuth()` throws an
`IllegalStateException` that names the property and the variables but never the value. There
is no fallback to an empty secret. Rotating the secret means replacing the file or variable
and restarting; no rebuild.

**Projects generated before 00.84.30** carry the secret as a literal in `OidcClients.java`.
Re-render `OidcClients`, `OidcClientAuth` and `OidcBootstrapExtension`, provide the secret
file or variable in every deployment, **rotate the secret at the IdP** (the old one is in the
Git history and in every built archive), remove the literal from the history (for example with
`git filter-repo`) and withdraw the old artefacts.

### Secret files in containers
**Docker Swarm.** Declare the secret in the long syntax with the `uid` the application runs as
and `mode: 0400`; the file under `/run/secrets` then passes the checks:
```yaml
secrets:
  - source: oidc_client_secret
    target: oidc-client-secret
    uid: "10001"
    mode: 0400
```
and `OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc-client-secret`. (Plain `docker compose` without
Swarm ignores `uid` and `mode` for file-based secrets; write the file yourself with
`umask 077`, as above.)

**Kubernetes.** Do not name a key of a mounted secret volume. Each key is a symbolic link
(`client-secret -> ..data/client-secret`) and is refused as such; the file behind it belongs to
root and carries `defaultMode` (0644 unless set), so in a pod that does not run as root — the
restricted Pod Security Standard demands that — a `subPath` mount or `..data/client-secret` is
refused for its owner as well. Copy the secret in an init container that runs as the
application's user into an owner-only file in an in-memory `emptyDir`:
```yaml
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    runAsGroup: 10001
    fsGroup: 10001            # lets the init container read the secret volume
  volumes:
    - name: oidc-secret
      secret:
        secretName: oidc-client
        defaultMode: 0440
    - name: oidc
      emptyDir:
        medium: Memory        # the secret never reaches the node's disk
    - name: tmp
      emptyDir:
        medium: Memory        # writable java.io.tmpdir for the owner check, see below
  initContainers:
    - name: copy-oidc-secret
      image: busybox:1.36
      command: ["sh", "-c", "umask 077 && rm -rf /oidc/secret && mkdir /oidc/secret && cp /secret/client-secret /oidc/secret/client-secret && chmod 0400 /oidc/secret/client-secret"]
      volumeMounts:
        - { name: oidc-secret, mountPath: /secret, readOnly: true }
        - { name: oidc, mountPath: /oidc }
  containers:
    - name: app
      securityContext:
        readOnlyRootFilesystem: true
      env:
        - { name: OIDC_CLIENT_SECRET_FILE, value: /oidc/secret/client-secret }
      volumeMounts:
        - { name: oidc, mountPath: /oidc, readOnly: true }
        - { name: tmp, mountPath: /tmp }
```
`cp` follows the symbolic link and writes a plain file owned by the application's user, mode
0400, in a directory with mode 0700. Do not mount the secret volume into the application
container. Rotating the secret means restarting the pod, so the init container copies the new
value.

**Precondition: the owner check must find the process user.** It looks up the name in
`user.name` in the user database. An image without a passwd entry for the uid (usual for
distroless and generic images run with `runAsUser: 10001`) makes the JDK report `user.name` as
`?`; the check then creates a short-lived owner-only probe file in `java.io.tmpdir` and compares
the secret file's owner with the probe's owner. With `readOnlyRootFilesystem: true` and no
writable `/tmp` that probe fails, and the correctly copied file is refused as "a file that
cannot be read". So either give the image a passwd entry for the uid, or keep `java.io.tmpdir`
writable — the memory-backed `tmp` volume at `/tmp` above, or `-Djava.io.tmpdir=` pointing to
another writable volume. The check is not relaxed for this case.

The recipe follows from the documented layout of secret volumes and the checks above;
`OidcClientAuthSkillTemplateTest` reproduces the layout and the probe (without a passwd entry,
with and without a writable `java.io.tmpdir`) but has not run on a cluster and cannot make the
secret file belong to root. The pepper key files use the same copy recipe
(`docs/security/credentials/standards/pkcs11-hsm-pepper-key.md`, decision F25).

### Vendor claim differences
Roles live in different claims per IdP (Keycloak `realm_access.roles`, Entra
`wids`/`roles`/`groups`, Auth0 namespaced, Okta `groups`, Google `hd`/`email_verified`,
GitHub via UserInfo only). The vendor profile handles this — `OidcClients` takes its
mappers (`vp.rolesMapper()`, …) — so don't hand-roll a mapper unless the user has custom
claims, in which case replace the profile's mapper in `OidcClients`. A `.rolesMapper(...)`
on the `.oidc(...)` bootstrap is recorded only and changes nothing (SB41).

Auth0 delivers the roles under a namespace claim that an Action writes. Every Action of a
tenant runs for every client unless it checks `event.client.client_id`, so the namespace must
be one of this application, unique per application of the tenant (`Auth0Profile.forNamespace`,
00.87.00, SC070); `Auth0Profile.INSTANCE` with the shared `https://jsentinel.eu/roles` is
deprecated, because two jCustos applications of one tenant would read each other's roles. Tell
the user to write the roles in the Action under the rendered namespace and to filter on
`event.client.client_id`.

GitHub account ids are unique per GitHub instance only. `GitHubProfile.INSTANCE` is for
github.com; each GitHub Enterprise Server gets its own `GitHubProfile.forHost("<host>")`
(00.87.00, SC072), which keys the subject as `github@<host>#<id>`, so equal ids of two instances
never meet in one subject. With more than one GitHub instance render one `OidcClients` per
instance, each with its own profile.

Entra's three sources carry different trust, so `EntraProfile` keeps them in separate
namespaces (00.87.00, ER53): app roles from `roles` stay unqualified, directory roles from
`wids` become `wid:<template-id>`, groups from `groups` become `group:<object-id>`. Generate
`@RequiresRole`/`@SecureRoute` checks for app roles unqualified; when the user authorises by
an Entra group or directory role, use the namespaced name (`group:<object-id>`,
`wid:<template-id>`), never the bare id - a self-created group named like an app role must
not grant it.

### State store is session-scoped and browser-bound
`VaadinSessionStateStore` is per-Vaadin-session and single-use; a login started in one
browser cannot complete in another. That is correct CSRF behaviour. Since 00.87.00 (SL220) the
session alone is not trusted: a sibling subdomain can plant the session cookie of the container.
`VaadinSessionStateStore` therefore also sets the cookie `__Host-JCustosOAuth2State`
(`Secure; HttpOnly; SameSite=Lax; Path=/`, value the SHA-256 of `state`), and
`AbstractOAuth2CallbackView` refuses a callback without exactly one matching cookie
(`oauth2/state-unbound`, audit `oauth2/binding-mismatch`). Consequences for the generated app:
serve it over HTTPS (browsers accept the `Secure` cookie over plain HTTP only on `localhost`);
start the login from a request with an HTTP response (a pure WebSocket push transport cannot set
the cookie); a `StateStore` of your own calls `VaadinCallbackBinding.bind(state, ttl)` after
`startRequest(..)`. Switch the check off only for a binding of your own
(`protected boolean userAgentBindingRequired()` returning `false`).

### Assurance levels and local second factors (00.86.00)

- **No mapper, no level.** Without a registered `UpstreamAssuranceMapper`
  every federated login counts as `SINGLE_FACTOR`, and unknown `acr`/`amr`
  values do too (decision BR-2 a). An `@OidcAuthenticated(minimumLevel =
  MULTI_FACTOR)` is then a step-up for every user. Register the
  provider's preset (`EntraProfile`, `OktaProfile`, `Auth0Profile`,
  `GoogleProfile`, `KeycloakProfile`); Keycloak rates no `acr` by default
  because levels of assurance are realm-specific - pass the realm's
  mapping to `KeycloakProfile.assuranceTable(issuer, Map)`. Several
  providers: `UpstreamAssuranceMapper.byIssuer(Map)`.
- **The presets are conservative.** Entra's `mfa`, `ngcmfa` and `fido`
  count as `MULTI_FACTOR`, never higher; Google rates nothing. A role
  that needs `PHISHING_RESISTANT` or `HARDWARE_BOUND` is reached with a
  local security key on top of the federated login, not through the
  provider's claims.
- **A local second factor on top of the federated login.** With an
  assurance store published (`VaadinAuthenticationAssurance`), the
  callback records a `FEDERATED` proof; a local TOTP code or key proved
  in the same session (step-up dialog of `jCustos-webauthn-vaadin`)
  combines with it: a federated password login plus a local TOTP code
  reaches `MULTI_FACTOR`. Wire the local factor as described in
  `jcustos-vaadin`, "Second factors are opt-in (00.86.00)".
- **`auth_time` is required for freshness.** A provider that sends no
  `auth_time` never satisfies `maxAge` or a step-up's maximum age through
  its federated proof (decision B3-D1); ask the provider to send it
  (`max_age` in the request makes most providers include it).
- **Same person only.** A step-up at the provider that comes back with
  another `sub` ends the session (`FederatedStepUpSubjectMismatch`);
  shared browser profiles meet this first.

## Framework feedback (worth raising, not blocking)
The Vaadin OIDC RP wiring is still fairly low-level: the consumer hand-assembles
discovery + flow + id-token validation + subject binding (the callback base view now
carries the `iss` check and the session rotation, the flow the nonce). A framework-side
**`OidcLoginFlow` orchestrator** (one call: callback → validated `JCustosSubject`) would
shrink this skill's callback template further. Until then this skill carries that
orchestration.

## What this skill deliberately does NOT cover

- **DPoP / mTLS / PAR / JAR / JWE-encrypted ID tokens / back-channel + front-channel
  logout** — the V00.79 deep-hardening surface; a layer-5 `jcustos-vaadin-oidc-hardening`
  skill is the right home.
- **Runtime multi-IdP switching** — one IdP per build here. For a chooser, build one
  `OidcClients` per IdP and one callback route and redirect URI each, every flow with
  `withExpectedIssuer(...)` of its own issuer (a shared redirect URI lets one IdP's response
  be replayed against another — mix-up, RFC 9207).
- **Refresh-token rotation / silent renew** — the ID token establishes the session;
  long-lived sessions + refresh are a separate concern.
- **Local + federated side by side** — supported (keep `MyAuthenticationService` and add
  a "Login with &lt;IdP&gt;" button instead of replacing `MyLoginView`), but the default
  recipe is federated-only for clarity.

## Compact procedural recipe
1. Confirm `jcustos-vaadin` ran (bootstrap SPI + views present).
2. Extract slots (vendor, issuer, clientId, client type confidential/public, redirect URI).
   Ask if >1 missing. Never ask for the client secret.
3. Merge `pom-snippet.xml.tmpl` (oidc + oauth2(+vaadin) + jwt + vendor module).
4. Render `OidcClients`, one `OidcClientAuth` variant (per client type),
   `OidcBootstrapExtension`, `OidcLoginView`, `OidcCallbackView`, `OidcLoginErrorView`,
   `OidcLogoutView`; for a confidential client tell the user where to provide the secret at run time.
5. Append the `OidcBootstrapExtension` line to the `BootstrapExtension` services file.
6. Replace `MyLoginView` with `OidcLoginView` (or add a button) and point the
   `MainLayout` sign-in action at `/login`; the sign-out action navigates to
   `AbstractOidcLogoutView.logoutLocation(OidcLogoutView.class)` — a plain link to `/logout`
   only shows the confirmation button.
7. `mvn compile` + dev-run against the IdP; walk the verification checklist.
