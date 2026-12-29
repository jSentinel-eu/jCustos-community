---
name: jcustos-vaadin-rest-client
description: Hybrid skill — patches the `jcustos-vaadin` output so the Vaadin frontend delegates authentication and authorization to an existing jCustos-secured REST backend (built with the `jcustos-rest` skill). Replaces the local `UserDirectory`-backed `AuthenticationService` with an HTTP-client variant that POSTs `/api/auth/login` and stores the returned Bearer token in the Vaadin session; replaces `AuthorizationService` so role/permission lookups consult `/api/whoami`; the `AdminRolesView` proxies its CRUD to the REST endpoints. Prerequisite: a project that already ran `jcustos-vaadin`. The REST backend URL is the only required slot. Adds NO new persistence (server holds the truth), removes the local `UserDirectory*` and `InMemoryUserDirectory` from the previous output (the Vaadin app no longer keeps users locally). Does NOT cover offline mode, retry policies, refresh-token rotation — those belong on the REST side or in a separate hardening skill.
metadata:
  jcustos-version: "00.87.00"
---

# jCustos Vaadin → REST backend — hybrid

A small additive skill that turns the layer-1 `jcustos-vaadin`
output into a "thin Vaadin frontend" that talks to a `jcustos-rest`
backend. The Vaadin app keeps its UI shell (`MainLayout`,
`PublicHomeView`, `DashboardView`, admin views), but every
authentication / role / user-management call routes through HTTP.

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

## Slots

| Slot | Default |
|---|---|
| `{{REST_BASE_URL}}` | `http://localhost:8081` |

`{{BASE_PACKAGE}}` is the value the `jcustos-vaadin` run used.

**Transport (SL067).** The login sends the password and every later call a bearer token, so
a backend on another host must be reached over `https://`. Plain `http://` is only for a
loopback backend (`localhost`, `127.0.0.0/8`, `[::1]`), which is what the default is. The
rendered `RestBackendClient` checks `{{REST_BASE_URL}}` when the class is loaded and refuses
plain `http` to another host, user information, a query and a fragment. Ask for an
`https://` address whenever the backend does not run on the same machine.

## Templates

| Template | Target | Source |
|---|---|---|
| `RestBackendClient.java.tmpl` | `security/RestBackendClient.java` | NEW |
| `AuthenticationService.java.tmpl` | OVERWRITE existing | NEW |
| `AuthorizationService.java.tmpl` | OVERWRITE existing | NEW |
| `BackendRevokingLogoutService.java.tmpl` | `security/BackendRevokingLogoutService.java` | NEW (SB79) |
| `BackendRevocationInitListener.java.tmpl` | `security/bootstrap/BackendRevocationInitListener.java` | NEW (SB79) |
| `JCustosBootstrapInitListener-logoutService.java.snippet` | PATCH the method `logoutService(...)` of the layer-1 `security/bootstrap/JCustosBootstrapInitListener.java` | SB79 |

Register the session-destroy hook: append one line to
`src/main/resources/META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener`
(keep the existing bootstrap line; the order does not matter):

```
{{BASE_PACKAGE}}.security.bootstrap.BackendRevocationInitListener
```

The listener patch replaces only the body of the method `logoutService(...)` with the
snippet and adds `import {{BASE_PACKAGE}}.security.BackendRevokingLogoutService;`. Nothing
else of the layer-1 listener changes - `.logout(logoutService(authn))` keeps registering
what the method returns, and `MainLayout` keeps finding it through
`JCustosServiceResolver.logoutService()`.

Delete after applying:
- `security/model/InMemoryUserDirectory.java`
- `security/model/UserDirectory.java`
- `security/model/UserDirectoryProvider.java`

## Architecture

```
Vaadin frontend                          REST backend (jcustos-rest)
  MyAuthenticationService    POST /api/auth/login
    → RestBackendClient   ──────────────→ AuthHandler.login
                                            ↓
                          ← {"token":"...","user":"..."}
    → store token in VaadinSession

  MyAuthorizationService     GET /api/whoami (Bearer)
    → RestBackendClient   ──────────────→ AuthHandler.whoami
                          ← {"roles":[...],"permissions":[...]}
```

The `RestBackendClient` is a thin `HttpClient` wrapper. Token lives
in `VaadinSession.getCurrent().setAttribute("jcustos.token", t)`
so every later authz check can include the `Authorization: Bearer`
header.

```
  Sign out (MainLayout)       POST /api/auth/logout (Bearer)
    → BackendRevokingLogoutService ─────→ AuthHandler.logout: token revoked,
        1. RestBackendClient.logout()      session record deleted,
        2. VaadinLogoutService (local)     LogoutPerformed audited

  session timeout / Revoke in /admin/sessions / logout of all sessions
    → session destroyed → BackendRevocationInitListener
        → RestBackendClient.revoke(tokenOf(session)) ──→ AuthHandler.logout
```

## Pitfalls

### Server holds the truth

Once this skill is applied the Vaadin module no longer has any local
users. Pre-seeded admin/admin only works because the REST backend
seeded it. The Vaadin's own `MainLayout` drawer / `SecuredUi`
visibility still works because the role / permission set is fetched
from `/api/whoami` and stored on the subject in the SubjectStore.

### Reading the backend's answers (NB05)

`RestBackendClient.parseFlat` reads the login and `whoami` answers
character by character and skips lists such as `roles`. Until 00.84.30 a
regular expression with a recursive alternation read the strings, and a
value of some 4 000 characters threw `StackOverflowError` in the UI
thread. An answer that is not one JSON object gives an empty map; like
the backend's reader it refuses raw control characters, and the backend's
`Json.encode` writes them escaped. A `\u` escape takes ASCII hex digits
only (RF11, 00.85.00); fullwidth or other Unicode digits make the answer
malformed. In the other direction the login body
escapes quote, backslash and every character below U+0020 as `\u00XX`, so
a password with a tab or a line break reaches the backend's strict reader
as valid JSON instead of a 400 that `login` would count as a failed
attempt. Applications rendered before 00.85.00 take over `parseFlat`, its
reader and `escape` from the template.

### "Could not check" is not "wrong password"

`RestBackendClient.login` returns empty **only** for HTTP 401 (wrong
credentials) and HTTP 400 (missing fields). Every other outcome is no
verdict about the password and throws
`CredentialVerificationUnavailableException`: HTTP 429 (the backend's
rate limit, its lockout or its busy credential-check gate), every 5xx and
other unexpected status, a 200 without a token, a refused connection, a
connect or request timeout, an interrupt (the interrupt flag stays set).
`LoginView` catches exactly that exception, gives the attempt back, counts
nothing and writes no `LoginFailed`.

Never collapse these cases into `Optional.empty()` / `false`, and never
catch the exception in `AuthenticationService` or `MyLoginView` or wrap it
in another exception — `LoginView` counts every other exception as a
failed attempt. Otherwise a throttled or restarting backend locks out users
who typed the right password (SB30, CWE-703/CWE-645). Code copied from an
earlier version of this skill (`if (response.statusCode() != 200) return
Optional.empty();` plus `catch (Exception e)`) has exactly that bug.

`demo-vaadin-rest-client` shows the same split with a sealed result:
`HttpDemoBackendClient.login` returns `LoginResult.Unavailable(retryAfter,
reason)` for every answer without a verdict, and
`RestBackedAuthenticationService` switches over the result and throws
`CredentialVerificationUnavailableException` for it (SB75). A `switch` over
the sealed type, rather than `instanceof Authenticated ... else false`,
keeps a future outcome from ending as a silent `false`.

Let the login view say so: override `reactOnVerificationUnavailable()`
(and `reactOnCredentialCheckDeferred(Duration)`) in `MyLoginView`, which by
default fall back to `reactOnFailedLogin()`:

```java
@Override
protected void reactOnVerificationUnavailable() {
  Notification.show("Sign-in is temporarily unavailable, please try again in a moment.");
}

@Override
protected void reactOnCredentialCheckDeferred(Duration retryAfter) {
  Notification.show("Too many sign-ins right now, please try again in "
      + Math.max(1L, (retryAfter.toMillis() + 999L) / 1000L) + " seconds.");
}
```

### One backend client for all users

Every user of the frontend reaches the backend from the address of the
Vaadin server. Every per-address control of the backend - its login rate
limit (`AuthHandler.LOGIN_RATE_LIMIT`, 60 per minute in
`demo-jcustos-rest`) and, where it runs one, the abuse detection
(`AbuseLimitsPolicy.defaults()` blocks an address for 30 minutes after 120
sign-ins an hour, **successful ones included**) - therefore counts **all**
frontend users together. An anonymous visitor who sprays sign-ins with
changing usernames exhausts it for everyone, and so does ordinary traffic
(SB34, CWE-645). Since the frontend no longer counts a 429 as a wrong
password, this costs availability, not accounts - but for everybody.

A backend-for-frontend therefore needs all three of these:

1. **Forward the client address.** Resolve the browser's address with
   `VaadinClientAddress.current()` *before* the backend call and send it
   as the single value of `X-Forwarded-For`, built fresh - never pass on
   a header the browser sent, and send nothing unless the value is an IP
   literal (parse it without a name lookup, for example with
   `InetAddress.ofLiteral`; `HttpDemoBackendClient.forwardableAddress` in
   `demo-vaadin-rest-client` is such a helper):

   ```java
   String clientAddress = VaadinClientAddress.current().orElse(null);
   HttpRequest.Builder builder = HttpRequest.newBuilder()
       .uri(URI.create(BASE_URL + "/api/auth/login"))
       .header("Content-Type", MediaType.APPLICATION_JSON.mime());
   forwardableAddress(clientAddress).ifPresent(address -> builder.setHeader(
       TrustedProxyClientAddressResolver.X_FORWARDED_FOR, address));
   ```

2. **Let the backend believe it only from the frontend.** Register
   `ClientAddressResolver.trustedProxies("<address of the Vaadin server>")`
   on the backend (`.clientAddress(...)` in its bootstrap). Name that one
   address, never a network: every trusted peer can choose the client
   address. Without it the backend trusts no header, which is safe but
   leaves the shared counter in place. `demo-rest` does this with
   `-Djcustos.demo.rest.trusted-proxies`.
3. **Throttle per address in the frontend as well.** Give the frontend's
   login policy an address counter via `.bruteForce(...)` - a
   `META-INF/services` registration of `InMemoryLoginAttemptPolicy` uses
   the no-argument constructor, which has no address counter:

   ```java
   .bruteForce(new InMemoryLoginAttemptPolicy(
       LoginAttemptLimits.defaults()
           .withAddressLimit(new LoginAttemptLimits.AddressLimit(
               30, Duration.ofMinutes(15), Duration.ofMinutes(1), Duration.ofMinutes(15)))
           .withMaxConcurrentCredentialChecks(8),
       Clock.systemUTC(), null))
   ```

   This counter only **slows** a sprayer down; it does not keep one
   browser below the backend's block threshold. The count restarts after
   every lockout and the lockouts grow from one to 15 minutes, so one
   address still gets about 210 failures an hour through (and 30 in
   15 minutes is already 120 an hour); successful sign-ins are not
   throttled here at all, yet the backend's abuse detection counts them.
   Only step 2 removes the shared counter - step 3 is a brake, not a
   replacement.

   Behind a reverse proxy, register `ClientAddressResolver.trustedProxies(...)`
   on the frontend too; otherwise every browser has the proxy's address
   and this counter locks all of them out together. Each proxy listed
   must append the address it saw to `X-Forwarded-For` or replace the
   header (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`) - see
   `docs/security/deployment/reverse-proxy.md` (SB27, SC117). A proxy that
   passes the browser's header on unchanged lets the browser choose the
   address the frontend counts and forwards to the backend.

If the address cannot be forwarded, exempt the frontend from the backend's
address limits instead, and let the frontend enforce them on its own.
`demo-vaadin-rest-client` shows all three steps (`HttpDemoBackendClient`,
`DemoRestServer`, `DemoPolicyInitListener`).

### Signing out must reach the backend (SB79)

The bearer token is the backend session. The layer-1 `VaadinLogoutService` only clears
what the Vaadin server holds - subject, token credential, Vaadin and HTTP session - and
never contacts the backend. Without the two SB79 pieces the token stays valid at the
backend after the sign-out, after a session timeout and after a revocation under
`/admin/sessions`, until the backend's absolute lifetime ends it (12 hours in the
`jcustos-rest` skill); whoever copied it - from the network between frontend and backend,
a log or a heap dump - keeps the user's rights, and the backend audit never shows a
`LogoutPerformed` (CWE-613).

- `BackendRevokingLogoutService` wraps the local logout service. For
  `LogoutScope.CurrentSession` it calls `RestBackendClient.logout()` **first** - the
  delegate clears the token credential and closes the session, afterwards the token is
  gone - and then the delegate, in a `finally`: a backend that is down or answers an error
  costs a WARN line (never with the token), never the local logout.
- `BackendRevocationInitListener` registers a session-destroy listener that revokes the
  token of every session that still holds one when it ends. It calls
  `RestBackendClient.revoke(token)` with the token read through
  `RestBackendClient.tokenOf(session)`, because `VaadinSession.getCurrent()` may be another
  session or `null` there. After a regular sign-out the attribute is already cleared and
  nothing is sent; a second revocation would be harmless (the backend answers `200` for an
  unknown token).

The revocation runs synchronously with a timeout of five seconds
(`RestBackendClient.LOGOUT_TIMEOUT`), on the sign-out request and under the lock of an
ending session.

**Applications generated with an earlier version of this skill are not corrected
automatically.** Render the two new templates, apply the listener patch, add the services
line and replace `logout()`/`currentToken()` of `RestBackendClient` with the template's
`logout()`, `revoke(String)`, `currentToken()` and `tokenOf(VaadinSession)`.
`demo-jcustos-vaadin-rest-client` is the reference output;
`BackendLogoutRevocationBrowserlessTest` there signs out, revokes in the session
administration, lets a session time out and stops the backend, and checks every time with
a real `GET /api/whoami` that the copied token is refused.

### Test seam

For Vaadin browser-tests, start a backend on an ephemeral loopback port
(an in-process `RestServer` from `demo-jcustos-rest`, or a JDK
`HttpServer` scripted per test) and point the client at it.
`demo-jcustos-vaadin-rest-client` reads the backend address on every call
from the system property `jcustos.demo.backend.url` (then the environment
variable `JCUSTOS_DEMO_BACKEND_URL`, then `http://localhost:8081`) and the
login request timeout from `jcustos.demo.backend.request-timeout`
(ISO-8601, default `PT10S`); `BackendUnavailableLoginBrowserlessTest`
there drives the real login view against 429, 503, a refused connection
and a timeout. The configured address is checked on every call (SL067): `https://`, or
`http://` to a loopback host; plain `http` to another host is refused unless
`jcustos.demo.backend.allow-insecure-http=true` admits it, which is logged as a warning once
per JVM. A test backend on `127.0.0.1` needs no exception.
