# jCustos on embedded Jetty 12 behind a reverse proxy

Status: 00.87.00 (SC185: Topology B headers) · CWE-614 (Sensitive Cookie Without 'Secure'),
CWE-1004 (Sensitive Cookie Without 'HttpOnly'), CWE-200 (Exposure of Sensitive Information),
CWE-352, CWE-778, CWE-348

This page is the checklist for the common production set-up: the application runs an embedded
Jetty 12 (`jetty-ee11`), a reverse proxy such as Caddy or nginx terminates TLS in front of it, and
the hop from the proxy to Jetty is plain HTTP on loopback. How the client address survives that hop
is described in [reverse-proxy.md](reverse-proxy.md); this page covers the rest: the session cookie,
the server banner, browser-callable Vaadin methods, the request id, the address limit of the login
throttle and the origin guard.

All Jetty method names below were checked against Jetty 12.1.15, the version the build pins.

## 1. Bind the connector to loopback

Only the proxy may reach Jetty. Everything else on this page assumes that a client cannot talk to
the connector directly.

```java
Server server = new Server();
HttpConfiguration http = new HttpConfiguration();
http.setSendServerVersion(false);   // section 3
http.setSendXPoweredBy(false);
ServerConnector connector = new ServerConnector(server, new HttpConnectionFactory(http));
connector.setHost("127.0.0.1");
connector.setPort(8080);
server.addConnector(connector);
```

If the client address is to come from Jetty's `ForwardedRequestCustomizer` (Topology B of
[reverse-proxy.md](reverse-proxy.md)) instead of the jCustos resolver, the customizer also takes the
host, the port, the scheme and `isSecure()` of every request from headers. The proxy must set or
remove all nine of them, or the customizer is narrowed to the two the proxy sets - see "Every header
the customizer reads" and "More robust: switch the headers off at the customizer" there (SC185).

## 2. Session cookie attributes

None of the three security attributes is a Jetty default:

| Attribute | Jetty 12 default | Set it with |
|---|---|---|
| `HttpOnly` | off | `sessionHandler.setHttpOnly(true)` |
| `Secure` | only when the request reached Jetty over TLS (`setSecureRequestOnly(true)`) | `sessionHandler.setSecureCookies(true)` |
| `SameSite` | not sent | `sessionHandler.setSameSite(HttpCookie.SameSite.LAX)` |

The `Secure` row is the trap. `setSecureRequestOnly(true)` marks the cookie secure only when the
connection to Jetty is secure. Behind a proxy that terminates TLS the connection to Jetty is plain
HTTP, so the cookie goes out **without** `Secure`, and a browser sends it over any later plain-HTTP
request to the same host. `setSecureCookies(true)` sets the attribute on every response.

Give the cookie an application-specific name as well. Cookies are stored per host, not per port;
two applications on one host that both use `JSESSIONID` overwrite each other's session without an
error message.

```java
ServletContextHandler context = new ServletContextHandler(ServletContextHandler.SESSIONS);
SessionHandler sessions = context.getSessionHandler();   // org.eclipse.jetty.ee11.servlet
sessions.setSessionCookie("MYAPP_SESSION");
sessions.setHttpOnly(true);
sessions.setSecureCookies(true);
sessions.setSameSite(HttpCookie.SameSite.LAX);           // org.eclipse.jetty.http.HttpCookie
sessions.setSessionTrackingModes(EnumSet.of(SessionTrackingMode.COOKIE)); // jakarta.servlet
```

The last line keeps the session id in the cookie alone (SL116). Without it Jetty 12 tracks the
session by URL as well: a request without a cookie that carries `;jsessionid=<id>` in its path is
bound to that session, `encodeURL(...)` writes the id into generated URLs, and the response then
sets the hardened cookie with the id taken from the URL. The three cookie attributes do not reach
an id in a URL; it ends up in access logs of the proxy and the server, in the browser history and in
`Referer` headers, and a prepared link starts a visitor's first request in a session the sender
knows. The login rotation keeps such an id out of the signed-in session, but not out of what the
application keeps in the session before the login.

A WAR with a `web.xml` sets the same through `<session-config>`: the `<cookie-config>` block and,
after it, `<tracking-mode>COOKIE</tracking-mode>`; every Vaadin demo of this repository does, and
`docs/dx/5-minute-setup-vaadin.md` (section 3) shows both. Verify the result on the public URL:

```
curl -sI https://app.example/ | grep -i set-cookie
# Set-Cookie: MYAPP_SESSION=…; Path=/; Secure; HttpOnly; SameSite=Lax

# an id in the URL must be ignored: take the live id the server has just issued ...
id=$(curl -sI https://app.example/ | sed -n 's/^[Ss]et-[Cc]ookie: MYAPP_SESSION=\([^;]*\).*/\1/p')
# ... and send it in the URL without a cookie: the response must set a different id
curl -sI "https://app.example/;jsessionid=$id" | grep -i set-cookie
# Set-Cookie: MYAPP_SESSION=<an id other than $id>; Path=/; Secure; HttpOnly; SameSite=Lax
```

The second request has to carry an id that belongs to a live session. Jetty adopts a requested id
only when a session with that id exists (`DefaultSessionIdManager.newSessionId`); an invented id
such as `;jsessionid=planted-id` is replaced with a fresh one whether URL tracking is on or not, so
it proves nothing. With URL tracking still on, the response sets `MYAPP_SESSION=$id`, the id from
the URL.

Some browsers discard a `Secure` cookie on `http://localhost`; during local development without
TLS, test against `https://` or accept that the session cookie is dropped.

## 3. No server banner

Jetty announces itself in a `Server` header unless told otherwise:
`HttpConfiguration.setSendServerVersion(false)` (section 1). Caddy adds its own `Server: Caddy`
and passes the upstream's header through; remove both:

```caddyfile
app.example {
    header -Server
    reverse_proxy 127.0.0.1:8080 {
        header_down -Server
    }
}
```

nginx: `server_tokens off;` and `proxy_hide_header Server;`.

The banner is no vulnerability in itself, but it tells an attacker which advisories to try first.

## 4. `@ClientCallable` methods are public endpoints

A Vaadin method annotated with `@ClientCallable` can be called by any script running in the page,
with any arguments, as often as the caller likes, as long as the component is attached. Route
access checks (`@RequiresPermission` or an application's own restriction annotation on the view) do
not run again for such a call.

- Treat every argument as untrusted input: validate type, range and length.
- Call only services that enforce their own authorisation: a `@Secured` wrapper generated by the
  annotation processor, or a method that starts with `JCustosEnforcer.requirePermission(...)` /
  `requireRole(...)`. Never decide on the client's word that an action is allowed.
- Do not expose a `@ClientCallable` on a component that a denied user can still reach.

## 5. Request id for audit correlation (R5)

Audit records and audit lines carry the correlation id of the request (`corr=` in the line). jCustos
takes the `X-Request-ID` header **only** from a peer that the registered `ClientAddressResolver`
trusts (the proxy of section 1 in [reverse-proxy.md](reverse-proxy.md)), only from a single header
line and only in the format `[A-Za-z0-9._:-]{1,128}`. Every other request gets a server-side UUID.
Let the proxy set the header and **replace** whatever the client sent:

```caddyfile
reverse_proxy 127.0.0.1:8080 {
    header_up X-Request-ID {http.request.uuid}
}
```

nginx: `proxy_set_header X-Request-ID $request_id;`. nginx passes the client's `X-Forwarded-For`
on unchanged unless told otherwise, so put the client-address line next to it in every `location`
block that leads to the application (precondition of Topology A in [reverse-proxy.md](reverse-proxy.md)):

```nginx
proxy_set_header X-Request-ID    $request_id;
proxy_set_header X-Forwarded-For $remote_addr;
```

```java
VaadinSecurity.bootstrap()
    .clientAddress(ClientAddressResolver.trustedProxies("127.0.0.1", "::1"))
    // optional, a different header name:
    // .correlationIds(new TrustedPeerCorrelationIdResolver(
    //     ClientAddressResolver.trustedProxies("127.0.0.1", "::1"), "X-Correlation-ID"))
    .install();
```

The proxy then logs the same id in its access log, and one grep finds the request on both sides.
Since 00.87.00 the signed event-bus envelopes of events published during the request carry the same
id as `correlationId` (F24); an event published outside a request, or whose request id is longer
than the bus's field bound, keeps a random one.

Since 00.87.00 (SC087) the scope of a Vaadin request is closed when the servlet request ends, also
when an interceptor refused the request before Vaadin's `requestEnd`.
`VaadinAuditCorrelationRequestListener` does this; `jCustos-vaadin` registers it through a
`ServletContainerInitializer`. An embedded `ServletContextHandler` that does not scan for
initialisers needs it registered by hand, otherwise `audit/correlation-listener-missing` is logged
once:

```java
context.addEventListener(new VaadinAuditCorrelationRequestListener());
```

A REST request served inside a Vaadin request's scope audits under an id of its own and logs
`audit/correlation-scope-foreign` once.

## 6. Address limit of the login throttle (R3)

`LoginAttemptLimits.withAddressLimit(...)` adds a counter per client address to the login policy,
against an attacker who tries a few passwords on many accounts from one address. It is off by
default. Behind a proxy it **requires** the trusted-peer resolver of
[reverse-proxy.md](reverse-proxy.md): without it every client shares the proxy's address, and the
first sprayer locks everybody out.

```java
LoginAttemptLimits limits = LoginAttemptLimits.defaults()
    .withAddressLimit(new LoginAttemptLimits.AddressLimit(
        50, Duration.ofMinutes(15), Duration.ofMinutes(1), Duration.ofHours(1)))
    .withMaxConcurrentCredentialChecks(16);   // credential-check gate, JS-SEC-063
VaadinSecurity.bootstrap()
    .clientAddress(ClientAddressResolver.trustedProxies("127.0.0.1", "::1"))
    .bruteForce(new InMemoryLoginAttemptPolicy(limits, Clock.systemUTC(), auditService))
    .install();
```

The same limits can come from the environment instead. Since 00.85.00 the resolver default -
`VaadinSecurity.bootstrap()` or `RestSecurity.bootstrap()` without `.bruteForce(...)` - and the
no-argument constructors `new InMemoryLoginAttemptPolicy()` and
`new StoreBackedLoginAttemptPolicy(store)` read `security.login.attempts.*` /
`SECURITY_LOGIN_ATTEMPTS_*` themselves, for example
`SECURITY_LOGIN_ATTEMPTS_ADDRESS_THRESHOLD=50` and
`SECURITY_LOGIN_ATTEMPTS_MAX_CONCURRENT_CHECKS=16`. A policy built in code reads them only when
its limits come from the loader; keys and code can also be combined:

```java
LoginAttemptLimits limits = new LoginAttemptConfigurationLoader().loadLimits()
    .withAddressLimit(new LoginAttemptLimits.AddressLimit(
        50, Duration.ofMinutes(15), Duration.ofMinutes(1), Duration.ofHours(1)));
VaadinSecurity.bootstrap()
    .clientAddress(ClientAddressResolver.trustedProxies("127.0.0.1", "::1"))
    .bruteForce(new InMemoryLoginAttemptPolicy(limits, Clock.systemUTC(), auditService))
    .install();
```

When keys are set but the policy passed to `.bruteForce(...)` does not take its limits from them,
the bootstrap reports `bruteforce/config-keys-ignored`.

Choose the threshold with the clients in mind that legitimately share one address: an office
behind one NAT, a mobile carrier's gateway. Only their failed logins count against it: the address
counter takes no reservation for logins in flight, so many users of one NAT address can log in at
the same moment (exit review RF03).

IPv6 clients are counted per prefix, because a host can usually pick a new address within its /64
for every request: the default is 64 bits, `AddressLimit.withIpv6PrefixLength(48)` or
`security.login.attempts.address.ipv6-prefix=48` widens the bucket, `128` counts every address
exactly. Values outside 32 to 128 stop the start wherever the keys are read: the resolver default,
which the DX bootstrap creates during `install()`, the no-argument constructors and
`LoginAttemptConfigurationLoader.loadLimits()` all throw an `IllegalArgumentException` that names
the key. IPv4 addresses, also when written as
IPv4-mapped IPv6 (`::ffff:203.0.113.5`), are always counted exactly.

## 7. Origin guard for cookie-based REST sessions (CSRF)

A REST API whose session rides on a cookie needs protection against cross-site requests; one that
expects a bearer token does not. `RestOriginGuard` refuses a state-changing request whose
`Sec-Fetch-Site` and `Origin` show a foreign origin. It compares against the `Host` header, so the
proxy must pass the public host through (Caddy does by default; nginx needs
`proxy_set_header Host $host;`). With `ForwardedRequestCustomizer` installed, the `Host` header the
guard sees is the one the customizer took from `X-Forwarded-Host` (or the host fixed with
`setForcedHost`), not the one the proxy sent; the proxy must then set that header to the public host
(Topology B in [reverse-proxy.md](reverse-proxy.md), SC185). If the proxy rewrites `Host`, list the
public origin explicitly:

```java
RestSecurity.bootstrap()
    .originGuard(RestOriginGuard.sameOrigin()
        .withAllowedOrigins(Set.of("https://app.example")))
    .install();
```

The allowlist replaces the `Host` comparison; include every credentialed CORS origin as well.
A same-origin guard expects the `Origin` to be `https` (plain `http` only for a loopback host), which
fits the TLS-terminating proxy of this page; the bootstrap reports a credentialed CORS origin the guard
refuses as `rest/credentialed-cors-origin-not-accepted`.
`docs/security/csrf.md` describes what the guard does and does not cover.

## 8. Security response headers

jCustos-vaadin registers the filter `jcustos-security-headers` through its
`ServletContainerInitializer` (SL080, since 00.87.00). An embedded Jetty that builds its
`ServletContextHandler` by hand runs no initialiser from `META-INF/services`; add it there:

```java
context.addServletContainerInitializer(new SecurityHeadersInitializer());
```

`Strict-Transport-Security` is set by the TLS-terminating proxy; the application and the proxy do
not both set `X-Frame-Options` or `Content-Security-Policy` with different values. Details and the
configuration keys: [reverse-proxy.md](reverse-proxy.md), "Security response headers".

## 9. Checklist

- [ ] Connector bound to `127.0.0.1`; the port is not reachable from outside.
- [ ] `Set-Cookie` on the public URL shows the application's own name, `Secure`, `HttpOnly`,
      `SameSite=Lax`.
- [ ] No `Server` header on the public URL (`curl -sI https://app.example/ | grep -i '^server'`
      prints nothing).
- [ ] Trusted proxies registered, and each of them appends to or overwrites `X-Forwarded-For`
      (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`); a forged `X-Forwarded-For` sent
      through the proxy does not appear in audit lines ([reverse-proxy.md](reverse-proxy.md),
      "Verifying a deployment").
- [ ] The proxy sets `X-Request-ID`; audit lines end with `corr=` and the id appears in the proxy
      log.
- [ ] Every `@ClientCallable` validates its arguments and calls only enforced services.
- [ ] Vaadin UI in a merged jar: `META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener`
      in the jar lists `eu.jsentinel.jcustos.authorization.impl.AuthorizationListener`,
      `eu.jsentinel.jcustos.session.vaadin.SessionLifetimeListener`,
      `eu.jsentinel.jcustos.authorization.RetiredSessionIdGuard` and
      `eu.jsentinel.jcustos.ApplicationServiceInitListener` beside the application's own listener
      (merge the service files when shading); the start log shows no
      `vaadin/core-listener-missing` (SC103).
- [ ] Cookie-based REST sessions: origin guard installed; a cross-origin `POST` is answered with
      `403`.
- [ ] Vaadin UI: `curl -sI https://app.example/` shows `Content-Security-Policy: frame-ancestors
      'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
      `Referrer-Policy: no-referrer` and `Strict-Transport-Security`, each exactly once.

## Related

- [reverse-proxy.md](reverse-proxy.md) — client address, trusted peers, `X-Forwarded-For`, and the
  headers Jetty's `ForwardedRequestCustomizer` reads (Topology B).
- [cluster.md](cluster.md) — shared stores when more than one node runs behind the proxy.
- `docs/security/csrf.md` — origin guard.
- `RELEASE-NOTES-00.84.00.md` — R2, R3, R5 and CSRF sections.
