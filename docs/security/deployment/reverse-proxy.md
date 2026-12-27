# Running jCustos behind a reverse proxy

Status: 00.84.30 · JS-SEC-061, JS-SEC-113, SB27 · CWE-348 (Use of Less Trusted Source)

Behind a reverse proxy the connection peer the application sees is the proxy,
not the client. Everything jCustos keys on the client address — brute-force
throttling (`LoginAttemptContext.clientAddress`), abuse detection, login rate
limits in the demos and the `clientAddress` field of audit lines — therefore
depends on how the client address is recovered. Done wrong, an Internet client
chooses its own address and with it the throttle bucket of any other user.

## What the framework does since 00.84.00

Every adapter resolves the client address through the `ClientAddressResolver`
SPI (`eu.jsentinel.jcustos.net`) instead of calling `getRemoteAddr()` itself:

| Adapter | Entry point | Feeds |
|---|---|---|
| Vaadin | `VaadinClientAddress.current()` (used by `LoginView`) | `SessionContext.clientAddress`, the login-attempt policy `LoginView` runs (JS-SEC-124) |
| REST | `RestClientAddress.resolve(request)`, `RestAccessContextFactory` attribute `clientAddress` | authorisation context, audit route |
| Standalone (CLI) | — | no network, no client address; a standalone server that knows its peer passes it to `StandaloneLoginFlow.login(credentials, username, clientAddress)`, which feeds the login-attempt policy and its address counter |

The default resolver, `DefaultClientAddressResolver`, returns the connection
peer and consults **no** header. That is correct when clients connect directly,
and it is the safe choice when the topology is unknown: behind a proxy all
clients collapse into the proxy's bucket, but nobody can pick another bucket.

`TrustedProxyClientAddressResolver` honours `X-Forwarded-For` **only** when the
connection peer is one of the configured trusted proxies (addresses or CIDR
ranges, IPv4 and IPv6). It reads the header from the right, skips entries that
are themselves trusted proxies and returns the first address outside the trusted
set — the address the proxy appended. Whatever a client sent in its own
`X-Forwarded-For` sits further left and is never reached, **provided every
trusted proxy appends to or overwrites the header** (see Topology A). The
resolver cannot tell a header a trusted proxy wrote from one it merely passed
on: a trusted proxy that forwards the client's `X-Forwarded-For` unchanged lets
the client choose its address. RFC 7239 `Forwarded`,
`X-Real-IP`, `X-Client-IP` and similar headers are ignored regardless of the
peer. An untrusted peer, or a proxy that appended something that is not an IP
literal, yields the peer address and a single `WARN` per resolver instance.

## Choosing a topology

Two set-ups are supported. Pick exactly one; combining them double-translates
the address.

### Topology A — jCustos resolver with trusted peers (recommended)

The servlet container keeps reporting the proxy as the peer; jCustos recovers
the client from `X-Forwarded-For` because it knows which peers to trust.

DX bootstrap (Vaadin, REST or both):

```java
VaadinSecurity.bootstrap()
    .clientAddress(ClientAddressResolver.trustedProxies("127.0.0.1", "::1"))
    // ...
    .install();
```

Without the DX builder, register the resolver programmatically or through
`META-INF/services/eu.jsentinel.jcustos.net.ClientAddressResolver`:

```java
JCustosServiceResolver.setClientAddressResolver(
    ClientAddressResolver.trustedProxies("10.0.0.0/8"));
```

**Write every entry in canonical notation (since 00.87.00, SL060).** IPv4 is four
decimal parts without leading zeros: `172.16.0.0/12`, `192.168.0.0/16`,
`10.0.0.0/8` - not the short forms `172.16/12`, `192.168/16` or `10/8` that pf,
`ip` or Apache accept. No port, a prefix length of at least 1 and no bit set
beyond the prefix (`10.0.0.7/8` is refused; write `10.0.0.0/8` for the range or
`10.0.0.7` for the host). Any other entry throws `IllegalArgumentException` when
the resolver is built, so the application does not start. Until 00.87.00 a short
form was read without an error as another, public range - `172.16/12` as
`172.0.0.0/12` - host bits were dropped and `/0` trusted every peer. The
resolver's `toString()` lists the ranges in force; log it at start-up rather
than the configured texts.

**Precondition: every trusted proxy must append the peer it saw to
`X-Forwarded-For` or overwrite the header.** A header that a trusted proxy
passes on unchanged is chosen by the client: the resolver reads the rightmost
entry, which is then the client's own value, and it has no way to detect this.
Check each proxy before you list it in `trustedProxies(...)`:

- **Caddy** — `reverse_proxy` sets or appends the peer it saw by default (since
  Caddy 2.5 it discards a client's own value unless that client is in Caddy's
  `trusted_proxies`); nothing to add.
- **nginx** — `proxy_pass` on its own passes the client's request headers on
  unchanged; by default it redefines only `Host` and `Connection`. The variable
  `$proxy_add_x_forwarded_for` takes effect only through an explicit
  `proxy_set_header` line. Without one, the client chooses its address.

  ```nginx
  location / {
      proxy_pass http://127.0.0.1:8080;
      # outermost proxy: replace whatever the client sent
      proxy_set_header X-Forwarded-For $remote_addr;
      # inner proxy of a chain whose upstream hops are trusted:
      # proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
  }
  ```

  `$proxy_add_x_forwarded_for` is also sufficient at the outermost proxy as far
  as the jCustos resolver is concerned (the client's value stays on the left and
  is never reached); `$remote_addr` is the stricter choice, because the client's
  value then does not reach any other reader of the header either. This remark
  applies to Topology A only: Jetty's `ForwardedRequestCustomizer` (Topology B)
  reads the leftmost entry, so there the outermost proxy must replace the
  header. The
  directive must be in effect in **every** `location` block that leads to the
  application: a `proxy_set_header` in a `location` block discards all
  `proxy_set_header` lines inherited from the `server` level, so repeat the
  line there.
- **HAProxy** — needs one line of configuration; see the next section.
- **Any other proxy** (cloud load balancer, Kubernetes ingress, CDN) — find out
  whether it appends to or replaces `X-Forwarded-For` before you trust it; if in
  doubt, configure it to replace the header.

If several proxies are chained, list all of them (or their range) — the resolver
walks the chain from the right — and make sure each one appends or overwrites.

### Several `X-Forwarded-For` lines (HAProxy `option forwardfor`)

HTTP allows a header to arrive on more than one line. HAProxy's
`option forwardfor` does not merge: it **adds its own `X-Forwarded-For` line
after** whatever the client sent. A client that sends

```
X-Forwarded-For: 10.66.66.66
```

reaches the application as

```
X-Forwarded-For: 10.66.66.66
X-Forwarded-For: 203.0.113.50
```

The resolver is only correct when it sees **both** lines: read from the right,
the proxy's entry `203.0.113.50` wins and the client's line is never reached.
An adapter that hands on only the first line turns this upside down — the
forged value becomes the client address, with everything that hangs on it:
throttle buckets, audit lines and `ipAllowList` policies (JS-SEC-113).

What jCustos does since 00.84.00:

- The Vaadin adapter always read every line (`getHeaders(name)`).
- The REST adapter resolves through `RestRequest.headerValues(name)`, which
  returns one entry per header line. `RestRequest.headers()` stays
  single-valued; its contract now says that repeated list headers are joined
  with `", "` (RFC 9110 §5.3) and that a repeated `Authorization`, `X-Api-Key`
  or `Cookie` is rejected with `400`. `RestHeaderLines` (`jCustos-rest`)
  implements both for an adapter.

What the integration has to check:

- **Your `RestRequest` adapter.** If it is built from a multi-valued header
  structure (JDK `HttpExchange`, servlet request), it must not reduce a header
  to `values.get(0)`. Either override `headerValues(name)` to return all lines,
  or build `headers()` with `RestHeaderLines.joined(lines)` — the default
  `headerValues` then sees the joined value. Adapters written against a release
  before 00.84.00, including copies of the demo `Router`, keep the first line
  and are affected.
- **The proxy, as an immediate and independent measure.** Let HAProxy replace
  the header instead of adding to it, so that a client-supplied value never
  reaches the application at all:

  ```haproxy
  # instead of: option forwardfor
  http-request set-header X-Forwarded-For %[src]
  ```

  This is the recommended HAProxy configuration whatever the adapter does. If
  HAProxy sits behind another trusted proxy whose chain must be preserved,
  delete the client's lines at the outermost proxy and use `option forwardfor`
  only on the inner ones.

### Topology B — Jetty `ForwardedRequestCustomizer` with stripped headers

Jetty rewrites `getRemoteAddr()` itself when `ForwardedRequestCustomizer` is
installed on the connector. jCustos then sees the translated address through
the default resolver and nothing needs configuring on the jCustos side — but
the proxy needs more care than in Topology A.

**Precondition: the outermost proxy must replace `X-Forwarded-For`; appending
is not enough.** Jetty 12's customizer takes the **leftmost** entry of the
header (`getLeftMost(...)` in `ForwardedRequestCustomizer.handleForwardedFor`),
and of several header lines it keeps the first. Whatever a client sent therefore
wins unless the outermost proxy discards it. `getRemoteAddr()` then returns the
address the client chose, and the default resolver hands it on as the throttle,
lockout, audit and `ipAllowList` address. Inner proxies of a chain may append,
because the leftmost entry is then the one the outermost proxy wrote.

- **Caddy** — replaces the header by default (it discards a client's own value
  unless that client is in Caddy's `trusted_proxies`); nothing to add, as long
  as `trusted_proxies` lists only proxies that replace the header themselves.
- **nginx** — neither a bare `proxy_pass` (the client's header passes on
  unchanged) nor `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`
  (the client's value stays leftmost) is safe here. Set the header to the peer
  in **every** `location` block that leads to the application (a
  `proxy_set_header` in a `location` block discards those inherited from the
  `server` level), and strip the other headers the customizer reads (see below):

  ```nginx
  location / {
      proxy_pass http://127.0.0.1:8080;
      proxy_set_header X-Forwarded-For $remote_addr;
      # an empty value removes the header
      proxy_set_header Forwarded          "";
      proxy_set_header X-Proxied-Https    "";
      proxy_set_header X-Forwarded-Server "";
      proxy_set_header X-Forwarded-Port   "";
  }
  ```
- **HAProxy** — `option forwardfor` adds a second line after the client's, and
  Jetty keeps the first; use `http-request set-header X-Forwarded-For %[src]`
  instead.
- **Any other proxy** — make sure it replaces, not appends to, the header.

The customizer honours more than `X-Forwarded-For`: RFC 7239 `Forwarded`,
`X-Forwarded-Server`, `X-Forwarded-Port` and `X-Proxied-Https` are evaluated
too, and a proxy that does not rewrite those lets the client forge them. The
proxy **must** therefore strip them (the nginx lines are in the fragment
above). Caddy fragment for the reverse-proxy block:

```caddyfile
reverse_proxy 127.0.0.1:8080 {
    header_up -Forwarded
    header_up -X-Proxied-Https
    header_up -X-Forwarded-Server
    header_up -X-Forwarded-Port
}
```

Also restrict the customizer to the proxy with its forwarded-header trust
settings where the Jetty version offers them, and make sure the connector is
not reachable from anywhere but the proxy (bind to loopback).

### What not to do

- Do not install the Jetty customizer **and** configure trusted peers: the
  customizer already replaced the peer with the client, so the resolver would
  treat the client as an untrusted peer and log a warning on every start.
- Do not trust `0.0.0.0/0` or `::/0`. That accepts `X-Forwarded-For` from every
  client and reintroduces the forgery the SPI exists to prevent.
- Do not read `X-Real-IP` or `Forwarded` in application code. If a deployment
  only provides those, configure the proxy to emit `X-Forwarded-For` as well.

## Security response headers

Since 00.87.00 jCustos-vaadin sets the security response headers of a Vaadin application itself
(SL080, CWE-1021, CWE-693): its `ServletContainerInitializer` registers the filter
`jcustos-security-headers` on `/*`, and every response carries
`Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options: DENY`,
`X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. The keys
`jcustos.security-headers.<header name in lower case>` and
`jcustos.security-headers.frame-ancestors` change a value or switch a header off with `off`
(`<context-param>` or system property; see `SecurityHeaders`). The settings apply to the whole
application. Spring Boot with an embedded Tomcat does not run initialisers from libraries: register
`SecurityHeadersFilter` there yourself, with the no-argument constructor so that it reads the
configuration and the bootstrap can report a header switched off. A servlet container runs the
initialiser whatever `metadata-complete` says; only a jar that an `<absolute-ordering>` leaves out
is skipped.

Division of work with the proxy:

- **`Strict-Transport-Security` is set by the TLS-terminating proxy**, not by the application: only
  the proxy knows that the public address is served over TLS, and the connector behind it speaks
  plain HTTP. Example for nginx:
  `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`
- **Do not set the frame headers twice with different values.** A proxy that adds its own
  `X-Frame-Options` or `Content-Security-Policy` next to the application's sends two lines, and a
  browser applies the stricter or rejects the header. Either leave these headers to the application,
  or let the proxy replace them (`proxy_hide_header` plus `add_header`). Switching them off in the
  application (`jcustos.security-headers.frame-ancestors=off`) and setting them only at the proxy
  also works, but the Vaadin bootstrap reports every header switched off as
  `vaadin/security-headers-disabled` - an INFO in DEVELOPMENT, a WARNING in the other modes and an
  ERROR in `STRICT`, which refuses the start (decision SL080-D2). In `STRICT`, let the proxy
  replace the headers instead.
- An application that is framed on purpose - a portal on another origin - sets
  `jcustos.security-headers.frame-ancestors` to that origin; `X-Frame-Options` is then not sent,
  because it cannot express a foreign origin.

Check through the proxy:

```
curl -sI https://app.example/ | grep -iE '^(content-security-policy|x-frame-options|x-content-type-options|referrer-policy|strict-transport-security):'
```

Each header appears exactly once.

## Verifying a deployment

With the trusted-peer resolver active, a request carrying a forged header from
an untrusted peer must still be keyed on the peer:

```
curl -H 'X-Forwarded-For: 198.51.100.9' https://app.example/login
```

Audit lines (`LoginFailed`, `LoginSucceeded`, `SessionCreated`) and the
one-time warning `Client address taken from the connection peer …` show which
address the framework used. Behind the configured proxy the audit line carries
the client's public address; a direct connection to the connector carries the
connecting host.

Repeat the check **through the proxy** with a forged header. This check is a
mandatory step of every deployment and of every change to the proxy
configuration: it is the only way to find a proxy that passes the header on
unchanged. The address the framework records must be the one the proxy saw,
never `198.51.100.9`:

```
curl -H 'X-Forwarded-For: 198.51.100.9' https://app.example/api/whoami
```

If the forged value shows up, there are two possible causes:

1. **A trusted proxy passes the client's header on unchanged** — typically
   nginx without a `proxy_set_header X-Forwarded-For …` line in the `location`
   block that serves the request. Remedy: configure the proxy to append or
   overwrite, see the precondition under Topology A. In Topology B appending is
   not enough either: the outermost proxy must replace the header, see the
   precondition under Topology B.
2. **The proxy adds a separate header line and the REST adapter in use drops
   it** — see "Several `X-Forwarded-For` lines" above.

A request with two `Authorization` lines must be answered with `400`:

```
curl -H 'Authorization: Bearer a' -H 'Authorization: Bearer b' https://app.example/api/whoami
```

## Related

- [reverse-proxy-embedded-jetty.md](reverse-proxy-embedded-jetty.md) — embedded Jetty 12 behind the
  proxy: session cookie attributes, server banner, `@ClientCallable`, request id, address limit,
  origin guard, security response headers.
- `FEATURES.md` — SPI table entry `ClientAddressResolver`.
- `RELEASE-NOTES-00.84.00.md` — section "Client address behind a reverse proxy
  (R2, JS-SEC-061, CWE-348)".
- Session cookie attributes: `docs/dx/5-minute-setup-vaadin.md`, section 3
  ("Session cookie"); every Vaadin demo's `web.xml` sets an application-specific
  name, `HttpOnly`, `Secure` and `SameSite=Lax`.
