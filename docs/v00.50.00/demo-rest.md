# Demo REST application

`demo-rest` is a self-contained, runnable example showing how to use
`jSentinel-core` and `jSentinel-rest` to protect HTTP handlers with permissions.

It uses **JDK APIs only** (`com.sun.net.httpserver.HttpServer` for the server,
`java.net.http.HttpClient` for the CLI). No web framework is involved.

The demo is **not** production-grade authentication. Token storage,
password handling, and the user store are intentionally simple. Real systems
must replace these with hashed credentials, signed tokens, expiry/refresh,
and a proper authentication backend.

> **Related demos**: For the in-JVM Vaadin equivalent see
> [`demo-vaadin.md`](demo-vaadin.md). For a Vaadin UI that talks to
> *this* server over HTTP see
> [`demo-vaadin-rest-client.md`](demo-vaadin-rest-client.md). The
> three demos cover the same security model from three angles
> (no UI / Vaadin in-JVM / Vaadin against REST).

> Transport-level constants (`DemoEndpoints`) and the tiny JSON
> helper (`DemoJson`) live in the dedicated `demo-rest-shared` module
> so server and client code can share them without dragging in the
> server's domain classes.

---

## Module layout

```text
demo-rest/
├── server/
│   ├── DemoRestServer            main, starts HttpServer
│   ├── DemoHttpRouter            HttpHandler, dispatches by method+path
│   ├── DemoHandlers              login/me/operations/documents/admin/logout
│   ├── DemoBootstrapHandlers     /api/bootstrap/status + /api/bootstrap/admin
│   ├── DemoHttpRequest           BodyRestRequest impl (byte[] body)
│   ├── DemoHttpResponse          buffering RestResponse impl
│   ├── DemoSubjectResolver       Bearer token lookup via BearerTokenExtractor
│   ├── DemoTokenStore            in-memory token → user
│   ├── DemoOperationRegistry     thin wrapper around SecuredOperationRegistry
│   ├── DemoBootstrapEnvironment  one-line call to BootstrapConfigurationLoader
│   └── DemoAdministratorAccountStore  bootstrap-side adapter over DemoUserStore
│
├── cli/
│   ├── DemoRestCli               main
│   ├── CliCommandLoop            read/dispatch/print, includes init-admin
│   ├── CliSession                token + last operations cache
│   └── CliOperationClient        HttpClient wrapper
│
├── domain/
│   ├── DemoRole, DemoPermission
│   ├── DemoRolePermissionMapping (delegates to StaticRolePermissionMapping)
│   ├── DemoUser, DemoUserStore   hashed-password store
│   └── DemoDocument, DemoDocumentStore
│
```

`DemoEndpoints` and `DemoJson` are not in this module — they live in
`demo-rest-shared` (the small transport-level module shared with the
Vaadin REST client demo). `demo-rest` depends on `demo-rest-shared`
and re-uses them transparently.


Generic logic — bearer extraction, authentication filter, operation
registry, bootstrap configuration loading — lives in `jSentinel-core` /
`jSentinel-rest`. `demo-rest` only carries demo data and demo wiring.

---

## Demo users

| username | password | role          |
|----------|----------|---------------|
| `admin`  | `admin`  | `ROLE_ADMIN`  |
| `editor` | `editor` | `ROLE_EDITOR` |
| `viewer` | `viewer` | `ROLE_VIEWER` |

These are **demo credentials only**. Do not reuse in production.

Since 00.84.00 (JS-SEC-137) the server listens on the loopback interface
only and creates **none** of these accounts by default. They exist only
when the server is started with the development switch
`-Djcustos.demo.insecure-seed-accounts=true` — for a throw-away local
instance, never for one others can reach:

- with the bootstrap mechanism enabled
  (`-Dsecurity.bootstrap.mode=TRANSIENT_CONSOLE`, the default, or
  `-Dsecurity.bootstrap.mode=PERSISTENT_FILE`) the switch adds `editor`
  and `viewer`; `admin` is **not** pre-populated;
- with `-Dsecurity.bootstrap.mode=DISABLED` it adds `admin` as well.
  Bootstrap mode `DISABLED` without the switch refuses to start, because
  nothing could create an administrator.

Without the switch the first administrator must be created via the
bootstrap token — see [`docs/bootstrap.md`](bootstrap.md) and the CLI
command `init-admin`. The example sessions below assume the switch (and,
for `login admin` with the password `admin`, bootstrap mode `DISABLED`).

### Requests a browser sends (since 00.87.00, SL077)

The loopback binding keeps other machines out, but not a page in a
browser on the same machine: its requests come from `127.0.0.1` as well.
The router therefore checks every request before it routes it:

- the `Host` header must name `localhost`, `127.0.0.1` or `[::1]` with
  the server's port, otherwise the answer is `421` - this closes DNS
  rebinding. A further name (a container alias, a reverse proxy) is
  allowed with `-Djcustos.demo.rest.allowed-hosts=<host:port,...>`;
- a foreign `Origin` (or `Sec-Fetch-Site: cross-site`) is `403` and is
  audited as `AccessDenied` with reason `csrf:origin-mismatch`;
- a request body needs `Content-Type: application/json`, otherwise the
  answer is `415`; a `POST` without body may omit the header.

`curl` sends a matching `Host` by itself; add
`-H 'Content-Type: application/json'` to every call with a body. JSON
bodies are parsed strictly: more than 32 levels of nesting, data after
the object and repeated keys are `400` (SL079).

## Demo permissions and role mapping

Permissions live in `demo-rest/.../domain/DemoPermission.java`:

```text
document:read
document:create
document:update
document:delete
admin:access
```

Role-permission mapping (`DemoRolePermissionMapping`):

```text
ROLE_ADMIN  -> document:read, document:create, document:update, document:delete, admin:access
ROLE_EDITOR -> document:read, document:create, document:update
ROLE_VIEWER -> document:read
```

These permissions are demo-specific. They live only in `demo-rest` and must
not be moved into `jSentinel-core`, `jSentinel-vaadin`, or `jSentinel-rest`.

---

## Endpoints

| Method | Path                    | Authorization                    |
|--------|-------------------------|----------------------------------|
| GET    | `/api/bootstrap/status` | anonymous                        |
| POST   | `/api/bootstrap/admin`  | bootstrap token in the body      |
| POST   | `/api/login`            | anonymous, rate-limited per address |
| POST   | `/api/jwt/demo`         | JWT in the `Authorization` header (self-authenticating) |
| POST   | `/api/logout`           | authenticated                    |
| GET    | `/api/me`               | authenticated                    |
| GET    | `/api/operations`       | authenticated, filtered server-side |
| GET    | `/api/documents`        | `@RequiresPermission("document:read")`   |
| POST   | `/api/documents`        | `@RequiresPermission("document:create")` |
| DELETE | `/api/documents/{id}`   | `@RequiresPermission("document:delete")` |
| GET    | `/api/documents/inspect` | `@RequiresAnyPermission({"document:read", "document:create"})` |
| GET    | `/api/owned-documents/{id}` | `@RequiresPolicy("document.owner-or-admin")` |
| GET    | `/api/admin/status`     | `@RequiresPermission("admin:access")`    |
| GET, POST | `/api/admin/users`   | `@RequiresPermission("admin:roles")`; `POST` needs a name of 1-64 characters of `[A-Za-z0-9._-]` and a password of at least eight characters (`400`), a case twin of an existing name is `409` (since 00.87.00) |
| PUT, DELETE | `/api/admin/users/{username}` | `@RequiresPermission("admin:roles")`; `409` for the last administrator (since 00.87.00) |
| GET    | `/api/audit`            | `@RequiresPermission("audit:read")`      |
| GET, POST | `/api/admin/api-keys` | `@RequiresPermission("admin:roles")`; GET lists the keys without their plain value (since 00.87.00) |
| POST   | `/api/admin/api-keys/revoke` | `@RequiresPermission("admin:roles")` |
| POST   | `/api/password-reset/request` | anonymous, rate-limited per address and throttled per account |
| POST   | `/api/password-reset/consume` | reset token in the body, rate-limited per address |
| POST   | `/api/auth/token/issue` | authenticated; issues for the signed-in subject only |
| POST   | `/api/auth/token/refresh` | refresh token in the body, rate-limited per address |
| POST   | `/api/auth/token/revoke` | refresh token in the body, rate-limited per address |

Since 00.87.00 (SL074) the server bootstraps in `STRICT` mode with deny-by-default and
enumerates `DemoHandlers` and `DemoBootstrapHandlers`: a public handler method without a
restriction or `@PublicRoute` refuses the start. The anonymous routes above and the routes
marked "authenticated" carry `@PublicRoute`; the router checks the sign-in of the latter.
`-Djcustos.demo.rest.bootstrap-mode=DEVELOPMENT` restores the lenient start for a throw-away
local instance. Issuing and revoking an API key are audited as `ApiKeyIssued` and
`ApiKeyRevoked` (SL073), with the first eight characters of the key hash only.

### Public routes and their bounds (SB73, NB03, since 00.85.00)

- `POST /api/auth/token/issue` sits behind the `RestAuthenticationFilter`: no sign-in means
  `401`, a `subjectId` in the body that is not the signed-in subject means `403`. The body may
  be empty. Until 00.84.30 the route was anonymous and issued a pair for any subject id.
- `POST /api/password-reset/request` answers every request alike - `200` with
  `{"subjectId": "...", "status": "accepted"}` - whether the account exists, the request was
  throttled or a link was issued. The plain token goes to the account holder's channel, the
  `JCustosNotificationSender`; the demo wires a logging outbox that masks the token in the log
  and is not reachable over HTTP. Until 00.84.30 the answer carried `token` and `expiresAt`, so
  anybody who knew a user name could reset that account's password.
- The insecure development switch `-Djcustos.demo.insecure-reset-token-echo=true` brings
  `token` and `expiresAt` back for a throw-away local instance; the start logs a warning.
  Never set it anywhere else.
- The password-reset request, the password-reset consumption and the three refresh-token
  routes count per client address (60 requests a minute per route group) and answer `429`
  with `Retry-After` beyond that. A refused reset request does not retire the link the
  account holder already has.
- The router reads at most 64 KiB of request body and answers `413` beyond that; a
  `subjectId` longer than 256 characters or containing a control character is a `400`.
- A housekeeping thread purges expired refresh tokens and reset links every five minutes and
  stops with the server.

### Slow and oversized requests (SB74, since 00.85.00)

- Every exchange runs on a virtual thread of its own (`HttpServer.setExecutor`). Until
  00.84.30 the JDK default executor ran every handler on the server's single dispatcher
  thread, so one anonymous client that announced a body and trickled it held up every other
  request - sign-in, bootstrap and revocation included.
- Every blocking step a handler takes on its connection - reading the body, writing the
  answer, discarding an unread body - has a total budget of 10 seconds
  (`DemoRestServer.REQUEST_DEADLINE`, `DemoRequestDeadline`). When it runs out the connection
  is closed, however steadily bytes keep arriving. `DemoRestServer.main` also sets the JDK
  system property `sun.net.httpserver.maxReqTime=10` unless it is set already; it bounds the
  request header as well and applies to every JDK HTTP server in the JVM.
- The router decides the route from method and path before it reads the body, and only a
  served `POST`, `PUT` or `PATCH` route reads it; an unknown route, a `405` or a `GET` buffers
  nothing. A declared `Content-Length` above 64 KiB is answered with `413` before a body byte
  is read, a malformed or contradictory one with `400`; both answers close the connection.
- User names (sign-in, user creation), display names and document titles are limited to 256
  characters (`DemoHandlers.MAX_FIELD_LENGTH`); a user name with a control character is a
  `400` as well. A refused sign-in name creates no rate-limit key, attempt counter, abuse or
  audit event and no log line.
- `DemoUserStore` no longer derives keys while holding its monitor, so sign-ins do not wait
  for each other. When the stored hash was replaced while a password was being checked, the
  check is no verdict (`503` with `Retry-After`).
- Because handlers now run in parallel, the sign-in takes the token's security-version
  snapshot before it reads the account (RF06, CWE-367, CWE-613). A role change or a deletion
  changes the account first and bumps the version second, so a sign-in in flight either sees
  the change in the account it reads or receives a token that is already stale and refused
  with `401 SessionStale` on first use - also when the name has been taken by a new account
  meanwhile. Before 00.85.00 the snapshot followed the account read; once the handlers ran in
  parallel (SB74), a demotion or deletion between the two reads let the token keep the old
  role. A version store that fails while the snapshot is taken is handled like any other
  failed credential check: the attempt counts as failed and is answered with `401`, and the
  credential-check permit is released.

To copy the pattern into a server of your own: give the `HttpServer` an executor of its own,
read the body only after routing and only up to a limit, and bound every blocking read and
write on the connection by a total budget, not by an idle timeout.

Permission-protected endpoints run through `RestAuthorizationFilter` from
`jSentinel-rest`. The filter resolves the subject, scans the handler method
for a `@RequiresPermission` annotation, and maps the decision:

- `Granted` → the handler runs.
- `Unauthenticated` → 401 with body `Unauthorized`. The handler does **not** run.
- `Forbidden` → 403 with body `Forbidden`. The handler does **not** run.

Error bodies are short and generic — no stack traces, no internal class names.

---

## Run

### Start the server

```bash
mvn -pl :demo-rest -am compile
mvn -pl :demo-rest exec:java
```

The server binds to `http://localhost:8080`. Pass a different port as the
first argument:

```bash
mvn -pl :demo-rest exec:java -Dexec.args="9000"
```

### Behind another tier: trusted proxies (SB34, since 00.84.30)

The login rate limit (200 a minute) and the abuse detection (block after
120 attempts an hour, successful ones included, for 30 minutes) count per
client address. A tier in front of the server, such as
`demo-vaadin-rest-client`, reaches it from one address for all of its users. Without further
configuration they share one counter, and a single anonymous visitor
spraying 120 sign-ins locks every user out.

Start the server with the addresses of that tier, and it counts and audits
every sign-in under the browser address the tier forwards in
`X-Forwarded-For`:

```bash
mvn -pl :demo-rest exec:java -Djcustos.demo.rest.trusted-proxies=127.0.0.1,::1
```

- The value lists IP literals or CIDR ranges, comma-separated. An invalid
  entry refuses the start.
- Without the property no header is trusted (fail closed), and the start
  logs a warning that every sign-in through an upstream tier counts against
  that tier's address.
- A `ClientAddressResolver` registered already (`META-INF/services`,
  `JCustosServiceResolver.setClientAddressResolver`) wins; the property is
  then ignored with a warning.
- The server binds to loopback only, so trusting `127.0.0.1` lets every
  local process choose its address. Outside the demo, name the address of
  the tier in front, never a network.

### Start the CLI in another terminal

```bash
mvn -pl :demo-rest exec:java \
    -Dexec.mainClass=com.svenruppert.jsentinel.demo.rest.cli.DemoRestCli
```

Pass a non-default base URL as an argument:

```bash
mvn -pl :demo-rest exec:java \
    -Dexec.mainClass=com.svenruppert.jsentinel.demo.rest.cli.DemoRestCli \
    -Dexec.args="http://localhost:9000"
```

---

## CLI commands

```text
login <username>        the password is asked for without echo
me
operations
call <operation-id> [argument]
logout
init-admin              create the first administrator (interactive)
help
exit
```

`init-admin` is only useful while the system is uninitialized. It prompts
for the bootstrap token (masked when a TTY is available), the chosen admin
username, the new password (twice), and optional displayName/email. The
CLI calls the same `/api/bootstrap/admin` endpoint as the Vaadin `/setup`
view.

`login` takes the user name only and then asks for the password on a
prompt of its own, masked when a TTY is available (SL075, 00.87.00). The
password is therefore never part of the echoed command line, and it may
contain spaces. Without a TTY - piped input, a script - the CLI warns
"(input will be visible)" on standard error and reads the password from
the next input line. The former form `login <username> <password>` is
refused with a usage line and sends no request.

---

## Example sessions

### Viewer

```text
> login viewer
Password: 
Login successful. Current user: Viewer User

> operations
Available operations:
- list-documents     GET    /api/documents (List documents)

> call list-documents
200 OK
{"documents":[{"id":1,"title":"Welcome"},{"id":2,"title":"Sample document"}]}

> call delete-document 1
Unknown operation. Run 'operations' first to refresh the server-provided list.
```

If the viewer crafts the call manually anyway, the server returns `403`:

```text
> call delete-document 1     # only available if previously cached for an admin session
403 Forbidden
Forbidden
```

### Editor

```text
> login editor
Password: 
Login successful. Current user: Editor User

> operations
Available operations:
- list-documents     GET    /api/documents (List documents)
- create-document    POST   /api/documents (Create document)

> call create-document "Specs draft"
201 Created
{"id":3,"title":"\"Specs"}
```

### Admin

```text
> login admin
Password: 
Login successful. Current user: Admin User

> operations
Available operations:
- list-documents     GET    /api/documents (List documents)
- create-document    POST   /api/documents (Create document)
- delete-document    DELETE /api/documents/{id} (Delete document)
- admin-status       GET    /api/admin/status (Admin status)

> call admin-status
200 OK
{"status":"ok","message":"Admin endpoint executed."}

> call delete-document 1
204 No Content
```

---

## Authorization scenarios

The demo demonstrates three outcomes:

1. **Unauthenticated** — request without a token (or with an invalid token).
   The server responds with `401 Unauthorized`. The handler does not run.

2. **Authenticated but unauthorized** — valid token, missing permission.
   The server responds with `403 Forbidden`. The handler does not run.

3. **Authorized** — valid token, required permission present. The handler runs
   and produces the normal response.

These three cases are covered by `DemoRestServerTest` in
`demo-rest/src/test/java/.../server/DemoRestServerTest.java`.

---

## CLI does not make local authorization decisions

The CLI does not contain any role or permission logic. The list of available
operations always comes from `GET /api/operations`, which is filtered by the
server using the same permission model that protects the handlers.

The CLI just renders the server-provided list. The server is the single source
of truth.

---

## Relationship to `jSentinel-rest` and `jSentinel-core`

`jSentinel-rest` provides:

- `RestRequest`, `RestResponse`, `RestHandler` — minimal abstractions
- `BodyRestRequest` — body-capable request (handlers pattern-match on this)
- `RestSubjectResolver` — contract for resolving the current subject
- `RestHeaders`, `BearerTokenExtractor` — header lookup + Bearer parsing
- `RestAccessContextFactory` — neutral access context creation
- `RestAuthenticationFilter` — 401-only filter for authenticated-only paths
- `RestAuthorizationFilter` — pre-handler permission/role enforcement
- `HttpStatusDecisionMapper` — maps decisions to HTTP status
- `BootstrapRestStatusMapper` — `InitialAdminCreationResult` → status code

`jSentinel-core` provides:

- `SecuredOperationRegistry` + `OperationVisibilityService` — generic
  operation discovery (the `/api/operations` endpoint sits on top)
- `StaticRolePermissionMapping` + `RolePermissionResolver` — role→
  permission helpers
- `BootstrapConfigurationLoader` + `BootstrapStatus` — config + status
- `PermissionGuard` + `AccessDeniedException` — generic permission checks

`demo-rest` plugs in only the demo-specific pieces:

- `DemoSubjectResolver` — wraps `BearerTokenExtractor`
- `DemoRolePermissionMapping` — wraps `StaticRolePermissionMapping`
- `DemoOperationRegistry` — wraps `SecuredOperationRegistry`
- `DemoBootstrapEnvironment` — wraps `BootstrapConfigurationLoader`
- `DemoHandlers` / `DemoBootstrapHandlers` — annotated handler methods

The demo proves how a real project plugs its own domain rights into the
generic library. URL-shortener-specific or other application-specific
permissions are **not** part of this demo and must live in the consuming
application.
