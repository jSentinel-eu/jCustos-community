# Decision table — DX

| Situation | Recommended path |
|---|---|
| Interface available, want runtime proxy | `SecuredProxy.wrap(...)` |
| Concrete class without interface | `@Secured` + generated `<Type>Secured` wrapper (jCustos-processor) |
| Vaadin: button / menu item that triggers a privileged action (role, permission or policy) | `SecuredUi.action(component, onClick).requiresRole(...)` / `.requiresPermission(...)` / `.requiresPolicy("...")` then `.bind()` - checks again when the click arrives, refuses it and audits `ActionDenied` (00.84.00, JS-SEC-168); with `requiresPolicy` and a `StepUpGuard` it offers the step-up (00.86.00) |
| Vaadin: show / hide / disable a button, menu item or any component | `SecuredUi.button(...)` / `.menuItem(...)` / `.component(...)` - shapes what the user sees only; the click is not checked again |
| Vaadin: navigation link | `SecuredUi.link()` - the target route is checked by the route guard (`@SecureRoute`, `.denyByDefault(true)`) |
| ServiceLoader configuration | `@JCustosAutoService` |
| Bootstrap-side wiring | `VaadinSecurity.bootstrap()` / `RestSecurity.bootstrap()` / `StandaloneSecurity.bootstrap()` |
| Real audit / session / policy / role / credential config | V00.73 sub-builders `.audit(...)` / `.sessions(...)` / `.policies(...)` / `.roles(...)` / `.credentials(...)` |
| Production setup | Adapter facade + `productionDefaults()` profile + `JCustosDiagnostics.inspect()` for sanity |
| Catch unknown `@SecureRoute(policy = ...)` at boot | `.discoverSecureRoutes(true)` + `mode(STRICT)` |
| Public `/health` probe (load balancer, orchestrator) | `@PublicRoute` handler, status code from `runtime.healthCheck()`, body `runtime.toStatusJson()` - the status only (00.87.00, SL123) |
| Operator diagnostics / monitoring / `/health/details` | `runtime.toJson()` (V00.74.10) behind `@RequiresPermission(...)` - the report names the services and the switched-off protections |
| CLI boot banner | `runtime.summary()` (V00.74.10) |
| App + framework persistence in one parent dir | `JCustosStorageFactory.openAt(parent)` returns a `JCustosStoragePair` with linked-lifecycle two-phase close (V00.74.20) |
| Vaadin: route without a security annotation | `.denyByDefault(true)`; public views (home, login, setup, step-up) get `@PublicRoute` and live outside restricted layouts (00.84.00) |
| Vaadin: step-up policy | `.stepUpRoute(...)` only together with a registered step-up view; otherwise configure no step-up route (00.84.00) |
| Vaadin: session administration / "Revoke" | `.sessions(s -> s.storeBacked(store))` + `VaadinSessionRevocation::revoke`, or mark the record `REVOKED`; show `SessionRef`, never the session id (00.84.00) |
| Vaadin: version drift incl. WebSocket push | `JCustosVersionEnforcerListener.register(serviceInitEvent)` (00.84.00) |
| Vaadin: OIDC / OAuth2 callback route | extend `AbstractOAuth2CallbackView` — passes `iss`, rotates the session id (00.84.00) |
| Vaadin: OIDC sign-out link | `AbstractOidcLogoutView.logoutLocation(MyLogoutView.class)`; the route alone only asks for confirmation (00.84.00) |

## When to use

- **`SecuredProxy`** — small interface, dynamic-proxy is fine; runtime
  cost is negligible. Test fixtures love this.
- **`@Secured` + `<Type>Secured`** — production hot path, no interface,
  zero per-call reflection. Catches `final` / `private` / `static`
  guarded methods at compile time. V00.73 also writes the wrapper-index
  at `META-INF/jcustos/generated-wrappers.idx`, surfaced
  through `JCustosDiagnostics.inspect()`.
- **`SecuredUi.*`** — declarative Vaadin UI. Hides / disables on a
  denied subject without imperative `if`-trees. V00.73 makes
  `.requiresPolicy(...)` real (lookup through `PolicyRegistry`).
  `button(...)` and `menuItem(...)` evaluate the requirement when the
  component is attached and on `SecuredVisibility.refreshAll(UI)`, but run
  their `onClick` listener whenever Vaadin delivers the click - also after
  the permission was withdrawn while the page stayed open. (`link()` has no
  `onClick`; it is a navigation, and the route guard checks its target.) A
  listener
  that performs a privileged operation must either be bound with
  `SecuredUi.action(...)` or call `PermissionGuard.require*` / a secured
  service itself; see
  [`5-minute-setup-vaadin.md`](5-minute-setup-vaadin.md#guard-the-click-not-only-the-button-008400),
  section "Guard the click, not only the button".
- **`@JCustosAutoService`** — drops the burden of hand-written
  `META-INF/services` files for every SPI implementation.
- **Adapter facades** — typed fluent bootstrap; same `CommonJCustosBootstrap<B>`
  contract across Vaadin, REST and Standalone.
- **Sub-builders** — `.audit(...)` composes the existing
  `LoggingAuditSink` / `RingBufferAuditSink` / `StoreBackedJCustosAuditService`;
  `.policies(...)` registers into `PolicyRegistry`; `.credentials(...)`
  keeps the legacy `PasswordHasher` resolver path and the V00.71
  `PasswordHashingService` pipeline path separate.
- **Runtime tooling (V00.74.10)** — `runtime.summary()` for a single-
  line banner; `runtime.healthCheck()` for a structured `HealthStatus`
  with `Health.HEALTHY/DEGRADED/FAILED` classification; `runtime.toMap()`
  for a deterministically-ordered immutable map; `runtime.toJson()` for
  RFC 8259 output via the internal encoder. Maven Enforcer on
  `jCustos-dx` blocks Jackson, Gson and `org.json` on compile/runtime
  scope so no JSON library leaks onto the DX classpath.

## When NOT to use

- Don't use `SecuredProxy` if you can use `@Secured`: the compile-time
  path is always faster and clearer.
- Don't put a privileged operation into `SecuredUi.button(...).onClick(...)`
  or `SecuredUi.menuItem(...)` and rely on the component being disabled —
  use `SecuredUi.action(...)`, which checks the click itself.
- Don't use `@JCustosAutoService` for SPIs you intentionally want to
  *not* register globally (e.g. test doubles).
- Don't put `PasswordHashingService` through
  `JCustosServiceResolver.setPasswordHashingService(...)` — that
  setter is for the legacy `PasswordHasher`. Use
  `.credentials(c -> c.hashing(svc))` instead; since 00.84.00 it lands in
  `JCustosServiceResolver.credentialHashingService()` (JS-SEC-073).
- Don't combine `.pepper(...)` with `.hashing(instance)` — a finished
  pipeline cannot be peppered afterwards, so the bootstrap reports
  `dx/credential-pepper-recorded-not-wired` (WARNING; STRICT → ERROR). Use
  `.modern().pepper(p)` or `.pbkdf2Defaults().pepper(p)` (composed since
  00.84.00), or build the instance with the pepper
  (`BouncyCastleHashingServices.modern(policy, limiter, pepper)`).
- Don't leave `.modern()` or `.pbkdf2Defaults()` without `.pepper(...)` in
  production unawares: since 00.87.00 the bootstrap reports
  `credentials/no-pepper` (WARNING in PRODUCTION and STRICT, INFO otherwise;
  the start is never refused, SC171). Add `.pepper(p)` with its key kept
  apart from the hashes, or opt out deliberately with
  `.pepper(NoOpPepperService.INSTANCE)`.
- Don't run `.modern()` (Argon2id, 64 MiB per derivation) on a heap sized
  for PBKDF2. Since 00.84.30 the KDF limiter bounds the memory of
  concurrent derivations to half of the heap (SB21): on 512 MiB it runs
  three at a time and sheds further logins after 250 ms, and the bootstrap
  reports `credentials/kdf-budget-exceeds-heap` (WARNING; ERROR in STRICT
  only for a budget that admits more than half of the heap). Size the heap
  after `heap >= baseline + concurrent KDF runs x 1.25 x 64 MiB`, or pass
  `BouncyCastleHashingServices.modern(policy, new SemaphoreKdfExecutionLimiter(
  new KdfResourceBudget(n, Duration.ofMillis(250))))` with an `n` that fits.
- Don't expect `.credentialStore(...)`, `.passwordChange(...)` or
  `.passwordReset(...)` to activate anything — the bootstrap records them
  and reports `dx/credential-<entry>-recorded-not-wired` (WARNING;
  STRICT → ERROR). Wire them yourself.
- Don't call `.roles(r -> r.mapping(...))` — `RolePermissionMapping` is
  deliberately not part of the V00.73 fluent surface (Konzept §9).
  Register it directly through `JCustosServiceResolver` if needed.
- Don't expect `.sessions(s -> s.storeBacked(...))` on Standalone to
  register anything globally — there is no global
  `setSessionStore(...)` resolver setter; Standalone records
  `standalone/sessions-not-applicable` INFO. On REST it does take
  effect since 00.84.00: the store goes to `RestSessionRevocation`, and
  with `RestSubjectResolver.resolveSessionId` a revoked record ends the
  session on its next request (JS-SEC-131).
