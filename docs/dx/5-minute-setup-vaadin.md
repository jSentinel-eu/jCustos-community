# 5-Minute Setup — Vaadin

Goal: a Vaadin Flow application that uses `jCustos` V00.73 with
the fluent bootstrap, `@JCustosAutoService` and the Vaadin starter.
V00.73 closes the two V00.72 carve-outs — the `.audit(...)` /
`.sessions(...)` / `.policies(...)` / `.roles(...)` / `.credentials(...)`
sub-builders are real, and `SecuredUi.requiresPolicy(...)` /
`@SecureRoute(policy = ...)` evaluate registered policies through
`PolicyRegistry`.

## 1. Add dependencies

```xml
<dependency>
  <groupId>eu.jsentinel</groupId>
  <artifactId>jCustos-vaadin</artifactId>
  <version>${jcustos.version}</version>
</dependency>
<dependency>
  <groupId>eu.jsentinel</groupId>
  <artifactId>jCustos-vaadin-starter</artifactId>
  <version>${jcustos.version}</version>
</dependency>
<dependency>
  <groupId>eu.jsentinel</groupId>
  <artifactId>jCustos-autoservice-annotations</artifactId>
  <version>${jcustos.version}</version>
</dependency>
```

```xml
<plugin>
  <artifactId>maven-compiler-plugin</artifactId>
  <configuration>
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
  </configuration>
</plugin>
```

## 2. Annotate your SPI implementations

```java
import eu.jsentinel.jcustos.autoservice.api.JCustosAutoService;

@JCustosAutoService(AuthenticationService.class)
public final class MyAuthenticationService
    implements AuthenticationService<Credentials, MyUser> { /* ... */ }

@JCustosAutoService(AuthorizationService.class)
public final class MyAuthorizationService
    implements AuthorizationService<MyUser> { /* ... */ }
```

## 3. Bootstrap the app

```java
import eu.jsentinel.jcustos.dx.runtime.Health;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinSecurity;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.SubjectPredicates;
import eu.jsentinel.jcustos.starter.profile.VaadinJCustosStarter;

public final class JCustosInit {
  public static void install() {
    var runtime = VaadinSecurity.bootstrap()
        .use(VaadinJCustosStarter.developmentDefaults())
        .subjectType(MyUser.class)
        .loginRoute("login")
        .denyByDefault(true)                       // unannotated routes are denied
        .logout(new VaadinLogoutService<>(SubjectStores.subjectStore(), MyUser.class))
        .sessions(s -> s.storeBacked(sessionStore)) // also the per-request revocation check
        .policies(p -> p
            .register(Policy.named("documents.editor-or-admin")
                .allowIf(SubjectPredicates.hasAnyRole("ROLE_ADMIN", "ROLE_EDITOR"))
                .deny("must be ADMIN or EDITOR")
                .build()))
        .install();
    // install() logs every finding on its own level and a summary line (SL215, 00.87.00);
    // keep the runtime to act on the findings, for example in a health check
    if (runtime.healthCheck().overall() == Health.FAILED) {
      throw new IllegalStateException("security configuration incomplete: " + runtime.summary());
    }
  }
}
```

`install()` writes each finding to the log - ERROR as `error`, WARNING as `warn`, INFO as
`debug` - with its code and suggested fix, then one summary line; a `STRICT` start that is
refused logs its findings before `JCustosBootstrapException` leaves `install()`. Until 00.87.00
nothing was logged unless the application wrote `runtime.log()` itself; an application that still
does so sees the findings twice.

Fail-closed wiring, as the demos and skills ship it since 00.84.00:

- **Deny-by-default.** `.denyByDefault(true)` denies every route without a security
  annotation; mark the public ones — home, login, setup, step-up — with `@PublicRoute`
  (JS-SEC-085). Public views, the login view and a step-up view must not live inside a
  restricted router layout: a layout's restriction applies to every view in it
  (JS-SEC-154).
- **Error views outside restricted layouts.** An application error view (`HasErrorParameter`,
  such as an access-denied or not-found page) must carry no restriction and must not name a
  restricted layout in `@ParentLayout`. The restriction is enforced on the error navigation
  too, so a visitor it denies never sees that error view: since 00.84.30 the listener aborts
  the error navigation with `DeniedErrorNavigationException`, and Vaadin shows its built-in
  error page instead (SB62). The bootstrap reports such an error view as
  `vaadin/error-view-restricted` - an error in PRODUCTION and STRICT.
- **Login and step-up routes need views.** Configure `.stepUpRoute(...)` only together with
  a registered step-up view; an unresolved login route, or a configured step-up route
  without a view, is an error in PRODUCTION and STRICT (JS-SEC-152).
- **Logout service.** Without `.logout(...)` PRODUCTION and STRICT report
  `logout/missing-service` (JS-SEC-124).
- **Sign out everywhere.** `logoutService.logout(subjectId, LogoutScope.AllSessionsOfSubject)`
  - for "sign out on all devices", after a password change, or as an administrator's forced
  logout - ends every session of the subject since 00.84.30 (SB26). With a `SubjectIdResolver`
  the sessions on this node end at once, the caller's own session included (it is redirected
  to the login route); with `.sessions(s -> s.storeBacked(...))` every active record of the
  subject is marked `REVOKED`, so every other node refuses the session on its next request -
  also a node that never saw it. Configure both in a cluster. With neither, the call throws
  `IllegalStateException` instead of pretending, and the bootstrap reports
  `logout/all-sessions-ineffective` (a warning in every mode). In a multi-tenant application
  call `VaadinLogoutService.logoutAllSessions(subjectId, tenant)`: it revokes the subject's
  records of that tenant and ends on this node only the sessions the `SubjectIdResolver`
  places in that tenant, so `alice` of another tenant keeps her session; one shared service
  serves every tenant. `logout(subjectId, AllSessionsOfSubject)` revokes the records of the
  tenant set once with `useTenant(...)` (the default tenant otherwise) and ends the subject
  id's sessions on this node in every tenant. A call that finds no session of the subject to
  end - neither on this node nor in the store nor in a registry - logs the warning
  `logout/all-sessions-nothing-ended`; live sessions of other users, the caller's own
  included, do not count. A call that ended sessions on this node, but found no record of the
  subject in the store's tenant, logs `logout/all-sessions-store-revoked-nothing`: its
  sessions on other nodes are not reached. A session this node restored from a persisted or
  replicated HTTP session after a restart or failover ends at its next checked request here,
  not at once (SC097, since 00.87.00); with session persistence or replication configure
  `.sessions(s -> s.storeBacked(...))`. The Eclipse-Store session store and, since RF08,
  `InMemorySessionStore` keep at most 64 records per account, and a revoked record makes room at the bound once its session is past
  the absolute lifetime of the registered policy (SC110, since 00.87.00): an account that signs
  in very often and then signs out everywhere can refuse only its own new sessions, not the
  sessions of other users; log the `persistence/session-store-subject-quota-exceeded` refusal
  (`sessions/in-memory-store-subject-quota-exceeded` for the in-memory store) where the login
  saves its record. Until 00.84.30 the
  scope ended no session and still audited a `LogoutPerformed` with `sessionId = null`; now
  each ended session is audited under its session reference: one `LogoutPerformed`, and for a
  session that was live on this node a `SessionInvalidated` (reason `Revoked` when reached
  through its record, `LogoutAllSessions` when reached through the resolver - a session can
  carry both).
- **Throttling.** The library `LoginView` runs the `LoginAttemptPolicy` protocol itself; do
  not call the policy from your `AuthenticationService` (every attempt would count twice).
- **Session inventory.** Record sessions in `LoginView.onSessionRotated(...)` under
  `SessionRef.of(sessionId)`, so neither the store nor the session-management grid holds the
  session cookie (JS-SEC-117); no decorating store is needed. Revoke with
  `VaadinSessionRevocation::revoke`: it matches the live session by its reference and ends it
  at the click on this node. The store registered through `.sessions(s -> s.storeBacked(...))`
  is checked on every request, so a removed record, or one another node marks `REVOKED`, ends
  the session on its next request there (JS-SEC-131).
- **Denials point elsewhere.** An `AccessEvaluator` that denies must name a route the denied
  visitor may see, never the denied view and never a view in the same restricted layout:
  Vaadin skips a reroute or forward to the navigation in progress, and since 00.84.00 such a
  denial ends in the error view (JS-SEC-158).
- **Version drift.** `VaadinJCustosStarter.serviceInit(event, MyLoginView.class)` registers
  `JCustosVersionEnforcerListener` on every request path - navigation, UIDL, WebSocket-only
  push messages, downloads (JS-SEC-155); it checks against the `JCustosVersionStore` registered
  at the time of the request. The bootstrap alone registers the store but enforces nothing:
  without the listener the diagnostics report `vaadin/version-enforcer-missing` and the first
  login logs a WARN line (SB91).
  Register the store as an `ObservableJCustosVersionStore` and the open session of a user whose
  roles change ends at once instead of on the next click (R8, see below).
- **Views that only receive push end as well.** Since 00.87.00 the heartbeat an open tab
  sends is checked like a client message, but it is no activity (SL211): a dashboard or a
  wall screen that is only updated by `@Push` / `ui.access(...)` ends at its idle timeout, its
  absolute lifetime, a security-version drift or a revocation made on another node - at the
  latest one heartbeat interval later (Vaadin's default is five minutes). The heartbeat of an
  ended session is answered with `403`, and the client shows its session-expired notice. A
  monitor view that has to stay signed in needs a longer idle timeout in its `SessionPolicy`.
- **An ended session ends for every tab.** Since 00.84.30 an idle timeout, an exceeded
  absolute lifetime, a revocation or a drift that a navigation finds first - a page load with
  `vaadin.eagerServerLoad=true`, or a server-side `UI.navigate` in `ui.access` - closes the
  Vaadin session and invalidates the HTTP session, exactly as a client message does; the
  navigating tab still shows the login view, every other tab receives session-expired with its
  next request. Session attributes of the application go with it (SB63). A
  `VaadinLogoutService` built with `closeVaadinSessionOnLogout = false` closes the other UIs of
  the session; a custom `VaadinLogoutGateway` has to implement `closeOtherUis(String)` for that.
- **A login keeps only its own tab.** Since 00.84.30 the login (`LoginView` and the OAuth2
  callback) closes and removes every other UI of the session after rotating the session id,
  and disconnects the push connections; the logging-in tab reconnects its push with the new
  cookie. A WebSocket opened under a planted pre-login id would otherwise stay bound to the
  session object that `changeSessionId()` keeps (SB65, CWE-384). Other tabs open in the same
  session reload after a login. A UI that cannot be closed fails the login closed
  (`RotationAfterLoginFailed`); the audit records `SessionInvalidated(PreLoginUisDetached)`
  whenever UIs were removed. Requests that resolved the session under the old id before the
  rotation and waited for the login are refused as well: `RetiredSessionIdGuard`, registered
  by `jCustos-vaadin` through `META-INF/services`, answers a `v-r=init` with the retired id
  with `403`, and no push connection attaches under it. A tab that was reloading during the
  login therefore fails once and works on the next reload.
- **Session cookie.** Give the application its own cookie name in `web.xml`
  (`<cookie-config><name>MYAPP_SESSION</name><http-only>true</http-only><secure>true</secure>`),
  never the shared `JSESSIONID`, and let the session id travel in that cookie alone: add
  `<tracking-mode>COOKIE</tracking-mode>` after `</cookie-config>` inside `<session-config>`
  (SL116). Without it Jetty 12 also accepts `;jsessionid=<id>` in the URL and writes the id into
  URLs it encodes - `HttpOnly`, `Secure` and `SameSite` protect the cookie only, so an id in the
  URL leaks into access logs, the browser history and `Referer` headers, and a link can start a
  visitor's first request in a session the sender knows. The Vaadin demos and the `jcustos-vaadin`
  skill template declare the element.
- **Unhandled errors.** The starter's `JCustosErrorHandler` (experimental, see below; installed
  by `VaadinJCustosStarter.serviceInit(...)`): an exception that escapes a listener shows the
  user a reference instead of its message, and the log keeps the stack trace under that
  reference (JS-SEC-067). An exception thrown while a view is created or entered never reaches
  that handler; since 00.87.00 `serviceInit(...)` also replaces Vaadin's `InternalServerError`
  - which writes the root cause into the page, in production mode as well - with
  `JCustosInternalErrorView`, which shows the same reference text (SL213).
- **Packaging: keep the service files of `jCustos-vaadin`.** Route authorisation
  (`AuthorizationListener`), deny-by-default, the session lifetime and revocation checks
  (`SessionLifetimeListener`), the refusal of a retired session id (`RetiredSessionIdGuard`) and
  the login listener wiring (`ApplicationServiceInitListener`) are installed only through
  `jCustos-vaadin.jar!/META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener`. The
  application registers its own listener under the same file name, so a merged jar must merge
  the files: `maven-shade-plugin` with the `ServicesResourceTransformer`, `maven-assembly-plugin`
  with the `containerDescriptorHandler` `metaInf-services`, Gradle Shadow with
  `mergeServiceFiles()`. A WAR or an unchanged `lib/` directory keeps them. An `Instantiator` of
  your own must return the service-loader listeners from `getServiceInitListeners()`. Until
  00.87.00 an application that lost them started - in STRICT as well - with every view open.
  Since 00.87.00 the bootstrap inside `serviceInit` reports `vaadin/core-listener-missing` (an
  ERROR in PRODUCTION and STRICT), the diagnostics report the same code, and
  `VaadinJCustosStarter.serviceInit(...)` refuses every navigation while a core listener is
  missing (SC103). Check the merged jar:
  `unzip -p app.jar META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener` lists
  `eu.jsentinel.jcustos.authorization.impl.AuthorizationListener` and its siblings beside the
  application's own listener.

### One call at service init (00.84.00)

What needs the Vaadin service - the security-version check, its proactive reaction, the error
handler, the error view and the view of a denied navigation - is wired by one call from the application's `VaadinServiceInitListener` (registered in
`META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener`), after the bootstrap:

```java
import eu.jsentinel.jcustos.starter.profile.VaadinJCustosStarter;

public final class AppServiceInitListener implements VaadinServiceInitListener {
  @Override
  public void serviceInit(ServiceInitEvent event) {
    JCustosInit.install();                                       // the bootstrap above, once per JVM
    VaadinJCustosStarter.serviceInit(event, MyLoginView.class);  // per service
  }
}
```

| Part | Installed when |
|---|---|
| Core-listener guard (`CoreListeners.guard`, since 00.87.00, SC103) - logs `vaadin/core-listener-missing` once at ERROR and sends every navigation to the error view while a core listener of `jCustos-vaadin` did not run on the service | always |
| `JCustosVersionEnforcerListener` - drift refused on navigation, UIDL, push and download | always; it resolves the `JCustosVersionStore` (`.sessions(s -> s.securityVersion(...))`, `META-INF/services`) per request and passes every request while none is registered (since 00.85.00) |
| `VaadinJCustosVersionChangeBridge` - drift acted on at once (R8) | a store is registered at the time of the call and it is an `ObservableJCustosVersionStore` |
| `JCustosErrorHandler` on every new session | always, unless `Options.defaults().withoutErrorHandler()` |
| `JCustosInternalErrorView` for `java.lang.Exception` (since 00.87.00, SL213) | Vaadin's `InternalServerError` is the error view for `Exception` - an error view of the application is kept - unless `Options.defaults().withoutErrorView()` |
| Error view for `SecurityException` - the view of `.errorView(...)`, else `JCustosAccessDeniedView` (since 00.87.00, SL209) | no error view of the application is registered for `SecurityException`; the default view unless `Options.defaults().withoutAccessDeniedView()` |
| `VaadinSessionRegistryCleanup` of the OIDC module | `Options.defaults().withOidcSessionRegistry(registry)` and `jCustos-identity-oidc-vaadin` on the class path |

`serviceInit(...)` returns the installed parts and logs them (`starter/service-init: installed
[...]`); a part whose prerequisite is missing is skipped with an INFO line. Hand-written init
listeners for these parts are no longer needed - remove them, or the parts are registered twice.

Keep the bootstrap and `serviceInit(...)` in **one** `VaadinServiceInitListener`, bootstrap first.
The `ServiceLoader` does not order two listeners. Since 00.85.00 the security-version check works
in either order, because it resolves the store per request, but the change bridge subscribes to
the store when `serviceInit(...)` runs and is left out when the store comes later. A store
without an enforcer is no longer silent (SB91):

- `JCustosDiagnostics.inspect()` reports `vaadin/version-enforcer-missing` while a
  `JCustosVersionStore` is registered and the current `VaadinService` has no
  `JCustosVersionEnforcerListener`.
- The first login that captures a version snapshot on such a service logs the WARN line
  `JCustosVersion drift detection is inert: a JCustosVersionStore is registered and a login
  snapshot is captured, but no JCustosVersionEnforcerListener is registered on this
  VaadinService ...` - once per service. An observable store without the change bridge is
  reported the same way (`starter/version-change-bridge-skipped: ...`, WARN).
- The runtime report of `install()` carries the INFO
  `vaadin/version-enforcement-needs-listener` next to the store, as a reminder that the store
  is enforced only once the listener is registered.

`JCustosVersionEnforcerListener.register(event)` marks the service. An application that attaches
the listener to the service entry points entirely by hand calls
`VersionEnforcement.markRegistered(event.getSource())` as well, or it receives the WARN line.

### Open sessions after a role change (R8, 00.84.00)

The security-version check refuses a session whose subject's version moved on - but only with
the session's next request. To act at once, register the version store wrapped in the observable
decorator and change versions through the registered instance:

```java
var versions = new ObservableJCustosVersionStore(new InMemoryJCustosVersionStore());
VaadinSecurity.bootstrap()
    // ...
    .sessions(s -> s.securityVersion(versions).subjectIdResolver(new MySubjectIdResolver()))
    .install();
// later, after a role change of a user:
versions.increment(new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of(userId)));
```

`VaadinJCustosStarter.serviceInit(...)` then installs `VaadinJCustosVersionChangeBridge`: every
open UI of that user is ended as the per-request check ends it - subject dropped, `SessionStale`
audited, the browser sent to the login view, the session closed. With `@Push` that happens without
a click; without push the session is ended on the server at once and the browser learns of it with
its next request. The decorator is node-local: other nodes that share the backing store react on
their next request.

For a role change that does not bump the version - a role granted, an impersonation started -
re-evaluate the secured components of a UI yourself:

```java
ui.access(() -> SecuredVisibility.refreshAll(ui));
```

`refreshAll(UI)` covers `SecuredButton`, `SecuredRouterLink`, `SecuredMenuItem` and every
`SecuredUi` binding of that UI; the bindings are held weakly, so a removed component is dropped.

### Guard the click, not only the button (00.84.00)

`SecuredUi.button(...)` decides what the user sees. `SecuredUi.action(...)` also decides what a
click does: it evaluates the requirement again when the click arrives and refuses it - the
listener does not run, the button is disabled (or hidden), `ActionDenied` is audited - when the
permission was withdrawn after the page was rendered:

```java
Button delete = SecuredUi.action(new Button("Delete"), click -> documents.delete(id))
    .requiresPermission("doc:delete")
    .bind();
```

The full V00.73 sub-builder set is `.audit(...)`, `.sessions(...)`,
`.policies(...)`, `.roles(...)`, `.credentials(...)`. Each method's
JavaDoc lists the validation codes (e.g. `audit/missing-service`,
`sessions/missing-store`, `credentials/modern-without-bc`).

### Unhandled errors: a reference for the user, the stack trace for the log (00.84.00)

An exception thrown in a click listener, a value-change listener or a `UI.access` command
reaches the session's `ErrorHandler`. A home-grown handler that puts the exception message into
a notification shows the browser SQL, file paths and account data (CWE-209). The starter ships
one that does not. `VaadinJCustosStarter.serviceInit(...)` installs it; to install it on its own,
call it from the application's `VaadinServiceInitListener` (registered in
`META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener`):

```java
import eu.jsentinel.jcustos.starter.errors.JCustosErrorHandler;

public final class AppServiceInitListener implements VaadinServiceInitListener {
  @Override
  public void serviceInit(ServiceInitEvent event) {
    JCustosErrorHandler.install(event);   // every new session gets the handler
  }
}
```

What it does with an error:

1. A `HasErrorParameter` view registered for exactly the class of the exception is shown, as
   Vaadin's default handler does - `HasErrorParameter<AccessDeniedException>` for the denial of a
   secured service, for example. Nothing else happens.
2. Otherwise the log receives `Unhandled error, reference K7Q2MZ4XB3TAW5CD` at ERROR with the
   stack trace - 16 Base32 characters from `SecureRandom`, nothing from the request.
3. The user sees a notification with that reference only: *An unexpected error occurred. Please
   quote reference K7Q2MZ4XB3TAW5CD when you report it.* Translate it with the key
   `jcustos.error.reference` in the application's `vaadin-i18n/translations_*.properties`; `{0}`
   is the reference, and a translation without it is ignored.

A client that went away (`SocketException`, Jetty's `EofException`, ...) is not reported, as with
Vaadin's default. A failure inside the handler, and an error raised while it is running, is
logged and never shown, so the handler cannot recurse. To show the reference differently - in a
dialog, with a support address - subclass it, override `showReference(UI, String)` and set the
subclass with `event.getSource().addSessionInitListener(e -> e.getSession().setErrorHandler(new
MyErrorHandler()))`.

**An access check that fails (00.87.00, SC095).** An evaluator that cannot be instantiated or
that throws - itself or a policy or resolver it consults - while `AuthorizationListener` checks
a navigation no longer reaches the page:
the listener logs `Access check for <path> failed, reference <reference>` at ERROR with the
stack trace, audits `AccessDenied` with the reason `Misconfigured:<exception class>`, and denies
the navigation with a `NavigationCheckFailedException` that carries only the reference. With
the starter, `JCustosAccessDeniedView` shows the reference text below for it; without one,
Vaadin's error view shows "Access check failed, reference <reference>" and nothing of the
exception. An error type of a `RerouteToError` decision needs a public no-argument
constructor: one that cannot be instantiated is answered with the generic denial ("Access
denied"), and the reflection failure is logged at WARN. Until 00.87.00 Vaadin's
`InternalServerError` showed the exception message, or the class names and modifiers of the
error type, in the page. Since 00.87.00 (SC082) a restriction that cannot be resolved - two
restrictions on one view class, an `@JCustosAnnotation` that names no usable evaluator - is
handled the same way, and a subject store that throws while the access context is built is
audited as `AccessDenied` with `Misconfigured:<exception class>` (route: the simple class name of
the view) before its exception goes on to the session's error handler. Failures in
`SessionLifetimeListener` or in `JCustosVersionEnforcerListener` still go to the session's error
handler, without a `NavigationCheckFailedException` and without a `Misconfigured` audit.

**Exceptions while a view is entered (00.87.00, SL213).** An exception from a view's
constructor, its `beforeEnter`, its `setParameter` or a `BeforeEnterListener` does not reach the
session's error handler: Vaadin's router shows the error view registered for the nearest
exception type, by default Vaadin's `InternalServerError`, which writes *"There was an exception
while trying to navigate to '...' with the root cause '...'"* into the page - in production mode
as well - and the stack trace outside it. `VaadinJCustosStarter.serviceInit(...)` registers
`JCustosInternalErrorView` in its place: the log receives `Unhandled navigation error, reference
...` at ERROR with the stack trace, the page shows the reference text above and nothing of the
exception, the response status is 500. To register it on its own, call
`JCustosInternalErrorView.install(event)` from the `VaadinServiceInitListener`. An error view of
the application for `java.lang.Exception` is kept, and the start log names the part as skipped
(`starter/error-view-skipped (starter/error-view-own-view)`). `Options.defaults().withoutErrorView()`
leaves Vaadin's view in place. In a servlet container that scans the class path for
`HasErrorParameter` implementations Vaadin finds the view on its own; an error view of the
application for `Exception` takes precedence there too.

**Denied navigation (00.87.00, SL209).** The authorisation listener answers a navigation it
denies with a reroute to the error view for `SecurityException`. Until 00.87.00 jCustos
registered none, so the error view for `Exception` answered: status 500 and one ERROR line per
denial, which a signed-in visitor could repeat at will. `VaadinJCustosStarter.serviceInit(...)`
now registers the view of `VaadinSecurity.bootstrap().errorView(MyAccessDeniedView.class)` -
a non-abstract component implementing `HasErrorParameter<SecurityException>`; another class is
refused with `IllegalArgumentException` - or, without one, `JCustosAccessDeniedView`: status
403, the text of `jcustos.error.access-denied` (fallback *"You do not have access to this
page."*), nothing of the exception, one WARN line. An error view of the application for
`SecurityException` is kept; if it differs from the one of `.errorView(...)`, the start log says
`vaadin/error-view-conflict`. The error view must carry no restriction and must not be rendered
in a restricted layout (see above). `.afterLoginRoute(...)` and `.passwordResetRoute(...)` are
deprecated: nothing reads them, and `install()` reports `vaadin/route-hint-not-consumed`
(WARNING, ERROR in STRICT). Implement `navigateToApp()` of the `LoginView` subclass and link the
password-reset view from it instead.

### Translating the login view and the logout confirmation (00.84.20)

The library `LoginView` and the confirmation of `AbstractOidcLogoutView` (module
`jCustos-identity-oidc-vaadin`) look their texts up in the application's Vaadin `I18NProvider`.
An application that ships `src/main/resources/vaadin-i18n/translations_de.properties` with
these keys sees them in German without writing a subclass; a key without a translation keeps the
English text of 00.84.00, so an application without translations sees no change.

| Key | English fallback | Where |
|---|---|---|
| `jcustos.login.title` | Sign In | heading of the login form |
| `jcustos.login.username.label` | Username | label of the username field |
| `jcustos.login.username.placeholder` | Enter your username | placeholder of the username field |
| `jcustos.login.password.label` | Password | label of the password field |
| `jcustos.login.password.placeholder` | Enter your password | placeholder of the password field |
| `jcustos.login.remember-me` | Remember me | the remember-me checkbox - hidden unless the view overrides `offerRememberMe()` (since 00.87.00) and wires `onRememberMe(SubjectId)` |
| `jcustos.login.sign-in` | Sign In | the sign-in button |
| `jcustos.login.clear` | Clear | the button that empties the fields |
| `jcustos.logout.confirmation.message` | Do you want to sign out? | text above the confirmation button of the OIDC logout route |
| `jcustos.logout.confirmation.button` | Sign out | the confirmation button of the OIDC logout route |
| `jcustos.error.reference` | An unexpected error occurred. Please quote reference {0} when you report it. | notification of `JCustosErrorHandler` and page of `JCustosInternalErrorView`; `{0}` is the reference |

Only `jcustos.error.reference` takes a parameter. The keys are constants as well:
`LoginView.KEY_*` and `AbstractOidcLogoutView.KEY_CONFIRMATION_*`. The login view follows the
locale of the UI - it translates itself again when `UI.setLocale(...)` changes it. An override of
`confirmationMessage()` or `confirmationButtonText()` wins over the translation. A translation
counts as missing when the provider answers with the key (Vaadin's `!{key}!`, `!de: key` or the
bare key), with a blank text or with an exception.

Keep an English bundle, even an empty one (`translations_en.properties`), when the default
locale of the server is not English: without it `ResourceBundle` falls back to the bundle of the
JVM's default locale, and an English visitor on a German server would see German texts.

### Translating the session inventory (00.87.00)

`SessionManagementView` - and with it the `/session-management` route of `jCustos-dx-vaadin` -
looks its texts up in the same `I18NProvider`. A key without a translation keeps the English
text the view showed before 00.87.00, so an application without translations sees no change.

| Key | English fallback | Where |
|---|---|---|
| `jcustos.sessions.title` | Active Sessions | heading of the view |
| `jcustos.sessions.description.tenant` | Sessions of your tenant. Revoke hands ... | explanation below the heading of a view limited to the administrator's tenant - the default (SC019) |
| `jcustos.sessions.description` | Inventory of every persisted session of every tenant. Revoke hands ... | explanation below the heading of a view over every tenant (`SessionManagementScope.allTenants()`) |
| `jcustos.sessions.tenant-unresolved` | Your tenant could not be determined, so no sessions are listed. | notice below the grid when the administrator's tenant cannot be resolved (SC019) |
| `jcustos.sessions.listing-refused` | You lack the permission to see the sessions. | notice below the grid when the signed-in subject does not meet the view's requirement - by default the permission `admin:sessions` (SC092) |
| `jcustos.sessions.truncated` | Only {0} sessions are listed: the active ones first, the newest first. | notice below the grid when more than `MAX_LISTED_SESSIONS` (500) records exist; `{0}` is that number. The grid sorts before it cuts (`LISTING_ORDER`): `ACTIVE`, then `EXPIRED`, then `REVOKED`, each newest first (SC019) |
| `jcustos.sessions.column.tenant` | Tenant | column header |
| `jcustos.sessions.column.subject` | Subject | column header |
| `jcustos.sessions.column.session-id` | Session id | column header; the column shows the `SessionRef` reference, never the session id |
| `jcustos.sessions.column.status` | Status | column header |
| `jcustos.sessions.column.created-at` | Created at | column header |
| `jcustos.sessions.column.last-activity` | Last activity | column header |
| `jcustos.sessions.column.version` | Version | column header |
| `jcustos.sessions.column.action` | Action | column header |
| `jcustos.sessions.revoke` | Revoke | caption of the Revoke button of each row |
| `jcustos.sessions.status.active` / `.expired` / `.revoked` | ACTIVE / EXPIRED / REVOKED | status names in the status column |

Only `jcustos.sessions.truncated` takes a parameter. The keys are the constants `SessionManagementView.KEY_*`
(`KEY_STATUS_PREFIX` for the status names). The view follows `UI.setLocale(...)`: headers, status
names and the Revoke captions are translated again. Tenant, subject, session reference,
timestamps and version are data and stay untranslated.

### A second factor after the password (00.86.00, experimental)

`LoginView` asks `afterCredentialsVerified()` once the password was verified and the attempt
confirmed. The default completes the login as before. To ask for a second factor, answer from
the security-key policy and name the route of a `SecondFactorView` subclass:

```java
@Route("login")
public final class MyLoginView extends LoginView {

  @Override
  protected LoginContinuation afterCredentialsVerified() {
    MyUser user = (MyUser) CurrentSubject.current().orElseThrow();
    return LoginContinuation.forAccount(evaluator, inventorySource, accountStateStore, rpId,
        Clock.systemUTC(), TenantId.DEFAULT, SubjectId.of(user.id()), user.roleNames(),
        MySecondFactorView.class);
  }
  // checkCredentials(), navigateToApp(), reactOnFailedLogin() as before
}

@PublicRoute   // only with deny-by-default; the view grants nothing
@Route("second-factor")
public final class MySecondFactorView extends SecondFactorView {

  @Override protected Class<? extends Component> loginNavigationTarget() { return MyLoginView.class; }
  @Override public void navigateToApp() { UI.getCurrent().navigate(DashboardView.class); }
  // factorComponent(factor, pending): the components of the factor adapters
}
```

Pass a `StoreSecondFactorInventorySource` (or `WebAuthnServices.inventory()`) as
`inventorySource`. `forAccount` asks for the factors the merged rule accepts and the account
holds. An account that holds no second factor at all completes with the password, so that it can
enrol during the enrolment period; its roles with a requirement stay withheld. Since 00.87.00
(SC001) an account that holds a second factor the rule does not accept - a TOTP credential or a
synced passkey after it received a role with a hardware requirement, a key outside a tightened
allow list, any factor under a passwordless rule - is refused with
`second-factor/held-factor-not-accepted`; it is never let in with the password alone. Restore its
access with an enrolment link for a compliant key, or by taking the role back. A custom
`SecondFactorInventorySource` must override `heldFactors(tenant, subject)`: the default treats
every account as holding a factor, which refuses the enrolment case as well.

The password window of the first enrolment ends with the enrolment period (Architecture 5.1,
SC004, 00.87.00). The variant with `accountStateStore` and `rpId` shown above reads the
deadline the `SecurityKeyRequirementTracker` recorded and refuses an account without any second
factor once its period has ended - or when no deadline was recorded - with
`webauthn/enrolment-overdue`; an administrator issues an enrolment link to restore its access.
An account with an accepted factor is asked for it as before, also after the period. The
variant without the account states cannot tell the period and keeps completing with the
password; prefer the one above.

A factor adapter verifies the factor against `pending.subject()` of the state it was handed
and then calls `completeLogin(proof)`, or `reportFailedFactor(factor, failureCode)` after a
failed attempt. The view passes that same state on to `SecondFactorLogin`: if another tab of the
session has started a login for another account meanwhile, the factor is refused
(`second-factor/pending-mismatch`) and nobody is signed in. `reportFailedFactor` publishes the
audit event `SecondFactorFailedAfterPassword`; its count (five per pending login) starts again
with each correct password, so the adapter also consults the `SignInPathPolicies` policy of its
path before every attempt and informs it afterwards.

Until the second factor completes the login no subject is bound, the session id is not rotated
and `navigateToApp()` is not called; the pending login expires after two minutes
(`secondFactorTimeout()`). The texts of the second-factor view:

| Key | English fallback | German (example for `translations_de.properties`) |
|---|---|---|
| `jcustos.webauthn.second-factor.title` | Second factor | Zweiter Faktor |
| `jcustos.webauthn.second-factor.prompt` | Confirm your sign-in with a second factor. | Bestätigen Sie die Anmeldung mit einem zweiten Faktor. |
| `jcustos.webauthn.second-factor.choice` | Method | Verfahren |
| `jcustos.webauthn.second-factor.security-key` | Security key | Sicherheitsschlüssel |
| `jcustos.webauthn.second-factor.totp` | Authenticator app (TOTP) | Authenticator-App (TOTP) |
| `jcustos.webauthn.second-factor.use-recovery-code` | Use a recovery code | Wiederherstellungscode verwenden |
| `jcustos.webauthn.second-factor.not-available` | This method is not available here. | Dieses Verfahren steht hier nicht zur Verfügung. |
| `jcustos.webauthn.second-factor.cancel` | Cancel | Abbrechen |

None takes a parameter; the keys are the constants `SecondFactorView.KEY_*`.

#### Recovery codes (00.86.00, experimental)

Recovery codes replace a lost security key or authenticator app once. One
`DefaultRecoveryCodeService` (package `eu.jsentinel.jcustos.credential.webauthn.recovery`)
serves both; accounts whose rule has a hardware requirement get none (decision WebAuthn-5):

```java
SingleUseTokenStore<RecoveryCodeRecord> recoveryCodeStore =
    storage.recoveryCodeStore(policy.recoveryCodeCount());     // EclipseStoreJCustosStorage: survives a restart
RecoveryCodeService recoveryCodes = new DefaultRecoveryCodeService(
    recoveryCodeStore,
    PasswordHashingServices.defaults(),                        // the codes are KDF-hashed
    RecoveryCodeEligibility.byRoles(evaluator, roleAssignmentStore),
    stepUpService,                                             // a new generation needs a fresh proof
    signInPathPolicies)                                        // own counter: SignInPath.RECOVERY_CODE
    .withCodeCount(policy.recoveryCodeCount())
    .withAbuseDetection(abuseDetection);                       // 00.87.00 (SC109): limits new generations
```

Since 00.87.00 (SC109) `withAbuseDetection` counts every new generation as
`AbuseAttemptType.RECOVERY_CODE_GENERATION` per account: `AbuseLimitsPolicy.defaults()` allows
three per hour - the fourth is delayed, and the service refuses a delay like a block (SC183) -,
the fourth is answered `RecoveryCodeError.Throttled`, and `RecoveryCodesPanel`
shows `jcustos.webauthn.recovery.throttled`. The store keeps one retired generation per account,
so a code of the generation just replaced is still refused as retired.

The codes have to survive a restart: the holder wrote them down, and needs them exactly when the
key is lost - typically long after the next deployment. `recoveryCodeStore(codesPerGeneration)`
keeps them in the Eclipse-Store storage with room for as many accounts as the storage's bound
(`openAt(path, maxEntriesPerStore)`, 100 000 by default), each with a full generation; pass the
number of codes the service issues. A `new InMemorySingleUseTokenStore<>()` loses every code with
the process and holds 100 000 codes, that is 10 000 accounts: use it in tests only. Name the store
in the bundle as well (`WebAuthnServices.Builder.recoveryCodes(recoveryCodeStore)`, see "Wiring
through the bootstrap"), so that the bootstrap reports an in-memory store as
`webauthn/in-memory-store` (refused in `STRICT`). Capacity, heap sizing and the conditions under
which an account can always replace its codes are described in
`docs/operations/second-factors.md`, section "Recovery codes".

The second-factor view offers the shipped component for the recovery-code factor; the account
page embeds `RecoveryCodesPanel`, which creates a new generation (ten codes by default, shown
exactly once; every older code becomes invalid):

```java
@Override
protected Optional<Component> factorComponent(ProofMethod factor, PendingSecondFactor pending) {
  return switch (factor) {
    case RECOVERY_CODE -> Optional.of(recoveryCodeComponent(recoveryCodes, pending));
    default -> Optional.empty();   // security key, TOTP: their adapters
  };
}

// on the account page
add(new RecoveryCodesPanel(recoveryCodes));
```

`onRecoveryCodeRedeemed(redemption)` runs before the login completes (default: a notification
when fewer than three codes are left). The component redeems a code only while the pending
login is still valid: after its two minutes, or once another tab replaced it, the code is not
checked and stays unused, and the view returns to the login; `RecoveryCodesPanel.onFreshProofRequired(...)` is the
place to open the step-up dialog. Until the holder clicks "Done" (or the panel is detached),
the new codes sit as text in the session's server-side component tree; an application that
persists or replicates sessions serialises them with the session, so it should keep that window
short. The texts:

| Key | English fallback | German (example for `translations_de.properties`) |
|---|---|---|
| `jcustos.webauthn.recovery.title` | Recovery codes | Wiederherstellungscodes |
| `jcustos.webauthn.recovery.remaining` | Unused recovery codes: {0} | Ungenutzte Wiederherstellungscodes: {0} |
| `jcustos.webauthn.recovery.generate` | Create new recovery codes | Neue Wiederherstellungscodes erzeugen |
| `jcustos.webauthn.recovery.shown-once` | Write these codes down now. They are shown only once. Creating new codes makes all older codes invalid. | Notieren Sie diese Codes jetzt. Sie werden nur einmal angezeigt. Neue Codes machen alle älteren ungültig. |
| `jcustos.webauthn.recovery.done` | Done | Fertig |
| `jcustos.webauthn.recovery.not-allowed` | Recovery codes are not available for this account. An administrator restores access if your keys are lost. | Für dieses Konto gibt es keine Wiederherstellungscodes. Bei Verlust der Schlüssel stellt ein Administrator den Zugang wieder her. |
| `jcustos.webauthn.recovery.fresh-proof-required` | Confirm your sign-in with a second factor first, then create the codes. | Bestätigen Sie die Anmeldung zuerst mit einem zweiten Faktor und erzeugen Sie die Codes dann erneut. |
| `jcustos.webauthn.recovery.unavailable` | Recovery codes cannot be managed at the moment. Please try again later. | Wiederherstellungscodes können derzeit nicht verwaltet werden. Bitte versuchen Sie es später erneut. |
| `jcustos.webauthn.recovery.not-signed-in` | Sign in to manage your recovery codes. | Melden Sie sich an, um Ihre Wiederherstellungscodes zu verwalten. |
| `jcustos.webauthn.recovery.code` | Recovery code | Wiederherstellungscode |
| `jcustos.webauthn.recovery.confirm` | Confirm | Bestätigen |
| `jcustos.webauthn.recovery.rejected` | The recovery code was not accepted. | Der Wiederherstellungscode wurde nicht angenommen. |
| `jcustos.webauthn.recovery.throttled` | Too many attempts. Please try again later. | Zu viele Versuche. Bitte versuchen Sie es später erneut. |
| `jcustos.webauthn.recovery.check-unavailable` | The recovery code cannot be checked at the moment. Please try again later. | Der Wiederherstellungscode kann derzeit nicht geprüft werden. Bitte versuchen Sie es später erneut. |
| `jcustos.webauthn.recovery.running-low` | Only {0} recovery codes are left. Create new ones on your account page. | Es sind nur noch {0} Wiederherstellungscodes übrig. Erzeugen Sie auf Ihrer Kontoseite neue. |
| `jcustos.webauthn.recovery.login-expired` | The sign-in has expired. Please sign in again. | Die Anmeldung ist abgelaufen. Bitte melden Sie sich erneut an. |

`remaining` and `running-low` take the number as parameter `{0}`; the keys are the constants
`RecoveryCodesPanel.KEY_*` and `RecoveryCodeSecondFactor.KEY_*`.

#### TOTP: authenticator app (00.86.00, experimental)

TOTP (RFC 6238) is a second factor next to security keys for roles without a hardware
requirement (decision TOTP-1 a). The services live in `jCustos-core`
(`eu.jsentinel.jcustos.authentication.totp.service`); the Vaadin components ship with
`jCustos-vaadin` (`eu.jsentinel.jcustos.totp.vaadin`) and need no further dependency - the QR
code comes from jCustos' own encoder (decision TOTP-2 a):

```java
TotpCredentialStore credentials = new InMemoryTotpCredentialStore();   // or the Eclipse Store adapter
SingleUseTokenStore<TotpEnrolmentRecord> enrolments = new InMemorySingleUseTokenStore<>();
TotpSecretCipher cipher = AesGcmTotpSecretCipher.fromDirectory(Path.of("/run/secrets"))
    .activeKeyId("totp-2026")                                          // a file of mode 600, like the pepper
    .load();
TotpEligibility eligibility = TotpEligibility.byRoles(evaluator, roleAssignmentStore);

TotpEnrolmentService totpEnrolment = new TotpEnrolmentService(credentials, enrolments, cipher,
        eligibility, stepUpService, signInPathPolicies, "Example App")
    .withOtherSecondFactors(OtherSecondFactors.securityKeys(keyStore, rpId)
        .or(OtherSecondFactors.recoveryCodes(recoveryCodes)))
    .withEnrolmentStatus(securityKeyAccountService)    // 00.87.00: no first enrolment after the period
    .withChangeListener(revokingCredentialChangeListener);  // a removal ends the sessions of a lost phone
TotpVerificationService totpVerification = new TotpVerificationService(credentials, cipher,
    eligibility, stepUpService, signInPathPolicies);
TotpAdministration totpAdministration = new TotpAdministration(credentials, enrolments,
    stepUpService).withChangeListener(revokingCredentialChangeListener);
    // required (00.87.00): without it every reset is refused; the RevokingCredentialChangeListener
    // is built with .versionStore(...) and .failClosed(), see "The security keys on the account page" below
```

Second factor and account page:

```java
@Override
protected Optional<Component> factorComponent(ProofMethod factor, PendingSecondFactor pending) {
  return switch (factor) {
    case TOTP -> Optional.of(totpComponent(totpVerification, pending));
    case RECOVERY_CODE -> Optional.of(recoveryCodeComponent(recoveryCodes, pending));
    default -> Optional.empty();
  };
}

// on the account page, next to the security keys and the recovery codes
// the second argument is what the app shows: the user name or e-mail address, never the
// internal subject id - there is deliberately no default
add(new TotpEnrolmentPanel(totpEnrolment, bound -> emailOf(bound.subject())) {
  @Override protected void onFreshProofRequired(StepUpRequirement requirement) {
    new TotpStepUpDialog(totpVerification, requirement, "account", this::retryPending, () -> { })
        .open();
  }
});
```

- **Set-up.** The panel shows the `otpauth` URI as a QR code (SVG, error correction level M)
  and the key in groups of four for manual entry; the first code from the app activates it. A
  first set-up of an account without any second factor accepts a fresh password; setting up
  again and removing need a fresh second factor. QR code and key leave the page once the
  set-up is confirmed, cancelled or the panel is detached. While shown they are part of the
  session's component state: the service's `SecretValue` copies of URI and key are destroyed
  once rendered, but the SVG markup and the grouped key stay as Java strings until then.
  An account name that is blank or contains a colon or a control character starts nothing
  (log code `totp/account-name-invalid`, message `…enrolment.unavailable`).
- **Sign-in.** The TOTP component checks the code for the pending login's account; a wrong or
  replayed code shows one generic message and counts against the pending login and on the TOTP
  path (five failures per account in 15 minutes, independent of password and security key).
  An expired or replaced pending login checks no code; the view returns to the login.
  When the pending login offers recovery codes, "Lost your app? Use a recovery code" switches
  to them.
- **Step-up.** `TotpStepUpDialog` fits `StepUpGuard.installForEveryUi(service, ...)` like
  `StepUpDialog`; with security keys use `new StepUpDialog(...).withTotp(totpVerification)`.
  When the requirement accepts only TOTP, that dialog hides the key button and its prompt asks
  for the code (`jcustos.webauthn.step-up.prompt-totp`).
  A requirement above multi-factor (`PHISHING_RESISTANT`, `HARDWARE_BOUND`) is never met by a
  code. A code that locks the TOTP path ends the session (`StepUpLockedOut`).
- **Administration.** Subclass `TotpAdministrationView` with `@Route` and
  `@RequiresPermission(TotpAdministration.PERMISSION)` (`admin:second-factors`); the view
  re-checks the permission on every lookup and reset, asks for a reason and refuses the
  administrator's own account.

| Key | English fallback | German (example for `translations_de.properties`) |
|---|---|---|
| `jcustos.totp.enrolment.title` | Authenticator app | Authenticator-App |
| `jcustos.totp.enrolment.status-none` | No authenticator app is set up. | Es ist keine Authenticator-App eingerichtet. |
| `jcustos.totp.enrolment.status-active` | An authenticator app is set up (since {0}). | Eine Authenticator-App ist eingerichtet (seit {0}). |
| `jcustos.totp.enrolment.start` | Set up authenticator app | Authenticator-App einrichten |
| `jcustos.totp.enrolment.start-again` | Set up again | Neu einrichten |
| `jcustos.totp.enrolment.remove` | Remove | Entfernen |
| `jcustos.totp.enrolment.instructions` | Scan the QR code with your authenticator app or enter the key by hand. Then enter the code the app shows. | Scannen Sie den QR-Code mit Ihrer Authenticator-App oder geben Sie den Schlüssel von Hand ein. Geben Sie danach den Code ein, den die App anzeigt. |
| `jcustos.totp.enrolment.qr-label` | QR code for your authenticator app | QR-Code für Ihre Authenticator-App |
| `jcustos.totp.enrolment.manual-key` | Key: {0} | Schlüssel: {0} |
| `jcustos.totp.enrolment.expires` | Complete the set-up by {0}. | Schließen Sie die Einrichtung bis {0} ab. |
| `jcustos.totp.enrolment.code` | Code from the app | Code aus der App |
| `jcustos.totp.enrolment.confirm` | Activate | Aktivieren |
| `jcustos.totp.enrolment.cancel` | Cancel | Abbrechen |
| `jcustos.totp.enrolment.remove-question` | Remove the authenticator app? Codes from it will no longer be accepted. | Authenticator-App entfernen? Codes aus dieser App werden danach nicht mehr angenommen. |
| `jcustos.totp.enrolment.confirm-remove` | Remove app | App entfernen |
| `jcustos.totp.enrolment.keep` | Keep | Behalten |
| `jcustos.totp.enrolment.activated` | The authenticator app is set up. | Die Authenticator-App ist eingerichtet. |
| `jcustos.totp.enrolment.removed` | The authenticator app was removed. | Die Authenticator-App wurde entfernt. |
| `jcustos.totp.enrolment.code-rejected` | The code was not accepted. Check the time on your device and try again. | Der Code wurde nicht angenommen. Prüfen Sie die Uhrzeit Ihres Geräts und versuchen Sie es erneut. |
| `jcustos.totp.enrolment.expired` | The set-up has expired. Please start again. | Die Einrichtung ist abgelaufen. Bitte beginnen Sie erneut. |
| `jcustos.totp.enrolment.fresh-proof` | Confirm your sign-in first, then try again. | Bestätigen Sie zuerst Ihre Anmeldung und versuchen Sie es dann erneut. |
| `jcustos.totp.enrolment.not-allowed` | An authenticator app cannot be used for this account. | Für dieses Konto kann keine Authenticator-App verwendet werden. |
| `jcustos.totp.enrolment.removal-refused` | The authenticator app cannot be removed: your account needs a second factor. | Die Authenticator-App kann nicht entfernt werden: Ihr Konto benötigt einen zweiten Faktor. |
| `jcustos.totp.enrolment.throttled` | Too many attempts. Please try again later. | Zu viele Versuche. Bitte versuchen Sie es später erneut. |
| `jcustos.totp.enrolment.unavailable` | The authenticator app cannot be changed at the moment. Please try again later. | Die Authenticator-App kann derzeit nicht geändert werden. Bitte versuchen Sie es später erneut. |
| `jcustos.totp.enrolment.not-signed-in` | Please sign in first. | Bitte melden Sie sich zuerst an. |
| `jcustos.totp.second-factor.code` | Code from your authenticator app | Code aus Ihrer Authenticator-App |
| `jcustos.totp.second-factor.confirm` | Confirm | Bestätigen |
| `jcustos.totp.second-factor.use-recovery-code` | Lost your app? Use a recovery code | App verloren? Wiederherstellungscode verwenden |
| `jcustos.totp.second-factor.rejected` | The code was not accepted. | Der Code wurde nicht angenommen. |
| `jcustos.totp.second-factor.throttled` | Too many attempts. Please try again later. | Zu viele Versuche. Bitte versuchen Sie es später erneut. |
| `jcustos.totp.second-factor.unavailable` | The code cannot be checked at the moment. Please try again later. | Der Code kann derzeit nicht geprüft werden. Bitte versuchen Sie es später erneut. |
| `jcustos.totp.second-factor.login-expired` | The sign-in has expired. Please sign in again. | Die Anmeldung ist abgelaufen. Bitte melden Sie sich erneut an. |
| `jcustos.totp.step-up.title` | Confirmation required | Bestätigung erforderlich |
| `jcustos.totp.step-up.prompt` | Confirm this step with a code from your authenticator app. | Bestätigen Sie diesen Schritt mit einem Code aus Ihrer Authenticator-App. |
| `jcustos.totp.step-up.code` | Code from your authenticator app | Code aus Ihrer Authenticator-App |
| `jcustos.totp.step-up.confirm` | Confirm with code | Mit Code bestätigen |
| `jcustos.totp.step-up.cancel` | Cancel | Abbrechen |
| `jcustos.totp.step-up.rejected` | The code was not accepted. | Der Code wurde nicht angenommen. |
| `jcustos.totp.step-up.throttled` | Too many attempts. Please try again later. | Zu viele Versuche. Bitte versuchen Sie es später erneut. |
| `jcustos.totp.step-up.not-offered` | This step cannot be confirmed with your authenticator app. | Dieser Schritt kann nicht mit Ihrer Authenticator-App bestätigt werden. |
| `jcustos.totp.step-up.unavailable` | The code cannot be checked at the moment. Please try again later. | Der Code kann derzeit nicht geprüft werden. Bitte versuchen Sie es später erneut. |
| `jcustos.totp.admin.title` | Authenticator apps | Authenticator-Apps |
| `jcustos.totp.admin.account` | Account (subject id) | Konto (Subject-ID) |
| `jcustos.totp.admin.show` | Show | Anzeigen |
| `jcustos.totp.admin.account-line` | Account: {0} | Konto: {0} |
| `jcustos.totp.admin.status-active` | An authenticator app is set up (since {0}). | Eine Authenticator-App ist eingerichtet (seit {0}). |
| `jcustos.totp.admin.status-none` | No authenticator app is set up. | Es ist keine Authenticator-App eingerichtet. |
| `jcustos.totp.admin.reason` | Reason | Begründung |
| `jcustos.totp.admin.reset` | Reset authenticator app | Authenticator-App zurücksetzen |
| `jcustos.totp.admin.confirm-question` | Reset the authenticator app of {0}? The holder sets it up again after the next sign-in. | Authenticator-App von {0} zurücksetzen? Das Konto richtet sie nach der nächsten Anmeldung neu ein. |
| `jcustos.totp.admin.confirm` | Reset | Zurücksetzen |
| `jcustos.totp.admin.cancel` | Cancel | Abbrechen |
| `jcustos.totp.admin.reset-done` | The authenticator app was reset. | Die Authenticator-App wurde zurückgesetzt. |
| `jcustos.totp.admin.reason-required` | Please enter a reason. | Bitte geben Sie eine Begründung ein. |
| `jcustos.totp.admin.account-required` | Please enter an account. | Bitte geben Sie ein Konto ein. |
| `jcustos.totp.admin.self-refused` | Your own authenticator app is reset by another administrator. | Ihre eigene Authenticator-App setzt ein anderer Administrator zurück. |
| `jcustos.totp.admin.fresh-proof` | Confirm your sign-in with a second factor first. | Bestätigen Sie Ihre Anmeldung zuerst mit einem zweiten Faktor. |
| `jcustos.totp.admin.not-enrolled` | This account has no authenticator app. | Dieses Konto hat keine Authenticator-App. |
| `jcustos.totp.admin.not-permitted` | You may not administer authenticator apps. | Sie dürfen Authenticator-Apps nicht verwalten. |
| `jcustos.totp.admin.not-signed-in` | Please sign in first. | Bitte melden Sie sich zuerst an. |
| `jcustos.totp.admin.unavailable` | The authenticator app cannot be reset at the moment. Please try again later. | Die Authenticator-App kann derzeit nicht zurückgesetzt werden. Bitte versuchen Sie es später erneut. |

`status-active`, `manual-key`, `expires`, `account-line` and `confirm-question` take a parameter
`{0}`; the keys are the `KEY_*` constants of `TotpEnrolmentPanel`, `TotpSecondFactor`,
`TotpStepUpForm`, `TotpStepUpDialog` and `TotpAdministrationView`.

#### Security keys and passkeys (00.86.00, experimental)

Add the opt-in module `eu.jsentinel:jCustos-webauthn-vaadin` (it brings `jCustos-webauthn` and
with it webauthn4j). The operational entry point is `DefaultWebAuthnCeremonyService`, the
implementation of the core SPI `WebAuthnCeremonyService`; the Vaadin components receive it
together with the tenant and the configured origin as `SecurityKeyCeremonies`:

```java
WebAuthnConfiguration relyingParty = WebAuthnConfiguration
    .builder("login.example.org", "Example")
    .origin("https://login.example.org")          // configured, never taken from request headers
    .build();
SignInPathPolicies signInPathPolicies = SignInPathPolicies
    .builder(JCustosServiceResolver.loginAttemptPolicy())
    .signInGate(new CredentialStatusSignInGate(credentialStore)) // administrative lock (G07)
    .build();
WebAuthnCeremonyService ceremonies = DefaultWebAuthnCeremonyService
    .builder(relyingParty, credentialStore, accountStateStore,
        SecurityKeyRules.of(evaluator, roleAssignmentStore, JCustosServiceResolver::roleHierarchy))
    .signInPaths(signInPathPolicies)              // SignInPath.SECURITY_KEY: lockout + account gate
    .abuseDetection(abuseDetectionService)        // optional: share the volume counters
    .build();
SecurityKeyCeremonies keys = SecurityKeyCeremonies.of(ceremonies, "https://login.example.org");
```

**Do not leave out `.signInPaths(...)`.** Without it the service uses
`SignInPathPolicies.of(JCustosServiceResolver.loginAttemptPolicy())`: the security-key path is
throttled, but **no account gate is asked** (`SubjectSignInGate.allowAll()`, gap G07). An
account that an administrator has locked or disabled then still signs in with its passkey,
unless the application's `SubjectLookup` of `SecurityKeyLoginSupport` refuses it. Configure a
gate over the credential store as above, or your own `SubjectSignInGate`.

Every ceremony start - also the passwordless one, which nobody has signed in for yet - passes a
volume throttle per client address and globally (`AbuseAttemptType.WEBAUTHN_CEREMONY_START`; the
passwordless start, since 00.87.00, as `WEBAUTHN_PASSWORDLESS_START` with a capacity budget of its
own in the ceremony store, so that anonymous starts cannot refuse the second factor or the
step-up of a signed-in person), and the refusals of a passwordless sign-in before the signature check count on the client address
(`WEBAUTHN_ASSERTION`). Failed signature checks count on the account (`WEBAUTHN_ASSERTION` per
user name), and every finished registration counts per account and client address
(`WEBAUTHN_REGISTRATION`). A refusal is `CeremonyError.Throttled`: a block carries its block
length, a refusal at the step-up threshold the window of the limit - with the defaults an account
is refused from its tenth failed signature check within 15 minutes, for at most 15 minutes. The
default is an in-memory `InMemoryAbuseDetectionService` with
`AbuseLimitsPolicy.defaults()` per service instance; in a cluster pass a shared one with
`.abuseDetection(...)`. The client address comes from the registered `ClientAddressResolver`.

A registration from a session needs a fresh proof of the account. The ceremonies of this module
are bound to the HTTP session id (the UI and the pending login form the scope within it), so the
session assurance is found by the session reference of the binding:

```java
.freshProof(FreshProofCheck.fromAssuranceStore(assuranceStore,
    binding -> Optional.of(SessionId.of(binding.sessionRef()))), Duration.ofMinutes(5))
```

The second factor: extend `SecurityKeySecondFactorView` instead of `SecondFactorView`; it shows
the security-key button for `SECURITY_KEY` and asks `otherFactorComponent(...)` for the rest.

```java
@PublicRoute
@Route("second-factor")
public final class MySecondFactorView extends SecurityKeySecondFactorView {
  @Override protected SecurityKeyCeremonies securityKeyCeremonies() { return KEYS; }
  @Override protected Optional<Component> otherFactorComponent(ProofMethod factor,
                                                              PendingSecondFactor pending) {
    return factor == ProofMethod.RECOVERY_CODE
        ? Optional.of(recoveryCodeComponent(recoveryCodes, pending)) : Optional.empty();
  }
  @Override protected Class<? extends Component> loginNavigationTarget() { return MyLoginView.class; }
  @Override public void navigateToApp() { UI.getCurrent().navigate(DashboardView.class); }
}
```

The passwordless sign-in: add `SecurityKeyLoginSupport` to the login form. It needs the
application's subject object of the account the passkey proves - what `checkCredentials()`
binds after a password:

```java
public MyLoginView() {
  setCustomElements(new SecurityKeyLoginSupport(KEYS,
      (tenant, account) -> users.findById(account.value()), this::navigateToApp));
}
```

The browser talks to the server only through Vaadin's own channel (`WebAuthnBridge`, JavaScript
module `./jcustos/webauthn.js`); there is no extra endpoint. WebAuthn needs a secure context:
HTTPS, or `http://localhost` during development. A passwordless sign-in is allowed only for
accounts whose rule permits it (`SecurityKeyMode.PASSWORDLESS` or `EITHER`); every refusal shows
the same message, and the precise reason is in the audit trail. Texts:

| Key | English fallback | German (example for `translations_de.properties`) |
|---|---|---|
| `jcustos.webauthn.login.passkey` | Sign in with a passkey | Mit Passkey anmelden |
| `jcustos.webauthn.second-factor.use-key` | Use security key | Mit Sicherheitsschlüssel bestätigen |
| `jcustos.webauthn.error.cancelled` | The confirmation with the security key was cancelled. | Die Bestätigung mit dem Sicherheitsschlüssel wurde abgebrochen. |
| `jcustos.webauthn.error.rejected` | The security key was not accepted. | Der Sicherheitsschlüssel wurde nicht angenommen. |
| `jcustos.webauthn.error.not-registered` | No usable security key is registered. | Es ist kein verwendbarer Sicherheitsschlüssel registriert. |
| `jcustos.webauthn.error.unsupported` | This browser does not support security keys. | Dieser Browser unterstützt keine Sicherheitsschlüssel. |
| `jcustos.webauthn.error.insecure-context` | Security keys need a secure connection (HTTPS). | Sicherheitsschlüssel erfordern eine sichere Verbindung (HTTPS). |
| `jcustos.webauthn.error.already-registered` | This security key is already registered. | Dieser Sicherheitsschlüssel ist bereits registriert. |
| `jcustos.webauthn.error.throttled` | Too many attempts. Please try again later. | Zu viele Versuche. Bitte versuchen Sie es später erneut. |
| `jcustos.webauthn.error.expired` | The confirmation took too long. Please try again. | Die Bestätigung hat zu lange gedauert. Bitte versuchen Sie es erneut. |
| `jcustos.webauthn.error.unavailable` | Security keys cannot be checked at the moment. Please try again later. | Sicherheitsschlüssel können derzeit nicht geprüft werden. Bitte versuchen Sie es später erneut. |
| `jcustos.webauthn.second-factor.login-expired` | The sign-in has expired. Please sign in again. | Die Anmeldung ist abgelaufen. Bitte melden Sie sich erneut an. |

None takes a parameter; the keys are `SecurityKeyLoginSupport.KEY_PASSKEY`,
`SecurityKeySecondFactor.KEY_USE_KEY` and the constants of `SecurityKeyMessages`.

##### The security keys on the account page (S4c)

`SecurityKeyManagementPanel` lists the keys of the signed-in account (name, device-bound key or
synchronised passkey, registration, last use, status), adds keys, renames and removes them. It
needs the account service of `jCustos-core` and the ceremonies of the sign-in:

```java
SecurityKeyAccountService keyAccounts = new DefaultSecurityKeyAccountService(
    credentialStore, accountStateStore, evaluator, roleAssignmentStore,
    stepUpService,                                  // removal: a fresh security key, TOTP or recovery code
    "login.example.org")                            // the RP ID
    .withChangeListener(revokingCredentialChangeListener);   // ends sessions and tokens; required for the administrative reset (S6),
                                                             // built with .versionStore(...) and .failClosed()

// on the account page
add(new SecurityKeyManagementPanel(keyAccounts, KEYS));
```

**A further key needs a second factor (SC049, 00.87.00).** The password alone opens only the first
key of an account without a second factor. An account that already holds a usable key - or TOTP or
recovery codes, reported by `otherSecondFactors(OtherSecondFactors.totp(totpStore)
.or(OtherSecondFactors.recoveryCodes(recoveryCodes)))` on the ceremony service builder - registers
another key only after a fresh proof with a key, TOTP or a recovery code; the panel then shows
"Confirm with one of your security keys first." and its confirm-with-key button. A role that needs
two keys registers the second one after that confirmation with the first. A registration whose
ceremony began before an administrative reset of the keys is refused and started again
(`webauthn/keys-reset`, SC048).

A registration needs a fresh proof in the session (the `freshProof(...)` of the ceremony
service). When the account's role demands two keys, the panel asks for the second one right
after the first; the browser refuses a key that is already registered. The last key the role
requires cannot be removed here (`webauthn/last-required-key`) - only an administrator resets
the keys. Removing one of two keys is always possible; the account then has the enrolment
period (default seven days) to register a replacement, and the role's rights are withheld until
then. Without a fresh second factor, the panel offers to confirm with one of the keys; override
`onFreshProofRequired(...)` to open a step-up dialog of your own, `modelNameOf(aaguid)` to show
model names and `displayZone()` for the time zone of the dates. The texts:

| Key | English fallback | German (example for `translations_de.properties`) |
|---|---|---|
| `jcustos.webauthn.keys.title` | Security keys | Sicherheitsschlüssel |
| `jcustos.webauthn.keys.empty` | No security key is registered yet. | Es ist noch kein Sicherheitsschlüssel registriert. |
| `jcustos.webauthn.keys.add` | Add security key | Sicherheitsschlüssel hinzufügen |
| `jcustos.webauthn.keys.new-label` | Name of the new key (optional) | Name des neuen Schlüssels (optional) |
| `jcustos.webauthn.keys.rename` | Rename | Umbenennen |
| `jcustos.webauthn.keys.label` | Name | Name |
| `jcustos.webauthn.keys.save` | Save | Speichern |
| `jcustos.webauthn.keys.remove` | Remove | Entfernen |
| `jcustos.webauthn.keys.remove.question` | Remove the security key “{0}”? | Den Sicherheitsschlüssel „{0}“ entfernen? |
| `jcustos.webauthn.keys.cancel` | Cancel | Abbrechen |
| `jcustos.webauthn.keys.remove.refused-last` | This is the last security key your role requires. It cannot be removed here; an administrator can reset your keys. | Dies ist der letzte Sicherheitsschlüssel, den Ihre Rolle verlangt. Er kann hier nicht entfernt werden; ein Administrator kann Ihre Schlüssel zurücksetzen. |
| `jcustos.webauthn.keys.remove.refused-passwordless` | This is the last security key of your account, and signing in with a password is switched off. It cannot be removed. | Dies ist der letzte Sicherheitsschlüssel Ihres Kontos, und die Anmeldung mit Passwort ist abgeschaltet. Er kann nicht entfernt werden. |
| `jcustos.webauthn.keys.removed` | The security key was removed. | Der Sicherheitsschlüssel wurde entfernt. |
| `jcustos.webauthn.keys.replacement-period` | Register a replacement key by {0}. Until then the rights of your role are withheld. | Registrieren Sie bis {0} einen Ersatzschlüssel. Bis dahin bleiben die Rechte Ihrer Rolle zurückgehalten. |
| `jcustos.webauthn.keys.added` | The security key was registered. | Der Sicherheitsschlüssel wurde registriert. |
| `jcustos.webauthn.keys.second-required` | Register another security key now - a different one. Your role requires {0} more. | Registrieren Sie jetzt einen weiteren, anderen Sicherheitsschlüssel. Ihre Rolle verlangt noch {0}. |
| `jcustos.webauthn.keys.enrolment-pending` | Your role requires {0} security key(s). Register them by {1}. | Ihre Rolle verlangt {0} Sicherheitsschlüssel. Registrieren Sie diese bis {1}. |
| `jcustos.webauthn.keys.under-provisioned` | {0} of {1} required security keys are registered. Register the missing keys by {2}. | {0} von {1} verlangten Sicherheitsschlüsseln sind registriert. Registrieren Sie die fehlenden bis {2}. |
| `jcustos.webauthn.keys.overdue` | The period to register the required security keys has ended. An administrator can restore your access. | Die Frist zur Registrierung der verlangten Sicherheitsschlüssel ist abgelaufen. Ein Administrator kann Ihren Zugang wiederherstellen. |
| `jcustos.webauthn.keys.overdue-with-keys` (since 00.87.00) | {0} of {1} required security keys are registered, and the period to register them has ended. Confirm with one of your keys, then register the missing ones. | {0} von {1} verlangten Sicherheitsschlüsseln sind registriert, die Frist zur Registrierung ist abgelaufen. Bestätigen Sie mit einem Ihrer Schlüssel und registrieren Sie dann die fehlenden. |
| `jcustos.webauthn.keys.kind.device-bound` | Device-bound security key | Gerätegebundener Sicherheitsschlüssel |
| `jcustos.webauthn.keys.kind.synced` | Synced passkey | Synchronisierter Passkey |
| `jcustos.webauthn.keys.column.created` | Registered {0} | Registriert am {0} |
| `jcustos.webauthn.keys.column.last-used` | Last used {0} | Zuletzt verwendet am {0} |
| `jcustos.webauthn.keys.column.never-used` | Not used yet | Noch nicht verwendet |
| `jcustos.webauthn.keys.status.suspended` | Suspended | Gesperrt |
| `jcustos.webauthn.keys.status.revoked` | Revoked | Widerrufen |
| `jcustos.webauthn.keys.not-counted` | Does not meet the requirement of your role | Erfüllt die Anforderung Ihrer Rolle nicht |
| `jcustos.webauthn.keys.fresh-proof-required` | Confirm with one of your security keys first. | Bestätigen Sie zuerst mit einem Ihrer Sicherheitsschlüssel. |
| `jcustos.webauthn.keys.sign-in-again` | Sign in again to change your security keys. | Melden Sie sich erneut an, um Ihre Sicherheitsschlüssel zu ändern. |
| `jcustos.webauthn.keys.confirm-with-key` | Confirm with security key | Mit Sicherheitsschlüssel bestätigen |
| `jcustos.webauthn.keys.confirmed` | Confirmed. Add the security key now. | Bestätigt. Fügen Sie den Sicherheitsschlüssel jetzt hinzu. |
| `jcustos.webauthn.keys.invalid-label` | Use 1 to 64 characters without line breaks. | Verwenden Sie 1 bis 64 Zeichen ohne Zeilenumbruch. |
| `jcustos.webauthn.keys.not-offered` | Security keys are not available for this account. | Für dieses Konto stehen keine Sicherheitsschlüssel zur Verfügung. |
| `jcustos.webauthn.keys.unavailable` | Security keys cannot be managed at the moment. Please try again later. | Sicherheitsschlüssel können derzeit nicht verwaltet werden. Bitte versuchen Sie es später erneut. |
| `jcustos.webauthn.keys.not-signed-in` | Sign in to manage your security keys. | Melden Sie sich an, um Ihre Sicherheitsschlüssel zu verwalten. |

The keys are the `KEY_…` constants of `SecurityKeyManagementPanel`; the parameters are noted in
their Javadoc.

##### Step-up instead of refusal (S5b)

A route that needs a fresh proof is protected with a fresh-proof policy:

```java
policies.register(JCustosPolicies.requireFreshProof("payments.release",
    StepUpRequirement.securityKey(StepUpRequirement.DEFAULT_MAX_AGE)));   // key only, with UV

@SecureRoute(policy = "payments.release")
@Route("payments/release")
public final class ReleasePaymentsView extends VerticalLayout { /* ... */ }
```

Without anything else the `AuthorizationListener` sends a user without a fresh proof to the
step-up route. The `StepUpGuard` of `jCustos-vaadin-starter` turns this into a dialog: the user
stays on the current view, `StepUpDialog` asks for the security key, and after the key answered
the navigation is repeated. Install it for every UI from your `VaadinServiceInitListener`:

```java
StepUpService stepUps = new StoreBackedStepUpService(assuranceStore);   // the store VaadinAuthenticationAssurance uses
StepUpGuard.installForEveryUi(event.getSource(), (requirement, route, onSatisfied, onCancelled) ->
    new StepUpDialog(KEYS, stepUps, requirement, route, onSatisfied, onCancelled).open());
```

- The guard decides nothing. It opens the dialog only when every restriction of the target and
  its layouts is a `@SecureRoute` and nothing but the fresh proof is missing; after the dialog
  the `AuthorizationListener` evaluates the route as always. A missing role, another
  restriction annotation or a step-up policy without a requirement (`requireStepUp`) is refused
  as before.
- A first navigation (a link from outside, a reload) has no view to stay on: it still goes to
  the step-up route, so keep a step-up view registered (`.stepUpRoute(...)`). The guard opens
  the dialog there and navigates to the original target after the proof. Without a step-up
  view the user ends in the error view, as before.
- `SecuredUi.action(button, onClick).requiresPolicy("payments.release")` stays usable while
  only the fresh proof is missing; the click opens the dialog and runs `onClick` after the
  proof if the policy allows it now. `SecuredUi.button(...)`, `link()`, `menuItem(...)` and
  `component(...)` treat the step-up as a denial, as before.
- Failures count on the account's security-key path. When a failed key reaches the limit, or
  the path was locked already, the dialog ends the session at once (`SessionInvalidated` with
  reason `StepUpLockedOut`). A credential-check gate that is busy under load is no lockout:
  the dialog asks the user to try again later and the session stays.
- Audit: `StepUpChallenged` once per step-up, `StepUpSatisfied` after the key. For a first
  navigation the reroute to the step-up route audits the challenge; the dialog opened there
  does not audit it again.
- Session serialisation: `StepUpChallenger` is not `Serializable`, because the lambda above
  captures services that are not. The guard does not write such a challenger with the session;
  after deserialisation it takes the one `installForEveryUi` registered with the service again.
  A guard installed per UI with `install(ui, challenger)` opens nothing after
  deserialisation - the step-up then goes to the step-up route as without a guard.
- Another proof method plugs in as its own `StepUpChallenger`. For TOTP use
  `new StepUpDialog(...).withTotp(totpVerification)` (key and code in one dialog) or, without
  security keys, `TotpStepUpDialog` (see "TOTP: authenticator app" above).

| Key | English fallback | German (example for `translations_de.properties`) |
|---|---|---|
| `jcustos.webauthn.step-up.title` | Confirmation required | Bestätigung erforderlich |
| `jcustos.webauthn.step-up.prompt` | Confirm this step with your security key. | Bestätigen Sie diesen Schritt mit Ihrem Sicherheitsschlüssel. |
| `jcustos.webauthn.step-up.confirm` | Confirm with security key | Mit Sicherheitsschlüssel bestätigen |
| `jcustos.webauthn.step-up.cancel` | Cancel | Abbrechen |
| `jcustos.webauthn.step-up.not-offered` | This step cannot be confirmed with a security key. | Dieser Schritt kann nicht mit einem Sicherheitsschlüssel bestätigt werden. |
| `jcustos.webauthn.step-up.or-totp` | Or enter a code from your authenticator app. | Oder geben Sie einen Code aus Ihrer Authenticator-App ein. |
| `jcustos.webauthn.step-up.prompt-totp` | Confirm this step with a code from your authenticator app. | Bestätigen Sie diesen Schritt mit einem Code aus Ihrer Authenticator-App. |
| `jcustos.webauthn.step-up.not-enough` | Confirm with your PIN or fingerprint on the security key. | Bestätigen Sie mit Ihrer PIN oder Ihrem Fingerabdruck am Sicherheitsschlüssel. |

The refusals use the `jcustos.webauthn.error.*` texts above.

##### Administration and the enrolment link (S6)

An administrator removes a key of another account or resets all its keys; the reset issues a
one-time enrolment link, with which the holder registers new keys. Wire the administration over
the account service of the account page and give the holder a page for the link:

```java
EnrolmentLinkStore links = EnrolmentLinkStore.inMemory(Clock.systemUTC());   // or the Eclipse Store adapter
// keyAccounts must carry .withChangeListener(revokingCredentialChangeListener) - see above:
// without it every reset is refused (Unavailable), because a reset has to end the account's sessions
DefaultSecurityKeyAdministration administration =
    new DefaultSecurityKeyAdministration(keyAccounts, stepUpService, links,
        recoveryCodeService)                        // a reset retires the open recovery codes
        .withAccountExistence((tenant, subject) ->  // optional: no link for an unknown subject id
            Result.success(credentialStore.findByUsername(subject.value()).isPresent()));
// an application that issues no recovery codes says so explicitly:
// DefaultSecurityKeyAdministration.withoutRecoveryCodes(keyAccounts, stepUpService, links)
EnrolmentLinkRedemption redemption = new EnrolmentLinkRedemption(links, signInPaths,
    accountStateStore,
    EnrolmentPasswordCheck.over(credentialStore, passwordHashing, SubjectId::value),
    "login.example.org")
    .withChangeListener(revokingCredentialChangeListener)    // the redemption ends sessions and tokens
    .withAbuseDetection(abuseDetection, AbuseAttemptType.RESET_CONSUME);   // limit per client address
// the ceremony service admits ENROLMENT registrations only with the link store:
DefaultWebAuthnCeremonyService.builder(...).enrolmentLinks(links) ...

@Route("admin/security-keys")
@RequiresPermission(SecurityKeyAdministration.PERMISSION)
public class AdminSecurityKeysView extends SecurityKeyAdministrationView {
  public AdminSecurityKeysView() { super(ADMINISTRATION, KEYS); }
  @Override protected Optional<String> enrolmentUrlOf(String token) {
    // the fragment form (since 00.87.00, SC090): no access log on the way sees the token
    return Optional.of(EnrolmentLinkView.linkUrl("https://login.example.org/enrolment", token));
  }
}

@Route("enrolment")
@PublicRoute
public class MyEnrolmentView extends EnrolmentLinkView {
  @Override protected EnrolmentLinkRedemption enrolmentLinkRedemption() { return REDEMPTION; }
  @Override protected SecurityKeyCeremonies securityKeyCeremonies() { return KEYS; }
  @Override protected SecurityKeyAccountService securityKeyAccounts() { return KEY_ACCOUNTS; }
  @Override protected Class<? extends Component> loginNavigationTarget() { return MyLoginView.class; }
}
```

- **Four-eyes rule:** an administrator cannot change the own keys here; another administrator
  does it (the last administrator has the emergency access of the host command).
- **Fresh proof:** every change needs a security key of the administrator from the last five
  minutes; the view offers the confirmation and repeats the change. **Reason:** every change
  needs the reason field; it goes into the audit record.
- **Guard:** every read of another account and every change re-checks the permission
  `admin:security-keys` of the current subject (a refusal is audited as `AccessDenied`), in
  addition to the route annotation. A change is bound to the account it was confirmed for;
  showing another account drops it.
- **Recovery codes:** a reset retires the account's open recovery codes, so that the password
  and an old code no longer sign in. The constructor takes the `RecoveryCodeService`; there is
  no silent default, `withoutRecoveryCodes(...)` is the explicit opt-out. When a reset fails half
  way, its link is withdrawn, codes already retired stay retired, and repeating the reset
  completes it.
- **Sessions:** a reset ends the account's sessions, remember-me and refresh tokens through the
  account service's change listener (a `RevokingCredentialChangeListener` over the
  `JCustosVersionStore`, built with `failClosed()`) and removes the step-up assurances of its
  sessions - after the keys are removed, so that a sign-in during the reset is revoked as well.
  Without a listener (`administration.revokesSessions()` is `false`, logged at start-up as
  `webauthn/admin-reset-unavailable`) the reset is refused as unavailable and changes nothing.
  When the listener throws, the reset is reported as unavailable too, with the link withdrawn,
  but the keys and codes are already gone - repeat it. A listener that only logs its failures
  (a `RevokingCredentialChangeListener` without `failClosed()`) cannot stop the reset.
- **Tenants:** the reset tells the listener the tenant of the account (since 00.87.00), so one
  administration may serve every tenant; the `RevokingCredentialChangeListener` ends the sessions
  and tokens in that tenant. With one token service per tenant and separate stores, register each
  with `refreshTokens(tenant, service)` / `rememberMe(tenant, service)`; a tenant without one fails
  the reset with `failClosed()`.
- **Last key:** the last key a role requires, and the last key of a passwordless account, are
  only taken by the reset.
- **The link** is valid once for 24 hours (`withEnrolmentLinkLifetime`, at most 7 days); a newer
  link retires the older one. The view shows it once; pass it on outside the system. The text
  stays on the page, and with it in the session state, until "Hide link" or until the view is
  left. The
  holder's page removes the token from the address bar at once, asks for the password when the
  account has a usable one (a passwordless account redeems the link alone), and registers the
  keys the role demands - two for a two-key rule. Then the holder signs in as usual.
- **Volume:** the holder's page is public, and every invalid link is audited.
  `withAbuseDetection` on the redemption limits the presented links per client address before
  they are checked; a blocked attempt touches neither the store nor the audit trail.
- Audit: `SecurityKeyRemoved`, `SecurityKeysReset`, `EnrolmentLinkIssued`,
  `EnrolmentLinkRedeemed`, `EnrolmentLinkRejected` (with the precise reason, never the token).

| Key | English fallback | German (example for `translations_de.properties`) |
|---|---|---|
| `jcustos.webauthn.admin.title` | Security keys of accounts | Sicherheitsschlüssel der Konten |
| `jcustos.webauthn.admin.account` | Account (subject id) | Konto (Subject-ID) |
| `jcustos.webauthn.admin.show` | Show | Anzeigen |
| `jcustos.webauthn.admin.account-row` | {0} - {1} key(s) - {2} | {0} – {1} Schlüssel – {2} |
| `jcustos.webauthn.admin.shown-account` | Account: {0} | Konto: {0} |
| `jcustos.webauthn.admin.empty` | The account has no security key. | Das Konto hat keinen Sicherheitsschlüssel. |
| `jcustos.webauthn.admin.status.satisfied` | The account meets its requirement. | Das Konto erfüllt seine Vorgabe. |
| `jcustos.webauthn.admin.status.not-required` | No security key is required. | Kein Sicherheitsschlüssel verlangt. |
| `jcustos.webauthn.admin.status.pending` | {0} more security key(s) required by {1}. | Noch {0} Sicherheitsschlüssel bis {1} verlangt. |
| `jcustos.webauthn.admin.status.overdue` | The enrolment period has ended; the role is withheld. | Die Einrichtungsfrist ist abgelaufen; die Rolle ist zurückgehalten. |
| `jcustos.webauthn.admin.status.undecided` | The requirement of the account cannot be decided. | Die Vorgabe des Kontos lässt sich nicht bestimmen. |
| `jcustos.webauthn.admin.link-open` | An enrolment link is open until {0}. | Ein Einrichtungslink ist bis {0} offen. |
| `jcustos.webauthn.admin.remove` | Remove | Entfernen |
| `jcustos.webauthn.admin.reason` | Reason (required) | Begründung (Pflichtfeld) |
| `jcustos.webauthn.admin.reset` | Reset all security keys | Alle Sicherheitsschlüssel zurücksetzen |
| `jcustos.webauthn.admin.issue-link` | Issue enrolment link | Einrichtungslink ausstellen |
| `jcustos.webauthn.admin.remove.question` | Remove the security key “{0}” of {1}? | Den Sicherheitsschlüssel „{0}“ von {1} entfernen? |
| `jcustos.webauthn.admin.reset.question` | Reset all security keys of {0}? Every key and recovery code is withdrawn, every session ends, and an enrolment link is issued. | Alle Sicherheitsschlüssel von {0} zurücksetzen? Alle Schlüssel und Wiederherstellungscodes werden entzogen, alle Sitzungen enden, und ein Einrichtungslink wird ausgestellt. |
| `jcustos.webauthn.admin.confirm` | Confirm | Bestätigen |
| `jcustos.webauthn.admin.cancel` | Cancel | Abbrechen |
| `jcustos.webauthn.admin.removed` | The security key was removed. | Der Sicherheitsschlüssel wurde entfernt. |
| `jcustos.webauthn.admin.reset.done` | {0} security key(s) were reset. | {0} Sicherheitsschlüssel wurden zurückgesetzt. |
| `jcustos.webauthn.admin.link` | Enrolment link, valid once until {1} - pass it on outside this system: {0} | Einrichtungslink, einmal gültig bis {1} – außerhalb dieses Systems weitergeben: {0} |
| `jcustos.webauthn.admin.hide-link` | Hide link | Link ausblenden |
| `jcustos.webauthn.admin.reason-required` | Enter a reason (up to 500 characters, one line). | Geben Sie eine Begründung ein (bis zu 500 Zeichen, einzeilig). |
| `jcustos.webauthn.admin.account-required` | Enter the account's subject id. | Geben Sie die Subject-ID des Kontos ein. |
| `jcustos.webauthn.admin.self-refused` | You cannot change your own security keys here. Another administrator does it. | Ihre eigenen Sicherheitsschlüssel können Sie hier nicht ändern. Das übernimmt ein anderer Administrator. |
| `jcustos.webauthn.admin.fresh-proof-required` | Confirm with your security key first. | Bestätigen Sie zuerst mit Ihrem Sicherheitsschlüssel. |
| `jcustos.webauthn.admin.confirm-with-key` | Confirm with security key | Mit Sicherheitsschlüssel bestätigen |
| `jcustos.webauthn.admin.refused-last` | This is the last security key the account's role requires. Reset all keys instead; the holder receives an enrolment link. | Dies ist der letzte Sicherheitsschlüssel, den die Rolle des Kontos verlangt. Setzen Sie stattdessen alle Schlüssel zurück; der Inhaber erhält einen Einrichtungslink. |
| `jcustos.webauthn.admin.refused-passwordless` | This is the last security key of a passwordless account. Reset all keys instead. | Dies ist der letzte Sicherheitsschlüssel eines passwortlosen Kontos. Setzen Sie stattdessen alle Schlüssel zurück. |
| `jcustos.webauthn.admin.unknown-account` | This account is not known. Check the subject id. | Dieses Konto ist nicht bekannt. Prüfen Sie die Subject-ID. |
| `jcustos.webauthn.admin.not-permitted` | You may not administer security keys. | Sie dürfen keine Sicherheitsschlüssel verwalten. |
| `jcustos.webauthn.admin.not-signed-in` | Sign in to administer security keys. | Melden Sie sich an, um Sicherheitsschlüssel zu verwalten. |
| `jcustos.webauthn.admin.unavailable` | The security keys cannot be administered at the moment. | Die Sicherheitsschlüssel lassen sich zurzeit nicht verwalten. |
| `jcustos.webauthn.enrolment.title` | Set up security keys | Sicherheitsschlüssel einrichten |
| `jcustos.webauthn.enrolment.link` | Enrolment link or code | Einrichtungslink oder -code |
| `jcustos.webauthn.enrolment.check` | Check | Prüfen |
| `jcustos.webauthn.enrolment.intro` | Set up the security keys of {0}. The link is valid once, until {1}. | Richten Sie die Sicherheitsschlüssel von {0} ein. Der Link gilt einmal, bis {1}. |
| `jcustos.webauthn.enrolment.password` | Your password | Ihr Passwort |
| `jcustos.webauthn.enrolment.continue` | Continue | Weiter |
| `jcustos.webauthn.enrolment.label` | Name of the new key (optional) | Name des neuen Schlüssels (optional) |
| `jcustos.webauthn.enrolment.register` | Register security key | Sicherheitsschlüssel registrieren |
| `jcustos.webauthn.enrolment.register-now` | Register {0} security key(s) now. | Registrieren Sie jetzt {0} Sicherheitsschlüssel. |
| `jcustos.webauthn.enrolment.next` | The key was registered. Register another security key now - a different one. {0} more required. | Der Schlüssel wurde registriert. Registrieren Sie jetzt einen weiteren, anderen Sicherheitsschlüssel. Noch {0} verlangt. |
| `jcustos.webauthn.enrolment.done` | Your security keys are set up. Sign in with one of them. | Ihre Sicherheitsschlüssel sind eingerichtet. Melden Sie sich mit einem davon an. |
| `jcustos.webauthn.enrolment.sign-in` | Sign in | Anmelden |
| `jcustos.webauthn.enrolment.invalid` | This enrolment link is not valid. Ask your administrator for a new one. | Dieser Einrichtungslink ist nicht gültig. Bitten Sie Ihren Administrator um einen neuen. |
| `jcustos.webauthn.enrolment.rejected` | The link or the password was not accepted. | Der Link oder das Passwort wurde nicht angenommen. |
| `jcustos.webauthn.enrolment.password-required` | Enter your password. | Geben Sie Ihr Passwort ein. |
| `jcustos.webauthn.enrolment.expired` | The enrolment link has expired. Ask your administrator for a new one. | Der Einrichtungslink ist abgelaufen. Bitten Sie Ihren Administrator um einen neuen. |

The keys are the `KEY_…` constants of `SecurityKeyAdministrationView` and `EnrolmentLinkView`;
the parameters are noted in their Javadoc.

##### Wiring through the bootstrap: `.securityKeys(...)` (S9)

Hand the security-key services to the bootstrap as one bundle. It checks the configuration,
refuses to start in `STRICT` on a misconfiguration, and wires what the pieces above need:

```java
SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(
    new WebAuthnConfigurationKeys().applyTo(policy).getOrThrow());   // periods from the keys
DefaultWebAuthnCeremonyService ceremonies = DefaultWebAuthnCeremonyService
    .builder(relyingParty, credentialStore, accountStateStore,
        SecurityKeyRules.of(evaluator, roleAssignmentStore, JCustosServiceResolver::roleHierarchy))
    .signInPaths(signInPathPolicies)
    .build();

VaadinSecurity.bootstrap()
    .mode(JCustosBootstrapMode.STRICT)
    .sessions(s -> s.securityVersion(versionStore).subjectIdResolver(subjectIds))
    .securityKeys(ceremonies.services()                  // the evaluator of the rules above
            .notificationSender(notificationSender)     // optional (open point 16)
            .recoveryCodes(recoveryCodeStore)           // optional: checked for persistence
            .build(),
        k -> { })
    // ... the other sub-builders
    .install();

// every role change from now on goes through the registered, version-raising store
RoleAssignmentStore roles = WebAuthnServices.registered().orElseThrow().roleStore();
```

`install()`:

- puts a `VersionBumpingRoleAssignmentStore` over the registered `JCustosVersionStore` in front
  of the role store and registers the `SecurityKeyRequirementTracker` on it - a role grant ends
  the subject's sessions and starts the enrolment period (S5c). Change roles only through
  `WebAuthnServices.registered().orElseThrow().roleStore()`;
- wraps the authorization service in a `WithholdingAuthorizationService` when the policy has a
  role with a requirement, with `VaadinAuthenticationAssurance::current` as the source of the
  session's proofs. Register the authorization service through `.authorization(...)` and do not
  replace it afterwards - `JCustosDiagnostics` reports `webauthn/withholding-not-in-effect`
  otherwise;
- publishes the assurance store to `VaadinAuthenticationAssurance` - the bundle's, else the one
  published already, else a new `InMemoryAuthenticationAssuranceStore` bounded by the configured
  `.absoluteLifetime(...)` (12 hours without one; a full store drops the assurances older than
  that before it refuses a new sign-in, RF02) - so the sign-in, the key components and the step-up
  dialog record and read proofs. Outside a `VaadinServiceInitListener` there is no current
  `VaadinService`: call `VaadinAuthenticationAssurance.install(event.getSource())` there yourself
  (finding `webauthn/assurance-cleanup-not-installed`, a WARNING since RF02: without the
  session-destroy listener the proofs of ended sessions occupy the bounded store until they age
  out). `VaadinLogoutService` removes the assurance of the session at every logout, also when it
  keeps the Vaadin and the HTTP session open, and marks the session: should the store fail at
  logout, the next login on that session discards the old proofs at its rotation instead of
  moving them (RF02);
- registers the bundle for `WebAuthnServices.registered()`.

The findings (codes in `SecurityKeyDiagnosticCodes`; `WebAuthnDiagnosticContributor` reports
them again in `JCustosDiagnostics`):

| Code | STRICT | PRODUCTION | DEVELOPMENT |
|---|---|---|---|
| `webauthn/rp-id-origin-mismatch`, `webauthn/invalid-origin`, `webauthn/invalid-rp-id`, `webauthn/policy-conflict`, `totp/policy-conflict`, `webauthn/attested-hardware-without-trust-anchor` | ERROR | ERROR | WARNING |
| `webauthn/insecure-origin` (plain HTTP; to a loopback host with `-Djcustos.dev=true`: INFO in development) | ERROR | ERROR | WARNING / INFO |
| `webauthn/sign-in-gate-allow-all`, `webauthn/required-role-without-allowlist`, `webauthn/no-version-store`, `webauthn/config-key-invalid`, `webauthn/config-keys-ignored` | ERROR | WARNING | WARNING |
| `webauthn/in-memory-store` | ERROR | WARNING | INFO |
| `webauthn/mds-stale`, `webauthn/requiring-role-implied`, `webauthn/withholding-without-assurance`, `webauthn/assurance-cleanup-not-installed` (INFO until RF02) | WARNING | WARNING | WARNING |
| `webauthn/requiring-role-without-notification-sender` | INFO | INFO | INFO |

`webauthn/requiring-role-implied` tells that a role with a requirement is implied by another role
- that role is then withheld as well until the account meets the rule. The candidates are the
roles of the policy and the roles a `StaticRoleHierarchy` declares (`RoleHierarchy.declaredRoles()`);
for a hierarchy of your own that cannot enumerate its roles, name them in `k.knownRoles(...)`.

Take the evaluator from the ceremony service (`ceremonies.services()`): the bootstrap checks,
tracks and withholds with the bundle's evaluator, the ceremonies decide with their
`SecurityKeyRules`. `services(evaluator, roleStore)` is for rules of your own; you then answer
for passing the evaluator they decide with.

Configuration keys (system property, else environment variable); the bootstrap reports
`webauthn/config-keys-ignored` when the bundle runs with other values - an ERROR in `STRICT`,
because a key such as a tightened `step-up-max-age` would otherwise have no effect:

| System property | Environment variable | Value |
|---|---|---|
| `jcustos.webauthn.rp-id` | `JCUSTOS_WEBAUTHN_RP_ID` | RP ID |
| `jcustos.webauthn.origins` | `JCUSTOS_WEBAUTHN_ORIGINS` | origins, separated by commas |
| `jcustos.webauthn.enrolment-grace-period` | `JCUSTOS_WEBAUTHN_ENROLMENT_GRACE_PERIOD` | ISO-8601, default `P7D` |
| `jcustos.webauthn.step-up-max-age` | `JCUSTOS_WEBAUTHN_STEP_UP_MAX_AGE` | ISO-8601, default `PT5M` |
| `jcustos.webauthn.recovery-code-count` | `JCUSTOS_WEBAUTHN_RECOVERY_CODE_COUNT` | 1 to 100, default 10 |

Build the `WebAuthnConfiguration` from `WebAuthnConfigurationKeys.rpId()` / `origins()` and the
policy through `applyTo(policy)` to let the keys take effect.

### A refused start (00.87.00, SL119, SL121)

When `install()` throws - the `STRICT` gate or a refusing
`JCustosBootstrapExtension` - the bootstrap puts back the services and
flags of `JCustosServiceResolver` and the Vaadin holders it found
(`SessionManagementContext`, the session store of
`VaadinSessionRevocation`, the route hints of `VaadinRouteContext`, the
store of `VaadinAuthenticationAssurance`); a refused second start leaves
the first installation in force. The session-destroy listener a start has
registered is not removed. `STRICT` also refuses the explicit no-ops
`audit/noop-service` (a `NoopJCustosAuditService` passed to
`.securityAuditService(...)`) and `sessions/noop-policy` (a
`NoopSessionPolicy` in force, from `.sessions(s -> s.policy(...))`, the
resolver or `META-INF/services`); PRODUCTION reports both as ERROR,
DEVELOPMENT as WARNING.

## 4. Guard a route

```java
@SecureRoute(roles = "ADMIN")
@Route("admin")
public final class AdminView extends VerticalLayout { /* ... */ }

@SecureRoute(policy = "documents.editor-or-admin")
@Route("editor")
public final class EditorView extends VerticalLayout { /* ... */ }
```

`roles` admits any of the listed roles, `permissions` requires all of them.
Since 00.87.00 (SC063) both are matched as `@RequiresRole`,
`@RequiresPermission` and `JCustosEnforcer` match them: a role implied under
the registered `RoleHierarchy` counts, and so does a terminal wildcard such as
`admin:*`. The same holds for `SubjectPredicates.hasAnyRole(..)` in the policy
above (SL025).

V00.73 evaluates the named policy through `PolicyRegistry`. An unknown
policy returns `Forbidden` at runtime; in `STRICT` mode with
`.discoverSecureRoutes(true)` the mismatch becomes a deterministic boot
failure (`secure-route/unknown-policy`).

## 5. Done

`runtime.log()` prints every registered service and any diagnostic
warning. Switch to `VaadinJCustosStarter.productionDefaults()` (or
`.strictDefaults()`) when going to production. Since 00.84.00 both
profiles also set `.denyByDefault(true)` and, when exactly one
`LoginView` route is registered (or the registered `LoginListener` names
one), `.loginRoute(...)` - an unannotated route is then denied, so mark
the public ones `@PublicRoute`. Apply the profile first; later builder
calls override it. `developmentDefaults()` sets the mode only; since 00.87.00 a Vaadin production
build that keeps it is reported as `bootstrap/development-mode-in-production` (or
`starter/development-mode-in-production` at service start, SC089). STRICT now breaks on the
three V00.72-to-V00.73 promoted codes
(`secure-route/unknown-policy`,
`session-management-view-without-session-store`,
`security-version-without-subject-id-resolver`) and, since 00.84.00, on
`authorization/allow-by-omission` (no `.denyByDefault(true)`),
`audit/noop-fallback` (no `.audit(...)` and no registered audit
service), `logout/missing-service` and `vaadin/login-route-unresolved`, since
00.84.30 on `vaadin/error-view-restricted`, and since 00.85.00 on
`audit/in-memory-store-unbounded` (`.storeBacked(new InMemoryAuditEventStore())`
without a capacity; a WARNING in PRODUCTION) and `audit/logging-sink-disabled`
(`.audit(a -> a.logging())` while INFO is off for `eu.jsentinel.jcustos.audit` and no
`.storeBacked(...)`; a WARNING in the other modes), and since 00.87.00 on
`audit/volatile-only` (`.audit(a -> a.ringBuffer(n))` without `.logging()` or
`.storeBacked(...)`; a WARNING in PRODUCTION),
`audit/registered-service-displaced` (`.audit(...)` installs another audit service
than the one registered through `META-INF/services`; a WARNING in every other mode,
SL068) and `vaadin/security-headers-disabled` (a security response header of
jCustos-vaadin switched off with `jcustos.security-headers.<header>=off`; an INFO in
DEVELOPMENT, a WARNING in the other modes, SL080) —
clean those up before flipping the mode.

Since 00.84.00 the session-management route also needs an access
requirement: call `.sessionManagementView(SecuredVisibility.Requirement
.permission(new PermissionName("admin:sessions")))` (or `.role(...)`).
The parameterless `.sessionManagementView()` is deprecated; it leaves the
route closed to everyone and reports
`session-management-view-without-requirement` (an error in PRODUCTION and
STRICT, JS-SEC-068).

Since 00.87.00 the route shows and revokes the sessions of the signed-in
administrator's tenant only (SC019, CWE-639): the grid reads
`SessionStore.findByTenant(tenant)` with the tenant the registered
`SubjectIdResolver` names for the administrator, and a Revoke is refused
(`AccessDenied`, reason `session-management:tenant-mismatch`) unless the
record as stored belongs to that tenant. When the tenant cannot be resolved
the navigation is refused with `session-management:tenant-unresolved`. In a
single-tenant application every record and every administrator carry
`TenantId.DEFAULT`, so nothing visible changes. An operator who manages
every tenant opts in explicitly, and the bootstrap reports it as the
WARNING `session-management-view-all-tenants`:

```java
VaadinSecurity.bootstrap()
    .sessions(s -> s.storeBacked(sessionStore))
    .sessionManagementView(
        SecuredVisibility.Requirement.permission(new PermissionName("admin:sessions")),
        SessionManagementScope.allTenants())
    .install();
```

An own subclass of `SessionManagementView` takes the scope as the fourth
constructor argument; the two- and three-argument constructors use
`SessionManagementScope.currentTenant()`, and `SessionManagementScope.of(...)`
takes the tenant from the application's own lookup.

## 6. Programmatic health (V00.74.10)

For `/health` endpoints, monitoring dashboards or boot banners use the
V00.74.10 tooling methods on the same `runtime` instance — they expose a
structured view of the snapshot without parsing `log()`:

```java
runtime.summary();
// "OK | 8 services | 0 errors | 1 warnings | 2 INFO"

runtime.healthCheck();
// HealthStatus(overall=DEGRADED, findings=[...],
//              registeredServices=8, inspectedAt=...)

runtime.toJson();
// {"mode":"PRODUCTION","serviceCount":8,"services":[...],
//  "warningCount":3,"warnings":[...]}
```

`healthCheck()` classifies any `ERROR` finding as `FAILED`, any
`WARNING` (without errors) as `DEGRADED`, and `INFO`-only or empty as
`HEALTHY` — `INFO` findings intentionally do not degrade.

The report of `toJson()`, `toMap()` and `healthCheck().findings()` names
the security services and every bootstrap finding, including the
protections that are switched off (SL123, CWE-497). Show it only in a view
behind a permission, as the `HealthView` of `demo-jcustos-vaadin-hardening`
does with `@RequiresPermission`. A probe that anyone may call - a servlet
or a `@PublicRoute` view for the load balancer - writes
`runtime.toStatusJson()` (`{"status":"HEALTHY"}`, since 00.87.00) and
nothing else.

The `toJson()` encoder is jCustos's own — Maven Enforcer on
`jCustos-dx` blocks Jackson, Gson and `org.json` on compile/runtime
scope so consumer projects do not inherit a JSON library through the
DX classpath. All four methods are marked
`@ExperimentalJCustosApi` until V00.76 confirms the shape.

## 7. Persistence pair (V00.74.20)

When you also want Eclipse-Store persistence (audit log + sessions +
your own domain data), open a `JCustosStoragePair` at process start
and feed its framework half into the bootstrap. The pair manages both
storages — framework + app — under one parent directory with a single
two-phase shutdown:

```java
try (JCustosStoragePair pair = JCustosStorageFactory.openAt(Path.of("data"))) {
  VaadinSecurity.bootstrap()
      .audit(a    -> a.storeBacked(pair.framework().auditEventStore()))
      .sessions(s -> s.storeBacked(pair.framework().sessionStore()))
      .install();
  // pair.app() is your application's own EmbeddedStorageManager —
  // use pair.app().root() / setRoot(…) / store(…) for domain data.
}
```

The pair's `close()` shuts the app storage down first, the framework
storage second, and the framework close-attempt always runs (so a
buggy app shutdown cannot leave the directory locks held). Since
00.84.30 both directories carry an operating-system lock
(`.jcustos.lock`): a second process on the same directory fails at
start-up with `persistence/storage-in-use` — run one instance per
storage directory (in Kubernetes `strategy: Recreate`).