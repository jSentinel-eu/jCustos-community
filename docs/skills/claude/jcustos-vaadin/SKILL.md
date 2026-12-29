---
name: jcustos-vaadin
description: Battle-tested integration of jCustos (V00.73+) into a Vaadin Flow application. Wires the full security stack — V00.73 fluent `VaadinSecurity.bootstrap()` + `@JCustosAutoService`-registered `AuthenticationService` / `AuthorizationService` + in-memory admin + regular user (created only behind the explicit development switch `-Djcustos.demo.insecureDemoAccounts=true`) + `LoginView` extending `eu.jsentinel.jcustos.authorization.LoginView` + `LoginListener` + AppLayout `MainLayout` shell hosting both **public** and **private** routes: a `PublicHomeView` at `/` reachable without login + a `DashboardView` at `/dashboard` (`@VisibleFor(USER)`) after login + the admin views as further children via `@Route(layout = MainLayout.class)`. Drawer uses a plain `RouterLink` for public entries and `SecuredUi.link().hideWhenDenied()` for private ones — anonymous visitors see only "Home", logged-in users see Dashboard + permission-granted admin areas. Navbar carries a dynamic Sign in / Sign out button rebuilt via `BeforeEnterObserver`. Admin views: audit (`SecurityAuditService.query` over a ring-buffer / store-backed sink, filterable by type / subject / from-to DateTimePicker) + sessions (`SessionManagementView` over an `InMemorySessionStore`) + role management (`@RequiresPermission("admin:roles")`). Includes `HomeButton` helper that conditionally renders a back-to-`/` button only when a view is standalone (`@Route(layout = UI.class)`). Use PROACTIVELY when the project shows Vaadin Flow signals (`vaadin-core`, `@Route`, `VerticalLayout`, `AppLayout`, `Composite`) AND the user mentions jCustos, integrate jCustos, jCustos einbauen, secure my Vaadin app, Vaadin Security, security-for-flow, add login + roles, wire authentication, `VaadinSecurity.bootstrap`, `@SecureRoute`, `SecuredUi`, `JCustosServiceResolver`, `JCustosSubject`, audit view, session inventory, admin roles UI. Also applies when the user asks to "bootstrap jCustos in a fresh Vaadin app", "seed admin + regular user", "add Audit + Session admin views", "give me a complete jCustos integration", or wants the full V00.73 fluent surface (`audit / sessions / policies / roles / credentials` sub-builders) rather than the legacy hand-written `META-INF/services` recipe. Provides the 5-step recipe (POM patch → typed slot extraction → source generation → bootstrap-init listener registration → verify with `mvn compile` + dev-run), 17 ready-to-render `.java.tmpl` templates with placeholder substitution, the discipline of "Authn + Authz via `@JCustosAutoService`, LoginListener + AccessEvaluator + VaadinServiceInitListener via `META-INF/services`", and the pitfall catalog (annotation processor path order, `optimizeBundle=false`, subject type leakage, audit sink failure swallowing). Does NOT cover token-based first-admin bootstrap (`BootstrapWiring` / `SetupView`), credential persistence (use `jCustos-persistence-eclipsestore`), or REST/Standalone integration (separate skills).
metadata:
  jcustos-version: "00.87.00"
---

# jCustos ↦ Vaadin Flow — full integration

This skill drops the complete jCustos security stack into a Vaadin
Flow application. The end state is a working app with:

- a `LoginView` (extending the framework's pre-built form)
- an in-memory user directory that hashes and verifies through the
  credential pipeline the bootstrap configures. The demo accounts
  **one admin** and **one regular user** (`admin / admin`, `user / user`)
  exist only when the JVM runs with
  `-Djcustos.demo.insecureDemoAccounts=true` (JS-SEC-137) — off by default
- role + permission catalog (`ADMIN`, `USER` × `audit:read`,
  `admin:sessions`, `admin:roles`, `app:view`)
- a fluent `VaadinSecurity.bootstrap()` chain run once at Vaadin
  service init (V00.73 surface — `audit / sessions / credentials`
  sub-builders) that fails closed: `denyByDefault(true)` (public views
  carry `@PublicRoute`), a registered `LogoutService`, no step-up route
  without a step-up view, and the session store registered for the
  per-request revocation check
- login throttling by the library `LoginView` (five failures lock the
  account); the authentication service does **not** call the
  `LoginAttemptPolicy` itself (JS-SEC-124)
- an application-specific, `HttpOnly`, `Secure`, `SameSite=Lax` session
  cookie (`src/main/webapp/WEB-INF/web.xml`); the session is tracked by
  the cookie alone (`<tracking-mode>COOKIE</tracking-mode>`, SL111), so the
  container accepts no `;jsessionid=...` from a URL
- security response headers on every response (SL080, since 00.87.00):
  jCustos-vaadin's `ServletContainerInitializer` registers the filter
  `jcustos-security-headers` - `frame-ancestors 'none'`, `X-Frame-Options:
  DENY`, `nosniff`, `no-referrer`; the container runs the initialiser
  whatever `metadata-complete` says, so `web.xml` only must not leave the
  jCustos-vaadin jar out through an `<absolute-ordering>`, and sets no
  `jcustos.security-headers.*` parameter unless the application is meant to
  be framed (the setting applies to the whole application, not to one view);
  a header switched off with `off` is reported as
  `vaadin/security-headers-disabled` (ERROR in STRICT)
- a development server (`jetty:run`) that listens on the loopback
  interface only, unless `-Djcustos.demo.http.host=<address>` says
  otherwise (JS-SEC-137)
- an AppLayout `MainLayout` shell (drawer, navbar, logout via
  `VaadinLogoutService`) hosting both a **public** `PublicHomeView`
  at `/` (no auth required) and a **private** `DashboardView` at
  `/dashboard` (`@VisibleFor(USER)`), plus the admin views as further
  children via `@Route(value = "...", layout = MainLayout.class)`.
  The drawer hides private entries for anonymous visitors via
  `SecuredUi.link().hideWhenDenied()`; the navbar swaps a Sign in /
  Sign out button on every navigation.
- an `/audit` view restricted by `@RequiresPermission("audit:read")`
  that queries `JCustosServiceResolver.securityAuditService()` and
  renders the ring buffer as a grid
- an `/admin/sessions` view extending the framework's
  `SessionManagementView` over an `InMemorySessionStore`: the login view
  records each session under its reference (`SessionRef`, `sref-…`),
  never under the session cookie (JS-SEC-117), and Revoke
  (`VaadinSessionRevocation::revoke`) ends the session at the click
  (JS-SEC-131); the view is limited to the signed-in administrator's
  tenant (`SessionManagementScope.currentTenant()`, SC019), and the
  permission `SessionManagementView.PERMISSION` (`admin:sessions`)
  guards the navigation (route annotation) as well as the listing and
  every revoke on the server (`SessionManagementView.DEFAULT_REQUIREMENT`,
  SC092 - since 00.87.00; generated views of earlier versions passed
  `Requirement.none()` and should be re-rendered)
- an `/admin/roles` view for assigning / revoking roles (admin-only)

Validated against the `demo-vaadin` reference module in this repo. The
skill emits the same shape, parameterised on the target app's package
+ subject type names.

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

1. **Read the user's brief.** Most briefs name two things: "add
   jCustos" + the app's package. Extract the slots in
   "Reading the brief" below. If more than one slot is missing, ask
   **one focused message** with all missing slots — never one
   question at a time.
2. **Echo the slots back in one block**, then proceed. Single allowed
   checkpoint.
3. **Render every template** in `references/` with the slot values
   substituted (see "Rendering templates" below).
4. **Apply the POM patch** — merge the deps + annotationProcessorPaths
   stanzas into the Vaadin module's `pom.xml` (do NOT overwrite the
   whole file). If the module runs with `jetty:run`, merge the optional
   Jetty stanza too: it binds the development server to `127.0.0.1`.
5. **Register the SPI files** under `src/main/resources/META-INF/services/`.
6. **Verify** with `./mvnw -pl <module> -am compile` and (if Jetty is
   wired) `./mvnw -pl <module> jetty:run`. Open `http://localhost:8080/login`.
   The server listens on the loopback interface only (JS-SEC-137);
   `-Djcustos.demo.http.host=<address>` exposes it — only for a TLS
   reverse proxy on another machine.

Default to fully-automatic execution. The single checkpoint is the
slot echo in step 2.

---

## The integration at a glance

```
src/main/java/<base>/
├── Application.java                      ← @Push, @Theme, AppShellConfigurator
├── security/
│   ├── model/
│   │   ├── <Subject>.java                ← record (id, name, Set<AuthorizationRole>)
│   │   ├── Credentials.java              ← record (username, password)
│   │   ├── UserDirectory.java            ← interface
│   │   ├── InMemoryUserDirectory.java    ← demo accounts only behind -Djcustos.demo.insecureDemoAccounts=true
│   │   ├── ConfiguredHashingService.java ← delegates to the hashing service the bootstrap configured
│   │   └── UserDirectoryProvider.java    ← static holder
│   ├── roles/
│   │   ├── AuthorizationRole.java        ← enum ADMIN, USER
│   │   ├── VisibleFor.java               ← @JCustosAnnotation(RoleAccessEvaluator.class)
│   │   └── RoleAccessEvaluator.java      ← AccessEvaluator<VisibleFor>
│   ├── permissions/
│   │   └── AppPermission.java            ← enum AUDIT_READ, ADMIN_SESSIONS, ADMIN_ROLES, APP_VIEW
│   ├── services/
│   │   ├── My<...>AuthenticationService.java ← @JCustosAutoService
│   │   ├── My<...>AuthorizationService.java  ← @JCustosAutoService
│   │   ├── SessionStoreProvider.java
│   │   └── SessionInventory.java         ← the record of an ended session leaves the store (SL107)
│   └── bootstrap/
│       └── JCustosBootstrapInitListener.java ← VaadinServiceInitListener: bootstrap once, then VaadinJCustosStarter.serviceInit(event, MyLoginView.class)
└── views/
    ├── MainLayout.java                   ← AppLayout shell — no @Route. Drawer + dynamic Sign in/out
    ├── PublicHomeView.java               ← @Route("",            layout=MainLayout.class) + @PublicRoute — no auth, public landing
    ├── DashboardView.java                ← @Route("dashboard",   layout=MainLayout.class) + @VisibleFor(USER)
    ├── MyLoginView.java                  ← @Route("login") + @PublicRoute (standalone — never inside a restricted layout)
    ├── HomeButton.java                   ← Optional<Button> helper — only when @Route(layout=UI.class)
    └── admin/                            ← admin-only views, all embedded in MainLayout
        ├── AuditView.java                ← @Route("audit",         layout=MainLayout.class) + @RequiresPermission("audit:read")
        ├── SessionsView.java             ← @Route("admin/sessions",layout=MainLayout.class) + @RequiresPermission(SessionManagementView.PERMISSION)
        └── AdminRolesView.java           ← @Route("admin/roles",   layout=MainLayout.class) + @RequiresPermission("admin:roles")

src/main/resources/META-INF/services/
├── eu.jsentinel.jcustos.authorization.LoginListener
├── eu.jsentinel.jcustos.authorization.api.AccessEvaluator
└── com.vaadin.flow.server.VaadinServiceInitListener

src/main/webapp/WEB-INF/web.xml           ← session cookie {{SESSION_COOKIE_NAME}}, HttpOnly, Secure, SameSite=Lax; tracking-mode COOKIE only
```

**Distribution of registration mechanisms** — match the demo exactly:

| Where | Mechanism | Reason |
|---|---|---|
| `AuthenticationService`, `AuthorizationService` | `@JCustosAutoService` | Generated `META-INF/services` entry — no manual file maintenance |
| `AccessEvaluator` | hand-written `META-INF/services` line | Loaded by `JCustosAnnotationScanner`, but `@JCustosAutoService` only ships for `AuthenticationService` / `AuthorizationService` in V00.73 |
| `LoginListener` | hand-written `META-INF/services` line | Same |
| `VaadinServiceInitListener` (the bootstrap init) | hand-written `META-INF/services` line | Vaadin's own SPI mechanism, outside the `@JCustosAutoService` scope |

Don't try to convert the second group to `@JCustosAutoService` — the
annotation only carries one SPI mapping per use, and the supported
target classes are limited in V00.73. Stay with the hybrid.

### Home-button discipline

Every skill-generated view (`AuditView`, `SessionsView`,
`AdminRolesView`, and any future view) calls
`HomeButton.forStandalone(getClass()).ifPresent(...)` once during
construction and drops the result into the toolbar (or the root
layout for views without a toolbar — see `SessionsView`).

The helper inspects the view's own `@Route(layout = ...)` annotation:

- `layout()` defaults to `UI.class` → standalone route → render a Home
  button pointing at `PublicHomeView` (the universally reachable
  root).
- `layout()` set to anything else (e.g. `MainLayout.class`) →
  embedded in a router layout (the layout's drawer / navbar handles
  navigation) → return empty, no button.

Skill default: the three admin views are wired with
`@Route(value = "...", layout = MainLayout.class)` and therefore
render *inside* `MainLayout` — `HomeButton.forStandalone` returns
empty, the drawer's `SecuredUi.link(...)` entries provide the
navigation back to `/`. If a consumer later detaches one of the
admin views (`@Route("audit")` without a layout), the Home button
re-appears automatically — no template re-edit.

### Public vs. private routes

Routes generated by the skill fall into three buckets. The bootstrap
runs with `denyByDefault(true)` (JS-SEC-085): a route without a
security annotation is **denied** unless it carries `@PublicRoute`:

| Bucket | Annotations | Reachable by | Drawer entry |
|---|---|---|---|
| **Public** | `@Route(value="", layout=MainLayout.class)` + `@PublicRoute` | anyone, signed in or not | plain `RouterLink` → always shown |
| **Authenticated-only** | `@Route(...) + @VisibleFor(USER)` — e.g. `DashboardView` | every logged-in subject | `SecuredUi.link().requiresPermission("app:view").hideWhenDenied()` → hidden for anonymous |
| **Permission-protected** | `@Route(...) + @RequiresPermission("...")` — e.g. `AuditView` | subjects holding the permission | `SecuredUi.link().requiresPermission("...").hideWhenDenied()` → hidden until granted |

`@PublicRoute` is what makes `PublicHomeView` and `MyLoginView`
reachable without login; a view somebody forgot to annotate is denied
instead of silently public. A public view, the login view and a step-up
view must not live inside a restricted layout — a restriction on a
router layout applies to every view rendered in it (JS-SEC-154).
`MainLayout` therefore carries no restriction. The same holds for an
application error view (`HasErrorParameter`, an access-denied or
not-found page): no restriction on it and no restricted layout in its
`@ParentLayout`. Since 00.84.30 a denied error navigation is aborted
with `DeniedErrorNavigationException`, so a visitor the restriction
denies gets Vaadin's built-in error page instead, and the bootstrap
reports `vaadin/error-view-restricted` - an error in PRODUCTION and
STRICT (SB62).

The **navbar's Sign in / Sign out button** is dynamic — `MainLayout`
implements `BeforeEnterObserver` and rebuilds the button on every
navigation. The button lives inside a `Div` "slot" so only the
button instance is swapped, not the navbar layout. Anonymous
visitors see a primary "Sign in" CTA; logged-in users see a tertiary
"Sign out".

To add a new public area, drop a view at
`@Route(value="...", layout=MainLayout.class)` with `@PublicRoute`
and a plain `RouterLink` in the drawer. To add a new
private area, add `@RequiresPermission("x")` (or `@VisibleFor`) and
use `SecuredUi.link().requiresPermission("x").hideWhenDenied()` —
the drawer entry materialises only for subjects that hold the
permission.

---

## Reading the brief — slots to extract

The brief is usually a sentence or two. Extract these slots before
generating anything. Default everything you can; ask only when more
than one slot is genuinely missing.

| Slot | Example | Default if missing |
|---|---|---|
| **Target Vaadin module** | `webapp`, `ui`, root `pom.xml` | Single Vaadin module: that one. Multi-module: ask which one. |
| **Base package** | `com.acme.bookstore` | Look at existing `@Route` classes' package; ask if none. |
| **Subject type name** | `User`, `Account`, `Identity`, `MyUser` | `User` |
| **Subject prefix for service classes** | `My`, `App`, `Bookstore`, `<empty>` | `My` (matches the demo) — yields `MyAuthenticationService`, `MyLoginView` |
| **Admin credentials** | `admin / admin`, `root / changeit` | `admin / admin` (demo accounts, created only with `-Djcustos.demo.insecureDemoAccounts=true`) |
| **Regular user credentials** | `user / user`, `alice / wonderland` | `user / user` (same switch) |
| **Session cookie name** | `BOOKSTORE_SESSION` | `<APP NAME IN CAPITALS>_SESSION` — never `JSESSIONID` |
| **Bootstrap profile** | `developmentDefaults`, `productionDefaults`, `strictDefaults` | `developmentDefaults` |
| **App title** | "Bookstore Admin" | "<app name from pom.xml> Security" |

**If more than one slot is missing**, send ONE message with all the
clarifying questions (use AskUserQuestion). If only one is missing,
infer it from the surrounding context (existing `@Route` packages,
the module's `<name>` in pom.xml, etc).

---

## Rendering templates

Every file in `references/` ends with `.tmpl`. Open each one, perform
these substitutions (case-sensitive), then write to the target path.

| Token | Replace with |
|---|---|
| `{{BASE_PACKAGE}}` | `com.acme.bookstore` |
| `{{BASE_PATH}}` | `com/acme/bookstore` (BASE_PACKAGE with `.` → `/`) |
| `{{SUBJECT_TYPE}}` | `User`, `Account`, ... |
| `{{SUBJECT_PREFIX}}` | `My`, `App`, ... (used in `{{SUBJECT_PREFIX}}AuthenticationService`) — empty string is valid |
| `{{ADMIN_USERNAME}}` | `admin` |
| `{{ADMIN_PASSWORD}}` | `admin` |
| `{{USER_USERNAME}}` | `user` |
| `{{USER_PASSWORD}}` | `user` |
| `{{BOOTSTRAP_PROFILE}}` | `developmentDefaults` / `productionDefaults` / `strictDefaults` |
| `{{APP_TITLE}}` | `Bookstore Admin` |
| `{{LOGIN_ROUTE}}` | always `login` |
| `{{SESSION_COOKIE_NAME}}` | `BOOKSTORE_SESSION` |

There is no step-up route slot: the skill wires no step-up policy and no
step-up view, and a step-up route configured without a view is an error
in PRODUCTION and STRICT (JS-SEC-152). Add `.stepUpRoute(...)` together
with a registered view (`@Route`, `@PublicRoute`, outside restricted
layouts) when a policy starts to require step-up.

Template-to-target file mapping (apply after substitution):

| Template | Target |
|---|---|
| `pom-snippet.xml.tmpl` | merge into existing `pom.xml`; take `com.svenruppert:core` through `jCustos-core` (no version of your own) and declare the application's SLF4J backend yourself - jCustos ships no provider (SC032) |
| `Application.java.tmpl` | `src/main/java/{{BASE_PATH}}/Application.java` |
| `Subject.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/model/{{SUBJECT_TYPE}}.java` |
| `Credentials.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/model/Credentials.java` - keep the override of `toString()` that masks the password; log the user name, never the record, the password or a string built from them (SL071, CWE-532) |
| `UserDirectory.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/model/UserDirectory.java` |
| `UserDirectoryError.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/model/UserDirectoryError.java` |
| `InMemoryUserDirectory.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/model/InMemoryUserDirectory.java` |
| `UserDirectoryProvider.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/model/UserDirectoryProvider.java` |
| `ConfiguredHashingService.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/model/ConfiguredHashingService.java` |
| `AuthorizationRole.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/roles/AuthorizationRole.java` |
| `VisibleFor.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/roles/VisibleFor.java` |
| `RoleAccessEvaluator.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/roles/RoleAccessEvaluator.java` |
| `AppPermission.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/permissions/AppPermission.java` |
| `AuthenticationService.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/services/{{SUBJECT_PREFIX}}AuthenticationService.java` |
| `AuthorizationService.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/services/{{SUBJECT_PREFIX}}AuthorizationService.java` |
| `SessionStoreProvider.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/services/SessionStoreProvider.java` |
| `SessionInventory.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/services/SessionInventory.java` |
| `BootstrapExtension.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/bootstrap/BootstrapExtension.java` |
| `BootstrapBuilder.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/bootstrap/BootstrapBuilder.java` |
| `DefaultBootstrapExtension.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/bootstrap/DefaultBootstrapExtension.java` |
| `JCustosBootstrapInitListener.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/bootstrap/JCustosBootstrapInitListener.java` |
| `services-BootstrapExtension.tmpl` | `src/main/resources/META-INF/services/{{BASE_PACKAGE}}.security.bootstrap.BootstrapExtension` |
| `LoginListenerImpl.java.tmpl` | `src/main/java/{{BASE_PATH}}/security/{{SUBJECT_PREFIX}}LoginListener.java` |
| `MyLoginView.java.tmpl` | `src/main/java/{{BASE_PATH}}/views/{{SUBJECT_PREFIX}}LoginView.java` |
| `MainLayout.java.tmpl` | `src/main/java/{{BASE_PATH}}/views/MainLayout.java` |
| `PublicHomeView.java.tmpl` | `src/main/java/{{BASE_PATH}}/views/PublicHomeView.java` |
| `DashboardView.java.tmpl` | `src/main/java/{{BASE_PATH}}/views/DashboardView.java` |
| `HomeButton.java.tmpl` | `src/main/java/{{BASE_PATH}}/views/HomeButton.java` |
| `AuditView.java.tmpl` | `src/main/java/{{BASE_PATH}}/views/admin/AuditView.java` |
| `SessionsView.java.tmpl` | `src/main/java/{{BASE_PATH}}/views/admin/SessionsView.java` |
| `AdminRolesView.java.tmpl` | `src/main/java/{{BASE_PATH}}/views/admin/AdminRolesView.java` |
| `services-LoginListener.tmpl` | `src/main/resources/META-INF/services/eu.jsentinel.jcustos.authorization.LoginListener` |
| `services-AccessEvaluator.tmpl` | `src/main/resources/META-INF/services/eu.jsentinel.jcustos.authorization.api.AccessEvaluator` |
| `services-VaadinServiceInitListener.tmpl` | `src/main/resources/META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener` |
| `web.xml.tmpl` | `src/main/webapp/WEB-INF/web.xml` (merge the `<session-config>` if the file exists - the `<cookie-config>` and the `<tracking-mode>COOKIE</tracking-mode>` after it, SL111) |

---

## POM patch — what to merge

Open the target module's `pom.xml`. Confirm the `<parent>` is
`jCustos-parent` (or pull `<version>` from a property — the
templates assume the user is in the security-for-flow reactor or in a
project that depends on it via Maven coordinates).

**Add these dependencies** under `<dependencies>` (idempotent — skip
any already present):

```xml
<dependency>
    <groupId>eu.jsentinel</groupId>
    <artifactId>jCustos-core</artifactId>
    <version>${jcustos.version}</version>
</dependency>
<dependency>
    <groupId>eu.jsentinel</groupId>
    <artifactId>jCustos-autoservice-annotations</artifactId>
    <version>${jcustos.version}</version>
</dependency>
<dependency>
    <groupId>eu.jsentinel</groupId>
    <artifactId>jCustos-vaadin</artifactId>
    <version>${jcustos.version}</version>
</dependency>
<dependency>
    <groupId>eu.jsentinel</groupId>
    <artifactId>jCustos-dx</artifactId>
    <version>${jcustos.version}</version>
</dependency>
<dependency>
    <groupId>eu.jsentinel</groupId>
    <artifactId>jCustos-dx-vaadin</artifactId>
    <version>${jcustos.version}</version>
</dependency>
<dependency>
    <groupId>eu.jsentinel</groupId>
    <artifactId>jCustos-vaadin-starter</artifactId>
    <version>${jcustos.version}</version>
</dependency>
```

Define `<jcustos.version>` in `<properties>` if not inherited. Use
the release this skill is written for, `metadata.jcustos-version` in
the frontmatter; step 0 has made sure the project uses the same one.

**Add these annotation processor paths** to the
`maven-compiler-plugin` configuration. If the plugin block doesn't
exist, create it; if it does, merge the `<annotationProcessorPaths>`
entries (don't replace existing ones):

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

> **Path order matters.** The `*-processor` path MUST come before the
> `*-annotations` path on JDK 21+; reversed order causes silent
> no-emit. (The demo proves it; the JDK isolates each processor JAR
> from the annotation it processes if the annotation JAR comes
> first.)

---

## Bootstrap profile choice

`developmentDefaults` (the skill default) sets the bootstrap mode
`DEVELOPMENT` and nothing else: missing critical SPIs and an incomplete
configuration are reported as WARNings. The right default while the
integration is being verified. The startup banner comes from
`JCustosRuntime.log()`, the audit ring buffer from
`DefaultBootstrapExtension` (`.audit(a -> a.ringBuffer(256).logging())`) -
not from the profile. A production build that keeps `developmentDefaults`
is reported as `bootstrap/development-mode-in-production` (or, when the
bootstrap ran before the Vaadin service, as
`starter/development-mode-in-production` at service start, SC089):
switch to `productionDefaults` before the first deployment.

`productionDefaults` sets mode `PRODUCTION`, `denyByDefault(true)` and,
when it is unambiguous, the route of the one registered `LoginView` as
login route (JS-SEC-168). Configuration errors are reported on the
runtime; the app continues. Use for deployed builds. With
`productionDefaults` or `strictDefaults` the application refuses to
start while `-Djcustos.demo.insecureDemoAccounts=true` is set (SL065):
remove the switch from the start script and apply the
`jcustos-vaadin-persistence` layer before the first deployment.

`strictDefaults` is the same in mode `STRICT`: a configuration error
raises `JCustosBootstrapException` at `install()`. Right for
compliance-gated deployments where a silently-misconfigured security
stack is unacceptable.

Since 00.84.00 the production and strict profiles deny every route
without a security annotation - the templates mark the public views
`@PublicRoute` and keep `.denyByDefault(true)` and `.loginRoute(...)`
explicit, so all three profiles behave alike there. Swap the one-liner
in `JCustosBootstrapInitListener` and recompile.

The listener also calls `VaadinJCustosStarter.serviceInit(event,
{{SUBJECT_PREFIX}}LoginView.class)` for every Vaadin service: one call
that installs the reference error handler (JS-SEC-067), the
security-version check on every request path - it checks against the
`JCustosVersionStore` registered at the time of the request, as the
hardening layer registers one - and, for an
`ObservableJCustosVersionStore` registered before the call, its proactive
reaction (R8). Keep the bootstrap and this call in the one listener,
bootstrap first; do not add init listeners of your own for these parts.
A registered store without the check is reported as
`vaadin/version-enforcer-missing` and with a WARN line at the first login
(SB91).

Without the hardening layer no `JCustosVersionStore` is registered, so
the security-version check passes every request. A role change still
reaches open sessions in this layer: `/admin/roles` revokes the user's
session records and the authorisation service reads the roles from the
directory on every check (SB31, see "Role changes end the user's
sessions" below).

---

## Verification checklist

After rendering + writing every template:

1. `./mvnw -pl <module> -am compile` — must succeed with zero warnings
   in the security packages.
2. Verify `META-INF/services` has three new entries:
   ```bash
   ls src/main/resources/META-INF/services/
   ```
3. Verify `@JCustosAutoService` produced the `META-INF/services`
   entries for `AuthenticationService` and `AuthorizationService`:
   ```bash
   find target/classes/META-INF/services -type f -exec grep -l '{{SUBJECT_PREFIX}}AuthenticationService' {} +
   find target/classes/META-INF/services -type f -exec grep -l '{{SUBJECT_PREFIX}}AuthorizationService' {} +
   ```
4. Start the dev server with the demo accounts switched on
   (`./mvnw -pl <module> jetty:run -Djcustos.demo.insecureDemoAccounts=true`)
   and open `http://localhost:8080/login`. Without the switch no account
   exists.
5. Log in with the admin credentials — should land at `/` with the
   role badges showing `ADMIN, USER`.
6. Confirm `/audit`, `/admin/sessions`, `/admin/roles` are reachable.
7. Log out, log in with the regular user — `/audit`, `/admin/sessions`,
   `/admin/roles` must reroute (per the framework's denied-decision
   mapper).
8. Sign the regular user in from a second browser; as admin, assign or
   revoke a role of that user in `/admin/roles`. The notification names
   one session ended, and the second browser is back at the login view
   with its next request.

The bootstrap banner (a multi-line `JCustosRuntime.log()` log entry)
appears on the first request handled by Vaadin — that's the signal
the fluent chain actually installed.

---

## Pitfalls

### Annotation processor path order

`*-processor` BEFORE `*-annotations` in `<annotationProcessorPaths>`.
Reversed → silent no-emit, no error, no `META-INF/services` entries,
runtime `NoServiceFoundException`. This is the single most common
cause of "I added the annotation but ServiceLoader can't find my
class".

`JCustosBootstrapInitListener` refuses to start in that case (SL115,
CWE-636): without exactly one registered `AuthenticationService` and one
`AuthorizationService` it throws an `IllegalStateException` that names the
missing - or the ambiguous - service and points to the processor path
order and to `META-INF/services` (a shade plugin needs the
`ServicesResourceTransformer`). A failed start is not marked as done, so
the next Vaadin service runs the bootstrap again. Until 00.87.00 the
listener returned silently: the application started without
`denyByDefault(true)`, audit sink and logout service, and every route
without a security annotation was open.

The same applies to the core listeners of `jCustos-vaadin` itself
(SC103, CWE-636): `AuthorizationListener`, `SessionLifetimeListener`,
`RetiredSessionIdGuard` and `ApplicationServiceInitListener` come only from
`jCustos-vaadin.jar!/META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener`
- the file name the application's own init listener uses as well. A
fat jar must merge the service files (shade `ServicesResourceTransformer`,
assembly `metaInf-services`, Gradle Shadow `mergeServiceFiles()`). Since
00.87.00 the bootstrap in `serviceInit` reports a missing one as
`vaadin/core-listener-missing` (ERROR in PRODUCTION and STRICT), and
`VaadinJCustosStarter.serviceInit(...)` sends every navigation to the error
view while one is missing. Until then the application started with every
view open and nothing in the log.

### `optimizeBundle=false` for dynamic routes

Not required for this skill (we use `@Route` annotations, not
`RouteConfiguration` programmatic registration). But if the consuming
app later adds `vaadin-opencore` or another runtime route registrar,
that toggle becomes mandatory.

### Subject-type leakage between adapters

`{{SUBJECT_TYPE}}` lives in this Vaadin app only. If the same project
later adds the REST adapter (`jCustos-rest`), DO NOT reuse the same
type — REST has its own `JCustosSubject` view of the user. The
`AuthenticationService` is the boundary; everything past
`loadSubject` is adapter-local.

### Audit sink swallowing failures

The `JCustosAuditService` calls in the templates wrap every
`publish(...)` in `try { ... } catch (RuntimeException ignored) {}`.
This is deliberate — a logging-sink failure must never block login,
role admin, or session creation. If the audit feed seems empty in
the `/audit` grid, check the JVM logs first; the sink throw was
caught and discarded. The framework's own producers (sessions, logout,
tokens, API keys, rate limiting, abuse detection, the credential
lifecycle, bootstrap) do not discard silently: since 00.87.00 they log
a rate-limited WARN `audit/sink-failure` naming the event type.

### `MainLayout` drawer entries

The `MainLayout` template builds its drawer entirely from
`SecuredUi.link(...)` builders — each entry hides itself when the
subject lacks the required permission (`hideWhenDenied()`). No
manual `isCurrentUserAuthorizedFor(...)` guards. A regular user
sees only "Home"; an ADMIN sees "Home" + "Audit log" + "Active
sessions" + "Role administration". If the consuming app needs a
Tabs-based drawer instead, swap `SecuredUi.link(...)` for tabs
with `SecuredUi.menuItem(...)` — the visibility discipline is the
same.

### Secured tabs: bind the content as well

`SecuredUi.component(tab).requiresRole("ADMIN").bind()` protects the
`Tab` and its children, not the content a `TabSheet` (or a
`SelectedChangeListener` of `Tabs`) shows when the tab is selected.
Selecting a tab is a sync of the `selected` property of the parent
`Tabs`, which Vaadin refuses only for a **disabled** tab. Since
00.84.30 a denied component is disabled in the default (hide) mode as
well as hidden (SB64); until then a hidden, enabled tab could be
selected from the browser console and its content attached. Bind the
content container with the same requirement too:

```java
Div adminPanel = new Div();
Tab adminTab = sheet.add("Administration", adminPanel);
SecuredUi.component(adminTab).requiresRole("ADMIN").bind();
SecuredUi.component(adminPanel).requiresRole("ADMIN").bind();
```

A custom `SecuredVisibility.Target` now receives `setEnabled(false)`
on a hide denial (before: `setEnabled(true)`).

### Guard the click, not only the button

`SecuredUi.button(...)` and `SecuredUi.menuItem(...)` decide what the
user *sees*: the requirement is evaluated when the component is attached
and on `SecuredVisibility.refreshAll(UI)`. Their `onClick` listener runs whenever Vaadin delivers the click and is not
checked again - a button rendered enabled stays clickable after the role
was withdrawn while the page is open. A button or menu item that triggers a
privileged action is bound with `SecuredUi.action(...)` (since 00.84.00,
JS-SEC-168), which evaluates the requirement again when the click arrives,
refuses it, disables the control and audits `ActionDenied` (SC175):

```java
Button release = SecuredUi.action(new Button("Release payment"),
        e -> payments.release(id))
    .requiresPolicy("payments.release")
    .bind();
```

`MenuItem` is a `ClickNotifier` too, so `SecuredUi.action(item, onClick)`
works for menu entries. Alternatively the listener checks itself
(`PermissionGuard.require*` or a secured service). A `SecuredUi.link()` is
a navigation; the route guard (`@SecureRoute`, `.denyByDefault(true)`)
checks its target.

### Demo accounts with known passwords

`InMemoryUserDirectory` creates `admin / admin` and `user / user` only
when the JVM runs with `-Djcustos.demo.insecureDemoAccounts=true`, and
logs a warning when it does (JS-SEC-137, CWE-798). Without the switch
the directory starts empty. Never set the switch outside a local
development machine. Real deployments wire the
`InitialAdminBootstrapService` + `BootstrapWiring` token flow — the
`jcustos-vaadin-persistence` layer.

Since 00.87.00 the switch is bound to the mode (SL065, CWE-1188): the
directory `UserDirectoryProvider` creates is always empty, and
`JCustosBootstrapInitListener` seeds the two accounts
(`seedInsecureDemoAccounts()`) only after the bootstrap was installed
in `DEVELOPMENT`. With the switch set and `{{BOOTSTRAP_PROFILE}}` =
`productionDefaults` or `strictDefaults` - or an extension that moves
the mode - the listener throws `IllegalStateException`
("`jcustos.demo.insecureDemoAccounts is a development switch and is
refused in PRODUCTION mode`") before `serviceInit` wires anything.
Applications generated before 00.87.00 re-render
`JCustosBootstrapInitListener.java.tmpl`,
`InMemoryUserDirectory.java.tmpl` and `UserDirectoryProvider.java.tmpl`.

### One hashing service for everything

The directory hashes and verifies through `ConfiguredHashingService`,
which delegates on every call to
`JCustosServiceResolver.credentialHashingService()` — the service the
bootstrap configured with `.credentials(c -> c.hashing(...))`. Do not
hand the directory `JCustosServiceResolver.passwordHashingService()`
(the legacy PBKDF2 slot): `.hashing(...)` never reaches it, so a
hardening layer's Argon2id would stay unused and an administrator
created by the token setup could not log in (JS-SEC-134). The directory
verifies through `ConstantCostCredentialCheck.verify(...)`: an unknown
user name runs the pipeline's dummy verification, so the response time
does not reveal which names exist; a verification the KDF limiter shed
throws `CredentialVerificationUnavailableException`, which the
`LoginView` answers as "try again later" without counting a failure
(JS-SEC-126).

### Credential audit events

Since 00.84.30 (SB19) the directory passes the
`CredentialAuditPublisher` from
`JCustosServiceResolver.findCredentialAuditPublisher()` to
`ConstantCostCredentialCheck.verify(storedHash, raw, hashing, publisher,
username, null)`, so every login attempt writes
`CredentialVerificationSucceeded` (algorithm, provider, policy version,
`rehashRequired`) or `CredentialVerificationFailed` (internal type such
as `VERIFICATION_FAILED_MISMATCH`, `VERIFICATION_DUMMY_PATH` or
`VERIFICATION_REJECTED_KDF_LIMIT`) next to the `LoginSucceeded` /
`LoginFailed` of the `LoginView`. After an outdated hash was replaced it
calls `publisher.publishRehash(username, verified, required, fresh)`,
which writes `CredentialRehashed`. The bootstrap registers the publisher
over the configured audit service by default; `.audit(a ->
a.ringBuffer(256).credentialEvents(false))` switches the events off, and
the directory then verifies without publishing. Do not remove the
publisher from a template to "save audit volume" - the credential
playbooks (algorithm and pepper rotation, rehash health) count these
events.

### Login throttling lives in the `LoginView`

The library `LoginView` runs the `LoginAttemptPolicy` protocol around
`checkCredentials()` (JS-SEC-124): five failures lock the account. The
authentication service must not call the policy itself — every attempt
would be counted twice.

Anybody who knows a user name can lock that account, and a correct
password does not lift a lockout in force. Since 00.84.30 an operator
lifts it with the policy's `LoginAttemptAdministration` (SB07): add an
admin route that extends `LockoutManagementView` and carries
`@RequiresPermission(LoginAttemptAdministration.PERMISSION)`
(`admin:lockouts`), next to the session-management route. Every unlock
is audited as `RoleRevoked` with the administrator as `revokedBy`.
Since 00.87.00 (SC013) the view is limited to the administrator's
tenant (`SessionManagementScope.currentTenant()`, as the session view),
and an administrator of `TenantId.DEFAULT` counts as unresolved there:
the grid stays empty. A single-tenant application, where every
administrator is of the default tenant, calls
`super(admin, Requirement.none(), SessionManagementScope.currentTenantAllowingDefault())`;
an operator view over every tenant passes
`SessionManagementScope.allTenants()` as third constructor argument.

### A denial points to another route

`RoleAccessEvaluator` sends a subject without the required role to
`PublicHomeView`, never to the view it denies. Vaadin skips a reroute or
forward to the navigation in progress; until 00.84.00 a denial that
named the denied view therefore rendered it, and since JS-SEC-158 it
ends in the error view. The same holds for a target that sits in the
restricted layout of the denied view: its own navigation is denied
again. Point denials at a view every denied visitor may see.

### An empty role list means "signed in", never "anyone"

`RoleAccessEvaluator` asks the subject store first and sends an
anonymous visitor to the login view whatever the annotation requires.
Only then does it read the role list: `@VisibleFor({})` admits every
signed-in subject, the semantics of the library's
`RoleBasedAccessEvaluator` (JS-SEC-011). Until 00.87.00 the template
granted an empty list before it looked for a subject, so a route whose
role list arrived empty was open to anonymous visitors (SL084, CWE-863).
Projects generated from an older version of this skill move the subject
check above the empty-list check in their own copy.

The roles are matched through the configured `RoleHierarchy`
(`RoleMatcher.containsAnyImplied` with `JCustosServiceResolver.roleHierarchy()`),
as `RoleBasedAccessEvaluator` matches them: a role that implies `ADMIN`
satisfies `@VisibleFor(ADMIN)`. Without a registered hierarchy only the role
itself matches. Until 00.87.00 the template compared the role names
literally and ignored the hierarchy (SL104). A route every visitor may see
carries `@PublicRoute`, never an empty `@VisibleFor`.

### Session inventory: references, and Revoke that ends the session

The login view records the session in `onSessionRotated(...)` (after
the id rotation; since 00.84.30 the rotation also closes every other UI
of the session and disconnects the push connections opened under the
old id, so other tabs reload after a login, and `RetiredSessionIdGuard`
refuses UI inits and push handshakes that still carry the old id -
SB65, CWE-384; it ships in `META-INF/services` of `jCustos-vaadin`, do
not filter it out of the service-init listeners) under
`SessionRef.of(sessionId)`, so neither the store
nor the `/admin/sessions` grid ever holds the session cookie
(JS-SEC-117); the grid renders `SessionRef.of(...)` of whatever the
store holds. `DefaultBootstrapExtension` registers the store with
`.sessions(s -> s.storeBacked(...))`; the bootstrap hands it to
`VaadinSessionRevocation`. Revoke is `VaadinSessionRevocation::revoke`:
it removes the record and ends the live session whose id has that
reference at the click; every other node that shares the store refuses
the session on its next request, as it does for a record marked
`REVOKED` (JS-SEC-131). The library matches live sessions by reference,
so no decorating store is needed (before 00.84.00 the skill shipped a
`SessionReferenceStore`; delete it from generated projects).

Since 00.87.00 (SL106, CWE-390, CWE-613, CWE-770) a login whose record
cannot be saved does not go on: an unrecorded session cannot be revoked,
so `onSessionRotated(...)` ends it with `session-not-recorded`, logs the
exception class at WARN (never the session id) and `navigateToApp()`
refuses the login. `SessionStoreProvider` wraps the in-memory store in a
`SweepingSessionStore` over `TimeoutSessionPolicy.secureDefault(...)`, so
a record past the absolute lifetime reads as `EXPIRED` and terminal
records are dropped after the retention period instead of piling up for
the lifetime of the JVM. Do not enable the idle sweep: nothing advances
`lastActivityAt` (SB71). Projects generated from an older version of
this skill apply both changes to their own copies.

Since 00.87.00 (SL107, CWE-613, CWE-770) the record of a session that
ends leaves the store. `SessionInventory` holds the rule: the login view
notes the record id in the Vaadin session (`SessionInventory.remember`),
`MainLayout`'s "Sign out" removes the `ACTIVE` record before it calls the
logout service, and `JCustosBootstrapInitListener` registers
`SessionInventory::forgetEndedSession` as session-destroy listener on
every Vaadin service, so a session the container ends (idle timeout,
invalidation) takes its record with it. A `REVOKED` record - an
administrator's revocation - stays until the sweep drops it: it tells
every node to refuse the session. A sign-out deletes the record rather
than marking it `REVOKED` (decision SL107-D1): a persistent store never
evicts a `REVOKED` record within its retention, so a mark per sign-out
would let any signed-in user fill the store until new logins are refused.
Until 00.86.00 an ended session stayed `ACTIVE` in `/admin/sessions` for
good. Projects generated from an older version take
`SessionInventory.java.tmpl`, `MyLoginView.java.tmpl`, `MainLayout.java.tmpl`
and `JCustosBootstrapInitListener.java.tmpl` again, or add the three calls
to their own copies.

### Role changes end the user's sessions

Since 00.84.30 (SB31, CWE-613, CWE-863) a role change reaches the
sessions the user already has open. Until then the session kept the
`{{SUBJECT_TYPE}}` record of the login, the authorisation service built
the rights from that copy, and `/admin/roles` changed only the
directory: a demoted or deleted administrator kept every right until the
session ended and could assign the role to himself again.

- `{{SUBJECT_PREFIX}}AuthorizationService.rolesFor` / `permissionsFor`
  look the user up with `UserDirectory.findById(subject.id())` on every
  check and use the roles the directory holds now. A user the directory
  no longer knows, or a record without id, has no role and no permission
  (fail-closed). The record in the session only names the user.
- `AdminRolesView` revokes, after Assign, Revoke and Delete, every
  active session record of the user (`SessionStore.findBySubject(
  TenantId.DEFAULT, SubjectId.of(id))`, the key the login view records)
  with `VaadinSessionRevocation::revoke`: the record becomes `REVOKED`
  and the live session ends at the click, also for a view that is
  already open. The notification names the number of sessions ended; if
  the store fails, the change stands and the notification points to
  `/admin/sessions`. A deletion the directory cannot store (SB77) ends
  the sessions all the same - the administrator meant to remove the
  account - and the failure then reaches the error handler; the account
  stays, and a second click deletes it.

The user signs in again after every role change, also after a grant.
Projects generated from an earlier version: take
`AuthorizationService.java.tmpl` and `AdminRolesView.java.tmpl` again.
A change made outside the view (another tool, the directory API) ends no
session; it takes effect at the next access check through the directory
lookup. The hardening layer adds the security-version check for such
cases.

### User ids are never issued twice

Since 00.84.30 (RF10, CWE-694) the directory issues user ids. The lookup
above resolves a session through the id it holds, so a session that a
deletion missed - its inventory record was never stored, or the account
was removed outside the view - must not find a new account under that
id. Until then `AdminRolesView` took "highest id in the list + 1", and
deleting the account with the highest id released it: the next account
created, an administrator for instance, handed its roles to the leftover
session.

- `UserDirectory.createUser(username, password, name, roles)` issues the
  id under the directory's lock, one above the highest id the directory
  has ever issued, also above the ids of deleted accounts. A user name in
  use yields `UserDirectoryError.USERNAME_TAKEN`; the existing account
  stays as it is. `AdminRolesView` creates accounts only through it.
- `addUser` and `registerWithHashedPassword` refuse a user name in use
  and any id not above `highestIssuedId()` with `IllegalStateException`.
- The persistence layer keeps the mark across restarts (see
  `jcustos-vaadin-persistence`).
- **One account per canonical name (SC113, 00.87.00).** The directory
  keys its accounts by `SubjectKeyCanonicalizer.defaults()` (NFKC, lower
  case, trimmed) - the canonicaliser the default login throttle counts
  on (JS-SEC-123). `Alice`, `alice ` or a full-width `alice` next to
  `alice` is refused as `USERNAME_TAKEN`, and `ALICE` with the right
  password signs in to `alice`; the account keeps its registered spelling
  for display and audit events. Until 00.86.00 names were compared
  exactly: a second account `Alice` shared the failure counter of `alice`,
  and its owner reset that counter with every sign-in, so a guesser never
  reached the lockout. A throttle with a canonicaliser of its own needs
  the directory constructor that takes the same instance. Projects
  rendered from an earlier skill version take the template again.

Projects generated from an earlier version: take `UserDirectory.java.tmpl`,
the new `UserDirectoryError.java.tmpl`, `InMemoryUserDirectory.java.tmpl`
and `AdminRolesView.java.tmpl` again; a directory of your own adds
`createUser` and `highestIssuedId`.

### Every new account passes the password policy

Since 00.87.00 (SL066, CWE-521) `UserDirectory.createUser` applies the
directory's `passwordPolicy()` before it hashes anything: by default
`BootstrapBuilder.accountPasswordPolicy()`, at least
`BootstrapBuilder.MIN_PASSWORD_LENGTH` (12) code points, passed through
every extension's `BootstrapExtension.accountPasswordPolicy(base)` hook -
the hardening layer adds its `PasswordPreflight` there. A refused password
yields `UserDirectoryError.PASSWORD_POLICY_VIOLATION` (new); nothing is
hashed, stored or audited. Until 00.86.00 the "New user" dialog took any
password that was not empty, a single character included, while the first
administrator had a policy. `AdminRolesView` shows the minimum length as
helper text and the reason of a refusal - the length, or one general text
that never names a list (CWE-209). `addUser` stays the internal path of
fixed start accounts (the development seed) and applies no policy; never
hand it a password a person chose.

An extension adds its checks on top of `base` and must not drop it, or the
floor is gone. Projects generated from an earlier version take
`BootstrapBuilder.java.tmpl`, `BootstrapExtension.java.tmpl`,
`UserDirectory.java.tmpl`, `UserDirectoryError.java.tmpl`,
`InMemoryUserDirectory.java.tmpl` and `AdminRolesView.java.tmpl` again; a
`switch` over `UserDirectoryError` of your own needs a branch for
`PASSWORD_POLICY_VIOLATION`, and a directory of your own implements
`passwordPolicy()` and applies it in `createUser`. Existing accounts with
shorter passwords stay valid.

### The last administrator stays

Since 00.85.00 (SB38-B, CWE-754) the directory itself refuses to delete
the last account with the `ADMIN` role or to revoke that role from it.
Until then `AdminRolesView` did both on request, and the role
administration locked itself out until the next restart; with the
persistence layer the first-administrator setup became required again.

- `UserDirectory.deleteUser`, `assignRole` and `revokeRole` return
  `Result<{{SUBJECT_TYPE}}, UserDirectoryError>`: the user after the change,
  `UNKNOWN_USER`, or `LAST_ADMINISTRATOR`. A refused change writes and
  audits nothing. The check runs under the directory's lock, so two
  administrators who remove each other at the same moment cannot both
  succeed.
- `AdminRolesView` shows a refusal as a warning ("... is the last
  administrator and keeps the ADMIN role") and ends no session.
- Grant `ADMIN` to a second account before you remove the first one.

Callers that ignore the return value still compile. Projects generated
from an earlier version: take `UserDirectory.java.tmpl`,
`UserDirectoryError.java.tmpl`, `InMemoryUserDirectory.java.tmpl` and
`AdminRolesView.java.tmpl` again; a directory of your own changes the
three return types.

### Every change of the role administration names its administrator

Since 00.87.00 (SL114, CWE-778) `UserDirectory.createUser`, `deleteUser`,
`assignRole` and `revokeRole` take the subject id of the acting
administrator as last parameter (`actorId`) and audit it as `createdBy`,
`deletedBy`, `assignedBy` and `revokedBy`. `AdminRolesView` reads the
signed-in administrator once per action and refuses the change when the
session has no subject any more, instead of auditing it as "anonymous or
system" - the meaning of a `null` actor in the audit events of
`jCustos-core`. `AuditView` shows the actor of all four events
(`by=...`; `-` is the system). Only the start accounts of `addUser` are
audited without an actor. The signatures without `actorId` remain as
deprecated `default` methods that pass `null`; they are for the system
path only. Until 00.86.00 all four events carried `null`, and two
administrators could not be told apart in the audit trail. Projects
generated from an earlier version take `UserDirectory.java.tmpl`,
`InMemoryUserDirectory.java.tmpl`, `AdminRolesView.java.tmpl` and
`AuditView.java.tmpl` again; a directory or an admin view of their own
passes the actor the same way.

### A login sees a deletion or revocation made while it runs

Since 00.84.30 (SB40, CWE-367, CWE-362) a deletion or a role revocation
takes precedence over a login that is running at the same time. The key
derivation takes a few hundred milliseconds; until then the templates
returned the account as it was read *before* the derivation, wrote that
copy back when the hash was rehashed, and the login view ran the
derivation twice and bound whatever the second read saw. A deleted
account came back in the directory, a revoked role in the new session.

- `InMemoryUserDirectory.findByCredentials` keeps the derivation outside
  any lock and then calls `confirmVerified`: under the lock of the
  mutators it reads the entry again. Gone, or a different password hash
  (changed, or deleted and created again with a new salt): the login
  fails. Otherwise it returns the user as the directory holds it now. An
  outdated hash is rehashed outside the lock and written onto the
  current entry only. Keep this shape when you swap the directory for a
  database: re-read after the verification, compare-and-swap the hash.
- `{{SUBJECT_PREFIX}}AuthenticationService.authenticate(Credentials)`
  checks the password and returns the user from one directory read;
  `checkCredentials` delegates to it. `{{SUBJECT_PREFIX}}LoginView.checkCredentials()`
  calls it once and binds that user - one key derivation per login.
- `{{SUBJECT_PREFIX}}LoginView.navigateToApp()` runs after the session
  was recorded (and, with the hardening layer, after the security-version
  snapshot). It reads the bound user again with `findById`: a deleted
  account ends the session with `VaadinSessionRevocation.endCurrentSession(
  "subject-removed-during-login")`, a changed record is bound instead.
  Every change after that read reaches the session through its session
  record (`/admin/roles`) or the version snapshot.

Two logins of the same account that both rehash an outdated hash at the
same moment cannot be told apart from a password change; the one that
finishes second fails and the user signs in again. Projects generated
from an earlier version: take `InMemoryUserDirectory.java.tmpl`,
`AuthenticationService.java.tmpl` and `MyLoginView.java.tmpl` again.

Because every successful login takes the directory's lock in
`confirmVerified`, no key derivation may run under it (SC119, as RF07
for the REST skills): `createUser` and `addUser` check the name (and,
for `addUser`, the id) under the lock, derive the hash outside it, and
check again before they store. `createUser` draws the id only in that
last step, so two parallel creations never get the same id; a name taken
meanwhile answers `USERNAME_TAKEN`, and `addUser` keeps its
`IllegalStateException`. `UserCreated` is audited after the lock is
released. Until 00.86.00 both hashed under the lock, and every login
waited for an account creation in `/admin/roles`. Projects generated
from an earlier version: take `InMemoryUserDirectory.java.tmpl` and
`UserDirectory.java.tmpl` again, or move the derivation out of the
lock of your own directory in the same way.
Stored data is unchanged.

### Second factors are opt-in (00.86.00)

The templates of this skill render a password sign-in only. jCustos
00.86.00 adds security keys and passkeys (`jCustos-webauthn`,
`jCustos-webauthn-vaadin`), TOTP (`jCustos-vaadin`, package
`eu.jsentinel.jcustos.totp.vaadin`), recovery codes, step-up and an
emergency access - all `@ExperimentalJCustosApi`. When the user asks for
a second factor, do not improvise: follow
`docs/dx/5-minute-setup-vaadin.md`, section "A second factor after the
password", in this order, and keep these rules:

- **Policy first.** Decide per role with `RoleSecurityKeyRule`
  (`required`, `requiredSecondFactor`, `optional`, `disabled`) in a
  `SecurityKeyPolicy`. Recommend `SecurityKeyMode.EITHER` for
  administrators (open point 4): in pure second-factor operation a
  password lockout also blocks the key. A role with a hardware
  requirement gets no TOTP and no recovery codes and needs two keys.
- **Roles live in a `RoleAssignmentStore`.** The key rules, the
  enrolment period and the role withholding read the roles from the
  store that `.securityKeys(...)` registers
  (`WebAuthnServices.registered().orElseThrow().roleStore()`), wrapped in
  a `VersionBumpingRoleAssignmentStore`. A project generated by this
  skill keeps its roles in the user directory: move every role change of
  `AdminRolesView` to that store before a rule takes effect, or a newly
  granted role is never tracked and never withheld.
- **One bundle.** Build `DefaultWebAuthnCeremonyService` with
  `.signInPaths(...)` (a `SignInPathPolicies` with
  `signInGate(new CredentialStatusSignInGate(credentialStore))`) and hand
  `ceremonies.services().build()` to `.securityKeys(...)`; take the
  evaluator from the ceremony service, so the bootstrap checks what the
  ceremonies enforce. Without the gate a locked account still signs in
  with its key (`webauthn/sign-in-gate-allow-all`).
- **RP ID and origins from the configuration**
  (`jcustos.webauthn.rp-id`, `jcustos.webauthn.origins`), HTTPS only,
  never from request headers.
- **The second-factor view** is a `SecondFactorView` subclass with
  `@Route("second-factor")` and, under deny-by-default, `@PublicRoute`;
  it grants nothing. `MyLoginView` answers
  `afterCredentialsVerified()` with `LoginContinuation.forAccount(...)`
  and passes a `StoreSecondFactorInventorySource` (it overrides
  `heldFactors`). An account that holds a second factor the merged rule
  does not accept is refused with `second-factor/held-factor-not-accepted`
  (00.87.00, SC001) - never let in with the password alone; only an
  account without any second factor completes to enrol. A custom
  inventory source must override `heldFactors(tenant, subject)`, or every
  account counts as holding a factor and the enrolment case is refused.
  Pass the account state store and the RP id as well
  (`forAccount(evaluator, inventory, accountStateStore, rpId, clock, ...)`,
  00.87.00, SC004): after the enrolment period an account without any
  second factor is refused with `webauthn/enrolment-overdue` instead of
  enrolling with the password alone. Wire `TotpEnrolmentService` with
  `withEnrolmentStatus(securityKeyAccountService)` next to
  `withOtherSecondFactors(...)`.
- **Texts** of the library views come through the application's
  `I18NProvider` (`jcustos.webauthn.*`, `jcustos.totp.*`); the English and
  German tables are in the setup guide.
- **Tests** run the real ceremonies with the `webauthn4j-test` emulator
  (`EmulatedBrowser` in the `jCustos-webauthn-vaadin` tests shows how) -
  no mocks.
- **Operations.** RP ID, TOTP keys, the emergency PUK and session
  affinity are the operator's: point to
  `docs/operations/second-factors.md` and add its checklist to the
  project's README.

### `<jcustos.version>` property

If the consuming project doesn't already define `<jcustos.version>`
(or `${project.version}` for in-reactor builds), the rendered POM
fails. The skill writes `${jcustos.version}` by default — if the
project is the security-for-flow reactor itself, swap to
`${project.version}` after rendering.

---

## What this skill deliberately does NOT cover

- **Token-based first-admin bootstrap** (`BootstrapWiring`,
  `SetupView`, `InitialAdminBootstrapService`,
  `BootstrapTokenStore`). The skill creates demo accounts with known
  passwords only behind the development switch
  `-Djcustos.demo.insecureDemoAccounts=true`. Use the token flow of the
  `jcustos-vaadin-persistence` layer before any deployment.
- **Persistence** (`jCustos-persistence-eclipsestore`,
  `StoreBackedJCustosAuditService`, `EclipseStoreSessionStore`).
  The skill uses in-memory stores. Swap the providers in
  `SessionStoreProvider` + the `.audit(...)` sub-builder when wiring
  Eclipse-Store.
- **REST or Standalone adapters.** Separate skills.
- **Security-version drift detection** (`JCustosVersionStore`,
  `JCustosVersionEnforcerListener`). The role administration of this
  skill ends the user's sessions itself (see "Role changes end the
  user's sessions"); a version check that also reaches changes made
  elsewhere comes with `jcustos-vaadin-hardening`.
- **i18n of the application's own views.** Use the `vaadin-i18n` skill
  alongside. The library `LoginView` needs no subclass work for it: since
  00.84.20 its texts come from the application's `I18NProvider` under
  the keys below (constants `LoginView.KEY_*`, no parameters) and fall
  back to the English texts when a key has no translation. Add them to
  `vaadin-i18n/translations_<lang>.properties`, and keep an English
  bundle (`translations_en.properties`, empty is enough) on a server
  whose default locale is not English, or `ResourceBundle` serves the
  default locale's texts to English visitors.

  | Key | English fallback |
  |---|---|
  | `jcustos.login.title` | Sign In |
  | `jcustos.login.username.label` | Username |
  | `jcustos.login.username.placeholder` | Enter your username |
  | `jcustos.login.password.label` | Password |
  | `jcustos.login.password.placeholder` | Enter your password |
  | `jcustos.login.remember-me` | Remember me (checkbox hidden unless `offerRememberMe()` answers `true`, 00.87.00) |
  | `jcustos.login.sign-in` | Sign In |
  | `jcustos.login.clear` | Clear |

  The view translates itself again on `UI.setLocale(...)`. Texts the
  generated `MyLoginView` adds itself (notifications, custom elements)
  stay the application's to translate.

  Since 00.87.00 the `SessionManagementView` behind the generated
  sessions view does the same (constants `SessionManagementView.KEY_*`,
  no parameters, English fallback where a key has no translation):

  | Key | English fallback |
  |---|---|
  | `jcustos.sessions.title` | Active Sessions |
  | `jcustos.sessions.description` | Inventory of every persisted session. ... |
  | `jcustos.sessions.column.tenant` | Tenant |
  | `jcustos.sessions.column.subject` | Subject |
  | `jcustos.sessions.column.session-id` | Session id |
  | `jcustos.sessions.column.status` | Status |
  | `jcustos.sessions.column.created-at` | Created at |
  | `jcustos.sessions.column.last-activity` | Last activity |
  | `jcustos.sessions.column.version` | Version |
  | `jcustos.sessions.column.action` | Action |
  | `jcustos.sessions.revoke` | Revoke |
  | `jcustos.sessions.status.active` / `.expired` / `.revoked` | ACTIVE / EXPIRED / REVOKED |
  | `jcustos.sessions.listing-refused` | You lack the permission to see the sessions. |
- **Second factors** (security keys, passkeys, TOTP, recovery codes,
  step-up, emergency access, 00.86.00). No template renders them; see
  "Second factors are opt-in (00.86.00)" above and
  `docs/dx/5-minute-setup-vaadin.md`.
- **Mutation tests.** Use the `vaadin-mutation-browserless` skill
  alongside.
- **Custom `JCustosSubject` mapping.** The default —
  `AuthorizationService.rolesFor` / `permissionsFor` returning the
  user's role + permission sets — is enough for most apps. Custom
  mappings live in `JCustosSubjectMapper` and are out of scope.

---

## Compact procedural recipe

```text
1. Resolve slots (1 message, all questions at once if missing).
2. Echo the slot block back, then proceed.
3. Render each .tmpl in references/, perform substitutions, write to target.
4. Merge pom-snippet.xml.tmpl into the module's pom.xml (do NOT overwrite).
5. Create the three META-INF/services files from their .tmpl counterparts.
6. Run ./mvnw -pl <module> -am compile.
7. If green, instruct the user to start dev server and visit /login.
8. Verify admin login + regular-user login; confirm role-restricted views.
```

Done.
