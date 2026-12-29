# jCustos — Community Edition

Pluggable authentication, authorization, and annotation-driven protection for
Vaadin Flow, lightweight REST, and plain-Java / desktop / CLI applications.
Uses Java SPI (`ServiceLoader`) for application-provided services.

Free software under the [EUPL 1.2](LICENSE), and complete on its own: a
framework-neutral core, three adapters (Vaadin, REST, standalone), the fluent
DX layer, compile-time tooling, modern password hashing, Eclipse-Store
persistence, the signed security event bus, and the full OIDC relying-party
stack with six vendor profiles — 37 library and testkit modules plus 15 demos.
Concrete roles and permissions live in applications or demo modules, never in
the library.

## Editions

jCustos is open core, split along one line: **building and securing an
application is free; operating and proving it is commercial.**

This repository is the Community Edition. Everything in it is production-ready
and unrestricted — nothing is time-limited, feature-gated or nagware. Signed
event envelopes, replay protection, Argon2id hashing and the whole identity
stack are security primitives, and security primitives stay free.

The **[Enterprise Edition](docs/editions/edition-matrix.md)** adds what teams
need when someone external asks what happened: tamper-evident audit chains with
signed, re-verifiable exports, metrics and health indicators, and event
exporters for webhooks, SIEM and OpenTelemetry. It plugs into the SPIs defined
here; this repository never references it.

- [Edition matrix](docs/editions/edition-matrix.md) — what is in which edition
- [Moving to the Enterprise Edition](docs/editions/migrating-to-the-enterprise-edition.md) — one line per dependency
- [Contributing](CONTRIBUTING.md) — pull requests need the [CLA](CLA.md)

## Module Structure

| Module | Artifact | Description |
|---|---|---|
| `jCustos-core` | `jCustos-core` | Generic, framework-neutral security concepts and decision logic. Owns every SPI contract, all 11 persistence-store interfaces (Phase 2), the JCustosVersion drift-detection stack (Phase 4), and the account-lifecycle / token / rate-limit services (Phase 7) |
| `jCustos-vaadin` | `jCustos-vaadin` | Vaadin Flow adapter — view and navigation security; ships the Phase-8 `SecuredButton` / `SecuredRouterLink` / `SecuredMenuItem` / `SessionManagementView` building blocks |
| `jCustos-rest` | `jCustos-rest` | Framework-light REST adapter — request and handler security; ships the Phase-4c `RestJCustosVersionFilter` and the Phase-8d `OpenApiJCustosMetadataGenerator` |
| `jCustos-standalone` | `jCustos-standalone` | Plain-Java / desktop / CLI adapter — ThreadLocal subject + dynamic-proxy method-level enforcement |
| `jCustos-test` | `jCustos-test` | Reusable test fixtures: `FakeAuthenticationService`, `FakeAuthorizationService`, `InMemorySubjectStore`, `RecordingAuditSink`, JUnit-5 `JCustosTestExtension`. Pull in as `<scope>test</scope>` |
| `jCustos-processor` | `jCustos-processor` | Compile-time annotation processor: generates `<Type>Secured` subclasses for `@Secured`-annotated concrete classes. Wire as `<annotationProcessorPath>`, not as a regular dependency |
| `jCustos-persistence-testkit` | `jCustos-persistence-testkit` | Contract test suites for the persistence-store SPIs of `jCustos-core` (the list is in `docs/security/deployment/cluster.md`, "Testing a store for several nodes"; since 00.87.00 including the replay stores `JtiStore`, `NonceStore` and `StateStore`) — `@Test default`-method interfaces a custom store adapter implements to be vetted against the library's persistence contract. Persistence-tech-agnostic |
| `jCustos-persistence-eclipsestore` | `jCustos-persistence-eclipsestore` | Eclipse-Store (`org.eclipse.store:storage-embedded`) reference impl of every persistence-store SPI; passes the same 95+ contract suite as the in-memory defaults. Drop-in for apps that want durable persistence |
| `jCustos-crypto-bc` | `jCustos-crypto-bc` | V00.71 optional opt-in module: Argon2id, bcrypt and scrypt password hash providers via BouncyCastle (`bcprov-jdk18on:1.86`). `BouncyCastleHashingServices.modern()` wires the modern profile. The core stays JDK-only when this module is absent |
| `jCustos-credentials-hibp` | `jCustos-credentials-hibp` | V00.71 optional opt-in module: HaveIBeenPwned k-anonymity compromised-password checker. Uses JDK `HttpClient` only — no extra runtime dependencies. Plaintext never leaves the JVM (only the SHA-1 first-5-hex prefix is transmitted) |
| `jCustos-webauthn` | `jCustos-webauthn` | 00.86.00 opt-in module (experimental): WebAuthn / FIDO2 ceremonies on webauthn4j 0.32.0 (Jackson 3). `DefaultWebAuthnCeremonyService` is the implementation of the core SPI `WebAuthnCeremonyService` over the core stores, the account's security-key rule (`SecurityKeyRules`) and the sign-in path `SECURITY_KEY`. The only module that uses webauthn4j. |
| `jCustos-webauthn-vaadin` | `jCustos-webauthn-vaadin` | 00.86.00 opt-in module (experimental): security keys and passkeys in Vaadin Flow - `WebAuthnBridge` (JavaScript module `./jcustos/webauthn.js` over Vaadin's UIDL channel), the key as second factor (`SecurityKeySecondFactor`, `SecurityKeySecondFactorView`), the passwordless sign-in button (`SecurityKeyLoginSupport`), the keys on the account page (`SecurityKeyManagementPanel`), the step-up dialog (`StepUpDialog`, S5b), the administration of other accounts' keys (`SecurityKeyAdministrationView`, S6) and the page behind a one-time enrolment link (`EnrolmentLinkView`, S6). Its main code uses the core SPI only. |
| `jCustos-webauthn-rest` | `jCustos-webauthn-rest` | 00.86.00 opt-in module (experimental): security keys and passkeys over REST - `WebAuthnRestHandler` with the ceremony endpoints (registration from a signed-in session, sign-in with the key as second factor behind the interim token of the password login or without a password, step-up of a signed-in session), origin guard, uniform refusal and the token pair of `TokenService`; since S10b also the own keys (`409` for the last required key), recovery codes, enrolment links and the administration of other accounts' keys. Its main code uses the core SPI only. |
| `jCustos-admin-cli` | `jCustos-admin-cli` | 00.86.00 opt-in module (experimental, S12): the host command `JCustosAdminCli` (working name `jcustos-admin`) for the emergency access of the last administrator - `emergency-puk-setup` shows the PUK once (console or owner-only file), `emergency-enrolment --account NAME` reads the PUK from the terminal and issues a single-use enrolment link of 30 minutes for an administrator with a hardware requirement, under a per-host attempt counter and audited at level Alarm. Opens no port; no web adapter depends on it. The application supplies its stores through an `EmergencyAccessBackendFactory` (`ServiceLoader`). |
| `demo-rest-shared` | `demo-rest-shared` | Transport-level constants + tiny JSON helper, shared between the REST server and any client |
| `demo-vaadin` | `demo-vaadin` | Standalone Vaadin demo (WAR) — auth runs in-JVM |
| `demo-rest` | `demo-rest` | Runnable REST reference: JDK-only HTTP server + CLI client |
| `demo-vaadin-rest-client` | `demo-vaadin-rest-client` | Vaadin demo where `demo-rest` is the authoritative backend; UI talks to it through one encapsulated Java client |
| `demo-standalone` | `demo-standalone` | Interactive CLI demo (library + member directory) showing both `SecuredProxy.wrap(...)` (dynamic-proxy) **and** the annotation-processor-generated `<Type>Secured` wrapper |

### Dependency Rules

```text
jCustos-core                       -> (no project deps)
jCustos-vaadin                     -> jCustos-core
jCustos-rest                       -> jCustos-core
jCustos-standalone                 -> jCustos-core
jCustos-test                       -> jCustos-core (compile; the test extension implements JUnit lifecycle types)
jCustos-processor                  -> jCustos-core, com.svenruppert:proxybuilder:00.11.01, com.svenruppert:proxybuilder-annotations:00.11.01
jCustos-persistence-testkit        -> jCustos-core (compile; suites use ServiceLoader-free wiring)
jCustos-persistence-eclipsestore   -> jCustos-core, org.eclipse.store:storage-embedded:4.1.0
                                       (test scope: jCustos-persistence-testkit)
jCustos-crypto-bc                  -> jCustos-core, org.bouncycastle:bcprov-jdk18on:1.86
                                       (V00.71 optional opt-in)
jCustos-credentials-hibp           -> jCustos-core (JDK HttpClient only;
                                       V00.71 optional opt-in)
jCustos-webauthn                   -> jCustos-core, com.webauthn4j:webauthn4j-core:0.32.0.RELEASE
                                       (00.86.00 opt-in; brings Jackson 3)
jCustos-webauthn-vaadin            -> jCustos-vaadin, jCustos-webauthn (00.86.00 opt-in)
jCustos-webauthn-rest              -> jCustos-rest, jCustos-webauthn (00.86.00 opt-in)
jCustos-admin-cli                  -> jCustos-core (00.86.00 opt-in; host command, no web adapter)
demo-rest-shared                    -> (no project deps; transport-only)
demo-vaadin                         -> jCustos-core, jCustos-vaadin
demo-rest                           -> jCustos-core, jCustos-rest, demo-rest-shared
demo-vaadin-rest-client             -> jCustos-core, jCustos-vaadin, demo-rest-shared
                                       (test scope only: demo-rest)
demo-standalone                     -> jCustos-core, jCustos-standalone
                                       (annotationProcessorPath: jCustos-processor)
```

`jCustos-core` has no Vaadin, Servlet, or REST-framework dependencies.
The four adapter modules (`jCustos-vaadin`, `jCustos-rest`,
`jCustos-standalone`, `jCustos-processor`) never depend on each other.
`jCustos-persistence-eclipsestore` is the only module with a third-party
storage dependency. `jCustos-crypto-bc` is the only module that pulls in
BouncyCastle — it stays opt-in so the core remains JDK-only.

## Claude Code Skills

The repository ships **ten battle-tested Claude Code skills** under
[`docs/skills/claude/`](docs/skills/claude/) that automate the
integration of jCustos into a fresh application. Each skill is a
SKILL.md (with frontmatter description Claude Code uses for
auto-discovery) plus a `references/` directory of `.java.tmpl`
templates that get rendered with project-specific slots.

Every skill listed below was validated against the reactor itself —
the matching `demo-jcustos-*` module in this repository is the
verbatim output of running the skill, and all ten modules compile in
the standard reactor build.

### The skill matrix

The skills are organised as **three adapters** (Vaadin, REST,
Standalone/CLI) **× three layers** (basic → persistence → hardening),
plus one **hybrid** that turns a Vaadin frontend into a REST-backend
client:

|                    | **Vaadin Flow**                                                          | **REST (JDK HttpServer)**                                            | **Standalone (CLI/desktop)**                                                  |
| ------------------ | ------------------------------------------------------------------------ | -------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| **Layer 1 — basic**       | [`jcustos-vaadin`](docs/skills/claude/jcustos-vaadin/SKILL.md)                       | [`jcustos-rest`](docs/skills/claude/jcustos-rest/SKILL.md)                       | [`jcustos-standalone`](docs/skills/claude/jcustos-standalone/SKILL.md)                       |
| **Layer 2 — persistence** | [`jcustos-vaadin-persistence`](docs/skills/claude/jcustos-vaadin-persistence/SKILL.md) | [`jcustos-rest-persistence`](docs/skills/claude/jcustos-rest-persistence/SKILL.md) | [`jcustos-standalone-persistence`](docs/skills/claude/jcustos-standalone-persistence/SKILL.md) |
| **Layer 3 — hardening**   | [`jcustos-vaadin-hardening`](docs/skills/claude/jcustos-vaadin-hardening/SKILL.md)   | [`jcustos-rest-hardening`](docs/skills/claude/jcustos-rest-hardening/SKILL.md)   | [`jcustos-standalone-hardening`](docs/skills/claude/jcustos-standalone-hardening/SKILL.md)   |
| **Hybrid**                | [`jcustos-vaadin-rest-client`](docs/skills/claude/jcustos-vaadin-rest-client/SKILL.md) — Vaadin frontend delegates auth to a `jcustos-rest` backend |||

Each cell points at the canonical `SKILL.md`; the `references/`
sibling holds the templates Claude Code renders into the consumer's
codebase.

### One sentence per skill

- **`jcustos-vaadin`** — `VaadinSecurity.bootstrap()` + `@JCustosAutoService` Authn/Authz + in-memory `admin/admin` & `user/user` demo accounts (created only with the development switch `-Djcustos.demo.insecureDemoAccounts=true`) + `LoginView` + AppLayout `MainLayout` hosting a public `PublicHomeView` and a `@VisibleFor(USER)` `DashboardView` + filterable audit grid + session inventory + role admin. **Also exports** the project-local `BootstrapExtension` SPI plus the `BootstrapBuilder` helper that loads every registered extension via `ServiceLoader` — the seam through which layer 2 and layer 3 plug in additively.
- **`jcustos-vaadin-persistence`** — Eclipse-Store-backed audit + session + bootstrap stores, plus the V00.70 token-based first-admin flow (`SetupView` → `InitialAdminBootstrapService`); the plaintext `admin/admin` seed is replaced. **Plugs in** as a `PersistenceBootstrapExtension` (`order=10`) — no overwrite of the layer-1 entry-point listener.
- **`jcustos-vaadin-hardening`** — `BouncyCastleHashingServices.modern()` (Argon2id) replaces PBKDF2, optional HIBP password-leak check, and Phase-4c drift detection (`JCustosVersionEnforcerListener` + `VersionBumper.bump(user)` after every role mutation) — a revoked role reroutes the affected user to login on their next click. **Plugs in** as a `HardeningBootstrapExtension` (`order=20`); composes additively with persistence.
- **`jcustos-rest`** — `RestSecurity.bootstrap()` + Bearer-token `TokenStore` + JDK-`HttpServer`-based Router with `POST /api/auth/login` + `whoami` + audit + sessions + users endpoints, gated by `@RequiresPermission` semantics. Same `BootstrapExtension` SPI surface as the Vaadin variant.
- **`jcustos-rest-persistence`** — same Eclipse-Store swap as the Vaadin variant, with `POST /api/setup` replacing the Vaadin `SetupView` and a 503 bootstrap-required guard on every other endpoint until the first admin is provisioned. Bootstrap-chain contributions flow through `PersistenceBootstrapExtension`.
- **`jcustos-rest-hardening`** — Argon2id + drift detection wired through `RestJCustosVersionFilter`; revoking a role makes every open Bearer token for that user start returning 401 on the next request. Bootstrap-chain contributions flow through `HardeningBootstrapExtension`.
- **`jcustos-standalone`** — `StandaloneSecurity.bootstrap()` + `StandaloneLoginFlow` + `SecuredProxy.wrap(DocumentService.class, impl)` for runtime enforcement on an interface, interactive CLI with `list / create / delete / audit / whoami / quit`. Same `BootstrapExtension` SPI surface.
- **`jcustos-standalone-persistence`** — Eclipse-Store persistence + a CLI `setup` prompt that reads the bootstrap token + creates the first admin before the regular login loop unlocks. `PersistenceBootstrapExtension`.
- **`jcustos-standalone-hardening`** — Argon2id, HIBP, and drift wiring for the CLI; drift detection is best-effort because CLI lifetimes are short, but the API surface stays uniform across all three adapters. `HardeningBootstrapExtension`.
- **`jcustos-vaadin-rest-client`** — small hybrid skill that patches a `jcustos-vaadin` consumer so its `AuthenticationService` POSTs to `/api/auth/login` and its `AuthorizationService` reads roles from `/api/whoami` on a `jcustos-rest` backend — server holds the truth, the Vaadin app keeps only the UI shell.

### Side-by-side reference output

The skills are not just documentation — every skill has a
corresponding `demo-jcustos-*` module in the reactor that contains
the verbatim, compilable result of running the skill on a fresh
module:

```bash
./mvnw -pl :demo-jcustos-vaadin,                  \
           :demo-jcustos-vaadin-persistence,      \
           :demo-jcustos-vaadin-hardening,        \
           :demo-jcustos-rest,                    \
           :demo-jcustos-rest-persistence,        \
           :demo-jcustos-rest-hardening,          \
           :demo-jcustos-standalone,              \
           :demo-jcustos-standalone-persistence,  \
           :demo-jcustos-standalone-hardening,    \
           :demo-jcustos-vaadin-rest-client       \
       -am compile -DskipTests
```

Every directory matches one cell of the matrix above. The skills
double as a regression test: a future API rename in `jCustos-core`
or `jCustos-dx-*` that breaks a skill template breaks the
corresponding demo module in the next reactor build.

### How composition works

Layer 1 ships a project-local SPI (`BootstrapExtension`) plus a
helper (`BootstrapBuilder`) that the entry-point listener
(`JCustosBootstrapInitListener` / `RestServer.start()` /
`Main.main()`) delegates to:

```java
// Layer 1: BootstrapExtension.java — project-local SPI
public interface BootstrapExtension {
  default void contributeAudit(AuditBootstrap a) {}
  default void contributeSessions(SessionBootstrap s) {}
  default void contributeCredentials(CredentialBootstrap c) {}
  default int order() { return 0; }
}

// Layer 1: entry-point listener — never re-rendered by later layers
JCustosRuntime runtime = BootstrapBuilder.apply(
    VaadinSecurity.bootstrap()
        .use(VaadinJCustosStarter.developmentDefaults()) // productionDefaults() when deployed (SC089)
        .authentication(authn)
        .authorization(authz)
        .loginRoute("login")
        .denyByDefault(true)   // unannotated routes are denied; mark public views with @PublicRoute
        .logout(logoutService(authn))
).install();
```

The listener shown is the one the `jcustos-vaadin` skill renders
(`JCustosBootstrapInitListener.java.tmpl`); `developmentDefaults()`
sets the mode only, so the listener turns deny-by-default on itself.
Without `.denyByDefault(true)` every route without a security
annotation is public; in `DEVELOPMENT` mode the bootstrap reports that
only as the INFO `authorization/allow-by-omission` (SC173).

`BootstrapBuilder.apply(...)` loads every registered
`BootstrapExtension` via `ServiceLoader`, sorts by `order()`, and
invokes the three `contribute*` hooks **inside a single**
`.audit(...) / .sessions(...) / .credentials(...)` call on the
fluent chain. Layer 2 and layer 3 each ship one extension class plus
a one-line entry in `META-INF/services/<base>.security.bootstrap.BootstrapExtension`
— neither rewrites the entry-point listener:

```java
// Layer 2: PersistenceBootstrapExtension (order=10)
public final class PersistenceBootstrapExtension implements BootstrapExtension {
  static {                                                  // eager open
    STORAGE = JCustosStorageProvider.storage();
    BootstrapWiring.instance();                             // print token
  }
  @Override public void contributeAudit(AuditBootstrap a) {
    a.storeBacked(STORAGE.auditEventStore()).logging();
  }
  @Override public void contributeSessions(SessionBootstrap s) {
    s.storeBacked(STORAGE.sessionStore());
  }
  @Override public int order() { return 10; }
}

// Layer 3: HardeningBootstrapExtension (order=20)
public final class HardeningBootstrapExtension implements BootstrapExtension {
  @Override public void contributeCredentials(CredentialBootstrap c) {
    c.hashing(BouncyCastleHashingServices.modern());
  }
  @Override public void contributeSessions(SessionBootstrap s) {
    JCustosServiceResolver.findJCustosVersionStore().ifPresent(s::securityVersion);
    JCustosServiceResolver.findSubjectIdResolver().ifPresent(s::subjectIdResolver);
  }
  @Override public int order() { return 20; }
}
```

The same `.sessions(...)` sub-builder is configured twice within one
`.sessions(...)` call (`storeBacked(...)` by persistence,
`securityVersion(...)` + `subjectIdResolver(...)` by hardening) — both
contributions land on the same sub-builder and stack. This is what
makes the order persistence-vs-hardening irrelevant.

Adding a future layer (a hypothetical
`jcustos-vaadin-mfa`, a project-local `RateLimitBootstrapExtension`,
…) means shipping a new `BootstrapExtension` implementation + one
service-file line. No existing skill changes; no entry-point listener
rewrite.

### Using a skill

To consume a skill in your own project:

1. Install the skills from a checkout of this repository at the
   release tag your project uses:

   ```bash
   git checkout v<version>
   scripts/install-skills.sh                 # every jcustos-* skill
   scripts/install-skills.sh jcustos-rest    # or only the named ones
   ```

   The script copies `docs/skills/claude/<skill-name>/` into Claude
   Code's skill location, `~/.claude/skills/<skill-name>/`
   (`CLAUDE_SKILLS_DIR` selects another one). It empties each target
   directory first, so templates a release has removed disappear, and
   writes a stamp file `.jcustos-skill-stamp` with the jCustos version,
   tag, commit and the SHA-256 of every installed file. Claude Code
   auto-discovers any directory at this path containing a `SKILL.md`
   with proper frontmatter.

   **Repeat this with every jCustos release you move to.** A copy is a
   snapshot: copies taken in August 2026 (00.81.10) still rendered, in
   December, the token store, route table and seed accounts that
   00.84.00 had fixed, and the generated applications built green
   (SB35). `scripts/install-skills.sh --check` compares the installed
   copies with the checkout and exits with 1 on any changed, missing or
   extra file or a missing stamp; `scripts/gate.sh` reports the
   result, and the release scripts refuse to publish while a copy
   differs. Copies made by hand before 00.84.30 carry no stamp and are
   reported until they are reinstalled.

   Every `SKILL.md` names the release it is written for
   (`metadata.jcustos-version` in the frontmatter), and its step 0
   compares that with the project's `jcustos.version`: when the project
   is newer than the skill, Claude stops and asks you to reinstall
   first.
2. From within Claude Code, invoke the skill — either via the
   `/<skill-name>` slash command or by describing your intent
   ("integrate jCustos into my Vaadin app", "secure my REST API
   with admin/user", "add token-based bootstrap to my REST module").
   Claude Code's auto-discovery matches the description against the
   SKILL.md frontmatter and triggers the skill.
3. Claude Code reads the `SKILL.md`, asks for the slots that are
   missing from your brief (typically: target Maven module, base
   package, subject type name), renders every `.java.tmpl` /
   `services-*.tmpl` / `pom-snippet.xml.tmpl` from `references/`
   with those slots substituted, and writes the rendered files into
   your project tree at the paths the SKILL.md specifies.
4. Run `./mvnw -pl <your-module> -am compile` to verify — the same
   command the reactor runs to validate the matching
   `demo-jcustos-*` module.

### Suggested application order

```
Day 1: jcustos-<adapter>                  → working login + roles + admin UI
Day X: jcustos-<adapter>-persistence      → users / audit / sessions survive restart
Day Y: jcustos-<adapter>-hardening        → Argon2id + drift detection + HIBP

For Vaadin+REST hybrids:
  Backend: jcustos-rest [+ -persistence + -hardening]
  Frontend: jcustos-vaadin + jcustos-vaadin-rest-client
```

Layer 1 is the only hard prerequisite — it ships the
`BootstrapExtension` SPI plus the `BootstrapBuilder` helper that the
later layers plug into. Once layer 1 is in place, layer 2 and layer
3 can be applied in **either** order, **only one** of them, or
**both** — the bootstrap chain composes them additively (see
"How composition works" above). No "merge manually" caveat, no
second-writer-wins on the listener file.

| What you need | Skills to run |
|---|---|
| In-memory demo for first 5 minutes | layer 1 only |
| Production-grade auth, in-memory user store | layer 1 + layer 3 |
| Persistent users, PBKDF2 still acceptable | layer 1 + layer 2 |
| Full production setup | layer 1 + layer 2 + layer 3 (any order) |

### What the skills deliberately do NOT cover

- **OpenAPI metadata, CORS, refresh tokens, API keys, rate
  limiting** — V00.72+ features available via the
  `jCustos-dx-rest.openApiMetadata(...)` / `.cors(...)` surface
  but not templated.
- **Custom `JCustosSubject` mappers** — beyond the defaults, mapping
  lives in `JCustosSubjectMapper` and stays project-specific.
- **Multi-tenant policies** — the skills are single-tenant; multi-tenant
  variants are roadmap V00.74+.
- **Multi-factor authentication** — separate concern.
- **Refresh-token rotation in the hybrid** — the Vaadin client stores
  the Bearer token in `VaadinSession`; rotation belongs in the REST
  backend or a follow-up skill.

## Quick Start

### Build

```bash
# Full build (Maven 4 via the wrapper, Java 26+)
./mvnw clean install
```

The project is pinned to Maven 4 (`minimum-maven.version=4.0.0-rc-5`)
through `./mvnw`; the wrapper downloads the right distribution on first
use. `install` (rather than `package`) is required at least once
because the demos depend on each other through the local `~/.m2`
repository (see § *Module Structure* — `demo-vaadin-rest-client`
depends on `demo-rest` for tests, and `demo-rest-shared` is consumed
by both REST-side modules).

The Vaadin modules (`jCustos-vaadin`, the starter, the Vaadin DX and
identity modules) and the Vaadin demos are built and tested against
**Vaadin 25.3.11** (`vaadin-core`, Flow only, no Hilla); the demos run on
the Jetty 12.1.15 Maven plugin (EE11).

### Pick the right demo

| You want to see … | Run |
|---|---|
| Vaadin role/permission UI in a single JVM, no backend | [`demo-vaadin`](docs/v00.50.00/demo-vaadin.md) |
| Pure REST security (HTTP server + interactive CLI), no UI | [`demo-rest`](docs/v00.50.00/demo-rest.md) |
| Vaadin UI talking to a separate REST backend (real two-tier setup) | [`demo-vaadin-rest-client`](docs/v00.50.00/demo-vaadin-rest-client.md) |
| Plain-Java / CLI / desktop integration (no HTTP, no Vaadin) | `mvn -pl demo-standalone exec:java -Dexec.mainClass=eu.jsentinel.jcustos.demo.standalone.DemoApp` |

### `demo-vaadin` — Standalone Vaadin demo

```bash
cd demo-vaadin && mvn jetty:run
# Browser: http://localhost:8080/
```

First run shows the bootstrap setup (the demo prints a token to the
console). After setup, log in as the chosen admin; `admin` is always
created via the bootstrap flow. The fixed-password demo users
`user/user` and `demo/demo` exist only when the demo is started with the
development switch `-Djcustos.demo.insecureDemoAccounts=true` — never on
an instance others can reach. Walkthrough: [`docs/demo-vaadin.md`](docs/v00.50.00/demo-vaadin.md).

### `demo-rest` — REST server + CLI

```bash
# Terminal 1 — JDK-only HTTP server on http://localhost:8080
mvn -pl :demo-rest exec:java
# Prints a bootstrap token to the console (TRANSIENT_CONSOLE mode).

# Terminal 2 — interactive CLI
mvn -pl :demo-rest exec:java \
    -Dexec.mainClass=eu.jsentinel.jcustos.demo.rest.cli.DemoRestCli
# Use `init-admin` to create the first admin via the bootstrap token.
# Then `login admin` (the password is asked for without echo) and play with
# `operations` / `call …`.
```

The server listens on the loopback interface only and starts without
any account: `admin` is created via the bootstrap flow. For a throw-away
local instance, the development switch
`-Djcustos.demo.insecure-seed-accounts=true` adds the fixed-password
users `editor/editor` and `viewer/viewer`, and together with
`-Dsecurity.bootstrap.mode=DISABLED` also `admin/admin`. Bootstrap mode
`DISABLED` without the switch refuses to start, because nothing could
create an administrator. The loopback binding does not protect against
requests a browser on the same machine sends for a foreign page (a
cross-site form post, DNS rebinding): since 00.87.00 the server answers a
foreign `Host` with `421`, a foreign `Origin` with `403` and a body without
`Content-Type: application/json` with `415`. Further host names go into
`-Djcustos.demo.rest.allowed-hosts`. Walkthrough:
[`docs/demo-rest.md`](docs/v00.50.00/demo-rest.md).

### `demo-vaadin-rest-client` — Vaadin UI + REST backend

```bash
# Terminal 1 — backend; trusts X-Forwarded-For from the Vaadin tier on this machine
mvn -pl :demo-rest exec:java -Djcustos.demo.rest.trusted-proxies=127.0.0.1,::1
# Prints a bootstrap token to the console.

# Terminal 2 — Vaadin UI
mvn -pl :demo-vaadin-rest-client jetty:run
# Browser: http://localhost:9090/
```

Browser opens `/setup` (because the backend has no admin yet). Paste
the token from the backend console, choose a username and password,
submit — the **Vaadin UI calls** `POST /api/bootstrap/admin` against
the backend, no in-JVM auth. Then log in. The UI never speaks HTTP
directly: only the encapsulated `DemoBackendClient` does.

Every sign-in reaches the backend through the Vaadin tier (SB34, since
00.84.30). The tier therefore forwards the browser's address as the single
value of `X-Forwarded-For`, and the backend believes it only from the peers
in `-Djcustos.demo.rest.trusted-proxies`; without the property every user
shares the tier's address, and 120 sign-ins in an hour lock all of them
out for 30 minutes. The tier also has its own per-address counter (30
failures in 15 minutes), but that only slows a single browser down - it
still gets about 210 failures an hour through, and successful sign-ins are
not throttled there at all. Only the property above removes the shared
counter.

The roles and permissions the UI decides with are a cache of what the
backend said (SB76, since 00.85.00). Before a navigation to a non-public
route the tier confirms them through `GET /api/me` once they are older than
`demo.backend.revalidate-interval` (default `PT30S`): a demoted or deleted
user's next navigation ends the session, changed rights replace the cache,
and an unreachable backend refuses the navigation instead of falling back to
the cache. Actions inside an open view that the tier decides itself (the
audit view's refresh and filters, the policy and permission demos) confirm
the user the same way, under the same throttle, before they run. Any `401`
from an action ends the Vaadin session as well, and a session that ends
signs its token out at the backend.

Walkthrough: [`docs/demo-vaadin-rest-client.md`](docs/v00.50.00/demo-vaadin-rest-client.md).

### `demo-standalone` — Interactive CLI

```bash
mvn -pl demo-standalone exec:java \
    -Dexec.mainClass=eu.jsentinel.jcustos.demo.standalone.DemoApp \
    -Djcustos.demo.insecure-seed-accounts=true
```

With the development switch `-Djcustos.demo.insecure-seed-accounts=true`
(accepted in `DEVELOPMENT` mode only, the demo's mode) the demo seeds
`admin/admin`, `librarian/librarian` and `alice/alice`; without it, it
starts without users. Passwords are hashed through the credential
pipeline. The CLI exposes **both** enforcement paths side by
side:

- **Runtime / dynamic-proxy** — book commands (`list`, `borrow`,
  `return`, `add`, `remove`) run through
  `SecuredProxy.wrap(LibraryService.class, …)`. `LibraryService` is
  an interface; the JDK proxy calls into `JCustosEnforcer` on every
  invocation.
- **Compile-time / annotation processor** — member commands
  (`members`, `invite`, `remove-member`, `reset-members`) operate on
  `MemberDirectory`, a concrete class annotated with `@Secured`. The
  `jCustos-processor` annotation processor generates
  `MemberDirectorySecured` at compile time; each guarded method
  inserts a `JCustosEnforcer.require…(…)` call ahead of
  `super.<method>(…)`.

Both paths share the same `JCustosEnforcer`, so the rules are
identical. Rejections surface as `DENIED — …` lines in the terminal.

### Tests

```bash
# Whole reactor — over 1600 tests across all modules
./mvnw test

# Single module
./mvnw -pl :jCustos-core -am test
./mvnw -pl :demo-rest -am test
./mvnw -pl :demo-vaadin-rest-client -am test
```

Library test totals as of V00.70.00:
`jCustos-core` 956, `jCustos-vaadin` 172, `jCustos-rest` 71,
`jCustos-standalone` 30, `jCustos-test` 44, `jCustos-processor` 11,
`jCustos-persistence-testkit` 104, `jCustos-persistence-eclipsestore`
104 — all green. Demo tests: `demo-vaadin` 103, `demo-rest` 48,
`demo-vaadin-rest-client` 13, `demo-standalone` 34.

**Plain http to a loopback stub needs `-Djcustos.dev=true`.** jCustos
calls every outgoing endpoint over https: token, PAR, revocation,
introspection, device, discovery, UserInfo, JWKS, the HIBP range API
and the propagation token endpoints. Plain http is accepted only to a
loopback host (`localhost`, `127.0.0.0/8`, `[::1]`, recognised without
name resolution) and only while the system property `jcustos.dev` is
`true`. Tests against `StubIdentityProvider` (`jCustos-test-oidc`) or
any stub on `127.0.0.1` set it per test class
(`System.setProperty("jcustos.dev", "true")` before the first client is
built, `System.clearProperty("jcustos.dev")` afterwards) or per module
in Surefire:

```xml
<plugin>
  <artifactId>maven-surefire-plugin</artifactId>
  <configuration>
    <systemPropertyVariables>
      <jcustos.dev>true</jcustos.dev>
    </systemPropertyVariables>
  </configuration>
</plugin>
```

Since 00.84.00 this includes the JWKS client and the HIBP checker,
which accepted loopback http without the flag before. Never set it in
production. Since 00.87.00 (SL120) the DX bootstrap honours the flag
only in `.mode(JCustosBootstrapMode.DEVELOPMENT)`: a bootstrap without
`.mode(...)` runs as `COMMUNITY_DEFAULTS`, reports
`bootstrap/mode-defaulted` and keeps the relaxed transport at ERROR, as
PRODUCTION does.

### Mutation coverage

The parent POM pins `pitest-prod-classes` and `pitest-test-classes` to `eu.jsentinel.jcustos.*`
(pitest-maven 1.31.0 from the parent `com.svenruppert:dependencies`, two threads); reports land
under `<module>/target/pit-reports/index.html`.
For a module with sibling dependencies, build them in the same reactor with `-am` and narrow
`pitest-prod-classes` to the module's package, so the siblings finish without mutating anything:

```bash
./mvnw -pl :jCustos-dx-standalone -am test-compile org.pitest:pitest-maven:mutationCoverage \
  -Dpitest-prod-classes='eu.jsentinel.jcustos.dx.standalone.*' -DfailWhenNoMutations=false
```

Do not add `-DskipTests`: pitest-maven honours it and skips the run. A module whose tests need a system
property hands it to PIT as `<jvmArgs>` (see `jCustos-processor/pom.xml`); PIT does not read
Surefire's `systemPropertyVariables`.

`scripts/mutation.sh [<module>...]` runs PIT over the given modules, by default every library
module: it installs them without tests, runs `mutationCoverage` on each against its own classes
and ends with `scripts/pit-summary.py`, one line per module. The summary fails when PIT mutated no
class under `eu.jsentinel.` or a class outside it, so a PIT target that points at the wrong package
can no longer pass silently, as it did until 00.84.00. The total decides: a module whose target
alone is wrong does not fail the run, but a module with test sources in which PIT mutated no class
is reported as a `WARN` line. `.forgejo/workflows/mutation.yml` runs the
script once a night; it is not a required check.

With 00.84.00 every library module was measured again: 32 modules, 8829 of 10736 mutations
killed (82 %) — among them `jCustos-core` 83 %, `jCustos-vaadin` 84 %, `jCustos-rest` 95 %,
`jCustos-standalone` 96 %, `jCustos-processor` 97 %, `jCustos-events` 86 %,
`jCustos-persistence-eclipsestore` 87 %. The table for every module, with line coverage and the
comparison against 00.81.00, is in the *Mutation coverage* section of
[RELEASE-NOTES-00.84.00.md](RELEASE-NOTES-00.84.00.md).

### Add the dependency

Every release is on `https://repo.jsentinel.eu/releases` the day it is made and reaches Maven
Central with the next monthly deploy; list the registry before Central to get it at once (see
[docs/security/release-verification.md](docs/security/release-verification.md)).

Every file of a release is signed with the release signing key
`4CCC E751 C38A D66A B1DC  94D0 44A7 EECD 3701 0CF3`. Compare the fingerprint gpg reports with this
one, with [SECURITY.md](SECURITY.md) and with the key on `keys.openpgp.org`; a signature from any
other key did not come from this project
([docs/security/release-verification.md](docs/security/release-verification.md) shows the steps).

For a Vaadin Flow application:

```xml
<dependency>
  <groupId>eu.jsentinel</groupId>
  <artifactId>jCustos-vaadin</artifactId>
  <version>00.84.10</version>
</dependency>
```

For a REST handler / servlet application:

```xml
<dependency>
  <groupId>eu.jsentinel</groupId>
  <artifactId>jCustos-rest</artifactId>
  <version>00.84.10</version>
</dependency>
```

For a plain-Java / desktop / CLI application:

```xml
<dependency>
  <groupId>eu.jsentinel</groupId>
  <artifactId>jCustos-standalone</artifactId>
  <version>00.84.10</version>
</dependency>
```

`jCustos-core` is pulled in transitively by any of the three adapters.
Since 00.84.00 `jCustos-bom` manages the jCustos modules and nothing
else, so a Vaadin application declares its Vaadin version itself — for
example by importing `com.vaadin:vaadin-bom` at 25.3.11, the version
jCustos is tested against. Do not go below 25.3.10 (Flow 25.3.11):
earlier 25.3 releases carry GHSA-g2p2-75pc-2pm6 (upload limits are not
enforced for requests without a multipart body), GHSA-q4r3-45q2-2846,
GHSA-hcrc-q55c-m29x and GHSA-4j9p-q6f9-vmwg.

Since 00.87.00 the BOM manages the four fixture modules - `jCustos-test`,
`jCustos-test-oidc`, `jCustos-events-testkit` and
`jCustos-persistence-testkit` - with `<scope>test</scope>`, so a declaration
without a scope keeps their fakes, the stub identity provider and JUnit off the
runtime class path. A shared test-support module that needs one of them in
compile scope declares `<scope>compile</scope>` explicitly.

jCustos ships no SLF4J provider: the modules depend on `slf4j-api`
only, and the logging backend (Log4j 2, Logback, …) is the
application's to declare. Since 00.87.00 that also holds for what
arrives through `com.svenruppert:core`, which no longer brings
`slf4j-simple`, `spotbugs-annotations` or `jsr305` along.

## Vaadin Integration

To secure a Vaadin Flow application, implement the following SPI contracts and
register them via `META-INF/services/` files. Reference: `demo-vaadin`.

### 1. Define a user type

```java
public record MyUser(String username, Set<String> roles) {}
```

### 2. Implement `AuthenticationService<T, U>`

Validates credentials and loads the user subject.

```java
public class MyAuthenticationService
    implements AuthenticationService<Credentials, MyUser> {

  @Override
  public boolean checkCredentials(Credentials credentials) { /* ... */ }

  @Override
  public MyUser loadSubject(Credentials credentials) { /* ... */ }

  @Override
  public Class<MyUser> subjectType() { return MyUser.class; }
}
```

Register in `META-INF/services/eu.jsentinel.jcustos.authentication.AuthenticationService`:
```
com.example.MyAuthenticationService
```

### 3. Implement `AuthorizationService<U>`

Maps a user to roles. Only `rolesFor()` is required — `permissionsFor()` has a
default implementation returning empty permissions.

```java
public class MyAuthorizationService implements AuthorizationService<MyUser> {
  @Override
  public HasRoles rolesFor(MyUser subject) { /* ... */ }
}
```

Register in `META-INF/services/eu.jsentinel.jcustos.authorization.api.AuthorizationService`.

### 4. Define a restriction annotation with `@JCustosAnnotation`

```java
@Retention(RUNTIME)
@JCustosAnnotation(MyRoleAccessEvaluator.class)
public @interface VisibleFor {
  MyRole[] value();
}
```

The bound class must implement `AccessEvaluator` or `AuthorizationEvaluator`. Since 00.87.00
(SL021) a restriction bound to any other class is refused - the `@Secured` processor fails with
`processing/restriction-without-evaluator`, the scanner throws `IllegalStateException` - instead
of leaving the element open. An annotation that carries information for another component and
restricts nothing declares `@JCustosAnnotation(value = MyAdvisor.class, kind =
JCustosAnnotation.Kind.ADVICE)`, as `@PropagateToken` does.

Or use the generic annotations from `jCustos-core`:

```java
@RequiresRole("ROLE_ADMIN")
@RequiresPermission("demo:edit")
```

### 5. Implement `AccessEvaluator`

```java
public class MyRoleAccessEvaluator
    implements AccessEvaluator<VisibleFor> {

  @Override
  public AccessDecision evaluate(AccessContext context, VisibleFor annotation) {
    // return AccessDecision.granted() or AccessDecision.denied("login", false)
  }
}
```

Or extend `RoleBasedAccessEvaluator`:

```java
public class MyRoleAccessEvaluator
    extends RoleBasedAccessEvaluator<VisibleFor, MyUser> {

  @Override
  public Set<RoleName> requiredRoles(VisibleFor annotation) { /* ... */ }

  @Override
  public String alternativeNavigationTarget(
      AccessContext context, VisibleFor annotation) { /* ... */ }
}
```

Register in `META-INF/services/eu.jsentinel.jcustos.authorization.api.AccessEvaluator`.

### 6. Extend `LoginListener<U>`

```java
public class MyLoginListener extends LoginListener<MyUser> {
  @Override
  public Class<? extends LoginView> loginNavigationTarget() {
    return MyLoginView.class;
  }
  @Override
  public Class<? extends Component> defaultNavigationTarget() {
    return MainView.class;
  }
}
```

Register in `META-INF/services/eu.jsentinel.jcustos.authorization.LoginListener`.

### 7. Extend `LoginView`

Create your login UI by extending the abstract `LoginView` base class.

### 8. Annotate route views

```java
@Route("admin")
@VisibleFor(MyRole.ADMIN)
public class AdminView extends Div { /* ... */ }
```

## REST Integration

To secure REST handlers, implement `RestSubjectResolver`, annotate handlers with
generic permission annotations, and run them through `RestAuthorizationFilter`.

A complete runnable reference lives in `demo-rest`: a JDK-only HTTP server
(`com.sun.net.httpserver.HttpServer`) and an interactive CLI
(`java.net.http.HttpClient`) demonstrating login, server-side operation
filtering, and the `200 / 401 / 403` decision flow. See
[`docs/demo-rest.md`](docs/v00.50.00/demo-rest.md) for run instructions and example
sessions.

### 1. Define project permissions and role mapping

```java
public enum DemoPermission {
  DOCUMENT_READ("document:read"),
  DOCUMENT_DELETE("document:delete");

  private final PermissionName permissionName;
  // ...
}
```

```java
public final class DemoRolePermissionMapping implements RolePermissionMapping {
  @Override
  public Set<PermissionName> permissionsFor(RoleName role) { /* ... */ }
}
```

### 2. Implement `RestSubjectResolver`

```java
public final class MyRestSubjectResolver implements RestSubjectResolver {

  private static final BearerTokenExtractor BEARER = new BearerTokenExtractor();

  @Override
  public Optional<JCustosSubject> resolveSubject(RestRequest request) {
    return BEARER.extract(request)        // case-insensitive Bearer parser
        .flatMap(myTokenStore::resolve)
        .map(this::toSubject);
  }
}
```

The library does not enforce a token strategy. `BearerTokenExtractor` and
`RestHeaders` (case-insensitive header lookup) live in `jCustos-rest` —
no need to roll your own.

### 3. Annotate handlers

```java
public final class DocumentHandlers {
  @RequiresPermission("document:read")
  public void read(RestRequest request, RestResponse response) { /* ... */ }

  @RequiresPermission("document:delete")
  public void delete(RestRequest request, RestResponse response) { /* ... */ }

  @RequiresPermission("document:create")
  public void create(RestRequest request, RestResponse response) {
    // Pattern-match instead of casting to a concrete adapter request type
    if (request instanceof BodyRestRequest body) {
      String json = body.bodyAsUtf8();
      // ...
    }
  }
}
```

Use `BodyRestRequest` (in `jCustos-rest`) when a handler needs the request
body. Adapters supply the raw bytes; helpers decode UTF-8.

### 4. Wire the filter

```java
RestAuthorizationFilter filter =
    new RestAuthorizationFilter(new MyRestSubjectResolver());

filter.authorizeAndHandle(
    request, response, handlers::delete, handlerMethod, DocumentHandlers.class);
```

Pass the handler class as well (the overload exists since 00.84.00): a
`Method` names the class that declares it, so for a method the handler
class inherits only this overload sees the restriction on the handler
class. The overloads without it remain for handlers whose methods are all
declared on the handler class itself.

The filter:

1. Resolves the subject from the request.
2. Scans the handler method/class for a security annotation — the
   restriction on the method, otherwise the one on the handler class,
   otherwise one on a declaration the method overrides or implements —
   including a generic interface method the handler class implements with a
   method it inherits from a base class that does not know the interface
   (`class UserHandlers extends GenericHandlers implements CrudApi<String>`;
   recognised since 00.84.30, SB15).
3. Builds an `AccessContext` with `resourceType="rest-endpoint"`.
4. Runs the matching `AuthorizationEvaluator`.
5. Maps the decision through the configured decision mapper: `Granted`
   runs the handler; `Unauthenticated` → `401` with
   `WWW-Authenticate: Bearer`; `Forbidden` → `403`. Error bodies are short
   and generic — no internals leak — unless the bootstrap configured
   another body strategy (for example problem+json via
   `.errorBodies(...)`).

### 5. Authenticated-only endpoints

For endpoints that need any authenticated subject but no specific permission
(`/me`, `/logout`, …), use `RestAuthenticationFilter` instead of writing
your own subject check:

```java
RestAuthenticationFilter authFilter = new RestAuthenticationFilter(resolver);
authFilter.requireAuthenticated(request, response, handlers::me);
// no subject: 401 with WWW-Authenticate: Bearer, AccessDenied audited;
// delegates otherwise
```

Since 00.84.00 every `401` of the three REST filters —
`RestAuthenticationFilter`, `RestAuthorizationFilter` and
`RestJCustosVersionFilter` — goes through the decision mapper the
bootstrap published (`.errorBodies(...)`, `.decisionMapper(...)`), falling
back to `HttpStatusDecisionMapper`. It carries the challenge
`WWW-Authenticate: Bearer` (the version filter replaces it with its
`SessionStale` challenge) and leaves an audit event: `AccessDenied` with
a reason `Unauthenticated:…` for an anonymous request (from the
authentication filter `Unauthenticated:no-subject`),
`SessionExpired` for an expired session, `SessionInvalidated` for a
revoked one, `SessionStale` on drift. The mapper sets the body, not the
`Content-Type` header — that stays with your response adapter. A refusal
your own handler writes — a login handler's 401, for instance — goes
through the same seam:

```java
RestDecisionContext.mapperOrDefault()
    .apply(AuthorizationDecision.unauthenticated("bad-credentials"), response);
```

A decision mapper of your own renders a refusal, it does not decide it.
Its return value counts for a `Granted` decision only, where `false`
keeps the handler from running; for any other decision every REST filter
stops the request whatever the mapper returns. Since 00.85.00 this holds
for the annotation decision of `RestAuthorizationFilter` too (SB86): a
mapper that answers a refusal with `true` no longer lets the request
through, and it is logged once a minute under
`rest/decision-mapper-admitted-denial`. Return
`decision instanceof AuthorizationDecision.Granted` unless you want to
veto a granted request.

### 6. (Optional) Operation discovery filtered server-side

`demo-rest` shows a `GET /api/operations` endpoint that returns only the
operations the current subject is allowed to invoke. Built on
`SecuredOperationRegistry` + `OperationVisibilityService` from
`jCustos-core` — the same permission model that protects the handlers is
used to filter the discovery list: an operation is listed when the subject
holds all its required roles (inherited roles of the registered
`RoleHierarchy` count) and all its required permissions (a wildcard such as
`doc:*` covers `doc:read`). Clients never make local authorization
decisions.

## Standalone Integration

To secure plain-Java code — desktop, CLI, daemon — pick whichever of
the two paths fits your service shape and drive the login lifecycle
with `StandaloneLoginFlow`. There is no listener, no filter chain, no
navigation phase; both paths land in the same `JCustosEnforcer` as
the Vaadin and REST adapters.

- **Interface available** → wrap once with
  `SecuredProxy.wrap(MyService.class, impl)` (runtime / JDK proxy).
- **Concrete class, no interface** → annotate with `@Secured`, add
  `jCustos-processor` to the `<annotationProcessorPaths>`, and
  instantiate the generated `<Type>Secured` subclass (compile-time).
  With Lombok in the same module, list `lombok` **before**
  `jCustos-processor`, and do not use `@lombok.experimental.Delegate` on
  a `@Secured` class: since 00.87.00 (SC021) a public method that Lombok
  adds after the wrapper was generated fails the build with
  `processing/method-added-after-wrapper` instead of running unguarded.
  Declare the constructors of the `@Secured` class `protected`: the
  source class runs every method without a check, and since 00.87.00
  (SL118) a public constructor - declared or the implicit default one -
  is reported as `processing/source-class-instantiable` (a warning; an
  error with `-Ajcustos.secured.strictConstruction=true`). The wrapper's
  constructors stay public. `protected` constructors keep only code in
  other packages out: code in the same package and an anonymous subclass
  (`new MyService() {}`) can still create the unguarded class, and no
  diagnostic reports either path (RF11). Keep a `@Secured` class in a
  package without other callers, or refuse other instances in its
  constructor with `if (!(this instanceof MyServiceSecured)) throw new
  IllegalStateException(...)`; proxybuilder's `@WrappedBy` with
  `ProxyEnforcement.requireWrapped(this)` refuses direct instances but
  not anonymous subclasses. Do not put `@JCustosAutoService` on a
  `@Secured` class: the build fails with
  `autoservice/secured-source-registered`, because `ServiceLoader` would
  load the unguarded class; register `<Type>Secured` by hand instead.

A complete runnable reference lives in `demo-standalone`: an
interactive library-borrowing CLI with three demo users (seeded only
behind a development switch, see *Quick Start*) that
exercises **both** paths — `LibraryService` (interface) via
`SecuredProxy`, `MemberDirectory` (concrete class) via the
processor-generated `MemberDirectorySecured`.

### 1. Define the service interface

```java
public interface LibraryService {
  @RequiresPermission("book:list")
  List<String> listBooks();

  @RequiresPermission("book:borrow")
  void borrowBook(String title);

  @RequiresRole("ADMIN")
  void removeBook(String title);
}
```

### 2. Wrap the implementation

```java
LibraryService secured =
    SecuredProxy.wrap(LibraryService.class, new InMemoryLibraryService());

secured.listBooks();             // runs if the bound subject has book:list
secured.removeBook("x");         // throws AccessDeniedException for non-ADMIN
```

`SecuredProxy.wrap(...)` returns a JDK dynamic-proxy implementing the
interface. Every call scans the interface method (then the interface) for a
`@JCustosAnnotation`-meta-annotated annotation, runs the matching
evaluator, and either delegates to the real implementation or throws
`AccessDeniedException`. `Object` methods bypass enforcement.

Declare the restrictions on the interface. The implementation is not
scanned at call time, so `wrap(...)` refuses a delegate that declares a
restriction the proxy does not enforce for a method, with
`IllegalArgumentException` naming the class or interface, the method and the
annotation (since 00.87.00, SL175). The delegate side is the implementation
class, its superclasses and every other interface it implements - a
sub-interface of the wrapped interface, or one of its default methods,
included. Per method, the restriction that counts there is the method's own,
otherwise the one of its class or interface, and it has to equal the
restriction the proxy enforces. A delegate that repeats the interface's
restrictions, class-level and per method, is therefore allowed; the
restriction of an interface that does not have the method as a member does
not count for it.

A default method of the interface that the implementation does not
override is checked and then runs on the proxy, so the methods it calls
through `this` are checked with their own restrictions (since 00.87.00,
SC012; before, a `@RequiresRole("ADMIN")` method called from a `USER`
default method ran unchecked). Calls an implementation class makes to its
own methods through `this` never reach the proxy and are not checked.

Put `SecuredProxy` directly around the implementation when the interface
has default methods. If the delegate is itself a JDK dynamic proxy - a
`PropagatingProxy`, a metrics or logging proxy - a default method is
refused with `IllegalStateException` after its own check (since 00.87.00,
SC012-D3): the inner proxy would run its body with itself as `this`, and
the calls it makes would not be checked. `PropagatingProxy.wrap(I.class,
SecuredProxy.wrap(I.class, impl))` keeps every check; its default methods
then run without a propagated header. A hand-written decorator or a
class-based proxy that overrides a default method and forwards it to
another proxy cannot be detected; do not place such a layer between
`SecuredProxy` and the implementation.

For callbacks / lambdas where wrapping an interface is awkward, call
the single-shot helper:

```java
SecuredProxy.requireAllowed(MyOps.class, "delete");
// throws AccessDeniedException if the calling subject is not allowed

SecuredProxy.requireAllowed(MyOps.class, "rename", String.class);
// names one overload by its parameter types (since 00.87.00)
```

The name alone must identify exactly one method declared by the class
(bridge and synthetic methods do not count). If the class declares
several overloads of that name, `requireAllowed(Class, methodName)`
throws `IllegalArgumentException` and enforces nothing; pass the
parameter types instead (`new Class<?>[0]` for the overload without
parameters). Since 00.87.00 (ER41, CWE-863); before, the first method
in the unspecified order of `getDeclaredMethods()` was checked.

#### Compile-time path (concrete class)

For concrete classes (no interface) the annotation processor in
`jCustos-processor` generates a sealed `<Type>Secured` subclass at
build time:

```java
@Secured
public class MemberDirectory {
    @RequiresPermission("member:list")
    public List<String> listMembers() { /* … */ }

    @RequiresAnyPermission({"member:add", "member:invite"})
    public void addMember(String name, String email) { /* … */ }
}

// Compile produces MemberDirectorySecured automatically.
MemberDirectory members = new MemberDirectorySecured();
members.listMembers();           // JCustosEnforcer.enforce(..) checks @RequiresPermission("member:list") first
```

Wire the processor as an `<annotationProcessorPath>` in the consuming
module's `maven-compiler-plugin` configuration — never as a regular
compile dependency. The generated class extends the original (so the
original must not be `final`).

### 3. Drive the login flow

```java
StandaloneLoginFlow<Credentials, User> flow = new StandaloneLoginFlow<>();
LoginResult<User> result = flow.login(new Credentials("alice", "alice"), "alice");

switch (result) {
  case LoginResult.Success<User> s   -> /* proceed */;
  case LoginResult.Rejected<User> r  -> /* wrong credentials */;
  case LoginResult.LockedOut<User> l -> /* throttled — retry in l.decision().remaining() */;
}
```

The flow consults `LoginAttemptPolicy.beforeAttempt(...)` first, then
calls the SPI-registered `AuthenticationService.checkCredentials` /
`loadSubject`, binds the subject through the active `SubjectStore`,
reports the outcome to the policy, and publishes `LoginSucceeded` to the
`JCustosAuditService`. Since 00.84.00 a rejected login is audited exactly
once, by the policy: `recordFailure` publishes `LoginFailed` in all three
shipped policies, and the flow publishes it itself only for a login the
policy refuses after the check (the key was locked meanwhile). A
verification the KDF limiter shed is no verdict: the flow gives the
attempt back and lets `CredentialVerificationUnavailableException` reach
the caller, who answers "try again later". `flow.logout()` hands the
logout of the bound subject to the registered `LogoutService` (scope
`CurrentSession`), so its `LogoutListener`s run and `LogoutPerformed` is
audited - without a service the flow publishes `LogoutPerformed` itself -
and then clears the SubjectStore and the token slot for the current
thread, also when the service throws (SL178, since 00.87.00). Do not call
`logoutService().logout(...)` after it as well. A login run on a background thread
(to keep the UI responsive during the password check) binds the subject
on that thread only: take the subject from `LoginResult.Success` and bind
it on the UI thread, which `logout()` later clears.

### 4. SubjectStore — ThreadLocal by default

`jCustos-standalone` registers `ThreadLocalSubjectStore` as the SPI
`SubjectStore`. It is **not** inherited across threads — a value bound
on the main thread is invisible to a background `Executor`. Propagating
the subject to worker threads is the application's responsibility. The
preferred way is the wrapper of `jCustos-dx-standalone`:
`.threadPropagation(t -> t.inheritOnSubmit())` and
`StandaloneThreadPropagationContext.wrap(executor)`. Without it, use
`SubjectBinding` from `jCustos-standalone` (since 00.87.00, SL179): it
binds the subject for the duration of the task and restores the worker's
previous state in a `finally` block, also when the task throws:

```java
User user = SubjectStores.subjectStore().currentSubject(User.class).orElseThrow();
executor.execute(SubjectBinding.wrap(user, User.class, () -> {
    // background work as the user
}));
```

`SubjectBinding.runAs(...)` and `SubjectBinding.callAs(...)` do the same
on the current thread. Code that binds by hand must pair every
`setCurrentSubject` on a pooled worker with `deleteCurrentSubject` in a
`finally` block — a binding left on a pooled worker otherwise outlives
the task:

```java
executor.execute(() -> {
    SubjectStore store = SubjectStores.subjectStore();
    store.setCurrentSubject(user, User.class);
    try {
        // background work as the user
    } finally {
        store.deleteCurrentSubject(User.class);
    }
});
```

Since 00.87.00 (SL179, CWE-613) `StandaloneLoginFlow.logout()` ends the
subject bindings of the default `ThreadLocalSubjectStore` on **every**
thread (`ThreadLocalSubjectStore.invalidateAll()`), so a binding left on a
pooled worker no longer lets a later task run as the logged-out user. An
application that signs in a different user on each of its threads — a
socket or line-protocol server — installs
`ThreadLocalSubjectStore.perThreadLogout()` to keep the per-thread logout
of earlier releases. A task wrapped before the logout and run after it —
still waiting in the executor's queue — does not run as the logged-out
user either (RF10, CWE-613): `SubjectBinding.wrap(...)` and the dx
wrapper note the store's `epoch()` when they capture the subject and,
once a logout has started a new epoch, run the task anonymously, so its
checks are refused (WARN `standalone/subject-binding-after-logout` or
`standalone/thread-propagation-after-logout`). `runAs(...)` and
`callAs(...)` bind at once and are not affected. The check relies on the
logout epoch, so it covers only the default `ThreadLocalSubjectStore`
whose logout ends every thread's bindings: with
`ThreadLocalSubjectStore.perThreadLogout()` a logout leaves the epoch
unchanged, and a custom thread-confined store has no epoch, so a task
queued before the logout still runs as the logged-out user. Such
applications cancel or re-check queued work on a logout themselves.

Since 00.87.00 (SC017, CWE-613, CWE-488) the wrapper runs a task on a
pooled worker with exactly the submitter's state — a task submitted from
an anonymous thread runs anonymously — and leaves the worker without a
subject on return, also when the task bound one itself or logged out;
only a task run on the submitting thread (direct or caller-runs
executor) gets the submitter's own entry back. The wrapper needs a thread-confined store
(`SubjectStore#threadConfined()`); since 00.84.30 (SB59, CWE-362,
CWE-613) it leaves a store that all threads share untouched, and the
bootstrap reports that combination as
`standalone/thread-propagation-with-shared-store` (ERROR in `STRICT`
and `PRODUCTION`, WARNING otherwise).

## Decision Model

The library uses sealed decision hierarchies that adapters dispatch
on via `switch`:

| Type | Module | Variants |
|---|---|---|
| `AuthorizationDecision` | `jCustos-core` | `Granted` / `Unauthenticated(reason)` / `Forbidden(reason)` / `StepUpRequired(reason, method)` |
| `AccessDecision` | `jCustos-core` | Vaadin-oriented (legacy): `Granted` / `Reroute(target, asForward)` / `RerouteToError(type, message)` / `RerouteWithParameter(s)` |
| `JCustosVersionStatus` | `jCustos-core/session` | `Current(at)` / `Drifted(snapshot, current)` — Phase 4c drift verdict |
| `JCustosVersionEnforcer.EnforcementOutcome` | `jCustos-core/session` | `Continue` / `SessionStale(status)` — adapter-neutral request verdict for drift |
| `RateLimitDecision` | `jCustos-core/ratelimiting` | `Allowed(eventsInWindow, limit, window)` / `Throttled(eventsInWindow, limit, window, retryAfter)` / `Blocked(eventsInWindow, limit, window, retryAfter, throttledCount)` — `Blocked` (00.84.00) occurs only with a `RateLimitEscalation`; refuse everything that is not `Allowed` |
| `LoginAttemptDecision`, `SessionDecision`, `SessionPolicyDecision`, `NavigationAccessDecision`, `LoginResult<U>`, `InitialAdminCreationResult` | various | further sealed verdicts for login throttling, session lifetime, navigation, standalone login, bootstrap |

Adapters map these to framework-specific behavior:

- `jCustos-vaadin` → navigation: continue, reroute to login, reroute
  to step-up, or reroute to error. `JCustosVersionEnforcerListener`
  reroutes drifted sessions to the configured login view.
- `jCustos-rest` → HTTP status: `200`/handler, `401`, `403`, or
  `401 + WWW-Authenticate: StepUp` / `SessionStale` (RFC 7235); every
  other `Unauthenticated` 401 carries `WWW-Authenticate: Bearer`.

## Annotation-Driven Protection

`JCustosAnnotationScanner` scans classes, methods, or any `AnnotatedElement`
for restriction annotations meta-annotated with `@JCustosAnnotation`. Both
adapters use the same scanner.

Generic annotations (in `jCustos-core`):

- `@RequiresRole({"ROLE_ADMIN"})` → `RequiresRoleEvaluator` (any-of semantics; honours `RoleHierarchy`)
- `@RequiresPermission({"document:delete"})` → `RequiresPermissionEvaluator` (all-of semantics)
- `@RequiresAllPermissions({"a", "b"})` → `RequiresAllPermissionsEvaluator` (explicit AND)
- `@RequiresAnyPermission({"a", "b"})` → `RequiresAnyPermissionEvaluator` (OR)
- `@RequiresPolicy("doc.owner-or-admin")` → `RequiresPolicyEvaluator`
- `@ProtectedBy(...)` → `ProtectedByEvaluator`
- `@Secured` (class-level, source-retention) → not an evaluator; **trigger for the compile-time annotation processor** in `jCustos-processor`

Project-specific annotations are encouraged for Vaadin views (e.g. `@VisibleFor`).
Since 00.84.00 a restriction declared on an annotation type —
`@RequiresRole("ADMIN") @interface AdminOnly` — takes effect where that
annotation is used (one level deep, in every adapter and in the
`@Secured` processor), and the Vaadin navigation listener also enforces
the restrictions of every router layout in a route's chain;
`@PublicRoute` on a view does not lift the restriction of its layout.

A restriction annotation of your own must be retained at run time, because
every adapter finds it through reflection. Java's default retention is
`CLASS`, so always declare it in full:

```java
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.METHOD, ElementType.TYPE})
@RequiresRole("ADMIN")
public @interface AdminOnly { }
```

Without `@Retention(RetentionPolicy.RUNTIME)` the annotation is invisible at
run time and the element stays unguarded. Since 00.84.30 (SB43) the
`@Secured` processor refuses such an annotation - on the annotation itself,
on the restriction a composed annotation carries, and on the container of a
repeated one - with `processing/restriction-not-runtime-retained`, and
generates no wrapper.

A type without a restriction of its own inherits the restriction of its
superclass and of the interfaces it implements or extends. Since 00.84.30
(SB12) the scanner consults every direct supertype rather than the first
one that answers: if they contribute different restrictions, the scan
fails with an `IllegalStateException` naming both sources, and the request,
navigation or proxy call is refused instead of running under the weaker
rule. Equal restrictions, the same interface reached along several paths,
and a supertype restriction that a more derived supertype overrides are no
conflict. The same applies to a method that overrides declarations with
different restrictions in sibling supertypes. The remedy is to annotate the
type (or the method) itself:

```java
@RequiresRole("USER")  interface DocumentReader { void read(); }
@RequiresRole("ADMIN") interface DocumentAdmin  { void purge(); }

interface DocumentService extends DocumentReader, DocumentAdmin {}   // ambiguous: fails

@RequiresRole("ADMIN")
interface AdminDocumentService extends DocumentReader, DocumentAdmin {} // explicit: ADMIN
```

An element carries one restriction only, however it is written. A restriction
annotation declared `@Repeatable` and written twice is stored by the compiler
as a single container annotation; until 00.84.30 (SB14) the scanner did not
recognise that container, so the second `@RequiresScope` meant to tighten a
method removed its protection altogether. A container of a restriction is now
refused like two restrictions: the scan fails with an `IllegalStateException`
and the request, navigation or proxy call is refused, on the element itself
and on a composed annotation type alike, and a hand-written container with a
single element counts too. The `@Secured` processor reports the same forms as
`processing/multiple-security-annotations`. Restriction annotations should not
be `@Repeatable`; express several values as one array attribute:

```java
@RequiresScope("vault:open") @RequiresScope("vault:audit") String export();  // refused
@RequiresScopes({"vault:open", "vault:audit"})              String export();  // one restriction
```

## Method Security — runtime vs. compile-time

For non-navigation enforcement (CLI services, REST handlers, plain-Java
classes) the framework offers two paths, both routed through the same
`JCustosEnforcer` in `jCustos-core`:

| Path | Target | Wiring | When to choose |
|---|---|---|---|
| Runtime / JDK Dynamic Proxy | Java **interface** | `SecuredProxy.wrap(MyService.class, impl)` (in `jCustos-standalone`) | The service has a clean interface; you're happy paying a per-call reflection check. Works for callbacks / lambdas via `SecuredProxy.requireAllowed(Class, methodName)` or, for an overloaded name, `requireAllowed(Class, methodName, parameterTypes...)`. |
| Compile-time / Annotation Processor | **Concrete class** annotated with `@Secured` | `<annotationProcessorPath>` for `jCustos-processor`; instantiate the generated `<Type>Secured` subclass | The class has no interface, or you want a stable stacktrace / no per-call reflection. A restriction on a method the wrapper cannot override (`final`, `private`, `static`, `protected` or package-private) is a compile error (`processing/unenforceable-security-annotation`). Underlying generator: `com.svenruppert:proxybuilder:00.11.01` + `proxybuilder-annotations:00.11.01`. |

`SecuredProxy` routes every call through `JCustosEnforcer.enforce(Method, Class)`;
the generated wrapper lowers `@RequiresPermission`, `@RequiresAllPermissions`,
`@RequiresAnyPermission` and `@RequiresRole` into the `JCustosEnforcer.require…(…)`
helpers and sends everything else — `@RequiresPolicy` included since 00.84.30 (SB11) —
through the same `enforce(Method, Class)`, so a rule decides identically on both paths.
A policy sees the method name as operation on both paths, and each policy decision is
audited as a `PolicyEvaluated` event. The resource name differs by design: on the proxy
path it is the interface passed to `SecuredProxy.wrap(..)`, in the wrapper the
`@Secured` class; a policy that checks the resource name has to accept both.
`JCustosEnforcer.requirePolicy(String)` is a context-free check for hand-written callers
(operation `"invoke"`, the policy name as resource name) and not equivalent to
`@RequiresPolicy`. `demo-standalone` exercises both side by side
(`LibraryService` via `SecuredProxy.wrap`, `MemberDirectory` via
`MemberDirectorySecured`).

The wrapper's name must be free in the compilation. Since 00.84.30 (SB44) the
processor fails the build with `processing/wrapper-not-written` at the `@Secured`
class when it cannot write the wrapper: a hand-written or left-over class of that
name, a stale generated wrapper among the compiler inputs (generated sources marked
as a source folder in the IDE, checked-in generated code, a build-helper source
directory without `clean`), or a second `@Secured` class with the same `@ProxyName`.
Before, the class holding the name was compiled in place of the wrapper, without
the guards, and the build stayed green. A wrapper of an earlier build that is only
in the class output is replaced as before. The remedy is to remove the class of
that name, keep `target/generated-sources/annotations` out of the source folders,
build with `clean`, or give each `@Secured` class its own `@ProxyName`. The wrapper
index (`META-INF/jcustos/generated-wrappers.idx`) lists a class only once its
wrapper is written, under the name actually written, and
`JCustosDiagnostics.inspect()` reports `processor/wrapper-not-generated` for an
indexed wrapper without the `@GeneratedByProxyBuilder` marker of `jCustos-processor`
and `processor/wrapper-missing-guarded-methods` when the wrapper does not declare a
method the index lists as guarded.

## Reusable security building blocks

### Core SPI + enforcement

| Type | Module / package | Purpose |
|---|---|---|
| `JCustosServiceResolver` | `jCustos-core/.../authorization/api` | Central SPI cache. Strict accessors throw `IllegalStateException`; `find…()` returns `Optional`; `set…(…)` is a programmatic test seam. Covers Authentication / Authorization / Audit / Action / LoginAttempt / Session / PasswordHasher / Logout / RoleHierarchy / ResourceResolver / JCustosVersionStore / SubjectIdResolver / Step-Up route, and since 00.84.00 ClientAddressResolver / CorrelationIdResolver. |
| `JCustosEnforcer` | `jCustos-core/.../authorization/api` | Central enforcement entry point. Generic `enforce(Method, Class)` for the runtime/dynamic-proxy path; explicit `requirePermission` / `requireAllPermissions` / `requireAnyPermission` / `requireRole` / `requireAnyRole` for hand-written checks (generated wrappers call `enforce` since 00.84.30, SB13); `requirePolicy(…)` for hand-written policy checks with a caller-supplied context (00.84.30, SB11: publishes a `PolicyEvaluated` audit event per call; generated wrappers evaluate `@RequiresPolicy` through `enforce(Method, Class)` instead). Throws `AccessDeniedException` on deny. 00.84.00: under deny-by-default an element without a restriction is denied unless it or its class carries `@PublicRoute` (JS-SEC-081); `requirePolicy` needs a bound subject unless the policy allows anonymous calls (`PolicyBuilder.allowAnonymous()`, JS-SEC-157). |
| `SecuredProxy` | `jCustos-standalone` | `SecuredProxy.wrap(Interface, impl)` returns a JDK dynamic proxy that routes every call through `JCustosEnforcer.enforce(method, declaringClass)`. `requireAllowed(Class, methodName)` is the single-shot variant for callbacks / lambdas; it refuses an overloaded name, which `requireAllowed(Class, methodName, parameterTypes...)` resolves by signature (since 00.87.00, ER41). |
| `SecuredAnnotationProcessor` | `jCustos-processor` | Compile-time annotation processor. For each `@Secured` concrete class it emits `<Type>Secured extends <Type>` and guards every overridden method with `JCustosEnforcer.enforce(Method, Class)` + `super.<method>(…)`, as `SecuredProxy` does. Since 00.84.00 everything the native mapping did not cover — `@ProtectedBy`, custom and composed restrictions, restrictions inherited from supertypes, and un-annotated methods under deny-by-default — went through `enforce`; since 00.84.30 `@RequiresPolicy` (SB11) and the formerly natively lowered `@RequiresRole` / `@RequiresPermission` / `@RequiresAllPermissions` / `@RequiresAnyPermission` (SB13) do as well, so wrapper and proxy decide and audit every call alike (`AccessGranted` / `AccessDenied`, route `<class>#<method>`). Wrappers generated earlier keep their `require…` calls until they are recompiled. Built on `com.svenruppert:proxybuilder:00.11.01` (+ `proxybuilder-annotations:00.11.01`). |
| `PermissionGuard` | `jCustos-core/.../authorization/api` | Stateless `hasPermission` / `requirePermission` (and role variants) on any `HasPermissions`/`HasRoles`. Since 00.87.00 (SL023) they match as `JCustosEnforcer` does - terminal wildcards (`doc:*`) and the registered role hierarchy; `hasPermissionExactly` / `hasRoleExactly` compare literally. |
| `SubjectIdResolver<U>` | `jCustos-core/.../authorization/api` | Phase 4c-Followup. Maps a typed user to `SubjectId` (+ optional `TenantId`). Apps register to unlock Vaadin's automatic JCustosVersion-snapshot capture in `LoginView`. |
| `CurrentSubject` | `jCustos-core/.../authorization/api` | 00.84.00 (JS-SEC-097). The one facade for the current subject and its id, used by the Vaadin stack and `JCustosEnforcer`: the registered resolver's value, otherwise the identity handle `SimpleClassName@identityHash` — never `toString()`, never empty. |
| `EndpointSecurity`, `BoundedJson`, `OAuth2FormPost` | `jCustos-core/.../net`, `.../util/json`, `.../oauth2/http` | 00.84.00 (JS-SEC-098). One https rule for every outgoing endpoint (plain http only to a loopback host and only with `-Djcustos.dev=true`, see *Tests* above), one bounded JSON reader (1 MiB, 64 levels, a repeated key refuses the document) and one token-endpoint form POST for every OAuth2, OIDC and propagation module. |

### Audit pipeline

| Type | Module / package | Purpose |
|---|---|---|
| `JCustosAuditService` + sealed `AuditEvent` (36 record variants plus the 00.86.00 group) | `jCustos-core/.../audit` | Typed publish/query audit pipeline. Variants: `LoginSucceeded`, `LoginFailed`, `LogoutPerformed`, `AccessGranted`, `AccessDenied`, `ActionDenied`, `BruteForceLimitReached`, `SessionCreated`, `SessionExpired`, `SessionInvalidated`, `SessionStale`, `RoleAssigned`, `RoleRevoked`, `UserCreated`, `UserDeleted`, `BootstrapAdminCreated`, `BootstrapTokenRejected`, `PolicyEvaluated`, `StepUpChallenged`, `PasswordResetRequested`, `PasswordResetCompleted`, `EmailVerificationRequested`, `EmailVerified`, `ApiKeyUsed`, `ApiKeyDenied`, `TokenRotated`, `RateLimitExceeded`, and since V00.71 `CredentialVerificationSucceeded`, `CredentialVerificationFailed`, `CredentialRehashed`, `CredentialStatusChanged`, and since 00.84.30 `PasswordResetRejected`, `PasswordChanged`, `PasswordChangeRejected` (SB23), and since 00.86.00 `EmailVerificationRejected` (ER07-B) and the sealed group `MultiFactorAuditEvent` with 26 records for security keys, step-up, recovery codes, enrolment links, emergency access, TOTP and the OIDC bridge (S2a; one `switch` case covers the group), and since 00.87.00 `BootstrapStateReset` (ER38), `CompromisedPasswordCheckFailed` (SL034) and `LogoutIncomplete` (SL057). |
| `CorrelationIdResolver`, `TrustedPeerCorrelationIdResolver`, `AuditCorrelation` | `jCustos-core/.../audit` | 00.84.00 (JS-SEC-066, CWE-778). Every audit record names the request it belongs to: `AuditEnvelope.correlationId` and `corr=<id>` at the end of the `LoggingAuditSink` line. `X-Request-ID` is taken only from a proxy the registered `ClientAddressResolver` trusts; every other request gets a server-side UUID. Scopes are opened by `VaadinAuditCorrelation` and `RestAuditCorrelation.run(...)` / `call(...)`; DX `.correlationIds(resolver)`. |
| `AuditEventStore` + `InMemoryAuditEventStore` | `jCustos-core/.../audit` | Persistence SPI for audit events (Phase 2). Eclipse-Store impl available. The in-memory store is meant for tests and demos: unbounded unless built with `InMemoryAuditEventStore(int maxEntries)` (since 00.85.00), so a long-running application schedules `purgeOlderThan`; the DX bootstrap reports the unbounded variant as `audit/in-memory-store-unbounded` (SB66). |
| `RingBufferAuditSink`, `LoggingAuditSink`, `CompositeAuditService`, `DefaultCompositeAuditService` | `jCustos-core/.../audit` | Default sinks; the RingBuffer backs the Vaadin `/audit`-route and the REST `GET /api/audit` endpoint. `LoggingAuditSink` writes to the SLF4J logger `eu.jsentinel.jcustos.audit` at INFO, the only durable channel of the default composition; since 00.85.00 it reports a disabled INFO level as `audit/logging-sink-disabled` (`isEffective()`, `suppressedEvents()`), and so does the DX bootstrap (SB67). Since 00.87.00 every line carries the event's own time as `ts=<ISO-8601 UTC>` before `corr=` (SL006), so it has a time even with a backend that writes none (slf4j-simple in its default configuration; set `org.slf4j.simpleLogger.showDateTime=true` or use a Logback pattern with `%d` for the time of logging as well), and every field is bounded to 1024 characters, a longer value ending with `~(len=<original length>)` (SL007, `AuditFieldLimits`). The ring buffer keeps administrative changes in a separate buffer that request-driven events cannot flush, and counts what it evicts (`evictedCount()`, `evictedUpTo()`, WARN `audit/ring-buffer-evicting`); it is no audit trail, and a composition without a durable sink is reported as `audit/volatile-only` (SL008). |
| `StoreBackedJCustosAuditService` | `jCustos-core/.../audit` | `JCustosAuditService` over `AuditEventStore` (Phase 4b). Tenant-scoped; a failing store neither breaks the security flow nor a query - `publish` and `query` log it at WARN (`audit/store-append-failure`, `audit/store-query-failure`; the query then answers an empty list). Since 00.87.00 (SL003) the append failure is logged at most once a minute with the number of lost events and the exception class only (no message, no stack trace); `failureCount()` on the service, on `CompositeAuditService` and on `LoggingAuditSink` reports the lost events. |
| `SessionRef` | `jCustos-core/.../audit` | 00.84.00 (JS-SEC-117, CWE-532). `SessionRef.of(id)` is the session reference — `sref-` followed by the first 16 hex characters of the SHA-256 — that session audit events, the `LoggingAuditSink` line and session records carry instead of the live session id or token; a value of that form is returned unchanged. Since 00.87.00 the session audit records reduce a raw id in their constructor themselves (SL009), so ring buffer and audit store never hold it. |

### Authentication, sessions, drift detection

| Type | Module / package | Purpose |
|---|---|---|
| `AuthenticationService<T,U>` | `jCustos-core/.../authentication` | SPI: credential validation + subject loading. |
| `PasswordHasher`, `PasswordHash`, `Pbkdf2PasswordHasher` | `jCustos-core/.../authentication` | Hash + verify + `needsRehash` (drift detection). 00.84.00 (JS-SEC-072): default 600 000 iterations, stored parameters validated before derivation. |
| `LoginAttemptPolicy` + `InMemoryLoginAttemptPolicy` + `StoreBackedLoginAttemptPolicy` | `jCustos-core/.../bruteforce` | Login throttling. `LoginAttemptDecision = Allowed \| LockedOut(Duration, int)`. Store-backed variant uses `LoginAttemptStore` (Phase 4b). 00.84.00: the resolver default is `InMemoryLoginAttemptPolicy` (five failures in fifteen minutes lock the key for fifteen minutes, doubling up to four hours), not the Noop (JS-SEC-124); an allowed `beforeAttempt` reserves the attempt and is followed by exactly one of `confirmSuccess`/`recordSuccess`, `recordFailure` or `abandonAttempt`, and `recordFailure` publishes `LoginFailed` (JS-SEC-123). Keys go through `SubjectKeyCanonicalizer`, so `alice` and `ALICE` are one account. Also 00.84.00: `LoginAttemptLimits` adds an optional per-address limit against password spraying (JS-SEC-062) and a `CredentialCheckGate` that bounds concurrent credential checks and defers, rather than counts, a login that finds every slot busy (JS-SEC-063); the store-backed policy also counts every attempt on the account key `LoginAttemptKey.forAccount(...)`, so it locks an account across addresses, and nodes sharing one store act as one throttle (JS-SEC-166, see [`cluster.md`](docs/security/deployment/cluster.md)). 00.84.30: the tables bound the size of their keys as well as their number - a user name is at most `SubjectKeyCanonicalizer.MAX_KEY_LENGTH` (256) code units whatever the canonicaliser returns, an address text at most `AddressBucket.MAX_TEXT_LENGTH` (80), longer values become their `overlong-sha256:` digest key, and `LoginAttemptKey` refuses longer components (SB06). |
| `ClientAddressResolver` + `DefaultClientAddressResolver` + `TrustedProxyClientAddressResolver` | `jCustos-core/.../net` | 00.84.00 (JS-SEC-061, CWE-348). Decides which address keys throttling and audit lines. Default: the connection peer, no header. `trustedProxies(...)` honours `X-Forwarded-For` from configured proxies only; each of them must append to or overwrite the header (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`), since a proxy that passes the client's header on unchanged lets the client choose its address (SB27). Adapters `VaadinClientAddress`, `RestClientAddress`; DX `.clientAddress(...)`. See `docs/security/deployment/reverse-proxy.md`. Since 00.87.00 (SL060) only the canonical notation is accepted - `172.16.0.0/12`, not `172.16/12`; no port, no `/0`, no host bits beyond the prefix - and `toString()` lists the ranges in force. |
| `ConstantCostCredentialCheck` | `jCustos-core/.../credential/password` | 00.84.00 (JS-SEC-064, CWE-208). `verify(storedHash, password, pipeline)` costs one KDF run with or without an account, so the response time of `checkCredentials` no longer tells which user names exist. 00.84.30 (SB19, CWE-778): the overload `verify(storedHash, password, pipeline, publisher, username, clientAddress)` publishes the outcome as `CredentialVerificationSucceeded` / `CredentialVerificationFailed` through a `CredentialAuditPublisher`; after a successful compare-and-swap of an outdated hash the caller calls `publisher.publishRehash(username, verified, required, fresh)`. |
| `KeyStorePepperService`, `FilePepperService` | `jCustos-core/.../credential/password/pepper` | 00.84.00 (JS-SEC-162). Pepper keys from a PKCS12 file or a loaded key store such as a PKCS#11 token, or one Base64 file per key id (for example under `/run/secrets`); both fail closed at `load()`. `BouncyCastleHashingServices.modern(PepperService)` peppers Argon2id, and the DX bootstrap composes `.pepper(...)` into `.modern()` / `.pbkdf2Defaults()`. Since 00.85.00 (F26) `KeyStorePepperService.fromKeyStore(...)` defaults to store mode: a PKCS#11 token computes the HMAC with a key that never leaves it (`CKA_EXTRACTABLE=false`), the operator confirms the length of such a key with `confirmKeyLength(256)` (a key the store releases is still measured, on a key object fetched for the check rather than the kept handle, and refused below 32 bytes, RF08), `requireStoreComputation()` refuses a fallback to the JVM and `copyKeys()` restores the copy mode of 00.84. `PepperService` hands out no key bytes any more (`resolve` was replaced by `mac`, a breaking change), and an unreachable token answers `TEMPORARILY_UNAVAILABLE`. Since 00.87.00 (SL051) a policy can make the pepper mandatory (`requirePepper(true)`: a stored hash without a pepper is refused) and restrict the accepted key ids (`acceptPepperKeyId(...)`); without these settings the stored hash decides whether the pepper applies, so switch them on once the stock is migrated - the credential store, the emergency PUKs and the password history, whose entries are never rehashed and otherwise block password change and reset (`pepper-compromise.md`). Services built from one `InMemoryPepperService.Builder` own their keys (SL039). |
| `LocalBlocklistCompromisedPasswordChecker`, `CompositeCompromisedPasswordChecker`, `CompromisedPasswordScreen` | `jCustos-core/.../credential/compromised` | 00.84.00 (JS-SEC-164, CWE-521). A bounded blocklist file (`fromFile(path)`), a composite that asks the local list before HaveIBeenPwned, and the screen that password change and reset run after `withCompromisedPasswordCheck(checker, policy)`; a listed password is `PasswordInputViolation.COMPROMISED`. jCustos ships no list. Since 00.87.00 a check without a verdict is `Outcome.ACCEPTED_UNCHECKED`, logged at WARN once a minute under `ALLOW` and audited as `CompromisedPasswordCheckFailed` (SL034); `checkOnLogin` has no effect and is deprecated for removal (SL035); the candidate is stripped like the entries (SL041); an empty loaded list is refused with `blocklist/empty` unless `BlocklistLoadOptions.allowEmpty()`, `\#` escapes a leading `#` and `rawLines()` loads a list without comments (SL042); `fromFile` opens the list under integrity rules - a regular file owned by the process user or root, writable by neither group nor others, in directories only their owner can write unless sticky (read-only mounts exempt), links resolved step by step - and refuses anything else with `blocklist/file-rejected` (SC044). |
| `HaveIBeenPwnedCompromisedPasswordChecker` | `jCustos-credentials-hibp` | 00.85.00 (SB70, CWE-636, CWE-754). Only a well-formed range response is a verdict: status `200`, a `Content-Type` of `text/plain` (or none), every line `SUFFIX:COUNT`, the whole body validated and at least `DEFAULT_MIN_RANGE_ENTRIES` (100) entries. A block page of a TLS-intercepting proxy, a JSON error document, another 2xx or an unpadded body is `CheckFailed(MALFORMED_RESPONSE)`, so a `BLOCK` policy refuses the password instead of accepting it unchecked. A mirror without padding is wired with `usingJdkHttpClient(endpoint, timeout, minEntries)`. |
| `SessionPolicy<U>` + `TimeoutSessionPolicy` | `jCustos-core/.../session` | Idle/absolute lifetime checks. The adapters enforce the lifetime only through `evaluate(SessionMetadata)`; no adapter calls `beforeNavigation`, so a custom policy must override `evaluate` (or extend / delegate to `TimeoutSessionPolicy`). 00.84.30 (SB28, CWE-613): a custom policy that inherits `evaluate` is reported by the bootstrap as `sessions/policy-without-evaluate` (ERROR in PRODUCTION and STRICT, WARNING otherwise) and logged once per policy class by `SessionLifetimeListener`, the REST filters and `SweepingSessionStore`; `SessionPolicies.inheritsDefaultEvaluate` is the check. 00.85.00 (SB71, CWE-684): `SweepingSessionStore` ends an `ACTIVE` record by the absolute lifetime only and asks the policy with the read instant as the last activity, since no adapter advances a record's `lastActivityAt` while the session is in use; until then every session in continuous use was stored as `EXPIRED` and audited as `SessionExpired(IdleTimeout)` one idle timeout after the login. The adapters enforce the idle timeout against the live session; `SweepingSessionStore.withRecordIdleExpiry(...)` restores the record-based idle sweep for applications that save `lastActivityAt` themselves. Since 00.87.00 the lifetime and retention checks compare without overflow (SL058), `SweepingSessionStore.save` anchors a record that turns terminal at the current instant, and revocations by status go through `SessionRecord.revokedAt(Instant)` (SL059). |
| `SessionStore`, `SessionRecord`, `JCustosVersion`, `JCustosVersionKey`, `JCustosVersionStore` | `jCustos-core/.../session` | Persistent session records + monotonic per-subject security version (Phase 2 + 4a). `SessionStore.findAll()` lists every session of every tenant; since 00.87.00 (SC019) `findByTenant(TenantId)` lists those of one tenant, and `SessionManagementView` reads it for the signed-in administrator's tenant unless it is built with `SessionManagementScope.allTenants()`. 00.85.00 (SB89): the SPI states what a bounded `SessionStore` must do at its bound - an `EXPIRED` record goes first, then the oldest `ACTIVE` one, a `REVOKED` record within its retention stays, and a store full of revocations refuses the new session (JS-SEC-131); `SessionStoreContract` checks it through the new hook `newBoundedStore(int)`. |
| `JCustosVersionCheck`, sealed `JCustosVersionStatus`, `JCustosVersionEnforcer`, sealed `EnforcementOutcome` | `jCustos-core/.../session` | Phase 4c drift detection. Adapter-neutral check + enforcer; publishes `SessionStale` audit on drift. |
| `LogoutService`, `SubjectClearingLogoutService`, `SubjectSessionRegistry` + `StoreBackedSubjectSessionRegistry` | `jCustos-core/.../logout` | `logout(SubjectId, LogoutScope)` SPI. `SubjectClearingLogoutService` ends no session itself: for `AllSessionsOfSubject` it clears its registry and notifies the application's `LogoutListener`s; `StoreBackedSubjectSessionRegistry.clearAll` and `unregister` revoke by status (00.84.30, SB26, SB29): a record becomes `REVOKED`, an `EXPIRED` one included, an existing `REVOKED` record is left untouched, and nothing is deleted before the retention sweep of `SweepingSessionStore` (30 days by default), so every node refuses the session, also one without seen-memory, and `register` does not revive it; `clearAll` returns only the ids it revoked, and an empty registry audits no `LogoutPerformed` any more. Since 00.87.00 (SL057) a session a `LogoutListener` threw for is audited as `LogoutIncomplete` instead of `LogoutPerformed`, remembered by the service (at most `MAX_INCOMPLETE_SUBJECTS` subjects per instance) and handed to the listeners again by the next `AllSessionsOfSubject` logout of the subject; `logoutWithOutcome(...)` returns the ended and the incomplete sessions as `LogoutOutcome`. Vaadin-side: `VaadinLogoutService` rotates HTTP session and, since 00.84.30 (SB26), signs a subject out everywhere: its sessions on this node end at once (`VaadinSessionRevocation.terminateAllOf`, needs a `SubjectIdResolver`), its records in the registered session store are revoked for every other node; an application `SubjectSessionRegistry` and `LogoutListener`s are still served one session at a time. With none of these it throws `IllegalStateException`; when it finds no session of the subject to end it logs the warning `logout/all-sessions-nothing-ended` (live sessions of other subjects do not count), and when the store holds no record of the subject in the call's tenant although sessions ended elsewhere it logs `logout/all-sessions-store-revoked-nothing` (RF01). `logoutAllSessions(SubjectId, TenantId)` carries the tenant per call: records of that tenant are revoked, and on this node only sessions the `SubjectIdResolver` places in that tenant end. REST has no logout service; ending all sessions of a REST subject is left to the application. |
| `StandaloneLoginFlow`, `LoginResult` | `jCustos-standalone` | CLI/Desktop login driver — consults policy, calls `AuthenticationService`, binds subject, audits. |
| `RememberMeTokenStore` + `StoreBackedRememberMeService` | `jCustos-core/.../authentication` | Phase 2c + 4b. Hash-only persistent-login tokens, tenant-scoped issue/validate/revoke. 00.84.00 (JS-SEC-128): `rotate` exchanges the token on every use; an exchanged token presented again revokes all remember-me tokens of the subject and audits `SessionInvalidated` with the reason `RememberMeTokenReplay`. 00.84.30 (SB08, CWE-613): without a sign-in gate the service does not look at the account; `withSignInGate(new CredentialStatusSignInGate(credentialStore))` refuses the token of a disabled, locked or compromised account, revokes the subject's remember-me tokens and audits `SessionInvalidated` with the reason `RememberMeAccountInactive`. A gate that cannot decide (credential store down, RF04) refuses the token at hand only: nothing is revoked or audited, the same cookie works once the store answers again, and `issue` throws `authentication/sign-in-gate-unavailable`. |
| `ApiKeyStore`, `ApiKeyRecord`, `ApiKeyAuthenticationService` | `jCustos-core/.../authentication` | Phase 2d + 7b. Hash-only API keys with scopes; `ApiKeyAuthenticationService.authenticate` returns the active record or empty with a `ApiKeyDenied` audit reason. 00.85.00 (SB87, CWE-362, CWE-613): `ApiKeyStore.markUsed` must change `lastUsedAt` only and be atomic with respect to `revoke` - a whole-record read-modify-write without a lock or a version check overwrites a concurrent revocation, and the revoked key authenticates again. `ApiKeyStoreContract` checks this sequentially and concurrently; both shipped stores pass, and a custom store that writes back the whole record fails the new contract tests (use a column update, a lock shared with `revoke`, or optimistic locking). 00.87.00 (SC007, CWE-613, CWE-285): `withSignInGate(new CredentialStatusSignInGate(store))` checks the account on every use and denies a key of a disabled, locked or compromised account with reason `AccountInactive`; `RevokingCredentialChangeListener.Builder.apiKeys(apiKeyStore)` revokes the subject's keys when the account is shut; the DX bootstrap warns about a service without a gate (`dx/api-keys-without-account-check`). |
| `CredentialStore`, `CredentialRecord`, `InMemoryCredentialStore` | `jCustos-core/.../credential/store` | Phase 3. Persistence-neutral credential rows with compare-and-swap writes; durable stores are application code. 00.85.00 (SB88, CWE-362): each operation writes only its own columns and leaves the others as they are stored at the moment of the write. `CredentialStoreContract` races a status change to `COMPROMISED` against a rehash and against a new secret (200 rounds each) and runs every compare-and-swap operation with 16 threads over one witness. A store that compares atomically but writes back a row image read earlier (`UPDATE ... SET <all columns> WHERE username = ? AND encoded_hash = ?`, an ORM `merge` without `@Version`) used to pass and could silently undo a concurrent `COMPROMISED`; it now fails the contract (add a version guard or use column updates). |
| `WebAuthnCredentialStore`, `SecurityKeyAccountStateStore`, `WebAuthnCeremonyStore`, `EnrolmentLinkStore`, `AuthenticationAssuranceStore` (+ `InMemory…`), `WebAuthnCeremonyService` | `jCustos-core/.../credential/webauthn/store`, `.../authentication/assurance` | 00.86.00 (S2b, experimental). Store SPIs of the security keys and passkeys: registered keys with compare-and-set on the signature counter and an atomic removal that keeps the required active keys, the per-account state with one fixed user handle, the single-use challenges and enrolment links on `SingleUseTokenStore`, and the per-session assurance (one proof per method, withheld roles, rotation without merging; an absent assurance is read fail-closed, every requirement-bearing role withheld). `WebAuthnCeremonyService` is the library-free ceremony SPI; its implementation lives in `jCustos-webauthn`. Applications that keep their accounts themselves implement the store SPIs and run the matching contracts of `jCustos-persistence-testkit`. Persistent (S7): `EclipseStoreJCustosStorage.webAuthnCredentialStore()`, `securityKeyAccountStateStore()`, `authenticationAssuranceStore()`, `webAuthnCeremonyStore(Clock)`, `enrolmentLinkStore(Clock)`. |
| `StepUpRequirement`, `StepUpCheck`, `StepUpService` (+ `StoreBackedStepUpService`), `AuthenticationAssuranceLookups`, `JCustosPolicies.requireFreshProof`; `VaadinAuthenticationAssurance` | `jCustos-core/.../authentication/assurance`, `.../policy/api`; `jCustos-vaadin/.../authentication/assurance/vaadin` | 00.86.00 (S5a, experimental). Step-up on the session's assurance: a requirement names the maximum age (default 5 minutes), the accepted proof methods, user verification and an optional minimum level; the service answers `Satisfied` with the fresh proof or `Required` with the methods the account can use, fail closed for a missing or foreign assurance. `requireFreshProof` answers `StepUpRequired` with the requirement attached, bridged with the method `HARDWARE` (key only) or `MFA`. `PolicyContext.authenticationAssurance()` is the hook; each adapter adds its own lookup, so a Vaadin UI and a REST API in one JVM each find the assurance of their own sessions (RF03); in Vaadin the assurance is keyed by the `SessionRef` of the session id and follows the id when `LoginSessionRotation` rotates it after a login - only for the subject now bound. |
| `LoginView.afterCredentialsVerified()`, `LoginContinuation`, `SecondFactorLogin`, `PendingSecondFactor`, `SecondFactorView` | `jCustos-vaadin/.../authorization` | 00.86.00 (S4a, experimental). The second factor at the Vaadin sign-in: a neutral hook after the confirmed password check (default: the login completes as before); when it asks for a second factor, the subject leaves the session again and the login waits as a pending state - single use, two minutes by default, valid only under its session id - until a factor adapter completes it with the very pending state it verified the factor for (a login replaced in another tab is refused, CWE-287), and only then are the subject bound, the session id rotated and the proofs recorded. Failed factors are counted per pending login and audited as `SecondFactorFailedAfterPassword`; the bound across logins is the adapter's `SignInPathPolicies` path. `LoginContinuation.forAccount(...)` derives the answer from the security-key policy and the factors the account holds; a policy conflict or an unreadable inventory refuses the login. 00.87.00 (SC001): an account that holds a second factor its merged rule does not accept (TOTP or a synced passkey under a hardware requirement, a key outside a tightened allow list, any factor under a passwordless rule) is refused with `second-factor/held-factor-not-accepted` instead of signing in with the password alone; only an account without any second factor completes to enrol (`SecondFactorInventorySource.heldFactors`, fail-closed default). 00.87.00 (SC004): the variant with the account state store refuses such an account once its enrolment period has ended (`webauthn/enrolment-overdue`), and the ceremony and TOTP services refuse a first enrolment with the password alone after the period (`webauthn/enrolment-period-ended`). `SecondFactorView` is the scaffold with the choice of factors. |
| `TotpEnrolmentPanel`, `TotpSecondFactor`, `TotpStepUpDialog`, `TotpAdministrationView`, `QrCode` | `jCustos-vaadin/.../totp/vaadin` | 00.86.00 (T4, experimental). TOTP in Vaadin without a third-party dependency: set-up on the account page with a QR code from jCustos' own SVG encoder (decision TOTP-2 a) and the key for manual entry, activated by the first code; the TOTP factor of `SecondFactorView` (`totpComponent(...)`) with one generic refusal for wrong and replayed codes and a switch to the recovery code; step-up with a code (`TotpStepUpDialog`, or `StepUpDialog.withTotp(...)` next to the security key) that ends the session when the TOTP path locks; administrative reset with reason, fresh second factor and permission `admin:second-factors`. |
| `TotpRestHandler` (+ `SignInHook`, `SignIn`) | `jCustos-rest/.../rest` | 00.86.00 (T5, experimental). TOTP over REST, below `/auth/totp` and `/admin/second-factors/totp` (both configurable): status and set-up of a signed-in session (`otpauth` URI, manual key and enrolment token once; the first code activates), removal with a fresh second factor, the code as second factor after the password with the interim token of `RestSecondFactorTokens` (token pair after the application's `SignInHook`; `PASSWORD` and `TOTP` recorded in the session's assurance), the step-up of a signed-in session with a code (a lockout of the TOTP path ends the session), and the administrative reset behind `@RequiresPermission("admin:second-factors")`. Every refused code is `401 totp/rejected`; only `429` and `503` are told apart and do not count against the interim token. |
| `DefaultWebAuthnCeremonyService`, `SecurityKeyRules`, `FreshProofCheck`; `WebAuthnBridge`, `SecurityKeySecondFactor`, `SecurityKeySecondFactorView`, `SecurityKeyLoginSupport`, `SecurityKeyCeremonies`, `SecurityKeyMessages` | `jCustos-webauthn`, `jCustos-webauthn-vaadin/.../webauthn/vaadin` | 00.86.00 (S4b, experimental). The operational entry point of the WebAuthn ceremonies over the core stores: challenges single use and bound to tenant, binding and kind; the account's rule decides key class, user verification and whether a passwordless sign-in is allowed; every ceremony start is throttled per client address and globally (`WEBAUTHN_CEREMONY_START`; since 00.87.00 the passwordless start as `WEBAUTHN_PASSWORDLESS_START`, with a capacity budget of its own in the ceremony store), and refusals of a passwordless finish before the signature check count on the client address; every assertion runs the `SECURITY_KEY` sign-in path (lockout, account gate - configure `signInPaths(...)` with a `SubjectSignInGate`, the default asks none -, credential-check gate); an unknown passkey is checked against a dummy key; the counter is stored by compare-and-set and a regression suspends the key; registration needs a fresh proof (default: none confirmed) or a confirmed enrolment link. In Vaadin the security key completes a pending login as second factor, and a passkey button signs in without a password (bound only after the key, session id rotated, key proof recorded); every refusal shows one generic message. |
| `StepUpGuard`, `StepUpChallenger`, `SecureRouteEvaluator.assess`; `StepUpDialog` | `jCustos-vaadin-starter/.../starter/stepup`; `jCustos-webauthn-vaadin/.../webauthn/vaadin` | 00.86.00 (S5b, experimental). Step-up instead of refusal in Vaadin: a `@SecureRoute` whose `requireFreshProof` policy lacks the proof keeps the user on the current view and opens the dialog; after the proof the navigation is repeated and decided by the `AuthorizationListener` as always. A first navigation goes to the step-up route as before, where the guard opens the dialog and then follows the original target. `SecuredUi.action(...).requiresPolicy(...)` offers the step-up at the click. The security-key dialog records the proof through `StepUpService.completeStepUp` and ends the session when the account's security-key path locks. REST is unchanged. |
| `CommonJCustosBootstrap.securityKeys(...)`, `SecurityKeyBootstrap`, `WebAuthnServices`, `WebAuthnConfigurationKeys`, `SecurityKeyDiagnosticCodes`, `WebAuthnDiagnosticContributor` | `jCustos-dx/.../dx/bootstrap`, `.../dx/diagnostics`; `jCustos-core/.../credential/webauthn` | 00.86.00 (S9, experimental). The security-key bundle in the fluent bootstrap of all three facades: checks of Architecture-WebAuthn 2.4 (RP ID and origins, HTTPS, persistent stores, account gate, AAGUID allow list, policy conflicts, MDS age, configuration keys the bundle does not run with) with STRICT refusing each one but `webauthn/mds-stale`; warnings for roles implying a requiring role (from the declared roles of the hierarchy) and hints for a missing notification sender; the version-raising role store with the requirement tracker, the role withholding around the authorization service (checked again by the diagnostics), the assurance store of the Vaadin sign-in; configuration keys `jcustos.webauthn.*`. |
| `SecurityKeyAdministration`, `DefaultSecurityKeyAdministration`, `SecurityKeyAdminAction`; `EnrolmentLinkRedemption`, `EnrolmentPasswordCheck`; `SecurityKeyAdministrationView`, `EnrolmentLinkView` | `jCustos-core/.../credential/webauthn/account`, `.../credential/webauthn/enrolment`; `jCustos-webauthn-vaadin/.../webauthn/vaadin` | 00.86.00 (S6, experimental). An administrator removes a key of another account, resets all keys with a one-time enrolment link (24 hours, newest link only) or issues a link - never for the own account (four-eyes rule), only with a fresh security key and a reason, audited as `SecurityKeyRemoved`, `SecurityKeysReset` and `EnrolmentLinkIssued`; a reset retires the recovery codes (an explicit constructor argument; `withoutRecoveryCodes` is the named opt-out) and ends sessions, tokens and step-up assurances through the change listener once the keys are removed (so that a sign-in during the reset is revoked too) - without a listener the reset is refused before anything changes, and a listener that throws (a `RevokingCredentialChangeListener` built with `failClosed()`) fails it (`Unavailable`, RF01). The view binds a pending change to its account and checks the permission for reads as well as changes; optional `withAccountExistence` refuses links for unknown subjects, and `withAbuseDetection` limits presented links per client address. The holder redeems the link once on its own sign-in path (`ENROLMENT_LINK`), with the password when the account has a usable one, and registers new keys; `EnrolmentLinkRedeemed` / `EnrolmentLinkRejected`. |
| `WebAuthnRestHandler` (+ `SignInHook`, `SignIn`); `RestSecondFactorTokens`, `RestAuthenticationAssurance` | `jCustos-webauthn-rest/.../webauthn/rest`; `jCustos-rest/.../rest` | 00.86.00 (S10a, experimental). The WebAuthn ceremonies over REST (`POST` under `/auth/webauthn`): `/registration/options` and `/registration` from a signed-in session with a fresh proof, `/authentication/options` and `/authentication` - with the interim token of the password login (second factor) or without one (passwordless) - answered with the token pair of `TokenService` after the application's `SignInHook` (`onSignIn`, required) has opened its session for the pair, and `/step-up/options` and `/step-up` for a signed-in session. Every endpoint runs the `RestOriginGuard` (default: an `Origin` header must name the configured origin; fetch metadata and non-browser clients as with every guard); every refused sign-in or step-up assertion is `401 webauthn/assertion-rejected`, only `429` (throttle, `Retry-After`) and `503` are told apart; a step-up that reaches the lockout of the key path ends the session. `RestSecondFactorTokens` is the interim token of a two-factor sign-in (`401` with `WWW-Authenticate: StepUp method="MFA"`, two minutes, single use, five failed factors, `SecondFactorFailedAfterPassword` audited). `RestAuthenticationAssurance` is the tenant-checking assurance lookup of a REST application (decision S5a-D2): `RestAuthorizationFilter` hands it the request, so `requireFreshProof` policies see the proofs of a bearer session; `rekey(store, from, to)` moves them when a refresh changes the session id. |
| `VersionBumpingRoleAssignmentStore`, `RoleAssignmentChangeListener`; `SecurityKeyRequirementTracker`, `RoleWithholdingService`, `WithholdingAuthorizationService` | `jCustos-core/.../authorization/api/roles`, `.../credential/webauthn/requirement` | 00.86.00 (S5c, experimental). Every role change raises the subject's security version, so a role grant ends the subject's sessions; a newly assigned role with a security-key requirement records the enrolment deadline (7 days) and audits `SecurityKeyRequirementAdded`; the role stays withheld from the session (`withheldRoles`, `SecurityKeyRequirementUnmet`) until the account holds the keys the rule demands and the session proved one; `WithholdingAuthorizationService` decides this anew at each lookup and honours the `RoleHierarchy`, so a role implying a requiring one is withheld with it. Fail closed throughout. |
| `TotpSecretCipher`, `AesGcmTotpSecretCipher`, `TotpCredentialStore` (+ `InMemoryTotpCredentialStore`), `TotpCredentialRecord` | `jCustos-core/.../authentication/totp` | 00.86.00 (T2, experimental). TOTP secrets stored only sealed with AES-256-GCM, bound to tenant, account and enrolment, so a record copied to another account does not open; keys from a key directory under the pepper rules or from the environment (decision TOTP-3 a), with rotation. The store keeps one credential per account and stores the last accepted step by compare-and-set, so of two concurrent checks of the same code exactly one wins. Persistent: `EclipseStoreJCustosStorage.totpCredentialStore()`; contract: `TotpCredentialStoreContract` in `jCustos-persistence-testkit`. |
| `TotpEnrolmentService`, `TotpVerificationService`, `TotpAdministration`, `TotpEligibility` | `jCustos-core/.../authentication/totp/service` | 00.86.00 (T3, experimental). TOTP as second factor beside security keys (decision TOTP-1 a): enrolment with a fresh proof, a sealed pending enrolment (single-use token `totp-enrolment`) and an `otpauth` URI, activated by the first code; sign-in and step-up on the sign-in path `TOTP` with its own failure limit, replays counted and audited; holder removal; administrative reset with the four-eyes rule and `Cause.TOTP_RESET`. A role with a hardware requirement is never offered TOTP. The password alone starts an enrolment only for an account without any second factor (`OtherSecondFactors`; default `assumed()` - fail closed, so configure `securityKeys(...).or(recoveryCodes(...))` or `none()`). Holder removal and replacement revoke sessions and tokens only with `withChangeListener(RevokingCredentialChangeListener…)`; the default listener does nothing, a failing one makes the removal answer `Unavailable`. The administrative reset requires the listener since 00.87.00 (SC009): without one it is refused as `Unavailable`; a failed revocation or assurance removal reports `Unavailable`; the reset removes the step-up assurances of the account. |
| `EmergencyAccessStore` (+ `InMemoryEmergencyAccessStore`, `FileEmergencyAccessStore`), `EmergencyPukFormat`, `EmergencyPukHasher`, `EmergencyAttemptLimit`; `EmergencyKeyRevocation`, `EnrolmentLinkRedemption.withEmergencyRevocation`; `EmergencyAccessService`, `JCustosAdminCli`, `PukOutput`, `EmergencyAccessBackendFactory` | `jCustos-core/.../credential/webauthn/emergency`, `.../credential/webauthn/enrolment`; `jCustos-admin-cli/.../admin/emergency`, `.../admin/cli` | 00.86.00 (S12, experimental). Emergency access for the last administrator (decision WebAuthn-7 a): host access plus the PUK (155 bits and a check symbol, stored only as a KDF hash labelled `CredentialType.EMERGENCY_PUK`, single use, replaced by compare-and-set) give a single-use enrolment link of 30 minutes for exactly one account with the administration permission and a hardware requirement; three attempts per hour and host, 24 hours lockout after five wrong PUKs, counters in the owner-only file store shared with the application. Redeeming the link revokes every key, session and token; since 00.87.00 (SC040) it also retires the open recovery codes and removes the step-up assurances of the account (`withStepUp`, `withRecoveryCodes` / `withoutRecoveryCodes`, required for emergency links); the role waits for two new keys. `EmergencyAccessIssued`, `EmergencyAccessRejected` and `EmergencyAccessRedeemed` at level Alarm plus the application's `EmergencyAlarm`. The PUK is read from the terminal, never from the command line, and shown once after the `BootstrapTokenOutput` pattern. |
| `RefreshTokenStore`, `RefreshTokenRecord`, `TokenService` | `jCustos-core/.../authentication` | Phase 2d + 7b. Rotating refresh tokens with replay defense via `markReplaced`; access tokens are returned to the caller without server-side persistence. Emits `TokenRotated`. 00.84.00 (JS-SEC-071, JS-SEC-129): rotation claims the old token and stores its successor in one atomic `RefreshTokenStore.rotate(...)`; a replayed token revokes its family and is audited, and a revocation during the rotation is no longer lost. 00.84.30 (SB08, CWE-613, CWE-285): **without a sign-in gate the service does not check the account** - a disabled, locked or compromised account keeps rotating, and every rotation sets a new expiry. Configure `withSignInGate(new CredentialStatusSignInGate(credentialStore))` (refused: `issue` throws `authentication/account-inactive`, `rotate` revokes the subject's tokens and audits `CredentialVerificationFailed(REFRESH_TOKEN_ACCOUNT_INACTIVE)`; a gate that cannot decide - `SubjectSignInGate.judge` reports a failure, for example because the credential store is down - refuses the rotation without revoking or auditing anything, and `issue` throws `authentication/sign-in-gate-unavailable` (RF04)), or check the account in the refresh handler; the DX bootstrap reports a gate-less service as `dx/refresh-tokens-without-account-check`. `CredentialLifecycleService` and `MassCredentialStatusChange` revoke the tokens at the status change with `withCredentialChangeListener(RevokingCredentialChangeListener...)`; without the listener a status change revokes nothing (SB20). With `withResetTokenStore(...)` they also retire the account's open reset links after `DISABLED` and `COMPROMISED`, so a link requested before the lock-out cannot be redeemed once the account is re-enabled; a link that `PasswordResetService.issue` stores while the status is being changed is retired by the reset service itself, which reads the status again after the save and refuses the request (RF05, CWE-367). Incident steps, including the second factors, API keys and grants: `docs/security/credentials/playbooks/account-takeover.md` (step 3a, SC169). 00.84.30 (SB09, CWE-613, CWE-754): the family revocation after a replay or a logout with a rotated token no longer stops silently after 10 000 links - a chain that cannot be walked to its end (longer than that bound, cyclic, or with a missing successor) revokes **every refresh token of the subject** with the "invalid before" mark, logs `authentication/refresh-token-family-walk-incomplete` and audits `CredentialVerificationFailed(REFRESH_TOKEN_FAMILY_WALK_INCOMPLETE)`; the subject's other devices are then signed out as well. 00.84.30 (SB05, CWE-770): `InMemoryRefreshTokenStore` is bounded - `CapacityBound.DEFAULT_MAX_ENTRIES` (100 000 records) by default, `new InMemoryRefreshTokenStore(maxEntries)` for another bound; at the bound expired records go first and then the record stored first, and every new record also sheds up to eight expired ones, so one token refreshed in a loop no longer exhausts the heap. It warns with `authentication/refresh-token-store-capacity` and, when a rotated token that has not expired is dropped (a replay of it is then refused as unknown), with `authentication/refresh-token-replay-anchor-evicted`. A custom store without its own bound needs a scheduled `TokenService.purgeExpired()`. |

### Account lifecycle + notifications

| Type | Module / package | Purpose |
|---|---|---|
| `PasswordResetTokenRecord`, `PasswordResetService` | `jCustos-core/.../accountlifecycle` | Phase 2c + 7a. Single-use hash-only reset tokens; tenant-scoped `request` / `validate` / `consume`. 00.86.00 (ER07-B): the service runs on the single-use token core (`SingleUseTokenStore`, e.g. `InMemorySingleUseTokenStore`), audits refusals as `PasswordResetRejected` and is deprecated in favour of `credential.reset.PasswordResetService` (no removal scheduled). The successor knows no tenant (one tenant per instance, see `TenantId` below, SC181): a multi-tenant application runs it once per tenant with its own stores, or keeps this tenant-bound service until the successor takes a tenant. The earlier `PasswordResetTokenStore` and its constructors were removed in 00.86.00 (RF08-D3). |
| `EmailVerificationTokenRecord`, `EmailVerificationService` | `jCustos-core/.../accountlifecycle` | Phase 2c + 7a. Same lifecycle as password reset, carries the verified email on the record. 00.86.00 (ER07-B): runs on the single-use token core with `EmailVerificationToken` records and audits refusals as `EmailVerificationRejected`. 00.87.00 (SC039, CWE-863): a link confirms the address it was issued for, not the account's current one - consume with `consume(token, (subject, address) -> …)`, which refuses a link for an address that is no longer current (`ADDRESS_CHANGED`, the link stays open), and call `revokeAll(subject)` on every address change; `consume(String)` is deprecated. The earlier `EmailVerificationTokenStore` and its constructors were removed in 00.86.00 (RF08-D3). |
| `JCustosNotificationSender` + `LoggingNotificationSender`, `JCustosNotification` + `Kind` enum | `jCustos-core/.../accountlifecycle` | Phase 7a. Notification dispatcher — apps plug in mail / SMS / log transport. Default sender logs `NOTIFY type=…` lines. |
| `BootstrapStateStore` + `StoreBackedBootstrapStateService` | `jCustos-core/.../bootstrap` | Phase 2b + 4b. Tenant-scoped "is the system bootstrapped?" state with idempotent `markCompleted`. Since 00.87.00 (ER38) both bootstrap-state services implement `BootstrapStateTracker`, which `BootstrapStartup` and `InitialAdminBootstrapService` accept; the latter records the completion once the first administrator exists. `BootstrapStateService` built with a `BootstrapStateStore` keeps the set-up closed after a recorded completion even when no administrator is left; `reset()` is audited as `BootstrapStateReset`. The persistence demos (`demo-jcustos-*-persistence`, `demo-jcustos-*-hardening`) and the `BootstrapWiring` templates of the persistence skills build it with `EclipseStoreJCustosStorage.bootstrapStateStore()`; the in-memory demos keep the two-argument constructor, which writes no record. Start an installation set up before 00.87.00 through `BootstrapStateService`: `StoreBackedBootstrapStateService.hasAdministrator()` reports the record, not the accounts, so `BootstrapStartup` cannot add the missing record through it. |

### Authorization model + role hierarchy

| Type | Module / package | Purpose |
|---|---|---|
| `RoleAssignmentStore`, `RoleAssignmentKey`, `StoreBackedRoleAuthorizationService<U>` | `jCustos-core/.../authorization/api/roles` | Phase 2b + 4b. Persistent role assignments + generic `AuthorizationService<U>` reading from the store. Since 00.85.00 (SB69) a tenant resolver returning `null` yields no roles instead of the `DEFAULT` assignments; the `roles/tenant-unresolved` WARN line is rate-limited to one per minute and names the occurrences not logged in between (RF03, CWE-779). |
| `RoleHierarchy` + `StaticRoleHierarchy`, `NoopRoleHierarchy` | `jCustos-core/.../authorization/api/roles` | Role-inheritance SPI; honoured by `RequiresRoleEvaluator` and `RolePermissionResolver`. |
| `ActionAuthorizationService<U>`, `ActionPermission`, `StaticActionAuthorizationService` | `jCustos-core/.../action` | Stable SPI for `isAllowed`/`requireAllowed` action checks with `ACTION_DENIED` audit on denial. |
| `StaticRolePermissionMapping`, `RolePermissionResolver` | `…/api/permissions` | Immutable role → permissions map with a builder; hierarchy-aware permission merge. |
| `SecuredOperationDescriptor`, `SecuredOperationRegistry`, `OperationVisibilityService` | `…/api/operations` | Generic operation discovery with subject-aware filtering. |

### Rate limiting

| Type | Module / package | Purpose |
|---|---|---|
| `RateLimitStore`, `RateLimitKey` | `jCustos-core/.../ratelimiting` | Phase 2d. Event-based sliding-window persistence (records timestamps, the policy decides the window). 00.84.00 (JS-SEC-078, JS-SEC-118): `tryAdmit(key, at, since, limit)` checks and records in one step — atomically in the in-memory and the Eclipse-Store store, with events at the same instant counted separately. Both stores are bounded, evict the key used least recently and hold at most 10 000 events per key (`InMemoryRateLimitStore.DEFAULT_MAX_EVENTS_PER_KEY`), at which `tryAdmit` refuses. A third-party store should override `tryAdmit` atomically. 00.84.00 (JS-SEC-165): `Admission` reports `oldestInWindow`, and `blockedUntil(key)` / `block(key, until)` keep the blocks of an escalation — atomically in both shipped stores, across a restart in the Eclipse-Store store. 00.84.30 (SB10): a bucket belongs to one window, because `tryAdmit` drops the events before `since`; `purgeOlderThan(scopePrefix, cutoff)` purges the keys of one scope prefix only, and both shipped stores log `ratelimit/bucket-shared-by-windows` once per bucket when a narrower window meets a bucket a wider one used (tenant and a SHA-256 fingerprint of the scope, never the scope). A third-party store that runs `RateLimitStoreContract` and inherits the SPI default of `purgeOlderThan(String, Instant)` overrides it, or overrides `purgesByScopePrefix()` to return `false`. 00.85.00 (SB89): the default of `RateLimitStoreContract.newBoundedStore(int)` no longer skips the capacity test silently but fails it with a message that asks the binding to declare its bound; an unbounded store returns `Optional.empty()`. `LoginAttemptStoreContract` and `SessionStoreContract` have the same hook, and `AtomicLoginAttemptStoreContract` checks that a live lockout survives a spray of new keys at the bound while unlocked counters make room for every new key. |
| `RateLimitPolicy` + `InMemoryRateLimitPolicy`, sealed `RateLimitDecision` | `jCustos-core/.../ratelimiting` | Phase 7c. Pluggable per-scope rate-limit policy (separate from `LoginAttemptPolicy`). Sliding-window default that admits exactly `limit` requests per window, also under concurrent calls. 00.84.00 (JS-SEC-165): `Throttled.retryAfter` is the time until the oldest event leaves the window — a request at `now + retryAfter` is admitted — instead of the whole window. 00.84.30 (SB10, CWE-799): the policy keeps its buckets under a namespace of its own (`storeKey(key)`, `#p:20/PT1M|ip:…`, or `#p:id:<id>|` with `withPolicyId(id)`), so a burst limit and a long-term limit on one store and one key no longer cancel each other out; scopes starting with `#p:` or `#throttled:` are refused, with and without an escalation, and audit events keep the caller's scope. Code that reads the store directly passes `policy.storeKey(key)`; existing buckets are not found after the update, so limits and blocks start afresh once. |
| `RateLimitEscalation` | `jCustos-core/.../ratelimiting` | 00.84.00 (JS-SEC-165), opt-in. `new RateLimitEscalation(throttleThreshold, escalationWindow, blockDuration)` makes `InMemoryRateLimitPolicy` block a key that was throttled `throttleThreshold` times within `escalationWindow`; while the block lasts the policy answers `Blocked`, records nothing and audits its refusals as `RateLimitExceeded` at most once a second, with their number in `eventsInWindow`. Code that tests `instanceof Throttled` alone lets a `Blocked` decision through. |
| `RestRateLimit`, `RestThrottleResponses` | `jCustos-rest` | 00.84.00. `RestRateLimit.respond(decision, response)` writes nothing for `Allowed` and answers `Throttled` and `Blocked` alike with `429` and a `Retry-After` in whole seconds, rounded up (`RestThrottleResponses`): `if (RestRateLimit.respond(policy.tryAcquire(key), response)) return;`. There is no REST filter for rate limits; `.rateLimit(...)` on the DX bootstraps stays recorded, not wired. |

### Vaadin adapter

| Type | Module / package | Purpose |
|---|---|---|
| `LoginView`, `LoginListener<U>`, `AuthorizationListener`, `SessionLifetimeListener`, `VaadinLogoutService` | `jCustos-vaadin` | Annotation-driven view protection + Vaadin session/lifecycle integration. `LoginView.captureJCustosVersionSnapshot()` automatically records the Phase-4c snapshot when `JCustosVersionStore` and `SubjectIdResolver` are wired. 00.84.00: `LoginView` runs the protocol of the registered `LoginAttemptPolicy` around `checkCredentials()` (JS-SEC-124); `SessionLifetimeListener` checks lifetime and revocation on every client message under the session lock (JS-SEC-155, JS-SEC-131). 00.84.30 (SB63): an expiry, revocation or security-version drift found on navigation closes the Vaadin session and invalidates the HTTP session as well, so the other tabs of the session do not live on as anonymous ones; `VaadinLogoutService` with `closeVaadinSessionOnLogout == false` closes the other UIs of the session (`VaadinLogoutGateway.closeOtherUis`). |
| `LoginSessionRotation`, `VaadinSessionRevocation` | `jCustos-vaadin` | 00.84.00. `LoginSessionRotation.afterLogin(...)` is the shared post-login sequence (session id rotation, `SessionPolicy.onLogin`, rotation audit, `onSessionRotated`, version snapshot) of `LoginView` and the OAuth2 callback view (JS-SEC-146). 00.84.30 (SB65, CWE-384): after the id changed it closes and removes every other UI of the session and disconnects the push connections, because a WebSocket opened under a planted pre-login id stays bound to the session object that `changeSessionId()` keeps; a UI that cannot be removed fails the rotation (the callers end the session), and a removal is audited as `SessionInvalidated(PreLoginUisDetached)`, counted in `Outcome.detachedUis()`. The old id is recorded as retired: `RetiredSessionIdGuard` (registered through `META-INF/services`) refuses with `403` a `v-r=init` or eager page load that still presents it - a request that resolved the session before the rotation and waited for the lock of the login - holding the session lock from its check to the end of the request, and the push connection of the login's UI, and of every later UI of the session, refuses a handshake made under the retired id. Other tabs of the session reload after a login. `VaadinSessionRevocation.revoke` / `terminate` end a live session at once; with a registered `SessionStore` a record that is `REVOKED`, or that was seen and then removed, ends the session on its next request (JS-SEC-131). |
| `VaadinJCustosVersionContext`, `JCustosVersionEnforcerListener` | `jCustos-vaadin/session/vaadin` | Phase 4c. Per-VaadinSession snapshot carrier + `@ListenerPriority(Integer.MAX_VALUE)` BeforeEnterListener that reroutes drifted sessions to the configured login view. 00.84.00 (JS-SEC-082, JS-SEC-155): the listener also enforces drift on every client message; wire it with `register(ServiceInitEvent)`. |
| `ObservableJCustosVersionStore`, `VaadinJCustosVersionChangeBridge`, `SecuredBindingRegistry` | `jCustos-core/session`, `jCustos-vaadin` | 00.84.00 (R8, JS-SEC-167), opt-in. A version store wrapped in `ObservableJCustosVersionStore` reports every change; the bridge then ends an open session whose subject's version changed without waiting for its next request (with `@Push` the browser leaves for the login view without a click), and refreshes the secured components of a session that did not drift. `SecuredVisibility.refreshAll(UI)` re-evaluates every secured binding of a UI. The decorator is node-local. |
| `VaadinJCustosStarter`, `SecuredUi`, `JCustosErrorHandler` | `jCustos-vaadin-starter` | 00.84.00 (JS-SEC-168, JS-SEC-067). `productionDefaults()` and `strictDefaults()` also set `.denyByDefault(true)` and, when unambiguous, the login route. `VaadinJCustosStarter.serviceInit(event, LoginView.class)` installs the version check, the version-change bridge, the error handler and the OIDC session-registry cleanup in one call. `SecuredUi.action(component, onClick)` checks the requirement again when the click arrives and audits a refused click as `ActionDenied`. `JCustosErrorHandler` shows the user a reference and keeps the stack trace in the log under it. |
| `SecuredButton`, `SecuredRouterLink`, `SecuredMenuItem`, `SecuredVisibility`, `SecuredVisibilityMode`, `SessionManagementView` | `jCustos-vaadin/components` | Phase 8a/8b. Permission-aware UI components (HIDE vs DISABLE on denial) and a reusable session-management Composite. 00.84.00: without a bound subject every requirement is denied, an empty role or permission list is rejected (JS-SEC-135), a denied component without `HasEnabled` is really hidden (JS-SEC-153), and `SessionManagementView` with `VaadinSessionRevocation::revoke` ends a session at the click and shows `SessionRef` references instead of session ids (JS-SEC-131). 00.84.30: a component denied in HIDE mode is disabled as well as hidden, so `Tabs`/`TabSheet` refuse a client-side selection of a denied `Tab` (SB64); bind the tab's content with the same requirement too. |

### REST adapter

| Type | Module / package | Purpose |
|---|---|---|
| `RestHeaders`, `BearerTokenExtractor` | `jCustos-rest` | Case-insensitive header lookup and Bearer-token parsing. 00.84.00 (JS-SEC-113): no token when `Authorization` arrives twice. |
| `RestHeaderLines` | `jCustos-rest` | 00.84.00 (JS-SEC-113). For adapters: `joined(...)` builds `RestRequest.headers()` with repeated list headers joined by `", "`, `rejectDuplicates(...)` answers a repeated `Authorization`, `X-Api-Key` or `Cookie` header with `400`; `RestRequest.headerValues(...)` exposes every line. |
| `RestAuthenticationFilter`, `RestAuthorizationFilter` | `jCustos-rest` | 401/403 filters; both consult `SessionPolicy.evaluate(...)` when subject-resolved metadata is available. Every 401 goes through the decision mapper with `WWW-Authenticate: Bearer` and an audit event (JS-SEC-086). The authorization filter takes the handler class in an overload of `authorizeAndHandle` (JS-SEC-114). |
| `RestDecisionContext` | `jCustos-rest` | Holds the decision mapper the bootstrap published. 00.84.00: `mapperOrDefault()` is public — the seam for refusals a handler writes itself. |
| `RestSessionRevocation` | `jCustos-rest` | 00.84.00 (JS-SEC-131). With a `SessionStore` registered (`.sessions(s -> s.storeBacked(...))` or `useSessionStore(...)`) and a resolver implementing `RestSubjectResolver.resolveSessionId`, all three filters refuse a session whose record is `REVOKED`, or was seen and then removed, with a 401 and a `SessionInvalidated(Revoked)` event. Record sessions under `SessionRef.of(token)`, never under the token; for several nodes switch on `requireRecord(true)`. Since 00.87.00 (SC084) `onStoreFailure(StoreFailurePolicy)` decides what a failing store means: `PROCEED` (default mode) skips the check, `REFUSE` (implied by `requireRecord(true)`) answers 401 with `SessionInvalidated(StoreUnavailable)`. |
| `RestOriginGuard` | `jCustos-rest` | 00.84.00 (JS-SEC-163, CWE-352), opt-in. Refuses a state-changing request that a browser sends for a foreign origin (`Sec-Fetch-Site`, then `Origin` against `Host` or an allowlist) with `403` and an `AccessDenied` (`csrf:origin-mismatch`). Needed only where a REST session rides on a cookie; install with `RestSecurity.bootstrap().originGuard(RestOriginGuard.sameOrigin())` and run `RestOriginGuard.installed()` first in the router. See [`csrf.md`](docs/security/csrf.md). |
| `RestAuditCorrelation` | `jCustos-rest` | 00.84.00 (JS-SEC-066). `run(request, action)` / `call(request, supplier)` open the correlation scope of a request; the three REST filters decide inside it, and an application's own login handler or router wraps its dispatch the same way. |
| `BodyRestRequest` | `jCustos-rest` | Body-capable `RestRequest`. |
| `BootstrapRestStatusMapper` | `jCustos-rest` | `InitialAdminCreationResult` → HTTP status code + stable error code. |
| `RestJCustosVersionContext`, `RestJCustosVersionFilter` | `jCustos-rest` | Phase 4c. Drift filter that returns `401 + WWW-Authenticate: SessionStale` (RFC 7235) on a stale session. 00.84.00: runs the revocation check first (JS-SEC-131) and records `sessionReference(sessionId)`, never the bearer token, in `SessionStale` (JS-SEC-117). |
| `OpenApiJCustosMetadataGenerator`, `JCustosRequirement`, `HandlerJCustosMetadata`, `OperationSecurity` | `jCustos-rest/openapi` | Phase 8d. Extracts the five framework `@Requires…`-annotations from a handler class as a JSON-free structured tree apps merge into their own OpenAPI builder. 00.87.00 (SL205, CWE-1068): build the `security` section from `operations()` - per operation the one rule `RestAuthorizationFilter` applies (a method restriction replaces the class restriction, `@PublicRoute` opens a method, inherited and overriding methods count, two restrictions are `INVALID`); `classLevel()` and `methods()` only list the annotations as written. |

### Bootstrap

| Type | Module / package | Purpose |
|---|---|---|
| `BootstrapConfigurationLoader`, `BootstrapStatus` | `jCustos-core/.../bootstrap` | Centralised sysprop+env+default loading with TTL parsing; leak-safe status snapshot. |
| `AdministratorAccountStore`, `BootstrapTokenStore`, `BootstrapTokenOutput`, `InitialAdminBootstrapService` | `jCustos-core/.../bootstrap` | First-run admin creation flow; modes `PERSISTENT_FILE` / `TRANSIENT_CONSOLE` / `DISABLED`. 00.84.00 (JS-SEC-130): `FileBootstrapTokenStore` adopts only a token file it can have written itself (on POSIX owned by the process user, no access for group or others) and otherwise generates a fresh token. 00.87.00: the token directory must be private to the process user as well - otherwise no token is read or written there (SL004); a start without an open set-up removes a token that is still stored (SL002); build the service from the `BootstrapConfiguration`, the five-argument constructor ignores `security.bootstrap.token.ttl` and is deprecated (SL005); the set-up audit carries the client address and covers rejections after a valid token as `BootstrapSetupRejected` (SL001). |

### Multi-tenancy

| Type | Module / package | Purpose |
|---|---|---|
| `TenantId`, `ResourceRef`, `ResourceAccessContext` | `jCustos-core/.../authorization/api/tenant` + `…/policy/resource` | Phase 1. Adapter-neutral tenant scope (`TenantId.DEFAULT` for single-tenant) + tenant-aware resource references. The tenant is part of the key of `AuditEventStore`, `SessionStore` (tenant in the `SessionRecord`, `findBySubject(TenantId, SubjectId)`), `LoginAttemptStore`, `RoleAssignmentStore` (`RoleAssignmentKey`), `BootstrapStateStore`, `RememberMeTokenStore`, `ApiKeyStore`, `RefreshTokenStore`, `RateLimitStore` (`RateLimitKey`), `JCustosVersionStore` (`JCustosVersionKey`), `SingleUseTokenStore` (`TokenOwner`), `TotpCredentialStore`, `WebAuthnCredentialStore` and `SecurityKeyAccountStateStore`; `AuthenticationAssuranceStore` is keyed by the random session id. The `StoreBacked*` services of Phase 4b, `accountlifecycle.PasswordResetService` and `EmailVerificationService` are bound to one `TenantId` each. The credential layer - `CredentialStore`, `PasswordHistoryStore`, `ResetTokenStore`, `credential.reset.PasswordResetService`, `PasswordChangeService`, `CredentialLifecycleService` and `MassCredentialStatusChange` - is keyed by user name and serves one tenant per instance (V00.87.00, SC181, decision SC181-D1). A multi-tenant application either keeps a separate credential layer per tenant (including a separate `EclipseStoreJCustosStorage`, since every `resetTokenStore()` of one storage shares one table) or qualifies the user name with the tenant before it reaches the credential layer. `InMemoryLoginAttemptPolicy` keeps one set of counters for all tenants, as its Javadoc says, and `AdministratorAccountStore` is single-tenant. Since 00.84.30 (SB16) the tenant of a `ResourceRef` counts as a claim: a `ResourceResolver` that implements `tenantOf(resource)` makes the stored tenant authoritative for `JCustosPolicies.sameTenant(..)` and for every resolution through the registry, which receives the full reference (`resolve(ResourceRef)`); `TenantEvidence.STORED_REQUIRED` denies whenever the stored tenant is unknown. Since 00.85.00 (SB69) the identifier `default` is reserved for `TenantId.DEFAULT`: `TenantId.ofExternal(..)` refuses it for identifiers from requests, claims or registrations, and `sameTenant(..)` treats `DEFAULT` as an unknown tenant and denies; single-tenant applications register `sameTenantAllowingDefault(..)`. Since 00.87.00 (SC010, CWE-863, CWE-636) `@RequiresPolicy` and `JCustosEnforcer.requirePolicy(.., ResourceRef)` refuse a reference whose tenant contradicts the stored one (`resource-tenant-mismatch`) or which the registered resolver does not know or fails on (`resource-not-found`) before the policy runs - a `denyIf(..)` rule over resource attributes no longer lets such a reference pass; the reference is resolved once per decision (`ResourceResolution`, `PolicyContext.resourceResolution()`), and policies evaluated outside `@RequiresPolicy` add `PolicyBuilder.denyIfUnresolved()`. |

## Stable vs. Experimental API

Anything **not** marked `@ExperimentalJCustosApi` is covered by the
project's SemVer commitments: interfaces grow only through `default`
methods, records and enums only additively, annotations only through
elements with defaults.

**Stable** includes role-based access, the REST adapter contracts,
`JCustosSubject`, `AccessContext`, `AuthorizationDecision` and the
scanner; the DX bootstrap surface (V00.73); the JWT, OAuth2 and OIDC
contracts plus their mature implementations (V00.79, extended V00.83);
and the token-propagation surface (V00.83) — `@PropagateToken`,
`TokenCredential`, `TokenCredentialStore`, `OutboundTokenStrategy`,
`PropagatingProxy` and the token-exchange strategies.

**Experimental** means one of two things, and the difference matters:

- *Still soaking* — expected to stabilise after three minor releases and
  a real integration. Currently the V00.79.20 hardening group (mutual
  TLS, PAR, JAR, JWE), the DPoP types, the back-channel-logout receiver,
  the V00.75 event surface, the V00.70 persistence-store SPIs and
  `Store*`-backed services, and the V00.80 operations modules.
- *A design position* — the permission-based access API is marked not
  because it is new but because role-based access is the recommended
  path for production. Its marker text says so.

Promotion only removes an annotation and never changes behaviour, so it
cannot break a compiling caller. Each release notes what was promoted
and what was deliberately kept; see `RELEASE-NOTES-00.83.00.md`.

## Project-Specific Permissions Live in Applications

Library modules contain no concrete business permissions. Examples like
`document:read` belong in `demo-rest`. Real applications define their own
catalog (e.g. `shortlink:create`, `audit:read`) inside the consuming project.

See [`docs/security-modules.md`](docs/v00.50.00/security-modules.md) for the full
extension model.

## First-run bootstrap

Both demos ship without any administrator account. The first administrator
is created via a one-time **bootstrap token** in either `PERSISTENT_FILE`
or `TRANSIENT_CONSOLE` mode. The same library powers the REST endpoint,
the CLI `init-admin` command, and the Vaadin `/setup` view. Token values
are never written to logs, never echoed in responses, and the mechanism
turns itself off once an administrator exists.

Configurable via system properties (preferred) or environment variables —
both read centrally by `BootstrapConfigurationLoader`:

| System property | Environment variable | Default (demos) |
|---|---|---|
| `security.bootstrap.mode` | `SECURITY_BOOTSTRAP_MODE` | `TRANSIENT_CONSOLE` |
| `security.bootstrap.token.file` | `SECURITY_BOOTSTRAP_TOKEN_FILE` | `./data/bootstrap.token` |
| `security.bootstrap.token.ttl` | `SECURITY_BOOTSTRAP_TOKEN_TTL` | `PT24H` |

See [`docs/bootstrap.md`](docs/v00.50.00/bootstrap.md) for modes, endpoints, and the
operator workflow.

## Deployment guides

- [Behind a reverse proxy](docs/security/deployment/reverse-proxy.md) — how
  the client address survives the proxy hop, and what not to combine.
- [Embedded Jetty 12 behind a reverse proxy](docs/security/deployment/reverse-proxy-embedded-jetty.md)
  — the checklist for the common production set-up: connector on loopback,
  session-cookie attributes, no server banner, `@ClientCallable` methods,
  `X-Request-ID` for audit correlation, the address limit of the login
  throttle and the origin guard.
- [Several nodes](docs/security/deployment/cluster.md) — jCustos ships no
  cluster store; this guide names the stores every node must share, the
  building blocks that stay per node, and what a store for several nodes
  has to guarantee.
- [Security keys, TOTP and emergency access](docs/operations/second-factors.md)
  (since 00.86.00) — RP ID and origins, the start-up findings, the keys
  that seal the TOTP secrets, the emergency PUK, session affinity on
  several nodes, backups and the points of no return of the storage.
- [Backup and restore](docs/operations/backup-and-restore.md) — online
  and offline backups of the Eclipse-Store storages and what a restore
  takes back.
- [Cross-site request forgery](docs/security/csrf.md) — which surfaces are
  exposed, why bearer tokens and Vaadin need nothing, and when to install
  `RestOriginGuard`.
- [Release verification](docs/security/release-verification.md) — how to
  verify signature, checksum and SBOM of a release.

Never start a production instance with `-Djcustos.dev=true`; what the
flag allows is described under *Tests* above.

## Roadmap

**V00.70.00 is feature-complete** — all eight phases of
`Konzept-V00.70.00.md` are merged. See
[`RELEASE-NOTES-00.70.00.md`](RELEASE-NOTES-00.70.00.md) for the
full inventory + migration notes; the phase summary:

1. Tenant + resource model (`TenantId`, `ResourceRef`, `ResourceAccessContext`).
2. Persistence-store SPIs — 11 hash-only / single-use stores in `jCustos-core`.
3. Contract testkit + Eclipse-Store reference impls in their own modules.
4. Store-backed services (`StoreBacked*`) + `JCustosVersion` drift detection end-to-end in Vaadin + REST + standalone, with automatic snapshot capture in `LoginView`.
5. Policy API + method-security annotation processor.
6. Authorization ergonomy — `RoleHierarchy`, `@RequiresAnyPermission`, `@RequiresAllPermissions`, hierarchy-aware permission merge.
7. Account lifecycle (`PasswordResetService`, `EmailVerificationService`), API-key & rotating refresh-token services, sliding-window `RateLimitPolicy`.
8. `SecuredButton` / `SecuredRouterLink` / `SecuredMenuItem`, `SessionManagementView`, `OpenApiJCustosMetadataGenerator`.

`Konzept-V00.75.00.md` and `Konzept-V00.80.00.md` outline the next
layers. Demo glue for the new V00.70 building blocks (V00.70-style
session management, API-key parallel-to-Bearer in
`demo-vaadin-rest-client`, the reset-flow demo via
`LoggingNotificationSender`) plus PIT re-runs for
`jCustos-processor` and `jCustos-persistence-eclipsestore` are
the planned 00.71 follow-ups.

### V00.71.00 – Phase 1a–3 on `develop`

`Konzept-V00.71.00.md` introduces a fully new credential-security
stack under `eu.jsentinel.jcustos.credential.password.*`.
Prompts 001–025 are landed on `develop`; see
`Implementierungsplan-V00.71.00.md` §20 for the per-prompt status
table and `docs/v00.71.00/prompts/README.md` for the prompt
inventory.

Headlines:

- **Phase 1a** – JDK-only PBKDF2-HMAC-SHA-256 core with a self-describing
  `$pwh$v=1$…` envelope, sealed `CredentialVerificationResult` /
  `RehashDecision` / `ProviderVerificationResult` types, generic
  perimeter failures backed by differentiated audit classifications,
  dummy verification + concurrency-bounded `KdfExecutionLimiter`,
  bootstrap and demo-rest wired through the new
  `PasswordHashingService`.
- **Phase 1b** – Optional `jCustos-crypto-bc` module adds Argon2id,
  bcrypt and scrypt providers (BouncyCastle, 1.86 since 00.84.00; no JCA
  mutation, per-algorithm parameter validators). The modern profile is opt-in
  and fails fast when requested without the module on the classpath.
- **Phase 2** – `SecretValue` (`AutoCloseable`), `PasswordInputPolicy`
  with Unicode normalisation, post-KDF HMAC-SHA-256 pepper with
  rotation (`PepperReference`, `PEPPER_KEY_ROTATED` rehash reason),
  policy-version / format-version rejection lists, operator-driven
  `Pbkdf2ParameterCalibrator` with reproducible persisted profiles
  (since 00.87.00, SC036, `CalibrationProfileStore` writes them owner-only
  through a random temporary file it writes through the channel that
  created it and an atomic move, refuses a symbolic link at the profile
  path or swapped in during the save (RF06), and loads only a regular file of the process
  user that group and others cannot write, at most 16 KiB, integer
  parameters only; check a loaded profile with
  `CalibrationProfile.requireWithin(minimum, maximum)`),
  four new `AuditEvent` variants and a sink-failure-tolerant
  `CredentialAuditPublisher`. Until 00.84.20 nothing constructed the
  publisher, so `CredentialVerificationSucceeded`,
  `CredentialVerificationFailed` and `CredentialRehashed` were never
  written on the password path (SB19). Since 00.84.30 the DX bootstrap
  registers one over the audit service in effect - built by `.audit(...)`
  or registered through `META-INF/services` or
  `JCustosServiceResolver.setJCustosAuditService(...)`
  (`JCustosServiceResolver.findCredentialAuditPublisher()`, switched off
  with `.audit(a -> a.credentialEvents(false))`, which keeps a registered
  audit service), login code passes it to
  `ConstantCostCredentialCheck.verify(storedHash, password, pipeline,
  publisher, username, clientAddress)` and calls `publishRehash(...)`
  after a replaced hash, and `DefaultPasswordHashingService` logs
  system-side verification failures as
  `credential/verification-system-failure` - throttled, with the number
  suppressed in between (SC038) - and reports every outcome to
  an optional `CredentialVerificationObserver`.
- **Phase 3** – Persistence-neutral `CredentialStore` with
  compare-and-swap updates, eight-state `CredentialLifecycleService`
  with deterministic transitions, atomic `PasswordChangeService` with
  explicit re-authentication, selector/verifier `TokenDigestService`
  and single-use dual-CAS `PasswordResetService`.

The optional foreign-hash import (Epic T) stays deferred; the
experimental `PasswordHasher` / `Pbkdf2PasswordHasher` / `PasswordHash`
types remain in the tree only so the V00.70 callers
(`StoreBackedRememberMeService`, legacy `accountlifecycle` reset and
email-verification services) keep compiling. No compatibility shim
translates between the old `pbkdf2$…` and the new `$pwh$v=1$…`
envelope — that carve-out matches Konzept-V00.71.00 §1 and §7.

Phase 4 (abuse detection, context-aware policy, optional history,
operational metrics) and Phase 5 (HIBP opt-in, FIPS / supply-chain
docs, emergency playbooks, tenant policies, compliance traceability)
are still pending — prompts 026–035 in
`docs/v00.71.00/prompts/`.

## License

EUPL 1.2