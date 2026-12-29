# 5-Minute Setup — Standalone (CLI / desktop / batch)

V00.73 fluent bootstrap for the Standalone adapter.
`.audit(...)`, `.policies(...)`, `.roles(...)` and `.credentials(...)`
are real. `.sessions(...)` is recorded but the install path emits the
INFO code `standalone/sessions-not-applicable` — Standalone has no
session concept (`StandaloneLoginFlow` binds straight into the
thread-local `SubjectStore`).

```xml
<dependency>
  <groupId>eu.jsentinel</groupId>
  <artifactId>jCustos-standalone</artifactId>
  <version>${jcustos.version}</version>
</dependency>
<dependency>
  <groupId>eu.jsentinel</groupId>
  <artifactId>jCustos-dx-standalone</artifactId>
  <version>${jcustos.version}</version>
</dependency>
<dependency>
  <groupId>eu.jsentinel</groupId>
  <artifactId>jCustos-autoservice-annotations</artifactId>
  <version>${jcustos.version}</version>
</dependency>
```

```xml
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
```

```java
@JCustosAutoService(AuthenticationService.class)
public final class DemoAuthenticationService
    implements AuthenticationService<Credentials, User> { /* ... */ }

@JCustosAutoService(AuthorizationService.class)
public final class DemoAuthorizationService
    implements AuthorizationService<User> { /* ... */ }
```

```java
import eu.jsentinel.jcustos.dx.standalone.bootstrap.StandaloneSecurity;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;

var runtime = StandaloneSecurity.bootstrap()
    .mode(JCustosBootstrapMode.DEVELOPMENT)
    .audit(a -> a.logging().ringBuffer(128))
    .install();
System.out.println(runtime.log());
```

The default `SubjectStore` is `ThreadLocalSubjectStore`: every thread has
its own entry. Background workers are served by this default store
together with thread propagation:

```java
StandaloneSecurity.bootstrap()
    .threadPropagation(t -> t.inheritOnSubmit())
    .install();

Executor workers = StandaloneThreadPropagationContext.wrap(executor);
workers.execute(() -> { /* runs with the submitter's subject bound */ });
```

A task submitted from an anonymous thread runs anonymously, and a pooled
worker keeps no subject after a task, not even one the task bound itself
(since 00.87.00, SC017). A login run through `workers` to keep the UI
responsive therefore does not leave the user bound on the worker: take
the subject from `LoginResult.Success` and bind it on the UI thread.
A task submitted before a logout and run after it — still waiting in
the executor's queue — runs anonymously rather than as the logged-out
user, and the wrapper logs `standalone/thread-propagation-after-logout`
(since 00.87.00, RF10). This holds for the default
`ThreadLocalSubjectStore` only: with `ThreadLocalSubjectStore.perThreadLogout()`
or a custom thread-confined store, cancel or re-check queued work on a
logout yourself.

A custom store set with `.subjectStore(...)` that all threads share (one
entry per process) is meant only for applications with exactly one user
per process, and it must not be combined with `inheritOnSubmit()`.
Rebinding the subject on a worker would change the login state of every
thread: a logout made while the task ran would be undone, and a user who
logged in meanwhile would temporarily carry the earlier user's identity.
Since 00.84.30 (SB59) the wrapper therefore propagates only into a
thread-confined store (`SubjectStore#threadConfined()` returns `true`)
and runs tasks unchanged otherwise. The bootstrap reports the
combination as `standalone/thread-propagation-with-shared-store`
(ERROR in `STRICT` and `PRODUCTION`, so `STRICT` refuses to start;
WARNING otherwise). A custom store that keeps one entry per thread must
override `threadConfined()` to return `true`.

## Login outcomes (00.84.00)

`StandaloneLoginFlow.login(...)` has three results and one exception,
and a CLI has to handle all four:

```java
StandaloneLoginFlow.LoginResult<User> result;
try {
  result = loginFlow.login(new Credentials(username, password), username);
} catch (CredentialVerificationUnavailableException shed) {
  // JS-SEC-126: the KDF limiter shed the check - nothing was counted.
  out.println("Login temporarily unavailable. Try again later.");
  return null;
}
return switch (result) {
  case StandaloneLoginFlow.LoginResult.Success<User> s -> s.subject();
  case StandaloneLoginFlow.LoginResult.Rejected<User> r -> null;
  // Also the answer when the account was locked while the password was
  // being checked (JS-SEC-123): no subject is bound.
  case StandaloneLoginFlow.LoginResult.LockedOut<User> l -> null;
};
```

Login throttling is on without configuration (JS-SEC-124): the
resolver falls back to an `InMemoryLoginAttemptPolicy`. Hash passwords
through `JCustosServiceResolver.credentialHashingService()` — the
pipeline `.credentials(c -> c.hashing(...))` sets — and run
`verifyAgainstNothing` for an unknown name. `demo-jcustos-standalone`
and `demo-standalone` show the pattern.

## Method-level security and the wrapper index

Method-level security on a concrete class without an interface uses the
compile-time `<Type>Secured` wrapper (`@Secured` + `jCustos-processor`).
Since 00.84.00 the wrapper enforces every restriction annotation and
deny-by-default, and a restriction on a method it cannot override
(`final`, `static`, `private`, `protected`, package-private) is the
compile error `processing/unenforceable-security-annotation`
(JS-SEC-156). The source class itself runs every method without a check:
declare its constructors `protected` and instantiate only the wrapper,
whose constructors stay public. Since 00.87.00 (SL118) a public
constructor of a `@Secured` class is the warning
`processing/source-class-instantiable` (an error with
`-Ajcustos.secured.strictConstruction=true`). `protected` constructors
keep only code in other packages out: code in the same package and an
anonymous subclass (`new MemberDirectory() {}`) can still create the
unguarded class, unreported (RF11). Keep the `@Secured` class in a
package without other callers, or refuse other instances in its
constructor with `if (!(this instanceof MemberDirectorySecured)) throw
new IllegalStateException(...)`.
V00.73 completes the wrapper-index pipeline: `jCustos-processor` now
writes `META-INF/jcustos/generated-wrappers.idx` after each
compile (the V00.72 reader path was already in place). One line per
generated wrapper, format
`sourceFqn:generatedFqn:processor:proxyBuilderVer:method1,method2,...`.

`JCustosDiagnostics.inspect()` reports every generated wrapper visible
through that file. Running `./mvnw -pl :demo-standalone -am compile`
produces an entry for `MemberDirectorySecured`.

Since 00.84.30 (SB44) the index names the wrapper actually written
(`@ProxyName` included) and lists a class only once its wrapper has been
written; a wrapper name already taken in the compilation is the compile
error `processing/wrapper-not-written`. A loadable class is no longer taken
as proof of a guard: `inspect()` reports `processor/wrapper-not-generated`
for an indexed wrapper without the `@GeneratedByProxyBuilder` marker of
`jCustos-processor` for its source class, and
`processor/wrapper-missing-guarded-methods` for a guarded method the
wrapper does not declare (a stale wrapper of an earlier build).

Since 00.87.00 (SC021) the processor checks every written wrapper again in
each later round of the compilation. Lombok and similar processors insert
methods into a class while annotations are being processed: `@Getter`,
`@Setter` and `@Data` in the same round, `@lombok.experimental.Delegate` in
a later one. A public, overridable method the wrapper does not override is
the compile error `processing/method-added-after-wrapper` (or
`processing/method-not-wrapped` when it was present but left out), and the
class gets no row in the index. With Lombok, list it first:

```xml
<annotationProcessorPaths>
  <path>
    <groupId>org.projectlombok</groupId>
    <artifactId>lombok</artifactId>
    <version>${lombok.version}</version>
  </path>
  <path>
    <groupId>eu.jsentinel</groupId>
    <artifactId>jCustos-processor</artifactId>
    <version>${jcustos.version}</version>
  </path>
</annotationProcessorPaths>
```

`@Delegate` on a `@Secured` class fails in every order; write the delegating
methods out, or protect an interface through `SecuredProxy.wrap(...)`.

## STRICT mode

`mode(STRICT)` breaks on the three V00.72-to-V00.73 promotions and the
new V00.73 sub-builder validation codes (`audit/missing-service`,
`credentials/modern-without-bc`, …). Since 00.84.00 it also refuses to
boot without `.denyByDefault(true)` (`authorization/allow-by-omission`),
without an audit service (`audit/noop-fallback`) and without a
`LogoutService` (`logout/missing-service`); an `AuthenticationService`
or `AuthorizationService` registered through `META-INF/services` (as
`@JCustosAutoService` does) counts and is listed as `spi-registered`.
`.sessions(...)` on Standalone records INFO only and never blocks the
bootstrap.

A refused start leaves nothing behind (00.87.00, SL119). When `install()`
throws, the bootstrap puts back the services and flags of
`JCustosServiceResolver` it found - deny-by-default, login throttling,
audit, logout - together with the standalone propagation strategy and the
interactive-login configuration. A second, refused `STRICT` start in the
same process therefore leaves the first installation in force.
`.audit(a -> a.securityAuditService(NoopJCustosAuditService.INSTANCE))`
is reported as `audit/noop-service` (SL121, an ERROR in PRODUCTION and
STRICT).

## Programmatic health (V00.74.10)

For CLI boot banners and machine-readable status, use the V00.74.10
tooling methods on the `runtime` returned by `install()`:

```java
System.out.println(runtime.summary());
// → "OK | 8 services | 0 errors | 0 warnings | 2 INFO"

var health = runtime.healthCheck();
if (health.hasErrors()) {
  System.err.println("Refusing to start: " + runtime.toJson());
  System.exit(1);
}
```

`healthCheck()` classifies any `ERROR` finding as `FAILED`, any
`WARNING` (without errors) as `DEGRADED`, and `INFO`-only or empty as
`HEALTHY` — `INFO` findings intentionally do not degrade. The
`toJson()` encoder is internal — no Jackson, Gson or `org.json`
dependency lands on the standalone classpath. All four methods are
marked `@ExperimentalJCustosApi` until V00.76.

The report of `toJson()` names the security services and every bootstrap
finding, including the protections that are switched off (SL123,
CWE-497); write it to the operator's console or log, as above, not into
output that other users see. Where a status has to leave the process - a
status file, a status port for a supervisor - use `runtime.toStatusJson()`
(`{"status":"HEALTHY"}`, since 00.87.00).

## Persistence pair (V00.74.20)

When the CLI / desktop app needs Eclipse-Store persistence (audit log
+ sessions + application data), open a `JCustosStoragePair` once
and feed its framework half into the bootstrap:

```java
JCustosStoragePair pair = JCustosStorageFactory.openAt(Path.of("data"));
Runtime.getRuntime().addShutdownHook(new Thread(pair::close, "jcustos-pair-close"));

StandaloneSecurity.bootstrap()
    .audit(a    -> a.storeBacked(pair.framework().auditEventStore()))
    .sessions(s -> s.storeBacked(pair.framework().sessionStore()))
    .install();

// pair.app() is your domain-data EmbeddedStorageManager — use it via
// pair.app().root() / setRoot(…) / store(…).
```

The pair's two-phase `close()` shuts the app storage down first and
the framework storage second; the framework close-attempt always
runs so the directory locks (`.jcustos.lock`, since 00.84.30) are
released even if app shutdown throws. A second process on the same
directory fails at start-up with `persistence/storage-in-use` — run
one instance per storage directory.
