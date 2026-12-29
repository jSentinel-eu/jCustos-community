---
name: jcustos-standalone
description: Battle-tested integration of jCustos (V00.73+) into a CLI / desktop / plain-Java app — V00.73 fluent `StandaloneSecurity.bootstrap()` + `@JCustosAutoService`-registered `AuthenticationService` / `AuthorizationService` + opt-in development seed admin/admin + user/user (`-Djcustos.demo.insecure-seed-accounts=true`, `DEVELOPMENT` only) + `SecuredProxy.wrap(...)` for runtime enforcement (interface) OR `@Secured` annotation processor for compile-time enforcement (concrete class) + interactive CLI loop. Use PROACTIVELY when the user mentions standalone, CLI, desktop, plain Java, `ThreadLocalSubjectStore`, `StandaloneLoginFlow`, `SecuredProxy`, `@Secured` annotation processor, `JCustosEnforcer`, "secure my command-line app", "secure my desktop app", "annotation-driven enforcement on a regular Java class". Provides POM patch (`jCustos-standalone`, `jCustos-dx-standalone`, `jCustos-processor`), 9 templates (User, Credentials, UserDirectory, InMemoryUserDirectory, UserDirectoryProvider, AuthenticationService, AuthorizationService, SecuredService interface + impl, Main). The `SecuredService` interface carries `@RequiresPermission` annotations; `SecuredProxy.wrap(...)` produces a runtime proxy that consults the framework on every call. Does NOT cover the `@Secured` annotation processor for concrete classes (that's a 1-line opt-in: add `@Secured` to a class + wire `jCustos-processor` as `<annotationProcessorPath>` — the `Main` template shows the pattern). Does NOT cover persistence or hardening — those are the `jcustos-standalone-persistence` / `jcustos-standalone-hardening` skills.
metadata:
  jcustos-version: "00.87.00"
---

# jCustos ↦ Standalone (CLI / Desktop / plain Java) — full integration

Drops jCustos into a plain-Java app with no servlet container and
no UI framework. End state: a CLI that prompts for credentials,
binds the subject to a thread-local, and runs a command loop where
each command is gated by `SecuredProxy.wrap(...)`.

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

## Demo users + permissions

The directory starts empty. With the development switch
`-Djcustos.demo.insecure-seed-accounts=true` (refused outside
`DEVELOPMENT`, JS-SEC-137) it holds:

- `admin / admin` — ADMIN: doc:list, doc:create, doc:delete, audit:read
- `user / user` — USER: doc:list only

Passwords are hashed through `JCustosServiceResolver.credentialHashingService()`;
an unknown name costs one KDF run. Since 00.84.30 (SB19) the directory
verifies through `ConstantCostCredentialCheck.verify(...)` with the
`CredentialAuditPublisher` from `JCustosServiceResolver.findCredentialAuditPublisher()`,
so each attempt writes `CredentialVerificationSucceeded` or
`CredentialVerificationFailed` and a replaced outdated hash writes
`CredentialRehashed`; `.audit(a -> a.credentialEvents(false))` switches
them off. `Main` answers a verification shed
under load (`CredentialVerificationUnavailableException`, JS-SEC-126)
with "try again later", and a `LockedOut` result — also returned when
the account was locked while the password was checked (JS-SEC-123) —
with the remaining wait. Deny-by-default is on.

Since 00.87.00 `UserDirectory.addUser` creates accounts only (SL061, SL062):
the password has to pass the directory's `passwordPolicy()` -
`BootstrapBuilder.accountPasswordPolicy()`, at least
`BootstrapBuilder.MIN_PASSWORD_LENGTH` (12) code points, passed through every
extension's `initialAdminPasswordPolicy(...)` hook - and a refusal comes back
as `Result.failure(PasswordRejected)` with the policy's reason; nothing is
stored and no `UserCreated` is written. A user name in use or an id at or
below `highestIssuedId()` throws `IllegalStateException` instead of replacing
the account; roles change through `assignRole` / `revokeRole`. The `char[]`
overload overwrites the password, the `String` overload its temporary copy.
A `PasswordPolicy` given to the directory's constructor goes on top of the
account policy (`BootstrapBuilder.accountPasswordPolicy(PasswordPolicy)`): it
can raise the bar, never lower it - the twelve code points and the
extensions' checks always apply.
Only the fixed-password seed accounts of the development switch are stored
past the policy, through a path of `InMemoryUserDirectory` itself.

Since 00.87.00 (SC113, JS-SEC-123, CWE-178) the directory keys its accounts
by `SubjectKeyCanonicalizer.defaults()` (NFKC, lower case, trimmed), the
canonicaliser the default login throttle counts on: `Alice` next to `alice`
throws `IllegalStateException`, and `ALICE` with the right password signs in
to `alice`, which keeps its registered spelling. Until 00.86.00 names were
compared exactly, and a second account `Alice` reset the failure counter of
`alice` with every sign-in of its owner. A throttle with a canonicaliser of
its own needs the constructor that takes the same instance.

Since 00.87.00 (SL113, CWE-778) `addUser`, `deleteUser`, `assignRole` and
`revokeRole` take the subject id of the acting administrator as last
parameter (`actorId`) and audit it as `createdBy`, `deletedBy`, `assignedBy`
and `revokedBy`. A `null` actor means "anonymous or system" in the audit
events of `jCustos-core`; the signatures without `actorId` are the system's
path (seed accounts, set-up scripts), and those of `deleteUser`,
`assignRole` and `revokeRole` are deprecated. `UserCreated` and `UserDeleted`
name the account by user name, `RoleAssigned` and `RoleRevoked` by its id.
Until 00.86.00 all four events carried `null`, and two administrators could
not be told apart in the audit trail.

Since 00.85.00 (SB80, CWE-307) `Main` asks up to `MAX_LOGIN_PROMPTS`
(3) times per start; a lockout, a shed check or the end of the input
ends the prompts at once. The login throttle of this layer is the
resolver default, an `InMemoryLoginAttemptPolicy`: its counters end with
the process, and so do the accounts of this layer, so the banner says
that lockouts last as long as the process. The bootstrap reports that as
`bruteforce/in-memory-standalone` (INFO in `DEVELOPMENT`, WARNING in
`PRODUCTION`/`STRICT`). The `BootstrapExtension` SPI has a hook for it:
`loginAttemptPolicy()` returns an `Optional<LoginAttemptPolicy>`, and
`BootstrapBuilder.apply(...)` passes the answer of the highest-order
extension to `.bruteForce(...)`. A layer whose accounts outlive the
process — `jcustos-standalone-persistence` — contributes a policy over a
persistent `LoginAttemptStore` there. A CLI started once per guess is
otherwise never locked out. Wrapping an `InMemoryLoginAttemptStore` in a
`StoreBackedLoginAttemptPolicy` does not help: the counters stay on the
heap, and since 00.85.00 (RF02) the bootstrap reports that policy with the
same finding (`LoginAttemptStore.isProcessScoped()`).

Since 00.84.30 (SB13) the method-level checks are audited: every call
through `SecuredProxy.wrap(...)`, a generated `@Secured` wrapper or
`JCustosEnforcer.enforce(...)` writes `AccessGranted` or `AccessDenied`
(route `<class>#<method>` - the interface for the proxy, the `@Secured`
class for the wrapper), a refused `JCustosEnforcer.require*` or
`PermissionGuard.require*` writes `AccessDenied` (route `<check>:<names>`),
so the `audit` command lists denied service calls as well. Since 00.87.00
(SL069) the `audit` command itself goes through the same check:
`AuditReader.recent(limit)` carries `@RequiresPermission("audit:read")` and
`Main` calls it through `SecuredProxy.wrap(AuditReader.class, new
SecurityAuditReader())`, so the role table of the authorisation service
decides who reads the audit, and a refusal is audited as `AccessDenied`. It
shows the newest `Main.AUDIT_LIMIT` (50) events of the last hour, listed
oldest first: the window bounds the query - never the whole history - and
the reader keeps the end of it, so the event just written is always shown. Do not compare role names inline:
`PermissionGuard.hasRole`/`hasPermission` match through the registered `RoleHierarchy` and with
terminal wildcards (`admin:*`), as `JCustosEnforcer` and every other enforcement point do since
00.87.00 (SL023, SC063); `hasRoleExactly`/`hasPermissionExactly` keep the literal comparison. A
`PermissionGuard` denial names the subject that was checked, never the
caller (RF03): checking another user records that user's id - through the
`SubjectIdResolver` when the object is of the subject type - and a view
without an id that is not the bound subject records none. Generated
wrappers call `enforce` for every annotation since 00.84.30, the native
ones (`@RequiresRole`, `@RequiresPermission`, ...) included; a wrapper
compiled with an older `jCustos-processor` still calls `require*`, audits
refusals only and must be recompiled for the same trail as the proxy. A
call refused by an exception instead of a decision (an ambiguous
restriction, no registered authentication service) writes `AccessDenied`
with the reason `Misconfigured:<exception class>`. Sinks with a volume
limit see more events than before.

With Lombok in the same module, the `lombok` path goes **before**
`jCustos-processor` in `<annotationProcessorPaths>`, and a `@Secured` class
must not use `@lombok.experimental.Delegate`. Since 00.87.00 (SC021) a public
method that Lombok adds after the wrapper was generated fails the build with
`processing/method-added-after-wrapper` instead of running unguarded.

## Commands

```
> login          (initial prompt)
> list           — doc:list   — both users see it
> create <title> — doc:create — admin only
> delete <title> — doc:delete — admin only
> audit          — audit:read — admin only
> whoami         — (always allowed)
> quit
```

`USER` runs `create` → `DENIED — missing permission doc:create`.

## Templates

| Template | Target |
|---|---|
| `pom-snippet.xml.tmpl` | merge; take `com.svenruppert:core` through `jCustos-core` (no version of your own) and declare the application's SLF4J backend yourself - jCustos ships no provider (SC032) |
| `Subject.java.tmpl` | `security/model/{{SUBJECT_TYPE}}.java` |
| `Credentials.java.tmpl` | `security/model/Credentials.java` - keep the override of `toString()` that masks the password; log the user name, never the record, the password or a string built from them (SL071, CWE-532) |
| `UserDirectory.java.tmpl` | `security/model/UserDirectory.java` |
| `InMemoryUserDirectory.java.tmpl` | `security/model/InMemoryUserDirectory.java` |
| `UserDirectoryProvider.java.tmpl` | `security/model/UserDirectoryProvider.java` |
| `AuthorizationRole.java.tmpl` | `security/roles/AuthorizationRole.java` |
| `AppPermission.java.tmpl` | `security/permissions/AppPermission.java` |
| `AuthenticationService.java.tmpl` | `security/services/{{SUBJECT_PREFIX}}AuthenticationService.java` |
| `AuthorizationService.java.tmpl` | `security/services/{{SUBJECT_PREFIX}}AuthorizationService.java` |
| `DocumentService.java.tmpl` | `services/DocumentService.java` (interface with `@RequiresPermission`) |
| `InMemoryDocumentService.java.tmpl` | `services/InMemoryDocumentService.java` |
| `PasswordRejected.java.tmpl` | `security/model/PasswordRejected.java` |
| `AuditReader.java.tmpl` | `services/AuditReader.java` (interface with `@RequiresPermission("audit:read")`) |
| `SecurityAuditReader.java.tmpl` | `services/SecurityAuditReader.java` |
| `Main.java.tmpl` | `Main.java` |
| `BootstrapExtension.java.tmpl` | `security/bootstrap/BootstrapExtension.java` |
| `BootstrapBuilder.java.tmpl` | `security/bootstrap/BootstrapBuilder.java` |
| `DefaultBootstrapExtension.java.tmpl` | `security/bootstrap/DefaultBootstrapExtension.java` |
| `services-BootstrapExtension.tmpl` | `src/main/resources/META-INF/services/{{BASE_PACKAGE}}.security.bootstrap.BootstrapExtension` (later layers **APPEND** their extension) |

## Slots

| Slot | Default |
|---|---|
| `{{BASE_PACKAGE}}` | — |
| `{{SUBJECT_TYPE}}` | `User` |
| `{{SUBJECT_PREFIX}}` | `My` |
| `{{BOOTSTRAP_PROFILE}}` | `DEVELOPMENT` |

`DEVELOPMENT` is the default of this base layer only, for local try-outs and
the seed switch; it is not fit for production (SL086). The hardening layer
`jcustos-standalone-hardening` sets `STRICT`. In every mode
`Main.installSecurity()` refuses a runtime with an ERROR finding
(`requireNoErrors`).

Since 00.87.00 the `Main` template also registers a
`SubjectClearingLogoutService` with `.logout(...)`, so the logout is audited
as `LogoutPerformed` and the start no longer reports `logout/missing-service`
(SL092), and it reads the login password through
`eu.jsentinel.jcustos.dx.standalone.bootstrap.SecretPrompt`: on a terminal
without echo, into a `char[]` that is overwritten after the login, and
`Credentials` carries the password as `char[]` (SL108, CWE-549, CWE-226).
Without a terminal - input piped in - the CLI refuses to read a secret unless
`-Djcustos.demo.visible-secret-input=true` is set; tests construct `Main`
with `SecretPrompt.visibleInput(reader, out)`.
