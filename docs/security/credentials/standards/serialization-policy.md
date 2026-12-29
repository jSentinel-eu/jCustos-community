# Java Serialization Policy

Status: 00.87.00 · SC184 (rewritten; first version V00.74.10)
CWE: CWE-502 (Deserialization of Untrusted Data), CWE-915
(Improperly Controlled Modification of Dynamically-Determined Object
Attributes), CWE-913 (Improper Control of Dynamically-Managed Code
Resources), CWE-1059 (Insufficient Technical Documentation)

## Position statement

`jCustos` **does not use Java serialization as an active data path**.
No code in the framework opens an `ObjectOutputStream` or an
`ObjectInputStream` of its own, no class is `Externalizable` and none
declares `serialPersistentFields`. Classes carry the `Serializable` marker
for four reasons only, the shapes below: Vaadin's lifecycle and session
contract (listeners, components and the state they keep), Java's
`Throwable` heritage, and JDK collections used as bounded caches.

A small, reviewed set of classes declares serialisation hooks (see
[Reviewed serialisation hooks](#reviewed-serialisation-hooks)). They run
only when the servlet container serialises a Vaadin session, on the stream
the container hands them; they restore `transient` collaborators or resolve
a value to its canonical constant. No untrusted byte stream is ever fed
through Java deserialization by jCustos.

The complete list of `Serializable` classes is
[serialization-allowlist.txt](serialization-allowlist.txt).
`SerializationSurfaceTest` (module `jCustos-architecture-it`) loads every
class of every library module in the reactor build and fails when the
classes or their hooks differ from that list. This test, not a grep, is the
review gate of this policy (SC184, 00.87.00).

This is a deliberate design choice. Java serialization is the most
fertile single source of remote code execution vulnerabilities in the
JVM ecosystem (`commons-collections`, `spring-core`, `groovy`,
`hibernate`, the Apache T3 chain, the various Shiro and JBoss
gadgets). Avoiding it as an active data path eliminates an entire
class of CVE risk without further engineering effort.

This document is the explicit, auditable statement of that policy,
the current state survey, and the operator and contributor checklists
that keep it true.

## What "Java serialization" means here

Three distinct concepts are easy to conflate; this document
distinguishes them strictly:

1. **The JDK `java.io.Serializable` mechanism.** Marker interface +
   `ObjectInputStream.readObject()` byte-stream protocol. This is the
   one with the CVE history. The framework does **not** use it as a
   data path.
2. **The Vaadin Flow `Serializable` requirement.** Vaadin Flow
   binds session-scoped state to the servlet session and supports
   servlet container session persistence and replication through Java
   serialization. Vaadin therefore demands that any object reachable
   from a `VaadinSession` - attributes, UIs, their components and
   listeners - implement `Serializable`. This is a *contract requirement
   at the API boundary*: the container serialises, not jCustos.
3. **Generic "object serialization"** — meaning any conversion of an
   object graph to a byte sequence and back. The framework uses
   JOSE/JSON-based and Eclipse-Store-based conversions; none involves
   `ObjectInputStream`.

The phrase "Java serialization" throughout this document means
specifically **(1)** unless qualified otherwise.

## Threat model — what we sidestep

| Class | Example CVEs | How we sidestep |
|---|---|---|
| Gadget-chain RCE on untrusted `readObject` input | CVE-2015-4852 (commons-collections), CVE-2017-9805 (Struts2), CVE-2021-44832, the WebLogic T3 chain (CVE-2015-4852 / 2018-2628 / 2020-2883 / etc.) | No `ObjectInputStream` of the framework's own; consumers control whether their session container persists or replicates state |
| Deserialization in HTTP body / RPC payload | Many vendor-specific endpoint vulns | jCustos speaks JSON over HTTP for token exchange and JOSE compact for JWT; never `application/x-java-serialized-object` |
| Deserialization in cache / queue / broker | Various Redis-backed and JMS-backed exploits | The Eclipse-Store persistence module uses Eclipse's own binary codec, not Java serialization. Event-bus envelopes are signed Canonical JSON or Eclipse Serializer |
| Deserialization in distributed session replication | Tomcat / Wildfly / WebLogic session-replication CVEs | jCustos does not orchestrate session replication. If a deployment uses container-level session persistence or replication, the gadget surface is the container's, not the framework's; see the operator checklist for what a jCustos session holds |
| `readObject` side-effect attacks, `serialPersistentFields` | Various tool-chain vulnerabilities | No class declares `serialPersistentFields`; the few hooks (listed below) only restore `transient` collaborators, and the one that reads an extra object accepts it only after an `instanceof` check |
| Look-Ahead Deserialization bypass | Various filter-bypass CVEs | We don't deserialize, so a filter bypass has nothing to bypass |

## Current state — survey

### Library modules

The survey is the allowlist, regenerated for 00.87.00 from the class files
of every library module of the community edition (`jCustos-*/src/main` in
the reactor; demos and test-only modules excluded): **107 classes in 14
modules**. The enterprise edition keeps its own list in its repository (seven
`Throwable` classes in 00.87.00, checked by the enterprise copy of the test in
`jCustos-monitoring`).

| Module | Classes | Shapes |
|---|---|---|
| `jCustos-vaadin` | 40 | 11 listeners, 23 components, 4 session state, 2 throwables |
| `jCustos-webauthn-vaadin` | 21 | 1 listener, 8 components, 12 component state |
| `jCustos-core` | 18 | 17 throwables, 1 JDK collection |
| `jCustos-events` | 6 | 5 throwables, 1 JDK collection |
| `jCustos-identity-oidc-vaadin` | 4 | 2 listeners, 1 component, 1 session state |
| `jCustos-oauth2-vaadin` | 4 | 1 component, 3 session state |
| `jCustos-vaadin-starter` | 4 | 2 listeners, 2 components |
| `jCustos-crypto-bc` | 3 | 3 throwables |
| `jCustos-dx` | 2 | 2 throwables |
| `jCustos-dx-vaadin` | 1 | 1 component |
| `jCustos-oauth2` | 1 | 1 JDK collection |
| `jCustos-propagation-oidc` | 1 | 1 throwable |
| `jCustos-rest` | 1 | 1 JDK collection |
| `jCustos-standalone` | 1 | 1 throwable |

The other library modules carry no `Serializable` class. Enums are not
listed: Java serialises an enum constant by its name and ignores every hook
it declares. Until 00.86.00 this section listed six classes as "the complete
list" while the code held many more, including two classes with hooks
(SC184).

### Reviewed serialisation hooks

| Class | Hooks | What they do |
|---|---|---|
| `AuthorizationListener` (`jCustos-vaadin`) | `readObject` | Rebuilds its `transient` collaborators (annotation scanner, restriction resolver, context factory, decision mapper) after the default read (ER42). |
| `LoginListener` (`jCustos-vaadin`, abstract) | `readObject` | Rebuilds its `transient` collaborators (decision service, restriction resolver, decision mapper) (ER42). Fields a subclass adds must be serialisable or `transient`. |
| `SessionLifetimeListener` (`jCustos-vaadin`) | `writeObject`, `readObject` | Writes its clock when the clock is serialisable (every `java.time` clock) and restores it, falling back to `Clock.systemUTC()` (ER42). |
| `StepUpGuard` (`jCustos-vaadin-starter`) | `writeObject`, `readObject` | `writeObject` writes the default fields and then the step-up challenger, but only when the challenger's class is `Serializable` itself, otherwise `null`. `readObject` reads that one extra object and takes it only if it is a `StepUpChallenger` (`instanceof`); otherwise the challenger registered with `installForEveryUi` on the service is used. The `transient` registrations are reset; a guard without a challenger opens nothing and the `AuthorizationListener` reroutes. |
| `FederatedStepUpGuard` (`jCustos-identity-oidc-vaadin`) | `readObject` | Resets its `transient` registrations; its configuration is taken from the service again. |
| `SessionManagementScope` (`jCustos-vaadin`) | `readResolve` | Returns the canonical constant (`ALL_TENANTS`, `CURRENT_TENANT_ALLOWING_DEFAULT`) instead of a copy; a scope with its own tenant supplier is returned as read. No side effect. |

No class declares `readObjectNoData` or `writeReplace`. The JSON writers
whose private method happens to be called `writeObject` (`JsonEncoder`,
`CanonicalJson`, `WireJson`, `EnvelopeWireCodec`) take no
`ObjectOutputStream` and are no serialisation hooks.

### Session state: what reaches a serialised Vaadin session

The entries of the shape `vaadin-state` are held as `VaadinSession`
attributes or in the state of a component, and are written whenever the
container persists or replicates the session. Reviewed in 00.87.00:

| Class | Holds | Secrets, tokens or subject objects |
|---|---|---|
| `SecondFactorLogin.Held` (`jCustos-vaadin`) | Login id, tenant, account id, user name, offered factors, timestamps, failure count, session reference, security version of the password step | None in the stream: the subject object and the token credential are `transient` since 00.87.00 (SC184, decision SC184-D1). A pending login read back from a serialised session has no subject and is dropped on its next read; the user signs in again. |
| `VaadinFederatedLogin.Binding` (`jCustos-vaadin`) | Account id, issuer, `acr`, `amr`, authentication time, upstream subject | Identifiers and assurance metadata of the federated login; no token. |
| `RetiredSessionIdGuard.Retired` (`jCustos-vaadin`) | Cookie name and the references (`SessionRef`, never the ids) of retired session ids | None. |
| `SessionManagementScope` (`jCustos-vaadin`) | Whether all tenants or the current tenant are shown | None. |
| `AbstractOidcLogoutView.PendingLogoutTokens` (`jCustos-identity-oidc-vaadin`) | The unused single-use logout tokens of one session (JS-SEC-147), bounded in number | Session-bound proofs of intent, not credentials; a replicated session carries them like the rest of its state. |
| `FederatedStepUp.Pending`, `.Entry`, `.Challenge` (`jCustos-oauth2-vaadin`) | Pending federated step-ups by OAuth `state`: issuer, upstream subject, account id, return location, start time, challenge route and method; the clock when it is serialisable | The `state` values bind the callback to the session (CSRF); no token. |
| `WebAuthnClientOutcome` and its records (`jCustos-webauthn-vaadin`) | The answer of the browser to a WebAuthn ceremony, between the client callback and its handling; `Credential` holds the public-key credential JSON | No private key; the assertion is verified once against its single-use challenge. |
| `EnrolmentLinkView.Text`, `SecurityKeyAdministrationView.Text` / `.DateParameter`, `SecurityKeyManagementPanel.Text` / `.DateParameter` (`jCustos-webauthn-vaadin`) | Translation keys, fallbacks and parameters kept for a locale change | None. |

What jCustos keeps in the session **without** the marker, so that such a
session cannot be serialised (`NotSerializableException`) - by design for
credentials, pending for the rest (decision ER42-D2):

- the `TokenCredential` that `VaadinSessionTokenCredentialStore` binds as a
  session attribute - token types are deliberately not `Serializable`;
- the security-version snapshot `VaadinJCustosVersionContext.Snapshot`;
- the subject that the subject store binds, unless the application's own
  subject type is `Serializable` (`JCustosSubject` is not).

### Demo modules — `PersistentUserDirectory`

The persistence and hardening demos (`demo-jcustos-vaadin-persistence`,
`-vaadin-hardening`, `-rest-persistence`, `-rest-hardening`,
`-standalone-persistence`, `-standalone-hardening`) keep their user
directory in Eclipse Store. `PersistentUserDirectory`, `User` and
`StoredUser` are **not** `Serializable`: the Eclipse-Store binary codec does
not use Java serialization and needs no marker. The demos are not library
modules and outside the allowlist; until 00.86.00 this page said that they
declared `Serializable` records.

### Classes that intentionally do **not** implement `Serializable`

- `JCustosSubject` — identity record, must not flow across a
  serialization boundary the framework does not control.
- `TokenCredential` and every sealed subtype (`BearerToken`,
  `OidcAccessToken`, `RefreshToken`, `ApiKey`) — raw token material
  must never enter a serialized payload by accident. `toString()`
  masks the raw value precisely so a stray log line cannot leak it;
  `Serializable` would defeat that mask via a broken consumer.
- `Policy`, `PolicyDecision`, `AccessContext`, `RoleName`,
  `PermissionName` — first-class authorization values, kept
  serialization-agnostic so they can be re-modelled (e.g. as JSON,
  CBOR or Eclipse-Store records) without API breaks.
- `PasswordHash`, `PasswordHashPolicy`, `SecretValue`,
  `PepperReference` — credential-related; their `toString()` and
  `AutoCloseable` machinery is the security boundary, and a
  `Serializable` marker would invite operator code that bypasses it.
- `JCustosRuntime`, `RegisteredJCustosService`,
  `JCustosBootstrapWarning`, `HealthStatus` — runtime diagnostics;
  their JSON form is opt-in via `runtime.toJson()`, never via the Java
  mechanism.

`SerializationSurfaceTest` checks the consequence mechanically: a field of
a `Serializable` class whose type is `TokenCredential`, `SecretValue`,
`PasswordHash`, `PepperReference` or `JCustosSubject` must be `transient`.

## The legitimate Serializable shapes

Every allowlist entry names one shape. The test checks that `throwable`
entries are `Throwable`s and no others are, that `jdk-collection` entries
are JDK maps or collections and no others are, and that `vaadin-component`
entries are Vaadin components.

### Shape 1 — Vaadin listeners and handlers (`vaadin-listener`)

Vaadin requires `Serializable` of every listener, request handler and error
handler it keeps. Those held by a UI or a session are serialised with the
session; service-level ones (`VaadinServiceInitListener`) carry the marker
through Vaadin's interfaces only and are never written. The listeners a UI
holds are `AuthorizationListener`, `SessionLifetimeListener`, the
application's `LoginListener`, the `NavigationCheck` of
`JCustosVersionEnforcerListener`, the `Tracker` of
`VaadinJCustosVersionChangeBridge` and, where installed, `StepUpGuard` and
`FederatedStepUpGuard`. All of them:

- delegate to resolver lookups for every request; collaborators that cannot
  be serialised are `transient` and rebuilt or looked up again after
  deserialisation (ER42, 00.87.00);
- declare no hooks other than those of the table above.
  `ListenerSerializationTest` holds a real UI with the authorisation,
  lifetime and login listeners, the version check and the bridge's tracker
  registered to a round trip.

They are not all free of state: `StepUpGuard` keeps its UI, its clock, a
generation counter and whether it was removed; the challenger travels only
when its class is `Serializable`.

An application that attaches a `JCustosVersionEnforcerListener` itself to a
UI (`ui.addBeforeEnterListener`) instead of registering it through
`register(...)` still cannot serialise that UI.

A `serialVersionUID` is declared explicitly to fix the binary class
identity. For jCustos's purposes the UID is a suppression of the
`MissingSerialVersionUID` compiler warning, not a versioning commitment.

### Shape 2 — `Throwable` heritage (`throwable`)

`Throwable` implements `Serializable`, and every exception inherits that.
Java exception serialization is used by logging frameworks, by executors
that hand a failure across threads and by some application servers' error
pages. The exceptions declare `serialVersionUID = 1L` to suppress the
compiler warning. None declares a hook, and none carries sensitive payload
(no tokens, no credentials, no pepper material): a serialized stack trace
contains class names, line numbers and the exception message, and the
message is, by framework convention, free of secrets.

### Shape 3 — Vaadin components and their state (`vaadin-component`, `vaadin-state`)

Views, dialogs, panels and the components they create are Vaadin
components and therefore `Serializable` (`vaadin-component`). The records
and holders that a component keeps for a later event, or that jCustos keeps
as a `VaadinSession` attribute, carry the marker because Vaadin serialises
what they are reachable from (`vaadin-state`); each of them is reviewed in
the session-state table above.

Components also keep what they display. A secret shown once - the new
recovery codes of `RecoveryCodesPanel`, an enrolment link of
`SecurityKeyAdministrationView`, the TOTP key and QR code of
`TotpEnrolmentPanel` - stays as text in the component tree until the user
dismisses it or the component is detached, and a session persisted or
replicated in that time carries it. jCustos keeps no copy in a serialisable
field of its own; `FEATURES.md` names the limitation for each of them.

### Shape 4 — JDK collection heritage (`jdk-collection`)

Four anonymous `LinkedHashMap` subclasses serve as bounded caches
(`removeEldestEntry`) inside services that are not `Serializable`
themselves: the raw-form note of `DefaultPasswordHashingService`, the
reported envelopes of `ConsumeFailureHandler`, the introspection cache of
`HttpIntrospectionClient` and the revoked sessions of
`RestSessionRevocation`. They are `Serializable` only because
`LinkedHashMap` is, and no serialised graph reaches them.

## Why Eclipse Store and Canonical JSON are the chosen alternatives

The framework needs to convert object graphs to bytes in several
contexts; all consciously avoid the Java mechanism.

### Persistence — `jCustos-persistence-eclipsestore`

Eclipse Store uses its own binary codec (`PersistenceTypeHandler`,
`BinaryHandler*`). It does **not** call `ObjectInputStream`; it
reads its own length-prefixed records driven by a type-handler
registry the operator controls. A malicious payload cannot trigger
a gadget chain through Eclipse Store because the framework
deserializes only types it has explicitly registered.

`JCustosStorageFactory.openAt(...)` returns a `JCustosStoragePair` with a
linked-lifecycle framework storage and an application-side
`EmbeddedStorageManager`. Both use the Eclipse-Store binary codec; the
consumer wires its user-directory roots through `pair.app().setRoot(...)` /
`storeRoot()` like any other Eclipse Store consumer, so no
`ObjectOutputStream` fallback is needed.
`docs/security/credentials/playbooks/rollback-boundaries.md` covers the
rollback semantics.

### Event bus — signed Canonical JSON or Eclipse Serializer

- **Canonical JSON** (RFC 8785-style determinism) for interoperable
  envelopes, written by the framework's own encoder and read by the
  consumer's parser of choice.
- **Eclipse Serializer** for Java-to-Java deployments that want a
  binary codec without the interop overhead.

Both codecs sign the envelope (Ed25519 default, ECDSA fallback). A
mismatched signature is rejected before any payload deserialization
takes place. Java's `Serializable` is not in the codec set.

### Token propagation — JSON over HTTPS

`TokenExchangeStrategy` and `ClientCredentialsStrategy` talk to OAuth2
token endpoints with `application/x-www-form-urlencoded` request bodies and
`application/json` responses, parsed by jCustos's own small JSON reader.
No `ObjectInputStream`, no `application/x-java-serialized-object` content
type ever appears on the wire.

### JWT — JOSE compact serialization

JWTs are parsed via Nimbus JOSE+JWT, which works on the JOSE compact format
(`base64url(header).base64url(payload).base64url(signature)`). No
`ObjectInputStream`.

## Anti-patterns the framework rejects

The following patterns are forbidden in framework code and will be
rejected at review:

1. **`implements Serializable` on a domain record** (subject, token,
   policy, claim, credential value) without one of the shapes above.
   Records are otherwise fine, but the marker itself is a contract claim
   the framework does not make.
2. **Custom `writeObject` / `readObject` / `readResolve` / `writeReplace` /
   `readObjectNoData` methods outside the table of reviewed hooks.** They
   are the primary attack surface for gadget chains. A new hook needs a
   row in that table with its justification and an updated allowlist in
   the same change; `SerializationSurfaceTest` refuses it otherwise.
3. **`Externalizable` implementations.** Same rationale; the test refuses
   them.
4. **Putting an `ObjectInputStream` / `ObjectOutputStream` of the
   framework's own on a classpath we control.** A code review that
   introduces either class outside a hook of the table triggers rejection
   unless the change includes a documented justification, a
   `JsonReader`-equivalent alternative was explicitly considered and
   rejected, and a Look-Ahead-Deserialization filter is configured
   (`ObjectInputFilter`) with a closed type allow-list.
5. **`SerializationFilter` / `ObjectInputFilter` configuration in
   the library.** The framework does not configure filters because
   it does not deserialize. Operators whose container does should
   configure the filter at the container level.
6. **Storing credentials, tokens, secret values, password hashes, pepper
   material or subject objects in a serialised field.** Even with the
   Vaadin reason satisfied, such a value must not become part of a byte
   stream: in a `Serializable` class the field is `transient`, and the
   state that depends on it fails closed after deserialisation (as
   `SecondFactorLogin.Held` does). The test checks this for the types
   named above; a subject held as `Object` is the reviewer's to check.

## Operator and contributor checklist

When adding or reviewing framework code:

- [ ] A new `Serializable` class has one of the four shapes and an
      allowlist line in the same change; a new `vaadin-state` class also
      gets a row in the session-state table that says what it holds.
- [ ] No `writeObject`, `readObject`, `readResolve`, `writeReplace`,
      `readObjectNoData` or `Externalizable` outside the table of reviewed
      hooks.
- [ ] No `ObjectInputStream` / `ObjectOutputStream` outside those hooks and
      outside tests that round-trip session state on purpose.
- [ ] Credentials, tokens, secret values, password hashes, pepper and
      subject objects are never in a serialised field (anti-pattern 6).
- [ ] `./mvnw -pl jCustos-architecture-it -am verify` passes; it runs in
      every reactor build and therefore in `scripts/gate.sh`.

For operators deploying the framework:

- [ ] Container session persistence or replication is either disabled
      (sticky sessions) or scoped to Vaadin's serialization contract. A
      jCustos session is **not** free of state: it holds the listeners,
      components and session state of the survey. A session in which a
      `TokenCredential` is bound or a security-version snapshot was
      recorded cannot be serialised today (`NotSerializableException`,
      ER42-D2); a login waiting for its second factor is dropped when the
      session is moved, and the user signs in again (SC184-D1).
- [ ] Application server's RMI / JMX / IIOP / T3 stacks are either
      disabled or fronted by a `jdk.serialFilter` allow-list.
- [ ] No JNDI lookup is exposed to user-controlled input. (Tangential
      to serialization, but the Log4Shell pattern travels in the
      same neighbourhood.)
- [ ] `application/x-java-serialized-object` is rejected at the
      ingress / API gateway.
- [ ] Custom HTTP handlers do not accept Java-serialized request
      bodies. (REST adapters in jCustos speak JSON only — but
      consumers may add their own handlers.)
- [ ] Deployment SBOM (`sbom-and-provenance.md`) records the
      transitive presence of any library that historically appeared
      in gadget chains (`commons-collections`, `commons-beanutils`,
      `commons-fileupload`, `groovy-runtime`, `xstream`).

## Verification recipe

The check that the policy holds is `SerializationSurfaceTest` in the
test-only module `jCustos-architecture-it` (not installed, not published).
It runs in every reactor build:

```bash
./mvnw -pl jCustos-architecture-it -am verify
```

It loads every class below `eu.jsentinel.jcustos` of every library module
(the module depends on all of them but one, see below; the test fails when
the reactor gains a library module that is not on its class path, or when a
class cannot be loaded) and requires:

1. the `Serializable` classes and the hooks they declare are exactly
   [serialization-allowlist.txt](serialization-allowlist.txt) - a missing
   or a stale line names the class and its hooks;
2. no class is `Externalizable` or declares `serialPersistentFields`;
3. each entry names one of the four shapes and fits it;
4. no serialised field holds a token credential, a secret value, a
   password hash, a pepper reference or a `JCustosSubject`;
5. this page links the allowlist, names the test and names only module
   globs that exist.

One library module is checked by its sources instead: `jCustos-admin-cli`,
because `LocalOnlyBoundaryTest` (S12) refuses any module that depends on
the emergency command. Its sources must name no serialisation marker, hook
or stream and declare no exception class; a match fails the test.

The enterprise edition runs the same check over its own modules against
its own allowlist (`jCustos-enterprise/docs/security/serialization-allowlist.txt`).

For a quick look without a build, the markers in the sources of the
community library modules:

```bash
grep -rln 'implements Serializable\|extends Serializable\|serialVersionUID\|ObjectInputStream\|ObjectOutputStream\|Externalizable' \
  --include='*.java' jCustos-*/src/main/java
```

The grep misses classes that are `Serializable` only by inheritance
(components, exceptions without a `serialVersionUID`, `LinkedHashMap`
subclasses); the test does not. Until 00.86.00 the recipe searched
directories named after the old project, found nothing and exited with 1,
so it never reported a difference (SC184).

Consumers are encouraged to run an equivalent check in their own CI when
their domain types carry credentials or tokens.

## What this framework guarantees

| Statement |
|-----------|
| No framework code opens an `ObjectInputStream` or `ObjectOutputStream` of its own; `readObject` / `writeObject` are called only inside the reviewed hooks, on the stream the servlet container passes in. |
| No framework class implements `Externalizable` or declares `serialPersistentFields`. |
| Serialisation hooks exist only in the classes of the table of reviewed hooks; `SerializationSurfaceTest` refuses any other. |
| The `Serializable` classes of the library modules are exactly those of the allowlist, each with one of four shapes. |
| No framework persistence path uses Java serialization (Eclipse Store ships its own binary codec). |
| No framework HTTP path accepts or produces `application/x-java-serialized-object`. |
| `TokenCredential`, `JCustosSubject`, `PasswordHash`, `SecretValue`, `PepperReference` are not `Serializable`, and no serialised field of a framework class holds one. |
| Sensitive fields are masked by `toString()` and not exposed through any framework-controlled serialization mechanism. |

## What this framework does not claim

- It does **not** prevent the host application server from
  serializing framework objects via Vaadin's session persistence or
  replication contract. Operators control that.
- It does **not** promise that every jCustos session can be serialised:
  a bound token credential and the security-version snapshot prevent it
  (see the operator checklist).
- It does **not** filter or wrap `ObjectInputStream` traffic that
  consumer code might initiate.
- It does **not** audit consumer code that adds `implements
  Serializable` to its own domain records, or fields that a subclass of a
  framework listener adds.
- It does **not** validate that the JVM's `jdk.serialFilter`,
  `jdk.serialFilterFactory` or
  `jdk.includeInExceptions` are configured.
- It does **not** prevent a misconfigured RMI / JMX / IIOP / T3
  endpoint on the host JVM from exposing a gadget chain.
- It does **not** sandbox consumer-supplied `JCustosEventListener`
  implementations against malicious behaviour. The event-bus
  signature check is the operative defence; consumer listeners run with
  the host JVM's privileges.

## Maintenance

This document and the allowlist are updated in the same change when:

- a `Serializable` class or a serialisation hook is added to or removed
  from a library module (the test enforces it);
- a new persistence module is introduced that requires a serialization
  codec choice;
- a new HTTP path is introduced that could accept or produce
  Java-serialized data;
- a Vaadin or JDK version bump changes the surrounding serialization
  contract.

If a future release introduces an active Java-serialization data path,
this document must be rewritten — not amended.

## References

- CWE-502 — Deserialization of Untrusted Data
  (https://cwe.mitre.org/data/definitions/502.html)
- CWE-915 — Improperly Controlled Modification of
  Dynamically-Determined Object Attributes
  (https://cwe.mitre.org/data/definitions/915.html)
- JEP 290 — Filter Incoming Serialization Data
  (`jdk.serialFilter`, `ObjectInputFilter`)
- JEP 415 — Context-Specific Deserialization Filters
- [serialization-allowlist.txt](serialization-allowlist.txt) — the reviewed
  `Serializable` classes of the community library modules
- `docs/security/credentials/standards/fips-profile.md` —
  cryptographic provider posture
- `docs/security/credentials/standards/jdk-distribution-trust.md` —
  JCA primitive surface
