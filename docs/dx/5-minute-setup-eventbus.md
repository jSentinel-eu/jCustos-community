# 5-Minute Setup — jCustos Security Event Bus (V00.75)

Wire a signed, replay-protected Security Event Bus into a JDK app in five
minutes. Everything below uses only `jCustos-events` (the SPI core);
persistence and the REST/SSE bridge are opt-in add-ons at the end.

## 1. Dependency

```xml
<dependency>
  <groupId>eu.jsentinel</groupId>
  <artifactId>jCustos-events</artifactId>
  <version>00.75.00</version>
</dependency>
```

## 2. Wire the publisher + bus

```java
// Keys: in-memory Ed25519 for local setups (swap for JdkKeyStoreKeyManagement
// in production — same SPI). Since 00.84.00 a key signs only for the producer
// it is bound to: name the keystore alias after the producer id or declare it
// with withProducerBinding(...) (JS-SEC-101).
var keys = new InMemoryKeyManagement(new Ed25519SignatureAlgorithm(), KeyId.of("eventbus-1"));

// Who is allowed to publish what.
var producer = EventProducerId.of("my-service");
var policy = AllowListProducerPolicy.builder()
    .allow(producer, LoginSucceededEvent.TYPE)
    .allow(producer, SessionRevokedEvent.TYPE)
    .build();

// The publish pipeline: canonicalize -> hash -> sign -> replay-mark.
var publish = new PublishPipeline(
    keys, new RecordReflectionCanonicalizer(), new CanonicalJsonPayloadCodec(),
    PayloadHashAlgorithm.SHA_256, producer,
    new InMemorySequenceStore(), new InMemoryReplayStore(), policy,
    Duration.ofMinutes(5), Instant::now);

var bus = new DefaultJCustosEventBus(publish);
```

The bus may be called from any number of threads — request threads or
`publishAsync`. Per scope (tenant, producer) it signs, stores and hands
envelopes to the envelope taps in ascending sequence (since 00.84.30, SB53), so
a consumer with the strict default `new SequenceValidator()` and
`SequenceViolationStrategy.REJECT` sees no gap and no reordering. Two rules
keep that guarantee:

* **One pipeline per producer id.** Serve a producer id from exactly one
  `PublishPipeline` instance (and the buses built on it). Two pipeline instances
  with the same producer id on the same sequence store do not share their locks
  and can deliver out of order again.
* **Taps hand off, they do not block.** Store append and tap fan-out run inside
  the per-tenant section; a tap that blocks delays every other publish of the
  same tenant — and of every tenant whose lock shares its stripe (the scope
  locks are a bounded table of striped locks, so unrelated tenants can share
  one). The webhook publisher, the SSE broadcaster and `EventStreamPublisher`
  queue internally and drop rather than wait. `OpenTelemetryEventPublisher`
  emits each record on the publish thread; it queues only when the host
  configures its OpenTelemetry SDK with a `BatchLogRecordProcessor` — a
  `SimpleLogRecordProcessor`, a custom processor or a synchronous exporter does
  its work on the publish thread, inside the same section.
  `SiemEventExporter` (enterprise) does **not** queue: it writes and, by
  default, flushes each record synchronously on the publish thread, under one
  write lock shared by all tenants. Give it a fast local transport — a file
  that a log shipper forwards — or an `Appendable` that hands off without
  blocking; a socket or syslog pipe to a slow or hanging receiver stalls every
  thread that publishes. A tap must not publish on the bus from `onEnvelope`.

`publishAsync` does not keep the call order between concurrently submitted
publishes — the sequence follows the order in which the executor runs them —
but the store and the taps still see ascending sequences.

**Field length (since 00.84.30, SB54).** The event id, event type, tenant and
subject of an event must fit the wire bound,
`EnvelopeFieldLimits.DEFAULT_MAX_FIELD_LENGTH` (256 UTF-16 code units). A longer
field is rejected before a sequence is reserved — `EventPublishException` with
`reason()` `field-too-long` (`SelfObservabilityEvents.REASON_FIELD_TOO_LONG`),
reported as an `EnvelopeRejectedEvent` — so it leaves no hole in the stream,
but the event itself is not delivered. Do not put untrusted names into an event
as they were typed. Bound them as the last step with
`EnvelopeFieldLimits.boundOrHash(value[, maxFieldLength])`: a value within the
bound stays as it is, a longer one becomes `overlong-sha256:` followed by its
SHA-256 (80 code units, the same for the same name), so the event is published
and can still be correlated.

Normalising alone is not enough. NFKC can expand one character to eighteen —
`"\uFDFA".repeat(256)` comes out 4 608 code units long. Since 00.84.30
`SubjectKeyCanonicalizer.defaults()` and `exact()` bound their result at
`SubjectKeyCanonicalizer.MAX_KEY_LENGTH` (256 code units, SB06), which fits the
default field bound; a canonicaliser of your own does not, and neither does a
pipeline configured with a shorter bound. Without the final bound, an attacker
who types such a login name would see exactly their own `LoginFailed` event
rejected. Canonicalise first, then bound:

```java
String key = SubjectKeyCanonicalizer.defaults().canonicalize(typedName);
SubjectId subject = SubjectId.of(EnvelopeFieldLimits.boundOrHash(key));
```

Installations with legitimately longer identifiers configure the same larger
bound on the producer and on every consumer (and pass it to `boundOrHash`):

```java
var publish = new PublishPipeline(keys, new RecordReflectionCanonicalizer(),
    new CanonicalJsonPayloadCodec(), PayloadHashAlgorithm.SHA_256, producer,
    new InMemorySequenceStore(), new InMemoryReplayStore(), policy,
    Duration.ofMinutes(5), Instant::now, 512);
var codec = new EnvelopeWireCodec(512);   // the same bound on every consumer
```

The codec applies its bound on encode as well: `encode` and `encodeMetadata`
throw `EventWireException` for a longer field, so `decode(encode(e))` succeeds
for every envelope `encode` accepts. The pipeline checks the fields its wiring
contributes in the same way — signing key id, signature algorithm id, payload
content type, payload hash algorithm and hash — so a custom key provider,
`SignatureAlgorithm` or `PayloadCodec` with an over-long id is rejected per
publish instead of leaving holes; it refuses a bound below 37, the length of the
ids and timestamps it generates itself.

## 3. Subscribe + publish

```java
// sessionId() is a session reference ("sref-…", 00.84.00): match it
// against SessionRef.of(id) of the sessions you hold.
bus.subscribe(SessionRevokedEvent.class, e ->
    System.out.println("revoke UI session " + e.sessionId()));

var meta = EventMetadata.create(TenantId.DEFAULT, SubjectId.of("alice"),
    Instant.now(), JCustosEventSeverity.INFO);
bus.publish(new LoginSucceededEvent(meta, "password"));
```

`publish` signs the event into a `SignedJCustosEventEnvelope` and dispatches
the typed event to local listeners. A failing listener is isolated by default
(`ISOLATE_AND_CONTINUE`) and reported as a `ListenerFailedEvent`.

## 4. Audit on the bus

Audit is a *consumer*, not hard-wired:

```java
JCustosAuditService audit = /* your audit service */;
new AuditEventBusListener(audit).subscribeTo(bus);
```

`LoginSucceeded` / `LoginFailed` / `PermissionDenied` events are mapped to the
core `AuditEvent` model; a throwing audit sink is isolated.

The bus delivers the events of every tenant to every listener, and the core
`AuditEvent` carries no tenant, so the listener assigns each event to the audit
service of the event's own tenant (since 00.84.30, SB52). The single-service
form above is for single-tenant installations: it audits only the tenant the
service is bound to (`StoreBackedJCustosAuditService.tenant()`, otherwise
`TenantId.DEFAULT`). Events of any other tenant are dropped, counted
(`unresolvedTenantDrops()`) and reported once per tenant as
`events/audit-tenant-unresolved` at `WARN`.

Multi-tenant hosts resolve the service per tenant:

```java
Map<TenantId, JCustosAuditService> auditByTenant = /* one service per tenant */;
AuditEventBusListener
    .resolving(tenant -> Optional.ofNullable(auditByTenant.get(tenant)))
    .subscribeTo(bus);
```

or subscribe one listener per tenant, each ignoring the events of the others:

```java
AuditEventBusListener.forTenant(TenantId.of("tenant-a"), auditOfTenantA).subscribeTo(bus);
AuditEventBusListener.forTenant(TenantId.of("tenant-b"), auditOfTenantB).subscribeTo(bus);
```

An event whose tenant the resolver does not know is never recorded under
another tenant: it is dropped, counted and reported like above. A resolver that
throws is isolated like a failing audit sink (`events/audit-resolver-failed`).

> **Upgrading from 00.84.20 or earlier:** the single-service constructors used
> to record the events of *every* tenant in the one service. A host that audited
> events of tenants other than the one the service is bound to through
> `new AuditEventBusListener(audit)` must switch to `resolving(...)` or
> `forTenant(...)`; otherwise those events are now missing from the audit trail
> (with the `WARN` above).

### 4a. Multi-factor audit records onto the bus (since 00.86.00)

The other direction: the security-key, TOTP, recovery-code, enrolment-link,
emergency-access and federated step-up flows audit through
`JCustosServiceResolver.securityAuditService()` only. To see their records on the
bus (SIEM, webhook), install the audit-to-bus bridge once, after the audit
service is in place (after the DX bootstrap, if one is used):

```java
AllowListProducerPolicy.Builder policy = AllowListProducerPolicy.builder();
MultiFactorEvents.eventTypes().forEach(type -> policy.allow(producer, type));
// ... build the PublishPipeline / bus with policy.build() as in section 2 ...

// several tenants (since 00.87.00): each record under the tenant of its account
MultiFactorAuditBusBridge.installResolving(bus, MultiFactorTenantResolver.auditTenant());

// one tenant only:
MultiFactorAuditBusBridge.install(bus);           // tenant of the current audit service
// or MultiFactorAuditBusBridge.install(bus, TenantId.of("tenant-a"));
```

**Tenant of the bus events (SC022, since 00.87.00).** The tenant of a bus event
decides who receives it: the Enterprise SSE stream (`SseTenantScope.of(...)`),
webhook and SIEM forwarding per tenant all filter on it. The audit records carry
no tenant, but their producers - the security-key, recovery-code, enrolment-link,
TOTP, step-up and role-withholding services, the WebAuthn ceremony service, the
REST and Vaadin second-factor sign-in and the emergency access command, and in
the enterprise edition the OAuth 2.1 authorisation server - publish each record
inside an `AuditTenant` scope for the tenant of the account.

- **Several tenants: `installResolving(bus, resolver)`.** Every record is
  published under the tenant the `MultiFactorTenantResolver` names for it;
  `MultiFactorTenantResolver.auditTenant()` reads the producer's scope. A record
  whose tenant cannot be resolved is never published under another tenant: it is
  dropped from the bus, counted (`unresolvedTenantDrops()`) and reported once per
  record type (`events/mfa-bridge-tenant-unresolved`, `WARN`, record type only);
  the audit trail keeps it. That applies to `StepUpSatisfied` from the OIDC bridge
  and `FederatedStepUpSubjectMismatch`: the federated step-up callbacks know no
  tenant. A host that knows the tenant of the request opens
  `AuditTenant.open(tenant)` around it (try-with-resources), and those records
  reach the bus as well.
- **One tenant: `install(bus)`, `install(bus, tenant)`.** Every record is
  published under the one tenant of the bridge - with `install(bus)` the tenant
  the audit service is bound to, usually `TenantId.DEFAULT`. Since SB69 `DEFAULT`
  is a placeholder that an `SseTenantScope.of(tenant-a)` subscription does not
  include; only `allTenants()` subscribers see those events. Since 00.87.00 a
  record raised in the scope of *another* tenant is not forwarded: it is counted
  (`tenantMismatchDrops()`) and reported once per record type
  (`events/mfa-bridge-tenant-mismatch`, `WARN`). A single-tenant bridge in a
  multi-tenant installation therefore shows up in the log instead of handing the
  events of one tenant to the subscribers of another - but only for records raised
  in a scope. A record raised outside any scope (the federated step-up callbacks
  without a host scope, or a producer of your own that opens none) is still
  forwarded under the bridge's tenant, without a count and without a `WARN`: the
  mismatch guard cannot tell it apart from a record of the bridge's own tenant.
  A multi-tenant installation therefore uses `installResolving(...)`, which drops
  and reports such records instead.
- **One ceremony service per tenant.** A host that builds a
  `DefaultWebAuthnCeremonyService` per tenant may instead hand each instance a
  bridge of its own:
  `Builder.audit(MultiFactorAuditBusBridge.wrap(auditOfTenant, bus, tenant))`.

With `jcustos.events.bus.enabled=true` (section 7) every `MultiFactorAuditEvent`
is recorded in the wrapped audit service first and then published once as its
bus event, with the severity of Architecture 6.9 (`CRITICAL` for
`FederatedStepUpSubjectMismatch`, `SecurityKeySignCountRegressed` and the
emergency access records), the `sessionRef` and the correlation id of the
request. A bus that refuses or fails the event never reaches the security flow:
`forwardFailures()` counts it and `events/mfa-bridge-failed` (`WARN`) names the
exception class and the record type only. Installing again replaces the
earlier bridge.

The severity travels inside the signed payload, not as an envelope field. Since
00.87.00 (SC030) the Enterprise SIEM (CEF, LEEF, JSON lines) and OpenTelemetry
exporters read it from there with `EnvelopeSeverity.of(envelope)` and grade the
record accordingly — a `CRITICAL` record arrives as CEF 10 and OpenTelemetry
`ERROR2`; up to 00.86 they graded every envelope of the local bus as CEF 3 and
`INFO`. A tap of your own can use `EnvelopeSeverity` the same way.

Order and wiring:

- **After the audit service is set.** `install(...)` wraps the audit service
  registered at that moment. Without one (nothing set through the resolver,
  nothing in `META-INF/services`) it throws an `IllegalStateException`
  (`events/mfa-bridge-no-audit`) and registers nothing, so the bootstrap keeps
  reporting `audit/noop-fallback`. A service registered after `install(...)`
  replaces the bridge.
- **Components built earlier are covered.** The multi-factor producers of the
  community modules, the security-key wiring of the DX bootstrap and the
  enterprise authorisation server (without `auditService(...)`) look the audit
  service up for every record, so they reach the bridge whenever they were
  built.
- **Fixed audit services are not.** A component that was handed an audit
  service of its own (a constructor argument, `withAudit(...)`,
  `Builder.auditService(...)`) keeps it. Pass it the bridge instead -
  `install(...)` returns it - or its multi-factor records stay off the bus.
- **Integrity chain twice.** An enterprise host that runs the integrity chain
  both as an audit sink and as an `AuditIntegrityListener` on the bus (the
  default `AuditRelevancePolicy` chains `NOTICE` and above and the
  `AUTHENTICATION`/`ADMIN` categories) chains each forwarded multi-factor
  record twice: once as audit record, once as bus event. That is the same as
  for every other event that reaches both the bus and the audit trail.
- **Single-service `AuditEventBusListener`.** Built from
  `JCustosServiceResolver.securityAuditService()` after `install(...)` (section
  4), it audits the tenant of the service the bridge wraps, exactly as before.
  After `installResolving(...)` it refuses the bridge
  (`IllegalArgumentException`, `events/audit-listener-multi-tenant`): a
  multi-tenant installation audits bus events with `resolving(...)` or
  `forTenant(...)`.

## 5. Verify an incoming envelope (consumer side)

A remote consumer (e.g. a Vaadin app) verifies envelopes it receives:

```java
var consume = new ConsumePipeline(
    keys /* the matching public keys */, SignatureAlgorithms.defaults(),
    new InMemoryReplayStore(), new InMemorySequenceStore(),
    new SequenceValidator(), SequenceViolationStrategy.REJECT, policy);

JCustosEventVerificationResult result = consume.verify(envelope, Instant.now());
if (result instanceof JCustosEventVerificationResult.Valid valid) {
  /* react on valid.payload() — the decoded, checked payload */
}
// else: InvalidSignature / UnknownKey / KeyRevoked / KeyExpired / Expired /
//       PayloadHashMismatch / ReplayDetected / SequenceViolation / ProducerNotAllowed /
//       KeyNotAuthorizedForProducer / PayloadMetadataMismatch / AcceptanceWindowExceeded
```

Since 00.84.00 the pipeline checks that the verifying key is bound to the
claimed producer (`KeyNotAuthorizedForProducer`, JS-SEC-101) and that the
payload describes the event the envelope announces (`PayloadMetadataMismatch`,
JS-SEC-107); read the event from `Valid.payload()` instead of decoding
`canonicalPayload` yourself. A fresh sequence scope accepts only the first
sequence (`SequenceValidator.DEFAULT_MAX_INITIAL_SEQUENCE`, JS-SEC-105): a
consumer that joins a running producer with an empty sequence store seeds the
scope with `updateSequence` or uses
`new SequenceValidator(maxInitialSequence, maxTolerableGap)`.
The consumer also caps how long an envelope may stay valid
(`ConsumePipeline.DEFAULT_MAX_ACCEPTANCE_WINDOW`, one hour, JS-SEC-094): an
envelope whose `expiresAt` lies further away, from its `issuedAt` or from now,
is rejected as `AcceptanceWindowExceeded`. Producers with a longer time to
live need the `ConsumePipeline` constructor that ends in
`Duration maxAcceptanceWindow`.

**Storing what was accepted (since 00.87.00, SC028).** `verify` commits the
envelope: it advances the sequence and marks the id as seen before it returns
`Valid`. If the component that keeps or forwards the envelope fails after
that, a retry of the same envelope is refused as `ReplayDetected` and the
event is lost. Hand the envelope on inside `verifyAndAccept` instead:

```java
Result<JCustosEventVerificationResult, ConsumeCommitFailure> outcome =
    consume.verifyAndAccept(envelope, Instant.now(), valid -> {
      try {
        return Result.success(envelopeStore.append(valid.envelope()));
      } catch (RuntimeException notStored) {
        return Result.failure(notStored);                // failure = nothing was kept
      }
    });
outcome.fold(
    result -> /* a rejection, or Valid: the sink took the envelope over */,
    failure -> failure.retryable()
        ? /* ROLLED_BACK: the producer may send the same envelope again */
        : /* REPLAY_MARK_KEPT or SEQUENCE_MOVED_ON: log, a retry is refused */);
```

When the sink reports a failure (or throws), the pipeline takes the commit
back: it forgets the replay mark (`JCustosEventReplayStore.forget`) and sets
the sequence back with a compare-and-set - to the previous value, or empty
for a fresh scope (`JCustosEventSequenceStore.compareAndClear`). The shipped
in-memory and Eclipse-Store stores implement both. **Own stores** keep the
non-writing defaults (`false`); the undo then stops at the first step it
cannot take and says so in `ConsumeCommitFailure.rollback()` - implement both
methods atomically to make store failures retryable. The contracts in
`jCustos-events-testkit` check them (`supportsForget()` /
`supportsCompareAndClear()` switch the checks to the defaults). A sink must
report a failure only if nothing was kept; broadcast or acknowledge after
`verifyAndAccept` returned `Valid`, not inside the sink.

**Grant producers only the tenants they serve (since 00.87.00, SL160).** The
tenant of a signed envelope is text the signer chooses; the key binds the
producer, not the tenant. `allow(producer, type)` admits that producer for
every tenant, so a leaked producer key can sign envelopes for any number of
invented tenants, and every one of them opens a new sequence scope on the
consumer. Where the tenants of a producer are known, grant them one by one:

```java
var policy = AllowListProducerPolicy.builder()
    .allowForTenant(producer, LoginSucceededEvent.TYPE, TenantId.of("acme"))
    .build();
```

The sequence stores are bounded as well: `new InMemorySequenceStore()` holds
at most `CapacityBound.DEFAULT_MAX_ENTRIES` (100 000) scopes,
`new InMemorySequenceStore(capacity)` a bound of your choice. A full store
refuses a *new* scope - the consumer rejects the envelope as
`SequenceViolation` and does not mark it seen, a publish throws an
`IllegalStateException` with `events/sequence-store-capacity-exceeded` - and
keeps serving the scopes it holds; it logs the code once at `WARN`, and
`size()` reports the current number. It never evicts a scope: an evicted scope
would accept its first sequence again. A consumer with more scopes than the
default sets the capacity explicitly.

**Key rotation and revocation (since 00.87.00, SL159).** After
`InMemoryKeyManagement.rotate(newKeyId)` the previous key verifies for
`DEFAULT_ROTATION_GRACE` (one hour, the default acceptance window) and is
`EXPIRED` afterwards - envelopes signed with it are rejected as `KeyExpired`.
`rotate(newKeyId, grace)` sets the window; `Duration.ZERO` retires the old key
at once. Up to 00.86 a rotated-out key was accepted for the life of the
process. A key that is known or suspected to be compromised is `revoke`d, which
takes effect immediately. `rotate` refuses a key id the manager has used
before (`IllegalArgumentException`).

**Dead-letter volume (since 00.87.00, SL158).** A dead-letter store keeps whole
envelopes, so besides the number of open records (`DEFAULT_CAPACITY`, 1 000)
it bounds their volume: `InMemoryDeadLetterStore.DEFAULT_MAX_RETAINED_BYTES`
(16 MiB), `new InMemoryDeadLetterStore(capacity, maxRetainedBytes)` for other
bounds. The oldest records are evicted until both bounds hold; a single
record larger than the whole budget is not kept but counted
(`oversizedCount()`, `WARN events/dead-letter-oversized`), and its rejection
is still announced on the bus. Raise the budget together with the body limit
of the transport if such envelopes must be kept.

## 6. Opt-in: persistence + REST/SSE bridge

* **Persistent, restart-safe stores** — add `jCustos-events-persistence-eclipsestore`
  and swap the in-memory stores for `EclipseStoreEventStorage.openAt(dir)`'s
  `replayStore()` / `sequenceStore()` / `envelopeStore()` / `deadLetterStore()`.
  Since 00.87.00 (SC027) one operation writes what it changed - a segment of
  a table, a slot or the last chunk of 256 envelopes - instead of the whole
  store, and the replay store drops expired markers on its write path, a few
  per write. Up to 00.86 every write stored the whole collection of its store
  and expired markers stayed until the store reached its ceiling of 100 000;
  on 00.86 and earlier call `replayStore().purgeExpired(Instant.now())`
  periodically (for instance every few minutes) to keep the store and its
  write cost small. The first open by 00.87.00 migrates the storage to the new
  layout; 00.86 cannot open it afterwards - take a `backupTo` before the
  upgrade (enterprise `docs/operations/backup-and-restore.md`).
  Since 00.87.00 the persistent stores carry the same bounds as the in-memory
  ones: `sequenceStore()` holds at most 100 000 scopes (`sequenceStore(int)`
  for another bound; a storage that already holds more keeps them and refuses
  new ones), and `deadLetterStore()` bounds the volume of its open records to
  16 MiB besides their number (`deadLetterStore(int, long)`; SL158, SL160).
* **REST/SSE bridge** — add `jCustos-events-rest`, register
  `SseStreamHttpHandler` at `GET /api/events/stream` (replay-from-cursor + live
  tail) and `EventPublishHttpHandler` at `POST /api/events` (permission-gated,
  runs the consume pipeline). The channel itself is secured by HTTPS / mTLS —
  the bridge does not encrypt it. Since 00.84.00 both handlers are built with
  a guard from `EventsRestGuard.of(resolver, permission)`, which runs the REST
  filter chain (JS-SEC-115): `SseStreamHttpHandler.builder(broadcaster, codec,
  guard).subscriptionScope(...)` delivers each subscriber only the tenants it
  may read (JS-SEC-102), and `EventPublishHttpHandler.builder(service,
  guard).producerBinding(...)` names the producers a caller may submit for —
  the deprecated constructors bind nobody, so every submission through them is
  refused (JS-SEC-101). Build the bridge's `EnvelopeWireCodec` with the bound
  your producers use: since 00.84.30 (SB54) a stored envelope the codec cannot
  encode is skipped by the live broadcast (`unencodableEnvelopeCount()`,
  `events-rest/sse-unencodable`) and by the replay
  (`events-rest/sse-replay-unencodable`) instead of ending the stream.
  Since 00.87.00 (SC028) a submission the event store could not take is
  answered `503 Service Unavailable` with `Retry-After` and can be sent again
  unchanged; since 00.87.00 (SC029) both handlers bound every blocking step of
  an exchange - the body read and the reply - by a request deadline (default
  ten seconds, `requestDeadline(Duration)`), and the stream handler refuses a
  `GET` with a body (`400`). The bridge guide in the enterprise repository
  (`docs/dx/5-minute-setup-event-exporters.md`, section 6) describes the
  server settings this assumes.

## 7. Feature flag

Emission from existing services is gated by `jcustos.events.bus.enabled`
(default off) via `FeatureFlaggedEventPublisher`, so legacy direct-audit
deployments are unaffected until you opt in.

---

All V00.75 types carry `@ExperimentalJCustosApi`; stable-API promotion is
staged for a later release after demo adoption.
