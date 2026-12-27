package eu.jsentinel.jcustos.events.bus;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import eu.jsentinel.jcustos.audit.AuditCorrelation;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.CorrelationId;
import eu.jsentinel.jcustos.events.api.EnvelopeFieldLimits;
import eu.jsentinel.jcustos.events.api.EventEnvelopeId;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.EventSequence;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.PayloadHashAlgorithm;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelopeBuilder;
import eu.jsentinel.jcustos.events.api.WellFormedText;
import eu.jsentinel.jcustos.events.codec.CanonicalJCustosEventPayload;
import eu.jsentinel.jcustos.events.codec.JCustosEventCanonicalizer;
import eu.jsentinel.jcustos.events.codec.PayloadCodec;
import eu.jsentinel.jcustos.events.keys.JCustosEventSigningKeyProvider;
import eu.jsentinel.jcustos.events.keys.SigningKeySnapshot;
import eu.jsentinel.jcustos.events.producer.JCustosEventProducerPolicy;
import eu.jsentinel.jcustos.events.replay.JCustosEventReplayStore;
import eu.jsentinel.jcustos.events.sequence.JCustosEventSequenceStore;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * The publish pipeline (Konzept §826): turns a {@link JCustosEvent} into a
 * signed {@link SignedJCustosEventEnvelope}. Stages, in order: complete
 * context, check producer policy, canonicalise payload, compute payload hash,
 * read the signing key, reserve sequence, build envelope, sign, mark replay
 * store, optionally append to the envelope store.
 *
 * <p>The sequence is reserved as late as the signature base allows and handed
 * back if a later stage fails (JS-SEC-108), so a publish that produces no
 * envelope does not leave a hole in the producer's sequence. An envelope that
 * was produced but could not be stored is handed back with {@link #abandon}.
 *
 * <p><strong>Ordering (SB53, since 00.84.30).</strong> The pipeline owns a
 * bounded table of striped locks, one stripe per tenant hash. Reserving,
 * signing and replay-marking run under the stripe of the event's tenant, and
 * the {@link DefaultJCustosEventBus} holds the same stripe while it appends the
 * envelope to the envelope store and hands it to the envelope taps. Within a
 * scope (tenant, producer) envelopes therefore leave a bus in ascending
 * sequence, however many threads publish. The guarantee holds per pipeline
 * instance: one producer id must not be served by two pipeline instances on
 * the same {@link JCustosEventSequenceStore}, because their locks would not
 * see each other.
 *
 * <p><strong>Field length (SB54, since 00.84.30).</strong> Every textual
 * field of the envelope is checked against a length bound
 * ({@link EnvelopeFieldLimits#DEFAULT_MAX_FIELD_LENGTH} unless configured)
 * before the sequence is reserved: the event id, event type, tenant, subject
 * and occurrence time the event supplies, and the signing key id, signature
 * algorithm id, payload content type, payload hash algorithm and payload hash
 * the wiring supplies. The producer id is checked once at construction, and
 * the bound must hold the fields the pipeline generates itself (random UUIDs
 * and timestamps, at most 37 code units).
 * The bound is the one the
 * {@link eu.jsentinel.jcustos.events.wire.EnvelopeWireCodec} applies on
 * encode and decode: an envelope this pipeline signs can be decoded by every
 * consumer with the same bound, and an over-long field is rejected with
 * {@link SelfObservabilityEvents#REASON_FIELD_TOO_LONG} instead of becoming
 * an envelope no consumer accepts — a hole that a strict consumer never gets
 * past. Producer and consumers must be configured with the same bound.
 *
 * <p><strong>Correlation id (F24, since 00.87.00).</strong> An event published
 * on a thread that works for a request — inside an {@link AuditCorrelation}
 * scope — is signed with the correlation id of that request, the id its audit
 * records and audit lines carry, so the envelope, the audit entry and the
 * proxy line can be joined. The id is read when the event is prepared, on the
 * publishing thread. Outside a scope, inside
 * {@link AuditCorrelation#withoutCorrelation}, or when the request's id is
 * longer than the field bound, the envelope gets a random id as before. The
 * id is part of the signature base like every other field; the wire format
 * is unchanged.
 *
 * <p><strong>Payload digest (SL163, since 00.87.00).</strong> The pipeline
 * signs only with a digest of {@link PayloadHashAlgorithm#DEFAULT_ALLOWED} —
 * the list every {@link ConsumePipeline} accepts by default — and refuses any
 * other at construction. A deliberate exception takes the constructor with
 * an explicit allow-list, and its consumers have to allow the digest too.
 *
 * <p><strong>Replay mark (SL164, since 00.87.00).</strong> The pipeline marks
 * its own envelopes in the replay store under its tenant and producer, as the
 * {@link ConsumePipeline} looks them up, so an instance that publishes and
 * consumes on one store recognises its own envelope when it comes back.
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
public final class PublishPipeline {

  /** Number of lock stripes per pipeline (SB53). */
  static final int SCOPE_LOCK_STRIPES = 64;

  private final JCustosEventSigningKeyProvider signingKeyProvider;
  private final JCustosEventCanonicalizer canonicalizer;
  private final PayloadCodec codec;
  private final PayloadHashAlgorithm hashAlgorithm;
  private final EventProducerId producerId;
  private final JCustosEventSequenceStore sequenceStore;
  private final JCustosEventReplayStore replayStore;
  private final JCustosEventProducerPolicy producerPolicy;
  private final Duration ttl;
  private final Supplier<Instant> clock;
  private final int maxFieldLength;

  /**
   * Longest value, in UTF-16 code units, of a field this pipeline generates
   * itself: the envelope and correlation ids are random UUIDs (36), issuedAt
   * and expiresAt are {@link Instant#toString()} values (at most 37, for
   * {@link Instant#MAX}). The field bound may not be smaller (SB54). A
   * correlation id taken from the request (F24) is checked against the bound
   * when the event is prepared and replaced by a random one if it is longer.
   */
  static final int GENERATED_FIELD_MAX_LENGTH = 37;
  // SB53 (CWE-362): bounded table of striped locks, indexed by the tenant's
  // hash — never an unbounded map per tenant. Two tenants on one stripe merely
  // serialise against each other; correctness only needs one tenant to map to
  // exactly one stripe.
  private final ReentrantLock[] scopeLocks = newScopeLocks();

  /**
   * @param ttl the time to live every envelope is signed with
   *     ({@code expiresAt = issuedAt + ttl}); must not be negative. A consumer
   *     rejects an envelope whose window exceeds its maximum acceptance window
   *     ({@link ConsumePipeline#DEFAULT_MAX_ACCEPTANCE_WINDOW} unless
   *     configured, ER27), so keep it within the consumers' maximum
   * @throws IllegalArgumentException if {@code ttl} is negative (since
   *     00.84.00 — such an envelope would end its acceptance window before it
   *     begins), if the producer id is longer than
   *     {@link EnvelopeFieldLimits#DEFAULT_MAX_FIELD_LENGTH} (since 00.84.30),
   *     or if {@code hashAlgorithm} is not in
   *     {@link PayloadHashAlgorithm#DEFAULT_ALLOWED} (since 00.87.00, SL163)
   */
  public PublishPipeline(JCustosEventSigningKeyProvider signingKeyProvider,
      JCustosEventCanonicalizer canonicalizer, PayloadCodec codec,
      PayloadHashAlgorithm hashAlgorithm, EventProducerId producerId,
      JCustosEventSequenceStore sequenceStore, JCustosEventReplayStore replayStore,
      JCustosEventProducerPolicy producerPolicy, Duration ttl, Supplier<Instant> clock) {
    this(signingKeyProvider, canonicalizer, codec, hashAlgorithm, producerId, sequenceStore,
        replayStore, producerPolicy, ttl, clock, EnvelopeFieldLimits.DEFAULT_MAX_FIELD_LENGTH);
  }

  /**
   * Creates a pipeline with an explicit field-length bound (SB54). Raise it
   * only for installations whose identifiers — typically subject ids — are
   * legitimately longer than the default, and configure every consumer's
   * {@link eu.jsentinel.jcustos.events.wire.EnvelopeWireCodec} with the same
   * value ({@code new EnvelopeWireCodec(maxFieldLength)}); otherwise the
   * consumers refuse what this pipeline signs.
   *
   * @param maxFieldLength the upper bound, in UTF-16 code units, for the event
   *     textual fields of every envelope; at least
   *     37, the length of the timestamps
   *     and random ids the pipeline generates
   * @throws IllegalArgumentException if {@code ttl} is negative, if
   *     {@code maxFieldLength} is less than
   *     37, if the producer id is longer
   *     than {@code maxFieldLength}, or if {@code hashAlgorithm} is not in
   *     {@link PayloadHashAlgorithm#DEFAULT_ALLOWED} (since 00.87.00, SL163)
   * @since 00.84.30
   */
  public PublishPipeline(JCustosEventSigningKeyProvider signingKeyProvider,
      JCustosEventCanonicalizer canonicalizer, PayloadCodec codec,
      PayloadHashAlgorithm hashAlgorithm, EventProducerId producerId,
      JCustosEventSequenceStore sequenceStore, JCustosEventReplayStore replayStore,
      JCustosEventProducerPolicy producerPolicy, Duration ttl, Supplier<Instant> clock,
      int maxFieldLength) {
    this(signingKeyProvider, canonicalizer, codec, hashAlgorithm, producerId, sequenceStore,
        replayStore, producerPolicy, ttl, clock, maxFieldLength,
        PayloadHashAlgorithm.DEFAULT_ALLOWED);
  }

  /**
   * Creates a pipeline with an explicit payload digest allow-list (SL163) — for
   * a deliberate exception from {@link PayloadHashAlgorithm#DEFAULT_ALLOWED}.
   * Every consumer of this producer has to allow the digest as well
   * ({@link ConsumePipeline}'s constructor with an allow-list); a
   * collision-weak digest such as MD5 or SHA-1 weakens the binding of every
   * payload this pipeline signs.
   *
   * @param maxFieldLength the upper bound, in UTF-16 code units, for the
   *     textual fields of every envelope; at least 37
   * @param allowedPayloadHashAlgorithms the digests this pipeline may sign
   *     with, compared by exact name; not empty
   * @throws IllegalArgumentException if {@code ttl} is negative, if
   *     {@code maxFieldLength} is less than 37, if the producer id is longer
   *     than {@code maxFieldLength}, if the allow-list is empty, or if
   *     {@code hashAlgorithm} is not in it
   * @since 00.87.00
   */
  public PublishPipeline(JCustosEventSigningKeyProvider signingKeyProvider,
      JCustosEventCanonicalizer canonicalizer, PayloadCodec codec,
      PayloadHashAlgorithm hashAlgorithm, EventProducerId producerId,
      JCustosEventSequenceStore sequenceStore, JCustosEventReplayStore replayStore,
      JCustosEventProducerPolicy producerPolicy, Duration ttl, Supplier<Instant> clock,
      int maxFieldLength, Set<PayloadHashAlgorithm> allowedPayloadHashAlgorithms) {
    Objects.requireNonNull(hashAlgorithm, "hashAlgorithm");
    // SL163 (CWE-327): never sign a payload binding that a default consumer refuses, nor one
    // with a collision-weak digest unless the wiring says so explicitly.
    Set<PayloadHashAlgorithm> allowed = ConsumePipeline.requireAllowList(
        allowedPayloadHashAlgorithms);
    if (!allowed.contains(hashAlgorithm)) {
      throw new IllegalArgumentException("payload hash algorithm " + hashAlgorithm.value()
          + " is not allowed; use one of " + allowed.stream()
              .map(PayloadHashAlgorithm::value).sorted().toList());
    }
    Objects.requireNonNull(ttl, "ttl");
    if (ttl.isNegative()) {
      throw new IllegalArgumentException("ttl must not be negative, was " + ttl);
    }
    this.signingKeyProvider = Objects.requireNonNull(signingKeyProvider, "signingKeyProvider");
    this.canonicalizer = Objects.requireNonNull(canonicalizer, "canonicalizer");
    this.codec = Objects.requireNonNull(codec, "codec");
    this.hashAlgorithm = Objects.requireNonNull(hashAlgorithm, "hashAlgorithm");
    this.producerId = Objects.requireNonNull(producerId, "producerId");
    this.sequenceStore = Objects.requireNonNull(sequenceStore, "sequenceStore");
    this.replayStore = Objects.requireNonNull(replayStore, "replayStore");
    this.producerPolicy = Objects.requireNonNull(producerPolicy, "producerPolicy");
    this.ttl = Objects.requireNonNull(ttl, "ttl");
    this.clock = Objects.requireNonNull(clock, "clock");
    this.maxFieldLength = EnvelopeFieldLimits.requireValidBound(maxFieldLength);
    // SB54: the envelope id, correlation id and timestamps are generated in
    // seal(), after the reservation - the bound must hold them by construction.
    if (maxFieldLength < GENERATED_FIELD_MAX_LENGTH) {
      throw new IllegalArgumentException("maxFieldLength must be >= "
          + GENERATED_FIELD_MAX_LENGTH + " to hold the generated ids and timestamps, was "
          + maxFieldLength);
    }
    // SB54: the producer id is the same for every envelope - an over-long one
    // is a wiring error, not a per-event rejection.
    if (!EnvelopeFieldLimits.fits(producerId.value(), maxFieldLength)) {
      throw new IllegalArgumentException("producerId is too long: "
          + producerId.value().length() + " characters, at most " + maxFieldLength
          + " are accepted");
    }
  }

  /**
   * @return the upper bound, in UTF-16 code units, for the textual fields of
   *     the envelopes this pipeline signs (SB54)
   */
  int maxFieldLength() {
    return maxFieldLength;
  }

  /**
   * Runs the pipeline and returns the signed envelope.
   *
   * <p>Reserving, signing and the replay mark run under the scope lock of the
   * event's tenant (SB53), so concurrent callers of this pipeline receive
   * their envelopes' sequences in the order in which they were signed. A
   * caller that delivers envelopes itself (instead of through a
   * {@link DefaultJCustosEventBus}) has to keep that order on its own way out.
   *
   * @param event the event to wrap
   * @return the signed envelope
   * @throws EventPublishException if the producer may not publish this type,
   *     if the event's id, type, tenant or subject is not well-formed
   *     UTF-16 (JS-SEC-111), or if a textual envelope field — one of those
   *     four, the occurrence time, or the key id, signature algorithm,
   *     payload content type or payload hash the wiring supplies — is longer
   *     than the field bound (SB54, since 00.84.30);
   *     {@link EventPublishException#reason()} tells the three apart, and no
   *     sequence is reserved in any of these cases
   */
  public SignedJCustosEventEnvelope toEnvelope(JCustosEvent event) {
    PreparedEvent prepared = prepare(event);
    ReentrantLock lock = scopeLock(prepared.tenantId());
    lock.lock();
    try {
      return seal(prepared);
    } finally {
      lock.unlock();
    }
  }

  /**
   * The sequence-independent part of a publish (SB53): policy check,
   * well-formedness, canonicalisation, payload encoding, hashing and the key
   * snapshot. Runs outside the scope lock; whatever fails here consumes no
   * sequence.
   */
  PreparedEvent prepare(JCustosEvent event) {
    Objects.requireNonNull(event, "event");
    TenantId tenantId = event.tenantId();

    if (!producerPolicy.mayPublish(producerId, event.eventType(), tenantId)) {
      throw new EventPublishException("Producer " + producerId.value()
          + " may not publish " + event.eventType().value()
          + " for tenant " + tenantId.value());
    }

    // JS-SEC-111 (CWE-176): the four fields the event contributes to the signed
    // envelope must have exactly one UTF-8 encoding. Checked here, as a typed
    // rejection the bus reports, rather than left to the envelope constructor.
    requireWellFormed("eventId", event.eventId().value());
    requireWellFormed("eventType", event.eventType().value());
    requireWellFormed("tenantId", tenantId.value());
    requireWellFormed("subjectId", event.subjectId().value());

    // SB54 (CWE-754, CWE-1284): the same four fields must fit the bound every
    // consumer's EnvelopeWireCodec applies. An envelope with a longer field
    // would be numbered and signed here and refused on decode there - a hole
    // in the sequence that a strict consumer never gets past.
    requireWithinBound("eventId", event.eventId().value());
    requireWithinBound("eventType", event.eventType().value());
    requireWithinBound("tenantId", tenantId.value());
    requireWithinBound("subjectId", event.subjectId().value());
    if (event.occurredAt() != null) {
      // a missing occurrence time is left to the envelope builder, as before
      requireWithinBound("occurredAt", event.occurredAt().toString());
    }

    // JS-SEC-108 (CWE-754): everything that can fail without a sequence runs
    // BEFORE the reservation — canonicalisation, payload encoding, hashing and
    // the key access. A sequence that was reserved and then lost to an
    // exception is a hole in the producer's stream, and a strict consumer
    // rejects every later envelope behind a hole.
    CanonicalJCustosEventPayload payload = canonicalizer.canonicalize(event);
    byte[] canonicalPayload = codec.encode(payload);
    String canonicalPayloadHash = PayloadDigest.hash(hashAlgorithm, canonicalPayload);

    // R00: exactly ONE key snapshot per publish — the keyId stamp and the
    // signing key come from the same consistent read, so a concurrent key
    // rotation between the builder stage and the sign stage can never yield an
    // envelope stamped keyId=OLD but signed with NEW private material.
    SigningKeySnapshot signingKey = signingKeyProvider.signingSnapshot();
    // SB54: the wiring contributes text fields as well - key id, algorithm and
    // payload descriptors. A key provider, signature algorithm or payload codec
    // with an over-long id must not produce envelopes no consumer can decode.
    requireWithinBound("keyId", signingKey.keyId().value());
    requireWithinBound("signatureAlgorithm", signingKey.algorithm().id().value());
    requireWithinBound("payloadContentType", codec.contentType().value());
    requireWithinBound("payloadHashAlgorithm", hashAlgorithm.value());
    requireWithinBound("canonicalPayloadHash", canonicalPayloadHash);
    return new PreparedEvent(event, tenantId, canonicalPayload, canonicalPayloadHash,
        signingKey, correlationId());
  }

  /**
   * F24: the correlation id of the request the publishing thread works for,
   * or a random one outside a request. Read here, on the publishing thread,
   * because the scope is thread-bound. An id longer than the field bound
   * would make an envelope no consumer decodes; it is not taken, and the
   * envelope gets a random id as an event outside a request does. The value
   * space of {@link AuditCorrelation} ({@code [A-Za-z0-9._:-]}, at most 128
   * characters) is well-formed text, so no further check is needed.
   */
  private CorrelationId correlationId() {
    return AuditCorrelation.current()
        .filter(id -> EnvelopeFieldLimits.fits(id, maxFieldLength))
        .map(CorrelationId::of)
        .orElseGet(CorrelationId::random);
  }

  /**
   * The sequence-dependent part of a publish (SB53): reserve, build, sign and
   * replay-mark. The caller holds {@link #scopeLock} of the prepared tenant,
   * so no later sequence of the scope can be reserved while this runs and the
   * hand-back on failure is exact.
   */
  SignedJCustosEventEnvelope seal(PreparedEvent prepared) {
    JCustosEvent event = prepared.event();
    TenantId tenantId = prepared.tenantId();
    SigningKeySnapshot signingKey = prepared.signingKey();
    Instant now = clock.get();

    EventSequence sequence = reserveSequence(tenantId);
    try {
      SignedJCustosEventEnvelopeBuilder builder = SignedJCustosEventEnvelopeBuilder.create()
          .envelopeId(EventEnvelopeId.random())
          .eventId(event.eventId())
          .eventType(event.eventType())
          .tenantId(tenantId)
          .subjectId(event.subjectId())
          .producerId(producerId)
          .occurredAt(event.occurredAt())
          .issuedAt(now)
          .expiresAt(now.plus(ttl))
          .correlationId(prepared.correlationId())
          .sequence(sequence)
          .keyId(signingKey.keyId())
          .signatureAlgorithm(signingKey.algorithm().id())
          .payloadContentType(codec.contentType())
          .payloadHashAlgorithm(hashAlgorithm)
          .canonicalPayloadHash(prepared.canonicalPayloadHash())
          .canonicalPayload(prepared.canonicalPayload())
          .signature(new byte[]{0});

      byte[] signatureBase = EnvelopeSignatureBase.compute(builder.build());
      byte[] signature = signingKey.algorithm().sign(signatureBase, signingKey.privateKey());
      SignedJCustosEventEnvelope envelope = builder.signature(signature).build();

      // SL164: under the origin, as the ConsumePipeline looks it up
      replayStore.markSeen(tenantId, producerId, envelope.envelopeId(), envelope.expiresAt());
      return envelope;
    } catch (RuntimeException failure) {
      // The sequence is part of the signature base, so it has to be reserved
      // before signing. If building, signing or the replay mark fails, no
      // envelope leaves this method — hand the reservation back so the next
      // publish reuses it. Under the scope lock no later sequence of this
      // pipeline can exist yet, so the hand-back succeeds (SB53); only another
      // pipeline instance on the same sequence store could still prevent it.
      try {
        sequenceStore.releaseReservation(tenantId, producerId, sequence);
      } catch (RuntimeException releaseFailure) {
        failure.addSuppressed(releaseFailure);
      }
      throw failure;
    }
  }

  /**
   * The scope lock of a tenant (SB53): one stripe of a bounded table. Held
   * around {@link #seal} by {@link #toEnvelope}, and by the
   * {@link DefaultJCustosEventBus} around seal, store append and envelope
   * fan-out. Re-entrant, so {@link #toEnvelope} may run while the bus already
   * holds it.
   */
  ReentrantLock scopeLock(TenantId tenantId) {
    return scopeLocks[Math.floorMod(tenantId.hashCode(), SCOPE_LOCK_STRIPES)];
  }

  private static ReentrantLock[] newScopeLocks() {
    ReentrantLock[] locks = new ReentrantLock[SCOPE_LOCK_STRIPES];
    for (int i = 0; i < locks.length; i++) {
      locks[i] = new ReentrantLock();
    }
    return locks;
  }

  /**
   * Result of {@link #prepare}: everything the signed envelope needs except
   * the sequence, the timestamps, the envelope id and the signature.
   * {@code correlationId} is the id of the request the event was published in
   * (F24), or a random one outside a request.
   */
  record PreparedEvent(JCustosEvent event, TenantId tenantId, byte[] canonicalPayload,
      String canonicalPayloadHash, SigningKeySnapshot signingKey,
      CorrelationId correlationId) {
  }

  /**
   * Hands back the sequence of an envelope this pipeline produced that will
   * never be delivered (JS-SEC-108) — the caller could not store it, so it is
   * neither fanned out nor sent. Without this a strict consumer
   * ({@code maxTolerableGap} 0, {@code REJECT}) rejects every later envelope of
   * the producer, because the abandoned sequence is a hole it never sees.
   *
   * <p>Call it only when the envelope demonstrably went nowhere: a sequence
   * handed back is reserved again by the next publish, so an envelope that was
   * stored or sent after all would share its sequence with that next envelope,
   * and a consumer would reject one of the two as a repeat. The
   * {@link DefaultJCustosEventBus} calls it when
   * {@link eu.jsentinel.jcustos.events.store.JCustosEventEnvelopeStore#append}
   * throws, which by that method's contract means nothing was stored.
   *
   * <p>Called under the scope lock of the envelope's tenant — as the
   * {@link DefaultJCustosEventBus} does (SB53, since 00.84.30) — the hand-back
   * is exact: no later sequence of this pipeline can have been reserved, so
   * {@code true} is returned. {@code false} remains possible when the call is
   * made without that lock while a concurrent publish already reserved a later
   * sequence, or when another pipeline instance serves the same producer on
   * the same sequence store; the hole stays then (see
   * {@link JCustosEventSequenceStore#releaseReservation}).
   *
   * @param envelope an envelope returned by {@link #toEnvelope} of this pipeline
   * @return {@code true} iff the sequence was handed back
   * @throws IllegalArgumentException if the envelope names another producer
   * @since 00.84.00
   */
  public boolean abandon(SignedJCustosEventEnvelope envelope) {
    Objects.requireNonNull(envelope, "envelope");
    if (!producerId.equals(envelope.producerId())) {
      throw new IllegalArgumentException(
          "Only an envelope of this pipeline's producer can be abandoned");
    }
    return sequenceStore.releaseReservation(envelope.tenantId(), producerId,
        envelope.sequence());
  }

  // The message names the field only: the value is caller-supplied and, being
  // malformed, not printable anyway.
  private static void requireWellFormed(String field, String value) {
    if (!WellFormedText.isWellFormed(value)) {
      throw new EventPublishException("Event field '" + field
          + "' is not well-formed UTF-16 (unpaired surrogate) and cannot be signed",
          SelfObservabilityEvents.REASON_MALFORMED_TEXT);
    }
  }

  // SB54: the message names the field and the lengths only, never the value -
  // it is caller-supplied and may come from untrusted input.
  private void requireWithinBound(String field, String value) {
    if (!EnvelopeFieldLimits.fits(value, maxFieldLength)) {
      throw new EventPublishException("Event field '" + field + "' is too long: "
          + value.length() + " characters, at most " + maxFieldLength + " are accepted",
          SelfObservabilityEvents.REASON_FIELD_TOO_LONG);
    }
  }

  private EventSequence reserveSequence(TenantId tenantId) {
    // R011: a single atomic reservation — read+advance+write as one step — so two
    // publishers for the same (tenant, producer) can never get the same sequence.
    return sequenceStore.reserveNext(tenantId, producerId);
  }
}
