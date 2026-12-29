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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.EventSequence;
import eu.jsentinel.jcustos.events.api.KeyId;
import eu.jsentinel.jcustos.events.api.PayloadContentType;
import eu.jsentinel.jcustos.events.api.PayloadHashAlgorithm;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.codec.CanonicalJCustosEventPayload;
import eu.jsentinel.jcustos.events.codec.CanonicalJsonPayloadCodec;
import eu.jsentinel.jcustos.events.codec.PayloadCodec;
import eu.jsentinel.jcustos.events.keys.JCustosEventVerificationKeyResolver;
import eu.jsentinel.jcustos.events.keys.KeyStatus;
import eu.jsentinel.jcustos.events.producer.JCustosEventProducerPolicy;
import eu.jsentinel.jcustos.events.replay.JCustosEventReplayStore;
import eu.jsentinel.jcustos.events.sequence.JCustosEventSequenceStore;
import eu.jsentinel.jcustos.events.sequence.SequenceDecision;
import eu.jsentinel.jcustos.events.sequence.SequenceState;
import eu.jsentinel.jcustos.events.sequence.SequenceValidator;
import eu.jsentinel.jcustos.events.sequence.SequenceViolationStrategy;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithm;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithms;

import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The consume pipeline (Konzept §849-§871): verifies an incoming envelope and
 * returns a differentiated {@link JCustosEventVerificationResult}. Stages run
 * as read-only gates first — resolve key, check key status, check payload hash,
 * verify signature, check the key-to-producer binding, check time window,
 * replay {@code hasSeen}, sequence decision, producer policy, payload metadata
 * — and only when every gate passes are the two side effects committed
 * (sequence compare-and-advance first, then replay {@code markSeen}). An
 * envelope is {@link JCustosEventVerificationResult.Valid} only when every gate
 * passes.
 *
 * <p>Committing the side effects last (V00.75.10) means an envelope that fails a
 * later gate never poisons the replay store nor advances the per-producer
 * sequence. Within the commit, the sequence CAS runs first and {@code markSeen}
 * only after a successful CAS (V00.80.00, R04): a CAS-losing envelope is
 * rejected without a replay-store entry, so its later legitimate reprocessing
 * is not misclassified as {@code ReplayDetected}.
 *
 * <p>Commit and hand-on as one unit (SC028, since 00.87.00):
 * {@link #verifyAndAccept(SignedJCustosEventEnvelope, Instant, AcceptedEnvelopeSink)}
 * hands the accepted envelope to a sink — an envelope store, say — and takes
 * the commit back when the sink does not take the envelope over, so the
 * producer's retry is accepted rather than rejected as a replay. Up to 00.86 a
 * caller that stored the envelope after {@link #verify} lost it for good when
 * the store failed.
 *
 * <p>Two gates were added in 00.84.00. The <em>key-to-producer binding</em>
 * (JS-SEC-101) asks the key resolver whether the verifying key may vouch for
 * the producer the envelope claims; until it passes, nothing in the envelope
 * is attributable to anyone. The <em>payload metadata check</em> (JS-SEC-107)
 * decodes the canonical payload with the codec registered for its content
 * type, requires it to be canonical — re-encoding the decoded payload must
 * reproduce the signed bytes, so no reader can decode it differently — and
 * compares the fields it repeats — event type, event id, tenant, subject,
 * time — with the signed envelope, so the producer policy, which is decided
 * on the envelope, also holds for the payload a consumer acts on.
 *
 * <p>The <em>acceptance-window bound</em> (ER27, CWE-770) is part of the time
 * window check. The producer chooses {@code expiresAt}, and the replay store
 * remembers an accepted envelope id until then. An envelope whose declared
 * window ({@code expiresAt - issuedAt}) or remaining window
 * ({@code expiresAt - now}) is longer than {@link #maxAcceptanceWindow()} is
 * rejected as {@link JCustosEventVerificationResult.AcceptanceWindowExceeded}
 * before any side effect, so the pipeline never asks the replay store to keep
 * an id longer than that maximum. The default is
 * {@link #DEFAULT_MAX_ACCEPTANCE_WINDOW}; it must cover the time to live the
 * producers sign with.
 *
 * <p>The <em>payload digest allow-list</em> (SL163, CWE-327, since 00.87.00)
 * runs before the payload hash is computed: an envelope whose
 * {@code payloadHashAlgorithm} is not one of {@link #allowedPayloadHashAlgorithms()}
 * — {@link PayloadHashAlgorithm#DEFAULT_ALLOWED} unless configured, names
 * compared exactly — is rejected as
 * {@link JCustosEventVerificationResult.InvalidSignature} with the reason
 * {@link #REASON_UNSUPPORTED_PAYLOAD_HASH_ALGORITHM} (decision SL163-D1). Up
 * to 00.86.00 any JCA digest bound the payload, MD5 and SHA-1 included.
 *
 * <p>The <em>replay scope</em> (SL164, CWE-694, since 00.87.00): the replay
 * store is asked and marked under the verified tenant and producer of the
 * envelope, not under the bare envelope id the signer chose — see
 * {@link JCustosEventReplayStore}. One producer can no longer occupy the id of
 * another producer's envelope and so have the genuine envelope rejected as
 * {@code ReplayDetected}. {@code ReplayDetected} still names the envelope id
 * of the envelope.
 *
 * <p>The <em>high-water mark</em> (SC104, CWE-778, since 00.87.00): the
 * sequence commit writes the larger of the observed and the incoming
 * sequence, so an envelope accepted as a repeat or a roll-back under
 * {@link SequenceViolationStrategy#ACCEPT_WITH_WARNING} leaves the stored
 * sequence where it is. Up to 00.86.00 it lowered it: the old envelopes behind
 * the first one passed as in order without a warning, and the next genuine
 * envelope was reported as a gap.
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
public final class ConsumePipeline implements HasLogger {

  /**
   * {@link JCustosEventVerificationResult.PayloadMetadataMismatch#field()}:
   * no codec is registered for the envelope's payload content type.
   *
   * @since 00.84.00
   */
  public static final String FIELD_PAYLOAD_CONTENT_TYPE = "payloadContentType";

  /**
   * {@link JCustosEventVerificationResult.PayloadMetadataMismatch#field()}:
   * the payload could not be decoded, or it is not in the canonical form its
   * codec writes — re-encoding the decoded payload does not reproduce the
   * signed bytes (duplicate keys, other escapes, whitespace, key order).
   *
   * @since 00.84.00
   */
  public static final String FIELD_PAYLOAD = "canonicalPayload";

  /**
   * {@link JCustosEventVerificationResult.PayloadMetadataMismatch#field()}:
   * the payload's event type differs.
   *
   * @since 00.84.00
   */
  public static final String FIELD_EVENT_TYPE = "eventType";

  /**
   * {@link JCustosEventVerificationResult.PayloadMetadataMismatch#field()}:
   * the payload's event id differs.
   *
   * @since 00.84.00
   */
  public static final String FIELD_EVENT_ID = "eventId";

  /**
   * {@link JCustosEventVerificationResult.PayloadMetadataMismatch#field()}:
   * the payload's tenant differs.
   *
   * @since 00.84.00
   */
  public static final String FIELD_TENANT_ID = "tenantId";

  /**
   * {@link JCustosEventVerificationResult.PayloadMetadataMismatch#field()}:
   * the payload's subject differs.
   *
   * @since 00.84.00
   */
  public static final String FIELD_SUBJECT_ID = "subjectId";

  /**
   * {@link JCustosEventVerificationResult.PayloadMetadataMismatch#field()}:
   * the payload's business time differs.
   *
   * @since 00.84.00
   */
  public static final String FIELD_OCCURRED_AT = "occurredAt";

  /**
   * Default for the longest acceptance window this consumer accepts (ER27):
   * one hour. Both the window an envelope declares
   * ({@code expiresAt - issuedAt}) and the window left at verification
   * ({@code expiresAt - now}) must fit into it, and it is the longest time
   * the pipeline asks the replay store to remember an envelope id. It is
   * twelve times the five-minute time to live of the documented publish
   * set-up; a consumer of producers that sign with a longer time to live
   * raises it through
   * {@link #ConsumePipeline(JCustosEventVerificationKeyResolver, SignatureAlgorithms,
   * JCustosEventReplayStore, JCustosEventSequenceStore, SequenceValidator,
   * SequenceViolationStrategy, JCustosEventProducerPolicy, Collection, Duration)}.
   *
   * @since 00.84.00
   */
  public static final Duration DEFAULT_MAX_ACCEPTANCE_WINDOW = Duration.ofHours(1);

  /**
   * {@link JCustosEventVerificationResult.InvalidSignature#reason()} of an
   * envelope whose payload digest is not in the allow-list of this consumer
   * (SL163).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String REASON_UNSUPPORTED_PAYLOAD_HASH_ALGORITHM =
      "unsupported payload hash algorithm";

  private static final String HINT_LOST_ENVELOPES =
      "Check the producer and the transport path for lost envelopes.";
  private static final String HINT_REPEATED_ENVELOPE =
      "The envelope is a late or repeated one - check the transport path for reordering and"
          + " for a replay the replay store no longer recognises (a replay store that lost its"
          + " state, or one less durable than the sequence store).";

  private record PayloadCheck(CanonicalJCustosEventPayload payload, String mismatch) {
  }

  private final JCustosEventVerificationKeyResolver keyResolver;
  private final SignatureAlgorithms signatureAlgorithms;
  private final JCustosEventReplayStore replayStore;
  private final JCustosEventSequenceStore sequenceStore;
  private final SequenceValidator sequenceValidator;
  private final SequenceViolationStrategy sequenceStrategy;
  private final JCustosEventProducerPolicy producerPolicy;
  private final Map<PayloadContentType, PayloadCodec> payloadCodecs;
  private final Duration maxAcceptanceWindow;
  private final Set<PayloadHashAlgorithm> allowedPayloadHashAlgorithms;
  private final AtomicLong acceptedSequenceAnomalies = new AtomicLong();

  /**
   * Creates a pipeline that decodes payloads with the
   * {@link CanonicalJsonPayloadCodec} — the codec the publish side uses by
   * default. An envelope with any other payload content type is rejected, and
   * so is an envelope whose acceptance window exceeds
   * {@link #DEFAULT_MAX_ACCEPTANCE_WINDOW}.
   */
  public ConsumePipeline(JCustosEventVerificationKeyResolver keyResolver,
      SignatureAlgorithms signatureAlgorithms, JCustosEventReplayStore replayStore,
      JCustosEventSequenceStore sequenceStore, SequenceValidator sequenceValidator,
      SequenceViolationStrategy sequenceStrategy, JCustosEventProducerPolicy producerPolicy) {
    this(keyResolver, signatureAlgorithms, replayStore, sequenceStore, sequenceValidator,
        sequenceStrategy, producerPolicy, List.of(new CanonicalJsonPayloadCodec()));
  }

  /**
   * Creates a pipeline that rejects an envelope whose acceptance window
   * exceeds {@link #DEFAULT_MAX_ACCEPTANCE_WINDOW}.
   *
   * @param payloadCodecs the codecs this consumer decodes payloads with, keyed
   *     by their {@link PayloadCodec#contentType()}; an envelope whose content
   *     type has no codec here is rejected (JS-SEC-107)
   * @throws IllegalArgumentException if two codecs claim the same content type
   * @since 00.84.00
   */
  public ConsumePipeline(JCustosEventVerificationKeyResolver keyResolver,
      SignatureAlgorithms signatureAlgorithms, JCustosEventReplayStore replayStore,
      JCustosEventSequenceStore sequenceStore, SequenceValidator sequenceValidator,
      SequenceViolationStrategy sequenceStrategy, JCustosEventProducerPolicy producerPolicy,
      Collection<? extends PayloadCodec> payloadCodecs) {
    this(keyResolver, signatureAlgorithms, replayStore, sequenceStore, sequenceValidator,
        sequenceStrategy, producerPolicy, payloadCodecs, DEFAULT_MAX_ACCEPTANCE_WINDOW);
  }

  /**
   * @param payloadCodecs the codecs this consumer decodes payloads with, keyed
   *     by their {@link PayloadCodec#contentType()}; an envelope whose content
   *     type has no codec here is rejected (JS-SEC-107)
   * @param maxAcceptanceWindow the longest acceptance window this consumer
   *     accepts (ER27): an envelope whose declared window
   *     ({@code expiresAt - issuedAt}) or remaining window
   *     ({@code expiresAt - now}) is longer is rejected as
   *     {@link JCustosEventVerificationResult.AcceptanceWindowExceeded}. It
   *     must cover the time to live the producers sign with plus the clock
   *     drift between producer and consumer, and it is the longest time the
   *     replay store is asked to remember an envelope id; positive
   * @throws IllegalArgumentException if two codecs claim the same content
   *     type, or if {@code maxAcceptanceWindow} is zero or negative
   * @since 00.84.00
   */
  public ConsumePipeline(JCustosEventVerificationKeyResolver keyResolver,
      SignatureAlgorithms signatureAlgorithms, JCustosEventReplayStore replayStore,
      JCustosEventSequenceStore sequenceStore, SequenceValidator sequenceValidator,
      SequenceViolationStrategy sequenceStrategy, JCustosEventProducerPolicy producerPolicy,
      Collection<? extends PayloadCodec> payloadCodecs, Duration maxAcceptanceWindow) {
    this(keyResolver, signatureAlgorithms, replayStore, sequenceStore, sequenceValidator,
        sequenceStrategy, producerPolicy, payloadCodecs, maxAcceptanceWindow,
        PayloadHashAlgorithm.DEFAULT_ALLOWED);
  }

  /**
   * Creates a pipeline with an explicit payload digest allow-list (SL163).
   * Extend {@link PayloadHashAlgorithm#DEFAULT_ALLOWED} only knowingly — for
   * instance to verify archived envelopes of a producer that signed with
   * another digest before 00.87.00; a collision-weak digest such as MD5 or
   * SHA-1 lets the holder of a producer key sign one envelope that is valid
   * for two different payloads.
   *
   * @param payloadCodecs the codecs this consumer decodes payloads with
   *     (JS-SEC-107)
   * @param maxAcceptanceWindow the longest acceptance window this consumer
   *     accepts (ER27); positive
   * @param allowedPayloadHashAlgorithms the payload digests this consumer
   *     accepts, compared by exact name; not empty
   * @throws IllegalArgumentException if two codecs claim the same content
   *     type, if {@code maxAcceptanceWindow} is zero or negative, or if
   *     {@code allowedPayloadHashAlgorithms} is empty
   * @since 00.87.00
   */
  public ConsumePipeline(JCustosEventVerificationKeyResolver keyResolver,
      SignatureAlgorithms signatureAlgorithms, JCustosEventReplayStore replayStore,
      JCustosEventSequenceStore sequenceStore, SequenceValidator sequenceValidator,
      SequenceViolationStrategy sequenceStrategy, JCustosEventProducerPolicy producerPolicy,
      Collection<? extends PayloadCodec> payloadCodecs, Duration maxAcceptanceWindow,
      Set<PayloadHashAlgorithm> allowedPayloadHashAlgorithms) {
    this.allowedPayloadHashAlgorithms = requireAllowList(allowedPayloadHashAlgorithms);
    Objects.requireNonNull(maxAcceptanceWindow, "maxAcceptanceWindow");
    if (maxAcceptanceWindow.isZero() || maxAcceptanceWindow.isNegative()) {
      throw new IllegalArgumentException("maxAcceptanceWindow must be positive, was "
          + maxAcceptanceWindow);
    }
    this.maxAcceptanceWindow = maxAcceptanceWindow;
    this.keyResolver = Objects.requireNonNull(keyResolver, "keyResolver");
    this.signatureAlgorithms = Objects.requireNonNull(signatureAlgorithms, "signatureAlgorithms");
    this.replayStore = Objects.requireNonNull(replayStore, "replayStore");
    this.sequenceStore = Objects.requireNonNull(sequenceStore, "sequenceStore");
    this.sequenceValidator = Objects.requireNonNull(sequenceValidator, "sequenceValidator");
    this.sequenceStrategy = Objects.requireNonNull(sequenceStrategy, "sequenceStrategy");
    this.producerPolicy = Objects.requireNonNull(producerPolicy, "producerPolicy");
    Objects.requireNonNull(payloadCodecs, "payloadCodecs");
    Map<PayloadContentType, PayloadCodec> codecs = new HashMap<>();
    for (PayloadCodec codec : payloadCodecs) {
      Objects.requireNonNull(codec, "payloadCodec");
      if (codecs.putIfAbsent(codec.contentType(), codec) != null) {
        throw new IllegalArgumentException("more than one payload codec for content type "
            + codec.contentType().value());
      }
    }
    this.payloadCodecs = Map.copyOf(codecs);
  }

  /**
   * Under {@link SequenceViolationStrategy#ACCEPT_WITH_WARNING} this count is
   * the remaining safeguard against repeats and roll-backs, so monitor it
   * there. Since 00.87.00 (SC104) every accepted repeat or roll-back counts:
   * the high-water mark no longer drops with it, so a run of old envelopes
   * cannot pass as in order behind the first one.
   *
   * @return how many envelopes were accepted although their sequence was not
   *     the next expected one — a gap within the validator's tolerance, or any
   *     violation under {@link SequenceViolationStrategy#ACCEPT_WITH_WARNING}.
   *     Each one is also logged as {@code events/sequence-anomaly-accepted}
   * @since 00.84.00
   */
  public long acceptedSequenceAnomalyCount() {
    return acceptedSequenceAnomalies.get();
  }

  /**
   * @return the longest acceptance window this consumer accepts — and with it
   *     the longest time this pipeline asks the replay store to remember an
   *     envelope id (ER27)
   * @since 00.84.00
   */
  public Duration maxAcceptanceWindow() {
    return maxAcceptanceWindow;
  }

  /**
   * @return the payload digests this consumer accepts (SL163), immutable
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Set<PayloadHashAlgorithm> allowedPayloadHashAlgorithms() {
    return allowedPayloadHashAlgorithms;
  }

  /**
   * Checks and copies a payload digest allow-list (SL163); shared with the
   * publish pipeline.
   */
  static Set<PayloadHashAlgorithm> requireAllowList(Set<PayloadHashAlgorithm> allowed) {
    Objects.requireNonNull(allowed, "allowedPayloadHashAlgorithms");
    Set<PayloadHashAlgorithm> copy = Set.copyOf(allowed);
    if (copy.isEmpty()) {
      throw new IllegalArgumentException(
          "allowedPayloadHashAlgorithms must name at least one digest");
    }
    return copy;
  }

  /**
   * Verifies an incoming envelope and, when every gate passes, commits it:
   * the per-producer sequence is advanced and the envelope id is marked seen.
   * The method is <strong>not</strong> read-only — a {@code Valid} result means
   * the envelope has been consumed, and the same envelope is rejected as a
   * replay from then on.
   *
   * <p>A caller that hands the accepted envelope on afterwards — appends it to
   * an envelope store, forwards it — and can fail doing so must use
   * {@link #verifyAndAccept(SignedJCustosEventEnvelope, Instant, AcceptedEnvelopeSink)}
   * instead: there the commit is taken back when the hand-on fails, so the
   * producer's retry is accepted. After {@code verify} a failed hand-on loses
   * the envelope for good, and its retry raises a false replay alarm (SC028).
   *
   * <p>SC028: should the replay store throw while it marks the envelope, the
   * sequence advance is taken back before the exception propagates, so that a
   * retry is not refused as a sequence violation.
   *
   * @param envelope the envelope to verify
   * @param now the current instant (for the expiry check and the
   *     acceptance-window bound)
   * @return the verification result
   */
  public JCustosEventVerificationResult verify(SignedJCustosEventEnvelope envelope,
      Instant now) {
    Objects.requireNonNull(envelope, "envelope");
    Objects.requireNonNull(now, "now");
    Gate gate = runGates(envelope, now);
    if (gate.rejection() != null) {
      return gate.rejection();
    }
    TenantId tenantId = envelope.tenantId();
    EventProducerId producerId = envelope.producerId();
    EventSequence committed = commitTarget(gate.last(), envelope.sequence());
    if (!sequenceStore.compareAndAdvance(tenantId, producerId, gate.last(), committed)) {
      return new JCustosEventVerificationResult.SequenceViolation(
          tenantId, producerId, expectedAfter(gate.last()), envelope.sequence());
    }
    boolean marked;
    try {
      marked = replayStore.markSeen(tenantId, producerId, envelope.envelopeId(),
          envelope.expiresAt());
    } catch (RuntimeException | Error markFailure) {
      // SC028: the sequence was advanced for an envelope that is not marked; left as it is,
      // the retry of the envelope would be refused as a sequence violation.
      rollBackSequence(envelope, gate.last(), committed);
      throw markFailure;
    }
    if (!marked) {
      return new JCustosEventVerificationResult.ReplayDetected(envelope.envelopeId());
    }
    reportIfAnomalous(envelope, gate);
    return new JCustosEventVerificationResult.Valid(envelope, gate.payload());
  }

  /**
   * Verifies an incoming envelope, commits it and hands it to {@code sink} —
   * commit and hand-on as one unit (SC028). Use it wherever the accepted
   * envelope is stored or forwarded after the verification, as the REST bridge
   * of the enterprise edition stores it in its envelope store.
   *
   * <p>The gates and the commit are those of {@link #verify}. Then the sink
   * receives the {@code Valid} result. If it answers with a failure or throws
   * a {@link RuntimeException}, the commit is taken back in reverse order:
   * first the replay mark ({@link JCustosEventReplayStore#forget}), and only
   * when that succeeded the sequence — for a scope that had a value, to the
   * value observed before the commit
   * ({@link JCustosEventSequenceStore#compareAndSetBack}, since 00.87.00,
   * SC104; {@code compareAndAdvance} never lowers a sequence), and for a fresh
   * scope to its fresh state
   * ({@link JCustosEventSequenceStore#compareAndClear}). Only what the commit
   * moved is taken back: a high-water mark the commit left unchanged needs no
   * undo of the sequence. A sequence set back behind a mark that stays would
   * make every later envelope of the producer a gap; so when the mark cannot
   * be taken back, the sequence stays where it is. Should the replay store
   * throw while it marks the envelope, only the sequence is taken back.
   *
   * <p>The undo is exactly as atomic as each single step of the stores. With
   * the shipped stores it is exact as long as no later envelope of the same
   * producer is committed in between; a caller that verifies envelopes of one
   * producer concurrently serialises them per producer (the REST bridge does)
   * or accepts {@link ConsumeCommitFailure.Rollback#SEQUENCE_MOVED_ON}. A store
   * of another vendor that does not override {@code forget},
   * {@code compareAndClear} (fresh scope) or {@code compareAndSetBack} (scope
   * with a value) leaves the commit in place; the failure then says so —
   * {@code REPLAY_MARK_KEPT} or {@code SEQUENCE_MOVED_ON} — and the envelope is
   * lost (ER60 explains why none of them has a non-atomic {@code default}).
   *
   * <p>A rejection, and the success, are returned as a
   * {@link JCustosEventVerificationResult} inside a successful {@link Result}:
   * the result hierarchy has no variant for this case, so exhaustive
   * {@code switch} expressions over it stay valid. An {@link Error} from the
   * sink is not caught as a failure: the commit is taken back and the error
   * propagates.
   *
   * @param envelope the envelope to verify
   * @param now the current instant
   * @param sink takes the accepted envelope over; called at most once, and
   *     only for an envelope that passed every gate
   * @return the verification result, or the failure of the commit or the
   *     hand-on together with what became of the commit
   * @since 00.87.00
   */
  public Result<JCustosEventVerificationResult, ConsumeCommitFailure> verifyAndAccept(
      SignedJCustosEventEnvelope envelope, Instant now, AcceptedEnvelopeSink sink) {
    Objects.requireNonNull(envelope, "envelope");
    Objects.requireNonNull(now, "now");
    Objects.requireNonNull(sink, "sink");
    Gate gate = runGates(envelope, now);
    if (gate.rejection() != null) {
      return Result.success(gate.rejection());
    }
    TenantId tenantId = envelope.tenantId();
    EventProducerId producerId = envelope.producerId();
    EventSequence committed = commitTarget(gate.last(), envelope.sequence());
    if (!sequenceStore.compareAndAdvance(tenantId, producerId, gate.last(), committed)) {
      return Result.success(new JCustosEventVerificationResult.SequenceViolation(
          tenantId, producerId, expectedAfter(gate.last()), envelope.sequence()));
    }
    boolean marked;
    try {
      marked = replayStore.markSeen(tenantId, producerId, envelope.envelopeId(),
          envelope.expiresAt());
    } catch (RuntimeException markFailure) {
      ConsumeCommitFailure.Rollback rollback = rollBackSequence(envelope, gate.last(), committed)
          ? ConsumeCommitFailure.Rollback.ROLLED_BACK
          : ConsumeCommitFailure.Rollback.SEQUENCE_MOVED_ON;
      return Result.failure(commitFailure(envelope, markFailure.getClass().getName(), rollback));
    } catch (Error markFailure) {
      rollBackSequence(envelope, gate.last(), committed);
      throw markFailure;
    }
    if (!marked) {
      return Result.success(
          new JCustosEventVerificationResult.ReplayDetected(envelope.envelopeId()));
    }
    JCustosEventVerificationResult.Valid valid =
        new JCustosEventVerificationResult.Valid(envelope, gate.payload());
    String sinkFailure;
    try {
      sinkFailure = handOn(sink, valid);
    } catch (Error sinkError) {
      rollBack(envelope, gate.last(), committed);
      throw sinkError;
    }
    if (sinkFailure != null) {
      return Result.failure(commitFailure(envelope, sinkFailure,
          rollBack(envelope, gate.last(), committed)));
    }
    reportIfAnomalous(envelope, gate);
    return Result.success(valid);
  }

  /** @return {@code null} when the sink took the envelope over, else the class name of the cause */
  private static String handOn(AcceptedEnvelopeSink sink,
      JCustosEventVerificationResult.Valid valid) {
    Result<?, ? extends Exception> handed;
    try {
      handed = sink.accept(valid);
    } catch (RuntimeException sinkFailure) {
      return sinkFailure.getClass().getName();
    }
    if (handed == null) {
      // a sink that answers nothing has not confirmed that it kept the envelope
      return NullPointerException.class.getName();
    }
    if (handed.isSuccess()) {
      return null;
    }
    return handed.fold(ignored -> null,
        cause -> cause == null ? Exception.class.getName() : cause.getClass().getName());
  }

  /** Takes a commit back: the replay mark first, the sequence only after it. */
  private ConsumeCommitFailure.Rollback rollBack(SignedJCustosEventEnvelope envelope,
      Optional<EventSequence> last, EventSequence committed) {
    boolean forgotten;
    try {
      forgotten = replayStore.forget(envelope.tenantId(), envelope.producerId(),
          envelope.envelopeId());
    } catch (RuntimeException forgetFailure) {
      logRollbackFailure("replay mark", forgetFailure);
      forgotten = false;
    }
    if (!forgotten) {
      return ConsumeCommitFailure.Rollback.REPLAY_MARK_KEPT;
    }
    return rollBackSequence(envelope, last, committed)
        ? ConsumeCommitFailure.Rollback.ROLLED_BACK
        : ConsumeCommitFailure.Rollback.SEQUENCE_MOVED_ON;
  }

  /**
   * Sets the sequence of the envelope's scope back to {@code last} — a value
   * the scope held, or its fresh state — provided the scope still holds the
   * value the commit wrote.
   *
   * @param committed the value the commit wrote — {@link #commitTarget}
   * @return {@code true} when the sequence was set back, or the commit did
   *     not move it
   */
  private boolean rollBackSequence(SignedJCustosEventEnvelope envelope,
      Optional<EventSequence> last, EventSequence committed) {
    TenantId tenantId = envelope.tenantId();
    EventProducerId producerId = envelope.producerId();
    if (last.isPresent() && last.get().equals(committed)) {
      // SC104: an accepted repeat or roll-back left the high-water mark where it was.
      return true;
    }
    try {
      // SC028-D2: a fresh scope is emptied, never set to 0 - SequenceValidator expects FIRST
      // after a stored 0, but accepts up to maxInitialSequence in a scope without a value.
      // SC104-D1: compareAndAdvance never lowers, so the undo has an operation of its own.
      return last.isPresent()
          ? sequenceStore.compareAndSetBack(tenantId, producerId, committed, last.get())
          : sequenceStore.compareAndClear(tenantId, producerId, committed);
    } catch (RuntimeException sequenceFailure) {
      logRollbackFailure("sequence", sequenceFailure);
      return false;
    }
  }

  // XR19-R10: the class name only - a store's message may quote the envelope.
  private void logRollbackFailure(String what, RuntimeException failure) {
    logger().warn("events/commit-rollback-failed: the {} of an envelope whose commit had to be"
        + " taken back could not be restored: {}", what, failure.getClass().getName());
  }

  private static ConsumeCommitFailure commitFailure(SignedJCustosEventEnvelope envelope,
      String causeClassName, ConsumeCommitFailure.Rollback rollback) {
    return new ConsumeCommitFailure(envelope.envelopeId(), envelope.tenantId(),
        envelope.producerId(), envelope.sequence(), causeClassName, rollback);
  }

  private void reportIfAnomalous(SignedJCustosEventEnvelope envelope, Gate gate) {
    if (gate.decision().state() != SequenceState.IN_ORDER) {
      reportAcceptedAnomaly(envelope, gate.decision(), expectedAfter(gate.last()));
    }
  }

  /**
   * What the read-only gates found: either a rejection, or the observed last
   * sequence, the sequence decision and the checked payload for the commit.
   */
  private record Gate(JCustosEventVerificationResult rejection, Optional<EventSequence> last,
      SequenceDecision decision, CanonicalJCustosEventPayload payload) {

    static Gate rejected(JCustosEventVerificationResult rejection) {
      return new Gate(rejection, Optional.empty(), null, null);
    }
  }

  // The read-only gates, in order; nothing here writes to a store.
  private Gate runGates(SignedJCustosEventEnvelope envelope, Instant now) {
    KeyId keyId = envelope.keyId();
    Optional<PublicKey> publicKey = keyResolver.resolveVerificationKey(keyId);
    if (publicKey.isEmpty()) {
      return Gate.rejected(new JCustosEventVerificationResult.UnknownKey(keyId));
    }
    KeyStatus keyStatus = keyResolver.keyStatus(keyId);
    if (keyStatus == KeyStatus.REVOKED) {
      return Gate.rejected(new JCustosEventVerificationResult.KeyRevoked(keyId));
    }
    if (keyStatus == KeyStatus.EXPIRED) {
      return Gate.rejected(new JCustosEventVerificationResult.KeyExpired(keyId));
    }
    if (keyStatus != KeyStatus.ACTIVE && keyStatus != KeyStatus.ACCEPTED_FOR_VERIFICATION) {
      // Any other status (incl. UNKNOWN reported alongside a resolvable key) is
      // not usable for verification — fail closed rather than accept.
      return Gate.rejected(new JCustosEventVerificationResult.UnknownKey(keyId));
    }

    // JS-SEC-054 (CWE-755): payloadHashAlgorithm / signatureAlgorithm accept any non-blank string at
    // decode, so resolve them SOFTLY — an unavailable digest or an unregistered signature id must
    // map to a fail-closed verification result, never an uncaught IllegalState/IAE escaping the
    // documented-total verify(). An unavailable digest is treated as a hash mismatch (fail closed).
    // SL163 (CWE-327): before that, the digest must be one this consumer allows - exact names,
    // so neither MD5 nor SHA-1 nor an alias like SHA256 binds a payload (decision SL163-D1).
    if (!allowedPayloadHashAlgorithms.contains(envelope.payloadHashAlgorithm())) {
      return Gate.rejected(new JCustosEventVerificationResult.InvalidSignature(
          REASON_UNSUPPORTED_PAYLOAD_HASH_ALGORITHM));
    }
    var recomputedHash = PayloadDigest.tryHash(
        envelope.payloadHashAlgorithm(), envelope.canonicalPayload());
    if (recomputedHash.isEmpty() || !recomputedHash.get().equals(envelope.canonicalPayloadHash())) {
      return Gate.rejected(
          new JCustosEventVerificationResult.PayloadHashMismatch(envelope.envelopeId()));
    }

    var maybeAlgorithm = signatureAlgorithms.find(envelope.signatureAlgorithm());
    if (maybeAlgorithm.isEmpty()) {
      return Gate.rejected(
          new JCustosEventVerificationResult.InvalidSignature("unsupported signature algorithm"));
    }
    SignatureAlgorithm algorithm = maybeAlgorithm.get();
    byte[] signatureBase;
    try {
      signatureBase = EnvelopeSignatureBase.compute(envelope);
    } catch (IllegalArgumentException malformed) {
      // JS-SEC-111: a field that is not well-formed UTF-16 has no signature
      // base. The envelope constructor already refuses such a value; this
      // covers an envelope that reached the pipeline by another route.
      return Gate.rejected(new JCustosEventVerificationResult.InvalidSignature(
          "envelope metadata is not well-formed text"));
    }
    boolean verified;
    try {
      verified = algorithm.verify(signatureBase, envelope.signature(), publicKey.get());
    } catch (RuntimeException verifyFailure) {
      // e.g. a key/algorithm-type mismatch surfaced as a SignatureOperationException — fail closed.
      return Gate.rejected(
          new JCustosEventVerificationResult.InvalidSignature("signature verification failed"));
    }
    if (!verified) {
      return Gate.rejected(new JCustosEventVerificationResult.InvalidSignature(
          "signature does not verify under key " + keyId.value()));
    }

    // JS-SEC-101 (CWE-290, CWE-863): the signature proves that SOME trusted key
    // signed. The producerId — and with it the scope of the sequence and the
    // subject of the producer policy below — is written by the signer, so it
    // only counts once the resolver confirms that this key belongs to that
    // producer. Without the binding every trusted key signs for every producer.
    TenantId tenantId = envelope.tenantId();
    EventProducerId producerId = envelope.producerId();
    if (!keyResolver.mayVerify(keyId, producerId, tenantId)) {
      return Gate.rejected(new JCustosEventVerificationResult.KeyNotAuthorizedForProducer(
          keyId, producerId, tenantId));
    }

    if (envelope.isExpiredAt(now)) {
      return Gate.rejected(new JCustosEventVerificationResult.Expired(envelope.expiresAt()));
    }

    // ER27 (CWE-770): the signer chooses expiresAt, and markSeen below keeps
    // the id until then. Without a bound of the consumer's own, one signing
    // key — compromised or misconfigured — could pin the replay store with
    // ids valid until the year 9999, beyond the key's revocation, and the
    // store's capacity eviction would then drop legitimate ids instead.
    // Read-only like every gate before the commit.
    if (exceedsAcceptanceWindow(envelope, now)) {
      return Gate.rejected(new JCustosEventVerificationResult.AcceptanceWindowExceeded(
          envelope.envelopeId(), envelope.issuedAt(), envelope.expiresAt(),
          maxAcceptanceWindow));
    }

    // Replay: read-only check first, so a genuine duplicate is reported as
    // ReplayDetected even when a stricter sequence policy would also reject it.
    // SL164 (CWE-694): under the verified origin - the signer chooses the id,
    // and a bare id would let one producer occupy another producer's id.
    // The lookup also reads the bare id that 00.86.00 and earlier wrote, so an
    // envelope consumed before the upgrade stays a replay (new marks are scoped only).
    if (replayStore.hasSeen(tenantId, producerId, envelope.envelopeId())) {
      return Gate.rejected(
          new JCustosEventVerificationResult.ReplayDetected(envelope.envelopeId()));
    }

    // Sequence + producer policy are read-only gates here — decide, but record
    // no side effect yet (R003: a rejected envelope must neither poison the
    // replay store nor advance the per-producer sequence).
    Optional<EventSequence> last = sequenceStore.lastSequence(tenantId, producerId);
    SequenceDecision decision = sequenceValidator.decide(last, envelope.sequence(),
        sequenceStrategy);
    if (!decision.accepted()) {
      return Gate.rejected(new JCustosEventVerificationResult.SequenceViolation(
          tenantId, producerId, expectedAfter(last), envelope.sequence()));
    }

    if (!producerPolicy.mayPublish(producerId, envelope.eventType(), tenantId)) {
      return Gate.rejected(new JCustosEventVerificationResult.ProducerNotAllowed(
          producerId, envelope.eventType(), tenantId));
    }

    // JS-SEC-107 (CWE-345, CWE-863): the payload repeats event type, event id,
    // tenant, subject and time, and it is the payload a consumer acts on. The
    // hash only proves the payload is the signed one, not that it describes the
    // event the envelope announces — and the policy above was decided on the
    // envelope. Last read-only gate: a mismatch leaves sequence and replay
    // store untouched.
    PayloadCheck payloadCheck = checkPayload(envelope);
    if (payloadCheck.mismatch() != null) {
      return Gate.rejected(new JCustosEventVerificationResult.PayloadMetadataMismatch(
          envelope.envelopeId(), payloadCheck.mismatch()));
    }

    // Every gate passed — the caller commits the side effects: sequence CAS
    // FIRST, markSeen only on CAS success (R04). The previous order (markSeen
    // before the CAS) poisoned the replay store for a CAS-losing envelope — it
    // was rejected as SequenceViolation with its id already marked seen, so its
    // legitimate redelivery was forever misclassified as ReplayDetected.
    //
    // R016 (V00.76.10): the CAS advances the per-producer sequence atomically
    // against the value observed here. If a concurrent envelope advanced the
    // sequence between this read and the commit, the CAS fails and the
    // envelope is rejected as a SequenceViolation — closing the check-then-act
    // race where two distinct envelopes both claiming the same next sequence
    // could both pass and both commit (lost update / monotonicity break).
    //
    // markSeen stays atomic to settle a concurrent duplicate that slipped past
    // the read-only hasSeen check above. Residual crash-window semantics (R04,
    // narrowed by SC028): a store that throws in between is taken back; only if
    // the process dies between the successful CAS and markSeen is the sequence
    // advanced but the id not recorded — a redelivery of the same envelope is
    // then rejected via SequenceViolation (its sequence is already consumed),
    // which is still fail-closed and leaves the replay store unpoisoned.
    return new Gate(null, last, decision, payloadCheck.payload());
  }

  // The declared window catches a producer that signs with too long a time to
  // live whenever its envelope arrives; the remaining window catches an
  // issuedAt in the future, which would keep the declared window short and
  // the replay entry long. Duration.between does not overflow for any two
  // instants, so the check stays total (JS-SEC-054).
  private boolean exceedsAcceptanceWindow(SignedJCustosEventEnvelope envelope, Instant now) {
    return Duration.between(envelope.issuedAt(), envelope.expiresAt())
        .compareTo(maxAcceptanceWindow) > 0
        || Duration.between(now, envelope.expiresAt()).compareTo(maxAcceptanceWindow) > 0;
  }

  // SC104 (CWE-778, CWE-682): never lower the high-water mark. An envelope accepted as a repeat
  // or a roll-back (ACCEPT_WITH_WARNING) commits the observed value again - still a
  // compare-and-set, so it loses to a concurrent advance and is then rejected without being
  // marked seen (R04, R16). Lowered, the mark let every later repeat pass as in order and
  // reported the next genuine envelope as a gap.
  private static EventSequence commitTarget(Optional<EventSequence> last,
      EventSequence incoming) {
    return last.filter(previous -> previous.value() >= incoming.value()).orElse(incoming);
  }

  // JS-SEC-105 (CWE-190): EventSequence#next throws at Long.MAX_VALUE, and
  // verify() is documented as total (JS-SEC-054). A stored Long.MAX_VALUE has
  // no successor — report the stored value itself as the expectation.
  private static EventSequence expectedAfter(Optional<EventSequence> last) {
    return last
        .map(sequence -> sequence.value() == Long.MAX_VALUE ? sequence : sequence.next())
        .orElse(EventSequence.FIRST);
  }

  private PayloadCheck checkPayload(SignedJCustosEventEnvelope envelope) {
    PayloadCodec codec = payloadCodecs.get(envelope.payloadContentType());
    if (codec == null) {
      return new PayloadCheck(null, FIELD_PAYLOAD_CONTENT_TYPE);
    }
    CanonicalJCustosEventPayload payload;
    try {
      payload = codec.decode(envelope.canonicalPayload());
    } catch (RuntimeException undecodable) {
      // Fail closed and stay total: whatever the codec throws on hostile bytes.
      return new PayloadCheck(null, FIELD_PAYLOAD);
    }
    if (payload == null) {
      return new PayloadCheck(null, FIELD_PAYLOAD);
    }
    // The payload must be in exactly the form its codec writes: re-encoding
    // the decoded payload has to reproduce the signed bytes. Otherwise the
    // signature covers bytes that another reader may decode differently —
    // duplicate keys (the last one wins here, the first one elsewhere),
    // escapes, whitespace — and the checks below would vouch for a reading a
    // downstream consumer of canonicalPayload does not share.
    try {
      if (!Arrays.equals(codec.encode(payload), envelope.canonicalPayload())) {
        return new PayloadCheck(null, FIELD_PAYLOAD);
      }
    } catch (RuntimeException unencodable) {
      return new PayloadCheck(null, FIELD_PAYLOAD);
    }
    if (!payload.eventType().equals(envelope.eventType().value())) {
      return new PayloadCheck(null, FIELD_EVENT_TYPE);
    }
    if (!payload.eventId().equals(envelope.eventId().value())) {
      return new PayloadCheck(null, FIELD_EVENT_ID);
    }
    if (!payload.tenantId().equals(envelope.tenantId().value())) {
      return new PayloadCheck(null, FIELD_TENANT_ID);
    }
    if (!payload.subjectId().equals(envelope.subjectId().value())) {
      return new PayloadCheck(null, FIELD_SUBJECT_ID);
    }
    // Compared as instants, so a producer that renders the same instant with
    // trailing zeros still matches.
    try {
      if (!Instant.parse(payload.occurredAt()).equals(envelope.occurredAt())) {
        return new PayloadCheck(null, FIELD_OCCURRED_AT);
      }
    } catch (DateTimeParseException unparsable) {
      return new PayloadCheck(null, FIELD_OCCURRED_AT);
    }
    return new PayloadCheck(payload, null);
  }

  // JS-SEC-108: an envelope accepted across a gap means envelopes were lost (or
  // withheld) — the stream goes on, but the loss must not go unnoticed.
  // SC104: a repeat or a roll-back is no loss but a late or repeated envelope -
  // possibly a replay the replay store no longer recognised; the hint says so.
  private void reportAcceptedAnomaly(SignedJCustosEventEnvelope envelope,
      SequenceDecision decision, EventSequence expected) {
    acceptedSequenceAnomalies.incrementAndGet();
    logger().warn("events/sequence-anomaly-accepted: producer {} (tenant {}) sent sequence {}"
            + " but {} was expected ({}) — the envelope was accepted under the configured"
            + " tolerance. {}",
        LogFieldScrubber.scrub(envelope.producerId().value()),
        LogFieldScrubber.scrub(envelope.tenantId().value()),
        envelope.sequence().value(), expected.value(), decision.state(),
        anomalyHint(decision.state()));
  }

  private static String anomalyHint(SequenceState state) {
    return state == SequenceState.GAP
        ? HINT_LOST_ENVELOPES
        : HINT_REPEATED_ENVELOPE;
  }
}
