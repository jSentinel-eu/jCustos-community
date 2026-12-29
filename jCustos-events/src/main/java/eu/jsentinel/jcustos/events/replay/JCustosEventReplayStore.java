package eu.jsentinel.jcustos.events.replay;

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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventEnvelopeId;
import eu.jsentinel.jcustos.events.api.EventProducerId;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Replay-protection store (Konzept §639). A validly signed envelope must not be
 * processable an unbounded number of times.
 *
 * <p>{@link #markSeen(EventEnvelopeId, Instant)} MUST be atomic: under
 * concurrent processing, exactly one consumer may mark a given envelope as seen
 * (Konzept §646).
 *
 * <p>A store keeps an id until the expiry it is given. That expiry is the
 * envelope's {@code expiresAt}, which the producer chooses; the
 * {@code ConsumePipeline} bounds it before it calls
 * {@link #markSeen(EventEnvelopeId, Instant)}, so no id it marks expires later
 * than its maximum acceptance window after verification (ER27, CWE-770). Code
 * that marks ids itself has to apply the same bound.
 *
 * <p><strong>Scope (SL164, CWE-694, since 00.87.00).</strong> The signer
 * chooses the envelope id. Replay protection therefore holds per tenant and
 * producer: the publish and consume pipelines mark and look up the id under
 * the verified origin of the envelope, with
 * {@link #markSeen(TenantId, EventProducerId, EventEnvelopeId, Instant)},
 * {@link #hasSeen(TenantId, EventProducerId, EventEnvelopeId)} and
 * {@link #forget(TenantId, EventProducerId, EventEnvelopeId)}. Their defaults
 * derive one key from the three values ({@link #scopedId}) and delegate to the
 * single-id methods, so a store needs no change; a store that keeps a
 * composite key may override them. The scoped {@code hasSeen} also reads the
 * bare id, so marks written by 00.86.00 or earlier keep their envelopes
 * refused after the upgrade. Up to 00.86.00 all producers and tenants
 * of a consumer shared one id space, so a bound producer could sign its own
 * envelope under the id of another producer's envelope, have it accepted
 * first, and get the genuine envelope rejected as a replay.
 *
 * <p>{@code ReplayStoreContract} of {@code jCustos-events-testkit} is the
 * acceptance test for these requirements, the atomic {@code markSeen}
 * included; a store passes it before it is put into service (SL165). It
 * checks atomicity, a second node, a restart and {@code forget} over the
 * methods with a bare id and over the scoped overloads, so a store that
 * overrides the scoped methods is held to the same requirements on the path
 * the pipelines use (RF12).
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
public interface JCustosEventReplayStore {

  /**
   * Atomically records that an envelope has been seen.
   *
   * @param envelopeId the envelope identity
   * @param expiresAt when the entry may be purged
   * @return {@code true} if this call was the first to mark the envelope,
   *     {@code false} if it had already been seen
   */
  boolean markSeen(EventEnvelopeId envelopeId, Instant expiresAt);

  /**
   * @param envelopeId the envelope identity
   * @return {@code true} if the envelope has already been marked seen
   */
  boolean hasSeen(EventEnvelopeId envelopeId);

  /**
   * Removes entries whose expiry is at or before {@code now}.
   *
   * @param now the current instant
   */
  void purgeExpired(Instant now);

  /**
   * Takes a mark back that {@link #markSeen(EventEnvelopeId, Instant)} set
   * (SC028). Afterwards {@link #hasSeen(EventEnvelopeId)} answers
   * {@code false} for the id, and {@code markSeen} accepts it again.
   *
   * <p>This is the undo of a consume commit, and only that: the
   * {@code ConsumePipeline} calls it when the envelope it has just accepted
   * could not be handed on — the envelope store refused to append it — so
   * that the producer's retry of the same envelope is accepted instead of
   * being rejected as a replay. Never call it for any other reason: a mark
   * that is taken back no longer protects its envelope against a replay.
   *
   * <p>Implementations <strong>must</strong> remove the mark atomically, as
   * {@code markSeen} sets it. The {@code default} removes nothing and answers
   * {@code false} — "not supported" — so a store written against an earlier
   * release keeps compiling and never fails at run time; with such a store
   * the pipeline keeps the mark, and the envelope whose hand-on failed stays
   * lost (it is logged and counted). The shipped stores override it.
   *
   * @param envelopeId the envelope identity
   * @return {@code true} if a mark was removed, {@code false} if there was
   *     none or the store cannot take marks back
   * @since 00.87.00
   */
  default boolean forget(EventEnvelopeId envelopeId) {
    return false;
  }

  /**
   * The key under which the pipelines record an envelope (SL164): the hex
   * SHA-256 of the tenant, the producer and the envelope id, each written as
   * its UTF-8 length (four bytes, big-endian) followed by its UTF-8 bytes, so
   * no two different triples share a key. The result is a valid
   * {@link EventEnvelopeId} of 64 lower-case hex characters.
   *
   * @param tenantId the verified tenant of the envelope
   * @param producerId the verified producer of the envelope
   * @param envelopeId the envelope id the signer chose
   * @return the scoped key
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  static EventEnvelopeId scopedId(TenantId tenantId, EventProducerId producerId,
      EventEnvelopeId envelopeId) {
    Objects.requireNonNull(tenantId, "tenantId");
    Objects.requireNonNull(producerId, "producerId");
    Objects.requireNonNull(envelopeId, "envelopeId");
    MessageDigest digest;
    try {
      digest = MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException unavailable) {
      // every Java platform must provide SHA-256
      throw new IllegalStateException("SHA-256 is not available", unavailable);
    }
    for (String part : new String[]{tenantId.value(), producerId.value(), envelopeId.value()}) {
      byte[] bytes = part.getBytes(StandardCharsets.UTF_8);
      digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(bytes.length).array());
      digest.update(bytes);
    }
    return EventEnvelopeId.of(HexFormat.of().formatHex(digest.digest()));
  }

  /**
   * Atomically records that an envelope of the given origin has been seen
   * (SL164). The default marks {@link #scopedId} with
   * {@link #markSeen(EventEnvelopeId, Instant)}.
   *
   * @param tenantId the verified tenant
   * @param producerId the verified producer
   * @param envelopeId the envelope identity
   * @param expiresAt when the entry may be purged
   * @return {@code true} if this call was the first to mark the envelope of
   *     this origin
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default boolean markSeen(TenantId tenantId, EventProducerId producerId,
      EventEnvelopeId envelopeId, Instant expiresAt) {
    return markSeen(scopedId(tenantId, producerId, envelopeId), expiresAt);
  }

  /**
   * Whether an envelope of the given origin has already been seen (SL164).
   * The default asks {@link #hasSeen(EventEnvelopeId)} for {@link #scopedId}.
   *
   * <p><strong>Marks of earlier releases (SL164).</strong> Up to 00.86.00
   * the pipelines marked the bare envelope id. The default therefore answers
   * {@code true} for {@link #scopedId} <em>or</em> for the bare id, so that
   * an envelope a consumer of 00.86.00 accepted stays a replay after the
   * upgrade until its mark expires — with a persistent store and
   * {@code SequenceViolationStrategy.ACCEPT_WITH_WARNING} the replay store is
   * the only defence against its redelivery. The fallback only reads: since
   * 00.87.00 the pipelines write scoped marks only, so no producer can occupy
   * a bare id. A store that overrides this method keeps the fallback.
   *
   * @param tenantId the verified tenant
   * @param producerId the verified producer
   * @param envelopeId the envelope identity
   * @return {@code true} if the envelope of this origin has already been
   *     marked seen, or the bare id carries a mark of an earlier release
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default boolean hasSeen(TenantId tenantId, EventProducerId producerId,
      EventEnvelopeId envelopeId) {
    return hasSeen(scopedId(tenantId, producerId, envelopeId)) || hasSeen(envelopeId);
  }

  /**
   * Takes back a mark that
   * {@link #markSeen(TenantId, EventProducerId, EventEnvelopeId, Instant)}
   * set — under the same rules as {@link #forget(EventEnvelopeId)}. The
   * default forgets {@link #scopedId} (SL164).
   *
   * @param tenantId the verified tenant
   * @param producerId the verified producer
   * @param envelopeId the envelope identity
   * @return {@code true} if a mark was removed
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default boolean forget(TenantId tenantId, EventProducerId producerId,
      EventEnvelopeId envelopeId) {
    return forget(scopedId(tenantId, producerId, envelopeId));
  }
}
