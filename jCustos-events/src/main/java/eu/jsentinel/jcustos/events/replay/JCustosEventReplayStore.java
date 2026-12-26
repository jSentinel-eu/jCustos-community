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
import eu.jsentinel.jcustos.events.api.EventEnvelopeId;

import java.time.Instant;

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
}
