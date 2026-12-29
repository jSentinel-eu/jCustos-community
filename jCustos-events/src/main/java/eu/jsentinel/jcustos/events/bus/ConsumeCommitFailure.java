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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventEnvelopeId;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.EventSequence;

import java.util.Objects;

/**
 * An envelope passed every gate of {@link ConsumePipeline#verifyAndAccept},
 * but its commit could not be completed — the replay store refused to mark
 * it, or the {@link AcceptedEnvelopeSink} did not take it over (SC028). What
 * the pipeline then did with the commit it had already written is
 * {@link #rollback()}.
 *
 * <p>The fields come from an authenticated envelope; they are still sender
 * text, so log them through the field limits and the log scrubber. The cause
 * is given as its class name only: the message of a store's exception may
 * quote the envelope (XR19-R10).
 *
 * @param envelopeId the envelope's id
 * @param tenantId the envelope's tenant
 * @param producerId the envelope's producer
 * @param sequence the envelope's sequence
 * @param causeClassName the class name of what failed
 * @param rollback what became of the commit
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public record ConsumeCommitFailure(EventEnvelopeId envelopeId, TenantId tenantId,
    EventProducerId producerId, EventSequence sequence, String causeClassName,
    Rollback rollback) {

  /**
   * @throws NullPointerException if a component is {@code null}
   */
  public ConsumeCommitFailure {
    Objects.requireNonNull(envelopeId, "envelopeId");
    Objects.requireNonNull(tenantId, "tenantId");
    Objects.requireNonNull(producerId, "producerId");
    Objects.requireNonNull(sequence, "sequence");
    Objects.requireNonNull(causeClassName, "causeClassName");
    Objects.requireNonNull(rollback, "rollback");
  }

  /**
   * @return {@code true} when the commit was taken back completely, so that
   *     the same envelope is accepted when it is submitted again
   */
  public boolean retryable() {
    return rollback == Rollback.ROLLED_BACK;
  }

  /**
   * What became of the commit of an envelope that could not be handed on.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public enum Rollback {

    /**
     * Sequence and replay mark are as they were before the envelope arrived;
     * submitting the same envelope again is accepted.
     */
    ROLLED_BACK,

    /**
     * The replay store could not take the mark back — it does not support
     * {@code forget}, or forgetting failed. The sequence stays where the
     * commit moved it, because a sequence set back behind a mark that stays
     * would refuse every later envelope of the producer. The envelope is
     * lost: a retry is rejected as a replay; later envelopes are accepted.
     */
    REPLAY_MARK_KEPT,

    /**
     * The replay mark was taken back, but the sequence could not be set back —
     * a later envelope of the producer was accepted in the meantime, the
     * sequence store does not support {@code compareAndClear} (fresh scope) or
     * {@code compareAndSetBack} (scope with a value, since 00.87.00, SC104), or
     * setting it back failed. The envelope is lost: a retry is rejected as a sequence
     * violation; later envelopes are accepted.
     */
    SEQUENCE_MOVED_ON
  }
}
