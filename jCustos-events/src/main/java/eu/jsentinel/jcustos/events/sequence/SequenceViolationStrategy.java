package eu.jsentinel.jcustos.events.sequence;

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

/**
 * How strictly sequence violations are handled (Konzept §667). For
 * {@code SIGNED_STRICT}, {@link #REJECT} is the default (Konzept §674).
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
public enum SequenceViolationStrategy {

  /** Reject the envelope outright. */
  REJECT,

  /** Route the envelope to the dead-letter store. */
  DEAD_LETTER,

  /**
   * Accept the envelope but emit a warning. Gaps, repeats ({@code DUPLICATE})
   * and roll-backs ({@code ROLLBACK}) are all accepted; the stored high-water
   * mark does not drop with a repeat or a roll-back (SC104, since 00.87.00),
   * so each of them is warned about and counted in
   * {@code ConsumePipeline.acceptedSequenceAnomalyCount()}. An exact replay is
   * then stopped by the replay store alone: a replay store that loses its
   * state, or that is less durable than the sequence store it runs beside,
   * lets old envelopes that are still within their acceptance window in
   * again. Meant for transports that reorder; monitor the anomaly count, and
   * pair it with a replay store as durable as the sequence store.
   */
  ACCEPT_WITH_WARNING
}
