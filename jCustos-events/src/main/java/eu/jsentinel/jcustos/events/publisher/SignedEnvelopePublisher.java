package eu.jsentinel.jcustos.events.publisher;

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
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;

/**
 * Envelope tap: receives every signed envelope the bus publishes, after the
 * envelope-store append (when a store is configured), on the <em>publish
 * thread</em>, synchronously.
 *
 * <p>Per scope (tenant, producer) the bus hands envelopes to the tap in
 * ascending sequence (SB53, since 00.84.30): the hand-off runs inside the
 * publish's per-tenant section, after the store append. Because delivery is
 * synchronous on the publish thread and inside that section, implementations
 * must be fast or hand off internally (see
 * {@code EventStreamPublisher} for a ready-made asynchronous hand-off); a
 * blocking tap delays every other publish of the same tenant. An internal
 * hand-off must keep the order it received (a single FIFO queue per scope),
 * otherwise a sequence-checking consumer rejects the overtaken envelope. A
 * {@link RuntimeException} thrown by an implementation is isolated by the bus
 * — logged and counted — and never breaks the publish.
 *
 * <p>The signature is deliberately envelope-only (no cursor): consumers that
 * need resume semantics use
 * {@link eu.jsentinel.jcustos.events.store.JCustosEventEnvelopeStore#findAfter}.
 *
 * @since 00.80.00
 */
@FunctionalInterface
@ExperimentalJCustosApi
public interface SignedEnvelopePublisher {

  /**
   * Handles one published signed envelope. Envelopes of one scope (tenant,
   * producer) arrive in ascending sequence.
   *
   * @param envelope the signed envelope
   */
  void onEnvelope(SignedJCustosEventEnvelope envelope);
}
