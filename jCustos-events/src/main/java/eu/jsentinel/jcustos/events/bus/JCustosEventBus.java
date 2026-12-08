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
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.publisher.SignedEnvelopePublisher;

import java.util.concurrent.CompletionStage;

/**
 * The Security Event Bus API (Konzept §791). Publishing wraps an event into a
 * signed envelope (the publish pipeline) and dispatches it to local listeners;
 * subscribing registers a typed listener.
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
public interface JCustosEventBus {

  /**
   * Publishes an event synchronously.
   *
   * <p><strong>Ordering (SB53, since 00.84.30):</strong> per scope (tenant,
   * producer) the signed envelopes are appended to the envelope store and
   * handed to the envelope taps in ascending sequence, also when several
   * threads publish concurrently. The {@link DefaultJCustosEventBus} achieves
   * this with a per-tenant lock around reservation, signing, store append and
   * tap fan-out; one producer id must therefore not be served by two buses or
   * pipelines on the same sequence store.
   *
   * @param event the event to publish
   */
  void publish(JCustosEvent event);

  /**
   * Publishes an event asynchronously.
   *
   * <p>The ordering guarantee of {@link #publish} applies: envelopes of a
   * scope reach the store and the taps in ascending sequence. Between
   * asynchronous publishes submitted concurrently no call order is
   * guaranteed — the sequence follows the order in which the executor runs
   * them.
   *
   * @param event the event to publish
   * @return a stage completing when the publish pipeline has run
   */
  CompletionStage<Void> publishAsync(JCustosEvent event);

  /**
   * Subscribes a listener for a given event type with default options.
   *
   * @param eventType the event class to listen for
   * @param listener the listener
   * @param <E> the event type
   * @return a registration that unsubscribes when closed
   */
  <E extends JCustosEvent> Registration subscribe(
      Class<E> eventType, JCustosEventListener<? super E> listener);

  /**
   * Subscribes a listener for a given event type with explicit options.
   *
   * @param eventType the event class to listen for
   * @param options the subscription options
   * @param listener the listener
   * @param <E> the event type
   * @return a registration that unsubscribes when closed
   */
  <E extends JCustosEvent> Registration subscribe(
      Class<E> eventType, JCustosEventListenerOptions options,
      JCustosEventListener<? super E> listener);

  /**
   * Subscribes an envelope tap that receives every signed envelope this bus
   * publishes — after the envelope-store append (when a store is configured),
   * on the publish thread, synchronously. Per scope (tenant, producer) the tap
   * sees the envelopes in ascending sequence (SB53, since 00.84.30), because
   * the fan-out runs inside the publish's per-tenant section; a tap must
   * therefore be fast or hand off to a queue — a blocking tap delays every
   * other publish of the same tenant — and must not publish on the bus from
   * {@code onEnvelope}. Only signed-pipeline envelopes
   * reach the tap: self-observability events are dispatched directly and
   * carry no envelope, so they never fan out here.
   *
   * @param publisher the envelope tap
   * @return a registration that unsubscribes when closed
   * @since 00.80.00
   */
  Registration subscribeEnvelope(SignedEnvelopePublisher publisher);
}
