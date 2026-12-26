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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Where {@link ConsumePipeline#verifyAndAccept} hands an envelope that passed
 * every gate and whose commit — sequence and replay mark — has just been
 * written (SC028). Typically it appends the envelope to an envelope store.
 *
 * <p>The pipeline treats the commit and the hand-on as one unit: if the sink
 * answers with a failure or throws a {@link RuntimeException}, the commit is
 * taken back, so that the producer's retry of the same envelope is accepted
 * instead of being rejected as a replay.
 *
 * <p>The sink must report a failure only when it kept nothing of the
 * envelope; a sink that answers with a failure after it stored the envelope
 * makes the envelope acceptable a second time. Work that may fail after the
 * envelope is kept — a live broadcast, say — belongs after
 * {@code verifyAndAccept}, not into the sink.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface AcceptedEnvelopeSink {

  /**
   * Hands the accepted envelope on.
   *
   * @param accepted the envelope with the payload the pipeline checked
   * @return a success when the envelope was taken over, a failure carrying
   *     the cause when nothing of it was kept
   */
  Result<?, ? extends Exception> accept(JCustosEventVerificationResult.Valid accepted);
}
