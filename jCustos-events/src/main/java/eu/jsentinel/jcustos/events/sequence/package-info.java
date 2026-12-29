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

/**
 * V00.75 sequence-tracking SPI (Konzept §650-§674): the {@link
 * eu.jsentinel.jcustos.events.sequence.JCustosEventSequenceStore}
 * (last monotone sequence per {@code tenantId + producerId}) with an in-memory
 * default, the {@link
 * eu.jsentinel.jcustos.events.sequence.SequenceViolationStrategy}, and a
 * pure {@link eu.jsentinel.jcustos.events.sequence.SequenceValidator} that
 * classifies an incoming sequence ({@code IN_ORDER} / {@code GAP} /
 * {@code DUPLICATE} / {@code ROLLBACK}) and maps it to a {@link
 * eu.jsentinel.jcustos.events.sequence.SequenceDecision}.
 *
 * <p><strong>Implementing the store.</strong> {@code reserveNext},
 * {@code compareAndAdvance} and {@code releaseReservation} are abstract and must
 * each run as one indivisible step per scope (R011, R016, JS-SEC-108); since
 * 00.87.00 there is no non-atomic {@code default} to inherit (ER60). Every
 * implementation must run the {@code SequenceStoreContract} of
 * {@code jCustos-events-testkit} in its own tests: implement the contract
 * interface in a test class whose {@code newSequenceStore()} returns a fresh
 * store. The contract checks the atomicity of the reservation under contention,
 * and that {@code compareAndAdvance} never lowers a sequence (SC104).</p>
 *
 * <p><strong>{@code ACCEPT_WITH_WARNING}.</strong> The strategy accepts
 * repeats and roll-backs too; the high-water mark does not drop with them, so
 * each one is warned about and counted, but an exact replay is stopped by the
 * replay store alone — see
 * {@link eu.jsentinel.jcustos.events.sequence.SequenceViolationStrategy#ACCEPT_WITH_WARNING}.</p>
 *
 * @since 00.75.00
 */
package eu.jsentinel.jcustos.events.sequence;
