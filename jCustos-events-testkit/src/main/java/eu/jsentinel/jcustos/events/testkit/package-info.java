/*-
 * #%L
 * jCustos Events — Testkit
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
 * V00.75 Security Event Bus testkit: persistence-tech-agnostic
 * {@code @Test default} contract suites for the event-store SPIs — {@link
 * eu.jsentinel.jcustos.events.testkit.ReplayStoreContract}, {@link
 * eu.jsentinel.jcustos.events.testkit.SequenceStoreContract}, {@link
 * eu.jsentinel.jcustos.events.testkit.EnvelopeStoreContract}, {@link
 * eu.jsentinel.jcustos.events.testkit.DeadLetterStoreContract} — plus
 * shared {@link eu.jsentinel.jcustos.events.testkit.TestkitEnvelopes}
 * fixtures. A concrete store test implements the contract and supplies the
 * store under test via the abstract factory method; JUnit 5 discovers the
 * default test methods automatically. {@link
 * eu.jsentinel.jcustos.events.testkit.KeyManagementContract} does the same for
 * key management and its producer binding (since 00.87.00, SL162, with the
 * abstract {@code boundProducer()} and {@code foreignProducer()}). Since
 * 00.87.00 (SL165) the replay contract also checks that marking is atomic
 * under contention, and - when a binding supplies the optional hooks - that a
 * second node and a restart see the mark; since RF12 it checks these
 * properties and {@code forget} over the scoped overloads with tenant and
 * producer as well, which the pipelines call.
 *
 * @since 00.75.00
 */
package eu.jsentinel.jcustos.events.testkit;
