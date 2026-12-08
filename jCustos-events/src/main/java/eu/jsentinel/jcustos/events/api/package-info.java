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
 * V00.75 Security Event Bus core API: the {@link
 * eu.jsentinel.jcustos.events.api.JCustosEvent} contract, the signed
 * {@link eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope}
 * and its builder, the event category / severity enums, and the strongly
 * typed envelope identifiers ({@code EventId}, {@code EventEnvelopeId},
 * {@code EventProducerId}, {@code CorrelationId}, {@code CausationId},
 * {@code EventSequence}, {@code KeyId}, {@code SignatureAlgorithmId},
 * {@code PayloadContentType}, {@code PayloadHashAlgorithm}).
 *
 * <p>The module is framework-neutral — no Vaadin, no REST framework, no
 * Eclipse Store (Konzept §102). Every public type in this package is
 * annotated {@link
 * eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi}. The
 * V00.76 / V00.77 target named in earlier releases predates this surface,
 * which shipped in V00.75, and is not a commitment. Promotion waits on an
 * audit of the event surface as a whole, including the testkit contract
 * suites — a larger piece of work than the per-type promotions of V00.83
 * and deliberately not bundled with them.
 *
 * <p><strong>Field length (SB54, since 00.84.30).</strong> The event id,
 * event type, tenant and subject an event contributes to its signed envelope
 * are bounded by {@link eu.jsentinel.jcustos.events.api.EnvelopeFieldLimits}
 * ({@value eu.jsentinel.jcustos.events.api.EnvelopeFieldLimits#DEFAULT_MAX_FIELD_LENGTH}
 * UTF-16 code units unless the pipeline is configured otherwise): the
 * publish pipeline rejects a longer field before it reserves a sequence, with
 * reason {@code field-too-long}, and the event is not delivered. A subject
 * taken from untrusted input — a login name that was typed in, a federated
 * identifier made of issuer and {@code sub} — must therefore be bounded as
 * the <em>last</em> step before it enters an event, with
 * {@link eu.jsentinel.jcustos.events.api.EnvelopeFieldLimits#boundOrHash(String, int)}:
 * a value within the bound stays as it is, a longer one becomes a
 * fixed-length SHA-256 key.
 *
 * <p>Normalising alone does not bound a name: NFKC can expand one character
 * to eighteen — 256 times U+FDFA comes out 4 608 code units long. Since
 * 00.84.30 {@code SubjectKeyCanonicalizer.defaults()} and {@code exact()}
 * bound their result at {@code SubjectKeyCanonicalizer.MAX_KEY_LENGTH} (256
 * code units, SB06), which fits the default field bound; an application's own
 * canonicaliser does not, and neither does a pipeline configured with a
 * shorter bound. An attacker who types such a name would see exactly their
 * own {@code LoginFailed} event rejected. Canonicalise first, then bound:
 *
 * <pre>{@code
 * String key = SubjectKeyCanonicalizer.defaults().canonicalize(typedName);
 * SubjectId subject = SubjectId.of(EnvelopeFieldLimits.boundOrHash(key));
 * }</pre>
 *
 * @since 00.75.00
 */
package eu.jsentinel.jcustos.events.api;
