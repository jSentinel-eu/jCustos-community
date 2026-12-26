package eu.jsentinel.jcustos.events.codec;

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
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.CorrelationId;
import eu.jsentinel.jcustos.events.api.EventEnvelopeId;
import eu.jsentinel.jcustos.events.api.EventId;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.EventSequence;
import eu.jsentinel.jcustos.events.api.EventType;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.api.KeyId;
import eu.jsentinel.jcustos.events.api.PayloadContentType;
import eu.jsentinel.jcustos.events.api.PayloadHashAlgorithm;
import eu.jsentinel.jcustos.events.api.SignatureAlgorithmId;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelopeBuilder;
import eu.jsentinel.jcustos.events.types.LoginSucceededEvent;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

@DisplayName("EnvelopeSeverity (SC030)")
class EnvelopeSeverityTest {

  private static final Instant OCCURRED = Instant.parse("2026-12-26T10:15:30Z");
  private final CanonicalJsonPayloadCodec codec = new CanonicalJsonPayloadCodec();

  private static SignedJCustosEventEnvelope envelope(PayloadContentType contentType,
                                                     byte[] payload) {
    return SignedJCustosEventEnvelopeBuilder.create()
        .envelopeId(EventEnvelopeId.of("env-1"))
        .eventId(EventId.of("evt-1"))
        .eventType(LoginSucceededEvent.TYPE)
        .tenantId(TenantId.DEFAULT)
        .subjectId(SubjectId.of("alice"))
        .producerId(EventProducerId.of("producer-1"))
        .occurredAt(OCCURRED)
        .issuedAt(OCCURRED)
        .expiresAt(OCCURRED.plusSeconds(300))
        .correlationId(CorrelationId.of("corr-1"))
        .sequence(EventSequence.of(1))
        .keyId(KeyId.of("key-1"))
        .signatureAlgorithm(SignatureAlgorithmId.ED25519)
        .payloadContentType(contentType)
        .payloadHashAlgorithm(PayloadHashAlgorithm.SHA_256)
        .canonicalPayloadHash("hash")
        .canonicalPayload(payload)
        .signature(new byte[]{1, 2, 3})
        .build();
  }

  private byte[] payloadWithSeverity(String severity) {
    return codec.encode(new CanonicalJCustosEventPayload(
        CanonicalJCustosEventPayload.SCHEMA_VERSION,
        LoginSucceededEvent.TYPE.value(), "evt-1", TenantId.DEFAULT.value(), "alice",
        OCCURRED.toString(), severity, "AUTHENTICATION", new TreeMap<>()));
  }

  private static JCustosEventSeverity read(SignedJCustosEventEnvelope envelope) {
    return switch (EnvelopeSeverity.of(envelope)) {
      case Result.Success<JCustosEventSeverity, String> success -> success.value();
      case Result.Failure<JCustosEventSeverity, String> failure ->
          throw new AssertionError("expected a severity, failed with " + failure.error());
    };
  }

  private static String failure(SignedJCustosEventEnvelope envelope) {
    return switch (EnvelopeSeverity.of(envelope)) {
      case Result.Success<JCustosEventSeverity, String> success ->
          throw new AssertionError("expected a failure, read " + success.value());
      case Result.Failure<JCustosEventSeverity, String> failure -> failure.error();
    };
  }

  @ParameterizedTest
  @EnumSource(JCustosEventSeverity.class)
  @DisplayName("every severity of a canonical payload reads back as success")
  void readsEverySeverity(JCustosEventSeverity severity) {
    assertEquals(severity, read(envelope(PayloadContentType.CANONICAL_JSON,
        payloadWithSeverity(severity.name()))));
  }

  @Test
  @DisplayName("an envelope signed by the real canonicaliser carries the metadata severity")
  void readsCanonicalisedEvent() {
    var event = new LoginSucceededEvent(new EventMetadata(EventId.of("evt-9"),
        TenantId.DEFAULT, SubjectId.of("alice"), OCCURRED, JCustosEventSeverity.CRITICAL),
        "password");
    byte[] payload = codec.encode(new RecordReflectionCanonicalizer().canonicalize(event));
    assertEquals(JCustosEventSeverity.CRITICAL,
        read(envelope(PayloadContentType.CANONICAL_JSON, payload)));
  }

  @Test
  @DisplayName("a foreign content type is a failure, not an exception")
  void foreignContentType() {
    assertEquals(EnvelopeSeverity.UNSUPPORTED_CONTENT_TYPE, failure(envelope(
        PayloadContentType.ECLIPSE_SERIALIZER, payloadWithSeverity("CRITICAL"))));
    assertEquals(EnvelopeSeverity.UNSUPPORTED_CONTENT_TYPE, failure(envelope(
        PayloadContentType.of("application/json"), payloadWithSeverity("CRITICAL"))));
  }

  @Test
  @DisplayName("a payload that does not decode is a failure, not an exception")
  void brokenJson() {
    assertEquals(EnvelopeSeverity.UNDECODABLE_PAYLOAD, failure(envelope(
        PayloadContentType.CANONICAL_JSON, "{\"severity\":".getBytes(StandardCharsets.UTF_8))));
    assertEquals(EnvelopeSeverity.UNDECODABLE_PAYLOAD, failure(envelope(
        PayloadContentType.CANONICAL_JSON,
        "{\"severity\":\"CRITICAL\"}".getBytes(StandardCharsets.UTF_8))));
  }

  @Test
  @DisplayName("an unknown or differently cased severity name is a failure")
  void unknownSeverityName() {
    assertEquals(EnvelopeSeverity.UNKNOWN_SEVERITY, failure(envelope(
        PayloadContentType.CANONICAL_JSON, payloadWithSeverity("FATAL"))));
    assertEquals(EnvelopeSeverity.UNKNOWN_SEVERITY, failure(envelope(
        PayloadContentType.CANONICAL_JSON, payloadWithSeverity("critical"))));
  }

  @Test
  @DisplayName("a null envelope is refused")
  void nullEnvelope() {
    assertThrows(NullPointerException.class, () -> EnvelopeSeverity.of(null));
  }
}
