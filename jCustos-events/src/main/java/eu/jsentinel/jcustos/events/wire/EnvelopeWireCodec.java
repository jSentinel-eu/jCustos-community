package eu.jsentinel.jcustos.events.wire;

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
import com.svenruppert.functional.result.functions.CheckedSupplier;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.CausationId;
import eu.jsentinel.jcustos.events.api.CorrelationId;
import eu.jsentinel.jcustos.events.api.EnvelopeFieldLimits;
import eu.jsentinel.jcustos.events.api.EventEnvelopeId;
import eu.jsentinel.jcustos.events.api.EventId;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.EventSequence;
import eu.jsentinel.jcustos.events.api.EventType;
import eu.jsentinel.jcustos.events.api.KeyId;
import eu.jsentinel.jcustos.events.api.PayloadContentType;
import eu.jsentinel.jcustos.events.api.PayloadHashAlgorithm;
import eu.jsentinel.jcustos.events.api.SignatureAlgorithmId;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelopeBuilder;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Serializes a {@link SignedJCustosEventEnvelope} to and from a flat JSON
 * object for REST/SSE transport (Konzept §111, §939). Binary fields
 * ({@code canonicalPayload}, {@code signature}) are Base64-encoded; the
 * {@code sequence} is a JSON number; every other field is a string.
 *
 * <p>Moved unchanged from {@code eu.jsentinel.jcustos.events.rest}
 * (present since 00.75.00) so transport-independent consumers can encode
 * without a REST dependency; {@link #encodeMetadata(SignedJCustosEventEnvelope)}
 * is the V00.80.00 addition.
 *
 * @since 00.80.00
 */
@ExperimentalJCustosApi
public final class EnvelopeWireCodec {

  private static final Base64.Encoder ENCODER = Base64.getEncoder();
  private static final Base64.Decoder DECODER = Base64.getDecoder();

  // Wire field names — one home so encode() and decode() cannot drift apart.
  private static final String F_ENVELOPE_ID = "envelopeId";
  private static final String F_EVENT_ID = "eventId";
  private static final String F_EVENT_TYPE = "eventType";
  private static final String F_TENANT_ID = "tenantId";
  private static final String F_SUBJECT_ID = "subjectId";
  private static final String F_PRODUCER_ID = "producerId";
  private static final String F_OCCURRED_AT = "occurredAt";
  private static final String F_ISSUED_AT = "issuedAt";
  private static final String F_EXPIRES_AT = "expiresAt";
  private static final String F_CORRELATION_ID = "correlationId";
  private static final String F_CAUSATION_ID = "causationId";
  private static final String F_SEQUENCE = "sequence";
  private static final String F_KEY_ID = "keyId";
  private static final String F_SIGNATURE_ALGORITHM = "signatureAlgorithm";
  private static final String F_PAYLOAD_CONTENT_TYPE = "payloadContentType";
  private static final String F_PAYLOAD_HASH_ALGORITHM = "payloadHashAlgorithm";
  private static final String F_CANONICAL_PAYLOAD_HASH = "canonicalPayloadHash";
  private static final String F_CANONICAL_PAYLOAD = "canonicalPayload";
  private static final String F_SIGNATURE = "signature";

  // SL168: the complete set of wire fields; decode() refuses any other name.
  private static final Set<String> WIRE_FIELDS = Set.of(F_ENVELOPE_ID, F_EVENT_ID, F_EVENT_TYPE,
      F_TENANT_ID, F_SUBJECT_ID, F_PRODUCER_ID, F_OCCURRED_AT, F_ISSUED_AT, F_EXPIRES_AT,
      F_CORRELATION_ID, F_CAUSATION_ID, F_SEQUENCE, F_KEY_ID, F_SIGNATURE_ALGORITHM,
      F_PAYLOAD_CONTENT_TYPE, F_PAYLOAD_HASH_ALGORITHM, F_CANONICAL_PAYLOAD_HASH,
      F_CANONICAL_PAYLOAD, F_SIGNATURE);

  /**
   * Upper bound, in UTF-16 code units, of the error text {@link #decode(String)}
   * returns (SL169, CWE-779, since 00.87.00). A parser message that quoted a
   * part of the body could otherwise grow with the body and travel into the
   * WARN line of the caller.
   */
  static final int MAX_ERROR_LENGTH = 256;

  /**
   * Default upper bound, in UTF-16 code units, for every textual envelope
   * field on encode and decode (JS-SEC-104, CWE-770; SB54). Identifiers are
   * UUIDs, short names or timestamps; without a bound a single field could
   * fill the whole request body and travel on into alerts, audit entries and
   * log lines. Same value as, and since 00.84.30 defined by,
   * {@link EnvelopeFieldLimits#DEFAULT_MAX_FIELD_LENGTH}, which the
   * {@code PublishPipeline} checks before it reserves a sequence.
   *
   * @since 00.84.00
   */
  public static final int DEFAULT_MAX_FIELD_LENGTH = EnvelopeFieldLimits.DEFAULT_MAX_FIELD_LENGTH;

  private final int maxFieldLength;

  /** Creates a codec that encodes and decodes with {@link #DEFAULT_MAX_FIELD_LENGTH}. */
  public EnvelopeWireCodec() {
    this(DEFAULT_MAX_FIELD_LENGTH);
  }

  /**
   * @param maxFieldLength the upper bound, in UTF-16 code units, for every
   *     textual envelope field on encode and decode — raise it only for
   *     installations whose identifiers (typically subject ids) are
   *     legitimately longer than the default, and raise it on the producing
   *     {@code PublishPipeline} and on every consumer alike; the Base64
   *     payload and signature are not subject to it
   * @since 00.84.00
   */
  public EnvelopeWireCodec(int maxFieldLength) {
    this.maxFieldLength = EnvelopeFieldLimits.requireValidBound(maxFieldLength);
  }

  /**
   * @return the upper bound, in UTF-16 code units, this codec applies to every
   *     textual envelope field on encode and decode
   * @since 00.84.30
   */
  public int maxFieldLength() {
    return maxFieldLength;
  }

  /**
   * Encodes an envelope into its wire form. Since 00.84.30 (SB54) the textual
   * fields are checked against {@link #maxFieldLength()} first, so this codec
   * never writes a wire form its own {@link #decode(String)} refuses:
   * {@code decode(encode(e))} succeeds for every envelope {@code encode}
   * accepts.
   *
   * @param envelope the envelope
   * @return its JSON wire form
   * @throws EventWireException if a textual field is longer than
   *     {@link #maxFieldLength()} — the message names the field and the
   *     lengths, never the value
   */
  public String encode(SignedJCustosEventEnvelope envelope) {
    Map<String, Object> f = metadataFields(envelope);
    f.put(F_CANONICAL_PAYLOAD, ENCODER.encodeToString(envelope.canonicalPayload()));
    f.put(F_SIGNATURE, ENCODER.encodeToString(envelope.signature()));
    return WireJson.writeObject(f);
  }

  /**
   * Secret-free metadata projection for logging / SIEM-style consumers: the
   * same field set as {@link #encode(SignedJCustosEventEnvelope)} minus
   * {@code canonicalPayload} and {@code signature} (the
   * {@code canonicalPayloadHash} is kept). Not decodable back into an
   * envelope — it is a one-way projection.
   *
   * <p>Applies the same field bound as {@link #encode(SignedJCustosEventEnvelope)}
   * (since 00.84.30, SB54), so both projections accept the same envelopes.
   *
   * @param envelope the envelope
   * @return the metadata-only JSON form
   * @throws EventWireException if a textual field is longer than
   *     {@link #maxFieldLength()}
   * @since 00.80.00
   */
  public String encodeMetadata(SignedJCustosEventEnvelope envelope) {
    return WireJson.writeObject(metadataFields(envelope));
  }

  // SB54 (CWE-1284): exactly the fields decodeOrThrow reads through str() are
  // bounded here, so encoder and decoder of one instance accept the same set.
  private Map<String, Object> metadataFields(SignedJCustosEventEnvelope envelope) {
    Map<String, Object> f = new LinkedHashMap<>();
    putText(f, F_ENVELOPE_ID, envelope.envelopeId().value());
    putText(f, F_EVENT_ID, envelope.eventId().value());
    putText(f, F_EVENT_TYPE, envelope.eventType().value());
    putText(f, F_TENANT_ID, envelope.tenantId().value());
    putText(f, F_SUBJECT_ID, envelope.subjectId().value());
    putText(f, F_PRODUCER_ID, envelope.producerId().value());
    putText(f, F_OCCURRED_AT, envelope.occurredAt().toString());
    putText(f, F_ISSUED_AT, envelope.issuedAt().toString());
    putText(f, F_EXPIRES_AT, envelope.expiresAt().toString());
    putText(f, F_CORRELATION_ID, envelope.correlationId().value());
    if (envelope.causationId() != null) {
      putText(f, F_CAUSATION_ID, envelope.causationId().value());
    }
    f.put(F_SEQUENCE, envelope.sequence().value());
    putText(f, F_KEY_ID, envelope.keyId().value());
    putText(f, F_SIGNATURE_ALGORITHM, envelope.signatureAlgorithm().value());
    putText(f, F_PAYLOAD_CONTENT_TYPE, envelope.payloadContentType().value());
    putText(f, F_PAYLOAD_HASH_ALGORITHM, envelope.payloadHashAlgorithm().value());
    putText(f, F_CANONICAL_PAYLOAD_HASH, envelope.canonicalPayloadHash());
    return f;
  }

  private void putText(Map<String, Object> f, String key, String value) {
    f.put(key, requireWithinBound(key, value));
  }

  /**
   * Decodes a wire envelope, capturing any malformed-input failure in the
   * error channel instead of throwing — the caller (e.g. the publish endpoint)
   * maps it to a 400 rather than catching an exception.
   *
   * <p>Strict since 00.87.00 (SL168, CWE-436): the input must be JSON as
   * RFC 8259 defines it, without raw control characters in strings and with
   * every field named once; a field this codec does
   * not write, a {@code causationId} that is not a string, and a payload or
   * signature that is not canonical, padded Base64 are refused. Up to 00.86.00
   * such fields were ignored or read, so another reader of the same raw text
   * could see unsigned fields beside a valid signature, or other values than
   * the ones verified. Every wire form {@link #encode(SignedJCustosEventEnvelope)}
   * writes is accepted as before.
   *
   * @param json the JSON wire form
   * @return the decoded envelope on success, or a short error description on
   *     malformed / incomplete input — one line of at most 256 characters,
   *     scrubbed for log output, that names fields, positions and lengths but
   *     no part of a value (SL169); the name of an unknown field is quoted
   *     scrubbed and bounded
   */
  public Result<SignedJCustosEventEnvelope, String> decode(String json) {
    CheckedSupplier<SignedJCustosEventEnvelope> step = () -> decodeOrThrow(json);
    return step.get().mapError(t -> scrub(t.getClass().getSimpleName()
        + (t.getMessage() == null ? "" : ": " + t.getMessage())));
  }

  // JS-SEC-019 (CWE-117): parse-exception messages embed attacker-influenced
  // wire fragments; neutralise everything that can break or reorder a log line
  // when a consumer (e.g. the publish endpoint) logs this error. JS-SEC-110:
  // the shared scrubber also covers the Unicode line separators and format
  // characters the former ISO-control filter let through.
  // SL169 (CWE-779): bounded as well, so that no parser message carries the
  // body into the error channel; a pair of surrogates is never split.
  // Package-private for the test of the bound.
  static String scrub(String s) {
    String scrubbed = LogFieldScrubber.scrubMessage(s);
    if (scrubbed.length() <= MAX_ERROR_LENGTH) {
      return scrubbed;
    }
    int end = MAX_ERROR_LENGTH;
    if (Character.isHighSurrogate(scrubbed.charAt(end - 1))) {
      end--;
    }
    return scrubbed.substring(0, end);
  }

  private SignedJCustosEventEnvelope decodeOrThrow(String json) {
    Map<String, Object> f = WireJson.parseObject(json);
    requireKnownFields(f);
    SignedJCustosEventEnvelopeBuilder builder = SignedJCustosEventEnvelopeBuilder.create()
        .envelopeId(EventEnvelopeId.of(str(f, F_ENVELOPE_ID)))
        .eventId(EventId.of(str(f, F_EVENT_ID)))
        .eventType(EventType.of(str(f, F_EVENT_TYPE)))
        .tenantId(TenantId.of(str(f, F_TENANT_ID)))
        .subjectId(SubjectId.of(str(f, F_SUBJECT_ID)))
        .producerId(EventProducerId.of(str(f, F_PRODUCER_ID)))
        .occurredAt(instant(f, F_OCCURRED_AT))
        .issuedAt(instant(f, F_ISSUED_AT))
        .expiresAt(instant(f, F_EXPIRES_AT))
        .correlationId(CorrelationId.of(str(f, F_CORRELATION_ID)))
        .sequence(sequence(f))
        .keyId(KeyId.of(str(f, F_KEY_ID)))
        .signatureAlgorithm(SignatureAlgorithmId.of(str(f, F_SIGNATURE_ALGORITHM)))
        .payloadContentType(PayloadContentType.of(str(f, F_PAYLOAD_CONTENT_TYPE)))
        .payloadHashAlgorithm(PayloadHashAlgorithm.of(str(f, F_PAYLOAD_HASH_ALGORITHM)))
        .canonicalPayloadHash(str(f, F_CANONICAL_PAYLOAD_HASH))
        .canonicalPayload(base64(f, F_CANONICAL_PAYLOAD))
        .signature(base64(f, F_SIGNATURE));
    // SL168: an optional field that is present must be a string; it used to be
    // skipped silently when it was a number.
    if (f.containsKey(F_CAUSATION_ID)) {
      builder.causationId(CausationId.of(str(f, F_CAUSATION_ID)));
    }
    return builder.build();
  }

  // SL168 (CWE-436): a field this codec does not write is not covered by the
  // signature; another reader of the raw text would see it beside a valid one.
  // The message names the field, scrubbed and bounded, never its value.
  private static void requireKnownFields(Map<String, Object> f) {
    for (String key : f.keySet()) {
      if (!WIRE_FIELDS.contains(key)) {
        throw new EventWireException("unknown field '" + LogFieldScrubber.scrubAndBound(key)
            + "' in wire JSON");
      }
    }
  }

  // SL168: canonical, padded Base64 only - the decoder alone also takes a
  // missing padding and non-zero trailing bits, so one value had several
  // spellings on the wire.
  private static byte[] base64(Map<String, Object> f, String key) {
    String text = raw(f, key);
    byte[] bytes;
    try {
      bytes = DECODER.decode(text);
    } catch (IllegalArgumentException e) {
      // The decoder's message quotes the offending character; it is not kept.
      throw new EventWireException("field '" + key + "' is not Base64");
    }
    if (!ENCODER.encodeToString(bytes).equals(text)) {
      throw new EventWireException("field '" + key + "' is not canonical, padded Base64");
    }
    return bytes;
  }

  // SL169 (CWE-779): Instant.parse quotes up to 64 characters of the text in
  // its message, so the failure is replaced by one that names the field only;
  // the cause is dropped for the same reason.
  private Instant instant(Map<String, Object> f, String key) {
    String text = str(f, key);
    try {
      return Instant.parse(text);
    } catch (DateTimeParseException e) {
      throw new EventWireException("field '" + key + "' is not an ISO-8601 instant");
    }
  }

  // SL169: EventSequence would quote a negative value in its message; the
  // codec refuses it first and names the field only.
  private static EventSequence sequence(Map<String, Object> f) {
    long value = num(f, F_SEQUENCE);
    if (value < 0) {
      throw new EventWireException("field '" + F_SEQUENCE + "' must not be negative");
    }
    return EventSequence.of(value);
  }

  // Textual metadata field: present, a string, and within the length bound.
  // The message carries the field name and the lengths only, never the value.
  private String str(Map<String, Object> f, String key) {
    return requireWithinBound(key, raw(f, key));
  }

  // One check for both directions; the message carries the field name and the
  // lengths only, never the value.
  private String requireWithinBound(String key, String value) {
    if (!EnvelopeFieldLimits.fits(value, maxFieldLength)) {
      throw new EventWireException("field '" + key + "' is too long: " + value.length()
          + " characters, at most " + maxFieldLength + " are accepted");
    }
    return value;
  }

  // Base64 body field (payload, signature): bounded by the transport's body
  // limit, not by the identifier bound.
  private static String raw(Map<String, Object> f, String key) {
    Object value = f.get(key);
    if (!(value instanceof String s)) {
      throw new EventWireException("missing or non-string field '" + key + "'");
    }
    return s;
  }

  private static long num(Map<String, Object> f, String key) {
    Object value = f.get(key);
    if (!(value instanceof Long l)) {
      throw new EventWireException("missing or non-numeric field '" + key + "'");
    }
    return l;
  }
}
