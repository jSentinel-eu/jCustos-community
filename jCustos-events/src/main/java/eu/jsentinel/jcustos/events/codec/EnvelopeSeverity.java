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
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.api.PayloadContentType;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;

import java.util.Objects;

/**
 * Reads the producer's {@link JCustosEventSeverity} out of a signed
 * envelope (SC030). The envelope has no severity component of its own — its
 * wire format and signature base stay unchanged — but the severity the
 * producer assigned through {@code EventMetadata.severity()} is part of the
 * signed canonical payload. Exporters that grade a record (SIEM, OpenTelemetry)
 * read it here instead of deriving a grade from the event type alone, which
 * graded every bus-produced envelope, {@code CRITICAL} ones included, as a
 * routine event.
 *
 * <p>Only the interoperable {@link PayloadContentType#CANONICAL_JSON} payload
 * is understood. Every other content type, a payload that does not decode and
 * a severity name that is not a {@link JCustosEventSeverity} constant yield a
 * failure with a short reason; no exception leaves this class. The reason
 * never quotes payload content.
 *
 * <p>The value is read, not verified: whoever needs the guarantee that the
 * payload is authentic verifies the envelope first (the local bus hands its
 * taps envelopes it signed itself; a remote envelope passes the
 * {@code ConsumePipeline}). Exporters use the value as a raise only — never
 * to lower a grade below their own floor.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class EnvelopeSeverity {

  /** Failure reason: the payload content type is not canonical JSON. */
  public static final String UNSUPPORTED_CONTENT_TYPE = "unsupported payload content type";
  /** Failure reason: the canonical payload did not decode. */
  public static final String UNDECODABLE_PAYLOAD = "payload does not decode";
  /** Failure reason: the payload names no known severity. */
  public static final String UNKNOWN_SEVERITY = "unknown severity name";

  private static final CanonicalJsonPayloadCodec CANONICAL_JSON = new CanonicalJsonPayloadCodec();

  private EnvelopeSeverity() {
  }

  /**
   * Reads the producer severity of an envelope.
   *
   * @param envelope the envelope; non-null
   * @return the severity carried in the signed canonical payload, or as
   *     failure one of {@link #UNSUPPORTED_CONTENT_TYPE},
   *     {@link #UNDECODABLE_PAYLOAD} and {@link #UNKNOWN_SEVERITY}
   * @throws NullPointerException when {@code envelope} is {@code null}
   */
  public static Result<JCustosEventSeverity, String> of(SignedJCustosEventEnvelope envelope) {
    Objects.requireNonNull(envelope, "envelope");
    if (!PayloadContentType.CANONICAL_JSON.equals(envelope.payloadContentType())) {
      return Result.failure(UNSUPPORTED_CONTENT_TYPE);
    }
    String name;
    try {
      name = CANONICAL_JSON.decode(envelope.canonicalPayload()).severity();
    } catch (PayloadCodecException | IllegalArgumentException e) {
      return Result.failure(UNDECODABLE_PAYLOAD);
    }
    return severityNamed(name);
  }

  private static Result<JCustosEventSeverity, String> severityNamed(String name) {
    for (JCustosEventSeverity severity : JCustosEventSeverity.values()) {
      if (severity.name().equals(name)) {
        return Result.success(severity);
      }
    }
    return Result.failure(UNKNOWN_SEVERITY);
  }
}
