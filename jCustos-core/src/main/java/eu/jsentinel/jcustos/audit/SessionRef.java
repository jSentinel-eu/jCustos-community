/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;

/**
 * The non-secret reference that stands in for a session identifier in audit output
 * (JS-SEC-079, JS-SEC-117; CWE-532, CWE-522).
 *
 * <p>A session identifier is a credential: the servlet session cookie in a Vaadin
 * application, usually the bearer token itself in a REST integration. Audit output is
 * read by people and systems that must not hold it. A reference is the marker
 * {@value #PREFIX} followed by the first {@value #HEX_LENGTH} hex characters of the
 * SHA-256 of the identifier: stable, so the events of one session can be correlated, and
 * useless for taking the session over.
 *
 * <p><strong>Why the marker.</strong> The {@code sessionId} component of the audit events
 * is a plain {@code String}, and a producer may hand over either the raw identifier or its
 * reference. The producers of the library reduce at the source - the REST filters, the
 * session policy, the sweeping session store, the logout service and the security-version
 * enforcer (JS-SEC-117). Since 00.87.00 (SL009) every audit record with a session
 * component reduces it in its constructor as well - {@link LoginSucceeded},
 * {@link SessionCreated}, {@link LogoutPerformed}, {@link LogoutIncomplete},
 * {@link SessionExpired}, {@link SessionInvalidated}, {@link SessionStale} and the
 * {@link MultiFactorAuditEvent} records - so the ring buffer, store-backed audit and every
 * other sink hold the reference even when an application's own producer passes the raw
 * value; the logging sink and, since JS-SEC-160, the integrity chain of the enterprise
 * edition reduce once more. Only a record read back from an existing store bypasses the
 * constructor and keeps what was stored before. Every stage has to tell the two kinds apart.
 * Without the marker it could not, and {@code LoggingAuditSink} hashed a reference a second
 * time: the log line then showed a different value from the event it described.
 * {@link #of(String)} is idempotent — a value that already is a reference is returned as it
 * is — so producer, record and sink can all call it and every output shows the same
 * reference for the same session.
 *
 * <p>Recognition is by shape. An identifier that happens to consist of the marker and
 * {@value #HEX_LENGTH} lower-case hex characters is taken for a reference and passed
 * through. No session mechanism the library ships produces such identifiers; an
 * application that issues its own must not issue them in this shape.
 *
 * @since 00.84.00
 */
@ExperimentalJCustosApi
public final class SessionRef {

  /** Marker every reference starts with. */
  public static final String PREFIX = "sref-";

  /** Number of hex characters after the marker: 64 bits of the SHA-256. */
  public static final int HEX_LENGTH = 16;

  private SessionRef() {
    throw new AssertionError("no instances");
  }

  /**
   * Reduces a session identifier to its reference. Idempotent: a value that already
   * {@linkplain #isReference(String) is a reference} is returned unchanged.
   *
   * @param sessionId the raw session identifier, a token, or a reference; non-null
   * @return the reference, never the identifier itself
   */
  public static String of(String sessionId) {
    Objects.requireNonNull(sessionId, "sessionId");
    if (isReference(sessionId)) {
      return sessionId;
    }
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256")
          .digest(sessionId.getBytes(StandardCharsets.UTF_8));
      return PREFIX + HexFormat.of().formatHex(digest, 0, HEX_LENGTH / 2);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }

  /**
   * Null-tolerant variant of {@link #of(String)} for event components that may be
   * absent.
   *
   * @param sessionId the raw session identifier, a token, or a reference; may be
   *                  {@code null}
   * @return the reference, or {@code null} when {@code sessionId} is {@code null}
   */
  public static String ofNullable(String sessionId) {
    return sessionId == null ? null : of(sessionId);
  }

  /**
   * Tells whether a value has the shape of a reference: the marker followed by exactly
   * {@value #HEX_LENGTH} lower-case hex characters.
   *
   * @param value the value to test; may be {@code null}
   * @return {@code true} when {@code value} is a reference
   */
  public static boolean isReference(String value) {
    if (value == null || value.length() != PREFIX.length() + HEX_LENGTH
        || !value.startsWith(PREFIX)) {
      return false;
    }
    for (int i = PREFIX.length(); i < value.length(); i++) {
      char c = value.charAt(i);
      boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
      if (!hex) {
        return false;
      }
    }
    return true;
  }
}
