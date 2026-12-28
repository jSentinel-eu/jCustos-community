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
package eu.jsentinel.jcustos.session;

import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Strongly-typed identifier of an authenticated session.
 * <p>
 * Used as the primary key of {@link SessionStore}. The record only guarantees a non-blank
 * {@code value}.
 *
 * <p><strong>A reference, never a credential (JS-SEC-117, SL056, CWE-522).</strong> The value
 * is written to the store, its backups and every administration view over
 * {@link SessionStore#findAll()}. Build it from a non-secret identifier:
 * {@code SessionId.of(SessionRef.of(id))} for an HTTP or Vaadin session id, a session row id,
 * or the token id ({@code jti}) - never from the session cookie value or the bearer token
 * itself. The adapters record their sessions that way.
 *
 * <p><strong>The text form shows the reference only (SL056, since 00.87.00).</strong>
 * {@link #toString()} prints {@code SessionId[ref=sref-...]}, the {@link SessionRef} of the
 * value, so that neither a log line nor the text form of a {@link SessionRecord} carries a value
 * that might be a credential; {@link #value()} is unchanged. Until 00.87.00 the text form was
 * the record default {@code SessionId[value=...]}.
 *
 * @param value non-blank session identifier
 */
@ExperimentalJCustosApi
public record SessionId(String value) {

  /**
   * Validates the record component.
   *
   * @param value non-blank session identifier
   */
  public SessionId {
    if (value == null || value.isBlank()) {
      throw new IllegalArgumentException("value must not be blank");
    }
  }

  /**
   * Factory mirror of the canonical constructor.
   *
   * @param value non-blank session identifier
   * @return new {@code SessionId}
   */
  public static SessionId of(String value) {
    return new SessionId(value);
  }

  /**
   * The text form with the {@link SessionRef} of the value instead of the value (SL056).
   *
   * @return {@code SessionId[ref=<SessionRef.of(value)>]}
   * @since 00.87.00
   */
  @Override
  public String toString() {
    return "SessionId[ref=" + SessionRef.of(value) + "]";
  }
}
