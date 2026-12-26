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

import java.time.Instant;
import java.util.Objects;

/**
 * Credentials were accepted and the subject is now authenticated.
 *
 * <p>SL009 (JS-SEC-117, CWE-532, since 00.87.00): the constructor reduces the
 * {@code sessionId} to its {@link SessionRef} itself, so the ring buffer, the audit
 * store and every other sink only ever hold the reference - even when a producer
 * passes the raw servlet session id or the bearer token. Until then the record kept
 * what it was given. SL007 (CWE-770, since 00.87.00): {@code username} and
 * {@code clientAddress} are bounded by {@link AuditFieldLimits#bound(String)}.
 *
 * @param timestamp     UTC creation time, never {@code null}
 * @param username      authenticated username, never {@code null}
 * @param clientAddress remote client address, or {@code null} if unknown
 * @param sessionId     session opened for the subject, or {@code null} if no
 *                      session abstraction applies. JS-SEC-117 (CWE-532):
 *                      producers record the {@link SessionRef} of the
 *                      identifier, never the identifier itself; a raw value is
 *                      reduced by the constructor
 */
public record LoginSucceeded(
    Instant timestamp,
    String username,
    String clientAddress,
    String sessionId
) implements AuditEvent {

  public LoginSucceeded {
    Objects.requireNonNull(timestamp, "timestamp");
    Objects.requireNonNull(username, "username");
    username = AuditFieldLimits.bound(username);
    clientAddress = AuditFieldLimits.bound(clientAddress);
    // SL009 (JS-SEC-117): the reference only, whoever produced the event; idempotent
    sessionId = SessionRef.ofNullable(sessionId);
  }
}
