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

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * The login attempt policy locked a username/client because it crossed a
 * failure threshold. Subsequent attempts will be rejected until the
 * lockout elapses.
 *
 * <p>SL007 (CWE-770, CWE-779, since 00.87.00): {@code username} and
 * {@code clientAddress} are bounded by {@link AuditFieldLimits#bound(String)}.
 *
 * @param timestamp        UTC creation time, never {@code null}
 * @param username         username under lockout, never {@code null}
 * @param clientAddress    remote client address, or {@code null}
 * @param failedAttempts   number of recent failures that triggered the lockout
 * @param lockoutDuration  remaining lockout time, never {@code null}
 */
public record BruteForceLimitReached(
    Instant timestamp,
    String username,
    String clientAddress,
    int failedAttempts,
    Duration lockoutDuration
) implements AuditEvent {

  public BruteForceLimitReached {
    Objects.requireNonNull(timestamp, "timestamp");
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(lockoutDuration, "lockoutDuration");
    username = AuditFieldLimits.bound(username);
    clientAddress = AuditFieldLimits.bound(clientAddress);
  }
}
