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
 * A session was ended by the policy because it crossed an inactivity or
 * absolute-lifetime threshold.
 *
 * @param timestamp UTC creation time, never {@code null}
 * @param subjectId subject identifier, never {@code null}
 * @param sessionId session identifier, or {@code null} if not tracked.
 *                  JS-SEC-117 (CWE-532): producers record the
 *                  {@link SessionRef} of the identifier, never the identifier
 *                  itself; since 00.87.00 the constructor reduces a raw
 *                  value itself (SL009)
 * @param reason    {@link #REASON_IDLE_TIMEOUT} or
 *                  {@link #REASON_ABSOLUTE_LIFETIME}, never {@code null}
 */
public record SessionExpired(
    Instant timestamp,
    String subjectId,
    String sessionId,
    String reason
) implements AuditEvent {

  /**
   * Reason value for an idle-timeout expiry — the single home for the
   * literal both producers ({@code TimeoutSessionPolicy},
   * {@code SweepingSessionStore}) emit. Since 00.85.00 (SB71) the
   * {@code SweepingSessionStore} emits it only when built with
   * {@code withRecordIdleExpiry(...)}; by default it ends a record by the
   * absolute lifetime alone.
   */
  public static final String REASON_IDLE_TIMEOUT = "IdleTimeout";

  /** Reason value for an absolute-lifetime expiry. */
  public static final String REASON_ABSOLUTE_LIFETIME = "AbsoluteLifetimeExceeded";

  public SessionExpired {
    Objects.requireNonNull(timestamp, "timestamp");
    Objects.requireNonNull(subjectId, "subjectId");
    Objects.requireNonNull(reason, "reason");
    // SL009 (JS-SEC-117): the reference only, whoever produced the event; idempotent
    sessionId = SessionRef.ofNullable(sessionId);
  }
}
