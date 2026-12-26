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

import java.time.Instant;
import java.util.Objects;

/**
 * A session was forcibly invalidated by application or framework code
 * (rotation after login, role change, password reset, admin action).
 *
 * <p><strong>Bundled on the REST path (SL206, since 00.87.00, CWE-779).</strong> The REST filters
 * refuse every request of a revoked session, and before 00.87.00 each such request added one
 * event. {@code RestRefusalAudit} in {@code jCustos-rest} now publishes the first refusal at once
 * and at most one further event per session reference and reason and
 * {@code RefusalAuditThrottle.INTERVAL}, carrying in {@link #refusalCount()} the refused requests
 * it stands for. <strong>Sum {@code refusalCount()} instead of counting events.</strong> A single
 * event keeps the shape of 00.86.00: {@link #refusals()} is {@code null} - the constructor stores
 * {@code 1} as {@code null}.</p>
 *
 * @param timestamp UTC creation time, never {@code null}
 * @param subjectId subject identifier, never {@code null}
 * @param sessionId session identifier, or {@code null} if not tracked.
 *                  JS-SEC-117 (CWE-532): producers record the
 *                  {@link SessionRef} of the identifier, never the identifier
 *                  itself; since 00.87.00 the constructor reduces a raw
 *                  value itself (SL009)
 * @param reason    short reason key (e.g. {@code "RotationAfterLogin"},
 *                  {@code "RoleChange"}), never {@code null}
 * @param refusals  refused requests the event stands for when there are two or
 *                  more, {@code null} for a single event; {@code 1} is stored as
 *                  {@code null}, below one is refused (since 00.87.00)
 */
public record SessionInvalidated(
    Instant timestamp,
    String subjectId,
    String sessionId,
    String reason,
    Integer refusals
) implements AuditEvent {

  /** Validates the components, reduces the session id and stores a single event's count as {@code null}. */
  public SessionInvalidated {
    Objects.requireNonNull(timestamp, "timestamp");
    Objects.requireNonNull(subjectId, "subjectId");
    Objects.requireNonNull(reason, "reason");
    // SL009 (JS-SEC-117): the reference only, whoever produced the event; idempotent
    sessionId = SessionRef.ofNullable(sessionId);
    refusals = AuditRefusals.normalised(refusals);
  }

  /**
   * A single event - the shape before 00.87.00.
   *
   * @param timestamp UTC creation time, never {@code null}
   * @param subjectId subject identifier, never {@code null}
   * @param sessionId session identifier or its reference, or {@code null}
   * @param reason    short reason key, never {@code null}
   */
  public SessionInvalidated(Instant timestamp, String subjectId, String sessionId, String reason) {
    this(timestamp, subjectId, sessionId, reason, null);
  }

  /**
   * The number of refused requests the event stands for (SL206): {@link #refusals()}, or
   * {@code 1} when it is {@code null} - a single event, and every event written before 00.87.00.
   *
   * @return at least one
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public int refusalCount() {
    return AuditRefusals.count(refusals);
  }
}
