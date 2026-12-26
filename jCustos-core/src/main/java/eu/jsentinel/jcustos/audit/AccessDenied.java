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
 * Access to a protected route or endpoint was refused.
 *
 * <p>SL007 (CWE-770, CWE-779, since 00.87.00): the route is the request path a
 * client chose, also without signing in; every text component is bounded by
 * {@link AuditFieldLimits#bound(String)}.
 *
 * <p>SL207 (CWE-117, since 00.87.00): the producers of the library deliver the
 * route scrubbed with {@link LogFieldScrubber#scrub(String)} - no control,
 * separator, white-space or format character - and bounded, the REST filters and
 * the origin guard alike, so one request path has one spelling whichever producer
 * refused it. A producer of an application's own should do the same; the record
 * bounds the route but does not scrub it.
 *
 * <p><strong>Bundled (SL206, since 00.87.00, CWE-779, CWE-770).</strong> A request
 * without credentials needs no authentication, so before 00.87.00 every anonymous
 * request the REST filters or the origin guard refused added one event, at the
 * client's pace. Those refusals are now published at most once per key and
 * {@code RefusalAuditThrottle.INTERVAL} (see {@code RestRefusalAudit} in
 * {@code jCustos-rest}), and {@link #refusalCount()} records how many refusals the
 * event stands for. <strong>Sum {@code refusalCount()} instead of counting
 * events.</strong> Only the first refusal of a client in an interval carries its
 * route; the event published later for the rest of the interval carries none, even when
 * it stands for a single refusal, because the bundled requests may have named
 * different paths (decision SL206-D2). A single
 * refusal keeps the shape of 00.86.00: {@link #refusals()} is {@code null} - the
 * constructor stores {@code 1} as {@code null} - so a reflective rendering that
 * leaves out {@code null} components, such as the payload of the enterprise audit
 * chain, renders it exactly as before. Refusals of a resolved subject
 * ({@code Forbidden}, {@code StepUpRequired}) stay one event per request.</p>
 *
 * @param timestamp UTC creation time, never {@code null}
 * @param subjectId subject identifier, or {@code null} for anonymous
 * @param route     navigation route or REST path, or {@code null}
 * @param reason    short reason key (e.g. {@code "Unauthenticated"},
 *                  {@code "MissingRole"}), or {@code null}
 * @param refusals  refusals the event stands for when there are two or more,
 *                  {@code null} for a single refusal; {@code 1} is stored as
 *                  {@code null}, below one is refused (since 00.87.00)
 */
public record AccessDenied(
    Instant timestamp,
    String subjectId,
    String route,
    String reason,
    Integer refusals
) implements AuditEvent {

  /** Validates the components, bounds the text components and stores a single refusal as {@code null}. */
  public AccessDenied {
    Objects.requireNonNull(timestamp, "timestamp");
    subjectId = AuditFieldLimits.bound(subjectId);
    route = AuditFieldLimits.bound(route);
    reason = AuditFieldLimits.bound(reason);
    refusals = AuditRefusals.normalised(refusals);
  }

  /**
   * A single refusal - the shape before 00.87.00.
   *
   * @param timestamp UTC creation time, never {@code null}
   * @param subjectId subject identifier, or {@code null} for anonymous
   * @param route     navigation route or REST path, or {@code null}
   * @param reason    short reason key, or {@code null}
   */
  public AccessDenied(Instant timestamp, String subjectId, String route, String reason) {
    this(timestamp, subjectId, route, reason, null);
  }

  /**
   * The number of refusals the event stands for (SL206): {@link #refusals()}, or {@code 1}
   * when it is {@code null} - a single refusal, and every event written before 00.87.00.
   *
   * @return at least one
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public int refusalCount() {
    return AuditRefusals.count(refusals);
  }
}
