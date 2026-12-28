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
package eu.jsentinel.jcustos.authorization.api;

import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AccessGranted;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.StepUpChallenged;

import java.time.Instant;
import java.util.List;

import static java.util.Objects.requireNonNull;

/**
 * The one mapping of an {@link AuthorizationDecision} to the reason of its {@code AccessDenied}
 * audit event, shared by every adapter (SC096, CWE-778, CWE-223).
 * <p>
 * Up to 00.86.00 every adapter built the reason itself, and the Vaadin
 * {@code AuthorizationListener} wrote other keys than {@code RestAuthorizationFilter} and the
 * method path for the same decision - an anonymous visit to a protected view was
 * {@code Reroute:login}, a deny-by-default refusal {@code Error:SecurityException} - although
 * the documentation promised that one detection rule covers every adapter. The REST filter, the
 * Vaadin listener and {@link JCustosEnforcer} now take their reasons from here:
 * <table>
 *   <caption>Reason keys of a decision</caption>
 *   <tr><th>Decision</th><th>Reason of {@code AccessDenied}</th></tr>
 *   <tr><td>{@code Unauthenticated(r)}</td><td>{@code Unauthenticated:<r>}</td></tr>
 *   <tr><td>{@code Forbidden(r)}</td><td>{@code Forbidden:<r>}</td></tr>
 *   <tr><td>{@code StepUpRequired(r, m)}</td><td>{@code StepUpRequired:<m>[:<r>]}, plus a
 *       {@code StepUpChallenged} event</td></tr>
 *   <tr><td>deny-by-default, subject bound</td>
 *       <td>{@code Forbidden:}{@value #DENY_BY_DEFAULT}</td></tr>
 *   <tr><td>deny-by-default, no subject</td>
 *       <td>{@code Unauthenticated:}{@value #DENY_BY_DEFAULT}</td></tr>
 *   <tr><td>a decision that could not be taken (evaluator cannot be instantiated or
 *       throws)</td><td>{@value #MISCONFIGURED_PREFIX}{@code <exception class>}</td></tr>
 * </table>
 * A {@code null} reason counts as empty, and the colon after {@code Unauthenticated} and
 * {@code Forbidden} is always written: {@code Forbidden("")} and {@code Forbidden(null)} are
 * both {@code Forbidden:}. A Vaadin {@code AccessEvaluator} of the legacy kind returns a
 * navigation decision without an {@code AuthorizationDecision}; its denials keep the
 * navigation keys {@code Reroute:<route>}, {@code Error:<exception type>},
 * {@code ReroutePARAM:<route>} and {@code ReroutePARAMS:<route>}.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class AuthorizationAuditReasons {

  /**
   * The reason of a deny-by-default refusal - an element without any security annotation and
   * without {@code @PublicRoute} while deny-by-default is enabled - after the prefix of its
   * decision ({@code Forbidden:} or {@code Unauthenticated:}).
   */
  public static final String DENY_BY_DEFAULT = "deny-by-default:no-security-annotation";

  /**
   * Prefix of the reason of a refusal whose decision could not be taken: an evaluator that
   * cannot be instantiated or throws, an ambiguous restriction, a failing subject lookup. The
   * fully qualified class name of the exception follows; its message never does.
   */
  public static final String MISCONFIGURED_PREFIX = "Misconfigured:";

  /** Reason of a granted decision; no {@code AccessDenied} is written for it. */
  public static final String GRANTED = "Granted";

  private static final String UNAUTHENTICATED_PREFIX = "Unauthenticated:";
  private static final String FORBIDDEN_PREFIX = "Forbidden:";
  private static final String STEP_UP_PREFIX = "StepUpRequired:";

  private AuthorizationAuditReasons() {
  }

  /**
   * The reason key of a decision.
   *
   * @param decision the decision; non-null
   * @return {@value #GRANTED}, {@code Unauthenticated:<reason>}, {@code Forbidden:<reason>} or
   *     {@code StepUpRequired:<method>[:<reason>]}; a {@code null} reason counts as empty
   */
  public static String reasonOf(AuthorizationDecision decision) {
    requireNonNull(decision, "decision must not be null");
    return switch (decision) {
      case AuthorizationDecision.Granted ignored -> GRANTED;
      case AuthorizationDecision.Unauthenticated unauthenticated ->
          UNAUTHENTICATED_PREFIX + orEmpty(unauthenticated.reason());
      case AuthorizationDecision.Forbidden forbidden -> FORBIDDEN_PREFIX + orEmpty(forbidden.reason());
      case AuthorizationDecision.StepUpRequired stepUp ->
          STEP_UP_PREFIX + stepUp.method() + (stepUp.reason().isEmpty() ? "" : ":" + stepUp.reason());
    };
  }

  /**
   * The decision of a deny-by-default refusal, as every adapter takes it: {@code Forbidden}
   * when a subject is bound, {@code Unauthenticated} otherwise, both with the reason
   * {@value #DENY_BY_DEFAULT}.
   *
   * @param subjectPresent whether a subject is bound to the request
   * @return the refusing decision
   */
  public static AuthorizationDecision denyByDefault(boolean subjectPresent) {
    return subjectPresent
        ? AuthorizationDecision.forbidden(DENY_BY_DEFAULT)
        : AuthorizationDecision.unauthenticated(DENY_BY_DEFAULT);
  }

  /**
   * The reason of a refusal whose decision could not be taken.
   *
   * @param failure the exception that prevented the decision; non-null
   * @return {@value #MISCONFIGURED_PREFIX} followed by the class name of {@code failure}
   */
  public static String misconfigured(Throwable failure) {
    requireNonNull(failure, "failure must not be null");
    return MISCONFIGURED_PREFIX + failure.getClass().getName();
  }

  /**
   * The audit events of a decision: {@link AccessGranted}, or {@link AccessDenied} with
   * {@link #reasonOf(AuthorizationDecision)}, followed by a {@link StepUpChallenged} for a
   * {@code StepUpRequired} decision. Each adapter publishes them through its own sink and with
   * its own handling of a failing sink.
   *
   * @param decision  the decision; non-null
   * @param subjectId the subject id, or {@code null} without a subject
   * @param route     what was checked
   * @param now       the time of the decision; non-null
   * @return one or two events, in the order they are to be published
   */
  public static List<AuditEvent> eventsOf(AuthorizationDecision decision, String subjectId,
                                          String route, Instant now) {
    requireNonNull(decision, "decision must not be null");
    requireNonNull(now, "now must not be null");
    return switch (decision) {
      case AuthorizationDecision.Granted ignored -> List.of(new AccessGranted(now, subjectId, route));
      case AuthorizationDecision.StepUpRequired stepUp -> List.of(
          new AccessDenied(now, subjectId, route, reasonOf(decision)),
          new StepUpChallenged(now, subjectId, route, stepUp.method(), stepUp.reason()));
      default -> List.of(new AccessDenied(now, subjectId, route, reasonOf(decision)));
    };
  }

  private static String orEmpty(String reason) {
    return reason == null ? "" : reason;
  }
}
