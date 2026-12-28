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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AccessGranted;
import eu.jsentinel.jcustos.audit.AuditEvent;

import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

/**
 * Audit trail of the method-level enforcement path - {@link JCustosEnforcer}, and with it
 * {@code SecuredProxy} and the wrappers {@code jCustos-processor} generates, plus
 * {@link PermissionGuard}.
 *
 * <p>SB13 (CWE-778): up to 00.84.20 a denial on this path was only an
 * {@link AccessDeniedException}; nothing reached the audit service, so probing for rights
 * through service methods stayed invisible to monitoring and forensics. The reason keys
 * of a decision come from {@link AuthorizationAuditReasons}, which the REST filter and the
 * Vaadin listener use as well ({@code Unauthenticated:<reason>}, {@code Forbidden:<reason>},
 * {@code StepUpRequired:<method>[:<reason>]}), so one detection rule covers every adapter
 * (SC096). Since 00.87.00 a {@code StepUpRequired} decision is followed by a
 * {@code StepUpChallenged} event here too, as on the other adapters.
 *
 * <p>An audit failure never changes a decision: a denial stays a denial, a granted call
 * runs. The failure is logged at WARN with the class names of the event and of the
 * exception only - never its message, a token or subject data.
 */
final class MethodSecurityAudit {

  /** Reason of an explicit check that found no bound subject. */
  static final String REASON_NO_SUBJECT = "Unauthenticated:no-subject";

  /** Reason of an explicit permission check that failed. */
  static final String REASON_MISSING_PERMISSION = "Forbidden:missing-permission";

  /** Reason of an explicit role check that failed. */
  static final String REASON_MISSING_ROLE = "Forbidden:missing-role";

  /**
   * Prefix of the reason of a call refused because the decision could not be taken - an
   * ambiguous or repeated restriction, an evaluator that cannot be instantiated or throws, a
   * subject lookup that fails. The fully qualified class name of the exception follows.
   */
  static final String REASON_MISCONFIGURED_PREFIX = AuthorizationAuditReasons.MISCONFIGURED_PREFIX;

  private MethodSecurityAudit() {
  }

  /**
   * Publishes the events of {@link AuthorizationAuditReasons#eventsOf}: {@link AccessGranted}
   * for a granted decision, otherwise {@link AccessDenied} with the reason key of
   * {@link AuthorizationAuditReasons#reasonOf(AuthorizationDecision)}, and for a
   * {@code StepUpRequired} decision a {@code StepUpChallenged} after it (SC096).
   *
   * @param decision  the decision taken
   * @param subjectId the subject id, or {@code null} without a subject
   * @param route     what was checked
   */
  static void decided(AuthorizationDecision decision, String subjectId, String route) {
    for (AuditEvent event : AuthorizationAuditReasons.eventsOf(
        decision, subjectId, route, Instant.now(Clock.systemUTC()))) {
      publish(event);
    }
  }

  /**
   * Publishes the {@link AccessDenied} of a deny-by-default refusal (SC096, decision SC096-D1):
   * {@code Forbidden:deny-by-default:no-security-annotation} with a subject id,
   * {@code Unauthenticated:deny-by-default:no-security-annotation} without one - the keys of
   * the REST filter and the Vaadin listener. A bound subject whose id cannot be resolved
   * counts as anonymous here.
   *
   * @param subjectId the subject id, or {@code null} when none is known
   * @param route     what was checked
   */
  static void deniedByDefault(String subjectId, String route) {
    denied(subjectId, route, AuthorizationAuditReasons.reasonOf(
        AuthorizationAuditReasons.denyByDefault(subjectId != null)));
  }

  /**
   * Publishes {@link AccessDenied}.
   *
   * @param subjectId the subject id, or {@code null} without a subject
   * @param route     what was checked
   * @param reason    the reason key
   */
  static void denied(String subjectId, String route, String reason) {
    publish(new AccessDenied(Instant.now(Clock.systemUTC()), subjectId, route, reason));
  }

  /**
   * Publishes {@link AccessDenied} for a call that is refused because the decision could not
   * be taken: {@code cause} escapes to the caller, the call does not run. Only the class name
   * of {@code cause} is recorded - never its message, which may carry configuration or
   * subject data.
   *
   * @param subjectId the subject id, or {@code null} when none is known
   * @param route     what was checked
   * @param cause     the exception that refuses the call
   */
  static void refused(String subjectId, String route, RuntimeException cause) {
    denied(subjectId, route, REASON_MISCONFIGURED_PREFIX + cause.getClass().getName());
  }

  /**
   * The reason key of a decision; delegates to {@link AuthorizationAuditReasons#reasonOf}.
   *
   * @param decision the decision
   * @return {@code Granted}, {@code Unauthenticated:<reason>}, {@code Forbidden:<reason>} or
   * {@code StepUpRequired:<method>[:<reason>]}
   */
  static String reasonOf(AuthorizationDecision decision) {
    return AuthorizationAuditReasons.reasonOf(decision);
  }

  /**
   * The id of the subject bound right now, for an audit event only: {@code null} when none
   * is bound or the lookup fails, so that resolving the id never changes a decision.
   *
   * @return the subject id, or {@code null}
   */
  static String currentSubjectId() {
    try {
      return CurrentSubject.current().map(CurrentSubject::subjectIdOf).orElse(null);
    } catch (RuntimeException lookupFailure) {
      HasLogger.staticLogger().debug("Method-level audit: the subject id could not be resolved ({})",
          lookupFailure.getClass().getName());
      return null;
    }
  }

  /**
   * The id of the subject an explicit check was asked about, for an audit event only (exit
   * review RF03, CWE-778). In this order: the id a {@link JCustosSubject} carries; the value of
   * the registered {@link SubjectIdResolver} for {@code checked}, consulted only when
   * {@code checked} is of the {@linkplain CurrentSubject#subjectType() subject type} (or that
   * type is unknown) - the resolver maps that type, nothing else; the id of the bound subject
   * when {@code checked} is that very object; otherwise {@code null}.
   *
   * <p>Never the id of a bound subject that was <em>not</em> checked: up to RF03 a check on
   * another user - an administrator calling {@code requirePermission(otherUser, ...)} - was
   * recorded under the administrator's id, so a rule counting denials per subject blamed the
   * caller. A failing lookup reads as {@code null}, so that resolving the id never changes a
   * decision.
   *
   * @param checked the subject passed to the check; non-null
   * @return the subject id, or {@code null} when none can be attributed to {@code checked}
   */
  static String checkedSubjectId(Object checked) {
    if (checked instanceof JCustosSubject jcustosSubject) {
      return jcustosSubject.subjectId();
    }
    try {
      boolean ofSubjectType = CurrentSubject.subjectType()
          .map(type -> type.isInstance(checked))
          .orElse(true);
      if (ofSubjectType) {
        Optional<String> resolved = CurrentSubject.resolvedSubjectIdOf(checked);
        if (resolved.isPresent()) {
          return resolved.get();
        }
      }
      return CurrentSubject.current()
          .filter(bound -> bound == checked)
          .map(CurrentSubject::subjectIdOf)
          .orElse(null);
    } catch (RuntimeException lookupFailure) {
      HasLogger.staticLogger().debug("Method-level audit: the id of the checked subject could not"
          + " be resolved ({})", lookupFailure.getClass().getName());
      return null;
    }
  }

  private static void publish(AuditEvent event) {
    try {
      JCustosServiceResolver.securityAuditService().publish(event);
    } catch (RuntimeException auditFailure) {
      // never change the decision because the audit sink failed - but say so, without the
      // message: it may carry what the sink saw (SB13, CWE-778)
      HasLogger.staticLogger().warn("Method-level audit event {} could not be published ({})",
          event.getClass().getSimpleName(), auditFailure.getClass().getName());
    }
  }
}
