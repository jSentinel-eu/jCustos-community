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
 * A named {@code Policy} was evaluated against a {@code PolicyContext}.
 * <p>
 * Emitted by {@code RequiresPolicyEvaluator} <em>in addition to</em> the
 * access-level {@link AccessGranted} / {@link AccessDenied} events from the
 * adapter pipelines. {@code PolicyEvaluated} carries the policy name plus a
 * coarse decision label so consumers can build per-policy dashboards
 * without re-implementing the decision mapping.
 * <p>
 * The decisions audited (SL218, since 00.87.00): {@code @RequiresPolicy},
 * {@code JCustosEnforcer.requirePolicy(..)}, {@code @SecureRoute(policy = ...)}
 * of the Vaadin starter - one event per navigation, also for a policy the
 * registry does not know - and the click of a {@code SecuredUi} action bound
 * with {@code requiresPolicy(..)}. Not audited: the evaluation that decides
 * whether a control is shown or enabled, which runs on every attach and
 * refresh, and the look-ahead of the step-up guard. Up to 00.86.00 the starter
 * evaluated {@code @SecureRoute(policy = ...)} and the click without this
 * event.
 *
 * @param timestamp UTC creation time, never {@code null}
 * @param subjectId subject identifier, or {@code null} for anonymous
 * @param policyName non-null policy name
 * @param decision   coarse label: {@code "Allowed"}, {@code "Denied"},
 *                   or {@code "StepUpRequired"}
 * @param reason     adapter-neutral diagnostic reason, possibly empty
 */
public record PolicyEvaluated(
    Instant timestamp,
    String subjectId,
    String policyName,
    String decision,
    String reason
) implements AuditEvent {

  public PolicyEvaluated {
    Objects.requireNonNull(timestamp, "timestamp");
    Objects.requireNonNull(policyName, "policyName");
    Objects.requireNonNull(decision, "decision");
    reason = reason == null ? "" : reason;
  }
}
