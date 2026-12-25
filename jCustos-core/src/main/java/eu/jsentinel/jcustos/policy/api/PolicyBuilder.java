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
package eu.jsentinel.jcustos.policy.api;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Predicate;

import static java.util.Objects.requireNonNull;

/**
 * Fluent builder for {@link Policy} instances.
 * <p>
 * Typical usage:
 * <pre>
 * Policy p = Policy.named("document.owner-or-admin")
 *     .allowIf(SubjectPredicates.hasRole("ADMIN"))
 *     .orIf(SubjectPredicates.hasPermission("document:write"))
 *     .deny("must be admin or document:write holder")
 *     .build();
 * </pre>
 *
 * <p>Evaluation order produced by the builder:
 * <ol>
 *   <li>Every {@link #denyIf(Predicate)} predicate is checked first; the
 *       first match yields {@code Denied}.</li>
 *   <li>Then every {@link #stepUpRequiredIf(Predicate,
 *       PolicyDecision.StepUpMethod, String)} predicate is checked; the
 *       first match yields {@code StepUpRequired}.</li>
 *   <li>Then every {@link #allowIf(Predicate)} / {@link #orIf(Predicate)}
 *       predicate is checked; the first match yields {@code Allowed}.</li>
 *   <li>If no predicate matches, the result is {@code Denied} with the
 *       reason passed to {@link #deny(String)} (or a generic default).</li>
 * </ol>
 *
 * <p>Builder is not thread-safe; build the policy once at registration
 * time, then evaluate the built {@link Policy} concurrently.
 */
@ExperimentalJCustosApi
public final class PolicyBuilder {

  static final String GENERIC_DEFAULT_DENY_REASON = "policy denied";

  /**
   * Reason of the {@code Denied} decision of {@link #denyIfUnresolved()}. Names neither the
   * resource nor its stored tenant.
   *
   * @since 00.87.00
   */
  public static final String REASON_RESOURCE_UNRESOLVED = "resource-unresolved";

  private final String name;
  private final List<DenyRule> denyRules = new ArrayList<>();
  private final List<StepUpRule> stepUpRules = new ArrayList<>();
  private final List<Predicate<PolicyContext>> allowPredicates = new ArrayList<>();
  private String defaultDenyReason = GENERIC_DEFAULT_DENY_REASON;
  private boolean allowAnonymous;

  /**
   * Internal step-up rule: a predicate plus the step-up method and
   * reason emitted when it matches. Package-visible so
   * {@code NamedPolicy} can read the components without exposing the
   * mutable builder state.
   */
  record StepUpRule(
      Predicate<PolicyContext> predicate,
      PolicyDecision.StepUpMethod method,
      String reason,
      Optional<StepUpRequirement> requirement) {
    StepUpRule {
      requireNonNull(predicate, "predicate must not be null");
      requireNonNull(method, "method must not be null");
      reason = reason == null ? "" : reason;
      requireNonNull(requirement, "requirement must not be null");
    }

    StepUpRule(Predicate<PolicyContext> predicate, PolicyDecision.StepUpMethod method,
               String reason) {
      this(predicate, method, reason, Optional.empty());
    }

    PolicyDecision decision() {
      return new PolicyDecision.StepUpRequired(reason, method, requirement);
    }
  }

  /**
   * Internal deny rule: a predicate plus the reason emitted when it
   * matches; a {@code null} reason yields the generic
   * {@code "policy '<name>' explicit-deny"}.
   */
  record DenyRule(Predicate<PolicyContext> predicate, String reason) {
    DenyRule {
      requireNonNull(predicate, "predicate must not be null");
    }
  }

  PolicyBuilder(String name) {
    if (name == null || name.isBlank()) {
      throw new IllegalArgumentException("policy name must not be blank");
    }
    this.name = name;
  }

  /**
   * Adds an allow-predicate. The built policy returns {@code Allowed} if
   * any registered allow-predicate (added via {@link #allowIf(Predicate)}
   * or {@link #orIf(Predicate)}) matches the context and no
   * deny-predicate matched first.
   *
   * @param predicate predicate; must not be {@code null}
   * @return this builder
   */
  public PolicyBuilder allowIf(Predicate<PolicyContext> predicate) {
    allowPredicates.add(requireNonNull(predicate, "predicate must not be null"));
    return this;
  }

  /**
   * Alias of {@link #allowIf(Predicate)} for chained reading
   * (e.g. {@code .allowIf(a).orIf(b)}).
   *
   * @param predicate predicate; must not be {@code null}
   * @return this builder
   */
  public PolicyBuilder orIf(Predicate<PolicyContext> predicate) {
    return allowIf(predicate);
  }

  /**
   * Adds a deny-predicate. The built policy returns {@code Denied}
   * immediately if any registered deny-predicate matches.
   *
   * <p>A deny rule applies only when its predicate answers {@code true}
   * (SC010, CWE-636). {@link ResourcePredicates} and
   * {@link ContextPredicates#resourceAttributeEquals(String, Object)} answer
   * {@code false} when the {@link ResourceRef} does not resolve - its tenant
   * contradicts the stored one, the resolver does not know it, or the
   * evaluation was handed no attributes - so an exclusion over resource
   * attributes then does not apply, and an allow rule that does not need the
   * resource may grant. {@code @RequiresPolicy} and
   * {@code JCustosEnforcer.requirePolicy(.., ResourceRef)} refuse such a
   * reference before the policy runs; for a policy that is also evaluated by
   * other means (a direct {@code PolicyRegistry.evaluate(..)}, component
   * visibility, route checks), add {@link #denyIfUnresolved()}.
   *
   * @param predicate predicate; must not be {@code null}
   * @return this builder
   */
  public PolicyBuilder denyIf(Predicate<PolicyContext> predicate) {
    denyRules.add(new DenyRule(predicate, null));
    return this;
  }

  /**
   * Adds a deny rule that refuses a {@link ResourceRef} that does not denote a resource
   * (SC010, CWE-863, CWE-636): when {@link PolicyContext#resourceResolution()} is
   * {@link ResourceResolution.Unresolved} - its tenant contradicts the stored one, the resolver
   * does not know it or failed, or no resolver answers for its type - the built policy returns
   * {@code Denied} with {@link #REASON_RESOURCE_UNRESOLVED}. A context without a reference
   * ({@link ResourceResolution.NoReference}) is not affected.
   *
   * <p>Like every deny rule it is checked before the step-up and allow rules, so an exclusion
   * over resource attributes cannot be bypassed by a reference that resolves to nothing. The
   * {@code @RequiresPolicy} path refuses such a reference already (except an unknown resource
   * type); the rule guards the paths that evaluate the policy directly.
   *
   * @return this builder
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public PolicyBuilder denyIfUnresolved() {
    return denyIf(ctx -> ctx.resourceResolution() instanceof ResourceResolution.Unresolved,
        REASON_RESOURCE_UNRESOLVED);
  }

  /**
   * Package-private variant of {@link #denyIf(Predicate)} with a reason of
   * its own, so a pre-built policy can tell one cause of denial from another
   * in the decision and the audit trail (SB69).
   *
   * @param predicate predicate; must not be {@code null}
   * @param reason    non-blank reason of the {@code Denied} decision
   * @return this builder
   */
  PolicyBuilder denyIf(Predicate<PolicyContext> predicate, String reason) {
    if (reason == null || reason.isBlank()) {
      throw new IllegalArgumentException("deny reason must not be blank");
    }
    denyRules.add(new DenyRule(predicate, reason));
    return this;
  }

  /**
   * Adds a step-up rule. The built policy returns
   * {@code StepUpRequired(reason, method)} when the predicate matches
   * and no deny-predicate matched first.
   *
   * <p>Adapter-side routing for the step-up case (MFA challenge,
   * re-auth) is part of a later phase; until then,
   * {@link PolicyDecisions#toAuthorizationDecision(PolicyDecision)}
   * bridges {@code StepUpRequired} to a {@code Forbidden} with a
   * structured reason prefix.
   *
   * @param predicate predicate; must not be {@code null}
   * @param method    step-up mechanism; must not be {@code null}
   * @param reason    short diagnostic; {@code null} becomes empty string
   * @return this builder
   */
  public PolicyBuilder stepUpRequiredIf(
      Predicate<PolicyContext> predicate,
      PolicyDecision.StepUpMethod method,
      String reason) {
    stepUpRules.add(new StepUpRule(predicate, method, reason));
    return this;
  }

  /**
   * Adds a fresh-proof rule (00.86.00, S5a): the built policy returns
   * {@code StepUpRequired} with the {@code requirement} attached
   * ({@link PolicyDecision.StepUpRequired#requirement()}) unless the session's assurance
   * ({@link PolicyContext#authenticationAssurance()}) meets it - a proof of an accepted method,
   * no older than its maximum age, and the minimum level when one is set
   * ({@link StepUpRequirement#satisfiedBy}). Like every step-up rule it is checked after the
   * deny-predicates and before the allow-predicates; a session that meets it falls through to
   * them, so a policy that guards nothing else adds {@code .allowIf(ctx -> true)}.
   *
   * <p>A session without an assurance, and every failure while the requirement is checked, ask
   * for the step-up (fail closed).
   *
   * @param requirement the requirement; non-null
   * @param clock       the clock that dates the check; non-null
   * @param vocabulary  rates the fresh proofs for a minimum level; non-null
   * @return this builder
   * @since 00.86.00
   */
  public PolicyBuilder requireFreshProof(StepUpRequirement requirement, Clock clock,
                                         AssuranceVocabulary vocabulary) {
    requireNonNull(requirement, "requirement must not be null");
    requireNonNull(clock, "clock must not be null");
    requireNonNull(vocabulary, "vocabulary must not be null");
    Predicate<PolicyContext> notMet = ctx -> {
      try {
        return ctx.authenticationAssurance()
            .flatMap(assurance -> requirement.satisfiedBy(assurance, clock.instant(), vocabulary))
            .isEmpty();
      } catch (RuntimeException checkFailure) {
        HasLogger.staticLogger().warn("Policy '{}': the fresh-proof check failed ({}); the "
            + "step-up is required", name, checkFailure.getClass().getName());
        return true;
      }
    };
    stepUpRules.add(new StepUpRule(notMet, PolicyDecision.StepUpMethod.MFA,
        requirement.reason(), Optional.of(requirement)));
    return this;
  }

  /**
   * {@link #requireFreshProof(StepUpRequirement, Clock, AssuranceVocabulary)} with the UTC
   * system clock and the standard vocabulary.
   *
   * @param requirement the requirement; non-null
   * @return this builder
   * @since 00.86.00
   */
  public PolicyBuilder requireFreshProof(StepUpRequirement requirement) {
    return requireFreshProof(requirement, Clock.systemUTC(), AssuranceVocabulary.standard());
  }

  /**
   * Sets the reason returned for the fall-through {@code Denied} case
   * (no allow-predicate matched, no deny-predicate matched).
   *
   * @param reason non-blank reason
   * @return this builder
   */
  public PolicyBuilder deny(String reason) {
    if (reason == null || reason.isBlank()) {
      throw new IllegalArgumentException("default deny reason must not be blank");
    }
    this.defaultDenyReason = reason;
    return this;
  }

  /**
   * Opts the policy in to anonymous evaluation (JS-SEC-157, CWE-306).
   *
   * <p>Without this call a request that carries no authenticated subject is
   * refused as <em>unauthenticated</em> by {@code @RequiresPolicy} and
   * {@code JCustosEnforcer.requirePolicy(...)} before the policy is consulted.
   * Call it only for a policy that is meant to guard something reachable
   * without signing in — an office-network gate in front of a status page,
   * say — and whose predicates do not assume a subject.
   *
   * @return this builder
   * @see Policy#allowsAnonymous()
   * @since 00.84.00
   */
  public PolicyBuilder allowAnonymous() {
    this.allowAnonymous = true;
    return this;
  }

  /**
   * Builds the policy.
   *
   * @return policy
   * @throws IllegalStateException if neither an allow- nor a
   *         deny-predicate has been added
   */
  public Policy build() {
    if (allowPredicates.isEmpty() && denyRules.isEmpty() && stepUpRules.isEmpty()) {
      throw new IllegalStateException(
          "policy '" + name
              + "' requires at least one allowIf/orIf/denyIf/stepUpRequiredIf predicate");
    }
    return new NamedPolicy(
        name,
        List.copyOf(denyRules),
        List.copyOf(stepUpRules),
        List.copyOf(allowPredicates),
        defaultDenyReason,
        allowAnonymous);
  }
}
