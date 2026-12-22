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

import java.util.List;

import static java.util.Objects.requireNonNull;

/**
 * Implementation of {@link Policy} behind {@link JCustosPolicies#allOf(String, Policy...)}
 * and {@link JCustosPolicies#anyOf(String, Policy...)}. Package-private - instances are
 * obtained through those factories.
 *
 * <p>ER39 (CWE-684): until 00.87.00 both combinators were {@link NamedPolicy} instances
 * whose allow-predicate evaluated the children and kept only whether they returned
 * {@code Allowed}. A child's {@code StepUpRequired} therefore became a generic
 * {@code Denied}, and the adapter answered 403 instead of starting the step-up. This
 * class keeps the decision of the child:
 * <ul>
 *   <li>{@link Mode#ALL} (decision ER39-D1, option b): the first {@code Denied} of a
 *       child is returned unchanged and ends the evaluation; a {@code Denied} takes
 *       precedence over a {@code StepUpRequired}, as a deny rule does over a step-up rule
 *       inside one policy. Without a {@code Denied}, the first {@code StepUpRequired} is
 *       returned unchanged - method, reason and requirement. Only when every child allows
 *       is the answer {@code Allowed}.</li>
 *   <li>{@link Mode#ANY} (decision ER39-D2, option b): the first {@code Allowed} of a
 *       child wins. Without one, the first {@code StepUpRequired} is returned unchanged,
 *       since the step-up can still satisfy the combination; otherwise the answer is
 *       {@code Denied} with {@link #ANY_OF_DENY_REASON}.</li>
 * </ul>
 * Each child is evaluated at most once per evaluation.
 */
final class CompositePolicy implements Policy {

  /** Reason of the {@code Denied} decision of {@code anyOf} when no child allows or asks for a step-up. */
  static final String ANY_OF_DENY_REASON = "no child policy passed";

  /** How the decisions of the children are combined. */
  enum Mode {
    /** Every child must allow ({@link JCustosPolicies#allOf(String, Policy...)}). */
    ALL,
    /** One allowing child suffices ({@link JCustosPolicies#anyOf(String, Policy...)}). */
    ANY
  }

  private final String name;
  private final Mode mode;
  private final List<Policy> children;
  private final boolean allowAnonymous;

  CompositePolicy(String name, Mode mode, List<Policy> children) {
    this(name, mode, children, false);
  }

  private CompositePolicy(String name, Mode mode, List<Policy> children,
                          boolean allowAnonymous) {
    if (name == null || name.isBlank()) {
      throw new IllegalArgumentException("policy name must not be blank");
    }
    this.name = name;
    this.mode = requireNonNull(mode, "mode must not be null");
    this.children = List.copyOf(requireNonNull(children, "children must not be null"));
    if (this.children.isEmpty()) {
      throw new IllegalArgumentException("a combined policy needs at least one child");
    }
    this.allowAnonymous = allowAnonymous;
  }

  /**
   * JS-SEC-157 (CWE-306): the explicit opt-in to anonymous evaluation. Only the flag of
   * the combined policy counts; the flags of its children are not consulted.
   */
  @Override
  public boolean allowsAnonymous() {
    return allowAnonymous;
  }

  /** @return a copy of this policy that opted in to anonymous evaluation */
  CompositePolicy allowingAnonymous() {
    return new CompositePolicy(name, mode, children, true);
  }

  @Override
  public String name() {
    return name;
  }

  @Override
  public PolicyDecision evaluate(PolicyContext context) {
    if (context == null) {
      throw new NullPointerException("context must not be null");
    }
    return switch (mode) {
      case ALL -> evaluateAll(context);
      case ANY -> evaluateAny(context);
    };
  }

  private PolicyDecision evaluateAll(PolicyContext context) {
    PolicyDecision firstStepUp = null;
    for (Policy child : children) {
      switch (child.evaluate(context)) {
        case PolicyDecision.Allowed ignored -> { /* next child */ }
        case PolicyDecision.Denied denied -> {
          return denied;
        }
        case PolicyDecision.StepUpRequired stepUp -> {
          if (firstStepUp == null) {
            firstStepUp = stepUp;
          }
        }
      }
    }
    return firstStepUp != null ? firstStepUp : allowed();
  }

  private PolicyDecision evaluateAny(PolicyContext context) {
    PolicyDecision firstStepUp = null;
    for (Policy child : children) {
      switch (child.evaluate(context)) {
        case PolicyDecision.Allowed ignored -> {
          return allowed();
        }
        case PolicyDecision.Denied ignored -> { /* next child */ }
        case PolicyDecision.StepUpRequired stepUp -> {
          if (firstStepUp == null) {
            firstStepUp = stepUp;
          }
        }
      }
    }
    return firstStepUp != null ? firstStepUp : PolicyDecision.denied(ANY_OF_DENY_REASON);
  }

  private PolicyDecision allowed() {
    return PolicyDecision.allowed("policy '" + name + "' allow");
  }
}
