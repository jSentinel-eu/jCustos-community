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
package eu.jsentinel.jcustos.session;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * Diagnostics for {@link SessionPolicy} implementations.
 *
 * <p>SB28 (CWE-684, CWE-613, CWE-636): the Vaadin {@code SessionLifetimeListener}, the REST
 * authentication and authorisation filters and {@link SweepingSessionStore} ask a policy only
 * {@link SessionPolicy#evaluate(SessionMetadata)}; no adapter calls
 * {@link SessionPolicy#beforeNavigation(SessionContext)}. {@code beforeNavigation} is
 * nevertheless the interface's only abstract method, and {@code evaluate} has a default that
 * answers {@link SessionPolicyDecision#active()} for every session. A custom policy that
 * implements only what the compiler asks for therefore ends no session at all - and, once
 * registered, it replaces the enforcing secure default of the resolver (JS-SEC-065). The
 * bootstrap and the adapters use this class to recognise such a policy and to say so.
 *
 * <p>{@link NoopSessionPolicy} also inherits {@code evaluate}, but registering it is the
 * documented, deliberate opt-out; {@link #inheritsDefaultEvaluate(SessionPolicy)} leaves it
 * out, and the adapters report it with their own message.
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public final class SessionPolicies {

  /** Name of the method every adapter asks; part of the diagnostic text. */
  private static final String EVALUATE = "evaluate(SessionMetadata)";

  /** Reflection runs once per policy class, not once per request. */
  private static final ClassValue<Boolean> OVERRIDES_EVALUATE = new ClassValue<>() {
    @Override
    protected Boolean computeValue(Class<?> type) {
      try {
        return type.getMethod("evaluate", SessionMetadata.class).getDeclaringClass()
            != SessionPolicy.class;
      } catch (NoSuchMethodException cannotHappen) {
        // every SessionPolicy has the method; if reflection cannot see it, report the
        // policy as one that does not override it, so the problem is at least visible
        return Boolean.FALSE;
      }
    }
  };

  private SessionPolicies() {
  }

  /**
   * Tells whether {@code policy} supplies its own {@link SessionPolicy#evaluate(SessionMetadata)}
   * - declared by its class, a superclass such as {@link TimeoutSessionPolicy}, or an
   * interface between it and {@link SessionPolicy} - instead of inheriting the default that
   * answers {@link SessionPolicyDecision#active()} for every session.
   *
   * @param policy the policy to inspect; must not be {@code null}
   * @return {@code true} if a type other than {@link SessionPolicy} declares {@code evaluate}
   */
  public static boolean overridesEvaluate(SessionPolicy<?> policy) {
    Objects.requireNonNull(policy, "policy");
    return OVERRIDES_EVALUATE.get(policy.getClass());
  }

  /**
   * Tells whether {@code policy} looks like a lifetime policy but enforces nothing: it
   * inherits the default {@link SessionPolicy#evaluate(SessionMetadata)} and is not the
   * deliberate opt-out {@link NoopSessionPolicy}. Such a policy typically puts its timeout
   * logic into {@link SessionPolicy#beforeNavigation(SessionContext)}, which no adapter calls.
   *
   * @param policy the policy to inspect; must not be {@code null}
   * @return {@code true} if the policy silently enforces no session lifetime
   */
  public static boolean inheritsDefaultEvaluate(SessionPolicy<?> policy) {
    Objects.requireNonNull(policy, "policy");
    return !(policy instanceof NoopSessionPolicy<?>) && !overridesEvaluate(policy);
  }

  /**
   * The shared diagnostic for a policy for which {@link #inheritsDefaultEvaluate(SessionPolicy)}
   * holds, so the bootstrap report and the log lines of every adapter read alike.
   *
   * @param policy the policy concerned; must not be {@code null}
   * @param site   who asks the policy, for example {@code "SessionLifetimeListener"}
   * @return the problem, its consequence and the remedy in one sentence group
   */
  public static String inheritedEvaluateMessage(SessionPolicy<?> policy, String site) {
    Objects.requireNonNull(policy, "policy");
    return "Session lifetime enforcement is switched off: the registered SessionPolicy "
        + policy.getClass().getName() + " does not override " + EVALUATE + ", the only "
        + "lifetime check of " + site + "; beforeNavigation(SessionContext) is called by no "
        + "adapter. This policy therefore enforces neither an idle timeout nor an "
        + "absolute-lifetime cap, and it replaces the secure default (30 min idle, 12 h "
        + "absolute). " + inheritedEvaluateRemedy();
  }

  /**
   * The remedy for a policy for which {@link #inheritsDefaultEvaluate(SessionPolicy)} holds.
   *
   * @return what to change, in one sentence
   */
  public static String inheritedEvaluateRemedy() {
    return "Override " + EVALUATE + " - move the timeout logic of beforeNavigation there - "
        + "or extend or delegate to TimeoutSessionPolicy; register NoopSessionPolicy only to "
        + "switch lifetime enforcement off on purpose.";
  }
}
