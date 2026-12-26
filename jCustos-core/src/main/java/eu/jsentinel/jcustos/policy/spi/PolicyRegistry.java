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
package eu.jsentinel.jcustos.policy.spi;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyContext;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;

import java.util.Optional;

/**
 * Lookup + evaluation SPI for named policies.
 * <p>
 * Discovered via {@code java.util.ServiceLoader}; consuming applications
 * register a default implementation in
 * {@code META-INF/services/eu.jsentinel.jcustos.policy.spi.PolicyRegistry}.
 * If no implementation is registered, the {@code JCustosServiceResolver}
 * supplies an in-memory default.
 *
 * <p>Implementations should be thread-safe: registration typically
 * happens at startup, evaluation runs on every protected access.
 */
@ExperimentalJCustosApi
public interface PolicyRegistry {

  /**
   * Registers a policy.
   *
   * <p>A second policy under a name already registered should be refused - with
   * {@link IllegalStateException}, the policy registered first staying in force - not
   * replace the first one silently: the replacing policy brings its own rules and its own
   * {@link Policy#allowsAnonymous()} flag, so a name collision would exchange the rule a
   * protected element was written against (SL024, CWE-694). The in-memory default refuses;
   * the DX bootstrap reports a collision as {@code policies/duplicate-policy} before it
   * registers.
   *
   * @param policy policy; must not be {@code null}
   */
  void register(Policy policy);

  /**
   * Looks up a previously registered policy by name.
   *
   * @param name policy name
   * @return policy, if present
   */
  Optional<Policy> find(String name);

  /**
   * Evaluates the policy with the given name against the context.
   *
   * <p>If no policy is registered for {@code name}, implementations
   * return {@code Denied("unknown policy: <name>")} rather than
   * throwing — this matches the fail-closed default of the rest of the
   * framework and lets adapters fall through to a standard
   * {@code Forbidden} response without special-casing missing policies.
   *
   * <p>SL024 (CWE-367), contract change in 00.87.00: the enforcement paths
   * ({@code RequiresPolicyEvaluator}, and through it
   * {@code JCustosEnforcer.requirePolicy(..)}) read the policy once through
   * {@link #find(String)} and evaluate that instance directly with
   * {@link Policy#evaluate(PolicyContext)}, so its anonymous flag and its rules
   * come from the same object. This method is called by them only when
   * {@code find(..)} does not answer for the name. Logic a custom registry puts
   * here around the policy - decoration, audit, tenant scoping - therefore no
   * longer runs for a policy its {@code find(..)} returns; such a registry
   * returns the decorated policy from {@code find(..)} instead, or answers
   * {@code find(..)} with {@link Optional#empty()} to keep this path.
   *
   * @param name    policy name
   * @param context policy context
   * @return decision
   */
  PolicyDecision evaluate(String name, PolicyContext context);

  /**
   * Whether the named policy may decide a request without an authenticated
   * subject (JS-SEC-157, CWE-306). The enforcement paths ask this before they
   * evaluate a policy for an anonymous request; {@code false} makes them answer
   * <em>unauthenticated</em>.
   *
   * <p>The default looks the policy up through {@link #find(String)} and reads
   * {@link Policy#allowsAnonymous()}; an unknown policy does not allow
   * anonymous evaluation. Registries that keep policies elsewhere override it.
   *
   * <p>SL024: when {@link #find(String)} answers, the enforcement paths admit an
   * anonymous request only when both this method and the found instance's
   * {@link Policy#allowsAnonymous()} say {@code true}; an override returning
   * {@code false} (for example from a separate allow-list) keeps refusing
   * anonymous requests even for a policy that opted in.
   *
   * @param name policy name
   * @return {@code true} only when the policy is known and opted in
   * @since 00.84.00
   */
  default boolean allowsAnonymous(String name) {
    Optional<Policy> policy = find(name);
    return policy != null && policy.map(Policy::allowsAnonymous).orElse(false);
  }
}
