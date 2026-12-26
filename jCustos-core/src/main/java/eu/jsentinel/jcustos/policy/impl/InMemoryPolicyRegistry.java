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
package eu.jsentinel.jcustos.policy.impl;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyContext;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.policy.spi.PolicyRegistry;

import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

import static java.util.Objects.requireNonNull;

/**
 * Thread-safe in-memory {@link PolicyRegistry}.
 * <p>
 * A name is registered once (SL024, CWE-694): {@link #register(Policy)} refuses a policy
 * whose name is taken with {@link IllegalStateException}, and the policy registered first
 * stays in force - its rules and its {@link Policy#allowsAnonymous()} flag. Until 00.87.00 the
 * second registration replaced the first without a word, so two
 * {@code JCustosPolicies.ownerOrAdmin(...)} policies of the same resource type exchanged the
 * rule in force. {@link #replace(Policy)} is the deliberate exchange and is logged.
 * Concurrent reads and registrations are safe because the
 * backing map is a {@link ConcurrentHashMap}.
 *
 * <p>This is the default implementation returned by
 * {@code JCustosServiceResolver.policyRegistry()} when no SPI override
 * is registered.
 */
@ExperimentalJCustosApi
public final class InMemoryPolicyRegistry implements PolicyRegistry, HasLogger {

  private final ConcurrentMap<String, Policy> policies = new ConcurrentHashMap<>();

  /** Creates an empty registry. */
  public InMemoryPolicyRegistry() {
  }

  /**
   * Registers {@code policy} under its name.
   *
   * @param policy policy; must not be {@code null}
   * @throws IllegalStateException when a policy of the same name is registered already; the
   *                               registered one stays (SL024)
   */
  @Override
  public void register(Policy policy) {
    requireNonNull(policy, "policy must not be null");
    Policy present = policies.putIfAbsent(policy.name(), policy);
    if (present != null) {
      throw new IllegalStateException("policy already registered: " + policy.name()
          + "; the policy registered first stays in force. Give the second policy a name of "
          + "its own, or call replace(Policy) to exchange it on purpose.");
    }
  }

  /**
   * Puts {@code policy} in the place of the policy registered under its name, or registers it
   * when the name is free - the deliberate exchange that {@link #register(Policy)} refuses
   * (SL024). An exchange is logged as a WARN line naming the policy; the rules and the
   * {@link Policy#allowsAnonymous()} flag of the new policy apply from the next evaluation.
   *
   * @param policy policy; must not be {@code null}
   * @return the policy replaced, or empty when the name was free
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Optional<Policy> replace(Policy policy) {
    requireNonNull(policy, "policy must not be null");
    Policy previous = policies.put(policy.name(), policy);
    if (previous != null) {
      logger().warn("policy/replaced: the policy '{}' was replaced (anonymous evaluation {} -> "
              + "{})", policy.name(), previous.allowsAnonymous(), policy.allowsAnonymous());
    }
    return Optional.ofNullable(previous);
  }

  @Override
  public Optional<Policy> find(String name) {
    if (name == null) {
      return Optional.empty();
    }
    return Optional.ofNullable(policies.get(name));
  }

  @Override
  public PolicyDecision evaluate(String name, PolicyContext context) {
    requireNonNull(context, "context must not be null");
    if (name == null || name.isBlank()) {
      return PolicyDecision.denied("unknown policy: <blank>");
    }
    Policy policy = policies.get(name);
    if (policy == null) {
      return PolicyDecision.denied("unknown policy: " + name);
    }
    return policy.evaluate(context);
  }
}
