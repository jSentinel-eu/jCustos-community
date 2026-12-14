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
package eu.jsentinel.jcustos.webauthn;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.requirement.AccountSecurityKeyRules;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/**
 * The effective security-key rule of an account, as {@link DefaultWebAuthnCeremonyService}
 * needs it (00.86.00, S4b; Architecture 4.2, 5.2, 5.3): which keys the account may use, whether
 * user verification is required, and whether a passwordless sign-in is allowed at all.
 *
 * <p>The ceremony service asks for the rule of the account named by the request (second
 * factor, step-up, registration) or by the key (passwordless sign-in). A failure - a policy
 * conflict, a role hierarchy or a store that cannot answer - refuses the ceremony (fail
 * closed).</p>
 *
 * <p>{@link #of(SecurityKeyPolicyEvaluator, RoleAssignmentStore, Supplier)} is the source over
 * the jCustos role store; it merges the assigned roles and every role they imply, like the
 * requirement tracker and the role withholding ({@link AccountSecurityKeyRules}).</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface SecurityKeyRules {

  /**
   * The effective rule of an account.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @return the rule, or why it cannot be decided (a stable code or a description without
   *         secrets)
   */
  Result<EffectiveSecurityKeyRule, String> ruleOf(TenantId tenant, SubjectId subject);

  /**
   * The rules over the jCustos role store: the assigned roles of
   * {@code RoleAssignmentKey(tenant, subject)} and every role they imply.
   *
   * @param evaluator the evaluator of the policy; non-null
   * @param roles     the role store; non-null
   * @param hierarchy the role hierarchy the admission checks use, for example
   *                  {@code JCustosServiceResolver::roleHierarchy}; non-null
   * @return the rule source
   */
  static SecurityKeyRules of(SecurityKeyPolicyEvaluator evaluator, RoleAssignmentStore roles,
                             Supplier<RoleHierarchy> hierarchy) {
    Objects.requireNonNull(evaluator, "evaluator must not be null");
    Objects.requireNonNull(roles, "roles must not be null");
    Objects.requireNonNull(hierarchy, "hierarchy must not be null");
    return (tenant, subject) -> {
      Set<RoleName> assigned;
      try {
        assigned = roles.findRoles(new RoleAssignmentKey(tenant, subject));
      } catch (RuntimeException storeFailure) {
        return Result.failure("the role store failed: " + storeFailure.getClass().getName());
      }
      if (assigned == null) {
        return Result.failure("the role store answered null");
      }
      return AccountSecurityKeyRules.effectiveRule(evaluator, assigned, hierarchy);
    };
  }
}
