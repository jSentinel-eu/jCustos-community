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
 * The rules of {@link SecurityKeyRules#of(SecurityKeyPolicyEvaluator, RoleAssignmentStore,
 * Supplier)}: the assigned roles of the role store and every role they imply, decided by one
 * evaluator. Kept as a named type so {@link DefaultWebAuthnCeremonyService#services()} can
 * build the {@code WebAuthnServices} bundle from the very evaluator and role store the
 * ceremonies decide with (00.86.00, S9).
 *
 * @param evaluator the evaluator of the policy; non-null
 * @param roles     the role store; non-null
 * @param hierarchy the role hierarchy; non-null
 */
record PolicySecurityKeyRules(SecurityKeyPolicyEvaluator evaluator, RoleAssignmentStore roles,
                              Supplier<RoleHierarchy> hierarchy) implements SecurityKeyRules {

  PolicySecurityKeyRules {
    Objects.requireNonNull(evaluator, "evaluator must not be null");
    Objects.requireNonNull(roles, "roles must not be null");
    Objects.requireNonNull(hierarchy, "hierarchy must not be null");
  }

  @Override
  public Result<EffectiveSecurityKeyRule, String> ruleOf(TenantId tenant, SubjectId subject) {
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
  }
}
