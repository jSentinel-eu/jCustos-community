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
package eu.jsentinel.jcustos.authentication.totp.service;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorInventory;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorKind;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.requirement.AccountSecurityKeyRules;
import eu.jsentinel.jcustos.credential.webauthn.requirement.SecondFactorInventorySource;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.Objects;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.Supplier;

/** The rule-based eligibility of the {@code byRoles} factories of {@link TotpEligibility}. */
final class RoleTotpEligibility implements TotpEligibility {

  private final SecurityKeyPolicyEvaluator evaluator;
  private final BiFunction<TenantId, SubjectId, Set<RoleName>> roles;
  private final Supplier<RoleHierarchy> hierarchy;
  private final SecondFactorInventorySource keys;

  RoleTotpEligibility(SecurityKeyPolicyEvaluator evaluator,
                              BiFunction<TenantId, SubjectId, Set<RoleName>> roles,
                              Supplier<RoleHierarchy> hierarchy,
                              SecondFactorInventorySource keys) {
    this.evaluator = Objects.requireNonNull(evaluator, "evaluator must not be null");
    this.roles = Objects.requireNonNull(roles, "roles must not be null");
    this.hierarchy = Objects.requireNonNull(hierarchy, "hierarchy must not be null");
    this.keys = keys;
  }

  @Override
  public Result<Boolean, String> allows(TenantId tenant, SubjectId subject) {
    return ruleOf(tenant, subject).map(rule ->
        rule.acceptsSecondFactor(SecondFactorKind.TOTP) && !rule.isHardwareRequirement());
  }

  @Override
  public Result<Boolean, String> mayRemove(TenantId tenant, SubjectId subject) {
    Result<EffectiveSecurityKeyRule, String> rule = ruleOf(tenant, subject);
    if (rule instanceof Result.Failure<EffectiveSecurityKeyRule, String> undecided) {
      return Result.failure(undecided.error());
    }
    EffectiveSecurityKeyRule effective = rule.getOrThrow();
    if (!effective.isRequired()) {
      return Result.success(Boolean.TRUE);
    }
    if (keys == null || !effective.offersSecurityKeys()) {
      return Result.success(Boolean.FALSE);
    }
    SecondFactorInventory inventory;
    try {
      inventory = keys.inventoryOf(tenant, subject, effective);
    } catch (RuntimeException inventoryFailure) {
      return Result.failure("the keys of the account could not be read: "
          + inventoryFailure.getClass().getName());
    }
    if (inventory == null) {
      return Result.failure("the inventory source answered null");
    }
    return Result.success(
        inventory.compliantActiveKeys() >= Math.max(1, effective.minimumKeys()));
  }

  private Result<EffectiveSecurityKeyRule, String> ruleOf(TenantId tenant, SubjectId subject) {
    Set<RoleName> assigned;
    try {
      assigned = roles.apply(tenant, subject);
    } catch (RuntimeException rolesFailure) {
      return Result.failure("the roles could not be read: " + rolesFailure.getClass().getName());
    }
    if (assigned == null) {
      return Result.failure("the roles of the account are unknown");
    }
    return AccountSecurityKeyRules.effectiveRule(evaluator, assigned, hierarchy);
  }
}
