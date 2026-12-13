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
package eu.jsentinel.jcustos.credential.webauthn.recovery;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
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
import java.util.function.BiFunction;
import java.util.function.Supplier;

/**
 * Whether an account may hold and use recovery codes (decision WebAuthn-5, Architecture 4.2,
 * 5.7 of 00.86.00): only when its effective rule {@linkplain
 * EffectiveSecurityKeyRule#recoveryCodesAllowed() allows them} - every role of the account allows
 * them, and none has a hardware requirement. An account with a hardware requirement recovers
 * through an administrator only.
 *
 * <p>The {@link RecoveryCodeService} asks on every new generation and on every redemption, so a
 * role with a hardware requirement granted after the codes were issued makes them unusable at
 * once.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface RecoveryCodeEligibility {

  /**
   * Judges the account.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @return {@code true} when the account may use recovery codes, {@code false} when its rule
   *     forbids them, or a failure when the rule cannot be decided - the service then refuses
   *     (fail closed)
   */
  Result<Boolean, String> allows(TenantId tenant, SubjectId subject);

  /**
   * Judges an account by the rule of its roles: the assigned roles {@code roles} answers, and
   * every role they imply under the hierarchy ({@link AccountSecurityKeyRules}). A rule that
   * has a hardware requirement is refused even should an evaluator report recovery codes as
   * allowed for it.
   *
   * @param evaluator the evaluator of the security-key policy; non-null
   * @param roles     the assigned roles of an account; non-null
   * @param hierarchy the role hierarchy the admission checks use; non-null
   * @return the eligibility
   */
  static RecoveryCodeEligibility byRoles(SecurityKeyPolicyEvaluator evaluator,
                                         BiFunction<TenantId, SubjectId, Set<RoleName>> roles,
                                         Supplier<RoleHierarchy> hierarchy) {
    Objects.requireNonNull(evaluator, "evaluator must not be null");
    Objects.requireNonNull(roles, "roles must not be null");
    Objects.requireNonNull(hierarchy, "hierarchy must not be null");
    return (tenant, subject) -> {
      Set<RoleName> assigned;
      try {
        assigned = roles.apply(tenant, subject);
      } catch (RuntimeException rolesFailure) {
        return Result.failure("the roles could not be read: " + rolesFailure.getClass().getName());
      }
      if (assigned == null) {
        return Result.failure("the roles of the account are unknown");
      }
      Result<EffectiveSecurityKeyRule, String> rule =
          AccountSecurityKeyRules.effectiveRule(evaluator, assigned, hierarchy);
      if (rule instanceof Result.Failure<EffectiveSecurityKeyRule, String> undecided) {
        return Result.failure(undecided.error());
      }
      EffectiveSecurityKeyRule effective = rule.getOrThrow();
      return Result.success(effective.recoveryCodesAllowed()
          && !effective.isHardwareRequirement());
    };
  }

  /**
   * {@link #byRoles} over a {@link RoleAssignmentStore} and the registered role hierarchy
   * ({@link JCustosServiceResolver#roleHierarchy()}).
   *
   * @param evaluator the evaluator of the security-key policy; non-null
   * @param roles     the role assignments; non-null
   * @return the eligibility
   */
  static RecoveryCodeEligibility byRoles(SecurityKeyPolicyEvaluator evaluator,
                                         RoleAssignmentStore roles) {
    Objects.requireNonNull(roles, "roles must not be null");
    return byRoles(evaluator,
        (tenant, subject) -> roles.findRoles(new RoleAssignmentKey(tenant, subject)),
        JCustosServiceResolver::roleHierarchy);
  }
}
