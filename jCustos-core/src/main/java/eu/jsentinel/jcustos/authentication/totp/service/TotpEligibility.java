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
import eu.jsentinel.jcustos.credential.webauthn.requirement.SecondFactorInventorySource;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.Objects;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.Supplier;

/**
 * Whether an account may enrol and use TOTP, and whether its holder may remove it (TOTP concept
 * A.1 of 00.86.00, decision TOTP-1 a).
 *
 * <p>TOTP and security keys stand side by side; which second factors an account accepts is its
 * effective rule's {@link EffectiveSecurityKeyRule#acceptedSecondFactors()}. An account whose
 * rule has a <strong>hardware requirement</strong> never accepts TOTP: it is not offered, a new
 * enrolment is refused, and a credential enrolled before such a role was granted is no longer
 * accepted for sign-in or step-up. The TOTP services ask on every operation, so a change of the
 * roles takes effect at once. A rule that cannot be decided refuses (fail closed).</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface TotpEligibility {

  /**
   * Judges whether the account may enrol TOTP and prove itself with a TOTP code.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @return {@code true} when the rule accepts TOTP as second factor, {@code false} when it does
   *     not (a hardware requirement, a passwordless-only mode, or a role that excludes TOTP),
   *     or a failure when the rule cannot be decided - the service then refuses
   */
  Result<Boolean, String> allows(TenantId tenant, SubjectId subject);

  /**
   * Judges whether the holder may remove the account's TOTP credential without an administrator.
   * The default refuses: an implementation that does not know whether TOTP is the last factor the
   * account's rule demands keeps the credential. The {@code byRoles} factories decide by the
   * rule.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @return {@code true} when the account still meets its rule without TOTP, {@code false}
   *     otherwise, or a failure when that cannot be decided
   */
  default Result<Boolean, String> mayRemove(TenantId tenant, SubjectId subject) {
    return Result.success(Boolean.FALSE);
  }

  /**
   * Every account may use TOTP and remove it - for applications without a security-key policy.
   *
   * @return the eligibility
   */
  static TotpEligibility always() {
    return new TotpEligibility() {
      @Override
      public Result<Boolean, String> allows(TenantId tenant, SubjectId subject) {
        return Result.success(Boolean.TRUE);
      }

      @Override
      public Result<Boolean, String> mayRemove(TenantId tenant, SubjectId subject) {
        return Result.success(Boolean.TRUE);
      }
    };
  }

  /**
   * Judges an account by the rule of its roles: the assigned roles {@code roles} answers and every
   * role they imply under the hierarchy ({@link AccountSecurityKeyRules}). TOTP is allowed when
   * the effective rule {@linkplain EffectiveSecurityKeyRule#acceptsSecondFactor accepts it after
   * the password} and is no hardware requirement - checked here as well, even should an evaluator
   * report TOTP for such a rule. Removing TOTP is allowed when the rule does not demand a second
   * factor ({@link EffectiveSecurityKeyRule#isRequired()} is {@code false}); an account with a
   * requirement keeps its credential until an administrator resets it.
   *
   * @param evaluator the evaluator of the security-key policy; non-null
   * @param roles     the assigned roles of an account; non-null
   * @param hierarchy the role hierarchy the admission checks use; non-null
   * @return the eligibility
   */
  static TotpEligibility byRoles(SecurityKeyPolicyEvaluator evaluator,
                                 BiFunction<TenantId, SubjectId, Set<RoleName>> roles,
                                 Supplier<RoleHierarchy> hierarchy) {
    return new RoleTotpEligibility(evaluator, roles, hierarchy, null);
  }

  /**
   * As {@link #byRoles(SecurityKeyPolicyEvaluator, BiFunction, Supplier)}, but an account with a
   * requirement may also remove TOTP while it holds enough security keys of the rule's key class
   * to meet the rule without TOTP: the rule accepts security keys and {@code keys} reports at
   * least {@code max(1, minimumKeys)} compliant active keys.
   *
   * @param evaluator the evaluator of the security-key policy; non-null
   * @param roles     the assigned roles of an account; non-null
   * @param hierarchy the role hierarchy the admission checks use; non-null
   * @param keys      what the account holds; usually a
   *                  {@code StoreSecondFactorInventorySource};
   *                  non-null
   * @return the eligibility
   */
  static TotpEligibility byRoles(SecurityKeyPolicyEvaluator evaluator,
                                 BiFunction<TenantId, SubjectId, Set<RoleName>> roles,
                                 Supplier<RoleHierarchy> hierarchy,
                                 SecondFactorInventorySource keys) {
    return new RoleTotpEligibility(evaluator, roles, hierarchy,
        Objects.requireNonNull(keys, "keys must not be null"));
  }

  /**
   * {@link #byRoles(SecurityKeyPolicyEvaluator, BiFunction, Supplier)} over a
   * {@link RoleAssignmentStore} and the registered role hierarchy
   * ({@link JCustosServiceResolver#roleHierarchy()}).
   *
   * @param evaluator the evaluator of the security-key policy; non-null
   * @param roles     the role assignments; non-null
   * @return the eligibility
   */
  static TotpEligibility byRoles(SecurityKeyPolicyEvaluator evaluator, RoleAssignmentStore roles) {
    Objects.requireNonNull(roles, "roles must not be null");
    return byRoles(evaluator,
        (tenant, subject) -> roles.findRoles(new RoleAssignmentKey(tenant, subject)),
        JCustosServiceResolver::roleHierarchy);
  }
}
