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
package eu.jsentinel.jcustos.credential.webauthn.requirement;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.PolicyConflict;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;

import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/**
 * The effective security-key rule of an account, merged from its assigned roles <em>and every
 * role they imply</em> under the {@link RoleHierarchy} - the expansion the requirement tracker
 * and the role withholding apply, so that a rule on a role reached only through the hierarchy
 * (a hardware requirement on {@code finance}, held through {@code admin}) is not missed.
 *
 * <p>For services outside this package that must judge an account by its rule - the recovery
 * codes refuse every account with a hardware requirement (decision WebAuthn-5).</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class AccountSecurityKeyRules {

  private AccountSecurityKeyRules() {
    throw new AssertionError("no instances");
  }

  /**
   * The assigned roles together with every role they imply under the hierarchy - the role set
   * the admission checks ({@code RoleMatcher}, {@code @RequiresRole}) grant rights for, and the
   * set {@link #effectiveRule} merges the rule from (SC024, since 00.87.00). A rule that asks
   * whether a person holds a role, such as a consent step-up of the authorisation server, asks
   * this set rather than the assigned roles alone: a person who reaches the role only through
   * the hierarchy holds its rights as well.
   *
   * @param assigned  the account's assigned roles; non-null
   * @param hierarchy the role hierarchy the admission checks use; non-null
   * @return the assigned roles and every role they imply, or why the hierarchy could not be
   *     read (it failed, answered {@code null} or a {@code null} role - fail closed, the caller
   *     refuses)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static Result<Set<RoleName>, String> impliedRoles(Set<RoleName> assigned,
                                                           Supplier<RoleHierarchy> hierarchy) {
    Objects.requireNonNull(assigned, "assigned must not be null");
    Objects.requireNonNull(hierarchy, "hierarchy must not be null");
    Result<RoleClosure, String> closure = RoleClosure.of(assigned, hierarchy);
    if (closure instanceof Result.Failure<RoleClosure, String> failed) {
      return Result.failure(failed.error());
    }
    return Result.success(closure.getOrThrow().all());
  }

  /**
   * Merges the rule of {@code assigned} and the roles they imply.
   *
   * @param evaluator the evaluator of the policy; non-null
   * @param assigned  the account's assigned roles; non-null
   * @param hierarchy the role hierarchy the admission checks use; non-null
   * @return the effective rule, or why it cannot be decided: the code of the
   *     {@link PolicyConflict}, or a description of the hierarchy's or evaluator's failure (fail
   *     closed - the caller refuses)
   */
  public static Result<EffectiveSecurityKeyRule, String> effectiveRule(
      SecurityKeyPolicyEvaluator evaluator, Set<RoleName> assigned,
      Supplier<RoleHierarchy> hierarchy) {
    Objects.requireNonNull(evaluator, "evaluator must not be null");
    Objects.requireNonNull(assigned, "assigned must not be null");
    Objects.requireNonNull(hierarchy, "hierarchy must not be null");
    Result<RoleClosure, String> closure = RoleClosure.of(assigned, hierarchy);
    if (closure instanceof Result.Failure<RoleClosure, String> failed) {
      return Result.failure(failed.error());
    }
    try {
      Result<EffectiveSecurityKeyRule, PolicyConflict> rule =
          evaluator.effectiveRule(closure.getOrThrow().all());
      if (rule == null) {
        return Result.failure("the evaluator answered null");
      }
      if (rule instanceof Result.Failure<EffectiveSecurityKeyRule, PolicyConflict> conflict) {
        return Result.failure(conflict.error().code());
      }
      return Result.success(rule.getOrThrow());
    } catch (RuntimeException evaluatorFailure) {
      return Result.failure("the evaluator failed: " + evaluatorFailure.getClass().getName());
    }
  }
}
