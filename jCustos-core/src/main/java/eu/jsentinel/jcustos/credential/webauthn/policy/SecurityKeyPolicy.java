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
package eu.jsentinel.jcustos.credential.webauthn.policy;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;

import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * The security-key and second-factor policy of an application (Architecture 4.2 of 00.86.00):
 * one rule per role, a fallback and the periods of the decisions WebAuthn-OP point 6 and
 * WebAuthn-5.
 *
 * <p>The fallback applies to every role without a rule of its own and to an account without
 * roles. It is merged like any other rule, so a strict fallback makes every unlisted role
 * strict; the default fallback is {@link RoleSecurityKeyRule#optional(RoleName)}, which never
 * tightens a merge beyond offering keys and TOTP.</p>
 *
 * @param rules                 the rules, at most one per role; an unmodifiable copy is kept;
 *                              non-null
 * @param fallback              the rule for roles without a rule of their own; its role is only
 *                              a label in conflict reports; non-null
 * @param enrolmentGracePeriod  how long an account may take to register the keys a new
 *                              requirement demands; not negative (default seven days)
 * @param stepUpMaxAge          how old a proof may be to count as fresh for a step-up;
 *                              positive (default five minutes)
 * @param recoveryCodeCount     how many recovery codes one generation holds; 1 to
 *                              {@value #MAX_RECOVERY_CODE_COUNT} (default
 *                              {@value #DEFAULT_RECOVERY_CODE_COUNT})
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecurityKeyPolicy(
    List<RoleSecurityKeyRule> rules,
    RoleSecurityKeyRule fallback,
    Duration enrolmentGracePeriod,
    Duration stepUpMaxAge,
    int recoveryCodeCount) {

  /** Label of the default fallback rule in conflict reports. */
  public static final RoleName FALLBACK_ROLE = new RoleName("*");

  /** Default enrolment period (open point 6). */
  public static final Duration DEFAULT_ENROLMENT_GRACE_PERIOD = Duration.ofDays(7);

  /** Default maximum age of a step-up proof (open point 6). */
  public static final Duration DEFAULT_STEP_UP_MAX_AGE = Duration.ofMinutes(5);

  /** Default number of recovery codes per generation (decision WebAuthn-5). */
  public static final int DEFAULT_RECOVERY_CODE_COUNT = 10;

  /** Upper bound of {@link #recoveryCodeCount()}. */
  public static final int MAX_RECOVERY_CODE_COUNT = 100;

  /** Validates the policy and copies the rules. */
  public SecurityKeyPolicy {
    Objects.requireNonNull(rules, "rules must not be null");
    rules = List.copyOf(rules);
    Set<RoleName> seen = new HashSet<>();
    for (RoleSecurityKeyRule rule : rules) {
      if (!seen.add(rule.role())) {
        throw new IllegalArgumentException("webauthn/policy-duplicate-role: more than one rule "
            + "for role '" + rule.role().value() + "'");
      }
    }
    Objects.requireNonNull(fallback, "fallback must not be null");
    Objects.requireNonNull(enrolmentGracePeriod, "enrolmentGracePeriod must not be null");
    if (enrolmentGracePeriod.isNegative()) {
      throw new IllegalArgumentException("enrolmentGracePeriod must not be negative");
    }
    Objects.requireNonNull(stepUpMaxAge, "stepUpMaxAge must not be null");
    if (stepUpMaxAge.isNegative() || stepUpMaxAge.isZero()) {
      throw new IllegalArgumentException("stepUpMaxAge must be positive");
    }
    if (recoveryCodeCount < 1 || recoveryCodeCount > MAX_RECOVERY_CODE_COUNT) {
      throw new IllegalArgumentException("recoveryCodeCount must be between 1 and "
          + MAX_RECOVERY_CODE_COUNT + ", was " + recoveryCodeCount);
    }
  }

  /**
   * A policy with the given rules, the optional fallback and the default periods.
   *
   * @param rules the rules, at most one per role; non-null
   * @return the policy
   */
  public static SecurityKeyPolicy of(List<RoleSecurityKeyRule> rules) {
    return new SecurityKeyPolicy(rules, RoleSecurityKeyRule.optional(FALLBACK_ROLE),
        DEFAULT_ENROLMENT_GRACE_PERIOD, DEFAULT_STEP_UP_MAX_AGE, DEFAULT_RECOVERY_CODE_COUNT);
  }

  /**
   * The rule of a role, when the policy has one.
   *
   * @param role the role; non-null
   * @return the role's own rule, or empty when the fallback applies to it
   */
  public Optional<RoleSecurityKeyRule> ruleFor(RoleName role) {
    Objects.requireNonNull(role, "role must not be null");
    return rules.stream().filter(rule -> rule.role().equals(role)).findFirst();
  }

  /**
   * @param newFallback the fallback rule; non-null
   * @return a copy with another fallback
   */
  public SecurityKeyPolicy withFallback(RoleSecurityKeyRule newFallback) {
    return new SecurityKeyPolicy(rules, newFallback, enrolmentGracePeriod, stepUpMaxAge,
        recoveryCodeCount);
  }
}
