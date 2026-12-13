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

import java.util.Collections;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * The security-key and second-factor rule of one role (Architecture 4.2 of 00.86.00; TOTP and
 * bridge concept A.1, decision TOTP-1 a).
 *
 * <p>The constructor checks only the shape of the rule. Whether the rule contradicts the
 * decisions of 00.86.00 - for example a role with a hardware requirement that accepts TOTP or
 * recovery codes, or demands fewer than two keys - is reported by
 * {@link SecurityKeyPolicyEvaluator#conflicts()} at start-up, and
 * {@link SecurityKeyPolicyEvaluator#effectiveRule(Set)} fails closed for every combination of
 * roles that contains such a rule.</p>
 *
 * @param role                     the role the rule belongs to; for the fallback of a
 *                                 {@link SecurityKeyPolicy} only a label; non-null
 * @param requirement              whether the role demands a second factor; non-null
 * @param mode                     how a key may be used at sign-in; non-null
 * @param acceptedKeys             which keys count; non-null
 * @param minimumKeys              how many accepted keys the account has to hold; not negative
 * @param userVerificationRequired whether the authenticator has to verify the user (PIN or
 *                                 biometrics) also in the second-factor mode; a passwordless
 *                                 sign-in always requires it
 * @param recoveryCodesAllowed     whether recovery codes may replace the second factor
 * @param acceptedSecondFactors    the factors the role accepts after the password; an
 *                                 unmodifiable copy is kept; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record RoleSecurityKeyRule(
    RoleName role,
    SecurityKeyRequirement requirement,
    SecurityKeyMode mode,
    AcceptedKeyClass acceptedKeys,
    int minimumKeys,
    boolean userVerificationRequired,
    boolean recoveryCodesAllowed,
    Set<SecondFactorKind> acceptedSecondFactors) {

  /** Minimum number of keys of a role with a hardware requirement (decision WebAuthn-4 c). */
  public static final int HARDWARE_MINIMUM_KEYS = 2;

  /** Validates the shape of the rule and copies the set of second factors. */
  public RoleSecurityKeyRule {
    Objects.requireNonNull(role, "role must not be null");
    Objects.requireNonNull(requirement, "requirement must not be null");
    Objects.requireNonNull(mode, "mode must not be null");
    Objects.requireNonNull(acceptedKeys, "acceptedKeys must not be null");
    if (minimumKeys < 0) {
      throw new IllegalArgumentException("minimumKeys must not be negative, was " + minimumKeys);
    }
    acceptedSecondFactors = copyOf(acceptedSecondFactors);
  }

  /**
   * The default rule of a role with a hardware requirement (decisions WebAuthn-2 to -5):
   * second factor, attested hardware from the allow list, two keys, user verification, no
   * recovery codes, security keys only.
   *
   * @param role            the role; non-null
   * @param aaguidAllowList the authenticator models accepted; not empty
   * @return the rule
   */
  public static RoleSecurityKeyRule required(RoleName role, Set<UUID> aaguidAllowList) {
    return new RoleSecurityKeyRule(role, SecurityKeyRequirement.REQUIRED,
        SecurityKeyMode.SECOND_FACTOR, new AcceptedKeyClass.AttestedHardware(aaguidAllowList),
        HARDWARE_MINIMUM_KEYS, true, false, EnumSet.of(SecondFactorKind.SECURITY_KEY));
  }

  /**
   * A role that demands a second factor without a hardware requirement (decision TOTP-1 a):
   * second factor, any authenticator, one key when a key is used, user verification
   * preferred, recovery codes allowed, security key or TOTP.
   *
   * @param role the role; non-null
   * @return the rule
   */
  public static RoleSecurityKeyRule requiredSecondFactor(RoleName role) {
    return new RoleSecurityKeyRule(role, SecurityKeyRequirement.REQUIRED,
        SecurityKeyMode.SECOND_FACTOR, new AcceptedKeyClass.AnyAuthenticator(), 1, false, true,
        EnumSet.allOf(SecondFactorKind.class));
  }

  /**
   * The default rule of an optional role (open point 3, decided 13.12.2026): either mode, any
   * authenticator, one key, user verification preferred, recovery codes allowed, security key
   * and TOTP offered.
   *
   * @param role the role; non-null
   * @return the rule
   */
  public static RoleSecurityKeyRule optional(RoleName role) {
    return new RoleSecurityKeyRule(role, SecurityKeyRequirement.OPTIONAL, SecurityKeyMode.EITHER,
        new AcceptedKeyClass.AnyAuthenticator(), 1, false, true,
        EnumSet.allOf(SecondFactorKind.class));
  }

  /**
   * A role that offers nothing; in a merge it contributes nothing.
   *
   * @param role the role; non-null
   * @return the rule
   */
  public static RoleSecurityKeyRule disabled(RoleName role) {
    return new RoleSecurityKeyRule(role, SecurityKeyRequirement.DISABLED,
        SecurityKeyMode.SECOND_FACTOR, new AcceptedKeyClass.AnyAuthenticator(), 0, false, false,
        EnumSet.noneOf(SecondFactorKind.class));
  }

  /**
   * Whether the rule is a hardware requirement: {@link SecurityKeyRequirement#REQUIRED} with
   * a device-bound key class. Such a role accepts no TOTP and no recovery codes and needs at
   * least {@value #HARDWARE_MINIMUM_KEYS} keys.
   *
   * @return {@code true} for a hardware requirement
   */
  public boolean isHardwareRequirement() {
    return requirement == SecurityKeyRequirement.REQUIRED && acceptedKeys.requiresDeviceBound();
  }

  /**
   * @param newMode the mode; non-null
   * @return a copy with another mode
   */
  public RoleSecurityKeyRule withMode(SecurityKeyMode newMode) {
    return new RoleSecurityKeyRule(role, requirement, newMode, acceptedKeys, minimumKeys,
        userVerificationRequired, recoveryCodesAllowed, acceptedSecondFactors);
  }

  /**
   * @param newKeys the key class; non-null
   * @return a copy with another key class
   */
  public RoleSecurityKeyRule withAcceptedKeys(AcceptedKeyClass newKeys) {
    return new RoleSecurityKeyRule(role, requirement, mode, newKeys, minimumKeys,
        userVerificationRequired, recoveryCodesAllowed, acceptedSecondFactors);
  }

  /**
   * @param newMinimum the minimum number of keys; not negative
   * @return a copy with another minimum
   */
  public RoleSecurityKeyRule withMinimumKeys(int newMinimum) {
    return new RoleSecurityKeyRule(role, requirement, mode, acceptedKeys, newMinimum,
        userVerificationRequired, recoveryCodesAllowed, acceptedSecondFactors);
  }

  /**
   * @param required whether user verification is required in the second-factor mode
   * @return a copy with the new setting
   */
  public RoleSecurityKeyRule withUserVerificationRequired(boolean required) {
    return new RoleSecurityKeyRule(role, requirement, mode, acceptedKeys, minimumKeys, required,
        recoveryCodesAllowed, acceptedSecondFactors);
  }

  /**
   * @param allowed whether recovery codes are allowed
   * @return a copy with the new setting
   */
  public RoleSecurityKeyRule withRecoveryCodesAllowed(boolean allowed) {
    return new RoleSecurityKeyRule(role, requirement, mode, acceptedKeys, minimumKeys,
        userVerificationRequired, allowed, acceptedSecondFactors);
  }

  /**
   * @param factors the second factors accepted after the password; non-null
   * @return a copy with other second factors
   */
  public RoleSecurityKeyRule withAcceptedSecondFactors(Set<SecondFactorKind> factors) {
    return new RoleSecurityKeyRule(role, requirement, mode, acceptedKeys, minimumKeys,
        userVerificationRequired, recoveryCodesAllowed, factors);
  }

  /**
   * @param newRole the role; non-null
   * @return a copy of the rule for another role
   */
  public RoleSecurityKeyRule forRole(RoleName newRole) {
    return new RoleSecurityKeyRule(newRole, requirement, mode, acceptedKeys, minimumKeys,
        userVerificationRequired, recoveryCodesAllowed, acceptedSecondFactors);
  }

  static Set<SecondFactorKind> copyOf(Set<SecondFactorKind> factors) {
    Objects.requireNonNull(factors, "acceptedSecondFactors must not be null");
    EnumSet<SecondFactorKind> copy = EnumSet.noneOf(SecondFactorKind.class);
    for (SecondFactorKind factor : factors) {
      copy.add(Objects.requireNonNull(factor, "acceptedSecondFactors must not contain null"));
    }
    return Collections.unmodifiableSet(copy);
  }
}
