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

import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

/**
 * The rule that applies to an account: the merge of the rules of all its roles, the strictest
 * winning (Architecture 4.2 of 00.86.00, open point 9). Built by
 * {@link SecurityKeyPolicyEvaluator#effectiveRule(Set)}.
 *
 * @param roles                    the roles of the account the rule was merged for; non-null
 * @param requirement              the strictest requirement; non-null
 * @param mode                     the sign-in modes all contributing roles allow; non-null
 * @param acceptedKeys             the strictest key class; for attested hardware the
 *                                 intersection of the allow lists; non-null
 * @param minimumKeys              the largest minimum; at least two for a hardware requirement
 * @param userVerificationRequired whether user verification is required in the second-factor
 *                                 mode; a passwordless sign-in always requires it
 * @param recoveryCodesAllowed     whether every contributing role allows recovery codes and
 *                                 the rule is no hardware requirement
 * @param acceptedSecondFactors    the factors every contributing role accepts after the
 *                                 password; never TOTP for a hardware requirement; non-null
 * @param requiringRoles           the roles of the account whose rule is
 *                                 {@link SecurityKeyRequirement#REQUIRED} - the roles to
 *                                 withhold while the account does not meet the rule; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EffectiveSecurityKeyRule(
    Set<RoleName> roles,
    SecurityKeyRequirement requirement,
    SecurityKeyMode mode,
    AcceptedKeyClass acceptedKeys,
    int minimumKeys,
    boolean userVerificationRequired,
    boolean recoveryCodesAllowed,
    Set<SecondFactorKind> acceptedSecondFactors,
    Set<RoleName> requiringRoles) {

  /** Validates the components and copies the sets. */
  public EffectiveSecurityKeyRule {
    roles = Set.copyOf(Objects.requireNonNull(roles, "roles must not be null"));
    Objects.requireNonNull(requirement, "requirement must not be null");
    Objects.requireNonNull(mode, "mode must not be null");
    Objects.requireNonNull(acceptedKeys, "acceptedKeys must not be null");
    if (minimumKeys < 0) {
      throw new IllegalArgumentException("minimumKeys must not be negative, was " + minimumKeys);
    }
    acceptedSecondFactors = RoleSecurityKeyRule.copyOf(acceptedSecondFactors);
    requiringRoles = Set.copyOf(
        Objects.requireNonNull(requiringRoles, "requiringRoles must not be null"));
  }

  /**
   * The rule of an account whose roles all offer nothing.
   *
   * @param roles the roles of the account; non-null
   * @return a {@link SecurityKeyRequirement#DISABLED} rule that offers no factor
   */
  public static EffectiveSecurityKeyRule disabled(Set<RoleName> roles) {
    return new EffectiveSecurityKeyRule(roles, SecurityKeyRequirement.DISABLED,
        SecurityKeyMode.SECOND_FACTOR, new AcceptedKeyClass.AnyAuthenticator(), 0, false, false,
        EnumSet.noneOf(SecondFactorKind.class), Set.of());
  }

  /**
   * @return {@code true} when the account has to prove a second factor or a key
   */
  public boolean isRequired() {
    return requirement == SecurityKeyRequirement.REQUIRED;
  }

  /**
   * @return {@code true} for a {@link SecurityKeyRequirement#REQUIRED} rule with a device-bound
   *     key class
   */
  public boolean isHardwareRequirement() {
    return isRequired() && acceptedKeys.requiresDeviceBound();
  }

  /**
   * @return {@code true} when the account may register and use security keys at all
   */
  public boolean offersSecurityKeys() {
    return requirement != SecurityKeyRequirement.DISABLED
        && (allowsPasswordless() || acceptsSecondFactor(SecondFactorKind.SECURITY_KEY));
  }

  /**
   * @return {@code true} when a passwordless sign-in with a key is allowed
   */
  public boolean allowsPasswordless() {
    return requirement != SecurityKeyRequirement.DISABLED && mode.allowsPasswordless();
  }

  /**
   * @param factor the factor; non-null
   * @return {@code true} when the factor is accepted after the password
   */
  public boolean acceptsSecondFactor(SecondFactorKind factor) {
    Objects.requireNonNull(factor, "factor must not be null");
    return requirement != SecurityKeyRequirement.DISABLED && mode.allowsSecondFactor()
        && acceptedSecondFactors.contains(factor);
  }

  /**
   * Whether the authenticator has to verify the user for a sign-in in the given mode.
   *
   * @param passwordless {@code true} for a passwordless sign-in
   * @return always {@code true} for a passwordless sign-in, otherwise
   *     {@link #userVerificationRequired()}
   */
  public boolean userVerificationRequiredFor(boolean passwordless) {
    return passwordless || userVerificationRequired;
  }
}
