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

import java.util.Objects;
import java.util.Set;

/**
 * A rule or a combination of role rules that cannot be merged into one effective rule
 * (Architecture 4.2 of 00.86.00, open point 9). Reported at start-up by
 * {@link SecurityKeyPolicyEvaluator#conflicts()}; at run time
 * {@link SecurityKeyPolicyEvaluator#effectiveRule(Set)} returns it and the sign-in fails
 * closed.
 *
 * @param reason why the rules conflict; non-null
 * @param roles  the roles involved; an unmodifiable copy is kept; non-null
 * @param detail a short explanation for the operator, without secrets; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record PolicyConflict(Reason reason, Set<RoleName> roles, String detail) {

  /** Diagnostic code of a conflict about security keys. */
  public static final String WEBAUTHN_CODE = "webauthn/policy-conflict";

  /** Diagnostic code of a conflict about TOTP. */
  public static final String TOTP_CODE = "totp/policy-conflict";

  /**
   * Why rules conflict.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public enum Reason {
    /** One role allows only the second-factor mode, another only the passwordless mode. */
    MODES_DISJOINT,
    /** Two roles with attested hardware share no authenticator model. */
    AAGUID_ALLOW_LISTS_DISJOINT,
    /** A second factor is demanded after the password, but the roles share no factor. */
    NO_COMMON_SECOND_FACTOR,
    /** A role with a hardware requirement accepts TOTP (TOTP concept A.1). */
    TOTP_WITH_HARDWARE_REQUIREMENT,
    /** A role with a hardware requirement allows recovery codes (decision WebAuthn-5). */
    RECOVERY_CODES_WITH_HARDWARE_REQUIREMENT,
    /** A role with a hardware requirement demands fewer than two keys (decision WebAuthn-4). */
    HARDWARE_REQUIREMENT_BELOW_TWO_KEYS,
    /** A role demands security keys but no key at all. */
    REQUIRED_WITHOUT_KEYS
  }

  /** Validates the components and copies the roles. */
  public PolicyConflict {
    Objects.requireNonNull(reason, "reason must not be null");
    roles = Set.copyOf(Objects.requireNonNull(roles, "roles must not be null"));
    Objects.requireNonNull(detail, "detail must not be null");
  }

  /**
   * The diagnostic code of the conflict.
   *
   * @return {@value #TOTP_CODE} for {@link Reason#TOTP_WITH_HARDWARE_REQUIREMENT},
   *     {@value #WEBAUTHN_CODE} otherwise
   */
  public String code() {
    return reason == Reason.TOTP_WITH_HARDWARE_REQUIREMENT ? TOTP_CODE : WEBAUTHN_CODE;
  }
}
