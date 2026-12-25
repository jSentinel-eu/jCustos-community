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

import eu.jsentinel.jcustos.audit.SecurityKeyRequirementUnmet;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.credential.webauthn.policy.AccountKeyStatus;

import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Which roles a session does not get because their security-key requirement is not met, and why
 * (Architecture-WebAuthn 3.5, 5.1, 5.5, 5.6 of 00.86.00). Built by
 * {@link RoleWithholdingService#evaluate}.
 *
 * @param withheldRoles the roles withheld; non-null, possibly empty
 * @param reason        why they are withheld; present exactly when {@code withheldRoles} is not
 *                      empty
 * @param accountStatus where the account stands against its rule; empty when the rules of its
 *                      roles cannot be merged. The withheld roles are the floor, not the whole
 *                      reaction to {@link AccountKeyStatus.EnrolmentOverdue} (Architecture
 *                      5.1, SC004 of 00.87.00): an account that holds no second factor at all
 *                      is refused at sign-in by the adapter
 *                      ({@code LoginContinuation.forAccount} with the account states, code
 *                      {@code webauthn/enrolment-overdue}), and the registration of a first
 *                      key or TOTP credential with a password-only session is refused by the
 *                      ceremony and TOTP services. An account that still holds an accepted
 *                      factor ({@link AccountKeyStatus.EnrolmentOverdue#nothingEnrolled()} is
 *                      {@code false}) signs in with it and replaces the missing keys after a
 *                      fresh proof with one of them (5.6).
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record RoleWithholding(Set<RoleName> withheldRoles,
                              Optional<SecurityKeyRequirementUnmet.Reason> reason,
                              Optional<AccountKeyStatus> accountStatus) {

  /** Validates the components and copies the role set. */
  public RoleWithholding {
    withheldRoles = Set.copyOf(Objects.requireNonNull(withheldRoles,
        "withheldRoles must not be null"));
    Objects.requireNonNull(reason, "reason must not be null");
    Objects.requireNonNull(accountStatus, "accountStatus must not be null");
    if (withheldRoles.isEmpty() == reason.isPresent()) {
      throw new IllegalArgumentException("a reason is given exactly when roles are withheld");
    }
  }

  /**
   * Nothing withheld.
   *
   * @param accountStatus where the account stands; non-null
   * @return the decision
   */
  public static RoleWithholding none(AccountKeyStatus accountStatus) {
    return new RoleWithholding(Set.of(), Optional.empty(),
        Optional.of(Objects.requireNonNull(accountStatus, "accountStatus must not be null")));
  }

  /** @return {@code true} when at least one role is withheld */
  public boolean withholdsAny() {
    return !withheldRoles.isEmpty();
  }
}
