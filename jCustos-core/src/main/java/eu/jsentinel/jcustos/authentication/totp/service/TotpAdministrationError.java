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

import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * Why {@link TotpAdministration#reset} refused (TOTP concept A.5 of 00.86.00). Every variant has a
 * stable {@link #code()}.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface TotpAdministrationError
    permits TotpAdministrationError.SelfResetRefused, TotpAdministrationError.FreshProofRequired,
            TotpAdministrationError.NotEnrolled, TotpAdministrationError.Unavailable {

  /** Code of {@link SelfResetRefused}. */
  String SELF_RESET_REFUSED = "totp/admin-self-reset-refused";
  /** Code of {@link FreshProofRequired}. */
  String FRESH_PROOF_REQUIRED = "totp/admin-fresh-proof-required";
  /** Code of {@link NotEnrolled}. */
  String NOT_ENROLLED = "totp/admin-not-enrolled";
  /** Code of {@link Unavailable}. */
  String UNAVAILABLE = "totp/admin-unavailable";

  /** @return the stable, machine-readable code */
  String code();

  /**
   * An administrator may not reset their own TOTP credential (four-eyes rule, as for security
   * keys in Architecture 4.5); another administrator does it.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record SelfResetRefused() implements TotpAdministrationError {
    @Override
    public String code() {
      return SELF_RESET_REFUSED;
    }
  }

  /**
   * The administrator's session holds no fresh proof that the requirement accepts.
   *
   * @param requirement the step-up the administrator completes first; non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record FreshProofRequired(StepUpRequirement requirement) implements TotpAdministrationError {

    /** Validates the component. */
    public FreshProofRequired {
      Objects.requireNonNull(requirement, "requirement must not be null");
    }

    @Override
    public String code() {
      return FRESH_PROOF_REQUIRED;
    }
  }

  /**
   * The account has neither an active TOTP credential nor a pending enrolment; nothing changed.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record NotEnrolled() implements TotpAdministrationError {
    @Override
    public String code() {
      return NOT_ENROLLED;
    }
  }

  /**
   * A store or the step-up check is not available; nothing changed.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Unavailable() implements TotpAdministrationError {
    @Override
    public String code() {
      return UNAVAILABLE;
    }
  }
}
