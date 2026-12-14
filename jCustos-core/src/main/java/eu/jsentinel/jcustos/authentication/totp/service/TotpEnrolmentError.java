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

import java.time.Duration;
import java.util.Objects;

/**
 * Why {@link TotpEnrolmentService} refused to start, confirm or remove a TOTP enrolment (TOTP
 * concept A.4 of 00.86.00). Every variant has a stable {@link #code()} in the {@code totp/}
 * namespace for logs and the REST adapter; none carries a secret, a code or a token.
 *
 * <p>The holder is signed in for every one of these operations, so the variants may tell the
 * holder what to do next - restart the enrolment, type the code again, prove a factor first. The
 * audit event {@code TotpEnrolmentRejected} names the precise reason.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface TotpEnrolmentError
    permits TotpEnrolmentError.NotAllowedForAccount, TotpEnrolmentError.FreshProofRequired,
            TotpEnrolmentError.CodeRejected, TotpEnrolmentError.EnrolmentInvalid,
            TotpEnrolmentError.NotEnrolled, TotpEnrolmentError.RemovalRefused,
            TotpEnrolmentError.Throttled, TotpEnrolmentError.Unavailable {

  /** Code of {@link NotAllowedForAccount}. */
  String NOT_ALLOWED = "totp/enrolment-not-allowed";
  /** Code of {@link FreshProofRequired}. */
  String FRESH_PROOF_REQUIRED = "totp/enrolment-fresh-proof-required";
  /** Code of {@link CodeRejected}. */
  String CODE_REJECTED = "totp/enrolment-code-rejected";
  /** Code of {@link EnrolmentInvalid}. */
  String ENROLMENT_INVALID = "totp/enrolment-invalid";
  /** Code of {@link NotEnrolled}. */
  String NOT_ENROLLED = "totp/not-enrolled";
  /** Code of {@link RemovalRefused}. */
  String REMOVAL_REFUSED = "totp/removal-refused";
  /** Code of {@link Throttled}. */
  String THROTTLED = "totp/enrolment-throttled";
  /** Code of {@link Unavailable}. */
  String UNAVAILABLE = "totp/enrolment-unavailable";

  /** @return the stable, machine-readable code */
  String code();

  /**
   * The account's rule accepts no TOTP - a role with a hardware requirement, a passwordless-only
   * mode or a role that excludes TOTP - or the account is locked, disabled or compromised.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record NotAllowedForAccount() implements TotpEnrolmentError {
    @Override
    public String code() {
      return NOT_ALLOWED;
    }
  }

  /**
   * The operation needs a fresh proof of the session that the requirement accepts; the adapter
   * runs the step-up and tries again.
   *
   * @param requirement the step-up to complete first; non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record FreshProofRequired(StepUpRequirement requirement) implements TotpEnrolmentError {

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
   * The confirmation code does not match the new secret; the enrolment stays pending and the
   * holder may type a new code. The failure counts on the TOTP path.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record CodeRejected() implements TotpEnrolmentError {
    @Override
    public String code() {
      return CODE_REJECTED;
    }
  }

  /**
   * The enrolment token names no pending enrolment of the account: unknown, expired, superseded by
   * a newer start, or confirmed before. The holder starts again.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record EnrolmentInvalid() implements TotpEnrolmentError {
    @Override
    public String code() {
      return ENROLMENT_INVALID;
    }
  }

  /**
   * The account has no active TOTP credential to remove.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record NotEnrolled() implements TotpEnrolmentError {
    @Override
    public String code() {
      return NOT_ENROLLED;
    }
  }

  /**
   * The holder may not remove TOTP: without it the account would no longer meet the second
   * factor its rule demands. An administrator resets it ({@link TotpAdministration#reset}).
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record RemovalRefused() implements TotpEnrolmentError {
    @Override
    public String code() {
      return REMOVAL_REFUSED;
    }
  }

  /**
   * The TOTP path refused the attempt before the code was checked: too many failures on the path
   * ({@code SignInPath.TOTP}) or too many concurrent checks.
   *
   * @param retryAfter when the holder may try again; non-null, not negative
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Throttled(Duration retryAfter) implements TotpEnrolmentError {

    /** Validates the component. */
    public Throttled {
      Objects.requireNonNull(retryAfter, "retryAfter must not be null");
      if (retryAfter.isNegative()) {
        throw new IllegalArgumentException("retryAfter must not be negative");
      }
    }

    @Override
    public String code() {
      return THROTTLED;
    }
  }

  /**
   * The service could not decide: a store, the cipher or the rule of the account is not
   * available. Nothing was counted against the holder; fail closed.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Unavailable() implements TotpEnrolmentError {
    @Override
    public String code() {
      return UNAVAILABLE;
    }
  }
}
