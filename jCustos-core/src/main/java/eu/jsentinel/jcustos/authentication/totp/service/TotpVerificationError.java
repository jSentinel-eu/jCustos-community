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
 * Why {@link TotpVerificationService} did not accept a TOTP code (TOTP concept A.5 of 00.86.00).
 * Every variant has a stable {@link #code()}; none carries a code or a secret.
 *
 * <p>Every refusal that concerns the code or the account - wrong, malformed, a replay, no
 * credential, a rule that excludes TOTP, a locked account - answers {@link Rejected}, so that the
 * answer does not tell them apart (CWE-203); the audit event {@code TotpRejected} names the
 * reason.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface TotpVerificationError
    permits TotpVerificationError.Rejected, TotpVerificationError.Throttled,
            TotpVerificationError.NotAccepted, TotpVerificationError.Unavailable {

  /** Code of {@link Rejected}. */
  String REJECTED = "totp/rejected";
  /** Code of {@link Throttled}. */
  String THROTTLED = "totp/throttled";
  /** Code of {@link NotAccepted}. */
  String NOT_ACCEPTED = "totp/not-accepted";
  /** Code of {@link Unavailable}. */
  String UNAVAILABLE = "totp/unavailable";

  /** @return the stable, machine-readable code */
  String code();

  /**
   * The code was not accepted. The failure counts on the TOTP path.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Rejected() implements TotpVerificationError {
    @Override
    public String code() {
      return REJECTED;
    }
  }

  /**
   * The TOTP path refused the attempt before the code was checked: too many failures on the path
   * ({@code SignInPath.TOTP}) or too many concurrent checks. In a step-up the adapter ends the
   * session (Architecture 5.4, step 5).
   *
   * @param retryAfter when the holder may try again; non-null, not negative
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Throttled(Duration retryAfter) implements TotpVerificationError {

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
   * The step-up cannot be met with a TOTP code: the requirement does not accept TOTP or asks for
   * a level above {@code MULTI_FACTOR} (such as {@code PHISHING_RESISTANT}), or the session does
   * not meet it after the code - a minimum level that needs a fresh password beside the code,
   * say. When the code was not checked, nothing was counted.
   *
   * @param requirement the requirement; non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record NotAccepted(StepUpRequirement requirement) implements TotpVerificationError {

    /** Validates the component. */
    public NotAccepted {
      Objects.requireNonNull(requirement, "requirement must not be null");
    }

    @Override
    public String code() {
      return NOT_ACCEPTED;
    }
  }

  /**
   * The service could not decide: a store, the cipher or the rule of the account is not
   * available. Nothing was counted against the holder; fail closed.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Unavailable() implements TotpVerificationError {
    @Override
    public String code() {
      return UNAVAILABLE;
    }
  }
}
