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
package eu.jsentinel.jcustos.credential.webauthn.recovery;

import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Duration;
import java.util.Objects;

/**
 * Why a {@link RecoveryCodeService} refused (Architecture 4.4 of 00.86.00). Every error carries
 * a stable {@link #code()} for logs, audit and the REST adapter; none carries a code, a hash or
 * a user name.
 *
 * <p>A refused redemption answers {@link Rejected} for every reason that concerns the presented
 * code or the account - wrong, used, of an older generation, an account whose rule allows no
 * recovery codes, an account that is locked - so that the answer does not tell them apart
 * (CWE-203). {@link NotAllowedForAccount} is the answer of
 * {@link RecoveryCodeService#regenerate} only, to a holder who is signed in.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface RecoveryCodeError permits RecoveryCodeError.NotAllowedForAccount,
    RecoveryCodeError.Rejected, RecoveryCodeError.FreshProofRequired,
    RecoveryCodeError.Throttled, RecoveryCodeError.Unavailable {

  /** Code of {@link NotAllowedForAccount}. */
  String NOT_ALLOWED = "recovery-code/not-allowed";
  /** Code of {@link Rejected}. */
  String REJECTED = "recovery-code/rejected";
  /** Code of {@link FreshProofRequired}. */
  String FRESH_PROOF_REQUIRED = "recovery-code/fresh-proof-required";
  /** Code of {@link Throttled}. */
  String THROTTLED = "recovery-code/throttled";
  /** Code of {@link Unavailable}. */
  String UNAVAILABLE = "recovery-code/unavailable";

  /** @return the stable, machine-readable code */
  String code();

  /**
   * The account's rule allows no recovery codes - a role with a hardware requirement (decision
   * WebAuthn-5), or a role that forbids them. Such an account recovers through an administrator.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record NotAllowedForAccount() implements RecoveryCodeError {
    @Override
    public String code() {
      return NOT_ALLOWED;
    }
  }

  /**
   * The code was not accepted: wrong, used before, of an older generation, or not usable for
   * this account. The audit event {@code RecoveryCodeRejected} names the reason.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Rejected() implements RecoveryCodeError {
    @Override
    public String code() {
      return REJECTED;
    }
  }

  /**
   * A new generation needs a fresh proof of the session that the requirement accepts.
   *
   * @param requirement the step-up to complete first; non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record FreshProofRequired(StepUpRequirement requirement) implements RecoveryCodeError {

    /** Validates the component. */
    public FreshProofRequired {
      Objects.requireNonNull(requirement, "requirement must not be null");
    }

    /** @return the oldest the proof may be */
    public Duration maxAge() {
      return requirement.maxAge();
    }

    @Override
    public String code() {
      return FRESH_PROOF_REQUIRED;
    }
  }

  /**
   * The recovery-code path refused the attempt before the code was checked: too many failures
   * (its own counter, {@code SignInPath.RECOVERY_CODE}) or too many concurrent checks. Since
   * 00.87.00 also the answer to a new generation the throttle of
   * {@code DefaultRecoveryCodeService.withAbuseDetection} refused (SC109).
   *
   * @param retryAfter when the holder may try again; non-null, not negative
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Throttled(Duration retryAfter) implements RecoveryCodeError {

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
   * The service could not decide - a store, the rule of the account or the KDF is not
   * available. Nothing was counted against the holder; fail closed.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Unavailable() implements RecoveryCodeError {
    @Override
    public String code() {
      return UNAVAILABLE;
    }
  }
}
