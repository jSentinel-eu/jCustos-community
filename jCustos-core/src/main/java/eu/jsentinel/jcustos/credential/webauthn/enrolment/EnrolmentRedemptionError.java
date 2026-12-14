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
package eu.jsentinel.jcustos.credential.webauthn.enrolment;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Duration;
import java.util.Objects;

/**
 * Why {@link EnrolmentLinkRedemption} refused a link (00.86.00, S6; Architecture-WebAuthn 5.8).
 * Towards the client every refused link is one answer, {@link Rejected} - unknown, expired,
 * used, displaced, for another RP ID, of a locked account or with a wrong password alike
 * (CWE-203); the precise reason is in the audit record {@code EnrolmentLinkRejected}.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface EnrolmentRedemptionError
    permits EnrolmentRedemptionError.Rejected, EnrolmentRedemptionError.PasswordRequired,
            EnrolmentRedemptionError.Throttled, EnrolmentRedemptionError.Unavailable {

  /** Code of {@link Rejected}. */
  String REJECTED = "webauthn/enrolment-link-rejected";
  /** Code of {@link PasswordRequired}. */
  String PASSWORD_REQUIRED = "webauthn/enrolment-password-required";
  /** Code of {@link Throttled}. */
  String THROTTLED = "webauthn/enrolment-throttled";
  /** Code of {@link Unavailable}. */
  String UNAVAILABLE = "webauthn/enrolment-unavailable";

  /** @return the stable, machine-readable code */
  String code();

  /**
   * The link, or the password presented with it, was not accepted.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Rejected() implements EnrolmentRedemptionError {
    @Override
    public String code() {
      return REJECTED;
    }
  }

  /**
   * The account has a usable password, and none was presented with the link (open point 10).
   * Nothing was counted; the link stays open.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record PasswordRequired() implements EnrolmentRedemptionError {
    @Override
    public String code() {
      return PASSWORD_REQUIRED;
    }
  }

  /**
   * The enrolment-link path of the account is locked for now, or too many checks run at once.
   *
   * @param retryAfter when to try again; non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Throttled(Duration retryAfter) implements EnrolmentRedemptionError {

    /** Validates the component. */
    public Throttled {
      Objects.requireNonNull(retryAfter, "retryAfter must not be null");
    }

    @Override
    public String code() {
      return THROTTLED;
    }
  }

  /**
   * A store, the counter or the password check is not available; the link stays as it was,
   * unless the failure came after it was consumed.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Unavailable() implements EnrolmentRedemptionError {
    @Override
    public String code() {
      return UNAVAILABLE;
    }
  }
}
