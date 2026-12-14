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
package eu.jsentinel.jcustos.credential.webauthn.emergency;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.Objects;

/**
 * The verdict of {@link EmergencyAccessStore#admitAttempt} on one attempt of the emergency
 * access.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface EmergencyAttemptDecision
    permits EmergencyAttemptDecision.Admitted, EmergencyAttemptDecision.RateLimited,
    EmergencyAttemptDecision.LockedOut {

  /**
   * The attempt is admitted and counted.
   *
   * @param remainingInWindow attempts left in the current window after this one
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Admitted(int remainingInWindow) implements EmergencyAttemptDecision {

    /** Validates the component. */
    public Admitted {
      if (remainingInWindow < 0) {
        throw new IllegalArgumentException("remainingInWindow must not be negative");
      }
    }
  }

  /**
   * The window's attempts are used up.
   *
   * @param retryAt when the window ends; non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record RateLimited(Instant retryAt) implements EmergencyAttemptDecision {

    /** Validates the component. */
    public RateLimited {
      Objects.requireNonNull(retryAt, "retryAt must not be null");
    }
  }

  /**
   * The host is locked out after wrong PUKs.
   *
   * @param retryAt when the lockout ends; non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record LockedOut(Instant retryAt) implements EmergencyAttemptDecision {

    /** Validates the component. */
    public LockedOut {
      Objects.requireNonNull(retryAt, "retryAt must not be null");
    }
  }
}
