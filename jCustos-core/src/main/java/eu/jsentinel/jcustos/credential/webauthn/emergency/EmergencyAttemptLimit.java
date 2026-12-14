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

import java.time.Duration;
import java.util.Objects;

/**
 * How often the emergency access may be tried on a host (Architecture-WebAuthn 8.2 of
 * 00.86.00: "at most a few attempts per hour and host, a lockout after failed attempts").
 *
 * <p>Every attempt that gets as far as the PUK check counts towards the window, a successful
 * one included; a PUK whose check symbol does not fit is refused before and does not count.
 * {@link #maxConsecutiveFailures} wrong PUKs in a row lock the host out for {@link #lockout};
 * a correct PUK resets the run of failures.</p>
 *
 * @param maxAttemptsPerWindow attempts admitted per window and host; at least 1
 * @param window               length of the window; positive
 * @param maxConsecutiveFailures wrong PUKs in a row that start the lockout; at least 1
 * @param lockout              length of the lockout; positive
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EmergencyAttemptLimit(int maxAttemptsPerWindow, Duration window,
                                    int maxConsecutiveFailures, Duration lockout) {

  /** Three attempts per hour, a lockout of 24 hours after five wrong PUKs in a row. */
  public static final EmergencyAttemptLimit DEFAULT =
      new EmergencyAttemptLimit(3, Duration.ofHours(1), 5, Duration.ofHours(24));

  /** Validates the components. */
  public EmergencyAttemptLimit {
    if (maxAttemptsPerWindow < 1) {
      throw new IllegalArgumentException("maxAttemptsPerWindow must be at least 1, was "
          + maxAttemptsPerWindow);
    }
    requirePositive(window, "window");
    if (maxConsecutiveFailures < 1) {
      throw new IllegalArgumentException("maxConsecutiveFailures must be at least 1, was "
          + maxConsecutiveFailures);
    }
    requirePositive(lockout, "lockout");
  }

  private static void requirePositive(Duration duration, String name) {
    Objects.requireNonNull(duration, name + " must not be null");
    if (duration.isNegative() || duration.isZero()) {
      throw new IllegalArgumentException(name + " must be positive, was " + duration);
    }
  }
}
