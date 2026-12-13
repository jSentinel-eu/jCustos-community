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
package eu.jsentinel.jcustos.authentication.totp;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Duration;
import java.util.Objects;

/**
 * The fixed parameters of a TOTP credential and of its verification (RFC 6238).
 *
 * <p>The reference time {@code T0} is always the Unix epoch, as in RFC 6238 and in every common
 * authenticator app. The constructor refuses anything outside the bounds below; in particular a
 * tolerance window of more than {@value #MAX_WINDOW} step is never accepted, because every
 * further step widens the time in which an intercepted code stays usable.</p>
 *
 * <p>The time step is fixed at 30 seconds. A longer step would widen the tolerance in the same
 * way as a larger window (with 60-second steps a window of one step accepts a code for about
 * three minutes instead of the &plusmn;30 seconds the design allows), and common authenticator
 * apps silently ignore any other period, so such a credential would fail without an error. The
 * component stays in the record so that a stored credential carries its period explicitly.</p>
 *
 * @param algorithm the HMAC function; non-null
 * @param digits    the length of a code: {@value #DEFAULT_DIGITS} or {@value #MAX_DIGITS}
 * @param period    the time step: always {@link #DEFAULT_PERIOD} (30 seconds); non-null
 * @param window    how many steps before and after the current one are accepted: 0 or
 *                  {@value #MAX_WINDOW}
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TotpParameters(TotpAlgorithm algorithm, int digits, Duration period, int window) {

  /** The default and shortest code length. */
  public static final int DEFAULT_DIGITS = 6;

  /** The longest code length. */
  public static final int MAX_DIGITS = 8;

  /** The largest tolerance window: one step before and one after the current step. */
  public static final int MAX_WINDOW = 1;

  /**
   * The time step, as recommended by RFC 6238, section 5.2, and the only one accepted: with the
   * window of at most one step it bounds the tolerance to &plusmn;30 seconds.
   */
  public static final Duration DEFAULT_PERIOD = Duration.ofSeconds(30);

  /**
   * The defaults: SHA-1, {@value #DEFAULT_DIGITS} digits, 30-second steps and a window of one
   * step - the settings every common authenticator app understands.
   */
  public static final TotpParameters DEFAULT =
      new TotpParameters(TotpAlgorithm.SHA1, DEFAULT_DIGITS, DEFAULT_PERIOD, MAX_WINDOW);

  /**
   * Validates the components.
   *
   * @param algorithm the HMAC function
   * @param digits    the code length
   * @param period    the time step
   * @param window    the tolerance window in steps
   */
  public TotpParameters {
    Objects.requireNonNull(algorithm, "algorithm");
    Objects.requireNonNull(period, "period");
    if (digits != DEFAULT_DIGITS && digits != MAX_DIGITS) {
      throw new IllegalArgumentException(
          "digits must be " + DEFAULT_DIGITS + " or " + MAX_DIGITS + ", was " + digits);
    }
    if (!period.equals(DEFAULT_PERIOD)) {
      throw new IllegalArgumentException(
          "period must be " + DEFAULT_PERIOD.toSeconds() + " seconds, was " + period);
    }
    if (window < 0 || window > MAX_WINDOW) {
      throw new IllegalArgumentException(
          "window must be between 0 and " + MAX_WINDOW + " steps, was " + window);
    }
  }

  /** @return the time step in seconds */
  public long periodSeconds() {
    return period.toSeconds();
  }

  /**
   * @param newAlgorithm the HMAC function
   * @return a copy with the given algorithm
   */
  public TotpParameters withAlgorithm(TotpAlgorithm newAlgorithm) {
    return new TotpParameters(newAlgorithm, digits, period, window);
  }

  /**
   * @param newDigits the code length
   * @return a copy with the given code length
   */
  public TotpParameters withDigits(int newDigits) {
    return new TotpParameters(algorithm, newDigits, period, window);
  }

  /**
   * @param newWindow the tolerance window in steps
   * @return a copy with the given window
   */
  public TotpParameters withWindow(int newWindow) {
    return new TotpParameters(algorithm, digits, period, newWindow);
  }
}
