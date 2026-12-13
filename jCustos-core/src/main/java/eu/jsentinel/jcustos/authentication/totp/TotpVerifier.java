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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import javax.crypto.Mac;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;

/**
 * Checks a presented TOTP code (RFC 6238) against the tolerance window and refuses replays.
 *
 * <ul>
 *   <li><b>Window:</b> the code of every step from {@code current - window} to
 *       {@code current + window} is computed, with {@link TotpParameters#window()} at most
 *       {@value TotpParameters#MAX_WINDOW}. A code two or more steps away is a
 *       {@link TotpRejection.Mismatch}.</li>
 *   <li><b>Constant time:</b> every window position is computed and compared with
 *       {@link MessageDigest#isEqual(byte[], byte[])}; the loop never ends early, so the time of
 *       a check does not tell which position matched, or whether one did.</li>
 *   <li><b>Replay:</b> the caller passes the account's last accepted step. A code is accepted
 *       only if its step is <em>greater</em> than that; the same code a second time and an older
 *       code of the window after a newer one are a {@link TotpRejection.Replay}. If a code matches
 *       several positions, the newest step that is still fresh wins.</li>
 * </ul>
 *
 * <p>The verifier holds no state. Storing {@link TotpMatch#step()} as the new last accepted step
 * with a compare-and-set on the credential record is the caller's part (T2/T3): only when the
 * compare-and-set succeeds is the code accepted, so of two concurrent checks of the same code
 * exactly one wins.</p>
 *
 * <p>The presented value is read strictly: exactly {@link TotpParameters#digits()} ASCII digits.
 * Removing spaces that a user typed for readability is the input layer's job.</p>
 *
 * <p>Immutable and thread-safe. The secret is not retained; the caller overwrites it after the
 * check (see {@link TotpGenerator}).</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class TotpVerifier {

  /** The last accepted step of an account that has never had a code accepted. */
  public static final long NO_ACCEPTED_STEP = -1L;

  private final TotpGenerator generator;
  private final Clock clock;

  /**
   * A verifier for the given parameters.
   *
   * @param parameters algorithm, digits, period and window; non-null
   * @param clock      the time source; non-null
   */
  public TotpVerifier(TotpParameters parameters, Clock clock) {
    this.generator = new TotpGenerator(Objects.requireNonNull(parameters, "parameters"));
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  /** @return the parameters of this verifier */
  public TotpParameters parameters() {
    return generator.parameters();
  }

  /**
   * Checks a code at the clock's current instant.
   *
   * @param secret           the shared secret; at least {@value TotpGenerator#MIN_SECRET_LENGTH}
   *                         bytes, not retained
   * @param presented        the code the user entered; non-null
   * @param lastAcceptedStep the account's last accepted step, or {@link #NO_ACCEPTED_STEP}
   * @return the matched step, or why the code was refused
   */
  public Result<TotpMatch, TotpRejection> verify(byte[] secret, CharSequence presented,
                                                 long lastAcceptedStep) {
    return verifyAt(secret, presented, lastAcceptedStep, clock.instant());
  }

  /**
   * Checks a code at a given instant.
   *
   * @param secret           the shared secret; at least {@value TotpGenerator#MIN_SECRET_LENGTH}
   *                         bytes, not retained
   * @param presented        the code the user entered; non-null
   * @param lastAcceptedStep the account's last accepted step, or {@link #NO_ACCEPTED_STEP}
   * @param now              the instant of the check; not before the Unix epoch
   * @return the matched step, or why the code was refused
   */
  public Result<TotpMatch, TotpRejection> verifyAt(byte[] secret, CharSequence presented,
                                                   long lastAcceptedStep, Instant now) {
    Objects.requireNonNull(presented, "presented");
    if (lastAcceptedStep < NO_ACCEPTED_STEP) {
      throw new IllegalArgumentException(
          "lastAcceptedStep must be " + NO_ACCEPTED_STEP + " or greater, was " + lastAcceptedStep);
    }
    long current = generator.stepAt(now);
    Mac mac = generator.newMac(secret);
    if (!isWellFormed(presented, generator.parameters().digits())) {
      return Result.failure(new TotpRejection.Malformed());
    }
    byte[] candidate = asciiBytes(presented);
    int window = generator.parameters().window();
    long fresh = NO_ACCEPTED_STEP;
    long replayed = NO_ACCEPTED_STEP;
    try {
      for (long step = current - window; step <= current + window; step++) {
        if (step < 0) {
          continue; // only in the first step after the epoch: there is no earlier step
        }
        byte[] expected = generator.digitsFor(mac, step);
        boolean equal = MessageDigest.isEqual(expected, candidate);
        Arrays.fill(expected, (byte) 0);
        boolean isFresh = step > lastAcceptedStep;
        fresh = equal && isFresh ? step : fresh;
        replayed = equal && !isFresh ? step : replayed;
      }
    } finally {
      Arrays.fill(candidate, (byte) 0);
    }
    if (fresh != NO_ACCEPTED_STEP) {
      return Result.success(new TotpMatch(fresh, (int) (fresh - current)));
    }
    if (replayed != NO_ACCEPTED_STEP) {
      return Result.failure(new TotpRejection.Replay(replayed));
    }
    return Result.failure(new TotpRejection.Mismatch());
  }

  /** @return whether {@code presented} consists of exactly {@code digits} ASCII digits */
  private static boolean isWellFormed(CharSequence presented, int digits) {
    if (presented.length() != digits) {
      return false;
    }
    for (int i = 0; i < digits; i++) {
      char c = presented.charAt(i);
      if (c < '0' || c > '9') {
        return false;
      }
    }
    return true;
  }

  /** @return the ASCII bytes of a well-formed code; the caller overwrites them after use */
  private static byte[] asciiBytes(CharSequence presented) {
    byte[] out = new byte[presented.length()];
    for (int i = 0; i < out.length; i++) {
      out[i] = (byte) presented.charAt(i);
    }
    return out;
  }
}
