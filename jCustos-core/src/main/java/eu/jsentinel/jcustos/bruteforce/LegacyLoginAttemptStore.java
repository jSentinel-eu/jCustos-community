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
package eu.jsentinel.jcustos.bruteforce;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * The non-atomic implementation of the four attempt operations of {@link LoginAttemptStore}, for
 * a store that implements only the four older methods ({@code recordFailure},
 * {@code failureCount}, {@code lastFailureAt}, {@code reset}).
 *
 * <p><strong>No reservation, not atomic (SL014, CWE-367, CWE-307).</strong> Before 00.87.00 these
 * were the {@code default} methods of {@link LoginAttemptStore}, so a store that implemented only
 * the older methods inherited them without noticing. Each operation is built from several calls
 * to the older methods, and none of them reserves an attempt:
 * <ul>
 *   <li>{@link #tryBeginAttempt} only evaluates the lockout - concurrent attempts are all admitted
 *       until the first failures have been written, so fifty parallel guesses are all evaluated
 *       against a threshold of five (JS-SEC-123);</li>
 *   <li>{@link #completeSuccess} reads the status and then resets the counter - a lockout set by
 *       another node between the two calls is lifted by a late success (JS-SEC-122);</li>
 *   <li>{@link #completeFailure} forgets a counter outside the window, records the failure and
 *       reads the status - two failures that arrive together after a quiet window may count as
 *       one;</li>
 *   <li>{@link #abandonAttempt} does nothing, because nothing was reserved.</li>
 * </ul>
 * Sequential failures are still counted and locked, as before. The class exists so that such a
 * store keeps working after the operations became abstract - as a visible, deliberate choice:
 * {@link StoreBackedLoginAttemptPolicy} logs {@code bruteforce/store-not-atomic} once for such a
 * store and answers {@code false} from {@link StoreBackedLoginAttemptPolicy#isStoreAtomic()}, and
 * the bootstrap reports {@code bruteforce/store-not-atomic} (a WARNING, an ERROR in
 * {@code STRICT}). A store meant for production implements the four operations itself, each as
 * one atomic step per key, and runs {@code AtomicLoginAttemptStoreContract} from
 * {@code jCustos-persistence-testkit} in its tests.
 *
 * <p>Experimental API: may change in a later 00.x release.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public abstract class LegacyLoginAttemptStore implements LoginAttemptStore {

  /**
   * For subclasses.
   *
   * @since 00.87.00
   */
  protected LegacyLoginAttemptStore() {
  }

  /**
   * Evaluates the lockout from {@link #failureCount} and {@link #lastFailureAt}; reserves nothing.
   *
   * @param key    failure dimension; must not be {@code null}
   * @param now    current instant; must not be {@code null}
   * @param limits the caller's thresholds; must not be {@code null}
   * @return the key's status
   * @since 00.87.00
   */
  @Override
  public AttemptStatus tryBeginAttempt(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    Objects.requireNonNull(now, "now must not be null");
    Objects.requireNonNull(limits, "limits must not be null");
    return lockStatus(key, now, limits);
  }

  /**
   * Forgets a counter whose last failure lies a full window back and that holds no live lockout
   * (ER55, CWE-684), then calls {@link #recordFailure} and evaluates the lockout - three steps,
   * not one.
   *
   * @param key    failure dimension; must not be {@code null}
   * @param now    current instant; must not be {@code null}
   * @param limits the caller's thresholds; must not be {@code null}
   * @return the key's status after the failure
   * @since 00.87.00
   */
  @Override
  public AttemptStatus completeFailure(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    Objects.requireNonNull(now, "now must not be null");
    Objects.requireNonNull(limits, "limits must not be null");
    forgetOutdatedCounter(key, now, limits);
    recordFailure(key, now);
    return lockStatus(key, now, limits);
  }

  /**
   * Evaluates the lockout and, when the key is not locked, calls {@link #reset} - two steps: a
   * lockout set between them is lifted.
   *
   * @param key    failure dimension; must not be {@code null}
   * @param now    current instant; must not be {@code null}
   * @param limits the caller's thresholds; must not be {@code null}
   * @return the key's status; {@link AttemptStatus#blocked()} means the lockout stands
   * @since 00.87.00
   */
  @Override
  public AttemptStatus completeSuccess(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    Objects.requireNonNull(now, "now must not be null");
    Objects.requireNonNull(limits, "limits must not be null");
    AttemptStatus status = lockStatus(key, now, limits);
    if (status.blocked()) {
      return status;
    }
    reset(key);
    return AttemptStatus.open(0);
  }

  /**
   * Does nothing: {@link #tryBeginAttempt} reserves nothing.
   *
   * @param key failure dimension; must not be {@code null}
   * @param now current instant; must not be {@code null}
   * @since 00.87.00
   */
  @Override
  public void abandonAttempt(LoginAttemptKey key, Instant now) {
    Objects.requireNonNull(key, "key must not be null");
    Objects.requireNonNull(now, "now must not be null");
  }

  /**
   * ER55 (CWE-684): resets a counter whose last failure lies a full window back, unless the key
   * is still locked - a lockout longer than the window is never cut short. The boundary is the
   * one of {@link InMemoryLoginAttemptStore}: at {@code lastFailureAt + window} the counter is
   * forgotten.
   */
  private void forgetOutdatedCounter(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    Optional<Instant> last = lastFailureAt(key);
    if (last.isEmpty() || now.isBefore(saturatingPlus(last.get(), limits.window()))) {
      return;
    }
    if (lockStatus(key, now, limits).blocked()) {
      return;
    }
    reset(key);
  }

  private static Instant saturatingPlus(Instant instant, Duration duration) {
    try {
      return instant.plus(duration);
    } catch (DateTimeException | ArithmeticException overflow) {
      return Instant.MAX;
    }
  }

  private AttemptStatus lockStatus(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    int failures = failureCount(key);
    if (failures >= limits.failureThreshold()) {
      Optional<Instant> last = lastFailureAt(key);
      if (last.isPresent()) {
        Instant unlocksAt = saturatingPlus(last.get(), limits.lockout());
        if (now.isBefore(unlocksAt)) {
          return AttemptStatus.blocked(failures, unlocksAt);
        }
      }
    }
    return AttemptStatus.open(failures);
  }
}
