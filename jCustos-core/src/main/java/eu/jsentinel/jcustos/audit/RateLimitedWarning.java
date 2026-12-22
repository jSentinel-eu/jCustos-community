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
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongConsumer;
import java.util.function.LongSupplier;

import static java.util.Objects.requireNonNull;

/**
 * Counts the occurrences of one failure and lets a warning about it through at most once per
 * interval (ER33, CWE-779). Shared by {@link SafeAuditPublisher}, the {@code markUsed} warning of
 * the API-key authentication and the listener warning of the logout service, so that a
 * permanently broken dependency - or a caller who triggers it on purpose - cannot flood the log.
 *
 * <p>The first occurrence is always reported; after that, the next occurrence once the interval
 * has passed. Every warning carries the number of occurrences so far, so nothing that was
 * suppressed is lost from the count.</p>
 *
 * <p>Thread-safe: of several threads that fail at the same instant exactly one reports.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class RateLimitedWarning {

  private final long intervalNanos;
  private final LongSupplier nanoTime;
  private final AtomicLong occurrences = new AtomicLong();
  /** {@link #nanoTime} reading from which the next warning may pass; 0 before the first. */
  private final AtomicLong nextWarningAt = new AtomicLong();
  private final AtomicLong warningsLogged = new AtomicLong();

  /**
   * Builds a limiter on {@link System#nanoTime()}.
   *
   * @param interval minimum time between two warnings; must be positive
   */
  public RateLimitedWarning(Duration interval) {
    this(interval, System::nanoTime);
  }

  /**
   * Builds a limiter on the given monotonic time source.
   *
   * @param interval minimum time between two warnings; must be positive
   * @param nanoTime monotonic time source in nanoseconds, {@link System#nanoTime()} in
   *                 production; must not be {@code null}
   */
  public RateLimitedWarning(Duration interval, LongSupplier nanoTime) {
    requireNonNull(interval, "interval must not be null");
    if (interval.isNegative() || interval.isZero()) {
      throw new IllegalArgumentException("interval must be positive");
    }
    this.intervalNanos = interval.toNanos();
    this.nanoTime = requireNonNull(nanoTime, "nanoTime must not be null");
  }

  /**
   * Records one occurrence and, if a warning is due, hands the number of occurrences so far to
   * {@code warning}.
   *
   * @param warning writes the warning; called at most once per interval, never {@code null}
   * @return {@code true} if {@code warning} was called
   */
  public boolean occurred(LongConsumer warning) {
    requireNonNull(warning, "warning must not be null");
    long count = occurrences.incrementAndGet();
    long now = nanoTime.getAsLong();
    long due = nextWarningAt.get();
    boolean first = due == 0L;
    if ((first || now - due >= 0L) && nextWarningAt.compareAndSet(due, now + intervalNanos)) {
      warningsLogged.incrementAndGet();
      warning.accept(count);
      return true;
    }
    return false;
  }

  /** @return occurrences recorded since this limiter was built */
  public long occurrences() {
    return occurrences.get();
  }

  /** @return warnings let through since this limiter was built */
  public long warningsLogged() {
    return warningsLogged.get();
  }
}
