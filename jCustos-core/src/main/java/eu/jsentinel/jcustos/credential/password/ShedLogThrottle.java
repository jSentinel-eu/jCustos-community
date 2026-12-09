/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.password;

import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

/**
 * Lets at most one log line per {@link #INTERVAL} through for the
 * verifications the KDF limiter shed (SB19, CWE-779): a flood that keeps the
 * permits busy must not fill the log at its own pace. The line that passes
 * reports how many sheds were suppressed since the previous line.
 *
 * <p>Lock-free and thread-safe. A shed counted while another thread opens the
 * next interval may be reported one line late; none is lost while the
 * throttle lives.</p>
 */
final class ShedLogThrottle {

  /** At most one line per second. */
  static final Duration INTERVAL = Duration.ofSeconds(1);

  /** Returned by {@link #tryAcquire()} when the line is to be suppressed. */
  static final long SUPPRESSED = -1L;

  private static final long INTERVAL_NANOS = INTERVAL.toNanos();

  private final LongSupplier nanoClock;
  private final AtomicLong nextAllowed;
  private final AtomicLong suppressed = new AtomicLong();

  ShedLogThrottle() {
    this(System::nanoTime);
  }

  /** @param nanoClock monotonic nanosecond clock, {@link System#nanoTime()} outside tests */
  ShedLogThrottle(LongSupplier nanoClock) {
    this.nanoClock = Objects.requireNonNull(nanoClock, "nanoClock");
    this.nextAllowed = new AtomicLong(nanoClock.getAsLong());
  }

  /**
   * Decides whether the current shed is logged.
   *
   * @return {@link #SUPPRESSED} when the line is suppressed; otherwise the
   *         number of sheds suppressed since the previous line (zero or more)
   */
  long tryAcquire() {
    long now = nanoClock.getAsLong();
    long next = nextAllowed.get();
    if (now - next >= 0 && nextAllowed.compareAndSet(next, now + INTERVAL_NANOS)) {
      return suppressed.getAndSet(0);
    }
    suppressed.incrementAndGet();
    return SUPPRESSED;
  }
}
