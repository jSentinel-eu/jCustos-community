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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER33 (CWE-779): the limiter shared by the audit sink, API-key {@code markUsed} and logout
 * listener warnings reports the first occurrence, suppresses the rest of the interval, reports
 * again once it has passed and keeps counting throughout. Driven by a controllable time source.
 */
class RateLimitedWarningTest {

  private static final Duration INTERVAL = Duration.ofMinutes(1);

  @Test
  @DisplayName("first occurrence reported, the rest of the interval suppressed, the next one after it reported")
  void reportsOncePerInterval() {
    AtomicLong nanos = new AtomicLong(5_000L);
    RateLimitedWarning limiter = new RateLimitedWarning(INTERVAL, nanos::get);
    List<Long> reported = new ArrayList<>();

    assertTrue(limiter.occurred(reported::add));
    nanos.addAndGet(INTERVAL.toNanos() / 2);
    assertFalse(limiter.occurred(reported::add));
    nanos.addAndGet(INTERVAL.toNanos() / 2 - 1);
    assertFalse(limiter.occurred(reported::add), "one nanosecond short of the interval");
    nanos.addAndGet(1);
    assertTrue(limiter.occurred(reported::add), "the interval has passed");
    assertFalse(limiter.occurred(reported::add), "a new interval has started");

    assertEquals(List.of(1L, 4L), reported, "each warning carries the count so far");
    assertEquals(5, limiter.occurrences());
    assertEquals(2, limiter.warningsLogged());
  }

  @Test
  @DisplayName("a long silence is followed by exactly one warning")
  void longGapReportsOnce() {
    AtomicLong nanos = new AtomicLong(-10L);
    RateLimitedWarning limiter = new RateLimitedWarning(INTERVAL, nanos::get);
    List<Long> reported = new ArrayList<>();

    limiter.occurred(reported::add);
    nanos.addAndGet(INTERVAL.toNanos() * 10);
    limiter.occurred(reported::add);
    limiter.occurred(reported::add);

    assertEquals(List.of(1L, 2L), reported);
  }

  @Test
  @DisplayName("invalid arguments are rejected")
  void rejectsInvalidArguments() {
    assertThrows(NullPointerException.class, () -> new RateLimitedWarning(null));
    assertThrows(IllegalArgumentException.class, () -> new RateLimitedWarning(Duration.ZERO));
    assertThrows(IllegalArgumentException.class, () -> new RateLimitedWarning(Duration.ofSeconds(-1)));
    assertThrows(NullPointerException.class, () -> new RateLimitedWarning(INTERVAL, null));
    assertThrows(NullPointerException.class, () -> new RateLimitedWarning(INTERVAL).occurred(null));
  }
}
