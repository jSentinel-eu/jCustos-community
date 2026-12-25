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
package eu.jsentinel.jcustos.test.oidc;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import static java.util.Objects.requireNonNull;

/**
 * A controllable clock for deterministic OIDC tests (V00.79) — a
 * {@code Supplier<Instant>} whose value only changes when the test advances it.
 * The jCustos time-dependent components (validators, pollers, caches) all take a
 * {@code Supplier<Instant>}, so {@code MockClock} drops in directly.
 * <p>
 * Thread-safe (ER49): {@link #advance(Duration)} is atomic, so concurrent
 * advances from several threads add up and none is lost, and it returns
 * the instant its own advance produced.
 */
public final class MockClock implements Supplier<Instant> {

  private final AtomicReference<Instant> now;

  public MockClock(Instant start) {
    this.now = new AtomicReference<>(requireNonNull(start, "start"));
  }

  /** A clock fixed at {@code 2026-06-27T12:00:00Z}. */
  public static MockClock fixed() {
    return new MockClock(Instant.parse("2026-06-27T12:00:00Z"));
  }

  @Override
  public Instant get() {
    return now.get();
  }

  /**
   * Advances the clock by {@code duration} and returns the new instant.
   * The advance is atomic: concurrent calls never lose an advance, and each
   * call returns the instant its own advance produced.
   */
  public Instant advance(Duration duration) {
    requireNonNull(duration, "duration");
    return now.updateAndGet(current -> current.plus(duration));
  }

  /** Sets the clock to an absolute instant. */
  public void set(Instant instant) {
    now.set(requireNonNull(instant, "instant"));
  }
}
