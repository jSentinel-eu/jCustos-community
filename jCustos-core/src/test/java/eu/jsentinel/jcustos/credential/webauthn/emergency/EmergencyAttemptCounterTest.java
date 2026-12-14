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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.abuse.AttemptOutcome;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * S12 (00.86.00; Architecture-WebAuthn 8.2): a few attempts per hour and host, a lockout after
 * wrong PUKs in a row.
 */
@DisplayName("S12 - EmergencyAttemptCounter")
class EmergencyAttemptCounterTest {

  private static final Instant T0 = Instant.parse("2026-12-14T09:00:00Z");
  private static final EmergencyAttemptLimit LIMIT = EmergencyAttemptLimit.DEFAULT;

  private EmergencyAttemptCounter counter = EmergencyAttemptCounter.fresh(TenantId.DEFAULT,
      "host-a", T0);

  private EmergencyAttemptDecision admit(Instant at) {
    EmergencyAttemptCounter.Step step = counter.admit(at, LIMIT);
    counter = step.counter();
    return step.decision();
  }

  @Test
  @DisplayName("the defaults: three attempts per hour, 24 hours lockout after five failures")
  void defaults() {
    assertEquals(3, LIMIT.maxAttemptsPerWindow());
    assertEquals(Duration.ofHours(1), LIMIT.window());
    assertEquals(5, LIMIT.maxConsecutiveFailures());
    assertEquals(Duration.ofHours(24), LIMIT.lockout());
  }

  @Test
  @DisplayName("three attempts in the hour are admitted, the fourth waits for the next window")
  void window() {
    assertEquals(new EmergencyAttemptDecision.Admitted(2), admit(T0));
    assertEquals(new EmergencyAttemptDecision.Admitted(1), admit(T0.plusSeconds(60)));
    assertEquals(new EmergencyAttemptDecision.Admitted(0), admit(T0.plusSeconds(120)));
    assertEquals(new EmergencyAttemptDecision.RateLimited(T0.plus(Duration.ofHours(1))),
        admit(T0.plusSeconds(180)));
    assertEquals(new EmergencyAttemptDecision.Admitted(2), admit(T0.plus(Duration.ofHours(1))));
  }

  @Test
  @DisplayName("five wrong PUKs in a row lock the host out for 24 hours")
  void lockout() {
    Instant at = T0;
    for (int i = 0; i < 5; i++) {
      assertInstanceOf(EmergencyAttemptDecision.Admitted.class, admit(at));
      counter = counter.after(AttemptOutcome.FAILURE, at, LIMIT);
      at = at.plus(Duration.ofMinutes(30));
    }
    Instant failedAt = at.minus(Duration.ofMinutes(30));
    assertEquals(Optional.of(failedAt.plus(Duration.ofHours(24))), counter.lockedUntil());
    assertEquals(new EmergencyAttemptDecision.LockedOut(failedAt.plus(Duration.ofHours(24))),
        admit(failedAt.plus(Duration.ofHours(23))));
    assertInstanceOf(EmergencyAttemptDecision.Admitted.class,
        admit(failedAt.plus(Duration.ofHours(24))));
    assertEquals(0, counter.consecutiveFailures(), "the lockout ended with its run of failures");
  }

  @Test
  @DisplayName("a correct PUK resets the run of failures")
  void successResets() {
    admit(T0);
    counter = counter.after(AttemptOutcome.FAILURE, T0, LIMIT);
    admit(T0);
    counter = counter.after(AttemptOutcome.FAILURE, T0, LIMIT);
    assertEquals(2, counter.consecutiveFailures());
    admit(T0);
    counter = counter.after(AttemptOutcome.SUCCESS, T0, LIMIT);
    assertEquals(0, counter.consecutiveFailures());
  }

  @Test
  @DisplayName("a clock set back keeps the window instead of opening a new one")
  void clockSetBack() {
    admit(T0);
    admit(T0);
    admit(T0);
    assertInstanceOf(EmergencyAttemptDecision.RateLimited.class,
        admit(T0.minus(Duration.ofDays(1))));
  }

  @Test
  @DisplayName("host names are checked; limits must be positive")
  void validation() {
    assertThrows(IllegalArgumentException.class,
        () -> EmergencyAttemptCounter.fresh(TenantId.DEFAULT, " ", T0));
    assertThrows(IllegalArgumentException.class,
        () -> EmergencyAttemptCounter.fresh(TenantId.DEFAULT, "a\nb", T0));
    assertThrows(IllegalArgumentException.class,
        () -> EmergencyAttemptCounter.fresh(TenantId.DEFAULT, "h".repeat(254), T0));
    assertThrows(IllegalArgumentException.class,
        () -> new EmergencyAttemptLimit(0, Duration.ofHours(1), 1, Duration.ofHours(1)));
    assertThrows(IllegalArgumentException.class,
        () -> new EmergencyAttemptLimit(1, Duration.ZERO, 1, Duration.ofHours(1)));
    assertThrows(IllegalArgumentException.class,
        () -> new EmergencyAttemptLimit(1, Duration.ofHours(1), 0, Duration.ofHours(1)));
    assertThrows(IllegalArgumentException.class,
        () -> new EmergencyAttemptLimit(1, Duration.ofHours(1), 1, Duration.ofHours(-1)));
  }
}
