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

import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2Defaults;
import eu.jsentinel.jcustos.credential.password.pepper.InMemoryPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import java.time.Duration;
import java.util.concurrent.locks.LockSupport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC006 on the wall clock (CWE-208): with a pepper source whose round trip exceeds the margin of
 * the floor - 60 ms here, a network HSM or KMS - the calibrated floor covers the round trip, a
 * wrong password for an existing account takes as long as an unknown user, and no verification
 * overruns the floor. Until 00.86.00 the floor was measured without the pepper and only the
 * existing account paid the round trip, about 60 ms more.
 *
 * <p>Opt-in, because wall-clock ratios depend on the host: run with
 * {@code -Djcustos.timing=true}.</p>
 */
@Tag("timing")
@EnabledIfSystemProperty(named = "jcustos.timing", matches = "true")
@DisplayName("SC006 - the floor covers the round trip of the pepper source (wall clock)")
class PepperRoundTripTimingTest {

  private static final Duration ROUND_TRIP = Duration.ofMillis(60);

  @Test
  @DisplayName("floor raised by the round trip; known and unknown account alike; no overrun")
  void floorIncludesThePepperRoundTrip() {
    OutagePepperService pepper = new OutagePepperService(InMemoryPepperService
        .withActiveKey("pepper-2026", PepperOutageAccountOracleTest.key()))
        .roundTrip(() -> LockSupport.parkNanos(ROUND_TRIP.toNanos()));
    DefaultPasswordHashingService peppered = (DefaultPasswordHashingService)
        PasswordHashingServices.defaults(Pbkdf2Defaults.referencePolicy(),
            NoLimitKdfExecutionLimiter.INSTANCE, pepper);
    DefaultPasswordHashingService plain = (DefaultPasswordHashingService)
        PasswordHashingServices.defaults(Pbkdf2Defaults.referencePolicy(),
            NoLimitKdfExecutionLimiter.INSTANCE, NoOpPepperService.INSTANCE);
    Duration raise = peppered.verificationCostFloor().floor()
        .minus(plain.verificationCostFloor().floor());
    assertTrue(raise.compareTo(ROUND_TRIP) >= 0, "floor raised by only " + raise);

    String hash = peppered.hash("hunter2".toCharArray()).encodedHash();
    long known = VerificationFloorTimingTest.medianNanos(
        () -> peppered.verify("wrong".toCharArray(), hash));
    long unknown = VerificationFloorTimingTest.medianNanos(
        () -> peppered.verifyAgainstNothing("wrong".toCharArray()));
    long floorNanos = peppered.verificationCostFloor().floor().toNanos();
    assertTrue(Math.abs(known - unknown) < floorNanos / 10,
        "known " + known / 1_000_000 + " ms vs unknown " + unknown / 1_000_000 + " ms, floor "
            + floorNanos / 1_000_000 + " ms");
    assertEquals(0, peppered.verificationCostFloor().overruns());
  }
}
