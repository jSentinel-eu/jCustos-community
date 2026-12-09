/*-
 * #%L
 * Security Crypto — BouncyCastle
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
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
package eu.jsentinel.jcustos.credential.password.bouncycastle;

import static org.junit.jupiter.api.Assertions.assertTrue;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.credential.password.DefaultPasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import java.util.Arrays;
import java.util.function.Supplier;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * SB18 on the wall clock for the migration the framework itself offers:
 * from {@code PasswordHashingServices.defaults()} (PBKDF2) to
 * {@code BouncyCastleHashingServices.modern()} (Argon2id preferred, PBKDF2
 * accepted). Before 00.84.30 an unmigrated PBKDF2 account cost the PBKDF2
 * verification plus an extra Argon2id dummy run - about 1.7 times the
 * unknown-user path. With the verification time floor every outcome takes
 * the floor.
 *
 * <p>Opt-in, because wall-clock ratios depend on the host: run with
 * {@code -Djcustos.timing=true}.</p>
 */
@Tag("timing")
@EnabledIfSystemProperty(named = "jcustos.timing", matches = "true")
@DisplayName("Verification time floor on the wall clock - defaults() to modern() (SB18)")
class ModernMigrationTimingTest {

  private static final int RUNS = 9;

  private static long medianNanos(Supplier<?> outcome) {
    outcome.get(); // warm-up
    long[] samples = new long[RUNS];
    for (int i = 0; i < RUNS; i++) {
      long start = System.nanoTime();
      outcome.get();
      samples[i] = System.nanoTime() - start;
    }
    Arrays.sort(samples);
    return samples[RUNS / 2];
  }

  private static void assertComparable(String label, long outcome, long unknownUser) {
    double ratio = (double) outcome / unknownUser;
    assertTrue(ratio >= 0.85 && ratio <= 1.2,
        label + ": " + outcome / 1_000_000 + " ms vs unknown user " + unknownUser / 1_000_000
            + " ms, ratio " + ratio);
  }

  @Test
  @DisplayName("unmigrated PBKDF2 and migrated Argon2id accounts cost what an unknown user costs")
  void migrationOutcomesAreComparable() {
    String unmigrated = PasswordHashingServices.defaults()
        .hash("hunter2".toCharArray()).encodedHash();
    PasswordHashingService modern = BouncyCastleHashingServices.modern(
        BouncyCastleHashingServices.modernPolicy(), NoLimitKdfExecutionLimiter.INSTANCE,
        NoOpPepperService.INSTANCE);
    String migrated = modern.hash("hunter2".toCharArray()).encodedHash();
    HasLogger.staticLogger().info("SB18 calibrated floor of modern(): {}",
        ((DefaultPasswordHashingService) modern).verificationCostFloor().floor());

    long unknown = medianNanos(() -> modern.verifyAgainstNothing("wrong".toCharArray()));
    long onMigrated = medianNanos(() -> modern.verify("wrong".toCharArray(), migrated));
    long onUnmigrated = medianNanos(() -> modern.verify("wrong".toCharArray(), unmigrated));

    assertComparable("migrated Argon2id account", onMigrated, unknown);
    assertComparable("unmigrated PBKDF2 account", onUnmigrated, unknown);
  }
}
