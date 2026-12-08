package eu.jsentinel.jcustos.credential.password;

import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2Defaults;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Supplier;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * SB18 on the wall clock, with production PBKDF2 parameters: a stored hash
 * on older, cheaper parameters (210 000 instead of 600 000 iterations) must
 * not answer a wrong password faster than an unknown user does. Before
 * 00.84.30 it answered in about a third of the time.
 *
 * <p>Opt-in, because wall-clock ratios depend on the host: run with
 * {@code -Djcustos.timing=true}.</p>
 */
@Tag("timing")
@EnabledIfSystemProperty(named = "jcustos.timing", matches = "true")
@DisplayName("Verification time floor on the wall clock - parameter case (SB18)")
class VerificationFloorTimingTest {

  private static final int RUNS = 9;

  private static PasswordHashPolicy policyWithIterations(int iterations) {
    Map<String, String> defaults = new LinkedHashMap<>(Pbkdf2Defaults.defaultParameters());
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, Integer.toString(iterations));
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.minimumParameters())
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.maximumParameters())
        .build();
  }

  static long medianNanos(Supplier<?> outcome) {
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

  static void assertComparable(String label, long outcome, long unknownUser) {
    double ratio = (double) outcome / unknownUser;
    assertTrue(ratio >= 0.85 && ratio <= 1.2,
        label + ": " + outcome / 1_000_000 + " ms vs unknown user " + unknownUser / 1_000_000
            + " ms, ratio " + ratio);
  }

  @Test
  @DisplayName("an account on older PBKDF2 parameters costs what an unknown user costs")
  void olderParametersAreNotFaster() {
    PasswordHashingService service = PasswordHashingServices.defaults(
        Pbkdf2Defaults.referencePolicy(), NoLimitKdfExecutionLimiter.INSTANCE,
        NoOpPepperService.INSTANCE);
    String current = service.hash("hunter2".toCharArray()).encodedHash();
    String old = PasswordHashingServices.defaults(
            policyWithIterations(Pbkdf2Defaults.MIN_ITERATIONS),
            NoLimitKdfExecutionLimiter.INSTANCE)
        .hash("hunter2".toCharArray()).encodedHash();

    long unknown = medianNanos(() -> service.verifyAgainstNothing("wrong".toCharArray()));
    long onCurrent = medianNanos(() -> service.verify("wrong".toCharArray(), current));
    long onOld = medianNanos(() -> service.verify("wrong".toCharArray(), old));

    assertComparable("current parameters", onCurrent, unknown);
    assertComparable("older parameters", onOld, unknown);
  }
}
