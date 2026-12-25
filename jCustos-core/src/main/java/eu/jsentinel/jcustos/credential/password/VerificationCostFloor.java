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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.pepper.PepperReference;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProviderRegistry;

import java.time.Duration;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.LockSupport;
import java.util.function.LongSupplier;

/**
 * The minimum wall-clock time every evaluated password verification takes
 * (SB18, CWE-208, CWE-203, since 00.84.30).
 *
 * <p>The dummy path of {@link DefaultPasswordHashingService} hides whether an
 * account exists only while a wrong password costs the same for every account.
 * It does not when the stored hashes are mixed: during a lazy migration an
 * account still on the legacy algorithm or provider, or on parameters below
 * the policy's current defaults, verifies at a different cost than the dummy
 * KDF, which runs the preferred algorithm under the default parameters. The
 * floor closes that gap: every outcome of an evaluated verification &mdash;
 * verified, mismatch, malformed or invalid envelope, missing provider, unknown
 * pepper key and the unknown-user dummy path &mdash; returns no earlier than
 * {@link #floor()} after its KDF permit was granted. A verification that the
 * KDF limiter shed is not padded, because shedding does not depend on the
 * account.</p>
 *
 * <p><strong>Sizing.</strong> {@link #calibrate(PasswordHashProviderRegistry,
 * PasswordHashPolicy, PasswordHashCodec)} measures one verification of every
 * registered provider whose algorithm the policy accepts, under the policy's
 * default parameters for that algorithm (median of three runs), and sets the
 * floor to the slowest of them plus ten per cent. That covers every hash the
 * policy can verify at no more than its default cost &mdash; another
 * algorithm, another provider, older and weaker parameters. A stored hash
 * whose parameters exceed the defaults (after the defaults were lowered)
 * overruns the floor; each overrun is counted and reported, at most once per
 * {@link #WARNING_INTERVAL}, as {@code credential/verification-floor-exceeded}
 * without any reference to the account, so that operators can raise the floor
 * with {@link #of(Duration)}.</p>
 *
 * <p><strong>Pepper round trip (SC006, CWE-208, since 00.87.00).</strong> A
 * verification of a peppered hash also waits for the pepper source to compute
 * the HMAC tag &mdash; on a PKCS#11 token, an HSM or a KMS a round trip that
 * can exceed the ten per cent margin. The calibration variants that take a
 * {@link PepperReference} hash and verify with it, so the floor covers the KDF
 * plus the round trip; {@link DefaultPasswordHashingService} passes the
 * reference of the active pepper key. When the source cannot compute the tag
 * at calibration time (a token not reachable at start-up), the provider is
 * measured without a pepper and {@code credential/verification-floor-pepper-uncalibrated}
 * is logged at WARN, instead of skipping the provider. Calibrating with a
 * pepper asks the source for {@code 1 + }{@value #CALIBRATION_RUNS} tags per
 * provider.</p>
 *
 * <p><strong>Waiting.</strong> The wait happens after the KDF permit has been
 * returned, so a waiting thread holds no limiter capacity. It parks the calling
 * thread; on virtual threads that is cheap, on a bounded pool of platform
 * threads the pool must allow for logins that wait up to the floor. An
 * interrupt does not end the wait early (that would reopen the timing
 * channel); the interrupt status is restored afterwards.</p>
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public final class VerificationCostFloor {

  /**
   * Minimum interval between two {@code credential/verification-floor-exceeded}
   * warnings.
   */
  public static final Duration WARNING_INTERVAL = Duration.ofMinutes(1);

  /** Number of timed verifications per provider during calibration. */
  public static final int CALIBRATION_RUNS = 3;

  private static final char[] CALIBRATION_PASSWORD =
      "00.84.30-verification-floor-calibration".toCharArray();

  private final Duration floor;
  private final long floorNanos;
  private final LongSupplier nanoTime;
  private final Pacer pacer;
  private final AtomicLong overruns = new AtomicLong();
  private final AtomicLong nextWarningNanos;

  private VerificationCostFloor(Duration floor, LongSupplier nanoTime, Pacer pacer) {
    Objects.requireNonNull(floor, "floor");
    if (floor.isNegative()) {
      throw new IllegalArgumentException("floor must not be negative");
    }
    this.floor = floor;
    this.floorNanos = saturatedNanos(floor);
    this.nanoTime = Objects.requireNonNull(nanoTime, "nanoTime");
    this.pacer = Objects.requireNonNull(pacer, "pacer");
    this.nextWarningNanos = new AtomicLong(nanoTime.getAsLong());
  }

  /**
   * A floor of the given length on the system clock, waiting by parking the
   * calling thread. Replaces the calibration; {@link Duration#ZERO} switches
   * the padding off and with it the protection described above.
   *
   * @param floor minimum duration of an evaluated verification; not negative
   * @return the floor
   */
  public static VerificationCostFloor of(Duration floor) {
    return of(floor, System::nanoTime, Pacer.parking(System::nanoTime));
  }

  /**
   * A floor on a caller-supplied clock and pacer &mdash; for tests that must
   * not depend on the wall clock.
   *
   * @param floor    minimum duration of an evaluated verification; not negative
   * @param nanoTime monotonic clock in nanoseconds, like {@link System#nanoTime()}
   * @param pacer    blocks until a deadline on that clock
   * @return the floor
   */
  public static VerificationCostFloor of(Duration floor, LongSupplier nanoTime, Pacer pacer) {
    return new VerificationCostFloor(floor, nanoTime, pacer);
  }

  /**
   * Measures the floor on the system clock; see the class documentation.
   *
   * @param registry the providers of the pipeline
   * @param policy   the active policy
   * @param codec    the codec of the pipeline
   * @return the calibrated floor
   */
  public static VerificationCostFloor calibrate(
      PasswordHashProviderRegistry registry, PasswordHashPolicy policy, PasswordHashCodec codec) {
    return calibrate(registry, policy, codec, Optional.empty());
  }

  /**
   * Measures the floor on the system clock with the given pepper, so the floor
   * includes the round trip of the pepper source (SC006); see the class
   * documentation.
   *
   * @param registry the providers of the pipeline
   * @param policy   the active policy
   * @param codec    the codec of the pipeline
   * @param pepper   the reference of the active pepper key; empty without a pepper
   * @return the calibrated floor
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static VerificationCostFloor calibrate(
      PasswordHashProviderRegistry registry, PasswordHashPolicy policy, PasswordHashCodec codec,
      Optional<PepperReference> pepper) {
    return calibrate(registry, policy, codec, pepper, System::nanoTime,
        Pacer.parking(System::nanoTime));
  }

  /**
   * Measures the floor on a caller-supplied clock: for every registered
   * provider whose algorithm the policy accepts and names default parameters
   * for, hashes a fixed calibration password under the policy and times
   * {@value #CALIBRATION_RUNS} verifications of it. The floor is the largest
   * median plus ten per cent. A provider that cannot hash under the policy
   * (a verify-only legacy provider, for instance) is skipped with a warning.
   *
   * @param registry the providers of the pipeline
   * @param policy   the active policy
   * @param codec    the codec of the pipeline
   * @param nanoTime monotonic clock in nanoseconds
   * @param pacer    blocks until a deadline on that clock
   * @return the calibrated floor; {@link Duration#ZERO} only when no provider
   *         could be measured, which is reported as a warning
   */
  public static VerificationCostFloor calibrate(
      PasswordHashProviderRegistry registry, PasswordHashPolicy policy, PasswordHashCodec codec,
      LongSupplier nanoTime, Pacer pacer) {
    return calibrate(registry, policy, codec, Optional.empty(), nanoTime, pacer);
  }

  /**
   * Measures the floor on a caller-supplied clock with the given pepper
   * (SC006): as {@link #calibrate(PasswordHashProviderRegistry, PasswordHashPolicy,
   * PasswordHashCodec, LongSupplier, Pacer)}, but every timed verification lets
   * the pepper source compute the tag, so the median covers the KDF plus the
   * round trip. A provider whose measurement fails with the pepper is measured
   * without it, reported as {@code credential/verification-floor-pepper-uncalibrated}.
   *
   * @param registry the providers of the pipeline
   * @param policy   the active policy
   * @param codec    the codec of the pipeline
   * @param pepper   the reference of the active pepper key; empty without a pepper
   * @param nanoTime monotonic clock in nanoseconds
   * @param pacer    blocks until a deadline on that clock
   * @return the calibrated floor; {@link Duration#ZERO} only when no provider
   *         could be measured, which is reported as a warning
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static VerificationCostFloor calibrate(
      PasswordHashProviderRegistry registry, PasswordHashPolicy policy, PasswordHashCodec codec,
      Optional<PepperReference> pepper, LongSupplier nanoTime, Pacer pacer) {
    Objects.requireNonNull(pepper, "pepper");
    Objects.requireNonNull(registry, "registry");
    Objects.requireNonNull(policy, "policy");
    Objects.requireNonNull(codec, "codec");
    Objects.requireNonNull(nanoTime, "nanoTime");
    Objects.requireNonNull(pacer, "pacer");
    long slowest = -1;
    for (PasswordHashProvider provider : registry.providers()) {
      if (!policy.isAlgorithmAcceptable(provider.algorithm())) {
        continue;
      }
      Optional<Long> median = pepper.isPresent()
          ? medianVerification(provider, policy, codec, pepper, nanoTime, false)
          : Optional.empty();
      if (pepper.isPresent() && median.isEmpty()) {
        HasLogger.staticLogger().warn(
            "credential/verification-floor-pepper-uncalibrated: provider {} / {} could not be"
                + " measured with the pepper; the floor does not cover the round trip of the"
                + " pepper source",
            LogFieldScrubber.scrub(provider.providerId()),
            LogFieldScrubber.scrub(provider.algorithm()));
      }
      if (median.isEmpty()) {
        median = medianVerification(provider, policy, codec, Optional.empty(), nanoTime, true);
      }
      if (median.isPresent()) {
        slowest = Math.max(slowest, median.get());
      }
    }
    if (slowest < 0) {
      HasLogger.staticLogger().warn(
          "credential/verification-floor-uncalibrated: no provider could be measured;"
              + " verifications are not padded");
      return of(Duration.ZERO, nanoTime, pacer);
    }
    long withMargin = slowest > Long.MAX_VALUE - slowest / 10
        ? Long.MAX_VALUE : slowest + slowest / 10;
    return of(Duration.ofNanos(withMargin), nanoTime, pacer);
  }

  /** The minimum duration of an evaluated verification. */
  public Duration floor() {
    return floor;
  }

  /**
   * How many verifications have taken longer than the floor so far.
   */
  public long overruns() {
    return overruns.get();
  }

  /**
   * The start of a verification, taken once its KDF permit was granted.
   *
   * @return the current reading of the clock
   */
  public long start() {
    return nanoTime.getAsLong();
  }

  /**
   * Waits until {@link #floor()} has passed since {@code startNanos}. Call it
   * after the KDF permit was returned. A run that has already overrun the
   * floor returns at once and is counted.
   *
   * @param startNanos the value {@link #start()} returned
   */
  public void awaitFloor(long startNanos) {
    long deadline = floorNanos > Long.MAX_VALUE - startNanos
        ? Long.MAX_VALUE : startNanos + floorNanos;
    long now = nanoTime.getAsLong();
    if (now - deadline > 0) {
      recordOverrun(now - startNanos, now);
      return;
    }
    pacer.waitUntil(deadline);
  }

  private void recordOverrun(long elapsedNanos, long now) {
    overruns.incrementAndGet();
    long due = nextWarningNanos.get();
    if (now - due >= 0
        && nextWarningNanos.compareAndSet(due, now + saturatedNanos(WARNING_INTERVAL))) {
      HasLogger.staticLogger().warn(
          "credential/verification-floor-exceeded: a verification took {} ms, above the floor"
              + " of {} ms ({} overruns so far); stored hash parameters above the policy"
              + " defaults, a slow pepper source (HSM/KMS round trip) or an overloaded host -"
              + " raise the floor with VerificationCostFloor.of(Duration)",
          elapsedNanos / 1_000_000, floor.toMillis(), overruns.get());
    }
  }

  /**
   * @param reportFailure whether a failure is logged as a skipped provider; a
   *                      failed measurement with a pepper is retried without
   *                      one and reported by the caller instead
   */
  private static Optional<Long> medianVerification(
      PasswordHashProvider provider, PasswordHashPolicy policy, PasswordHashCodec codec,
      Optional<PepperReference> pepper, LongSupplier nanoTime, boolean reportFailure) {
    char[] password = CALIBRATION_PASSWORD.clone();
    try {
      PasswordHashEnvelope envelope = codec.decode(
          provider.hash(password, policy, pepper).encodedHash()).envelope();
      long[] samples = new long[CALIBRATION_RUNS];
      for (int i = 0; i < samples.length; i++) {
        long start = nanoTime.getAsLong();
        ProviderVerificationResult result = provider.verify(password, envelope, pepper);
        samples[i] = Math.max(0, nanoTime.getAsLong() - start);
        if (pepper.isPresent() && result instanceof ProviderVerificationResult.ProviderError) {
          // a provider that folded a failed tag into an error measured no round trip
          throw new IllegalStateException("the pepper tag could not be computed");
        }
      }
      Arrays.sort(samples);
      return Optional.of(samples[samples.length / 2]);
    } catch (RuntimeException calibrationFailure) {
      if (!reportFailure) {
        return Optional.empty();
      }
      HasLogger.staticLogger().warn(
          "credential/verification-floor-calibration-skipped: provider {} / {} could not be"
              + " measured: {}",
          LogFieldScrubber.scrub(provider.providerId()),
          LogFieldScrubber.scrub(provider.algorithm()),
          calibrationFailure.getClass().getName());
      return Optional.empty();
    } finally {
      Arrays.fill(password, '\0');
    }
  }

  private static long saturatedNanos(Duration duration) {
    try {
      return duration.toNanos();
    } catch (ArithmeticException tooLong) {
      return Long.MAX_VALUE;
    }
  }

  @Override
  public String toString() {
    return "VerificationCostFloor[floor=" + floor + "]";
  }

  /**
   * Blocks the calling thread until a deadline on the floor's clock.
   *
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  @FunctionalInterface
  public interface Pacer {

    /**
     * Returns no earlier than {@code deadlineNanos} on the floor's clock.
     * Must not end the wait early on an interrupt; it restores the interrupt
     * status instead.
     *
     * @param deadlineNanos the deadline, a reading of the floor's clock
     */
    void waitUntil(long deadlineNanos);

    /**
     * The default pacer: parks the calling thread with
     * {@link LockSupport#parkNanos(long)} until {@code nanoTime} reaches the
     * deadline, resumes parking after spurious wake-ups and interrupts, and
     * restores the interrupt status before it returns.
     *
     * @param nanoTime the clock the deadline refers to
     * @return the pacer
     */
    static Pacer parking(LongSupplier nanoTime) {
      Objects.requireNonNull(nanoTime, "nanoTime");
      return deadlineNanos -> {
        boolean interrupted = false;
        try {
          long remaining;
          while ((remaining = deadlineNanos - nanoTime.getAsLong()) > 0) {
            LockSupport.parkNanos(remaining);
            if (Thread.interrupted()) {
              interrupted = true;
            }
          }
        } finally {
          if (interrupted) {
            Thread.currentThread().interrupt();
          }
        }
      };
    }
  }
}
