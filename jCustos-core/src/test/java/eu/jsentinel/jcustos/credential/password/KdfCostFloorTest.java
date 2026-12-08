package eu.jsentinel.jcustos.credential.password;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.PublicFailureType;
import eu.jsentinel.jcustos.credential.password.dummy.DefaultDummyVerificationService;
import eu.jsentinel.jcustos.credential.password.dummy.DummyVerificationContext;
import eu.jsentinel.jcustos.credential.password.dummy.DummyVerificationService;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.limiter.KdfResourceBudget;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.limiter.SemaphoreKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterValidator;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperReference;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashValidator;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashParameterValidatorRegistry;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProviderRegistry;
import eu.jsentinel.jcustos.credential.password.rehash.RehashDecisionEngine;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * SB18 (CWE-208, CWE-203): the dummy KDF runs the preferred algorithm under the
 * policy's default parameters, so a stored hash on another algorithm, another
 * provider or older parameters verifies at a different cost - measurable from
 * outside, and enough to tell "existing but unmigrated" from "no such user".
 * From 00.82.00 to 00.84.20 an extra dummy KDF was added for non-preferred
 * envelopes, which made unmigrated accounts slower instead of equal and missed
 * older parameters. Since 00.84.30 every evaluated outcome is padded to the
 * same {@link VerificationCostFloor}.
 *
 * <p>The deterministic tests run the real pipeline and real PBKDF2 providers on
 * a hand-driven clock: each provider verification advances the clock by a
 * fixed simulated cost, and the pacer records the deadlines it is asked to
 * wait for.</p>
 */
@DisplayName("Verification time floor across a lazy KDF migration (SB18, CWE-208)")
class KdfCostFloorTest {

  private static final String PASSWORD = "hunter2";
  private static final String WRONG = "wrong-password";
  private static final long MS = 1_000_000L;
  private static final long PREFERRED_COST = 50 * MS;
  private static final long LEGACY_COST = 30 * MS;
  private static final Duration FLOOR = Duration.ofMillis(120);

  /** A monotonic clock that only moves when the test or a provider moves it. */
  private static final class ManualClock implements LongSupplier {
    private final AtomicLong now = new AtomicLong(1_000 * MS);

    @Override
    public long getAsLong() {
      return now.get();
    }

    void set(long nanos) {
      now.set(nanos);
    }

    void advance(long nanos) {
      now.addAndGet(nanos);
    }
  }

  /**
   * Records each deadline and "waits" by moving the clock to it; optionally
   * probes the limiter while waiting.
   */
  private static final class RecordingPacer implements VerificationCostFloor.Pacer {
    private final ManualClock clock;
    private final List<Long> deadlines = new ArrayList<>();
    private final List<Boolean> permitFreeWhileWaiting = new ArrayList<>();
    private KdfExecutionLimiter probe;

    RecordingPacer(ManualClock clock) {
      this.clock = clock;
    }

    @Override
    public void waitUntil(long deadlineNanos) {
      deadlines.add(deadlineNanos);
      if (probe != null) {
        Optional<KdfExecutionLimiter.Lease> second = probe.acquire();
        permitFreeWhileWaiting.add(second.isPresent());
        second.ifPresent(KdfExecutionLimiter.Lease::close);
      }
      if (clock.getAsLong() < deadlineNanos) {
        clock.set(deadlineNanos);
      }
    }
  }

  /**
   * Wraps a real provider: counts verifications and advances the clock by a
   * fixed simulated KDF cost per verification.
   */
  private static final class CountingProvider implements PasswordHashProvider {
    private final PasswordHashProvider delegate;
    private final ManualClock clock;
    private final long cost;
    private final AtomicInteger verifications = new AtomicInteger();

    CountingProvider(PasswordHashProvider delegate, ManualClock clock, long cost) {
      this.delegate = delegate;
      this.clock = clock;
      this.cost = cost;
    }

    @Override
    public String providerId() {
      return delegate.providerId();
    }

    @Override
    public String algorithm() {
      return delegate.algorithm();
    }

    @Override
    public PasswordHashResult hash(char[] password, PasswordHashPolicy policy,
        Optional<PepperReference> pepper) {
      return delegate.hash(password, policy, pepper);
    }

    @Override
    public ProviderVerificationResult verify(char[] password, PasswordHashEnvelope envelope,
        Optional<PepperReference> pepper) {
      verifications.incrementAndGet();
      clock.advance(cost);
      return delegate.verify(password, envelope, pepper);
    }
  }

  /**
   * A second, really-working PBKDF2 provider under its own id - the shape of a
   * migration in progress, where the old provider stays registered to verify
   * what it wrote while the new one takes over hashing.
   */
  private static final class RenamedPbkdf2Provider implements PasswordHashProvider {
    static final String PROVIDER_ID = "pbkdf2-next";
    private final Pbkdf2PasswordHashProvider delegate = new Pbkdf2PasswordHashProvider();

    @Override
    public String providerId() {
      return PROVIDER_ID;
    }

    @Override
    public String algorithm() {
      return Pbkdf2ParameterNames.ALGORITHM;
    }

    @Override
    public PasswordHashResult hash(char[] password, PasswordHashPolicy hashPolicy,
        Optional<PepperReference> pepper) {
      PasswordHashResult original = delegate.hash(password, hashPolicy, pepper);
      PasswordHashEnvelope envelope =
          PasswordHashCodec.DEFAULT.decode(original.encodedHash()).envelope();
      PasswordHashEnvelope renamed = new PasswordHashEnvelope(envelope.formatVersion(),
          envelope.credentialType(), envelope.algorithm(), PROVIDER_ID,
          envelope.policyVersion(), envelope.pepperKeyId(), envelope.parameters(),
          envelope.innerHash());
      return new PasswordHashResult(PasswordHashCodec.DEFAULT.encode(renamed),
          original.credentialType(), original.formatVersion(), original.algorithm(),
          PROVIDER_ID, original.policyVersion(), original.pepperKeyId(),
          original.parameters());
    }

    @Override
    public ProviderVerificationResult verify(char[] password, PasswordHashEnvelope envelope,
        Optional<PepperReference> pepper) {
      return delegate.verify(password, envelope, pepper);
    }
  }

  /** Records which dummy runs happened. */
  private static final class RecordingDummyService implements DummyVerificationService {
    private final DummyVerificationService delegate;
    private final List<DummyVerificationContext> runs = new ArrayList<>();

    RecordingDummyService(DummyVerificationService delegate) {
      this.delegate = delegate;
    }

    @Override
    public void runDummyKdf(char[] password, DummyVerificationContext context) {
      runs.add(context);
      delegate.runDummyKdf(password, context);
    }
  }

  /** Never grants a lease - every verification is shed. */
  private static final class ExhaustedLimiter implements KdfExecutionLimiter {
    @Override
    public Optional<Lease> acquire() {
      return Optional.empty();
    }
  }

  private static PasswordHashPolicy policy(String preferredProviderId, int defaultIterations) {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, Integer.toString(defaultIterations));
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>();
    min.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    min.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, "4000");
    max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(preferredProviderId)
        .addAcceptableProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .addAcceptableProviderId(RenamedPbkdf2Provider.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max)
        .build();
  }

  /** The policy after the migration: new provider preferred, 2000 iterations by default. */
  private static PasswordHashPolicy currentPolicy() {
    return policy(RenamedPbkdf2Provider.PROVIDER_ID, 2000);
  }

  private record Fixture(DefaultPasswordHashingService service, ManualClock clock,
                         RecordingPacer pacer, CountingProvider preferred,
                         CountingProvider legacy, RecordingDummyService dummy) {

    int kdfRuns() {
      return preferred.verifications.get() + legacy.verifications.get();
    }

    void resetCounts() {
      preferred.verifications.set(0);
      legacy.verifications.set(0);
      dummy.runs.clear();
      pacer.deadlines.clear();
      pacer.permitFreeWhileWaiting.clear();
    }
  }

  private static Fixture fixture(KdfExecutionLimiter limiter) {
    ManualClock clock = new ManualClock();
    RecordingPacer pacer = new RecordingPacer(clock);
    CountingProvider preferred =
        new CountingProvider(new RenamedPbkdf2Provider(), clock, PREFERRED_COST);
    CountingProvider legacy =
        new CountingProvider(new Pbkdf2PasswordHashProvider(), clock, LEGACY_COST);
    PasswordHashPolicy policy = currentPolicy();
    PasswordHashProviderRegistry registry =
        new PasswordHashProviderRegistry(List.of(preferred, legacy));
    RecordingDummyService dummy = new RecordingDummyService(
        new DefaultDummyVerificationService(registry, policy, PasswordHashCodec.DEFAULT));
    DefaultPasswordHashingService service = new DefaultPasswordHashingService(
        PasswordHashCodec.DEFAULT,
        new DefaultPasswordHashValidator(new PasswordHashParameterValidatorRegistry(
            List.of(new Pbkdf2ParameterValidator()))),
        registry,
        NoOpPepperService.INSTANCE,
        policy,
        new RehashDecisionEngine(),
        limiter,
        dummy,
        VerificationCostFloor.of(FLOOR, clock, pacer));
    Fixture fixture = new Fixture(service, clock, pacer, preferred, legacy, dummy);
    fixture.resetCounts();
    return fixture;
  }

  /** A hash written before the migration: legacy provider id, 2000 iterations. */
  private static String unmigratedHash() {
    return new Pbkdf2PasswordHashProvider()
        .hash(PASSWORD.toCharArray(), policy(Pbkdf2ParameterNames.PROVIDER_ID, 2000),
            Optional.empty())
        .encodedHash();
  }

  /** A hash on the preferred provider, written before the iterations were raised. */
  private static String oldParametersHash() {
    return new RenamedPbkdf2Provider()
        .hash(PASSWORD.toCharArray(), policy(RenamedPbkdf2Provider.PROVIDER_ID, 1000),
            Optional.empty())
        .encodedHash();
  }

  private static long floorNanos() {
    return FLOOR.toNanos();
  }

  @Test
  @DisplayName("unknown user, migrated, unmigrated and old-parameter accounts wait for the same deadline")
  void everyOutcomeRequestsTheSameDeadline() {
    Fixture fixture = fixture(NoLimitKdfExecutionLimiter.INSTANCE);
    String migrated = fixture.service().hash(PASSWORD.toCharArray()).encodedHash();
    String unmigrated = unmigratedHash();
    String oldParameters = oldParametersHash();

    long start = 5_000 * MS;
    List<Runnable> outcomes = List.of(
        () -> fixture.service().verifyAgainstNothing(WRONG.toCharArray()),
        () -> fixture.service().verify(WRONG.toCharArray(), migrated),
        () -> fixture.service().verify(WRONG.toCharArray(), unmigrated),
        () -> fixture.service().verify(WRONG.toCharArray(), oldParameters),
        () -> fixture.service().verify(WRONG.toCharArray(), "not-an-envelope"));
    for (Runnable outcome : outcomes) {
      fixture.resetCounts();
      fixture.clock().set(start);
      outcome.run();
      assertEquals(List.of(start + floorNanos()), fixture.pacer().deadlines,
          "every evaluated outcome is padded to start + floor");
      assertEquals(start + floorNanos(), fixture.clock().getAsLong(),
          "the call returns at the floor, whatever its KDF cost");
      start += 1_000 * MS;
    }
  }

  @Test
  @DisplayName("an unmigrated account runs exactly one KDF - no second, additive run")
  void unmigratedAccountRunsOneKdf() {
    Fixture fixture = fixture(NoLimitKdfExecutionLimiter.INSTANCE);
    String unmigrated = unmigratedHash();

    CredentialVerificationResult wrong =
        fixture.service().verify(WRONG.toCharArray(), unmigrated);
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_MISMATCH,
        assertInstanceOf(CredentialVerificationResult.Failed.class, wrong)
            .internalAuditEventType());
    assertEquals(1, fixture.kdfRuns(), "one KDF for a wrong password");
    assertEquals(1, fixture.legacy().verifications.get());

    fixture.resetCounts();
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        fixture.service().verify(PASSWORD.toCharArray(), unmigrated));
    assertEquals(1, fixture.kdfRuns(), "one KDF for the right password");
  }

  @Test
  @DisplayName("the pipeline no longer triggers NON_PREFERRED_ALGORITHM_COST_FLOOR")
  @SuppressWarnings("removal")
  void deprecatedCostFloorContextIsNoLongerUsed() {
    Fixture fixture = fixture(NoLimitKdfExecutionLimiter.INSTANCE);

    fixture.service().verify(WRONG.toCharArray(), unmigratedHash());
    fixture.service().verify(PASSWORD.toCharArray(), unmigratedHash());
    fixture.service().verify(WRONG.toCharArray(), oldParametersHash());

    assertEquals(List.of(), fixture.dummy().runs,
        "no dummy KDF on a real verification, runs=" + fixture.dummy().runs);
    assertTrue(!fixture.dummy().runs.contains(
        DummyVerificationContext.NON_PREFERRED_ALGORITHM_COST_FLOOR));
  }

  @Test
  @DisplayName("the wait starts only after the KDF permit was returned")
  void waitHoldsNoPermit() {
    SemaphoreKdfExecutionLimiter limiter = new SemaphoreKdfExecutionLimiter(
        new KdfResourceBudget(1, Duration.ofMillis(10)));
    Fixture fixture = fixture(limiter);
    fixture.pacer().probe = limiter;

    fixture.service().verify(WRONG.toCharArray(), unmigratedHash());
    fixture.service().verifyAgainstNothing(WRONG.toCharArray());
    fixture.service().verify(WRONG.toCharArray(), "not-an-envelope");

    assertEquals(List.of(true, true, true), fixture.pacer().permitFreeWhileWaiting,
        "with a single permit, a second acquire must succeed while the first call waits");
  }

  @Test
  @DisplayName("a shed verification is answered at once, without a deadline")
  void shedPathIsNotPadded() {
    Fixture fixture = fixture(new ExhaustedLimiter());

    CredentialVerificationResult.Failed real = assertInstanceOf(
        CredentialVerificationResult.Failed.class,
        fixture.service().verify(WRONG.toCharArray(), unmigratedHash()));
    CredentialVerificationResult.Failed dummy = assertInstanceOf(
        CredentialVerificationResult.Failed.class,
        fixture.service().verifyAgainstNothing(WRONG.toCharArray()));

    assertEquals(PublicFailureType.TEMPORARILY_UNAVAILABLE, real.publicFailureType());
    assertEquals(PublicFailureType.TEMPORARILY_UNAVAILABLE, dummy.publicFailureType());
    assertEquals(List.of(), fixture.pacer().deadlines);
    assertEquals(0, fixture.kdfRuns());
  }

  @Test
  @DisplayName("a verification slower than the floor is counted and not delayed further")
  void overrunIsCounted() {
    ManualClock clock = new ManualClock();
    RecordingPacer pacer = new RecordingPacer(clock);
    VerificationCostFloor floor = VerificationCostFloor.of(Duration.ofMillis(10), clock, pacer);

    long start = floor.start();
    clock.advance(25 * MS);
    floor.awaitFloor(start);

    assertEquals(1, floor.overruns());
    assertEquals(List.of(), pacer.deadlines, "an overrun has nothing left to wait for");
  }

  @Test
  @DisplayName("calibration takes the slowest accepted provider at default parameters plus 10 %")
  void calibrationCoversTheSlowestAcceptedProvider() {
    ManualClock clock = new ManualClock();
    RecordingPacer pacer = new RecordingPacer(clock);
    CountingProvider preferred =
        new CountingProvider(new RenamedPbkdf2Provider(), clock, 50 * MS);
    CountingProvider legacy =
        new CountingProvider(new Pbkdf2PasswordHashProvider(), clock, 80 * MS);
    PasswordHashProviderRegistry registry =
        new PasswordHashProviderRegistry(List.of(preferred, legacy));

    VerificationCostFloor floor = VerificationCostFloor.calibrate(
        registry, currentPolicy(), PasswordHashCodec.DEFAULT, clock, pacer);

    assertEquals(Duration.ofMillis(88), floor.floor(), "max(50 ms, 80 ms) x 1.1");
    assertEquals(VerificationCostFloor.CALIBRATION_RUNS, preferred.verifications.get());
    assertEquals(VerificationCostFloor.CALIBRATION_RUNS, legacy.verifications.get());
  }

  /** A real provider that sleeps on each verification - a slow legacy KDF on the wall clock. */
  private static final class SlowProvider implements PasswordHashProvider {
    private final PasswordHashProvider delegate = new Pbkdf2PasswordHashProvider();

    @Override
    public String providerId() {
      return delegate.providerId();
    }

    @Override
    public String algorithm() {
      return delegate.algorithm();
    }

    @Override
    public PasswordHashResult hash(char[] password, PasswordHashPolicy policy,
        Optional<PepperReference> pepper) {
      return delegate.hash(password, policy, pepper);
    }

    @Override
    public ProviderVerificationResult verify(char[] password, PasswordHashEnvelope envelope,
        Optional<PepperReference> pepper) {
      try {
        Thread.sleep(40);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
      }
      return delegate.verify(password, envelope, pepper);
    }
  }

  private static DefaultPasswordHashingService wired(
      PasswordHashProviderRegistry registry, Optional<VerificationCostFloor> floor) {
    PasswordHashPolicy policy = currentPolicy();
    DefaultPasswordHashValidator validator = new DefaultPasswordHashValidator(
        new PasswordHashParameterValidatorRegistry(List.of(new Pbkdf2ParameterValidator())));
    DummyVerificationService dummy =
        new DefaultDummyVerificationService(registry, policy, PasswordHashCodec.DEFAULT);
    return floor.isPresent()
        ? new DefaultPasswordHashingService(PasswordHashCodec.DEFAULT, validator, registry,
            NoOpPepperService.INSTANCE, policy, new RehashDecisionEngine(),
            NoLimitKdfExecutionLimiter.INSTANCE, dummy, floor.get())
        : new DefaultPasswordHashingService(PasswordHashCodec.DEFAULT, validator, registry,
            NoOpPepperService.INSTANCE, policy, new RehashDecisionEngine(),
            NoLimitKdfExecutionLimiter.INSTANCE, dummy);
  }

  @Test
  @DisplayName("the existing constructor calibrates on the wall clock and covers a slower accepted provider")
  void existingConstructorCalibrates() {
    PasswordHashProviderRegistry registry = new PasswordHashProviderRegistry(
        List.of(new RenamedPbkdf2Provider(), new SlowProvider()));

    DefaultPasswordHashingService service = wired(registry, Optional.empty());

    Duration floor = service.verificationCostFloor().floor();
    assertTrue(floor.compareTo(Duration.ofMillis(44)) >= 0,
        "the 40 ms legacy verification plus 10 % must lie under the floor, floor=" + floor);

    long started = System.nanoTime();
    service.verifyAgainstNothing(WRONG.toCharArray());
    assertTrue(System.nanoTime() - started >= floor.toNanos(),
        "the unknown user waits for the floor on the wall clock");
  }

  @Test
  @DisplayName("an explicit floor replaces the calibration")
  void explicitFloorReplacesCalibration() {
    ManualClock clock = new ManualClock();
    CountingProvider preferred =
        new CountingProvider(new RenamedPbkdf2Provider(), clock, PREFERRED_COST);
    PasswordHashProviderRegistry registry = new PasswordHashProviderRegistry(List.of(preferred));
    VerificationCostFloor explicit = VerificationCostFloor.of(Duration.ofMillis(7));

    DefaultPasswordHashingService service = wired(registry, Optional.of(explicit));

    assertEquals(explicit, service.verificationCostFloor());
    assertEquals(0, preferred.verifications.get(), "no calibration KDF ran");
    assertThrows(NullPointerException.class,
        () -> new DefaultPasswordHashingService(PasswordHashCodec.DEFAULT,
            new DefaultPasswordHashValidator(new PasswordHashParameterValidatorRegistry(
                List.of(new Pbkdf2ParameterValidator()))),
            registry, NoOpPepperService.INSTANCE, currentPolicy(), new RehashDecisionEngine(),
            NoLimitKdfExecutionLimiter.INSTANCE,
            new DefaultDummyVerificationService(registry, currentPolicy(),
                PasswordHashCodec.DEFAULT),
            null));
    assertThrows(IllegalArgumentException.class,
        () -> VerificationCostFloor.of(Duration.ofMillis(-1)));
  }

  @Test
  @DisplayName("the parking pacer waits out the deadline through an interrupt and keeps the flag")
  void parkingPacerIgnoresInterruptButRestoresIt() {
    VerificationCostFloor.Pacer pacer = VerificationCostFloor.Pacer.parking(System::nanoTime);
    long started = System.nanoTime();
    Thread.currentThread().interrupt();
    try {
      pacer.waitUntil(started + 30 * MS);
      assertTrue(System.nanoTime() - started >= 30 * MS, "the interrupt must not cut the wait");
      assertTrue(Thread.currentThread().isInterrupted(), "the interrupt status is restored");
    } finally {
      Thread.interrupted();
    }
  }
}
