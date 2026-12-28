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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CompositeAuditService;
import eu.jsentinel.jcustos.audit.CredentialRehashed;
import eu.jsentinel.jcustos.audit.CredentialVerificationFailed;
import eu.jsentinel.jcustos.audit.CredentialVerificationSucceeded;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.RingBufferAuditSink;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.PublicFailureType;
import eu.jsentinel.jcustos.credential.password.audit.CredentialAuditPublisher;
import eu.jsentinel.jcustos.credential.password.dummy.DefaultDummyVerificationService;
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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB19 (CWE-778, CWE-223): the credential pipeline reports every outcome to its
 * observer, logs system-side failures, keeps the provider's message, and
 * {@link ConstantCostCredentialCheck} publishes the credential audit events through a
 * {@link CredentialAuditPublisher}. Real pipeline (PBKDF2), real limiter, real
 * {@link RingBufferAuditSink} behind a real {@link JCustosAuditService}; log lines are read from
 * the real slf4j-simple backend, which writes to {@code System.err}.
 */
class CredentialVerificationObservationTest {

  private static final String PASSWORD = "correct horse battery";

  private static PasswordHashPolicy policy(int iterations) {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, Integer.toString(iterations));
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
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max)
        .build();
  }

  private static DefaultPasswordHashingService pipeline(
      PasswordHashPolicy policy, KdfExecutionLimiter limiter,
      CredentialVerificationObserver observer, PasswordHashProvider verifyingProvider) {
    PasswordHashProviderRegistry registry =
        new PasswordHashProviderRegistry(List.of(verifyingProvider));
    return new DefaultPasswordHashingService(
        PasswordHashCodec.DEFAULT,
        new DefaultPasswordHashValidator(new PasswordHashParameterValidatorRegistry(
            List.of(new Pbkdf2ParameterValidator()))),
        registry,
        NoOpPepperService.INSTANCE,
        policy,
        new RehashDecisionEngine(),
        limiter,
        new DefaultDummyVerificationService(registry, policy, PasswordHashCodec.DEFAULT),
        VerificationCostFloor.of(Duration.ZERO),
        observer);
  }

  private static DefaultPasswordHashingService pipeline(CredentialVerificationObserver observer) {
    return pipeline(policy(1000), NoLimitKdfExecutionLimiter.INSTANCE, observer,
        new Pbkdf2PasswordHashProvider());
  }

  /** Real observer that records what the pipeline reports. */
  private static final class RecordingObserver implements CredentialVerificationObserver {
    final List<CredentialVerificationResult> outcomes = new CopyOnWriteArrayList<>();

    @Override
    public void onOutcome(CredentialVerificationResult result) {
      outcomes.add(result);
    }
  }

  /** Runs {@code action} and returns its value together with what it wrote to System.err. */
  private static <T> Captured<T> captureStdErr(Supplier<T> action) {
    PrintStream original = System.err;
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    System.setErr(new PrintStream(buffer, true, StandardCharsets.UTF_8));
    try {
      T value = action.get();
      return new Captured<>(value, buffer.toString(StandardCharsets.UTF_8));
    } finally {
      System.setErr(original);
    }
  }

  private record Captured<T>(T value, String stderr) { }

  private static String truncated(String encodedHash) {
    return encodedHash.substring(0, encodedHash.length() / 2);
  }

  @Nested
  @DisplayName("observer")
  class Observer {

    @Test
    @DisplayName("receives every outcome exactly once: verified, mismatch, decode error, dummy path")
    void everyOutcomeOnce() {
      RecordingObserver observer = new RecordingObserver();
      DefaultPasswordHashingService service = pipeline(observer);
      String stored = service.hash(PASSWORD.toCharArray()).encodedHash();
      assertTrue(observer.outcomes.isEmpty(), "hashing is not a verification");

      CredentialVerificationResult ok = service.verify(PASSWORD.toCharArray(), stored);
      CredentialVerificationResult wrong = service.verify("wrong".toCharArray(), stored);
      CredentialVerificationResult broken = service.verify(PASSWORD.toCharArray(), truncated(stored));
      CredentialVerificationResult nobody = service.verifyAgainstNothing(PASSWORD.toCharArray());

      assertEquals(List.of(ok, wrong, broken, nobody), observer.outcomes);
      assertInstanceOf(CredentialVerificationResult.Verified.class, ok);
      assertEquals(InternalAuditEventType.VERIFICATION_FAILED_MISMATCH,
          ((CredentialVerificationResult.Failed) wrong).internalAuditEventType());
      assertEquals(InternalAuditEventType.VERIFICATION_FAILED_DECODE_ERROR,
          ((CredentialVerificationResult.Failed) broken).internalAuditEventType());
      assertEquals(InternalAuditEventType.VERIFICATION_DUMMY_PATH,
          ((CredentialVerificationResult.Failed) nobody).internalAuditEventType());
    }

    @Test
    @DisplayName("a shed verification is observed as VERIFICATION_REJECTED_KDF_LIMIT / TEMPORARILY_UNAVAILABLE")
    void shedIsObserved() {
      RecordingObserver observer = new RecordingObserver();
      SemaphoreKdfExecutionLimiter limiter = new SemaphoreKdfExecutionLimiter(
          new KdfResourceBudget(1, Duration.ofMillis(50)));
      DefaultPasswordHashingService service = pipeline(policy(1000), limiter, observer,
          new Pbkdf2PasswordHashProvider());
      String stored = service.hash(PASSWORD.toCharArray()).encodedHash();

      CredentialVerificationResult shed;
      CredentialVerificationResult shedDummy;
      // another verification holds the only permit
      try (KdfExecutionLimiter.Lease held = limiter.acquire().orElseThrow()) {
        shed = service.verify(PASSWORD.toCharArray(), stored);
        shedDummy = service.verifyAgainstNothing(PASSWORD.toCharArray());
      }

      assertEquals(List.of(shed, shedDummy), observer.outcomes);
      for (CredentialVerificationResult result : observer.outcomes) {
        CredentialVerificationResult.Failed failed =
            assertInstanceOf(CredentialVerificationResult.Failed.class, result);
        assertEquals(InternalAuditEventType.VERIFICATION_REJECTED_KDF_LIMIT,
            failed.internalAuditEventType());
        assertEquals(PublicFailureType.TEMPORARILY_UNAVAILABLE, failed.publicFailureType());
      }
    }

    @Test
    @DisplayName("a throwing observer does not break the login and is logged at WARN")
    void throwingObserverIsContained() {
      DefaultPasswordHashingService service = pipeline(result -> {
        throw new IllegalStateException("observer down");
      });
      String stored = service.hash(PASSWORD.toCharArray()).encodedHash();

      Captured<CredentialVerificationResult> run =
          captureStdErr(() -> service.verify(PASSWORD.toCharArray(), stored));

      assertInstanceOf(CredentialVerificationResult.Verified.class, run.value());
      assertTrue(run.stderr().contains("credential/observer-failure"), run.stderr());
      assertTrue(run.stderr().contains("WARN"), run.stderr());
    }
  }

  @Nested
  @DisplayName("system-side failures")
  class SystemFailures {

    @Test
    @DisplayName("a provider error keeps its message as diagnostic and is logged at WARN")
    void providerErrorIsKeptAndLogged() {
      // verification runs through a real PBKDF2 provider pinned to a JCA provider that does
      // not exist; hashing (and with it the dummy service) through a working one
      PasswordHashProvider working = new Pbkdf2PasswordHashProvider();
      PasswordHashProvider pinned = new Pbkdf2PasswordHashProvider("Nonexistent_Provider_For_Tests");
      PasswordHashProvider broken = new PasswordHashProvider() {
        @Override
        public String providerId() {
          return working.providerId();
        }

        @Override
        public String algorithm() {
          return working.algorithm();
        }

        @Override
        public PasswordHashResult hash(char[] password, PasswordHashPolicy policy,
                                       Optional<PepperReference> pepper) {
          return working.hash(password, policy, pepper);
        }

        @Override
        public ProviderVerificationResult verify(char[] password, PasswordHashEnvelope envelope,
                                                 Optional<PepperReference> pepper) {
          return pinned.verify(password, envelope, pepper);
        }
      };
      RecordingObserver observer = new RecordingObserver();
      DefaultPasswordHashingService service = pipeline(policy(1000),
          NoLimitKdfExecutionLimiter.INSTANCE, observer, broken);
      String stored = new Pbkdf2PasswordHashProvider()
          .hash(PASSWORD.toCharArray(), policy(1000), Optional.empty()).encodedHash();

      Captured<CredentialVerificationResult> run =
          captureStdErr(() -> service.verify(PASSWORD.toCharArray(), stored));

      CredentialVerificationResult.Failed failed =
          assertInstanceOf(CredentialVerificationResult.Failed.class, run.value());
      assertEquals(PublicFailureType.INVALID_CREDENTIALS, failed.publicFailureType());
      // the pinned provider reports its missing JCA provider as a ProviderError
      assertEquals(InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PROVIDER,
          failed.internalAuditEventType());
      String diagnostic = failed.diagnostic().orElseThrow();
      assertFalse(diagnostic.isBlank());
      assertFalse(failed.toString().contains(diagnostic),
          "toString must not carry the diagnostic: " + failed);
      assertEquals(List.of(failed), observer.outcomes);

      String err = run.stderr();
      assertTrue(err.contains("WARN"), err);
      assertTrue(err.contains(DefaultPasswordHashingService.SYSTEM_FAILURE_LOG_KEY), err);
      assertTrue(err.contains("VERIFICATION_FAILED_UNKNOWN_PROVIDER"), err);
      assertTrue(err.contains(LogFieldScrubber.scrub(diagnostic)), err);
      assertTrue(err.contains("providerId=" + Pbkdf2ParameterNames.PROVIDER_ID), err);
      assertTrue(err.contains("message="), err);
      assertFalse(err.contains(PASSWORD), "the password must never be logged");
      assertFalse(err.contains(stored), "the stored hash must never be logged");
    }

    @Test
    @DisplayName("a damaged stored hash is logged; a missing one, a mismatch and the dummy path are not")
    void onlySystemSideFailuresAreLogged() {
      DefaultPasswordHashingService service = pipeline(CredentialVerificationObserver.NONE);
      String stored = service.hash(PASSWORD.toCharArray()).encodedHash();

      String damaged = captureStdErr(
          () -> service.verify(PASSWORD.toCharArray(), truncated(stored))).stderr();
      assertTrue(damaged.contains(DefaultPasswordHashingService.SYSTEM_FAILURE_LOG_KEY), damaged);
      assertTrue(damaged.contains("VERIFICATION_FAILED_DECODE_ERROR"), damaged);
      assertFalse(damaged.contains(truncated(stored)), "the stored hash must never be logged");

      String quiet = captureStdErr(() -> {
        service.verify(PASSWORD.toCharArray(), null);
        service.verify(PASSWORD.toCharArray(), "  ");
        service.verify("wrong".toCharArray(), stored);
        service.verifyAgainstNothing(PASSWORD.toCharArray());
        return service.verify(PASSWORD.toCharArray(), stored);
      }).stderr();
      assertFalse(quiet.contains(DefaultPasswordHashingService.SYSTEM_FAILURE_LOG_KEY), quiet);
    }

    @Test
    @DisplayName("a flood of shed verifications is logged at most once per second")
    void shedLinesAreThrottled() {
      SemaphoreKdfExecutionLimiter limiter = new SemaphoreKdfExecutionLimiter(
          new KdfResourceBudget(1, Duration.ofMillis(1)));
      DefaultPasswordHashingService service = pipeline(policy(1000), limiter,
          CredentialVerificationObserver.NONE, new Pbkdf2PasswordHashProvider());

      String err;
      try (KdfExecutionLimiter.Lease held = limiter.acquire().orElseThrow()) {
        err = captureStdErr(() -> {
          for (int i = 0; i < 20; i++) {
            service.verifyAgainstNothing(PASSWORD.toCharArray());
          }
          return null;
        }).stderr();
      }
      long lines = err.lines()
          .filter(line -> line.contains(DefaultPasswordHashingService.SYSTEM_FAILURE_LOG_KEY))
          .count();
      assertTrue(lines >= 1, "the first shed is logged: " + err);
      assertTrue(lines < 20, "a flood must not log one line per shed: " + err);
      assertTrue(err.contains("VERIFICATION_REJECTED_KDF_LIMIT"), err);
    }

    @Test
    @DisplayName("ShedLogThrottle lets one line per interval through and counts the rest")
    void throttleCountsSuppressedLines() {
      AtomicLong now = new AtomicLong(1_000L);
      ShedLogThrottle throttle = new ShedLogThrottle(now::get);

      assertEquals(0L, throttle.tryAcquire());
      assertEquals(ShedLogThrottle.SUPPRESSED, throttle.tryAcquire());
      assertEquals(ShedLogThrottle.SUPPRESSED, throttle.tryAcquire());
      now.addAndGet(ShedLogThrottle.INTERVAL.toNanos() - 1);
      assertEquals(ShedLogThrottle.SUPPRESSED, throttle.tryAcquire());
      now.addAndGet(1);
      assertEquals(3L, throttle.tryAcquire());
      assertEquals(ShedLogThrottle.SUPPRESSED, throttle.tryAcquire());
    }
  }

  @Nested
  @DisplayName("ConstantCostCredentialCheck with a CredentialAuditPublisher")
  class Publishing {

    private final RingBufferAuditSink ring = new RingBufferAuditSink();
    private final JCustosAuditService audit = new CompositeAuditService(ring);
    private final CredentialAuditPublisher publisher = new CredentialAuditPublisher(audit);

    private List<AuditEvent> events() {
      return audit.query(AuditQuery.all());
    }

    @Test
    @DisplayName("right password, wrong password, damaged hash, unknown user: one event each, no secret")
    void eventsForEveryOutcome() {
      DefaultPasswordHashingService service = pipeline(CredentialVerificationObserver.NONE);
      String stored = service.hash(PASSWORD.toCharArray()).encodedHash();

      ConstantCostCredentialCheck.verify(Optional.of(stored), PASSWORD.toCharArray(),
          service, publisher, "alice", "203.0.113.7");
      ConstantCostCredentialCheck.verify(Optional.of(stored), "wrong".toCharArray(),
          service, publisher, "alice", "203.0.113.7");
      ConstantCostCredentialCheck.verify(Optional.of(truncated(stored)), PASSWORD.toCharArray(),
          service, publisher, "bob", null);
      ConstantCostCredentialCheck.verify(Optional.empty(), PASSWORD.toCharArray(),
          service, publisher, "mallory", null);

      List<AuditEvent> events = events();
      assertEquals(4, events.size(), events.toString());
      CredentialVerificationSucceeded succeeded =
          assertInstanceOf(CredentialVerificationSucceeded.class, events.get(0));
      assertEquals("alice", succeeded.username());
      assertEquals("203.0.113.7", succeeded.clientAddress());
      assertEquals(Pbkdf2ParameterNames.ALGORITHM, succeeded.algorithm());
      assertEquals(Pbkdf2ParameterNames.PROVIDER_ID, succeeded.providerId());
      assertEquals(1, succeeded.policyVersion());
      assertFalse(succeeded.rehashRequired());
      assertEquals(InternalAuditEventType.VERIFICATION_FAILED_MISMATCH,
          assertInstanceOf(CredentialVerificationFailed.class, events.get(1))
              .internalAuditEventType());
      assertEquals(InternalAuditEventType.VERIFICATION_FAILED_DECODE_ERROR,
          assertInstanceOf(CredentialVerificationFailed.class, events.get(2))
              .internalAuditEventType());
      assertEquals(InternalAuditEventType.VERIFICATION_DUMMY_PATH,
          assertInstanceOf(CredentialVerificationFailed.class, events.get(3))
              .internalAuditEventType());
      for (AuditEvent event : events) {
        String text = event.toString();
        assertFalse(text.contains(PASSWORD), "event leaks the password: " + text);
        assertFalse(text.contains("wrong"), "event leaks the candidate: " + text);
        assertFalse(text.contains(truncated(stored)), "event leaks the hash: " + text);
      }
    }

    @Test
    @DisplayName("an outdated hash: Succeeded with rehashRequired, then exactly one CredentialRehashed")
    void rehashIsAudited() {
      String outdated = pipeline(policy(1000), NoLimitKdfExecutionLimiter.INSTANCE,
          CredentialVerificationObserver.NONE, new Pbkdf2PasswordHashProvider())
          .hash(PASSWORD.toCharArray()).encodedHash();
      DefaultPasswordHashingService current = pipeline(policy(2000),
          NoLimitKdfExecutionLimiter.INSTANCE, CredentialVerificationObserver.NONE,
          new Pbkdf2PasswordHashProvider());

      CredentialVerificationResult result = ConstantCostCredentialCheck.verify(
          Optional.of(outdated), PASSWORD.toCharArray(), current, publisher, "carol", null);
      CredentialVerificationResult.Verified verified =
          assertInstanceOf(CredentialVerificationResult.Verified.class, result);
      RehashDecision.Required required = assertInstanceOf(RehashDecision.Required.class,
          current.needsRehash(outdated));
      // the caller's compare-and-swap succeeded
      PasswordHashResult fresh = current.hash(PASSWORD.toCharArray());
      publisher.publishRehash("carol", verified, required, fresh);

      List<AuditEvent> events = events();
      assertEquals(2, events.size(), events.toString());
      assertTrue(assertInstanceOf(CredentialVerificationSucceeded.class, events.get(0))
          .rehashRequired());
      CredentialRehashed rehashed = assertInstanceOf(CredentialRehashed.class, events.get(1));
      assertEquals("carol", rehashed.username());
      assertEquals(RehashReason.PARAMETERS_OUTDATED, rehashed.reason());
      assertEquals(Pbkdf2ParameterNames.ALGORITHM, rehashed.fromAlgorithm());
      assertEquals(Pbkdf2ParameterNames.ALGORITHM, rehashed.toAlgorithm());
    }

    @Test
    @DisplayName("a shed verification is published as VERIFICATION_REJECTED_KDF_LIMIT")
    void shedIsPublished() {
      SemaphoreKdfExecutionLimiter limiter = new SemaphoreKdfExecutionLimiter(
          new KdfResourceBudget(1, Duration.ofMillis(50)));
      DefaultPasswordHashingService service = pipeline(policy(1000), limiter,
          CredentialVerificationObserver.NONE, new Pbkdf2PasswordHashProvider());
      String stored = service.hash(PASSWORD.toCharArray()).encodedHash();

      CredentialVerificationResult result;
      try (KdfExecutionLimiter.Lease held = limiter.acquire().orElseThrow()) {
        result = ConstantCostCredentialCheck.verify(Optional.of(stored), PASSWORD.toCharArray(),
            service, publisher, "dave", null);
      }

      assertTrue(result.temporarilyUnavailable());
      assertEquals(InternalAuditEventType.VERIFICATION_REJECTED_KDF_LIMIT,
          assertInstanceOf(CredentialVerificationFailed.class, events().getFirst())
              .internalAuditEventType());
    }

    @Test
    @DisplayName("a throwing audit service does not break the login; audit/sink-failure is logged")
    void failingAuditServiceIsContained() {
      JCustosAuditService failing = new JCustosAuditService() {
        @Override
        public void publish(AuditEvent event) {
          throw new IllegalStateException("audit backend down");
        }

        @Override
        public List<AuditEvent> query(AuditQuery query) {
          return new ArrayList<>();
        }
      };
      CredentialAuditPublisher failingPublisher = new CredentialAuditPublisher(failing);
      DefaultPasswordHashingService service = pipeline(result -> {
        throw new IllegalStateException("observer down");
      });
      String stored = service.hash(PASSWORD.toCharArray()).encodedHash();

      Captured<CredentialVerificationResult> run = captureStdErr(() ->
          ConstantCostCredentialCheck.verify(Optional.of(stored), PASSWORD.toCharArray(),
              service, failingPublisher, "erin", null));

      assertInstanceOf(CredentialVerificationResult.Verified.class, run.value());
      assertTrue(run.stderr().contains("audit/sink-failure"), run.stderr());
      assertTrue(run.stderr().contains("credential/observer-failure"), run.stderr());
    }

    @Test
    @DisplayName("SC065 (CWE-532, CWE-779): repeated sink failures give one throttled line"
        + " without the exception message")
    void failingAuditServiceIsThrottled() {
      JCustosAuditService failing = new JCustosAuditService() {
        @Override
        public void publish(AuditEvent event) {
          throw new IllegalStateException("Duplicate entry 'erin' secret=s3cr3t");
        }

        @Override
        public List<AuditEvent> query(AuditQuery query) {
          return new ArrayList<>();
        }
      };
      CredentialAuditPublisher failingPublisher = new CredentialAuditPublisher(failing);
      DefaultPasswordHashingService service = pipeline(result -> { });
      String stored = service.hash(PASSWORD.toCharArray()).encodedHash();

      Captured<Integer> run = captureStdErr(() -> {
        for (int i = 0; i < 5; i++) {
          ConstantCostCredentialCheck.verify(Optional.of(stored), PASSWORD.toCharArray(),
              service, failingPublisher, "erin", null);
        }
        return 5;
      });

      assertEquals(1, run.stderr().lines().filter(l -> l.contains("audit/sink-failure")).count(),
          run.stderr());
      assertTrue(run.stderr().contains("java.lang.IllegalStateException"), run.stderr());
      assertFalse(run.stderr().contains("s3cr3t") || run.stderr().contains("'erin'"),
          run.stderr());
      assertFalse(run.stderr().contains("\tat "), run.stderr());
    }
  }
}
