package eu.jsentinel.jcustos.demo.skill.rest.security.model;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CompositeAuditService;
import eu.jsentinel.jcustos.audit.CredentialRehashed;
import eu.jsentinel.jcustos.audit.CredentialVerificationFailed;
import eu.jsentinel.jcustos.audit.CredentialVerificationSucceeded;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RingBufferAuditSink;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.RehashDecision;
import eu.jsentinel.jcustos.credential.password.RehashReason;
import eu.jsentinel.jcustos.credential.password.VerificationCostFloor;
import eu.jsentinel.jcustos.credential.password.audit.CredentialAuditPublisher;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.limiter.KdfResourceBudget;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.limiter.SemaphoreKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2Defaults;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.demo.skill.rest.security.roles.AuthorizationRole;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The directory hashes and verifies through the credential pipeline it is
 * given (JS-SEC-134), runs one KDF for an unknown name (CWE-208) and reports
 * a shed verification as unavailable, not as a wrong password (JS-SEC-126).
 * With a registered {@code CredentialAuditPublisher} every login attempt and
 * every replaced hash becomes a credential audit event (SB19).
 */
class UserDirectoryHashingTest {

  @Test
  @DisplayName("JS-SEC-134: a new user's hash is the configured pipeline's envelope and verifies")
  void storesThePipelinesEnvelope() {
    PersistentUserDirectory directory = new PersistentUserDirectory(
        new InMemoryUserDirectoryPersistence(), PasswordHashingServices.defaults());
    directory.addUser("grace", "Grace-pass-2026", new User(7L, "Grace", EnumSet.of(AuthorizationRole.USER)));
    String hash = directory.storedPasswordHash("grace").orElseThrow();
    assertTrue(hash.startsWith("$pwh$"), hash);
    assertTrue(directory.findByCredentials(new Credentials("grace", "Grace-pass-2026")).isPresent());
  }

  @Test
  @DisplayName("CWE-208: an unknown name costs one KDF run, like a wrong password")
  void unknownNameRunsTheDummyKdf() {
    CountingHashingService counting = new CountingHashingService(PasswordHashingServices.defaults());
    PersistentUserDirectory directory = new PersistentUserDirectory(new InMemoryUserDirectoryPersistence(), counting);
    directory.addUser("heidi", "Heidi-pass-2026", new User(8L, "Heidi", EnumSet.of(AuthorizationRole.USER)));

    assertTrue(directory.findByCredentials(new Credentials("nobody", "whatever")).isEmpty());
    assertEquals(1, counting.kdfRuns.get(), "unknown user");
    assertTrue(directory.findByCredentials(new Credentials("heidi", "wrong")).isEmpty());
    assertEquals(2, counting.kdfRuns.get(), "known user, wrong password");
  }

  @Test
  @DisplayName("JS-SEC-126: a verification shed by the KDF limiter is unavailable, not wrong")
  void shedVerificationIsUnavailable() throws Exception {
    KdfExecutionLimiter limiter = new SemaphoreKdfExecutionLimiter(
        new KdfResourceBudget(1, Duration.ofMillis(20)));
    PersistentUserDirectory directory = new PersistentUserDirectory(new InMemoryUserDirectoryPersistence(),
        PasswordHashingServices.defaults(Pbkdf2Defaults.referencePolicy(), limiter));
    directory.addUser("ivan", "Ivan-pass-2026", new User(9L, "Ivan", EnumSet.of(AuthorizationRole.USER)));
    Optional<KdfExecutionLimiter.Lease> held = limiter.acquire();
    try {
      assertThrows(CredentialVerificationUnavailableException.class,
          () -> directory.findByCredentials(new Credentials("ivan", "Ivan-pass-2026")));
      assertThrows(CredentialVerificationUnavailableException.class,
          () -> directory.findByCredentials(new Credentials("nobody", "whatever")));
    } finally {
      held.orElseThrow().close();
    }
    assertTrue(directory.findByCredentials(new Credentials("ivan", "Ivan-pass-2026")).isPresent());
  }

  @Test
  @DisplayName("SB19: logins write credential audit events, a replaced hash writes CredentialRehashed")
  void loginsAreAudited() {
    RingBufferAuditSink ring = new RingBufferAuditSink();
    JCustosAuditService audit = new CompositeAuditService(ring);
    JCustosServiceResolver.setCredentialAuditPublisher(new CredentialAuditPublisher(audit));
    try {
      String outdated = fastPipeline(1000).hash("Judy-pass-2026".toCharArray()).encodedHash();
      PersistentUserDirectory directory = new PersistentUserDirectory(
          new InMemoryUserDirectoryPersistence(), fastPipeline(2000));
      directory.registerWithHashedPassword("judy", outdated,
          new User(10L, "Judy", EnumSet.of(AuthorizationRole.USER)));
      directory.registerWithHashedPassword("ken", outdated.substring(0, outdated.length() / 2),
          new User(11L, "Ken", EnumSet.of(AuthorizationRole.USER)));

      assertTrue(directory.findByCredentials(new Credentials("judy", "wrong")).isEmpty());
      assertTrue(directory.findByCredentials(new Credentials("ken", "Judy-pass-2026")).isEmpty());
      assertTrue(directory.findByCredentials(new Credentials("judy", "Judy-pass-2026")).isPresent());
      // the hash was replaced: no further rehash on the next login
      assertTrue(directory.findByCredentials(new Credentials("judy", "Judy-pass-2026")).isPresent());

      List<AuditEvent> events = audit.query(AuditQuery.all());
      assertEquals(5, events.size(), events.toString());
      assertEquals(InternalAuditEventType.VERIFICATION_FAILED_MISMATCH,
          assertInstanceOf(CredentialVerificationFailed.class, events.get(0)).internalAuditEventType());
      assertEquals(InternalAuditEventType.VERIFICATION_FAILED_DECODE_ERROR,
          assertInstanceOf(CredentialVerificationFailed.class, events.get(1)).internalAuditEventType());
      assertTrue(assertInstanceOf(CredentialVerificationSucceeded.class, events.get(2)).rehashRequired());
      CredentialRehashed rehashed = assertInstanceOf(CredentialRehashed.class, events.get(3));
      assertEquals("judy", rehashed.username());
      assertEquals(RehashReason.PARAMETERS_OUTDATED, rehashed.reason());
      assertFalse(assertInstanceOf(CredentialVerificationSucceeded.class, events.get(4)).rehashRequired());
      for (AuditEvent event : events) {
        assertFalse(event.toString().contains("Judy-pass-2026"), event.toString());
        assertFalse(event.toString().contains(outdated), event.toString());
      }
    } finally {
      JCustosServiceResolver.setCredentialAuditPublisher(null);
    }
  }

  @Test
  @DisplayName("SB19: without a registered publisher the directory logs in and publishes nothing")
  void noPublisherNoEvents() {
    JCustosServiceResolver.setCredentialAuditPublisher(null);
    PersistentUserDirectory directory = new PersistentUserDirectory(
        new InMemoryUserDirectoryPersistence(), fastPipeline(1000));
    directory.addUser("lena", "Lena-pass-2026", new User(12L, "Lena", EnumSet.of(AuthorizationRole.USER)));
    assertTrue(directory.findByCredentials(new Credentials("lena", "Lena-pass-2026")).isPresent());
    assertTrue(directory.findByCredentials(new Credentials("nobody", "whatever")).isEmpty());
  }

  /** Real PBKDF2 pipeline with test-sized iterations and no time floor. */
  private static PasswordHashingService fastPipeline(int iterations) {
    PasswordHashPolicy policy = DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, Map.of(
            Pbkdf2ParameterNames.ITERATIONS, Integer.toString(iterations),
            Pbkdf2ParameterNames.KEY_LENGTH, "32"))
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, Map.of(
            Pbkdf2ParameterNames.ITERATIONS, "1000", Pbkdf2ParameterNames.KEY_LENGTH, "32",
            Pbkdf2ParameterNames.SALT_LENGTH, "16"))
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, Map.of(
            Pbkdf2ParameterNames.ITERATIONS, "4000", Pbkdf2ParameterNames.KEY_LENGTH, "64",
            Pbkdf2ParameterNames.SALT_LENGTH, "64"))
        .build();
    return PasswordHashingServices.defaults(policy, NoLimitKdfExecutionLimiter.INSTANCE,
        NoOpPepperService.INSTANCE, VerificationCostFloor.of(Duration.ZERO));
  }

  /** Hand-written decorator over a real pipeline; counts KDF executions. */
  private static final class CountingHashingService implements PasswordHashingService {
    private final PasswordHashingService delegate;
    private final AtomicInteger kdfRuns = new AtomicInteger();

    CountingHashingService(PasswordHashingService delegate) {
      this.delegate = delegate;
    }

    @Override
    public PasswordHashResult hash(char[] password) {
      return delegate.hash(password);
    }

    @Override
    public CredentialVerificationResult verify(char[] password, String encodedHash) {
      kdfRuns.incrementAndGet();
      return delegate.verify(password, encodedHash);
    }

    @Override
    public RehashDecision needsRehash(String encodedHash) {
      return delegate.needsRehash(encodedHash);
    }

    @Override
    public CredentialVerificationResult verifyAgainstNothing(char[] password) {
      kdfRuns.incrementAndGet();
      return delegate.verifyAgainstNothing(password);
    }
  }
}
