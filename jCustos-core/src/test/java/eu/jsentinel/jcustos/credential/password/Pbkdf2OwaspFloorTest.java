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

import eu.jsentinel.jcustos.audit.RecordingSlf4jLogger;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.password.calibration.CalibrationProfile;
import eu.jsentinel.jcustos.credential.password.dummy.DefaultDummyVerificationService;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2Defaults;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterCalibrator;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterValidator;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashValidator;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashParameterValidatorRegistry;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashValidationException;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProviderRegistry;
import eu.jsentinel.jcustos.credential.password.rehash.RehashDecisionEngine;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.event.Level;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC043 (00.87.00, CWE-916): the shipped PBKDF2-HMAC-SHA256 floor is OWASP's 600 000 iterations
 * (until 00.87.00: 210 000, the value for HMAC-SHA512), the calibrator never returns a profile
 * below it, and defaults lowered together with the minimum are logged as
 * {@code credential/kdf-below-owasp-baseline}. Real PBKDF2 provider, real validators and
 * policies, {@link SecureRandom} salts; no mocks.
 */
@DisplayName("SC043 - PBKDF2 floor at the OWASP value for HMAC-SHA256")
class Pbkdf2OwaspFloorTest {

  private static final char[] PASSWORD = "synthetic-password-sc043".toCharArray();
  private static final SecureRandom RANDOM = new SecureRandom();

  private static Map<String, String> envelopeParameters(int iterations) {
    byte[] salt = new byte[16];
    RANDOM.nextBytes(salt);
    Map<String, String> parameters = new LinkedHashMap<>();
    parameters.put(Pbkdf2ParameterNames.ITERATIONS, Integer.toString(iterations));
    parameters.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    parameters.put(Pbkdf2ParameterNames.SALT, Base64.getEncoder().encodeToString(salt));
    return parameters;
  }

  /** Policy with the given default and minimum iteration count, the shipped maximum. */
  private static PasswordHashPolicy policy(int iterations, boolean rejectBelowMinimum) {
    Map<String, String> defaults = new LinkedHashMap<>(Pbkdf2Defaults.defaultParameters());
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, Integer.toString(iterations));
    Map<String, String> min = new LinkedHashMap<>(Pbkdf2Defaults.minimumParameters());
    min.put(Pbkdf2ParameterNames.ITERATIONS, Integer.toString(iterations));
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, Pbkdf2Defaults.maximumParameters())
        .rejectBelowMinimumOnVerify(rejectBelowMinimum)
        .build();
  }

  private static DefaultPasswordHashingService pipeline(
      PasswordHashPolicy policy, CredentialVerificationObserver observer) {
    PasswordHashProviderRegistry registry =
        new PasswordHashProviderRegistry(List.of(new Pbkdf2PasswordHashProvider()));
    return new DefaultPasswordHashingService(
        PasswordHashCodec.DEFAULT,
        new DefaultPasswordHashValidator(new PasswordHashParameterValidatorRegistry(
            List.of(new Pbkdf2ParameterValidator()))),
        registry,
        NoOpPepperService.INSTANCE,
        policy,
        new RehashDecisionEngine(),
        NoLimitKdfExecutionLimiter.INSTANCE,
        new DefaultDummyVerificationService(registry, policy, PasswordHashCodec.DEFAULT),
        VerificationCostFloor.of(Duration.ZERO),
        observer);
  }

  /** Real observer collecting the additional audit events. */
  private static final class RecordingObserver implements CredentialVerificationObserver {
    final List<InternalAuditEventType> events = new CopyOnWriteArrayList<>();

    @Override
    public void onOutcome(CredentialVerificationResult result) {
    }

    @Override
    public void onAuditEvent(InternalAuditEventType type, CredentialVerificationResult result) {
      events.add(type);
    }
  }

  @Test
  @DisplayName("the strict check refuses i=210000 and accepts i=600000 under the shipped bounds")
  void strictValidatorUsesTheOwaspFloor() {
    Pbkdf2ParameterValidator validator = new Pbkdf2ParameterValidator();
    assertEquals(600_000, Pbkdf2Defaults.MIN_ITERATIONS);
    assertThrows(PasswordHashValidationException.class, () -> validator.validate(
        envelopeParameters(210_000), Pbkdf2Defaults.minimumParameters(),
        Pbkdf2Defaults.maximumParameters()));
    validator.validate(envelopeParameters(600_000), Pbkdf2Defaults.minimumParameters(),
        Pbkdf2Defaults.maximumParameters());
  }

  @Test
  @DisplayName("a stored i=300000 hash verifies under referencePolicy(), is reported and rehashed")
  void storedHashBetweenOldAndNewFloorIsReported() {
    String legacy = pipeline(policy(300_000, false), CredentialVerificationObserver.NONE)
        .hash(PASSWORD).encodedHash();

    RecordingObserver observer = new RecordingObserver();
    DefaultPasswordHashingService reference =
        pipeline(Pbkdf2Defaults.referencePolicy(), observer);
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        reference.verify(PASSWORD, legacy));
    assertEquals(List.of(InternalAuditEventType.VERIFICATION_SUCCEEDED_BELOW_MINIMUM),
        observer.events);
    RehashDecision.Required required =
        assertInstanceOf(RehashDecision.Required.class, reference.needsRehash(legacy));
    assertEquals(RehashReason.PARAMETERS_OUTDATED, required.reason());
  }

  @Test
  @DisplayName("with rejectBelowMinimumOnVerify(true) the same stored hash is refused")
  void strictVerifyRefusesTheStoredHash() {
    String legacy = pipeline(policy(300_000, false), CredentialVerificationObserver.NONE)
        .hash(PASSWORD).encodedHash();
    CredentialVerificationResult.Failed failed = assertInstanceOf(
        CredentialVerificationResult.Failed.class,
        pipeline(policy(Pbkdf2Defaults.MIN_ITERATIONS, true), CredentialVerificationObserver.NONE)
            .verify(PASSWORD, legacy));
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_INVALID_PARAMETERS,
        failed.internalAuditEventType());
  }

  @Test
  @DisplayName("the calibrator never returns fewer iterations than the minimum")
  void calibrationIsClampedToTheMinimum() {
    AtomicLong nanos = new AtomicLong();
    // every reading advances the clock by one second: each hash appears to take a second
    Pbkdf2ParameterCalibrator calibrator = new Pbkdf2ParameterCalibrator(
        new Pbkdf2PasswordHashProvider(), () -> nanos.getAndAdd(1_000_000_000L),
        Clock.systemUTC(), 1_000, 32);
    CalibrationProfile profile = calibrator.calibrate(Duration.ofMillis(1));
    int iterations = Integer.parseInt(profile.parameters().get(Pbkdf2ParameterNames.ITERATIONS));
    assertEquals(Pbkdf2Defaults.MIN_ITERATIONS, iterations,
        "a profile below the OWASP floor was returned: " + profile.parameters());
  }

  @Test
  @DisplayName("defaults lowered together with the minimum are logged as below the OWASP baseline")
  void loweredDefaultsAreLogged() {
    assertTrue(new Pbkdf2ParameterValidator().baselineAdvisory(
        Pbkdf2Defaults.defaultParameters()).isEmpty());

    RecordingSlf4jLogger weakLog = new RecordingSlf4jLogger();
    pipeline(policy(300_000, false), CredentialVerificationObserver.NONE)
        .withLogSeams(System::nanoTime, weakLog);
    int line = weakLog.messages.indexOf(weakLog.messages.stream()
        .filter(m -> m.startsWith(DefaultPasswordHashingService.BELOW_OWASP_BASELINE_LOG_KEY))
        .findFirst()
        .orElseThrow(() -> new AssertionError("not logged: " + weakLog.messages)));
    assertEquals(Level.WARN, weakLog.levels.get(line));
    assertTrue(weakLog.messages.get(line).contains("i=300000"), weakLog.messages.get(line));

    RecordingSlf4jLogger referenceLog = new RecordingSlf4jLogger();
    pipeline(Pbkdf2Defaults.referencePolicy(), CredentialVerificationObserver.NONE)
        .withLogSeams(System::nanoTime, referenceLog);
    assertTrue(referenceLog.messages.stream().noneMatch(
            m -> m.startsWith(DefaultPasswordHashingService.BELOW_OWASP_BASELINE_LOG_KEY)),
        referenceLog.messages.toString());
  }
}
