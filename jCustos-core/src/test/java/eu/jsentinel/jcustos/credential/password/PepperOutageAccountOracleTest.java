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

import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.PublicFailureType;
import eu.jsentinel.jcustos.credential.password.dummy.DefaultDummyVerificationService;
import eu.jsentinel.jcustos.credential.password.dummy.DummyVerificationContext;
import eu.jsentinel.jcustos.credential.password.dummy.DummyVerificationService;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterValidator;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.pepper.InMemoryPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperReference;
import eu.jsentinel.jcustos.credential.password.pepper.PepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashValidator;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashParameterValidatorRegistry;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProviderRegistry;
import eu.jsentinel.jcustos.credential.password.rehash.RehashDecisionEngine;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC006 (00.87.00, CWE-204, CWE-203, CWE-208): the dummy path depends on the pepper source as a
 * real verification of a peppered hash does. During an outage of the source - an unreachable
 * PKCS#11 token in store mode, an HSM or a KMS - a known account, an unknown one, a damaged
 * stored hash, a hash with an unknown pepper key and a hash without a pepper (decision SC006-D1)
 * all answer {@code TEMPORARILY_UNAVAILABLE}; until 00.86.00 only the known account did, which
 * made every login probe an account oracle that the lockout did not count. The calibrated
 * verification floor includes the round trip of the source.
 *
 * <p>Real PBKDF2 provider, real {@link InMemoryPepperService} behind an outage switch, real
 * {@link DefaultDummyVerificationService}; no mocks. The wall-clock check lives in
 * {@code PepperRoundTripTimingTest}.</p>
 */
@DisplayName("SC006 - the dummy path asks the pepper source too")
class PepperOutageAccountOracleTest {

  private static final char[] PASSWORD = "correct horse battery".toCharArray();
  private static final char[] WRONG = "wrong".toCharArray();
  private static final String KEY_ID = "pepper-2026";

  static byte[] key() {
    byte[] key = new byte[32];
    new SecureRandom().nextBytes(key);
    return key;
  }

  static PasswordHashPolicy fastPolicy() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>(defaults);
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, "2000");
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

  static PasswordHashProviderRegistry registry() {
    return new PasswordHashProviderRegistry(List.of(new Pbkdf2PasswordHashProvider()));
  }

  /** The pipeline with a floor of zero, so the outcome tests do not wait. */
  static DefaultPasswordHashingService pipeline(PepperService pepper,
                                                DummyVerificationService dummy) {
    PasswordHashProviderRegistry registry = registry();
    return new DefaultPasswordHashingService(PasswordHashCodec.DEFAULT,
        new DefaultPasswordHashValidator(new PasswordHashParameterValidatorRegistry(
            List.of(new Pbkdf2ParameterValidator()))),
        registry, pepper, fastPolicy(), new RehashDecisionEngine(),
        NoLimitKdfExecutionLimiter.INSTANCE, dummy, VerificationCostFloor.of(Duration.ZERO));
  }

  static DefaultPasswordHashingService pipeline(PepperService pepper) {
    return pipeline(pepper, new DefaultDummyVerificationService(registry(), fastPolicy(),
        PasswordHashCodec.DEFAULT));
  }

  static OutagePepperService outage() {
    return new OutagePepperService(InMemoryPepperService.withActiveKey(KEY_ID, key()));
  }

  static void assertUnavailable(CredentialVerificationResult result) {
    CredentialVerificationResult.Failed failed =
        assertInstanceOf(CredentialVerificationResult.Failed.class, result);
    assertEquals(PublicFailureType.TEMPORARILY_UNAVAILABLE, failed.publicFailureType(),
        "an outage of the pepper source answers 'try again' whatever the account");
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_PEPPER_UNAVAILABLE,
        failed.internalAuditEventType());
  }

  static void assertInvalid(CredentialVerificationResult result, InternalAuditEventType type) {
    CredentialVerificationResult.Failed failed =
        assertInstanceOf(CredentialVerificationResult.Failed.class, result);
    assertEquals(PublicFailureType.INVALID_CREDENTIALS, failed.publicFailureType());
    assertEquals(type, failed.internalAuditEventType());
  }

  @ParameterizedTest(name = "source {0}")
  @EnumSource(value = OutagePepperService.Mode.class, names = {"UNAVAILABLE", "THROWING"})
  @DisplayName("a known and an unknown account answer alike during an outage")
  void unknownAndKnownAccountAnswerAlikeDuringOutage(OutagePepperService.Mode failure) {
    OutagePepperService pepper = outage();
    DefaultPasswordHashingService service = pipeline(pepper);
    String hash = service.hash(PASSWORD).encodedHash();
    pepper.mode(failure);

    assertUnavailable(service.verify(WRONG, hash));
    assertUnavailable(service.verifyAgainstNothing(WRONG));

    CredentialVerificationResult known =
        ConstantCostCredentialCheck.verify(Optional.of(hash), WRONG, service);
    CredentialVerificationResult unknown =
        ConstantCostCredentialCheck.verify(Optional.empty(), WRONG, service);
    assertThrows(CredentialVerificationUnavailableException.class,
        () -> CredentialVerificationUnavailableException.throwIfUnavailable(known));
    assertThrows(CredentialVerificationUnavailableException.class,
        () -> CredentialVerificationUnavailableException.throwIfUnavailable(unknown),
        "the unknown account must not be counted as a failed attempt either");
  }

  @Test
  @DisplayName("a damaged hash and a hash with an unknown pepper key answer alike during an outage")
  void damagedAndUnknownKeyHashesAnswerAlikeDuringOutage() {
    OutagePepperService pepper = outage();
    DefaultPasswordHashingService service = pipeline(pepper);
    String damaged = service.hash(PASSWORD).encodedHash().replace("$p=i=1000", "$p=i=9999");
    String otherKey = pipeline(InMemoryPepperService.withActiveKey("other-key", key()))
        .hash(PASSWORD).encodedHash();
    // the controls before the outage: both are plain wrong credentials
    assertInvalid(service.verify(PASSWORD, damaged),
        InternalAuditEventType.VERIFICATION_FAILED_INVALID_PARAMETERS);
    assertInvalid(service.verify(PASSWORD, otherKey),
        InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY);

    pepper.mode(OutagePepperService.Mode.UNAVAILABLE);

    assertUnavailable(service.verify(PASSWORD, damaged));
    assertUnavailable(service.verify(PASSWORD, otherKey));
    assertUnavailable(service.verify(PASSWORD, null));
  }

  @Test
  @DisplayName("the dummy path asks the source for exactly one tag, and none without a pepper")
  void dummyPathCallsThePepperSourceExactlyOnce() {
    OutagePepperService pepper = outage();
    DefaultPasswordHashingService service = pipeline(pepper);
    String hash = service.hash(PASSWORD).encodedHash();

    pepper.resetCalls();
    assertInvalid(service.verifyAgainstNothing(WRONG),
        InternalAuditEventType.VERIFICATION_DUMMY_PATH);
    assertEquals(1, pepper.macCalls(), "the dummy path pays the round trip of the source");

    pepper.resetCalls();
    assertInvalid(service.verify(WRONG, hash), InternalAuditEventType.VERIFICATION_FAILED_MISMATCH);
    assertEquals(1, pepper.macCalls(), "a real verification asks once, as before");

    OutagePepperService none = new OutagePepperService(NoOpPepperService.INSTANCE);
    DefaultPasswordHashingService unpeppered = pipeline(none);
    assertInvalid(unpeppered.verifyAgainstNothing(WRONG),
        InternalAuditEventType.VERIFICATION_DUMMY_PATH);
    assertInvalid(unpeppered.verify(WRONG, unpeppered.hash(PASSWORD).encodedHash()),
        InternalAuditEventType.VERIFICATION_FAILED_MISMATCH);
    assertEquals(0, none.macCalls(), "without an active key nothing is asked");
  }

  @Test
  @DisplayName("a dummy service written before 00.87.00 still depends on the pepper")
  void legacyDummyServiceStillDependsOnThePepper() {
    DummyVerificationService real =
        new DefaultDummyVerificationService(registry(), fastPolicy(), PasswordHashCodec.DEFAULT);
    // overrides only the two-argument method, as every implementation before 00.87.00 does
    DummyVerificationService legacy = new DummyVerificationService() {
      @Override
      public void runDummyKdf(char[] password, DummyVerificationContext context) {
        real.runDummyKdf(password, context);
      }
    };
    OutagePepperService pepper = outage();
    DefaultPasswordHashingService service = pipeline(pepper, legacy);

    pepper.resetCalls();
    assertInvalid(service.verifyAgainstNothing(WRONG),
        InternalAuditEventType.VERIFICATION_DUMMY_PATH);
    assertEquals(1, pepper.macCalls(), "the pipeline asks the source itself");

    pepper.mode(OutagePepperService.Mode.UNAVAILABLE);
    assertUnavailable(service.verifyAgainstNothing(WRONG));
  }

  @Test
  @DisplayName("SC006-D1: a hash without a pepper answers alike during an outage of the active key")
  void unpepperedLegacyHashAnswersAlikeDuringOutage() {
    String legacy = pipeline(NoOpPepperService.INSTANCE).hash(PASSWORD).encodedHash();
    OutagePepperService pepper = outage();
    DefaultPasswordHashingService service = pipeline(pepper);
    // before the outage the legacy hash still verifies, asking for one discarded tag
    pepper.resetCalls();
    assertInstanceOf(CredentialVerificationResult.Verified.class, service.verify(PASSWORD, legacy));
    assertEquals(1, pepper.macCalls());

    pepper.mode(OutagePepperService.Mode.UNAVAILABLE);
    pepper.resetCalls();
    assertUnavailable(service.verify(PASSWORD, legacy));
    assertUnavailable(service.verify(WRONG, legacy));
    assertEquals(2, pepper.macCalls());
  }

  @Test
  @DisplayName("the calibrated floor includes the round trip of the pepper source")
  void floorIncludesThePepperRoundTrip() {
    // a test clock that only the pepper source advances: the KDF costs nothing on it
    AtomicLong clock = new AtomicLong();
    long roundTrip = Duration.ofMillis(60).toNanos();
    OutagePepperService pepper = outage().roundTrip(() -> clock.addAndGet(roundTrip));
    PepperReference reference = new PepperReference(KEY_ID, input -> pepper.mac(KEY_ID, input));
    VerificationCostFloor.Pacer pacer = deadline -> clock.set(Math.max(clock.get(), deadline));

    VerificationCostFloor withPepper = VerificationCostFloor.calibrate(registry(), fastPolicy(),
        PasswordHashCodec.DEFAULT, Optional.of(reference), clock::get, pacer);
    VerificationCostFloor withoutPepper = VerificationCostFloor.calibrate(registry(),
        fastPolicy(), PasswordHashCodec.DEFAULT, clock::get, pacer);

    assertEquals(Duration.ofMillis(66), withPepper.floor(), "round trip plus ten per cent");
    assertEquals(Duration.ZERO, withoutPepper.floor());
    assertEquals(1 + VerificationCostFloor.CALIBRATION_RUNS, pepper.macCalls());
  }

  @Test
  @DisplayName("the pipeline calibrates with the active pepper key")
  void pipelineCalibratesWithTheActiveKey() {
    OutagePepperService pepper = outage();
    PasswordHashProviderRegistry registry = registry();
    new DefaultPasswordHashingService(PasswordHashCodec.DEFAULT,
        new DefaultPasswordHashValidator(new PasswordHashParameterValidatorRegistry(
            List.of(new Pbkdf2ParameterValidator()))),
        registry, pepper, fastPolicy(), new RehashDecisionEngine(),
        NoLimitKdfExecutionLimiter.INSTANCE,
        new DefaultDummyVerificationService(registry, fastPolicy(), PasswordHashCodec.DEFAULT));
    assertEquals(1 + VerificationCostFloor.CALIBRATION_RUNS, pepper.macCalls(),
        "one hash and the timed verifications of the calibration ask the source");
  }

  @Test
  @DisplayName("an unavailable source at start-up still yields a floor, measured without the pepper")
  void calibrationSurvivesAnUnavailableSourceAtStartup() {
    for (OutagePepperService.Mode failure
        : List.of(OutagePepperService.Mode.UNAVAILABLE, OutagePepperService.Mode.THROWING)) {
      OutagePepperService pepper = outage().mode(failure);
      PasswordHashProviderRegistry registry = registry();
      DefaultPasswordHashingService service = new DefaultPasswordHashingService(
          PasswordHashCodec.DEFAULT,
          new DefaultPasswordHashValidator(new PasswordHashParameterValidatorRegistry(
              List.of(new Pbkdf2ParameterValidator()))),
          registry, pepper, fastPolicy(), new RehashDecisionEngine(),
          NoLimitKdfExecutionLimiter.INSTANCE,
          new DefaultDummyVerificationService(registry, fastPolicy(), PasswordHashCodec.DEFAULT));
      assertTrue(service.verificationCostFloor().floor().compareTo(Duration.ZERO) > 0,
          failure + ": " + service.verificationCostFloor());
    }
  }
}
