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

import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.PublicFailureType;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationObserver;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.DefaultPasswordHashingService;
import eu.jsentinel.jcustos.credential.password.RehashDecision;
import eu.jsentinel.jcustos.credential.password.RehashReason;
import eu.jsentinel.jcustos.credential.password.VerificationCostFloor;
import eu.jsentinel.jcustos.credential.password.bouncycastle.argon2.Argon2idDefaults;
import eu.jsentinel.jcustos.credential.password.bouncycastle.argon2.Argon2idParameterNames;
import eu.jsentinel.jcustos.credential.password.bouncycastle.bcrypt.BcryptDefaults;
import eu.jsentinel.jcustos.credential.password.bouncycastle.bcrypt.BcryptParameterNames;
import eu.jsentinel.jcustos.credential.password.bouncycastle.scrypt.ScryptDefaults;
import eu.jsentinel.jcustos.credential.password.bouncycastle.scrypt.ScryptParameterNames;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB24 (CWE-703, CWE-440, incomplete fix of R044): stored scrypt, Argon2id and
 * bcrypt hashes below the active policy's minimum &mdash; scrypt with the
 * pre-00.75.20 default {@code N = 2^15}, Argon2id with 16&nbsp;MiB &mdash;
 * verify under the reference policies, raise
 * {@code VERIFICATION_SUCCEEDED_BELOW_MINIMUM} and are rehashed, while the
 * upper bounds, the structure and the absolute floors stay hard rejections.
 * Real Bouncy Castle providers, real {@code DefaultPasswordHashValidator},
 * real policies; no mocks.
 */
@DisplayName("SB24 - stored hashes below a raised parameter minimum verify and migrate")
class StoredHashBelowPolicyMinimumBcTest {

  private static final char[] PASSWORD = "correct horse battery staple".toCharArray();
  private static final PasswordHashCodec CODEC = PasswordHashCodec.DEFAULT;

  /** Real observer recording the additional audit events of the pipeline. */
  private static final class RecordingObserver implements CredentialVerificationObserver {
    final List<InternalAuditEventType> events = new CopyOnWriteArrayList<>();

    @Override
    public void onOutcome(CredentialVerificationResult result) {
      // outcomes are covered by the result itself
    }

    @Override
    public void onAuditEvent(InternalAuditEventType type, CredentialVerificationResult result) {
      events.add(type);
    }
  }

  /**
   * The modern wiring of {@link BouncyCastleHashingServices}, without the
   * limiter (a 128 MiB scrypt run must not be shed on a small test heap) and
   * without the calibrated floor (no start-up KDFs).
   */
  private static DefaultPasswordHashingService service(
      PasswordHashPolicy policy, CredentialVerificationObserver observer) {
    DefaultPasswordHashingService service = (DefaultPasswordHashingService)
        BouncyCastleHashingServices.modern(policy, NoLimitKdfExecutionLimiter.INSTANCE,
            NoOpPepperService.INSTANCE, VerificationCostFloor.of(Duration.ZERO));
    return service.withObserver(observer);
  }

  private static DefaultPasswordHashingService service(PasswordHashPolicy policy) {
    return service(policy, CredentialVerificationObserver.NONE);
  }

  private static PasswordHashPolicy singleAlgorithm(
      String algorithm, String providerId, Map<String, String> defaults,
      Map<String, String> minimum, Map<String, String> maximum, boolean rejectBelowMinimum) {
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(algorithm)
        .preferredProviderId(providerId)
        .defaultParameters(algorithm, defaults)
        .minimumParameters(algorithm, minimum)
        .maximumParameters(algorithm, maximum)
        .rejectBelowMinimumOnVerify(rejectBelowMinimum)
        .build();
  }

  /** The scrypt reference policy as shipped before 00.75.20: N = 2^15, minimum 2^14. */
  private static PasswordHashPolicy scryptPolicyBefore007520() {
    Map<String, String> defaults = new LinkedHashMap<>(ScryptDefaults.defaultParameters());
    defaults.put(ScryptParameterNames.N, "32768");
    Map<String, String> minimum = new LinkedHashMap<>(ScryptDefaults.minimumParameters());
    minimum.put(ScryptParameterNames.N, "16384");
    return singleAlgorithm(ScryptParameterNames.ALGORITHM, ScryptParameterNames.PROVIDER_ID,
        defaults, minimum, ScryptDefaults.maximumParameters(), false);
  }

  private static String param(String encoded, String key) {
    return CODEC.decode(encoded).envelope().parameters().get(key);
  }

  /** The stored hash with one parameter replaced, as a tampered or imported row would carry. */
  private static String withParameter(String encoded, String key, String value) {
    PasswordHashEnvelope envelope = CODEC.decode(encoded).envelope();
    Map<String, String> parameters = new LinkedHashMap<>(envelope.parameters());
    parameters.put(key, value);
    return CODEC.encode(new PasswordHashEnvelope(
        envelope.formatVersion(), envelope.credentialType(), envelope.algorithm(),
        envelope.providerId(), envelope.policyVersion(), envelope.pepperKeyId(),
        parameters, envelope.innerHash()));
  }

  private static void assertRejectedByValidator(CredentialVerificationResult result) {
    CredentialVerificationResult.Failed failed =
        assertInstanceOf(CredentialVerificationResult.Failed.class, result);
    assertEquals(PublicFailureType.INVALID_CREDENTIALS, failed.publicFailureType());
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_INVALID_PARAMETERS,
        failed.internalAuditEventType());
    // the validator rejected it before the provider: a provider error would
    // carry the provider's message as diagnostic (SB19)
    assertTrue(failed.diagnostic().isEmpty(), "rejected by the provider, not the validator");
  }

  private static String legacyScryptHash() {
    String legacy = service(scryptPolicyBefore007520()).hash(PASSWORD).encodedHash();
    assertEquals("32768", param(legacy, ScryptParameterNames.N));
    return legacy;
  }

  @Test
  @DisplayName("scrypt N=2^15 from before 00.75.20 verifies under the scrypt reference policy and is rehashed to 2^17")
  void legacyScryptMigratesUnderReferencePolicy() {
    String legacy = legacyScryptHash();
    RecordingObserver observer = new RecordingObserver();
    DefaultPasswordHashingService current = service(ScryptDefaults.referencePolicy(), observer);

    assertInstanceOf(CredentialVerificationResult.Verified.class, current.verify(PASSWORD, legacy));
    assertEquals(List.of(InternalAuditEventType.VERIFICATION_SUCCEEDED_BELOW_MINIMUM),
        observer.events);
    RehashDecision.Required required =
        assertInstanceOf(RehashDecision.Required.class, current.needsRehash(legacy));
    assertEquals(RehashReason.PARAMETERS_OUTDATED, required.reason());

    String fresh = current.hash(PASSWORD).encodedHash();
    assertEquals(Integer.toString(ScryptDefaults.DEFAULT_N), param(fresh, ScryptParameterNames.N));
    assertEquals("131072", param(fresh, ScryptParameterNames.N));
    assertInstanceOf(CredentialVerificationResult.Verified.class, current.verify(PASSWORD, fresh));
    assertInstanceOf(RehashDecision.NotRequired.class, current.needsRehash(fresh));
    assertEquals(1, observer.events.size(), "the rehashed hash meets the minimum");
  }

  @Test
  @DisplayName("scrypt N=2^15 verifies under modern() and is reported for a rehash")
  void legacyScryptVerifiesUnderModernProfile() {
    String legacy = legacyScryptHash();
    RecordingObserver observer = new RecordingObserver();
    DefaultPasswordHashingService modern =
        service(BouncyCastleHashingServices.modernPolicy(), observer);

    assertInstanceOf(CredentialVerificationResult.Verified.class, modern.verify(PASSWORD, legacy));
    assertEquals(List.of(InternalAuditEventType.VERIFICATION_SUCCEEDED_BELOW_MINIMUM),
        observer.events);
    assertInstanceOf(RehashDecision.Required.class, modern.needsRehash(legacy));
  }

  @Test
  @DisplayName("Argon2id m=16384 KiB verifies under the Argon2id reference policy (minimum 19456) and is rehashed")
  void argon2idBelowMinimumMigrates() {
    Map<String, String> defaults = new LinkedHashMap<>(Argon2idDefaults.defaultParameters());
    defaults.put(Argon2idParameterNames.ITERATIONS, "1");
    defaults.put(Argon2idParameterNames.MEMORY_KIB, "16384");
    Map<String, String> minimum = new LinkedHashMap<>(Argon2idDefaults.minimumParameters());
    minimum.put(Argon2idParameterNames.MEMORY_KIB, "8192");
    // SC043: the shipped minimum is t=2 since 00.87.00; the legacy policy lowered both
    minimum.put(Argon2idParameterNames.ITERATIONS, "1");
    String legacy = service(singleAlgorithm(Argon2idParameterNames.ALGORITHM,
        Argon2idParameterNames.PROVIDER_ID, defaults, minimum,
        Argon2idDefaults.maximumParameters(), false)).hash(PASSWORD).encodedHash();
    assertEquals("16384", param(legacy, Argon2idParameterNames.MEMORY_KIB));

    RecordingObserver observer = new RecordingObserver();
    DefaultPasswordHashingService current = service(Argon2idDefaults.referencePolicy(), observer);
    assertInstanceOf(CredentialVerificationResult.Verified.class, current.verify(PASSWORD, legacy));
    assertEquals(List.of(InternalAuditEventType.VERIFICATION_SUCCEEDED_BELOW_MINIMUM),
        observer.events);
    RehashDecision.Required required =
        assertInstanceOf(RehashDecision.Required.class, current.needsRehash(legacy));
    assertEquals(RehashReason.PARAMETERS_OUTDATED, required.reason());

    String fresh = current.hash(PASSWORD).encodedHash();
    assertEquals(Integer.toString(Argon2idDefaults.DEFAULT_MEMORY_KIB),
        param(fresh, Argon2idParameterNames.MEMORY_KIB));
    assertInstanceOf(CredentialVerificationResult.Verified.class, current.verify(PASSWORD, fresh));
    assertInstanceOf(RehashDecision.NotRequired.class, current.needsRehash(fresh));
  }

  @Test
  @DisplayName("bcrypt cost 4 verifies under the bcrypt reference policy (minimum 10) and is reported for a rehash")
  void bcryptBelowMinimumVerifies() {
    Map<String, String> defaults = new LinkedHashMap<>(BcryptDefaults.defaultParameters());
    defaults.put(BcryptParameterNames.COST, "4");
    Map<String, String> minimum = Map.of(BcryptParameterNames.COST, "4");
    String legacy = service(singleAlgorithm(BcryptParameterNames.ALGORITHM,
        BcryptParameterNames.PROVIDER_ID, defaults, minimum,
        BcryptDefaults.maximumParameters(), false)).hash(PASSWORD).encodedHash();

    RecordingObserver observer = new RecordingObserver();
    DefaultPasswordHashingService current = service(BcryptDefaults.referencePolicy(), observer);
    assertInstanceOf(CredentialVerificationResult.Verified.class, current.verify(PASSWORD, legacy));
    assertEquals(List.of(InternalAuditEventType.VERIFICATION_SUCCEEDED_BELOW_MINIMUM),
        observer.events);
    RehashDecision.Required required =
        assertInstanceOf(RehashDecision.Required.class, current.needsRehash(legacy));
    assertEquals(RehashReason.PARAMETERS_OUTDATED, required.reason());
  }

  @Test
  @DisplayName("upper bounds still reject: scrypt N above MAX_N, Argon2id m above MAX_MEMORY_KIB")
  void upperBoundsStillReject() {
    DefaultPasswordHashingService scrypt = service(ScryptDefaults.referencePolicy());
    String legacy = legacyScryptHash();
    assertRejectedByValidator(scrypt.verify(PASSWORD,
        withParameter(legacy, ScryptParameterNames.N, Integer.toString(ScryptDefaults.MAX_N * 2))));

    DefaultPasswordHashingService argon = service(Argon2idDefaults.referencePolicy());
    String fresh = argon.hash(PASSWORD).encodedHash();
    assertRejectedByValidator(argon.verify(PASSWORD, withParameter(fresh,
        Argon2idParameterNames.MEMORY_KIB, Integer.toString(Argon2idDefaults.MAX_MEMORY_KIB + 1))));
  }

  @Test
  @DisplayName("absolute floors still reject: scrypt N=2^4, bcrypt cost 3, Argon2id m below 8*p")
  void absoluteFloorsStillReject() {
    DefaultPasswordHashingService scrypt = service(ScryptDefaults.referencePolicy());
    assertRejectedByValidator(scrypt.verify(PASSWORD,
        withParameter(legacyScryptHash(), ScryptParameterNames.N, "16")));

    Map<String, String> bcryptDefaults = new LinkedHashMap<>(BcryptDefaults.defaultParameters());
    bcryptDefaults.put(BcryptParameterNames.COST, "4");
    String bcrypt = service(singleAlgorithm(BcryptParameterNames.ALGORITHM,
        BcryptParameterNames.PROVIDER_ID, bcryptDefaults, Map.of(BcryptParameterNames.COST, "4"),
        BcryptDefaults.maximumParameters(), false)).hash(PASSWORD).encodedHash();
    assertRejectedByValidator(service(BcryptDefaults.referencePolicy()).verify(PASSWORD,
        withParameter(bcrypt, BcryptParameterNames.COST, "3")));

    DefaultPasswordHashingService argon = service(Argon2idDefaults.referencePolicy());
    String fresh = argon.hash(PASSWORD).encodedHash();
    String twoLanes = withParameter(fresh, Argon2idParameterNames.PARALLELISM, "2");
    assertRejectedByValidator(argon.verify(PASSWORD,
        withParameter(twoLanes, Argon2idParameterNames.MEMORY_KIB, "15")));
  }

  @Test
  @DisplayName("structure still rejects: scrypt N not a power of two, salt not base64")
  void structureStillRejects() {
    DefaultPasswordHashingService scrypt = service(ScryptDefaults.referencePolicy());
    String legacy = legacyScryptHash();
    assertRejectedByValidator(scrypt.verify(PASSWORD,
        withParameter(legacy, ScryptParameterNames.N, "100000")));
    assertRejectedByValidator(scrypt.verify(PASSWORD,
        withParameter(legacy, ScryptParameterNames.SALT, "@@not-base64@@")));
  }

  @Test
  @DisplayName("rejectBelowMinimumOnVerify = true restores the strict check for the legacy scrypt hash")
  void optInRejectsLegacyScrypt() {
    PasswordHashPolicy strict = singleAlgorithm(ScryptParameterNames.ALGORITHM,
        ScryptParameterNames.PROVIDER_ID, ScryptDefaults.defaultParameters(),
        ScryptDefaults.minimumParameters(), ScryptDefaults.maximumParameters(), true);
    RecordingObserver observer = new RecordingObserver();
    assertRejectedByValidator(service(strict, observer).verify(PASSWORD, legacyScryptHash()));
    assertTrue(observer.events.isEmpty());
  }

  @Test
  @DisplayName("a policy whose Argon2id default m=16384 lies below its minimum 19456 is refused")
  void inconsistentArgon2idPolicyRefused() {
    Map<String, String> defaults = new LinkedHashMap<>(Argon2idDefaults.defaultParameters());
    defaults.put(Argon2idParameterNames.MEMORY_KIB, "16384");
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> service(singleAlgorithm(Argon2idParameterNames.ALGORITHM,
            Argon2idParameterNames.PROVIDER_ID, defaults, Argon2idDefaults.minimumParameters(),
            Argon2idDefaults.maximumParameters(), false)));
    assertTrue(refused.getMessage().contains(Argon2idParameterNames.MEMORY_KIB + "=16384"),
        refused.getMessage());
    assertTrue(refused.getMessage().contains("below its own minimum 19456"), refused.getMessage());
  }
}
