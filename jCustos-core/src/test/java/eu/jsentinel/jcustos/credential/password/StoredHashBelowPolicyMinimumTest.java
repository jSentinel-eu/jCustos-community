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
import eu.jsentinel.jcustos.credential.history.InMemoryPasswordHistoryStore;
import eu.jsentinel.jcustos.credential.history.PasswordHistoryCheck;
import eu.jsentinel.jcustos.credential.history.PasswordHistoryPolicy;
import eu.jsentinel.jcustos.credential.history.PasswordHistoryService;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.password.dummy.DefaultDummyVerificationService;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterValidator;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashValidator;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashParameterValidatorRegistry;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicyConsistency;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProviderRegistry;
import eu.jsentinel.jcustos.credential.password.rehash.RehashDecisionEngine;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB24 (CWE-703, CWE-440): a stored PBKDF2 hash whose iteration count lies
 * below the active policy's minimum &mdash; but above the absolute floor
 * &mdash; verifies, raises {@code VERIFICATION_SUCCEEDED_BELOW_MINIMUM} and is
 * reported for a rehash, instead of failing as a wrong password. Real PBKDF2
 * provider, real {@link DefaultPasswordHashValidator}, real policies; no mocks.
 */
@DisplayName("SB24 - stored PBKDF2 hashes below the policy minimum verify and are rehashed")
class StoredHashBelowPolicyMinimumTest {

  private static final char[] PASSWORD = "correct horse battery".toCharArray();

  private static PasswordHashPolicy policy(int defaultIterations, int minIterations,
                                           boolean rejectBelowMinimum) {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, Integer.toString(defaultIterations));
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>();
    min.put(Pbkdf2ParameterNames.ITERATIONS, Integer.toString(minIterations));
    min.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, "8000");
    max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max)
        .rejectBelowMinimumOnVerify(rejectBelowMinimum)
        .build();
  }

  /** The policy before the minimum was raised: hashes with 1500 iterations. */
  private static PasswordHashPolicy oldPolicy() {
    return policy(1500, 1000, false);
  }

  /** The policy after the minimum was raised to 2000 iterations. */
  private static PasswordHashPolicy raisedPolicy() {
    return policy(3000, 2000, false);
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

  /** Real observer recording outcomes and the additional audit events. */
  private static final class RecordingObserver implements CredentialVerificationObserver {
    final List<CredentialVerificationResult> outcomes = new CopyOnWriteArrayList<>();
    final List<InternalAuditEventType> events = new CopyOnWriteArrayList<>();

    @Override
    public void onOutcome(CredentialVerificationResult result) {
      outcomes.add(result);
    }

    @Override
    public void onAuditEvent(InternalAuditEventType type, CredentialVerificationResult result) {
      assertInstanceOf(CredentialVerificationResult.Verified.class, result);
      events.add(type);
    }
  }

  @Test
  @DisplayName("a hash below the raised minimum verifies, is reported and is rehashed to the defaults")
  void belowMinimumVerifiesAndMigrates() {
    String legacy = pipeline(oldPolicy(), CredentialVerificationObserver.NONE)
        .hash(PASSWORD).encodedHash();
    assertEquals("1500", PasswordHashCodec.DEFAULT.decode(legacy).envelope()
        .parameters().get(Pbkdf2ParameterNames.ITERATIONS));

    RecordingObserver observer = new RecordingObserver();
    DefaultPasswordHashingService raised = pipeline(raisedPolicy(), observer);

    CredentialVerificationResult result = raised.verify(PASSWORD, legacy);
    assertInstanceOf(CredentialVerificationResult.Verified.class, result);
    assertEquals(List.of(InternalAuditEventType.VERIFICATION_SUCCEEDED_BELOW_MINIMUM),
        observer.events);

    RehashDecision decision = raised.needsRehash(legacy);
    RehashDecision.Required required = assertInstanceOf(RehashDecision.Required.class, decision);
    assertEquals(RehashReason.PARAMETERS_OUTDATED, required.reason());

    String fresh = raised.hash(PASSWORD).encodedHash();
    assertEquals("3000", PasswordHashCodec.DEFAULT.decode(fresh).envelope()
        .parameters().get(Pbkdf2ParameterNames.ITERATIONS));
    assertInstanceOf(CredentialVerificationResult.Verified.class, raised.verify(PASSWORD, fresh));
    assertInstanceOf(RehashDecision.NotRequired.class, raised.needsRehash(fresh));
    // the fresh hash meets the minimum: no second event
    assertEquals(1, observer.events.size());
  }

  @Test
  @DisplayName("a wrong password against a below-minimum hash is still a mismatch, without the event")
  void wrongPasswordStillFails() {
    String legacy = pipeline(oldPolicy(), CredentialVerificationObserver.NONE)
        .hash(PASSWORD).encodedHash();
    RecordingObserver observer = new RecordingObserver();
    CredentialVerificationResult result = pipeline(raisedPolicy(), observer)
        .verify("wrong".toCharArray(), legacy);
    CredentialVerificationResult.Failed failed =
        assertInstanceOf(CredentialVerificationResult.Failed.class, result);
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_MISMATCH,
        failed.internalAuditEventType());
    assertTrue(observer.events.isEmpty());
  }

  @Test
  @DisplayName("a hash below the absolute floor is still rejected before any KDF")
  void belowAbsoluteFloorRejected() {
    String tooWeak = pipeline(policy(999, 500, false), CredentialVerificationObserver.NONE)
        .hash(PASSWORD).encodedHash();
    CredentialVerificationResult result = pipeline(raisedPolicy(),
        CredentialVerificationObserver.NONE).verify(PASSWORD, tooWeak);
    CredentialVerificationResult.Failed failed =
        assertInstanceOf(CredentialVerificationResult.Failed.class, result);
    assertEquals(PublicFailureType.INVALID_CREDENTIALS, failed.publicFailureType());
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_INVALID_PARAMETERS,
        failed.internalAuditEventType());
  }

  @Test
  @DisplayName("rejectBelowMinimumOnVerify restores the strict check")
  void optInRejectsBelowMinimum() {
    String legacy = pipeline(oldPolicy(), CredentialVerificationObserver.NONE)
        .hash(PASSWORD).encodedHash();
    CredentialVerificationResult result = pipeline(policy(3000, 2000, true),
        CredentialVerificationObserver.NONE).verify(PASSWORD, legacy);
    CredentialVerificationResult.Failed failed =
        assertInstanceOf(CredentialVerificationResult.Failed.class, result);
    assertEquals(PublicFailureType.INVALID_CREDENTIALS, failed.publicFailureType());
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_INVALID_PARAMETERS,
        failed.internalAuditEventType());
  }

  @Test
  @DisplayName("needsRehash flags a salt below the minimum, which the defaults do not name")
  void needsRehashFlagsShortSalt() {
    DefaultPasswordHashingService raised = pipeline(raisedPolicy(),
        CredentialVerificationObserver.NONE);
    String fresh = raised.hash(PASSWORD).encodedHash();
    PasswordHashEnvelope envelope = PasswordHashCodec.DEFAULT.decode(fresh).envelope();
    Map<String, String> parameters = new LinkedHashMap<>(envelope.parameters());
    parameters.put(Pbkdf2ParameterNames.SALT, Base64.getEncoder().encodeToString(new byte[12]));
    String shortSalt = PasswordHashCodec.DEFAULT.encode(new PasswordHashEnvelope(
        envelope.formatVersion(), envelope.credentialType(), envelope.algorithm(),
        envelope.providerId(), envelope.policyVersion(), envelope.pepperKeyId(),
        parameters, envelope.innerHash()));
    RehashDecision.Required required =
        assertInstanceOf(RehashDecision.Required.class, raised.needsRehash(shortSalt));
    assertEquals(RehashReason.PARAMETERS_OUTDATED, required.reason());
  }

  @Test
  @DisplayName("a history entry below the minimum is recognised as reused and raises the event")
  void historyEntryBelowMinimumIsRecognised() {
    String legacy = pipeline(oldPolicy(), CredentialVerificationObserver.NONE)
        .hash(PASSWORD).encodedHash();
    RecordingObserver observer = new RecordingObserver();
    PasswordHistoryService history = new PasswordHistoryService(
        new InMemoryPasswordHistoryStore(), pipeline(raisedPolicy(), observer));
    PasswordHistoryPolicy retain = PasswordHistoryPolicy.retain(5);
    history.recordNew("alice", legacy, Instant.EPOCH, retain);

    // until 00.84.20 the entry failed with INVALID_PARAMETERS: Indeterminate
    assertInstanceOf(PasswordHistoryCheck.Reused.class,
        history.check("alice", SecretValue.ofChars(PASSWORD), retain));
    // documented: the event belongs to the verify call, not to a sign-in, and
    // recurs because history entries are never rehashed
    assertInstanceOf(PasswordHistoryCheck.Reused.class,
        history.check("alice", SecretValue.ofChars(PASSWORD), retain));
    assertEquals(List.of(InternalAuditEventType.VERIFICATION_SUCCEEDED_BELOW_MINIMUM,
        InternalAuditEventType.VERIFICATION_SUCCEEDED_BELOW_MINIMUM), observer.events);
  }

  @Test
  @DisplayName("a policy whose default lies below its own minimum is refused when it is built")
  void inconsistentPolicyRefusedAtBuild() {
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> policy(1500, 2000, false));
    assertTrue(refused.getMessage().contains("below its own minimum"), refused.getMessage());
  }

  @Test
  @DisplayName("the pipeline refuses any other policy implementation with inconsistent defaults")
  void inconsistentPolicyRefusedByPipeline() {
    PasswordHashPolicy consistent = raisedPolicy();
    Map<String, String> lowDefaults = new LinkedHashMap<>(
        consistent.defaultParameters(Pbkdf2ParameterNames.ALGORITHM));
    lowDefaults.put(Pbkdf2ParameterNames.ITERATIONS, "1500");
    // JDK dynamic proxy, not a mock: a foreign policy implementation that
    // delegates everything but its defaults
    PasswordHashPolicy foreign = (PasswordHashPolicy) Proxy.newProxyInstance(
        PasswordHashPolicy.class.getClassLoader(), new Class<?>[]{PasswordHashPolicy.class},
        (proxy, method, args) -> "defaultParameters".equals(method.getName())
            ? lowDefaults
            : method.invoke(consistent, args));
    assertTrue(PasswordHashPolicyConsistency.check(foreign).isFailure());
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> pipeline(foreign, CredentialVerificationObserver.NONE));
    assertTrue(refused.getMessage().contains("below its own minimum"), refused.getMessage());
  }
}
