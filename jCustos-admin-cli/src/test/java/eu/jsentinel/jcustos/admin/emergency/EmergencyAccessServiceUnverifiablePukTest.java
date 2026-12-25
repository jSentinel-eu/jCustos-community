/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.admin.emergency;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.EmergencyAccessRejected;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialType;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.VerificationCostFloor;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pepper.InMemoryPepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAccessStore;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAttemptLimit;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukFormat;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukHasher;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukRecord;
import eu.jsentinel.jcustos.credential.webauthn.emergency.InMemoryEmergencyAccessStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static eu.jsentinel.jcustos.admin.emergency.EmergencyTestBackend.HOST;
import static eu.jsentinel.jcustos.admin.emergency.EmergencyTestBackend.RP_ID;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC003 (CWE-703, CWE-755): a correct PUK whose stored hash the password pipeline can no longer
 * verify - pepper key removed after a rotation, maximum parameters lowered - is refused as
 * {@code emergency/puk-unverifiable}, never counted as a wrong PUK and never locks the host.
 * Real pipelines, the real {@code FileEmergencyAccessStore} and
 * {@link InMemoryEmergencyAccessStore}; no mocks.
 */
@DisplayName("SC003 - EmergencyAccessService with a PUK hash the pipeline cannot verify")
class EmergencyAccessServiceUnverifiablePukTest {

  static final TenantId TENANT = TenantId.DEFAULT;
  static final byte[] K1 = randomKey();
  static final byte[] K2 = randomKey();

  @TempDir
  Path data;

  static byte[] randomKey() {
    byte[] key = new byte[32];
    new SecureRandom().nextBytes(key);
    return key;
  }

  /** PBKDF2 with {@code iterations} for new hashes and at most {@code maxIterations}. */
  static PasswordHashPolicy policy(int iterations, int maxIterations) {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, Integer.toString(iterations));
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>(defaults);
    min.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, Integer.toString(maxIterations));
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

  static PasswordHashingService pipeline(String keyId, byte[] key, int iterations,
                                         int maxIterations,
                                         EmergencyTestBackend.CountingLimiter kdf) {
    return PasswordHashingServices.defaults(policy(iterations, maxIterations), kdf,
        InMemoryPepperService.withActiveKey(keyId, key),
        VerificationCostFloor.of(Duration.ofMillis(1)));
  }

  /** Pipeline A: pepper k1, 1500 iterations, at most 2000. */
  static PasswordHashingService pipelineA(EmergencyTestBackend backend) {
    return pipeline("k1", K1, 1500, 2000, backend.kdf);
  }

  /** Pipeline B: the pepper rotated - only k2. */
  static PasswordHashingService pipelineB(EmergencyTestBackend backend) {
    return pipeline("k2", K2, 1500, 2000, backend.kdf);
  }

  /** Pipeline C: k1, but at most 1200 iterations. */
  static PasswordHashingService pipelineC(EmergencyTestBackend backend) {
    return pipeline("k1", K1, 1000, 1200, backend.kdf);
  }

  static EmergencyAccessService serviceOver(EmergencyTestBackend backend,
                                            EmergencyAccessStore store,
                                            PasswordHashingService hashing) {
    return new EmergencyAccessService(store, backend.links, new EmergencyPukHasher(hashing),
        backend.accounts(), backend.policy, RP_ID)
        .withClock(backend.clock)
        .withAudit(backend.audit)
        .withAlarm(backend.alarm());
  }

  static <T> EmergencyAccessError failure(Result<T, EmergencyAccessError> result) {
    if (result instanceof Result.Failure<T, EmergencyAccessError> failure) {
      return failure.error();
    }
    throw new AssertionError("expected a failure, got " + result.getOrThrow());
  }

  static List<EmergencyAccessRejected.Reason> rejections(EmergencyTestBackend backend) {
    return backend.audit.of(EmergencyAccessRejected.class).stream()
        .map(EmergencyAccessRejected::reason).toList();
  }

  static int consecutiveFailures(EmergencyAccessStore store) {
    return store.counter(TENANT, HOST).map(counter -> counter.consecutiveFailures()).orElse(0);
  }

  /** Six attempts with the right PUK over two hours: unverifiable each time, nothing counted. */
  void sixAttempts_neverLockOut(EmergencyTestBackend backend, EmergencyAccessStore store,
                                PasswordHashingService checking,
                                InternalAuditEventType expectedReason,
                                Optional<String> expectedKey) {
    EmergencyAccessService setUp = serviceOver(backend, store, pipelineA(backend));
    SecretValue puk = setUp.setUpPuk(TENANT).getOrThrow().puk();
    String printed = new String(puk.asChars());
    EmergencyAccessService rotated = serviceOver(backend, store, checking);

    for (int attempt = 1; attempt <= 6; attempt++) {
      if (attempt == 4) {
        backend.clock.advance(Duration.ofHours(1));
      }
      EmergencyAccessError error = failure(rotated.issueEmergencyLink(TENANT, HOST, "root",
          SecretValue.ofString(printed)));
      EmergencyAccessError.PukUnverifiable unverifiable = assertInstanceOf(
          EmergencyAccessError.PukUnverifiable.class, error, "attempt " + attempt);
      assertEquals(expectedReason, unverifiable.reason());
      assertEquals(expectedKey, unverifiable.pepperKeyId());
      assertEquals("emergency/puk-unverifiable", unverifiable.code());
      assertEquals(0, consecutiveFailures(store), "attempt " + attempt + " is no wrong PUK");
    }
    assertTrue(rejections(backend).stream()
            .allMatch(reason -> reason == EmergencyAccessRejected.Reason.PUK_UNVERIFIABLE),
        "audited as unverifiable only: " + rejections(backend));
    assertEquals(6, rejections(backend).size());
    assertEquals(6, backend.alarms.size(), "every refusal raises the alarm");
    assertTrue(store.findPuk(TENANT).isPresent(), "the stored PUK is unchanged");
  }

  @Test
  @DisplayName("the pepper key of the hash removed: six right PUKs, no failure counted, no lockout")
  void pepperRotated_fileStore() {
    EmergencyTestBackend backend = new EmergencyTestBackend(data).administrator("root");
    sixAttempts_neverLockOut(backend, backend.store, pipelineB(backend),
        InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY, Optional.of("k1"));
  }

  @Test
  @DisplayName("the same over the in-memory store")
  void pepperRotated_inMemoryStore() {
    EmergencyTestBackend backend = new EmergencyTestBackend(data).administrator("root");
    sixAttempts_neverLockOut(backend, new InMemoryEmergencyAccessStore(), pipelineB(backend),
        InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY, Optional.of("k1"));
  }

  @Test
  @DisplayName("the maximum iterations lowered below the hash: unverifiable, no lockout")
  void maximumLowered() {
    EmergencyTestBackend backend = new EmergencyTestBackend(data).administrator("root");
    sixAttempts_neverLockOut(backend, backend.store, pipelineC(backend),
        InternalAuditEventType.VERIFICATION_FAILED_INVALID_PARAMETERS, Optional.of("k1"));
  }

  @Test
  @DisplayName("control: a wrong PUK under the same pipeline is still counted and locks the host")
  void wrongPuk_isStillCounted() {
    EmergencyTestBackend backend = new EmergencyTestBackend(data).administrator("root");
    EmergencyAccessService service = serviceOver(backend, backend.store, pipelineA(backend));
    service.setUpPuk(TENANT).getOrThrow();
    String wrong = new String(EmergencyPukFormat.generate(new SecureRandom()).asChars());

    assertInstanceOf(EmergencyAccessError.PukRejected.class, failure(
        service.issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(wrong))));
    assertEquals(1, consecutiveFailures(backend.store));
    assertEquals(List.of(EmergencyAccessRejected.Reason.PUK_INVALID), rejections(backend));

    int limit = EmergencyAttemptLimit.DEFAULT.maxConsecutiveFailures();
    for (int failures = 2; failures <= limit; failures++) {
      backend.clock.advance(Duration.ofHours(1));
      failure(service.issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(wrong)));
    }
    backend.clock.advance(Duration.ofHours(1));
    EmergencyAccessError.Throttled throttled = assertInstanceOf(
        EmergencyAccessError.Throttled.class, failure(service.issueEmergencyLink(TENANT, HOST,
            "root", SecretValue.ofString(wrong))));
    assertTrue(throttled.lockedOut(), "wrong PUKs lock the host as before");
  }

  @Test
  @DisplayName("control: the right PUK under the same pipeline issues the link")
  void rightPuk_samePipeline_issues() {
    EmergencyTestBackend backend = new EmergencyTestBackend(data).administrator("root");
    EmergencyAccessService service = serviceOver(backend, backend.store, pipelineA(backend));
    String printed = new String(service.setUpPuk(TENANT).getOrThrow().puk().asChars());

    assertTrue(service.issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(printed))
        .isSuccess());
    assertEquals(0, consecutiveFailures(backend.store));
  }

  @Test
  @DisplayName("a stored value that is no PUK envelope is unverifiable, not a wrong PUK")
  void brokenOrForeignEnvelope_isUnverifiable() {
    EmergencyTestBackend backend = new EmergencyTestBackend(data).administrator("root");
    PasswordHashingService hashing = pipelineA(backend);
    String passwordHash = hashing.hash("not a puk".toCharArray()).encodedHash();
    PasswordHashEnvelope envelope = PasswordHashCodec.DEFAULT.decode(passwordHash).envelope();
    assertEquals(CredentialType.PASSWORD, envelope.credentialType());
    EmergencyAccessService service = serviceOver(backend, backend.store, hashing);
    String anyPuk = new String(EmergencyPukFormat.generate(new SecureRandom()).asChars());

    assertTrue(backend.store.installPuk(EmergencyPukRecord.first(TENANT, passwordHash,
        backend.clock.instant())));
    EmergencyAccessError.PukUnverifiable foreign = assertInstanceOf(
        EmergencyAccessError.PukUnverifiable.class, failure(service.issueEmergencyLink(TENANT,
            HOST, "root", SecretValue.ofString(anyPuk))));
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_DECODE_ERROR, foreign.reason());
    assertEquals(0, consecutiveFailures(backend.store));

    InMemoryEmergencyAccessStore broken = new InMemoryEmergencyAccessStore();
    assertTrue(broken.installPuk(EmergencyPukRecord.first(TENANT, "not-an-envelope",
        backend.clock.instant())));
    EmergencyAccessError.PukUnverifiable unreadable = assertInstanceOf(
        EmergencyAccessError.PukUnverifiable.class, failure(serviceOver(backend, broken, hashing)
            .issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(anyPuk))));
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_DECODE_ERROR, unreadable.reason());
    assertEquals(Optional.empty(), unreadable.pepperKeyId());
    assertEquals(0, consecutiveFailures(broken));
  }
}
