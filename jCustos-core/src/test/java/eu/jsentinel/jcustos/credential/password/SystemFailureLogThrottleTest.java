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
import eu.jsentinel.jcustos.credential.password.dummy.DefaultDummyVerificationService;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterValidator;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.pepper.InMemoryPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashValidator;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashParameterValidatorRegistry;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProviderRegistry;
import eu.jsentinel.jcustos.credential.password.rehash.RehashDecisionEngine;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC038 (CWE-779, CWE-400): the WARN line {@code credential/verification-system-failure} of the
 * system-side failures that hang on a stored hash is throttled per type, provider id, pepper
 * key id and stored policy version. Real pipeline (PBKDF2, real pepper service), a fixed
 * monotonic clock and a hand-written SLF4J logger that records every line - no mocks.
 */
class SystemFailureLogThrottleTest {

  private static final String PASSWORD = "correct horse battery";
  private static final int VERIFICATIONS = 300;
  private static final long INTERVAL_NANOS =
      SystemFailureLogThrottle.PERSISTENT_STATE_INTERVAL.toNanos();

  private final AtomicLong now = new AtomicLong(1_000_000L);
  private final RecordingSlf4jLogger log = new RecordingSlf4jLogger();

  private static PasswordHashPolicy policy(int version) {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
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
        .policyVersion(version)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max)
        .build();
  }

  private static DefaultPasswordHashingService pipeline(PepperService pepper,
                                                        PasswordHashPolicy policy) {
    PasswordHashProviderRegistry registry =
        new PasswordHashProviderRegistry(List.of(new Pbkdf2PasswordHashProvider()));
    return new DefaultPasswordHashingService(
        PasswordHashCodec.DEFAULT,
        new DefaultPasswordHashValidator(new PasswordHashParameterValidatorRegistry(
            List.of(new Pbkdf2ParameterValidator()))),
        registry,
        pepper,
        policy,
        new RehashDecisionEngine(),
        NoLimitKdfExecutionLimiter.INSTANCE,
        new DefaultDummyVerificationService(registry, policy, PasswordHashCodec.DEFAULT),
        VerificationCostFloor.of(Duration.ZERO));
  }

  private static PepperService pepper(String keyId, int seed) {
    byte[] key = new byte[32];
    Arrays.fill(key, (byte) seed);
    return InMemoryPepperService.withActiveKey(keyId, key);
  }

  private static String hashUnder(String keyId, int seed) {
    return pipeline(pepper(keyId, seed), policy(1)).hash(PASSWORD.toCharArray()).encodedHash();
  }

  private DefaultPasswordHashingService observed(PepperService pepper, PasswordHashPolicy p) {
    return pipeline(pepper, p).withLogSeams(now::get, log);
  }

  private List<String> systemFailureLines() {
    return log.messages.stream()
        .filter(line -> line.startsWith(DefaultPasswordHashingService.SYSTEM_FAILURE_LOG_KEY))
        .toList();
  }

  private void verifyTimes(DefaultPasswordHashingService service, String stored, int times) {
    for (int i = 0; i < times; i++) {
      service.verify(PASSWORD.toCharArray(), stored);
    }
  }

  @Test
  @DisplayName("a removed pepper key: one line for 300 verifications, the next interval reports the rest")
  void unknownPepperKeyIsThrottled() {
    String stored = hashUnder("k1", 1);
    DefaultPasswordHashingService service = observed(pepper("k2", 2), policy(1));

    verifyTimes(service, stored, VERIFICATIONS);
    List<String> lines = systemFailureLines();
    assertEquals(1, lines.size(), lines.toString());
    assertTrue(lines.getFirst().contains(
        "type=" + InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY), lines.toString());
    assertTrue(lines.getFirst().contains("pepperKeyId=k1"), lines.toString());
    assertTrue(lines.getFirst().contains("suppressedSinceLastLine=0"), lines.toString());

    now.addAndGet(INTERVAL_NANOS - 1);
    verifyTimes(service, stored, 1);
    assertEquals(1, systemFailureLines().size(), "still within the interval");

    now.addAndGet(1);
    verifyTimes(service, stored, 1);
    lines = systemFailureLines();
    assertEquals(2, lines.size(), lines.toString());
    assertTrue(lines.get(1).contains("suppressedSinceLastLine=" + VERIFICATIONS),
        lines.toString());
  }

  @Test
  @DisplayName("another missing pepper key is a key of its own and is logged at once")
  void anotherKeyIdShowsAtOnce() {
    String underK1 = hashUnder("k1", 1);
    String underK0 = hashUnder("k0", 3);
    DefaultPasswordHashingService service = observed(pepper("k2", 2), policy(1));

    verifyTimes(service, underK1, 50);
    verifyTimes(service, underK0, 50);

    List<String> lines = systemFailureLines();
    assertEquals(2, lines.size(), lines.toString());
    assertTrue(lines.get(0).contains("pepperKeyId=k1"), lines.toString());
    assertTrue(lines.get(1).contains("pepperKeyId=k0"), lines.toString());
  }

  @Test
  @DisplayName("a damaged stored hash is throttled; a missing hash, a mismatch and the dummy path stay unlogged")
  void decodeErrorIsThrottled() {
    DefaultPasswordHashingService service = observed(NoOpPepperService.INSTANCE, policy(1));
    String stored = service.hash(PASSWORD.toCharArray()).encodedHash();
    String damaged = stored.substring(0, stored.length() / 2);

    verifyTimes(service, damaged, VERIFICATIONS);
    service.verify(PASSWORD.toCharArray(), null);
    service.verify("wrong".toCharArray(), stored);
    service.verifyAgainstNothing(PASSWORD.toCharArray());

    List<String> lines = systemFailureLines();
    assertEquals(1, lines.size(), lines.toString());
    assertTrue(lines.getFirst().contains(
        "type=" + InternalAuditEventType.VERIFICATION_FAILED_DECODE_ERROR), lines.toString());

    now.addAndGet(INTERVAL_NANOS);
    verifyTimes(service, damaged, 1);
    lines = systemFailureLines();
    assertEquals(2, lines.size(), lines.toString());
    assertTrue(lines.get(1).contains("suppressedSinceLastLine=" + (VERIFICATIONS - 1)),
        lines.toString());
  }

  @Test
  @DisplayName("a refused newer policy version: one line per stored version and interval")
  void newerPolicyVersionIsThrottled() {
    String underV2 = pipeline(NoOpPepperService.INSTANCE, policy(2))
        .hash(PASSWORD.toCharArray()).encodedHash();
    DefaultPasswordHashingService v1Node = observed(NoOpPepperService.INSTANCE, policy(1));

    verifyTimes(v1Node, underV2, VERIFICATIONS);
    List<String> lines = systemFailureLines();
    assertEquals(1, lines.size(), lines.toString());
    assertTrue(lines.getFirst().contains(
        "type=" + InternalAuditEventType.VERIFICATION_FAILED_NEWER_POLICY_VERSION),
        lines.toString());
    assertTrue(lines.getFirst().contains("envelopePolicyVersion=2"), lines.toString());

    now.addAndGet(INTERVAL_NANOS);
    verifyTimes(v1Node, underV2, 1);
    lines = systemFailureLines();
    assertEquals(2, lines.size(), lines.toString());
    assertTrue(lines.get(1).contains("suppressedSinceLastLine=" + (VERIFICATIONS - 1)),
        lines.toString());
  }

  @Test
  @DisplayName("more key ids than the table holds share one overflow throttle")
  void tableIsBounded() {
    int keyIds = SystemFailureLogThrottle.MAX_KEYS + 36;
    String[] stored = new String[keyIds];
    for (int i = 0; i < keyIds; i++) {
      stored[i] = hashUnder("gone-" + i, i + 10);
    }
    DefaultPasswordHashingService service = observed(pepper("k2", 2), policy(1));

    for (String hash : stored) {
      verifyTimes(service, hash, 1);
    }
    assertEquals(SystemFailureLogThrottle.MAX_KEYS + 1, systemFailureLines().size(),
        "one first line per admitted key and one for the overflow");

    for (String hash : stored) {
      verifyTimes(service, hash, 1);
    }
    assertEquals(SystemFailureLogThrottle.MAX_KEYS + 1, systemFailureLines().size(),
        "within the interval no key - the overflow included - logs again");
  }

  @Test
  @DisplayName("the keyed throttle admits at most MAX_KEYS keys of its own")
  void throttleTableNeverExceedsItsBound() {
    SystemFailureLogThrottle throttle =
        new SystemFailureLogThrottle(now::get, Duration.ofSeconds(1));
    for (int i = 0; i < 1_000; i++) {
      throttle.tryAcquire(new SystemFailureLogThrottle.Key(
          InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PROVIDER, "p-" + i, "-", "-"));
    }
    assertEquals(SystemFailureLogThrottle.MAX_KEYS, throttle.size());
  }
}
