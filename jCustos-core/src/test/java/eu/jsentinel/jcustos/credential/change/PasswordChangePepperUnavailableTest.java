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
package eu.jsentinel.jcustos.credential.change;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pepper.InMemoryPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperMacFailure;
import eu.jsentinel.jcustos.credential.password.pepper.PepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

/**
 * F26 (CWE-703): a pepper source that cannot compute the tag - a PKCS#11 token in store mode
 * that is unreachable - makes a password change "try again later", never "wrong password" and
 * never a write.
 */
@DisplayName("F26 - an unreachable pepper source: the password change answers VerificationUnavailable")
class PasswordChangePepperUnavailableTest {

  private final CredentialTestKit kit = new CredentialTestKit();
  private final OfflinePepperService pepper = new OfflinePepperService();
  private final PasswordHashingService peppered = PasswordHashingServices.defaults(
      fastPolicy(), NoLimitKdfExecutionLimiter.INSTANCE, pepper);

  private PasswordChangeService changeService() {
    return new PasswordChangeService(kit.credentials, peppered, kit.validator,
        kit.inputPolicy, kit.lifecycle(), kit.clock);
  }

  private static PasswordChangeCommand command(String current, String next) {
    return new PasswordChangeCommand(
        "alice", SecretValue.ofString(current), SecretValue.ofString(next));
  }

  @Test
  @DisplayName("the stored hash is peppered and the token is unreachable: VerificationUnavailable, nothing written")
  void verificationOfThePepperedHashIsUnavailable() {
    String stored = peppered.hash("correct horse battery".toCharArray()).encodedHash();
    kit.credentials.register(new CredentialRecord("alice", stored, CredentialStatus.ACTIVE, 1L,
        CredentialTestKit.T0, CredentialTestKit.T0));
    List<AuditEvent> auditedBefore = List.copyOf(kit.audit.events);
    pepper.online = false;

    for (String guess : List.of("correct horse battery", "a wrong guess")) {
      assertSame(PasswordChangeResult.VerificationUnavailable.INSTANCE,
          changeService().change(command(guess, "alices second password")), guess);
    }
    assertEquals(stored, kit.credentials.findByUsername("alice").orElseThrow().encodedHash());
    assertEquals(auditedBefore, kit.audit.events);
  }

  @Test
  @DisplayName("the current password verifies, the new hash cannot be peppered: VerificationUnavailable, nothing written")
  void hashOfTheNewPasswordIsUnavailable() {
    String stored = kit.register("alice", "correct horse battery", CredentialStatus.ACTIVE);
    pepper.online = false;

    assertSame(PasswordChangeResult.VerificationUnavailable.INSTANCE,
        changeService().change(command("correct horse battery", "alices second password")),
        "an unreachable token after a verified current password must not escape as an exception");
    assertEquals(stored, kit.credentials.findByUsername("alice").orElseThrow().encodedHash());
  }

  /** A pepper key holder that can go offline. */
  private static final class OfflinePepperService implements PepperService {

    private final InMemoryPepperService keys;
    private volatile boolean online = true;

    private OfflinePepperService() {
      byte[] key = new byte[32];
      new SecureRandom().nextBytes(key);
      keys = InMemoryPepperService.withActiveKey("pepper-2026", key);
    }

    @Override public Optional<String> activeKeyId() {
      return keys.activeKeyId();
    }

    @Override public Optional<byte[]> resolve(String keyId) {
      return Optional.empty();
    }

    @Override public boolean containsKey(String keyId) {
      return keys.containsKey(keyId);
    }

    @Override public Result<byte[], PepperMacFailure> mac(String keyId, byte[] input) {
      return online ? keys.mac(keyId, input) : Result.failure(PepperMacFailure.UNAVAILABLE);
    }
  }

  /** The cheap PBKDF2 policy of {@link CredentialTestKit}. */
  private static PasswordHashPolicy fastPolicy() {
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
}
