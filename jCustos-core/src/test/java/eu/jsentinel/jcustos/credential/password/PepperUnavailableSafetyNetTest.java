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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.PublicFailureType;
import eu.jsentinel.jcustos.credential.password.dummy.DefaultDummyVerificationService;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterValidator;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.pepper.InMemoryPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperMacFailure;
import eu.jsentinel.jcustos.credential.password.pepper.PepperReference;
import eu.jsentinel.jcustos.credential.password.pepper.PepperService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperUnavailableException;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashValidator;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashParameterValidatorRegistry;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProviderRegistry;
import eu.jsentinel.jcustos.credential.password.rehash.RehashDecisionEngine;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * F26: an unreachable pepper source must not become a wrong password, even behind a provider
 * that folds every exception into a provider error - the pipeline records the failure of the
 * tag itself. The provider here is a real one (PBKDF2) behind a wrapper that behaves like a
 * careless third-party provider.
 */
@DisplayName("DefaultPasswordHashingService - an unavailable pepper source survives a swallowing provider")
class PepperUnavailableSafetyNetTest {

  private static final char[] PASSWORD = "correct horse battery".toCharArray();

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

  private static PasswordHashingService pipeline(PasswordHashProvider provider,
                                                 PepperService pepper) {
    PasswordHashPolicy policy = fastPolicy();
    PasswordHashProviderRegistry registry = new PasswordHashProviderRegistry(List.of(provider));
    return new DefaultPasswordHashingService(PasswordHashCodec.DEFAULT,
        new DefaultPasswordHashValidator(new PasswordHashParameterValidatorRegistry(
            List.of(new Pbkdf2ParameterValidator()))),
        registry, pepper, policy, new RehashDecisionEngine(), NoLimitKdfExecutionLimiter.INSTANCE,
        new DefaultDummyVerificationService(registry, policy, PasswordHashCodec.DEFAULT));
  }

  @Test
  @DisplayName("verify answers TEMPORARILY_UNAVAILABLE and hash refuses, although the provider reports a provider error")
  void swallowedOutageStaysAnOutage() {
    byte[] key = new byte[32];
    new SecureRandom().nextBytes(key);
    ToggledPepperService pepper =
        new ToggledPepperService(InMemoryPepperService.withActiveKey("pepper-2026", key));
    PasswordHashingService service = pipeline(new SwallowingProvider(), pepper);
    String hash = service.hash(PASSWORD).encodedHash();
    assertInstanceOf(CredentialVerificationResult.Verified.class, service.verify(PASSWORD, hash));

    pepper.available = false;

    CredentialVerificationResult.Failed failed = assertInstanceOf(
        CredentialVerificationResult.Failed.class, service.verify(PASSWORD, hash));
    assertEquals(PublicFailureType.TEMPORARILY_UNAVAILABLE, failed.publicFailureType(),
        "the provider said 'provider error'; the pipeline knows better");
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_PEPPER_UNAVAILABLE,
        failed.internalAuditEventType());
    assertThrows(PepperUnavailableException.class, () -> service.hash(PASSWORD));
  }

  @Test
  @DisplayName("a source whose mac() throws is an outage, not a wrong password, behind a swallowing provider")
  void throwingSourceStaysAnOutage() {
    byte[] key = new byte[32];
    new SecureRandom().nextBytes(key);
    ThrowingPepperService pepper =
        new ThrowingPepperService(InMemoryPepperService.withActiveKey("pepper-2026", key));
    PasswordHashingService service = pipeline(new SwallowingProvider(), pepper);
    String hash = service.hash(PASSWORD).encodedHash();
    assertInstanceOf(CredentialVerificationResult.Verified.class, service.verify(PASSWORD, hash));

    pepper.throwing = true;

    CredentialVerificationResult.Failed failed = assertInstanceOf(
        CredentialVerificationResult.Failed.class, service.verify(PASSWORD, hash));
    assertEquals(PublicFailureType.TEMPORARILY_UNAVAILABLE, failed.publicFailureType(),
        "an exception of the source must not count as a failed attempt");
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_PEPPER_UNAVAILABLE,
        failed.internalAuditEventType());
    assertThrows(PepperUnavailableException.class, () -> service.hash(PASSWORD));
  }

  @Test
  @DisplayName("a resolve-only source that fails between containsKey and mac is an outage, not a wrong password")
  void resolveOnlySourceFailingAfterContainsKeyStaysAnOutage() {
    byte[] key = new byte[32];
    new SecureRandom().nextBytes(key);
    FlakyResolveOnlyPepperService pepper =
        new FlakyResolveOnlyPepperService(InMemoryPepperService.withActiveKey("pepper-2026", key));
    PasswordHashingService service = pipeline(new SwallowingProvider(), pepper);
    String hash = service.hash(PASSWORD).encodedHash();
    assertInstanceOf(CredentialVerificationResult.Verified.class, service.verify(PASSWORD, hash));

    // containsKey (the first resolve) still succeeds, the default mac (the second) fails
    pepper.failFromCall = pepper.calls.get() + 2;

    CredentialVerificationResult.Failed failed = assertInstanceOf(
        CredentialVerificationResult.Failed.class, service.verify(PASSWORD, hash));
    assertEquals(PublicFailureType.TEMPORARILY_UNAVAILABLE, failed.publicFailureType());
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_PEPPER_UNAVAILABLE,
        failed.internalAuditEventType());
  }

  /** PBKDF2 behind a wrapper that turns every exception into a provider error. */
  private static final class SwallowingProvider implements PasswordHashProvider {

    private final Pbkdf2PasswordHashProvider delegate = new Pbkdf2PasswordHashProvider();

    @Override public String providerId() {
      return delegate.providerId();
    }

    @Override public String algorithm() {
      return delegate.algorithm();
    }

    @Override public PasswordHashResult hash(char[] password, PasswordHashPolicy policy,
                                             Optional<PepperReference> pepper) {
      try {
        return delegate.hash(password, policy, pepper);
      } catch (RuntimeException any) {
        throw new IllegalStateException("provider failed");
      }
    }

    @Override public ProviderVerificationResult verify(char[] password,
                                                       PasswordHashEnvelope envelope,
                                                       Optional<PepperReference> pepper) {
      try {
        return delegate.verify(password, envelope, pepper);
      } catch (RuntimeException any) {
        return new ProviderVerificationResult.ProviderError(
            InternalAuditEventType.VERIFICATION_FAILED_PROVIDER_ERROR, "provider failed");
      }
    }
  }

  /** A third-party source that throws instead of answering UNAVAILABLE. */
  private static final class ThrowingPepperService implements PepperService {

    private final InMemoryPepperService keys;
    private volatile boolean throwing;

    private ThrowingPepperService(InMemoryPepperService keys) {
      this.keys = keys;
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
      if (throwing) {
        throw new IllegalStateException("connection to the key holder lost");
      }
      return keys.mac(keyId, input);
    }
  }

  /**
   * A source written before 00.85.00: only resolve(), so containsKey and mac run through the
   * defaults. From a given call on, resolve() throws.
   */
  private static final class FlakyResolveOnlyPepperService implements PepperService {

    private final InMemoryPepperService keys;
    private final AtomicInteger calls = new AtomicInteger();
    private volatile int failFromCall = Integer.MAX_VALUE;

    private FlakyResolveOnlyPepperService(InMemoryPepperService keys) {
      this.keys = keys;
    }

    @Override public Optional<String> activeKeyId() {
      return keys.activeKeyId();
    }

    @Override public Optional<byte[]> resolve(String keyId) {
      if (calls.incrementAndGet() >= failFromCall) {
        throw new IllegalStateException("key file no longer readable");
      }
      return keys.resolve(keyId);
    }
  }

  /** A remote key holder that can go offline. */
  private static final class ToggledPepperService implements PepperService {

    private final InMemoryPepperService keys;
    private volatile boolean available = true;

    private ToggledPepperService(InMemoryPepperService keys) {
      this.keys = keys;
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
      return available ? keys.mac(keyId, input) : Result.failure(PepperMacFailure.UNAVAILABLE);
    }
  }
}
