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
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashValidator;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashParameterValidatorRegistry;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProviderRegistry;
import eu.jsentinel.jcustos.credential.password.rehash.RehashDecisionEngine;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * RF09: since 00.85.00 a {@link PepperService} computes the pepper tag itself, so the pipeline
 * no longer gets the 32 bytes of HMAC-SHA-256 for free. A source that answers with a truncated,
 * or overlong tag must be refused - never a hash, never a match, and not a wrong
 * password either. Real PBKDF2, real in-memory keys; the faulty sources are third-party
 * implementations of the SPI that distort the real tag.
 */
@DisplayName("DefaultPasswordHashingService - a pepper tag of the wrong length is refused (RF09)")
class PepperTagLengthTest {

  private static final char[] PASSWORD = "correct horse battery".toCharArray();
  private static final String KEY_ID = "pepper-2026";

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

  private static InMemoryPepperService keys() {
    byte[] key = new byte[32];
    Arrays.fill(key, (byte) 0x5a);
    return InMemoryPepperService.withActiveKey(KEY_ID, key);
  }

  private static PasswordHashingService pipeline(PepperService pepper) {
    return PasswordHashingServices.defaults(
        fastPolicy(), NoLimitKdfExecutionLimiter.INSTANCE, pepper);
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

  /**
   * The real tag cut or padded to {@code length} bytes. A successful answer with {@code null}
   * cannot be built ({@code Result.success} refuses it; the source's exception is an outage).
   */
  private static UnaryOperator<byte[]> distortion(int length) {
    return tag -> Arrays.copyOf(tag, length);
  }

  private static void assertProviderError(CredentialVerificationResult result) {
    CredentialVerificationResult.Failed failed =
        assertInstanceOf(CredentialVerificationResult.Failed.class, result);
    assertEquals(PublicFailureType.INVALID_CREDENTIALS, failed.publicFailureType());
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_PROVIDER_ERROR,
        failed.internalAuditEventType(),
        "a tag of the wrong length is a fault of the source, not a wrong password");
  }

  @ParameterizedTest(name = "tag of {0} bytes")
  @ValueSource(ints = {1, 31, 33, 0, 64})
  @DisplayName("hash() refuses and verify() never matches when the source answers with a tag of the wrong length")
  void wrongTagLengthIsRefused(int length) {
    InMemoryPepperService keys = keys();
    String hash = pipeline(keys).hash(PASSWORD).encodedHash();
    PasswordHashingService faulty =
        pipeline(new DistortingPepperService(keys, distortion(length)));

    assertThrows(IllegalStateException.class, () -> faulty.hash(PASSWORD),
        "no hash may be written with a tag of the wrong length");
    assertProviderError(faulty.verify(PASSWORD, hash));
    assertProviderError(faulty.verify("wrong password".toCharArray(), hash));
  }

  @ParameterizedTest(name = "tag of {0} bytes")
  @ValueSource(ints = {1, 31, 33})
  @DisplayName("the pipeline refuses the tag even behind a provider that turns every provider error into 'no match'")
  void wrongTagLengthSurvivesACarelessProvider(int length) {
    InMemoryPepperService keys = keys();
    String hash = pipeline(keys).hash(PASSWORD).encodedHash();
    PasswordHashingService faulty = pipeline(new NoMatchOnErrorProvider(),
        new DistortingPepperService(keys, distortion(length)));

    assertThrows(IllegalStateException.class, () -> faulty.hash(PASSWORD));
    assertProviderError(faulty.verify(PASSWORD, hash));
  }

  @ParameterizedTest(name = "tag of {0} bytes")
  @ValueSource(ints = {32})
  @DisplayName("a source with a 32-byte tag keeps working through the same wrapper")
  void correctTagLengthStillVerifies(int length) {
    InMemoryPepperService keys = keys();
    PasswordHashingService service =
        pipeline(new DistortingPepperService(keys, distortion(length)));
    String hash = service.hash(PASSWORD).encodedHash();
    assertInstanceOf(CredentialVerificationResult.Verified.class, service.verify(PASSWORD, hash));
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        pipeline(keys).verify(PASSWORD, hash), "the wrapper is transparent at 32 bytes");
  }

  /**
   * A third-party source (secret manager client, vendor wrapper) whose tag is distorted - the
   * first byte only, a prefix, a padded value or nothing at all.
   */
  private static final class DistortingPepperService implements PepperService {

    private final InMemoryPepperService keys;
    private final UnaryOperator<byte[]> distortion;

    private DistortingPepperService(InMemoryPepperService keys, UnaryOperator<byte[]> distortion) {
      this.keys = keys;
      this.distortion = distortion;
    }

    @Override public Optional<String> activeKeyId() {
      return keys.activeKeyId();
    }

    @Override public boolean containsKey(String keyId) {
      return keys.containsKey(keyId);
    }

    @Override public Result<byte[], PepperMacFailure> mac(String keyId, byte[] input) {
      Result<byte[], PepperMacFailure> tag = keys.mac(keyId, input);
      return tag.isSuccess() ? Result.success(distortion.apply(tag.getOrThrow())) : tag;
    }
  }

  /** PBKDF2 behind a wrapper that answers "no match" whenever anything went wrong. */
  private static final class NoMatchOnErrorProvider implements PasswordHashProvider {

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
        throw new IllegalArgumentException("provider failed");
      }
    }

    @Override public ProviderVerificationResult verify(char[] password,
                                                       PasswordHashEnvelope envelope,
                                                       Optional<PepperReference> pepper) {
      ProviderVerificationResult result = delegate.verify(password, envelope, pepper);
      return result instanceof ProviderVerificationResult.ProviderError
          ? ProviderVerificationResult.NotMatched.INSTANCE
          : result;
    }
  }
}
