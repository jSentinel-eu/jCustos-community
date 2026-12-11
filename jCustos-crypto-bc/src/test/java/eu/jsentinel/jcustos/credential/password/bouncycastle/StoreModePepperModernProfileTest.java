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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.PublicFailureType;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.ProviderVerificationResult;
import eu.jsentinel.jcustos.credential.password.bouncycastle.argon2.Argon2idParameterNames;
import eu.jsentinel.jcustos.credential.password.bouncycastle.argon2.Argon2idPasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.bouncycastle.scrypt.ScryptParameterNames;
import eu.jsentinel.jcustos.credential.password.bouncycastle.scrypt.ScryptPasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pepper.InMemoryPepperService;
import eu.jsentinel.jcustos.credential.password.pepper.KeyStorePepperService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperMacFailure;
import eu.jsentinel.jcustos.credential.password.pepper.PepperReference;
import eu.jsentinel.jcustos.credential.password.pepper.PepperService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperUnavailableException;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProvider;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.spec.SecretKeySpec;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * F26 with the memory-hard providers: a pepper whose tag the key store computes
 * ({@code KeyStorePepperService.Builder.computeInStore()}) peppers Argon2id exactly like the
 * copied key, and an unreachable pepper source passes through Argon2id and scrypt as
 * {@link PepperUnavailableException} - their catch-all for generator errors must not turn it
 * into a provider error. No mocks: real providers, a real PKCS12 key store, and a pepper source
 * that can go offline.
 */
@DisplayName("F26 - store-mode pepper and an unreachable pepper source with Argon2id and scrypt")
class StoreModePepperModernProfileTest {

  private static final char[] PASSWORD = "Correct-Horse-Battery-7".toCharArray();
  private static final SecureRandom RANDOM = new SecureRandom();

  private static byte[] key() {
    byte[] key = new byte[PepperReference.MIN_KEY_BYTES];
    RANDOM.nextBytes(key);
    return key;
  }

  private static PasswordHashPolicy fastArgon2idPolicy() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Argon2idParameterNames.ITERATIONS, "1");
    defaults.put(Argon2idParameterNames.MEMORY_KIB, "8192");
    defaults.put(Argon2idParameterNames.PARALLELISM, "1");
    defaults.put(Argon2idParameterNames.HASH_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>(defaults);
    min.put(Argon2idParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Argon2idParameterNames.ITERATIONS, "5");
    max.put(Argon2idParameterNames.MEMORY_KIB, "65536");
    max.put(Argon2idParameterNames.PARALLELISM, "4");
    max.put(Argon2idParameterNames.HASH_LENGTH, "64");
    max.put(Argon2idParameterNames.SALT_LENGTH, "64");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Argon2idParameterNames.ALGORITHM)
        .preferredProviderId(Argon2idParameterNames.PROVIDER_ID)
        .defaultParameters(Argon2idParameterNames.ALGORITHM, defaults)
        .minimumParameters(Argon2idParameterNames.ALGORITHM, min)
        .maximumParameters(Argon2idParameterNames.ALGORITHM, max)
        .build();
  }

  /** Cheap scrypt parameters for calling the provider directly. */
  private static PasswordHashPolicy fastScryptPolicy() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(ScryptParameterNames.N, "1024");
    defaults.put(ScryptParameterNames.R, "8");
    defaults.put(ScryptParameterNames.P, "1");
    defaults.put(ScryptParameterNames.HASH_LENGTH, "32");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(ScryptParameterNames.ALGORITHM)
        .preferredProviderId(ScryptParameterNames.PROVIDER_ID)
        .defaultParameters(ScryptParameterNames.ALGORITHM, defaults)
        .minimumParameters(ScryptParameterNames.ALGORITHM, defaults)
        .maximumParameters(ScryptParameterNames.ALGORITHM, defaults)
        .build();
  }

  @Test
  @DisplayName("Argon2id: a hash peppered in the key store verifies with the copied key and vice versa")
  void storeModeIsInterchangeableWithCopyMode() throws Exception {
    byte[] material = key();
    char[] entryPassword = "synthetic-entry-password".toCharArray();
    KeyStore pkcs12 = KeyStore.getInstance("PKCS12");
    pkcs12.load(null, null);
    pkcs12.setEntry("pepper-2026",
        new KeyStore.SecretKeyEntry(new SecretKeySpec(material, "HmacSHA256")),
        new KeyStore.PasswordProtection(entryPassword));
    KeyStorePepperService inStore = KeyStorePepperService.fromKeyStore(pkcs12, entryPassword)
        .activeAlias("pepper-2026").computeInStore().load();

    PasswordHashingService storePipeline = BouncyCastleHashingServices.modern(
        fastArgon2idPolicy(), NoLimitKdfExecutionLimiter.INSTANCE, inStore);
    PasswordHashingService copyPipeline = BouncyCastleHashingServices.modern(
        fastArgon2idPolicy(), NoLimitKdfExecutionLimiter.INSTANCE,
        InMemoryPepperService.withActiveKey("pepper-2026", material));

    assertInstanceOf(CredentialVerificationResult.Verified.class,
        copyPipeline.verify(PASSWORD, storePipeline.hash(PASSWORD).encodedHash()));
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        storePipeline.verify(PASSWORD, copyPipeline.hash(PASSWORD).encodedHash()));
  }

  @Test
  @DisplayName("Argon2id pipeline: an unreachable pepper source is TEMPORARILY_UNAVAILABLE, and no hash is written")
  void unreachableSourceThroughTheModernProfile() {
    OfflinePepperService pepper = new OfflinePepperService();
    PasswordHashingService service = BouncyCastleHashingServices.modern(
        fastArgon2idPolicy(), NoLimitKdfExecutionLimiter.INSTANCE, pepper);
    String hash = service.hash(PASSWORD).encodedHash();
    pepper.online = false;

    CredentialVerificationResult.Failed failed = assertInstanceOf(
        CredentialVerificationResult.Failed.class, service.verify(PASSWORD, hash));
    assertEquals(PublicFailureType.TEMPORARILY_UNAVAILABLE, failed.publicFailureType());
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_PEPPER_UNAVAILABLE,
        failed.internalAuditEventType());
    assertThrows(PepperUnavailableException.class, () -> service.hash(PASSWORD));
  }

  @Test
  @DisplayName("Argon2id and scrypt providers let PepperUnavailableException pass instead of reporting a provider error")
  void providersLetTheOutagePass() {
    PepperReference available = PepperReference.computedBy("pepper-2026",
        input -> Result.success(new byte[32]));
    PepperReference offline = PepperReference.computedBy("pepper-2026",
        input -> Result.failure(PepperMacFailure.UNAVAILABLE));
    PasswordHashCodec codec = PasswordHashCodec.DEFAULT;
    for (Map.Entry<PasswordHashProvider, PasswordHashPolicy> provider : List.of(
        Map.entry((PasswordHashProvider) new Argon2idPasswordHashProvider(), fastArgon2idPolicy()),
        Map.entry((PasswordHashProvider) new ScryptPasswordHashProvider(), fastScryptPolicy()))) {
      PasswordHashEnvelope envelope = codec.decode(provider.getKey()
          .hash(PASSWORD, provider.getValue(), Optional.of(available)).encodedHash()).envelope();
      assertInstanceOf(ProviderVerificationResult.Matched.class,
          provider.getKey().verify(PASSWORD, envelope, Optional.of(available)));
      assertThrows(PepperUnavailableException.class,
          () -> provider.getKey().verify(PASSWORD, envelope, Optional.of(offline)),
          provider.getKey().providerId());
      assertThrows(PepperUnavailableException.class,
          () -> provider.getKey().hash(PASSWORD, provider.getValue(), Optional.of(offline)),
          provider.getKey().providerId());
    }
  }

  /** A pepper key holder that can go offline. */
  private static final class OfflinePepperService implements PepperService {

    private final InMemoryPepperService keys = InMemoryPepperService.withActiveKey(
        "pepper-2026", key());
    private volatile boolean online = true;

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
}
