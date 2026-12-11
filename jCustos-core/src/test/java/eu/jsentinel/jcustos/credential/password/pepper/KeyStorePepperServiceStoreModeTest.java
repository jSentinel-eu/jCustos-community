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
package eu.jsentinel.jcustos.credential.password.pepper;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.PublicFailureType;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.RehashDecision;
import eu.jsentinel.jcustos.credential.password.RehashReason;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * F26: {@link KeyStorePepperService.Builder#computeInStore()} - the pepper key stays in its key
 * store, which computes every tag; the pipeline never asks for key bytes. The token is the
 * {@link SoftwareToken}, a working key store whose keys only the JDK's HMAC engine may read; a
 * real PKCS#11 token is exercised by {@link SoftHsmPkcs11PepperTest} where one is configured.
 */
@DisplayName("KeyStorePepperService - store mode: the HMAC is computed where the key is kept")
class KeyStorePepperServiceStoreModeTest {

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final char[] PASSWORD = "correct horse battery".toCharArray();
  private static final char[] WRONG = "correct horse battery!".toCharArray();
  private static final byte[] INPUT = "kdf-output".getBytes(StandardCharsets.US_ASCII);

  private static byte[] key() {
    byte[] key = new byte[32];
    RANDOM.nextBytes(key);
    return key;
  }

  /** Cheap PBKDF2 parameters; the pepper, not the KDF, is under test. */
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

  static PasswordHashingService pipeline(PepperService pepper) {
    return PasswordHashingServices.defaults(fastPolicy(), NoLimitKdfExecutionLimiter.INSTANCE,
        pepper);
  }

  private static KeyStorePepperService storeMode(KeyStore store, String active,
                                                 String... retired) {
    KeyStorePepperService.Builder builder =
        KeyStorePepperService.fromKeyStore(store, null).activeAlias(active);
    for (String alias : retired) {
      builder.retiredAlias(alias);
    }
    return builder.computeInStore().load();
  }

  @Test
  @DisplayName("a key that does not leave the token loads; hashes match those of an exportable key of the same value")
  void nonExtractableKeyLoadsAndMatchesCopyMode() throws Exception {
    byte[] material = key();
    SoftwareToken token = new SoftwareToken().importKey("pepper-2026", material);
    KeyStorePepperService onToken = storeMode(token.keyStore(), "pepper-2026");
    InMemoryPepperService exportable = InMemoryPepperService.withActiveKey("pepper-2026",
        material);

    assertTrue(onToken.computesInStore());
    assertEquals(Optional.of("pepper-2026"), onToken.activeKeyId());
    assertEquals(Optional.empty(), onToken.resolve("pepper-2026"),
        "the key never leaves the store, not even through resolve");
    assertTrue(onToken.containsKey("pepper-2026"));
    assertFalse(onToken.containsKey("pepper-2025"));
    assertArrayEquals(exportable.mac("pepper-2026", INPUT).getOrThrow(),
        onToken.mac("pepper-2026", INPUT).getOrThrow(), "the same HMAC-SHA-256 tag");
    assertEquals(PepperMacFailure.UNKNOWN_KEY,
        onToken.mac("pepper-2025", INPUT).fold(tag -> null, failure -> failure));

    PasswordHashingService tokenPipeline = pipeline(onToken);
    PasswordHashingService copyPipeline = pipeline(exportable);
    String byToken = tokenPipeline.hash(PASSWORD).encodedHash();
    String byCopy = copyPipeline.hash(PASSWORD).encodedHash();
    assertTrue(byToken.contains("$pep=pepper-2026$"), byToken);
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        copyPipeline.verify(PASSWORD, byToken), "a token hash verifies with the exported key");
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        tokenPipeline.verify(PASSWORD, byCopy), "a copy-mode hash verifies on the token");
    CredentialVerificationResult.Failed wrong = assertInstanceOf(
        CredentialVerificationResult.Failed.class, tokenPipeline.verify(WRONG, byToken));
    assertEquals(PublicFailureType.INVALID_CREDENTIALS, wrong.publicFailureType());
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_MISMATCH,
        wrong.internalAuditEventType());

    assertTrue(token.engineRead(), "the HMAC engine computed the tags");
    assertEquals(java.util.List.of(), token.foreignReads(),
        "no code path but the HMAC engine asked a token key for its bytes");
    assertTrue(onToken.toString().contains("computedInStore=true"), onToken.toString());
  }

  @Test
  @DisplayName("the pipeline never calls resolve - neither with a token nor with a key held in memory")
  void pipelineNeverResolvesKeyBytes() throws Exception {
    SoftwareToken token = new SoftwareToken().importKey("pepper-2026", key());
    ResolveCountingPepperService onToken =
        new ResolveCountingPepperService(storeMode(token.keyStore(), "pepper-2026"));
    ResolveCountingPepperService inMemory = new ResolveCountingPepperService(
        InMemoryPepperService.withActiveKey("pepper-2026", key()));

    for (ResolveCountingPepperService pepper : java.util.List.of(onToken, inMemory)) {
      PasswordHashingService service = pipeline(pepper);
      String hash = service.hash(PASSWORD).encodedHash();
      assertInstanceOf(CredentialVerificationResult.Verified.class,
          service.verify(PASSWORD, hash));
      assertInstanceOf(CredentialVerificationResult.Failed.class, service.verify(WRONG, hash));
      service.needsRehash(hash);
      assertEquals(0, pepper.resolveCalls.get(), pepper.delegate.toString());
      assertTrue(pepper.macCalls.get() >= 3, "every hash and verify asked the source for the tag");
    }
    assertEquals(java.util.List.of(), token.foreignReads());
  }

  @Test
  @DisplayName("rotation: a retired token key still verifies, needsRehash reports PEPPER_KEY_ROTATED")
  void rotationOnTheToken() throws Exception {
    SoftwareToken token = new SoftwareToken()
        .importKey("pepper-2025", key())
        .importKey("pepper-2026", key());
    KeyStore store = token.keyStore();
    String old = pipeline(storeMode(store, "pepper-2025")).hash(PASSWORD).encodedHash();

    PasswordHashingService rotated = pipeline(storeMode(store, "pepper-2026", "pepper-2025"));
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        rotated.verify(PASSWORD, old));
    RehashDecision.Required required =
        assertInstanceOf(RehashDecision.Required.class, rotated.needsRehash(old));
    assertEquals(RehashReason.PEPPER_KEY_ROTATED, required.reason());
    String fresh = rotated.hash(PASSWORD).encodedHash();
    assertTrue(fresh.contains("$pep=pepper-2026$"), fresh);
    assertInstanceOf(RehashDecision.NotRequired.class, rotated.needsRehash(fresh));

    CredentialVerificationResult.Failed unknown = assertInstanceOf(
        CredentialVerificationResult.Failed.class,
        pipeline(storeMode(store, "pepper-2026")).verify(PASSWORD, old),
        "a key that is not named is not used, even though the token holds it");
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY,
        unknown.internalAuditEventType());
  }

  @Test
  @DisplayName("an unreachable token fails closed: TEMPORARILY_UNAVAILABLE, never a wrong password, never a hash")
  void unreachableTokenFailsClosed() throws Exception {
    SoftwareToken token = new SoftwareToken().importKey("pepper-2026", key());
    KeyStorePepperService onToken = storeMode(token.keyStore(), "pepper-2026");
    PasswordHashingService service = pipeline(onToken);
    String hash = service.hash(PASSWORD).encodedHash();

    token.pull();
    for (char[] candidate : new char[][] {PASSWORD, WRONG}) {
      CredentialVerificationResult result = service.verify(candidate, hash);
      CredentialVerificationResult.Failed failed =
          assertInstanceOf(CredentialVerificationResult.Failed.class, result);
      assertEquals(PublicFailureType.TEMPORARILY_UNAVAILABLE, failed.publicFailureType(),
          "the same answer for a right and a wrong password");
      assertEquals(InternalAuditEventType.VERIFICATION_FAILED_PEPPER_UNAVAILABLE,
          failed.internalAuditEventType());
      assertTrue(result.temporarilyUnavailable());
      assertThrows(CredentialVerificationUnavailableException.class,
          () -> CredentialVerificationUnavailableException.throwIfUnavailable(result));
    }
    assertThrows(PepperUnavailableException.class, () -> service.hash(PASSWORD),
        "no hash is written while the token cannot pepper it");
    assertEquals(PepperMacFailure.UNAVAILABLE,
        onToken.mac("pepper-2026", INPUT).fold(tag -> null, failure -> failure));

    token.plugIn();
    assertInstanceOf(CredentialVerificationResult.Verified.class, service.verify(PASSWORD, hash),
        "back to normal once the token answers again");
    assertEquals(java.util.List.of(), token.foreignReads());
  }

  @Test
  @DisplayName("any source that cannot compute the tag: verification fails closed, hashing refuses")
  void unavailableSourceFailsClosed() {
    ToggledPepperService pepper = new ToggledPepperService(
        InMemoryPepperService.withActiveKey("pepper-2026", key()));
    PasswordHashingService service = pipeline(pepper);
    String hash = service.hash(PASSWORD).encodedHash();
    pepper.available = false;

    CredentialVerificationResult.Failed failed = assertInstanceOf(
        CredentialVerificationResult.Failed.class, service.verify(PASSWORD, hash));
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_PEPPER_UNAVAILABLE,
        failed.internalAuditEventType());
    assertThrows(PepperUnavailableException.class, () -> service.hash(PASSWORD));
  }

  @Test
  @DisplayName("load fails closed when the store cannot compute an HMAC with a named key")
  void loadFailsWhenTheStoreCannotCompute() throws Exception {
    SoftwareToken token = new SoftwareToken().importKey("pepper-2026", key());
    KeyStore store = token.keyStore();
    token.pull();

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> storeMode(store, "pepper-2026"));
    assertTrue(refused.getMessage().contains("cannot compute HMAC-SHA-256 in the store"),
        refused.getMessage());
    assertTrue(refused.getMessage().startsWith(KeyStorePepperService.CODE), refused.getMessage());

    token.plugIn();
    IllegalStateException missing = assertThrows(IllegalStateException.class,
        () -> storeMode(store, "pepper-2027"));
    assertTrue(missing.getMessage().contains("pepper-2027"), missing.getMessage());
  }

  @Test
  @DisplayName("copy mode keeps refusing a key that does not leave the token, and names the way out")
  void copyModeStillRefusesNonExtractableKeys() throws Exception {
    SoftwareToken token = new SoftwareToken().importKey("pepper-2026", key());
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> KeyStorePepperService.fromKeyStore(token.keyStore(), null)
            .activeAlias("pepper-2026").load());
    assertTrue(refused.getMessage().contains("not extractable"), refused.getMessage());
    assertTrue(refused.getMessage().contains("computeInStore()"), refused.getMessage());
  }

  @Test
  @DisplayName("a real PKCS12 key store works in store mode and gives the copy-mode tag")
  void pkcs12InStoreMode() throws Exception {
    byte[] material = key();
    char[] entryPassword = "synthetic-entry-password".toCharArray();
    KeyStore pkcs12 = KeyStore.getInstance("PKCS12");
    pkcs12.load(null, null);
    pkcs12.setEntry("pepper-2026",
        new KeyStore.SecretKeyEntry(new SecretKeySpec(material, "HmacSHA256")),
        new KeyStore.PasswordProtection(entryPassword));

    KeyStorePepperService inStore = KeyStorePepperService.fromKeyStore(pkcs12, entryPassword)
        .activeAlias("pepper-2026").computeInStore().load();
    KeyStorePepperService copied = KeyStorePepperService.fromKeyStore(pkcs12, entryPassword)
        .activeAlias("pepper-2026").load();

    assertArrayEquals(copied.mac("pepper-2026", INPUT).getOrThrow(),
        inStore.mac("pepper-2026", INPUT).getOrThrow());
    String hash = pipeline(inStore).hash(PASSWORD).encodedHash();
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        pipeline(copied).verify(PASSWORD, hash));
  }

  @Test
  @DisplayName("wipe forgets the handles: the key is unknown, hashing fails")
  void wipeForgetsTheHandles() throws Exception {
    SoftwareToken token = new SoftwareToken().importKey("pepper-2026", key());
    KeyStorePepperService onToken = storeMode(token.keyStore(), "pepper-2026");
    PasswordHashingService service = pipeline(onToken);
    String hash = service.hash(PASSWORD).encodedHash();

    onToken.wipe();

    assertFalse(onToken.containsKey("pepper-2026"));
    assertThrows(IllegalStateException.class, () -> service.hash(PASSWORD));
    CredentialVerificationResult.Failed failed = assertInstanceOf(
        CredentialVerificationResult.Failed.class, service.verify(PASSWORD, hash));
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY,
        failed.internalAuditEventType());
  }

  /** Delegates to a real source and counts how often key bytes were asked for. */
  private static final class ResolveCountingPepperService implements PepperService {

    private final PepperService delegate;
    private final AtomicInteger resolveCalls = new AtomicInteger();
    private final AtomicInteger macCalls = new AtomicInteger();

    private ResolveCountingPepperService(PepperService delegate) {
      this.delegate = delegate;
    }

    @Override public Optional<String> activeKeyId() {
      return delegate.activeKeyId();
    }

    @Override public Optional<byte[]> resolve(String keyId) {
      resolveCalls.incrementAndGet();
      return delegate.resolve(keyId);
    }

    @Override public boolean containsKey(String keyId) {
      return delegate.containsKey(keyId);
    }

    @Override public Result<byte[], PepperMacFailure> mac(String keyId, byte[] input) {
      macCalls.incrementAndGet();
      return delegate.mac(keyId, input);
    }
  }

  /** A remote key holder that can go offline: unavailable, it computes no tag. */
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
