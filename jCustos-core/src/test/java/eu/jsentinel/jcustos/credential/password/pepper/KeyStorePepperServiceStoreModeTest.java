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
import eu.jsentinel.jcustos.audit.RecordingSlf4jLogger;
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
import org.slf4j.event.Level;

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

    assertFalse(onToken.computesInStore(),
        "the software token offers no Mac service: SunJCE computes the tag in the JVM (RF05)");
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
    assertTrue(onToken.toString().contains("storeMode=true, computedInStore=false"),
        onToken.toString());
  }

  @Test
  @DisplayName("RF05: a store without an HMAC service - the WARN names the JVM provider, computesInStore answers false")
  void fallbackToTheJvmIsReported() throws Exception {
    SoftwareToken token = new SoftwareToken()
        .importKey("pepper-2025", key())
        .importKey("pepper-2026", key());
    RecordingSlf4jLogger log = new RecordingSlf4jLogger();

    KeyStorePepperService loaded = KeyStorePepperService.fromKeyStore(token.keyStore(), null)
        .activeAlias("pepper-2026").retiredAlias("pepper-2025").computeInStore()
        .logTo(log).load();

    assertFalse(loaded.computesInStore(), "the tag is not computed in the store");
    assertTrue(loaded.containsKey("pepper-2026"), "store mode still keeps the handles");
    assertEquals(Optional.empty(), loaded.resolve("pepper-2026"));
    assertTrue(loaded.toString().contains("hmacProvider=[SunJCE]"), loaded.toString());
    assertEquals(java.util.List.of(Level.WARN, Level.INFO), log.levels, log.messages.toString());
    String warning = log.messages.get(0);
    assertTrue(warning.startsWith(KeyStorePepperService.HMAC_IN_JVM_CODE + ":"), warning);
    assertTrue(warning.contains("computed in the JVM by SunJCE"), warning);
    assertTrue(warning.contains("the key store's provider SoftwareToken offers no HmacSHA256"),
        "names the key store's provider: " + warning);
    assertTrue(warning.contains("the key leaves the store"), warning);
    String loadedLine = log.messages.get(1);
    assertTrue(loadedLine.startsWith("pepper/keys-loaded:"), loadedLine);
    assertTrue(loadedLine.contains("computed in the JVM by SunJCE"), loadedLine);
    assertFalse(loadedLine.contains("computed in the store"), loadedLine);
    assertFalse(loadedLine.contains("no key byte is read"), loadedLine);
    assertTrue(token.engineRead(), "SunJCE read the key value - the fallback is real");
  }

  @Test
  @DisplayName("RF05: a software key store whose own provider offers HmacSHA256 (JCEKS/SunJCE) still computes in the JVM - WARN")
  void softwareKeyStoreProviderIsReportedAsJvm() throws Exception {
    // JCEKS belongs to SunJCE, which offers HmacSHA256: the store's own provider computes the
    // tag, but with a SecretKeySpec on the heap whose value it reads for every tag. Only a PKCS11
    // key store of SunPKCS11 counts as computing in the store (SoftHsmPkcs11PepperTest)
    char[] entryPassword = "synthetic-entry-password".toCharArray();
    KeyStore jceks = KeyStore.getInstance("JCEKS");
    jceks.load(null, null);
    jceks.setEntry("pepper-2026",
        new KeyStore.SecretKeyEntry(new SecretKeySpec(key(), "HmacSHA256")),
        new KeyStore.PasswordProtection(entryPassword));
    RecordingSlf4jLogger log = new RecordingSlf4jLogger();

    KeyStorePepperService loaded = KeyStorePepperService.fromKeyStore(jceks, entryPassword)
        .activeAlias("pepper-2026").computeInStore().logTo(log).load();

    assertFalse(loaded.computesInStore(), "SunJCE reads the key value of a JCEKS entry");
    assertEquals(java.util.List.of(Level.WARN, Level.INFO), log.levels, log.messages.toString());
    String warning = log.messages.get(0);
    assertTrue(warning.startsWith(KeyStorePepperService.HMAC_IN_JVM_CODE + ":"), warning);
    assertTrue(warning.contains("computed in the JVM by SunJCE"), warning);
    assertTrue(warning.contains("of type JCEKS, a software key store whose provider SunJCE"),
        warning);
    assertTrue(warning.contains("the key leaves the store"), warning);
    String loadedLine = log.messages.get(1);
    assertTrue(loadedLine.contains("computed in the JVM by SunJCE"), loadedLine);
    assertFalse(loadedLine.contains("computed in the store"), loadedLine);
    assertFalse(loadedLine.contains("no key byte is read"), loadedLine);
    assertTrue(loaded.toString().contains("storeMode=true, computedInStore=false,"
        + " hmacProvider=[SunJCE]"), loaded.toString());
    assertTrue(loaded.mac("pepper-2026", INPUT).isSuccess(), "the fallback still computes");
  }

  @Test
  @DisplayName("RF05: the provider of the trial HMAC is pinned - a later change of the provider list does not move the computation")
  void trialProviderIsPinnedForRuntime() throws Exception {
    byte[] material = key();
    SoftwareToken token = new SoftwareToken().importKey("pepper-2026", material);
    KeyStorePepperService loaded = KeyStorePepperService.fromKeyStore(token.keyStore(), null)
        .activeAlias("pepper-2026").computeInStore().logTo(new RecordingSlf4jLogger()).load();
    byte[] expected = InMemoryPepperService.withActiveKey("pepper-2026", material)
        .mac("pepper-2026", INPUT).getOrThrow();

    java.security.Provider sunJce = java.security.Security.getProvider("SunJCE");
    int position = java.util.Arrays.asList(java.security.Security.getProviders()).indexOf(sunJce);
    java.security.Security.removeProvider("SunJCE");
    try {
      // a JCA provider selection would find no HmacSHA256 now and report UNAVAILABLE; the pinned
      // SunJCE instance that computed the trial HMAC keeps computing, as reported at load
      assertArrayEquals(expected, loaded.mac("pepper-2026", INPUT).getOrThrow());
    } finally {
      java.security.Security.insertProviderAt(sunJce, position + 1);
    }
    assertEquals(sunJce, java.security.Security.getProvider("SunJCE"));
  }

  @Test
  @DisplayName("RF05: hmacProvider lists the providers in the order of the aliases")
  void hmacProviderOrderIsStable() throws Exception {
    SoftwareToken token = new SoftwareToken()
        .importKey("pepper-2024", key())
        .importKey("pepper-2025", key())
        .importKey("pepper-2026", key());
    KeyStorePepperService loaded = KeyStorePepperService.fromKeyStore(token.keyStore(), null)
        .activeAlias("pepper-2026").retiredAlias("pepper-2025").retiredAlias("pepper-2024")
        .computeInStore().logTo(new RecordingSlf4jLogger()).load();
    assertTrue(loaded.toString().endsWith("keyIds=[pepper-2026, pepper-2025, pepper-2024],"
        + " storeMode=true, computedInStore=false, hmacProvider=[SunJCE]]"), loaded.toString());
  }

  @Test
  @DisplayName("RF05: copy mode never claims to compute in the store")
  void copyModeDoesNotComputeInStore() throws Exception {
    char[] entryPassword = "synthetic-entry-password".toCharArray();
    KeyStore pkcs12 = KeyStore.getInstance("PKCS12");
    pkcs12.load(null, null);
    pkcs12.setEntry("pepper-2026",
        new KeyStore.SecretKeyEntry(new SecretKeySpec(key(), "HmacSHA256")),
        new KeyStore.PasswordProtection(entryPassword));
    KeyStorePepperService copied = KeyStorePepperService.fromKeyStore(pkcs12, entryPassword)
        .activeAlias("pepper-2026").load();
    assertFalse(copied.computesInStore());
    assertFalse(copied.toString().contains("storeMode"), copied.toString());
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
    assertFalse(inStore.computesInStore(),
        "the PKCS12 store's provider (SUN) offers no HmacSHA256; SunJCE computes it in the JVM");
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
