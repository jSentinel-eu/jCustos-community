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
 * F26: store mode ({@link KeyStorePepperService.Builder#computeInStore()}, the default of
 * {@code fromKeyStore} since decision F26-2) - the pepper key stays in its key store, which
 * computes every tag; no pepper source hands out key bytes (F26-1). Also the decisions F26-3 (the
 * operator confirms the key length), RF05-1 ({@code requireStoreComputation()}) and RF05-2 (only
 * {@code SunPKCS11} or a provider named with {@code trustTokenProvider}). The token is the
 * {@link SoftwareToken}, a working key store whose keys only the JDK's HMAC engine may read; a
 * real PKCS#11 token is exercised by {@link SoftHsmPkcs11PepperTest} wherever SoftHSM is installed.
 */
@DisplayName("KeyStorePepperService - store mode: the HMAC is computed where the key is kept")
class KeyStorePepperServiceStoreModeTest {

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final char[] PASSWORD = "correct horse battery".toCharArray();
  private static final char[] WRONG = "correct horse battery!".toCharArray();
  private static final byte[] INPUT = "kdf-output".getBytes(StandardCharsets.US_ASCII);
  /**
   * RF08: the one foreign read of a single-key {@link SoftwareToken} - the length check at load,
   * which the token answers with {@code null}, as a sensitive PKCS#11 key does.
   */
  private static final java.util.List<String> LENGTH_PROBE =
      java.util.List.of(KeyStorePepperService.Builder.class.getName());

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
    return builder.computeInStore().confirmKeyLength(KeyStorePepperService.MIN_KEY_BITS).load();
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
    assertEquals(LENGTH_PROBE, token.foreignReads(),
        "only the length check at load (RF08) asked a token key for its bytes, and got none");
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
        .confirmKeyLength(256).logTo(log).load();

    assertFalse(loaded.computesInStore(), "the tag is not computed in the store");
    assertTrue(loaded.containsKey("pepper-2026"), "store mode still keeps the handles");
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
        .activeAlias("pepper-2026").computeInStore().confirmKeyLength(256).logTo(log).load();

    assertFalse(loaded.computesInStore(), "SunJCE reads the key value of a JCEKS entry");
    assertEquals(java.util.List.of(Level.WARN, Level.INFO), log.levels, log.messages.toString());
    String warning = log.messages.get(0);
    assertTrue(warning.startsWith(KeyStorePepperService.HMAC_IN_JVM_CODE + ":"), warning);
    assertTrue(warning.contains("computed in the JVM by SunJCE"), warning);
    assertTrue(warning.contains("of type JCEKS, a software key store whose provider SunJCE"),
        warning);
    assertTrue(warning.contains("nor a provider trusted with trustTokenProvider(...)"), warning);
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
        .activeAlias("pepper-2026").computeInStore().confirmKeyLength(256)
        .logTo(new RecordingSlf4jLogger()).load();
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
        .computeInStore().confirmKeyLength(256).logTo(new RecordingSlf4jLogger()).load();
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
        .activeAlias("pepper-2026").copyKeys().load();
    assertFalse(copied.computesInStore());
    assertFalse(copied.toString().contains("storeMode"), copied.toString());
  }

  @Test
  @DisplayName("F26-1: the pipeline asks the source for every tag - neither with a token nor with a key held in memory does a key byte leave it")
  void pipelineAsksTheSourceForEveryTag() throws Exception {
    SoftwareToken token = new SoftwareToken().importKey("pepper-2026", key());
    MacCountingPepperService onToken =
        new MacCountingPepperService(storeMode(token.keyStore(), "pepper-2026"));
    MacCountingPepperService inMemory = new MacCountingPepperService(
        InMemoryPepperService.withActiveKey("pepper-2026", key()));

    for (MacCountingPepperService pepper : java.util.List.of(onToken, inMemory)) {
      PasswordHashingService service = pipeline(pepper);
      String hash = service.hash(PASSWORD).encodedHash();
      assertInstanceOf(CredentialVerificationResult.Verified.class,
          service.verify(PASSWORD, hash));
      assertInstanceOf(CredentialVerificationResult.Failed.class, service.verify(WRONG, hash));
      service.needsRehash(hash);
      assertTrue(pepper.macCalls.get() >= 3, "every hash and verify asked the source for the tag");
    }
    assertEquals(LENGTH_PROBE, token.foreignReads(), "nothing but the length check at load");
    // the SPI offers no way to obtain key bytes (decision F26-1, option c)
    assertEquals(java.util.Set.of("activeKeyId", "containsKey", "mac"),
        java.util.Arrays.stream(PepperService.class.getMethods())
            .map(java.lang.reflect.Method::getName)
            .collect(java.util.stream.Collectors.toSet()),
        "PepperService has no method that hands out key bytes");
    assertEquals(java.util.List.of("keyId", "mac"),
        java.util.Arrays.stream(PepperReference.class.getRecordComponents())
            .map(java.lang.reflect.RecordComponent::getName).toList(),
        "a pepper reference carries no key bytes");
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
    assertEquals(LENGTH_PROBE, token.foreignReads(), "nothing but the length check at load");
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
            .activeAlias("pepper-2026").copyKeys().load());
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
        .activeAlias("pepper-2026").confirmKeyLength(256).load();
    KeyStorePepperService copied = KeyStorePepperService.fromKeyStore(pkcs12, entryPassword)
        .activeAlias("pepper-2026").copyKeys().load();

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

  @Test
  @DisplayName("F26-3: store mode without the operator's length confirmation fails closed before the store is read")
  void storeModeNeedsTheLengthConfirmation() throws Exception {
    SoftwareToken token = new SoftwareToken().importKey("pepper-2026", key());
    KeyStore store = token.keyStore();

    for (KeyStorePepperService.Builder unconfirmed : java.util.List.of(
        KeyStorePepperService.fromKeyStore(store, null).activeAlias("pepper-2026"),
        KeyStorePepperService.fromKeyStore(store, null).activeAlias("pepper-2026")
            .computeInStore())) {
      IllegalStateException refused = assertThrows(IllegalStateException.class,
          unconfirmed::load);
      assertEquals(KeyStorePepperService.CODE + ": store mode cannot check the length of a key"
              + " that never leaves its token; confirm that every named key has at least 256 bits with"
              + " confirmKeyLength(256), or copy the keys into the JVM with copyKeys()",
          refused.getMessage());
    }
    assertFalse(token.engineRead(), "the load stopped before a trial HMAC");

    KeyStorePepperService.Builder builder =
        KeyStorePepperService.fromKeyStore(store, null).activeAlias("pepper-2026");
    for (int tooShort : new int[] {0, 128, 255, -256}) {
      IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
          () -> builder.confirmKeyLength(tooShort), "confirmKeyLength(" + tooShort + ")");
      assertTrue(refused.getMessage().contains("at least 256 bits"), refused.getMessage());
    }
    RecordingSlf4jLogger log = new RecordingSlf4jLogger();
    KeyStorePepperService confirmed = builder.confirmKeyLength(384).logTo(log).load();
    assertTrue(confirmed.containsKey("pepper-2026"));
    assertTrue(log.messages.get(1).contains("key length of at least 384 bits confirmed by the"
        + " operator, not checked"), log.messages.toString());
  }

  @Test
  @DisplayName("F26-3: copy mode checks the length itself and needs no confirmation")
  void copyModeNeedsNoConfirmation() throws Exception {
    char[] entryPassword = "synthetic-entry-password".toCharArray();
    KeyStore jceks = KeyStore.getInstance("JCEKS");
    jceks.load(null, null);
    jceks.setEntry("pepper-short",
        new KeyStore.SecretKeyEntry(new SecretKeySpec(new byte[16], "HmacSHA256")),
        new KeyStore.PasswordProtection(entryPassword));
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> KeyStorePepperService.fromKeyStore(jceks, entryPassword)
            .activeAlias("pepper-short").copyKeys().confirmKeyLength(256).load(),
        "a confirmation does not override the check copy mode can make");
    assertTrue(refused.getMessage().contains("has 16 bytes"), refused.getMessage());
  }

  @Test
  @DisplayName("RF08: store mode refuses a short key the store releases (JCEKS, PKCS12), despite confirmKeyLength")
  void storeModeRefusesAShortReleasedKey() throws Exception {
    char[] entryPassword = "synthetic-entry-password".toCharArray();
    for (String type : java.util.List.of("JCEKS", "PKCS12")) {
      KeyStore store = KeyStore.getInstance(type);
      store.load(null, null);
      store.setEntry("pepper-short",
          new KeyStore.SecretKeyEntry(new SecretKeySpec(new byte[16], "HmacSHA256")),
          new KeyStore.PasswordProtection(entryPassword));
      RecordingSlf4jLogger log = new RecordingSlf4jLogger();

      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> KeyStorePepperService.fromKeyStore(store, entryPassword)
              .activeAlias("pepper-short").confirmKeyLength(256).logTo(log).load(),
          type + ": the confirmation does not override a check the load can make");
      assertEquals(KeyStorePepperService.CODE + ": the key 'pepper-short' in " + type
          + " key store has 16 bytes; a pepper key needs at least 32", refused.getMessage());
      assertEquals(java.util.List.of(), log.messages, type + ": no keys-loaded line");

      // a short retired key is refused as well, and the explicit computeInStore() changes nothing
      store.setEntry("pepper-2026",
          new KeyStore.SecretKeyEntry(new SecretKeySpec(key(), "HmacSHA256")),
          new KeyStore.PasswordProtection(entryPassword));
      IllegalStateException retired = assertThrows(IllegalStateException.class,
          () -> KeyStorePepperService.fromKeyStore(store, entryPassword)
              .activeAlias("pepper-2026").retiredAlias("pepper-short").computeInStore()
              .confirmKeyLength(256).logTo(log).load());
      assertTrue(retired.getMessage().contains("'pepper-short'")
          && retired.getMessage().contains("needs at least 32"), retired.getMessage());
      assertEquals(java.util.List.of(), log.messages, type + ": no keys-loaded line");

      // a key of the required length loads, and the line says that its length was checked
      KeyStorePepperService loaded = KeyStorePepperService.fromKeyStore(store, entryPassword)
          .activeAlias("pepper-2026").confirmKeyLength(256).logTo(log).load();
      assertTrue(loaded.containsKey("pepper-2026"));
      String loadedLine = log.messages.get(log.messages.size() - 1);
      assertTrue(loadedLine.contains("(key length read once at load and checked: at least 256"
          + " bits)"), loadedLine);
      assertFalse(loadedLine.contains("not checked"), loadedLine);
    }
  }

  @Test
  @DisplayName("RF08: a released key is measured even when a trusted provider computes in the store")
  void releasedKeyIsMeasuredWhenComputedInTheStore() throws Exception {
    // JCEKS under SunJCE, trusted by the operator: counts as computing in the store, but the
    // key is readable, so its length is checked all the same
    char[] entryPassword = "synthetic-entry-password".toCharArray();
    KeyStore jceks = KeyStore.getInstance("JCEKS");
    jceks.load(null, null);
    jceks.setEntry("pepper-short",
        new KeyStore.SecretKeyEntry(new SecretKeySpec(new byte[16], "HmacSHA256")),
        new KeyStore.PasswordProtection(entryPassword));
    jceks.setEntry("pepper-2026",
        new KeyStore.SecretKeyEntry(new SecretKeySpec(key(), "HmacSHA256")),
        new KeyStore.PasswordProtection(entryPassword));

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> KeyStorePepperService.fromKeyStore(jceks, entryPassword)
            .activeAlias("pepper-short").confirmKeyLength(256).trustTokenProvider("SunJCE")
            .requireStoreComputation().load());
    assertTrue(refused.getMessage().contains("has 16 bytes; a pepper key needs at least 32"),
        refused.getMessage());

    RecordingSlf4jLogger log = new RecordingSlf4jLogger();
    KeyStorePepperService trusted = KeyStorePepperService.fromKeyStore(jceks, entryPassword)
        .activeAlias("pepper-2026").confirmKeyLength(256).trustTokenProvider("SunJCE")
        .logTo(log).load();
    assertTrue(trusted.computesInStore());
    assertEquals(java.util.List.of(Level.INFO), log.levels, log.messages.toString());
    assertTrue(log.messages.get(0).contains("computed in the store by SunJCE (a provider trusted"
        + " by the operator) (key length read once at load and checked: at least 256 bits)"),
        "no dangling comma before the length note: " + log.messages.get(0));
    assertFalse(log.messages.get(0).contains("no key byte is read"), log.messages.get(0));
  }

  @Test
  @DisplayName("RF08: a key that does not release its value still loads on the confirmation alone")
  void unreleasedKeyLoadsOnTheConfirmation() throws Exception {
    // the SoftwareToken answers getEncoded() with null outside the HMAC engine, like a sensitive
    // PKCS#11 key; a 16-byte key there cannot be measured - the operator's word stands (F26-3)
    SoftwareToken token = new SoftwareToken().importKey("pepper-2026", new byte[16]);
    RecordingSlf4jLogger log = new RecordingSlf4jLogger();
    KeyStorePepperService loaded = KeyStorePepperService.fromKeyStore(token.keyStore(), null)
        .activeAlias("pepper-2026").confirmKeyLength(256).logTo(log).load();
    assertTrue(loaded.containsKey("pepper-2026"));
    assertEquals(LENGTH_PROBE, token.foreignReads(), "asked once, answered with nothing");
    assertTrue(log.messages.get(1).contains("(key length of at least 256 bits confirmed by the"
        + " operator, not checked)"), log.messages.toString());
  }

  @Test
  @DisplayName("RF08: an extractable token key is measured on a key object of its own; the kept handle is never asked for its encoding")
  void extractableTokenKeyIsMeasuredOnAKeyObjectOfItsOwn() throws Exception {
    // an extractable, non-sensitive token key releases its value, so a short one is refused
    // despite the confirmation, as copy mode refuses it
    SoftwareToken shortKey = new SoftwareToken().importExtractableKey("pepper-short", new byte[16]);
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> KeyStorePepperService.fromKeyStore(shortKey.keyStore(), null)
            .activeAlias("pepper-short").confirmKeyLength(256).load());
    assertEquals(KeyStorePepperService.CODE + ": the key 'pepper-short' in SOFTWARE-TOKEN key"
        + " store has 16 bytes; a pepper key needs at least 32", refused.getMessage());
    assertReleasedCopiesZeroed(shortKey);

    // SunPKCS11 caches the value in the key object that was asked for it and never clears it:
    // the handle the service keeps must not be the measured one (CWE-316)
    SoftwareToken token = new SoftwareToken().importExtractableKey("pepper-2026", key());
    RecordingSlf4jLogger log = new RecordingSlf4jLogger();
    KeyStorePepperService loaded = KeyStorePepperService.fromKeyStore(token.keyStore(), null)
        .activeAlias("pepper-2026").confirmKeyLength(256).logTo(log).load();
    assertEquals(LENGTH_PROBE, token.foreignReads(), "measured once, by the length check");
    java.util.List<Integer> measured = token.foreignReadHandles();
    assertEquals(1, measured.size(), measured.toString());
    assertTrue(log.messages.get(1).contains("(key length read once at load and checked: at least"
        + " 256 bits)"), log.messages.toString());
    // PIT85.1: the copy the length check received is zeroed at once
    assertReleasedCopiesZeroed(token);

    assertTrue(loaded.mac("pepper-2026", INPUT).isSuccess());
    java.util.List<Integer> engineReads = token.engineReadHandles();
    int kept = engineReads.get(engineReads.size() - 1);
    assertFalse(measured.contains(kept),
        "the kept handle " + kept + " is not the measured key object " + measured);
    assertEquals(java.util.List.of(kept), engineReads.stream().distinct().toList(),
        "the trial HMAC and every tag use the kept handle");
    assertEquals(measured, token.foreignReadHandles(),
        "nothing but the length check asked any key object for its encoding");
  }

  @Test
  @DisplayName("PIT85.1: a key whose provider refuses getEncoded() with an exception is not measured; the confirmation stands")
  void keyRefusingItsEncodingIsNotMeasured() throws Exception {
    // a vendor provider may refuse the export with an exception instead of answering null; the
    // key then counts as one that does not release its value, and the operator's word stands
    SoftwareToken token = new SoftwareToken().importRefusingKey("pepper-2026", key());
    RecordingSlf4jLogger log = new RecordingSlf4jLogger();
    KeyStorePepperService loaded = KeyStorePepperService.fromKeyStore(token.keyStore(), null)
        .activeAlias("pepper-2026").confirmKeyLength(256).logTo(log).load();

    assertTrue(loaded.mac("pepper-2026", INPUT).isSuccess(), "the HMAC engine still reads it");
    assertEquals(LENGTH_PROBE, token.foreignReads(), "asked once, refused");
    assertEquals(java.util.List.of(), token.releasedCopies(), "nothing was released");
    assertEquals(java.util.List.of(Level.WARN, Level.INFO), log.levels, log.messages.toString());
    assertTrue(log.messages.get(1).endsWith("not in the store (key length of at least 256 bits"
        + " confirmed by the operator, not checked)"), log.messages.get(1));
  }

  @Test
  @DisplayName("PIT85.1: a key store of type PKCS11 without a provider of its own is no SunPKCS11 token")
  void pkcs11TypedStoreWithoutProviderIsNoToken() throws Exception {
    SoftwareToken token = new SoftwareToken().importKey("pepper-2026", key());
    RecordingSlf4jLogger log = new RecordingSlf4jLogger();
    KeyStorePepperService loaded = KeyStorePepperService
        .fromKeyStore(token.keyStore(null, "PKCS11"), null)
        .activeAlias("pepper-2026").confirmKeyLength(256).logTo(log).load();

    assertFalse(loaded.computesInStore(), "without a provider there is no SunPKCS11");
    assertTrue(loaded.mac("pepper-2026", INPUT).isSuccess());
    assertEquals(java.util.List.of(Level.WARN, Level.INFO), log.levels, log.messages.toString());
    assertTrue(log.messages.get(0).contains("computed in the JVM by SunJCE, because the key store"
        + " has no provider of its own;"), log.messages.get(0));
    IllegalStateException required = assertThrows(IllegalStateException.class,
        () -> KeyStorePepperService.fromKeyStore(token.keyStore(null, "PKCS11"), null)
            .activeAlias("pepper-2026").confirmKeyLength(256).requireStoreComputation().load());
    assertTrue(required.getMessage().endsWith("because the key store has no provider of its own"),
        required.getMessage());
  }

  @Test
  @DisplayName("PIT85.1: a load zeroes every key copy and its password copy and destroys the entry protection")
  void loadCleansUpWhatItReceived() throws Exception {
    char[] entryPassword = "synthetic-entry-password".toCharArray();

    // copy mode: the copy each key was read into is zeroed once the service holds its own
    SoftwareToken copied = new SoftwareToken().importExtractableKey("pepper-2026", key());
    KeyStorePepperService.Builder copyBuilder = KeyStorePepperService
        .fromKeyStore(copied.keyStore(), entryPassword).activeAlias("pepper-2026").copyKeys()
        .logTo(new RecordingSlf4jLogger());
    assertTrue(copyBuilder.load().mac("pepper-2026", INPUT).isSuccess());
    assertReleasedCopiesZeroed(copied);
    assertProtectionsDestroyed(copied);
    assertPasswordCopyZeroed(copyBuilder);

    // copy mode, a short key: its copy is zeroed before the refusal
    byte[] shortMaterial = new byte[16];
    RANDOM.nextBytes(shortMaterial);
    SoftwareToken shortKey = new SoftwareToken().importExtractableKey("pepper-short",
        shortMaterial);
    KeyStorePepperService.Builder shortBuilder = KeyStorePepperService
        .fromKeyStore(shortKey.keyStore(), entryPassword).activeAlias("pepper-short").copyKeys();
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        shortBuilder::load);
    assertTrue(refused.getMessage().endsWith("has 16 bytes; a pepper key needs at least 32"),
        refused.getMessage());
    assertReleasedCopiesZeroed(shortKey);
    assertProtectionsDestroyed(shortKey);
    assertPasswordCopyZeroed(shortBuilder);

    // store mode: the entries are read with the same protection, which is destroyed as well
    SoftwareToken kept = new SoftwareToken().importKey("pepper-2026", key());
    KeyStorePepperService.Builder storeBuilder = KeyStorePepperService
        .fromKeyStore(kept.keyStore(), entryPassword).activeAlias("pepper-2026")
        .confirmKeyLength(256).logTo(new RecordingSlf4jLogger());
    assertTrue(storeBuilder.load().mac("pepper-2026", INPUT).isSuccess());
    assertProtectionsDestroyed(kept);
    assertPasswordCopyZeroed(storeBuilder);

    assertArrayEquals("synthetic-entry-password".toCharArray(), entryPassword,
        "the caller's array is left to the caller");
  }

  /** Every copy of a key value the token released to jCustos holds zeros only. */
  private static void assertReleasedCopiesZeroed(SoftwareToken token) {
    java.util.List<byte[]> copies = token.releasedCopies();
    assertFalse(copies.isEmpty(), "the token released no copy, so nothing was checked");
    for (byte[] copy : copies) {
      // assertTrue rather than assertArrayEquals: a failure must not print the key value
      assertTrue(java.util.Arrays.equals(new byte[copy.length], copy),
          "a released copy of " + copy.length + " bytes was not zeroed");
    }
  }

  /** Every entry of the token was read with a password protection that is destroyed now. */
  private static void assertProtectionsDestroyed(SoftwareToken token) {
    java.util.List<KeyStore.ProtectionParameter> protections = token.protections();
    assertFalse(protections.isEmpty(), "no entry was read, so nothing was checked");
    for (KeyStore.ProtectionParameter protection : protections) {
      KeyStore.PasswordProtection password =
          assertInstanceOf(KeyStore.PasswordProtection.class, protection);
      assertTrue(password.isDestroyed(), "the entry protection still holds the password");
    }
  }

  /** The copy of the entry password a builder took is zeroed after its load, whatever the outcome. */
  private static void assertPasswordCopyZeroed(KeyStorePepperService.Builder builder)
      throws ReflectiveOperationException {
    java.lang.reflect.Field field =
        KeyStorePepperService.Builder.class.getDeclaredField("password");
    field.setAccessible(true);
    char[] copy = (char[]) field.get(builder);
    assertTrue(java.util.Arrays.equals(new char[copy.length], copy),
        "the builder's copy of the entry password was not zeroed");
  }

  @Test
  @DisplayName("RF05-1: requireStoreComputation() refuses to load when the JVM would compute the HMAC")
  void requireStoreComputationRefusesTheJvmFallback() throws Exception {
    SoftwareToken token = new SoftwareToken().importKey("pepper-2026", key());
    RecordingSlf4jLogger log = new RecordingSlf4jLogger();
    IllegalStateException noMac = assertThrows(IllegalStateException.class,
        () -> KeyStorePepperService.fromKeyStore(token.keyStore(), null)
            .activeAlias("pepper-2026").confirmKeyLength(256).requireStoreComputation()
            .logTo(log).load());
    assertTrue(noMac.getMessage().startsWith(KeyStorePepperService.CODE
        + ": requireStoreComputation() is set, but the pepper HMAC of 1 key handle(s) from"
        + " SOFTWARE-TOKEN key store would be computed in the JVM by SunJCE, because the key"
        + " store's provider SoftwareToken offers no HmacSHA256"), noMac.getMessage());
    assertEquals(java.util.List.of(), log.messages, "no key-loaded line for a refused load");

    char[] entryPassword = "synthetic-entry-password".toCharArray();
    KeyStore jceks = KeyStore.getInstance("JCEKS");
    jceks.load(null, null);
    jceks.setEntry("pepper-2026",
        new KeyStore.SecretKeyEntry(new SecretKeySpec(key(), "HmacSHA256")),
        new KeyStore.PasswordProtection(entryPassword));
    IllegalStateException software = assertThrows(IllegalStateException.class,
        () -> KeyStorePepperService.fromKeyStore(jceks, entryPassword)
            .activeAlias("pepper-2026").confirmKeyLength(256).requireStoreComputation().load());
    assertTrue(software.getMessage().contains("of type JCEKS, a software key store"),
        software.getMessage());

    IllegalStateException copy = assertThrows(IllegalStateException.class,
        () -> KeyStorePepperService.fromKeyStore(jceks, entryPassword)
            .activeAlias("pepper-2026").copyKeys().requireStoreComputation().load());
    assertEquals(KeyStorePepperService.CODE + ": requireStoreComputation() needs store mode,"
        + " but copyKeys() copies the keys into the JVM", copy.getMessage());

    KeyStorePepperService lenient = KeyStorePepperService.fromKeyStore(jceks, entryPassword)
        .activeAlias("pepper-2026").confirmKeyLength(256).logTo(new RecordingSlf4jLogger())
        .load();
    assertFalse(lenient.computesInStore(), "off by default: the fallback loads with a WARN");
  }

  @Test
  @DisplayName("RF05-2: a PKCS11-typed store counts as a token only with the JDK's SunPKCS11 provider")
  void pkcs11TypeAloneIsNotEnough() throws Exception {
    // a store that calls itself PKCS11 and whose own provider computes the HMAC - in the JVM
    // (SunJCE reads the key value). Before RF05-2 the type and the provider identity sufficed.
    java.security.Provider sunJce = java.security.Security.getProvider("SunJCE");
    SoftwareToken token = new SoftwareToken().importKey("pepper-2026", key());
    RecordingSlf4jLogger log = new RecordingSlf4jLogger();
    KeyStorePepperService loaded = KeyStorePepperService
        .fromKeyStore(token.keyStore(sunJce, "PKCS11"), null)
        .activeAlias("pepper-2026").confirmKeyLength(256).logTo(log).load();

    assertFalse(loaded.computesInStore(), "SunJCE is not SunPKCS11, whatever the store type");
    assertEquals(java.util.List.of(Level.WARN, Level.INFO), log.levels, log.messages.toString());
    assertTrue(log.messages.get(0).contains("of type PKCS11, a software key store whose provider"
        + " SunJCE"), log.messages.get(0));
    assertThrows(IllegalStateException.class, () -> KeyStorePepperService
        .fromKeyStore(token.keyStore(sunJce, "PKCS11"), null).activeAlias("pepper-2026")
        .confirmKeyLength(256).requireStoreComputation().load());
  }

  @Test
  @DisplayName("RF05-2: trustTokenProvider(name) lets an operator declare a vendor provider a token provider")
  void trustTokenProviderDeclaresAVendorProvider() throws Exception {
    // SunJCE stands in for a vendor's HSM provider with its own key store type: the switch rests
    // on the operator's word, which jCustos cannot verify - here it would be a false claim
    java.security.Provider vendor = java.security.Security.getProvider("SunJCE");
    SoftwareToken token = new SoftwareToken().importKey("pepper-2026", key());
    RecordingSlf4jLogger log = new RecordingSlf4jLogger();
    KeyStorePepperService trusted = KeyStorePepperService
        .fromKeyStore(token.keyStore(vendor, "VENDOR-HSM"), null)
        .activeAlias("pepper-2026").confirmKeyLength(256)
        .trustTokenProvider("SunJCE").requireStoreComputation()
        .logTo(log).load();

    assertTrue(trusted.computesInStore(), "the operator trusted the store's own provider");
    assertEquals(java.util.List.of(Level.INFO), log.levels, log.messages.toString());
    assertTrue(log.messages.get(0).contains("computed in the store by SunJCE (a provider trusted"
        + " by the operator)"), log.messages.get(0));

    KeyStorePepperService otherName = KeyStorePepperService
        .fromKeyStore(token.keyStore(vendor, "VENDOR-HSM"), null)
        .activeAlias("pepper-2026").confirmKeyLength(256).trustTokenProvider("SunJCE2")
        .logTo(new RecordingSlf4jLogger()).load();
    assertFalse(otherName.computesInStore(), "the name must match exactly");

    // trusting a provider that does not compute the HMAC itself changes nothing
    KeyStorePepperService noMac = KeyStorePepperService.fromKeyStore(token.keyStore(), null)
        .activeAlias("pepper-2026").confirmKeyLength(256).trustTokenProvider("SoftwareToken")
        .logTo(new RecordingSlf4jLogger()).load();
    assertFalse(noMac.computesInStore());

    KeyStorePepperService.Builder builder = KeyStorePepperService.fromKeyStore(
        token.keyStore(), null);
    assertThrows(IllegalArgumentException.class, () -> builder.trustTokenProvider(" "));
    assertThrows(NullPointerException.class, () -> builder.trustTokenProvider(null));
  }

  /** Delegates to a real source and counts how often a tag was asked for. */
  private static final class MacCountingPepperService implements PepperService {

    private final PepperService delegate;
    private final AtomicInteger macCalls = new AtomicInteger();

    private MacCountingPepperService(PepperService delegate) {
      this.delegate = delegate;
    }

    @Override public Optional<String> activeKeyId() {
      return delegate.activeKeyId();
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

    @Override public boolean containsKey(String keyId) {
      return keys.containsKey(keyId);
    }

    @Override public Result<byte[], PepperMacFailure> mac(String keyId, byte[] input) {
      return available ? keys.mac(keyId, input) : Result.failure(PepperMacFailure.UNAVAILABLE);
    }
  }
}
