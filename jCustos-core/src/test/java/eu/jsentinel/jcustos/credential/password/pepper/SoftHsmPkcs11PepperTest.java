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

import eu.jsentinel.jcustos.audit.RecordingSlf4jLogger;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.PublicFailureType;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.event.Level;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.AuthProvider;
import java.security.Key;
import java.security.KeyStore;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * F26 acceptance on a real PKCS#11 token through the JDK's {@code SunPKCS11} provider: a pepper
 * key imported with {@code CKA_EXTRACTABLE=false} and {@code CKA_SENSITIVE=true} loads in store
 * mode, which {@code fromKeyStore} uses by default (F26-2), once the operator has confirmed the
 * key length (F26-3); {@code requireStoreComputation()} accepts the token because its own
 * {@code SunPKCS11} provider computes {@code CKM_SHA256_HMAC} (RF05-1, RF05-2); copy mode refuses
 * the key; hashes match those of an exportable key of the same value, and a logged-out token
 * yields {@code TEMPORARILY_UNAVAILABLE}.
 *
 * <p><strong>Skipped</strong> unless a PKCS#11 library is configured. To run it with SoftHSM
 * (macOS, Homebrew; on Linux the library is usually
 * {@code /usr/lib/softhsm/libsofthsm2.so}):</p>
 *
 * <pre>{@code
 * brew install softhsm
 * mkdir -p ~/.softhsm-jcustos/tokens
 * echo "directories.tokendir = $HOME/.softhsm-jcustos/tokens" > ~/.softhsm-jcustos/softhsm2.conf
 * export SOFTHSM2_CONF=~/.softhsm-jcustos/softhsm2.conf
 * softhsm2-util --init-token --free --label jcustos-test --pin 1234 --so-pin 5678
 * ./mvnw -pl jCustos-core test -Dtest=SoftHsmPkcs11PepperTest \
 *     -Djcustos.test.pkcs11.library=$(brew --prefix softhsm)/lib/softhsm/libsofthsm2.so \
 *     -Djcustos.test.pkcs11.pin=1234
 * }</pre>
 *
 * <p>Instead of the system properties the environment variables
 * {@code JCUSTOS_TEST_PKCS11_LIBRARY}, {@code JCUSTOS_TEST_PKCS11_PIN} and, optionally,
 * {@code JCUSTOS_TEST_PKCS11_SLOT_INDEX} (default {@code 0},
 * {@code jcustos.test.pkcs11.slotIndex}) work. The test imports its own keys under the aliases
 * {@code jcustos-f26-*} and deletes them afterwards; use a token that holds nothing else.</p>
 */
@DisplayName("SoftHSM / PKCS#11 - the token computes the pepper HMAC (skipped without a library)")
class SoftHsmPkcs11PepperTest {

  private static final String ACTIVE = "jcustos-f26-active";
  private static final char[] PASSWORD = "correct horse battery".toCharArray();

  private Provider p11;
  private KeyStore token;
  private char[] pin;

  private static String setting(String property, String environment, String fallback) {
    String value = System.getProperty(property);
    if (value == null || value.isBlank()) {
      value = System.getenv(environment);
    }
    return value == null || value.isBlank() ? fallback : value;
  }

  @BeforeEach
  void openToken() throws Exception {
    String library = setting("jcustos.test.pkcs11.library", "JCUSTOS_TEST_PKCS11_LIBRARY", null);
    assumeTrue(library != null,
        "no PKCS#11 library configured (jcustos.test.pkcs11.library / JCUSTOS_TEST_PKCS11_LIBRARY)");
    assumeTrue(Files.isRegularFile(Path.of(library)), "PKCS#11 library not found: " + library);
    String pinValue = setting("jcustos.test.pkcs11.pin", "JCUSTOS_TEST_PKCS11_PIN", null);
    assumeTrue(pinValue != null,
        "no token PIN configured (jcustos.test.pkcs11.pin / JCUSTOS_TEST_PKCS11_PIN)");
    pin = pinValue.toCharArray();
    String slotIndex = setting("jcustos.test.pkcs11.slotIndex", "JCUSTOS_TEST_PKCS11_SLOT_INDEX",
        "0");
    // every secret key the test imports is sensitive and not extractable
    String config = "--name=jcustos-f26\n"
        + "library=" + library + "\n"
        + "slotListIndex=" + Integer.parseInt(slotIndex) + "\n"
        + "attributes(*,CKO_SECRET_KEY,*) = {\n"
        + "  CKA_SENSITIVE = true\n"
        + "  CKA_EXTRACTABLE = false\n"
        + "}\n";
    p11 = Security.getProvider("SunPKCS11").configure(config);
    token = KeyStore.getInstance("PKCS11", p11);
    token.load(null, pin);
  }

  @AfterEach
  void closeToken() throws Exception {
    if (token == null) {
      return;
    }
    token.load(null, pin);
    for (String alias : java.util.Collections.list(token.aliases())) {
      if (alias.startsWith("jcustos-f26-")) {
        token.deleteEntry(alias);
      }
    }
    if (p11 instanceof AuthProvider auth) {
      auth.logout();
    }
  }

  @Test
  @DisplayName("a non-extractable token key peppers like an exportable key of the same value; logout fails closed")
  void tokenComputesThePepper() throws Exception {
    byte[] material = new byte[32];
    new SecureRandom().nextBytes(material);
    token.setEntry(ACTIVE, new KeyStore.SecretKeyEntry(new SecretKeySpec(material, "HmacSHA256")),
        null);
    Key onToken = token.getKey(ACTIVE, null);
    assertInstanceOf(SecretKey.class, onToken);
    assertNull(onToken.getEncoded(), "the token key must not be extractable");

    // F26-3: store mode is the default of fromKeyStore and cannot check the key length
    IllegalStateException unconfirmed = assertThrows(IllegalStateException.class,
        () -> KeyStorePepperService.fromKeyStore(token, null).activeAlias(ACTIVE).load());
    assertTrue(unconfirmed.getMessage().contains("confirmKeyLength(256)"),
        unconfirmed.getMessage());
    // copy mode needs the key bytes, which the token does not release
    IllegalStateException copy = assertThrows(IllegalStateException.class,
        () -> KeyStorePepperService.fromKeyStore(token, null).activeAlias(ACTIVE).copyKeys()
            .load());
    assertTrue(copy.getMessage().contains("not extractable"), copy.getMessage());

    RecordingSlf4jLogger log = new RecordingSlf4jLogger();
    KeyStorePepperService pepper = KeyStorePepperService.fromKeyStore(token, null)
        .activeAlias(ACTIVE)
        .confirmKeyLength(256)
        .requireStoreComputation()
        .logTo(log)
        .load();
    assertTrue(pepper.computesInStore(), "SunPKCS11 computes CKM_SHA256_HMAC on the token");
    assertEquals(java.util.List.of(Level.INFO), log.levels,
        "no " + KeyStorePepperService.HMAC_IN_JVM_CODE + " warning: " + log.messages);
    String loaded = log.messages.get(0);
    assertTrue(loaded.contains("computed in the store by " + p11.getName() + ", no key byte is"
        + " read (key length of at least 256 bits confirmed by the operator, not checked)"),
        loaded);
    assertFalse(loaded.contains("trusted by the operator"), "SunPKCS11 needs no trust: " + loaded);
    InMemoryPepperService exportable = InMemoryPepperService.withActiveKey(ACTIVE, material);
    byte[] input = "kdf-output".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    assertArrayEquals(exportable.mac(ACTIVE, input).getOrThrow(),
        pepper.mac(ACTIVE, input).getOrThrow(), "CKM_SHA256_HMAC equals HmacSHA256 in the JVM");

    PasswordHashingService onTokenPipeline = KeyStorePepperServiceStoreModeTest.pipeline(pepper);
    PasswordHashingService copyPipeline = KeyStorePepperServiceStoreModeTest.pipeline(exportable);
    String byToken = onTokenPipeline.hash(PASSWORD).encodedHash();
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        copyPipeline.verify(PASSWORD, byToken));
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        onTokenPipeline.verify(PASSWORD, copyPipeline.hash(PASSWORD).encodedHash()));

    // token unreachable for the application: the session is logged out
    assertSame(p11, token.getProvider());
    ((AuthProvider) p11).logout();
    CredentialVerificationResult.Failed failed = assertInstanceOf(
        CredentialVerificationResult.Failed.class, onTokenPipeline.verify(PASSWORD, byToken));
    assertEquals(PublicFailureType.TEMPORARILY_UNAVAILABLE, failed.publicFailureType());
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_PEPPER_UNAVAILABLE,
        failed.internalAuditEventType());
    assertTrue(failed.temporarilyUnavailable());
  }
}
