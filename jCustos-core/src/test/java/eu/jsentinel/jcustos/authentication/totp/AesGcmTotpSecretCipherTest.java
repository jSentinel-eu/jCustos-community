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
package eu.jsentinel.jcustos.authentication.totp;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * T2: {@link AesGcmTotpSecretCipher} - AES-256-GCM with associated data, key rotation, key
 * sources like the pepper (decision TOTP-3 a). Keys are generated per test; no key material is
 * committed.
 */
@DisplayName("T2 - AesGcmTotpSecretCipher")
class AesGcmTotpSecretCipherTest {

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final TotpCredentialId ENROLMENT = new TotpCredentialId("enrolment-1");

  private static byte[] key() {
    byte[] key = new byte[AesGcmTotpSecretCipher.KEY_BYTES];
    RANDOM.nextBytes(key);
    return key;
  }

  private static byte[] secret() {
    return TotpSecrets.generate(TotpAlgorithm.SHA1, RANDOM);
  }

  private static byte[] aad(String tenant, String subject, TotpCredentialId credential) {
    return TotpCredentialRecord.associatedData(new TenantId(tenant), SubjectId.of(subject),
        credential);
  }

  private static AesGcmTotpSecretCipher cipher(String keyId, byte[] key) {
    return AesGcmTotpSecretCipher.builder().activeKey(keyId, key).build();
  }

  private static TotpCipherFailure failure(Result<?, TotpCipherFailure> result) {
    assertTrue(result.isFailure(), () -> "expected a failure, got " + result);
    return result.fold(value -> null, error -> error);
  }

  @Nested
  @DisplayName("sealing and opening")
  class SealAndOpen {

    @Test
    @DisplayName("a sealed secret opens with the same associated data and is AES-256-GCM")
    void roundTrip() throws Exception {
      byte[] key = key();
      AesGcmTotpSecretCipher cipher = cipher("totp-2026", key);
      byte[] secret = secret();
      byte[] aad = aad("default", "alice", ENROLMENT);

      EncryptedSecret sealed = cipher.seal(secret, aad).getOrThrow();
      assertEquals("totp-2026", sealed.keyId());
      assertEquals(AesGcmTotpSecretCipher.NONCE_BYTES, sealed.nonce().length);
      assertEquals(secret.length + AesGcmTotpSecretCipher.TAG_BITS / 8,
          sealed.ciphertext().length, "ciphertext plus a 128-bit tag");
      assertArrayEquals(secret, cipher.open(sealed, aad).getOrThrow());

      // independent check with the JCA: the documented framing of the associated data
      Cipher jca = Cipher.getInstance("AES/GCM/NoPadding");
      jca.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
          new GCMParameterSpec(128, sealed.nonce()));
      byte[] domain = "jcustos/totp-secret/aes-256-gcm/v1".getBytes(StandardCharsets.US_ASCII);
      byte[] id = "totp-2026".getBytes(StandardCharsets.US_ASCII);
      jca.updateAAD(domain);
      jca.updateAAD(new byte[] {(byte) id.length});
      jca.updateAAD(id);
      jca.updateAAD(new byte[] {(byte) (aad.length >>> 8), (byte) aad.length});
      jca.updateAAD(aad);
      assertArrayEquals(secret, jca.doFinal(sealed.ciphertext()));
    }

    @Test
    @DisplayName("the record of another account, tenant or enrolment does not decrypt")
    void foreignAccountDoesNotDecrypt() {
      AesGcmTotpSecretCipher cipher = cipher("totp-2026", key());
      EncryptedSecret alices = cipher.seal(secret(), aad("default", "alice", ENROLMENT))
          .getOrThrow();
      assertEquals(TotpCipherFailure.UNAUTHENTIC,
          failure(cipher.open(alices, aad("default", "bob", ENROLMENT))), "another account");
      assertEquals(TotpCipherFailure.UNAUTHENTIC,
          failure(cipher.open(alices, aad("acme", "alice", ENROLMENT))), "another tenant");
      assertEquals(TotpCipherFailure.UNAUTHENTIC, failure(cipher.open(alices,
          aad("default", "alice", new TotpCredentialId("enrolment-2")))), "another enrolment");
      assertEquals(TotpCipherFailure.UNAUTHENTIC,
          failure(cipher.open(alices, new byte[0])), "no associated data");
    }

    @Test
    @DisplayName("a changed nonce, ciphertext or tag does not decrypt")
    void tamperingIsDetected() {
      AesGcmTotpSecretCipher cipher = cipher("totp-2026", key());
      byte[] aad = aad("default", "alice", ENROLMENT);
      EncryptedSecret sealed = cipher.seal(secret(), aad).getOrThrow();
      byte[] ciphertext = sealed.ciphertext();
      for (int i = 0; i < ciphertext.length; i++) {
        byte[] changed = ciphertext.clone();
        changed[i] ^= 0x01;
        assertEquals(TotpCipherFailure.UNAUTHENTIC, failure(cipher.open(
            new EncryptedSecret("totp-2026", sealed.nonce(), changed), aad)), "byte " + i);
      }
      byte[] nonce = sealed.nonce();
      nonce[0] ^= 0x01;
      assertEquals(TotpCipherFailure.UNAUTHENTIC, failure(cipher.open(
          new EncryptedSecret("totp-2026", nonce, ciphertext), aad)));
      assertEquals(TotpCipherFailure.UNAUTHENTIC, failure(cipher.open(
          new EncryptedSecret("totp-2026", new byte[16], ciphertext), aad)),
          "a nonce of another length is not of this cipher");
    }

    @Test
    @DisplayName("another key under the same id does not decrypt")
    void otherKeySameId() {
      byte[] aad = aad("default", "alice", ENROLMENT);
      EncryptedSecret sealed = cipher("totp-2026", key()).seal(secret(), aad).getOrThrow();
      assertEquals(TotpCipherFailure.UNAUTHENTIC,
          failure(cipher("totp-2026", key()).open(sealed, aad)));
    }

    @Test
    @DisplayName("every seal draws a fresh nonce")
    void freshNonces() {
      AesGcmTotpSecretCipher cipher = cipher("totp-2026", key());
      byte[] secret = secret();
      byte[] aad = aad("default", "alice", ENROLMENT);
      Set<String> nonces = new HashSet<>();
      Set<String> ciphertexts = new HashSet<>();
      for (int i = 0; i < 200; i++) {
        EncryptedSecret sealed = cipher.seal(secret, aad).getOrThrow();
        nonces.add(HexFormat.of().formatHex(sealed.nonce()));
        ciphertexts.add(HexFormat.of().formatHex(sealed.ciphertext()));
      }
      assertEquals(200, nonces.size());
      assertEquals(200, ciphertexts.size(), "the same secret never seals to the same bytes");
    }

    @Test
    @DisplayName("the secret and the associated data are neither retained nor changed")
    void inputsUntouched() {
      AesGcmTotpSecretCipher cipher = cipher("totp-2026", key());
      byte[] secret = secret();
      byte[] copy = secret.clone();
      byte[] aad = aad("default", "alice", ENROLMENT);
      EncryptedSecret sealed = cipher.seal(secret, aad).getOrThrow();
      assertArrayEquals(copy, secret);
      byte[] opened = cipher.open(sealed, aad).getOrThrow();
      opened[0] ^= 0x7f;
      assertArrayEquals(copy, cipher.open(sealed, aad).getOrThrow(),
          "the opened array belongs to the caller");
    }

    @Test
    @DisplayName("sealing refuses an empty or oversized secret and oversized associated data")
    void sealBounds() {
      AesGcmTotpSecretCipher cipher = cipher("totp-2026", key());
      byte[] aad = aad("default", "alice", ENROLMENT);
      assertThrows(IllegalArgumentException.class, () -> cipher.seal(new byte[0], aad));
      assertThrows(IllegalArgumentException.class,
          () -> cipher.seal(new byte[AesGcmTotpSecretCipher.MAX_SECRET_BYTES + 1], aad));
      assertTrue(cipher.seal(new byte[AesGcmTotpSecretCipher.MAX_SECRET_BYTES], aad).isSuccess());
      assertThrows(IllegalArgumentException.class, () -> cipher.seal(secret(),
          new byte[AesGcmTotpSecretCipher.MAX_ASSOCIATED_DATA_BYTES + 1]));
      assertTrue(cipher.seal(secret(),
          new byte[AesGcmTotpSecretCipher.MAX_ASSOCIATED_DATA_BYTES]).isSuccess());
      assertThrows(NullPointerException.class, () -> cipher.seal(null, aad));
      assertThrows(NullPointerException.class, () -> cipher.seal(secret(), null));
    }
  }

  @Nested
  @DisplayName("keys and rotation")
  class Keys {

    @Test
    @DisplayName("a retired key still opens, the active key seals, needsReseal reports the old")
    void rotation() {
      byte[] old = key();
      byte[] aad = aad("default", "alice", ENROLMENT);
      byte[] secret = secret();
      EncryptedSecret sealedBefore = cipher("totp-2025", old).seal(secret, aad).getOrThrow();

      AesGcmTotpSecretCipher rotated = AesGcmTotpSecretCipher.builder()
          .retiredKey("totp-2025", old)
          .activeKey("totp-2026", key())
          .build();
      assertEquals("totp-2026", rotated.keyId());
      assertEquals(List.of("totp-2026", "totp-2025"), List.copyOf(rotated.keyIds()),
          "the active key first");
      assertArrayEquals(secret, rotated.open(sealedBefore, aad).getOrThrow());
      assertTrue(rotated.needsReseal(sealedBefore));
      EncryptedSecret resealed = rotated.seal(secret, aad).getOrThrow();
      assertEquals("totp-2026", resealed.keyId());
      assertFalse(rotated.needsReseal(resealed));
      assertArrayEquals(secret, rotated.open(resealed, aad).getOrThrow());
    }

    @Test
    @DisplayName("a key id the cipher does not hold is UNKNOWN_KEY")
    void unknownKey() {
      byte[] aad = aad("default", "alice", ENROLMENT);
      EncryptedSecret sealed = cipher("totp-2025", key()).seal(secret(), aad).getOrThrow();
      assertEquals(TotpCipherFailure.UNKNOWN_KEY,
          failure(cipher("totp-2026", key()).open(sealed, aad)));
    }

    @Test
    @DisplayName("wipe zeroes the keys; afterwards nothing seals or opens")
    void wipe() {
      AesGcmTotpSecretCipher cipher = cipher("totp-2026", key());
      byte[] aad = aad("default", "alice", ENROLMENT);
      EncryptedSecret sealed = cipher.seal(secret(), aad).getOrThrow();
      cipher.wipe();
      assertEquals(TotpCipherFailure.UNKNOWN_KEY, failure(cipher.open(sealed, aad)));
      assertEquals(TotpCipherFailure.UNKNOWN_KEY, failure(cipher.seal(secret(), aad)));
      cipher.wipe(); // a second wipe is harmless
    }

    @Test
    @DisplayName("the builder copies the key; zeroing the caller's array changes nothing")
    void builderCopiesKeys() {
      byte[] key = key();
      AesGcmTotpSecretCipher cipher = cipher("totp-2026", key);
      byte[] aad = aad("default", "alice", ENROLMENT);
      byte[] secret = secret();
      EncryptedSecret sealed = cipher.seal(secret, aad).getOrThrow();
      java.util.Arrays.fill(key, (byte) 0);
      assertArrayEquals(secret, cipher.open(sealed, aad).getOrThrow());
    }

    @Test
    @DisplayName("the builder refuses keys that are not AES-256, bad ids, duplicates and no active key")
    void builderRules() {
      assertThrows(IllegalArgumentException.class,
          () -> AesGcmTotpSecretCipher.builder().activeKey("totp", new byte[16]));
      assertThrows(IllegalArgumentException.class,
          () -> AesGcmTotpSecretCipher.builder().activeKey("totp", new byte[33]));
      assertThrows(IllegalArgumentException.class,
          () -> AesGcmTotpSecretCipher.builder().activeKey("../escape", key()));
      assertThrows(IllegalArgumentException.class,
          () -> AesGcmTotpSecretCipher.builder().activeKey(".hidden", key()));
      assertThrows(IllegalArgumentException.class, () -> AesGcmTotpSecretCipher.builder()
          .activeKey("totp", key()).retiredKey("totp", key()));
      assertThrows(IllegalStateException.class, () -> AesGcmTotpSecretCipher.builder()
          .activeKey("a", key()).activeKey("b", key()));
      assertThrows(IllegalStateException.class,
          () -> AesGcmTotpSecretCipher.builder().retiredKey("old", key()).build());
    }

    @Test
    @DisplayName("toString names the key ids, never key bytes")
    void toStringWithoutKeys() {
      byte[] key = key();
      AesGcmTotpSecretCipher cipher = cipher("totp-2026", key);
      String text = cipher.toString();
      assertTrue(text.contains("totp-2026"), text);
      assertFalse(text.contains(Base64.getEncoder().encodeToString(key)), text);
      assertFalse(text.toLowerCase().contains(HexFormat.of().formatHex(key)), text);
    }
  }

  @Nested
  @DisplayName("key from a key directory, like the pepper")
  class Directory {

    @TempDir
    Path dir;

    private Path keyFile(String keyId, byte[] key, String permissions) throws IOException {
      Path file = dir.resolve(keyId);
      Files.writeString(file, Base64.getMimeEncoder().encodeToString(key) + "\n",
          StandardCharsets.US_ASCII);
      Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(permissions));
      return file;
    }

    private void posixOnly() {
      assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"),
          "owner and permission checks need POSIX attributes");
    }

    @Test
    @DisplayName("loads the active and a retired key from files with mode 0600 and 0400")
    void loads() throws IOException {
      posixOnly();
      byte[] active = key();
      byte[] retired = key();
      keyFile("totp-2026", active, "rw-------");
      keyFile("totp-2025", retired, "r--------");
      byte[] aad = aad("default", "alice", ENROLMENT);
      byte[] secret = secret();
      EncryptedSecret old = cipher("totp-2025", retired).seal(secret, aad).getOrThrow();

      AesGcmTotpSecretCipher cipher = AesGcmTotpSecretCipher.fromDirectory(dir)
          .activeKeyId("totp-2026")
          .retiredKeyId("totp-2025")
          .random(new SecureRandom())
          .load();
      assertEquals("totp-2026", cipher.keyId());
      assertArrayEquals(secret, cipher.open(old, aad).getOrThrow());
      EncryptedSecret fresh = cipher.seal(secret, aad).getOrThrow();
      assertArrayEquals(secret, cipher("totp-2026", active).open(fresh, aad).getOrThrow(),
          "sealed with the key of the file");
    }

    @Test
    @DisplayName("a key file readable by group or others is refused, naming the file only")
    void refusesOpenPermissions() throws IOException {
      posixOnly();
      byte[] key = key();
      keyFile("totp-2026", key, "rw-r--r--");
      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> AesGcmTotpSecretCipher.fromDirectory(dir).activeKeyId("totp-2026").load());
      assertTrue(refused.getMessage().startsWith(AesGcmTotpSecretCipher.KEY_REJECTED_CODE),
          refused.getMessage());
      assertFalse(refused.getMessage().contains(Base64.getEncoder().encodeToString(key)));
    }

    @Test
    @DisplayName("a missing file, a key of the wrong length and no active key id are refused")
    void refusesBadKeys() throws IOException {
      posixOnly();
      assertThrows(IllegalStateException.class,
          () -> AesGcmTotpSecretCipher.fromDirectory(dir).activeKeyId("absent").load());
      assertThrows(IllegalStateException.class,
          () -> AesGcmTotpSecretCipher.fromDirectory(dir).load());
      byte[] shortKey = new byte[16];
      RANDOM.nextBytes(shortKey);
      keyFile("short", shortKey, "rw-------");
      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> AesGcmTotpSecretCipher.fromDirectory(dir).activeKeyId("short").load());
      assertTrue(refused.getMessage().contains("16 bytes"), refused.getMessage());
      assertFalse(refused.getMessage().contains(Base64.getEncoder().encodeToString(shortKey)));
      Files.writeString(dir.resolve("garbage"), "not*base64", StandardCharsets.US_ASCII);
      Files.setPosixFilePermissions(dir.resolve("garbage"),
          PosixFilePermissions.fromString("rw-------"));
      IllegalStateException garbage = assertThrows(IllegalStateException.class,
          () -> AesGcmTotpSecretCipher.fromDirectory(dir).activeKeyId("garbage").load());
      assertFalse(garbage.getMessage().contains("not*base64"), garbage.getMessage());
      keyFile("good", key(), "rw-------");
      assertThrows(IllegalArgumentException.class, () -> AesGcmTotpSecretCipher.fromDirectory(dir)
          .activeKeyId("good").retiredKeyId("good").load(), "a key id named twice");
    }

    @Test
    @DisplayName("a symbolic link in place of the key file is refused")
    void refusesSymbolicLink() throws IOException {
      posixOnly();
      Path real = keyFile("real", key(), "rw-------");
      Files.createSymbolicLink(dir.resolve("linked"), real);
      assertThrows(IllegalStateException.class,
          () -> AesGcmTotpSecretCipher.fromDirectory(dir).activeKeyId("linked").load());
    }
  }

  @Nested
  @DisplayName("key from the environment")
  class Environment {

    @Test
    @DisplayName("loads Base64 keys from the named variables")
    void loads() {
      byte[] active = key();
      byte[] retired = key();
      Map<String, String> env = Map.of(
          "JCUSTOS_TOTP_KEY", Base64.getEncoder().encodeToString(active),
          "JCUSTOS_TOTP_KEY_OLD", " " + Base64.getEncoder().encodeToString(retired) + "\n");
      AesGcmTotpSecretCipher cipher = AesGcmTotpSecretCipher.fromEnvironment(env::get)
          .retiredKey("totp-2025", "JCUSTOS_TOTP_KEY_OLD")
          .activeKey("totp-2026", "JCUSTOS_TOTP_KEY")
          .load();
      assertEquals("totp-2026", cipher.keyId());
      assertEquals(List.of("totp-2026", "totp-2025"), List.copyOf(cipher.keyIds()));
      byte[] aad = aad("default", "alice", ENROLMENT);
      byte[] secret = secret();
      EncryptedSecret old = cipher("totp-2025", retired).seal(secret, aad).getOrThrow();
      assertArrayEquals(secret, cipher.open(old, aad).getOrThrow());
      EncryptedSecret fresh = cipher.seal(secret, aad).getOrThrow();
      assertArrayEquals(secret, cipher("totp-2026", active).open(fresh, aad).getOrThrow());
    }

    @Test
    @DisplayName("an unset, empty, non-Base64 or short value is refused without echoing it")
    void refusesBadValues() {
      String shortKey = Base64.getEncoder().encodeToString(new byte[31]);
      Map<String, String> env = Map.of("EMPTY", "  ", "GARBAGE", "s3cr3t!value",
          "SHORT", shortKey);
      for (String variable : List.of("UNSET", "EMPTY", "GARBAGE", "SHORT")) {
        IllegalStateException refused = assertThrows(IllegalStateException.class,
            () -> AesGcmTotpSecretCipher.fromEnvironment(env::get)
                .activeKey("totp", variable).load(), variable);
        assertTrue(refused.getMessage().contains(variable), refused.getMessage());
        assertFalse(refused.getMessage().contains("s3cr3t"), refused.getMessage());
        assertFalse(refused.getMessage().contains(shortKey), refused.getMessage());
      }
      assertThrows(IllegalStateException.class,
          () -> AesGcmTotpSecretCipher.fromEnvironment(env::get).load(), "no active key");
      assertThrows(IllegalArgumentException.class, () -> AesGcmTotpSecretCipher
          .fromEnvironment(env::get).activeKey("totp", "1BAD"));
      assertThrows(IllegalArgumentException.class, () -> AesGcmTotpSecretCipher
          .fromEnvironment(env::get).activeKey("totp", "A").retiredKey("totp", "B"));
    }
  }

  @Test
  @DisplayName("TotpCipherFailure carries stable codes in the totp/ namespace")
  void failureCodes() {
    assertEquals("totp/cipher-unknown-key", TotpCipherFailure.UNKNOWN_KEY.code());
    assertEquals("totp/cipher-unauthentic", TotpCipherFailure.UNAUTHENTIC.code());
    assertEquals("totp/cipher-unavailable", TotpCipherFailure.UNAVAILABLE.code());
    assertNotEquals(TotpCipherFailure.UNKNOWN_KEY.code(), TotpCipherFailure.UNAUTHENTIC.code());
  }
}
