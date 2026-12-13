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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** T2: the credential record, the sealed secret, the enrolment id and the store refusals. */
@DisplayName("T2 - TOTP credential value types")
class TotpCredentialRecordTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final TenantId TENANT = TenantId.DEFAULT;
  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final TotpCredentialId ENROLMENT = new TotpCredentialId("enrolment-1");

  private static EncryptedSecret sealed() {
    byte[] nonce = new byte[12];
    Arrays.fill(nonce, (byte) 0x5a);
    byte[] ciphertext = new byte[36];
    Arrays.fill(ciphertext, (byte) 0xa5);
    return new EncryptedSecret("totp-2026", nonce, ciphertext);
  }

  private static TotpCredentialRecord record() {
    return TotpCredentialRecord.activated(TENANT, ALICE, ENROLMENT, TotpParameters.DEFAULT,
        sealed(), TotpVerifier.NO_ACCEPTED_STEP, T0);
  }

  @Nested
  @DisplayName("TotpCredentialRecord")
  class Record {

    @Test
    @DisplayName("an activated record is version 0, never used, with the enrolment's parameters")
    void activated() {
      TotpCredentialRecord record = TotpCredentialRecord.activated(TENANT, ALICE, ENROLMENT,
          TotpParameters.DEFAULT.withAlgorithm(TotpAlgorithm.SHA256).withDigits(8), sealed(),
          57L, T0);
      assertEquals(0L, record.version());
      assertEquals(57L, record.lastAcceptedStep());
      assertEquals(Optional.empty(), record.lastUsedAt());
      assertEquals(TotpAlgorithm.SHA256, record.algorithm());
      assertEquals(8, record.digits());
      assertEquals(Duration.ofSeconds(30), record.period());
      assertEquals(new TotpParameters(TotpAlgorithm.SHA256, 8, Duration.ofSeconds(30), 1),
          record.parameters(1));
      assertEquals(0, record.parameters(0).window());
      assertThrows(IllegalArgumentException.class, () -> record.parameters(2));
    }

    @Test
    @DisplayName("the constructor refuses what TotpParameters refuses, a step below -1, a negative version")
    void validation() {
      EncryptedSecret sealed = sealed();
      assertThrows(IllegalArgumentException.class, () -> new TotpCredentialRecord(TENANT, ALICE,
          ENROLMENT, TotpAlgorithm.SHA1, 7, Duration.ofSeconds(30), sealed, -1, T0,
          Optional.empty(), 0));
      assertThrows(IllegalArgumentException.class, () -> new TotpCredentialRecord(TENANT, ALICE,
          ENROLMENT, TotpAlgorithm.SHA1, 6, Duration.ofSeconds(60), sealed, -1, T0,
          Optional.empty(), 0));
      assertThrows(IllegalArgumentException.class, () -> new TotpCredentialRecord(TENANT, ALICE,
          ENROLMENT, TotpAlgorithm.SHA1, 6, Duration.ofSeconds(30), sealed, -2, T0,
          Optional.empty(), 0));
      assertThrows(IllegalArgumentException.class, () -> new TotpCredentialRecord(TENANT, ALICE,
          ENROLMENT, TotpAlgorithm.SHA1, 6, Duration.ofSeconds(30), sealed, -1, T0,
          Optional.empty(), -1));
      assertThrows(NullPointerException.class, () -> new TotpCredentialRecord(TENANT, ALICE,
          ENROLMENT, null, 6, Duration.ofSeconds(30), sealed, -1, T0, Optional.empty(), 0));
      assertThrows(NullPointerException.class, () -> new TotpCredentialRecord(TENANT, ALICE,
          ENROLMENT, TotpAlgorithm.SHA1, 6, Duration.ofSeconds(30), null, -1, T0,
          Optional.empty(), 0));
      assertThrows(NullPointerException.class, () -> new TotpCredentialRecord(TENANT, ALICE,
          ENROLMENT, TotpAlgorithm.SHA1, 6, Duration.ofSeconds(30), sealed, -1, T0, null, 0));
    }

    @Test
    @DisplayName("withAcceptedStep moves the step forward only, records the use, bumps the version")
    void withAcceptedStep() {
      TotpCredentialRecord v0 = record();
      TotpCredentialRecord v1 = v0.withAcceptedStep(100L, T0.plusSeconds(5));
      assertEquals(100L, v1.lastAcceptedStep());
      assertEquals(Optional.of(T0.plusSeconds(5)), v1.lastUsedAt());
      assertEquals(1L, v1.version());
      assertTrue(v1.sameCredential(v0));
      assertThrows(IllegalArgumentException.class, () -> v1.withAcceptedStep(100L, T0));
      assertThrows(IllegalArgumentException.class, () -> v1.withAcceptedStep(99L, T0));
      assertEquals(101L, v1.withAcceptedStep(101L, T0).lastAcceptedStep());
    }

    @Test
    @DisplayName("withSealed keeps everything but the sealed secret and bumps the version")
    void withSealed() {
      TotpCredentialRecord v1 = record().withAcceptedStep(10L, T0);
      EncryptedSecret other = new EncryptedSecret("totp-2027", new byte[12], new byte[36]);
      TotpCredentialRecord v2 = v1.withSealed(other);
      assertEquals(other, v2.sealed());
      assertEquals(10L, v2.lastAcceptedStep());
      assertEquals(v1.lastUsedAt(), v2.lastUsedAt());
      assertEquals(2L, v2.version());
    }

    @Test
    @DisplayName("sameCredential compares tenant, account and enrolment")
    void sameCredential() {
      TotpCredentialRecord alice = record();
      assertTrue(alice.sameCredential(alice.withAcceptedStep(1, T0)));
      assertFalse(alice.sameCredential(TotpCredentialRecord.activated(new TenantId("acme"),
          ALICE, ENROLMENT, TotpParameters.DEFAULT, sealed(), -1, T0)));
      assertFalse(alice.sameCredential(TotpCredentialRecord.activated(TENANT,
          SubjectId.of("bob"), ENROLMENT, TotpParameters.DEFAULT, sealed(), -1, T0)));
      assertFalse(alice.sameCredential(TotpCredentialRecord.activated(TENANT, ALICE,
          new TotpCredentialId("enrolment-2"), TotpParameters.DEFAULT, sealed(), -1, T0)));
    }

    @Test
    @DisplayName("the associated data differ for every tenant, account and enrolment and are unambiguous")
    void associatedData() {
      Set<String> seen = new HashSet<>();
      String[][] triples = {
          {"default", "alice", "e1"}, {"acme", "alice", "e1"}, {"default", "bob", "e1"},
          {"default", "alice", "e2"}, {"defaulta", "lice", "e1"}, {"default", "alicee", "1"},
      };
      for (String[] triple : triples) {
        byte[] aad = TotpCredentialRecord.associatedData(new TenantId(triple[0]),
            SubjectId.of(triple[1]), new TotpCredentialId(triple[2]));
        assertTrue(seen.add(HexFormat.of().formatHex(aad)), "unique: " + String.join("|", triple));
      }
      TotpCredentialRecord record = record();
      assertArrayEquals(TotpCredentialRecord.associatedData(TENANT, ALICE, ENROLMENT),
          record.associatedData());
      byte[] first = record.associatedData();
      first[0] ^= 1;
      assertNotEquals(first[0], record.associatedData()[0], "a new array on every call");
    }

    @Test
    @DisplayName("toString names account and enrolment, never the sealed bytes")
    void toStringWithoutSecret() {
      TotpCredentialRecord record = record();
      String text = record.toString();
      assertTrue(text.contains("alice") && text.contains("enrolment-1")
          && text.contains("totp-2026"), text);
      EncryptedSecret sealed = record.sealed();
      for (byte[] bytes : new byte[][] {sealed.nonce(), sealed.ciphertext()}) {
        assertFalse(text.contains(Base64.getEncoder().encodeToString(bytes)), text);
        assertFalse(text.toLowerCase().contains(HexFormat.of().formatHex(bytes)), text);
        assertFalse(text.contains(Arrays.toString(bytes)), text);
      }
    }
  }

  @Nested
  @DisplayName("EncryptedSecret")
  class Sealed {

    @Test
    @DisplayName("copies its arrays and compares their content")
    void copiesAndCompares() {
      byte[] nonce = new byte[12];
      byte[] ciphertext = new byte[36];
      EncryptedSecret sealed = new EncryptedSecret("k", nonce, ciphertext);
      nonce[0] = 1;
      ciphertext[0] = 1;
      assertEquals(0, sealed.nonce()[0]);
      assertEquals(0, sealed.ciphertext()[0]);
      sealed.nonce()[1] = 1;
      assertEquals(0, sealed.nonce()[1], "the accessor hands out a copy");
      EncryptedSecret same = new EncryptedSecret("k", new byte[12], new byte[36]);
      assertEquals(sealed, same);
      assertEquals(sealed.hashCode(), same.hashCode());
      assertNotEquals(sealed, new EncryptedSecret("j", new byte[12], new byte[36]));
      assertNotEquals(sealed, new EncryptedSecret("k", new byte[13], new byte[36]));
      assertNotEquals(sealed, new EncryptedSecret("k", new byte[12], new byte[37]));
      assertNotEquals(sealed, (Object) "k");
    }

    @Test
    @DisplayName("toString shows the key id and the lengths only")
    void masked() {
      byte[] ciphertext = new byte[20];
      new SecureRandom().nextBytes(ciphertext);
      EncryptedSecret sealed = new EncryptedSecret("totp-2026", new byte[12], ciphertext);
      assertEquals("EncryptedSecret[keyId=totp-2026, nonce=<12 bytes>, ciphertext=<20 bytes>]",
          sealed.toString());
    }

    @Test
    @DisplayName("refuses empty or oversized arrays and a malformed key id")
    void bounds() {
      assertThrows(IllegalArgumentException.class,
          () -> new EncryptedSecret("k", new byte[0], new byte[1]));
      assertThrows(IllegalArgumentException.class,
          () -> new EncryptedSecret("k", new byte[EncryptedSecret.MAX_NONCE_BYTES + 1], new byte[1]));
      assertThrows(IllegalArgumentException.class,
          () -> new EncryptedSecret("k", new byte[1], new byte[0]));
      assertThrows(IllegalArgumentException.class, () -> new EncryptedSecret("k", new byte[1],
          new byte[EncryptedSecret.MAX_CIPHERTEXT_BYTES + 1]));
      assertThrows(IllegalArgumentException.class,
          () -> new EncryptedSecret("a/b", new byte[1], new byte[1]));
      new EncryptedSecret("k", new byte[EncryptedSecret.MAX_NONCE_BYTES],
          new byte[EncryptedSecret.MAX_CIPHERTEXT_BYTES]);
    }
  }

  @Nested
  @DisplayName("TotpCredentialId")
  class CredentialId {

    @Test
    @DisplayName("random ids are 22 Base64url characters and distinct")
    void random() {
      SecureRandom random = new SecureRandom();
      Set<TotpCredentialId> ids = new HashSet<>();
      for (int i = 0; i < 100; i++) {
        TotpCredentialId id = TotpCredentialId.random(random);
        assertEquals(22, id.value().length());
        assertTrue(ids.add(id));
      }
    }

    @ParameterizedTest(name = "\"{0}\"")
    @DisplayName("refuses values outside the Base64url alphabet or too long")
    @ValueSource(strings = {"", "a b", "a/b", "a+b", "a=", "ä",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
    void refuses(String value) {
      assertThrows(IllegalArgumentException.class, () -> new TotpCredentialId(value));
    }
  }

  @Test
  @DisplayName("the store refusals carry stable codes")
  void refusalCodes() {
    assertEquals("totp/store-duplicate", new TotpStoreRefusal.Duplicate().code());
    assertEquals("totp/store-stale", new TotpStoreRefusal.Stale().code());
    assertEquals("totp/store-not-found", new TotpStoreRefusal.NotFound().code());
    assertEquals("totp/store-step-not-advanced", new TotpStoreRefusal.StepNotAdvanced().code());
    assertEquals("x-capacity-exceeded",
        new TotpStoreRefusal.CapacityExceeded("x-capacity-exceeded").code());
    assertThrows(IllegalArgumentException.class, () -> new TotpStoreRefusal.CapacityExceeded(" "));
  }
}
