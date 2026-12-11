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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PepperReferenceTest {

  private static byte[] key32() {
    byte[] b = new byte[PepperReference.MIN_KEY_BYTES];
    Arrays.fill(b, (byte) 0x11);
    return b;
  }

  @Test
  @DisplayName("F26-1: a reference carries the key id and the mac of its source, never key bytes")
  void referenceCarriesNoKeyBytes() {
    PepperMac mac = input -> Result.success(new byte[32]);
    PepperReference ref = new PepperReference("pepper-hsm", mac);
    assertEquals("pepper-hsm", ref.keyId());
    assertSame(mac, ref.mac());
    assertEquals(java.util.List.of(String.class, PepperMac.class),
        Arrays.stream(PepperReference.class.getRecordComponents())
            .map(java.lang.reflect.RecordComponent::getType).toList(),
        "no byte[] component: the key-bytes form of 00.84 is gone");
  }

  @Test
  @DisplayName("toString names the key id only (CWE-209 / CWE-522)")
  void toStringNamesTheKeyIdOnly() {
    InMemoryPepperService keys = InMemoryPepperService.withActiveKey("pepper-2026-04", key32());
    PepperReference ref =
        new PepperReference("pepper-2026-04", input -> keys.mac("pepper-2026-04", input));
    String text = ref.toString();
    assertEquals("PepperReference[keyId=pepper-2026-04, key=<kept by its source>]", text);
  }

  @Test
  @DisplayName("Constructor rejects a null or blank keyId and a null mac")
  void invariants() {
    PepperMac mac = input -> Result.success(new byte[32]);
    assertThrows(NullPointerException.class, () -> new PepperReference(null, mac));
    assertThrows(IllegalArgumentException.class, () -> new PepperReference(" ", mac));
    assertThrows(NullPointerException.class, () -> new PepperReference("k1", null));
  }

  @Test
  @DisplayName("equals / hashCode consider the keyId and the identity of the mac")
  void equalsAndHashCode() {
    PepperMac mac = input -> Result.success(new byte[32]);
    PepperReference a = new PepperReference("k1", mac);
    assertEquals(a, new PepperReference("k1", mac));
    assertEquals(a.hashCode(), new PepperReference("k1", mac).hashCode());
    assertNotEquals(a, new PepperReference("k2", mac));
    assertNotEquals(a, new PepperReference("k1", input -> Result.success(new byte[32])));
  }

  @Test
  @DisplayName("F26: PepperApplicator asks the source and maps its failures: unavailable passes as PepperUnavailableException")
  void applicatorDelegatesToTheSource() {
    byte[] kdfOutput = {1, 2, 3};
    InMemoryPepperService keys = InMemoryPepperService.withActiveKey("k1", key32());
    byte[] viaSource = PepperApplicator.apply(kdfOutput, Optional.of(
        new PepperReference("k1", input -> keys.mac("k1", input))));
    assertArrayEquals(ExpectedTags.tag(key32(), kdfOutput), viaSource,
        "the HMAC-SHA-256 of 00.84, so stored hashes keep verifying");
    assertArrayEquals(new byte[] {1, 2, 3}, kdfOutput, "the KDF output is not modified");
    assertArrayEquals(kdfOutput, PepperApplicator.apply(kdfOutput, Optional.empty()));

    assertThrows(PepperUnavailableException.class, () -> PepperApplicator.apply(kdfOutput,
        Optional.of(new PepperReference("k1",
            input -> Result.failure(PepperMacFailure.UNAVAILABLE)))));
    assertThrows(PepperApplicator.PepperApplicationException.class,
        () -> PepperApplicator.apply(kdfOutput, Optional.of(new PepperReference("k1",
            input -> Result.failure(PepperMacFailure.UNKNOWN_KEY)))));
    assertThrows(PepperApplicator.PepperApplicationException.class,
        () -> PepperApplicator.apply(kdfOutput, Optional.of(new PepperReference("k1",
            input -> Result.failure(PepperMacFailure.KEY_REJECTED)))));
  }

  @Test
  @DisplayName("RF09: PepperApplicator takes a tag only at the 32 bytes of HMAC-SHA-256 and zeroes a wrong one")
  void applicatorRefusesATagOfTheWrongLength() {
    byte[] kdfOutput = {1, 2, 3};
    for (int length : new int[] {0, 1, 31, 33, 64}) {
      byte[] wrong = new byte[length];
      Arrays.fill(wrong, (byte) 0x7f);
      PepperApplicator.PepperApplicationException refused = assertThrows(
          PepperApplicator.PepperApplicationException.class,
          () -> PepperApplicator.apply(kdfOutput, Optional.of(
              new PepperReference("k1", input -> Result.success(wrong)))),
          "a tag of " + length + " bytes must not be compared");
      assertEquals("pepper tag has the wrong length", refused.getMessage());
      assertArrayEquals(new byte[length], wrong, "the refused tag is zeroed");
    }
    byte[] exact = new byte[PepperApplicator.TAG_BYTES];
    Arrays.fill(exact, (byte) 0x7f);
    assertSame(exact, PepperApplicator.apply(kdfOutput, Optional.of(
        new PepperReference("k1", input -> Result.success(exact)))));
  }

  @Test
  @DisplayName("F26-1: the shipped sources answer without key bytes; NoOp holds nothing")
  void shippedSourcesAnswerWithoutKeyBytes() {
    InMemoryPepperService keys = InMemoryPepperService.withActiveKey("k1", key32());
    assertTrue(keys.containsKey("k1"));
    assertFalse(keys.containsKey("other"));
    assertEquals(PepperMacFailure.UNKNOWN_KEY,
        ExpectedTags.failureOf(keys.mac("other", ExpectedTags.INPUT)));
    assertFalse(NoOpPepperService.INSTANCE.containsKey("k1"));
    assertEquals(PepperMacFailure.UNKNOWN_KEY,
        ExpectedTags.failureOf(NoOpPepperService.INSTANCE.mac("k1", ExpectedTags.INPUT)));
    assertEquals(Optional.empty(), NoOpPepperService.INSTANCE.activeKeyId());
  }
}
