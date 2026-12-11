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
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PepperReferenceTest {

  private static byte[] key32() {
    byte[] b = new byte[PepperReference.MIN_KEY_BYTES];
    Arrays.fill(b, (byte) 0x11);
    return b;
  }

  @Test
  @DisplayName("Constructor defensively copies the key bytes")
  void defensiveCopyOnConstruction() {
    byte[] source = key32();
    PepperReference ref = new PepperReference("k1", source);
    source[0] = (byte) 0xFF;
    assertEquals((byte) 0x11, ref.copyKey()[0]);
  }

  @Test
  @DisplayName("copyKey returns a fresh array each call")
  void copyKeyIsFresh() {
    PepperReference ref = new PepperReference("k1", key32());
    byte[] a = ref.copyKey();
    byte[] b = ref.copyKey();
    assertNotSame(a, b);
    assertArrayEquals(a, b);
  }

  @Test
  @DisplayName("toString redacts the key material (CWE-209 / CWE-522)")
  void toStringRedactsKey() {
    PepperReference ref = new PepperReference("pepper-2026-04", key32());
    String text = ref.toString();
    assertTrue(text.contains("pepper-2026-04"));
    assertTrue(text.contains("keyLength=32"));
    assertTrue(text.contains("<redacted>"));
    assertFalse(text.contains("0x11"));
  }

  @Test
  @DisplayName("Constructor rejects short keys, null keyId, null key and blank keyId")
  void invariants() {
    assertThrows(NullPointerException.class,
        () -> new PepperReference(null, key32()));
    assertThrows(IllegalArgumentException.class,
        () -> new PepperReference(" ", key32()));
    assertThrows(NullPointerException.class,
        () -> new PepperReference("k1", null));
    assertThrows(IllegalArgumentException.class,
        () -> new PepperReference("k1", new byte[31]));
  }

  @Test
  @DisplayName("equals / hashCode consider keyId and bytes together")
  void equalsAndHashCode() {
    PepperReference a = new PepperReference("k1", key32());
    PepperReference b = new PepperReference("k1", key32());
    PepperReference c = new PepperReference("k2", key32());
    byte[] otherBytes = new byte[PepperReference.MIN_KEY_BYTES];
    Arrays.fill(otherBytes, (byte) 0x22);
    PepperReference d = new PepperReference("k1", otherBytes);
    assertEquals(a, b);
    assertEquals(a.hashCode(), b.hashCode());
    assertNotEquals(a, c);
    assertNotEquals(a, d);
  }

  @Test
  @DisplayName("F26: a reference computed by its source holds no key bytes and never hands any out")
  void computedReferenceHoldsNoKey() {
    PepperMac mac = input -> Result.success(new byte[32]);
    PepperReference ref = PepperReference.computedBy("pepper-hsm", mac);
    assertTrue(ref.computedBySource());
    assertEquals(null, ref.key());
    assertThrows(IllegalStateException.class, ref::copyKey);
    assertTrue(ref.toString().contains("computed by its source"), ref.toString());
    assertEquals(ref, PepperReference.computedBy("pepper-hsm", mac));
    assertNotEquals(ref, PepperReference.computedBy("pepper-hsm", input -> Result.success(new byte[32])));
    assertFalse(new PepperReference("k1", key32()).computedBySource());
    assertThrows(NullPointerException.class, () -> PepperReference.computedBy("k1", null));
    assertThrows(IllegalArgumentException.class,
        () -> new PepperReference("k1", key32(), mac), "either key bytes or a mac, not both");
  }

  @Test
  @DisplayName("F26: PepperApplicator asks the source and maps its failures: unavailable passes as PepperUnavailableException")
  void applicatorDelegatesToTheSource() {
    byte[] kdfOutput = {1, 2, 3};
    InMemoryPepperService keys = InMemoryPepperService.withActiveKey("k1", key32());
    byte[] viaSource = PepperApplicator.apply(kdfOutput, Optional.of(
        PepperReference.computedBy("k1", input -> keys.mac("k1", input))));
    byte[] viaBytes = PepperApplicator.apply(kdfOutput,
        Optional.of(new PepperReference("k1", key32())));
    assertArrayEquals(viaBytes, viaSource, "the same HMAC whichever form the reference has");

    assertThrows(PepperUnavailableException.class, () -> PepperApplicator.apply(kdfOutput,
        Optional.of(PepperReference.computedBy("k1",
            input -> Result.failure(PepperMacFailure.UNAVAILABLE)))));
    assertThrows(PepperApplicator.PepperApplicationException.class,
        () -> PepperApplicator.apply(kdfOutput, Optional.of(PepperReference.computedBy("k1",
            input -> Result.failure(PepperMacFailure.UNKNOWN_KEY)))));
    assertThrows(PepperApplicator.PepperApplicationException.class,
        () -> PepperApplicator.apply(kdfOutput, Optional.of(PepperReference.computedBy("k1",
            input -> Result.failure(PepperMacFailure.KEY_REJECTED)))));
  }

  @Test
  @DisplayName("F26: the default methods keep a resolve-only source working, short keys count as unknown")
  void defaultMethodsForResolveOnlySources() {
    byte[] key = key32();
    PepperService resolveOnly = new PepperService() {
      @Override public Optional<String> activeKeyId() {
        return Optional.of("k1");
      }

      @Override public Optional<byte[]> resolve(String keyId) {
        return switch (keyId) {
          case "k1" -> Optional.of(key.clone());
          case "short" -> Optional.of(new byte[16]);
          default -> Optional.empty();
        };
      }
    };
    assertTrue(resolveOnly.containsKey("k1"));
    assertFalse(resolveOnly.containsKey("short"));
    assertFalse(resolveOnly.containsKey("other"));
    assertArrayEquals(InMemoryPepperService.withActiveKey("k1", key).mac("k1", key).getOrThrow(),
        resolveOnly.mac("k1", key).getOrThrow());
    assertEquals(PepperMacFailure.UNKNOWN_KEY,
        resolveOnly.mac("short", key).fold(tag -> null, failure -> failure));
    assertEquals(PepperMacFailure.UNKNOWN_KEY,
        resolveOnly.mac("other", key).fold(tag -> null, failure -> failure));
    assertFalse(NoOpPepperService.INSTANCE.containsKey("k1"));
  }
}
