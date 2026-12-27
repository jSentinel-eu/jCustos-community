package eu.jsentinel.jcustos.events.testkit;

/*-
 * #%L
 * jCustos Events — Contract testkit
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithm;
import eu.jsentinel.jcustos.events.signature.SignatureOperationException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Reusable contract for {@link SignatureAlgorithm} implementations.
 *
 * <p>Forgery resistance (SL167, CWE-347, since 00.87.00): besides the round
 * trip, the contract checks that {@code verify} refuses what a forger can
 * produce without the private key — a signature under the public key of
 * another key pair ({@link #foreignKeyFails()}), an empty signature
 * ({@link #emptySignatureFails()}), a signature of the right length that
 * consists of zero bytes only, and the DER encoding of the ECDSA signature
 * {@code r = s = 0} ({@link #zeroFilledSignatureOfRightLengthFails()}, the
 * class of CVE-2022-21449), a valid signature over other data
 * ({@link #signatureOfOtherDataFails()}), and a public key of another
 * algorithm, which must yield {@code false} or a
 * {@link SignatureOperationException}, never {@code true}
 * ({@link #wrongKeyTypeIsRefused()}). Up to 00.86.00 the contract only
 * checked a round trip, one tampered payload and four garbage bytes, so an
 * algorithm that accepted a forged signature passed it.
 *
 * <p>A third-party algorithm contributed through
 * {@link java.util.ServiceLoader} — in particular one that replaces a
 * built-in algorithm in {@link eu.jsentinel.jcustos.events.signature.SignatureAlgorithms#discover()}
 * — is to pass this contract before it is deployed. An algorithm whose keys
 * live in a hardware module overrides {@link #foreignKeyPair()} and
 * {@link #keyOfOtherAlgorithm()} to supply keys of its own.
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
@DisplayName("SignatureAlgorithm — contract")
public interface SignatureAlgorithmContract {

  SignatureAlgorithm newAlgorithm();

  // V00.76.10 H2: a fresh array per call instead of a shared mutable static
  // interface constant (SpotBugs MS_OOI_PKGPROTECT — interface fields are
  // implicitly public, so a byte[] constant is a process-wide mutable exposure).
  default byte[] data() {
    return "the signature base".getBytes(StandardCharsets.UTF_8);
  }

  /**
   * A second key pair of the algorithm under test, independent of the one
   * {@link SignatureAlgorithm#generateKeyPair()} returns for the signing side
   * (SL167). The default generates a fresh one; override it where key pairs
   * come from a hardware module.
   *
   * @return a key pair other than the signing key pair of a test
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default KeyPair foreignKeyPair() {
    return newAlgorithm().generateKeyPair();
  }

  /**
   * A public key of another algorithm (SL167). The default generates a NIST
   * P-256 key for an algorithm whose keys are not EC keys, and an Ed25519 key
   * for one whose keys are; override it where neither fits.
   *
   * @return a freshly generated public key of an algorithm other than the one
   *     under test
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default PublicKey keyOfOtherAlgorithm() {
    return otherAlgorithmKey(newAlgorithm().generateKeyPair().getPublic().getAlgorithm());
  }

  @Test
  @DisplayName("id is non-null")
  default void idNonNull() {
    assertNotNull(newAlgorithm().id());
  }

  @Test
  @DisplayName("a fresh signature verifies against the matching public key")
  default void roundTrip() {
    SignatureAlgorithm algorithm = newAlgorithm();
    KeyPair keyPair = algorithm.generateKeyPair();
    byte[] signature = algorithm.sign(data(), keyPair.getPrivate());
    assertTrue(algorithm.verify(data(), signature, keyPair.getPublic()));
  }

  @Test
  @DisplayName("a tampered payload fails verification")
  default void tamperedFails() {
    SignatureAlgorithm algorithm = newAlgorithm();
    KeyPair keyPair = algorithm.generateKeyPair();
    byte[] signature = algorithm.sign(data(), keyPair.getPrivate());
    byte[] tampered = "the signature base!".getBytes(StandardCharsets.UTF_8);
    assertFalse(algorithm.verify(tampered, signature, keyPair.getPublic()));
  }

  @Test
  @DisplayName("structurally invalid signature bytes return false, not an exception")
  default void garbageReturnsFalse() {
    SignatureAlgorithm algorithm = newAlgorithm();
    KeyPair keyPair = algorithm.generateKeyPair();
    assertFalse(algorithm.verify(data(), new byte[]{0, 1, 2, 3}, keyPair.getPublic()));
  }

  /**
   * SL167: the same instance verifies first under the signer's key, then under
   * a foreign one, so an algorithm that checks against a key it saw earlier
   * instead of the key it is given fails.
   *
   * @since 00.87.00
   */
  @Test
  @ExperimentalJCustosApi
  @DisplayName("SL167: a signature does not verify under the public key of another key pair")
  default void foreignKeyFails() {
    SignatureAlgorithm algorithm = newAlgorithm();
    KeyPair keyPair = algorithm.generateKeyPair();
    KeyPair foreign = foreignKeyPair();
    assertNotEquals(keyPair.getPublic(), foreign.getPublic(),
        "foreignKeyPair() must return another key pair");
    byte[] signature = algorithm.sign(data(), keyPair.getPrivate());
    assertTrue(algorithm.verify(data(), signature, keyPair.getPublic()),
        "a fresh signature must verify under the signer's public key");
    assertFalse(algorithm.verify(data(), signature, foreign.getPublic()),
        "a signature verified under the public key of another key pair: "
            + "verify must check against the key it is given");
  }

  /** @since 00.87.00 */
  @Test
  @ExperimentalJCustosApi
  @DisplayName("SL167: an empty signature returns false")
  default void emptySignatureFails() {
    SignatureAlgorithm algorithm = newAlgorithm();
    KeyPair keyPair = algorithm.generateKeyPair();
    assertFalse(algorithm.verify(data(), new byte[0], keyPair.getPublic()),
        "an empty signature verified");
  }

  /**
   * SL167: a signature of the length a real one has, filled with zero bytes,
   * and the DER encoding of {@code r = s = 0} return {@code false}
   * (CVE-2022-21449, "psychic signatures").
   *
   * @since 00.87.00
   */
  @Test
  @ExperimentalJCustosApi
  @DisplayName("SL167: a zero-filled signature of the right length and DER r = s = 0 return false")
  default void zeroFilledSignatureOfRightLengthFails() {
    SignatureAlgorithm algorithm = newAlgorithm();
    KeyPair keyPair = algorithm.generateKeyPair();
    byte[] signature = algorithm.sign(data(), keyPair.getPrivate());
    assertFalse(algorithm.verify(data(), new byte[signature.length], keyPair.getPublic()),
        "a signature of " + signature.length + " zero bytes verified");
    assertFalse(algorithm.verify(data(), derEncodedZeroSignature(), keyPair.getPublic()),
        "the DER encoding of r = s = 0 verified");
  }

  /** @since 00.87.00 */
  @Test
  @ExperimentalJCustosApi
  @DisplayName("SL167: a valid signature over other data does not verify")
  default void signatureOfOtherDataFails() {
    SignatureAlgorithm algorithm = newAlgorithm();
    KeyPair keyPair = algorithm.generateKeyPair();
    byte[] other = "an entirely different message, signed by the same key"
        .getBytes(StandardCharsets.UTF_8);
    byte[] signature = algorithm.sign(other, keyPair.getPrivate());
    assertTrue(algorithm.verify(other, signature, keyPair.getPublic()),
        "a fresh signature must verify over the data it was made for");
    assertFalse(algorithm.verify(data(), signature, keyPair.getPublic()),
        "a signature over other data verified");
  }

  /**
   * SL167: a public key of another algorithm yields {@code false} or a
   * {@link SignatureOperationException}, as {@link SignatureAlgorithm#verify}
   * promises, never {@code true}.
   *
   * @since 00.87.00
   */
  @Test
  @ExperimentalJCustosApi
  @DisplayName("SL167: a public key of another algorithm is refused")
  default void wrongKeyTypeIsRefused() {
    SignatureAlgorithm algorithm = newAlgorithm();
    KeyPair keyPair = algorithm.generateKeyPair();
    byte[] signature = algorithm.sign(data(), keyPair.getPrivate());
    PublicKey other = keyOfOtherAlgorithm();
    boolean verified;
    try {
      verified = algorithm.verify(data(), signature, other);
    } catch (SignatureOperationException refused) {
      return;
    }
    assertFalse(verified, "a signature verified under a " + other.getAlgorithm() + " key");
  }

  // SL167: an Ed25519 key for an algorithm with EC keys, a P-256 key otherwise.
  private static PublicKey otherAlgorithmKey(String ownKeyAlgorithm) {
    String ecKey = "EC";
    try {
      if (ecKey.equals(ownKeyAlgorithm)) {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPublic();
      }
      KeyPairGenerator generator = KeyPairGenerator.getInstance(ecKey);
      generator.initialize(new ECGenParameterSpec("secp256r1"));
      return generator.generateKeyPair().getPublic();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(
          "Cannot generate a key of another algorithm; override keyOfOtherAlgorithm()", e);
    }
  }

  // DER SEQUENCE { INTEGER 0, INTEGER 0 }: the degenerate ECDSA signature.
  // A fresh array per call, see data().
  private static byte[] derEncodedZeroSignature() {
    return new byte[]{0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00};
  }
}
