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
import eu.jsentinel.jcustos.events.api.SignatureAlgorithmId;
import eu.jsentinel.jcustos.events.signature.Ed25519SignatureAlgorithm;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithm;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL167 (CWE-347): {@link SignatureAlgorithmContract} catches an algorithm that
 * accepts a forged signature. Each faulty algorithm is real — it delegates to
 * the JDK's Ed25519 and is wrong in one answer only, as a hand-written
 * provider might be — and each passed the four checks of 00.86.00. No mocks.
 *
 * <p>The contract's default test methods are called directly on a binding of
 * each faulty algorithm, not run under the JUnit {@code EngineTestKit} the
 * acceptance of SL167 named. The proof is the same - every new check fails
 * for exactly its fault, the old ones pass - without a further test
 * dependency.
 */
@DisplayName("SL167 — SignatureAlgorithmContract catches forgery")
class SignatureAlgorithmContractCatchesForgeryTest {

  /** Ed25519 that is right in everything but the cases a subclass overrides. */
  abstract static class DelegatingEd25519 implements SignatureAlgorithm {
    final Ed25519SignatureAlgorithm delegate = new Ed25519SignatureAlgorithm();

    @Override
    public SignatureAlgorithmId id() {
      return delegate.id();
    }

    @Override
    public KeyPair generateKeyPair() {
      return delegate.generateKeyPair();
    }

    @Override
    public byte[] sign(byte[] data, PrivateKey privateKey) {
      return delegate.sign(data, privateKey);
    }

    @Override
    public boolean verify(byte[] data, byte[] signature, PublicKey publicKey) {
      return delegate.verify(data, signature, publicKey);
    }
  }

  /** Accepts 64 zero bytes, the length of an Ed25519 signature. */
  static final class AcceptsZeroSignature extends DelegatingEd25519 {
    @Override
    public boolean verify(byte[] data, byte[] signature, PublicKey publicKey) {
      if (signature.length == 64 && allZero(signature)) {
        return true;
      }
      return super.verify(data, signature, publicKey);
    }

    private static boolean allZero(byte[] bytes) {
      for (byte b : bytes) {
        if (b != 0) {
          return false;
        }
      }
      return true;
    }
  }

  /** Verifies against the first public key it was given, whatever key it gets later. */
  static final class CachesFirstKey extends DelegatingEd25519 {
    private final AtomicReference<PublicKey> first = new AtomicReference<>();

    @Override
    public boolean verify(byte[] data, byte[] signature, PublicKey publicKey) {
      first.compareAndSet(null, publicKey);
      return super.verify(data, signature, first.get());
    }
  }

  /** Accepts an empty signature. */
  static final class AcceptsEmptySignature extends DelegatingEd25519 {
    @Override
    public boolean verify(byte[] data, byte[] signature, PublicKey publicKey) {
      return signature.length == 0 || super.verify(data, signature, publicKey);
    }
  }

  // A fresh algorithm per newAlgorithm() call, as the shipped bindings do.
  private static SignatureAlgorithmContract contractFor(Supplier<SignatureAlgorithm> algorithm) {
    return algorithm::get;
  }

  private static void assertFormerChecksPass(SignatureAlgorithmContract contract) {
    assertDoesNotThrow(contract::idNonNull);
    assertDoesNotThrow(contract::roundTrip);
    assertDoesNotThrow(contract::tamperedFails);
    assertDoesNotThrow(contract::garbageReturnsFalse);
  }

  @Test
  @DisplayName("an algorithm accepting 64 zero bytes passes the former checks and fails the zero-signature check")
  void zeroSignatureIsCaught() {
    SignatureAlgorithmContract contract = contractFor(AcceptsZeroSignature::new);
    assertFormerChecksPass(contract);
    AssertionError failure = assertThrows(AssertionError.class,
        contract::zeroFilledSignatureOfRightLengthFails);
    assertTrue(failure.getMessage().contains("64 zero bytes"), failure.getMessage());
  }

  @Test
  @DisplayName("an algorithm checking against a cached key passes the former checks and fails the foreign-key check")
  void cachedKeyIsCaught() {
    SignatureAlgorithmContract contract = contractFor(CachesFirstKey::new);
    assertFormerChecksPass(contract);
    AssertionError failure = assertThrows(AssertionError.class, contract::foreignKeyFails);
    assertTrue(failure.getMessage().contains("another key pair"), failure.getMessage());
  }

  @Test
  @DisplayName("an algorithm accepting an empty signature passes the former checks and fails the empty-signature check")
  void emptySignatureIsCaught() {
    SignatureAlgorithmContract contract = contractFor(AcceptsEmptySignature::new);
    assertFormerChecksPass(contract);
    AssertionError failure = assertThrows(AssertionError.class, contract::emptySignatureFails);
    assertTrue(failure.getMessage().contains("empty signature"), failure.getMessage());
  }

  @Test
  @DisplayName("each faulty algorithm fails only the check of its own fault")
  void eachFaultFailsOneCheckOnly() {
    SignatureAlgorithmContract zero = contractFor(AcceptsZeroSignature::new);
    assertDoesNotThrow(zero::foreignKeyFails);
    assertDoesNotThrow(zero::emptySignatureFails);
    assertDoesNotThrow(zero::signatureOfOtherDataFails);
    assertDoesNotThrow(zero::wrongKeyTypeIsRefused);

    SignatureAlgorithmContract cached = contractFor(CachesFirstKey::new);
    assertDoesNotThrow(cached::emptySignatureFails);
    assertDoesNotThrow(cached::zeroFilledSignatureOfRightLengthFails);
    assertDoesNotThrow(cached::signatureOfOtherDataFails);
    assertDoesNotThrow(cached::wrongKeyTypeIsRefused);

    SignatureAlgorithmContract empty = contractFor(AcceptsEmptySignature::new);
    assertDoesNotThrow(empty::foreignKeyFails);
    assertDoesNotThrow(empty::zeroFilledSignatureOfRightLengthFails);
    assertDoesNotThrow(empty::signatureOfOtherDataFails);
    assertDoesNotThrow(empty::wrongKeyTypeIsRefused);
  }
}
