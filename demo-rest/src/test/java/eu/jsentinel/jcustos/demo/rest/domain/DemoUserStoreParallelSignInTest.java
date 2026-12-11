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
package eu.jsentinel.jcustos.demo.rest.domain;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.RehashDecision;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Arrays;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB74 (CWE-400, CWE-770): with a handler executor, sign-ins run in parallel, and the store no
 * longer runs its key derivation under its monitor. Until 00.84.30 {@link DemoUserStore#authenticate}
 * was {@code synchronized} over the whole derivation, so every sign-in waited for the one
 * before it. The derivation here is the real PBKDF2 pipeline behind a hand-written delegate
 * that holds one password's verification until the test releases it - the shape of a slow
 * derivation.
 */
@DisplayName("DemoUserStore — sign-ins do not wait for each other's key derivation (SB74)")
class DemoUserStoreParallelSignInTest {

  private static final String HELD = "held-in-the-derivation";

  @BeforeEach
  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a wrong password held in its derivation does not delay the right one; both verdicts are right")
  void derivationsRunInParallel() throws Exception {
    HoldsOne hashing = new HoldsOne(HELD, PasswordHashingServices.defaults());
    DemoUserStore store = new DemoUserStore(hashing);
    store.create("parallel-user", "correct horse", "Parallel User", DemoRole.ROLE_VIEWER);

    CompletableFuture<Optional<DemoUser>> wrong = CompletableFuture.supplyAsync(
        () -> store.authenticate("parallel-user", HELD));
    assertTrue(hashing.entered.await(5, TimeUnit.SECONDS), "the wrong password is in its KDF");
    try {
      Optional<DemoUser> right = CompletableFuture.supplyAsync(
              () -> store.authenticate("parallel-user", "correct horse"))
          .get(5, TimeUnit.SECONDS);
      assertTrue(right.isPresent(), "the right password signs in while the other one is held");
      assertNotEquals(hashing.heldOn, hashing.lastOtherThread,
          "the two derivations ran on different threads");
    } finally {
      hashing.release.countDown();
    }
    assertTrue(wrong.get(5, TimeUnit.SECONDS).isEmpty(), "the wrong password is refused");
  }

  @Test
  @DisplayName("the hash replaced while the password was checked: no verdict, no sign-in")
  void replacedHashIsNoVerdict() throws Exception {
    HoldsOne hashing = new HoldsOne("correct horse", PasswordHashingServices.defaults());
    DemoUserStore store = new DemoUserStore(hashing);
    store.create("changing-user", "correct horse", "Changing User", DemoRole.ROLE_VIEWER);
    String before = store.storedPasswordHash("changing-user").orElseThrow();

    CompletableFuture<Optional<DemoUser>> signIn = CompletableFuture.supplyAsync(
        () -> store.authenticate("changing-user", "correct horse"));
    assertTrue(hashing.entered.await(5, TimeUnit.SECONDS));
    String replaced = PasswordHashingServices.defaults().hash("another password".toCharArray())
        .encodedHash();
    store.updateHashIfCurrent("changing-user", before, replaced, Instant.now());
    hashing.release.countDown();

    ExecutionException outcome = assertThrows(ExecutionException.class,
        () -> signIn.get(5, TimeUnit.SECONDS));
    assertInstanceOf(CredentialVerificationUnavailableException.class, outcome.getCause(),
        "the old password verified against a replaced hash is no verdict");
    assertEquals(replaced, store.storedPasswordHash("changing-user").orElseThrow(),
        "the new hash stays");
  }

  /** The real pipeline, except that the verification of {@code held} waits for a release. */
  private static final class HoldsOne implements PasswordHashingService {
    private final char[] held;
    private final PasswordHashingService delegate;
    final CountDownLatch entered = new CountDownLatch(1);
    final CountDownLatch release = new CountDownLatch(1);
    volatile Thread heldOn;
    volatile Thread lastOtherThread;

    HoldsOne(String held, PasswordHashingService delegate) {
      this.held = held.toCharArray();
      this.delegate = delegate;
    }

    private void holdOn(char[] password) {
      if (!Arrays.equals(held, password)) {
        lastOtherThread = Thread.currentThread();
        return;
      }
      heldOn = Thread.currentThread();
      entered.countDown();
      try {
        if (!release.await(10, TimeUnit.SECONDS)) {
          throw new IllegalStateException("never released");
        }
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
        throw new IllegalStateException(interrupted);
      }
    }

    @Override
    public PasswordHashResult hash(char[] password) {
      return delegate.hash(password);
    }

    @Override
    public CredentialVerificationResult verify(char[] password, String encodedHash) {
      holdOn(password);
      return delegate.verify(password, encodedHash);
    }

    @Override
    public RehashDecision needsRehash(String encodedHash) {
      return delegate.needsRehash(encodedHash);
    }

    @Override
    public CredentialVerificationResult verifyAgainstNothing(char[] password) {
      holdOn(password);
      return delegate.verifyAgainstNothing(password);
    }
  }
}
