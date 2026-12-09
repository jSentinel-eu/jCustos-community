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
package eu.jsentinel.jcustos.demo.skill.vaadin;

import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.RehashDecision;

import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * SB40: a real {@link PasswordHashingService} with a seam in the key derivation. Every call is
 * delegated; after the next {@code verify} has returned, and before the directory sees the
 * result, an action of an administrator runs on another thread and is waited for. The
 * interleaving of a login with a concurrent deletion or role revocation is thereby
 * deterministic. The action runs on its own thread, as a request of another session would: a
 * directory that held its lock across the derivation would block it, and the wait would fail
 * the test instead of hiding the problem.
 *
 * <p>Counts the verifications (one per key derivation of a login) and the new hashes, and keeps
 * the encoded hash the last verification ran against, which is what the directory stores.
 */
public final class InterleavingHashingService implements PasswordHashingService {

  private final PasswordHashingService delegate;
  private final AtomicReference<Runnable> duringNextVerification = new AtomicReference<>();
  private final AtomicInteger verifications = new AtomicInteger();
  private final AtomicInteger hashes = new AtomicInteger();
  private final AtomicReference<String> lastVerifiedHash = new AtomicReference<>();

  public InterleavingHashingService(PasswordHashingService delegate) {
    this.delegate = Objects.requireNonNull(delegate, "delegate");
  }

  /** Runs {@code action} on another thread right after the next verification. */
  public void duringNextVerification(Runnable action) {
    duringNextVerification.set(Objects.requireNonNull(action, "action"));
  }

  /** @return the number of key derivations that verified a password */
  public int verifications() {
    return verifications.get();
  }

  /** @return the number of new hashes computed */
  public int hashes() {
    return hashes.get();
  }

  /** @return the encoded hash the last verification ran against */
  public String lastVerifiedHash() {
    return lastVerifiedHash.get();
  }

  @Override
  public PasswordHashResult hash(char[] password) {
    hashes.incrementAndGet();
    return delegate.hash(password);
  }

  @Override
  public CredentialVerificationResult verify(char[] password, String encodedHash) {
    CredentialVerificationResult result = delegate.verify(password, encodedHash);
    verifications.incrementAndGet();
    lastVerifiedHash.set(encodedHash);
    interleave();
    return result;
  }

  @Override
  public RehashDecision needsRehash(String encodedHash) {
    return delegate.needsRehash(encodedHash);
  }

  @Override
  public CredentialVerificationResult verifyAgainstNothing(char[] password) {
    CredentialVerificationResult result = delegate.verifyAgainstNothing(password);
    verifications.incrementAndGet();
    interleave();
    return result;
  }

  private void interleave() {
    Runnable action = duringNextVerification.getAndSet(null);
    if (action == null) {
      return;
    }
    try {
      CompletableFuture.runAsync(action).get(30, TimeUnit.SECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
      throw new AssertionError("interrupted while the administrator acted", interrupted);
    } catch (ExecutionException failed) {
      throw new AssertionError("the administrator's action failed", failed.getCause());
    } catch (TimeoutException blocked) {
      throw new AssertionError("the administrator's action was blocked during the key "
          + "derivation - does the directory hold its lock across it?", blocked);
    }
  }
}
