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
package eu.jsentinel.jcustos.persistence.testkit;

import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import java.util.function.UnaryOperator;

import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB88 (CWE-362): {@link CredentialStoreContract} catches a store that compares
 * the witness atomically but writes back a whole row it computed from an
 * earlier read. Until 00.84.10 such a store passed every contract test and
 * silently undid a concurrent {@code COMPROMISED}.
 */
class CredentialStoreContractCatchesLostStatusTest {

  @Test
  @DisplayName("SB88: a row-image store passes the sequential and one-winner tests but fails both two-writer races")
  void rowImageStoreFailsTheTwoWriterRaces() {
    CredentialStoreContract contract = RowImageCredentialStore::new;

    // the tests the contract had until 00.84.10 do not see the fault
    Executable[] unchanged = {
        contract::findReturnsTheRow,
        contract::hashCompareAndSwap,
        contract::statusCompareAndSwap,
        contract::hashSwapIsAtomic,
        contract::declaresTheProof,
        contract::componentsArePersisted,
        contract::statusChangesMoveTheMarker,
        contract::newSecretClearsTheMarkerRehashDoesNot,
        contract::statusUpdateComparesTheWholeRecord,
    };
    for (Executable test : unchanged) {
      assertDoesNotThrow(test);
    }
    // the compare is atomic, so the one-winner races pass as well
    assertDoesNotThrow(contract::statusSwapIsAtomic);
    assertDoesNotThrow(contract::newSecretSwapIsAtomic);
    assertDoesNotThrow(contract::unchangedStatusSwapIsAtomic);

    AssertionError rehash = assertThrows(AssertionError.class,
        contract::statusAndHashWritesDoNotOverwriteEachOther);
    assertTrue(rehash.getMessage().contains("undid the concurrent status change"),
        rehash.getMessage());
    AssertionError newSecret = assertThrows(AssertionError.class,
        contract::statusAndNewSecretWritesDoNotOverwriteEachOther);
    assertTrue(newSecret.getMessage().contains("undid the concurrent status change"),
        newSecret.getMessage());
  }

  /**
   * A real store in the shape of a hand-written
   * {@code UPDATE credentials SET <all columns> WHERE username = ? AND encoded_hash = ?}:
   * it reads the row, computes the whole next row from that read, and later
   * compares only the witness column and writes the precomputed row under its
   * lock. Two latches let a hash write and a status write overlap in the same
   * way every time - the hash write reads first, the status write lands, the
   * hash write follows - instead of relying on the scheduler. Each wait is
   * bounded, so sequential calls only take a little longer.
   */
  private static final class RowImageCredentialStore implements CredentialStore {

    private static final long OVERLAP_WAIT_MILLIS = 25;

    private final Map<String, CredentialRecord> rows = new HashMap<>();
    private final CountDownLatch hashRead = new CountDownLatch(1);
    private final CountDownLatch statusWritten = new CountDownLatch(1);

    RowImageCredentialStore(CredentialRecord... seed) {
      for (CredentialRecord row : seed) {
        rows.put(row.username(), row);
      }
    }

    private synchronized CredentialRecord select(String username) {
      return rows.get(requireNonNull(username, "username"));
    }

    @Override
    public Optional<CredentialRecord> findByUsername(String username) {
      return Optional.ofNullable(select(username));
    }

    @Override
    public CredentialUpdateResult updateHashIfCurrent(
        String username, String expected, String next, Instant when) {
      return hashWrite(username, expected, image -> image.withHash(next, when));
    }

    @Override
    public CredentialUpdateResult replaceSecretIfCurrent(
        String username, String expected, String next, Instant when) {
      return hashWrite(username, expected, image -> image.withNewSecret(next, when));
    }

    @Override
    public CredentialUpdateResult updateStatusIfCurrent(
        String username, CredentialStatus expected, CredentialStatus next, Instant when) {
      return statusWrite(username, row -> row.status() == expected,
          image -> image.withStatus(next, when));
    }

    @Override
    public CredentialUpdateResult updateStatusIfUnchanged(
        CredentialRecord witness, CredentialStatus next, Instant when) {
      requireNonNull(witness, "witness");
      return statusWrite(witness.username(), witness::equals,
          image -> image.withStatus(next, when));
    }

    @Override
    public boolean recordsSecretRotation() {
      return true;
    }

    private CredentialUpdateResult hashWrite(String username, String expected,
                                             UnaryOperator<CredentialRecord> change) {
      Predicate<CredentialRecord> guard = row -> row.encodedHash().equals(expected);
      CredentialRecord image = select(username);
      if (image == null) {
        return CredentialUpdateResult.NotFound.INSTANCE;
      }
      if (!guard.test(image)) {
        return CredentialUpdateResult.Stale.INSTANCE;
      }
      CredentialRecord next = change.apply(image); // the whole row, from this read
      hashRead.countDown();
      await(statusWritten);
      return writeIfGuarded(username, guard, next);
    }

    private CredentialUpdateResult statusWrite(String username, Predicate<CredentialRecord> guard,
                                               UnaryOperator<CredentialRecord> change) {
      CredentialRecord image = select(username);
      if (image == null) {
        return CredentialUpdateResult.NotFound.INSTANCE;
      }
      if (!guard.test(image)) {
        return CredentialUpdateResult.Stale.INSTANCE;
      }
      CredentialRecord next = change.apply(image);
      await(hashRead);
      CredentialUpdateResult result = writeIfGuarded(username, guard, next);
      statusWritten.countDown();
      return result;
    }

    /** The compare is atomic; the row it writes is the one computed before. */
    private synchronized CredentialUpdateResult writeIfGuarded(
        String username, Predicate<CredentialRecord> guard, CredentialRecord next) {
      CredentialRecord stored = rows.get(username);
      if (stored == null) {
        return CredentialUpdateResult.NotFound.INSTANCE;
      }
      if (!guard.test(stored)) {
        return CredentialUpdateResult.Stale.INSTANCE;
      }
      rows.put(username, next);
      return new CredentialUpdateResult.Updated(next);
    }

    private static void await(CountDownLatch latch) {
      try {
        latch.await(OVERLAP_WAIT_MILLIS, TimeUnit.MILLISECONDS);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
      }
    }
  }
}
