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

import eu.jsentinel.jcustos.oauth2.api.RefreshTokenFamilyStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Proves that {@link RefreshTokenFamilyStoreContract} recognises the stores of SB90: real,
 * deliberately faulty {@link RefreshTokenFamilyStore} implementations are run through the
 * contract tests, which must fail for them. Before 00.85.00 every one of them passed the
 * whole contract.
 *
 * <ul>
 *   <li>{@link ForgivingStore} (PoC P4 of the security analysis 2026-12-02) keeps current
 *       hash and history durable, deletes a revoked family's row and keeps the revocation
 *       in memory only, and creates a family it does not know on the fly (upsert). After a
 *       restart a family revoked for reuse rotates again.</li>
 *   <li>{@link VolatileFlagStore} keeps the row of a revoked family and marks the
 *       revocation only in memory; after a restart the old current hash is
 *       {@code CURRENT} again.</li>
 *   <li>A binding that overrides neither {@code reopen} nor {@code processScoped()} got
 *       green restart tests that restarted nothing.</li>
 * </ul>
 */
class RefreshTokenFamilyStoreContractCatchesLostRevocationTest {

  @TempDir
  Path directory;

  @Test
  @DisplayName("SB90: a store with an in-memory revocation and an upsert of unknown families fails the new tests")
  void forgivingStoreFails() {
    RefreshTokenFamilyStoreContract contract = new RefreshTokenFamilyStoreContract() {
      @Override
      public RefreshTokenFamilyStore newStore() {
        return new ForgivingStore();
      }

      @Override
      public RefreshTokenFamilyStore reopen(RefreshTokenFamilyStore store) {
        return new ForgivingStore((ForgivingStore) store);
      }
    };

    assertDoesNotThrow(contract::historySurvivesARestart, "the history itself is durable");
    assertDoesNotThrow(contract::rotateThenReplayRevokes, "within one process it revokes");
    assertDoesNotThrow(contract::revokedFamilyHasNoCurrentHash);
    assertFailsWith(contract::revocationSurvivesARestart, "the revocation must be durable");
    assertFailsWith(contract::unknownFamilyIsRefused, "an unknown token is reuse");
  }

  @Test
  @DisplayName("SB90: a store that keeps the row but flags the revocation in memory fails the restart test")
  void volatileFlagStoreFails() {
    RefreshTokenFamilyStoreContract contract = new RefreshTokenFamilyStoreContract() {
      @Override
      public RefreshTokenFamilyStore newStore() {
        return new VolatileFlagStore();
      }

      @Override
      public RefreshTokenFamilyStore reopen(RefreshTokenFamilyStore store) {
        return new VolatileFlagStore((VolatileFlagStore) store);
      }
    };

    assertDoesNotThrow(contract::historySurvivesARestart);
    assertDoesNotThrow(contract::unknownFamilyIsRefused, "it refuses unknown families");
    assertDoesNotThrow(contract::recordIssuedAfterRevocationStartsAfresh);
    assertFailsWith(contract::revocationSurvivesARestart, "a revoked family has no current hash");
  }

  @Test
  @DisplayName("SB90: a binding that declares neither reopen nor processScoped fails every restart test")
  void undeclaredRestartFails() {
    RefreshTokenFamilyStoreContract contract = () -> new FileBackedRefreshTokenFamilyStore(
        directory.resolve("undeclared-" + System.nanoTime() + ".tsv"));

    assertDoesNotThrow(contract::rotateThenReplayRevokes, "only the restart tests are affected");
    for (Executable restartTest : List.<Executable>of(contract::historySurvivesARestart,
        contract::revocationSurvivesARestart, contract::historyBeyondItsReachIsNeverUnknown)) {
      AssertionError failure = assertThrows(AssertionError.class, restartTest);
      assertEquals(StoreRestart.UNDECLARED, failure.getMessage());
    }
  }

  @Test
  @DisplayName("SB90: a binding whose reopen returns null fails with the same message")
  void nullReopenFails() {
    RefreshTokenFamilyStoreContract contract = new RefreshTokenFamilyStoreContract() {
      @Override
      public RefreshTokenFamilyStore newStore() {
        return new ForgivingStore();
      }

      @Override
      public RefreshTokenFamilyStore reopen(RefreshTokenFamilyStore store) {
        return null;
      }
    };

    AssertionError failure = assertThrows(AssertionError.class, contract::revocationSurvivesARestart);
    assertTrue(failure.getMessage().contains(StoreRestart.UNDECLARED), failure.getMessage());
  }

  @Test
  @DisplayName("SB90: a binding that declares its store process-scoped runs the restart tests on the same instance")
  void processScopedBindingPasses() {
    RefreshTokenFamilyStoreContract contract = new RefreshTokenFamilyStoreContract() {
      @Override
      public RefreshTokenFamilyStore newStore() {
        return new FileBackedRefreshTokenFamilyStore(
            directory.resolve("process-scoped-" + System.nanoTime() + ".tsv"));
      }

      @Override
      public boolean processScoped() {
        return true;
      }
    };

    assertDoesNotThrow(contract::historySurvivesARestart);
    assertDoesNotThrow(contract::revocationSurvivesARestart);
    assertDoesNotThrow(contract::historyBeyondItsReachIsNeverUnknown);
  }

  private static void assertFailsWith(Executable contractTest, String expectedMessagePart) {
    AssertionError failure = assertThrows(AssertionError.class, contractTest);
    assertTrue(failure.getMessage().contains(expectedMessagePart), failure.getMessage());
  }

  /**
   * PoC P4: the issued hashes are "durable" (the copy constructor is the restart), the
   * revoked ids are not, a revocation deletes the row, and an unknown family is created.
   */
  private static final class ForgivingStore implements RefreshTokenFamilyStore {
    private final Map<String, Deque<String>> issued = new HashMap<>();
    private final Set<String> revoked = new HashSet<>();

    ForgivingStore() {
    }

    ForgivingStore(ForgivingStore before) {
      synchronized (before) {
        before.issued.forEach((family, hashes) -> issued.put(family, new ArrayDeque<>(hashes)));
      }
    }

    @Override
    public synchronized void recordIssued(String familyId, String tokenHash) {
      Objects.requireNonNull(tokenHash, "tokenHash");
      revoked.remove(Objects.requireNonNull(familyId, "familyId"));
      issued.put(familyId, new ArrayDeque<>(List.of(tokenHash)));
    }

    @Override
    public synchronized RotationResult consumeAndRotate(String familyId, String presentedHash,
                                                        String newHash) {
      Objects.requireNonNull(newHash, "newHash");
      if (detectReuse(familyId, presentedHash) == RotationResult.REUSE_DETECTED) {
        return RotationResult.REUSE_DETECTED;
      }
      Deque<String> hashes = issued.computeIfAbsent(familyId, unknown -> new ArrayDeque<>());
      if (!newHash.equals(hashes.peekLast())) {
        hashes.addLast(newHash);
        while (hashes.size() > ISSUED_HASH_HISTORY) {
          hashes.removeFirst();
        }
      }
      return RotationResult.ROTATED;
    }

    @Override
    public synchronized RotationResult detectReuse(String familyId, String presentedHash) {
      Objects.requireNonNull(presentedHash, "presentedHash");
      if (revoked.contains(Objects.requireNonNull(familyId, "familyId"))) {
        return RotationResult.REUSE_DETECTED;
      }
      Deque<String> hashes = issued.get(familyId);
      if (hashes == null || hashes.peekLast().equals(presentedHash)) {
        return RotationResult.ROTATED; // no row: nothing speaks against the token
      }
      revokeFamily(familyId);
      return RotationResult.REUSE_DETECTED;
    }

    @Override
    public synchronized void revokeFamily(String familyId) {
      issued.remove(Objects.requireNonNull(familyId, "familyId"));
      revoked.add(familyId);
    }

    @Override
    public synchronized PresentedHash classify(String familyId, String presentedHash) {
      Objects.requireNonNull(familyId, "familyId");
      Objects.requireNonNull(presentedHash, "presentedHash");
      Deque<String> hashes = issued.get(familyId);
      if (hashes == null) {
        return PresentedHash.UNKNOWN;
      }
      if (hashes.peekLast().equals(presentedHash)) {
        return PresentedHash.CURRENT;
      }
      return hashes.contains(presentedHash) ? PresentedHash.PREVIOUSLY_ISSUED : PresentedHash.UNKNOWN;
    }
  }

  /**
   * Keeps every row durable (the copy constructor is the restart) and refuses unknown
   * families, but holds the revocation only as an in-memory flag.
   */
  private static final class VolatileFlagStore implements RefreshTokenFamilyStore {
    private final Map<String, Deque<String>> issued = new HashMap<>();
    private final Set<String> revoked = new HashSet<>();

    VolatileFlagStore() {
    }

    VolatileFlagStore(VolatileFlagStore before) {
      synchronized (before) {
        before.issued.forEach((family, hashes) -> issued.put(family, new ArrayDeque<>(hashes)));
      }
    }

    @Override
    public synchronized void recordIssued(String familyId, String tokenHash) {
      Objects.requireNonNull(tokenHash, "tokenHash");
      revoked.remove(Objects.requireNonNull(familyId, "familyId"));
      issued.put(familyId, new ArrayDeque<>(List.of(tokenHash)));
    }

    @Override
    public synchronized RotationResult consumeAndRotate(String familyId, String presentedHash,
                                                        String newHash) {
      Objects.requireNonNull(newHash, "newHash");
      if (detectReuse(familyId, presentedHash) == RotationResult.REUSE_DETECTED) {
        return RotationResult.REUSE_DETECTED;
      }
      Deque<String> hashes = issued.get(familyId);
      if (!newHash.equals(hashes.peekLast())) {
        hashes.addLast(newHash);
        while (hashes.size() > ISSUED_HASH_HISTORY) {
          hashes.removeFirst();
        }
      }
      return RotationResult.ROTATED;
    }

    @Override
    public synchronized RotationResult detectReuse(String familyId, String presentedHash) {
      Objects.requireNonNull(presentedHash, "presentedHash");
      Deque<String> hashes = issued.get(Objects.requireNonNull(familyId, "familyId"));
      if (hashes != null && !revoked.contains(familyId) && hashes.peekLast().equals(presentedHash)) {
        return RotationResult.ROTATED;
      }
      revokeFamily(familyId);
      return RotationResult.REUSE_DETECTED;
    }

    @Override
    public synchronized void revokeFamily(String familyId) {
      revoked.add(Objects.requireNonNull(familyId, "familyId"));
    }

    @Override
    public synchronized PresentedHash classify(String familyId, String presentedHash) {
      Objects.requireNonNull(familyId, "familyId");
      Objects.requireNonNull(presentedHash, "presentedHash");
      Deque<String> hashes = issued.get(familyId);
      if (hashes == null || revoked.contains(familyId)) {
        return PresentedHash.UNKNOWN;
      }
      if (hashes.peekLast().equals(presentedHash)) {
        return PresentedHash.CURRENT;
      }
      return hashes.contains(presentedHash) ? PresentedHash.PREVIOUSLY_ISSUED : PresentedHash.UNKNOWN;
    }
  }
}
