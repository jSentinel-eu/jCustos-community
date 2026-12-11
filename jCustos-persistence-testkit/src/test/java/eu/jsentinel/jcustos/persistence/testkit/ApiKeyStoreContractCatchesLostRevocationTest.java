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

import eu.jsentinel.jcustos.authentication.ApiKeyRecord;
import eu.jsentinel.jcustos.authentication.ApiKeyStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Proves that {@link ApiKeyStoreContract} recognises the stores of SB87: two
 * real, deliberately faulty {@link ApiKeyStore} implementations are run
 * through the SB87 contract tests, which must fail for them.
 *
 * <ul>
 *   <li>{@link WholeRowApiKeyStore} implements {@code markUsed} as a
 *       whole-record read-modify-write without a lock, as a JPA entity update
 *       or an {@code UPDATE} of every column would. It passes the sequential
 *       tests and loses a revocation that arrives between its read and its
 *       write; only the concurrent test catches it.</li>
 *   <li>{@link RebuildingApiKeyStore} rebuilds the record in {@code markUsed}
 *       from a subset of its fields and forgets tenant and revocation; the
 *       sequential tests catch it.</li>
 * </ul>
 */
class ApiKeyStoreContractCatchesLostRevocationTest {

  @Test
  @DisplayName("SB87: a whole-record read-modify-write markUsed fails the concurrent contract test")
  void wholeRowStoreFailsConcurrentTest() {
    ApiKeyStoreContract contract = WholeRowApiKeyStore::new;

    assertDoesNotThrow(contract::markUsedKeepsRevocation,
        "sequentially the stale copy is never stale");
    assertDoesNotThrow(contract::markUsedDoesNotTouchOtherFields);
    AssertionError failure = assertThrows(AssertionError.class,
        contract::revocationSurvivesConcurrentUse);
    assertTrue(failure.getMessage().contains("undid the revocation"), failure.getMessage());
  }

  @Test
  @DisplayName("SB87: a markUsed that rebuilds the record from some fields fails the sequential contract tests")
  void rebuildingStoreFailsSequentialTests() {
    ApiKeyStoreContract contract = RebuildingApiKeyStore::new;

    AssertionError lostRevocation = assertThrows(AssertionError.class,
        contract::markUsedKeepsRevocation);
    assertTrue(lostRevocation.getMessage().contains("must not undo a revocation"),
        lostRevocation.getMessage());
    assertThrows(AssertionError.class, contract::markUsedDoesNotTouchOtherFields);
  }

  /** Map-backed store whose {@code markUsed} the subclasses get wrong. */
  private abstract static class MapApiKeyStore implements ApiKeyStore {

    final Map<String, ApiKeyRecord> keys = new ConcurrentHashMap<>();
    private final List<String> order = new ArrayList<>();

    @Override
    public Optional<ApiKeyRecord> findByHash(String keyHash) {
      return Optional.ofNullable(keys.get(requireNonBlank(keyHash)));
    }

    @Override
    public synchronized void save(ApiKeyRecord record) {
      requireNonNull(record, "record must not be null");
      if (keys.put(record.keyHash(), record) == null) {
        order.add(record.keyHash());
      }
    }

    @Override
    public synchronized List<ApiKeyRecord> listBySubject(TenantId tenant, SubjectId subjectId) {
      requireNonNull(tenant, "tenant must not be null");
      requireNonNull(subjectId, "subjectId must not be null");
      return order.stream()
          .map(keys::get)
          .filter(r -> r != null && r.tenant().equals(tenant) && r.subjectId().equals(subjectId))
          .toList();
    }

    @Override
    public synchronized boolean revoke(String keyHash, Instant at) {
      requireNonBlank(keyHash);
      requireNonNull(at, "at must not be null");
      ApiKeyRecord prev = keys.get(keyHash);
      if (prev == null || prev.isRevoked()) {
        return false;
      }
      keys.put(keyHash, prev.withRevokedAt(at));
      return true;
    }

    @Override
    public synchronized boolean deleteByHash(String keyHash) {
      requireNonBlank(keyHash);
      order.remove(keyHash);
      return keys.remove(keyHash) != null;
    }

    @Override
    public synchronized int purgeExpired(Instant now) {
      requireNonNull(now, "now must not be null");
      List<String> expired = keys.values().stream()
          .filter(r -> r.isExpired(now))
          .map(ApiKeyRecord::keyHash)
          .toList();
      expired.forEach(this::deleteByHash);
      return expired.size();
    }

    static String requireNonBlank(String keyHash) {
      if (keyHash == null || keyHash.isBlank()) {
        throw new IllegalArgumentException("keyHash must not be blank");
      }
      return keyHash;
    }
  }

  /**
   * Reads the record, pauses briefly (the round trip to a database) and
   * writes the copy it read back, without the lock {@code revoke} holds.
   */
  private static final class WholeRowApiKeyStore extends MapApiKeyStore {

    @Override
    public boolean markUsed(String keyHash, Instant at) {
      requireNonBlank(keyHash);
      requireNonNull(at, "at must not be null");
      ApiKeyRecord read = keys.get(keyHash);
      if (read == null) {
        return false;
      }
      try {
        Thread.sleep(1);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
      }
      keys.put(keyHash, read.withLastUsedAt(at));
      return true;
    }
  }

  /** Rebuilds the record from the fields it maps and forgets tenant and revocation. */
  private static final class RebuildingApiKeyStore extends MapApiKeyStore {

    @Override
    public synchronized boolean markUsed(String keyHash, Instant at) {
      requireNonBlank(keyHash);
      requireNonNull(at, "at must not be null");
      ApiKeyRecord prev = keys.get(keyHash);
      if (prev == null) {
        return false;
      }
      keys.put(keyHash, new ApiKeyRecord(prev.keyHash(), null, prev.subjectId(), prev.name(),
          prev.scopes(), prev.createdAt(), prev.expiresAt(), Optional.of(at), Optional.empty()));
      return true;
    }
  }
}
