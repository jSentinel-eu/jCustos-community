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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyStoreRefusal;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosRoot.SecurityKeyAccountKey;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosRoot.WebAuthnCredentialKey;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * Eclipse-Store-backed {@link WebAuthnCredentialStore} (00.86.00, S7) over
 * {@code Tables.webAuthnCredentials}: one slot per key, so a sign-in that moves the counter
 * writes a constant amount (JS-SEC-125). The keys of each account are found through an index
 * that is rebuilt from the table when the storage is opened and never stored.
 *
 * <p>Every write runs under the storage's write lock and is stored in one transaction before
 * the lock is released: the duplicate check and the insert of {@link #add}, the
 * compare-and-set of {@link #update} and the count and removal of {@link #remove} are each one
 * atomic step, also across a restart. Bounded by the storage's bound of entries per store in
 * total and by {@code maxKeysPerAccount} per account; a full store refuses and displaces
 * nothing (CWE-770).</p>
 */
final class EclipseStoreWebAuthnCredentialStore implements WebAuthnCredentialStore {

  /** Diagnostic namespace of the store-wide capacity code. */
  static final String CAPACITY_NAMESPACE = "persistence/webauthn-credential-store";
  /** Diagnostic namespace of the per-account capacity code. */
  static final String ACCOUNT_CAPACITY_NAMESPACE = "persistence/webauthn-credential-store-account";

  /** Identity under which the index is preserved for a failed write (SL196). */
  private static final Object INDEX_PRESERVATION = new Object();

  private final EclipseStoreJCustosStorage storage;
  private final int maxKeysPerAccount;

  EclipseStoreWebAuthnCredentialStore(EclipseStoreJCustosStorage storage, int maxKeysPerAccount) {
    this.storage = storage;
    this.maxKeysPerAccount = CapacityBound.requirePositiveCapacity(maxKeysPerAccount);
  }

  private StoredTable<WebAuthnCredentialKey, StoredWebAuthnCredential> table() {
    return storage.tables().webAuthnCredentials;
  }

  private Map<SecurityKeyAccountKey, LinkedHashSet<WebAuthnCredentialKey>> byAccount() {
    return storage.root().webAuthnKeysByAccount;
  }

  private static WebAuthnCredentialKey key(String rpId, CredentialId credentialId) {
    return new WebAuthnCredentialKey(requireNonNull(rpId, "rpId must not be null"),
        requireNonNull(credentialId, "credentialId must not be null").toBase64Url());
  }

  private static SecurityKeyAccountKey account(TenantId tenant, SubjectId subject, String rpId) {
    return new SecurityKeyAccountKey(requireNonNull(tenant, "tenant must not be null").value(),
        requireNonNull(subject, "subject must not be null").value(),
        requireNonNull(rpId, "rpId must not be null"));
  }

  private static SecurityKeyAccountKey accountOf(StoredWebAuthnCredential stored) {
    return new SecurityKeyAccountKey(stored.tenant(), stored.subject(), stored.rpId());
  }

  /**
   * Rebuilds the per-account index from the table, in registration order. The caller holds the
   * write lock or is the opening constructor.
   *
   * @param root the root whose index is rebuilt
   */
  static void rebuildIndex(EclipseStoreJCustosRoot root) {
    StoredTable<WebAuthnCredentialKey, StoredWebAuthnCredential> table =
        root.tables.webAuthnCredentials;
    Map<SecurityKeyAccountKey, LinkedHashSet<WebAuthnCredentialKey>> index =
        new HashMap<>();
    for (WebAuthnCredentialKey key : table.keys()) {
      index.computeIfAbsent(accountOf(table.get(key)), k -> new LinkedHashSet<>()).add(key);
    }
    root.webAuthnKeysByAccount = index;
  }

  /**
   * SL196: should the running write operation fail, the index is rebuilt from the restored
   * table. Called before the table changes, so that the rebuild runs after its restoration.
   */
  private void preserveIndex() {
    EclipseStoreJCustosRoot root = storage.root();
    storage.preserve(INDEX_PRESERVATION, () -> () -> rebuildIndex(root));
  }

  @Override
  public Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> add(
      WebAuthnCredentialRecord record) {
    return add(record, false, 0L);
  }

  @Override
  public long removalEpoch() {
    return storage.read(storage::webAuthnRemovalEpoch);
  }

  @Override
  public Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> addIfNotRemovedSince(
      WebAuthnCredentialRecord record, long removalEpoch) {
    return add(record, true, removalEpoch);
  }

  private Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> add(
      WebAuthnCredentialRecord record, boolean conditional, long expectedEpoch) {
    requireNonNull(record, "record must not be null");
    if (record.status() != KeyStatus.ACTIVE || record.version() != 0) {
      throw new IllegalArgumentException("a new key is ACTIVE with version 0");
    }
    WebAuthnCredentialKey key = key(record.rpId(), record.credentialId());
    SecurityKeyAccountKey account = account(record.tenant(), record.subject(), record.rpId());
    StoredWebAuthnCredential stored = StoredWebAuthnCredential.of(record);
    return storage.write(() -> {
      // SC048: the epoch check and the insert under the same write lock as removeAllFor
      if (conditional && storage.webAuthnRemovalEpoch() != expectedEpoch) {
        return Result.failure(new SecurityKeyStoreRefusal.Stale());
      }
      preserveIndex(); // SL196: rebuilt after a failed write was taken back
      if (table().containsKey(key)) {
        return Result.failure(new SecurityKeyStoreRefusal.Duplicate());
      }
      LinkedHashSet<WebAuthnCredentialKey> keys = byAccount().get(account);
      if (keys != null && keys.size() >= maxKeysPerAccount) {
        return Result.failure(new SecurityKeyStoreRefusal.CapacityExceeded(
            CapacityBound.capacityExceededCode(ACCOUNT_CAPACITY_NAMESPACE),
            SecurityKeyStoreRefusal.CapacityExceeded.Scope.ACCOUNT));
      }
      if (table().size() >= storage.maxEntries()) {
        return Result.failure(new SecurityKeyStoreRefusal.CapacityExceeded(
            CapacityBound.capacityExceededCode(CAPACITY_NAMESPACE),
            SecurityKeyStoreRefusal.CapacityExceeded.Scope.STORE));
      }
      table().put(key, stored);
      byAccount().computeIfAbsent(account, k -> new LinkedHashSet<>()).add(key);
      return Result.success(record);
    });
  }

  @Override
  public Optional<WebAuthnCredentialRecord> find(TenantId tenant, String rpId,
                                                 CredentialId credentialId) {
    requireNonNull(tenant, "tenant must not be null");
    WebAuthnCredentialKey key = key(rpId, credentialId);
    return storage.read(() -> {
      StoredWebAuthnCredential stored = table().get(key);
      return stored != null && stored.tenant().equals(tenant.value())
          ? Optional.of(stored.toRecord())
          : Optional.empty();
    });
  }

  @Override
  public List<WebAuthnCredentialRecord> listFor(TenantId tenant, SubjectId subject, String rpId) {
    SecurityKeyAccountKey account = account(tenant, subject, rpId);
    return storage.read(() -> {
      LinkedHashSet<WebAuthnCredentialKey> keys = byAccount().get(account);
      if (keys == null) {
        return List.of();
      }
      List<WebAuthnCredentialRecord> result = new ArrayList<>(keys.size());
      for (WebAuthnCredentialKey key : keys) {
        result.add(table().get(key).toRecord());
      }
      return List.copyOf(result);
    });
  }

  @Override
  public Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> update(
      WebAuthnCredentialRecord expected, WebAuthnCredentialRecord updated) {
    WebAuthnCredentialRecord.requireSuccessor(expected, updated);
    WebAuthnCredentialKey key = key(expected.rpId(), expected.credentialId());
    StoredWebAuthnCredential successor = StoredWebAuthnCredential.of(updated);
    return storage.write(() -> {
      preserveIndex(); // SL196: rebuilt after a failed write was taken back
      StoredWebAuthnCredential stored = table().get(key);
      if (stored == null) {
        return Result.failure(new SecurityKeyStoreRefusal.NotFound());
      }
      WebAuthnCredentialRecord current = stored.toRecord();
      if (!current.sameIdentity(expected)) {
        return Result.failure(new SecurityKeyStoreRefusal.NotFound());
      }
      if (current.version() != expected.version()) {
        return Result.failure(new SecurityKeyStoreRefusal.Stale());
      }
      table().put(key, successor);
      return Result.success(updated);
    });
  }

  @Override
  public Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> remove(
      TenantId tenant, SubjectId subject, String rpId, CredentialId credentialId, int keepActive) {
    requireNonNull(credentialId, "credentialId must not be null");
    if (keepActive < 0) {
      throw new IllegalArgumentException("keepActive must be >= 0");
    }
    SecurityKeyAccountKey account = account(tenant, subject, rpId);
    WebAuthnCredentialKey key = key(rpId, credentialId);
    return storage.writeRestriction(() -> {
      LinkedHashSet<WebAuthnCredentialKey> keys = byAccount().get(account);
      if (keys == null || !keys.contains(key)) {
        return Result.failure(new SecurityKeyStoreRefusal.NotFound());
      }
      StoredWebAuthnCredential stored = table().get(key);
      if (stored.usable() && keepActive > 0) {
        int active = 0;
        for (WebAuthnCredentialKey other : keys) {
          if (table().get(other).usable()) {
            active++;
          }
        }
        if (active - 1 < keepActive) {
          return Result.failure(new SecurityKeyStoreRefusal.BelowMinimum(active, keepActive));
        }
      }
      WebAuthnCredentialRecord removed = stored.toRecord();
      table().remove(key);
      keys.remove(key);
      if (keys.isEmpty()) {
        byAccount().remove(account);
      }
      return Result.success(removed);
    });
  }

  @Override
  public int removeAllFor(TenantId tenant, SubjectId subject, String rpId) {
    SecurityKeyAccountKey account = account(tenant, subject, rpId);
    return storage.writeRestriction(() -> {
      storage.raiseWebAuthnRemovalEpoch(); // SC048: in every case, also without a key
      LinkedHashSet<WebAuthnCredentialKey> keys = byAccount().remove(account);
      if (keys == null) {
        return 0;
      }
      for (WebAuthnCredentialKey key : keys) {
        table().remove(key);
      }
      return keys.size();
    });
  }

  @Override
  public String toString() {
    return "EclipseStoreWebAuthnCredentialStore[size=" + storage.read(() -> table().size())
        + ", maxKeysPerAccount=" + maxKeysPerAccount + "]";
  }
}
