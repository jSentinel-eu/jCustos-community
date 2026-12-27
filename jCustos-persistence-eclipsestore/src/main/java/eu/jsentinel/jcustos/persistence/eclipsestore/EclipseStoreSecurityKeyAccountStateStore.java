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
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyStoreRefusal;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosRoot.SecurityKeyAccountKey;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosRoot.UserHandleKey;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * Eclipse-Store-backed {@link SecurityKeyAccountStateStore} (00.86.00, S7) over
 * {@code Tables.securityKeyAccountStates}: one slot per account and RP ID. The user handles are
 * found through an index that is rebuilt from the table when the storage is opened and never
 * stored.
 *
 * <p>Every write runs under the storage's write lock and is stored in one transaction before
 * the lock is released: the check-and-insert of {@link #createIfAbsent} - so an account never
 * gets two user handles and a user handle never names two accounts - and the compare-and-set of
 * {@link #update} are atomic, also across a restart. Bounded by the storage's bound of entries
 * per store; a full store refuses a new account and displaces nothing (CWE-770).</p>
 */
final class EclipseStoreSecurityKeyAccountStateStore implements SecurityKeyAccountStateStore {

  /** Diagnostic namespace of the capacity code. */
  static final String CAPACITY_NAMESPACE = "persistence/security-key-account-state-store";

  /** Identity under which the index is preserved for a failed write (SL196). */
  private static final Object INDEX_PRESERVATION = new Object();

  private final EclipseStoreJCustosStorage storage;

  EclipseStoreSecurityKeyAccountStateStore(EclipseStoreJCustosStorage storage) {
    this.storage = storage;
  }

  private StoredTable<SecurityKeyAccountKey, StoredSecurityKeyAccountState> table() {
    return storage.tables().securityKeyAccountStates;
  }

  private Map<UserHandleKey, SecurityKeyAccountKey> byHandle() {
    return storage.root().securityKeyAccountsByHandle;
  }

  private static SecurityKeyAccountKey account(TenantId tenant, SubjectId subject, String rpId) {
    return new SecurityKeyAccountKey(requireNonNull(tenant, "tenant must not be null").value(),
        requireNonNull(subject, "subject must not be null").value(),
        requireNonNull(rpId, "rpId must not be null"));
  }

  private static UserHandleKey handle(String rpId, UserHandle userHandle) {
    return new UserHandleKey(requireNonNull(rpId, "rpId must not be null"),
        requireNonNull(userHandle, "userHandle must not be null").toBase64Url());
  }

  /**
   * Rebuilds the user-handle index from the table. The caller holds the write lock or is the
   * opening constructor. Only the RP ID and the user handle of each entry are read, so the
   * index does not depend on the rest of the entry; a damaged entry fails when it is read.
   *
   * @param root the root whose index is rebuilt
   */
  static void rebuildIndex(EclipseStoreJCustosRoot root) {
    StoredTable<SecurityKeyAccountKey, StoredSecurityKeyAccountState> table =
        root.tables.securityKeyAccountStates;
    Map<UserHandleKey, SecurityKeyAccountKey> index = new HashMap<>();
    for (SecurityKeyAccountKey key : table.keys()) {
      StoredSecurityKeyAccountState stored = table.get(key);
      index.put(handle(stored.rpId(), new UserHandle(stored.userHandle())), key);
    }
    root.securityKeyAccountsByHandle = index;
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
  public Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> createIfAbsent(
      SecurityKeyAccountState initial) {
    requireNonNull(initial, "initial must not be null");
    if (initial.version() != 0) {
      throw new IllegalArgumentException("a new state has version 0");
    }
    SecurityKeyAccountKey account = account(initial.tenant(), initial.subject(), initial.rpId());
    UserHandleKey handle = handle(initial.rpId(), initial.userHandle());
    StoredSecurityKeyAccountState stored = StoredSecurityKeyAccountState.of(initial);
    return storage.write(() -> {
      preserveIndex(); // SL196: rebuilt after a failed write was taken back
      StoredSecurityKeyAccountState existing = table().get(account);
      if (existing != null) {
        return Result.success(existing.toState());
      }
      if (byHandle().containsKey(handle)) {
        return Result.failure(new SecurityKeyStoreRefusal.Duplicate());
      }
      if (table().size() >= storage.maxEntries()) {
        return Result.failure(new SecurityKeyStoreRefusal.CapacityExceeded(
            CapacityBound.capacityExceededCode(CAPACITY_NAMESPACE),
            SecurityKeyStoreRefusal.CapacityExceeded.Scope.STORE));
      }
      table().put(account, stored);
      byHandle().put(handle, account);
      return Result.success(initial);
    });
  }

  @Override
  public Optional<SecurityKeyAccountState> find(TenantId tenant, SubjectId subject, String rpId) {
    SecurityKeyAccountKey account = account(tenant, subject, rpId);
    return storage.read(() -> Optional.ofNullable(table().get(account))
        .map(StoredSecurityKeyAccountState::toState));
  }

  @Override
  public Optional<SecurityKeyAccountState> findByUserHandle(TenantId tenant, String rpId,
                                                            UserHandle userHandle) {
    requireNonNull(tenant, "tenant must not be null");
    UserHandleKey handle = handle(rpId, userHandle);
    return storage.read(() -> {
      SecurityKeyAccountKey account = byHandle().get(handle);
      if (account == null || !account.tenant().equals(tenant.value())) {
        return Optional.empty();
      }
      return Optional.ofNullable(table().get(account)).map(StoredSecurityKeyAccountState::toState);
    });
  }

  @Override
  public Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> update(
      SecurityKeyAccountState expected, SecurityKeyAccountState updated) {
    SecurityKeyAccountState.requireSuccessor(expected, updated);
    SecurityKeyAccountKey account =
        account(expected.tenant(), expected.subject(), expected.rpId());
    StoredSecurityKeyAccountState successor = StoredSecurityKeyAccountState.of(updated);
    return storage.write(() -> {
      preserveIndex(); // SL196: rebuilt after a failed write was taken back
      StoredSecurityKeyAccountState stored = table().get(account);
      if (stored == null) {
        return Result.failure(new SecurityKeyStoreRefusal.NotFound());
      }
      SecurityKeyAccountState current = stored.toState();
      if (!current.sameAccount(expected)) {
        return Result.failure(new SecurityKeyStoreRefusal.NotFound());
      }
      if (current.version() != expected.version()) {
        return Result.failure(new SecurityKeyStoreRefusal.Stale());
      }
      table().put(account, successor);
      return Result.success(updated);
    });
  }

  @Override
  public boolean remove(TenantId tenant, SubjectId subject, String rpId) {
    SecurityKeyAccountKey account = account(tenant, subject, rpId);
    return storage.writeRestriction(() -> {
      StoredSecurityKeyAccountState removed = table().remove(account);
      if (removed == null) {
        return false;
      }
      SecurityKeyAccountState state = removed.toState();
      byHandle().remove(handle(state.rpId(), state.userHandle()));
      return true;
    });
  }

  @Override
  public String toString() {
    return "EclipseStoreSecurityKeyAccountStateStore[size=" + storage.read(() -> table().size())
        + "]";
  }
}
