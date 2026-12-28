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

import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosRoot.TotpAccountKey;
import eu.jsentinel.jcustos.persistence.testkit.TotpCredentialStoreContract;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Runs {@link TotpCredentialStoreContract} against {@link EclipseStoreTotpCredentialStore} (T2):
 * the race cases with 32 real threads, the restart cases over a real restart - the storage is
 * closed and opened again at the same directory, so the credentials, their sealed secrets and
 * their last accepted steps are read back from disk.
 *
 * <p>Every {@code newStore()} opens a storage of its own in a directory of its own.</p>
 */
class EclipseStoreTotpCredentialStoreContractTest implements TotpCredentialStoreContract {

  @TempDir
  Path tempDir;

  private final List<EclipseStoreJCustosStorage> opened = new ArrayList<>();
  /** store view → the directory and bound it works on, for {@link #reopen}. */
  private final Map<TotpCredentialStore, Opened> byStore = new IdentityHashMap<>();

  private record Opened(Path directory, int maxEntries, EclipseStoreJCustosStorage storage) {
  }

  @AfterEach
  void closeStorages() {
    opened.forEach(EclipseStoreJCustosStorage::close);
    opened.clear();
    byStore.clear();
  }

  private TotpCredentialStore open(Path directory, int maxEntries) {
    EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(directory, maxEntries);
    opened.add(storage);
    TotpCredentialStore store = storage.totpCredentialStore();
    byStore.put(store, new Opened(directory, maxEntries, storage));
    return store;
  }

  @Override
  public TotpCredentialStore newStore() {
    return open(tempDir.resolve("storage-" + opened.size()),
        EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE);
  }

  @Override
  public Optional<TotpCredentialStore> newBoundedStore(int maxEntries) {
    return Optional.of(open(tempDir.resolve("storage-" + opened.size()), maxEntries));
  }

  /**
   * Places the stored value of {@code from} under the slot of {@code to} through the storage's
   * tables, as someone with write access to the storage directory could (SC056).
   */
  @Override
  public boolean plantForeignValue(TotpCredentialStore store, TenantId tenant, SubjectId from,
                                   SubjectId to) {
    EclipseStoreJCustosStorage storage = byStore.get(store).storage();
    storage.update(() -> {
      StoredTable<TotpAccountKey, StoredTotpCredential> table = storage.tables().totpCredentials;
      table.put(new TotpAccountKey(tenant.value(), to.value()),
          table.get(new TotpAccountKey(tenant.value(), from.value())));
    });
    return true;
  }

  /** Closes the storage and opens it again at the same directory: a real restart. */
  @Override
  public TotpCredentialStore reopen(TotpCredentialStore store) {
    Opened before = byStore.remove(store);
    if (before == null) {
      throw new IllegalStateException("not a store of this test: " + store);
    }
    before.storage().close();
    return open(before.directory(), before.maxEntries());
  }
}
