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

import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.persistence.testkit.WebAuthnCredentialStoreContract;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Runs {@link WebAuthnCredentialStoreContract} against {@link EclipseStoreWebAuthnCredentialStore}
 * (S7): the race cases with 32 real threads, the restart case over a real restart - the storage
 * is closed and opened again at the same directory, so the keys are read back from disk and the
 * per-account index is rebuilt from them.
 *
 * <p>Every {@code newStore()} opens a storage of its own in a directory of its own.</p>
 */
class EclipseStoreWebAuthnCredentialStoreContractTest implements WebAuthnCredentialStoreContract {

  @TempDir
  Path tempDir;

  private final List<EclipseStoreJCustosStorage> opened = new ArrayList<>();
  /** store view → the directory and bounds it works on, for {@link #reopen}. */
  private final Map<WebAuthnCredentialStore, Opened> byStore = new IdentityHashMap<>();

  private record Opened(Path directory, int maxEntries, int maxKeysPerAccount,
                        EclipseStoreJCustosStorage storage) {
  }

  @AfterEach
  void closeStorages() {
    opened.forEach(EclipseStoreJCustosStorage::close);
    opened.clear();
    byStore.clear();
  }

  private WebAuthnCredentialStore open(Path directory, int maxEntries, int maxKeysPerAccount) {
    EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(directory, maxEntries);
    opened.add(storage);
    WebAuthnCredentialStore store = storage.webAuthnCredentialStore(maxKeysPerAccount);
    byStore.put(store, new Opened(directory, maxEntries, maxKeysPerAccount, storage));
    return store;
  }

  private WebAuthnCredentialStore openFresh(int maxEntries, int maxKeysPerAccount) {
    return open(tempDir.resolve("storage-" + opened.size()), maxEntries, maxKeysPerAccount);
  }

  @Override
  public WebAuthnCredentialStore newStore() {
    return openFresh(EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE,
        InMemoryWebAuthnCredentialStore.DEFAULT_MAX_KEYS_PER_ACCOUNT);
  }

  @Override
  public Optional<WebAuthnCredentialStore> newBoundedStore(int maxEntries) {
    return Optional.of(openFresh(maxEntries,
        InMemoryWebAuthnCredentialStore.DEFAULT_MAX_KEYS_PER_ACCOUNT));
  }

  @Override
  public Optional<WebAuthnCredentialStore> newAccountBoundedStore(int maxKeysPerAccount) {
    return Optional.of(openFresh(EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE,
        maxKeysPerAccount));
  }

  /** Closes the storage and opens it again at the same directory: a real restart. */
  @Override
  public WebAuthnCredentialStore reopen(WebAuthnCredentialStore store) {
    Opened before = byStore.remove(store);
    if (before == null) {
      throw new IllegalStateException("not a store of this test: " + store);
    }
    before.storage().close();
    return open(before.directory(), before.maxEntries(), before.maxKeysPerAccount());
  }
}
