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

import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.persistence.testkit.AuthenticationAssuranceStoreContract;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Runs {@link AuthenticationAssuranceStoreContract} against
 * {@link EclipseStoreAuthenticationAssuranceStore} (S7): the race cases with 32 real threads,
 * the restart case over a real restart, so the proofs and withheld roles are read back from
 * disk by the digest of the session id.
 *
 * <p>Every {@code newStore()} opens a storage of its own in a directory of its own.</p>
 */
class EclipseStoreAuthenticationAssuranceStoreContractTest
    implements AuthenticationAssuranceStoreContract {

  @TempDir
  Path tempDir;

  private final List<EclipseStoreJCustosStorage> opened = new ArrayList<>();
  /** store view → the directory and bound it works on, for {@link #reopen}. */
  private final Map<AuthenticationAssuranceStore, Opened> byStore = new IdentityHashMap<>();

  private record Opened(Path directory, int maxEntries, Duration maxSessionLifetime,
                        EclipseStoreJCustosStorage storage) {
  }

  @AfterEach
  void closeStorages() {
    opened.forEach(EclipseStoreJCustosStorage::close);
    opened.clear();
    byStore.clear();
  }

  private AuthenticationAssuranceStore open(Path directory, int maxEntries,
                                            Duration maxSessionLifetime) {
    EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(directory, maxEntries);
    opened.add(storage);
    AuthenticationAssuranceStore store = maxSessionLifetime == null
        ? storage.authenticationAssuranceStore()
        : storage.authenticationAssuranceStore(maxSessionLifetime);
    byStore.put(store, new Opened(directory, maxEntries, maxSessionLifetime, storage));
    return store;
  }

  @Override
  public AuthenticationAssuranceStore newStore() {
    return open(tempDir.resolve("storage-" + opened.size()),
        EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE, null);
  }

  @Override
  public Optional<AuthenticationAssuranceStore> newBoundedStore(int maxEntries) {
    return Optional.of(open(tempDir.resolve("storage-" + opened.size()), maxEntries, null));
  }

  /** RF02: the store of {@code authenticationAssuranceStore(Duration)}. */
  @Override
  public Optional<AuthenticationAssuranceStore> newBoundedStore(int maxEntries,
                                                                Duration maxSessionLifetime) {
    return Optional.of(open(tempDir.resolve("storage-" + opened.size()), maxEntries,
        maxSessionLifetime));
  }

  /** Closes the storage and opens it again at the same directory: a real restart. */
  @Override
  public AuthenticationAssuranceStore reopen(AuthenticationAssuranceStore store) {
    Opened before = byStore.remove(store);
    if (before == null) {
      throw new IllegalStateException("not a store of this test: " + store);
    }
    before.storage().close();
    return open(before.directory(), before.maxEntries(), before.maxSessionLifetime());
  }
}
