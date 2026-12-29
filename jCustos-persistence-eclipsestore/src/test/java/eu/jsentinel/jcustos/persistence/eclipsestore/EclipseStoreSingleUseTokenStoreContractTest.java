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

import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.persistence.testkit.SingleUseTokenStoreContract;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Runs {@link SingleUseTokenStoreContract} against {@link EclipseStoreSingleUseTokenStore}
 * (ER07-B.3; ER07-B acceptance 2, 3 and 5): every case as written, the race cases with 32 real
 * threads, the restart case over a real restart - the storage is closed and opened again at
 * the same directory, so the records are read back from disk and the working state of the
 * tables (owner index, purge gate) is rebuilt.
 *
 * <p>Every {@code newStore()} opens a storage of its own in a directory of its own, so that
 * the contract's "fresh, empty store" holds also for the cases that ask for several.</p>
 */
class EclipseStoreSingleUseTokenStoreContractTest
    implements SingleUseTokenStoreContract<BasicSingleUseToken> {

  @TempDir
  Path tempDir;

  private final List<EclipseStoreJCustosStorage> opened = new ArrayList<>();
  /** store view → the directory and storage it works on, for {@link #reopen}. */
  private final Map<SingleUseTokenStore<BasicSingleUseToken>, Opened> byStore =
      new IdentityHashMap<>();

  private record Opened(Path directory, int maxEntries, int maxOpenPerOwner,
                        EclipseStoreJCustosStorage storage) {
  }

  @AfterEach
  void closeStorages() {
    opened.forEach(EclipseStoreJCustosStorage::close);
    opened.clear();
    byStore.clear();
  }

  private SingleUseTokenStore<BasicSingleUseToken> open(Path directory, int maxEntries,
                                                        int maxOpenPerOwner) {
    EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(directory, maxEntries);
    opened.add(storage);
    SingleUseTokenStore<BasicSingleUseToken> store =
        storage.singleUseTokenStore(BasicSingleUseToken.class, maxOpenPerOwner);
    byStore.put(store, new Opened(directory, maxEntries, maxOpenPerOwner, storage));
    return store;
  }

  private SingleUseTokenStore<BasicSingleUseToken> openFresh(int maxEntries, int maxOpenPerOwner) {
    return open(tempDir.resolve("storage-" + opened.size()), maxEntries, maxOpenPerOwner);
  }

  @Override
  public SingleUseTokenStore<BasicSingleUseToken> newStore() {
    return openFresh(EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE, Integer.MAX_VALUE);
  }

  @Override
  public BasicSingleUseToken newRecord(TokenPurpose purpose, TokenOwner owner, String lookupKey,
                                       Instant issuedAt, Instant expiresAt) {
    return new BasicSingleUseToken(purpose, owner, lookupKey, new byte[] {1, 2, 3}, issuedAt,
        expiresAt, SingleUseState.OPEN, 0L);
  }

  @Override
  public Optional<SingleUseTokenStore<BasicSingleUseToken>> newBoundedStore(int maxEntries) {
    return Optional.of(openFresh(maxEntries, Integer.MAX_VALUE));
  }

  @Override
  public Optional<SingleUseTokenStore<BasicSingleUseToken>> newOwnerBoundedStore(
      int maxOpenPerOwner) {
    return Optional.of(openFresh(10_000, maxOpenPerOwner));
  }

  /** A view with the package-private constructor and the bound on closed records (SC109). */
  @Override
  public Optional<SingleUseTokenStore<BasicSingleUseToken>> newClosedBoundedStore(
      int maxClosedPerOwner) {
    EclipseStoreJCustosStorage storage =
        EclipseStoreJCustosStorage.openAt(tempDir.resolve("storage-" + opened.size()), 10_000);
    opened.add(storage);
    return Optional.of(new EclipseStoreSingleUseTokenStore<>(storage, BasicSingleUseToken.class,
        Integer.MAX_VALUE, storage.maxEntries(), maxClosedPerOwner));
  }

  /** Closes the storage and opens it again at the same directory: a real restart. */
  @Override
  public SingleUseTokenStore<BasicSingleUseToken> reopen(
      SingleUseTokenStore<BasicSingleUseToken> store) {
    Opened before = byStore.remove(store);
    if (before == null) {
      throw new IllegalStateException("not a store of this test: " + store);
    }
    before.storage().close();
    return open(before.directory(), before.maxEntries(), before.maxOpenPerOwner());
  }
}
