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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

/**
 * Boilerplate for every contract test that runs an Eclipse-Store-
 * backed adapter: a fresh {@code @TempDir} per test method, a
 * matching {@link EclipseStoreJCustosStorage} started in
 * {@code @BeforeEach}, and a clean shutdown in {@code @AfterEach}.
 * <p>
 * Concrete contract tests extend this class <strong>and</strong>
 * implement the corresponding {@code …Contract} interface from
 * {@code security-persistence-testkit}; the contract's
 * {@code newStore()} factory delegates into {@link #storage}. The
 * {@code newBoundedStore(int)} hooks (SB89) open a storage of their own through
 * {@link #boundedStorage(int)}. The restart hooks {@code reopen(store)} (SB90, SL199) close
 * {@link #storage} and open it again at the same directory through {@link #restart(Function)},
 * so the store after the restart reads what the one before it wrote back from disk.
 */
abstract class EclipseStoreContractTestBase {

  @TempDir
  Path tempDir;

  protected EclipseStoreJCustosStorage storage;

  /** Storages opened with a small bound for the capacity tests; closed after each test. */
  private final List<EclipseStoreJCustosStorage> bounded = new ArrayList<>();

  @BeforeEach
  void startStorage() {
    storage = EclipseStoreJCustosStorage.openAt(tempDir);
  }

  @AfterEach
  void closeStorage() {
    bounded.forEach(EclipseStoreJCustosStorage::close);
    bounded.clear();
    if (storage != null) {
      storage.close();
    }
  }

  /**
   * A storage of its own, in a directory of its own, whose request-keyed stores hold at most
   * {@code maxEntries} entries each.
   *
   * @param maxEntries the bound
   * @return the started storage; closed after the test
   */
  protected EclipseStoreJCustosStorage boundedStorage(int maxEntries) {
    EclipseStoreJCustosStorage small = EclipseStoreJCustosStorage.openAt(
        tempDir.resolve("bounded-" + bounded.size()), maxEntries);
    bounded.add(small);
    return small;
  }

  /**
   * Closes {@link #storage} and opens it again at the same directory: a real restart.
   *
   * @param view the store of the reopened storage the test reads from
   * @param <S>  the store type
   * @return the store of the reopened storage
   */
  protected <S> S restart(Function<EclipseStoreJCustosStorage, S> view) {
    storage.close();
    storage = EclipseStoreJCustosStorage.openAt(tempDir);
    return view.apply(storage);
  }
}
