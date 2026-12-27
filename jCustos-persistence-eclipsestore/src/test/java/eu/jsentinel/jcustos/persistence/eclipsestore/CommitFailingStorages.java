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

import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.CommitFailingStorageManager;

import java.nio.file.Path;
import java.time.Clock;
import java.util.List;

/**
 * Test support (SL196): opens an {@link EclipseStoreJCustosStorage} over the real manager of a
 * directory whose commits the test can refuse ({@link CommitFailingStorageManager}). Part of the
 * test jar, so that the tests of other modules - such as the REST second factor in
 * {@code jCustos-dx-rest} - can drive the real stores of this module into a failed commit.
 */
public final class CommitFailingStorages {

  private CommitFailingStorages() {
  }

  /**
   * A storage over the real manager of a directory, and the switch that refuses its commits.
   *
   * @param storage the storage; closing it shuts the real manager down and releases the lock
   * @param failing arms the failures of the next commits
   */
  public record Opened(EclipseStoreJCustosStorage storage, CommitFailingStorageManager failing) {
  }

  /**
   * Opens the storage at {@code directory}, which is created owner-only and locked as by
   * {@link EclipseStoreJCustosStorage#openAt(Path)}.
   *
   * @param directory  the storage directory
   * @param maxEntries bound of each request-keyed store
   * @param clock      time source for what a full store considers expired
   * @return the storage and its switch; commits succeed until failures are armed
   */
  public static Opened open(Path directory, int maxEntries, Clock clock) {
    EclipseStoreJCustosStorage.StartedStorage started =
        EclipseStoreJCustosStorage.initStorageManager(directory);
    CommitFailingStorageManager failing = CommitFailingStorageManager.wrap(started.manager());
    return new Opened(new EclipseStoreJCustosStorage(failing.manager(), maxEntries, clock,
        List.of(started.lock())), failing);
  }
}
