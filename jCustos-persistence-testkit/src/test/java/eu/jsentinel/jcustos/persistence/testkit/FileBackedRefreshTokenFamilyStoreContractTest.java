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
import eu.jsentinel.jcustos.oauth2.api.RefreshTokenFamilyStore.RotationResult;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Runs {@link RefreshTokenFamilyStoreContract} against a durable store with a real
 * {@link #reopen}: the old instance is closed and a new one reads the same file (SB90).
 * This binding is what makes the restart tests of the contract restart something in
 * this repository.
 */
class FileBackedRefreshTokenFamilyStoreContractTest implements RefreshTokenFamilyStoreContract {

  @TempDir
  Path directory;

  private final AtomicInteger stores = new AtomicInteger();

  @Override
  public RefreshTokenFamilyStore newStore() {
    return new FileBackedRefreshTokenFamilyStore(
        directory.resolve("families-" + stores.incrementAndGet() + ".tsv"));
  }

  @Override
  public RefreshTokenFamilyStore reopen(RefreshTokenFamilyStore store) {
    FileBackedRefreshTokenFamilyStore before = (FileBackedRefreshTokenFamilyStore) store;
    before.close();
    return new FileBackedRefreshTokenFamilyStore(before.file());
  }

  @Test
  @DisplayName("reopen is a real restart: a new instance over the file, the old one is closed")
  void reopenIsARealRestart() {
    RefreshTokenFamilyStore before = newStore();
    before.recordIssued(FAMILY, hash("t0"));
    RefreshTokenFamilyStore after = reopen(before);
    assertNotSame(before, after);
    assertThrows(IllegalStateException.class, () -> before.detectReuse(FAMILY, hash("t0")));
    assertEquals(RotationResult.ROTATED, after.consumeAndRotate(FAMILY, hash("t0"), hash("t1")));
  }
}
