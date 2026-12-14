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

import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAccessStore;
import eu.jsentinel.jcustos.credential.webauthn.emergency.FileEmergencyAccessStore;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Runs {@link EmergencyAccessStoreContract} against {@link FileEmergencyAccessStore} on the real
 * file system (S12); a restart is a new store instance over the same file, as the host command
 * and the application are.
 */
class FileEmergencyAccessStoreContractTest implements EmergencyAccessStoreContract {

  @TempDir
  Path directory;

  private final AtomicInteger stores = new AtomicInteger();

  private Path freshFile() {
    return directory.resolve("store-" + stores.incrementAndGet())
        .resolve("emergency-access.properties");
  }

  @Override
  public EmergencyAccessStore newStore() {
    return new FileEmergencyAccessStore(freshFile());
  }

  @Override
  public Optional<EmergencyAccessStore> newBoundedStore(int maxCounters) {
    return Optional.of(new FileEmergencyAccessStore(freshFile(), maxCounters));
  }

  @Override
  public EmergencyAccessStore reopen(EmergencyAccessStore store) {
    return new FileEmergencyAccessStore(((FileEmergencyAccessStore) store).file());
  }
}
