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
package eu.jsentinel.jcustos.credential.webauthn.emergency;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Predicate;

/**
 * Test access to the package-private file-system seam of {@link FileEmergencyAccessStore} for
 * the tests of the host command (RF13 of 00.86.00). The store is the real one on the real file
 * system; only the atomic move of a write whose content matches is refused, as a file system
 * without atomic moves would refuse it, or the directory synchronisation after such a move
 * fails, as a device that cannot force the directory would fail it. No mocks.
 */
public final class NonAtomicFileStores {

  private NonAtomicFileStores() {
  }

  /**
   * @param file    the data file, shared with other stores of the test
   * @param refused decides, from the content about to replace the file, whether the file system
   *                refuses the atomic move
   * @return a real file store on {@code file} whose matching writes are refused
   */
  public static FileEmergencyAccessStore refusingAtomicMoves(Path file, Predicate<String> refused) {
    return new FileEmergencyAccessStore(file, FileEmergencyAccessStore.MAX_COUNTERS,
        new FileEmergencyAccessStore.FileSteps() {
          @Override
          public void moveAtomically(Path source, Path target) throws IOException {
            if (refused.test(Files.readString(source, StandardCharsets.UTF_8))) {
              throw new AtomicMoveNotSupportedException(source.toString(), target.toString(),
                  "a file system without atomic moves");
            }
            FileEmergencyAccessStore.FileSteps.SYSTEM.moveAtomically(source, target);
          }

          @Override
          public void syncDirectory(Path directory) throws IOException {
            FileEmergencyAccessStore.FileSteps.SYSTEM.syncDirectory(directory);
          }
        });
  }

  /**
   * @param file   the data file, shared with other stores of the test
   * @param failed decides, from the content that has just replaced the file, whether forcing
   *               the directory afterwards fails
   * @return a real file store on {@code file} whose matching writes replace the file but then
   *     throw, because the directory cannot be forced
   */
  public static FileEmergencyAccessStore failingDirectorySync(Path file, Predicate<String> failed) {
    AtomicBoolean failNext = new AtomicBoolean();
    return new FileEmergencyAccessStore(file, FileEmergencyAccessStore.MAX_COUNTERS,
        new FileEmergencyAccessStore.FileSteps() {
          @Override
          public void moveAtomically(Path source, Path target) throws IOException {
            failNext.set(failed.test(Files.readString(source, StandardCharsets.UTF_8)));
            FileEmergencyAccessStore.FileSteps.SYSTEM.moveAtomically(source, target);
          }

          @Override
          public void syncDirectory(Path directory) throws IOException {
            if (failNext.getAndSet(false)) {
              throw new IOException("the directory cannot be forced to the device");
            }
            FileEmergencyAccessStore.FileSteps.SYSTEM.syncDirectory(directory);
          }
        });
  }
}
