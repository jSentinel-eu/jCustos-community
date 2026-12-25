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
package eu.jsentinel.jcustos.admin.cli;

import eu.jsentinel.jcustos.admin.emergency.EmergencyTestBackend;

import java.nio.file.Path;
import java.util.Arrays;

/**
 * The child process of {@code PukReaderPtyTest}: registers a test backend in the data directory
 * given as the first argument with {@link TestBackendFactory} and runs the real
 * {@link JCustosAdminCli#main(String[])} with the remaining arguments - the same wiring of
 * {@link PukReader#terminal()} an operator gets.
 */
public final class PtyCommandMain {

  private PtyCommandMain() {
  }

  /**
   * @param args the data directory, then the command line of {@code jcustos-admin}
   */
  public static void main(String[] args) {
    TestBackendFactory.next = new EmergencyTestBackend(Path.of(args[0])).administrator("root");
    JCustosAdminCli.main(Arrays.copyOfRange(args, 1, args.length));
  }
}
