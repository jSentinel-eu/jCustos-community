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
package eu.jsentinel.jcustos.persistence.eclipsestore.testsupport;

import eu.jsentinel.jcustos.accountlifecycle.PasswordResetTokenRecord;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage;

import java.nio.file.Path;

/**
 * Opens a security store with the released artefacts of 00.85.00 (ER07-B.3, rollback
 * boundary): run in a child JVM like {@link TokenTablesWriter0850}. Reports whether the
 * release can open a storage that 00.86.00 has opened, and whether the password-reset link of
 * alice is still open there. Synthetic data only.
 *
 * <p>Protocol (lines with {@link ChildJvm#PREFIX}): {@code storage-class <code source>}; then
 * either {@code opened alice-open=<true|false>} or {@code refused <messages of the cause
 * chain>}.</p>
 */
public final class TokenTablesReader0850 {

  private TokenTablesReader0850() {
  }

  /**
   * @param args the storage directory
   */
  public static void main(String[] args) {
    System.out.println(ChildJvm.PREFIX + "storage-class " + EclipseStoreJCustosStorage.class
        .getProtectionDomain().getCodeSource().getLocation());
    String alice = new Sha256TokenHasher().hash("reset-alice".toCharArray());
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(Path.of(args[0]))) {
      // RF08-D3: the store of the release is reached by name; the classes under test lack it
      Object resets = ReleasedApi.call(storage, "passwordResetTokenStore");
      boolean open = ((java.util.Optional<?>) ReleasedApi.call(resets, "findByHash", alice))
          .map(record -> !((PasswordResetTokenRecord) record).isConsumed())
          .orElse(false);
      System.out.println(ChildJvm.PREFIX + "opened alice-open=" + open);
    } catch (RuntimeException refused) {
      StringBuilder messages = new StringBuilder();
      for (Throwable cause = refused; cause != null; cause = cause.getCause()) {
        messages.append(cause.getClass().getSimpleName()).append(": ")
            .append(cause.getMessage()).append(" | ");
      }
      System.out.println(ChildJvm.PREFIX + "refused " + messages.toString().replace('\n', ' '));
    }
  }
}
