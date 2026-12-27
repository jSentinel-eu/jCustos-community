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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * Names of the two sub-directories a {@code JCustosStoragePair} lays
 * out under a single parent directory: one for the framework storage
 * (Phase-2 stores: audit, sessions, login attempts, etc.) and one for
 * application domain data.
 *
 * <p>The default layout (created via {@link #DEFAULT}) places the
 * framework data under {@code jcustos-store/} and the application
 * data under {@code app-store/}. Consumers who already operate on a
 * V00.70 layout can opt into a legacy layout, e.g.
 * {@code new StorageLayout(".", "users")} to keep the framework data
 * at the parent directory itself and place application data alongside.
 *
 * <p>A half at {@code "."} makes the parent itself a storage directory, and
 * {@link JCustosStorageFactory} checks it as one before anything in it is
 * changed (RF01, SB84): a parent that group or others could write and that
 * already holds a storage, or whose storage files group or others could
 * write through it, is refused instead of being restricted, and a parent
 * that is a symbolic link is refused. Since 00.85.00.
 *
 * <p>The compact constructor rejects {@code null} / blank names, names
 * containing path separators ({@code /}, {@code \}) or NUL bytes, names
 * that lead to another directory than one directly below the parent or the
 * parent itself - {@code ".."} and any other name made of dots only besides
 * {@code "."} (SL203, since 00.87.00) - and the case where the framework and
 * app sub-directories would collide.
 * The collision case is reported via the Konzept §6 code
 * {@code persistence/storage-pair-subdir-collision} embedded in the
 * exception message.
 *
 * @param frameworkSubdir name of the framework-storage sub-directory
 *                        relative to the storage pair's parent
 * @param appSubdir       name of the application-storage sub-directory
 *                        relative to the storage pair's parent
 * @since 00.74.20
 */
@ExperimentalJCustosApi
public record StorageLayout(String frameworkSubdir, String appSubdir) {

  /**
   * Default layout placing framework data under {@code jcustos-store/}
   * and application data under {@code app-store/}.
   */
  public static final StorageLayout DEFAULT =
      new StorageLayout("jcustos-store", "app-store");

  /** The name of a half that is the parent itself. */
  private static final String CURRENT_DIRECTORY = ".";

  public StorageLayout {
    requireValidSubdirName(frameworkSubdir, "frameworkSubdir");
    requireValidSubdirName(appSubdir, "appSubdir");
    if (frameworkSubdir.equals(appSubdir)) {
      throw new IllegalArgumentException(
          "persistence/storage-pair-subdir-collision: "
              + "framework and app subdir must differ (both = '"
              + frameworkSubdir + "')");
    }
  }

  private static void requireValidSubdirName(String name, String label) {
    Objects.requireNonNull(name, label);
    if (name.isBlank()) {
      throw new IllegalArgumentException(label + " must not be blank");
    }
    if (name.indexOf('/') >= 0
        || name.indexOf('\\') >= 0
        || name.indexOf('\0') >= 0) {
      throw new IllegalArgumentException(
          label + " must not contain path separators or NUL");
    }
    // SL203: ".." leads above the parent; "." is the parent itself and stays allowed
    if (!CURRENT_DIRECTORY.equals(name) && name.chars().allMatch(c -> c == '.')) {
      throw new IllegalArgumentException(
          label + " must name a directory below the parent or the parent itself ('"
              + CURRENT_DIRECTORY + "'), not '" + name + "'");
    }
  }
}
