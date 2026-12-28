/*
 * Copyright © 2013 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 (the "Licence");
 * you may not use this file except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 *     https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */

package eu.jsentinel.jcustos.demo.skill.standalone.security.storage;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.persistence.eclipsestore.StorageLayout;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

/**
 * Single source of truth for the application's on-disk storage base.
 *
 * <p>Production runs use {@code ./data/jcustos-standalone-persistence} as the base. Tests,
 * CI and any deployment that wants to redirect persistence elsewhere
 * override the base via the JVM system property
 * {@code -Dapp.storage.dir=/some/path}.
 *
 * <p>Since V00.74.20 the entire layout (framework + app) is owned by
 * a single {@link eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair}
 * opened under {@link #baseDir()}; sub-directories are no longer this
 * class's concern — {@link StorageLayout#DEFAULT} resolves them to
 * {@code jcustos-store/} (framework) and {@code app-store/} (app)
 * underneath {@link #baseDir()}.
 *
 * <p>Wire Surefire so tests fork with
 * {@code app.storage.dir = ${project.build.directory}/test-data}:
 *
 * <pre>
 * &lt;plugin&gt;
 *   &lt;artifactId&gt;maven-surefire-plugin&lt;/artifactId&gt;
 *   &lt;configuration&gt;
 *     &lt;systemPropertyVariables&gt;
 *       &lt;app.storage.dir&gt;${project.build.directory}/test-data&lt;/app.storage.dir&gt;
 *     &lt;/systemPropertyVariables&gt;
 *   &lt;/configuration&gt;
 * &lt;/plugin&gt;
 * </pre>
 *
 * <p>That way no test run ever creates the repo-rooted
 * {@code ./data/jcustos-standalone-persistence} directory, and PIT workers cannot corrupt
 * each other's storage state.
 *
 * <p><strong>Where the store may live (SL096, CWE-538, CWE-1188, since
 * 00.87.00).</strong> The store holds user names, password hashes, roles,
 * session, token and audit records and, until the first administrator
 * exists, the bootstrap token. A deployment sets {@value #PROPERTY} to an
 * absolute directory outside the project and outside the web root, and the
 * project ignores the built-in default in its {@code .gitignore}.
 * {@link #requireSafeBaseDir(JCustosBootstrapMode)} refuses a relative base in
 * {@code PRODUCTION} and {@code STRICT} with {@value #RELATIVE_BASE_DIR}, warns
 * about it in every other mode, and warns in every mode when the base lies
 * inside a git work tree ({@value #BASE_DIR_IN_WORK_TREE}): a commit of the
 * project would carry the store with it.
 */
public final class AppStoragePaths {

  /** System-property name for the storage base directory. */
  public static final String PROPERTY = "app.storage.dir";

  /** Built-in default when nothing was configured. */
  public static final String DEFAULT = "./data/jcustos-standalone-persistence";

  /**
   * Error code of a relative storage base, which {@link #requireSafeBaseDir(JCustosBootstrapMode)}
   * refuses in {@code PRODUCTION} and {@code STRICT} (SL096).
   */
  public static final String RELATIVE_BASE_DIR = "storage/base-dir-relative";

  /** Warning code of a storage base inside a git work tree (SL096). */
  public static final String BASE_DIR_IN_WORK_TREE = "storage/base-dir-in-work-tree";

  private AppStoragePaths() {
  }

  /**
   * {@link #baseDir()}, checked before the store is opened there (SL096). A relative base
   * resolves against the working directory - the project directory under {@code jetty:run},
   * {@code exec:java} or an IDE - and the store would land inside the project.
   *
   * <ul>
   *   <li>A relative base is refused in {@code PRODUCTION} and {@code STRICT} with an
   *       {@link IllegalStateException} that starts with {@value #RELATIVE_BASE_DIR} and names
   *       {@value #PROPERTY}; in every other mode, and with {@code mode == null}, it is logged at
   *       WARN.</li>
   *   <li>A base inside a git work tree - a directory on its path holds a {@code .git} directory
   *       or file - is logged at WARN as {@value #BASE_DIR_IN_WORK_TREE} in every mode. It is
   *       not refused: the recommended test base, {@code ${project.build.directory}/test-data},
   *       lies in the work tree as well and is ignored there by convention, which this class
   *       cannot see.</li>
   * </ul>
   *
   * @param mode the bootstrap mode of this start, or {@code null} where the caller does not know
   *             it (warnings only)
   * @return the base directory, unchanged
   * @throws IllegalStateException for a relative base in {@code PRODUCTION} or {@code STRICT}
   */
  public static Path requireSafeBaseDir(JCustosBootstrapMode mode) {
    Path base = baseDir();
    Path resolved = base.toAbsolutePath().normalize();
    if (!base.isAbsolute()) {
      if (mode == JCustosBootstrapMode.PRODUCTION || mode == JCustosBootstrapMode.STRICT) {
        throw new IllegalStateException(RELATIVE_BASE_DIR + ": the storage base " + base
            + " is relative to the working directory and would place the store in it; set -D"
            + PROPERTY + " to an absolute directory outside the project and the web root");
      }
      HasLogger.staticLogger().warn("{}: the storage base {} is relative and resolves to {}; set"
              + " -D{} to an absolute directory outside the project before a deployment",
          RELATIVE_BASE_DIR, base, resolved, PROPERTY);
    }
    enclosingWorkTree(resolved).ifPresent(workTree -> HasLogger.staticLogger().warn(
        "{}: the storage base {} lies inside the git work tree {}; keep it out of version"
            + " control (.gitignore) or set -D{} to a directory outside the work tree",
        BASE_DIR_IN_WORK_TREE, resolved, workTree, PROPERTY));
    return base;
  }

  /**
   * The nearest directory on the path of {@code dir}, {@code dir} included, that holds a
   * {@code .git} directory or file (a work tree or a linked worktree), if any.
   */
  static Optional<Path> enclosingWorkTree(Path dir) {
    for (Path candidate = dir; candidate != null; candidate = candidate.getParent()) {
      if (Files.exists(candidate.resolve(".git"))) {
        return Optional.of(candidate);
      }
    }
    return Optional.empty();
  }

  /**
   * Base directory the storage pair is opened under. The
   * pair's {@link StorageLayout#DEFAULT} fans this out into a
   * framework and an app sub-directory.
   */
  public static Path baseDir() {
    return Path.of(System.getProperty(PROPERTY, DEFAULT));
  }

  /**
   * Bootstrap-token file. Sits inside the framework sub-directory
   * so it shares the same lifecycle as the framework storage.
   */
  public static Path bootstrapTokenFile() {
    return baseDir()
        .resolve(StorageLayout.DEFAULT.frameworkSubdir())
        .resolve("bootstrap.token");
  }
}
