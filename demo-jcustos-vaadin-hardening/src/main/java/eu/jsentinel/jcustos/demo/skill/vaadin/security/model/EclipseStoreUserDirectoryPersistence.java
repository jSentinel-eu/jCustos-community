package eu.jsentinel.jcustos.demo.skill.vaadin.security.model;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.persistence.eclipsestore.StorageDirectoryLock;
import org.eclipse.store.storage.embedded.types.EmbeddedStorage;
import org.eclipse.store.storage.embedded.types.EmbeddedStorageManager;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Eclipse-Store-backed {@link UserDirectoryPersistence}.
 *
 * <p>Runs in its own {@link EmbeddedStorageManager} under
 * {@code ./data/jcustos-vaadin-persistence/users} — <strong>independent of the
 * jCustos-framework storage</strong>. Consequence:
 *
 * <ul>
 *   <li>Corrupting the framework storage doesn't take the app users
 *       with it; reverse also true.</li>
 *   <li>Backups / restores / resets are per-concern. Wipe
 *       {@code ./data/jcustos-vaadin-persistence/users} → fresh user set, framework
 *       state intact (and vice versa).</li>
 *   <li>Eclipse-Store's own type-mapping handles record-header
 *       evolution — adding / renaming / reordering a
 *       {@link User} or {@link StoredUser} field does
 *       not produce {@code InvalidClassException} the way Java
 *       serialization would.</li>
 * </ul>
 *
 * <p>One writer per directory: the constructor takes the jCustos
 * directory lock ({@link StorageDirectoryLock}, file {@code .jcustos.lock})
 * before Eclipse Store starts, so a second instance — in this JVM or in
 * another process — throws {@code persistence/storage-in-use} on
 * {@link #EclipseStoreUserDirectoryPersistence(Path) construction}
 * (SB58: without the lock a second process opened the directory and the
 * two diverged). {@link #close()} releases the lock after the shutdown.
 *
 * <p>A storage without a root gets a new, empty {@link AppUsersRoot}; a
 * storage whose root is an {@link AppUsersRoot} is taken over. A root of any
 * other type is refused with {@value #FOREIGN_ROOT_CODE} and left as it is
 * (SL082, CWE-665, CWE-636): until 00.86.00 it was replaced by an empty user
 * directory, which wiped the accounts - or another application's data - and
 * opened the first-administrator setup again.
 */
public final class EclipseStoreUserDirectoryPersistence
    implements UserDirectoryPersistence, HasLogger {

  /**
   * Code of the refusal to take over a storage whose root is not an
   * {@link AppUsersRoot}; the same value as the framework storage's refusal.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String FOREIGN_ROOT_CODE = "persistence/foreign-root";

  /**
   * Storage root. Holds the {@code byUsername} map; Eclipse-Store
   * persists the whole graph reachable from this object.
   */
  public static final class AppUsersRoot {
    public Map<String, StoredUser> byUsername = new LinkedHashMap<>();
    /**
     * The highest user id ever issued (RF10). A storage written before
     * 00.84.30 has no such field; Eclipse-Store's legacy type mapping then
     * loads {@code 0}, and the directory falls back to the highest stored id.
     */
    public long highestIssuedId;
  }

  private final EmbeddedStorageManager manager;
  private final StorageDirectoryLock directoryLock;
  private final AppUsersRoot root;
  private final AtomicBoolean closed = new AtomicBoolean(false);

  public EclipseStoreUserDirectoryPersistence(Path storageDirectory) {
    Objects.requireNonNull(storageDirectory, "storageDirectory");
    try {
      Files.createDirectories(storageDirectory);
    } catch (IOException notCreated) {
      throw new UncheckedIOException(notCreated);
    }
    // SB58: one process per directory - the lock is taken before Eclipse Store starts
    this.directoryLock = StorageDirectoryLock.acquire(storageDirectory);
    try {
      this.manager = EmbeddedStorage.start(storageDirectory);
    } catch (RuntimeException | Error startFailure) {
      directoryLock.close();
      throw startFailure;
    }
    Object existing = manager.root();
    if (existing == null) {
      this.root = new AppUsersRoot();
      manager.setRoot(this.root);
      manager.storeRoot();
      logger().info("EclipseStoreUserDirectoryPersistence ready at {} (new user storage created)",
          storageDirectory);
    } else if (existing instanceof AppUsersRoot loaded) {
      this.root = loaded;
      logger().info("EclipseStoreUserDirectoryPersistence ready at {} ({} user(s) loaded)",
          storageDirectory, root.byUsername.size());
    } else {
      // SL082: refuse without writing, and release storage and lock, so a second attempt
      // fails on the root again instead of on the lock
      IllegalStateException refused = foreignRoot(existing, storageDirectory);
      try {
        manager.shutdown();
      } catch (RuntimeException shutdownFailure) {
        refused.addSuppressed(shutdownFailure);
      } finally {
        directoryLock.close();
      }
      throw refused;
    }
  }

  /**
   * The refusal for a root that is not an {@link AppUsersRoot}. It names the
   * directory and the type of the root, never its content.
   */
  static IllegalStateException foreignRoot(Object existing, Path storageDirectory) {
    return new IllegalStateException(FOREIGN_ROOT_CODE + ": the user storage at "
        + storageDirectory + " holds a root object of type " + existing.getClass().getName()
        + ", not a user directory. The directory was written by something else - most likely"
        + " it is not the directory meant for the application's users; choose another one."
        + " Nothing was changed.");
  }

  @Override
  public Map<String, StoredUser> load() {
    return new LinkedHashMap<>(root.byUsername);
  }

  @Override
  public void save(Map<String, StoredUser> snapshot) {
    if (closed.get()) {
      throw new IllegalStateException("persistence is closed");
    }
    replaceRoot(snapshot, root.highestIssuedId, () -> manager.store(root.byUsername));
  }

  @Override
  public long loadHighestIssuedId() {
    return root.highestIssuedId;
  }

  /** Stores the users and the id high-water mark in one commit (RF10); the mark never goes down. */
  @Override
  public void save(Map<String, StoredUser> snapshot, long highestIssuedId) {
    if (closed.get()) {
      throw new IllegalStateException("persistence is closed");
    }
    replaceRoot(snapshot, highestIssuedId, () -> manager.storeAll(root.byUsername, root));
  }

  /**
   * Puts {@code snapshot} and the raised id mark into the root and runs {@code store}. If the
   * store fails, the root gets its previous users and mark back before the failure propagates,
   * so {@link #load()} in this process keeps returning the last stored state, as
   * {@link UserDirectoryPersistence#save(Map)} promises (SB77).
   */
  private void replaceRoot(Map<String, StoredUser> snapshot, long highestIssuedId, Runnable store) {
    Map<String, StoredUser> previousUsers = new LinkedHashMap<>(root.byUsername);
    long previousMark = root.highestIssuedId;
    root.byUsername.clear();
    root.byUsername.putAll(snapshot);
    root.highestIssuedId = Math.max(previousMark, highestIssuedId);
    try {
      store.run();
    } catch (Throwable failure) {
      root.byUsername.clear();
      root.byUsername.putAll(previousUsers);
      root.highestIssuedId = previousMark;
      throw failure;
    }
  }

  @Override
  public void close() {
    if (closed.compareAndSet(false, true)) {
      try {
        manager.shutdown();
      } catch (RuntimeException failure) {
        logger().warn("EclipseStoreUserDirectoryPersistence shutdown failed: {}",
            failure.toString());
      } finally {
        directoryLock.close();
      }
    }
  }
}
