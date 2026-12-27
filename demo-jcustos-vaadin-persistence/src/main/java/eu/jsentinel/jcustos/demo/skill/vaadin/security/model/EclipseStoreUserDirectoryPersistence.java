package eu.jsentinel.jcustos.demo.skill.vaadin.security.model;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import org.eclipse.store.storage.embedded.types.EmbeddedStorageManager;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Eclipse-Store-backed {@link UserDirectoryPersistence}.
 *
 * <p>Since V00.74.20 the persistence does <strong>not</strong> open
 * its own {@code EmbeddedStorageManager} — it shares the app-side
 * manager from the {@code JCustosStoragePair} that
 * {@link eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap.JCustosStorageProvider}
 * maintains. The pair's lifecycle owns the shutdown; this class only
 * owns the root structure and the read/write methods.
 *
 * <ul>
 *   <li>Pair-owned shutdown — closing the storage is a single call to
 *       {@code JCustosStoragePair.close()} (run from one JVM
 *       shutdown hook). The persistence's {@link #close()} only
 *       flips an internal guard flag.</li>
 *   <li>Single writer per JVM (Eclipse-Store invariant) holds as
 *       before — the pair is the single writer.</li>
 *   <li>Eclipse-Store's type-mapping handles record-header evolution;
 *       adding / renaming / reordering a {@link User} or
 *       {@link StoredUser} field does not produce
 *       {@code InvalidClassException} the way Java serialization
 *       would.</li>
 * </ul>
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
  private final AppUsersRoot root;
  private final AtomicBoolean closed = new AtomicBoolean(false);

  /**
   * Wires the persistence around the app-side
   * {@link EmbeddedStorageManager} that
   * {@code JCustosStorageProvider.app()} returns. The manager must
   * already have been started by the pair factory; this constructor
   * does <strong>not</strong> open or shut it down.
   *
   * @throws IllegalStateException with {@value #FOREIGN_ROOT_CODE} when the
   *         storage holds a root of another type; nothing is written
   */
  public EclipseStoreUserDirectoryPersistence(EmbeddedStorageManager manager) {
    this.manager = Objects.requireNonNull(manager, "manager");
    Object existing = manager.root();
    if (existing == null) {
      this.root = new AppUsersRoot();
      manager.setRoot(this.root);
      manager.storeRoot();
      logger().info("EclipseStoreUserDirectoryPersistence ready (new user storage created)");
    } else if (existing instanceof AppUsersRoot loaded) {
      this.root = loaded;
      logger().info("EclipseStoreUserDirectoryPersistence ready ({} user(s) loaded)",
          root.byUsername.size());
    } else {
      throw foreignRoot(existing);
    }
  }

  /**
   * The refusal for a root that is not an {@link AppUsersRoot}. It names the
   * type of the root, never its content.
   */
  static IllegalStateException foreignRoot(Object existing) {
    return new IllegalStateException(FOREIGN_ROOT_CODE + ": the user storage holds a root"
        + " object of type " + existing.getClass().getName() + ", not a user directory. The"
        + " directory was written by something else - most likely it is not the directory meant"
        + " for the application's users; choose another one. Nothing was changed.");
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

  /**
   * Marks this persistence as closed. The manager itself is NOT shut
   * down here — the {@code JCustosStoragePair} owns the storage
   * lifecycle.
   */
  @Override
  public void close() {
    closed.compareAndSet(false, true);
  }
}
