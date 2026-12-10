package eu.jsentinel.jcustos.demo.skill.vaadin.security.model;

import com.svenruppert.dependencies.core.logger.HasLogger;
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
 */
public final class EclipseStoreUserDirectoryPersistence
    implements UserDirectoryPersistence, HasLogger {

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
   */
  public EclipseStoreUserDirectoryPersistence(EmbeddedStorageManager manager) {
    this.manager = Objects.requireNonNull(manager, "manager");
    Object existing = manager.root();
    if (existing instanceof AppUsersRoot loaded) {
      this.root = loaded;
    } else {
      this.root = new AppUsersRoot();
      manager.setRoot(this.root);
      manager.storeRoot();
    }
    logger().info("EclipseStoreUserDirectoryPersistence ready ({} user(s) loaded)",
        root.byUsername.size());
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
