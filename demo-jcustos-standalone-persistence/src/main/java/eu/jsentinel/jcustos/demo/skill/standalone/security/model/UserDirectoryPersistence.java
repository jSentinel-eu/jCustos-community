package eu.jsentinel.jcustos.demo.skill.standalone.security.model;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Map;

/**
 * Persistence seam for {@link PersistentUserDirectory}.
 *
 * <p>The directory itself doesn't care how the user records are
 * stored — it asks an implementation of this interface for a
 * snapshot at construction time and pushes the updated snapshot on
 * every mutation.
 *
 * <p>Two implementations ship with the skill:
 *
 * <ul>
 *   <li>{@link EclipseStoreUserDirectoryPersistence} — default,
 *       persistent, uses its own
 *       {@code EmbeddedStorageManager} under
 *       {@code ./data/jcustos-standalone-persistence/users}. Independent of the framework
 *       storage, so a framework-storage corruption doesn't take the
 *       app storage with it.</li>
 *   <li>{@link InMemoryUserDirectoryPersistence} — test seam, no
 *       disk side-effect. Used by unit tests + by consumers who
 *       want a transient setup.</li>
 * </ul>
 *
 * <p>Future implementations (JDBC, LDAP, IAM) plug in through the
 * same contract — no change to the directory itself.
 */
public interface UserDirectoryPersistence extends AutoCloseable {

  /**
   * Loads the current snapshot. Called once at directory
   * construction.
   *
   * @return map keyed by username; never {@code null}, may be empty
   */
  Map<String, StoredUser> load();

  /**
   * Persists the snapshot atomically. Implementations must guarantee
   * that the next {@link #load()} (on a fresh JVM if needed) returns
   * exactly what was passed here, or the previous snapshot if the
   * write fails — never a half-written state.
   *
   * @param snapshot full state to write
   * @throws RuntimeException on persistence failure; the caller
   *                          ({@link PersistentUserDirectory}) logs
   *                          the failure before re-throwing
   */
  void save(Map<String, StoredUser> snapshot);

  /**
   * The highest user id the directory has ever issued, as last passed to
   * {@link #save(Map, long)}. The directory never issues an id at or below
   * it again, also after a restart and after the account that held it was
   * deleted (SL062). The default keeps no such value and returns {@code 0};
   * the directory then falls back to the highest id in {@link #load()}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default long loadHighestIssuedId() {
    return 0L;
  }

  /**
   * Persists the snapshot together with the highest id the directory has
   * ever issued, atomically. The directory calls only this method. The
   * default ignores the id and delegates to {@link #save(Map)}; an
   * implementation that overrides it must also override
   * {@link #loadHighestIssuedId()}.
   *
   * @param snapshot        full state to write
   * @param highestIssuedId the directory's id high-water mark
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default void save(Map<String, StoredUser> snapshot, long highestIssuedId) {
    save(snapshot);
  }

  /**
   * Releases any backend resources. Idempotent — calling more than
   * once is safe.
   */
  @Override
  void close();
}
