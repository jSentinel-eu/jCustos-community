package eu.jsentinel.jcustos.demo.skill.standalone.security.model;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * In-memory {@link UserDirectoryPersistence} for tests and transient
 * setups. State lives in a single map and is dropped on
 * {@link #close()}; nothing reaches disk.
 *
 * <p>Use this in unit tests:
 *
 * <pre>
 *   UserDirectoryPersistence persistence = new InMemoryUserDirectoryPersistence();
 *   PersistentUserDirectory directory = new PersistentUserDirectory(
 *       persistence, JCustosServiceResolver.passwordHashingService());
 * </pre>
 */
public final class InMemoryUserDirectoryPersistence implements UserDirectoryPersistence {

  private Map<String, StoredUser> state = new LinkedHashMap<>();
  private long highestIssuedId;

  @Override
  public Map<String, StoredUser> load() {
    return new LinkedHashMap<>(state);
  }

  @Override
  public void save(Map<String, StoredUser> snapshot) {
    state = new LinkedHashMap<>(snapshot);
  }

  @Override
  public long loadHighestIssuedId() {
    return highestIssuedId;
  }

  /** Keeps the id high-water mark with the snapshot; the mark never goes down (SL062). */
  @Override
  public void save(Map<String, StoredUser> snapshot, long highestIssuedId) {
    save(snapshot);
    this.highestIssuedId = Math.max(this.highestIssuedId, highestIssuedId);
  }

  @Override
  public void close() {
    state.clear();
    highestIssuedId = 0L;
  }
}
