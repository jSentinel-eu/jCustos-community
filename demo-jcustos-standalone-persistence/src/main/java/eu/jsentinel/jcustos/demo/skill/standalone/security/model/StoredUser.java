package eu.jsentinel.jcustos.demo.skill.standalone.security.model;

/**
 * Persisted user record — {@link User} plus the hashed
 * password as it should be stored by any {@link UserDirectoryPersistence}
 * implementation.
 *
 * <p>Top-level public record (no inner type) so Eclipse-Store's
 * type-mapping sees the same canonical class regardless of which
 * persistence backend reads / writes it.
 *
 * <p>The password hash is opaque to the persistence layer — the
 * format (the {@code $pwh$v=1$…} envelope of PBKDF2, Argon2id, …)
 * lives entirely inside the
 * {@link eu.jsentinel.jcustos.credential.password.PasswordHashingService}
 * the directory hashes with.
 *
 * <p>{@link #toString()} masks the hash on purpose (SL070, CWE-532, CWE-312): the generated
 * form would print it into every log line or exception message that formats the record, and a
 * logged hash can be attacked offline. Keep the override.
 */
public record StoredUser(User user, String passwordHash) {

  /** The user and a fixed mask instead of the password hash. */
  @Override
  public String toString() {
    return "StoredUser[user=" + user + ", passwordHash=***]";
  }
}
