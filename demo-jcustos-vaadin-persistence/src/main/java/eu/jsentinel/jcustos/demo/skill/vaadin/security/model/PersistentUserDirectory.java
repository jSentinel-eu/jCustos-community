package eu.jsentinel.jcustos.demo.skill.vaadin.security.model;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RoleAssigned;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.audit.UserCreated;
import eu.jsentinel.jcustos.audit.UserDeleted;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.password.ConstantCostCredentialCheck;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.RehashDecision;
import eu.jsentinel.jcustos.credential.password.audit.CredentialAuditPublisher;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;

import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

/**
 * Persistent {@link UserDirectory} backed by an injected
 * {@link UserDirectoryPersistence} — usually
 * {@link EclipseStoreUserDirectoryPersistence} in production,
 * {@link InMemoryUserDirectoryPersistence} in tests.
 *
 * <p>The directory keeps an in-memory working copy
 * ({@code byUsername} / {@code byId}) for fast reads. Every mutation
 * pushes a fresh snapshot to the persistence layer; failures are
 * logged at {@code ERROR} <em>before</em> the exception propagates,
 * so callers (e.g. {@code InitialAdminBootstrapService}) that catch
 * blanket {@code RuntimeException} still leave a diagnostic trail.
 *
 * <p>Compared to the previous {@code users.ser}-based design this
 * avoids Java serialization entirely — neither {@link User}
 * nor {@link StoredUser} needs to implement
 * {@link java.io.Serializable}; record-header changes evolve via
 * Eclipse-Store's type-mapping.
 *
 * <p>Passwords are hashed and verified through the credential pipeline the
 * bootstrap configured - in production {@link ConfiguredHashingService},
 * the same service the first-administrator setup hashes with, so the
 * administrator it creates can log in and the profile a hardening layer
 * selects (Argon2id) is the one in use (JS-SEC-134). An unknown user name
 * costs the same key derivation as a known one, and a verification the KDF
 * limiter shed is reported as "try again later", never as a wrong password
 * (JS-SEC-126).
 */
public final class PersistentUserDirectory implements UserDirectory, HasLogger {

  private final UserDirectoryPersistence persistence;
  private final PasswordHashingService hashing;
  private final Map<String, StoredUser> byUsername = new ConcurrentHashMap<>();
  private final Map<Long, User> byId = new ConcurrentHashMap<>();

  public PersistentUserDirectory(UserDirectoryPersistence persistence,
                                 PasswordHashingService hashing) {
    this.persistence = Objects.requireNonNull(persistence, "persistence");
    this.hashing = Objects.requireNonNull(hashing, "hashing");
    Map<String, StoredUser> snapshot = persistence.load();
    snapshot.forEach((username, stored) -> {
      byUsername.put(username, stored);
      byId.put(stored.user().id(), stored.user());
    });
    logger().info("PersistentUserDirectory loaded {} user(s)", snapshot.size());
  }

  // ── UserDirectory ──────────────────────────────────────────────

  @Override
  public Optional<User> findByCredentials(Credentials credentials) {
    if (credentials == null
        || credentials.username() == null
        || credentials.password() == null) {
      return Optional.empty();
    }
    char[] raw = credentials.password().toCharArray();
    try {
      StoredUser stored = byUsername.get(credentials.username());
      // Same derivation cost as a known name - no user enumeration by timing.
      // SB19: the outcome is audited when the bootstrap registered a publisher.
      CredentialVerificationResult result = verifyAndAudit(
          Optional.ofNullable(stored).map(s -> s.passwordHash()), raw, hashing,
          credentials.username());
      CredentialVerificationUnavailableException.throwIfUnavailable(result);
      if (stored == null || !(result instanceof CredentialVerificationResult.Verified verified)) {
        return Optional.empty();
      }
      rehashIfOutdated(credentials.username(), stored, raw, verified);
      return Optional.of(stored.user());
    } finally {
      Arrays.fill(raw, '\0');
    }
  }

  /**
   * Verifies through {@link ConstantCostCredentialCheck} - one KDF run whether the
   * account exists or not (CWE-208) - and, when the bootstrap registered a
   * {@link CredentialAuditPublisher}, publishes the outcome as
   * {@code CredentialVerificationSucceeded} or {@code CredentialVerificationFailed}
   * (SB19, CWE-778). {@code .audit(a -> a.credentialEvents(false))} registers none.
   */
  private static CredentialVerificationResult verifyAndAudit(Optional<String> storedHash,
                                                             char[] raw,
                                                             PasswordHashingService service,
                                                             String username) {
    return JCustosServiceResolver.findCredentialAuditPublisher()
        .map(publisher -> ConstantCostCredentialCheck.verify(
            storedHash, raw, service, publisher, username, null))
        .orElseGet(() -> ConstantCostCredentialCheck.verify(storedHash, raw, service));
  }

  /** SB19: a replaced hash is audited as {@code CredentialRehashed}. */
  private static void auditRehash(String username, CredentialVerificationResult.Verified verified,
                                  RehashDecision.Required required, PasswordHashResult fresh) {
    JCustosServiceResolver.findCredentialAuditPublisher()
        .ifPresent(publisher -> publisher.publishRehash(username, verified, required, fresh));
  }

  /**
   * Upgrades a hash the configured policy calls outdated - a PBKDF2 hash
   * under the Argon2id profile, a bcrypt hash without the terminator
   * (JS-SEC-133). The login has already succeeded against the stored hash,
   * so a failure keeps the old hash. A legacy password the preferred
   * algorithm cannot take - with a bcrypt policy
   * {@code BcryptInputTooLongException} for exactly 72 bytes or
   * {@code BcryptNulCharacterException} for U+0000 - ends up here as well:
   * the user has to choose a new password.
   */
  private synchronized void rehashIfOutdated(String username, StoredUser stored, char[] raw,
                                CredentialVerificationResult.Verified verified) {
    if (!(hashing.needsRehash(stored.passwordHash()) instanceof RehashDecision.Required required)) {
      return;
    }
    try {
      PasswordHashResult fresh = hashing.hash(raw);
      byUsername.put(username, new StoredUser(stored.user(), fresh.encodedHash()));
      save();
      auditRehash(username, verified, required, fresh);
    } catch (RuntimeException rehashFailure) {
      logger().warn("The password hash of user id {} could not be upgraded ({}); "
          + "the user has to choose a new password.",
          stored.user().id(), rehashFailure.getClass().getSimpleName());
    }
  }

  @Override
  public Optional<User> findById(Long id) {
    return Optional.ofNullable(byId.get(id));
  }

  @Override
  public Stream<User> all() {
    return byUsername.values().stream().map(StoredUser::user);
  }

  @Override
  public boolean hasAnyAdministrator() {
    return byUsername.values().stream()
        .anyMatch(stored -> stored.user().roles().contains(AuthorizationRole.ADMIN));
  }

  @Override
  public synchronized void addUser(String username, String plaintextPassword, User user) {
    Objects.requireNonNull(username);
    Objects.requireNonNull(plaintextPassword);
    Objects.requireNonNull(user);
    char[] raw = plaintextPassword.toCharArray();
    String hash;
    try {
      hash = hashing.hash(raw).encodedHash();
    } finally {
      Arrays.fill(raw, '\0');
    }
    byUsername.put(username, new StoredUser(user, hash));
    byId.put(user.id(), user);
    save();
    audit(new UserCreated(Instant.now(Clock.systemUTC()), username, firstRoleOf(user), null));
  }

  @Override
  public synchronized void registerWithHashedPassword(String username, String passwordHash, User user) {
    if (byUsername.containsKey(username)) {
      throw new IllegalStateException("user already exists: " + username);
    }
    byUsername.put(username, new StoredUser(user, passwordHash));
    byId.put(user.id(), user);
    save();
  }

  @Override
  public synchronized void deleteUser(Long id) {
    User removed = byId.remove(id);
    if (removed == null) return;
    String username = byUsername.entrySet().stream()
        .filter(e -> e.getValue().user().equals(removed))
        .map(Map.Entry::getKey).findFirst().orElse(null);
    byUsername.values().removeIf(stored -> stored.user().equals(removed));
    save();
    if (username != null) {
      audit(new UserDeleted(Instant.now(Clock.systemUTC()), username, null));
    }
  }

  @Override
  public synchronized void assignRole(Long id, AuthorizationRole role) {
    Objects.requireNonNull(role, "role");
    if (id == null) return;
    User current = byId.get(id);
    if (current == null || current.roles().contains(role)) return;
    EnumSet<AuthorizationRole> next = roleSetOf(current);
    next.add(role);
    replace(current, new User(current.id(), current.name(), next));
    save();
    audit(new RoleAssigned(Instant.now(Clock.systemUTC()),
        current.id().toString(), role.name(), null));
  }

  @Override
  public synchronized void revokeRole(Long id, AuthorizationRole role) {
    Objects.requireNonNull(role, "role");
    if (id == null) return;
    User current = byId.get(id);
    if (current == null || !current.roles().contains(role)) return;
    EnumSet<AuthorizationRole> next = roleSetOf(current);
    next.remove(role);
    replace(current, new User(current.id(), current.name(), next));
    save();
    audit(new RoleRevoked(Instant.now(Clock.systemUTC()),
        current.id().toString(), role.name(), null));
  }

  @Override
  public PasswordHashingService hashingService() {
    return hashing;
  }

  // ── Internal ───────────────────────────────────────────────────

  /**
   * Pushes the current state to the persistence layer. Logs the
   * username inventory at {@code ERROR} before re-throwing so the
   * jCustos-Core's blanket
   * {@code RuntimeException → InternalError("could not persist
   * administrator")} catch doesn't swallow all diagnostic info.
   */
  private void save() {
    try {
      Map<String, StoredUser> snapshot = new LinkedHashMap<>(byUsername);
      persistence.save(snapshot);
    } catch (RuntimeException failure) {
      logger().error("Failed to persist user directory ({} user(s) in memory): {}",
          byUsername.size(), failure.toString(), failure);
      throw failure;
    }
  }

  private void replace(User oldUser, User newUser) {
    byId.put(newUser.id(), newUser);
    byUsername.replaceAll((username, stored) ->
        stored.user().equals(oldUser) ? new StoredUser(newUser, stored.passwordHash()) : stored);
  }

  private static EnumSet<AuthorizationRole> roleSetOf(User user) {
    EnumSet<AuthorizationRole> set = EnumSet.noneOf(AuthorizationRole.class);
    set.addAll(user.roles());
    return set;
  }

  private static String firstRoleOf(User user) {
    if (user.roles().contains(AuthorizationRole.ADMIN)) return AuthorizationRole.ADMIN.name();
    if (user.roles().contains(AuthorizationRole.USER)) return AuthorizationRole.USER.name();
    return "USER";
  }

  private static void audit(eu.jsentinel.jcustos.audit.AuditEvent event) {
    try {
      JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
      sink.publish(event);
    } catch (RuntimeException ignored) {
      // audit must never block user-management calls
    }
  }
}
