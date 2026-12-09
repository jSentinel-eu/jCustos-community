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

import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

/**
 * In-memory {@link UserDirectory}.
 *
 * <p><strong>No account exists by default</strong> (JS-SEC-137; CWE-798,
 * CWE-1188). The well-known demo accounts
 * <ul>
 *   <li>{@code admin / admin} — ADMIN + USER roles</li>
 *   <li>{@code user / user} — USER role only</li>
 * </ul>
 * are created only when the JVM is started with
 * {@code -D}{@value #INSECURE_DEMO_ACCOUNTS_PROPERTY}{@code =true}, and a
 * warning is logged when they are. Never set the switch outside a local
 * development machine; migrate to the token-based
 * {@code InitialAdminBootstrapService} (the {@code jcustos-vaadin-persistence}
 * layer) before any deployment.
 *
 * <p>Passwords are hashed and verified through the credential pipeline the
 * bootstrap configured ({@link ConfiguredHashingService}, JS-SEC-134). An
 * unknown user name costs the same key derivation as a known one, so the
 * response time does not tell which names exist, and a verification the
 * KDF limiter shed is reported as "try again later", never as a wrong
 * password (JS-SEC-126).
 */
public final class InMemoryUserDirectory implements UserDirectory {

  /**
   * System property that seeds the well-known demo accounts. Off unless it
   * is set to {@code true}.
   */
  public static final String INSECURE_DEMO_ACCOUNTS_PROPERTY =
      "jcustos.demo.insecureDemoAccounts";

  private final PasswordHashingService hashing;
  private final Map<String, StoredUser> byUsername = new ConcurrentHashMap<>();
  private final Map<Long, User> byId = new ConcurrentHashMap<>();

  public InMemoryUserDirectory() {
    this(ConfiguredHashingService.INSTANCE,
        Boolean.getBoolean(INSECURE_DEMO_ACCOUNTS_PROPERTY));
  }

  /**
   * @param hashing          the credential pipeline to hash and verify with
   * @param seedDemoAccounts {@code true} to create the well-known demo
   *                         accounts; never in a deployment
   */
  public InMemoryUserDirectory(PasswordHashingService hashing, boolean seedDemoAccounts) {
    this.hashing = Objects.requireNonNull(hashing, "hashing");
    if (!seedDemoAccounts) {
      HasLogger.staticLogger().warn("InMemoryUserDirectory starts without accounts. "
          + "Start the JVM with -D{}=true to create the demo accounts on a local "
          + "development machine.", INSECURE_DEMO_ACCOUNTS_PROPERTY);
      return;
    }
    HasLogger.staticLogger().warn("INSECURE DEMO ACCOUNTS: {}=true creates accounts with "
        + "publicly known passwords. Never use this switch outside a local development "
        + "machine.", INSECURE_DEMO_ACCOUNTS_PROPERTY);
    addUser("admin", "admin",
        new User(1L, "Administrator",
            EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)));
    addUser("user", "user",
        new User(2L, "Regular User",
            EnumSet.of(AuthorizationRole.USER)));
  }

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
          Optional.ofNullable(stored).map(s -> s.passwordHash), raw, hashing,
          credentials.username());
      CredentialVerificationUnavailableException.throwIfUnavailable(result);
      if (stored == null || !(result instanceof CredentialVerificationResult.Verified verified)) {
        return Optional.empty();
      }
      rehashIfOutdated(credentials.username(), stored, raw, verified);
      return Optional.of(stored.user);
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
   * Upgrades a hash the configured policy calls outdated. The login has
   * already succeeded against the stored hash, so a failure keeps the old
   * hash. A legacy password the preferred algorithm cannot take - with a
   * bcrypt policy {@code BcryptInputTooLongException} for exactly 72 bytes or
   * {@code BcryptNulCharacterException} for U+0000 (JS-SEC-133) - ends up
   * here as well: the user has to choose a new password.
   */
  private void rehashIfOutdated(String username, StoredUser stored, char[] raw,
                                CredentialVerificationResult.Verified verified) {
    if (!(hashing.needsRehash(stored.passwordHash) instanceof RehashDecision.Required required)) {
      return;
    }
    try {
      PasswordHashResult fresh = hashing.hash(raw);
      byUsername.put(username, new StoredUser(stored.user, fresh.encodedHash()));
      auditRehash(username, verified, required, fresh);
    } catch (RuntimeException rehashFailure) {
      HasLogger.staticLogger().warn("The password hash of user id {} could not be upgraded "
          + "({}); the user has to choose a new password.",
          stored.user.id(), rehashFailure.getClass().getSimpleName());
    }
  }

  @Override
  public Optional<User> findById(Long id) {
    return Optional.ofNullable(byId.get(id));
  }

  @Override
  public Stream<User> all() {
    return byUsername.values().stream().map(stored -> stored.user);
  }

  @Override
  public boolean hasAnyAdministrator() {
    return byUsername.values().stream()
        .anyMatch(stored -> stored.user.roles().contains(AuthorizationRole.ADMIN));
  }

  @Override
  public synchronized void registerWithHashedPassword(String username, String passwordHash, User user) {
    if (byUsername.containsKey(username)) {
      throw new IllegalStateException("user already exists: " + username);
    }
    byUsername.put(username, new StoredUser(user, passwordHash));
    byId.put(user.id(), user);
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
    audit(new UserCreated(Instant.now(Clock.systemUTC()), username, firstRoleOf(user), null));
  }

  @Override
  public synchronized void deleteUser(Long id) {
    User removed = byId.remove(id);
    if (removed == null) return;
    String username = byUsername.entrySet().stream()
        .filter(e -> e.getValue().user.equals(removed))
        .map(Map.Entry::getKey)
        .findFirst().orElse(null);
    byUsername.values().removeIf(stored -> stored.user.equals(removed));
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
    audit(new RoleRevoked(Instant.now(Clock.systemUTC()),
        current.id().toString(), role.name(), null));
  }

  @Override
  public PasswordHashingService hashingService() {
    return hashing;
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

  private void replace(User oldUser, User newUser) {
    byId.put(newUser.id(), newUser);
    byUsername.replaceAll((username, stored) ->
        stored.user.equals(oldUser) ? new StoredUser(newUser, stored.passwordHash) : stored);
  }

  private static void audit(eu.jsentinel.jcustos.audit.AuditEvent event) {
    try {
      JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
      sink.publish(event);
    } catch (RuntimeException ignored) {
      // audit must never block user-management calls
    }
  }

  private record StoredUser(User user, String passwordHash) {
  }
}
