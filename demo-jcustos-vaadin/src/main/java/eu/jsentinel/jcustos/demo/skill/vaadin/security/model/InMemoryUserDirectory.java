package eu.jsentinel.jcustos.demo.skill.vaadin.security.model;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RoleAssigned;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.audit.UserCreated;
import eu.jsentinel.jcustos.audit.UserDeleted;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.credential.password.ConstantCostCredentialCheck;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.RehashDecision;
import eu.jsentinel.jcustos.credential.password.audit.CredentialAuditPublisher;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap.BootstrapBuilder;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;

import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.EnumSet;

import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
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
 * <p>The switch is bound to the bootstrap mode (SL065, CWE-798, CWE-1188):
 * the directory {@link UserDirectoryProvider} creates starts empty, and
 * {@code JCustosBootstrapInitListener} calls {@link #seedInsecureDemoAccounts()}
 * only after the bootstrap was installed in mode {@code DEVELOPMENT}. With
 * the switch set and any other mode the listener refuses the start, so an
 * application rendered with {@code productionDefaults} or
 * {@code strictDefaults} never runs with {@code admin/admin}. Until 00.86.00
 * the accounts were created when the provider class was loaded, in every
 * mode.
 *
 * <p>Passwords are hashed and verified through the credential pipeline the
 * bootstrap configured ({@link ConfiguredHashingService}, JS-SEC-134). An
 * unknown user name costs the same key derivation as a known one, so the
 * response time does not tell which names exist, and a verification the
 * KDF limiter shed is reported as "try again later", never as a wrong
 * password (JS-SEC-126).
 *
 * <p>A successful login returns the user, and upgrades an outdated hash, as the directory
 * holds the account <em>after</em> the key derivation, not as it was read before it (SB40,
 * CWE-367): an account deleted or a role revoked while the password was being checked takes
 * precedence over the running login and is never written back.
 *
 * <p>Ids are never issued twice (RF10, CWE-694): {@link #createUser} takes the next id above the
 * highest one the directory has ever issued, under the directory's lock, and a caller-chosen id
 * at or below that mark is refused. A session that a deletion missed therefore never resolves
 * to the roles of an account created later.
 *
 * <p>No key derivation runs under the directory's lock (RF07, SC119, CWE-400): every successful
 * login takes that lock briefly to confirm the account (SB40), so a creation that hashed a
 * password while holding it would stall the logins of everyone else for a whole derivation.
 * {@link #createUser} and {@link #addUser} check the name, derive the hash without the lock, and
 * check the name and the id again when they store the account. Until 00.86.00 both derived the
 * hash under the lock.
 *
 * <p>An account is never replaced, and the last administrator stays (SB38-B, CWE-694,
 * CWE-754): a taken user name is refused, and the last account with the {@code ADMIN} role can
 * neither be deleted nor lose that role. The checks run under the directory's lock, so two
 * administrators who remove each other at the same moment cannot both succeed.
 *
 * <p>Every account {@link #createUser} creates passes the account password policy
 * ({@link BootstrapBuilder#accountPasswordPolicy()}, SL066, CWE-521) before anything is hashed:
 * at least {@link BootstrapBuilder#MIN_PASSWORD_LENGTH} code points and, in the hardening layer,
 * the {@code PasswordPreflight}. A refused password is answered with
 * {@link UserDirectoryError#PASSWORD_POLICY_VIOLATION}; nothing is hashed, stored or audited.
 * Until 00.86.00 any password that was not empty was taken, a single character included.
 * The policy runs before the directory's lock is taken - the breach check may wait for the
 * network. {@link #addUser} stays the internal path of fixed start accounts and applies no
 * policy.
 *
 * <p>One account per canonical name (SC113, JS-SEC-123, CWE-178): the directory keys its
 * accounts by {@link SubjectKeyCanonicalizer#canonicalize(String)} of the name - by default
 * NFKC, lower case, trimmed - the same key the login throttle counts on. {@code Alice},
 * {@code alice } or a full-width {@code alice} next to {@code alice} are refused as
 * {@link UserDirectoryError#USERNAME_TAKEN}, and {@code ALICE} with the right password signs
 * in to {@code alice}. Until 00.86.00 the directory compared names exactly: a second account
 * {@code Alice} shared the failure counter of {@code alice}, and its owner reset that counter
 * with every sign-in. The registered spelling is kept for display and audit events. A
 * canonicaliser of your own must be passed to this directory <em>and</em> to the login
 * throttle ({@code .bruteForce(...)}); otherwise the gap opens again.
 */
public final class InMemoryUserDirectory implements UserDirectory {

  /**
   * System property that seeds the well-known demo accounts. Off unless it
   * is set to {@code true}.
   */
  public static final String INSECURE_DEMO_ACCOUNTS_PROPERTY =
      "jcustos.demo.insecureDemoAccounts";

  private final PasswordHashingService hashing;
  private final PasswordPolicy passwordPolicy;
  /** Maps a user name to the key of {@link #byUsername} (SC113). */
  private final SubjectKeyCanonicalizer canonicalizer;
  /** Accounts by canonical name ({@link #key(String)}); each keeps its registered spelling. */
  private final Map<String, StoredUser> byUsername = new ConcurrentHashMap<>();
  private final Map<Long, User> byId = new ConcurrentHashMap<>();
  /** The highest id ever issued; never goes down, so no id is reused (RF10). Guarded by {@code this}. */
  private long highestIssuedId;

  /**
   * An empty directory on the configured credential pipeline. It never creates the demo
   * accounts itself, whatever the switch says; the bootstrap listener does that after it
   * checked the mode (SL065).
   */
  public InMemoryUserDirectory() {
    this.hashing = ConfiguredHashingService.INSTANCE;
    this.passwordPolicy = BootstrapBuilder.accountPasswordPolicy();
    this.canonicalizer = SubjectKeyCanonicalizer.defaults();
    if (!insecureDemoAccountsRequested()) {
      HasLogger.staticLogger().warn("InMemoryUserDirectory starts without accounts. "
          + "Start the JVM with -D{}=true to create the demo accounts on a local "
          + "development machine.", INSECURE_DEMO_ACCOUNTS_PROPERTY);
    }
  }

  /**
   * Tells whether the JVM was started with the development switch
   * {@value #INSECURE_DEMO_ACCOUNTS_PROPERTY}{@code =true} (SL065).
   *
   * @return {@code true} when the switch is set
   */
  public static boolean insecureDemoAccountsRequested() {
    return Boolean.getBoolean(INSECURE_DEMO_ACCOUNTS_PROPERTY);
  }

  /**
   * @param hashing          the credential pipeline to hash and verify with
   * @param seedDemoAccounts {@code true} to create the well-known demo
   *                         accounts; never in a deployment
   */
  public InMemoryUserDirectory(PasswordHashingService hashing, boolean seedDemoAccounts) {
    this(hashing, seedDemoAccounts, SubjectKeyCanonicalizer.defaults());
  }

  /**
   * @param hashing          the credential pipeline to hash and verify with
   * @param seedDemoAccounts {@code true} to create the well-known demo
   *                         accounts; never in a deployment
   * @param canonicalizer    decides which spellings of a user name are the same account
   *                         (SC113); pass the same instance to the login throttle
   */
  public InMemoryUserDirectory(PasswordHashingService hashing, boolean seedDemoAccounts,
                               SubjectKeyCanonicalizer canonicalizer) {
    this.hashing = Objects.requireNonNull(hashing, "hashing");
    this.passwordPolicy = BootstrapBuilder.accountPasswordPolicy();
    this.canonicalizer = Objects.requireNonNull(canonicalizer, "canonicalizer");
    if (!seedDemoAccounts) {
      HasLogger.staticLogger().warn("InMemoryUserDirectory starts without accounts. "
          + "Start the JVM with -D{}=true to create the demo accounts on a local "
          + "development machine.", INSECURE_DEMO_ACCOUNTS_PROPERTY);
      return;
    }
    seedInsecureDemoAccounts();
  }

  /**
   * Creates {@code admin/admin} (ADMIN + USER) and {@code user/user} (USER) unless they exist.
   * Only the bootstrap listener calls it, after the bootstrap was installed in mode
   * {@code DEVELOPMENT} with the switch set (SL065); never call it in a deployment.
   */
  public synchronized void seedInsecureDemoAccounts() {
    if (byUsername.containsKey(key("admin"))
        || byUsername.containsKey(key("user"))) {
      return;
    }
    HasLogger.staticLogger().warn("INSECURE DEMO ACCOUNTS: {}=true creates accounts with "
        + "publicly known passwords. Never use this switch outside a local development "
        + "machine.", INSECURE_DEMO_ACCOUNTS_PROPERTY);
    // holds the lock across both creations so that the check above stays true; this runs once
    // at start, before the first login, so the derivations under the lock stall nobody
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
      StoredUser stored = byUsername.get(key(credentials.username()));
      // Same derivation cost as a known name - no user enumeration by timing.
      // SB19: the outcome is audited when the bootstrap registered a publisher.
      CredentialVerificationResult result = verifyAndAudit(
          Optional.ofNullable(stored).map(s -> s.passwordHash), raw, hashing,
          credentials.username());
      CredentialVerificationUnavailableException.throwIfUnavailable(result);
      if (stored == null || !(result instanceof CredentialVerificationResult.Verified verified)) {
        return Optional.empty();
      }
      return confirmVerified(credentials.username(), stored, raw, verified);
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
   * Completes a login whose password has just been verified against {@code stored}, the entry
   * read <em>before</em> the key derivation (SB40, CWE-367, CWE-362). The derivation runs
   * outside any lock and takes long; an administrator may have deleted the account, revoked a
   * role or replaced the password meanwhile. The result therefore refers to the state
   * <em>after</em> the verification:
   * <ul>
   *   <li>The entry is read again under the lock the mutators hold. If it is gone, or its
   *       password hash is no longer the one that was verified - the password was changed, or
   *       the account was deleted and created again under the same name, which yields a new
   *       random salt - the login fails. A concurrent deletion or role revocation takes
   *       precedence over the running login.</li>
   *   <li>Otherwise the user is returned as the directory holds it now, with the roles it has
   *       now, not the copy read before the derivation.</li>
   *   <li>A hash the configured policy calls outdated (JS-SEC-133) is upgraded. The new hash is
   *       computed outside the lock, so the expensive derivation does not block the
   *       administration calls, and written under the lock onto the <em>current</em> entry,
   *       so a deleted account is not restored and a revoked role does not come back.</li>
   * </ul>
   * The login has already succeeded against the stored hash, so an upgrade that fails keeps
   * the old hash. A legacy password the preferred algorithm cannot take - with a bcrypt policy
   * {@code BcryptInputTooLongException} for exactly 72 bytes or
   * {@code BcryptNulCharacterException} for U+0000 - ends up here as well: the user has to
   * choose a new password. Two logins of the same account that both upgrade an outdated hash
   * at the same moment cannot be told apart from a password change: the one that finishes
   * second fails and the user signs in again.
   */
  private Optional<User> confirmVerified(String username, StoredUser stored, char[] raw,
                                         CredentialVerificationResult.Verified verified) {
    RehashDecision.Required required =
        hashing.needsRehash(stored.passwordHash) instanceof RehashDecision.Required r ? r : null;
    Optional<PasswordHashResult> fresh =
        required == null ? Optional.empty() : upgradedHash(stored, raw);
    StoredUser current;
    synchronized (this) {
      current = byUsername.get(key(username));
      if (current == null || !current.passwordHash.equals(stored.passwordHash)) {
        return Optional.empty();
      }
      // SC113: the same key as the lookup, whatever spelling was typed
      fresh.ifPresent(hash -> byUsername.put(key(username),
          new StoredUser(current.username, current.user, hash.encodedHash())));
    }
    fresh.ifPresent(hash -> auditRehash(username, verified, required, hash));
    return Optional.of(current.user);
  }

  /** Hashes the verified password with the preferred algorithm; empty if that fails (logged). */
  private Optional<PasswordHashResult> upgradedHash(StoredUser stored, char[] raw) {
    try {
      return Optional.of(hashing.hash(raw));
    } catch (RuntimeException rehashFailure) {
      HasLogger.staticLogger().warn("The password hash of user id {} could not be upgraded "
          + "({}); the user has to choose a new password.",
          stored.user.id(), rehashFailure.getClass().getSimpleName());
      return Optional.empty();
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
    requireNewIdentity(username, user);
    byUsername.put(key(username), new StoredUser(username, user, passwordHash));
    byId.put(user.id(), user);
    highestIssuedId = user.id();
  }

  /**
   * {@inheritDoc}
   *
   * <p>RF07, SC119 (CWE-400): the key derivation runs outside the directory's lock. The name is
   * checked under the lock before the hash is derived and again when the account is stored; the
   * id is drawn only in that last step, so two parallel creations never get the same id, and a
   * login waits for no creation. {@code UserCreated} is audited once the lock is released.
   */
  @Override
  public Result<User, UserDirectoryError> createUser(String username, String plaintextPassword,
                                                     String name, Set<AuthorizationRole> roles,
                                                     String actorId) {
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(plaintextPassword, "plaintextPassword");
    Objects.requireNonNull(name, "name");
    Objects.requireNonNull(roles, "roles");
    // SL066: the policy first, outside the lock - the breach check may wait for the network
    if (!passesPasswordPolicy(plaintextPassword)) {
      return Result.failure(UserDirectoryError.PASSWORD_POLICY_VIOLATION);
    }
    EnumSet<AuthorizationRole> roleSet = EnumSet.noneOf(AuthorizationRole.class);
    roleSet.addAll(roles);
    synchronized (this) {
      if (byUsername.containsKey(key(username))) {
        return Result.failure(UserDirectoryError.USERNAME_TAKEN);
      }
    }
    String hash = hashOf(plaintextPassword);
    User created;
    Instant at;
    synchronized (this) {
      // the name may have been taken while the hash was derived (RF07, SC119)
      if (byUsername.containsKey(key(username))) {
        return Result.failure(UserDirectoryError.USERNAME_TAKEN);
      }
      // RF10: the id is drawn here, under the lock that stores the account
      created = new User(highestIssuedId + 1, name, roleSet);
      store(username, hash, created);
      at = Instant.now(Clock.systemUTC());
    }
    audit(new UserCreated(at, username, firstRoleOf(created), actorId));
    return Result.success(created);
  }

  /**
   * {@inheritDoc}
   *
   * <p>RF07, SC119 (CWE-400): the key derivation runs outside the directory's lock. The name and
   * the id are checked before the hash is derived and again when the account is stored; a name
   * or id taken meanwhile is refused with {@link IllegalStateException}, and nothing is stored.
   * {@code UserCreated} is audited once the lock is released.
   */
  @Override
  public void addUser(String username, String plaintextPassword, User user) {
    Objects.requireNonNull(username);
    Objects.requireNonNull(plaintextPassword);
    Objects.requireNonNull(user);
    synchronized (this) {
      requireNewIdentity(username, user);
    }
    String hash = hashOf(plaintextPassword);
    Instant at;
    synchronized (this) {
      store(username, hash, user);
      at = Instant.now(Clock.systemUTC());
    }
    // SL114: the start accounts are the system's - the only accounts audited without an actor
    audit(new UserCreated(at, username, firstRoleOf(user), null));
  }

  /**
   * Derives the hash of {@code plaintextPassword} - the key derivation the callers run outside
   * the lock (RF07, SC119) - and clears the copy of the password.
   */
  private String hashOf(String plaintextPassword) {
    char[] raw = plaintextPassword.toCharArray();
    try {
      return hashing.hash(raw).encodedHash();
    } finally {
      Arrays.fill(raw, '\0');
    }
  }

  /**
   * Stores an account whose hash was derived outside the lock, after the name and the id were
   * checked again (RF07, RF10, SB38-B): an account is never replaced, and an id is never issued
   * twice. The caller holds the lock and audits the creation once it is released.
   */
  private void store(String username, String hash, User user) {
    requireNewIdentity(username, user);
    byUsername.put(key(username), new StoredUser(username, user, hash));
    byId.put(user.id(), user);
    highestIssuedId = user.id();
  }

  @Override
  public synchronized Result<User, UserDirectoryError> deleteUser(Long id, String actorId) {
    User current = id == null ? null : byId.get(id);
    if (current == null) {
      return Result.failure(UserDirectoryError.UNKNOWN_USER);
    }
    if (isLastAdministrator(current)) {
      return Result.failure(UserDirectoryError.LAST_ADMINISTRATOR);
    }
    // SC113: the spelling the account was registered with, not the canonical key
    String username = byUsername.values().stream()
        .filter(stored -> stored.user.equals(current))
        .map(StoredUser::username)
        .findFirst().orElse(null);
    byId.remove(id);
    byUsername.values().removeIf(stored -> stored.user.equals(current));
    if (username != null) {
      audit(new UserDeleted(Instant.now(Clock.systemUTC()), username, actorId));
    }
    return Result.success(current);
  }

  @Override
  public synchronized Result<User, UserDirectoryError> assignRole(Long id, AuthorizationRole role,
                                                                  String actorId) {
    Objects.requireNonNull(role, "role");
    User current = id == null ? null : byId.get(id);
    if (current == null) {
      return Result.failure(UserDirectoryError.UNKNOWN_USER);
    }
    if (current.roles().contains(role)) {
      return Result.success(current);
    }
    EnumSet<AuthorizationRole> next = roleSetOf(current);
    next.add(role);
    User changed = new User(current.id(), current.name(), next);
    replace(current, changed);
    audit(new RoleAssigned(Instant.now(Clock.systemUTC()),
        current.id().toString(), role.name(), actorId));
    return Result.success(changed);
  }

  @Override
  public synchronized Result<User, UserDirectoryError> revokeRole(Long id, AuthorizationRole role,
                                                                  String actorId) {
    Objects.requireNonNull(role, "role");
    User current = id == null ? null : byId.get(id);
    if (current == null) {
      return Result.failure(UserDirectoryError.UNKNOWN_USER);
    }
    if (!current.roles().contains(role)) {
      return Result.success(current);
    }
    if (role == AuthorizationRole.ADMIN && isLastAdministrator(current)) {
      return Result.failure(UserDirectoryError.LAST_ADMINISTRATOR);
    }
    EnumSet<AuthorizationRole> next = roleSetOf(current);
    next.remove(role);
    User changed = new User(current.id(), current.name(), next);
    replace(current, changed);
    audit(new RoleRevoked(Instant.now(Clock.systemUTC()),
        current.id().toString(), role.name(), actorId));
    return Result.success(changed);
  }

  @Override
  public synchronized long highestIssuedId() {
    return highestIssuedId;
  }

  @Override
  public PasswordHashingService hashingService() {
    return hashing;
  }

  @Override
  public PasswordPolicy passwordPolicy() {
    return passwordPolicy;
  }

  /** SL066: whether {@code plaintextPassword} passes the policy; the copy is overwritten. */
  private boolean passesPasswordPolicy(String plaintextPassword) {
    char[] raw = plaintextPassword.toCharArray();
    try {
      return passwordPolicy.validate(raw).valid();
    } finally {
      Arrays.fill(raw, '\0');
    }
  }

  /**
   * Refuses a user name in use and an id that is not above the highest id ever issued (RF10):
   * an account is never replaced, and the id of a deleted account never comes back. The caller
   * holds the lock.
   */
  private void requireNewIdentity(String username, User user) {
    Objects.requireNonNull(user.id(), "user.id");
    if (byUsername.containsKey(key(username))) {
      throw new IllegalStateException("user already exists: " + username);
    }
    if (user.id() <= highestIssuedId) {
      throw new IllegalStateException("user id " + user.id()
          + " is not above the highest id ever issued (" + highestIssuedId + ")");
    }
  }

  /**
   * Whether {@code user} is the only account with the {@code ADMIN} role (SB38-B). The caller
   * holds the lock.
   */
  private boolean isLastAdministrator(User user) {
    return user.roles().contains(AuthorizationRole.ADMIN)
        && byUsername.values().stream()
            .filter(stored -> stored.user.roles().contains(AuthorizationRole.ADMIN))
            .count() <= 1;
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
    byUsername.replaceAll((k, stored) -> stored.user.equals(oldUser)
        ? new StoredUser(stored.username, newUser, stored.passwordHash)
        : stored);
  }

  private static void audit(eu.jsentinel.jcustos.audit.AuditEvent event) {
    try {
      JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
      sink.publish(event);
    } catch (RuntimeException ignored) {
      // audit must never block user-management calls
    }
  }

  /**
   * The key of {@link #byUsername} for {@code username} (SC113): its canonical form, the key
   * the login throttle counts on.
   */
  private String key(String username) {
    return canonicalizer.canonicalize(username);
  }

  /**
   * One account as the directory keeps it: the spelling it was registered with (SC113), the
   * account and its hash. {@link #toString()} masks the hash (SL070, CWE-532): the generated
   * form would print it into any log line that formats the record.
   */
  private record StoredUser(String username, User user, String passwordHash) {
    @Override
    public String toString() {
      return "StoredUser[username=" + username + ", user=" + user + ", passwordHash=***]";
    }
  }
}
