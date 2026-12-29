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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.stream.Stream;

/**
 * Persistent {@link UserDirectory} backed by an injected
 * {@link UserDirectoryPersistence} — usually
 * {@link EclipseStoreUserDirectoryPersistence} in production,
 * {@link InMemoryUserDirectoryPersistence} in tests.
 *
 * <p>The directory keeps an in-memory working copy
 * ({@code byUsername} / {@code byId}) for fast reads. Every mutation
 * is all or nothing (SB77, CWE-460): it is applied to a copy, the copy
 * is saved, and only a save that returns puts it in place. A save that
 * fails leaves the working copy as it was - a revoked role, a deleted
 * account or a first administrator is never in effect in memory while
 * the storage still holds the old state, and does not reappear after
 * a restart. Such failures are logged at {@code ERROR} <em>before</em>
 * the exception propagates, so callers (e.g.
 * {@code InitialAdminBootstrapService}) that catch blanket
 * {@code RuntimeException} still leave a diagnostic trail.
 *
 * <p>One account per canonical name (SC113, JS-SEC-123, CWE-178): accounts
 * are found and refused by {@link SubjectKeyCanonicalizer#canonicalize(String)}
 * of the name - by default NFKC, lower case, trimmed - the same key the
 * login throttle counts on. {@code Alice}, {@code alice } or a full-width
 * {@code alice} next to {@code alice} are refused as a name in use, and
 * {@code ALICE} with the right password signs in to {@code alice}. The
 * storage keeps the spelling each account was registered with, so its format
 * is unchanged. A stored state in which two accounts have the same canonical
 * name refuses the start with an {@link IllegalStateException} that names
 * their ids - rename or delete one of them; merging them silently would drop
 * an account. Until 00.86.00 the directory compared names exactly: a second
 * account {@code Alice} shared the failure counter of {@code alice}, and its
 * owner reset that counter with every sign-in. A canonicaliser of your own
 * must be passed to this directory <em>and</em> to the login throttle;
 * otherwise the gap opens again.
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
 *
 * <p>A successful login returns the user, and upgrades an outdated hash, as the directory
 * holds the account <em>after</em> the key derivation, not as it was read before it (SB40,
 * CWE-367): an account deleted or a role revoked while the password was being checked takes
 * precedence over the running login and is never written back.
 *
 * <p>Ids are never issued twice (RF10, CWE-694): {@link #createUser} takes the next id above the
 * highest one the directory has ever issued, under the directory's lock, and a caller-chosen id
 * at or below that mark is refused. The mark is saved with every snapshot
 * ({@link UserDirectoryPersistence#save(Map, long)}) and read back on start, so a restart does
 * not lower it either; a persistence that keeps no mark falls back to the highest stored id. A
 * session that a deletion missed therefore never resolves to the roles of an account created
 * later.
 *
 * <p>No key derivation runs under the directory's lock (RF07, SC119, CWE-400): every successful
 * login takes that lock briefly to confirm the account (SB40), so a creation that hashed a
 * password while holding it would stall the logins of everyone else for a whole derivation.
 * {@link #createUser} and {@link #addUser} check the name, derive the hash without the lock, and
 * check the name and the id again when they save the account. Until 00.86.00 both derived the
 * hash under the lock. The save itself stays under the lock (SB77).
 *
 * <p>An account is never replaced, and the last administrator stays (SB38-B, CWE-694,
 * CWE-754): a taken user name is refused, and the last account with the {@code ADMIN} role can
 * neither be deleted nor lose that role. Without that refusal a directory without an
 * administrator would make the first-administrator setup required again. The checks run under
 * the directory's lock, so two administrators who remove each other at the same moment cannot
 * both succeed, and a refused change saves and audits nothing.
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
 */
public final class PersistentUserDirectory implements UserDirectory, HasLogger {

  private final UserDirectoryPersistence persistence;
  private final PasswordHashingService hashing;
  private final PasswordPolicy passwordPolicy;
  private final Map<String, StoredUser> byUsername = new ConcurrentHashMap<>();
  /** Maps a user name to its canonical key (SC113). */
  private final SubjectKeyCanonicalizer canonicalizer;
  /**
   * The canonical key of every account, mapped to the spelling it is stored
   * under in {@code byUsername} (SC113). Replaced together with
   * {@code byUsername}.
   */
  private final Map<String, String> registeredNames = new ConcurrentHashMap<>();
  private final Map<Long, User> byId = new ConcurrentHashMap<>();
  /** The highest id ever issued; never goes down, so no id is reused (RF10). Guarded by {@code this}. */
  private long highestIssuedId;

  /**
   * Names are compared with {@link SubjectKeyCanonicalizer#defaults()}, as the
   * default login throttle does.
   *
   * @param persistence the storage
   * @param hashing     the credential pipeline to hash and verify with
   * @throws IllegalStateException when two stored accounts have the same canonical name (SC113)
   */
  public PersistentUserDirectory(UserDirectoryPersistence persistence,
                                 PasswordHashingService hashing) {
    this(persistence, hashing, SubjectKeyCanonicalizer.defaults());
  }

  /**
   * @param persistence   the storage
   * @param hashing       the credential pipeline to hash and verify with
   * @param canonicalizer decides which spellings of a user name are the same account (SC113);
   *                      pass the same instance to the login throttle
   * @throws IllegalStateException when two stored accounts have the same canonical name
   */
  public PersistentUserDirectory(UserDirectoryPersistence persistence,
                                 PasswordHashingService hashing,
                                 SubjectKeyCanonicalizer canonicalizer) {
    this.persistence = Objects.requireNonNull(persistence, "persistence");
    this.hashing = Objects.requireNonNull(hashing, "hashing");
    this.passwordPolicy = BootstrapBuilder.accountPasswordPolicy();
    this.canonicalizer = Objects.requireNonNull(canonicalizer, "canonicalizer");
    Map<String, StoredUser> snapshot = persistence.load();
    // SC113: refuse the start before anything is in effect when two stored accounts collide
    registeredNames.putAll(canonicalNames(snapshot));
    snapshot.forEach((username, stored) -> {
      byUsername.put(username, stored);
      byId.put(stored.user().id(), stored.user());
      highestIssuedId = Math.max(highestIssuedId, stored.user().id());
    });
    highestIssuedId = Math.max(highestIssuedId, persistence.loadHighestIssuedId());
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
      StoredUser stored = lookup(credentials.username());
      // Same derivation cost as a known name - no user enumeration by timing.
      // SB19: the outcome is audited when the bootstrap registered a publisher.
      CredentialVerificationResult result = verifyAndAudit(
          Optional.ofNullable(stored).map(s -> s.passwordHash()), raw, hashing,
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
   *   <li>A hash the configured policy calls outdated - a PBKDF2 hash under the Argon2id
   *       profile, a bcrypt hash without the terminator (JS-SEC-133) - is upgraded. The new
   *       hash is computed outside the lock, so the expensive derivation does not block the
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
        hashing.needsRehash(stored.passwordHash()) instanceof RehashDecision.Required r ? r : null;
    Optional<PasswordHashResult> fresh =
        required == null ? Optional.empty() : upgradedHash(stored, raw);
    StoredUser current;
    boolean upgraded;
    synchronized (this) {
      // SC113: the account is stored under its registered spelling, not the one typed
      String registered = registeredName(username);
      current = registered == null ? null : byUsername.get(registered);
      if (current == null || !current.passwordHash().equals(stored.passwordHash())) {
        return Optional.empty();
      }
      upgraded = fresh.map(hash -> storeUpgradedHash(registered, current, hash)).orElse(false);
    }
    if (upgraded) {
      fresh.ifPresent(hash -> auditRehash(username, verified, required, hash));
    }
    return Optional.of(current.user());
  }

  /**
   * Writes the upgraded hash onto the current entry and persists it. If the snapshot cannot be
   * saved, the new hash is not put in place, so memory and storage keep the same hash (SB77).
   * The caller holds the lock.
   */
  private boolean storeUpgradedHash(String username, StoredUser current, PasswordHashResult fresh) {
    try {
      commit(next -> next.put(username, new StoredUser(current.user(), fresh.encodedHash())),
          highestIssuedId);
      return true;
    } catch (RuntimeException saveFailure) {
      logger().warn("The upgraded password hash of user id {} could not be stored ({}); "
          + "the old hash stays in place.",
          current.user().id(), saveFailure.getClass().getSimpleName());
      return false;
    }
  }

  /** Hashes the verified password with the preferred algorithm; empty if that fails (logged). */
  private Optional<PasswordHashResult> upgradedHash(StoredUser stored, char[] raw) {
    try {
      return Optional.of(hashing.hash(raw));
    } catch (RuntimeException rehashFailure) {
      logger().warn("The password hash of user id {} could not be upgraded ({}); "
          + "the user has to choose a new password.",
          stored.user().id(), rehashFailure.getClass().getSimpleName());
      return Optional.empty();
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

  /**
   * {@inheritDoc}
   *
   * <p>RF07, SC119 (CWE-400): the key derivation runs outside the directory's lock. The name is
   * checked under the lock before the hash is derived and again when the account is stored; the
   * id is drawn only in that last step, so two parallel creations never get the same id, and a
   * login waits for no creation. The save stays under the lock (SB77): a save that fails installs
   * nothing and audits nothing. {@code UserCreated} is audited once the lock is released.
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
      if (nameTaken(username)) {
        return Result.failure(UserDirectoryError.USERNAME_TAKEN);
      }
    }
    String hash = hashOf(plaintextPassword);
    User created;
    Instant at;
    synchronized (this) {
      // the name may have been taken while the hash was derived (RF07, SC119)
      if (nameTaken(username)) {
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
   * {@code UserCreated} is audited once the lock is released, and only after a save that
   * returned (SB77).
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
   * twice. The change is saved all or nothing ({@link #commit}, SB77); a save that fails
   * propagates and installs nothing. The caller holds the lock and audits the creation once it
   * is released.
   */
  private void store(String username, String hash, User user) {
    requireNewIdentity(username, user);
    commit(next -> next.put(username, new StoredUser(user, hash)), user.id());
  }

  @Override
  public synchronized void registerWithHashedPassword(String username, String passwordHash, User user) {
    requireNewIdentity(username, user);
    commit(next -> next.put(username, new StoredUser(user, passwordHash)), user.id());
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
    String username = byUsername.entrySet().stream()
        .filter(e -> e.getValue().user().equals(current))
        .map(Map.Entry::getKey).findFirst().orElse(null);
    commit(next -> next.values().removeIf(stored -> stored.user().equals(current)), highestIssuedId);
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
    commit(accounts -> replace(accounts, current, changed), highestIssuedId);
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
    commit(accounts -> replace(accounts, current, changed), highestIssuedId);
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

  // ── Internal ───────────────────────────────────────────────────

  /**
   * Applies a change all or nothing (SB77, CWE-460, CWE-755). {@code change}
   * edits a copy of the accounts; the copy is saved together with
   * {@code nextHighestIssuedId}, and only a save that returns puts it in
   * place. A save that fails - an exception, or an error such as the one a
   * start without {@code --add-exports java.base/jdk.internal.misc=ALL-UNNAMED}
   * produces - leaves the in-memory state exactly as it was: what is in effect
   * is what is stored, a retry runs the change again, and a restart brings
   * back nothing that was reported as removed. The failure is logged with the
   * username inventory at {@code ERROR} before it propagates, so the
   * jCustos-Core's blanket
   * {@code RuntimeException → InternalError("could not persist
   * administrator")} catch doesn't swallow all diagnostic info; a
   * {@link VirtualMachineError} propagates without a log line. The caller
   * holds the lock.
   */
  private void commit(Consumer<Map<String, StoredUser>> change, long nextHighestIssuedId) {
    Map<String, StoredUser> next = new LinkedHashMap<>(byUsername);
    change.accept(next);
    // SC113: checked before the save, so a colliding state is never stored
    Map<String, String> nextNames = canonicalNames(next);
    try {
      persistence.save(new LinkedHashMap<>(next), nextHighestIssuedId);
    } catch (Throwable failure) {
      if (!(failure instanceof VirtualMachineError)) {
        logger().error("Failed to persist user directory; the change is not applied "
            + "({} user(s) in memory): {}", byUsername.size(), failure.toString(), failure);
      }
      throw failure;
    }
    install(next, nextNames);
    highestIssuedId = nextHighestIssuedId;
  }

  /**
   * Puts a saved state in place. Entries are added and replaced before the
   * ones that are gone are removed, so a reader without the lock never sees
   * an empty directory in between.
   */
  private void install(Map<String, StoredUser> next, Map<String, String> nextNames) {
    Map<Long, User> nextById = new LinkedHashMap<>();
    next.values().forEach(stored -> nextById.put(stored.user().id(), stored.user()));
    byUsername.putAll(next);
    byUsername.keySet().retainAll(next.keySet());
    registeredNames.putAll(nextNames);
    registeredNames.keySet().retainAll(nextNames.keySet());
    byId.putAll(nextById);
    byId.keySet().retainAll(nextById.keySet());
  }

  /**
   * Refuses a user name in use and an id that is not above the highest id ever issued (RF10):
   * an account is never replaced, and the id of a deleted account never comes back. The caller
   * holds the lock.
   */
  private void requireNewIdentity(String username, User user) {
    Objects.requireNonNull(user.id(), "user.id");
    if (nameTaken(username)) {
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
            .filter(stored -> stored.user().roles().contains(AuthorizationRole.ADMIN))
            .count() <= 1;
  }

  private static void replace(Map<String, StoredUser> accounts, User oldUser, User newUser) {
    accounts.replaceAll((username, stored) ->
        stored.user().equals(oldUser) ? new StoredUser(newUser, stored.passwordHash()) : stored);
  }

  // ── SC113: one account per canonical name ──────────────────────

  /** The canonical key of {@code username}, the key the login throttle counts on (SC113). */
  private String key(String username) {
    return canonicalizer.canonicalize(username);
  }

  /** Whether an account answers to {@code username} in any spelling (SC113). */
  private boolean nameTaken(String username) {
    return registeredNames.containsKey(key(username));
  }

  /** The spelling the account that answers to {@code username} is stored under, or {@code null}. */
  private String registeredName(String username) {
    return registeredNames.get(key(username));
  }

  /** The account that answers to {@code username} in any spelling, or {@code null} (SC113). */
  private StoredUser lookup(String username) {
    String registered = username == null ? null : registeredName(username);
    return registered == null ? null : byUsername.get(registered);
  }

  /**
   * The canonical key of every account in {@code accounts}, mapped to the name
   * it is stored under (SC113). Two accounts with the same key are refused with
   * an {@link IllegalStateException} that names their ids: merging them would
   * drop one of them, and keeping both would let them share one failure counter.
   */
  private Map<String, String> canonicalNames(Map<String, StoredUser> accounts) {
    Map<String, String> names = new LinkedHashMap<>();
    Map<String, List<Long>> collisions = new LinkedHashMap<>();
    for (Map.Entry<String, StoredUser> entry : accounts.entrySet()) {
      String canonical = key(entry.getKey());
      String previous = names.putIfAbsent(canonical, entry.getKey());
      if (previous != null) {
        collisions.computeIfAbsent(canonical, k -> new ArrayList<>(
                List.of(accounts.get(previous).user().id())))
            .add(entry.getValue().user().id());
      }
    }
    if (!collisions.isEmpty()) {
      throw new IllegalStateException("The user directory holds accounts whose names are the same"
          + " account for the login throttle (SC113), account ids " + collisions.values()
          + ": rename or delete all but one account of each group, then start again");
    }
    return names;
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
