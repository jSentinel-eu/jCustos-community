package eu.jsentinel.jcustos.demo.skill.rest.security.model;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.PasswordChanged;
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
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import eu.jsentinel.jcustos.demo.skill.rest.security.roles.AuthorizationRole;

import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import java.util.stream.Stream;

/**
 * In-memory {@link UserDirectory}.
 *
 * <p>Passwords are hashed and verified through the credential pipeline
 * the bootstrap configured ({@code JCustosServiceResolver.credentialHashingService()},
 * looked up per call, so the directory may be created before
 * {@code install()}). A hash that the pipeline reports as outdated is
 * replaced on the next successful login.
 *
 * <p>The directory starts <strong>empty</strong>. The fixed-password
 * demo accounts
 * <ul>
 *   <li>{@code admin / admin} — ADMIN + USER roles</li>
 *   <li>{@code user / user} — USER role only</li>
 * </ul>
 * exist only when the development switch
 * {@value #INSECURE_SEED_ACCOUNTS_PROPERTY}{@code =true} is set, and the
 * server refuses to start with it outside {@code DEVELOPMENT} mode.
 *
 * <p>Every account carries a credential version (SB38-C): drawn from a
 * directory-wide counter when the account is added and on every password
 * change, dropped on deletion, kept when an outdated hash is replaced.
 * {@link #verifyCredentials(Credentials)} reads it together with the hash,
 * and {@link #isCredentialVersionCurrent(VerifiedLogin)} lets a login find
 * out whether either changed while the key derivation was running.
 *
 * <p>No key derivation runs under the directory's lock (RF07, CWE-400),
 * since 00.85.00: the REST server runs its handlers in parallel, and every
 * login reads its account under that lock. {@link #addUser},
 * {@link #createUser} and {@link #changePassword} check the name or id under
 * the lock, derive the hash outside it and check again before they store
 * it. A password change is stored only for the account it was asked for:
 * not when that account was deleted meanwhile, nor when another account was
 * added under its id. An outdated hash is replaced only over the hash that
 * was verified; the audit events of these calls are published once the
 * lock is released.
 *
 * <p>One account per canonical name (SC113, JS-SEC-123, CWE-178): the
 * directory keys its accounts by {@link SubjectKeyCanonicalizer#canonicalize(String)}
 * of the name - by default NFKC, lower case, trimmed - the same key the
 * login throttle counts on. {@code Alice}, {@code alice } or a full-width
 * {@code alice} next to {@code alice} are refused as
 * {@link UserDirectoryError#USERNAME_TAKEN}, and {@code ALICE} with the
 * right password signs in to {@code alice}. Until 00.86.00 the directory
 * compared names exactly: a second account {@code Alice} shared the failure
 * counter of {@code alice}, and its owner reset that counter with every
 * sign-in. The registered spelling is kept for display and audit events. A
 * canonicaliser of your own must be passed to this directory <em>and</em>
 * to the login throttle ({@code .bruteForce(...)}); otherwise the gap opens
 * again.
 *
 * <strong>Migrate to the InitialAdminBootstrapService token flow
 * ({@code jcustos-rest-persistence}) before any deployment.</strong>
 */
public final class InMemoryUserDirectory implements UserDirectory, HasLogger {

  /**
   * Development switch for the fixed-password demo accounts. Off by default
   * (JS-SEC-137): a copied server must not be administrable with
   * {@code admin/admin}.
   */
  public static final String INSECURE_SEED_ACCOUNTS_PROPERTY = "jcustos.demo.insecure-seed-accounts";

  private final Supplier<PasswordHashingService> hashing;
  /** Maps a user name to the key of {@link #byUsername} (SC113). */
  private final SubjectKeyCanonicalizer canonicalizer;
  /** Accounts by canonical name ({@link #key(String)}); each keeps its registered spelling. */
  private final Map<String, StoredUser> byUsername = new ConcurrentHashMap<>();
  private final Map<Long, User> byId = new ConcurrentHashMap<>();
  /** The highest id ever held; never goes down, so ids are not reused (SB38). Guarded by {@code this}. */
  private long highestIssuedId;
  /**
   * The credential version of each account (SB38-C). Values come from
   * {@link #credentialSequence}, so an id that is added again never gets back
   * a value it had before. Guarded by {@code this}.
   */
  private final Map<Long, Long> credentialVersions = new HashMap<>();
  /** The last credential version handed out. Guarded by {@code this}. */
  private long credentialSequence;
  /**
   * The generation of each account (RF07): the credential version it got
   * when it was added. Password and role changes keep it, a deletion drops
   * it, so an account added again under the same id never has the
   * generation of the one before. Guarded by {@code this}.
   */
  private final Map<Long, Long> generations = new HashMap<>();

  /**
   * Hashes through the pipeline the bootstrap configured; names are compared
   * with {@link SubjectKeyCanonicalizer#defaults()}, as the default login
   * throttle does.
   */
  public InMemoryUserDirectory() {
    this.hashing = JCustosServiceResolver::credentialHashingService;
    this.canonicalizer = SubjectKeyCanonicalizer.defaults();
  }

  /** Hashes through {@code hashingService} — for tests and explicit wiring. */
  public InMemoryUserDirectory(PasswordHashingService hashingService) {
    this(hashingService, SubjectKeyCanonicalizer.defaults());
  }

  /**
   * Hashes through {@code hashingService} and compares names with
   * {@code canonicalizer} (SC113). Pass the same instance to the login
   * throttle.
   *
   * @param hashingService the hashing pipeline
   * @param canonicalizer  decides which spellings of a user name are the same account
   */
  public InMemoryUserDirectory(PasswordHashingService hashingService,
                               SubjectKeyCanonicalizer canonicalizer) {
    Objects.requireNonNull(hashingService, "hashingService");
    this.hashing = () -> hashingService;
    this.canonicalizer = Objects.requireNonNull(canonicalizer, "canonicalizer");
  }

  /** @return whether {@value #INSECURE_SEED_ACCOUNTS_PROPERTY} is set to {@code true} */
  public static boolean insecureSeedAccountsRequested() {
    return Boolean.getBoolean(INSECURE_SEED_ACCOUNTS_PROPERTY);
  }

  /**
   * Adds the fixed-password demo accounts. <strong>Development only.</strong>
   * Called by {@link UserDirectoryProvider} when
   * {@value #INSECURE_SEED_ACCOUNTS_PROPERTY} is set.
   */
  public void seedInsecureDemoAccounts() {
    logger().warn("{}=true: seeding fixed-password demo accounts - local development only",
        INSECURE_SEED_ACCOUNTS_PROPERTY);
    addUser("admin", "admin",
        new User(1L, "Administrator",
            EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)));
    addUser("user", "user",
        new User(2L, "Regular User",
            EnumSet.of(AuthorizationRole.USER)));
  }

  @Override
  public Optional<VerifiedLogin> verifyCredentials(Credentials credentials) {
    if (credentials == null
        || credentials.username() == null
        || credentials.password() == null) {
      return Optional.empty();
    }
    PasswordHashingService service = hashing.get();
    char[] raw = credentials.password().toCharArray();
    try {
      // SB38-C: the hash and its credential version are read together
      Optional<Candidate> candidate = candidate(credentials.username());
      StoredUser stored = candidate.map(Candidate::stored).orElse(null);
      // CWE-208: an unknown name costs one KDF run, like a wrong password.
      // SB19: the outcome is audited when the bootstrap registered a publisher.
      CredentialVerificationResult result = verifyAndAudit(
          Optional.ofNullable(stored).map(s -> s.passwordHash), raw, service,
          credentials.username());
      // JS-SEC-126: "could not verify" is not "wrong" - the caller answers "try again later".
      CredentialVerificationUnavailableException.throwIfUnavailable(result);
      if (stored == null || !(result instanceof CredentialVerificationResult.Verified verified)) {
        return Optional.empty();
      }
      if (service.needsRehash(stored.passwordHash) instanceof RehashDecision.Required required) {
        rehash(credentials.username(), stored, raw, service, verified, required);
      }
      return Optional.of(new VerifiedLogin(stored.user, candidate.get().credentialVersion()));
    } finally {
      Arrays.fill(raw, '\0');
    }
  }

  @Override
  public synchronized boolean isCredentialVersionCurrent(VerifiedLogin verified) {
    Long current = verified == null ? null : credentialVersions.get(verified.user().id());
    return current != null && current == verified.credentialVersion();
  }

  /**
   * The account named {@code username} and its credential version, read
   * under the lock the mutators hold (SB38-C), or empty for an unknown name.
   */
  private synchronized Optional<Candidate> candidate(String username) {
    StoredUser stored = byUsername.get(key(username));
    if (stored == null) {
      return Optional.empty();
    }
    return Optional.of(new Candidate(stored, credentialVersions.getOrDefault(stored.user.id(), 0L)));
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
   * Replaces an outdated hash after a successful login. A failure keeps the
   * old hash and the login: a provider can refuse a legacy password for the
   * new parameters (bcrypt: longer than 71 bytes or containing U+0000,
   * JS-SEC-133) — such a user has to choose a new password.
   */
  private void rehash(String username, StoredUser stored, char[] raw,
                      PasswordHashingService service,
                      CredentialVerificationResult.Verified verified,
                      RehashDecision.Required required) {
    try {
      PasswordHashResult fresh = service.hash(raw);
      // SC113: the same key as the lookup, whatever spelling was typed
      StoredUser replaced = byUsername.computeIfPresent(key(username), (k, current) ->
          current == stored
              ? new StoredUser(stored.username, stored.user, fresh.encodedHash())
              : current);
      if (replaced != null && fresh.encodedHash().equals(replaced.passwordHash)) {
        auditRehash(username, verified, required, fresh);
      }
    } catch (RuntimeException failure) {
      logger().warn("Password hash of user id {} could not be upgraded ({}); "
          + "the user has to choose a new password", stored.user.id(), failure.getClass().getName());
    }
  }

  @Override
  public Optional<User> findById(Long id) {
    return id == null ? Optional.empty() : Optional.ofNullable(byId.get(id));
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
    if (byUsername.containsKey(key(username))) {
      throw new IllegalStateException("user already exists: " + username);
    }
    if (byId.containsKey(user.id())) {
      throw new IllegalStateException("user id already exists: " + user.id());
    }
    byUsername.put(key(username), new StoredUser(username, user, passwordHash));
    byId.put(user.id(), user);
    highestIssuedId = Math.max(highestIssuedId, user.id());
    credentialVersions.put(user.id(), ++credentialSequence);
    generations.put(user.id(), credentialSequence);
  }

  /**
   * SB38: refuses a taken name; the id is drawn from the highest id ever held
   * when the account is stored. RF07: the hash is derived outside the lock,
   * and {@code UserCreated} is audited once the lock is released.
   */
  @Override
  public Result<User, UserDirectoryError> createUser(String username,
                                                     String plaintextPassword,
                                                     String name,
                                                     Set<AuthorizationRole> roles,
                                                     String actorId) {
    Objects.requireNonNull(username);
    Objects.requireNonNull(plaintextPassword);
    Objects.requireNonNull(name, "name");
    Objects.requireNonNull(roles, "roles");
    EnumSet<AuthorizationRole> roleSet = EnumSet.noneOf(AuthorizationRole.class);
    roleSet.addAll(roles);
    synchronized (this) {
      if (byUsername.containsKey(key(username))) {
        return Result.failure(UserDirectoryError.USERNAME_TAKEN);
      }
    }
    String hash = hashOf(plaintextPassword);
    Result<User, UserDirectoryError> stored;
    Instant at;
    synchronized (this) {
      stored = store(username, hash, new User(highestIssuedId + 1, name, roleSet));
      at = Instant.now(Clock.systemUTC());
    }
    return auditCreated(stored, username, at, actorId);
  }

  /**
   * SB38: refuses a taken name or id before hashing; an existing account,
   * its hash and its tokens are never replaced. RF07: the hash is derived
   * outside the lock, and the name and id are checked again before the
   * account is stored, in case a parallel request took them meanwhile;
   * {@code UserCreated} is audited once the lock is released.
   */
  @Override
  public Result<User, UserDirectoryError> addUser(String username,
                                                  String plaintextPassword,
                                                  User user) {
    Objects.requireNonNull(username);
    Objects.requireNonNull(plaintextPassword);
    Objects.requireNonNull(user);
    Objects.requireNonNull(user.id(), "user.id");
    synchronized (this) {
      Optional<UserDirectoryError> taken = takenBy(username, user.id());
      if (taken.isPresent()) {
        return Result.failure(taken.get());
      }
    }
    String hash = hashOf(plaintextPassword);
    Result<User, UserDirectoryError> stored;
    Instant at;
    synchronized (this) {
      stored = store(username, hash, user);
      at = Instant.now(Clock.systemUTC());
    }
    // SL113: the start accounts are the system's - the only accounts audited without an actor
    return auditCreated(stored, username, at, null);
  }

  /**
   * RF07: the hash is derived outside the lock; the change is stored only
   * when the account it was asked for still exists - not deleted meanwhile,
   * and not replaced by another account added under the same id - otherwise
   * it is refused with {@link UserDirectoryError#UNKNOWN_USER}. A role change
   * meanwhile does not refuse it. {@code PasswordChanged} is audited once the
   * lock is released.
   */
  @Override
  public Result<User, UserDirectoryError> changePassword(Long id, String plaintextPassword) {
    Objects.requireNonNull(plaintextPassword, "plaintextPassword");
    Long generation;
    synchronized (this) {
      generation = usernameOf(id).isPresent() ? generations.get(id) : null;
    }
    if (generation == null) {
      return Result.failure(UserDirectoryError.UNKNOWN_USER);
    }
    String hash = hashOf(plaintextPassword);
    String username;
    User user;
    Instant at;
    synchronized (this) {
      Optional<String> current = usernameOf(id);
      if (current.isEmpty() || !generation.equals(generations.get(id))) {
        return Result.failure(UserDirectoryError.UNKNOWN_USER);
      }
      username = current.get();
      user = byId.get(id);
      byUsername.put(key(username), new StoredUser(username, user, hash));
      // SB38-C: a login that checked the old password hands out no token
      credentialVersions.put(id, ++credentialSequence);
      at = Instant.now(Clock.systemUTC());
    }
    audit(new PasswordChanged(at, username));
    return Result.success(user);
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
    Optional<String> username = usernameOf(id);
    byId.remove(id);
    byUsername.values().removeIf(stored -> stored.user.equals(current));
    // SB38-C: a login that checked the password meanwhile hands out no token
    credentialVersions.remove(id);
    // RF07: a password change that read this account is not applied to a successor
    generations.remove(id);
    username.ifPresent(name -> audit(new UserDeleted(Instant.now(Clock.systemUTC()), name, actorId)));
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
  public PasswordHashingService hashingService() {
    return hashing.get();
  }

  /** Test seam: the stored hash of {@code username}, or empty. */
  public Optional<String> storedPasswordHash(String username) {
    StoredUser stored = username == null ? null : byUsername.get(key(username));
    return stored == null ? Optional.empty() : Optional.of(stored.passwordHash);
  }

  /**
   * Derives the hash of {@code plaintextPassword} - the key derivation the
   * callers run outside the lock (RF07) - and clears the copy of the password.
   */
  private String hashOf(String plaintextPassword) {
    char[] raw = plaintextPassword.toCharArray();
    try {
      return hashing.get().hash(raw).encodedHash();
    } finally {
      Arrays.fill(raw, '\0');
    }
  }

  /** The reason {@code username} or {@code id} cannot be added (SB38), or empty. The caller holds the lock. */
  private Optional<UserDirectoryError> takenBy(String username, Long id) {
    if (byUsername.containsKey(key(username))) {
      return Optional.of(UserDirectoryError.USERNAME_TAKEN);
    }
    if (byId.containsKey(id)) {
      return Optional.of(UserDirectoryError.ID_TAKEN);
    }
    return Optional.empty();
  }

  /**
   * Stores an account whose hash was derived outside the lock, unless its
   * name or id was taken meanwhile (SB38, RF07). The caller holds the lock
   * and audits the creation through {@link #auditCreated} once it is released.
   */
  private Result<User, UserDirectoryError> store(String username, String hash, User user) {
    Optional<UserDirectoryError> taken = takenBy(username, user.id());
    if (taken.isPresent()) {
      return Result.failure(taken.get());
    }
    byUsername.put(key(username), new StoredUser(username, user, hash));
    byId.put(user.id(), user);
    highestIssuedId = Math.max(highestIssuedId, user.id());
    credentialVersions.put(user.id(), ++credentialSequence);
    generations.put(user.id(), credentialSequence);
    return Result.success(user);
  }

  /**
   * Audits a stored account as {@code UserCreated}, stamped with {@code at} -
   * the time it was stored - outside the lock (RF07), with {@code actorId} as
   * {@code createdBy} (SL113), and returns {@code stored}.
   */
  private static Result<User, UserDirectoryError> auditCreated(Result<User, UserDirectoryError> stored,
                                                               String username, Instant at,
                                                               String actorId) {
    if (stored.isSuccess()) {
      audit(new UserCreated(at, username, firstRoleOf(stored.getOrThrow()), actorId));
    }
    return stored;
  }

  /** Whether {@code user} is the only account with the {@code ADMIN} role (SB38). */
  private boolean isLastAdministrator(User user) {
    return user.roles().contains(AuthorizationRole.ADMIN)
        && byUsername.values().stream()
            .filter(stored -> stored.user.roles().contains(AuthorizationRole.ADMIN))
            .count() <= 1;
  }

  private Optional<String> usernameOf(Long id) {
    User user = id == null ? null : byId.get(id);
    if (user == null) {
      return Optional.empty();
    }
    // SC113: the spelling the account was registered with, not the canonical key
    return byUsername.values().stream()
        .filter(stored -> stored.user.equals(user))
        .map(StoredUser::username)
        .findFirst();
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
   * The key of {@link #byUsername} for {@code username} (SC113): its canonical
   * form, the key the login throttle counts on.
   */
  private String key(String username) {
    return canonicalizer.canonicalize(username);
  }

  /**
   * One account as the directory keeps it: the spelling it was registered with
   * (SC113), the account and its hash. {@link #toString()} masks the hash (SL070,
   * CWE-532): the generated form would print it into any log line that formats the record.
   */
  private record StoredUser(String username, User user, String passwordHash) {
    @Override
    public String toString() {
      return "StoredUser[username=" + username + ", user=" + user + ", passwordHash=***]";
    }
  }

  /** An account and the credential version read with it (SB38-C). */
  private record Candidate(StoredUser stored, long credentialVersion) {
  }
}
