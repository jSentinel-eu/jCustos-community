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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.function.Supplier;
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
 * <p>Passwords are hashed and verified through the credential pipeline
 * the bootstrap configured ({@code JCustosServiceResolver.credentialHashingService()},
 * looked up per call) — the same pipeline the first-admin bootstrap
 * hashes with, so the administrator it creates can log in (JS-SEC-134).
 * A hash the pipeline reports as outdated is replaced on the next
 * successful login.
 *
 * <p>Every account carries a credential version (SB38-C): drawn from a
 * directory-wide counter when the account is loaded or added and on every
 * password change that was saved, dropped on a saved deletion, kept when an
 * outdated hash is replaced. It lives in memory only - the open sessions it
 * guards do not survive a restart either. {@link #verifyCredentials(Credentials)}
 * reads it together with the hash, and
 * {@link #isCredentialVersionCurrent(VerifiedLogin)} lets a login find out
 * whether either changed while the key derivation was running.
 *
 * <p>No key derivation runs under the directory's lock (RF07, CWE-400),
 * since 00.85.00: the REST server runs its handlers in parallel, and every
 * login reads its account under that lock. {@link #addUser},
 * {@link #createUser} and {@link #changePassword} check the name or id under
 * the lock, derive the hash outside it and check again before they save it.
 * A password change is saved only for the account it was asked for: not
 * when that account was deleted meanwhile, nor when another account was
 * added under its id. An outdated hash is derived outside the lock and saved
 * only over the hash that was verified. Saving a change still happens under
 * the lock, so what is in effect is what is stored (SB77); the audit events
 * of these calls are published once the lock is released.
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
 */
public final class PersistentUserDirectory implements UserDirectory, HasLogger {

  private final UserDirectoryPersistence persistence;
  private final Supplier<PasswordHashingService> hashing;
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
  /**
   * The highest id ever held; persisted with every snapshot and never goes
   * down, so ids are not reused, also across restarts (SB38). Guarded by
   * {@code this}.
   */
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
   * when it was loaded or added. Password and role changes keep it, a saved
   * deletion drops it, so an account added again under the same id never
   * has the generation of the one before. Guarded by {@code this}.
   */
  private final Map<Long, Long> generations = new HashMap<>();

  /**
   * Hashes through the pipeline the bootstrap configured; names are compared
   * with {@link SubjectKeyCanonicalizer#defaults()}, as the login throttle of
   * {@code PersistenceBootstrapExtension} does.
   *
   * @throws IllegalStateException when two stored accounts have the same canonical name (SC113)
   */
  public PersistentUserDirectory(UserDirectoryPersistence persistence) {
    this(persistence, JCustosServiceResolver::credentialHashingService,
        SubjectKeyCanonicalizer.defaults());
  }

  /** Hashes through {@code hashingService} — for tests and explicit wiring. */
  public PersistentUserDirectory(UserDirectoryPersistence persistence,
                                 PasswordHashingService hashingService) {
    this(persistence, constant(hashingService), SubjectKeyCanonicalizer.defaults());
  }

  /**
   * Hashes through {@code hashingService} and compares names with
   * {@code canonicalizer} (SC113) - pass the same instance to the login throttle.
   *
   * @param persistence    the storage
   * @param hashingService the hashing pipeline
   * @param canonicalizer  decides which spellings of a user name are the same account
   * @throws IllegalStateException when two stored accounts have the same canonical name
   */
  public PersistentUserDirectory(UserDirectoryPersistence persistence,
                                 PasswordHashingService hashingService,
                                 SubjectKeyCanonicalizer canonicalizer) {
    this(persistence, constant(hashingService), canonicalizer);
  }

  private PersistentUserDirectory(UserDirectoryPersistence persistence,
                                  Supplier<PasswordHashingService> hashing,
                                  SubjectKeyCanonicalizer canonicalizer) {
    this.persistence = Objects.requireNonNull(persistence, "persistence");
    this.hashing = hashing;
    this.canonicalizer = Objects.requireNonNull(canonicalizer, "canonicalizer");
    Map<String, StoredUser> snapshot = persistence.load();
    // SC113: refuse the start before anything is in effect when two stored accounts collide
    registeredNames.putAll(canonicalNames(snapshot));
    long highest = persistence.loadHighestIssuedId();
    for (Map.Entry<String, StoredUser> entry : snapshot.entrySet()) {
      byUsername.put(entry.getKey(), entry.getValue());
      byId.put(entry.getValue().user().id(), entry.getValue().user());
      credentialVersions.put(entry.getValue().user().id(), ++credentialSequence);
      generations.put(entry.getValue().user().id(), credentialSequence);
      highest = Math.max(highest, entry.getValue().user().id());
    }
    this.highestIssuedId = highest;
    logger().info("PersistentUserDirectory loaded {} user(s)", snapshot.size());
  }

  // ── UserDirectory ──────────────────────────────────────────────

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
          Optional.ofNullable(stored).map(s -> s.passwordHash()), raw, service,
          credentials.username());
      // JS-SEC-126: "could not verify" is not "wrong" - the caller answers "try again later".
      CredentialVerificationUnavailableException.throwIfUnavailable(result);
      if (stored == null || !(result instanceof CredentialVerificationResult.Verified verified)) {
        return Optional.empty();
      }
      if (service.needsRehash(stored.passwordHash()) instanceof RehashDecision.Required required) {
        rehash(credentials.username(), stored, raw, service, verified, required);
      }
      return Optional.of(new VerifiedLogin(stored.user(), candidate.get().credentialVersion()));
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
    StoredUser stored = lookup(username);
    if (stored == null) {
      return Optional.empty();
    }
    return Optional.of(new Candidate(stored, credentialVersions.getOrDefault(stored.user().id(), 0L)));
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
   * JS-SEC-133) — such a user has to choose a new password. A new hash that
   * cannot be saved is not put in place either, so memory and storage keep
   * the same hash (SB77). RF07: the new hash is derived outside the lock and
   * saved only when the account still holds the hash that was verified.
   */
  private void rehash(String username, StoredUser stored, char[] raw,
                      PasswordHashingService service,
                      CredentialVerificationResult.Verified verified,
                      RehashDecision.Required required) {
    try {
      PasswordHashResult fresh = service.hash(raw);
      boolean replaced;
      synchronized (this) {
        // SC113: the account is stored under its registered spelling, not the one typed
        String registered = registeredName(username);
        replaced = registered != null && byUsername.get(registered) == stored;
        if (replaced) {
          commit(next -> next.put(registered, new StoredUser(stored.user(), fresh.encodedHash())),
              highestIssuedId);
        }
      }
      if (replaced) {
        auditRehash(username, verified, required, fresh);
      }
    } catch (RuntimeException failure) {
      logger().warn("Password hash of user id {} could not be upgraded ({}); "
          + "the user has to choose a new password", stored.user().id(), failure.getClass().getName());
    }
  }

  @Override
  public Optional<User> findById(Long id) {
    return id == null ? Optional.empty() : Optional.ofNullable(byId.get(id));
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
   * SB38: refuses a taken name; the id is drawn from the highest id ever held
   * when the account is saved. RF07: the hash is derived outside the lock,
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
      if (nameTaken(username)) {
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
   * account is saved, in case a parallel request took them meanwhile;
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

  @Override
  public synchronized void registerWithHashedPassword(String username, String passwordHash, User user) {
    if (nameTaken(username)) {
      throw new IllegalStateException("user already exists: " + username);
    }
    if (byId.containsKey(user.id())) {
      throw new IllegalStateException("user id already exists: " + user.id());
    }
    commit(next -> next.put(username, new StoredUser(user, passwordHash)),
        Math.max(highestIssuedId, user.id()));
    credentialVersions.put(user.id(), ++credentialSequence);
    generations.put(user.id(), credentialSequence);
  }

  /**
   * RF07: the hash is derived outside the lock; the change is saved only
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
      commit(next -> next.put(username, new StoredUser(user, hash)), highestIssuedId);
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
    commit(next -> next.values().removeIf(stored -> stored.user().equals(current)), highestIssuedId);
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
  public PasswordHashingService hashingService() {
    return hashing.get();
  }

  /** Test seam: the stored hash of {@code username}, or empty. */
  public Optional<String> storedPasswordHash(String username) {
    StoredUser stored = lookup(username);
    return stored == null ? Optional.empty() : Optional.of(stored.passwordHash());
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
    if (nameTaken(username)) {
      return Optional.of(UserDirectoryError.USERNAME_TAKEN);
    }
    if (byId.containsKey(id)) {
      return Optional.of(UserDirectoryError.ID_TAKEN);
    }
    return Optional.empty();
  }

  /**
   * Saves an account whose hash was derived outside the lock, unless its
   * name or id was taken meanwhile (SB38, RF07). The caller holds the lock
   * and audits the creation through {@link #auditCreated} once it is released.
   */
  private Result<User, UserDirectoryError> store(String username, String hash, User user) {
    Optional<UserDirectoryError> taken = takenBy(username, user.id());
    if (taken.isPresent()) {
      return Result.failure(taken.get());
    }
    commit(next -> next.put(username, new StoredUser(user, hash)),
        Math.max(highestIssuedId, user.id()));
    credentialVersions.put(user.id(), ++credentialSequence);
    generations.put(user.id(), credentialSequence);
    return Result.success(user);
  }

  /**
   * Audits a saved account as {@code UserCreated}, stamped with {@code at} -
   * the time it was saved - outside the lock (RF07), with {@code actorId} as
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

  private static void replace(Map<String, StoredUser> accounts, User oldUser, User newUser) {
    accounts.replaceAll((username, stored) ->
        stored.user().equals(oldUser) ? new StoredUser(newUser, stored.passwordHash()) : stored);
  }

  /** Whether {@code user} is the only account with the {@code ADMIN} role (SB38). */
  private boolean isLastAdministrator(User user) {
    return user.roles().contains(AuthorizationRole.ADMIN)
        && byUsername.values().stream()
            .filter(stored -> stored.user().roles().contains(AuthorizationRole.ADMIN))
            .count() <= 1;
  }

  private Optional<String> usernameOf(Long id) {
    User user = id == null ? null : byId.get(id);
    if (user == null) {
      return Optional.empty();
    }
    return byUsername.entrySet().stream()
        .filter(e -> e.getValue().user().equals(user))
        .map(Map.Entry::getKey)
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

  /** An account and the credential version read with it (SB38-C). */
  private record Candidate(StoredUser stored, long credentialVersion) {
  }

  private static Supplier<PasswordHashingService> constant(PasswordHashingService service) {
    Objects.requireNonNull(service, "hashingService");
    return () -> service;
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
