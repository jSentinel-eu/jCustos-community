package eu.jsentinel.jcustos.demo.skill.standalone.security.model;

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
import eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.BootstrapBuilder;
import eu.jsentinel.jcustos.demo.skill.standalone.security.roles.AuthorizationRole;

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
 * <p>{@link #addUser} applies the directory's password policy -
 * {@link BootstrapBuilder#accountPasswordPolicy()}, the rule of the first
 * administrator, with the application's own rule on top where a constructor
 * is given one - before it hashes (SL061), and never replaces an account:
 * a user name in use or an id at or below the highest id ever issued is
 * refused (SL062). The id high-water mark is saved with the accounts, so a
 * deleted account's id is not issued again after a restart either.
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
  /** The highest id ever issued; never goes down, so no id is reused (SL062). Guarded by {@code this}. */
  private long highestIssuedId;

  /**
   * Hashes through the pipeline the bootstrap configured and applies
   * {@link BootstrapBuilder#accountPasswordPolicy()}.
   */
  public PersistentUserDirectory(UserDirectoryPersistence persistence) {
    this(persistence, BootstrapBuilder.accountPasswordPolicy());
  }

  /**
   * Hashes through the pipeline the bootstrap configured and applies
   * {@code passwordPolicy} on top of the account policy to every password of
   * {@link #addUser}: {@link BootstrapBuilder#accountPasswordPolicy(PasswordPolicy)}
   * keeps the twelve-code-point floor and every extension's checks - in the
   * hardening layer the {@code PasswordPreflight} - so the application's rule
   * can tighten the policy but not loosen it, for the first administrator
   * neither (SL061, JS-SEC-134).
   *
   * @since 00.87.00
   */
  public PersistentUserDirectory(UserDirectoryPersistence persistence,
                                 PasswordPolicy passwordPolicy) {
    this(persistence, JCustosServiceResolver::credentialHashingService, passwordPolicy);
  }

  /**
   * Hashes through {@code hashingService} — for tests and explicit wiring —
   * and applies {@link BootstrapBuilder#accountPasswordPolicy()}.
   */
  public PersistentUserDirectory(UserDirectoryPersistence persistence,
                                 PasswordHashingService hashingService) {
    this(persistence, hashingService, BootstrapBuilder.accountPasswordPolicy());
  }

  /**
   * Hashes through {@code hashingService} and applies {@code passwordPolicy}
   * on top of the account policy, as
   * {@link #PersistentUserDirectory(UserDirectoryPersistence, PasswordPolicy)}
   * does — for tests and explicit wiring.
   *
   * @since 00.87.00
   */
  public PersistentUserDirectory(UserDirectoryPersistence persistence,
                                 PasswordHashingService hashingService,
                                 PasswordPolicy passwordPolicy) {
    this(persistence, constant(hashingService), passwordPolicy, SubjectKeyCanonicalizer.defaults());
  }

  /**
   * Hashes through {@code hashingService}, applies {@code passwordPolicy} on
   * top of the account policy and compares names with {@code canonicalizer}
   * (SC113) - pass the same instance to the login throttle of
   * {@code PersistenceBootstrapExtension}.
   *
   * @param persistence    the storage
   * @param hashingService the hashing pipeline
   * @param passwordPolicy the application's password rule
   * @param canonicalizer  decides which spellings of a user name are the same account
   * @throws IllegalStateException when two stored accounts have the same canonical name
   * @since 00.87.00
   */
  public PersistentUserDirectory(UserDirectoryPersistence persistence,
                                 PasswordHashingService hashingService,
                                 PasswordPolicy passwordPolicy,
                                 SubjectKeyCanonicalizer canonicalizer) {
    this(persistence, constant(hashingService), passwordPolicy, canonicalizer);
  }

  private PersistentUserDirectory(UserDirectoryPersistence persistence,
                                  Supplier<PasswordHashingService> hashing,
                                  PasswordPolicy passwordPolicy) {
    this(persistence, hashing, passwordPolicy, SubjectKeyCanonicalizer.defaults());
  }

  private PersistentUserDirectory(UserDirectoryPersistence persistence,
                                  Supplier<PasswordHashingService> hashing,
                                  PasswordPolicy passwordPolicy,
                                  SubjectKeyCanonicalizer canonicalizer) {
    this.persistence = Objects.requireNonNull(persistence, "persistence");
    this.hashing = hashing;
    // SL061: an application rule goes on top of the account policy, never in its place
    this.passwordPolicy = BootstrapBuilder.accountPasswordPolicy(
        Objects.requireNonNull(passwordPolicy, "passwordPolicy"));
    this.canonicalizer = Objects.requireNonNull(canonicalizer, "canonicalizer");
    Map<String, StoredUser> snapshot = persistence.load();
    // SC113: refuse the start before anything is in effect when two stored accounts collide
    registeredNames.putAll(canonicalNames(snapshot));
    snapshot.forEach((username, stored) -> {
      byUsername.put(username, stored);
      byId.put(stored.user().id(), stored.user());
      highestIssuedId = Math.max(highestIssuedId, stored.user().id());
    });
    // SL062: a storage written before 00.87.00 has no mark; the highest stored id stands in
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
    PasswordHashingService service = hashing.get();
    // SL108: a copy - the caller overwrites its own array after the login
    char[] raw = credentials.password().clone();
    try {
      StoredUser stored = lookup(credentials.username());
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
   * Replaces an outdated hash after a successful login. A failure keeps the
   * old hash and the login: a provider can refuse a legacy password for the
   * new parameters (bcrypt: longer than 71 bytes or containing U+0000,
   * JS-SEC-133) — such a user has to choose a new password. A new hash that
   * cannot be saved is not put in place either, so memory and storage keep
   * the same hash (SB77).
   */
  private synchronized void rehash(String username, StoredUser stored, char[] raw,
                                   PasswordHashingService service,
                                   CredentialVerificationResult.Verified verified,
                                   RehashDecision.Required required) {
    try {
      PasswordHashResult fresh = service.hash(raw);
      // SC113: the account is stored under its registered spelling, not the one typed
      String registered = registeredName(username);
      if (registered != null && byUsername.get(registered) == stored) {
        commit(next -> next.put(registered, new StoredUser(stored.user(), fresh.encodedHash())),
            highestIssuedId);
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
   * Checks the identity (SL062), then the password policy (SL061), then
   * hashes and saves, audited with {@code actorId} as {@code createdBy}
   * (SL113). {@code password} is overwritten in every case.
   */
  @Override
  public synchronized Result<User, PasswordRejected> addUser(String username, char[] password,
                                                             User user, String actorId) {
    try {
      Objects.requireNonNull(username, "username");
      Objects.requireNonNull(password, "password");
      Objects.requireNonNull(user, "user");
      requireNewIdentity(username, user);
      if (passwordPolicy.validate(password) instanceof PasswordPolicy.PasswordPolicyResult.Violation(
          String reason)) {
        return Result.failure(new PasswordRejected(reason));
      }
      String hash = hashing.get().hash(password).encodedHash();
      commit(next -> next.put(username, new StoredUser(user, hash)), user.id());
      audit(new UserCreated(Instant.now(Clock.systemUTC()), username, firstRoleOf(user), actorId));
      return Result.success(user);
    } finally {
      if (password != null) {
        Arrays.fill(password, '\0');
      }
    }
  }

  @Override
  public synchronized void registerWithHashedPassword(String username, String passwordHash, User user) {
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(passwordHash, "passwordHash");
    Objects.requireNonNull(user, "user");
    requireNewIdentity(username, user);
    commit(next -> next.put(username, new StoredUser(user, passwordHash)), user.id());
  }

  @Override
  public synchronized long highestIssuedId() {
    return highestIssuedId;
  }

  @Override
  public PasswordPolicy passwordPolicy() {
    return passwordPolicy;
  }

  @Override
  public synchronized void deleteUser(Long id, String actorId) {
    User removed = id == null ? null : byId.get(id);
    if (removed == null) return;
    String username = byUsername.entrySet().stream()
        .filter(e -> e.getValue().user().equals(removed))
        .map(Map.Entry::getKey).findFirst().orElse(null);
    commit(next -> next.values().removeIf(stored -> stored.user().equals(removed)), highestIssuedId);
    if (username != null) {
      audit(new UserDeleted(Instant.now(Clock.systemUTC()), username, actorId));
    }
  }

  @Override
  public synchronized void assignRole(Long id, AuthorizationRole role, String actorId) {
    Objects.requireNonNull(role, "role");
    if (id == null) return;
    User current = byId.get(id);
    if (current == null || current.roles().contains(role)) return;
    EnumSet<AuthorizationRole> next = roleSetOf(current);
    next.add(role);
    User changed = new User(current.id(), current.name(), next);
    commit(accounts -> replace(accounts, current, changed), highestIssuedId);
    audit(new RoleAssigned(Instant.now(Clock.systemUTC()),
        current.id().toString(), role.name(), actorId));
  }

  @Override
  public synchronized void revokeRole(Long id, AuthorizationRole role, String actorId) {
    Objects.requireNonNull(role, "role");
    if (id == null) return;
    User current = byId.get(id);
    if (current == null || !current.roles().contains(role)) return;
    EnumSet<AuthorizationRole> next = roleSetOf(current);
    next.remove(role);
    User changed = new User(current.id(), current.name(), next);
    commit(accounts -> replace(accounts, current, changed), highestIssuedId);
    audit(new RoleRevoked(Instant.now(Clock.systemUTC()),
        current.id().toString(), role.name(), actorId));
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
   * edits a copy of the accounts; the copy is saved, and only a save that
   * returns puts it in place. A save that fails - an exception, or an error
   * such as the one a start without
   * {@code --add-exports java.base/jdk.internal.misc=ALL-UNNAMED} produces -
   * leaves the in-memory state exactly as it was: what is in effect is what
   * is stored, a retry runs the change again, and a restart brings back
   * nothing that was reported as removed. The failure is logged with the
   * username inventory at {@code ERROR} before it propagates, so the
   * jCustos-Core's blanket
   * {@code RuntimeException → InternalError("could not persist
   * administrator")} catch doesn't swallow all diagnostic info; a
   * {@link VirtualMachineError} propagates without a log line. The id
   * high-water mark is saved with the accounts and raised only after the
   * save returned (SL062). The caller holds the lock.
   */
  private void commit(Consumer<Map<String, StoredUser>> change, long nextHighestIssuedId) {
    Map<String, StoredUser> next = new LinkedHashMap<>(byUsername);
    change.accept(next);
    // SC113: checked before the save, so a colliding state is never stored
    Map<String, String> nextNames = canonicalNames(next);
    long mark = Math.max(highestIssuedId, nextHighestIssuedId);
    try {
      persistence.save(new LinkedHashMap<>(next), mark);
    } catch (Throwable failure) {
      if (!(failure instanceof VirtualMachineError)) {
        logger().error("Failed to persist user directory; the change is not applied "
            + "({} user(s) in memory): {}", byUsername.size(), failure.toString(), failure);
      }
      throw failure;
    }
    install(next, nextNames);
    highestIssuedId = mark;
  }

  /**
   * Refuses a user name in use and an id that is not above the highest id
   * ever issued (SL062, as RF10 in the Vaadin demos): an account is never
   * replaced - not its password, not its roles - and the id of a deleted
   * account never comes back. The caller holds the lock.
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
