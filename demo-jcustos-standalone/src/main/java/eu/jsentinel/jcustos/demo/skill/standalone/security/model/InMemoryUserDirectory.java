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
import java.util.Arrays;
import java.util.EnumSet;

import java.util.Map;
import java.util.Objects;
import java.util.Optional;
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
 * <p>{@link #addUser} applies the directory's password policy -
 * {@link BootstrapBuilder#accountPasswordPolicy()}, with the application's
 * own rule on top where a constructor is given one - before it hashes
 * (SL061), and never replaces an account: a user name in use or an id at or
 * below the highest id ever issued is refused (SL062).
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
 * <p>One account per canonical name (SC113, JS-SEC-123, CWE-178): the
 * directory keys its accounts by {@link SubjectKeyCanonicalizer#canonicalize(String)}
 * of the name - by default NFKC, lower case, trimmed - the same key the
 * login throttle counts on. {@code Alice}, {@code alice } or a full-width
 * {@code alice} next to {@code alice} are refused as a name in use, and
 * {@code ALICE} with the right password signs in to {@code alice}. Until
 * 00.87.00 the directory compared names exactly: a second account
 * {@code Alice} shared the failure counter of {@code alice}, and its owner
 * reset that counter with every sign-in. The registered spelling is kept for
 * display and audit events. A canonicaliser of your own must be passed to
 * this directory <em>and</em> to the login throttle; otherwise the gap opens
 * again.
 *
 * <strong>Migrate to the InitialAdminBootstrapService token flow
 * ({@code jcustos-standalone-persistence}) before any deployment.</strong>
 */
public final class InMemoryUserDirectory implements UserDirectory, HasLogger {

  /**
   * Development switch for the fixed-password demo accounts. Off by default
   * (JS-SEC-137): a copied server must not be administrable with
   * {@code admin/admin}.
   */
  public static final String INSECURE_SEED_ACCOUNTS_PROPERTY = "jcustos.demo.insecure-seed-accounts";

  private final Supplier<PasswordHashingService> hashing;
  private final PasswordPolicy passwordPolicy;
  /** Maps a user name to the key of {@link #byUsername} (SC113). */
  private final SubjectKeyCanonicalizer canonicalizer;
  /** Accounts by canonical name ({@link #key(String)}); each keeps its registered spelling. */
  private final Map<String, StoredUser> byUsername = new ConcurrentHashMap<>();
  private final Map<Long, User> byId = new ConcurrentHashMap<>();
  /** The highest id ever issued; never goes down, so no id is reused (SL062). Guarded by {@code this}. */
  private long highestIssuedId;

  /**
   * Hashes through the pipeline the bootstrap configured and applies
   * {@link BootstrapBuilder#accountPasswordPolicy()}.
   */
  public InMemoryUserDirectory() {
    this(BootstrapBuilder.accountPasswordPolicy());
  }

  /**
   * Hashes through the pipeline the bootstrap configured and applies
   * {@code passwordPolicy} on top of the account policy to every password of
   * {@link #addUser}: {@link BootstrapBuilder#accountPasswordPolicy(PasswordPolicy)}
   * keeps the twelve-code-point floor and every extension's checks, so the
   * application's rule can tighten the policy but not loosen it.
   *
   * @since 00.87.00
   */
  public InMemoryUserDirectory(PasswordPolicy passwordPolicy) {
    this.hashing = JCustosServiceResolver::credentialHashingService;
    this.passwordPolicy = BootstrapBuilder.accountPasswordPolicy(
        Objects.requireNonNull(passwordPolicy, "passwordPolicy"));
    this.canonicalizer = SubjectKeyCanonicalizer.defaults();
  }

  /**
   * Hashes through {@code hashingService} — for tests and explicit wiring —
   * and applies {@link BootstrapBuilder#accountPasswordPolicy()}.
   */
  public InMemoryUserDirectory(PasswordHashingService hashingService) {
    this(hashingService, BootstrapBuilder.accountPasswordPolicy());
  }

  /**
   * Hashes through {@code hashingService} and applies {@code passwordPolicy}
   * on top of the account policy, as {@link #InMemoryUserDirectory(PasswordPolicy)}
   * does — for tests and explicit wiring.
   *
   * @since 00.87.00
   */
  public InMemoryUserDirectory(PasswordHashingService hashingService, PasswordPolicy passwordPolicy) {
    this(hashingService, passwordPolicy, SubjectKeyCanonicalizer.defaults());
  }

  /**
   * Hashes through {@code hashingService}, applies {@code passwordPolicy} on
   * top of the account policy and compares names with {@code canonicalizer}
   * (SC113) - pass the same instance to the login throttle.
   *
   * @param hashingService the hashing pipeline
   * @param passwordPolicy the application's password rule
   * @param canonicalizer  decides which spellings of a user name are the same account
   * @since 00.87.00
   */
  public InMemoryUserDirectory(PasswordHashingService hashingService, PasswordPolicy passwordPolicy,
                               SubjectKeyCanonicalizer canonicalizer) {
    Objects.requireNonNull(hashingService, "hashingService");
    this.hashing = () -> hashingService;
    this.passwordPolicy = BootstrapBuilder.accountPasswordPolicy(
        Objects.requireNonNull(passwordPolicy, "passwordPolicy"));
    this.canonicalizer = Objects.requireNonNull(canonicalizer, "canonicalizer");
  }

  /** @return whether {@value #INSECURE_SEED_ACCOUNTS_PROPERTY} is set to {@code true} */
  public static boolean insecureSeedAccountsRequested() {
    return Boolean.getBoolean(INSECURE_SEED_ACCOUNTS_PROPERTY);
  }

  /**
   * Adds the fixed-password demo accounts. <strong>Development only.</strong>
   * Called by {@link UserDirectoryProvider} when
   * {@value #INSECURE_SEED_ACCOUNTS_PROPERTY} is set. The fixed passwords
   * fail the password policy on purpose; they are stored past it, through a
   * path of this class only (SL061).
   */
  public synchronized void seedInsecureDemoAccounts() {
    logger().warn("{}=true: seeding fixed-password demo accounts - local development only",
        INSECURE_SEED_ACCOUNTS_PROPERTY);
    store("admin", "admin",
        new User(1L, "Administrator",
            EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)));
    store("user", "user",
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
    PasswordHashingService service = hashing.get();
    // SL108: a copy - the caller overwrites its own array after the login
    char[] raw = credentials.password().clone();
    try {
      StoredUser stored = byUsername.get(key(credentials.username()));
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
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(passwordHash, "passwordHash");
    Objects.requireNonNull(user, "user");
    requireNewIdentity(username, user);
    byUsername.put(key(username), new StoredUser(username, user, passwordHash));
    byId.put(user.id(), user);
    highestIssuedId = user.id();
  }

  /**
   * Checks the identity (SL062), then the password policy (SL061), then
   * hashes and stores, audited with {@code actorId} as {@code createdBy}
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
      insert(username, password, user, actorId);
      return Result.success(user);
    } finally {
      if (password != null) {
        Arrays.fill(password, '\0');
      }
    }
  }

  @Override
  public synchronized long highestIssuedId() {
    return highestIssuedId;
  }

  @Override
  public PasswordPolicy passwordPolicy() {
    return passwordPolicy;
  }

  /**
   * The seed path: the identity check, but not the password policy. The start
   * accounts are the system's - audited without an actor (SL113).
   */
  private void store(String username, String password, User user) {
    requireNewIdentity(username, user);
    char[] raw = password.toCharArray();
    try {
      insert(username, raw, user, null);
    } finally {
      Arrays.fill(raw, '\0');
    }
  }

  /**
   * Hashes and stores a checked account and audits it with {@code actorId} as
   * {@code createdBy} (SL113). The caller holds the lock.
   */
  private void insert(String username, char[] password, User user, String actorId) {
    String hash = hashing.get().hash(password).encodedHash();
    byUsername.put(key(username), new StoredUser(username, user, hash));
    byId.put(user.id(), user);
    highestIssuedId = user.id();
    audit(new UserCreated(Instant.now(Clock.systemUTC()), username, firstRoleOf(user), actorId));
  }

  /**
   * Refuses a user name in use and an id that is not above the highest id
   * ever issued (SL062, as RF10 in the Vaadin demos): an account is never
   * replaced - not its password, not its roles - and the id of a deleted
   * account never comes back. The caller holds the lock.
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

  @Override
  public synchronized void deleteUser(Long id, String actorId) {
    User removed = byId.remove(id);
    if (removed == null) return;
    // SC113: the spelling the account was registered with, not the canonical key
    String username = byUsername.values().stream()
        .filter(stored -> stored.user.equals(removed))
        .map(StoredUser::username)
        .findFirst().orElse(null);
    byUsername.values().removeIf(stored -> stored.user.equals(removed));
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
    replace(current, new User(current.id(), current.name(), next));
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
    replace(current, new User(current.id(), current.name(), next));
    audit(new RoleRevoked(Instant.now(Clock.systemUTC()),
        current.id().toString(), role.name(), actorId));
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
}
