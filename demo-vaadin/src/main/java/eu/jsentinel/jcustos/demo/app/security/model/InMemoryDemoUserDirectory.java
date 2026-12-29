/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.demo.app.security.model;

import eu.jsentinel.jcustos.audit.RoleAssigned;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.audit.UserCreated;
import eu.jsentinel.jcustos.audit.UserDeleted;
import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.password.ConstantCostCredentialCheck;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.RehashDecision;
import eu.jsentinel.jcustos.credential.password.audit.CredentialAuditPublisher;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;

import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

/**
 * In-memory {@link DemoUserDirectory}. Demo-only — never use as a
 * production user store.
 * <p>
 * <strong>No account exists by default</strong> (JS-SEC-137; CWE-798,
 * CWE-1188). The bootstrap flow creates the first administrator
 * ({@code SetupView}). The well-known demo accounts
 * <ul>
 *   <li>{@code user / user} — USER role</li>
 *   <li>{@code demo / demo} — NERD role</li>
 * </ul>
 * are created only when the JVM is started with
 * {@code -D}{@value #INSECURE_DEMO_ACCOUNTS_PROPERTY}{@code =true}, and a
 * warning is logged when they are. The demo refuses to start with the
 * switch outside {@code DEVELOPMENT} mode
 * ({@code BootstrapServiceInitListener}). Never set it outside a local
 * development machine.
 * <p>
 * Passwords are hashed and verified through the credential pipeline the
 * bootstrap configured ({@link ConfiguredHashingService}, JS-SEC-134) - the
 * pipeline {@code BootstrapWiring} hashes the first administrator with, so
 * the administrator {@code SetupView} creates can log in. An unknown user
 * name costs the same key derivation as a known one, and a verification the
 * KDF limiter shed is reported as "try again later", never as a wrong
 * password (JS-SEC-126).
 * <p>
 * A successful login returns the user, and upgrades an outdated hash, as the directory
 * holds the account <em>after</em> the key derivation, not as it was read before it (SB40,
 * CWE-367): an account deleted or a role revoked while the password was being checked takes
 * precedence over the running login and is never written back.
 * <p>
 * An account is never replaced, and the last administrator stays (SB38-B, CWE-694, CWE-754): a
 * taken user name or id is refused, and the last account with the {@code ADMIN} role can
 * neither be deleted nor lose that role. {@link #createUser} issues the id one above the highest
 * id the directory has ever issued or registered. All of this runs under the directory's lock,
 * so two administrators acting at the same moment cannot get the same id or remove each other.
 * <p>
 * No key derivation runs under that lock (RF07, SC119, CWE-400): every successful login takes it
 * briefly to confirm the account (SB40), so a creation that hashed a password while holding it
 * would stall the logins of everyone else for a whole derivation. {@link #createUser} and
 * {@link #addUser} check the name, derive the hash without the lock, and check the name and the
 * id again when they store the account; the id is drawn only then. {@link #hasAnyAdministrator}
 * takes no lock at all. Until 00.86.00 the creation derived the hash under the lock, and the
 * login view waited for it.
 * <p>
 * Every audit event of a change names its actor (SL063, CWE-778): {@code UserCreated.createdBy},
 * {@code UserDeleted.deletedBy}, {@code RoleAssigned.assignedBy} and {@code RoleRevoked.revokedBy}
 * carry the {@link SubjectId} the caller passes, {@link DemoUserDirectory#SYSTEM_DEMO_SEED} for
 * the demo accounts; a {@code null} actor is refused before anything changes. An audit service
 * that throws never blocks the change, but the failure is logged as a warning instead of being
 * dropped silently.
 * <p>
 * {@link #createUser} applies {@link DemoPasswordPreflight} (SL064, CWE-521); {@link #addUser}
 * does not and is meant for the demo accounts and for tests only.
 * <p>
 * One account per canonical name (SC113, JS-SEC-123, CWE-178): the directory keys its accounts
 * by {@link SubjectKeyCanonicalizer#defaults()} - NFKC, lower case, trimmed - the canonicaliser
 * the demo's default login throttle counts on. {@code Alice}, {@code alice } or a full-width
 * {@code alice} next to {@code alice} are refused as {@link UserDirectoryError#USERNAME_TAKEN},
 * and {@code ALICE} with the right password signs in to {@code alice}. Until 00.86.00 the
 * directory compared names exactly: a second account {@code Alice} shared the failure counter of
 * {@code alice}, and its owner reset that counter with every sign-in. The registered spelling is
 * kept for display and audit events. A throttle with a canonicaliser of its own needs a
 * directory with the same one.
 */
public final class InMemoryDemoUserDirectory implements DemoUserDirectory {

  /**
   * System property that seeds the well-known demo accounts. Off unless it
   * is set to {@code true}; the same switch as in the Vaadin skill demos.
   */
  public static final String INSECURE_DEMO_ACCOUNTS_PROPERTY =
      "jcustos.demo.insecureDemoAccounts";

  /** SC113: the canonicaliser of the demo's default login throttle. */
  private static final SubjectKeyCanonicalizer CANONICALIZER = SubjectKeyCanonicalizer.defaults();

  private final PasswordHashingService hashing;
  /** Accounts by canonical name ({@link #key(String)}); each keeps its registered spelling. */
  private final Map<String, StoredUser> byUsername = new ConcurrentHashMap<>();
  private final Map<Long, MyUser> byId = new ConcurrentHashMap<>();
  /** The highest id ever issued or registered; never goes down. Guarded by {@code this}. */
  private long highestIssuedId;

  /**
   * The directory the demo ships with: hashes through the configured
   * pipeline and seeds the demo accounts only when
   * {@value #INSECURE_DEMO_ACCOUNTS_PROPERTY} is {@code true}.
   */
  public InMemoryDemoUserDirectory() {
    this(ConfiguredHashingService.INSTANCE, insecureDemoAccountsRequested());
  }

  /**
   * @param hashing          the credential pipeline to hash and verify with
   * @param seedDemoAccounts {@code true} to create the well-known demo
   *                         accounts; never in a deployment
   */
  public InMemoryDemoUserDirectory(PasswordHashingService hashing, boolean seedDemoAccounts) {
    this.hashing = Objects.requireNonNull(hashing, "hashing");
    if (!seedDemoAccounts) {
      HasLogger.staticLogger().info("InMemoryDemoUserDirectory starts without accounts; "
          + "create the first administrator through /setup. Start the JVM with -D{}=true "
          + "to create the demo accounts on a local development machine.",
          INSECURE_DEMO_ACCOUNTS_PROPERTY);
      return;
    }
    HasLogger.staticLogger().warn("INSECURE DEMO ACCOUNTS: {}=true creates accounts with "
        + "publicly known passwords. Never use this switch outside a local development "
        + "machine.", INSECURE_DEMO_ACCOUNTS_PROPERTY);
    addUser("user", "user", createMyUser(2L, "Herr User", AuthorizationRole.USER),
        SYSTEM_DEMO_SEED);
    addUser("demo", "demo", createMyUser(3L, "Herr Demo", AuthorizationRole.NERD),
        SYSTEM_DEMO_SEED);
  }

  /** @return whether {@value #INSECURE_DEMO_ACCOUNTS_PROPERTY} is set to {@code true} */
  public static boolean insecureDemoAccountsRequested() {
    return Boolean.getBoolean(INSECURE_DEMO_ACCOUNTS_PROPERTY);
  }

  // ── Public API ────────────────────────────────────────────────

  @Override
  public Optional<MyUser> findByCredentials(Credentials credentials) {
    return resolve(credentials);
  }

  @Override
  public Optional<MyUser> findById(Long id) {
    return Optional.ofNullable(byId.get(id));
  }

  @Override
  public Stream<MyUser> all() {
    return byUsername.values().stream().map(stored -> stored.user);
  }

  /**
   * Reads the concurrent map without the directory's lock (SC119): the login view asks on every
   * visit while the bootstrap mode is on, and must not wait for a running account creation.
   */
  @Override
  public boolean hasAnyAdministrator() {
    return byUsername.values().stream()
        .anyMatch(stored -> stored.user.roles().contains(AuthorizationRole.ADMIN));
  }

  /**
   * {@inheritDoc}
   * <p>
   * RF07, SC119 (CWE-400): neither the preflight nor the key derivation runs under the
   * directory's lock. The name is checked under the lock before them and again when the
   * account is stored; the id is drawn only in that last step, so two parallel creations never
   * get the same id, and a login waits for no creation. {@code UserCreated} is audited once the
   * lock is released.
   */
  @Override
  public Result<MyUser, UserDirectoryError> createUser(String username,
                                                       String plaintextPassword,
                                                       String name,
                                                       Set<AuthorizationRole> roles,
                                                       SubjectId actor) {
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(plaintextPassword, "plaintextPassword");
    Objects.requireNonNull(name, "name");
    Objects.requireNonNull(roles, "roles");
    Objects.requireNonNull(actor, "actor");
    synchronized (this) {
      if (byUsername.containsKey(key(username))) {
        return Result.failure(UserDirectoryError.USERNAME_TAKEN);
      }
    }
    // SL064 (CWE-521): the same password chain as the first administrator
    if (DemoPasswordPreflight.check(username, null, name, plaintextPassword).isFailure()) {
      return Result.failure(UserDirectoryError.PASSWORD_REJECTED);
    }
    EnumSet<AuthorizationRole> roleSet = EnumSet.noneOf(AuthorizationRole.class);
    roleSet.addAll(roles);
    String hash = hashOf(plaintextPassword);
    MyUser created;
    Instant at;
    synchronized (this) {
      // the name may have been taken while the hash was derived (RF07, SC119)
      if (byUsername.containsKey(key(username))) {
        return Result.failure(UserDirectoryError.USERNAME_TAKEN);
      }
      // the id is drawn here, under the lock that stores the account
      created = new MyUser(highestIssuedId + 1, name, roleSet);
      store(username, hash, created);
      at = Instant.now(Clock.systemUTC());
    }
    audit(new UserCreated(at, username, firstRoleOf(created), actor.value()));
    return Result.success(created);
  }

  /**
   * {@inheritDoc}
   * <p>
   * RF07, SC119 (CWE-400): the key derivation runs outside the directory's lock. The name and
   * the id are checked before the hash is derived and again when the account is stored; a name
   * or id taken meanwhile is refused with {@link IllegalStateException}, and nothing is stored.
   * {@code UserCreated} is audited once the lock is released.
   */
  @Override
  public void addUser(String username, String plaintextPassword, MyUser user,
                      SubjectId actor) {
    Objects.requireNonNull(username);
    Objects.requireNonNull(plaintextPassword);
    Objects.requireNonNull(user);
    Objects.requireNonNull(actor, "actor");
    synchronized (this) {
      requireNewIdentity(username, user);
    }
    String hash = hashOf(plaintextPassword);
    Instant at;
    synchronized (this) {
      store(username, hash, user);
      at = Instant.now(Clock.systemUTC());
    }
    audit(new UserCreated(at, username, firstRoleOf(user), actor.value()));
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
   * checked again (RF07, SB38-B): an existing account is never replaced. The caller holds the
   * lock and audits the creation once it is released.
   */
  private void store(String username, String hash, MyUser user) {
    requireNewIdentity(username, user);
    put(username, new StoredUser(username, user, hash));
  }

  @Override
  public synchronized void registerWithHashedPassword(String username, String passwordHash, MyUser user) {
    requireNewIdentity(username, user);
    put(username, new StoredUser(username, user, passwordHash));
  }

  @Override
  public synchronized long highestIssuedId() {
    return highestIssuedId;
  }

  @Override
  public synchronized Result<MyUser, UserDirectoryError> deleteUser(Long id, SubjectId actor) {
    Objects.requireNonNull(actor, "actor");
    MyUser current = id == null ? null : byId.get(id);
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
        .findFirst()
        .orElse(null);
    byId.remove(id);
    byUsername.values().removeIf(stored -> stored.user.equals(current));
    if (username != null) {
      audit(new UserDeleted(
          Instant.now(Clock.systemUTC()), username, actor.value()));
    }
    return Result.success(current);
  }

  @Override
  public synchronized void enableBootstrapMode() {
    byUsername.values().removeIf(stored -> stored.user.roles().contains(AuthorizationRole.ADMIN));
    byId.values().removeIf(user -> user.roles().contains(AuthorizationRole.ADMIN));
  }

  @Override
  public PasswordHashingService hashingService() {
    return hashing;
  }

  @Override
  public synchronized Result<MyUser, UserDirectoryError> assignRole(Long id, AuthorizationRole role,
                                                                   SubjectId actor) {
    Objects.requireNonNull(role, "role");
    Objects.requireNonNull(actor, "actor");
    MyUser current = id == null ? null : byId.get(id);
    if (current == null) {
      return Result.failure(UserDirectoryError.UNKNOWN_USER);
    }
    if (current.roles().contains(role)) {
      return Result.success(current);
    }
    EnumSet<AuthorizationRole> next = roleSetOf(current);
    next.add(role);
    MyUser changed = new MyUser(current.id(), current.name(), next);
    replace(current, changed);
    audit(new RoleAssigned(
        Instant.now(Clock.systemUTC()), current.id().toString(), role.name(), actor.value()));
    return Result.success(changed);
  }

  @Override
  public synchronized Result<MyUser, UserDirectoryError> revokeRole(Long id, AuthorizationRole role,
                                                                   SubjectId actor) {
    Objects.requireNonNull(role, "role");
    Objects.requireNonNull(actor, "actor");
    MyUser current = id == null ? null : byId.get(id);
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
    MyUser changed = new MyUser(current.id(), current.name(), next);
    replace(current, changed);
    audit(new RoleRevoked(
        Instant.now(Clock.systemUTC()), current.id().toString(), role.name(), actor.value()));
    return Result.success(changed);
  }

  /**
   * Refuses a user name or an id already in use (SB38-B): an existing account is never
   * replaced. The caller holds the lock.
   */
  private void requireNewIdentity(String username, MyUser user) {
    Objects.requireNonNull(user.id(), "user.id");
    if (byUsername.containsKey(key(username))) {
      throw new IllegalStateException("user already exists: " + username);
    }
    if (byId.containsKey(user.id())) {
      throw new IllegalStateException("user id already in use: " + user.id());
    }
  }

  /** Stores a new account and raises the id mark. The caller holds the lock. */
  private void put(String username, StoredUser stored) {
    byUsername.put(key(username), stored);
    byId.put(stored.user.id(), stored.user);
    highestIssuedId = Math.max(highestIssuedId, stored.user.id());
  }

  /**
   * Whether {@code user} is the only account with the {@code ADMIN} role (SB38-B). The caller
   * holds the lock.
   */
  private boolean isLastAdministrator(MyUser user) {
    return user.roles().contains(AuthorizationRole.ADMIN)
        && byUsername.values().stream()
            .filter(stored -> stored.user.roles().contains(AuthorizationRole.ADMIN))
            .count() <= 1;
  }

  private static EnumSet<AuthorizationRole> roleSetOf(MyUser user) {
    EnumSet<AuthorizationRole> set = EnumSet.noneOf(AuthorizationRole.class);
    set.addAll(user.roles());
    return set;
  }

  /**
   * Picks a stable label for {@link UserCreated#role()} — the user's
   * "primary" role for audit purposes. {@code MyUser} carries a set of
   * roles; this method returns the highest-privilege one (ADMIN > Q_ADMIN
   * > NERD > USER > NOBODY) or the literal {@code "USER"} if the set is
   * empty.
   */
  private static String firstRoleOf(MyUser user) {
    if (user.roles().contains(AuthorizationRole.ADMIN)) return AuthorizationRole.ADMIN.name();
    if (user.roles().contains(AuthorizationRole.Q_ADMIN)) return AuthorizationRole.Q_ADMIN.name();
    if (user.roles().contains(AuthorizationRole.NERD)) return AuthorizationRole.NERD.name();
    if (user.roles().contains(AuthorizationRole.USER)) return AuthorizationRole.USER.name();
    return AuthorizationRole.NOBODY.name();
  }

  /**
   * Replaces the stored {@link MyUser} in both indexes. The username and
   * password-hash bindings stay attached to the new instance.
   */
  private void replace(MyUser oldUser, MyUser newUser) {
    byId.put(newUser.id(), newUser);
    byUsername.replaceAll((k, stored) -> stored.user.equals(oldUser)
        ? new StoredUser(stored.username, newUser, stored.passwordHash)
        : stored);
  }

  /**
   * Publishes {@code event}. A failing audit service never blocks the role administration, but
   * the failure is logged (SL063, CWE-778): an event that never arrives must leave a trace.
   */
  private static void audit(eu.jsentinel.jcustos.audit.AuditEvent event) {
    try {
      JCustosServiceResolver.securityAuditService().publish(event);
    } catch (RuntimeException failure) {
      // the type and the class only: the message of a sink may quote the event
      HasLogger.staticLogger().warn("audit event {} could not be published ({}); the change "
          + "itself was made", event.getClass().getSimpleName(), failure.getClass().getName());
    }
  }

  // ── Helpers ───────────────────────────────────────────────────

  static MyUser createMyUser(Long id, String name, AuthorizationRole... roles) {
    Objects.requireNonNull(id);
    Objects.requireNonNull(name);
    Objects.requireNonNull(roles);
    HashSet<AuthorizationRole> roleSet = new HashSet<>();
    Collections.addAll(roleSet, roles);
    roleSet.add(AuthorizationRole.USER);
    return new MyUser(id, name, roleSet);
  }

  private Optional<MyUser> resolve(Credentials credentials) {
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
  private Optional<MyUser> confirmVerified(String username, StoredUser stored, char[] raw,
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

  /** Test seam: returns the stored hash for the given username, or empty. */
  public synchronized Optional<String> storedPasswordHash(String username) {
    StoredUser stored = username == null ? null : byUsername.get(key(username));
    return stored == null ? Optional.empty() : Optional.of(stored.passwordHash);
  }

  /** The key of {@link #byUsername} for {@code username} (SC113): its canonical form. */
  private static String key(String username) {
    return CANONICALIZER.canonicalize(username);
  }

  /**
   * One account as the directory keeps it: the spelling it was registered with (SC113), the
   * account and its hash. {@link #toString()} masks the hash (SL070, CWE-532): the generated
   * form would print it into any log line that formats the record.
   */
  private record StoredUser(String username, MyUser user, String passwordHash) {
    @Override
    public String toString() {
      return "StoredUser[username=" + username + ", user=" + user + ", passwordHash=***]";
    }
  }
}
