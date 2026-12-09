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
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.UserCreated;
import eu.jsentinel.jcustos.audit.UserDeleted;
import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.password.ConstantCostCredentialCheck;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.RehashDecision;
import eu.jsentinel.jcustos.credential.password.audit.CredentialAuditPublisher;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;

import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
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
 */
public final class InMemoryDemoUserDirectory implements DemoUserDirectory {

  /**
   * System property that seeds the well-known demo accounts. Off unless it
   * is set to {@code true}; the same switch as in the Vaadin skill demos.
   */
  public static final String INSECURE_DEMO_ACCOUNTS_PROPERTY =
      "jcustos.demo.insecureDemoAccounts";

  private final PasswordHashingService hashing;
  private final Map<String, StoredUser> byUsername = new ConcurrentHashMap<>();
  private final Map<Long, MyUser> byId = new ConcurrentHashMap<>();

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
    addUser("user", "user", createMyUser(2L, "Herr User", AuthorizationRole.USER));
    addUser("demo", "demo", createMyUser(3L, "Herr Demo", AuthorizationRole.NERD));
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

  @Override
  public synchronized boolean hasAnyAdministrator() {
    return byUsername.values().stream()
        .anyMatch(stored -> stored.user.roles().contains(AuthorizationRole.ADMIN));
  }

  @Override
  public synchronized void addUser(String username, String plaintextPassword, MyUser user) {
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
    audit(new UserCreated(
        Instant.now(Clock.systemUTC()), username, firstRoleOf(user), null));
  }

  @Override
  public synchronized void registerWithHashedPassword(String username, String passwordHash, MyUser user) {
    if (byUsername.containsKey(username)) {
      throw new IllegalStateException("user already exists: " + username);
    }
    byUsername.put(username, new StoredUser(user, passwordHash));
    byId.put(user.id(), user);
  }

  @Override
  public synchronized void deleteUser(Long id) {
    MyUser removed = byId.remove(id);
    if (removed == null) return;
    String username = byUsername.entrySet().stream()
        .filter(e -> e.getValue().user.equals(removed))
        .map(Map.Entry::getKey)
        .findFirst()
        .orElse(null);
    byUsername.values().removeIf(stored -> stored.user.equals(removed));
    if (username != null) {
      audit(new UserDeleted(
          Instant.now(Clock.systemUTC()), username, null));
    }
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
  public synchronized void assignRole(Long id, AuthorizationRole role) {
    Objects.requireNonNull(role, "role");
    if (id == null) return;
    MyUser current = byId.get(id);
    if (current == null || current.roles().contains(role)) {
      return;
    }
    EnumSet<AuthorizationRole> next = roleSetOf(current);
    next.add(role);
    replace(current, new MyUser(current.id(), current.name(), next));
    audit(new RoleAssigned(
        Instant.now(Clock.systemUTC()), current.id().toString(), role.name(), null));
  }

  @Override
  public synchronized void revokeRole(Long id, AuthorizationRole role) {
    Objects.requireNonNull(role, "role");
    if (id == null) return;
    MyUser current = byId.get(id);
    if (current == null || !current.roles().contains(role)) {
      return;
    }
    EnumSet<AuthorizationRole> next = roleSetOf(current);
    next.remove(role);
    replace(current, new MyUser(current.id(), current.name(), next));
    audit(new RoleRevoked(
        Instant.now(Clock.systemUTC()), current.id().toString(), role.name(), null));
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
    byUsername.replaceAll((username, stored) ->
        stored.user.equals(oldUser) ? new StoredUser(newUser, stored.passwordHash) : stored);
  }

  private static void audit(eu.jsentinel.jcustos.audit.AuditEvent event) {
    JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
    try {
      sink.publish(event);
    } catch (RuntimeException ignored) {
      // never block role admin because the audit sink failed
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
      current = byUsername.get(username);
      if (current == null || !current.passwordHash.equals(stored.passwordHash)) {
        return Optional.empty();
      }
      fresh.ifPresent(hash ->
          byUsername.put(username, new StoredUser(current.user, hash.encodedHash())));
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
    StoredUser stored = byUsername.get(username);
    return stored == null ? Optional.empty() : Optional.of(stored.passwordHash);
  }

  private record StoredUser(MyUser user, String passwordHash) {
  }
}
