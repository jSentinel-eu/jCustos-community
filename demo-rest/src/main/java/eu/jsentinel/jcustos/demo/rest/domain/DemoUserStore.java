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
package eu.jsentinel.jcustos.demo.rest.domain;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.RoleAssigned;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.UserCreated;
import eu.jsentinel.jcustos.audit.UserDeleted;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.UsernameRule;
import eu.jsentinel.jcustos.credential.password.ConstantCostCredentialCheck;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.RehashDecision;
import eu.jsentinel.jcustos.credential.password.audit.CredentialAuditPublisher;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;

import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * In-memory demo user store. Demo-only — not for production.
 * <p>
 * JS-SEC-137 (CWE-798, CWE-1188): the store starts <strong>empty</strong>. Accounts with
 * fixed, publicly known passwords ({@code editor/editor}, {@code viewer/viewer} and, without
 * a bootstrap flow, {@code admin/admin}) are created only when the caller asks for them by
 * name with {@link InsecureSeed}; the server does so only when the development switch
 * {@value #INSECURE_SEED_ACCOUNTS_PROPERTY} is set. The first administrator of a regular
 * start comes from the bootstrap mechanism.
 * <p>
 * {@link #authenticate(String, String)} runs a key derivation for unknown user names as
 * well (CWE-203, CWE-208) and reports a verification the KDF limiter shed as
 * {@link CredentialVerificationUnavailableException}, never as a wrong password
 * (JS-SEC-126).
 * <p>
 * SB08 (CWE-613, CWE-285): the store is also the demo's {@link CredentialStore}. Every
 * account carries a {@link CredentialStatus} - {@code ACTIVE} when it is created - that
 * {@code CredentialLifecycleService} moves, {@link #authenticate} honours and the
 * {@code CredentialStatusSignInGate} of the refresh-token service reads. A disabled, locked
 * or compromised account therefore neither signs in with its password nor renews its
 * refresh tokens.
 * <p>
 * SB74 (CWE-400, CWE-770), since 00.85.00: the server runs its handlers in parallel, so no
 * key derivation runs under the store's monitor any more - until 00.84.30
 * {@link #authenticate} and {@link #create} hashed while holding it, and every sign-in waited
 * for the one before it. {@link #authenticate} reads the account under the monitor, derives
 * outside it and decides under it again, against the account as it is then: when its hash
 * changed while the password was being checked, the check is no verdict
 * ({@link CredentialVerificationUnavailableException}). A rehash is stored only when the hash
 * is still the one that was verified.
 * <p>
 * SL097 (CWE-1289), since 00.87.00: a new account is refused when its name equals an existing
 * one without regard to case - {@code Admin} next to {@code admin} read as one account in the
 * audit trail. Until 00.86.00 only the exact name was compared.
 * <p>
 * SC113 (JS-SEC-123, CWE-178), since 00.87.00: the store keys its accounts by
 * {@link SubjectKeyCanonicalizer#defaults()} - NFKC, lower case, trimmed - the canonicaliser
 * {@code new InMemoryLoginAttemptPolicy()} in {@code DemoRestServer} counts on, so the store and
 * the throttle agree on which spellings are one account, as the {@link CredentialStore}
 * contract requires. {@link #findByUsername(String)}, {@link #authenticate(String, String)}
 * and every other lookup find {@code alice} under {@code ALICE} as well, and a second account
 * {@code Alice} is refused. Each account keeps the spelling it was created with
 * ({@link DemoUser#username()}) for display, subject ids and audit events. A throttle with a
 * canonicaliser of its own needs a store with the same one.
 */
public final class DemoUserStore implements CredentialStore, HasLogger {

  /**
   * Development switch for the fixed-password demo accounts (JS-SEC-137). Off unless the
   * system property is exactly {@code true}. Never set it on anything reachable by others.
   */
  public static final String INSECURE_SEED_ACCOUNTS_PROPERTY = "jcustos.demo.insecure-seed-accounts";

  /** Which fixed-password demo accounts a new store is seeded with. */
  public enum InsecureSeed {
    /** No accounts; the regular start. */
    NONE,
    /** {@code editor/editor} and {@code viewer/viewer}. */
    DEMO_ACCOUNTS,
    /** {@code editor/editor}, {@code viewer/viewer} and {@code admin/admin}. */
    DEMO_ACCOUNTS_AND_ADMINISTRATOR
  }

  /**
   * SC113: decides which spellings of a user name are one account - the canonicaliser of the
   * demo's login throttle ({@code new InMemoryLoginAttemptPolicy()} uses the same default).
   */
  private static final SubjectKeyCanonicalizer CANONICALIZER = SubjectKeyCanonicalizer.defaults();

  /** Accounts by canonical name ({@link #key(String)}, SC113). */
  private final Map<String, DemoUser> users = new LinkedHashMap<>();
  /** Lifecycle state per account (SB08); the hash component is taken from {@link #users}. */
  private final Map<String, CredentialRecord> accounts = new LinkedHashMap<>();
  private final PasswordHashingService hashingService;

  /**
   * Creates an empty store.
   *
   * @param hashingService the password-hashing pipeline; non-null
   */
  public DemoUserStore(PasswordHashingService hashingService) {
    this(hashingService, InsecureSeed.NONE);
  }

  /**
   * Creates a store with the named fixed-password demo accounts.
   *
   * @param hashingService the password-hashing pipeline; non-null
   * @param seed           which demo accounts to create; non-null
   */
  public DemoUserStore(PasswordHashingService hashingService, InsecureSeed seed) {
    this.hashingService = Objects.requireNonNull(hashingService, "hashingService");
    Objects.requireNonNull(seed, "seed");
    if (seed == InsecureSeed.DEMO_ACCOUNTS_AND_ADMINISTRATOR) {
      register("admin", "admin", "Admin User", DemoRole.ROLE_ADMIN);
    }
    if (seed != InsecureSeed.NONE) {
      register("editor", "editor", "Editor User", DemoRole.ROLE_EDITOR);
      register("viewer", "viewer", "Viewer User", DemoRole.ROLE_VIEWER);
      logger().warn("Development switch {} is on: {} demo account(s) with fixed, publicly "
              + "known passwords were created. Never expose this instance.",
          INSECURE_SEED_ACCOUNTS_PROPERTY, users.size());
    }
  }

  /**
   * @return {@code true} when the development switch {@value #INSECURE_SEED_ACCOUNTS_PROPERTY}
   *         is set to {@code true}
   */
  public static boolean insecureSeedAccountsRequested() {
    return Boolean.getBoolean(INSECURE_SEED_ACCOUNTS_PROPERTY);
  }

  private void register(String username, String plaintextPassword, String displayName, DemoRole role) {
    String hash = hashingService.hash(plaintextPassword.toCharArray()).encodedHash();
    put(new DemoUser(username, displayName, hash, role));
  }

  /** Stores a new account, ACTIVE (SB08). Caller holds the monitor or runs in the constructor. */
  private void put(DemoUser user) {
    users.put(key(user.username()), user);
    accounts.put(key(user.username()), CredentialRecord.initial(
        user.username(), user.passwordHash(), CredentialStatus.ACTIVE, Instant.now(Clock.systemUTC())));
  }

  /**
   * Verifies a user name and password.
   *
   * @param username user name as typed
   * @param password password as typed
   * @return the user when the password verified and the account admits a sign-in
   *         (SB08: not {@code DISABLED}, {@code LOCKED}, {@code COMPROMISED},
   *         {@code MUST_CHANGE} or {@code RESET_PENDING}), otherwise empty
   * @throws CredentialVerificationUnavailableException when the verification could not be
   *         carried out - the KDF limiter shed it (JS-SEC-126). That is no verdict: the
   *         caller answers "try again later" and counts no failed attempt.
   */
  public Optional<DemoUser> authenticate(String username, String password) {
    char[] raw = password.toCharArray();
    DemoUser user;
    synchronized (this) {
      user = users.get(key(username));
    }
    // SB74: the key derivation runs outside the monitor, so sign-ins run in parallel.
    // An unknown user still runs a comparable dummy KDF so the response is not
    // distinguishable from a wrong password (CWE-203, CWE-208); SB19 (CWE-778): the
    // outcome becomes a credential audit event when the bootstrap registered a publisher
    Optional<String> storedHash = Optional.ofNullable(user).map(DemoUser::passwordHash);
    Optional<CredentialAuditPublisher> publisher =
        JCustosServiceResolver.findCredentialAuditPublisher();
    CredentialVerificationResult result = publisher
        .map(p -> ConstantCostCredentialCheck.verify(
            storedHash, raw, hashingService, p, username, null))
        .orElseGet(() -> ConstantCostCredentialCheck.verify(storedHash, raw, hashingService));
    // JS-SEC-126 (CWE-703): a shed verification is "could not verify", not "wrong".
    CredentialVerificationUnavailableException.throwIfUnavailable(result);
    if (user == null || !(result instanceof CredentialVerificationResult.Verified verified)) {
      return Optional.empty();
    }
    String verifiedHash = user.passwordHash();
    DemoUser current;
    synchronized (this) {
      current = users.get(key(username));
      // SB74: the password was checked against a hash that has since been replaced - a
      // password change, a reset or another sign-in's rehash. That is no verdict on the
      // account as it is now; the caller answers "try again" and counts nothing.
      if (current == null || !current.passwordHash().equals(verifiedHash)) {
        throw new CredentialVerificationUnavailableException();
      }
      // SB08: the account's status decides after the password, so the answer costs
      // the same KDF run as a wrong password.
      if (!admitsSignIn(accounts.get(key(username)))) {
        return Optional.empty();
      }
    }
    RehashDecision rehash = hashingService.needsRehash(verifiedHash);
    if (rehash instanceof RehashDecision.Required required) {
      try {
        PasswordHashResult fresh = hashingService.hash(raw);
        synchronized (this) {
          DemoUser stored = users.get(key(username));
          // SB74: hashed outside the monitor - store it only over the hash it replaces
          if (stored != null && stored.passwordHash().equals(verifiedHash)) {
            DemoUser upgraded = new DemoUser(
                stored.username(), stored.displayName(), fresh.encodedHash(), stored.role());
            users.put(key(upgraded.username()), upgraded);
            current = upgraded;
            // SB19: every rehashRequired=true is followed by a CredentialRehashed
            publisher.ifPresent(p -> p.publishRehash(username, verified, required, fresh));
          }
        }
      } catch (RuntimeException rehashFailure) {
        // Login already succeeded against the existing hash. A rehash can fail for a
        // password the new algorithm refuses - JS-SEC-133: bcrypt rejects a legacy password
        // of 72 bytes or one containing U+0000 - so the old hash stays and the user has to
        // choose a new password. Only the exception type is logged, never the password.
        logger().warn("Password hash of a user could not be upgraded ({}); the old hash stays "
            + "in place and the user should choose a new password.",
            rehashFailure.getClass().getSimpleName());
      }
    }
    return Optional.of(current);
  }

  /** Test seam: returns the stored hash for the given username, or empty. */
  public synchronized Optional<String> storedPasswordHash(String username) {
    DemoUser user = users.get(key(username));
    return user == null ? Optional.empty() : Optional.of(user.passwordHash());
  }

  /**
   * Stores a prepared account (its hash computed by the caller) and emits a
   * {@link UserCreated} audit event. The name is not checked against {@link UsernameRule}, so a
   * caller can bring in accounts of an earlier store.
   *
   * @param user the account; non-null
   * @throws IllegalStateException when an account of the same name exists - since 00.87.00
   *                               compared without regard to case (SL097)
   */
  public synchronized void register(DemoUser user) {
    if (nameTaken(user.username())) {
      throw new IllegalStateException("user already exists: " + user.username());
    }
    put(user);
    audit(new UserCreated(
        Instant.now(Clock.systemUTC()),
        user.username(), user.role().name(), null));
  }

  /**
   * {@link #create(String, String, String, DemoRole, String)} on behalf of the system: the
   * {@link UserCreated} event carries the actor {@code null}, "anonymous or system" in the
   * contract of {@code jCustos-core} - the path of start accounts and tests.
   */
  public DemoUser create(
      String username, String plaintextPassword, String displayName, DemoRole role) {
    return create(username, plaintextPassword, displayName, role, null);
  }

  /**
   * Hashes the plaintext password and registers the new user. Throws
   * {@link IllegalStateException} if the username already exists - since 00.87.00 compared
   * without regard to case, so {@code ADMIN} is refused next to {@code admin} (SL097). Emits
   * a {@link UserCreated} audit event on success.
   *
   * @param actorId the subject id of the administrator who creates the account - in this demo
   *                the administrator's user name - audited as {@code UserCreated.createdBy}
   *                (SL113, CWE-778); {@code null} only for the system
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public DemoUser create(
      String username, String plaintextPassword, String displayName, DemoRole role,
      String actorId) {
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(plaintextPassword, "password");
    Objects.requireNonNull(role, "role");
    synchronized (this) {
      if (nameTaken(username)) {
        throw new IllegalStateException("user already exists: " + username);
      }
    }
    // SB74: the key derivation runs outside the monitor; the name is checked again before
    // the account is stored, in case a parallel request took it in the meantime.
    String hash = hashingService.hash(plaintextPassword.toCharArray()).encodedHash();
    DemoUser user = new DemoUser(
        username, displayName == null ? username : displayName, hash, role);
    synchronized (this) {
      if (nameTaken(username)) {
        throw new IllegalStateException("user already exists: " + username);
      }
      put(user);
      audit(new UserCreated(
          Instant.now(Clock.systemUTC()), username, role.name(), actorId));
    }
    return user;
  }

  /**
   * Removes the user identified by {@code username} and emits a {@link UserDeleted} audit
   * event.
   * <p>
   * SL076 (sibling of JS-SEC-132, CWE-269): the last account holding {@link DemoRole#ROLE_ADMIN}
   * is never removed. The check and the removal run under the store's monitor, so two parallel
   * deletions of the last two administrators cannot both succeed.
   *
   * @param username the account to remove; non-null
   * @return the removed user, {@link DemoUserStoreError#UNKNOWN_USER} when no such account
   *         exists, or {@link DemoUserStoreError#LAST_ADMINISTRATOR} - nothing changed and no
   *         event was emitted
   * @param actorId  the subject id of the administrator who deletes the account, audited as
   *                 {@code UserDeleted.deletedBy} (SL113, CWE-778); {@code null} only for the
   *                 system
   * @since 00.87.00 (until 00.86.00 a {@code boolean} and without the administrator check)
   */
  @ExperimentalJCustosApi
  public synchronized Result<DemoUser, DemoUserStoreError> deleteUser(String username,
                                                                      String actorId) {
    Objects.requireNonNull(username, "username");
    DemoUser existing = users.get(key(username));
    if (existing == null) {
      return Result.failure(DemoUserStoreError.UNKNOWN_USER);
    }
    if (isLastAdministrator(existing)) {
      return Result.failure(DemoUserStoreError.LAST_ADMINISTRATOR);
    }
    users.remove(key(username));
    accounts.remove(key(username));
    // SC113: the spelling the account was created with, whatever spelling was asked for
    audit(new UserDeleted(
        Instant.now(Clock.systemUTC()), existing.username(), actorId));
    return Result.success(existing);
  }

  /**
   * Removes the account on behalf of the system.
   *
   * @param username the account to remove; non-null
   * @return as {@link #deleteUser(String, String)}
   * @deprecated since 00.87.00 (SL113): an administrator's change names the administrator -
   *     use {@link #deleteUser(String, String)}
   */
  @Deprecated(since = "00.87.00")
  public Result<DemoUser, DemoUserStoreError> deleteUser(String username) {
    return deleteUser(username, null);
  }

  /**
   * SL097 (CWE-1289): whether an account of this name exists, without regard to case. Caller
   * holds the monitor.
   */
  private boolean nameTaken(String username) {
    // SC113: the canonical key covers case (SL097), width and surrounding white space
    return users.containsKey(key(username));
  }

  /** The key of {@link #users} and {@link #accounts} for {@code username} (SC113). */
  private static String key(String username) {
    return CANONICALIZER.canonicalize(username);
  }

  /** Caller holds the monitor. */
  private boolean isLastAdministrator(DemoUser user) {
    return user.role() == DemoRole.ROLE_ADMIN
        && users.values().stream().filter(u -> u.role() == DemoRole.ROLE_ADMIN).count() <= 1;
  }

  /**
   * SB32: the account behind an API key's subject id - the demo's subject ids are user
   * names. The subject resolver asks on every use of a key, so a deleted account ends its
   * keys and a role change narrows them at once.
   *
   * @param username the user name; {@code null} yields empty
   * @return the user, or empty when no such account exists
   * @since 00.84.30
   */
  public synchronized Optional<DemoUser> findUser(String username) {
    return username == null ? Optional.empty() : Optional.ofNullable(users.get(key(username)));
  }

  public synchronized boolean hasAnyAdministrator() {
    return users.values().stream().anyMatch(u -> u.role() == DemoRole.ROLE_ADMIN);
  }

  /**
   * Snapshot of all registered users, in insertion order. Used by the
   * {@code GET /api/admin/users} endpoint that backs the rest-client
   * Role-Admin-UI.
   */
  public synchronized List<DemoUser> listAll() {
    return List.copyOf(users.values());
  }

  /**
   * Outcome of {@link #setRole(String, DemoRole, String)}.
   *
   * @param user    the account as it is after the call
   * @param changed {@code true} when the role was replaced, {@code false} when the account
   *                already held it
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public record RoleChange(DemoUser user, boolean changed) {
    public RoleChange {
      Objects.requireNonNull(user, "user");
    }
  }

  /**
   * Replaces the role of the user identified by {@code username}. No change when the user
   * already has the role. On a real change publishes both a {@link RoleRevoked} (for the
   * previous role) and a {@link RoleAssigned} (for the new role) audit event; audit failures
   * are swallowed so the mutation always succeeds.
   * <p>
   * SL076 (sibling of JS-SEC-132, CWE-269): the last account holding {@link DemoRole#ROLE_ADMIN}
   * never loses the role. The check and the change run under the store's monitor.
   *
   * @param username the account; non-null
   * @param newRole  the role to set; non-null
   * @return the account and whether it changed, {@link DemoUserStoreError#UNKNOWN_USER} when no
   *         such account exists, or {@link DemoUserStoreError#LAST_ADMINISTRATOR} - nothing
   *         changed and no event was emitted
   * @param actorId  the subject id of the administrator who changes the role, audited as
   *                 {@code RoleRevoked.revokedBy} and {@code RoleAssigned.assignedBy} (SL113,
   *                 CWE-778); {@code null} only for the system
   * @since 00.87.00 (until 00.86.00 a {@code boolean} and without the administrator check)
   */
  @ExperimentalJCustosApi
  public synchronized Result<RoleChange, DemoUserStoreError> setRole(
      String username, DemoRole newRole, String actorId) {
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(newRole, "newRole");
    DemoUser current = users.get(key(username));
    if (current == null) {
      return Result.failure(DemoUserStoreError.UNKNOWN_USER);
    }
    if (current.role() == newRole) {
      return Result.success(new RoleChange(current, false));
    }
    if (isLastAdministrator(current)) {
      return Result.failure(DemoUserStoreError.LAST_ADMINISTRATOR);
    }
    DemoUser updated = new DemoUser(
        current.username(), current.displayName(), current.passwordHash(), newRole);
    users.put(key(username), updated);
    audit(new RoleRevoked(
        Instant.now(Clock.systemUTC()),
        current.username(), current.role().name(), actorId));
    audit(new RoleAssigned(
        Instant.now(Clock.systemUTC()),
        current.username(), newRole.name(), actorId));
    return Result.success(new RoleChange(updated, true));
  }

  /**
   * Replaces the role on behalf of the system.
   *
   * @param username the account; non-null
   * @param newRole  the role to set; non-null
   * @return as {@link #setRole(String, DemoRole, String)}
   * @deprecated since 00.87.00 (SL113): an administrator's change names the administrator -
   *     use {@link #setRole(String, DemoRole, String)}
   */
  @Deprecated(since = "00.87.00")
  public Result<RoleChange, DemoUserStoreError> setRole(String username, DemoRole newRole) {
    return setRole(username, newRole, null);
  }

  /**
   * SB08: the account as a credential record - the current hash of the user, the status the
   * lifecycle service last wrote.
   */
  @Override
  public synchronized Optional<CredentialRecord> findByUsername(String username) {
    if (username == null) {
      return Optional.empty();
    }
    DemoUser user = users.get(key(username));
    CredentialRecord account = accounts.get(key(username));
    if (user == null || account == null) {
      return Optional.empty();
    }
    return Optional.of(withCurrentHash(account, user));
  }

  @Override
  public synchronized CredentialUpdateResult updateHashIfCurrent(
      String username, String expectedEncodedHash, String newEncodedHash, Instant when) {
    DemoUser user = users.get(key(username));
    CredentialRecord account = accounts.get(key(username));
    if (user == null || account == null) {
      return CredentialUpdateResult.NotFound.INSTANCE;
    }
    if (!user.passwordHash().equals(expectedEncodedHash)) {
      return CredentialUpdateResult.Stale.INSTANCE;
    }
    users.put(key(username), new DemoUser(
        user.username(), user.displayName(), newEncodedHash, user.role()));
    CredentialRecord updated = withCurrentHash(account, user).withHash(newEncodedHash, when);
    accounts.put(key(username), updated);
    return new CredentialUpdateResult.Updated(updated);
  }

  @Override
  public synchronized CredentialUpdateResult updateStatusIfCurrent(
      String username, CredentialStatus expectedStatus, CredentialStatus newStatus,
      Instant when) {
    DemoUser user = users.get(key(username));
    CredentialRecord account = accounts.get(key(username));
    if (user == null || account == null) {
      return CredentialUpdateResult.NotFound.INSTANCE;
    }
    if (account.status() != expectedStatus) {
      return CredentialUpdateResult.Stale.INSTANCE;
    }
    CredentialRecord updated = withCurrentHash(account, user).withStatus(newStatus, when);
    accounts.put(key(username), updated);
    return new CredentialUpdateResult.Updated(updated);
  }

  private static CredentialRecord withCurrentHash(CredentialRecord account, DemoUser user) {
    return new CredentialRecord(account.username(), user.passwordHash(), account.status(),
        account.version(), account.createdAt(), account.updatedAt(),
        account.secretChangedAt(), account.compromisedSince());
  }

  /** The statuses whose lifecycle decision lets the password sign-in proceed. */
  private static boolean admitsSignIn(CredentialRecord account) {
    return account != null && switch (account.status()) {
      case ACTIVE, REHASH_REQUIRED, DEPRECATED_ALGORITHM -> true;
      default -> false;
    };
  }

  private static void audit(AuditEvent event) {
    JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
    try {
      sink.publish(event);
    } catch (RuntimeException ignored) {
      // never block role admin because the audit sink failed
    }
  }
}
