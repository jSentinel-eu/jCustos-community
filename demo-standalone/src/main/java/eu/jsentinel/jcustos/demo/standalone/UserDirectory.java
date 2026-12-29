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
package eu.jsentinel.jcustos.demo.standalone;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.password.ConstantCostCredentialCheck;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;

import java.util.Arrays;
import java.util.EnumSet;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory user directory shared across the demo's
 * {@code AuthenticationService} and {@code AuthorizationService}
 * SPI implementations. Singleton.
 *
 * <p>Passwords are stored as hashes of the credential pipeline
 * ({@code JCustosServiceResolver.credentialHashingService()}) and
 * verified through it — never in clear text, never compared with
 * {@code String.equals} (JS-SEC-137). An unknown name costs one KDF run
 * like a wrong password (CWE-208); a verification shed under load
 * surfaces as {@link CredentialVerificationUnavailableException}
 * (JS-SEC-126).
 *
 * <p>The directory starts empty. The fixed-password demo accounts
 * ({@code admin/admin}, {@code librarian/librarian}, {@code alice/alice})
 * exist only when the development switch
 * {@value #INSECURE_SEED_ACCOUNTS_PROPERTY}{@code =true} is set; the CLI
 * refuses the switch outside {@code DEVELOPMENT} mode.
 *
 * <p>One account per canonical name (SC113, JS-SEC-123, CWE-178): accounts
 * are keyed by {@link SubjectKeyCanonicalizer#defaults()} - NFKC, lower
 * case, trimmed - the canonicaliser the default login throttle counts on.
 * {@code Alice} next to {@code alice} is refused, and {@code ALICE} signs in
 * to {@code alice}. Until 00.86.00 names were compared exactly, so a second
 * account {@code Alice} shared the failure counter of {@code alice} and reset
 * it with every sign-in. Each account keeps its registered spelling.
 */
public final class UserDirectory implements HasLogger {

  /**
   * Development switch for the fixed-password demo accounts. Off by default
   * (JS-SEC-137): a copied application must not be usable with
   * {@code admin/admin}.
   */
  public static final String INSECURE_SEED_ACCOUNTS_PROPERTY = "jcustos.demo.insecure-seed-accounts";

  private static final UserDirectory INSTANCE = new UserDirectory();

  /** SC113: the canonicaliser of the default login throttle. */
  private static final SubjectKeyCanonicalizer CANONICALIZER = SubjectKeyCanonicalizer.defaults();

  /** Accounts by canonical name ({@link #key(String)}, SC113). */
  private final Map<String, Stored> byUsername = new ConcurrentHashMap<>();

  private UserDirectory() {
    if (insecureSeedAccountsRequested()) {
      seedInsecureDemoAccounts();
    }
  }

  public static UserDirectory instance() {
    return INSTANCE;
  }

  /** @return whether {@value #INSECURE_SEED_ACCOUNTS_PROPERTY} is set to {@code true} */
  public static boolean insecureSeedAccountsRequested() {
    return Boolean.getBoolean(INSECURE_SEED_ACCOUNTS_PROPERTY);
  }

  /**
   * Adds the fixed-password demo accounts if they are missing.
   * <strong>Development only.</strong>
   */
  public synchronized void seedInsecureDemoAccounts() {
    if (byUsername.containsKey(key("admin"))) {
      return;
    }
    logger().warn("{}=true: seeding fixed-password demo accounts - local development only",
        INSECURE_SEED_ACCOUNTS_PROPERTY);
    addUser("admin", "admin", new User("admin", "Administrator",
        EnumSet.of(Role.ADMIN, Role.LIBRARIAN, Role.MEMBER)));
    addUser("librarian", "librarian", new User("librarian", "Librarian",
        EnumSet.of(Role.LIBRARIAN, Role.MEMBER)));
    addUser("alice", "alice", new User("alice", "Alice",
        EnumSet.of(Role.MEMBER)));
  }

  /**
   * Creates a new account. An existing account is never replaced (SL062,
   * CWE-694): a user name in use is refused, so a second {@code addUser}
   * cannot take over the password and the roles of an account, and nothing
   * changes. Use a dedicated operation to change an existing account. The
   * temporary {@code char[]} of the password is overwritten after hashing.
   *
   * @throws IllegalStateException when the user name is in use - since 00.87.00
   *         in any spelling with the same canonical form (SC113)
   */
  public void addUser(String username, String password, User user) {
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(password, "password");
    Objects.requireNonNull(user, "user");
    if (byUsername.containsKey(key(username))) {
      throw alreadyExists(username);
    }
    char[] raw = password.toCharArray();
    try {
      String hash = hashing().hash(raw).encodedHash();
      // putIfAbsent: a concurrent addUser of the same name between the check and here loses too
      if (byUsername.putIfAbsent(key(username), new Stored(username, user, hash)) != null) {
        throw alreadyExists(username);
      }
    } finally {
      Arrays.fill(raw, '\0');
    }
  }

  /**
   * @return the user, or empty for an unknown name or a wrong password
   * @throws CredentialVerificationUnavailableException when the verification
   *         was shed under load — answer "try again later"
   */
  public Optional<User> findByCredentials(Credentials credentials) {
    if (credentials == null || credentials.username() == null || credentials.password() == null) {
      return Optional.empty();
    }
    PasswordHashingService service = hashing();
    // SL108: a copy - the caller overwrites its own array after the login
    char[] raw = credentials.password().clone();
    try {
      Stored stored = byUsername.get(key(credentials.username()));
      Optional<String> storedHash = Optional.ofNullable(stored).map(Stored::passwordHash);
      // SB19 (CWE-778): the outcome becomes a credential audit event when the
      // bootstrap registered a publisher; one KDF run either way (CWE-208).
      CredentialVerificationResult result = JCustosServiceResolver.findCredentialAuditPublisher()
          .map(publisher -> ConstantCostCredentialCheck.verify(
              storedHash, raw, service, publisher, credentials.username(), null))
          .orElseGet(() -> ConstantCostCredentialCheck.verify(storedHash, raw, service));
      CredentialVerificationUnavailableException.throwIfUnavailable(result);
      return stored != null && result instanceof CredentialVerificationResult.Verified
          ? Optional.of(stored.user())
          : Optional.empty();
    } finally {
      Arrays.fill(raw, '\0');
    }
  }

  /** Test seam: the stored hash of {@code username}, or empty. */
  Optional<String> storedPasswordHash(String username) {
    Stored stored = username == null ? null : byUsername.get(key(username));
    return stored == null ? Optional.empty() : Optional.of(stored.passwordHash());
  }

  private static IllegalStateException alreadyExists(String username) {
    return new IllegalStateException("user already exists: " + username);
  }

  /** The key of {@link #byUsername} for {@code username} (SC113): its canonical form. */
  private static String key(String username) {
    return CANONICALIZER.canonicalize(username);
  }

  private static PasswordHashingService hashing() {
    return JCustosServiceResolver.credentialHashingService();
  }

  /**
   * One account as the directory keeps it: the spelling it was registered with (SC113), the
   * account and its hash. {@link #toString()} masks the hash (SL070, CWE-532): the generated
   * form would print it into any log line that formats the record.
   */
  private record Stored(String username, User user, String passwordHash) {
    @Override
    public String toString() {
      return "Stored[username=" + username + ", user=" + user + ", passwordHash=***]";
    }
  }
}
