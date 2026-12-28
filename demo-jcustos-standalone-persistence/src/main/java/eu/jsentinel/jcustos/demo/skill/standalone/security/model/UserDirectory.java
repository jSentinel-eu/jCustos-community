package eu.jsentinel.jcustos.demo.skill.standalone.security.model;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.demo.skill.standalone.security.roles.AuthorizationRole;

import java.util.Objects;
import java.util.Optional;
import java.util.stream.Stream;

/**
 * Application user store. Decoupled from the concrete in-memory
 * implementation so a future backend swap (DB, LDAP, IAM) does not
 * touch consumers.
 *
 * <p>Every change an administrator makes names the administrator (SL113,
 * CWE-778): {@link #addUser(String, char[], User, String)},
 * {@link #deleteUser(Long, String)}, {@link #assignRole(Long, AuthorizationRole, String)}
 * and {@link #revokeRole(Long, AuthorizationRole, String)} take the subject id
 * of the acting account and audit it as {@code createdBy}, {@code deletedBy},
 * {@code assignedBy} and {@code revokedBy}. In the audit contract of
 * {@code jCustos-core} a {@code null} actor means "anonymous or system": the
 * signatures without an actor are the system's path (start accounts, set-up
 * scripts); the role and deletion signatures without one are deprecated.
 *
 * <p>The account is named as the event types of {@code jCustos-core} define it
 * (SL113, decision SL113-D2): {@code UserCreated} and {@code UserDeleted} carry
 * the user name, {@code RoleAssigned} and {@code RoleRevoked} the subject id -
 * the account's id, never reissued (SL062), the same id the actor fields carry.
 */
public interface UserDirectory {

  /**
   * Verifies the credentials. An unknown username costs one KDF run like
   * a wrong password, so the answer time does not reveal which names exist
   * (CWE-208).
   *
   * @return the user, or empty for unknown name or wrong password
   * @throws CredentialVerificationUnavailableException when the
   *         verification was shed under load (JS-SEC-126) — neither a
   *         success nor a failed attempt; answer "try again later"
   */
  Optional<User> findByCredentials(Credentials credentials);

  default boolean checkCredentials(Credentials credentials) {
    return findByCredentials(credentials).isPresent();
  }

  Optional<User> findById(Long id);

  Stream<User> all();

  /**
   * Creates a new account (SL061, SL062). The password has to pass
   * {@link #passwordPolicy()} - the rule the first administrator passed as
   * well - before it is hashed with {@link #hashingService()}.
   * {@code password} is overwritten with {@code '\0'} before the method
   * returns, whether the account was created or not.
   *
   * <p>An existing account is never replaced: a user name in use, or an id
   * that is not above {@link #highestIssuedId()} - the id of an existing or
   * of a deleted account - is refused. To change the roles of an account use
   * {@link #assignRole} and {@link #revokeRole}; a password change needs an
   * operation of its own with its own audit event, never {@code addUser}.
   * Only {@link #registerWithHashedPassword}, reserved to the bootstrap,
   * stores a password without this policy.
   *
   * @param actorId the subject id of the administrator who creates the
   *     account, audited as {@code UserCreated.createdBy} (SL113); {@code null}
   *     only for the system
   * @return the created user, or the policy's refusal; after a refusal
   *         nothing is stored and no {@code UserCreated} is audited
   * @throws IllegalStateException when the user name is in use or the id is
   *         not above {@link #highestIssuedId()}; nothing is stored
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  Result<User, PasswordRejected> addUser(String username, char[] password, User user,
                                         String actorId);

  /**
   * {@link #addUser(String, char[], User, String)} on behalf of the
   * system: audited with the actor {@code null}, "anonymous or system" - the
   * path of start accounts and set-up scripts (SL113).
   *
   * @return the created user, or the policy's refusal
   * @throws IllegalStateException when the user name is in use or the id is
   *         not above {@link #highestIssuedId()}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default Result<User, PasswordRejected> addUser(String username, char[] password, User user) {
    return addUser(username, password, user, null);
  }

  /**
   * {@link #addUser(String, char[], User)} for a password held as a
   * {@code String}; the temporary {@code char[]} is overwritten as well.
   * Until 00.86.00 this method returned nothing, applied no password policy
   * and replaced an existing account of the same name (SL061, SL062).
   *
   * @return the created user, or the policy's refusal
   * @throws IllegalStateException when the user name is in use or the id is
   *         not above {@link #highestIssuedId()}
   */
  default Result<User, PasswordRejected> addUser(String username, String plaintextPassword, User user) {
    Objects.requireNonNull(plaintextPassword, "plaintextPassword");
    return addUser(username, plaintextPassword.toCharArray(), user);
  }

  /**
   * Adds a user whose password was already hashed elsewhere (typically
   * the bootstrap flow's {@code InitialAdminBootstrapService}, which applied
   * {@link #passwordPolicy()} first). Bypasses the directory's own hashing
   * and its password policy - reserved to the bootstrap; the hash must come
   * from {@link #hashingService()}, or the user cannot log in.
   *
   * @throws IllegalStateException when the user name is in use or the id is
   *         not above {@link #highestIssuedId()} (SL062); nothing is stored
   */
  void registerWithHashedPassword(String username, String passwordHash, User user);

  /**
   * The highest user id this directory has ever issued; {@code 0} while it
   * has issued none. It never goes down, also not when the account that held
   * it is deleted (SL062, as RF10 in the Vaadin demos), so the id of a
   * deleted account never comes back. A caller that brings its own id - the
   * first-administrator setup - picks one above it.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  long highestIssuedId();

  /**
   * The password policy {@link #addUser} applies (SL061). It has to hold the
   * account policy of {@code BootstrapBuilder.accountPasswordPolicy()}; an
   * application rule goes on top of it through
   * {@code BootstrapBuilder.accountPasswordPolicy(PasswordPolicy)}, so it can
   * tighten the policy but not loosen it. The first-administrator bootstrap
   * applies this policy on top of the account policy as well, so the first
   * administrator and every later account follow one rule, and an
   * implementation that answers a weaker policy still cannot lower the bar
   * for the first administrator.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  PasswordPolicy passwordPolicy();

  /**
   * Deletes the account {@code id}; an unknown id changes nothing.
   *
   * @param actorId the subject id of the administrator who deletes the
   *     account, audited as {@code UserDeleted.deletedBy} (SL113); {@code null}
   *     only for the system
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  void deleteUser(Long id, String actorId);

  /**
   * Deletes the account {@code id} on behalf of the system.
   *
   * @deprecated since 00.87.00 (SL113): use {@link #deleteUser(Long, String)}
   */
  @Deprecated(since = "00.87.00")
  default void deleteUser(Long id) {
    deleteUser(id, null);
  }

  /** @return {@code true} if at least one user has the {@code ADMIN} role */
  boolean hasAnyAdministrator();

  /**
   * Grants {@code role} to the account {@code id}; a role it already has, or
   * an unknown id, changes nothing.
   *
   * @param actorId the subject id of the administrator who grants the role,
   *     audited as {@code RoleAssigned.assignedBy} (SL113); {@code null} only
   *     for the system
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  void assignRole(Long id, AuthorizationRole role, String actorId);

  /**
   * Grants {@code role} to the account {@code id} on behalf of the system.
   *
   * @deprecated since 00.87.00 (SL113): use
   *     {@link #assignRole(Long, AuthorizationRole, String)}
   */
  @Deprecated(since = "00.87.00")
  default void assignRole(Long id, AuthorizationRole role) {
    assignRole(id, role, null);
  }

  /**
   * Takes {@code role} from the account {@code id}; a role it does not have,
   * or an unknown id, changes nothing.
   *
   * @param actorId the subject id of the administrator who takes the role,
   *     audited as {@code RoleRevoked.revokedBy} (SL113); {@code null} only
   *     for the system
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  void revokeRole(Long id, AuthorizationRole role, String actorId);

  /**
   * Takes {@code role} from the account {@code id} on behalf of the system.
   *
   * @deprecated since 00.87.00 (SL113): use
   *     {@link #revokeRole(Long, AuthorizationRole, String)}
   */
  @Deprecated(since = "00.87.00")
  default void revokeRole(Long id, AuthorizationRole role) {
    revokeRole(id, role, null);
  }

  /**
   * The password pipeline the directory hashes and verifies with — the one
   * the bootstrap configured through {@code .credentials(c -> c.hashing(...))}
   * (JS-SEC-134). Every component that writes a password hash for this
   * directory must use it.
   */
  PasswordHashingService hashingService();
}
