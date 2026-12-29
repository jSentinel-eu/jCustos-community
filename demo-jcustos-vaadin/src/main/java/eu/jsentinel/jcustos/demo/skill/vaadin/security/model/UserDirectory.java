package eu.jsentinel.jcustos.demo.skill.vaadin.security.model;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;

import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Application user store. Decoupled from the concrete in-memory
 * implementation so a future backend swap (DB, LDAP, IAM) does not
 * touch consumers.
 *
 * <p>A user id is never issued twice (RF10, CWE-694, CWE-613). The
 * authorisation service resolves the roles of a session through the id
 * the session holds, so an id that came back for a new account would hand
 * the new account's roles to a session the deletion of the old account
 * missed. Every implementation keeps the highest id it has ever issued -
 * across deletions and, for a persistent directory, across restarts -
 * {@link #createUser} issues the next one above it, and an id at or below
 * it is refused when a caller brings its own.
 *
 * <p>An existing account is never replaced, and the directory never loses
 * its last administrator (SB38-B, CWE-694, CWE-754): a taken user name is
 * refused, and so are the deletion of the last account with the
 * {@code ADMIN} role and the revocation of that role from it. The
 * directory enforces this under its own lock, whichever caller asks, and
 * a refused change writes and audits nothing.
 *
 * <p>Every account {@link #createUser} creates passes the directory's
 * {@link #passwordPolicy()} before anything is hashed (SL066, CWE-521): by
 * default {@code BootstrapBuilder.accountPasswordPolicy()}, at least
 * {@code BootstrapBuilder.MIN_PASSWORD_LENGTH} code points and - in the
 * hardening layer - the {@code PasswordPreflight}. The rule lives in the
 * directory, so no caller can create an account past it.
 *
 * <p>Every change an administrator makes names the administrator (SL114,
 * CWE-778): {@link #createUser(String, String, String, Set, String)},
 * {@link #deleteUser(Long, String)}, {@link #assignRole(Long, AuthorizationRole, String)}
 * and {@link #revokeRole(Long, AuthorizationRole, String)} take the subject id
 * of the acting account and audit it as {@code createdBy}, {@code deletedBy},
 * {@code assignedBy} and {@code revokedBy}. In the audit contract of
 * {@code jCustos-core} a {@code null} actor means "anonymous or system"; only
 * the system path - the start accounts of {@link #addUser} - audits one. The
 * signatures without an actor remain for that path and are deprecated.
 */
public interface UserDirectory {

  /**
   * Looks the user up and verifies the password.
   *
   * @return the user when the password matches, otherwise empty
   * @throws eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException
   *     when the password could not be checked (the KDF limiter shed the
   *     verification, JS-SEC-126) - "try again later", not "wrong password"
   */
  Optional<User> findByCredentials(Credentials credentials);

  default boolean checkCredentials(Credentials credentials) {
    return findByCredentials(credentials).isPresent();
  }

  Optional<User> findById(Long id);

  Stream<User> all();

  /**
   * Creates an account and issues its id under the directory's lock: one
   * above the highest id the directory has ever issued, including the ids
   * of deleted accounts (RF10). Use this method for every new account;
   * the role administration does.
   *
   * <p>The password has to pass {@link #passwordPolicy()} first (SL066).
   *
   * <p>The password hash is derived outside that lock (RF07, SC119): the
   * name is checked before the derivation and again when the account is
   * stored, and the id is drawn only then. A login never waits for a
   * running creation.
   *
   * @return the created user; {@link UserDirectoryError#PASSWORD_POLICY_VIOLATION}
   *     when the password does not pass the policy, or
   *     {@link UserDirectoryError#USERNAME_TAKEN} when the name is in use,
   *     also when a parallel creation took it while the hash was derived -
   *     in each case nothing is written or audited, and an existing account
   *     stays as it is
   * @param actorId the subject id of the administrator who creates the
   *     account, audited as {@code UserCreated.createdBy} (SL114); {@code null}
   *     only for the system
   * @since 00.84.30 (the password policy since 00.87.00, the actor since 00.87.00)
   */
  Result<User, UserDirectoryError> createUser(String username, String plaintextPassword,
                                              String name, Set<AuthorizationRole> roles,
                                              String actorId);

  /**
   * Creates an account on behalf of the system: audited with the actor
   * {@code null}, "anonymous or system".
   *
   * @deprecated since 00.87.00 (SL114): an administrator's change names the
   *     administrator - use {@link #createUser(String, String, String, Set, String)}
   */
  @Deprecated(since = "00.87.00")
  default Result<User, UserDirectoryError> createUser(String username, String plaintextPassword,
                                                      String name, Set<AuthorizationRole> roles) {
    return createUser(username, plaintextPassword, name, roles, null);
  }

  /**
   * Adds a user with a caller-chosen id. Prefer
   * {@link #createUser(String, String, String, Set, String)}, which issues the id.
   *
   * <p>Internal path for fixed start accounts (the development seed): it does
   * <strong>not</strong> apply {@link #passwordPolicy()} (SL066). Never hand a
   * password a person chose to it. It is the system's path, so it audits
   * {@code UserCreated} with the actor {@code null} (SL114).
   *
   * @throws IllegalStateException when the user name is in use, or when
   *     the id is not above the highest id the directory has ever issued
   *     (RF10) - an existing or a deleted account's id is never given to
   *     another account; nothing is written
   */
  void addUser(String username, String plaintextPassword, User user);

  /**
   * Adds a user whose password was already hashed elsewhere (typically
   * the bootstrap flow's {@code InitialAdminBootstrapService}). Bypasses
   * the directory's own hasher.
   *
   * @throws IllegalStateException when the user name is in use, or when
   *     the id is not above {@link #highestIssuedId()} (RF10); nothing is
   *     written
   */
  void registerWithHashedPassword(String username, String passwordHash, User user);

  /**
   * The highest user id this directory has ever issued; {@code 0} while it
   * has issued none. It never goes down, also not when the account that
   * held it is deleted (RF10). A caller that brings its own id - the
   * first-administrator setup - picks one above it.
   *
   * @since 00.84.30
   */
  long highestIssuedId();

  /**
   * Deletes the account {@code id}.
   *
   * @return the deleted user, {@link UserDirectoryError#UNKNOWN_USER}, or
   *     {@link UserDirectoryError#LAST_ADMINISTRATOR} for the last account
   *     with the {@code ADMIN} role (SB38-B) - a refused deletion writes and
   *     audits nothing
   * @param actorId the subject id of the administrator who deletes the
   *     account, audited as {@code UserDeleted.deletedBy} (SL114); {@code null}
   *     only for the system
   * @since 00.85.00 (returns {@code Result}; before, {@code void}; the actor since 00.87.00)
   */
  Result<User, UserDirectoryError> deleteUser(Long id, String actorId);

  /**
   * Deletes the account {@code id} on behalf of the system.
   *
   * @deprecated since 00.87.00 (SL114): use {@link #deleteUser(Long, String)}
   */
  @Deprecated(since = "00.87.00")
  default Result<User, UserDirectoryError> deleteUser(Long id) {
    return deleteUser(id, null);
  }

  /** @return {@code true} if at least one user has the {@code ADMIN} role */
  boolean hasAnyAdministrator();

  /**
   * Grants {@code role} to the account {@code id}; a role it already has
   * leaves it unchanged.
   *
   * @param actorId the subject id of the administrator who grants the role,
   *     audited as {@code RoleAssigned.assignedBy} (SL114); {@code null} only
   *     for the system
   * @return the user after the change, or {@link UserDirectoryError#UNKNOWN_USER}
   * @since 00.85.00 (returns {@code Result}; before, {@code void}; the actor since 00.87.00)
   */
  Result<User, UserDirectoryError> assignRole(Long id, AuthorizationRole role, String actorId);

  /**
   * Grants {@code role} to the account {@code id} on behalf of the system.
   *
   * @deprecated since 00.87.00 (SL114): use
   *     {@link #assignRole(Long, AuthorizationRole, String)}
   */
  @Deprecated(since = "00.87.00")
  default Result<User, UserDirectoryError> assignRole(Long id, AuthorizationRole role) {
    return assignRole(id, role, null);
  }

  /**
   * Takes {@code role} from the account {@code id}; a role it does not have
   * leaves it unchanged.
   *
   * @return the user after the change, {@link UserDirectoryError#UNKNOWN_USER},
   *     or {@link UserDirectoryError#LAST_ADMINISTRATOR} when the last
   *     administrator would lose the {@code ADMIN} role (SB38-B) - a refused
   *     revocation writes and audits nothing
   * @param actorId the subject id of the administrator who takes the role,
   *     audited as {@code RoleRevoked.revokedBy} (SL114); {@code null} only
   *     for the system
   * @since 00.85.00 (returns {@code Result}; before, {@code void}; the actor since 00.87.00)
   */
  Result<User, UserDirectoryError> revokeRole(Long id, AuthorizationRole role, String actorId);

  /**
   * Takes {@code role} from the account {@code id} on behalf of the system.
   *
   * @deprecated since 00.87.00 (SL114): use
   *     {@link #revokeRole(Long, AuthorizationRole, String)}
   */
  @Deprecated(since = "00.87.00")
  default Result<User, UserDirectoryError> revokeRole(Long id, AuthorizationRole role) {
    return revokeRole(id, role, null);
  }

  /**
   * The credential pipeline this directory hashes and verifies with - the
   * service the bootstrap configured with {@code .credentials(c -> c.hashing(...))}
   * (JS-SEC-134). The first-administrator setup hashes with the same service,
   * so the administrator it creates can log in.
   */
  PasswordHashingService hashingService();

  /**
   * The password policy {@link #createUser} applies (SL066, CWE-521). Its
   * {@link PasswordPolicy#minLength()} is the hint the role administration
   * shows next to the password field; the decision is the directory's.
   *
   * @return the policy; never {@code null}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  PasswordPolicy passwordPolicy();
}
