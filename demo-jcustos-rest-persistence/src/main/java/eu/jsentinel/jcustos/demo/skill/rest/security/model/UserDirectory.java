package eu.jsentinel.jcustos.demo.skill.rest.security.model;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.demo.skill.rest.security.roles.AuthorizationRole;

import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Application user store. Decoupled from the concrete in-memory
 * implementation so a future backend swap (DB, LDAP, IAM) does not
 * touch consumers.
 *
 * <p>Two rules hold for every implementation (SB38): an account is never
 * replaced by adding another one under the same user name or id, and no
 * change may leave the directory without an administrator once it has
 * one. A refused change writes nothing, audits nothing and answers with
 * a {@link UserDirectoryError}.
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
   * Creates an account and assigns its id. The id comes from a counter the
   * directory advances under its own lock; it is higher than every id the
   * directory has ever held, including deleted accounts, so an id is never
   * issued twice and no old token can point at a new account (SB38).
   *
   * @return the created user, or {@link UserDirectoryError#USERNAME_TAKEN}
   *         when the name is in use — the existing account, its hash and
   *         its tokens stay as they are
   * @since 00.84.30
   */
  Result<User, UserDirectoryError> createUser(String username, String plaintextPassword,
                                              String name, Set<AuthorizationRole> roles);

  /**
   * Adds an account with a caller-chosen id. Never replaces an existing
   * account (SB38): a user name or an id that is already in use is refused
   * before anything is hashed, written or audited. Prefer
   * {@link #createUser(String, String, String, Set)}, which picks the id.
   *
   * @return the added user, or {@link UserDirectoryError#USERNAME_TAKEN} /
   *         {@link UserDirectoryError#ID_TAKEN}
   */
  Result<User, UserDirectoryError> addUser(String username, String plaintextPassword, User user);

  /**
   * Adds a user whose password was already hashed elsewhere (typically
   * the bootstrap flow's {@code InitialAdminBootstrapService}). Bypasses
   * the directory's own hashing — the hash must come from
   * {@link #hashingService()}, or the user cannot log in.
   *
   * @throws IllegalStateException when the user name or the id is in use;
   *         the existing account is never replaced (SB38)
   */
  void registerWithHashedPassword(String username, String passwordHash, User user);

  /**
   * Replaces the password of the account {@code id}; the id, the name and
   * the roles stay. The caller ends the account's open sessions (SB38).
   *
   * @return the account, or {@link UserDirectoryError#UNKNOWN_USER}
   * @since 00.84.30
   */
  Result<User, UserDirectoryError> changePassword(Long id, String plaintextPassword);

  /**
   * Deletes the account {@code id}.
   *
   * @return the deleted user, {@link UserDirectoryError#UNKNOWN_USER}, or
   *         {@link UserDirectoryError#LAST_ADMINISTRATOR} for the last
   *         account with the {@code ADMIN} role
   */
  Result<User, UserDirectoryError> deleteUser(Long id);

  /** @return {@code true} if at least one user has the {@code ADMIN} role */
  boolean hasAnyAdministrator();

  /** @return the user after the change, or {@link UserDirectoryError#UNKNOWN_USER} */
  Result<User, UserDirectoryError> assignRole(Long id, AuthorizationRole role);

  /**
   * @return the user after the change, {@link UserDirectoryError#UNKNOWN_USER},
   *         or {@link UserDirectoryError#LAST_ADMINISTRATOR} when the last
   *         administrator would lose the {@code ADMIN} role
   */
  Result<User, UserDirectoryError> revokeRole(Long id, AuthorizationRole role);

  /**
   * The password pipeline the directory hashes and verifies with — the one
   * the bootstrap configured through {@code .credentials(c -> c.hashing(...))}
   * (JS-SEC-134). Every component that writes a password hash for this
   * directory must use it.
   */
  PasswordHashingService hashingService();
}
