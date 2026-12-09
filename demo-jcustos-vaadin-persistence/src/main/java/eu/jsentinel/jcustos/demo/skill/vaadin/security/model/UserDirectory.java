package eu.jsentinel.jcustos.demo.skill.vaadin.security.model;

import com.svenruppert.functional.result.Result;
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
   * @return the created user, or {@link UserDirectoryError#USERNAME_TAKEN}
   *     when the name is in use - the existing account stays as it is and
   *     nothing is hashed, written or audited
   * @since 00.84.30
   */
  Result<User, UserDirectoryError> createUser(String username, String plaintextPassword,
                                              String name, Set<AuthorizationRole> roles);

  /**
   * Adds a user with a caller-chosen id. Prefer
   * {@link #createUser(String, String, String, Set)}, which issues the id.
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

  void deleteUser(Long id);

  /** @return {@code true} if at least one user has the {@code ADMIN} role */
  boolean hasAnyAdministrator();

  void assignRole(Long id, AuthorizationRole role);

  void revokeRole(Long id, AuthorizationRole role);

  /**
   * The credential pipeline this directory hashes and verifies with - the
   * service the bootstrap configured with {@code .credentials(c -> c.hashing(...))}
   * (JS-SEC-134). The first-administrator setup hashes with the same service,
   * so the administrator it creates can log in.
   */
  PasswordHashingService hashingService();
}
