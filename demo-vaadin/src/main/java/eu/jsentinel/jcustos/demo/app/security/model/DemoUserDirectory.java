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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;

import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Demo-side user directory contract. Decoupled from the concrete
 * {@code InMemoryDemoUserDirectory} implementation so different storage
 * back-ends (database, LDAP, IAM) can plug in without touching the
 * consumers.
 * <p>
 * Lives in {@code demo-vaadin} on purpose — it is demo-specific. The
 * project-neutral abstractions are
 * {@link eu.jsentinel.jcustos.authentication.AuthenticationService}
 * and {@link eu.jsentinel.jcustos.bootstrap.AdministratorAccountStore}.
 * <p>
 * An existing account is never replaced, and the directory never loses its
 * last administrator (SB38-B, CWE-694, CWE-754): a taken user name or id is
 * refused, and so are the deletion of the last account with the
 * {@code ADMIN} role and the revocation of that role from it. The directory
 * enforces this under its own lock, whichever caller asks, and a refused
 * change writes and audits nothing. New accounts get their id from
 * {@link #createUser}, one above every id the directory has issued, so an
 * id is never handed out twice.
 */
public interface DemoUserDirectory {

  /** @return user matching the credentials, or empty if unknown / wrong password */
  Optional<MyUser> findByCredentials(Credentials credentials);

  /** Convenience boolean counterpart of {@link #findByCredentials(Credentials)}. */
  default boolean checkCredentials(Credentials credentials) {
    return findByCredentials(credentials).isPresent();
  }

  /** @return user with the given id, if present */
  Optional<MyUser> findById(Long id);

  /** All known users. The returned stream is independent of the directory state. */
  Stream<MyUser> all();

  /** @return {@code true} if at least one user has the {@code ADMIN} role */
  boolean hasAnyAdministrator();

  /**
   * Creates an account and issues its id under the directory's lock: one
   * above the highest id the directory has ever issued or registered,
   * including the ids of deleted accounts. Use this method for every new
   * account; the role administration does.
   *
   * @return the created user, or {@link UserDirectoryError#USERNAME_TAKEN}
   *     when the name is in use - the existing account stays as it is and
   *     nothing is hashed, written or audited
   * @since 00.85.00
   */
  Result<MyUser, UserDirectoryError> createUser(String username, String plaintextPassword,
                                                String name, Set<AuthorizationRole> roles);

  /**
   * Adds a user with a caller-chosen id and a plaintext password. Demo-only
   * — the password is hashed at storage time but never stored as plaintext.
   * Prefer {@link #createUser(String, String, String, Set)}, which issues
   * the id.
   *
   * @throws IllegalStateException when the user name or the id is in use
   *     (SB38-B); the existing account is never replaced and nothing is
   *     written
   */
  void addUser(String username, String plaintextPassword, MyUser user);

  /**
   * Adds a user whose password is already hashed by the bootstrap service.
   * Used by {@code VaadinAdministratorAccountStore} when the first
   * administrator is created via the bootstrap flow.
   *
   * @throws IllegalStateException when the user name or the id is in use;
   *     nothing is written
   */
  void registerWithHashedPassword(String username, String passwordHash, MyUser user);

  /**
   * The highest user id this directory has ever issued or registered;
   * {@code 0} while it holds none. It never goes down, also not when the
   * account that held it is deleted. A caller that brings its own id - the
   * first-administrator setup - picks one above it.
   *
   * @since 00.85.00
   */
  long highestIssuedId();

  /**
   * Removes the user with the given id.
   *
   * @return the deleted user, {@link UserDirectoryError#UNKNOWN_USER}, or
   *     {@link UserDirectoryError#LAST_ADMINISTRATOR} for the last account
   *     with the {@code ADMIN} role (SB38-B)
   * @since 00.85.00 (returns {@code Result}; before, {@code void})
   */
  Result<MyUser, UserDirectoryError> deleteUser(Long id);

  /**
   * Removes any pre-populated administrator entries. Called by the
   * bootstrap wiring before the first-run setup so the demo cannot fall
   * back to a pre-installed admin account.
   */
  void enableBootstrapMode();

  /**
   * The credential pipeline this directory hashes and verifies passwords
   * with. The first-administrator setup must hash with the same pipeline,
   * otherwise the administrator it creates cannot log in (JS-SEC-134).
   */
  PasswordHashingService hashingService();

  /**
   * Adds {@code role} to the user identified by {@code id}; a role the
   * user already has leaves it unchanged. Implementations that persist
   * users immutably must rebuild and re-store the {@link MyUser}.
   * Implementations that emit audit events should publish a
   * {@code RoleAssigned} entry.
   * <p>
   * Default throws — directories that don't support role mutation should
   * leave this method untouched and reject the call at the boundary.
   *
   * @return the user after the change, or {@link UserDirectoryError#UNKNOWN_USER}
   * @since 00.85.00 (returns {@code Result}; before, {@code void})
   */
  default Result<MyUser, UserDirectoryError> assignRole(Long id, AuthorizationRole role) {
    throw new UnsupportedOperationException("role assignment not supported");
  }

  /**
   * Removes {@code role} from the user identified by {@code id}; a role
   * the user does not have leaves it unchanged. Implementations should
   * publish a {@code RoleRevoked} audit entry.
   *
   * @return the user after the change, {@link UserDirectoryError#UNKNOWN_USER},
   *     or {@link UserDirectoryError#LAST_ADMINISTRATOR} when the last
   *     administrator would lose the {@code ADMIN} role (SB38-B)
   * @since 00.85.00 (returns {@code Result}; before, {@code void})
   */
  default Result<MyUser, UserDirectoryError> revokeRole(Long id, AuthorizationRole role) {
    throw new UnsupportedOperationException("role revocation not supported");
  }
}
