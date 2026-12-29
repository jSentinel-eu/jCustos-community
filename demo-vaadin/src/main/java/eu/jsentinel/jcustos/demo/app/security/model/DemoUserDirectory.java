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
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.logout.SubjectId;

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
 * <p>
 * <strong>Every change names who made it (SL063, CWE-778, CWE-223).</strong> The mutators take
 * the {@link SubjectId} of the acting administrator, and the directory writes it into
 * {@code UserCreated.createdBy}, {@code UserDeleted.deletedBy}, {@code RoleAssigned.assignedBy}
 * and {@code RoleRevoked.revokedBy}; a {@code null} actor is refused with a
 * {@link NullPointerException} before anything changes. A change without a person behind it
 * names a fixed, recognisable system actor: {@link #SYSTEM_DEMO_SEED} for the demo accounts.
 * Until 00.87.00 every one of these events carried {@code null}, so no privileged change could
 * be attributed. The signatures without an actor remain for one transition period, are
 * deprecated and record {@link #SYSTEM_UNATTRIBUTED} - never {@code null}.
 */
public interface DemoUserDirectory {

  /**
   * The actor of the well-known demo accounts the directory creates itself.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  SubjectId SYSTEM_DEMO_SEED = SubjectId.of("system:demo-seed");

  /**
   * The actor the deprecated signatures without an actor record (SL063): the change is
   * audited as made by no known person, visibly so, instead of with {@code null}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  SubjectId SYSTEM_UNATTRIBUTED = SubjectId.of("system:unattributed");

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
   * <p>
   * The password has to pass {@link DemoPasswordPreflight} (SL064, CWE-521): the input policy,
   * the demo's block list of known-bad passwords and the minimum length - the same chain the
   * first-administrator setup applies. A refused password creates nothing.
   * <p>
   * The preflight and the derivation of the password hash run outside that lock (RF07,
   * SC119): the name is checked before them and again when the account is stored, and the id
   * is drawn only then. A login never waits for a running creation.
   *
   * @param actor the administrator who creates the account (SL063); never {@code null}
   * @return the created user; {@link UserDirectoryError#USERNAME_TAKEN} when the name is in
   *     use, also when a parallel creation took it while the hash was derived - the existing
   *     account stays as it is; or {@link UserDirectoryError#PASSWORD_REJECTED} when the
   *     password fails the preflight. On a refusal nothing is written or audited
   * @throws NullPointerException when {@code actor} is {@code null}; nothing changes
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  Result<MyUser, UserDirectoryError> createUser(String username, String plaintextPassword,
                                                String name, Set<AuthorizationRole> roles,
                                                SubjectId actor);

  /**
   * Creates an account without naming who creates it.
   *
   * @deprecated since 00.87.00 (SL063): the change is audited with
   *     {@link #SYSTEM_UNATTRIBUTED} as actor; pass the acting administrator to
   *     {@link #createUser(String, String, String, Set, SubjectId)}. Will be removed.
   * @since 00.85.00
   */
  @Deprecated(since = "00.87.00")
  default Result<MyUser, UserDirectoryError> createUser(String username, String plaintextPassword,
                                                        String name,
                                                        Set<AuthorizationRole> roles) {
    return createUser(username, plaintextPassword, name, roles, SYSTEM_UNATTRIBUTED);
  }

  /**
   * Adds a user with a caller-chosen id and a plaintext password. Demo-only
   * — the password is hashed at storage time but never stored as plaintext.
   * Prefer {@link #createUser(String, String, String, Set, SubjectId)}, which issues
   * the id.
   * <p>
   * <strong>No password policy is applied</strong> (SL064): this is the unchecked path for
   * the explicitly insecure demo accounts and for tests. Production code paths use
   * {@link #createUser(String, String, String, Set, SubjectId)}.
   *
   * @param actor who adds the account (SL063): an administrator, or
   *              {@link #SYSTEM_DEMO_SEED}; never {@code null}
   * @throws IllegalStateException when the user name or the id is in use
   *     (SB38-B); the existing account is never replaced and nothing is
   *     written
   * @throws NullPointerException when {@code actor} is {@code null}; nothing is written
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  void addUser(String username, String plaintextPassword, MyUser user, SubjectId actor);

  /**
   * Adds a user without naming who adds it.
   *
   * @deprecated since 00.87.00 (SL063): the change is audited with
   *     {@link #SYSTEM_UNATTRIBUTED} as actor; use
   *     {@link #addUser(String, String, MyUser, SubjectId)}. Will be removed.
   */
  @Deprecated(since = "00.87.00")
  default void addUser(String username, String plaintextPassword, MyUser user) {
    addUser(username, plaintextPassword, user, SYSTEM_UNATTRIBUTED);
  }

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
   * @param actor the administrator who deletes the account (SL063); never {@code null}
   * @return the deleted user, {@link UserDirectoryError#UNKNOWN_USER}, or
   *     {@link UserDirectoryError#LAST_ADMINISTRATOR} for the last account
   *     with the {@code ADMIN} role (SB38-B)
   * @throws NullPointerException when {@code actor} is {@code null}; nothing changes
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  Result<MyUser, UserDirectoryError> deleteUser(Long id, SubjectId actor);

  /**
   * Removes the user with the given id without naming who removes it.
   *
   * @deprecated since 00.87.00 (SL063): the change is audited with
   *     {@link #SYSTEM_UNATTRIBUTED} as actor; use {@link #deleteUser(Long, SubjectId)}.
   *     Will be removed.
   * @since 00.85.00 (returns {@code Result}; before, {@code void})
   */
  @Deprecated(since = "00.87.00")
  default Result<MyUser, UserDirectoryError> deleteUser(Long id) {
    return deleteUser(id, SYSTEM_UNATTRIBUTED);
  }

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
   * @param actor the administrator who grants the role (SL063); never {@code null}
   * @return the user after the change, or {@link UserDirectoryError#UNKNOWN_USER}
   * @throws NullPointerException when {@code actor} is {@code null}; nothing changes
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default Result<MyUser, UserDirectoryError> assignRole(Long id, AuthorizationRole role,
                                                        SubjectId actor) {
    throw new UnsupportedOperationException("role assignment not supported");
  }

  /**
   * Adds {@code role} without naming who grants it.
   *
   * @deprecated since 00.87.00 (SL063): the change is audited with
   *     {@link #SYSTEM_UNATTRIBUTED} as actor; use
   *     {@link #assignRole(Long, AuthorizationRole, SubjectId)}. Will be removed.
   * @since 00.85.00 (returns {@code Result}; before, {@code void})
   */
  @Deprecated(since = "00.87.00")
  default Result<MyUser, UserDirectoryError> assignRole(Long id, AuthorizationRole role) {
    return assignRole(id, role, SYSTEM_UNATTRIBUTED);
  }

  /**
   * Removes {@code role} from the user identified by {@code id}; a role
   * the user does not have leaves it unchanged. Implementations should
   * publish a {@code RoleRevoked} audit entry.
   *
   * @param actor the administrator who revokes the role (SL063); never {@code null}
   * @return the user after the change, {@link UserDirectoryError#UNKNOWN_USER},
   *     or {@link UserDirectoryError#LAST_ADMINISTRATOR} when the last
   *     administrator would lose the {@code ADMIN} role (SB38-B)
   * @throws NullPointerException when {@code actor} is {@code null}; nothing changes
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default Result<MyUser, UserDirectoryError> revokeRole(Long id, AuthorizationRole role,
                                                        SubjectId actor) {
    throw new UnsupportedOperationException("role revocation not supported");
  }

  /**
   * Removes {@code role} without naming who revokes it.
   *
   * @deprecated since 00.87.00 (SL063): the change is audited with
   *     {@link #SYSTEM_UNATTRIBUTED} as actor; use
   *     {@link #revokeRole(Long, AuthorizationRole, SubjectId)}. Will be removed.
   * @since 00.85.00 (returns {@code Result}; before, {@code void})
   */
  @Deprecated(since = "00.87.00")
  default Result<MyUser, UserDirectoryError> revokeRole(Long id, AuthorizationRole role) {
    return revokeRole(id, role, SYSTEM_UNATTRIBUTED);
  }
}
