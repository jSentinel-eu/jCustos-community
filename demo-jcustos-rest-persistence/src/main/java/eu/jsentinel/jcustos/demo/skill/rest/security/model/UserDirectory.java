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
 *
 * <p>Every change an administrator makes names the administrator (SL113,
 * CWE-778): {@link #createUser(String, String, String, Set, String)},
 * {@link #deleteUser(Long, String)}, {@link #assignRole(Long, AuthorizationRole, String)}
 * and {@link #revokeRole(Long, AuthorizationRole, String)} take the subject id
 * of the acting account - the {@code subjectId()} of the {@code JCustosSubject}
 * the handler was called with - and audit it as {@code createdBy},
 * {@code deletedBy}, {@code assignedBy} and {@code revokedBy}. In the audit
 * contract of {@code jCustos-core} a {@code null} actor means "anonymous or
 * system"; only the system path - the start accounts of {@link #addUser} -
 * audits one. The signatures without an actor remain for that path and are
 * deprecated.
 *
 * <p>The account is named as the event types of {@code jCustos-core} define it
 * (SL113, decision SL113-D2): {@code UserCreated} and {@code UserDeleted} carry
 * the user name, {@code RoleAssigned} and {@code RoleRevoked} the subject id -
 * the account's id, never reissued (SB38), the same id the actor fields and the
 * session events carry.
 */
public interface UserDirectory {

  /**
   * Verifies the credentials. An unknown username costs one KDF run like
   * a wrong password, so the answer time does not reveal which names exist
   * (CWE-208).
   *
   * <p>Besides the account, the answer carries the credential version of the
   * hash the password was checked against (SB38-C). The hash and the version
   * are read together, before the key derivation, which runs outside the
   * directory's lock; a login that issues a token checks the version
   * afterwards with {@link #isCredentialVersionCurrent(VerifiedLogin)}.
   *
   * @return the verified account, or empty for unknown name or wrong password
   * @throws CredentialVerificationUnavailableException when the
   *         verification was shed under load (JS-SEC-126) — neither a
   *         success nor a failed attempt; answer "try again later"
   * @since 00.85.00
   */
  Optional<VerifiedLogin> verifyCredentials(Credentials credentials);

  /**
   * Verifies the credentials like {@link #verifyCredentials(Credentials)}
   * and drops the credential version. Code that hands out a session or a
   * token after the check uses {@link #verifyCredentials(Credentials)}
   * instead, so that a password change or a deletion during the check is
   * not lost (SB38-C).
   *
   * @return the user, or empty for unknown name or wrong password
   * @throws CredentialVerificationUnavailableException when the
   *         verification was shed under load (JS-SEC-126)
   */
  default Optional<User> findByCredentials(Credentials credentials) {
    return verifyCredentials(credentials).map(VerifiedLogin::user);
  }

  /**
   * Whether the credentials of the verified account are still the ones its
   * password was checked against (SB38-C, CWE-367). Every password change
   * raises an account's credential version and a deletion removes it, so the
   * answer is {@code false} once either has happened since
   * {@link #verifyCredentials(Credentials)} read the hash. Decided under the
   * lock the mutators hold.
   *
   * <p>A login calls it <em>after</em> it has issued its token: a change that
   * comes later ends that token through the caller's
   * {@code TokenStore.revokeAllOf}, a change that came earlier is seen here,
   * and the login revokes the token itself. No order leaves a token alive.
   *
   * @since 00.85.00
   */
  boolean isCredentialVersionCurrent(VerifiedLogin verified);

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
   * @param actorId the subject id of the administrator who creates the
   *     account, audited as {@code UserCreated.createdBy} (SL113); {@code null}
   *     only for the system
   * @return the created user, or {@link UserDirectoryError#USERNAME_TAKEN}
   *         when the name is in use — the existing account, its hash and
   *         its tokens stay as they are
   * @since 00.84.30 (the actor since 00.87.00)
   */
  Result<User, UserDirectoryError> createUser(String username, String plaintextPassword,
                                              String name, Set<AuthorizationRole> roles,
                                              String actorId);

  /**
   * Creates an account on behalf of the system: audited with the actor
   * {@code null}, "anonymous or system".
   *
   * @deprecated since 00.87.00 (SL113): an administrator's change names the
   *     administrator - use {@link #createUser(String, String, String, Set, String)}
   */
  @Deprecated(since = "00.87.00")
  default Result<User, UserDirectoryError> createUser(String username, String plaintextPassword,
                                                      String name, Set<AuthorizationRole> roles) {
    return createUser(username, plaintextPassword, name, roles, null);
  }

  /**
   * Adds an account with a caller-chosen id. Never replaces an existing
   * account (SB38): a user name or an id that is already in use is refused
   * before anything is hashed, written or audited. Prefer
   * {@link #createUser(String, String, String, Set, String)}, which picks the id.
   * It is the system's path (the start accounts), so it audits
   * {@code UserCreated} with the actor {@code null} (SL113).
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
   * the roles stay. The caller ends the account's open sessions (SB38); the
   * account's credential version rises, so a login that checked the old
   * password meanwhile hands out no token (SB38-C).
   *
   * @return the account, or {@link UserDirectoryError#UNKNOWN_USER}
   * @since 00.84.30
   */
  Result<User, UserDirectoryError> changePassword(Long id, String plaintextPassword);

  /**
   * Deletes the account {@code id} together with its credential version, so
   * a login that checked its password meanwhile hands out no token (SB38-C).
   *
   * @param actorId the subject id of the administrator who deletes the
   *     account, audited as {@code UserDeleted.deletedBy} (SL113); {@code null}
   *     only for the system
   * @return the deleted user, {@link UserDirectoryError#UNKNOWN_USER}, or
   *         {@link UserDirectoryError#LAST_ADMINISTRATOR} for the last
   *         account with the {@code ADMIN} role
   * @since 00.87.00 (the actor)
   */
  Result<User, UserDirectoryError> deleteUser(Long id, String actorId);

  /**
   * Deletes the account {@code id} on behalf of the system.
   *
   * @deprecated since 00.87.00 (SL113): use {@link #deleteUser(Long, String)}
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
   *     audited as {@code RoleAssigned.assignedBy} (SL113); {@code null} only
   *     for the system
   * @return the user after the change, or {@link UserDirectoryError#UNKNOWN_USER}
   * @since 00.87.00 (the actor)
   */
  Result<User, UserDirectoryError> assignRole(Long id, AuthorizationRole role, String actorId);

  /**
   * Grants {@code role} to the account {@code id} on behalf of the system.
   *
   * @deprecated since 00.87.00 (SL113): use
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
   * @param actorId the subject id of the administrator who takes the role,
   *     audited as {@code RoleRevoked.revokedBy} (SL113); {@code null} only
   *     for the system
   * @return the user after the change, {@link UserDirectoryError#UNKNOWN_USER},
   *         or {@link UserDirectoryError#LAST_ADMINISTRATOR} when the last
   *         administrator would lose the {@code ADMIN} role
   * @since 00.87.00 (the actor)
   */
  Result<User, UserDirectoryError> revokeRole(Long id, AuthorizationRole role, String actorId);

  /**
   * Takes {@code role} from the account {@code id} on behalf of the system.
   *
   * @deprecated since 00.87.00 (SL113): use
   *     {@link #revokeRole(Long, AuthorizationRole, String)}
   */
  @Deprecated(since = "00.87.00")
  default Result<User, UserDirectoryError> revokeRole(Long id, AuthorizationRole role) {
    return revokeRole(id, role, null);
  }

  /**
   * The password pipeline the directory hashes and verifies with — the one
   * the bootstrap configured through {@code .credentials(c -> c.hashing(...))}
   * (JS-SEC-134). Every component that writes a password hash for this
   * directory must use it.
   */
  PasswordHashingService hashingService();
}
