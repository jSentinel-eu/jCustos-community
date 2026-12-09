package eu.jsentinel.jcustos.demo.skill.rest.security.model;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Why a {@link UserDirectory} refused a change. The directory writes
 * nothing and audits nothing when it answers with one of these (SB38).
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public enum UserDirectoryError {

  /** Another account already has this user name; it is never replaced. */
  USERNAME_TAKEN,

  /** Another account already has this id; it is never replaced. */
  ID_TAKEN,

  /** No account has the given id. */
  UNKNOWN_USER,

  /**
   * The change would leave the directory without an administrator: the
   * last account with the {@code ADMIN} role can neither be deleted nor
   * lose that role (JS-SEC-132, SB38).
   */
  LAST_ADMINISTRATOR
}
