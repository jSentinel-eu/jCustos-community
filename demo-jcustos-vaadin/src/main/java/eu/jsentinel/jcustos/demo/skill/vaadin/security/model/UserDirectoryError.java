package eu.jsentinel.jcustos.demo.skill.vaadin.security.model;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Why a {@link UserDirectory} refused a change. The directory writes
 * nothing and audits nothing when it answers with one of these.
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public enum UserDirectoryError {

  /** Another account already has this user name; it is never replaced. */
  USERNAME_TAKEN,

  /**
   * No account has the given id.
   *
   * @since 00.85.00
   */
  UNKNOWN_USER,

  /**
   * The change would leave the directory without an administrator: the
   * last account with the {@code ADMIN} role can neither be deleted nor
   * lose that role (SB38-B). Without this refusal the role administration
   * would lock itself out, and a persistent directory would reopen the
   * first-administrator setup.
   *
   * @since 00.85.00
   */
  LAST_ADMINISTRATOR,

  /**
   * The password does not pass the directory's password policy
   * ({@link UserDirectory#passwordPolicy()}, SL066): it is too short or, in
   * the hardening layer, on a known-bad list. Nothing is hashed or stored.
   *
   * @since 00.87.00
   */
  PASSWORD_POLICY_VIOLATION
}
