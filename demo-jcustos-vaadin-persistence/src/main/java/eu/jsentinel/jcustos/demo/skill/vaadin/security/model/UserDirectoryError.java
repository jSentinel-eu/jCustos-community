package eu.jsentinel.jcustos.demo.skill.vaadin.security.model;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Why a {@link UserDirectory} refused to create an account. The directory
 * writes nothing and audits nothing when it answers with one of these.
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public enum UserDirectoryError {

  /** Another account already has this user name; it is never replaced. */
  USERNAME_TAKEN
}
