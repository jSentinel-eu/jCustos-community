package eu.jsentinel.jcustos.demo.skill.standalone.security.model;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * Why {@link UserDirectory#addUser(String, char[], User)} refused a password
 * (SL061, CWE-521): the reason of the directory's
 * {@link UserDirectory#passwordPolicy() password policy}. It never contains
 * the password and never names a block list (CWE-209), so it can be shown to
 * the person who chose the password.
 *
 * @param reason the policy's reason; never {@code null} or blank
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public record PasswordRejected(String reason) {

  /**
   * Validates the reason.
   *
   * @throws NullPointerException     if {@code reason} is {@code null}
   * @throws IllegalArgumentException if {@code reason} is blank
   */
  public PasswordRejected {
    Objects.requireNonNull(reason, "reason");
    if (reason.isBlank()) {
      throw new IllegalArgumentException("reason must not be blank");
    }
  }
}
