package eu.jsentinel.jcustos.demo.skill.rest.security.model;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * The outcome of a successful password check: the account and the
 * credential version of the stored hash the password was checked against
 * (SB38-C, CWE-367).
 *
 * <p>The directory raises an account's credential version on every
 * password change and drops it on deletion. A login hands the value back
 * to {@link UserDirectory#isCredentialVersionCurrent(VerifiedLogin)} after
 * it has issued its token: a password change or a deletion that happened
 * while the key derivation was running makes the check fail, and the login
 * revokes the token it has just issued instead of handing it out.
 *
 * @param user              the account whose password matched
 * @param credentialVersion the account's credential version when its hash was read
 * @since 00.85.00
 */
@ExperimentalJCustosApi
public record VerifiedLogin(User user, long credentialVersion) {

  public VerifiedLogin {
    Objects.requireNonNull(user, "user");
  }
}
