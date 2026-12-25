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
package eu.jsentinel.jcustos.credential.token.single;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * What a single-use token is for (ER07-B). Records of different purposes never see each other:
 * a lookup key is unique within its purpose only, and siblings are always siblings of the same
 * owner <em>and</em> the same purpose.
 *
 * <p>The name is a stable, lower-case identifier such as {@code password-reset}. Persistent
 * stores keep one table per purpose and use the name as its key, so a name must not change once
 * records exist under it.</p>
 *
 * @param name lower-case identifier: letters, digits, {@code -} and {@code .}, starting with a
 *             letter, at most {@value #MAX_LENGTH} characters
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TokenPurpose(String name) {

  /** Upper bound on the length of a purpose name. */
  public static final int MAX_LENGTH = 64;

  private static final Pattern NAME = Pattern.compile("[a-z][a-z0-9.-]*");

  /** Family A: "forgot password" over the credential store, keyed by user name. */
  public static final TokenPurpose PASSWORD_RESET = new TokenPurpose("password-reset");
  /** Family B1: password reset of the account lifecycle, keyed by subject id. */
  public static final TokenPurpose PASSWORD_RESET_SUBJECT =
      new TokenPurpose("password-reset-subject");
  /** Family B2: e-mail verification, keyed by subject id. */
  public static final TokenPurpose EMAIL_VERIFICATION = new TokenPurpose("email-verification");
  /**
   * WebAuthn ceremony challenges of a known account - registration, second factor, step-up and
   * enrolment - keyed by the digest of the ceremony's binding.
   */
  public static final TokenPurpose WEBAUTHN_CEREMONY = new TokenPurpose("webauthn-ceremony");
  /**
   * WebAuthn challenges of the unauthenticated passwordless sign-in, keyed by the digest of the
   * ceremony's binding. Kept apart from {@link #WEBAUTHN_CEREMONY} so that anonymous starts have
   * a capacity budget of their own and cannot use up the room of the ceremonies of signed-in
   * accounts (WA-CAP, decision S4b-D3).
   *
   * @since 00.87.00
   */
  public static final TokenPurpose WEBAUTHN_PASSWORDLESS_CEREMONY =
      new TokenPurpose("webauthn-passwordless-ceremony");
  /** Enrolment links for a security key after an administrative reset or in an emergency. */
  public static final TokenPurpose ENROLMENT_LINK = new TokenPurpose("enrolment-link");
  /** Recovery codes; one generation holds several open codes. */
  public static final TokenPurpose RECOVERY_CODE = new TokenPurpose("recovery-code");
  /** The pending state of a TOTP enrolment until the first code confirms it. */
  public static final TokenPurpose TOTP_ENROLMENT = new TokenPurpose("totp-enrolment");

  /**
   * Validates the name.
   *
   * @param name the purpose's identifier
   */
  public TokenPurpose {
    Objects.requireNonNull(name, "name");
    if (name.length() > MAX_LENGTH || !NAME.matcher(name).matches()) {
      throw new IllegalArgumentException(
          "purpose name must match [a-z][a-z0-9.-]* with at most " + MAX_LENGTH
              + " characters, was '" + name + "'");
    }
  }
}
