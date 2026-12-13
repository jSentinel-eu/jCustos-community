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
package eu.jsentinel.jcustos.authentication.totp;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * The identity of one TOTP enrolment of an account (00.86.00, T2).
 *
 * <p>Every enrolment receives a fresh, random id, so the id also serves as the generation of
 * the account's TOTP credential: it is part of the associated data the secret is sealed with
 * ({@link TotpCredentialRecord#associatedData()}), and a compare-and-set names it, so that a
 * check that read the previous enrolment can never advance the step of the next one. The id is
 * not secret.</p>
 *
 * @param value 1 to {@value #MAX_LENGTH} characters from the Base64url alphabet
 *              ({@code [A-Za-z0-9_-]})
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TotpCredentialId(String value) {

  /** The longest accepted id. */
  public static final int MAX_LENGTH = 64;

  /** Random bytes of a {@linkplain #random(SecureRandom) new} id: 128 bits. */
  public static final int RANDOM_BYTES = 16;

  private static final Pattern SHAPE = Pattern.compile("[A-Za-z0-9_-]{1," + MAX_LENGTH + "}");

  /**
   * Validates the value.
   *
   * @param value the id
   */
  public TotpCredentialId {
    Objects.requireNonNull(value, "value");
    if (!SHAPE.matcher(value).matches()) {
      throw new IllegalArgumentException("a TOTP credential id is 1 to " + MAX_LENGTH
          + " characters from [A-Za-z0-9_-], was " + value.length() + " characters");
    }
  }

  /**
   * A new id of {@value #RANDOM_BYTES} random bytes in Base64url without padding.
   *
   * @param random the source of randomness; non-null
   * @return the id, 22 characters long
   */
  public static TotpCredentialId random(SecureRandom random) {
    Objects.requireNonNull(random, "random");
    byte[] bytes = new byte[RANDOM_BYTES];
    random.nextBytes(bytes);
    return new TotpCredentialId(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes));
  }

  /**
   * Written out rather than generated: the id is not secret and is shown in full, which the
   * JS-SEC-127 guard can only tell from a written {@code toString()}.
   *
   * @return {@code TotpCredentialId[<value>]}
   */
  @Override
  public String toString() {
    return "TotpCredentialId[" + value + "]";
  }
}
