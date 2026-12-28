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
package eu.jsentinel.jcustos.authorization;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.security.SecureRandom;

/**
 * The reference under which an error is logged and that the visitor is shown instead of the
 * error itself (SC095, CWE-209): {@value #LENGTH} characters of the RFC 4648 Base32 alphabet,
 * 80 random bits from {@link SecureRandom}.
 * <p>
 * The starter's {@code JCustosErrorHandler} and {@code JCustosInternalErrorView} and the
 * authorisation listener draw their references here, so every path writes the same format and
 * a support request can be matched with the log line.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class ErrorReference {

  /** Length of a reference in Base32 characters: 80 random bits. */
  public static final int LENGTH = 16;

  /** RFC 4648 Base32 alphabet: no lower case, no 0, 1, 8 or 9 to misread. */
  private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

  private static final SecureRandom RANDOM = new SecureRandom();

  private ErrorReference() {
  }

  /**
   * Draws a fresh reference.
   *
   * @return {@value #LENGTH} Base32 characters
   */
  public static String newReference() {
    char[] reference = new char[LENGTH];
    for (int i = 0; i < reference.length; i++) {
      reference[i] = BASE32_ALPHABET.charAt(RANDOM.nextInt(BASE32_ALPHABET.length()));
    }
    return new String(reference);
  }
}
