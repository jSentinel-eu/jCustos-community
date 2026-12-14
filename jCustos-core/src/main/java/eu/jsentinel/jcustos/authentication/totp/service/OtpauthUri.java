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
package eu.jsentinel.jcustos.authentication.totp.service;

import eu.jsentinel.jcustos.authentication.totp.TotpParameters;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * Builds the {@code otpauth} URI of the Key Uri Format that authenticator apps read from a QR code
 * (TOTP concept A.4 of 00.86.00):
 * {@code otpauth://totp/{issuer}:{account}?secret={BASE32}&issuer={issuer}&algorithm={ALG}
 * &digits={n}&period={s}}.
 *
 * <p>Issuer and account name are percent-encoded as UTF-8, a blank as {@code %20}. Neither may
 * contain a colon, the separator of the label. The secret is copied into the result array only;
 * no {@link String} ever holds it.</p>
 */
final class OtpauthUri {

  /** Scheme, type and the start of the label. */
  static final String PREFIX = "otpauth://totp/";

  private OtpauthUri() {
    throw new AssertionError("no instances");
  }

  /**
   * Checks an issuer or account name for the label.
   *
   * @param value the name
   * @param what  its role, for the message
   * @return the name
   * @throws IllegalArgumentException when it is blank, contains a colon or a control character
   */
  static String requireLabelPart(String value, String what) {
    Objects.requireNonNull(value, what);
    if (value.isBlank()) {
      throw new IllegalArgumentException(what + " must not be blank");
    }
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (c == ':' || Character.isISOControl(c)) {
        throw new IllegalArgumentException(what + " must not contain a colon or a control "
            + "character");
      }
    }
    return value;
  }

  /**
   * The URI.
   *
   * @param issuer     the issuer; checked by {@link #requireLabelPart}
   * @param account    the account name; checked by {@link #requireLabelPart}
   * @param secret     the secret in Base32 without padding; not retained
   * @param parameters the parameters of the credential
   * @return the URI; the caller overwrites the array after use
   */
  static char[] of(String issuer, String account, char[] secret, TotpParameters parameters) {
    String encodedIssuer = encode(requireLabelPart(issuer, "issuer"));
    String encodedAccount = encode(requireLabelPart(account, "account"));
    String head = PREFIX + encodedIssuer + ":" + encodedAccount + "?secret=";
    String tail = "&issuer=" + encodedIssuer
        + "&algorithm=" + parameters.algorithm().otpauthName()
        + "&digits=" + parameters.digits()
        + "&period=" + parameters.periodSeconds();
    char[] out = new char[head.length() + secret.length + tail.length()];
    head.getChars(0, head.length(), out, 0);
    System.arraycopy(secret, 0, out, head.length(), secret.length);
    tail.getChars(0, tail.length(), out, head.length() + secret.length);
    return out;
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
  }
}
