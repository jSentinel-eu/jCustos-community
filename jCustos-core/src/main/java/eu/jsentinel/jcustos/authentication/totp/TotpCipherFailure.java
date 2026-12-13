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

/**
 * Why a {@link TotpSecretCipher} could not seal or open a TOTP secret (00.86.00, T2). None of the
 * values says anything about the key or the secret. Every one of them fails the TOTP check
 * closed: the code is not accepted, and the client receives the generic failure (CWE-203).
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum TotpCipherFailure {

  /**
   * The cipher holds no key under the key id: unknown, removed after a rotation, or wiped. The
   * secret cannot be opened until the key is configured again; if the key is gone for good, the
   * account has to enrol again.
   */
  UNKNOWN_KEY("totp/cipher-unknown-key"),

  /**
   * The authentication tag does not match: the associated data belong to another account or
   * another enrolment (a record copied to a foreign account), the sealed secret was changed, or
   * it was sealed with another key under the same id.
   */
  UNAUTHENTIC("totp/cipher-unauthentic"),

  /**
   * The cipher could not work at this moment: the provider refused the transformation or the
   * key, or a token is unreachable. Nothing was decided.
   */
  UNAVAILABLE("totp/cipher-unavailable");

  private final String code;

  TotpCipherFailure(String code) {
    this.code = code;
  }

  /** @return the stable diagnostic code */
  public String code() {
    return code;
  }
}
