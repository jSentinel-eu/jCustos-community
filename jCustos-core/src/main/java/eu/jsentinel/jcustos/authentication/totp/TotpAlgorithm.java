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
 * The HMAC function of a TOTP credential (RFC 6238, section 1.2).
 *
 * <p>{@link #SHA1} is the default because the common authenticator apps support it everywhere;
 * {@link #SHA256} and {@link #SHA512} are selectable. Each algorithm names the length of a freshly
 * generated secret: the output length of its hash, as in the reference secrets of RFC 6238,
 * appendix B.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum TotpAlgorithm {

  /** HMAC-SHA-1, the default; secret of 20 bytes (160 bits). */
  SHA1("HmacSHA1", "SHA1", 20),

  /** HMAC-SHA-256; secret of 32 bytes (256 bits). */
  SHA256("HmacSHA256", "SHA256", 32),

  /** HMAC-SHA-512; secret of 64 bytes (512 bits). */
  SHA512("HmacSHA512", "SHA512", 64);

  private final String macAlgorithm;
  private final String otpauthName;
  private final int secretLength;

  TotpAlgorithm(String macAlgorithm, String otpauthName, int secretLength) {
    this.macAlgorithm = macAlgorithm;
    this.otpauthName = otpauthName;
    this.secretLength = secretLength;
  }

  /** @return the standard JCA name of the HMAC, for {@link javax.crypto.Mac#getInstance} */
  public String macAlgorithm() {
    return macAlgorithm;
  }

  /** @return the value of the {@code algorithm} parameter of an {@code otpauth} URI */
  public String otpauthName() {
    return otpauthName;
  }

  /** @return the length in bytes of a freshly generated secret */
  public int secretLength() {
    return secretLength;
  }
}
