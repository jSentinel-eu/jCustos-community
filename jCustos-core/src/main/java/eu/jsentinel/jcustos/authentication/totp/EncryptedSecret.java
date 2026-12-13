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
import eu.jsentinel.jcustos.credential.password.pepper.SecretKeyFiles;

import java.util.Arrays;
import java.util.Objects;

/**
 * A TOTP secret as a {@link TotpSecretCipher} sealed it (00.86.00, T2): the id of the key it was
 * sealed with, the nonce and the ciphertext including the authentication tag.
 *
 * <p>Only this form is stored; the plaintext secret never is. The key id is stored with the
 * secret so that the cipher can open secrets sealed with a retired key while new ones are sealed
 * with the active key (key rotation).</p>
 *
 * <p>The arrays are copied on the way in and out; {@link #equals(Object)} compares their content.
 * {@link #toString()} shows the key id and the lengths only (CWE-532).</p>
 *
 * @param keyId      the id of the sealing key; the shape of
 *                   {@link SecretKeyFiles#requireKeyId(String)}
 * @param nonce      the nonce; 1 to {@value #MAX_NONCE_BYTES} bytes
 * @param ciphertext the ciphertext with its tag; 1 to {@value #MAX_CIPHERTEXT_BYTES} bytes
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EncryptedSecret(String keyId, byte[] nonce, byte[] ciphertext) {

  /** The longest accepted nonce. */
  public static final int MAX_NONCE_BYTES = 64;

  /** The longest accepted ciphertext: room for a 64-byte secret and every common tag. */
  public static final int MAX_CIPHERTEXT_BYTES = 1_024;

  /**
   * Validates the components and copies the arrays.
   *
   * @param keyId      the key id
   * @param nonce      the nonce
   * @param ciphertext the ciphertext
   */
  public EncryptedSecret {
    SecretKeyFiles.requireKeyId(keyId);
    Objects.requireNonNull(nonce, "nonce");
    Objects.requireNonNull(ciphertext, "ciphertext");
    if (nonce.length == 0 || nonce.length > MAX_NONCE_BYTES) {
      throw new IllegalArgumentException("the nonce must be 1 to " + MAX_NONCE_BYTES
          + " bytes, was " + nonce.length);
    }
    if (ciphertext.length == 0 || ciphertext.length > MAX_CIPHERTEXT_BYTES) {
      throw new IllegalArgumentException("the ciphertext must be 1 to " + MAX_CIPHERTEXT_BYTES
          + " bytes, was " + ciphertext.length);
    }
    nonce = nonce.clone();
    ciphertext = ciphertext.clone();
  }

  /** @return a copy of the nonce */
  @Override
  public byte[] nonce() {
    return nonce.clone();
  }

  /** @return a copy of the ciphertext with its tag */
  @Override
  public byte[] ciphertext() {
    return ciphertext.clone();
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof EncryptedSecret that
        && keyId.equals(that.keyId)
        && Arrays.equals(nonce, that.nonce)
        && Arrays.equals(ciphertext, that.ciphertext);
  }

  @Override
  public int hashCode() {
    return 31 * (31 * keyId.hashCode() + Arrays.hashCode(nonce)) + Arrays.hashCode(ciphertext);
  }

  @Override
  public String toString() {
    return "EncryptedSecret[keyId=" + keyId + ", nonce=<" + nonce.length + " bytes>, ciphertext=<"
        + ciphertext.length + " bytes>]";
  }
}
