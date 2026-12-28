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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * Seals and opens TOTP secrets (00.86.00, T2; TOTP concept A.3).
 *
 * <p>Unlike a password, a TOTP secret has to be recovered for every check, so a hash does not
 * do; it is stored only in sealed form. An implementation encrypts with authenticated
 * encryption and binds the result to associated data: {@link TotpCredentialRecord#associatedData()}
 * names tenant, account and enrolment, so a sealed secret copied into the record of another
 * account does not open ({@link TotpCipherFailure#UNAUTHENTIC}). The binding holds only when the
 * caller builds the associated data from the identity it checks - for a check of an account
 * {@code TotpCredentialRecord.associatedData(tenant, subject, credentialId)} of that account -
 * not from the record it has read: a whole record of another account placed under the key of the
 * account opens with its own associated data (SC056, CWE-345). Where the key lives is the
 * application's choice: {@link AesGcmTotpSecretCipher} holds it in the JVM, loaded like the
 * pepper from a key file or the environment (decision TOTP-3 a); a cipher on a PKCS#11 token is
 * the planned next stage.</p>
 *
 * <p>Implementations are thread-safe. They retain neither the secret nor the associated data;
 * the opened secret belongs to the caller, who overwrites it after the check.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface TotpSecretCipher {

  /**
   * Seals a secret with the {@linkplain #keyId() active key}.
   *
   * @param secret         the plaintext secret; non-empty, not retained, not changed
   * @param associatedData the data the result is bound to; non-null, not retained
   * @return the sealed secret, or why it could not be sealed
   */
  Result<EncryptedSecret, TotpCipherFailure> seal(byte[] secret, byte[] associatedData);

  /**
   * Opens a sealed secret with the key named by {@link EncryptedSecret#keyId()}.
   *
   * @param sealed         the sealed secret; non-null
   * @param associatedData the data it was sealed with; non-null, not retained
   * @return the plaintext secret, which the caller overwrites after use, or why it could not be
   *         opened
   */
  Result<byte[], TotpCipherFailure> open(EncryptedSecret sealed, byte[] associatedData);

  /** @return the id of the active key, with which {@link #seal} seals */
  String keyId();

  /**
   * Whether a secret should be sealed again with the active key: it was sealed with a retired
   * one. The TOTP service re-seals such a secret after a successful check.
   *
   * @param sealed the sealed secret; non-null
   * @return {@code true} when its key id is not the active one
   */
  default boolean needsReseal(EncryptedSecret sealed) {
    Objects.requireNonNull(sealed, "sealed");
    return !keyId().equals(sealed.keyId());
  }
}
