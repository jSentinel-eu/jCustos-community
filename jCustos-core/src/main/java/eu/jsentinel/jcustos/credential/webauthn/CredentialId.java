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
package eu.jsentinel.jcustos.credential.webauthn;

import eu.jsentinel.jcustos.audit.SecurityKeyRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

/**
 * The credential ID an authenticator assigned to a key. Unique per relying party; it names
 * the key, it is not a secret. Compared by content.
 *
 * <p>{@link #toString()} prints only the {@linkplain SecurityKeyRef hashed reference}: stable
 * enough to correlate a key across log lines, but no part of the ID itself, not even for a
 * short ID (Architecture 3, 6.8: no full credential IDs in logs). Every record that carries a
 * {@code CredentialId}, for example {@link CeremonyError.SignCountRegressed}, inherits this.</p>
 *
 * @param bytes the ID, 1 to {@value #MAX_LENGTH} bytes (WebAuthn Level 3)
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record CredentialId(byte[] bytes) {

  /** Upper bound of the WebAuthn specification for a credential ID. */
  public static final int MAX_LENGTH = 1023;

  public CredentialId {
    Objects.requireNonNull(bytes, "bytes must not be null");
    if (bytes.length == 0 || bytes.length > MAX_LENGTH) {
      throw new IllegalArgumentException("a credential ID has 1 to " + MAX_LENGTH + " bytes");
    }
    bytes = bytes.clone();
  }

  /**
   * Reads an ID from its unpadded base64url form.
   *
   * @param base64Url the encoded ID
   * @return the ID
   */
  public static CredentialId fromBase64Url(String base64Url) {
    return new CredentialId(Base64.getUrlDecoder().decode(base64Url));
  }

  @Override
  public byte[] bytes() {
    return bytes.clone();
  }

  /**
   * The unpadded base64url form, as it appears in the WebAuthn JSON.
   *
   * @return the encoded ID
   */
  public String toBase64Url() {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  @Override
  public boolean equals(Object o) {
    return o instanceof CredentialId that && Arrays.equals(bytes, that.bytes);
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(bytes);
  }

  /**
   * The correlation reference of this ID for audit records and logs.
   *
   * @return {@link SecurityKeyRef#of(byte[])} of the ID, never the ID itself
   */
  public String reference() {
    return SecurityKeyRef.of(bytes);
  }

  /**
   * Describes the ID by its reference only.
   *
   * @return {@code CredentialId[kref-...]}
   */
  @Override
  public String toString() {
    return "CredentialId[" + reference() + "]";
  }
}
