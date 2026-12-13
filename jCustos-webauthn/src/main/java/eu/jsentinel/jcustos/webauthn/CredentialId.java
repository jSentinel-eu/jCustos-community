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
package eu.jsentinel.jcustos.webauthn;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

/**
 * The credential ID an authenticator assigned to a key. Unique per relying party; it names
 * the key, it is not a secret. Compared by content.
 *
 * <p>{@link #toString()} prints only the first characters of the encoded form, enough to
 * tell keys apart in a log line (Architecture 3: no full credential IDs in logs).</p>
 *
 * @param bytes the ID, 1 to {@value #MAX_LENGTH} bytes (WebAuthn Level 3)
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record CredentialId(byte[] bytes) {

  /** Upper bound of the WebAuthn specification for a credential ID. */
  public static final int MAX_LENGTH = 1023;

  private static final int LOG_PREFIX_LENGTH = 8;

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

  @Override
  public String toString() {
    String encoded = toBase64Url();
    return "CredentialId[" + encoded.substring(0, Math.min(LOG_PREFIX_LENGTH, encoded.length())) + "...]";
  }
}
