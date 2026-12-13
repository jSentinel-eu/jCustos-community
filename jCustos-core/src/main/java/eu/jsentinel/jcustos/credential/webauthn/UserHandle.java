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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

/**
 * The WebAuthn {@code user.id} of an account at one relying party: 32 random bytes that carry
 * no personal data (Architecture 3.1). The authenticator stores it with a discoverable
 * credential and returns it on a passwordless assertion, which is how the account is found.
 *
 * <p>The bytes are copied in and out; {@link #toString()} does not print them.</p>
 *
 * @param bytes the handle, 1 to 64 bytes (WebAuthn limit); a new handle has 32
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record UserHandle(byte[] bytes) {

  /** Length of a handle created by {@link #random(SecureRandom)}. */
  public static final int LENGTH = 32;

  /** Upper bound of the WebAuthn specification for {@code user.id}. */
  public static final int MAX_LENGTH = 64;

  public UserHandle {
    Objects.requireNonNull(bytes, "bytes must not be null");
    if (bytes.length == 0 || bytes.length > MAX_LENGTH) {
      throw new IllegalArgumentException("a user handle has 1 to " + MAX_LENGTH + " bytes");
    }
    bytes = bytes.clone();
  }

  /**
   * A fresh handle of {@value #LENGTH} random bytes.
   *
   * @param random the source of randomness
   * @return the new handle
   */
  public static UserHandle random(SecureRandom random) {
    byte[] value = new byte[LENGTH];
    random.nextBytes(value);
    return new UserHandle(value);
  }

  /**
   * Reads a handle from its unpadded base64url form.
   *
   * @param base64Url the encoded handle
   * @return the handle
   */
  public static UserHandle fromBase64Url(String base64Url) {
    return new UserHandle(Base64.getUrlDecoder().decode(base64Url));
  }

  @Override
  public byte[] bytes() {
    return bytes.clone();
  }

  /**
   * The unpadded base64url form, as it appears in the WebAuthn JSON.
   *
   * @return the encoded handle
   */
  public String toBase64Url() {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  /**
   * Compares in constant time.
   *
   * @param other the other handle's bytes, may be {@code null}
   * @return whether both hold the same bytes
   */
  public boolean matches(byte[] other) {
    return other != null && MessageDigest.isEqual(bytes, other);
  }

  @Override
  public boolean equals(Object o) {
    return o instanceof UserHandle that && MessageDigest.isEqual(bytes, that.bytes);
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(bytes);
  }

  @Override
  public String toString() {
    return "UserHandle[" + bytes.length + " bytes]";
  }
}
