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

import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;
import java.util.Optional;

/**
 * What a ceremony is bound to (Architecture 4.1, 6.5): the session or sign-in transaction that
 * started it, the origin the adapter saw, and the client address for the throttle.
 *
 * <p>A challenge is only accepted in the binding it was issued for. The stores keep the
 * {@linkplain #digest() digest} of the binding key, never the key itself: a session id is a
 * bearer secret (CWE-384, CWE-532). {@link #toString()} shows the
 * {@linkplain SessionRef session reference} of the key only.</p>
 *
 * @param bindingKey    the HTTP session id or the id of the sign-in transaction; non-blank
 * @param origin        the origin as the adapter reported it, for example
 *                      {@code https://login.example.org}; non-blank, at most
 *                      {@value #MAX_ORIGIN_LENGTH} characters. The ceremony service compares
 *                      it with the configured origins; the store does not.
 * @param clientAddress the resolved client address for the throttle, when known
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record CeremonyBinding(String bindingKey, String origin, Optional<String> clientAddress) {

  /** Upper bound on the length of an origin. */
  public static final int MAX_ORIGIN_LENGTH = 2048;

  /** Domain separator of the binding digest, so that it never equals a plain session hash. */
  private static final byte[] DIGEST_DOMAIN =
      "jcustos/webauthn-binding/v1\u0000".getBytes(StandardCharsets.UTF_8);

  /**
   * Validates the components.
   *
   * @param bindingKey    the session or transaction id
   * @param origin        the origin
   * @param clientAddress the client address
   */
  public CeremonyBinding {
    Objects.requireNonNull(bindingKey, "bindingKey must not be null");
    Objects.requireNonNull(origin, "origin must not be null");
    Objects.requireNonNull(clientAddress, "clientAddress must not be null");
    if (bindingKey.isBlank()) {
      throw new IllegalArgumentException("bindingKey must not be blank");
    }
    if (origin.isBlank() || origin.length() > MAX_ORIGIN_LENGTH) {
      throw new IllegalArgumentException("origin must have 1 to " + MAX_ORIGIN_LENGTH
          + " characters");
    }
  }

  /**
   * A binding without a known client address.
   *
   * @param bindingKey the session or transaction id; non-blank
   * @param origin     the origin; non-blank
   * @return the binding
   */
  public static CeremonyBinding of(String bindingKey, String origin) {
    return new CeremonyBinding(bindingKey, origin, Optional.empty());
  }

  /**
   * The SHA-256 of the binding key, domain-separated - what the ceremony store keeps and
   * compares in constant time.
   *
   * @return a fresh array of 32 bytes
   */
  public byte[] digest() {
    try {
      MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
      sha256.update(DIGEST_DOMAIN);
      return sha256.digest(bindingKey.getBytes(StandardCharsets.UTF_8));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }

  @Override
  public String toString() {
    return "CeremonyBinding[bindingKey=" + SessionRef.of(bindingKey) + ", origin=" + origin
        + ", clientAddress=" + clientAddress.orElse("unknown") + "]";
  }
}
