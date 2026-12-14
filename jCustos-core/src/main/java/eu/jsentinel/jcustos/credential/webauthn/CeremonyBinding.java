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

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;
import java.util.Optional;

/**
 * What a ceremony is bound to (Architecture 4.1, 6.5): the session or sign-in transaction that
 * started it, what else within that session it belongs to, the origin the adapter saw, and the
 * client address for the throttle.
 *
 * <p>A challenge is only accepted in the binding it was issued for. The stores keep the
 * {@linkplain #digest() digest} of the binding key and the scope, never the key itself: a
 * session id is a bearer secret (CWE-384, CWE-532). {@link #toString()} shows the
 * {@linkplain SessionRef session reference} of the key only.</p>
 *
 * <p><strong>Key and scope.</strong> The binding key is the session as a whole - for an
 * adapter with an HTTP session, its id - so that {@link #sessionRef()} is the same
 * {@link SessionRef} every other session-related audit event of that session carries (login,
 * rotation, invalidation, session assurance; Architecture 6.9). What narrows the binding within
 * the session - for example the UI and a pending login of the Vaadin adapter - is the
 * {@linkplain #scope() scope}: part of the digest, not of the session reference. A binding
 * without a scope (the three-component constructor, {@link #of(String, String)}) keeps the
 * digest of 00.86.00 before the scope existed.</p>
 *
 * @param bindingKey    the HTTP session id or the id of the sign-in transaction; non-blank
 * @param origin        the origin as the adapter reported it, for example
 *                      {@code https://login.example.org}; non-blank, at most
 *                      {@value #MAX_ORIGIN_LENGTH} characters. The ceremony service compares
 *                      it with the configured origins; the store does not.
 * @param clientAddress the resolved client address for the throttle, when known
 * @param scope         what else within the session the ceremony belongs to; empty for none,
 *                      at most {@value #MAX_SCOPE_LENGTH} characters
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record CeremonyBinding(String bindingKey, String origin, Optional<String> clientAddress,
                              String scope) {

  /** Upper bound on the length of an origin. */
  public static final int MAX_ORIGIN_LENGTH = 2048;

  /** Upper bound on the length of a scope. */
  public static final int MAX_SCOPE_LENGTH = 512;

  /** Domain separator of the binding digest, so that it never equals a plain session hash. */
  private static final byte[] DIGEST_DOMAIN =
      "jcustos/webauthn-binding/v1\u0000".getBytes(StandardCharsets.UTF_8);

  /**
   * Domain separator of the digest of a scoped binding. The length of the key precedes it, so
   * that no split of the same characters into key and scope yields the same digest.
   */
  private static final byte[] SCOPED_DIGEST_DOMAIN =
      "jcustos/webauthn-binding/v2\u0000".getBytes(StandardCharsets.UTF_8);

  /**
   * Validates the components.
   *
   * @param bindingKey    the session or transaction id
   * @param origin        the origin
   * @param clientAddress the client address
   * @param scope         the scope within the session
   */
  public CeremonyBinding {
    Objects.requireNonNull(bindingKey, "bindingKey must not be null");
    Objects.requireNonNull(origin, "origin must not be null");
    Objects.requireNonNull(clientAddress, "clientAddress must not be null");
    Objects.requireNonNull(scope, "scope must not be null");
    if (bindingKey.isBlank()) {
      throw new IllegalArgumentException("bindingKey must not be blank");
    }
    if (origin.isBlank() || origin.length() > MAX_ORIGIN_LENGTH) {
      throw new IllegalArgumentException("origin must have 1 to " + MAX_ORIGIN_LENGTH
          + " characters");
    }
    if (scope.length() > MAX_SCOPE_LENGTH) {
      throw new IllegalArgumentException("scope must have at most " + MAX_SCOPE_LENGTH
          + " characters");
    }
  }

  /**
   * A binding without a scope: the whole session or transaction.
   *
   * @param bindingKey    the session or transaction id; non-blank
   * @param origin        the origin; non-blank
   * @param clientAddress the client address, when known
   */
  public CeremonyBinding(String bindingKey, String origin, Optional<String> clientAddress) {
    this(bindingKey, origin, clientAddress, "");
  }

  /**
   * A binding without a known client address and without a scope.
   *
   * @param bindingKey the session or transaction id; non-blank
   * @param origin     the origin; non-blank
   * @return the binding
   */
  public static CeremonyBinding of(String bindingKey, String origin) {
    return new CeremonyBinding(bindingKey, origin, Optional.empty());
  }

  /**
   * The same binding narrowed to {@code newScope}.
   *
   * @param newScope the scope within the session; at most {@value #MAX_SCOPE_LENGTH}
   *                 characters, empty for none
   * @return the binding
   */
  public CeremonyBinding withScope(String newScope) {
    return new CeremonyBinding(bindingKey, origin, clientAddress, newScope);
  }

  /**
   * The {@link SessionRef} of the binding key - with the HTTP session id as key, the reference
   * under which the login, the session rotation, the session invalidation and the session
   * assurance of the same session are audited and stored. The scope is not part of it.
   *
   * @return the session reference
   */
  public String sessionRef() {
    return SessionRef.of(bindingKey);
  }

  /**
   * The SHA-256 of the binding key and the scope, domain-separated - what the ceremony store
   * keeps and compares in constant time. Without a scope it is the digest of the key alone.
   *
   * @return a fresh array of 32 bytes
   */
  public byte[] digest() {
    try {
      MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
      byte[] key = bindingKey.getBytes(StandardCharsets.UTF_8);
      if (scope.isEmpty()) {
        sha256.update(DIGEST_DOMAIN);
        return sha256.digest(key);
      }
      sha256.update(SCOPED_DIGEST_DOMAIN);
      sha256.update(ByteBuffer.allocate(Integer.BYTES).putInt(key.length).array());
      sha256.update(key);
      return sha256.digest(scope.getBytes(StandardCharsets.UTF_8));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }

  @Override
  public String toString() {
    return "CeremonyBinding[bindingKey=" + SessionRef.of(bindingKey) + ", origin=" + origin
        + ", clientAddress=" + clientAddress.orElse("unknown")
        + ", scoped=" + !scope.isEmpty() + "]";
  }
}
