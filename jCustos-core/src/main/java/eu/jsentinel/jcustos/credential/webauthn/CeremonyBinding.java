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
 * started it, what else within that session it belongs to, the origin the adapter reports, and
 * the client address for the throttle.
 *
 * <p>A challenge is only accepted in the binding it was issued for: the same binding key, the
 * same scope and the same origin. The stores keep the {@linkplain #digest() digest} of the
 * binding key, the scope and the origin, never the key itself: a session id is a bearer secret
 * (CWE-384, CWE-532). {@link #toString()} shows the {@linkplain SessionRef session reference}
 * of the key only.</p>
 *
 * <p><strong>Key and scope.</strong> The binding key is the session as a whole - for an
 * adapter with an HTTP session, its id - so that {@link #sessionRef()} is the same
 * {@link SessionRef} every other session-related audit event of that session carries (login,
 * rotation, invalidation, session assurance; Architecture 6.9). What narrows the binding within
 * the session - for example the UI and a pending login of the Vaadin adapter - is the
 * {@linkplain #scope() scope}: part of the digest, not of the session reference.</p>
 *
 * <p><strong>Origin (since 00.87.00, SC052, CWE-346).</strong> The origin is part of the
 * digest as well, so a ceremony started through the adapter of one configured origin cannot be
 * finished through the adapter of another with the same key and scope. The ceremony service
 * replaces the origin with the canonical form of the configured origin it names
 * ({@link #withOrigin(String)}) before it opens or consumes a ceremony, so that the spellings
 * of one origin ({@code https://Example.org:443/}, {@code https://example.org}) still name the
 * same binding, and it accepts only a browser response signed on exactly that origin. The
 * digest therefore differs from the one of 00.86.00: ceremonies open during an upgrade are
 * refused and started again.</p>
 *
 * @param bindingKey    the HTTP session id or the id of the sign-in transaction; non-blank
 * @param origin        the origin as the adapter reported it, for example
 *                      {@code https://login.example.org}; non-blank, at most
 *                      {@value #MAX_ORIGIN_LENGTH} characters. The ceremony service checks
 *                      that it names one of the configured origins and that the browser signed
 *                      on that origin; the store compares it as part of the digest.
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

  /**
   * Domain separator of the binding digest, so that it never equals a plain session hash (since
   * 00.87.00, SC052: key, scope and origin, each preceded by its length, so that no split of the
   * same characters into the three components yields the same digest).
   */
  private static final byte[] DIGEST_DOMAIN =
      "jcustos/webauthn-binding/v3\u0000".getBytes(StandardCharsets.UTF_8);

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
   * The same binding with {@code newOrigin} - what the ceremony service uses to replace the
   * reported spelling of a configured origin with its canonical form before it opens or consumes
   * a ceremony (SC052).
   *
   * @param newOrigin the origin; non-blank, at most {@value #MAX_ORIGIN_LENGTH} characters
   * @return the binding
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public CeremonyBinding withOrigin(String newOrigin) {
    return new CeremonyBinding(bindingKey, newOrigin, clientAddress, scope);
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
   * The SHA-256 of the binding key, the scope and the origin, domain-separated and each
   * preceded by its length - what the ceremony store keeps and compares in constant time. Since
   * 00.87.00 (SC052) the origin is part of it: the same key and scope from another origin is
   * another binding.
   *
   * @return a fresh array of 32 bytes
   */
  public byte[] digest() {
    try {
      MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
      sha256.update(DIGEST_DOMAIN);
      lengthPrefixed(sha256, bindingKey);
      lengthPrefixed(sha256, scope);
      lengthPrefixed(sha256, origin);
      return sha256.digest();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }

  private static void lengthPrefixed(MessageDigest sha256, String component) {
    byte[] bytes = component.getBytes(StandardCharsets.UTF_8);
    sha256.update(ByteBuffer.allocate(Integer.BYTES).putInt(bytes.length).array());
    sha256.update(bytes);
  }

  @Override
  public String toString() {
    return "CeremonyBinding[bindingKey=" + SessionRef.of(bindingKey) + ", origin=" + origin
        + ", clientAddress=" + clientAddress.orElse("unknown")
        + ", scoped=" + !scope.isEmpty() + "]";
  }
}
