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
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Correlation reference for a WebAuthn credential id, the security-key counterpart of
 * {@link SessionRef}: the marker {@value #PREFIX} and {@value #HEX_LENGTH} hex characters of
 * the SHA-256 of the credential id.
 *
 * <p>Architecture 3 and 6.8 of 00.86.00: audit records, logs and {@code toString()} never show
 * a full credential id. The reference is stable, so the registration, every sign-in and the
 * removal of a key can be correlated in the audit trail, but it does not reveal the id. The
 * {@link MultiFactorAuditEvent} records accept nothing else where they name a key.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class SecurityKeyRef {

  /** Marker every reference starts with. */
  public static final String PREFIX = "kref-";

  /** Number of hex characters after the marker: 64 bits of the SHA-256. */
  public static final int HEX_LENGTH = 16;

  private SecurityKeyRef() {
    throw new AssertionError("no instances");
  }

  /**
   * Reduces a credential id to its reference.
   *
   * @param credentialId the raw credential id as the authenticator reported it; non-null, not
   *                     empty
   * @return the reference, never the id itself
   */
  public static String of(byte[] credentialId) {
    Objects.requireNonNull(credentialId, "credentialId");
    if (credentialId.length == 0) {
      throw new IllegalArgumentException("credentialId must not be empty");
    }
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256").digest(credentialId);
      return PREFIX + HexFormat.of().formatHex(digest, 0, HEX_LENGTH / 2);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }

  /**
   * Tells whether a value has the shape of a reference: the marker followed by exactly
   * {@value #HEX_LENGTH} lower-case hex characters.
   *
   * @param value the value to test; may be {@code null}
   * @return {@code true} when {@code value} is a reference
   */
  public static boolean isReference(String value) {
    if (value == null || value.length() != PREFIX.length() + HEX_LENGTH
        || !value.startsWith(PREFIX)) {
      return false;
    }
    for (int i = PREFIX.length(); i < value.length(); i++) {
      char c = value.charAt(i);
      boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
      if (!hex) {
        return false;
      }
    }
    return true;
  }
}
