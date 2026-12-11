/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.password.pepper;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Arrays;
import java.util.Objects;

/**
 * Resolved pepper handed to a {@code PasswordHashProvider}: the stable {@code keyId} (recorded
 * in the envelope so the verifier can find the same key) and the means to compute the tag with
 * that key, in one of two forms:
 *
 * <ul>
 *   <li><strong>key bytes</strong> — {@link #PepperReference(String, byte[])}: a defensive
 *       copy of the key; {@link PepperApplicator} computes the HMAC in the JVM. The byte array
 *       is owned by this record; do not mutate it. {@link #mac()} is {@code null}.</li>
 *   <li><strong>computed by the source</strong> — {@link #computedBy(String, PepperMac)}
 *       (since 00.85.00): no key bytes at all; {@link PepperApplicator} asks the
 *       {@link PepperMac}, for example a PKCS#11 token, for the tag. {@link #key()} is
 *       {@code null} and {@link #copyKey()} throws. The verification pipeline hands out only
 *       this form since 00.85.00, whatever the {@link PepperService}.</li>
 * </ul>
 *
 * <p>{@link #toString()} never exposes the key material (CWE-209 /
 * CWE-522).</p>
 *
 * <p>Since 00.85.00 the record has the third component {@code mac}; the two-argument
 * constructor keeps its meaning. A record pattern with two components no longer matches.</p>
 *
 * @param keyId stable identifier; written into the envelope
 * @param key   pepper material, at least 32 bytes for HMAC-SHA-256; {@code null} exactly when
 *              {@code mac} is set
 * @param mac   computes the tag where the key is kept; {@code null} exactly when {@code key} is
 *              set
 */
public record PepperReference(String keyId, byte[] key, PepperMac mac) {

  /** Minimum key length expected for HMAC-SHA-256 (256-bit). */
  public static final int MIN_KEY_BYTES = 32;

  /**
   * Validates the components: a non-blank key id and exactly one of {@code key} (at least
   * {@link #MIN_KEY_BYTES} bytes, copied) and {@code mac}.
   */
  public PepperReference {
    Objects.requireNonNull(keyId, "keyId");
    if (keyId.isBlank()) {
      throw new IllegalArgumentException("keyId must not be blank");
    }
    if (key == null && mac == null) {
      throw new NullPointerException("key");
    }
    if (key != null && mac != null) {
      throw new IllegalArgumentException("a pepper reference carries either key bytes or a mac");
    }
    if (key != null) {
      if (key.length < MIN_KEY_BYTES) {
        throw new IllegalArgumentException(
            "pepper key must be at least " + MIN_KEY_BYTES + " bytes");
      }
      // Defensive copy so the caller cannot mutate the stored key.
      key = key.clone();
    }
  }

  /**
   * A reference that carries a copy of the key bytes.
   *
   * @param keyId stable identifier; written into the envelope
   * @param key   pepper material; minimum 32 bytes for HMAC-SHA-256; copied
   */
  public PepperReference(String keyId, byte[] key) {
    this(keyId, Objects.requireNonNull(key, "key"), null);
  }

  /**
   * A reference without key bytes: the tag is computed by {@code mac}, where the key is kept.
   *
   * @param keyId stable identifier; written into the envelope
   * @param mac   computes {@code HMAC-SHA-256(key, input)} for this key
   * @return the reference
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public static PepperReference computedBy(String keyId, PepperMac mac) {
    return new PepperReference(keyId, null, Objects.requireNonNull(mac, "mac"));
  }

  /**
   * @return {@code true} when the tag is computed by {@link #mac()} and this reference holds no
   *         key bytes
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public boolean computedBySource() {
    return mac != null;
  }

  /**
   * Returns a fresh copy of the key bytes. The internal array stays
   * untouched.
   *
   * @throws IllegalStateException for a reference made with
   *                               {@link #computedBy(String, PepperMac)}: it holds no key bytes
   */
  public byte[] copyKey() {
    if (key == null) {
      throw new IllegalStateException("the pepper key '" + keyId + "' does not leave its source");
    }
    return key.clone();
  }

  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof PepperReference that)) {
      return false;
    }
    return keyId.equals(that.keyId) && Arrays.equals(key, that.key) && mac == that.mac;
  }

  @Override
  public int hashCode() {
    return (keyId.hashCode() * 31 + Arrays.hashCode(key)) * 31 + System.identityHashCode(mac);
  }

  @Override
  public String toString() {
    return key != null
        ? "PepperReference[keyId=" + keyId + ", keyLength=" + key.length + ", key=<redacted>]"
        : "PepperReference[keyId=" + keyId + ", key=<computed by its source>]";
  }
}
