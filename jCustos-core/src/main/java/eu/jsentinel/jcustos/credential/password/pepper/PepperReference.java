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

import java.util.Objects;

/**
 * Pepper handed to a {@code PasswordHashProvider}: the stable {@code keyId} (recorded in the
 * envelope so the verifier can find the same key) and the {@link PepperMac} that computes the
 * tag with that key where the key is kept. {@link PepperApplicator} asks the {@link PepperMac}
 * for the tag; a reference carries no key bytes.
 *
 * <p>Since 00.85.00 (decision F26-1, option c) the components are {@code keyId} and
 * {@code mac}. Until 00.84 the record was {@code PepperReference(String keyId, byte[] key)}
 * with {@code copyKey()}; the key-bytes form was removed together with
 * {@code PepperService.resolve(String)}. A reference over a key held on the heap is made from a
 * source that holds it, for example
 * {@code new PepperReference(id, input -> inMemoryPepperService.mac(id, input))}.</p>
 *
 * <p>{@link #toString()} names the key id only (CWE-209 / CWE-522).</p>
 *
 * @param keyId stable identifier; written into the envelope
 * @param mac   computes {@code HMAC-SHA-256(key, input)} for this key where it is kept
 */
public record PepperReference(String keyId, PepperMac mac) {

  /** Minimum key length expected for HMAC-SHA-256 (256-bit). */
  public static final int MIN_KEY_BYTES = 32;

  /**
   * Validates the components: a non-blank key id and a {@code mac}.
   */
  public PepperReference {
    Objects.requireNonNull(keyId, "keyId");
    if (keyId.isBlank()) {
      throw new IllegalArgumentException("keyId must not be blank");
    }
    Objects.requireNonNull(mac, "mac");
  }

  @Override
  public String toString() {
    return "PepperReference[keyId=" + keyId + ", key=<kept by its source>]";
  }
}
