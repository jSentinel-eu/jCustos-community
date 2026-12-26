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

import com.svenruppert.functional.result.Result;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * In-process pepper key store for tests, demos and small single-node
 * deployments.
 *
 * <p>Keys are kept on the heap; the service holds defensive copies so
 * the caller can zero the original bytes, and computes the pepper HMAC with them in the JVM —
 * no key byte is handed out (since 00.85.00). A custom {@link PepperService} that obtains key
 * bytes from elsewhere, a secret manager for instance, can load them into an instance of this
 * class and delegate {@link #containsKey(String)} and {@link #mac(String, byte[])} to it. This
 * is <strong>not</strong> an HSM (see CWE-321 / CWE-798) — the operator must still keep the
 * pepper material out of source control, off the password database and out of audit logs.</p>
 *
 * <p>For a production deployment, load the keys from where they are kept
 * instead: {@link KeyStorePepperService} (PKCS12 file, PKCS#11 token) or
 * {@link FilePepperService} (container secrets), or plug in a
 * {@link PepperService} backed by a secret manager.</p>
 */
public final class InMemoryPepperService implements PepperService {

  private final Map<String, byte[]> keysById;
  private final Optional<String> activeKeyId;

  private InMemoryPepperService(
      Map<String, byte[]> keysById, Optional<String> activeKeyId) {
    this.keysById = keysById;
    this.activeKeyId = activeKeyId;
  }

  /**
   * Convenience: build a service from a single active key.
   */
  public static InMemoryPepperService withActiveKey(String keyId, byte[] key) {
    Objects.requireNonNull(keyId, "keyId");
    Objects.requireNonNull(key, "key");
    if (key.length < PepperReference.MIN_KEY_BYTES) {
      throw new IllegalArgumentException(
          "pepper key must be at least "
              + PepperReference.MIN_KEY_BYTES + " bytes");
    }
    Map<String, byte[]> map = new LinkedHashMap<>();
    map.put(keyId, key.clone());
    return new InMemoryPepperService(map, Optional.of(keyId));
  }

  /**
   * Builder for multi-key configurations (one active + zero or more
   * retired, used by Phase-3 pepper rotation).
   */
  public static Builder builder() {
    return new Builder();
  }

  @Override
  public Optional<String> activeKeyId() {
    return activeKeyId;
  }

  // R013: containsKey()/mac()/wipe()/knownKeyCount() are synchronized on this — wipe()
  // zeroes the key bytes in place and then clears the map, so an unsynchronized
  // concurrent mac() could compute with a half-zeroed key or hit the map mid-clear.

  /**
   * Answers from the held keys without copying one (since 00.85.00).
   */
  @Override
  public synchronized boolean containsKey(String keyId) {
    Objects.requireNonNull(keyId, "keyId");
    byte[] key = keysById.get(keyId);
    return key != null && key.length >= PepperReference.MIN_KEY_BYTES;
  }

  /**
   * Computes the HMAC with the held key in the JVM, without handing out a copy (since
   * 00.85.00; replaces {@code resolve(String)}).
   */
  @Override
  public synchronized Result<byte[], PepperMacFailure> mac(String keyId, byte[] input) {
    Objects.requireNonNull(keyId, "keyId");
    Objects.requireNonNull(input, "input");
    byte[] key = keysById.get(keyId);
    if (key == null || key.length < PepperReference.MIN_KEY_BYTES) {
      return Result.failure(PepperMacFailure.UNKNOWN_KEY);
    }
    return PepperApplicator.hmac(key, input);
  }

  /**
   * Zeroes every held key and forgets all key ids. After this call
   * {@link #containsKey(String)} is {@code false} and {@link #mac(String, byte[])} answers
   * {@link PepperMacFailure#UNKNOWN_KEY} for every key id.
   *
   * <p>Only this service is affected: since 00.87.00 (SL039, CWE-664, CWE-374) every service
   * owns its key copies, also when several were built from one {@link Builder}. Until 00.86.00
   * services of one builder shared the arrays, so wiping one of them left the others computing
   * the pepper HMAC with a key of zero bytes under the real key id, without any error.
   * {@link #activeKeyId()} keeps its value, so a pipeline that hashes with a wiped service
   * fails instead of writing hashes without a pepper.</p>
   */
  public synchronized void wipe() {
    for (byte[] key : keysById.values()) {
      Arrays.fill(key, (byte) 0);
    }
    keysById.clear();
  }

  /**
   * Convenience for tests: returns the number of known key ids.
   */
  public synchronized int knownKeyCount() {
    return keysById.size();
  }

  /**
   * Assembles a service from one active and zero or more retired keys.
   *
   * <p>{@link #addKey(String, byte[])} keeps a copy of each key, so the caller can zero its
   * array. {@link #build()} may be called more than once; since 00.87.00 (SL039) each call
   * gives the new service its own copies, so {@link InMemoryPepperService#wipe()} on one
   * service never zeroes the keys of another or of this builder. A builder that is no longer
   * needed should be discarded; its own copies stay on the heap until then.</p>
   */
  public static final class Builder {

    private final Map<String, byte[]> keys = new LinkedHashMap<>();
    private String activeKeyId;

    private Builder() {
    }

    public Builder addKey(String keyId, byte[] key) {
      Objects.requireNonNull(keyId, "keyId");
      Objects.requireNonNull(key, "key");
      if (key.length < PepperReference.MIN_KEY_BYTES) {
        throw new IllegalArgumentException(
            "pepper key must be at least "
                + PepperReference.MIN_KEY_BYTES + " bytes");
      }
      if (keys.put(keyId, key.clone()) != null) {
        throw new IllegalArgumentException("duplicate pepper key id");
      }
      return this;
    }

    public Builder activeKeyId(String keyId) {
      this.activeKeyId = Objects.requireNonNull(keyId, "keyId");
      return this;
    }

    /**
     * Zeroes every key copy this builder holds and forgets them (since 00.84.00) - for a key
     * source whose load failed after some keys were copied in, and since 00.87.00 (SL039) also
     * after a successful {@link #build()}: a built service owns separate copies, which this
     * call leaves untouched, so the key sources call it on every outcome and no extra copy of
     * the key material stays on the heap.
     */
    void wipe() {
      for (byte[] key : keys.values()) {
        Arrays.fill(key, (byte) 0);
      }
      keys.clear();
    }

    /** Package-visible for tests: the key copies this builder holds, not copies of them. */
    List<byte[]> heldCopies() {
      return List.copyOf(keys.values());
    }

    public InMemoryPepperService build() {
      if (activeKeyId == null) {
        throw new IllegalStateException("activeKeyId must be set");
      }
      if (!keys.containsKey(activeKeyId)) {
        throw new IllegalStateException(
            "activeKeyId must reference an added key");
      }
      // SL039: one copy per service - a shallow map copy shared the arrays, so wipe() on one
      // service left every other service of this builder computing with a zeroed key
      Map<String, byte[]> copies = new LinkedHashMap<>();
      keys.forEach((keyId, key) -> copies.put(keyId, key.clone()));
      return new InMemoryPepperService(copies, Optional.of(activeKeyId));
    }
  }
}
