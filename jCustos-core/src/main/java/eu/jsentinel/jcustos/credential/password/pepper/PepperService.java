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
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * Supplies the pepper keys of the credential pipeline: the secret that
 * {@link PepperApplicator} mixes into every new password hash after the KDF
 * ({@code HMAC-SHA-256(key, kdfOutput)}), and the keys that verify hashes peppered
 * earlier. A stolen password database is of no use for offline guessing without the
 * pepper, which therefore must never be stored next to it (CWE-916, CWE-522).
 *
 * <p>The envelope of a peppered hash records the key id, never the key. The pipeline
 * asks {@link #activeKeyId()} which key peppers a new hash, {@link #containsKey(String)}
 * whether the key a stored hash names is there, and {@link #mac(String, byte[])} for the tag
 * itself (since 00.85.00; until then it asked {@link #resolve(String)} for the key bytes and
 * computed the HMAC in the JVM). A key id the source does not hold fails the verification
 * through the pipeline's dummy path, at the cost and with the public answer of a wrong
 * password ({@code VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY} internally, CWE-203); a hash
 * whose key id is not the active one still verifies, and {@code needsRehash} reports
 * {@code RehashReason.PEPPER_KEY_ROTATED} for it. A source that cannot compute the tag at
 * the moment ({@link PepperMacFailure#UNAVAILABLE}) fails closed: verification answers
 * {@code TEMPORARILY_UNAVAILABLE}, hashing throws {@link PepperUnavailableException}.</p>
 *
 * <p><strong>Keys that never leave their source</strong> (since 00.85.00): a source that
 * overrides {@link #containsKey(String)} and {@link #mac(String, byte[])} computes the tag
 * itself, and its {@link #resolve(String)} may hand out nothing at all.
 * {@link KeyStorePepperService} does this in the mode
 * {@link KeyStorePepperService.Builder#computeInStore()}, where a PKCS#11 token computes
 * {@code CKM_SHA256_HMAC} with a key marked {@code CKA_EXTRACTABLE=false}. A source that only
 * implements {@link #activeKeyId()} and {@link #resolve(String)} keeps working unchanged
 * through the default methods, which compute the HMAC in the JVM as before.</p>
 *
 * <p>Shipped implementations:</p>
 * <ul>
 *   <li>{@link KeyStorePepperService} — secret-key entries of a JDK {@code KeyStore}: a
 *       PKCS12 file or a PKCS#11 token (since 00.84.00); with
 *       {@link KeyStorePepperService.Builder#computeInStore()} the token computes the tag and
 *       the key never leaves it (since 00.85.00);</li>
 *   <li>{@link FilePepperService} — one Base64 file per key id, for example container
 *       secrets under {@code /run/secrets} (since 00.84.00);</li>
 *   <li>{@link InMemoryPepperService} — keys handed over in code, for tests and demos;</li>
 *   <li>{@link NoOpPepperService} — no pepper, the default of every factory.</li>
 * </ul>
 *
 * <p>Wiring: {@code BouncyCastleHashingServices.modern(policy, limiter, pepper)} or
 * {@code modern(pepper)} (jCustos-crypto-bc, since 00.84.00),
 * {@code PasswordHashingServices.defaults(policy, limiter, pepper)}, or in the DX
 * bootstrap {@code .credentials(c -> c.modern().pepper(pepper))}.</p>
 *
 * <p>Contract for implementations: {@link #containsKey(String)} and
 * {@link #mac(String, byte[])} (and, through their defaults, {@link #resolve(String)}) are
 * called on every verification, so they must not block on I/O longer than a token operation
 * takes — load the keys up front; {@link #resolve(String)} hands out a fresh copy that the
 * caller zeroes; a key has at least
 * {@link PepperReference#MIN_KEY_BYTES} bytes; an unknown key id is
 * {@link Optional#empty()}, never an exception; neither key material nor anything
 * derived from it appears in a log line, an exception message or {@code toString()}.</p>
 */
public interface PepperService {

  /**
   * Currently active pepper key id used by the policy when producing
   * new hashes. {@link Optional#empty()} signals that no pepper is
   * applied to new hashes.
   */
  Optional<String> activeKeyId();

  /**
   * Resolves the pepper material for a previously stored hash.
   *
   * <p>Since 00.85.00 the pipeline no longer calls this method itself; the default
   * implementations of {@link #containsKey(String)} and {@link #mac(String, byte[])} do. A
   * source whose keys do not leave it returns {@link Optional#empty()} here and overrides
   * both of them.</p>
   *
   * @return the pepper bytes, or {@link Optional#empty()} when no
   *         pepper service knows about this key id or its keys never leave it
   */
  Optional<byte[]> resolve(String keyId);

  /**
   * Whether this source holds a usable key under {@code keyId}: known, and at least
   * {@link PepperReference#MIN_KEY_BYTES} bytes long. The verification pipeline asks it before
   * the KDF runs, so an unknown key id takes the dummy path.
   *
   * <p>The default resolves the key, checks its length and zeroes the copy at once. A source
   * whose keys do not leave it overrides this without touching key material.</p>
   *
   * @param keyId the key id of a stored envelope or the active key id
   * @return {@code true} when {@link #mac(String, byte[])} can be expected to compute a tag
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  default boolean containsKey(String keyId) {
    Objects.requireNonNull(keyId, "keyId");
    Optional<byte[]> resolved = resolve(keyId);
    if (resolved == null || resolved.isEmpty()) {
      return false;
    }
    byte[] key = resolved.get();
    try {
      return key.length >= PepperReference.MIN_KEY_BYTES;
    } finally {
      Arrays.fill(key, (byte) 0);
    }
  }

  /**
   * Computes the pepper tag {@code HMAC-SHA-256(key(keyId), input)}.
   *
   * <p>The default resolves the key through {@link #resolve(String)}, computes the HMAC in the
   * JVM and zeroes the key copy, which is what the pipeline did before 00.85.00. A source that
   * keeps its keys elsewhere — a PKCS#11 token, a remote HSM — overrides this method and lets
   * the key holder compute the tag, so that no key byte reaches the JVM.</p>
   *
   * @param keyId the key id
   * @param input the KDF output; not modified and not retained
   * @return the 32-byte tag, owned by the caller; or {@link PepperMacFailure#UNKNOWN_KEY} for a
   *         key id the source does not hold, {@link PepperMacFailure#KEY_REJECTED} when the
   *         HMAC engine refuses the key, {@link PepperMacFailure#UNAVAILABLE} when the source
   *         cannot compute it at the moment
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  default Result<byte[], PepperMacFailure> mac(String keyId, byte[] input) {
    Objects.requireNonNull(keyId, "keyId");
    Objects.requireNonNull(input, "input");
    Optional<byte[]> resolved = resolve(keyId);
    if (resolved == null || resolved.isEmpty()) {
      return Result.failure(PepperMacFailure.UNKNOWN_KEY);
    }
    byte[] key = resolved.get();
    try {
      if (key.length < PepperReference.MIN_KEY_BYTES) {
        return Result.failure(PepperMacFailure.UNKNOWN_KEY);
      }
      return PepperApplicator.hmac(key, input);
    } finally {
      Arrays.fill(key, (byte) 0);
    }
  }
}
