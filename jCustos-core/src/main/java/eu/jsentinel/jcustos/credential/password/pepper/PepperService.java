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

import java.util.Optional;

/**
 * Supplies the pepper of the credential pipeline: the secret keys with which
 * {@link PepperApplicator} tags every new password hash after the KDF
 * ({@code HMAC-SHA-256(key, kdfOutput)}), and with which hashes peppered earlier are verified.
 * A stolen password database is of no use for offline guessing without the pepper, which
 * therefore must never be stored next to it (CWE-916, CWE-522).
 *
 * <p><strong>The key never leaves its source</strong> (since 00.85.00). The source computes
 * the tag itself ({@link #mac(String, byte[])}); there is no method that hands out key bytes.
 * Until 00.84 the interface had {@code resolve(String)}, which returned a copy of the key so
 * that the pipeline computed the HMAC in the JVM; it was removed in 00.85.00 (decision F26-1,
 * option c). A source that keeps its keys on the heap computes the HMAC there; a source that
 * keeps them in a PKCS#11 token or a remote HSM lets the key holder compute it, so that no key
 * byte reaches the JVM.</p>
 *
 * <p>The envelope of a peppered hash records the key id, never the key. The pipeline asks
 * {@link #activeKeyId()} which key peppers a new hash, {@link #containsKey(String)} whether the
 * key a stored hash names is there, and {@link #mac(String, byte[])} for the tag itself. A key
 * id the source does not hold fails the verification through the pipeline's dummy path, at the
 * cost and with the public answer of a wrong password
 * ({@code VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY} internally, CWE-203); a hash whose key id is
 * not the active one still verifies, and {@code needsRehash} reports
 * {@code RehashReason.PEPPER_KEY_ROTATED} for it. A source that cannot compute the tag at the
 * moment ({@link PepperMacFailure#UNAVAILABLE}) fails closed: verification answers
 * {@code TEMPORARILY_UNAVAILABLE}, hashing throws {@link PepperUnavailableException}.</p>
 *
 * <p>Shipped implementations:</p>
 * <ul>
 *   <li>{@link KeyStorePepperService} — secret-key entries of a JDK {@code KeyStore}: a
 *       PKCS#11 token, whose provider computes the tag with a key that never leaves the token
 *       (the default of {@link KeyStorePepperService#fromKeyStore} since 00.85.00), or a PKCS12
 *       file (since 00.84.00);</li>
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
 * {@link #mac(String, byte[])} are called on every hash and verification, so they must not
 * block on I/O longer than a token operation takes — load the keys or key handles up front; a
 * key has at least {@link PepperReference#MIN_KEY_BYTES} bytes; an unknown key id is
 * {@code false} and {@link PepperMacFailure#UNKNOWN_KEY}, never an exception; neither key
 * material nor anything derived from it appears in a log line, an exception message or
 * {@code toString()}. A source that holds the key bytes on the heap can delegate both methods
 * to an {@link InMemoryPepperService}, as {@link FilePepperService} does.</p>
 */
public interface PepperService {

  /**
   * Currently active pepper key id used by the policy when producing
   * new hashes. {@link Optional#empty()} signals that no pepper is
   * applied to new hashes.
   */
  Optional<String> activeKeyId();

  /**
   * Whether this source holds a usable key under {@code keyId}: known, and at least
   * {@link PepperReference#MIN_KEY_BYTES} bytes long (or, for a key that never leaves its
   * token, confirmed as such by the operator). The verification pipeline asks it before the
   * KDF runs, so an unknown key id takes the dummy path. It must not touch key material.
   *
   * @param keyId the key id of a stored envelope or the active key id
   * @return {@code true} when {@link #mac(String, byte[])} can be expected to compute a tag
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  boolean containsKey(String keyId);

  /**
   * Computes the pepper tag {@code HMAC-SHA-256(key(keyId), input)} where the key is kept.
   *
   * <p>Replaces {@code resolve(String)} of 00.84 (since 00.85.00): the key bytes no longer
   * leave the source. A source that keeps its keys on the heap computes the HMAC with them in
   * the JVM; a source that keeps them in a PKCS#11 token or a remote HSM lets the key holder
   * compute it.</p>
   *
   * @param keyId the key id
   * @param input the KDF output; not modified and not retained
   * @return the 32-byte tag, owned by the caller (a tag of any other length than {@link PepperApplicator#TAG_BYTES} is refused: the hashing pipeline
   *         records it as {@link PepperMacFailure#KEY_REJECTED}, {@code hash} refuses and
   *         {@code verify} reports a provider error, never a match); or {@link PepperMacFailure#UNKNOWN_KEY} for a
   *         key id the source does not hold, {@link PepperMacFailure#KEY_REJECTED} when the
   *         HMAC engine refuses the key, {@link PepperMacFailure#UNAVAILABLE} when the source
   *         cannot compute it at the moment
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  Result<byte[], PepperMacFailure> mac(String keyId, byte[] input);
}
