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

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * Applies the optional post-KDF pepper as
 * {@code HMAC-SHA-256(pepperKey, kdfOutput)}.
 *
 * <p>The construction is the one the Konzept §11 recommends: a stored
 * hash on its own is useless to an attacker who does not also exfiltrate
 * the pepper key. The key never travels with the password database.</p>
 *
 * <p>When the supplied {@link PepperReference} is absent, the KDF output
 * is returned verbatim — the pepper application is a pure no-op so the
 * envelope shape stays the same.</p>
 *
 * <p>Since 00.85.00 a reference carries no key bytes but a {@link PepperMac}; the tag is
 * computed where the key is kept — a PKCS#11 token, for instance — and this class never sees
 * the key. The tag is the same HMAC as before, so hashes made with 00.84 verify unchanged.</p>
 *
 * <p>Because the tag is no longer computed here, its length is checked here: a successful
 * {@link PepperMac} answer must be a tag of exactly {@link #TAG_BYTES} bytes, the output length
 * of HMAC-SHA-256. A source that answers with a shorter or longer tag is refused
 * with a {@link PepperApplicationException} (RF09): a truncated tag would otherwise shrink the
 * space a wrong password has to hit, down to one in 256 for a one-byte tag.</p>
 */
public final class PepperApplicator {

  private static final String HMAC_ALG = "HmacSHA256";

  /**
   * The length of every pepper tag in bytes: the output length of HMAC-SHA-256. A
   * {@link PepperMac} that answers with a tag of any other length is refused (RF09).
   *
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public static final int TAG_BYTES = 32;

  private PepperApplicator() {
  }

  /**
   * Returns {@code HMAC-SHA-256(key, kdfOutput)}, computed by {@link PepperReference#mac()}
   * where the key is kept, when {@code pepper} is present, otherwise a copy of the KDF output.
   *
   * <p>The supplied {@code kdfOutput} array is <em>not</em> zeroed
   * here; the caller still owns it.</p>
   *
   * @throws PepperUnavailableException when the source cannot compute the tag at the moment
   *         (since 00.85.00); a provider lets it pass
   * @throws PepperApplicationException when the key is unknown to its source or refused by the
   *         HMAC engine, or when the source answers with a tag that is not
   *         exactly {@link #TAG_BYTES} bytes long (since 00.85.00; the wrong tag is zeroed)
   */
  public static byte[] apply(byte[] kdfOutput, Optional<PepperReference> pepper) {
    Objects.requireNonNull(kdfOutput, "kdfOutput");
    Objects.requireNonNull(pepper, "pepper");
    if (pepper.isEmpty()) {
      return kdfOutput.clone();
    }
    Result<byte[], PepperMacFailure> tag =
        Objects.requireNonNull(pepper.get().mac().mac(kdfOutput), "mac result");
    if (tag.isSuccess()) {
      return checkedTag(tag.getOrThrow());
    }
    PepperMacFailure failure = tag.fold(ignored -> PepperMacFailure.KEY_REJECTED, f -> f);
    switch (failure) {
      case UNAVAILABLE -> throw new PepperUnavailableException();
      case UNKNOWN_KEY -> throw new PepperApplicationException("pepper key unknown to its source");
      case KEY_REJECTED -> throw new PepperApplicationException("pepper key rejected by HMAC");
      default -> throw new PepperApplicationException("pepper tag could not be computed");
    }
  }

  /**
   * RF09: the tag of a {@link PepperMac} that computes it outside this class is taken only at
   * the length of HMAC-SHA-256. Fails closed: a wrong tag is zeroed and never compared.
   */
  private static byte[] checkedTag(byte[] tag) {
    if (tag != null && tag.length == TAG_BYTES) {
      return tag;
    }
    if (tag != null) {
      Arrays.fill(tag, (byte) 0);
    }
    throw new PepperApplicationException("pepper tag has the wrong length");
  }

  /**
   * {@code HMAC-SHA-256(key, input)} in the JVM, for the sources that hold their keys on the
   * heap ({@link InMemoryPepperService}). The caller owns and zeroes {@code key}.
   */
  static Result<byte[], PepperMacFailure> hmac(byte[] key, byte[] input) {
    Mac mac;
    try {
      mac = Mac.getInstance(HMAC_ALG);
    } catch (NoSuchAlgorithmException e) {
      // HmacSHA256 is mandatory in every conformant JCA provider;
      // refusing to substitute a fallback (CWE-693).
      throw new PepperApplicationException(
          "HmacSHA256 unavailable in the current JCA provider");
    }
    try {
      mac.init(new SecretKeySpec(key, HMAC_ALG));
      return Result.success(mac.doFinal(input));
    } catch (InvalidKeyException | IllegalArgumentException e) {
      return Result.failure(PepperMacFailure.KEY_REJECTED);
    }
  }

  /**
   * Generates a fresh 32-byte pepper key from {@link SecureRandom}.
   * Helper for tests and bootstrap tools — never auto-rotate keys at
   * runtime through this method: a key that exists only in the process is
   * lost at the next restart, and every hash it peppered with it.
   */
  public static byte[] generateKey() {
    byte[] key = new byte[PepperReference.MIN_KEY_BYTES];
    new SecureRandom().nextBytes(key);
    return key;
  }

  /**
   * Control-flow exception for pepper-application failures. Always
   * caught at the provider boundary and surfaced as
   * {@code ProviderError}.
   */
  public static final class PepperApplicationException extends RuntimeException {
    public PepperApplicationException(String message) {
      super(message);
    }
  }
}
