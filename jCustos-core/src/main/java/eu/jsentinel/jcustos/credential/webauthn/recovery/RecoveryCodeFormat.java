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
package eu.jsentinel.jcustos.credential.webauthn.recovery;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.CredentialType;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashFormatException;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.single.TokenFormat;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;

/**
 * The {@link TokenFormat} of recovery codes (Architecture 3.2, 6.7 of 00.86.00; ER07-B 3.1):
 * a selector that finds the record with a single lookup, and a KDF hash of the code.
 *
 * <p><strong>Code.</strong> {@value #CODE_LENGTH} characters of the Crockford Base32 alphabet
 * ({@value #ALPHABET} - no {@code I}, {@code L}, {@code O}, {@code U}), about 80 bits, shown in
 * groups of four: {@code K7QF-3MXA-PZ9R-TW2H}. Reading is lenient where it cannot weaken the
 * code: case, spaces and hyphens are ignored, and {@code O} reads as {@code 0}, {@code I} and
 * {@code L} as {@code 1}.</p>
 *
 * <p><strong>Selector.</strong> The first {@value #SELECTOR_LENGTH} characters are not secret.
 * Unique per account only, they are combined with the tenant and the subject into the lookup
 * key ({@code SHA-256} in base64url), so the store never sees a user name or a code. One
 * presented code costs exactly one KDF run (Architecture 3.2): against the record of its
 * selector, or - for an unknown selector - {@link #absorbUnknown} runs the pipeline's dummy
 * verification ({@link PasswordHashingService#verifyAgainstNothing}), so that the time does not
 * reveal whether the selector exists (CWE-208).</p>
 *
 * <p><strong>Hash.</strong> The whole code is hashed by the configured
 * {@link PasswordHashingService} - PBKDF2 by default, Argon2id with {@code jCustos-crypto-bc},
 * pepper, KDF limiter and verification cost floor included - and the envelope is labelled
 * {@link CredentialType#RECOVERY_CODE} (Architecture 2.2). The password pipeline accepts only
 * {@link CredentialType#PASSWORD} envelopes, so a recovery-code hash never verifies as a
 * password; this format in turn refuses every envelope not labelled {@code RECOVERY_CODE}. A
 * verification or dummy verification the KDF limiter sheds is not a mismatch: it throws
 * {@link CredentialVerificationUnavailableException}, and the caller gives the attempt back
 * instead of counting it.</p>
 *
 * <p>The lookup key depends on the owner, so the format mints and reads only through
 * {@link #mint(TokenOwner)} and {@link #read(TokenOwner, SecretValue)}: {@link #mint()} throws,
 * and {@link #read(SecretValue)} answers every code as malformed.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class RecoveryCodeFormat implements TokenFormat {

  /** The Crockford Base32 alphabet the codes are drawn from. */
  public static final String ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

  /** Characters of a code, without separators. */
  public static final int CODE_LENGTH = 16;

  /** Characters of the selector, the non-secret head of a code. */
  public static final int SELECTOR_LENGTH = 4;

  /** Characters per group in the displayed form. */
  public static final int GROUP_LENGTH = 4;

  /** The separator between the groups of the displayed form. */
  public static final char GROUP_SEPARATOR = '-';

  /** Upper bound on the length of a presented code, separators included. */
  static final int MAX_PRESENTED_LENGTH = 64;

  private static final String LOOKUP_DOMAIN = "jcustos/recovery-code/v1";

  private final PasswordHashingService hashing;
  private final SecureRandom random;
  private final PasswordHashCodec codec;

  /**
   * A format over the hashing pipeline with a fresh {@link SecureRandom}.
   *
   * @param hashing the password hashing pipeline; non-null
   */
  public RecoveryCodeFormat(PasswordHashingService hashing) {
    this(hashing, new SecureRandom());
  }

  /**
   * A format over the hashing pipeline and the given source of randomness.
   *
   * @param hashing the password hashing pipeline; non-null
   * @param random  the source of the codes; non-null
   */
  public RecoveryCodeFormat(PasswordHashingService hashing, SecureRandom random) {
    this.hashing = Objects.requireNonNull(hashing, "hashing");
    this.random = Objects.requireNonNull(random, "random");
    this.codec = PasswordHashCodec.DEFAULT;
  }

  /**
   * Not supported: the lookup key of a recovery code depends on its owner.
   *
   * @throws UnsupportedOperationException always
   */
  @Override
  public MintedToken mint() {
    throw new UnsupportedOperationException("recovery codes are minted for an owner");
  }

  @Override
  public MintedToken mint(TokenOwner owner) {
    Objects.requireNonNull(owner, "owner");
    char[] code = new char[CODE_LENGTH];
    char[] display = new char[CODE_LENGTH + CODE_LENGTH / GROUP_LENGTH - 1];
    byte[] hash = null;
    try {
      for (int i = 0, d = 0; i < CODE_LENGTH; i++) {
        code[i] = ALPHABET.charAt(random.nextInt(ALPHABET.length()));
        if (i > 0 && i % GROUP_LENGTH == 0) {
          display[d++] = GROUP_SEPARATOR;
        }
        display[d++] = code[i];
      }
      String lookupKey = lookupKeyOf(owner, new String(code, 0, SELECTOR_LENGTH));
      hash = relabel(hashing.hash(code).encodedHash(), CredentialType.RECOVERY_CODE)
          .getBytes(StandardCharsets.UTF_8);
      return new MintedToken(SecretValue.ofChars(display), lookupKey, hash);
    } finally {
      Arrays.fill(code, '\0');
      Arrays.fill(display, '\0');
      if (hash != null) {
        Arrays.fill(hash, (byte) 0);
      }
    }
  }

  /**
   * Every code is malformed without its owner; see {@link #read(TokenOwner, SecretValue)}.
   *
   * @param presented the code; non-null
   * @return always empty
   */
  @Override
  public Optional<PresentedToken> read(SecretValue presented) {
    Objects.requireNonNull(presented, "presented");
    return Optional.empty();
  }

  @Override
  public Optional<PresentedToken> read(TokenOwner owner, SecretValue presented) {
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(presented, "presented");
    char[] raw = presented.asChars();
    char[] code = new char[CODE_LENGTH];
    try {
      if (raw.length > MAX_PRESENTED_LENGTH) {
        return Optional.empty();
      }
      int length = 0;
      for (char c : raw) {
        if (c == GROUP_SEPARATOR || Character.isWhitespace(c)) {
          continue;
        }
        char normalized = normalize(c);
        if (normalized == 0 || length == CODE_LENGTH) {
          return Optional.empty();
        }
        code[length++] = normalized;
      }
      if (length != CODE_LENGTH) {
        return Optional.empty();
      }
      return Optional.of(new PresentedToken(
          lookupKeyOf(owner, new String(code, 0, SELECTOR_LENGTH)), SecretValue.ofChars(code)));
    } finally {
      Arrays.fill(raw, '\0');
      Arrays.fill(code, '\0');
    }
  }

  /**
   * Verifies the code against the stored envelope - one KDF run.
   *
   * @throws CredentialVerificationUnavailableException when the KDF limiter shed the
   *                                                    verification
   */
  @Override
  public boolean matches(PresentedToken presented, byte[] verifierDigest) {
    Objects.requireNonNull(presented, "presented");
    Objects.requireNonNull(verifierDigest, "verifierDigest");
    Optional<String> asPassword = storedAsPassword(verifierDigest);
    if (asPassword.isEmpty()) {
      // not a recovery-code envelope: run the dummy KDF so the refusal costs the same
      absorbUnknown(presented);
      return false;
    }
    CredentialVerificationResult result = hashing.verify(presented.secret(), asPassword.get());
    CredentialVerificationUnavailableException.throwIfUnavailable(result);
    return result instanceof CredentialVerificationResult.Verified;
  }

  /**
   * Runs the pipeline's dummy verification, so that an unknown selector costs one KDF run like
   * a known one (Architecture 6.7, CWE-208).
   *
   * @throws CredentialVerificationUnavailableException when the KDF limiter shed it, or when an
   *     active pepper source is unavailable - for an unknown selector as for a known one (SC006)
   */
  @Override
  public void absorbUnknown(PresentedToken presented) {
    Objects.requireNonNull(presented, "presented");
    CredentialVerificationUnavailableException.throwIfUnavailable(
        hashing.verifyAgainstNothing(presented.secret()));
  }

  /**
   * The lookup key of a selector of {@code owner}: base64url (no padding) of
   * {@code SHA-256(domain | tenant | subject | selector)}, each part length-prefixed.
   *
   * @param owner    the owner; non-null
   * @param selector the selector; non-null
   * @return the lookup key
   */
  static String lookupKeyOf(TokenOwner owner, String selector) {
    try {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      for (String part : new String[]{LOOKUP_DOMAIN, owner.tenant().value(), owner.key(),
          selector}) {
        byte[] bytes = part.getBytes(StandardCharsets.UTF_8);
        digest.update((byte) (bytes.length >>> 24));
        digest.update((byte) (bytes.length >>> 16));
        digest.update((byte) (bytes.length >>> 8));
        digest.update((byte) bytes.length);
        digest.update(bytes);
      }
      return Base64.getUrlEncoder().withoutPadding().encodeToString(digest.digest());
    } catch (NoSuchAlgorithmException missing) {
      throw new IllegalStateException("SHA-256 is not available", missing);
    }
  }

  /**
   * The stored envelope relabelled for the password pipeline, or empty when it is no
   * recovery-code envelope.
   */
  private Optional<String> storedAsPassword(byte[] verifierDigest) {
    if (verifierDigest.length == 0) {
      return Optional.empty();
    }
    try {
      PasswordHashEnvelope envelope =
          codec.decode(new String(verifierDigest, StandardCharsets.UTF_8)).envelope();
      if (envelope.credentialType() != CredentialType.RECOVERY_CODE) {
        return Optional.empty();
      }
      return Optional.of(codec.encode(withType(envelope, CredentialType.PASSWORD)));
    } catch (PasswordHashFormatException | IllegalArgumentException unreadable) {
      return Optional.empty();
    }
  }

  private String relabel(String encoded, CredentialType type) {
    return codec.encode(withType(codec.decode(encoded).envelope(), type));
  }

  private static PasswordHashEnvelope withType(PasswordHashEnvelope envelope,
                                               CredentialType type) {
    return new PasswordHashEnvelope(envelope.formatVersion(), type, envelope.algorithm(),
        envelope.providerId(), envelope.policyVersion(), envelope.pepperKeyId(),
        envelope.parameters(), envelope.innerHash());
  }

  /** The canonical character for {@code c}, or {@code 0} when it is not part of a code. */
  private static char normalize(char c) {
    char upper = Character.toUpperCase(c);
    char mapped = switch (upper) {
      case 'O' -> '0';
      case 'I', 'L' -> '1';
      default -> upper;
    };
    return mapped < 128 && ALPHABET.indexOf(mapped) >= 0 ? mapped : 0;
  }
}
