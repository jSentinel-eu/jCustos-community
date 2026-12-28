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
package eu.jsentinel.jcustos.authentication.totp;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.password.pepper.FilePepperService;
import eu.jsentinel.jcustos.credential.password.pepper.SecretKeyFiles;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;

/**
 * {@link TotpSecretCipher} with AES-256-GCM from the JCA and keys held in the JVM (00.86.00, T2;
 * TOTP concept A.3, decision TOTP-3 a).
 *
 * <p><strong>Sealing.</strong> Every seal draws a fresh 96-bit nonce from a
 * {@link SecureRandom} and encrypts with a 128-bit tag. The associated data of the cipher are a
 * fixed domain label, the key id and the caller's associated data - for a stored credential
 * {@link TotpCredentialRecord#associatedData()}, which names tenant, account and enrolment. A
 * sealed secret copied into another account's record, a changed byte of nonce or ciphertext,
 * or another key under the same id all end in {@link TotpCipherFailure#UNAUTHENTIC} - provided the
 * caller passes the associated data of the account it checks, not those of the record it read
 * (SC056, see {@link TotpSecretCipher}). With random
 * nonces NIST SP 800-38D allows at most 2<sup>32</sup> seals per key; a TOTP secret is sealed
 * once per enrolment and once per re-seal after a rotation, far below that bound.</p>
 *
 * <p><strong>Keys.</strong> One active key seals; retired keys still open what they sealed, and
 * {@link #needsReseal} reports such secrets for re-sealing (rotation as with the pepper). Every
 * key is exactly {@value #KEY_BYTES} bytes. Where the keys come from:</p>
 * <ul>
 *   <li>{@link #fromDirectory(Path)}: one file per key id in a key directory, under the rules of
 *       {@link FilePepperService} (mode {@code 0400}/{@code 0600}, owned by the process user, no
 *       symbolic or hard link) - the recommended source;</li>
 *   <li>{@link #fromEnvironment(UnaryOperator)}: Base64 in environment variables. The value is
 *       an immutable string that cannot be wiped, and the environment of a process is readable
 *       by the same user and inherited by its children; prefer the key directory where it can be
 *       provisioned;</li>
 *   <li>{@link #builder()}: keys handed over directly, for tests and for a key obtained from a
 *       secret manager.</li>
 * </ul>
 *
 * <p>The keys stay on the heap as copies until {@link #wipe()}; no key byte is handed out.
 * Neither key material nor plaintext appears in a message, a log line or {@link #toString()}.
 * Thread-safe.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class AesGcmTotpSecretCipher implements TotpSecretCipher, HasLogger {

  /** The JCA transformation. */
  public static final String TRANSFORMATION = "AES/GCM/NoPadding";

  /** Length of every key: AES-256. */
  public static final int KEY_BYTES = 32;

  /** Length of the random nonce (96 bits, the size GCM is specified for). */
  public static final int NONCE_BYTES = 12;

  /** Length of the authentication tag in bits. */
  public static final int TAG_BITS = 128;

  /** The longest secret that is sealed: room for the 64 bytes of a SHA-512 secret. */
  public static final int MAX_SECRET_BYTES = 128;

  /** The longest associated data that are accepted. */
  public static final int MAX_ASSOCIATED_DATA_BYTES = 4_096;

  /** Stable code that starts every load failure of a key source. */
  public static final String KEY_REJECTED_CODE = "totp/cipher-key-rejected";

  private static final String KEY_ALGORITHM = "AES";

  /** Domain label in front of the associated data; a new format gets a new label. */
  private static final byte[] DOMAIN =
      "jcustos/totp-secret/aes-256-gcm/v1".getBytes(StandardCharsets.US_ASCII);

  private static final Pattern VARIABLE = Pattern.compile("[A-Za-z_][A-Za-z0-9_]{0,127}");

  /** key id → key; the active key first. Guarded by {@link #lock}. */
  private final Map<String, byte[]> keys;
  private final String activeKeyId;
  private final Set<String> keyIds;
  private final SecureRandom random;
  private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

  private AesGcmTotpSecretCipher(Map<String, byte[]> keys, String activeKeyId,
                                 SecureRandom random) {
    this.keys = keys;
    this.activeKeyId = activeKeyId;
    this.keyIds = Collections.unmodifiableSet(new LinkedHashSet<>(keys.keySet()));
    this.random = random;
  }

  /**
   * Starts a cipher whose keys are handed over directly.
   *
   * @return a builder
   */
  public static Builder builder() {
    return new Builder();
  }

  /**
   * Starts a cipher whose keys are read from {@code directory}, one file per key id holding the
   * key in Base64 ({@code openssl rand -base64 32 > totp-2026}), checked like the files of
   * {@link FilePepperService}.
   *
   * <pre>{@code
   * TotpSecretCipher cipher = AesGcmTotpSecretCipher.fromDirectory(Path.of("/run/secrets"))
   *     .activeKeyId("totp-2026")
   *     .retiredKeyId("totp-2025")
   *     .load();
   * }</pre>
   *
   * @param directory the key directory; non-null
   * @return a loader; nothing is read before {@link DirectoryLoader#load()}
   */
  public static DirectoryLoader fromDirectory(Path directory) {
    return new DirectoryLoader(Objects.requireNonNull(directory, "directory"));
  }

  /**
   * Starts a cipher whose keys are read, in Base64, from environment variables.
   *
   * <pre>{@code
   * TotpSecretCipher cipher = AesGcmTotpSecretCipher.fromEnvironment(System::getenv)
   *     .activeKey("totp-2026", "JCUSTOS_TOTP_KEY_2026")
   *     .load();
   * }</pre>
   *
   * @param environment looks a variable up, typically {@code System::getenv}; non-null
   * @return a loader; nothing is read before {@link EnvironmentLoader#load()}
   */
  public static EnvironmentLoader fromEnvironment(UnaryOperator<String> environment) {
    return new EnvironmentLoader(Objects.requireNonNull(environment, "environment"));
  }

  @Override
  public String keyId() {
    return activeKeyId;
  }

  /**
   * @return the ids of the keys this cipher was built with, the active one first; unchanged by
   *         {@link #wipe()}
   */
  public Set<String> keyIds() {
    return keyIds;
  }

  @Override
  public Result<EncryptedSecret, TotpCipherFailure> seal(byte[] secret, byte[] associatedData) {
    Objects.requireNonNull(secret, "secret");
    Objects.requireNonNull(associatedData, "associatedData");
    if (secret.length == 0 || secret.length > MAX_SECRET_BYTES) {
      throw new IllegalArgumentException("a TOTP secret is 1 to " + MAX_SECRET_BYTES
          + " bytes, was " + secret.length);
    }
    byte[] aad = associatedData(activeKeyId, associatedData);
    lock.readLock().lock();
    try {
      byte[] key = keys.get(activeKeyId);
      if (key == null) {
        return Result.failure(TotpCipherFailure.UNKNOWN_KEY);
      }
      byte[] nonce = new byte[NONCE_BYTES];
      random.nextBytes(nonce);
      Cipher cipher = Cipher.getInstance(TRANSFORMATION);
      cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, KEY_ALGORITHM),
          new GCMParameterSpec(TAG_BITS, nonce));
      cipher.updateAAD(aad);
      return Result.success(new EncryptedSecret(activeKeyId, nonce, cipher.doFinal(secret)));
    } catch (GeneralSecurityException | RuntimeException failure) {
      logger().warn("{}: sealing a TOTP secret failed ({})",
          TotpCipherFailure.UNAVAILABLE.code(), failure.getClass().getName());
      return Result.failure(TotpCipherFailure.UNAVAILABLE);
    } finally {
      lock.readLock().unlock();
    }
  }

  @Override
  public Result<byte[], TotpCipherFailure> open(EncryptedSecret sealed, byte[] associatedData) {
    Objects.requireNonNull(sealed, "sealed");
    Objects.requireNonNull(associatedData, "associatedData");
    byte[] aad = associatedData(sealed.keyId(), associatedData);
    byte[] nonce = sealed.nonce();
    lock.readLock().lock();
    try {
      byte[] key = keys.get(sealed.keyId());
      if (key == null) {
        return Result.failure(TotpCipherFailure.UNKNOWN_KEY);
      }
      if (nonce.length != NONCE_BYTES) {
        return Result.failure(TotpCipherFailure.UNAUTHENTIC); // not sealed by this cipher
      }
      Cipher cipher = Cipher.getInstance(TRANSFORMATION);
      cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, KEY_ALGORITHM),
          new GCMParameterSpec(TAG_BITS, nonce));
      cipher.updateAAD(aad);
      return Result.success(cipher.doFinal(sealed.ciphertext()));
    } catch (AEADBadTagException unauthentic) {
      return Result.failure(TotpCipherFailure.UNAUTHENTIC);
    } catch (GeneralSecurityException | RuntimeException failure) {
      logger().warn("{}: opening a TOTP secret failed ({})",
          TotpCipherFailure.UNAVAILABLE.code(), failure.getClass().getName());
      return Result.failure(TotpCipherFailure.UNAVAILABLE);
    } finally {
      lock.readLock().unlock();
    }
  }

  /**
   * Zeroes every held key. Afterwards {@link #seal} and {@link #open} answer
   * {@link TotpCipherFailure#UNKNOWN_KEY}.
   */
  public void wipe() {
    lock.writeLock().lock();
    try {
      keys.values().forEach(key -> Arrays.fill(key, (byte) 0));
      keys.clear();
    } finally {
      lock.writeLock().unlock();
    }
  }

  @Override
  public String toString() {
    return "AesGcmTotpSecretCipher[activeKeyId=" + activeKeyId + ", keyIds=" + keyIds + "]";
  }

  /**
   * The associated data of the cipher: domain label, key id and the caller's data, each with
   * its length, so that no two different inputs give the same bytes.
   */
  private static byte[] associatedData(String keyId, byte[] callerData) {
    if (callerData.length > MAX_ASSOCIATED_DATA_BYTES) {
      throw new IllegalArgumentException("the associated data are at most "
          + MAX_ASSOCIATED_DATA_BYTES + " bytes, was " + callerData.length);
    }
    byte[] id = keyId.getBytes(StandardCharsets.US_ASCII);
    ByteArrayOutputStream out =
        new ByteArrayOutputStream(DOMAIN.length + id.length + callerData.length + 3);
    out.writeBytes(DOMAIN);
    out.write(id.length);
    out.writeBytes(id);
    out.write(callerData.length >>> Byte.SIZE);
    out.write(callerData.length);
    out.writeBytes(callerData);
    return out.toByteArray();
  }

  /** Builds a cipher from keys whose copies it takes over; zeroes them when it refuses. */
  private static AesGcmTotpSecretCipher of(Map<String, byte[]> keys, String activeKeyId,
                                           SecureRandom random, String source) {
    boolean built = false;
    try {
      if (activeKeyId == null) {
        throw new IllegalStateException(KEY_REJECTED_CODE + ": no active key id was set");
      }
      for (Map.Entry<String, byte[]> key : keys.entrySet()) {
        if (key.getValue().length != KEY_BYTES) {
          throw new IllegalStateException(KEY_REJECTED_CODE + ": the key '" + key.getKey()
              + "' from " + source + " is " + key.getValue().length
              + " bytes; an AES-256 key is " + KEY_BYTES);
        }
      }
      AesGcmTotpSecretCipher cipher = new AesGcmTotpSecretCipher(keys, activeKeyId,
          random == null ? new SecureRandom() : random);
      built = true;
      return cipher;
    } finally {
      if (!built) {
        keys.values().forEach(key -> Arrays.fill(key, (byte) 0));
        keys.clear();
      }
    }
  }

  /**
   * Collects the keys of an {@link AesGcmTotpSecretCipher} handed over directly.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final class Builder {

    private final Map<String, byte[]> keys = new LinkedHashMap<>();
    private String activeKeyId;
    private SecureRandom random;

    private Builder() {
    }

    /**
     * The key new secrets are sealed with. Required, once.
     *
     * @param keyId the key id; the shape of {@link SecretKeyFiles#requireKeyId(String)}
     * @param key   exactly {@value #KEY_BYTES} bytes; copied, the caller zeroes its array
     * @return this builder
     */
    public Builder activeKey(String keyId, byte[] key) {
      if (activeKeyId != null) {
        throw new IllegalStateException("the active key is already set");
      }
      add(keyId, key);
      activeKeyId = keyId;
      return this;
    }

    /**
     * A key that only opens what it sealed. May be called more than once.
     *
     * @param keyId the key id; the shape of {@link SecretKeyFiles#requireKeyId(String)}
     * @param key   exactly {@value #KEY_BYTES} bytes; copied, the caller zeroes its array
     * @return this builder
     */
    public Builder retiredKey(String keyId, byte[] key) {
      add(keyId, key);
      return this;
    }

    /**
     * The source of the nonces; a new {@link SecureRandom} by default.
     *
     * @param secureRandom the source; non-null
     * @return this builder
     */
    public Builder random(SecureRandom secureRandom) {
      this.random = Objects.requireNonNull(secureRandom, "secureRandom");
      return this;
    }

    private void add(String keyId, byte[] key) {
      SecretKeyFiles.requireKeyId(keyId);
      Objects.requireNonNull(key, "key");
      if (key.length != KEY_BYTES) {
        throw new IllegalArgumentException("an AES-256 key is " + KEY_BYTES + " bytes, was "
            + key.length);
      }
      if (keys.containsKey(keyId)) {
        throw new IllegalArgumentException("key id '" + keyId + "' is named twice");
      }
      keys.put(keyId, key.clone());
    }

    /**
     * @return the cipher; it takes over the key copies of this builder, which must not be used
     *         again
     * @throws IllegalStateException when no active key was set
     */
    public AesGcmTotpSecretCipher build() {
      Map<String, byte[]> taken = orderActiveFirst(keys, activeKeyId);
      keys.clear();
      return of(taken, activeKeyId, random, "the builder");
    }
  }

  /**
   * Names the key ids of an {@link AesGcmTotpSecretCipher} and loads their files.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final class DirectoryLoader {

    private final Path directory;
    private String activeKeyId;
    private final List<String> retiredKeyIds = new ArrayList<>();
    private SecureRandom random;

    private DirectoryLoader(Path directory) {
      this.directory = directory;
    }

    /**
     * The key new secrets are sealed with; its file is {@code <directory>/<keyId>}. Required.
     *
     * @param keyId the key id; the shape of {@link SecretKeyFiles#requireKeyId(String)}
     * @return this loader
     */
    public DirectoryLoader activeKeyId(String keyId) {
      this.activeKeyId = SecretKeyFiles.requireKeyId(keyId);
      return this;
    }

    /**
     * A key that only opens what it sealed. May be called more than once.
     *
     * @param keyId the key id; the shape of {@link SecretKeyFiles#requireKeyId(String)}
     * @return this loader
     */
    public DirectoryLoader retiredKeyId(String keyId) {
      retiredKeyIds.add(SecretKeyFiles.requireKeyId(keyId));
      return this;
    }

    /**
     * The source of the nonces; a new {@link SecureRandom} by default.
     *
     * @param secureRandom the source; non-null
     * @return this loader
     */
    public DirectoryLoader random(SecureRandom secureRandom) {
      this.random = Objects.requireNonNull(secureRandom, "secureRandom");
      return this;
    }

    /**
     * Reads and checks every named key file.
     *
     * @return the cipher
     * @throws IllegalStateException    when no active key id is set, the directory is refused, or
     *                                  a key file is missing, refused, not Base64 or not
     *                                  {@value #KEY_BYTES} bytes once decoded; the message names
     *                                  the file, never its content, and the keys read before
     *                                  the failure are zeroed
     * @throws IllegalArgumentException when a key id is named twice
     */
    public AesGcmTotpSecretCipher load() {
      if (activeKeyId == null) {
        throw new IllegalStateException(KEY_REJECTED_CODE + ": no active key id was set");
      }
      List<String> ids = new ArrayList<>();
      ids.add(activeKeyId);
      ids.addAll(retiredKeyIds);
      Map<String, byte[]> read = SecretKeyFiles.readBase64Keys(directory, ids, KEY_REJECTED_CODE);
      AesGcmTotpSecretCipher cipher = of(read, activeKeyId, random, directory.toString());
      HasLogger.staticLogger().info("totp/cipher-keys-loaded: {} key(s) from {}, active key id {}",
          ids.size(), directory, activeKeyId);
      return cipher;
    }
  }

  /**
   * Names the key ids of an {@link AesGcmTotpSecretCipher} and the environment variables that
   * hold their keys in Base64.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final class EnvironmentLoader {

    private final UnaryOperator<String> environment;
    private final Map<String, String> variables = new LinkedHashMap<>();
    private String activeKeyId;
    private SecureRandom random;

    private EnvironmentLoader(UnaryOperator<String> environment) {
      this.environment = environment;
    }

    /**
     * The key new secrets are sealed with. Required, once.
     *
     * @param keyId    the key id; the shape of {@link SecretKeyFiles#requireKeyId(String)}
     * @param variable the variable that holds the key in Base64; {@code [A-Za-z_][A-Za-z0-9_]*}
     * @return this loader
     */
    public EnvironmentLoader activeKey(String keyId, String variable) {
      if (activeKeyId != null) {
        throw new IllegalStateException("the active key is already set");
      }
      add(keyId, variable);
      activeKeyId = keyId;
      return this;
    }

    /**
     * A key that only opens what it sealed. May be called more than once.
     *
     * @param keyId    the key id; the shape of {@link SecretKeyFiles#requireKeyId(String)}
     * @param variable the variable that holds the key in Base64; {@code [A-Za-z_][A-Za-z0-9_]*}
     * @return this loader
     */
    public EnvironmentLoader retiredKey(String keyId, String variable) {
      add(keyId, variable);
      return this;
    }

    /**
     * The source of the nonces; a new {@link SecureRandom} by default.
     *
     * @param secureRandom the source; non-null
     * @return this loader
     */
    public EnvironmentLoader random(SecureRandom secureRandom) {
      this.random = Objects.requireNonNull(secureRandom, "secureRandom");
      return this;
    }

    private void add(String keyId, String variable) {
      SecretKeyFiles.requireKeyId(keyId);
      Objects.requireNonNull(variable, "variable");
      if (!VARIABLE.matcher(variable).matches()) {
        throw new IllegalArgumentException("an environment variable name is 1 to 128 characters"
            + " from [A-Za-z0-9_] and does not start with a digit");
      }
      if (variables.containsKey(keyId)) {
        throw new IllegalArgumentException("key id '" + keyId + "' is named twice");
      }
      variables.put(keyId, variable);
    }

    /**
     * Reads and checks every named variable.
     *
     * @return the cipher
     * @throws IllegalStateException when no active key is set, or a variable is unset, empty, not
     *                               Base64 or not {@value #KEY_BYTES} bytes once decoded; the
     *                               message names the variable, never its value, and the keys
     *                               read before the failure are zeroed
     */
    public AesGcmTotpSecretCipher load() {
      if (activeKeyId == null) {
        throw new IllegalStateException(KEY_REJECTED_CODE + ": no active key id was set");
      }
      Map<String, byte[]> read = new LinkedHashMap<>();
      boolean complete = false;
      try {
        for (Map.Entry<String, String> entry : variables.entrySet()) {
          String source = "environment variable " + entry.getValue();
          String value = environment.apply(entry.getValue());
          if (value == null) {
            throw new IllegalStateException(KEY_REJECTED_CODE + ": " + source + " is not set");
          }
          byte[] encoded = value.getBytes(StandardCharsets.US_ASCII);
          byte[] key;
          try {
            key = SecretKeyFiles.decode(encoded, source, KEY_REJECTED_CODE);
          } finally {
            Arrays.fill(encoded, (byte) 0);
          }
          read.put(entry.getKey(), key);
          if (key.length != KEY_BYTES) {
            throw new IllegalStateException(KEY_REJECTED_CODE + ": " + source + " holds a key of "
                + key.length + " bytes; an AES-256 key is " + KEY_BYTES);
          }
        }
        complete = true;
      } finally {
        if (!complete) {
          read.values().forEach(key -> Arrays.fill(key, (byte) 0));
        }
      }
      AesGcmTotpSecretCipher cipher = of(orderActiveFirst(read, activeKeyId), activeKeyId, random,
          "the environment");
      HasLogger.staticLogger().info("totp/cipher-keys-loaded: {} key(s) from the environment,"
          + " active key id {}", read.size(), activeKeyId);
      return cipher;
    }
  }

  /** @return a new map with the same arrays, the active key first */
  private static Map<String, byte[]> orderActiveFirst(Map<String, byte[]> keys,
                                                      String activeKeyId) {
    Map<String, byte[]> ordered = new LinkedHashMap<>();
    if (activeKeyId != null && keys.containsKey(activeKeyId)) {
      ordered.put(activeKeyId, keys.get(activeKeyId));
    }
    keys.forEach(ordered::putIfAbsent);
    return ordered;
  }
}
