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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import org.slf4j.Logger;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.security.auth.DestroyFailedException;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Pepper keys from the secret-key entries of a JDK {@link KeyStore}: a PKCS12 file, or a
 * PKCS#11 token through the JDK's {@code SunPKCS11} provider. The key id is the alias.
 *
 * <pre>{@code
 * // PKCS12 file, for example generated with
 * //   keytool -genseckey -storetype PKCS12 -keystore pepper.p12 \
 * //           -alias pepper-2026 -keyalg HmacSHA256 -keysize 256
 * //   chmod 600 pepper.p12
 * PepperService pepper = KeyStorePepperService.fromPkcs12(Path.of("/etc/app/pepper.p12"), password)
 *     .activeAlias("pepper-2026")      // new hashes are peppered with this key
 *     .retiredAlias("pepper-2025")     // still verifies; needsRehash reports PEPPER_KEY_ROTATED
 *     .load();
 *
 * // PKCS#11 token (a key store the application has loaded and logged into itself), key never
 * // leaves it (CKA_EXTRACTABLE=false): the token computes the HMAC - the default since 00.85.00
 * PepperService pepper = KeyStorePepperService.fromKeyStore(pkcs11KeyStore, null)
 *     .activeAlias("pepper-2026")
 *     .confirmKeyLength(256)           // the operator vouches for the key length (F26-3)
 *     .requireStoreComputation()       // optional: refuse to start if the JVM would compute it
 *     .load();
 *
 * // the same key store in copy mode, as fromKeyStore behaved until 00.84
 * PepperService pepper = KeyStorePepperService.fromKeyStore(pkcs11KeyStore, null)
 *     .activeAlias("pepper-2026")
 *     .copyKeys()
 *     .load();
 * }</pre>
 *
 * <p>Only the aliases that are named are loaded; other entries of the store are never read.
 * {@link Builder#load()} fails closed: it throws when a named alias is not in the store with
 * exactly this spelling, is not a secret-key entry, cannot be recovered with the password, is
 * not extractable (copy mode), cannot compute HMAC-SHA-256 in the store (store mode) or holds
 * less than {@link PepperReference#MIN_KEY_BYTES} bytes (copy mode, and store mode for a key the
 * store releases), and in store mode when the operator has not confirmed the key length — so an
 * application never starts with part of its keys. Aliases are compared character for
 * character with what {@link KeyStore#aliases()} lists, never through the store's
 * case-insensitive lookup (CWE-178, as {@code JdkKeyStoreKeyManagement} since JS-SEC-101);
 * PKCS12 stores its aliases in lower case, so use lower-case aliases.</p>
 *
 * <p>A PKCS12 file is read under the rules jCustos applies to the bootstrap token file
 * (JS-SEC-130) and storage directories (JS-SEC-136): it must be a regular file, not a symbolic
 * link, at most {@value #MAX_KEYSTORE_FILE_BYTES} bytes, with a single name where the
 * filesystem reports the link count (since 00.84.00), and on POSIX it must belong to the
 * process user and grant nothing to group or others ({@code keytool} creates it with the
 * umask — restrict it to {@code 0600}). Where the JDK offers a
 * {@link java.nio.file.SecureDirectoryStream} the file is checked and read relative to its
 * opened directory. The owner and mode of that directory are not checked here: the store is
 * protected by its password and its integrity check, unlike the key files of
 * {@link FilePepperService}.</p>
 *
 * <p><strong>Which mode applies:</strong> {@link #fromKeyStore(KeyStore, char[])} starts in
 * store mode (since 00.85.00, decision F26-2, option c; until 00.84 it copied the keys);
 * {@link #fromPkcs12(Path, char[])} starts in copy mode, because the JDK's PKCS12 key store
 * holds its keys on the heap anyway. {@link Builder#copyKeys()} and
 * {@link Builder#computeInStore()} choose the mode explicitly.</p>
 *
 * <p><strong>Copy mode</strong> ({@link Builder#copyKeys()}): the key material is copied out
 * of the store when it is loaded and held on the heap, as copies that {@link #wipe()} zeroes;
 * {@link #mac(String, byte[])} computes the HMAC with them inside the JVM and never touches the
 * store. A key shorter than {@link PepperReference#MIN_KEY_BYTES} bytes is refused at load. A
 * PKCS#11 key must be extractable ({@code CKA_SENSITIVE=false}, {@code CKA_EXTRACTABLE=true}):
 * the token protects the key at rest, not in use. A key that does not leave the token is
 * refused at load in this mode.</p>
 *
 * <p><strong>Store mode</strong> ({@link Builder#computeInStore()}, since 00.85.00): the service
 * keeps the store's key handles and lets the store's JCA provider compute every tag — with
 * {@code SunPKCS11} the token computes {@code CKM_SHA256_HMAC}, so a key with
 * {@code CKA_EXTRACTABLE=false} and {@code CKA_SENSITIVE=true} works and never reaches the JVM.
 * The length of such a key cannot be read, so the operator confirms it with
 * {@link Builder#confirmKeyLength(int)}, and without that confirmation {@link Builder#load()}
 * fails (decision F26-3, option c). A key the store does release — every key of a software key
 * store such as PKCS12, JCEKS, BCFKS or BKS, an extractable PKCS#11 key — is read once at load to
 * check its length, as in copy mode, and refused when it is shorter than
 * {@link PepperReference#MIN_KEY_BYTES} bytes (RF08). The value is read from a second key object
 * fetched from the store for this check alone, never from the handle the service keeps: the
 * JDK's {@code SunPKCS11} caches the value of an extractable key in the key object that was asked
 * for it and never clears that cache. The copy handed to jCustos is zeroed at once; the
 * provider's cache in the dropped key object cannot be zeroed and stays on the heap until the
 * garbage collector reclaims it, as with every load in copy mode. The confirmation does not
 * override that check. A token that cannot compute a tag at runtime (removed,
 * unreachable, logged out) yields {@link PepperMacFailure#UNAVAILABLE}: verification answers
 * {@code TEMPORARILY_UNAVAILABLE}, hashing throws {@link PepperUnavailableException} — fail
 * closed, never a wrong-password answer and never a hash without the pepper.</p>
 *
 * <p>Store mode keeps the key in the store only when a PKCS#11 token computes the tag. With
 * any other store the tag is computed in the JVM, and the provider that computes it reads the key
 * value for every tag: the key leaves the store (or, in a software key store such as PKCS12,
 * JCEKS, BCFKS or BKS, never was anywhere but on the heap) and is on the heap while a tag is
 * computed. That happens when the store's provider offers no {@code HmacSHA256} (a PKCS#11 module
 * without {@code CKM_SHA256_HMAC}, a PKCS12 store), so that the JCA's provider selection picks a
 * provider of the JVM such as {@code SunJCE}, and when the store is a software key store whose
 * own provider computes the HMAC in the JVM (JCEKS with {@code SunJCE}, BCFKS or BKS with
 * Bouncy Castle). {@link Builder#load()} recognises the computation as in the store only for a
 * key store of type {@code PKCS11} whose own provider is the JDK's {@code SunPKCS11} and
 * computed the trial HMAC with every key, or for a key store whose own provider the operator
 * named with {@link Builder#trustTokenProvider(String)} — a vendor's HSM provider — and which
 * computed every trial HMAC (decision RF05-2, option c); otherwise it logs
 * {@code pepper/keystore-hmac-in-jvm} at WARN with the providers' names, and
 * {@link #computesInStore()} answers {@code false}, or, with
 * {@link Builder#requireStoreComputation()}, the load fails (decision RF05-1, option b). A key
 * provisioned as prescribed ({@code CKA_SENSITIVE=true}, {@code CKA_EXTRACTABLE=false}) cannot
 * be read by a software provider, so its load fails instead. The provider that computed the
 * trial HMAC with a key is pinned and computes every later tag with it, so the report cannot
 * drift from the runtime when the JVM's provider list changes after the load.</p>
 *
 * <p>Neither the key material nor a password appears in a message, a log line or
 * {@link #toString()}.</p>
 *
 * @since 00.84.00
 */
@ExperimentalJCustosApi
public final class KeyStorePepperService implements PepperService {

  /**
   * Largest PKCS12 file that is read: {@value} bytes. A store with a handful of secret keys
   * takes about half a kilobyte each.
   */
  public static final int MAX_KEYSTORE_FILE_BYTES = 1_048_576;

  /** Stable code that starts every load failure and log line of this source. */
  static final String CODE = "pepper/keystore-rejected";

  /**
   * Stable code of the WARN line that store mode logs at load when the HMAC is not computed by the
   * key store's provider but in the JVM, where the key value leaves the store.
   *
   * @since 00.85.00
   */
  static final String HMAC_IN_JVM_CODE = "pepper/keystore-hmac-in-jvm";

  /**
   * Smallest key length in bits that {@link Builder#confirmKeyLength(int)} accepts: {@value},
   * {@link PepperReference#MIN_KEY_BYTES} bytes.
   *
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public static final int MIN_KEY_BITS = PepperReference.MIN_KEY_BYTES * Byte.SIZE;

  private static final String PKCS12 = "PKCS12";
  /**
   * The key store type of the JDK's {@code SunPKCS11} provider: without an operator's trust, the
   * only store whose own provider is recognised as computing the tag outside the JVM.
   */
  private static final String PKCS11 = "PKCS11";
  /** The class of the JDK's PKCS#11 provider; every configured instance has it. */
  private static final String SUN_PKCS11_CLASS = "sun.security.pkcs11.SunPKCS11";
  /** The JDK module that defines {@link #SUN_PKCS11_CLASS}; a class on the class path cannot. */
  private static final String SUN_PKCS11_MODULE = "jdk.crypto.cryptoki";
  private static final String RAW_FORMAT = "RAW";

  private static final String HMAC_ALG = "HmacSHA256";

  /** Input of the trial HMAC that store mode computes with every key at load. */
  private static final byte[] PROBE_INPUT =
      "jcustos/pepper-store-probe".getBytes(java.nio.charset.StandardCharsets.US_ASCII);

  private final String source;
  private final List<String> aliases;
  /** Copy mode: the key copies; {@code null} in store mode. */
  private final InMemoryPepperService keys;
  /** Store mode: the key handles; {@code null} in copy mode. */
  private final StoreKeys storeKeys;

  private KeyStorePepperService(String source, List<String> aliases, InMemoryPepperService keys,
                                StoreKeys storeKeys) {
    this.source = source;
    this.aliases = List.copyOf(aliases);
    this.keys = keys;
    this.storeKeys = storeKeys;
  }

  /**
   * Starts the configuration of a source that loads the PKCS12 file at {@code file}. The
   * password opens the store and its secret-key entries, as {@code keytool} writes them.
   *
   * @param file     the PKCS12 file
   * @param password the store password; copied, and the copy is zeroed by
   *                 {@link Builder#load()}
   * @return a builder; nothing is read before {@link Builder#load()}
   */
  public static Builder fromPkcs12(Path file, char[] password) {
    Objects.requireNonNull(file, "file");
    Objects.requireNonNull(password, "password");
    return new Builder(file, null, password.clone());
  }

  /**
   * Starts the configuration of a source over a key store the application has loaded —
   * a PKCS#11 token, or a store of another type.
   *
   * @param keyStore      a loaded key store
   * @param entryPassword the password of the secret-key entries, or {@code null} when the
   *                      entries have none (a PKCS#11 token after its login); copied, and
   *                      the copy is zeroed by {@link Builder#load()}
   * @return a builder; no entry is read before {@link Builder#load()}
   */
  public static Builder fromKeyStore(KeyStore keyStore, char[] entryPassword) {
    Objects.requireNonNull(keyStore, "keyStore");
    return new Builder(null, keyStore, entryPassword == null ? null : entryPassword.clone());
  }

  @Override
  public Optional<String> activeKeyId() {
    return storeKeys != null ? Optional.of(storeKeys.activeAlias) : keys.activeKeyId();
  }

  /**
   * In store mode: whether a handle under {@code keyId} was loaded and not wiped; no key
   * material is touched. In copy mode: whether a copy is held.
   *
   * @since 00.85.00
   */
  @Override
  @ExperimentalJCustosApi
  public boolean containsKey(String keyId) {
    Objects.requireNonNull(keyId, "keyId");
    return storeKeys != null ? storeKeys.handles.containsKey(keyId) : keys.containsKey(keyId);
  }

  /**
   * In store mode the store's provider computes the tag with the key handle — on a PKCS#11
   * token {@code CKM_SHA256_HMAC} — and any failure to do so is
   * {@link PepperMacFailure#UNAVAILABLE}. In copy mode the HMAC runs in the JVM with the held
   * copy.
   *
   * @since 00.85.00
   */
  @Override
  @ExperimentalJCustosApi
  public Result<byte[], PepperMacFailure> mac(String keyId, byte[] input) {
    Objects.requireNonNull(keyId, "keyId");
    Objects.requireNonNull(input, "input");
    return storeKeys != null ? storeKeys.mac(keyId, input) : keys.mac(keyId, input);
  }

  /**
   * Whether the keys stay in a token and the token computes every tag. In store mode
   * ({@link Builder#computeInStore()}) this is decided at load: {@code true} only for a key store
   * of type {@code PKCS11} whose own provider is the JDK's {@code SunPKCS11} and computed the
   * trial HMAC with every key, or for a key store whose own provider the operator trusted with
   * {@link Builder#trustTokenProvider(String)} and which computed every trial HMAC. It is
   * {@code false} when the key store's provider offers no {@code HmacSHA256} and a provider of
   * the JVM (for example {@code SunJCE}) computed it, and for a software key store (PKCS12,
   * JCEKS, BCFKS, BKS, ...) even when its own provider computes the HMAC, because such a
   * provider reads the key value from the heap for every tag; the load then logs
   * {@code pepper/keystore-hmac-in-jvm} at WARN, or fails with
   * {@link Builder#requireStoreComputation()}. Always {@code false} in copy mode.
   *
   * @return {@code true} only when no key value leaves the store to compute a tag
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public boolean computesInStore() {
    return storeKeys != null && storeKeys.inStore;
  }

  /**
   * @return the loaded aliases, the active one first
   */
  public Set<String> keyIds() {
    return new LinkedHashSet<>(aliases);
  }

  /**
   * Zeroes every held key — in store mode: forgets every key handle; the keys on the token are
   * not touched. Afterwards the service holds no key id, and hashing through a pipeline that
   * uses it fails.
   */
  public void wipe() {
    if (storeKeys != null) {
      storeKeys.handles.clear();
    } else {
      keys.wipe();
    }
  }

  @Override
  public String toString() {
    return "KeyStorePepperService[source=" + source + ", activeKeyId="
        + activeKeyId().orElse("<none>") + ", keyIds=" + aliases
        + (storeKeys != null
            ? ", storeMode=true, computedInStore=" + storeKeys.inStore
                + ", hmacProvider=" + storeKeys.macProviders
            : "") + "]";
  }

  /**
   * Store mode: the key handles of the named aliases and, per alias, the provider that computed
   * the trial HMAC at load and computes every later tag. A handle is an opaque reference (on a
   * PKCS#11 token an object handle); this class never asks it for its encoding. The length check
   * at load (RF08) measures a second key object of the same entry, which is dropped afterwards.
   */
  private static final class StoreKeys implements HasLogger {

    /** At most one log line about an unreachable store per interval. */
    private static final long LOG_INTERVAL_NANOS = 10_000_000_000L;

    private final Map<String, SecretKey> handles;
    /** Per alias: the provider pinned at load; no JCA provider selection happens at runtime. */
    private final Map<String, Provider> providers;
    private final String activeAlias;
    private final String source;
    /** Whether the provider of a PKCS11 key store computed the trial HMAC with every key. */
    private final boolean inStore;
    /** The names of the providers that computed the trial HMACs, in the order of the aliases. */
    private final List<String> macProviders;
    private final AtomicLong nextLog = new AtomicLong(System.nanoTime());
    private final AtomicLong suppressed = new AtomicLong();

    private StoreKeys(Map<String, SecretKey> handles, Map<String, Provider> providers,
                      String activeAlias, String source, boolean inStore,
                      Set<String> macProviders) {
      this.handles = new ConcurrentHashMap<>(handles);
      this.providers = Map.copyOf(providers);
      this.activeAlias = activeAlias;
      this.source = source;
      this.inStore = inStore;
      // an ordered copy keeps the toString() format stable
      this.macProviders = List.copyOf(macProviders);
    }

    private Result<byte[], PepperMacFailure> mac(String keyId, byte[] input) {
      SecretKey handle = handles.get(keyId);
      Provider provider = providers.get(keyId);
      if (handle == null || provider == null) {
        return Result.failure(PepperMacFailure.UNKNOWN_KEY);
      }
      try {
        return Result.success(computeMac(provider, handle, input));
      } catch (GeneralSecurityException | RuntimeException storeFailure) {
        // removed token, lost session, logged-out user, unreachable network HSM: nothing was
        // evaluated, so the caller must fail closed and may retry later
        logUnavailable(keyId, storeFailure);
        return Result.failure(PepperMacFailure.UNAVAILABLE);
      }
    }

    private void logUnavailable(String keyId, Exception storeFailure) {
      long now = System.nanoTime();
      long allowed = nextLog.get();
      if (now - allowed < 0 || !nextLog.compareAndSet(allowed, now + LOG_INTERVAL_NANOS)) {
        suppressed.incrementAndGet();
        return;
      }
      logger().warn("{}: the store {} could not compute the pepper tag with key id {} ({});"
              + " verification answers TEMPORARILY_UNAVAILABLE. suppressedSinceLastLine={}",
          CODE, source, keyId, storeFailure.getClass().getName(), suppressed.getAndSet(0));
    }
  }

  /**
   * {@code HMAC-SHA-256(handle, input)} computed by {@code provider}, the provider pinned at load
   * for this key. Never calls {@code getEncoded()} itself; a provider of the JVM does (see
   * {@link #computesInStore()}). Only the length check at load reads a released key, from a key
   * object of its own (RF08).
   */
  private static byte[] computeMac(Provider provider, SecretKey handle, byte[] input)
      throws GeneralSecurityException {
    Mac mac = Mac.getInstance(HMAC_ALG, provider);
    mac.init(handle);
    return mac.doFinal(input);
  }

  /**
   * Names the aliases of a {@link KeyStorePepperService} and loads their keys.
   *
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  public static final class Builder {

    private final Path file;
    private final KeyStore keyStore;
    private final char[] password;
    private String activeAlias;
    private final List<String> retiredAliases = new ArrayList<>();
    private boolean loaded;
    /** Store mode for {@code fromKeyStore} (since 00.85.00), copy mode for {@code fromPkcs12}. */
    private boolean computeInStore;
    /** The key length in bits the operator confirmed for store mode; {@code 0}: none. */
    private int confirmedKeyBits;
    private boolean requireStoreComputation;
    private final Set<String> trustedTokenProviders = new LinkedHashSet<>();
    /** Test seam: the logger of the load lines; {@code null} uses the class logger. */
    private Logger logger;

    private Builder(Path file, KeyStore keyStore, char[] password) {
      this.file = file;
      this.keyStore = keyStore;
      this.password = password;
      this.computeInStore = keyStore != null;
    }

    /**
     * The key new hashes are peppered with. Required.
     *
     * @throws IllegalArgumentException when the alias is not 1 to 64 characters from
     *                                  {@code [A-Za-z0-9._-]} or starts with a dot
     */
    public Builder activeAlias(String alias) {
      this.activeAlias = PepperSourceFiles.requireKeyId(alias, "alias");
      return this;
    }

    /**
     * A key that only verifies: hashes peppered with it keep verifying, and
     * {@code needsRehash} reports {@code PEPPER_KEY_ROTATED} for them. May be called more
     * than once.
     *
     * @throws IllegalArgumentException when the alias does not have the shape of
     *                                  {@link #activeAlias(String)}
     */
    public Builder retiredAlias(String alias) {
      retiredAliases.add(PepperSourceFiles.requireKeyId(alias, "alias"));
      return this;
    }

    /**
     * Keeps the keys in the store and lets the store compute every pepper tag (since
     * 00.85.00; the default of {@link KeyStorePepperService#fromKeyStore(KeyStore, char[])}).
     * A PKCS#11 key generated or imported with {@code CKA_EXTRACTABLE=false} and
     * {@code CKA_SENSITIVE=true} can be used and never reaches the JVM. Store mode requires
     * {@link #confirmKeyLength(int)}.
     *
     * <p>{@link #load()} then keeps the key handles and computes one trial HMAC with every
     * named key, through the key store's own provider when it offers {@code HmacSHA256} (as
     * {@code SunPKCS11} does for a token that supports {@code CKM_SHA256_HMAC}), otherwise
     * through the JCA's provider selection; a key the store cannot compute with stops the load.
     * The provider that computed a key's trial HMAC is pinned and computes all its later tags.
     * The JCA's software providers cannot read a sensitive key, so the load fails rather than
     * extract it. A key they can read (extractable, not sensitive, or in a software key store
     * such as PKCS12, JCEKS, BCFKS or BKS) loads, but its HMAC is then computed in the JVM and
     * its value is on the heap for every tag: the load logs {@code pepper/keystore-hmac-in-jvm}
     * at WARN, naming the providers, and {@link KeyStorePepperService#computesInStore()} answers
     * {@code false}; with {@link #requireStoreComputation()} the load fails instead. Only a key
     * store of type {@code PKCS11} whose {@code SunPKCS11} provider computed every trial HMAC,
     * or a key store whose own provider is named with {@link #trustTokenProvider(String)},
     * counts as computing in the store. The length of a key that never leaves its token cannot
     * be checked; generate pepper keys on the token with at least
     * {@value KeyStorePepperService#MIN_KEY_BITS} bits and confirm that with
     * {@link #confirmKeyLength(int)}. A key the store releases ({@code getEncoded()} answers with
     * its {@code RAW} value) is read once at load, from a second key object fetched for that
     * check and then dropped, never from the handle that is kept; it is refused when it is
     * shorter than {@link PepperReference#MIN_KEY_BYTES} bytes, whatever length was confirmed,
     * and the copy is zeroed (RF08).</p>
     *
     * <p>At runtime a store that cannot compute a tag fails closed: verification answers
     * {@code TEMPORARILY_UNAVAILABLE}, {@code hash(...)} throws
     * {@link PepperUnavailableException}. Hashes are interchangeable with those of copy mode:
     * the tag is the same HMAC.</p>
     *
     * <p>For a PKCS12 file this mode brings nothing: the JDK's PKCS12 key store holds its keys
     * on the heap anyway.</p>
     *
     * @return this builder
     * @since 00.85.00
     */
    @ExperimentalJCustosApi
    public Builder computeInStore() {
      this.computeInStore = true;
      return this;
    }

    /**
     * Copy mode: copies the key material out of the store at load and computes every tag with
     * the copy in the JVM (since 00.85.00; the default of
     * {@link KeyStorePepperService#fromPkcs12(Path, char[])}). This is how
     * {@link KeyStorePepperService#fromKeyStore(KeyStore, char[])} behaved until 00.84; call it
     * to keep that behaviour. The keys must be extractable, and a key shorter than
     * {@link PepperReference#MIN_KEY_BYTES} bytes is refused at load.
     *
     * @return this builder
     * @since 00.85.00
     */
    @ExperimentalJCustosApi
    public Builder copyKeys() {
      this.computeInStore = false;
      return this;
    }

    /**
     * The operator's confirmation that every named key in the store has at least
     * {@code keyBits} bits (since 00.85.00, decision F26-3, option c). The JCA offers no portable
     * way to ask a PKCS#11 token for the length of a key it does not release, so for such a key
     * the check that copy mode makes cannot be made; without this confirmation {@link #load()}
     * fails in store mode. The value is not verified against the token: it records a decision of
     * the operator, who provisioned the key (for example with {@code CKA_VALUE_LEN=32}). It
     * replaces the check only for a key that does not release its value: a key the store
     * releases is measured at load and a short one is refused despite the confirmation (RF08).
     * Copy mode checks the length itself and ignores the value.
     *
     * @param keyBits the key length the operator vouches for, at least
     *                {@value KeyStorePepperService#MIN_KEY_BITS}
     * @return this builder
     * @throws IllegalArgumentException when {@code keyBits} is below
     *                                  {@value KeyStorePepperService#MIN_KEY_BITS}
     * @since 00.85.00
     */
    @ExperimentalJCustosApi
    public Builder confirmKeyLength(int keyBits) {
      if (keyBits < MIN_KEY_BITS) {
        throw new IllegalArgumentException(CODE + ": a pepper key needs at least "
            + MIN_KEY_BITS + " bits; confirmed were " + keyBits);
      }
      this.confirmedKeyBits = keyBits;
      return this;
    }

    /**
     * Refuses to compute the pepper HMAC in the JVM (since 00.85.00, decision RF05-1,
     * option b; off by default). With it, {@link #load()} fails closed unless every tag is
     * computed in the store — that is, unless {@link KeyStorePepperService#computesInStore()}
     * would answer {@code true} — instead of loading with the WARN line
     * {@code pepper/keystore-hmac-in-jvm}. It needs store mode: together with
     * {@link #copyKeys()} the load fails.
     *
     * @return this builder
     * @since 00.85.00
     */
    @ExperimentalJCustosApi
    public Builder requireStoreComputation() {
      this.requireStoreComputation = true;
      return this;
    }

    /**
     * Declares the JCA provider named {@code providerName} — a vendor's HSM provider with its own
     * key store type, for instance — a token provider that computes the HMAC inside its token
     * (since 00.85.00, decision RF05-2, option c). Without it only the JDK's {@code SunPKCS11}
     * provider with a key store of type {@code PKCS11} counts as computing in the store. In store
     * mode a key store whose own provider has exactly this name ({@link Provider#getName()}) and
     * computed the trial HMAC with every key then counts as computing in the store. The claim
     * rests on the operator: jCustos cannot verify where a vendor's provider computes. May be
     * called more than once.
     *
     * @param providerName the exact name of the provider, as {@link Provider#getName()} reports it
     * @return this builder
     * @throws IllegalArgumentException when the name is blank
     * @since 00.85.00
     */
    @ExperimentalJCustosApi
    public Builder trustTokenProvider(String providerName) {
      Objects.requireNonNull(providerName, "providerName");
      if (providerName.isBlank()) {
        throw new IllegalArgumentException("providerName must not be blank");
      }
      trustedTokenProviders.add(providerName);
      return this;
    }

    /**
     * Opens the store (for a PKCS12 file) and, in store mode ({@link #computeInStore()}), keeps
     * the handles of the named keys — in copy mode ({@link #copyKeys()}) copies the keys out of
     * it instead. The password copy is zeroed afterwards, whatever the outcome; a builder loads
     * once.
     *
     * @return the loaded service
     * @throws IllegalStateException when no active alias is set, an alias is named twice,
     *                               the file is refused or cannot be opened with the
     *                               password, or a named entry is missing, of another kind,
     *                               not extractable (copy mode) or too short (copy mode, and in
     *                               store mode a key the store releases), or when in store
     *                               mode the key length was not confirmed
     *                               ({@link #confirmKeyLength(int)}), a key cannot compute
     *                               HMAC-SHA-256 in the store, or the HMAC would be computed in
     *                               the JVM although {@link #requireStoreComputation()} is set;
     *                               {@link #requireStoreComputation()} together with
     *                               {@link #copyKeys()} fails as well. The message names the
     *                               alias, never key material or the password. The keys copied
     *                               before the failure are zeroed.
     */
    public KeyStorePepperService load() {
      return load(InMemoryPepperService.builder());
    }

    /** Test seam: the load lines go to {@code logger} instead of the class logger. */
    Builder logTo(Logger logger) {
      this.logger = Objects.requireNonNull(logger, "logger");
      return this;
    }

    private Logger logger() {
      return logger != null ? logger : HasLogger.staticLogger();
    }

    /**
     * Test seam: loads into {@code keys}, which is wiped afterwards whatever the outcome - a
     * service built in copy mode owns separate copies (SL039).
     */
    KeyStorePepperService load(InMemoryPepperService.Builder keys) {
      if (loaded) {
        throw new IllegalStateException(CODE + ": this builder has already loaded its keys");
      }
      loaded = true;
      KeyStore.PasswordProtection protection = null;
      try {
        if (activeAlias == null) {
          throw new IllegalStateException(CODE + ": no active alias was set");
        }
        if (computeInStore && confirmedKeyBits == 0) {
          throw new IllegalStateException(CODE + ": store mode cannot check the length of a key"
              + " that never leaves its token; confirm that every named key has at least "
              + MIN_KEY_BITS + " bits with confirmKeyLength(" + MIN_KEY_BITS + "), or copy the"
              + " keys into the JVM with copyKeys()");
        }
        if (!computeInStore && requireStoreComputation) {
          throw new IllegalStateException(CODE + ": requireStoreComputation() needs store mode,"
              + " but copyKeys() copies the keys into the JVM");
        }
        List<String> ids = new ArrayList<>();
        ids.add(activeAlias);
        for (String retired : retiredAliases) {
          if (ids.contains(retired)) {
            throw new IllegalStateException(CODE + ": alias '" + retired + "' is named twice");
          }
          ids.add(retired);
        }
        String source = file != null ? file.toString() : keyStore.getType() + " key store";
        KeyStore store = file != null ? openPkcs12() : keyStore;
        protection = password == null ? null : new KeyStore.PasswordProtection(password);
        Set<String> listed = listedAliases(store, source);
        if (computeInStore) {
          return loadHandles(store, protection, ids, listed, source);
        }
        for (String alias : ids) {
          byte[] key = secretKey(store, protection, alias, listed, source);
          try {
            keys.addKey(alias, key);
          } finally {
            Arrays.fill(key, (byte) 0);
          }
        }
        KeyStorePepperService service =
            new KeyStorePepperService(source, ids, keys.activeKeyId(activeAlias).build(), null);
        logger().info("pepper/keys-loaded: {} key(s) from {}, active key id {}",
            ids.size(), source, activeAlias);
        return service;
      } finally {
        // the builder's copies must not stay on the heap, after a failure (keys copied in
        // before it) or a success (the service holds its own copies since 00.87.00, SL039)
        keys.wipe();
        if (password != null) {
          Arrays.fill(password, '\0');
        }
        destroy(protection);
      }
    }

    /**
     * Store mode: checks the length of every key the store releases (RF08), keeps the handles of
     * the named keys after a trial HMAC with each, pins the provider that computed it, and decides
     * whether the tag is computed in a token: only when the store is a {@code PKCS11} key store
     * of the JDK's {@code SunPKCS11}, or its own provider is trusted with
     * {@link #trustTokenProvider(String)}, and that provider computed every trial HMAC (RF05-2).
     * A software key store whose own provider offers {@code HmacSHA256} (JCEKS with
     * {@code SunJCE}, BCFKS or BKS with Bouncy Castle) computes in the JVM all the same. With
     * {@link #requireStoreComputation()} anything but a computation in the token fails the load
     * (RF05-1).
     */
    private KeyStorePepperService loadHandles(KeyStore store,
                                              KeyStore.ProtectionParameter protection,
                                              List<String> ids, Set<String> listed,
                                              String source) {
      Provider storeProvider = store.getProvider();
      Provider provider = macProvider(store);
      boolean sunPkcs11Store = storeProvider != null
          && PKCS11.equalsIgnoreCase(store.getType()) && isSunPkcs11(storeProvider);
      boolean trustedStore = storeProvider != null
          && trustedTokenProviders.contains(storeProvider.getName());
      boolean tokenStore = sunPkcs11Store || trustedStore;
      Map<String, SecretKey> handles = new LinkedHashMap<>();
      Map<String, Provider> pinned = new LinkedHashMap<>();
      Set<String> macProviders = new LinkedHashSet<>();
      boolean inStore = true;
      int lengthsChecked = 0;
      for (String alias : ids) {
        SecretKey handle = secretKeyEntry(store, protection, alias, listed, source);
        // RF08: a key the store releases is measured here, as copy mode measures it; only a key
        // that never leaves its token rests on the operator's confirmation (F26-3). The value is
        // read from a key object fetched for this check alone and dropped afterwards: SunPKCS11
        // hands out a new key object for every lookup and caches an extractable key's value in
        // the object that was asked for it, for that object's whole life. The kept handle is
        // never asked, so its cache stays empty while the token computes the tags.
        if (checkReleasedKeyLength(secretKeyEntry(store, protection, alias, listed, source),
            alias, source)) {
          lengthsChecked++;
        }
        byte[] probe = null;
        Provider computedBy;
        try {
          Mac mac = newMac(provider);
          mac.init(handle);
          probe = mac.doFinal(PROBE_INPUT);
          // after init the JCA's delayed provider selection has settled on one provider; it is
          // pinned, so a later change of the JVM's provider list cannot move the computation
          computedBy = Objects.requireNonNull(mac.getProvider(), "provider of the trial HMAC");
        } catch (GeneralSecurityException | RuntimeException refused) {
          throw new IllegalStateException(CODE + ": the key '" + alias + "' in " + source
              + " cannot compute HMAC-SHA-256 in the store ("
              + refused.getClass().getSimpleName() + "); is it an HMAC or generic-secret key"
              + " and does the token support CKM_SHA256_HMAC?", refused);
        } finally {
          if (probe != null) {
            Arrays.fill(probe, (byte) 0);
          }
        }
        if (!tokenStore || storeProvider == null || computedBy != storeProvider) {
          inStore = false;
        }
        macProviders.add(computedBy.getName());
        pinned.put(alias, computedBy);
        handles.put(alias, handle);
      }
      // a provider of the store's own is never null below the first branch: macProvider(store)
      // answers null without one, and sunPkcs11Store and trustedStore both require one
      String reason = storeProvider == null
          ? "the key store has no provider of its own"
          : provider == null
              ? "the key store's provider " + storeProvider.getName() + " offers no HmacSHA256"
              : !tokenStore
                  ? "the key store is of type " + store.getType() + ", a software key store whose"
                      + " provider " + storeProvider.getName() + " holds the key on the heap, not"
                      + " a PKCS11 token of SunPKCS11 nor a provider trusted with"
                      + " trustTokenProvider(...)"
                  : "the key store's provider " + storeProvider.getName() + " did not compute"
                      + " every trial HMAC itself";
      if (!inStore && requireStoreComputation) {
        throw new IllegalStateException(CODE + ": requireStoreComputation() is set, but the"
            + " pepper HMAC of " + ids.size() + " key handle(s) from " + source + " would be"
            + " computed in the JVM by " + String.join(", ", macProviders) + ", because "
            + reason);
      }
      KeyStorePepperService service = new KeyStorePepperService(source, ids, null,
          new StoreKeys(handles, pinned, activeAlias, source, inStore, macProviders));
      String lengthNote = lengthNote(lengthsChecked, ids.size());
      if (inStore) {
        logger().info("pepper/keys-loaded: {} key handle(s) from {}, active key id {}; the HMAC"
                + " is computed in the store by {}{}{}",
            ids.size(), source, activeAlias, String.join(", ", macProviders),
            sunPkcs11Store ? "" : " (a provider trusted by the operator)",
            lengthsChecked == 0 ? ", no key byte is read " + lengthNote : " " + lengthNote);
      } else {
        logger().warn("{}: the pepper HMAC of {} key handle(s) from {} is computed in the JVM by"
                + " {}, because {}; that provider reads the key value for every tag, so the key"
                + " leaves the store and is on the heap while a tag is computed. To keep the key"
                + " in the store, use a PKCS#11 token through SunPKCS11 that supports"
                + " CKM_SHA256_HMAC and provision the key with CKA_SENSITIVE=true and"
                + " CKA_EXTRACTABLE=false",
            HMAC_IN_JVM_CODE, ids.size(), source, String.join(", ", macProviders), reason);
        logger().info("pepper/keys-loaded: {} key handle(s) from {}, active key id {}; the HMAC"
                + " is computed in the JVM by {}, not in the store {}",
            ids.size(), source, activeAlias, String.join(", ", macProviders), lengthNote);
      }
      return service;
    }

    /**
     * The part of the store-mode {@code pepper/keys-loaded} line that says how the key length was
     * established: read and checked at load for the keys the store released, confirmed by the
     * operator for the others.
     */
    private String lengthNote(int lengthsChecked, int keys) {
      if (lengthsChecked == keys) {
        return "(key length read once at load and checked: at least " + MIN_KEY_BITS
            + " bits)";
      }
      String confirmed = "key length of at least " + confirmedKeyBits
          + " bits confirmed by the operator, not checked";
      return lengthsChecked == 0
          ? "(" + confirmed + ")"
          : "(key length read once at load and checked for " + lengthsChecked + " of " + keys
              + " key(s); for the others " + confirmed + ")";
    }

    /**
     * RF08: store mode checks the length of a key the store releases, as copy mode does. A key
     * whose format is {@code RAW} and whose {@link SecretKey#getEncoded()} answers with its value
     * — a software key store (PKCS12, JCEKS, BCFKS, BKS), an extractable PKCS#11 key — is read
     * once here, refused when it is shorter than {@link PepperReference#MIN_KEY_BYTES} bytes, and
     * the copy is zeroed. A key that does not release its value (a sensitive or non-extractable
     * token key: {@code null}, another format, or a provider that refuses with a runtime
     * exception) is not read; for it the operator's {@link #confirmKeyLength(int)} stands.
     *
     * <p>{@code probe} must be a key object fetched for this check alone, never the handle the
     * service keeps: {@code SunPKCS11} caches an extractable key's value in the key object whose
     * {@code getEncoded()} was called and never clears it. The caller drops {@code probe}; that
     * cache cannot be zeroed and becomes garbage with it.</p>
     *
     * @param probe a key object of the entry, fetched for the check and dropped afterwards
     * @return {@code true} when the length was read and checked
     * @throws IllegalStateException when the released key is too short
     */
    private static boolean checkReleasedKeyLength(SecretKey probe, String alias, String source) {
      byte[] encoded;
      try {
        encoded = RAW_FORMAT.equalsIgnoreCase(probe.getFormat()) ? probe.getEncoded() : null;
      } catch (RuntimeException notReleased) {
        // a token provider may refuse instead of answering null; the trial HMAC that follows
        // decides whether the key can be used at all
        return false;
      }
      if (encoded == null) {
        return false;
      }
      int length = encoded.length;
      Arrays.fill(encoded, (byte) 0);
      if (length < PepperReference.MIN_KEY_BYTES) {
        throw tooShort(alias, source, length);
      }
      return true;
    }

    private static IllegalStateException tooShort(String alias, String source, int length) {
      return new IllegalStateException(CODE + ": the key '" + alias + "' in " + source
          + " has " + length + " bytes; a pepper key needs at least "
          + PepperReference.MIN_KEY_BYTES);
    }

    /**
     * Whether {@code provider} is the JDK's own {@code SunPKCS11}: its class, defined by the
     * JDK module {@code jdk.crypto.cryptoki}. A provider that only borrows the name does not
     * qualify. The caller has ruled out a key store without a provider, which never qualifies
     * (PIT85.1: a second null check here could not be observed).
     *
     * @param provider the key store's own provider, not {@code null}
     */
    private static boolean isSunPkcs11(Provider provider) {
      Class<?> type = provider.getClass();
      return SUN_PKCS11_CLASS.equals(type.getName())
          && SUN_PKCS11_MODULE.equals(type.getModule().getName());
    }

    /**
     * A {@code Mac} of {@code provider}, or of the JCA's provider selection when {@code null}
     * (only for the trial HMAC at load; the provider it settles on is then pinned).
     */
    private static Mac newMac(Provider provider) throws NoSuchAlgorithmException {
      return provider != null ? Mac.getInstance(HMAC_ALG, provider) : Mac.getInstance(HMAC_ALG);
    }

    /**
     * The key store's own provider when it offers HMAC-SHA-256 (a PKCS#11 token through
     * {@code SunPKCS11}); {@code null}, meaning the JCA's provider selection, otherwise.
     */
    private static Provider macProvider(KeyStore store) {
      Provider provider = store.getProvider();
      if (provider == null) {
        return null;
      }
      try {
        Mac.getInstance(HMAC_ALG, provider);
        return provider;
      } catch (NoSuchAlgorithmException | RuntimeException notOffered) {
        return null;
      }
    }

    /** Clears the copy of the password that {@link KeyStore.PasswordProtection} keeps. */
    private static void destroy(KeyStore.PasswordProtection protection) {
      if (protection == null) {
        return;
      }
      try {
        protection.destroy();
      } catch (DestroyFailedException ignored) {
        // the JDK implementation does not fail; nothing else is left to clear
      }
    }

    private KeyStore openPkcs12() {
      byte[] content = PepperSourceFiles.readTrusted(file, MAX_KEYSTORE_FILE_BYTES, CODE);
      try {
        KeyStore store = KeyStore.getInstance(PKCS12);
        store.load(new ByteArrayInputStream(content), password);
        return store;
      } catch (IOException | GeneralSecurityException unreadable) {
        // the JDK's messages name the failed check ("integrity check failed"), not key data
        throw new IllegalStateException(CODE + ": " + file + " cannot be opened as a PKCS12"
            + " key store with the given password (" + unreadable.getMessage() + ")",
            unreadable);
      } finally {
        Arrays.fill(content, (byte) 0);
      }
    }

    // JS-SEC-101 (CWE-178): KeyStore's own lookups ignore case; only an alias the store lists
    // with exactly this spelling counts.
    private static Set<String> listedAliases(KeyStore store, String source) {
      try {
        Set<String> listed = new LinkedHashSet<>();
        Enumeration<String> aliases = store.aliases();
        while (aliases.hasMoreElements()) {
          listed.add(aliases.nextElement());
        }
        return listed;
      } catch (KeyStoreException notLoaded) {
        throw new IllegalStateException(CODE + ": the aliases of " + source
            + " cannot be listed; is the key store loaded?", notLoaded);
      }
    }

    /** @return a copy of the key material under {@code alias}; the caller zeroes it */
    private static byte[] secretKey(KeyStore store, KeyStore.ProtectionParameter protection,
                                    String alias, Set<String> listed, String source) {
      SecretKey secretKey = secretKeyEntry(store, protection, alias, listed, source);
      byte[] encoded = RAW_FORMAT.equalsIgnoreCase(secretKey.getFormat())
          ? secretKey.getEncoded()
          : null;
      if (encoded == null) {
        throw new IllegalStateException(CODE + ": the key '" + alias + "' in " + source
            + " is not extractable; in copy mode (copyKeys()) jCustos applies the pepper with"
            + " HMAC-SHA-256 in the JVM and needs the key material - use store mode"
            + " (computeInStore(), the default of fromKeyStore) to let the store compute the"
            + " HMAC");
      }
      if (encoded.length < PepperReference.MIN_KEY_BYTES) {
        int length = encoded.length;
        Arrays.fill(encoded, (byte) 0);
        throw tooShort(alias, source, length);
      }
      return encoded;
    }

    /** @return the secret-key entry under {@code alias}, after the alias and kind checks */
    private static SecretKey secretKeyEntry(KeyStore store, KeyStore.ProtectionParameter protection,
                                            String alias, Set<String> listed, String source) {
      if (!listed.contains(alias)) {
        throw new IllegalStateException(CODE + ": alias '" + alias + "' is not in " + source
            + " with exactly this spelling (PKCS12 stores aliases in lower case)");
      }
      KeyStore.Entry entry;
      try {
        if (!store.entryInstanceOf(alias, KeyStore.SecretKeyEntry.class)) {
          throw new IllegalStateException(CODE + ": alias '" + alias + "' in " + source
              + " is not a secret-key entry");
        }
        entry = store.getEntry(alias, protection);
      } catch (GeneralSecurityException unrecoverable) {
        throw new IllegalStateException(CODE + ": the entry '" + alias + "' in " + source
            + " cannot be read (" + unrecoverable.getClass().getSimpleName()
            + "); check the entry password", unrecoverable);
      }
      if (!(entry instanceof KeyStore.SecretKeyEntry secretEntry)) {
        throw new IllegalStateException(CODE + ": alias '" + alias + "' in " + source
            + " is not a secret-key entry");
      }
      SecretKey secretKey = secretEntry.getSecretKey();
      if (secretKey == null) {
        throw new IllegalStateException(CODE + ": alias '" + alias + "' in " + source
            + " is not a secret-key entry");
      }
      return secretKey;
    }
  }
}
