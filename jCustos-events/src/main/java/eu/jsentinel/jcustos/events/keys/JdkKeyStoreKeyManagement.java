package eu.jsentinel.jcustos.events.keys;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.password.pepper.KeyStorePepperService;
import eu.jsentinel.jcustos.credential.password.pepper.SecretKeyFiles;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.KeyId;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithm;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;

/**
 * JDK {@code KeyStore}-backed key management (Konzept §599). The simple
 * reference implementation: private keys load from a PKCS12 store, public keys
 * come from the stored certificates, {@code keyId} maps to a store alias, and a
 * designated current alias is used for signing. Rotation is achieved by
 * pointing a new instance at a new current alias — no API break.
 *
 * <p>Key-to-producer binding (JS-SEC-101): a key store usually holds the keys
 * of several producers, so a key must not vouch for a producer other than its
 * own. Without further configuration the alias <em>is</em> the binding — the
 * key under alias {@code rest-primary} signs for the producer id
 * {@code rest-primary} and for no other (exact, case-sensitive comparison).
 * Where alias and producer id differ, for instance after a rotation to
 * {@code rest-primary-2027}, state the binding with
 * {@link #withProducerBinding(KeyId, Set)}; an explicit binding replaces the
 * alias convention for that key.
 *
 * <p>Key ids are matched exactly, too (JS-SEC-101). A JDK key store looks
 * aliases up case-insensitively — PKCS12 stores them in lower case and finds
 * {@code VAADIN-CLIENT} under {@code vaadin-client} — so a key id that
 * differed from the alias in case alone resolved the key, escaped an explicit
 * binding stated for the alias and was compared with the producer id it
 * spelled. A key id is therefore accepted only if it equals, character for
 * character, an alias {@link KeyStore#aliases()} lists; any other spelling is
 * an unknown key, may not vouch for a producer and cannot sign. Key stores
 * keep their aliases in lower case, so key ids and current alias should be
 * lower case as well. A producer binding for a key id that is not listed in
 * exactly this spelling is refused when it is stated (SL170, since 00.87.00):
 * it would never be read, and the alias convention would go on applying to
 * the key the binding was meant for.
 *
 * <p>Revocation and reload (SL161, CWE-299, since 00.87.00): a key whose
 * private key is known or suspected to be compromised is taken out of trust
 * in the running process with {@link #revoke(KeyId)} — at once, without a new
 * key-store file and without a restart. A revoked key reports
 * {@link KeyStatus#REVOKED}, so a consumer rejects its envelopes as
 * {@code KeyRevoked}; it vouches for no producer, and it no longer signs. Up to
 * 00.86.00 this class never reported {@code REVOKED}: a leaked key verified
 * until every consumer had a new PKCS12 file and had been restarted.
 * Afterwards the key store file is replaced and loaded with
 * {@link #reload(Path, char[])}, which swaps the whole store atomically. The
 * revocations and the store are shared by every instance derived from one
 * another ({@link #withProducerBinding}, {@link #withRevokedKeys}), so a
 * revocation reaches a consume pipeline that was built with a derived
 * instance. Revocation is permanent for the life of the instances; it is not
 * lifted by a reload. Do not remove entries from a {@code KeyStore} passed to
 * the constructor while it is in use ({@code KeyStore.deleteEntry}): the JDK
 * store is not made for changes during concurrent reads.
 *
 * <p>Non-goals (Konzept §609): full secret management, HSM, Cloud-KMS. Those
 * can follow later behind the same SPI.
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
public final class JdkKeyStoreKeyManagement
    implements JCustosEventSigningKeyProvider, JCustosEventVerificationKeyResolver {

  private static final String PKCS12 = "PKCS12";

  /**
   * Largest key-store file that is read: {@value} bytes (SC106), the limit of
   * the pepper key store ({@link KeyStorePepperService#MAX_KEYSTORE_FILE_BYTES}).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MAX_KEYSTORE_FILE_BYTES =
      KeyStorePepperService.MAX_KEYSTORE_FILE_BYTES;

  /**
   * Code that starts the message of a {@link KeyAccessException} for a
   * key-store file that is refused under the file rules (SC106): a symbolic
   * link, a file with more than one name, one that is not owned by the process
   * user or is accessible to group or others, one larger than
   * {@link #MAX_KEYSTORE_FILE_BYTES}, one replaced while it was checked.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String CODE_REJECTED = "events/keystore-rejected";

  /**
   * Code that starts the message of a {@link KeyAccessException} for a PKCS12
   * file without an integrity MAC (SC106).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String CODE_NO_INTEGRITY = "events/keystore-no-integrity";

  // SL161: shared by every instance derived from one another, so a reload and a
  // revocation reach all of them. Every method reads the store reference once.
  private final AtomicReference<KeyStore> keyStore;
  private final Set<KeyId> revoked;
  private final char[] keyPassword;
  private final KeyId currentAlias;
  private final SignatureAlgorithm algorithm;
  private final Map<KeyId, Set<EventProducerId>> producerBindings;

  /**
   * Wraps a key store the caller loaded itself. The file rules and the
   * integrity-MAC check of {@link #loadPkcs12} (SC106) do not apply here: whoever
   * loads the {@code KeyStore} carries the trust in its file and its integrity —
   * load it with a non-null password, which is what makes the JDK check the MAC.
   *
   * @param keyStore an already-loaded key store; do not change it while the
   *     instance is in use, replace it with {@link #reload(Path, char[])}
   * @param keyPassword the password protecting private-key entries
   * @param currentAlias the alias used as the current signing key
   * @param algorithm the signature algorithm bound to the keys
   */
  public JdkKeyStoreKeyManagement(KeyStore keyStore, char[] keyPassword,
      KeyId currentAlias, SignatureAlgorithm algorithm) {
    this.keyStore = new AtomicReference<>(Objects.requireNonNull(keyStore, "keyStore"));
    this.revoked = ConcurrentHashMap.newKeySet();
    this.keyPassword = Objects.requireNonNull(keyPassword, "keyPassword").clone();
    this.currentAlias = Objects.requireNonNull(currentAlias, "currentAlias");
    this.algorithm = Objects.requireNonNull(algorithm, "algorithm");
    this.producerBindings = Map.of();
  }

  private JdkKeyStoreKeyManagement(JdkKeyStoreKeyManagement source,
      Map<KeyId, Set<EventProducerId>> producerBindings) {
    this.keyStore = source.keyStore;
    this.revoked = source.revoked;
    this.keyPassword = source.keyPassword;
    this.currentAlias = source.currentAlias;
    this.algorithm = source.algorithm;
    this.producerBindings = Map.copyOf(producerBindings);
  }

  /**
   * Returns a copy of this key management in which {@code keyId} vouches for
   * exactly the given producers instead of the producer named like its alias
   * (JS-SEC-101). Bindings of other keys are kept; calling it again for the
   * same key replaces that key's binding. The copy shares the key store and
   * the revocations with this instance (SL161).
   *
   * <p>The key id must be an alias the key store lists in exactly this
   * spelling at the time of the call (SL170, since 00.87.00). A key that
   * arrives with a {@linkplain #reload(Path, char[]) reload} is bound after
   * the reload, on the reloaded instance. Up to 00.86.00 a binding under any
   * other spelling - {@code Vaadin-Client} for the alias {@code vaadin-client}
   * that PKCS12 stores - was accepted and never read, so an empty set meant to
   * retire a key left it vouching for the producer of its name.
   *
   * @param keyId the key (store alias) to bind, spelled exactly as
   *     {@link KeyStore#aliases()} lists it
   * @param producers the producer ids the key may sign for; an empty set
   *     binds the key to no producer
   * @return a new instance over the same key store with the added binding
   * @throws IllegalArgumentException if the key store lists no alias spelled
   *     exactly like {@code keyId} (since 00.87.00, SL170)
   * @throws KeyAccessException if the aliases of the key store cannot be read
   * @since 00.84.00
   */
  public JdkKeyStoreKeyManagement withProducerBinding(KeyId keyId,
      Set<EventProducerId> producers) {
    Objects.requireNonNull(keyId, "keyId");
    Objects.requireNonNull(producers, "producers");
    // SL170 (CWE-178): mayVerify reads a binding only under an exactly listed
    // alias, so a binding under any other spelling would be silently inert.
    try {
      if (exactAlias(keyStore.get(), keyId).isEmpty()) {
        throw new IllegalArgumentException("Key id " + keyId.value()
            + " is not an alias of the key store in exactly this spelling; a binding for it"
            + " would never apply. PKCS12 stores keep their aliases in lower case.");
      }
    } catch (KeyStoreException e) {
      throw new KeyAccessException("Cannot read the aliases of the key store", e);
    }
    Map<KeyId, Set<EventProducerId>> bindings = new HashMap<>(producerBindings);
    bindings.put(keyId, Set.copyOf(producers));
    return new JdkKeyStoreKeyManagement(this, bindings);
  }

  /**
   * Revokes the given keys and returns a copy of this key management — meant
   * for the set-up, where the revoked key ids come from the configuration,
   * for example {@code loadPkcs12(...).withRevokedKeys(revokedFromConfig)}.
   * The revocations are shared: they hold for this instance, the returned
   * copy and every instance derived from either (SL161).
   *
   * @param keyIds the keys to revoke; an empty set revokes nothing
   * @return a new instance over the same key store and revocations
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public JdkKeyStoreKeyManagement withRevokedKeys(Set<KeyId> keyIds) {
    Objects.requireNonNull(keyIds, "keyIds");
    for (KeyId keyId : keyIds) {
      revoke(keyId);
    }
    return new JdkKeyStoreKeyManagement(this, producerBindings);
  }

  /**
   * Revokes a key at once (SL161): from now on {@link #keyStatus(KeyId)}
   * reports {@link KeyStatus#REVOKED}, so a consumer rejects the key's
   * envelopes as {@code KeyRevoked}; {@link #mayVerify} answers {@code false}
   * for it; and if it is the current alias, {@link #currentSigningKey()}
   * refuses to sign with it. The revocation holds for every instance derived
   * from the same origin and survives a {@link #reload(Path, char[])}.
   *
   * <p>This is the first step for a key whose private key is known or
   * suspected to be compromised; replace the key-store file and
   * {@linkplain #reload(Path, char[]) reload} it afterwards. A key id that is
   * not in the store may be revoked as well, so that a later reload cannot
   * bring it back.
   *
   * @param keyId the key (store alias) to revoke, spelled exactly as the
   *     envelopes name it
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public void revoke(KeyId keyId) {
    revoked.add(Objects.requireNonNull(keyId, "keyId"));
  }

  /**
   * Replaces the key store with the PKCS12 file at {@code path} (SL161). The
   * new store is loaded completely before it is swapped in with a single
   * atomic store, so a concurrent verification sees either the old or the new
   * store, never a half-loaded one. A key missing from the new store is
   * {@link KeyStatus#UNKNOWN} from then on. Revocations stay in force. If the
   * file cannot be loaded, the old store stays in use and the call throws.
   * The private-key password and the current alias are kept.
   *
   * <p>The reload reaches every instance derived from the same origin. A
   * consume pipeline asks the resolver several times per envelope; an
   * envelope of a removed key whose verification runs across the swap is
   * rejected as {@code UnknownKey} or {@code KeyNotAuthorizedForProducer},
   * and every verification that starts after the swap rejects it.
   *
   * @param path the new {@code .p12} file, under the rules of
   *     {@link #loadPkcs12} (SC106)
   * @param storePassword the store password of the new file; not empty
   * @throws KeyAccessException if the file is refused, cannot be read or is
   *     not a PKCS12 store with an integrity MAC for the password
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public void reload(Path path, char[] storePassword) {
    Objects.requireNonNull(path, "path");
    Objects.requireNonNull(storePassword, "storePassword");
    keyStore.set(readPkcs12(path, storePassword));
  }

  /**
   * Loads a PKCS12 key store from a path. The store password may, in
   * production, be sourced from {@code app.eventbus.keystore.password}.
   *
   * <p>The file is trusted only under the rules of the pepper key store (SC106,
   * since 00.87.00): it must not be a symbolic link, must be a regular file with
   * a single name, on POSIX must belong to the user the process runs as and
   * grant nothing to group or others ({@code chmod 600}), must not grow or be
   * replaced while it is read, and must not exceed
   * {@link #MAX_KEYSTORE_FILE_BYTES}; a refusal starts with
   * {@value #CODE_REJECTED}. The store must carry an integrity MAC — the
   * {@code keytool} default; a PKCS12 written without one loads under any
   * password, so whoever could replace the file would supply trusted
   * verification keys — refused with {@value #CODE_NO_INTEGRITY}. Up to 00.86.00
   * a group-writable file, a link, and a store without MAC were all loaded.
   *
   * @param path the {@code .p12} file
   * @param storePassword the store password; not empty — {@code KeyStore.load}
   *     skips the integrity check without one
   * @param keyPassword the private-key password
   * @param currentAlias the current signing alias
   * @param algorithm the signature algorithm
   * @return a configured key-management instance
   * @throws KeyAccessException if the file is refused, cannot be read or is
   *     not a PKCS12 store with an integrity MAC for the password; the message
   *     names the file and the rule, never its content
   * @throws IllegalArgumentException if {@code storePassword} is empty
   */
  public static JdkKeyStoreKeyManagement loadPkcs12(Path path, char[] storePassword,
      char[] keyPassword, KeyId currentAlias, SignatureAlgorithm algorithm) {
    return new JdkKeyStoreKeyManagement(readPkcs12(path, storePassword), keyPassword,
        currentAlias, algorithm);
  }

  // SC106 (CWE-732, CWE-345, CWE-59): the store holds the private signing key and the
  // certificates whose keys verify, so it is read under the rules of the pepper key store -
  // owner only, no link, the checked file is the read one, bounded - and it must carry the
  // integrity MAC: without it the JDK loads a planted store under any password.
  private static KeyStore readPkcs12(Path path, char[] storePassword) {
    Objects.requireNonNull(path, "path");
    Objects.requireNonNull(storePassword, "storePassword");
    if (storePassword.length == 0) {
      // KeyStore.load checks the MAC only with a password; an empty one guards nothing
      throw new IllegalArgumentException("storePassword must not be empty");
    }
    byte[] content;
    try {
      content = SecretKeyFiles.readTrustedFile(path, MAX_KEYSTORE_FILE_BYTES, CODE_REJECTED);
    } catch (IllegalStateException refused) {
      throw new KeyAccessException(refused.getMessage(), refused);
    }
    try {
      SecretKeyFiles.requirePkcs12MacData(content, CODE_NO_INTEGRITY);
      KeyStore store = KeyStore.getInstance(PKCS12);
      store.load(new ByteArrayInputStream(content), storePassword);
      return store;
    } catch (IllegalStateException noIntegrity) {
      throw new KeyAccessException(noIntegrity.getMessage() + " - " + path, noIntegrity);
    } catch (IOException | GeneralSecurityException e) {
      throw new KeyAccessException("Cannot load PKCS12 key store from " + path, e);
    } finally {
      Arrays.fill(content, (byte) 0);
    }
  }

  @Override
  public KeyId currentKeyId() {
    return currentAlias;
  }

  // JS-SEC-101: the alias exactly as the store lists it, or empty. KeyStore's
  // own lookups (getKey, getCertificate, containsAlias) ignore case.
  private static Optional<String> exactAlias(KeyStore store, KeyId keyId)
      throws KeyStoreException {
    String wanted = keyId.value();
    Enumeration<String> aliases = store.aliases();
    while (aliases.hasMoreElements()) {
      if (aliases.nextElement().equals(wanted)) {
        return Optional.of(wanted);
      }
    }
    return Optional.empty();
  }

  /**
   * {@inheritDoc}
   *
   * @throws KeyAccessException if the current alias is missing, is no
   *     private-key entry, or has been {@linkplain #revoke(KeyId) revoked}
   *     (since 00.87.00, SL161)
   */
  @Override
  public PrivateKey currentSigningKey() {
    if (revoked.contains(currentAlias)) {
      throw new KeyAccessException("Signing key " + currentAlias.value()
          + " is revoked and must not sign any more", null);
    }
    KeyStore store = keyStore.get();
    try {
      if (exactAlias(store, currentAlias).isEmpty()) {
        throw new KeyAccessException("Alias " + currentAlias.value()
            + " is not in the key store with exactly this spelling", null);
      }
      java.security.Key key = store.getKey(currentAlias.value(), keyPassword);
      if (!(key instanceof PrivateKey privateKey)) {
        throw new KeyAccessException(
            "Alias " + currentAlias.value() + " is not a private-key entry", null);
      }
      return privateKey;
    } catch (GeneralSecurityException e) {
      throw new KeyAccessException("Cannot read signing key " + currentAlias.value(), e);
    }
  }

  @Override
  public SignatureAlgorithm currentAlgorithm() {
    return algorithm;
  }

  @Override
  public Optional<PublicKey> resolveVerificationKey(KeyId keyId) {
    Objects.requireNonNull(keyId, "keyId");
    KeyStore store = keyStore.get();
    try {
      if (exactAlias(store, keyId).isEmpty()) {
        return Optional.empty();
      }
      Certificate certificate = store.getCertificate(keyId.value());
      return Optional.ofNullable(certificate).map(Certificate::getPublicKey);
    } catch (GeneralSecurityException e) {
      throw new KeyAccessException("Cannot read verification key " + keyId.value(), e);
    }
  }

  /**
   * {@inheritDoc}
   *
   * <p>A {@linkplain #revoke(KeyId) revoked} key vouches for no producer
   * (since 00.87.00, SL161).</p>
   */
  @Override
  public boolean mayVerify(KeyId keyId, EventProducerId producerId, TenantId tenantId) {
    Objects.requireNonNull(keyId, "keyId");
    Objects.requireNonNull(producerId, "producerId");
    Objects.requireNonNull(tenantId, "tenantId");
    if (revoked.contains(keyId)) {
      return false;
    }
    try {
      if (exactAlias(keyStore.get(), keyId).isEmpty()) {
        return false;
      }
    } catch (KeyStoreException e) {
      throw new KeyAccessException("Cannot read the aliases of the key store", e);
    }
    Set<EventProducerId> bound = producerBindings.get(keyId);
    if (bound != null) {
      return bound.contains(producerId);
    }
    // No explicit binding: the alias names the one producer the key signs for.
    return keyId.value().equals(producerId.value());
  }

  /**
   * {@inheritDoc}
   *
   * <p>{@link KeyStatus#REVOKED} for a {@linkplain #revoke(KeyId) revoked}
   * key, checked before anything else (since 00.87.00, SL161);
   * {@link KeyStatus#EXPIRED} outside the validity of the key's X.509
   * certificate; {@link KeyStatus#ACTIVE} for the current alias and
   * {@link KeyStatus#ACCEPTED_FOR_VERIFICATION} for every other alias of the
   * store.</p>
   */
  @Override
  public KeyStatus keyStatus(KeyId keyId) {
    Objects.requireNonNull(keyId, "keyId");
    if (revoked.contains(keyId)) {
      return KeyStatus.REVOKED;
    }
    KeyStore store = keyStore.get();
    try {
      if (exactAlias(store, keyId).isEmpty()) {
        return KeyStatus.UNKNOWN;
      }
      Certificate certificate = store.getCertificate(keyId.value());
      if (certificate instanceof X509Certificate x509) {
        try {
          x509.checkValidity();
        } catch (CertificateExpiredException | CertificateNotYetValidException e) {
          return KeyStatus.EXPIRED;
        }
      }
      return keyId.equals(currentAlias)
          ? KeyStatus.ACTIVE
          : KeyStatus.ACCEPTED_FOR_VERIFICATION;
    } catch (GeneralSecurityException e) {
      throw new KeyAccessException("Cannot read key status " + keyId.value(), e);
    }
  }
}
