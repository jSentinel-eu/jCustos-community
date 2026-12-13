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

import javax.crypto.SecretKey;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.Key;
import java.security.KeyStore;
import java.security.KeyStoreSpi;
import java.security.Provider;
import java.security.ProviderException;
import java.security.cert.Certificate;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A software token for the store-mode tests (F26): a working, in-memory {@link KeyStore} whose
 * secret keys are opaque handles. A handle releases its material only to the JDK's own HMAC
 * engine ({@code com.sun.crypto.provider}), the way a PKCS#11 token lets only its firmware read
 * a key marked {@code CKA_EXTRACTABLE=false}; every other caller of {@code getEncoded()} gets
 * {@code null} and is recorded. The token can be pulled and plugged in again: while it is out,
 * the engine cannot read any key either, as with a removed or unreachable HSM.
 *
 * <p>The engine-only release is needed because the Oracle JDK accepts no unsigned JCE provider
 * for {@code Mac}, so the HMAC itself must come from {@code SunJCE}; the token's store has no
 * {@code Mac} service, and {@link KeyStorePepperService} falls back to the JCA's provider
 * selection, as documented. Since RF05 the service reports that fallback truthfully: the load
 * logs {@code pepper/keystore-hmac-in-jvm} at WARN and {@code computesInStore()} answers
 * {@code false}, because {@code SunJCE} reads the key value for every tag.</p>
 *
 * <p>Like the JDK's {@code P11KeyStore}, the token hands out a new key object for every lookup,
 * each with its own serial number, and records per key object who asked it for its encoding.
 * That matters for RF08: {@code SunPKCS11} caches an extractable key's value in the key object
 * that was asked for it, so the handle a service keeps must never be the one that was measured.
 * {@link #importExtractableKey(String, byte[])} models such an extractable key
 * ({@code CKA_EXTRACTABLE=true}, {@code CKA_SENSITIVE=false}), which releases its value to every
 * caller.</p>
 *
 * <p>For PIT85.1 the token also records what jCustos is expected to clean up after a load: every
 * copy of a key value it released to a caller other than the HMAC engine
 * ({@link #releasedCopies()}, which the caller must zero), and every protection parameter an
 * entry was read with ({@link #protections()}, which the caller must destroy).
 * {@link #importRefusingKey(String, byte[])} models a vendor provider that refuses
 * {@code getEncoded()} with an exception instead of answering {@code null}.</p>
 */
final class SoftwareToken {

  /** The only package whose classes may read a key: the JDK's HMAC engine. */
  private static final String ENGINE_PACKAGE = "com.sun.crypto.provider.";
  private static final StackWalker WALKER =
      StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

  private final Map<String, StoredKey> keys = new LinkedHashMap<>();
  private final AtomicBoolean plugged = new AtomicBoolean(true);
  private final List<String> foreignReads = new CopyOnWriteArrayList<>();
  private final List<Integer> foreignReadHandles = new CopyOnWriteArrayList<>();
  private final List<Integer> engineReadHandles = new CopyOnWriteArrayList<>();
  private final List<byte[]> releasedCopies = new CopyOnWriteArrayList<>();
  private final List<KeyStore.ProtectionParameter> protections = new CopyOnWriteArrayList<>();
  private final AtomicBoolean engineRead = new AtomicBoolean();
  private final AtomicInteger handleSerial = new AtomicInteger();

  /** Imports {@code material} as a non-extractable key under {@code alias}. */
  SoftwareToken importKey(String alias, byte[] material) {
    keys.put(alias, new StoredKey(material.clone(), Release.NULL));
    return this;
  }

  /**
   * Imports {@code material} as an extractable, non-sensitive key under {@code alias}: its key
   * objects release the value to every caller, and every such read is still recorded.
   */
  SoftwareToken importExtractableKey(String alias, byte[] material) {
    keys.put(alias, new StoredKey(material.clone(), Release.VALUE));
    return this;
  }

  /**
   * Imports {@code material} as a non-extractable key under {@code alias} whose key objects
   * refuse {@code getEncoded()} with a {@link ProviderException} outside the HMAC engine, as some
   * vendor providers do, instead of answering {@code null}.
   */
  SoftwareToken importRefusingKey(String alias, byte[] material) {
    keys.put(alias, new StoredKey(material.clone(), Release.EXCEPTION));
    return this;
  }

  /** @return the token as a loaded key store */
  KeyStore keyStore() throws Exception {
    KeyStore store = new KeyStore(new Spi(), new Provider("SoftwareToken", "1.0",
        "F26 test token; offers no Mac service") { }, "SOFTWARE-TOKEN") { };
    store.load(null, null);
    return store;
  }

  /**
   * The token as a loaded key store of {@code type} that names {@code provider} as its own, for
   * the tests of what counts as computing in the store (RF05-2): with the JDK's {@code SunJCE}
   * the store's own provider computes the HMAC, in the JVM.
   */
  KeyStore keyStore(Provider provider, String type) throws Exception {
    KeyStore store = new KeyStore(new Spi(), provider, type) { };
    store.load(null, null);
    return store;
  }

  void pull() {
    plugged.set(false);
  }

  void plugIn() {
    plugged.set(true);
  }

  /** @return the classes other than the HMAC engine that asked a key for its encoding */
  List<String> foreignReads() {
    return List.copyOf(foreignReads);
  }

  /** @return whether the HMAC engine read a key at least once (the test really ran an HMAC) */
  boolean engineRead() {
    return engineRead.get();
  }

  /**
   * @return the serial numbers of the key objects that a caller other than the HMAC engine asked
   *     for their encoding, in the order of the calls
   */
  List<Integer> foreignReadHandles() {
    return List.copyOf(foreignReadHandles);
  }

  /** @return the serial numbers of the key objects the HMAC engine read, in the order of reads */
  List<Integer> engineReadHandles() {
    return List.copyOf(engineReadHandles);
  }

  /**
   * @return the very arrays the token handed to callers other than the HMAC engine, in the order
   *     of the calls; each is a copy that belongs to the caller, so a caller that zeroes its copy
   *     leaves zeros here
   */
  List<byte[]> releasedCopies() {
    return List.copyOf(releasedCopies);
  }

  /** @return the protection parameters the entries were read with, {@code null} ones included */
  List<KeyStore.ProtectionParameter> protections() {
    return java.util.Collections.unmodifiableList(new java.util.ArrayList<>(protections));
  }

  /** How a key object answers {@code getEncoded()} to a caller other than the HMAC engine. */
  private enum Release {
    /** With {@code null}, as a sensitive or non-extractable PKCS#11 key of {@code SunPKCS11}. */
    NULL,
    /** With a copy of its value, as an extractable, non-sensitive PKCS#11 key. */
    VALUE,
    /** With a {@link ProviderException}, as a vendor provider that refuses the export. */
    EXCEPTION
  }

  /** A key on the token: its value and how it answers a caller other than the HMAC engine. */
  private record StoredKey(byte[] material, Release release) { }

  /** A key object for one lookup of a stored key, as {@code P11KeyStore} hands them out. */
  private final class TokenKey implements SecretKey {

    private final StoredKey stored;
    private final int serial;

    private TokenKey(StoredKey stored) {
      this.stored = stored;
      this.serial = handleSerial.incrementAndGet();
    }

    @Override public String getAlgorithm() {
      return "HmacSHA256";
    }

    /**
     * "RAW", which the JCA's provider selection requires; whether the bytes come out is decided
     * by {@link #getEncoded()}.
     */
    @Override public String getFormat() {
      return "RAW";
    }

    @Override public byte[] getEncoded() {
      Class<?> caller = WALKER.getCallerClass();
      boolean engine = caller.getName().startsWith(ENGINE_PACKAGE);
      if (!engine) {
        foreignReads.add(caller.getName());
        foreignReadHandles.add(serial);
        if (stored.release() == Release.NULL) {
          return null;
        }
        if (stored.release() == Release.EXCEPTION) {
          throw new ProviderException("the key is not extractable");
        }
      }
      if (!plugged.get()) {
        throw new ProviderException("token removed");
      }
      byte[] copy = stored.material().clone();
      if (engine) {
        engineRead.set(true);
        engineReadHandles.add(serial);
      } else {
        releasedCopies.add(copy);
      }
      return copy;
    }
  }

  private final class Spi extends KeyStoreSpi {

    @Override public Key engineGetKey(String alias, char[] password) {
      StoredKey stored = keys.get(alias);
      return stored == null ? null : new TokenKey(stored);
    }

    @Override public KeyStore.Entry engineGetEntry(String alias, KeyStore.ProtectionParameter p) {
      // CopyOnWriteArrayList accepts null; a store opened without an entry password passes it
      protections.add(p);
      StoredKey stored = keys.get(alias);
      return stored == null ? null : new KeyStore.SecretKeyEntry(new TokenKey(stored));
    }

    @Override public boolean engineEntryInstanceOf(String alias,
                                                   Class<? extends KeyStore.Entry> type) {
      return keys.containsKey(alias) && type == KeyStore.SecretKeyEntry.class;
    }

    @Override public Certificate[] engineGetCertificateChain(String alias) {
      return null;
    }

    @Override public Certificate engineGetCertificate(String alias) {
      return null;
    }

    @Override public Date engineGetCreationDate(String alias) {
      return null;
    }

    @Override public void engineSetKeyEntry(String alias, Key key, char[] password,
                                            Certificate[] chain) {
      throw new UnsupportedOperationException("import through SoftwareToken.importKey");
    }

    @Override public void engineSetKeyEntry(String alias, byte[] key, Certificate[] chain) {
      throw new UnsupportedOperationException("import through SoftwareToken.importKey");
    }

    @Override public void engineSetCertificateEntry(String alias, Certificate cert) {
      throw new UnsupportedOperationException();
    }

    @Override public void engineDeleteEntry(String alias) {
      keys.remove(alias);
    }

    @Override public java.util.Enumeration<String> engineAliases() {
      return Collections.enumeration(List.copyOf(keys.keySet()));
    }

    @Override public boolean engineContainsAlias(String alias) {
      return keys.containsKey(alias);
    }

    @Override public int engineSize() {
      return keys.size();
    }

    @Override public boolean engineIsKeyEntry(String alias) {
      return keys.containsKey(alias);
    }

    @Override public boolean engineIsCertificateEntry(String alias) {
      return false;
    }

    @Override public String engineGetCertificateAlias(Certificate cert) {
      return null;
    }

    @Override public void engineStore(OutputStream stream, char[] password) {
      throw new UnsupportedOperationException();
    }

    @Override public void engineLoad(InputStream stream, char[] password) {
      // the keys are imported through importKey
    }
  }
}
