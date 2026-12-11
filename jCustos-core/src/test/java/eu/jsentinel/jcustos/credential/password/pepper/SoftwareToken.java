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
 */
final class SoftwareToken {

  /** The only package whose classes may read a key: the JDK's HMAC engine. */
  private static final String ENGINE_PACKAGE = "com.sun.crypto.provider.";
  private static final StackWalker WALKER =
      StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

  private final Map<String, TokenKey> keys = new LinkedHashMap<>();
  private final AtomicBoolean plugged = new AtomicBoolean(true);
  private final List<String> foreignReads = new CopyOnWriteArrayList<>();
  private final AtomicBoolean engineRead = new AtomicBoolean();

  /** Imports {@code material} as a non-extractable key under {@code alias}. */
  SoftwareToken importKey(String alias, byte[] material) {
    keys.put(alias, new TokenKey(material.clone()));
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

  /** An opaque key handle. */
  private final class TokenKey implements SecretKey {

    private final byte[] material;

    private TokenKey(byte[] material) {
      this.material = material;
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
      if (!caller.getName().startsWith(ENGINE_PACKAGE)) {
        foreignReads.add(caller.getName());
        return null;
      }
      if (!plugged.get()) {
        throw new ProviderException("token removed");
      }
      engineRead.set(true);
      return material.clone();
    }
  }

  private final class Spi extends KeyStoreSpi {

    @Override public Key engineGetKey(String alias, char[] password) {
      return keys.get(alias);
    }

    @Override public KeyStore.Entry engineGetEntry(String alias, KeyStore.ProtectionParameter p) {
      TokenKey key = keys.get(alias);
      return key == null ? null : new KeyStore.SecretKeyEntry(key);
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
