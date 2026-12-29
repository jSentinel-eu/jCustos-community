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
package eu.jsentinel.jcustos.oauth2;

/*-
 * #%L
 * jCustos OAuth2 — RP flows (token endpoint, auth-code, refresh, device)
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
import eu.jsentinel.jcustos.net.EndpointSecurity;
import eu.jsentinel.jcustos.net.Tls13HttpClients;

import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedKeyManager;

/**
 * Builds a TLS-1.3 {@link SSLContext} that presents a client certificate for OAuth2
 * mutual-TLS client authentication (V00.79, RFC 8705), and remaps endpoints to their
 * {@code mtls_endpoint_aliases} (RFC 8705 §5) when the provider supplies them. The
 * resulting {@code SSLContext} is handed to {@code HttpClient.newBuilder().sslContext(…)}
 * and that client to {@code HttpTokenEndpointClient}.
 *
 * <p><strong>Protocol pinning:</strong> the context is created with {@code "TLSv1.3"} so
 * TLS 1.3 is preferred, but an {@code SSLContext} alone does not disable a 1.2 fallback: its
 * default parameters enable TLS 1.3 and TLS 1.2, and a peer that offers only TLS 1.2 gets a
 * TLS 1.2 connection. {@link #httpClient(MutualTlsClientConfig, KeyStore)} builds the client
 * with {@link #tls13Parameters()} and forbids the fallback; it is the way the FIPS profile
 * requires (since 00.87.00, SC176). Whoever builds the {@code HttpClient} from
 * {@link #sslContext(MutualTlsClientConfig, KeyStore)} pins
 * {@code SSLParameters.setProtocols("TLSv1.3")} ({@code .sslParameters(...)}) themselves. See
 * {@code mtls-setup.md}.
 *
 * <p><strong>Only the configured alias is presented (SL187, since 00.87.00):</strong> the
 * context offers the TLS layer the key entry under {@link MutualTlsClientConfig#alias()} and
 * nothing else, however many key entries the keystore holds. An exportable key is copied with
 * its certificate chain into an in-memory PKCS#12 store that holds this one entry; a key that
 * cannot leave its store (a PKCS#11 token) is served through a key manager pinned to the alias.
 * Where neither is possible the build fails with {@code oauth2/mtls-alias-ambiguous} instead of
 * letting JSSE pick an entry. Up to 00.86.00 the alias was only checked for existence and the
 * default key manager chose among all key entries the server's certificate request accepted, so
 * a different certificate than the configured one could be presented.
 *
 * @since 00.79.20
 */
@ExperimentalJCustosApi
public final class MutualTls {

  private MutualTls() {
  }

  /**
   * {@link SSLParameters} that enable TLS 1.3 only - pass them to
   * {@code HttpClient.newBuilder().sslParameters(...)} or to an {@code SSLSocket} built from
   * {@link #sslContext(MutualTlsClientConfig, KeyStore)} to forbid a TLS 1.2 fallback.
   *
   * @return new parameters whose only protocol is {@code TLSv1.3}
   * @since 00.87.00
   */
  public static SSLParameters tls13Parameters() {
    return Tls13HttpClients.tls13Parameters();
  }

  /**
   * An {@link HttpClient} that presents the client key from {@code config}, trusts
   * {@code trustStore} (or the JVM default when {@code null}) and negotiates TLS 1.3 only, with a
   * connect timeout of {@link Tls13HttpClients#DEFAULT_CONNECT_TIMEOUT}. A peer that does not offer
   * TLS 1.3 is refused with {@code SSLHandshakeException} ({@code protocol_version}). This is the
   * recommended way to build the client for {@code HttpTokenEndpointClient} and the other
   * endpoint clients in mutual TLS, and the one the FIPS profile requires (SC176).
   *
   * @param config     the client key; non-null
   * @param trustStore the trust anchors of the endpoints, or {@code null} for the JVM default
   * @return the client
   * @throws IllegalStateException as {@link #sslContext(MutualTlsClientConfig, KeyStore)}
   * @since 00.87.00
   */
  public static HttpClient httpClient(MutualTlsClientConfig config, KeyStore trustStore) {
    return Tls13HttpClients.newClient(sslContext(config, trustStore),
        Tls13HttpClients.DEFAULT_CONNECT_TIMEOUT);
  }

  /** {@link SSLContext} (TLS 1.3) presenting the client key, trusting the JVM default trust store. */
  public static SSLContext sslContext(MutualTlsClientConfig config) {
    return sslContext(config, null);
  }

  /**
   * {@link SSLContext} (TLS 1.3) presenting the client key from {@code config} and trusting
   * {@code trustStore} (or the JVM default when {@code null}). The context alone still allows
   * TLS 1.2: pin {@code enabledProtocols} to {@code TLSv1.3} on the socket / {@code HttpClient}
   * ({@link #tls13Parameters()}) to forbid a 1.2 downgrade, or use
   * {@link #httpClient(MutualTlsClientConfig, KeyStore)}, which does both.
   *
   * <p>Only the key entry under {@code config.alias()} is ever presented (SL187); the other
   * entries of the keystore are invisible to the handshake.</p>
   *
   * @throws IllegalStateException if the keystore holds no key entry under the alias
   *                               ({@code oauth2/mtls-keystore-empty}), or if the entry can be
   *                               neither copied nor pinned ({@code oauth2/mtls-alias-ambiguous})
   */
  public static SSLContext sslContext(MutualTlsClientConfig config, KeyStore trustStore) {
    Objects.requireNonNull(config, "config");
    requireKeyEntry(config);
    char[] password = config.password();
    try {
      KeyManager[] keyManagers = aliasOnlyKeyManagers(config, password);
      TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
      tmf.init(trustStore); // null → JVM default trust store
      SSLContext ctx = SSLContext.getInstance("TLSv1.3");
      ctx.init(keyManagers, tmf.getTrustManagers(), null);
      return ctx;
    } catch (IllegalStateException e) {
      throw e;
    } catch (Exception e) {
      throw new IllegalStateException("failed to build mTLS SSLContext", e);
    } finally {
      Arrays.fill(password, '\0');
    }
  }

  /**
   * SL187 (CWE-684): key managers that can present the entry under the configured alias only -
   * from a single-entry copy of the keystore where the key is exportable, else from a key manager
   * pinned to the alias.
   */
  private static KeyManager[] aliasOnlyKeyManagers(MutualTlsClientConfig config, char[] password)
      throws GeneralSecurityException, java.io.IOException {
    String alias = config.alias();
    KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    Optional<KeyStore> single = singleEntryCopy(config.keyStore(), alias, password);
    if (single.isPresent()) {
      kmf.init(single.get(), password);
      return kmf.getKeyManagers();
    }
    kmf.init(config.keyStore(), password);
    for (KeyManager km : kmf.getKeyManagers()) {
      if (km instanceof X509ExtendedKeyManager x509 && x509.getPrivateKey(alias) != null) {
        return new KeyManager[] {new AliasPinnedKeyManager(x509, alias)};
      }
    }
    throw new IllegalStateException("oauth2/mtls-alias-ambiguous: the key entry under alias '"
        + alias + "' can be neither copied nor pinned; refusing to let the TLS layer choose");
  }

  /**
   * Copies the entry under {@code alias} into an in-memory PKCS#12 store holding nothing else;
   * empty when the key does not leave its store (no encoded form, as on a PKCS#11 token).
   */
  private static Optional<KeyStore> singleEntryCopy(KeyStore source, String alias, char[] password)
      throws GeneralSecurityException, java.io.IOException {
    Key key = source.getKey(alias, password);
    Certificate[] chain = source.getCertificateChain(alias);
    if (!(key instanceof PrivateKey privateKey) || privateKey.getEncoded() == null
        || chain == null || chain.length == 0) {
      return Optional.empty();
    }
    KeyStore copy = KeyStore.getInstance("PKCS12");
    copy.load(null, null);
    try {
      copy.setKeyEntry(alias, privateKey, password, chain);
    } catch (KeyStoreException notExportable) {
      return Optional.empty();
    }
    return Optional.of(copy);
  }

  /**
   * SL187: a client key manager that knows exactly one alias. It never serves as a server key
   * manager.
   */
  private static final class AliasPinnedKeyManager extends X509ExtendedKeyManager {
    private final X509ExtendedKeyManager delegate;
    private final String alias;

    AliasPinnedKeyManager(X509ExtendedKeyManager delegate, String alias) {
      this.delegate = delegate;
      this.alias = alias;
    }

    private boolean offers(String keyType) {
      PrivateKey key = delegate.getPrivateKey(alias);
      return key != null && keyType != null && keyType.equals(key.getAlgorithm());
    }

    private String choose(String[] keyTypes) {
      if (keyTypes == null) {
        return null;
      }
      for (String keyType : keyTypes) {
        if (offers(keyType)) {
          return alias;
        }
      }
      return null;
    }

    @Override
    public String[] getClientAliases(String keyType, Principal[] issuers) {
      return offers(keyType) ? new String[] {alias} : null;
    }

    @Override
    public String chooseClientAlias(String[] keyTypes, Principal[] issuers, Socket socket) {
      return choose(keyTypes);
    }

    @Override
    public String chooseEngineClientAlias(String[] keyTypes, Principal[] issuers, SSLEngine engine) {
      return choose(keyTypes);
    }

    @Override
    public String[] getServerAliases(String keyType, Principal[] issuers) {
      return null;
    }

    @Override
    public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
      return null;
    }

    @Override
    public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine) {
      return null;
    }

    @Override
    public X509Certificate[] getCertificateChain(String requested) {
      return alias.equals(requested) ? delegate.getCertificateChain(alias) : null;
    }

    @Override
    public PrivateKey getPrivateKey(String requested) {
      return alias.equals(requested) ? delegate.getPrivateKey(alias) : null;
    }
  }

  private static void requireKeyEntry(MutualTlsClientConfig config) {
    try {
      if (!config.keyStore().isKeyEntry(config.alias())) {
        throw new IllegalStateException(
            "oauth2/mtls-keystore-empty: no client key entry under alias '" + config.alias() + "'");
      }
    } catch (KeyStoreException e) {
      throw new IllegalStateException("oauth2/mtls-keystore-empty: keystore is not initialised", e);
    }
  }

  /**
   * Returns the {@code mtls_endpoint_aliases} override for {@code endpointName} (e.g.
   * {@code "token_endpoint"}) when the provider published one, else {@code fallback}
   * (RFC 8705 §5). A mTLS client MUST use the aliased endpoint when present. The aliased
   * URI is https-enforced: a tampered discovery document cannot redirect the
   * client-certificate-bearing request to a plaintext / attacker endpoint.
   */
  public static URI endpointAlias(Map<String, URI> mtlsEndpointAliases, String endpointName, URI fallback) {
    Objects.requireNonNull(endpointName, "endpointName");
    Objects.requireNonNull(fallback, "fallback");
    URI alias = Optional.ofNullable(mtlsEndpointAliases).map(m -> m.get(endpointName)).orElse(null);
    if (alias == null) {
      return fallback;
    }
    return EndpointSecurity.requireHttps(alias, "oauth2/mtls-alias-not-https");
  }
}
