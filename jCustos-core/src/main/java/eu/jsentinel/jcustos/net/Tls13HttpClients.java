/**
 * Copyright © 2017 Sven Ruppert (contact@sven-ruppert.com)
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
package eu.jsentinel.jcustos.net;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Objects;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

/**
 * {@link HttpClient}s that negotiate TLS 1.3 and nothing else - the transport the FIPS profile
 * requires for the token, PAR, discovery, JWKS and UserInfo endpoints and for mutual TLS
 * (SC176, CWE-757).
 *
 * <p>An {@link SSLContext} created with {@code SSLContext.getInstance("TLSv1.3")} still enables
 * TLS 1.2 in its default parameters: a client built from it offers both versions, and a peer -
 * or a TLS-terminating proxy on the path - that speaks only TLS 1.2 gets a TLS 1.2 connection.
 * Only {@link SSLParameters#setProtocols(String[])} on the client forbids that fallback. The
 * clients built here set it; a handshake with a peer that does not offer TLS 1.3 fails with
 * {@code SSLHandshakeException} ({@code protocol_version}).
 *
 * <p>Hand such a client to the endpoint clients that take one through their constructor
 * ({@code HttpTokenEndpointClient}, {@code HttpPushedAuthorizationRequestClient},
 * {@code HttpOidcDiscoveryClient}, {@code HttpUserInfoClient}, {@code HttpJwksClient},
 * {@code ClientCredentialsStrategy}, {@code TokenExchangeStrategy}); for mutual TLS use
 * {@code MutualTls.httpClient(...)}, which builds on this class. The DX bootstrap pins the JWKS
 * client itself when {@code .algorithmProfile(AlgorithmProfile.FIPS_140_3)} is chosen.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class Tls13HttpClients {

  /** The JSSE name of TLS 1.3, the only protocol the clients of this class enable. */
  public static final String TLS_1_3 = "TLSv1.3";

  /** The connect timeout of {@link #newClient()}, the same as the endpoint clients use. */
  public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(10);

  private Tls13HttpClients() {
  }

  /**
   * New {@link SSLParameters} whose only enabled protocol is {@value #TLS_1_3}; each call returns
   * a fresh instance, so a caller may add to it (cipher suites, SNI) without affecting others.
   *
   * @return the parameters, never {@code null}
   */
  public static SSLParameters tls13Parameters() {
    SSLParameters parameters = new SSLParameters();
    parameters.setProtocols(new String[] {TLS_1_3});
    return parameters;
  }

  /**
   * A client with the JVM's default {@link SSLContext} (default trust store, no client
   * certificate), TLS 1.3 only, and {@link #DEFAULT_CONNECT_TIMEOUT}.
   *
   * @return the client
   */
  public static HttpClient newClient() {
    return newClient(DEFAULT_CONNECT_TIMEOUT);
  }

  /**
   * A client with the JVM's default {@link SSLContext}, TLS 1.3 only.
   *
   * @param connectTimeout the connect timeout; non-null
   * @return the client
   */
  public static HttpClient newClient(Duration connectTimeout) {
    Objects.requireNonNull(connectTimeout, "connectTimeout");
    return HttpClient.newBuilder()
        .sslParameters(tls13Parameters())
        .connectTimeout(connectTimeout)
        .build();
  }

  /**
   * A client with {@code sslContext} (its trust store and, for mutual TLS, its client key),
   * TLS 1.3 only.
   *
   * @param sslContext     the context; non-null
   * @param connectTimeout the connect timeout; non-null
   * @return the client
   */
  public static HttpClient newClient(SSLContext sslContext, Duration connectTimeout) {
    Objects.requireNonNull(sslContext, "sslContext");
    Objects.requireNonNull(connectTimeout, "connectTimeout");
    return HttpClient.newBuilder()
        .sslContext(sslContext)
        .sslParameters(tls13Parameters())
        .connectTimeout(connectTimeout)
        .build();
  }
}
