/**
 * Copyright © 2018 Sven Ruppert (contact@sven-ruppert.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.jwt.impl;

/*-
 * #%L
 * jCustos JWT — standardized JWT validation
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

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.ClaimExpectations;
import eu.jsentinel.jcustos.jwt.api.ClockSkewPolicy;
import eu.jsentinel.jcustos.jwt.api.JwksRefreshResult;
import eu.jsentinel.jcustos.jwt.api.JwtValidatorSpec;
import eu.jsentinel.jcustos.net.Tls13HttpClients;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC176 (CWE-757): the FIPS profile admits TLS 1.3 only for the JWKS endpoint, but the JDK
 * default client offers TLS 1.2 as well and gets a TLS 1.2 connection from a peer that speaks
 * nothing newer. Two real JDK {@link HttpsServer}s on loopback - one restricted to TLS 1.2, one
 * to TLS 1.3 - with a keytool-generated certificate; no mocks.
 */
@DisplayName("SC176 - the JWKS client of the FIPS profile negotiates TLS 1.3 only")
class JwksTls13PinningTest {

  private static final char[] PASSWORD = "changeit".toCharArray();
  private static final String TLS_1_2 = "TLSv1.2";
  private static final Duration TIMEOUT = Duration.ofSeconds(5);
  private static final ClaimExpectations EXPECTATIONS = new ClaimExpectations(
      Optional.of("https://idp.example/"), Set.of("api.example"),
      true, false, false, false, ClockSkewPolicy.DEFAULT);

  private static HttpsServer tls12Only;
  private static HttpsServer tls13Only;
  private static SSLContext clientTrust;
  private static String jwks;

  @BeforeAll
  static void start(@TempDir Path dir) throws Exception {
    Path serverStore = dir.resolve("server.p12");
    Path certificate = dir.resolve("server.crt");
    Path trustStore = dir.resolve("trust.p12");
    keytool("-genkeypair", "-alias", "server", "-keyalg", "EC", "-groupname", "secp256r1",
        "-dname", "CN=localhost", "-ext", "SAN=dns:localhost,ip:127.0.0.1", "-validity", "1",
        "-keystore", serverStore.toString(), "-storetype", "PKCS12", "-storepass", "changeit",
        "-keypass", "changeit", "-noprompt");
    keytool("-exportcert", "-alias", "server", "-keystore", serverStore.toString(),
        "-storepass", "changeit", "-file", certificate.toString());
    keytool("-importcert", "-alias", "server", "-keystore", trustStore.toString(),
        "-storetype", "PKCS12", "-storepass", "changeit", "-file", certificate.toString(),
        "-noprompt");

    RSAKey key = new RSAKeyGenerator(2048).keyID("k1").generate();
    jwks = new JWKSet(key.toPublicJWK()).toString();

    SSLContext serverContext = serverContext(load(serverStore));
    tls12Only = server(serverContext, TLS_1_2);
    tls13Only = server(serverContext, Tls13HttpClients.TLS_1_3);

    TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    tmf.init(load(trustStore));
    clientTrust = SSLContext.getInstance("TLSv1.3");
    clientTrust.init(null, tmf.getTrustManagers(), null);
  }

  @AfterAll
  static void stop() {
    tls12Only.stop(0);
    tls13Only.stop(0);
  }

  @Test
  @DisplayName("the factory pins the JWKS client to TLS 1.3 when the spec asks for it, and only then")
  void factoryPinsOnlyOnRequest() {
    JwtValidatorSpec fips = new JwtValidatorSpec(URI.create("https://idp.example/jwks"),
        AlgorithmProfile.FIPS_140_3.toAllowList(), EXPECTATIONS, true);
    JwtValidatorSpec plain = new JwtValidatorSpec(URI.create("https://idp.example/jwks"),
        AlgorithmProfile.STRICT_MODERN.toAllowList(), EXPECTATIONS);

    assertEquals(List.of(Tls13HttpClients.TLS_1_3), protocolsOf(fips));
    assertFalse(plain.tls13Only(), "the three-argument constructor keeps the JDK default");
    assertTrue(protocolsOf(plain).contains(TLS_1_2),
        "the JDK default client offers TLS 1.2 - the downgrade SC176 closes for FIPS");
  }

  @Test
  @DisplayName("a pinned client refuses a TLS 1.2-only JWKS endpoint and fetches from a TLS 1.3 one")
  void pinnedClientRefusesTls12() {
    HttpClient pinned = Tls13HttpClients.newClient(clientTrust, TIMEOUT);

    JwksRefreshResult refused = client(tls12Only, pinned).refreshOnce();
    JwksRefreshResult fetched = client(tls13Only, pinned).refreshOnce();

    assertFalse(refused.succeeded(), "the handshake with a TLS 1.2-only peer must fail");
    assertEquals(0, refused.keyCount());
    assertTrue(fetched.succeeded(), fetched.toString());
    assertEquals(1, fetched.keyCount());
  }

  @Test
  @DisplayName("contrast: a client with only a TLSv1.3 SSLContext fetches from the TLS 1.2-only endpoint")
  void contextAloneDowngrades() {
    HttpClient contextOnly = HttpClient.newBuilder().sslContext(clientTrust)
        .connectTimeout(TIMEOUT).build();

    JwksRefreshResult downgraded = client(tls12Only, contextOnly).refreshOnce();

    assertTrue(downgraded.succeeded(), "SSLContext.getInstance(\"TLSv1.3\") alone still allows TLS 1.2");
    assertEquals(1, downgraded.keyCount());
  }

  private static List<String> protocolsOf(JwtValidatorSpec spec) {
    NimbusJwtValidator validator = (NimbusJwtValidator) new NimbusJwtValidatorFactory().create(spec);
    HttpClient http = ((HttpJwksClient) validator.jwksClient()).httpClient();
    SSLParameters parameters = http.sslParameters();
    return List.of(parameters.getProtocols());
  }

  private static HttpJwksClient client(HttpsServer server, HttpClient http) {
    URI uri = URI.create("https://localhost:" + server.getAddress().getPort() + "/jwks");
    return new HttpJwksClient(uri, http, Instant::now);
  }

  private static HttpsServer server(SSLContext context, String protocol) throws Exception {
    HttpsServer server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.setHttpsConfigurator(new HttpsConfigurator(context) {
      @Override
      public void configure(HttpsParameters params) {
        SSLParameters parameters = context.getDefaultSSLParameters();
        parameters.setProtocols(new String[] {protocol});
        params.setSSLParameters(parameters);
      }
    });
    server.createContext("/jwks", exchange -> {
      byte[] body = jwks.getBytes(StandardCharsets.UTF_8);
      exchange.getResponseHeaders().set("Content-Type", MediaType.APPLICATION_JSON.mime());
      exchange.sendResponseHeaders(HttpStatus.OK.code(), body.length);
      try (var out = exchange.getResponseBody()) {
        out.write(body);
      }
      exchange.close();
    });
    server.start();
    return server;
  }

  private static SSLContext serverContext(KeyStore keys) throws Exception {
    KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    kmf.init(keys, PASSWORD);
    SSLContext context = SSLContext.getInstance("TLS");
    context.init(kmf.getKeyManagers(), null, null);
    return context;
  }

  private static KeyStore load(Path p12) throws Exception {
    KeyStore store = KeyStore.getInstance("PKCS12");
    try (InputStream in = Files.newInputStream(p12)) {
      store.load(in, PASSWORD);
    }
    return store;
  }

  private static void keytool(String... args) throws Exception {
    Path javaHome = Path.of(System.getProperty("java.home"));
    String[] command = new String[args.length + 1];
    command[0] = javaHome.resolve("bin").resolve("keytool").toString();
    System.arraycopy(args, 0, command, 1, args.length);
    Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
    String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    if (process.waitFor() != 0) {
      throw new IllegalStateException("keytool failed: " + output);
    }
  }
}
