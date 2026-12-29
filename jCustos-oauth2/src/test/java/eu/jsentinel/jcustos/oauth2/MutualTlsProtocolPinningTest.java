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

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.List;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SC176 (CWE-757): the FIPS profile said that {@code MutualTls.sslContext} "never negotiates
 * down". It does: the context's default parameters enable TLS 1.2 as well. Since 00.87.00
 * {@link MutualTls#httpClient(MutualTlsClientConfig, KeyStore)} pins TLS 1.3 on the client.
 * Two real JDK {@link HttpsServer}s on loopback that require a client certificate - one
 * restricted to TLS 1.2, one to TLS 1.3 - and keytool-generated keystores; no mocks.
 */
@DisplayName("SC176 - MutualTls.httpClient negotiates TLS 1.3 only")
class MutualTlsProtocolPinningTest {

  private static final char[] PASSWORD = "changeit".toCharArray();
  private static final String TLS_1_2 = "TLSv1.2";
  private static final String TLS_1_3 = "TLSv1.3";

  private static KeyStore clientKeys;
  private static KeyStore clientTrust;
  private static HttpsServer tls12Only;
  private static HttpsServer tls13Only;

  @BeforeAll
  static void start(@TempDir Path dir) throws Exception {
    Path server = dir.resolve("server.p12");
    Path client = dir.resolve("client.p12");
    Path serverCrt = dir.resolve("server.crt");
    Path clientCrt = dir.resolve("client.crt");
    Path clientTrustPath = dir.resolve("client-trust.p12");
    Path serverTrustPath = dir.resolve("server-trust.p12");
    keytool("-genkeypair", "-alias", "server", "-keyalg", "EC", "-groupname", "secp256r1",
        "-dname", "CN=localhost", "-ext", "SAN=dns:localhost,ip:127.0.0.1", "-validity", "1",
        "-keystore", server.toString(), "-storetype", "PKCS12", "-storepass", "changeit",
        "-keypass", "changeit", "-noprompt");
    keytool("-genkeypair", "-alias", "client", "-keyalg", "EC", "-groupname", "secp256r1",
        "-dname", "CN=test-client", "-validity", "1",
        "-keystore", client.toString(), "-storetype", "PKCS12", "-storepass", "changeit",
        "-keypass", "changeit", "-noprompt");
    keytool("-exportcert", "-alias", "server", "-keystore", server.toString(),
        "-storepass", "changeit", "-file", serverCrt.toString());
    keytool("-exportcert", "-alias", "client", "-keystore", client.toString(),
        "-storepass", "changeit", "-file", clientCrt.toString());
    keytool("-importcert", "-alias", "server", "-keystore", clientTrustPath.toString(),
        "-storetype", "PKCS12", "-storepass", "changeit", "-file", serverCrt.toString(), "-noprompt");
    keytool("-importcert", "-alias", "client", "-keystore", serverTrustPath.toString(),
        "-storetype", "PKCS12", "-storepass", "changeit", "-file", clientCrt.toString(), "-noprompt");
    clientKeys = load(client);
    clientTrust = load(clientTrustPath);

    SSLContext serverContext = serverContext(load(server), load(serverTrustPath));
    tls12Only = server(serverContext, TLS_1_2);
    tls13Only = server(serverContext, TLS_1_3);
  }

  @AfterAll
  static void stop() {
    tls12Only.stop(0);
    tls13Only.stop(0);
  }

  private static MutualTlsClientConfig config() {
    return new MutualTlsClientConfig(clientKeys, PASSWORD, "client");
  }

  @Test
  @DisplayName("tls13Parameters() enables TLSv1.3 only, in a fresh instance per call")
  void parametersAreTls13Only() {
    SSLParameters first = MutualTls.tls13Parameters();

    assertEquals(List.of(TLS_1_3), List.of(first.getProtocols()));
    assertNotSame(first, MutualTls.tls13Parameters());
  }

  @Test
  @DisplayName("httpClient(...) carries TLSv1.3 as its only protocol")
  void httpClientIsPinned() {
    HttpClient http = MutualTls.httpClient(config(), clientTrust);

    assertEquals(List.of(TLS_1_3), List.of(http.sslParameters().getProtocols()));
  }

  @Test
  @DisplayName("httpClient(...) is refused by a TLS 1.2-only token endpoint")
  void pinnedClientRefusesTls12() {
    HttpClient http = MutualTls.httpClient(config(), clientTrust);

    assertThrows(SSLHandshakeException.class, () -> post(http, tls12Only));
  }

  @Test
  @DisplayName("httpClient(...) completes the mutual-TLS exchange over TLS 1.3")
  void pinnedClientUsesTls13() throws Exception {
    HttpClient http = MutualTls.httpClient(config(), clientTrust);

    HttpResponse<String> response = post(http, tls13Only);

    assertEquals(HttpStatus.OK.code(), response.statusCode());
    assertEquals(TLS_1_3, response.sslSession().orElseThrow().getProtocol());
  }

  @Test
  @DisplayName("contrast: a client built from sslContext(...) alone negotiates TLS 1.2 with a 1.2-only peer")
  void contextAloneDowngrades() throws Exception {
    HttpClient http = HttpClient.newBuilder().sslContext(MutualTls.sslContext(config(), clientTrust)).build();

    HttpResponse<String> response = post(http, tls12Only);

    assertEquals(HttpStatus.OK.code(), response.statusCode());
    assertEquals(TLS_1_2, response.sslSession().orElseThrow().getProtocol(),
        "the documented FIPS posture needs the pinned client, not the context");
  }

  private static HttpResponse<String> post(HttpClient http, HttpsServer server)
      throws IOException, InterruptedException {
    URI uri = URI.create("https://localhost:" + server.getAddress().getPort() + "/token");
    return http.send(HttpRequest.newBuilder(uri).POST(HttpRequest.BodyPublishers.noBody()).build(),
        HttpResponse.BodyHandlers.ofString());
  }

  private static HttpsServer server(SSLContext context, String protocol) throws IOException {
    HttpsServer server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.setHttpsConfigurator(new HttpsConfigurator(context) {
      @Override
      public void configure(HttpsParameters params) {
        SSLParameters parameters = context.getDefaultSSLParameters();
        parameters.setProtocols(new String[] {protocol});
        parameters.setNeedClientAuth(true);
        params.setSSLParameters(parameters);
      }
    });
    server.createContext("/token", exchange -> {
      exchange.sendResponseHeaders(HttpStatus.OK.code(), -1);
      exchange.close();
    });
    server.start();
    return server;
  }

  private static SSLContext serverContext(KeyStore keys, KeyStore trust) throws Exception {
    KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    kmf.init(keys, PASSWORD);
    TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    tmf.init(trust);
    SSLContext context = SSLContext.getInstance("TLS");
    context.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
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
