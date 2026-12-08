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
package eu.jsentinel.jcustos.authentication;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB05 (CWE-770), end to end: a refresh endpoint on a JDK {@link HttpServer}
 * over loopback, backed by a real {@link TokenService} and a bounded
 * {@link InMemoryRefreshTokenStore}. A client that refreshes one token in a
 * loop - the attack of the finding - keeps getting fresh pairs while the store
 * stays within its bound.
 */
@DisplayName("SB05 — refresh in a loop over HTTP keeps the in-memory store within its bound")
class InMemoryRefreshTokenStoreHttpRotationTest {

  private static final int BOUND = 1_000;
  private static final int REFRESHES = 20_000;

  private InMemoryRefreshTokenStore store;
  private TokenService tokens;
  private HttpServer server;
  private HttpClient client;
  private URI refreshUri;
  private volatile int maxSeen;

  @BeforeEach
  void start() throws IOException {
    store = new InMemoryRefreshTokenStore(BOUND);
    // the production defaults: system clock, random tokens, 15 min / 30 days
    tokens = new TokenService(store, new Sha256TokenHasher(), NoopJCustosAuditService.INSTANCE);
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/refresh", this::refresh);
    server.start();
    refreshUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/refresh");
    client = HttpClient.newHttpClient();
  }

  @AfterEach
  void stop() {
    if (client != null) {
      client.close();
    }
    if (server != null) {
      server.stop(0);
    }
  }

  /** The refresh endpoint: body = refresh token, answer = the new refresh token. */
  private void refresh(HttpExchange exchange) throws IOException {
    try (exchange) {
      String presented = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
      Optional<TokenService.TokenPair> pair = tokens.rotate(presented);
      maxSeen = Math.max(maxSeen, store.size());
      if (pair.isEmpty()) {
        exchange.sendResponseHeaders(HttpStatus.UNAUTHORIZED.code(), -1);
        return;
      }
      byte[] body = pair.get().refreshToken().getBytes(StandardCharsets.UTF_8);
      exchange.getResponseHeaders().set("Content-Type", MediaType.TEXT_PLAIN.mime());
      exchange.sendResponseHeaders(HttpStatus.OK.code(), body.length);
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(body);
      }
    }
  }

  @Test
  @DisplayName("20 000 refreshes of one token all succeed and the store never exceeds 1 000 records")
  void refreshLoopStaysBounded() throws Exception {
    String head = tokens.issue(new SubjectId("alice")).refreshToken();

    for (int i = 0; i < REFRESHES; i++) {
      HttpResponse<String> response = client.send(
          HttpRequest.newBuilder(refreshUri)
              .POST(HttpRequest.BodyPublishers.ofString(head))
              .header("Content-Type", MediaType.TEXT_PLAIN.mime())
              .build(),
          HttpResponse.BodyHandlers.ofString());
      assertEquals(HttpStatus.OK.code(), response.statusCode(), "refresh " + i + " was refused");
      head = response.body();
    }

    assertEquals(BOUND, maxSeen, "the store fills up to its bound and no further");
    assertTrue(store.size() <= BOUND);
  }
}
