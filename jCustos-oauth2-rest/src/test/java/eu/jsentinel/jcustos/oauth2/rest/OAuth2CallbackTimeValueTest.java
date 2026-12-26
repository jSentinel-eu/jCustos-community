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
package eu.jsentinel.jcustos.oauth2.rest;

/*-
 * #%L
 * jCustos OAuth2 — REST callback adapter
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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.oauth2.HttpAuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.HttpTokenEndpointClient;
import eu.jsentinel.jcustos.oauth2.JdkInMemoryStateStore;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.CallbackResult;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.OAuth2ClientConfig;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * SL191 (CWE-248) end to end, no mocks: a real {@link HttpAuthorizationCodeFlow}, a real
 * {@link JdkInMemoryStateStore} and a JDK {@link HttpServer} on loopback as the token endpoint. A
 * token response with {@code expires_in = Long.MAX_VALUE} used to throw an
 * {@code ArithmeticException} out of {@link OAuth2CallbackHandler#handle}; it now ends with the
 * documented 400 and the generic error body, and the sink is not called.
 */
@DisplayName("OAuth2CallbackHandler — an out-of-range expires_in is a 400, not an exception (SL191)")
class OAuth2CallbackTimeValueTest {

  private static final Instant NOW = Instant.parse("2026-12-26T10:00:00Z");

  private HttpServer server;
  private URI tokenEndpoint;

  @BeforeEach
  void start() throws IOException {
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/token", exchange -> {
      exchange.getRequestBody().readAllBytes();
      byte[] out = ("{\"access_token\":\"AT-rest\",\"token_type\":\"Bearer\",\"expires_in\":"
          + Long.MAX_VALUE + "}").getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(HttpStatus.OK.code(), out.length);
      try (OutputStream os = exchange.getResponseBody()) {
        os.write(out);
      }
    });
    server.start();
    tokenEndpoint = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/token");
    System.setProperty("jcustos.dev", "true");
  }

  @AfterEach
  void stop() {
    server.stop(0);
    System.clearProperty("jcustos.dev");
  }

  @Test
  @DisplayName("the callback answers 400 with the generic body; the sink sees nothing")
  void outOfRangeLifetimeIsBadRequest() {
    JdkInMemoryStateStore store = new JdkInMemoryStateStore(100, () -> NOW);
    OAuth2ClientConfig config = new OAuth2ClientConfig(
        new ClientAuthentication.NoneAuthentication("rp"),
        Optional.of(URI.create("https://idp.example/authorize")),
        tokenEndpoint, Optional.empty(), Optional.empty(), Optional.empty(),
        Optional.of(URI.create("https://app.example/callback")),
        Set.of("openid"), true, true, Duration.ofMinutes(5));
    AuthorizationCodeFlow flow = new HttpAuthorizationCodeFlow(config,
        new HttpTokenEndpointClient(tokenEndpoint, new ClientAuthentication.NoneAuthentication("rp"),
            HttpClient.newHttpClient(), () -> NOW),
        store, () -> NOW);
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();

    AtomicReference<CallbackResult> captured = new AtomicReference<>();
    OAuth2CallbackHandler handler = new OAuth2CallbackHandler(flow, (result, req) -> captured.set(result));
    String setCookie = CallbackStateBinding.hostCookieHeader(state);
    RestRequest request = request(Map.of("code", "auth-code-xyz", "state", state),
        Map.of("Cookie", setCookie.substring(0, setCookie.indexOf(';'))));
    CapturingResponse response = new CapturingResponse();

    assertDoesNotThrow(() -> handler.handle(request, response));
    assertEquals(HttpStatus.BAD_REQUEST.code(), response.status);
    assertEquals("OAuth2 callback failed", response.body);
    assertNull(captured.get(), "no tokens reach the sink");
  }

  private static RestRequest request(Map<String, String> query, Map<String, String> headers) {
    return new RestRequest() {
      @Override public String method() {
        return "GET";
      }

      @Override public String path() {
        return "/oauth2/callback";
      }

      @Override public Map<String, String> headers() {
        return headers;
      }

      @Override public Map<String, String> queryParameters() {
        return query;
      }
    };
  }

  private static final class CapturingResponse implements RestResponse {
    int status;
    String body;

    @Override public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override public void body(String value) {
      this.body = value;
    }

    @Override public void header(String name, String value) {
    }
  }
}
