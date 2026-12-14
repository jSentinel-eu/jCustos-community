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

import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow.Prompt;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow.StartRequestParams;
import eu.jsentinel.jcustos.oauth2.api.CallbackResult;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.OAuth2ClientConfig;
import eu.jsentinel.jcustos.oauth2.api.RequestedAuthentication;
import eu.jsentinel.jcustos.oauth2.api.StateEntry;
import eu.jsentinel.jcustos.oauth2.api.StateStore;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 00.86.00 B2 (bridge concept B.1, G17): the typed {@code acr_values}, {@code max_age} and
 * {@code prompt} of a request reach the wire, the first two are recorded with the state and come
 * back in the {@link CallbackResult}. Real flow, real state store, real code exchange against a
 * loopback token endpoint; no mocks.
 */
@DisplayName("HttpAuthorizationCodeFlow — requested authentication on the wire and in the state (B2)")
class RequestedAuthenticationFlowTest {

  private static final Instant NOW = Instant.parse("2026-12-14T10:00:00Z");

  private HttpServer server;
  private URI tokenEndpoint;

  @BeforeEach
  void start() throws IOException {
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/token", exchange -> {
      byte[] body = "{\"access_token\":\"AT-b2\",\"token_type\":\"Bearer\",\"expires_in\":3600}"
          .getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(200, body.length);
      try (OutputStream os = exchange.getResponseBody()) {
        os.write(body);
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

  private HttpAuthorizationCodeFlow flow(StateStore store) {
    OAuth2ClientConfig config = new OAuth2ClientConfig(
        new ClientAuthentication.NoneAuthentication("rp"),
        Optional.of(URI.create("https://idp.example/authorize")),
        tokenEndpoint,
        Optional.empty(), Optional.empty(), Optional.empty(),
        Optional.of(URI.create("https://app.example/oauth2/callback")),
        Set.of("openid"), true, true, Duration.ofMinutes(10));
    return new HttpAuthorizationCodeFlow(config,
        new HttpTokenEndpointClient(tokenEndpoint, new ClientAuthentication.NoneAuthentication("rp"),
            HttpClient.newHttpClient(), () -> NOW),
        store, () -> NOW);
  }

  @Test
  @DisplayName("acr_values, max_age and prompt are sent; acr_values and max_age are recorded with the state")
  void typedParametersOnTheWireAndInTheState() {
    RecordingStateStore store = new RecordingStateStore(new JdkInMemoryStateStore(100, () -> NOW));
    AuthorizationCodeFlow.AuthorizationRequest request = flow(store).startRequest(
        StartRequestParams.empty()
            .withAcrValues("phrh", "phr")
            .withMaxAge(Duration.ofMinutes(5))
            .withPrompt(Prompt.LOGIN));

    Map<String, String> query = query(request.redirectTo());
    assertEquals("phrh phr", query.get("acr_values"));
    assertEquals("300", query.get("max_age"));
    assertEquals("login", query.get("prompt"));

    StateEntry entry = store.bound.get(request.stateKey());
    assertEquals(Optional.of(new RequestedAuthentication(List.of("phrh", "phr"),
        Optional.of(Duration.ofSeconds(300)), NOW)), entry.requestedAuthentication());
  }

  @Test
  @DisplayName("the callback returns the requested authentication of its state")
  void callbackCarriesTheRequestedAuthentication() {
    HttpAuthorizationCodeFlow flow = flow(new JdkInMemoryStateStore(100, () -> NOW));
    String state = flow.startRequest(StartRequestParams.empty()
        .withAcrValues("urn:jcustos:acr:mfa").withMaxAge(Duration.ZERO)).stateKey();

    CallbackResult result = flow.handleCallback(new AuthorizationCodeFlow.CallbackParams(
            Optional.of("code"), state, Optional.empty(), Optional.empty()))
        .toOptional().orElseThrow();

    assertEquals("AT-b2", result.tokens().accessToken());
    RequestedAuthentication requested = result.requestedAuthentication().orElseThrow();
    assertEquals(List.of("urn:jcustos:acr:mfa"), requested.acrValues());
    assertEquals(Optional.of(Duration.ZERO), requested.maxAge());
    assertEquals(NOW, requested.issuedAt());
  }

  @Test
  @DisplayName("a request without typed parameters sends none and records none")
  void plainRequestRecordsNothing() {
    RecordingStateStore store = new RecordingStateStore(new JdkInMemoryStateStore(100, () -> NOW));
    HttpAuthorizationCodeFlow flow = flow(store);
    AuthorizationCodeFlow.AuthorizationRequest request = flow.startRequest(StartRequestParams.empty());

    Map<String, String> query = query(request.redirectTo());
    assertFalse(query.containsKey("acr_values"));
    assertFalse(query.containsKey("max_age"));
    assertFalse(query.containsKey("prompt"));
    assertEquals(Optional.empty(), store.bound.get(request.stateKey()).requestedAuthentication());

    CallbackResult result = flow.handleCallback(new AuthorizationCodeFlow.CallbackParams(
            Optional.of("code"), request.stateKey(), Optional.empty(), Optional.empty()))
        .toOptional().orElseThrow();
    assertEquals(Optional.empty(), result.requestedAuthentication());
  }

  @Test
  @DisplayName("raw acr_values/max_age in additionalParams are sent as before but not recorded")
  void rawParametersAreSentButNotRecorded() {
    RecordingStateStore store = new RecordingStateStore(new JdkInMemoryStateStore(100, () -> NOW));
    AuthorizationCodeFlow.AuthorizationRequest request = flow(store).startRequest(
        new StartRequestParams(Set.of(), Map.of("acr_values", "legacy", "max_age", "60"),
            Optional.empty(), Optional.empty()));

    Map<String, String> query = query(request.redirectTo());
    assertEquals("legacy", query.get("acr_values"));
    assertEquals("60", query.get("max_age"));
    assertTrue(store.bound.get(request.stateKey()).requestedAuthentication().isEmpty());
  }

  private static Map<String, String> query(URI uri) {
    Map<String, String> out = new LinkedHashMap<>();
    for (String pair : uri.getRawQuery().split("&")) {
      int eq = pair.indexOf('=');
      String previous = out.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
          URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
      assertEquals(null, previous, "no parameter is sent twice: " + uri);
    }
    return out;
  }

  /** A real store that also keeps what was bound, so the test can read the state entry. */
  private static final class RecordingStateStore implements StateStore {
    private final StateStore delegate;
    private final Map<String, StateEntry> bound = new LinkedHashMap<>();

    RecordingStateStore(StateStore delegate) {
      this.delegate = delegate;
    }

    @Override
    public void bind(String state, StateEntry entry, Duration ttl) {
      bound.put(state, entry);
      delegate.bind(state, entry, ttl);
    }

    @Override
    public Optional<StateEntry> consume(String state) {
      return delegate.consume(state);
    }

    @Override
    public void clear() {
      bound.clear();
      delegate.clear();
    }
  }
}
