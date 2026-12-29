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
package eu.jsentinel.jcustos.propagation.oidc.strategy;

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.HeaderValue;
import eu.jsentinel.jcustos.credential.propagation.OutboundCall;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.http.OAuth2FormPost;
import eu.jsentinel.jcustos.propagation.oidc.cache.InMemoryTokenExchangeCache;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER54 (CWE-316): the two propagation strategies take the client authentication as a
 * {@link ClientAuthentication}, so the client secret is a {@link SecretValue} from the start, and
 * their convenience constructors use an HTTP client with a connect timeout. A real JDK
 * {@link HttpServer} on loopback stands in for the token endpoint (no mocks).
 */
@DisplayName("ER54 — propagation strategies with a typed client authentication and a bounded default client")
class StrategyClientAuthenticationTest {

  private static final String CLIENT_ID = "svc-client";
  private static final String SECRET = "s3cr3t:with%chars";

  private HttpServer server;
  private URI tokenEndpoint;
  private final AtomicReference<Map<String, String>> receivedForm = new AtomicReference<>();
  private final AtomicReference<String> receivedAuthorization = new AtomicReference<>();

  @BeforeEach
  void start() throws IOException {
    System.setProperty("jcustos.dev", "true");
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/token", exchange -> {
      receivedForm.set(parseForm(
          new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
      receivedAuthorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
      byte[] out = "{\"access_token\":\"minted-54\",\"expires_in\":3600}"
          .getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(HttpStatus.OK.code(), out.length);
      try (OutputStream os = exchange.getResponseBody()) {
        os.write(out);
      }
    });
    server.start();
    tokenEndpoint = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/token");
  }

  @AfterEach
  void stop() {
    server.stop(0);
    System.clearProperty("jcustos.dev");
  }

  private static Map<String, String> parseForm(String raw) {
    Map<String, String> form = new HashMap<>();
    for (String pair : raw.split("&")) {
      int eq = pair.indexOf('=');
      if (eq > 0) {
        form.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
            URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
      }
    }
    return form;
  }

  private static ClientAuthentication secretPost() {
    return new ClientAuthentication.ClientSecretPost(CLIENT_ID, SecretValue.ofString(SECRET));
  }

  private static OutboundCall call() {
    return new OutboundCall("svc", "m", "api", Map.of());
  }

  private static HttpClient httpOf(Object strategy) throws ReflectiveOperationException {
    Field field = strategy.getClass().getDeclaredField("http");
    field.setAccessible(true);
    return (HttpClient) field.get(strategy);
  }

  @Test
  @DisplayName("the default client gives up connecting after the form-POST timeout and follows no redirect")
  void defaultClientIsBounded() {
    HttpClient http = BoundedTokenHttp.defaultClient();
    assertEquals(Optional.of(OAuth2FormPost.TIMEOUT), http.connectTimeout());
    assertEquals(HttpClient.Redirect.NEVER, http.followRedirects());
  }

  @Test
  @DisplayName("every convenience constructor uses a client with a connect timeout, the String ones included")
  @SuppressWarnings("deprecation")
  void convenienceConstructorsHaveConnectTimeout() throws ReflectiveOperationException {
    Object[] strategies = {
        ClientCredentialsStrategy.forClient(tokenEndpoint, secretPost()),
        ClientCredentialsStrategy.forClient(tokenEndpoint, CLIENT_ID, SECRET),
        new TokenExchangeStrategy(tokenEndpoint, secretPost()),
        new TokenExchangeStrategy(tokenEndpoint, CLIENT_ID, SECRET),
    };
    for (Object strategy : strategies) {
      HttpClient http = httpOf(strategy);
      assertEquals(Optional.of(OAuth2FormPost.TIMEOUT), http.connectTimeout(),
          strategy.getClass().getSimpleName());
      assertEquals(HttpClient.Redirect.NEVER, http.followRedirects(),
          strategy.getClass().getSimpleName());
    }
  }

  @Test
  @DisplayName("client credentials with a SecretValue: client_secret_post carries id and secret in the body")
  void clientCredentialsWithSecretValue() {
    HeaderValue header = ClientCredentialsStrategy.forClient(tokenEndpoint, secretPost())
        .resolve(call(), Optional.empty()).orElseThrow();

    assertEquals("Bearer minted-54", header.value());
    assertEquals("client_credentials", receivedForm.get().get("grant_type"));
    assertEquals(CLIENT_ID, receivedForm.get().get("client_id"));
    assertEquals(SECRET, receivedForm.get().get("client_secret"));
    assertNull(receivedAuthorization.get(), "client_secret_post sends no Authorization header");
  }

  @Test
  @DisplayName("token exchange with a SecretValue: client_secret_post carries id and secret in the body")
  void tokenExchangeWithSecretValue() {
    HeaderValue header = new TokenExchangeStrategy(tokenEndpoint, secretPost())
        .resolve(call(), Optional.of(new BearerToken("subject-54"))).orElseThrow();

    assertEquals("Bearer minted-54", header.value());
    assertEquals("subject-54", receivedForm.get().get("subject_token"));
    assertEquals(CLIENT_ID, receivedForm.get().get("client_id"));
    assertEquals(SECRET, receivedForm.get().get("client_secret"));
  }

  @Test
  @DisplayName("any client authentication applies: client_secret_basic moves the secret into the header")
  void clientSecretBasicThroughTheNewConstructor() {
    ClientAuthentication basic =
        new ClientAuthentication.ClientSecretBasic(CLIENT_ID, SecretValue.ofString(SECRET));
    new ClientCredentialsStrategy(tokenEndpoint, basic, BoundedTokenHttp.defaultClient(),
        new InMemoryTokenExchangeCache(), null).resolve(call(), Optional.empty()).orElseThrow();

    String expected = "Basic " + Base64.getEncoder().encodeToString(
        ("svc-client:" + "s3cr3t%3Awith%25chars").getBytes(StandardCharsets.US_ASCII));
    assertEquals(expected, receivedAuthorization.get());
    assertFalse(receivedForm.get().containsKey("client_secret"), "no secret in the body");
  }

  @Test
  @DisplayName("the client-credentials cache key uses the client id of the authentication")
  void cacheKeyUsesTheAuthenticationsClientId() {
    InMemoryTokenExchangeCache cache = new InMemoryTokenExchangeCache();
    new ClientCredentialsStrategy(tokenEndpoint, secretPost(), BoundedTokenHttp.defaultClient(),
        cache, ClientCredentialsStrategy.NAME).resolve(call(), Optional.empty()).orElseThrow();

    // SL192: the key is opaque and also covers the token endpoint and the strategy name
    assertEquals("minted-54", cache.get(CacheKeys.clientCredentials(tokenEndpoint,
        ClientCredentialsStrategy.NAME, CLIENT_ID, "api", "")).orElseThrow().accessToken());
    assertTrue(cache.get(CacheKeys.clientCredentials(tokenEndpoint,
        ClientCredentialsStrategy.NAME, "another-client", "api", "")).isEmpty());
  }

  @Test
  @DisplayName("a missing client authentication is refused at construction")
  void nullAuthenticationIsRefused() {
    assertThrows(IllegalArgumentException.class,
        () -> ClientCredentialsStrategy.forClient(tokenEndpoint, (ClientAuthentication) null));
    assertThrows(IllegalArgumentException.class,
        () -> new TokenExchangeStrategy(tokenEndpoint, (ClientAuthentication) null));
    assertThrows(IllegalArgumentException.class,
        () -> new TokenExchangeStrategy(tokenEndpoint, null, BoundedTokenHttp.defaultClient(),
            new InMemoryTokenExchangeCache()));
  }
}
