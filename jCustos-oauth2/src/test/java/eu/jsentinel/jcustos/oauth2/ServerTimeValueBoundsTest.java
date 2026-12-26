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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.DeviceAuthorizationResponse;
import eu.jsentinel.jcustos.oauth2.api.IntrospectionResult;
import eu.jsentinel.jcustos.oauth2.api.OAuth2Error;
import eu.jsentinel.jcustos.oauth2.api.TokenResponse;
import eu.jsentinel.jcustos.oauth2.api.TokenTypeHint;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * SL191 (CWE-190, CWE-248), no mocks: a JDK {@link HttpServer} on loopback answers with time values
 * outside the representable range. The token-endpoint client reports them as
 * {@link OAuth2Error.MalformedResponse}, the device-authorization client likewise, and the
 * introspection client as an inactive token — none throws, on the first call or on a repeated one.
 */
@DisplayName("OAuth2 clients — server time values out of range stay in the Result channel (SL191)")
class ServerTimeValueBoundsTest {

  private static final Instant NOW = Instant.parse("2026-12-26T10:00:00Z");
  private static final String CONTENT_TYPE = "Content-Type";
  private static final String DEVICE_FIELDS = "\"device_code\":\"dc\",\"user_code\":\"UC-1\","
      + "\"verification_uri\":\"https://idp.example/device\"";

  private HttpServer server;
  private URI tokenEndpoint;
  private URI introspectEndpoint;
  private URI deviceEndpoint;
  private final AtomicReference<String> answer = new AtomicReference<>();
  private final AtomicInteger introspectCalls = new AtomicInteger();

  @BeforeEach
  void start() throws IOException {
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/token", exchange -> respond(exchange, answer.get()));
    server.createContext("/device", exchange -> respond(exchange, answer.get()));
    server.createContext("/introspect", exchange -> {
      introspectCalls.incrementAndGet();
      respond(exchange, answer.get());
    });
    server.start();
    int port = server.getAddress().getPort();
    tokenEndpoint = URI.create("http://127.0.0.1:" + port + "/token");
    introspectEndpoint = URI.create("http://127.0.0.1:" + port + "/introspect");
    deviceEndpoint = URI.create("http://127.0.0.1:" + port + "/device");
    System.setProperty("jcustos.dev", "true");
  }

  @AfterEach
  void stop() {
    server.stop(0);
    System.clearProperty("jcustos.dev");
  }

  private static void respond(HttpExchange exchange, String body) throws IOException {
    exchange.getRequestBody().readAllBytes();
    byte[] out = body.getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set(CONTENT_TYPE, MediaType.APPLICATION_JSON.mime());
    exchange.sendResponseHeaders(HttpStatus.OK.code(), out.length);
    try (OutputStream os = exchange.getResponseBody()) {
      os.write(out);
    }
  }

  private HttpTokenEndpointClient tokenClient() {
    return new HttpTokenEndpointClient(tokenEndpoint, new ClientAuthentication.NoneAuthentication("c1"),
        HttpClient.newHttpClient(), () -> NOW);
  }

  private HttpDeviceAuthorizationClient deviceClient() {
    return new HttpDeviceAuthorizationClient(HttpClient.newHttpClient(), deviceEndpoint,
        new ClientAuthentication.NoneAuthentication("c1"), () -> NOW);
  }

  private HttpIntrospectionClient introspectionClient() {
    return new HttpIntrospectionClient(HttpClient.newHttpClient(), introspectEndpoint,
        new ClientAuthentication.NoneAuthentication("c1"));
  }

  @ParameterizedTest(name = "expires_in = {0}")
  @ValueSource(longs = {Long.MAX_VALUE, -1L, 315_576_001L})
  @DisplayName("token endpoint: an expires_in out of range is MalformedResponse, not an exception")
  void tokenEndpointRefusesOutOfRangeLifetime(long expiresIn) {
    answer.set("{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"expires_in\":" + expiresIn + "}");
    Result<TokenResponse, OAuth2Error> result =
        assertDoesNotThrow(() -> tokenClient().clientCredentials(Set.of()));
    OAuth2Error error = result.fold(ok -> null, e -> e);
    assertInstanceOf(OAuth2Error.MalformedResponse.class, error);
    assertEquals("oauth2/malformed-response", error.code());
  }

  @Test
  @DisplayName("token endpoint control: expires_in 3600 gives expiresAt = now + 3600 s")
  void tokenEndpointKeepsValidLifetime() {
    answer.set("{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"expires_in\":3600}");
    TokenResponse response = tokenClient().clientCredentials(Set.of()).toOptional().orElseThrow();
    assertEquals(Optional.of(NOW.plusSeconds(3600)), response.expiresAt());
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {
      "{\"active\":true,\"exp\":9223372036854775807}",
      "{\"active\":true,\"exp\":31556889864403199}",
      "{\"active\":true,\"iat\":9223372036854775807}",
      "{\"active\":true,\"exp\":-1}"
  })
  @DisplayName("introspection: exp / iat out of range is inactive, on the first and on a repeated call")
  void introspectionFailsClosed(String body) {
    answer.set(body);
    HttpIntrospectionClient client = introspectionClient();
    for (int call = 0; call < 2; call++) {
      Result<IntrospectionResult, OAuth2Error> result =
          assertDoesNotThrow(() -> client.introspect("opaque-token", TokenTypeHint.ACCESS_TOKEN));
      IntrospectionResult parsed = result.toOptional().orElseThrow();
      assertFalse(parsed.active(), "an unusable time value must not report the token active");
    }
    assertEquals(1, introspectCalls.get(), "the inactive decision is cached like any other");
  }

  @Test
  @DisplayName("introspection control: a far but representable exp stays active and is cached")
  void introspectionKeepsFarExp() {
    answer.set("{\"active\":true,\"exp\":253402300799}");
    HttpIntrospectionClient client = introspectionClient();
    assertTrue(client.introspect("t", TokenTypeHint.ACCESS_TOKEN).toOptional().orElseThrow().active());
    assertTrue(client.introspect("t", TokenTypeHint.ACCESS_TOKEN).toOptional().orElseThrow().active());
    assertEquals(1, introspectCalls.get());
  }

  @ParameterizedTest(name = "expires_in = {0}")
  @ValueSource(longs = {Long.MAX_VALUE, -1L, 315_576_001L})
  @DisplayName("device authorization: an expires_in out of range is MalformedResponse, not an exception")
  void deviceAuthorizationRefusesOutOfRangeLifetime(long expiresIn) {
    answer.set("{" + DEVICE_FIELDS + ",\"expires_in\":" + expiresIn + "}");
    Result<DeviceAuthorizationResponse, OAuth2Error> result =
        assertDoesNotThrow(() -> deviceClient().requestDeviceCode(Set.of()));
    OAuth2Error error = result.fold(ok -> null, e -> e);
    assertInstanceOf(OAuth2Error.MalformedResponse.class, error);
    assertEquals("oauth2/malformed-response", error.code());
    assertFalse(error.toString().contains(Long.toString(expiresIn)),
        "the failure names the member, never the value");
  }

  @ParameterizedTest(name = "interval = {0}")
  @ValueSource(longs = {Long.MAX_VALUE, -1L})
  @DisplayName("device authorization: an interval out of range is MalformedResponse, not an exception")
  void deviceAuthorizationRefusesOutOfRangeInterval(long interval) {
    answer.set("{" + DEVICE_FIELDS + ",\"expires_in\":600,\"interval\":" + interval + "}");
    Result<DeviceAuthorizationResponse, OAuth2Error> result =
        assertDoesNotThrow(() -> deviceClient().requestDeviceCode(Set.of()));
    assertInstanceOf(OAuth2Error.MalformedResponse.class, result.fold(ok -> null, e -> e));
  }

  @Test
  @DisplayName("device authorization control: expires_in 900 and interval 7 are taken over")
  void deviceAuthorizationKeepsValidValues() {
    answer.set("{" + DEVICE_FIELDS + ",\"expires_in\":900,\"interval\":7}");
    DeviceAuthorizationResponse response =
        deviceClient().requestDeviceCode(Set.of()).toOptional().orElseThrow();
    assertEquals(NOW.plusSeconds(900), response.expiresAt());
    assertEquals(7L, response.intervalSeconds());
  }

  @Test
  @DisplayName("device authorization control: without expires_in and interval the defaults apply")
  void deviceAuthorizationKeepsDefaults() {
    answer.set("{" + DEVICE_FIELDS + "}");
    DeviceAuthorizationResponse response =
        deviceClient().requestDeviceCode(Set.of()).toOptional().orElseThrow();
    assertEquals(NOW.plusSeconds(600), response.expiresAt());
    assertEquals(DeviceAuthorizationResponse.DEFAULT_INTERVAL_SECONDS, response.intervalSeconds());
  }
}
