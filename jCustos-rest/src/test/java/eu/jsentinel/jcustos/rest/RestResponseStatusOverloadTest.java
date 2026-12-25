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
package eu.jsentinel.jcustos.rest;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER40: {@link RestResponse#status(HttpStatus)} lets callers pass the {@link HttpStatus}
 * constant instead of its {@link HttpStatus#code()}. It is a default method that delegates to
 * {@link RestResponse#status(int)}, so an adapter that implements the {@code int} variant only
 * keeps working. A real JDK {@link HttpServer} on loopback shows the code reaches the client.
 */
@DisplayName("RestResponse.status(HttpStatus) delegates to status(int) (ER40)")
class RestResponseStatusOverloadTest {

  private static final String THROTTLED_PATH = "/api/throttled";

  private final HttpClient client = HttpClient.newHttpClient();
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext(THROTTLED_PATH, RestResponseStatusOverloadTest::answerThrottled);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort();
  }

  @AfterEach
  void stop() {
    server.stop(0);
  }

  @Test
  @DisplayName("status(HttpStatus) is a default method, so adapters need no change")
  void overload_isDefault() throws NoSuchMethodException {
    Method status = RestResponse.class.getMethod("status", HttpStatus.class);

    assertTrue(status.isDefault());
  }

  @Test
  @DisplayName("status(HttpStatus) records the numeric code through status(int)")
  void overload_recordsCode() {
    ExchangeResponse response = new ExchangeResponse();

    response.status(HttpStatus.TOO_MANY_REQUESTS);

    assertEquals(429, response.status);
  }

  @Test
  @DisplayName("status(HttpStatus) refuses null instead of writing an arbitrary code")
  void overload_rejectsNull() {
    ExchangeResponse response = new ExchangeResponse();

    assertThrows(NullPointerException.class, () -> response.status((HttpStatus) null));
    assertEquals(HttpStatus.OK.code(), response.status, "the status stays untouched");
  }

  @Test
  @DisplayName("a throttled answer written through RestThrottleResponses arrives as 429 over HTTP")
  void throttled_overHttp_is429() throws Exception {
    HttpResponse<String> response = client.send(
        HttpRequest.newBuilder(URI.create(base + THROTTLED_PATH)).GET().build(),
        HttpResponse.BodyHandlers.ofString());

    assertEquals(HttpStatus.TOO_MANY_REQUESTS.code(), response.statusCode());
    assertEquals("30", response.headers().firstValue(RestThrottleResponses.RETRY_AFTER).orElse(null));
  }

  private static void answerThrottled(HttpExchange exchange) throws IOException {
    try (exchange) {
      ExchangeResponse response = new ExchangeResponse();
      RestThrottleResponses.tooManyRequests(response, Duration.ofSeconds(30));
      response.writeTo(exchange);
    }
  }

  /** The adapter of an application: implements status(int) only and writes what it buffered. */
  private static final class ExchangeResponse implements RestResponse {
    private final Map<String, String> headers = new LinkedHashMap<>();
    private int status = HttpStatus.OK.code();

    @Override
    public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override
    public void body(String body) {
      // the status is what this test looks at
    }

    @Override
    public void header(String name, String value) {
      headers.put(name, value);
    }

    void writeTo(HttpExchange exchange) throws IOException {
      headers.forEach((name, value) -> exchange.getResponseHeaders().set(name, value));
      exchange.sendResponseHeaders(status, -1);
    }
  }
}
