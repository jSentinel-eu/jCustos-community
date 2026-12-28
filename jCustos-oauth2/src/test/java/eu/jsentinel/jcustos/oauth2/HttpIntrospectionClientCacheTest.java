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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.functional.result.Result;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.IntrospectionResult;
import eu.jsentinel.jcustos.oauth2.api.OAuth2Error;
import eu.jsentinel.jcustos.oauth2.api.TokenTypeHint;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * SC073 (CWE-400, CWE-770): the introspection cache keeps active decisions in a real LRU map,
 * inactive ones in a separate, smaller map with a shorter TTL, and bundles concurrent look-ups of
 * one token into one call. Against a real JDK {@link HttpServer} on loopback that counts the
 * calls per token; no mocks.
 */
@DisplayName("HttpIntrospectionClient - LRU, separate negative cache, single flight (SC073)")
class HttpIntrospectionClientCacheTest {

  private static final String ACTIVE = "{\"active\":true,\"scope\":\"read\",\"client_id\":\"c1\","
      + "\"token_type\":\"Bearer\",\"exp\":1893456000}";
  private static final String INACTIVE = "{\"active\":false}";
  private static final long SLOW_ANSWER_MILLIS = 200;
  private static final int CONCURRENT_CALLERS = 16;

  private HttpServer server;
  private ExecutorService serverThreads;
  private URI endpoint;
  private final Map<String, AtomicInteger> calls = new ConcurrentHashMap<>();

  @BeforeEach
  void start() throws IOException {
    serverThreads = Executors.newFixedThreadPool(32);
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.setExecutor(serverThreads);
    server.createContext("/introspect", exchange -> {
      String token = token(new String(exchange.getRequestBody().readAllBytes(),
          StandardCharsets.UTF_8));
      calls.computeIfAbsent(token, t -> new AtomicInteger()).incrementAndGet();
      if (token.startsWith("burst")) {
        pause();
      }
      if (token.equals("burst-error")) {
        respond(exchange, HttpStatus.SERVICE_UNAVAILABLE.code(), "");
      } else if (token.startsWith("hot") || token.startsWith("burst") || token.startsWith("active")) {
        respond(exchange, HttpStatus.OK.code(), ACTIVE);
      } else {
        respond(exchange, HttpStatus.OK.code(), INACTIVE);
      }
    });
    server.start();
    endpoint = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/introspect");
    System.setProperty("jcustos.dev", "true");
  }

  @AfterEach
  void stop() {
    server.stop(0);
    serverThreads.shutdownNow();
    System.clearProperty("jcustos.dev");
  }

  private static String token(String form) {
    for (String pair : form.split("&")) {
      if (pair.startsWith("token=")) {
        return URLDecoder.decode(pair.substring("token=".length()), StandardCharsets.UTF_8);
      }
    }
    return "";
  }

  private static void pause() {
    try {
      Thread.sleep(SLOW_ANSWER_MILLIS);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }

  private static void respond(HttpExchange exchange, int status, String body) throws IOException {
    byte[] out = body.getBytes(StandardCharsets.UTF_8);
    exchange.sendResponseHeaders(status, out.length == 0 ? -1 : out.length);
    try (OutputStream os = exchange.getResponseBody()) {
      os.write(out);
    }
  }

  private int callsOf(String token) {
    AtomicInteger count = calls.get(token);
    return count == null ? 0 : count.get();
  }

  private HttpIntrospectionClient client() {
    return new HttpIntrospectionClient(HttpClient.newHttpClient(), endpoint,
        new ClientAuthentication.NoneAuthentication("c1"));
  }

  private HttpIntrospectionClient client(long ttlMillis, int maxEntries, int maxNegativeEntries) {
    return new HttpIntrospectionClient(HttpClient.newHttpClient(), endpoint,
        new ClientAuthentication.NoneAuthentication("c1"), ttlMillis, maxEntries,
        maxNegativeEntries);
  }

  private static boolean active(HttpIntrospectionClient client, String token) {
    return client.introspect(token, TokenTypeHint.ACCESS_TOKEN).getOrThrow().active();
  }

  @Test
  @DisplayName("5 000 unknown tokens do not displace an active entry that is read in between")
  void junkDoesNotDisplaceActiveEntry() {
    HttpIntrospectionClient client = client();
    assertTrue(active(client, "hot-token"));
    for (int i = 0; i < 5_000; i++) {
      client.introspect("junk-" + i, TokenTypeHint.ACCESS_TOKEN).getOrThrow();
      if (i % 100 == 0) {
        assertTrue(active(client, "hot-token"));
      }
    }
    assertTrue(active(client, "hot-token"));
    assertEquals(1, callsOf("hot-token"), "the active entry stayed cached");
  }

  @Test
  @DisplayName("the active entries are evicted least recently used first, not in insertion order")
  void activeEntriesAreLeastRecentlyUsed() {
    HttpIntrospectionClient client = client(60_000L, 4, 16);
    for (int i = 1; i <= 4; i++) {
      assertTrue(active(client, "active-" + i));
    }
    assertTrue(active(client, "active-1"));
    assertTrue(active(client, "active-5"));
    assertTrue(active(client, "active-1"));
    assertTrue(active(client, "active-2"));
    assertEquals(1, callsOf("active-1"), "read recently, so kept");
    assertEquals(2, callsOf("active-2"), "least recently used, so evicted");
  }

  @Test
  @DisplayName("16 concurrent look-ups of one uncached token make one call and all see it active")
  void concurrentLookUpsShareOneCall() throws Exception {
    HttpIntrospectionClient client = client();
    List<Result<IntrospectionResult, OAuth2Error>> results = concurrently(client, "burst-token");
    assertEquals(1, callsOf("burst-token"));
    for (Result<IntrospectionResult, OAuth2Error> result : results) {
      assertTrue(result.getOrThrow().active());
    }
  }

  @Test
  @DisplayName("an endpoint error is shared by the waiting callers and not cached")
  void concurrentLookUpsShareOneError() throws Exception {
    HttpIntrospectionClient client = client();
    List<Result<IntrospectionResult, OAuth2Error>> results = concurrently(client, "burst-error");
    assertEquals(1, callsOf("burst-error"));
    for (Result<IntrospectionResult, OAuth2Error> result : results) {
      assertTrue(result.isFailure());
      OAuth2Error error = result.fold(ok -> null, failure -> failure);
      assertEquals(HttpStatus.SERVICE_UNAVAILABLE.code(),
          assertInstanceOf(OAuth2Error.EndpointError.class, error).statusCode());
    }
    assertTrue(client.introspect("burst-error", TokenTypeHint.ACCESS_TOKEN).isFailure());
    assertEquals(2, callsOf("burst-error"), "the error was not cached and nothing is left in flight");
  }

  @Test
  @DisplayName("the inactive entries have a bound of their own")
  void negativeCacheIsBounded() {
    int bound = 8;
    HttpIntrospectionClient client = client(60_000L, 4, bound);
    for (int i = 0; i <= bound; i++) {
      client.introspect("junk-" + i, TokenTypeHint.ACCESS_TOKEN).getOrThrow();
    }
    client.introspect("junk-" + bound, TokenTypeHint.ACCESS_TOKEN).getOrThrow();
    client.introspect("junk-0", TokenTypeHint.ACCESS_TOKEN).getOrThrow();
    assertEquals(1, callsOf("junk-" + bound), "the newest inactive entry is still cached");
    assertEquals(2, callsOf("junk-0"), "the oldest inactive entry was evicted");
  }

  @Test
  @DisplayName("unknown tokens beyond the inactive bound leave a small active cache intact")
  void negativeEntriesNeverTakeActivePlaces() {
    HttpIntrospectionClient client = client(60_000L, 2, 4);
    assertTrue(active(client, "active-a"));
    assertTrue(active(client, "active-b"));
    for (int i = 0; i < 50; i++) {
      client.introspect("junk-" + i, TokenTypeHint.ACCESS_TOKEN).getOrThrow();
    }
    assertTrue(active(client, "active-a"));
    assertTrue(active(client, "active-b"));
    assertEquals(1, callsOf("active-a"));
    assertEquals(1, callsOf("active-b"));
  }

  @Test
  @DisplayName("an inactive decision is introspected again after its TTL")
  void negativeEntryExpires() throws InterruptedException {
    HttpIntrospectionClient client = client(SLOW_ANSWER_MILLIS, 4, 4);
    client.introspect("junk-ttl", TokenTypeHint.ACCESS_TOKEN).getOrThrow();
    client.introspect("junk-ttl", TokenTypeHint.ACCESS_TOKEN).getOrThrow();
    assertEquals(1, callsOf("junk-ttl"));
    Thread.sleep(SLOW_ANSWER_MILLIS + 100);
    client.introspect("junk-ttl", TokenTypeHint.ACCESS_TOKEN).getOrThrow();
    assertEquals(2, callsOf("junk-ttl"));
  }

  @Test
  @DisplayName("the negative TTL never exceeds 30 seconds and the bounds are checked")
  void boundsAreChecked() {
    assertEquals(30_000L, HttpIntrospectionClient.DEFAULT_NEGATIVE_TTL_MILLIS);
    assertThrows(IllegalArgumentException.class, () -> client(60_000L, 0, 4));
    assertThrows(IllegalArgumentException.class, () -> client(60_000L, 4, 0));
    assertThrows(IllegalArgumentException.class, () -> client(-1L, 4, 4));
  }

  private static List<Result<IntrospectionResult, OAuth2Error>> concurrently(
      HttpIntrospectionClient client, String token) throws Exception {
    ExecutorService callers = Executors.newFixedThreadPool(CONCURRENT_CALLERS);
    try {
      CountDownLatch ready = new CountDownLatch(CONCURRENT_CALLERS);
      CountDownLatch go = new CountDownLatch(1);
      List<Future<Result<IntrospectionResult, OAuth2Error>>> futures = new ArrayList<>();
      for (int i = 0; i < CONCURRENT_CALLERS; i++) {
        futures.add(callers.submit(() -> {
          ready.countDown();
          go.await();
          return client.introspect(token, TokenTypeHint.ACCESS_TOKEN);
        }));
      }
      assertTrue(ready.await(5, TimeUnit.SECONDS));
      go.countDown();
      List<Result<IntrospectionResult, OAuth2Error>> results = new ArrayList<>();
      for (Future<Result<IntrospectionResult, OAuth2Error>> future : futures) {
        results.add(future.get(30, TimeUnit.SECONDS));
      }
      return results;
    } finally {
      callers.shutdownNow();
    }
  }
}
