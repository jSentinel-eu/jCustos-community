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
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.jwt.api.JwksRefreshResult;
import eu.jsentinel.jcustos.jwt.api.JwsAlgorithm;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL186: the single-flight refresh of {@link HttpJwksClient} is released on every path, and a
 * caller waits on another caller's refresh for a bounded time only. Real JDK {@code HttpServer}
 * on loopback, real {@code HttpClient}, a test-driven clock; no mocks.
 */
@DisplayName("HttpJwksClient — the single flight survives an Error and a throwing clock (SL186)")
class HttpJwksClientSingleFlightTest {

  private static final Instant NOW = Instant.parse("2026-12-26T12:00:00Z");
  private static final Duration BOUND = Duration.ofSeconds(5);

  /** A real clock the test moves and can make throw exactly once. */
  private static final class TestClock implements Supplier<Instant> {
    private final AtomicReference<Instant> now = new AtomicReference<>(NOW);
    private final AtomicReference<RuntimeException> nextRuntime = new AtomicReference<>();
    private final AtomicReference<Error> nextError = new AtomicReference<>();

    @Override
    public Instant get() {
      RuntimeException runtime = nextRuntime.getAndSet(null);
      if (runtime != null) {
        throw runtime;
      }
      Error error = nextError.getAndSet(null);
      if (error != null) {
        throw error;
      }
      return now.get();
    }

    void advance(Duration by) {
      now.updateAndGet(t -> t.plus(by));
    }
  }

  private HttpServer server;
  private final AtomicInteger requests = new AtomicInteger();
  private final AtomicReference<CountDownLatch> gate = new AtomicReference<>();
  private final CountDownLatch leaderArrived = new CountDownLatch(1);
  private String body;
  private String jwksUrl;
  private final TestClock clock = new TestClock();

  @BeforeEach
  void start() throws Exception {
    RSAKey key = new RSAKeyGenerator(2048).keyID("k1").generate();
    body = new JWKSet(List.of((com.nimbusds.jose.jwk.JWK) key.toPublicJWK())).toString();
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.setExecutor(Executors.newCachedThreadPool());
    server.createContext("/jwks", exchange -> {
      requests.incrementAndGet();
      leaderArrived.countDown();
      CountDownLatch g = gate.get();
      if (g != null) {
        try {
          g.await(10, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
        }
      }
      byte[] payload = body.getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(HttpStatus.OK.code(), payload.length);
      try (var out = exchange.getResponseBody()) {
        out.write(payload);
      }
      exchange.close();
    });
    server.start();
    jwksUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/jwks";
    System.setProperty("jcustos.dev", "true");
  }

  @AfterEach
  void stop() {
    CountDownLatch g = gate.get();
    if (g != null) {
      g.countDown();
    }
    server.stop(0);
    System.clearProperty("jcustos.dev");
  }

  private HttpJwksClient client() {
    return new HttpJwksClient(URI.create(jwksUrl), HttpClient.newHttpClient(), clock);
  }

  private static Optional<PublicKey> findKeyInOtherThread(HttpJwksClient client) throws Exception {
    return CompletableFuture.supplyAsync(() -> client.findKey("k1", JwsAlgorithm.RS256))
        .get(BOUND.toSeconds(), TimeUnit.SECONDS);
  }

  @Test
  @DisplayName("a clock that throws in the fetch is a failed refresh; the next lookup refreshes")
  void throwingClockIsAFailedRefresh() {
    HttpJwksClient client = client();
    clock.nextRuntime.set(new IllegalStateException("clock failed"));
    JwksRefreshResult failed = assertTimeoutPreemptively(BOUND, client::refreshOnce);
    assertEquals(Optional.of("IllegalStateException"), failed.errorClass());
    assertEquals(0, requests.get(), "the fetch stopped at the clock");

    Optional<PublicKey> key = assertTimeoutPreemptively(BOUND, () -> findKeyInOtherThread(client));
    assertTrue(key.isPresent(), "the slot was released, so the lookup refreshed");
    assertEquals(1, requests.get());
  }

  @Test
  @DisplayName("an Error in the fetch is rethrown by the leader and leaves no waiting slot behind")
  void errorReleasesTheSlot() {
    HttpJwksClient client = client();
    clock.nextError.set(new AssertionError("simulated Error in the fetch"));
    assertTimeoutPreemptively(BOUND, () -> assertThrows(AssertionError.class, client::refreshOnce));

    // the failed refresh opened the negative-cache window like any failed refresh
    assertTrue(assertTimeoutPreemptively(BOUND, () -> findKeyInOtherThread(client)).isEmpty());
    assertEquals(0, requests.get(), "no fetch inside the negative-cache window");

    clock.advance(Duration.ofSeconds(31));
    Optional<PublicKey> key = assertTimeoutPreemptively(BOUND, () -> findKeyInOtherThread(client));
    assertTrue(key.isPresent());
    assertEquals(1, requests.get());
  }

  @Test
  @DisplayName("after an Error an explicit refreshOnce() fetches again (operator intervention)")
  void operatorRefreshAfterError() {
    HttpJwksClient client = client();
    clock.nextError.set(new AssertionError("simulated Error in the fetch"));
    assertThrows(AssertionError.class, client::refreshOnce);
    JwksRefreshResult result = assertTimeoutPreemptively(BOUND, client::refreshOnce);
    assertTrue(result.errorClass().isEmpty());
    assertEquals(1, result.keyCount());
    assertEquals(1, requests.get());
  }

  @Test
  @DisplayName("after an Error 16 concurrent lookups all return and share one fetch")
  void concurrentLookupsAfterError() throws Exception {
    HttpJwksClient client = client();
    clock.nextError.set(new AssertionError("simulated Error in the fetch"));
    assertThrows(AssertionError.class, client::refreshOnce);
    clock.advance(Duration.ofSeconds(31));

    CountDownLatch release = new CountDownLatch(1);
    gate.set(release);
    CountDownLatch ready = new CountDownLatch(16);
    ExecutorService pool = Executors.newFixedThreadPool(16);
    try {
      List<Future<Optional<PublicKey>>> lookups = new ArrayList<>();
      for (int i = 0; i < 16; i++) {
        lookups.add(pool.submit(() -> {
          ready.countDown();
          ready.await(BOUND.toSeconds(), TimeUnit.SECONDS);
          return client.findKey("k1", JwsAlgorithm.RS256);
        }));
      }
      assertTrue(leaderArrived.await(BOUND.toSeconds(), TimeUnit.SECONDS));
      Thread.sleep(200);
      release.countDown();
      for (Future<Optional<PublicKey>> lookup : lookups) {
        assertTrue(lookup.get(BOUND.toSeconds(), TimeUnit.SECONDS).isPresent());
      }
    } finally {
      pool.shutdownNow();
    }
    assertEquals(1, requests.get(), "the single flight still holds after the Error");
  }

  @Test
  @DisplayName("a caller waiting on a hanging leader gives up after the bound")
  void followerWaitIsBounded() throws Exception {
    HttpJwksClient client = new HttpJwksClient(URI.create(jwksUrl), HttpClient.newHttpClient(),
        clock, HttpJwksClient.DEFAULT_MAX_STALE, Duration.ofMillis(300));
    CountDownLatch release = new CountDownLatch(1);
    gate.set(release);
    CompletableFuture<JwksRefreshResult> leader = CompletableFuture.supplyAsync(client::refreshOnce);
    assertTrue(leaderArrived.await(BOUND.toSeconds(), TimeUnit.SECONDS));

    JwksRefreshResult follower = assertTimeoutPreemptively(BOUND, client::refreshOnce);
    assertEquals(Optional.of("RefreshWaitTimeout"), follower.errorClass());
    Optional<PublicKey> lookup = assertTimeoutPreemptively(BOUND,
        () -> client.findKey("k1", JwsAlgorithm.RS256));
    assertTrue(lookup.isEmpty(), "no key was ever fetched, so nothing stale may be served");

    release.countDown();
    assertTrue(leader.get(BOUND.toSeconds(), TimeUnit.SECONDS).errorClass().isEmpty());
    assertTrue(client.findKey("k1", JwsAlgorithm.RS256).isPresent());
    assertEquals(1, requests.get());
  }
}
