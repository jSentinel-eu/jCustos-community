/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.propagation.oidc.cache;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.OutboundCall;
import eu.jsentinel.jcustos.propagation.oidc.StubTokenEndpoint;
import eu.jsentinel.jcustos.propagation.oidc.cache.TokenExchangeCache.CachedEntry;
import eu.jsentinel.jcustos.propagation.oidc.strategy.TokenExchangeStrategy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;

import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC075 (CWE-367, CWE-770): the bound of {@link InMemoryTokenExchangeCache} holds under
 * concurrent {@code put} calls. Until 00.87.00 check, eviction and insertion were separate
 * operations on a concurrent map; 16 threads with 32 000 keys left some 25 000 entries in a cache
 * bounded to 100. Real caches, real platform threads, JDK clocks and a JDK {@code HttpServer} on
 * loopback; no mocks.
 */
@DisplayName("SC075 - InMemoryTokenExchangeCache keeps its bound under concurrency")
class InMemoryTokenExchangeCacheConcurrencyTest {

  private static final Instant T = Instant.parse("2026-12-28T12:00:00Z");

  @RepeatedTest(20)
  @DisplayName("16 threads with 2 000 keys each leave exactly 100 entries in a cache bounded to 100")
  void boundHoldsUnderConcurrency() throws Exception {
    InMemoryTokenExchangeCache cache = new InMemoryTokenExchangeCache(Clock.systemUTC(), 0, 100);
    Instant expiry = Instant.now().plusSeconds(3_600);

    runConcurrently(16, thread -> {
      for (int i = 0; i < 2_000; i++) {
        cache.put("t" + thread + "-" + i, new CachedEntry("token", expiry));
      }
    });

    assertEquals(100, cache.size(), "no entry expired, so the cache is exactly full");
  }

  @Test
  @DisplayName("the default bound holds for 8 threads with 10 000 keys each")
  void defaultBoundHolds() throws Exception {
    InMemoryTokenExchangeCache cache = new InMemoryTokenExchangeCache();
    Instant expiry = Instant.now().plusSeconds(3_600);

    runConcurrently(8, thread -> {
      for (int i = 0; i < 10_000; i++) {
        cache.put("t" + thread + "-" + i, new CachedEntry("token", expiry));
      }
    });

    assertTrue(cache.size() <= InMemoryTokenExchangeCache.DEFAULT_MAX_ENTRIES,
        "size " + cache.size());
  }

  @Test
  @DisplayName("at the bound every expired entry goes first, not only one")
  void expiredEntriesGoFirst() {
    InMemoryTokenExchangeCache cache =
        new InMemoryTokenExchangeCache(Clock.fixed(T, ZoneOffset.UTC), 0, 3);
    cache.put("old1", new CachedEntry("o1", T.minusSeconds(1)));
    cache.put("old2", new CachedEntry("o2", T.minusSeconds(2)));
    cache.put("live", new CachedEntry("l", T.plusSeconds(3_600)));

    cache.put("fresh", new CachedEntry("f", T.plusSeconds(7_200)));

    assertEquals(2, cache.size());
    assertTrue(cache.get("live").isPresent());
    assertTrue(cache.get("fresh").isPresent());
  }

  @Test
  @DisplayName("the soonest expiry is evicted; overwriting a key keeps map and index consistent")
  void soonestExpiryIsEvicted() {
    InMemoryTokenExchangeCache cache =
        new InMemoryTokenExchangeCache(Clock.fixed(T, ZoneOffset.UTC), 0, 2);
    cache.put("a", new CachedEntry("a1", T.plusSeconds(3_600)));
    cache.put("b", new CachedEntry("b1", T.plusSeconds(7_200)));
    cache.put("a", new CachedEntry("a2", T.plusSeconds(10_800)));
    assertEquals(2, cache.size(), "overwriting evicts nothing");

    cache.put("c", new CachedEntry("c1", T.plusSeconds(14_400)));

    assertTrue(cache.get("b").isEmpty(), "b expires soonest and makes room");
    assertEquals("a2", cache.get("a").orElseThrow().accessToken());
    assertTrue(cache.get("c").isPresent());
    assertEquals(2, cache.size());
  }

  @Test
  @DisplayName("concurrent get of expired entries and put keep the bound; clear empties map and index")
  void concurrentGetPutAndClear() throws Exception {
    InMemoryTokenExchangeCache cache =
        new InMemoryTokenExchangeCache(Clock.fixed(T, ZoneOffset.UTC), 0, 100);

    runConcurrently(16, thread -> {
      for (int i = 0; i < 1_000; i++) {
        if (thread % 2 == 0) {
          cache.put("expired-" + thread + "-" + i, new CachedEntry("x", T.minusSeconds(1)));
        } else {
          cache.put("live-" + thread + "-" + i, new CachedEntry("l", T.plusSeconds(3_600)));
          cache.get("expired-" + (thread - 1) + "-" + i);
        }
      }
    });
    assertTrue(cache.size() <= 100, "size " + cache.size());

    cache.clear();
    assertEquals(0, cache.size());
    for (int i = 0; i < 200; i++) {
      cache.put("k" + i, new CachedEntry("v", T.plusSeconds(3_600)));
    }
    assertEquals(100, cache.size(), "the index was cleared with the map");
  }

  @Test
  @DisplayName("put refuses a null key, value or expiry")
  void putRejectsNulls() {
    InMemoryTokenExchangeCache cache = new InMemoryTokenExchangeCache();
    assertThrows(NullPointerException.class,
        () -> cache.put(null, new CachedEntry("v", T)));
    assertThrows(NullPointerException.class, () -> cache.put("k", null));
    assertThrows(NullPointerException.class, () -> cache.put("k", new CachedEntry("v", null)));
    assertEquals(0, cache.size());
  }

  @Test
  @DisplayName("end to end: 16 threads resolving 20 tokens each keep a cache of 10 within its bound")
  void boundHoldsThroughTheStrategy() throws Exception {
    System.setProperty("jcustos.dev", "true");
    StubTokenEndpoint stub = new StubTokenEndpoint();
    try {
      stub.respondWith(new StubTokenEndpoint.Response(HttpStatus.OK.code(),
          "{\"access_token\":\"minted\",\"token_type\":\"Bearer\","
              + "\"issued_token_type\":\"urn:ietf:params:oauth:token-type:access_token\","
              + "\"expires_in\":3600}"));
      InMemoryTokenExchangeCache cache = new InMemoryTokenExchangeCache(Clock.systemUTC(), 30, 10);
      TokenExchangeStrategy strategy = new TokenExchangeStrategy(stub.tokenEndpoint(), "cid",
          "csecret", HttpClient.newHttpClient(), cache);

      runConcurrently(16, thread -> {
        for (int i = 0; i < 20; i++) {
          strategy.resolve(new OutboundCall("svc", "m", "api.example.com", Map.of()),
              Optional.of(new BearerToken("subject-" + thread + "-" + i)));
        }
      });

      assertTrue(cache.size() <= 10, "size " + cache.size());
    } finally {
      stub.stop();
    }
  }

  private interface ThreadBody {
    void run(int thread) throws Exception;
  }

  private static void runConcurrently(int threads, ThreadBody body) throws Exception {
    CountDownLatch start = new CountDownLatch(1);
    AtomicReference<Throwable> failure = new AtomicReference<>();
    List<Thread> workers = new ArrayList<>();
    for (int t = 0; t < threads; t++) {
      int thread = t;
      Thread worker = Thread.ofPlatform().start(() -> {
        try {
          start.await();
          body.run(thread);
        } catch (Throwable e) {
          failure.compareAndSet(null, e);
        }
      });
      workers.add(worker);
    }
    start.countDown();
    for (Thread worker : workers) {
      worker.join();
    }
    assertNull(failure.get(), () -> "a worker failed: " + failure.get());
  }
}
