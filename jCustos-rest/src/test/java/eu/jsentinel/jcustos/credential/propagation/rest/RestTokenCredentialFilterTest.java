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
package eu.jsentinel.jcustos.credential.propagation.rest;

import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.rest.RestRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("RestTokenCredentialFilter")
class RestTokenCredentialFilterTest {

  private final TokenCredentialStore store = new ThreadLocalTokenCredentialStore();
  private final RestTokenCredentialFilter filter = new RestTokenCredentialFilter(store);

  @AfterEach
  void cleanup() { store.clear(); }

  @Test
  @DisplayName("Inbound Bearer is bound during the handler, cleared after")
  void boundDuringHandler() {
    RestRequest req = stubRequest(Map.of("Authorization", "Bearer abc123"));
    AtomicReference<Optional<TokenCredential>> observed = new AtomicReference<>();
    filter.runWithCredential(req, () -> observed.set(store.current()));
    assertEquals("abc123",
        ((BearerToken) observed.get().orElseThrow()).value(),
        "handler must observe the bound credential");
    assertTrue(store.current().isEmpty(),
        "store must be cleared after the handler returns");
  }

  @Test
  @DisplayName("No Authorization header leaves the store empty")
  void noAuthorization() {
    RestRequest req = stubRequest(Map.of());
    AtomicReference<Optional<TokenCredential>> observed = new AtomicReference<>();
    filter.runWithCredential(req, () -> observed.set(store.current()));
    assertTrue(observed.get().isEmpty());
    assertTrue(store.current().isEmpty());
  }

  @Test
  @DisplayName("Handler throws → store still cleared in finally")
  void clearedOnException() {
    RestRequest req = stubRequest(Map.of("Authorization", "Bearer abc"));
    assertThrows(RuntimeException.class,
        () -> filter.runWithCredential(req, () -> { throw new RuntimeException("boom"); }));
    assertTrue(store.current().isEmpty(),
        "store must be cleared even if the handler throws");
  }

  /**
   * SB61 (CWE-488, CWE-226): the slot is a {@code ThreadLocal}, and a server reuses its worker
   * threads. A credential an earlier request left on the worker - a subject resolver that bound
   * it before the request was refused, say - must never be visible to the handler of a request
   * that brings no usable bearer token of its own. A single-thread executor stands in for the
   * pooled worker thread.
   */
  @Nested
  @DisplayName("SB61 - the scope starts on entry, on a reused worker thread")
  class EntryState {

    private static final String LEFT_OVER = "synthetic-token-of-user-A";

    private final ExecutorService worker = Executors.newSingleThreadExecutor();

    @AfterEach
    void stopWorker() throws InterruptedException {
      worker.submit(store::clear);
      worker.shutdown();
      assertTrue(worker.awaitTermination(5, TimeUnit.SECONDS));
    }

    static List<Arguments> requestsWithoutUsableBearer() {
      return List.of(
          Arguments.of("no Authorization header", stubRequest(Map.of())),
          Arguments.of("Authorization on two lines", twoAuthorizationLines()),
          Arguments.of("Authorization: Basic", stubRequest(
              Map.of("Authorization", "Basic dXNlcjpwYXNzd29yZA=="))));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("requestsWithoutUsableBearer")
    @DisplayName("a request without a usable bearer runs its handler with an empty slot")
    void requestWithoutUsableBearer_startsWithAnEmptySlot(String form, RestRequest request)
        throws Exception {
      Observation observation = onWorker(request, () -> { });

      assertTrue(observation.inHandler().isEmpty(),
          form + ": the handler saw the credential an earlier request left on the thread");
      assertTrue(observation.afterwards().isEmpty(), form + ": slot not cleared afterwards");
    }

    @Test
    @DisplayName("control: a request with its own bearer sees its own token, not the left-over one")
    void requestWithOwnBearer_seesItsOwnToken() throws Exception {
      Observation observation = onWorker(
          stubRequest(Map.of("Authorization", "Bearer synthetic-token-of-user-B")), () -> { });

      assertEquals("synthetic-token-of-user-B", observation.inHandler().orElseThrow().value());
      assertTrue(observation.afterwards().isEmpty());
    }

    @Test
    @DisplayName("a handler that throws still leaves an empty slot behind")
    void throwingHandler_leavesAnEmptySlot() throws Exception {
      Observation observation = onWorker(stubRequest(Map.of()), () -> {
        throw new IllegalStateException("handler failed");
      });

      assertTrue(observation.inHandler().isEmpty());
      assertEquals(IllegalStateException.class, observation.failure().getClass());
      assertTrue(observation.afterwards().isEmpty(), "slot not cleared after a failing handler");
    }

    /** Leaves user A's credential on the worker, then runs one request through the filter. */
    private Observation onWorker(RestRequest request, Runnable work) throws Exception {
      Future<Observation> result = worker.submit(() -> {
        store.bind(new BearerToken(LEFT_OVER));
        AtomicReference<Optional<TokenCredential>> inHandler =
            new AtomicReference<>(Optional.empty());
        RuntimeException failure = null;
        try {
          filter.runWithCredential(request, () -> {
            inHandler.set(store.current());
            work.run();
          });
        } catch (RuntimeException thrown) {
          failure = thrown;
        }
        return new Observation(inHandler.get(), store.current(), failure);
      });
      return result.get(5, TimeUnit.SECONDS);
    }
  }

  private record Observation(Optional<TokenCredential> inHandler,
                             Optional<TokenCredential> afterwards,
                             RuntimeException failure) {
  }

  /** JS-SEC-113: {@code Authorization} sent on two lines - the extractor yields no token. */
  private static RestRequest twoAuthorizationLines() {
    return new RestRequest() {
      @Override public String method() { return "GET"; }
      @Override public String path() { return "/x"; }
      @Override public Map<String, String> headers() {
        return Map.of("Authorization", "Bearer synthetic-token-of-user-C");
      }
      @Override public List<String> headerValues(String name) {
        return "authorization".equalsIgnoreCase(name)
            ? List.of("Bearer synthetic-token-of-user-C", "Bearer synthetic-token-of-user-D")
            : List.of();
      }
      @Override public Map<String, String> queryParameters() { return Map.of(); }
      @Override public String toString() { return "two Authorization lines"; }
    };
  }

  private static RestRequest stubRequest(Map<String, String> headers) {
    return new RestRequest() {
      @Override public String method() { return "GET"; }
      @Override public String path() { return "/x"; }
      @Override public Map<String, String> headers() { return headers; }
      @Override public Map<String, String> queryParameters() { return Map.of(); }
    };
  }
}
