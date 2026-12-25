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

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.OAuth2Error;
import eu.jsentinel.jcustos.oauth2.api.TokenEndpointClient;
import eu.jsentinel.jcustos.oauth2.api.TokenResponse;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * ER52: two concurrent refreshes with the same refresh token are coalesced instead of revoking
 * the family. The token endpoint is a real JDK {@link HttpServer} on loopback that tolerates
 * reuse (a grace-period authorisation server such as Keycloak or Auth0): it answers every
 * refresh with a new token pair, and each request is held until the test releases it, so both
 * callers are provably inside {@code rotate} at the same time. No mocks.
 */
@DisplayName("RefreshTokenRotator — ER52 concurrent refreshes with the same token are coalesced (no mocks)")
class RefreshTokenRotatorConcurrencyTest {

  private static final Duration WAIT = Duration.ofSeconds(10);

  private HttpServer server;
  private ExecutorService serverThreads;
  private ExecutorService callers;
  private URI tokenEndpoint;
  private final AtomicInteger calls = new AtomicInteger();
  private final CountDownLatch release = new CountDownLatch(1);
  private volatile boolean failRefresh;

  @BeforeEach
  void start() throws IOException {
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/token", exchange -> {
      int n = calls.incrementAndGet();
      try {
        if (!release.await(WAIT.toSeconds(), TimeUnit.SECONDS)) {
          throw new IOException("the test never released the token request");
        }
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new IOException(e);
      }
      HttpStatus status = failRefresh ? HttpStatus.BAD_REQUEST : HttpStatus.OK;
      String json = failRefresh
          ? "{\"error\":\"invalid_grant\"}"
          : "{\"access_token\":\"AT-" + n + "\",\"token_type\":\"Bearer\","
              + "\"refresh_token\":\"RT-" + (n + 1) + "\"}";
      byte[] body = json.getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(status.code(), body.length);
      try (OutputStream os = exchange.getResponseBody()) {
        os.write(body);
      }
    });
    // several handler threads: a request that is held must not queue the next one behind it
    serverThreads = Executors.newCachedThreadPool();
    server.setExecutor(serverThreads);
    server.start();
    tokenEndpoint = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/token");
    callers = Executors.newCachedThreadPool();
    System.setProperty("jcustos.dev", "true");
  }

  @AfterEach
  void stop() {
    release.countDown();
    callers.shutdownNow();
    server.stop(0);
    serverThreads.shutdownNow();
    System.clearProperty("jcustos.dev");
  }

  private TokenEndpointClient httpEndpoint() {
    return new HttpTokenEndpointClient(tokenEndpoint, new ClientAuthentication.NoneAuthentication("rp"),
        HttpClient.newHttpClient());
  }

  /**
   * Starts {@code first}, waits until its token request has reached the endpoint, then starts
   * {@code second} and releases the held request once the second caller is parked - either
   * waiting for the coalesced flight or, without coalescing, inside its own token request.
   */
  private <T> Pair<T> runConcurrently(Supplier<T> first, Supplier<T> second) throws Exception {
    CompletableFuture<T> a = CompletableFuture.supplyAsync(first, callers);
    awaitCondition(() -> calls.get() == 1, "the first refresh never reached the token endpoint");
    AtomicReference<Thread> secondThread = new AtomicReference<>();
    CompletableFuture<T> b = CompletableFuture.supplyAsync(() -> {
      secondThread.set(Thread.currentThread());
      return second.get();
    }, callers);
    awaitCondition(() -> {
      Thread t = secondThread.get();
      return calls.get() == 2
          || t != null && (t.getState() == Thread.State.WAITING
              || t.getState() == Thread.State.TIMED_WAITING);
    }, "the second refresh never parked");
    release.countDown();
    return new Pair<>(a.get(WAIT.toSeconds(), TimeUnit.SECONDS), b.get(WAIT.toSeconds(), TimeUnit.SECONDS));
  }

  private static void awaitCondition(Supplier<Boolean> condition, String message)
      throws InterruptedException {
    long deadline = System.nanoTime() + WAIT.toNanos();
    while (!condition.get()) {
      if (System.nanoTime() > deadline) {
        fail(message);
      }
      Thread.sleep(5);
    }
  }

  private record Pair<T>(T first, T second) { }

  private static OAuth2Error errorOf(Result<TokenResponse, OAuth2Error> result) {
    return result.map(t -> (OAuth2Error) null).getOrElse(e -> e);
  }

  @Test
  @DisplayName("two concurrent refreshes with the same token both succeed with the same new token; the family stays alive")
  void concurrentRefreshesAreCoalesced() throws Exception {
    InMemoryRefreshTokenFamilyStore store = new InMemoryRefreshTokenFamilyStore();
    RefreshTokenRotator rotator = new RefreshTokenRotator(httpEndpoint(), store);
    rotator.registerInitial("fam", SecretValue.ofString("RT-1"));

    Pair<Result<TokenResponse, OAuth2Error>> results = runConcurrently(
        () -> rotator.rotate("fam", SecretValue.ofString("RT-1")),
        () -> rotator.rotate("fam", SecretValue.ofString("RT-1")));

    TokenResponse first = results.first().toOptional().orElseThrow(
        () -> new AssertionError("the first refresh failed: " + errorOf(results.first())));
    TokenResponse second = results.second().toOptional().orElseThrow(
        () -> new AssertionError("the second refresh failed: " + errorOf(results.second())));
    assertFalse(store.isRevoked("fam"), "a second tab must not revoke the family");
    assertEquals(1, calls.get(), "the token endpoint is called once for both refreshes");
    assertEquals(first.accessToken(), second.accessToken());
    SecretValue firstRefresh = first.refreshToken().orElseThrow();
    SecretValue secondRefresh = second.refreshToken().orElseThrow();
    assertArrayEquals("RT-2".toCharArray(), firstRefresh.asChars());
    assertArrayEquals("RT-2".toCharArray(), secondRefresh.asChars());

    // each caller owns its SecretValue: destroying one leaves the other usable
    assertNotSame(firstRefresh, secondRefresh);
    firstRefresh.destroy();
    assertFalse(secondRefresh.isDestroyed(), "the callers must not share one SecretValue");

    // the coalesced outcome is the current token of the family: it rotates on
    Result<TokenResponse, OAuth2Error> next = rotator.rotate("fam", secondRefresh);
    assertArrayEquals("RT-3".toCharArray(),
        next.toOptional().orElseThrow().refreshToken().orElseThrow().asChars());
    assertFalse(store.isRevoked("fam"));
  }

  @Test
  @DisplayName("a replay of the old token after the coalesced flight has finished still revokes the family")
  void sequentialReplayAfterFlightStillRevokes() throws Exception {
    InMemoryRefreshTokenFamilyStore store = new InMemoryRefreshTokenFamilyStore();
    RefreshTokenRotator rotator = new RefreshTokenRotator(httpEndpoint(), store);
    rotator.registerInitial("fam", SecretValue.ofString("RT-1"));
    Pair<Result<TokenResponse, OAuth2Error>> results = runConcurrently(
        () -> rotator.rotate("fam", SecretValue.ofString("RT-1")),
        () -> rotator.rotate("fam", SecretValue.ofString("RT-1")));
    assertTrue(results.first().toOptional().isPresent());
    assertTrue(results.second().toOptional().isPresent());
    int callsAfterFlight = calls.get();

    Result<TokenResponse, OAuth2Error> replay = rotator.rotate("fam", SecretValue.ofString("RT-1"));

    assertInstanceOf(OAuth2Error.RefreshTokenFamilyRevoked.class, errorOf(replay));
    assertTrue(store.isRevoked("fam"), "coalescing is no grace period: a later replay revokes");
    assertEquals(callsAfterFlight, calls.get(), "the replay never reaches the token endpoint");
  }

  @Test
  @DisplayName("an error of the token endpoint during a coalesced flight reaches both callers; the family is not revoked")
  void endpointErrorReachesBothCallers() throws Exception {
    failRefresh = true;
    InMemoryRefreshTokenFamilyStore store = new InMemoryRefreshTokenFamilyStore();
    RefreshTokenRotator rotator = new RefreshTokenRotator(httpEndpoint(), store);
    rotator.registerInitial("fam", SecretValue.ofString("RT-1"));

    Pair<Result<TokenResponse, OAuth2Error>> results = runConcurrently(
        () -> rotator.rotate("fam", SecretValue.ofString("RT-1")),
        () -> rotator.rotate("fam", SecretValue.ofString("RT-1")));

    assertEquals(new OAuth2Error.ProtocolError("invalid_grant"), errorOf(results.first()));
    assertEquals(new OAuth2Error.ProtocolError("invalid_grant"), errorOf(results.second()));
    assertEquals(1, calls.get(), "the token endpoint is called once");
    assertFalse(store.isRevoked("fam"), "a non-reuse error must not revoke the family");

    // nothing was rotated: once the endpoint answers again, the same token still refreshes
    failRefresh = false;
    assertTrue(rotator.rotate("fam", SecretValue.ofString("RT-1")).toOptional().isPresent());
  }

  @Test
  @DisplayName("an exception of the token endpoint during a coalesced flight is thrown to both callers; nothing is rotated")
  void endpointExceptionReachesBothCallers() throws Exception {
    // a JDK dynamic proxy around the real HTTP client: refresh() reaches the held endpoint and
    // then fails as a client whose transport breaks would
    TokenEndpointClient real = httpEndpoint();
    IllegalStateException failure = new IllegalStateException("transport broken");
    TokenEndpointClient breaking = (TokenEndpointClient) Proxy.newProxyInstance(
        TokenEndpointClient.class.getClassLoader(), new Class<?>[]{TokenEndpointClient.class},
        (proxy, method, args) -> {
          Object answer = method.invoke(real, args);
          if (method.getName().equals("refresh")) {
            throw failure;
          }
          return answer;
        });
    InMemoryRefreshTokenFamilyStore store = new InMemoryRefreshTokenFamilyStore();
    RefreshTokenRotator rotator = new RefreshTokenRotator(breaking, store);
    rotator.registerInitial("fam", SecretValue.ofString("RT-1"));

    Pair<Throwable> thrown = runConcurrently(
        () -> thrownBy(() -> rotator.rotate("fam", SecretValue.ofString("RT-1"))),
        () -> thrownBy(() -> rotator.rotate("fam", SecretValue.ofString("RT-1"))));

    assertSame(failure, thrown.first());
    assertSame(failure, thrown.second());
    assertEquals(1, calls.get(), "the token endpoint is called once");
    assertFalse(store.isRevoked("fam"));
    // the flight is gone: the next call runs on its own and fails the same way, not as a replay
    assertThrows(IllegalStateException.class, () -> rotator.rotate("fam", SecretValue.ofString("RT-1")));
    assertFalse(store.isRevoked("fam"), "the token was never rotated, so it is still current");
  }

  private static Throwable thrownBy(Runnable action) {
    try {
      action.run();
      return null;
    } catch (RuntimeException e) {
      return e;
    }
  }
}
