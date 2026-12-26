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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.HeaderValue;
import eu.jsentinel.jcustos.credential.propagation.OidcAccessToken;
import eu.jsentinel.jcustos.credential.propagation.OutboundCall;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.propagation.oidc.cache.InMemoryTokenExchangeCache;
import eu.jsentinel.jcustos.propagation.oidc.cache.TokenExchangeCache;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * SL192 (CWE-488) and SL193 (CWE-613), no mocks: JDK {@link HttpServer} token endpoints on
 * loopback that count their calls, real strategies and a real {@link InMemoryTokenExchangeCache}.
 *
 * <ul>
 *   <li>SL192: strategies that share one cache never read each other's tokens, and the
 *       client-credentials key separates audience {@code a|b} from audience {@code a} with scope
 *       {@code b|}; no key carries the subject token in clear text.</li>
 *   <li>SL193: a subject token whose known expiry has passed is neither exchanged nor served from
 *       the cache, and a cache entry never outlives the subject token.</li>
 * </ul>
 */
@DisplayName("OIDC strategies — cache isolation (SL192) and subject-token expiry (SL193)")
class StrategyCacheIsolationAndExpiryTest {

  private static final Instant START = Instant.parse("2026-12-26T10:00:00Z");
  private static final String CONTENT_TYPE = "Content-Type";

  private HttpServer server;
  private final AtomicInteger callsA = new AtomicInteger();
  private final AtomicInteger callsB = new AtomicInteger();
  private final AtomicInteger mintedForA = new AtomicInteger();
  private final AtomicInteger mintedForB = new AtomicInteger();

  @BeforeEach
  void start() throws IOException {
    System.setProperty("jcustos.dev", "true");
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/a/token", exchange -> {
      callsA.incrementAndGet();
      answer(exchange, "TOKEN-A-" + mintedForA.incrementAndGet());
    });
    server.createContext("/b/token", exchange -> {
      callsB.incrementAndGet();
      answer(exchange, "TOKEN-B-" + mintedForB.incrementAndGet());
    });
    server.start();
  }

  @AfterEach
  void stop() {
    server.stop(0);
    System.clearProperty("jcustos.dev");
  }

  private static void answer(com.sun.net.httpserver.HttpExchange exchange, String token) throws IOException {
    exchange.getRequestBody().readAllBytes();
    byte[] body = ("{\"access_token\":\"" + token + "\",\"token_type\":\"Bearer\",\"expires_in\":3600}")
        .getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set(CONTENT_TYPE, MediaType.APPLICATION_JSON.mime());
    exchange.sendResponseHeaders(HttpStatus.OK.code(), body.length);
    try (OutputStream os = exchange.getResponseBody()) {
      os.write(body);
    }
  }

  private URI endpoint(String realm) {
    return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/" + realm + "/token");
  }

  private static ClientAuthentication backend() {
    return new ClientAuthentication.ClientSecretPost("backend", SecretValue.ofString("s3cret"));
  }

  private static OutboundCall call(String audience, Map<String, String> hints) {
    return new OutboundCall("billing", "charge", audience, hints);
  }

  private static String bearer(Optional<HeaderValue> header) {
    return header.orElseThrow().value();
  }

  // ---- SL192 -----------------------------------------------------------------------------------

  @Test
  @DisplayName("SL192: two client-credentials strategies on one cache, same client id, each get their own token")
  void clientCredentialsStrategiesDoNotShareTokens() {
    TokenExchangeCache shared = new InMemoryTokenExchangeCache();
    HttpClient http = HttpClient.newHttpClient();
    ClientCredentialsStrategy tenantA =
        new ClientCredentialsStrategy(endpoint("a"), backend(), http, shared, "service-tenant-a");
    ClientCredentialsStrategy tenantB =
        new ClientCredentialsStrategy(endpoint("b"), backend(), http, shared, "service-tenant-b");
    OutboundCall call = call("billing-api", Map.of("scope", "read"));

    assertEquals("Bearer TOKEN-A-1", bearer(tenantA.resolve(call, Optional.empty())));
    assertEquals("Bearer TOKEN-B-1", bearer(tenantB.resolve(call, Optional.empty())));
    assertEquals("Bearer TOKEN-A-1", bearer(tenantA.resolve(call, Optional.empty())), "A hits its own entry");
    assertEquals("Bearer TOKEN-B-1", bearer(tenantB.resolve(call, Optional.empty())), "B hits its own entry");
    assertEquals(1, callsA.get());
    assertEquals(1, callsB.get());
  }

  @Test
  @DisplayName("SL192: two token-exchange strategies on one cache, same subject and audience, each get their own token")
  void tokenExchangeStrategiesDoNotShareTokens() {
    TokenExchangeCache shared = new InMemoryTokenExchangeCache();
    HttpClient http = HttpClient.newHttpClient();
    TokenExchangeStrategy viaA = new TokenExchangeStrategy(endpoint("a"),
        new ClientAuthentication.ClientSecretPost("client-a", SecretValue.ofString("x")), http, shared);
    TokenExchangeStrategy viaB = new TokenExchangeStrategy(endpoint("b"),
        new ClientAuthentication.ClientSecretPost("client-b", SecretValue.ofString("y")), http, shared);
    Optional<TokenCredential> inbound = Optional.of(new BearerToken("subject-access-token"));
    OutboundCall call = call("billing-api", Map.of());

    assertEquals("Bearer TOKEN-A-1", bearer(viaA.resolve(call, inbound)));
    assertEquals("Bearer TOKEN-B-1", bearer(viaB.resolve(call, inbound)));
    assertEquals("Bearer TOKEN-A-1", bearer(viaA.resolve(call, inbound)));
    assertEquals("Bearer TOKEN-B-1", bearer(viaB.resolve(call, inbound)));
    assertEquals(1, callsA.get());
    assertEquals(1, callsB.get());
  }

  @Test
  @DisplayName("SL192: audience 'a|b' with no scope and audience 'a' with scope 'b|' are two cache entries")
  void separatorDoesNotCollide() {
    ClientCredentialsStrategy strategy = new ClientCredentialsStrategy(endpoint("a"), backend(),
        HttpClient.newHttpClient(), new InMemoryTokenExchangeCache(), "service");
    String first = bearer(strategy.resolve(call("a|b", Map.of()), Optional.empty()));
    String second = bearer(strategy.resolve(call("a", Map.of("scope", "b|")), Optional.empty()));
    assertNotEquals(first, second);
    assertEquals(2, callsA.get());
  }

  @Test
  @DisplayName("SL192: no cache key carries the subject token or the client id in clear text")
  void keysAreOpaque() {
    RecordingCache recording = new RecordingCache();
    String subject = "subject-access-token-with-a-recognisable-value";
    new TokenExchangeStrategy(endpoint("a"), backend(), HttpClient.newHttpClient(), recording)
        .resolve(call("billing-api", Map.of()), Optional.of(new BearerToken(subject)));
    new ClientCredentialsStrategy(endpoint("a"), backend(), HttpClient.newHttpClient(), recording, "svc")
        .resolve(call("billing-api", Map.of()), Optional.empty());
    assertFalse(recording.keys.isEmpty());
    for (String key : recording.keys) {
      assertFalse(key.contains(subject), "subject token in key " + key);
      assertFalse(key.contains("backend"), "client id in key " + key);
      assertTrue(key.matches("(cc|tx):[0-9a-f]{64}"), "opaque key " + key);
    }
  }

  /** A real cache that also records every key it is asked for. */
  private static final class RecordingCache implements TokenExchangeCache {
    final List<String> keys = new CopyOnWriteArrayList<>();
    private final Map<String, CachedEntry> entries = new ConcurrentHashMap<>();

    @Override
    public Optional<CachedEntry> get(String key) {
      keys.add(key);
      return Optional.ofNullable(entries.get(key));
    }

    @Override
    public void put(String key, CachedEntry value) {
      keys.add(key);
      entries.put(key, value);
    }

    @Override
    public void clear() {
      entries.clear();
    }
  }

  // ---- SL193 -----------------------------------------------------------------------------------

  /** A clock the test moves forward. */
  private static final class MutableClock extends Clock {
    private volatile Instant now;

    MutableClock(Instant now) {
      this.now = now;
    }

    void advance(Duration by) {
      now = now.plus(by);
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }

  private static OidcAccessToken expiringAt(Instant expiresAt) {
    return new OidcAccessToken("subject-access-token", Optional.of(expiresAt), Optional.empty(),
        Optional.empty(), Optional.empty());
  }

  @Test
  @DisplayName("SL193: after the subject token expires, resolve fails hard and the endpoint is not asked again")
  void expiredSubjectTokenIsNotServedFromTheCache() {
    MutableClock clock = new MutableClock(START);
    InMemoryTokenExchangeCache cache = new InMemoryTokenExchangeCache(clock, 0);
    TokenExchangeStrategy strategy =
        new TokenExchangeStrategy(endpoint("a"), backend(), HttpClient.newHttpClient(), cache, clock);
    Optional<TokenCredential> inbound = Optional.of(expiringAt(START.plusSeconds(300)));
    OutboundCall call = call("billing-api", Map.of());

    assertEquals("Bearer TOKEN-A-1", bearer(strategy.resolve(call, inbound)));
    assertEquals(1, callsA.get());

    clock.advance(Duration.ofSeconds(301));
    JCustosPropagationException thrown =
        assertThrows(JCustosPropagationException.class, () -> strategy.resolve(call, inbound));
    assertEquals(TokenExchangeStrategy.SUBJECT_TOKEN_EXPIRED, thrown.getMessage());
    assertEquals(1, callsA.get(), "the token endpoint is not asked for an expired subject token");
  }

  @Test
  @DisplayName("SL193: the cache entry ends with the subject token, although expires_in was 3600")
  void cacheEntryIsCappedAtTheSubjectExpiry() {
    MutableClock clock = new MutableClock(START);
    RecordingCache recording = new RecordingCache();
    InMemoryTokenExchangeCache cache = new InMemoryTokenExchangeCache(clock, 0);
    TokenExchangeCache both = new TokenExchangeCache() {
      @Override
      public Optional<CachedEntry> get(String key) {
        recording.get(key);
        return cache.get(key);
      }

      @Override
      public void put(String key, CachedEntry value) {
        recording.put(key, value);
        cache.put(key, value);
      }

      @Override
      public void clear() {
        cache.clear();
      }
    };
    new TokenExchangeStrategy(endpoint("a"), backend(), HttpClient.newHttpClient(), both, clock)
        .resolve(call("billing-api", Map.of()), Optional.of(expiringAt(START.plusSeconds(300))));
    String key = recording.keys.getLast();
    assertEquals(START.plusSeconds(300), recording.entries.get(key).expiresAt());
    assertTrue(cache.get(key).isPresent());
    clock.advance(Duration.ofSeconds(300));
    assertTrue(cache.get(key).isEmpty(), "the entry is gone once the subject token has expired");
  }

  @Test
  @DisplayName("SL193 control: a credential without a known expiry is still exchanged and served from the cache")
  void credentialWithoutExpiryIsUnchanged() {
    MutableClock clock = new MutableClock(START);
    TokenExchangeStrategy strategy = new TokenExchangeStrategy(endpoint("a"), backend(),
        HttpClient.newHttpClient(), new InMemoryTokenExchangeCache(clock, 0), clock);
    Optional<TokenCredential> inbound = Optional.of(new BearerToken("no-expiry-known"));
    OutboundCall call = call("billing-api", Map.of());
    assertEquals("Bearer TOKEN-A-1", bearer(strategy.resolve(call, inbound)));
    clock.advance(Duration.ofMinutes(30));
    assertEquals("Bearer TOKEN-A-1", bearer(strategy.resolve(call, inbound)));
    assertEquals(1, callsA.get());
  }
}
