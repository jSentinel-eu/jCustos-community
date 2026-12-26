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
package eu.jsentinel.jcustos.ratelimiting;

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RateLimitExceeded;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL017 (CWE-770, CWE-400): a {@link RateLimitKey} bounds its scope, so the key bound of a
 * rate-limit store is a memory bound and a throttled request copies no scope of any length into
 * the audit. Real policy, real store, a collecting audit service, a fixed clock and, end to end,
 * a JDK {@link HttpServer} on loopback.
 */
@DisplayName("SL017 - RateLimitKey bounds its scope; store keys and audit events stay small")
class RateLimitKeyScopeBoundTest {

  private static final Instant T0 = Instant.parse("2026-12-26T10:00:00Z");
  private static final Duration WINDOW = Duration.ofMinutes(1);
  private static final String SUBJECT = "subject:";

  /** Collects the published events. */
  private static final class Audit implements JCustosAuditService {
    final List<RateLimitExceeded> events = new CopyOnWriteArrayList<>();

    @Override
    public void publish(AuditEvent event) {
      events.add(assertInstanceOf(RateLimitExceeded.class, event));
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }
  }

  private static InMemoryRateLimitPolicy policy(InMemoryRateLimitStore store, Audit audit) {
    return new InMemoryRateLimitPolicy(store, audit, 1, WINDOW, Clock.fixed(T0, ZoneOffset.UTC));
  }

  @Test
  @DisplayName("a throttled scope of 1 000 000 characters is audited and stored in bounded form")
  void overlongScopeIsBoundedInAuditAndStore() {
    InMemoryRateLimitStore store = new InMemoryRateLimitStore();
    Audit audit = new Audit();
    InMemoryRateLimitPolicy policy = policy(store, audit);
    RateLimitKey key = new RateLimitKey(TenantId.DEFAULT, SUBJECT + "a".repeat(1_000_000));

    assertInstanceOf(RateLimitDecision.Allowed.class, policy.tryAcquire(key));
    assertInstanceOf(RateLimitDecision.Throttled.class, policy.tryAcquire(key));
    policy.flushAudit();

    assertEquals(1, audit.events.size(), "one throttle, one event: " + audit.events.size());
    RateLimitExceeded event = audit.events.get(0);
    assertTrue(event.scope().length() <= RateLimitKey.MAX_SCOPE_LENGTH, event.scope());
    assertTrue(event.subjectId().length() <= RateLimitKey.MAX_SCOPE_LENGTH, event.subjectId());
    assertTrue(event.scope().startsWith(SUBJECT + RateLimitKey.OVERLONG_SCOPE_MARKER),
        "the dimension stays readable: " + event.scope());
    assertTrue(event.subjectId().startsWith(RateLimitKey.OVERLONG_SCOPE_MARKER), event.subjectId());

    int namespace = policy.bucketNamespace().length();
    RateLimitKey storeKey = policy.storeKey(key);
    assertTrue(storeKey.scope().length() <= RateLimitKey.MAX_SCOPE_LENGTH + namespace,
        storeKey.scope());
    assertTrue(storeKey.scope().startsWith(policy.bucketNamespace()), storeKey.scope());
    for (RateLimitKey tracked : store.trackedKeys()) {
      assertTrue(tracked.scope().length() <= RateLimitKey.MAX_SCOPE_LENGTH + namespace,
          "the store keeps a bounded key: " + tracked.scope().length());
    }
  }

  @Test
  @DisplayName("two long scopes with the same beginning are throttled independently")
  void longScopesWithSamePrefixDoNotCollapse() {
    InMemoryRateLimitPolicy policy = policy(new InMemoryRateLimitStore(), new Audit());
    String common = SUBJECT + "b".repeat(10_000);
    RateLimitKey first = new RateLimitKey(TenantId.DEFAULT, common + "-1");
    RateLimitKey second = new RateLimitKey(TenantId.DEFAULT, common + "-2");

    assertNotEquals(first, second);
    assertInstanceOf(RateLimitDecision.Allowed.class, policy.tryAcquire(first));
    assertInstanceOf(RateLimitDecision.Allowed.class, policy.tryAcquire(second),
        "a bounded scope must not fall together with another one");
    assertInstanceOf(RateLimitDecision.Throttled.class, policy.tryAcquire(first));
  }

  @Test
  @DisplayName("a scope of exactly MAX_SCOPE_LENGTH is kept literally, one more character is bounded")
  void boundIsExact() {
    String atBound = "ip:" + "c".repeat(RateLimitKey.MAX_SCOPE_LENGTH - 3);
    String overBound = atBound + "c";

    assertEquals(atBound, new RateLimitKey(null, atBound).scope());
    String bounded = new RateLimitKey(null, overBound).scope();
    assertNotEquals(overBound, bounded);
    assertTrue(bounded.startsWith("ip:" + RateLimitKey.OVERLONG_SCOPE_MARKER), bounded);
    assertEquals("ip:".length() + RateLimitKey.OVERLONG_SCOPE_MARKER.length() + 64,
        bounded.length(), bounded);
  }

  @Test
  @DisplayName("the bound is idempotent, also for a namespaced store key and a throttle key")
  void boundIsAFixedPoint() {
    RateLimitKey bounded = new RateLimitKey(new TenantId("acme"), SUBJECT + "d".repeat(5_000));
    assertEquals(bounded, new RateLimitKey(bounded.tenant(), bounded.scope()));

    InMemoryRateLimitPolicy policy = policy(new InMemoryRateLimitStore(), new Audit());
    RateLimitKey storeKey = policy.storeKey(bounded);
    assertEquals(policy.bucketNamespace() + bounded.scope(), storeKey.scope(),
        "a scope behind the namespace is not bounded a second time");
    assertEquals(storeKey, new RateLimitKey(storeKey.tenant(), storeKey.scope()));

    String throttle = policy.bucketNamespace() + InMemoryRateLimitPolicy.THROTTLE_SCOPE_PREFIX
        + "e".repeat(RateLimitKey.MAX_SCOPE_LENGTH);
    RateLimitKey throttleKey = new RateLimitKey(null, throttle);
    assertTrue(throttleKey.scope().startsWith(policy.bucketNamespace()
        + InMemoryRateLimitPolicy.THROTTLE_SCOPE_PREFIX + RateLimitKey.OVERLONG_SCOPE_MARKER),
        throttleKey.scope());
    assertEquals(throttleKey, new RateLimitKey(null, throttleKey.scope()));
  }

  @Test
  @DisplayName("a dimension beyond MAX_KEPT_DIMENSION_LENGTH and a scope without a colon are bounded to the digest")
  void farColonIsNotKept() {
    String far = "f".repeat(RateLimitKey.MAX_KEPT_DIMENSION_LENGTH) + ":" + "g".repeat(1_000);
    assertTrue(new RateLimitKey(null, far).scope().startsWith(RateLimitKey.OVERLONG_SCOPE_MARKER));
    String none = "h".repeat(1_000);
    assertTrue(new RateLimitKey(null, none).scope().startsWith(RateLimitKey.OVERLONG_SCOPE_MARKER));
  }

  @Test
  @DisplayName("1 000 scopes of 100 000 characters keep the store within entries times the key bound")
  void storeMemoryIsBounded() {
    InMemoryRateLimitStore store = new InMemoryRateLimitStore();
    InMemoryRateLimitPolicy policy = policy(store, new Audit());
    String filler = "x".repeat(100_000);
    for (int i = 0; i < 1_000; i++) {
      policy.tryAcquire(new RateLimitKey(TenantId.DEFAULT, SUBJECT + i + filler));
    }

    List<RateLimitKey> tracked = store.trackedKeys();
    assertEquals(1_000, tracked.size());
    long total = tracked.stream().mapToLong(key -> key.scope().length()).sum();
    long bound = 1_000L * (RateLimitKey.MAX_SCOPE_LENGTH + policy.bucketNamespace().length());
    assertTrue(total < bound, total + " code units held, bound " + bound);
  }

  @Test
  @DisplayName("a policy id that makes the namespace longer than MAX_NAMESPACE_LENGTH is refused")
  void overlongPolicyIdIsRefused() {
    InMemoryRateLimitPolicy policy = policy(new InMemoryRateLimitStore(), new Audit());
    String fits = "i".repeat(RateLimitKey.MAX_NAMESPACE_LENGTH - 7);
    assertEquals(RateLimitKey.MAX_NAMESPACE_LENGTH,
        policy.withPolicyId(fits).bucketNamespace().length());
    assertThrows(IllegalArgumentException.class, () -> policy.withPolicyId(fits + "i"));

    InMemoryRateLimitPolicy named = policy.withPolicyId(fits);
    RateLimitKey storeKey = named.storeKey(new RateLimitKey(null, SUBJECT + "j".repeat(9_999)));
    assertTrue(storeKey.scope().startsWith(named.bucketNamespace()),
        "the longest namespace stays in front of the bounded scope: " + storeKey.scope());
  }

  @Test
  @DisplayName("end to end: long user names from a request body produce only bounded audit events")
  void endToEndOverLoopback() throws Exception {
    InMemoryRateLimitStore store = new InMemoryRateLimitStore();
    Audit audit = new Audit();
    InMemoryRateLimitPolicy policy = policy(store, audit);
    HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/login", exchange -> {
      String username;
      try (InputStream body = exchange.getRequestBody()) {
        username = new String(body.readAllBytes(), StandardCharsets.UTF_8);
      }
      RateLimitDecision decision = policy.tryAcquire(new RateLimitKey(TenantId.DEFAULT, SUBJECT + username));
      HttpStatus status = decision instanceof RateLimitDecision.Allowed
          ? HttpStatus.NO_CONTENT
          : HttpStatus.TOO_MANY_REQUESTS;
      exchange.sendResponseHeaders(status.code(), -1);
      exchange.close();
    });
    server.start();
    try (HttpClient client = HttpClient.newHttpClient()) {
      URI uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/login");
      String name = "k".repeat(200_000);
      int throttled = 0;
      for (int i = 0; i < 3; i++) {
        HttpResponse<Void> response = client.send(HttpRequest.newBuilder(uri)
            .POST(HttpRequest.BodyPublishers.ofString(name)).build(),
            HttpResponse.BodyHandlers.discarding());
        if (response.statusCode() == HttpStatus.TOO_MANY_REQUESTS.code()) {
          throttled++;
        }
      }
      assertEquals(2, throttled);
    } catch (IOException | InterruptedException failure) {
      throw new AssertionError(failure);
    } finally {
      server.stop(0);
    }
    policy.flushAudit();

    assertFalse(audit.events.isEmpty());
    for (RateLimitExceeded event : audit.events) {
      assertTrue(event.scope().length() <= RateLimitKey.MAX_SCOPE_LENGTH, event.scope());
      assertTrue(event.subjectId().length() <= RateLimitKey.MAX_SCOPE_LENGTH, event.subjectId());
    }
  }
}
