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
package eu.jsentinel.jcustos.authentication;

import eu.jsentinel.jcustos.audit.ApiKeyDenied;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RefusalAuditThrottle;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL011 (CWE-779, CWE-400): the refusals of {@link ApiKeyAuthenticationService} are bundled per
 * reason, key and {@link RefusalAuditThrottle#INTERVAL}; {@link ApiKeyDenied#refusalCount()} carries
 * the number of refusals an event stands for. Real store, real SHA-256 hasher, a collecting audit
 * service and a clock the test moves.
 */
@DisplayName("SL011 - ApiKeyDenied is bundled per key and second")
class ApiKeyDeniedAuditThrottleTest {

  private static final Instant T0 = Instant.parse("2026-12-26T09:00:00Z");
  private static final PermissionName READ = new PermissionName("document:read");
  private static final TokenHasher HASHER = new Sha256TokenHasher();

  private final Collecting audit = new Collecting();
  private final StepClock clock = new StepClock(T0);
  private final InMemoryApiKeyStore store = new InMemoryApiKeyStore();
  private final ApiKeyAuthenticationService service =
      new ApiKeyAuthenticationService(store, HASHER, audit, TenantId.DEFAULT, clock);

  @Test
  @DisplayName("acceptance 1: 1 000 unknown keys within a second give at most two events whose refusals sum to 1 000")
  void unknownKeysAreBundled() {
    for (int i = 0; i < 1_000; i++) {
      clock.advance(Duration.ofNanos(500_000)); // 0.5 ms apart: all within one second
      assertTrue(service.authenticate("random-key-" + i).isEmpty());
    }
    service.flushRefusalAudit();

    List<ApiKeyDenied> denied = audit.denied();
    assertTrue(denied.size() <= 2, denied.size() + " events");
    assertEquals(1_000, sum(denied));
    denied.forEach(event -> assertEquals(ApiKeyAuthenticationService.REASON_UNKNOWN, event.reason()));
    assertEquals(HASHER.hash("random-key-0".toCharArray()), denied.getFirst().keyHash(),
        "the first refusal is published at once, with the hash of the presented key");
    assertEquals(1, denied.getFirst().refusalCount());
    assertNull(denied.getFirst().refusals(), "a single refusal keeps the shape of 00.86.00");
  }

  @Test
  @DisplayName("acceptance 2: after RefusalAuditThrottle.INTERVAL the next refusal is published at once")
  void nextIntervalPublishesAtOnce() {
    service.authenticate("random-a");
    service.authenticate("random-b");
    assertEquals(1, audit.denied().size());

    clock.advance(RefusalAuditThrottle.INTERVAL);
    service.authenticate("random-c");

    List<ApiKeyDenied> denied = audit.denied();
    assertEquals(2, denied.size());
    assertEquals(2, denied.get(1).refusalCount(), "the held-back refusal and this one");
    assertEquals(ApiKeyDenied.UNATTRIBUTED_KEY_HASH, denied.get(1).keyHash(),
        "the bundle stands for random-b and random-c: the hash of one of them would misattribute it");
    assertEquals("", denied.get(1).subjectId());
    assertEquals(3, sum(denied));
  }

  @Test
  @DisplayName("a bundle of a known key keeps its hash and subject on the request's own event")
  void knownKeyBundleKeepsItsHash() {
    String hash = seedRevoked("revoked-one");
    service.authenticate("revoked-one");
    service.authenticate("revoked-one");
    clock.advance(RefusalAuditThrottle.INTERVAL);
    service.authenticate("revoked-one");

    List<ApiKeyDenied> denied = audit.denied();
    assertEquals(2, denied.size());
    assertEquals(2, denied.get(1).refusalCount());
    assertEquals(hash, denied.get(1).keyHash());
    assertEquals("alice", denied.get(1).subjectId());
  }

  @Test
  @DisplayName("acceptance 3: revoked keys keep subject and reason, and two keys are counted apart")
  void revokedKeysAreCountedPerKey() {
    String first = seedRevoked("revoked-one");
    String second = seedRevoked("revoked-two");

    for (int i = 0; i < 3; i++) {
      service.authenticate("revoked-one");
      service.authenticate("revoked-two");
    }
    service.flushRefusalAudit();

    List<ApiKeyDenied> denied = audit.denied();
    denied.forEach(event -> {
      assertEquals(ApiKeyAuthenticationService.REASON_REVOKED, event.reason());
      assertEquals("alice", event.subjectId());
    });
    assertEquals(3, sumFor(denied, first));
    assertEquals(3, sumFor(denied, second));
    assertEquals(4, denied.size(), "one at once and one bundle per key");
  }

  @Test
  @DisplayName("acceptance 4: client addresses are bundled apart; beyond the bound the aggregate keeps every refusal")
  void clientAddressesAndTheBound() {
    service.authenticate("k-a1", "192.0.2.1");
    service.authenticate("k-a2", "192.0.2.1");
    service.authenticate("k-b1", "192.0.2.2");
    assertEquals(2, audit.denied().size(), "one event per address within the second");

    int addresses = ApiKeyAuthenticationService.MAX_TRACKED_REFUSAL_KEYS + 500;
    for (int i = 0; i < addresses; i++) {
      service.authenticate("spray-" + i, "198.51.100." + (i % 250) + "/" + i);
    }
    service.flushRefusalAudit();

    List<ApiKeyDenied> denied = audit.denied();
    assertEquals(3 + addresses, sum(denied), "no refusal is lost");
    assertTrue(denied.stream().anyMatch(event ->
            ApiKeyDenied.UNATTRIBUTED_KEY_HASH.equals(event.keyHash()) && event.refusalCount() >= 500),
        "the refusals beyond the bound are counted in the aggregate");
  }

  @Test
  @DisplayName("held-back counts are published by the next call a second later, without a flush")
  void sweepOnTheRequestThread() {
    service.authenticate("k1", "192.0.2.1");
    service.authenticate("k2", "192.0.2.1");
    service.authenticate("k3", "192.0.2.1");
    clock.advance(RefusalAuditThrottle.INTERVAL);
    seedLive("live-key");

    assertTrue(service.authenticate("other", "192.0.2.9").isEmpty());

    assertEquals(4, sum(audit.denied()), "the sweep published the two held-back refusals");
    assertTrue(service.authenticate("live-key").isPresent(), "a valid key is unaffected");
  }

  @Test
  @DisplayName("the four-component constructor counts one refusal; one is stored as null; refusals below one are refused")
  void recordCompatibility() {
    ApiKeyDenied single = new ApiKeyDenied(T0, "alice", "h", "Revoked");
    assertEquals(1, single.refusalCount());
    assertNull(single.refusals(), "no component: the payload of 00.86.00");
    assertEquals(single, new ApiKeyDenied(T0, "alice", "h", "Revoked", 1));
    assertEquals(single, new ApiKeyDenied(T0, "alice", "h", "Revoked", null),
        "an event stored before 00.87.00 and read back without the component");
    assertEquals(3, new ApiKeyDenied(T0, "alice", "h", "Revoked", 3).refusals());
    org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
        () -> new ApiKeyDenied(T0, "alice", "h", "Revoked", 0));
  }

  private String seedRevoked(String plain) {
    String hash = HASHER.hash(plain.toCharArray());
    store.save(new ApiKeyRecord(hash, TenantId.DEFAULT, new SubjectId("alice"), plain,
        Set.of(READ), T0.minusSeconds(60), Optional.empty(), Optional.empty(),
        Optional.of(T0.minusSeconds(30))));
    return hash;
  }

  private void seedLive(String plain) {
    store.save(new ApiKeyRecord(HASHER.hash(plain.toCharArray()), TenantId.DEFAULT,
        new SubjectId("alice"), plain, Set.of(READ), T0.minusSeconds(60), Optional.empty(),
        Optional.empty(), Optional.empty()));
  }

  private static int sum(List<ApiKeyDenied> events) {
    return events.stream().mapToInt(ApiKeyDenied::refusalCount).sum();
  }

  private static int sumFor(List<ApiKeyDenied> events, String hash) {
    return events.stream().filter(e -> e.keyHash().equals(hash))
        .mapToInt(ApiKeyDenied::refusalCount).sum();
  }

  private static final class Collecting implements JCustosAuditService {
    private final List<AuditEvent> events = new CopyOnWriteArrayList<>();

    @Override public void publish(AuditEvent event) {
      events.add(event);
    }

    @Override public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }

    List<ApiKeyDenied> denied() {
      return events.stream().filter(ApiKeyDenied.class::isInstance)
          .map(ApiKeyDenied.class::cast).toList();
    }
  }

  private static final class StepClock extends Clock {
    private Instant now;

    StepClock(Instant start) {
      this.now = start;
    }

    void advance(Duration delta) {
      now = now.plus(delta);
    }

    @Override public Instant instant() {
      return now;
    }

    @Override public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override public Clock withZone(ZoneId zone) {
      return this;
    }
  }
}
