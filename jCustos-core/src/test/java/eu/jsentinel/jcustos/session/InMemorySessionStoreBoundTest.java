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
package eu.jsentinel.jcustos.session;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL053 (CWE-770): the in-memory session store is bounded, evicts in the order of
 * {@link SessionEvictionOrder} and never evicts a revocation within its retention; the
 * sweeping decorator also sweeps on writes. Real stores, a settable clock, no mocks.
 */
@DisplayName("SL053: bounded InMemorySessionStore and sweeping writes")
class InMemorySessionStoreBoundTest {

  private static final Instant T0 = Instant.parse("2026-12-01T10:00:00Z");

  /** A clock the test moves forward. */
  private static final class SettableClock extends Clock {
    private volatile Instant now;

    SettableClock(Instant now) {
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

  private static SessionRecord record(String sid, SessionStatus status, Instant at) {
    return new SessionRecord(SessionId.of(sid), SubjectId.of("alice"), TenantId.DEFAULT, at, at,
        JCustosVersion.INITIAL, status);
  }

  @Test
  @DisplayName("200 000 distinct ACTIVE records never exceed a bound of 1 000")
  void boundHolds() {
    InMemorySessionStore store = new InMemorySessionStore(1_000);
    for (int i = 0; i < 200_000; i++) {
      // RF08: one subject per record, so the bound - not the quota per account - is measured
      store.save(new SessionRecord(SessionId.of("s-" + i), SubjectId.of("user-" + i),
          TenantId.DEFAULT, T0, T0, JCustosVersion.INITIAL, SessionStatus.ACTIVE));
      if (i % 10_000 == 0) {
        assertTrue(store.findAll().size() <= 1_000, "bound exceeded after " + i);
      }
    }
    assertEquals(1_000, store.findAll().size());
    assertEquals(199_000, store.evictionCount());
    assertTrue(store.findById(SessionId.of("s-199999")).isPresent(), "the newest is kept");
    assertFalse(store.findById(SessionId.of("s-0")).isPresent(), "the oldest made room");
  }

  @Test
  @DisplayName("the parameterless constructor carries the default bound")
  void defaultBound() {
    assertEquals(eu.jsentinel.jcustos.util.CapacityBound.DEFAULT_MAX_ENTRIES,
        new InMemorySessionStore().maxEntries());
  }

  @Test
  @DisplayName("a REVOKED record within its retention survives a flood; one past it goes before any ACTIVE record")
  void revocationSurvivesTheFlood() {
    SettableClock clock = new SettableClock(T0);
    InMemorySessionStore store = new InMemorySessionStore(10, clock);
    store.save(record("revoked-old", SessionStatus.REVOKED, T0.minus(Duration.ofDays(31))));
    store.save(record("revoked", SessionStatus.REVOKED, T0));
    for (int i = 0; i < 8; i++) {
      store.save(record("a-" + i, SessionStatus.ACTIVE, T0));
    }

    store.save(record("new-1", SessionStatus.ACTIVE, T0));
    assertFalse(store.findById(SessionId.of("revoked-old")).isPresent(),
        "the revocation past its retention made room first");
    assertTrue(store.findById(SessionId.of("a-0")).isPresent(), "no ACTIVE record went for it");

    for (int i = 0; i < 1_000; i++) {
      store.save(record("flood-" + i, SessionStatus.ACTIVE, T0));
    }
    assertEquals(SessionStatus.REVOKED,
        store.findById(SessionId.of("revoked")).orElseThrow(
            () -> new AssertionError("filling the store evicted a revocation")).status());
    assertEquals(10, store.findAll().size());
  }

  @Test
  @DisplayName("a store full of revocations within their retention refuses with the capacity code and keeps them")
  void fullOfRevocationsRefuses() {
    InMemorySessionStore store = new InMemorySessionStore(3, new SettableClock(T0));
    for (int i = 0; i < 3; i++) {
      store.save(record("r-" + i, SessionStatus.REVOKED, T0));
    }
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> store.save(record("new", SessionStatus.ACTIVE, T0)));
    assertTrue(refused.getMessage().startsWith(InMemorySessionStore.CAPACITY_EXCEEDED_CODE),
        refused.getMessage());
    assertEquals(3, store.findAll().size());
    assertFalse(store.findById(SessionId.of("new")).isPresent());
    // an update of a known record still goes through
    store.save(record("r-0", SessionStatus.REVOKED, T0.plusSeconds(1)));
    assertEquals(T0.plusSeconds(1),
        store.findById(SessionId.of("r-0")).orElseThrow().lastActivityAt());
  }

  @Test
  @DisplayName("SessionEvictionOrder: EXPIRED and old REVOKED are retired, a fresh REVOKED is not evictable")
  void evictionOrder() {
    assertTrue(SessionEvictionOrder.isRetired(record("e", SessionStatus.EXPIRED, T0), T0));
    assertTrue(SessionEvictionOrder.isRetired(record("r", SessionStatus.REVOKED,
        T0.minus(SessionEvictionOrder.REVOKED_RETENTION)), T0));
    assertFalse(SessionEvictionOrder.isEvictable(record("r", SessionStatus.REVOKED, T0), T0));
    assertTrue(SessionEvictionOrder.isEvictable(record("a", SessionStatus.ACTIVE, T0), T0));
    assertFalse(SessionEvictionOrder.isRetired(record("r", SessionStatus.REVOKED, Instant.MAX),
        Instant.MIN.plusSeconds(1)), "no overflow at the ends of the time line");
  }

  @Test
  @DisplayName("SC110: a REVOKED record past its absolute lifetime and the grace is retired; without a lifetime it is not")
  void evictionOrderWithThePolicy() {
    SettableClock clock = new SettableClock(T0.plus(Duration.ofHours(13)));
    TimeoutSessionPolicy<Object> policy = new TimeoutSessionPolicy<>(
        TimeoutSessionPolicy.Config.defaults(), clock, null);
    SessionRecord loggedInAtT0 = record("r", SessionStatus.ACTIVE, T0);
    SessionRecord revokedLongAgo = loggedInAtT0.revokedAt(T0.plus(Duration.ofHours(1)));
    SessionRecord revokedJustNow = loggedInAtT0.revokedAt(clock.instant().minusSeconds(60));
    Instant now = clock.instant();

    assertTrue(SessionEvictionOrder.isRetired(revokedLongAgo, now, policy),
        "past the absolute lifetime and the grace");
    assertFalse(SessionEvictionOrder.isRetired(revokedJustNow, now, policy),
        "within the grace after the revocation");
    assertFalse(SessionEvictionOrder.isRetired(revokedLongAgo, now, NoopSessionPolicy.instance()),
        "a policy without an absolute lifetime keeps the retention");
    assertFalse(SessionEvictionOrder.isRetired(revokedLongAgo, now, null));
    assertFalse(SessionEvictionOrder.isRetired(revokedLongAgo, now, new SessionPolicy<Object>() {
      @Override
      public SessionPolicyDecision evaluate(SessionMetadata metadata) {
        throw new IllegalStateException("policy failure");
      }

      @Override
      public SessionDecision beforeNavigation(SessionContext<Object> context) {
        return SessionDecision.Continue.INSTANCE;
      }
    }), "a failing policy keeps the retention");
    assertFalse(SessionEvictionOrder.isRetired(loggedInAtT0, now, policy),
        "an active record is never retired");
    SessionPolicy<Object> withinLifetime = new TimeoutSessionPolicy<>(
        TimeoutSessionPolicy.Config.defaults(), new SettableClock(T0.plus(Duration.ofHours(2))),
        null);
    assertFalse(SessionEvictionOrder.isRetired(revokedLongAgo, T0.plus(Duration.ofHours(2)),
        withinLifetime), "within the absolute lifetime the revocation is kept");
  }

  @Test
  @DisplayName("SC110: an unresolved policy is reported for the first time and every 1 000th, not on every save")
  void unresolvedPolicyReportIsThrottled() {
    assertTrue(SessionEvictionOrder.reportDue(1));
    assertFalse(SessionEvictionOrder.reportDue(2));
    assertFalse(SessionEvictionOrder.reportDue(
        SessionEvictionOrder.UNRESOLVED_REPORTS_PER_LOG_LINE - 1));
    assertTrue(SessionEvictionOrder.reportDue(SessionEvictionOrder.UNRESOLVED_REPORTS_PER_LOG_LINE));
    assertFalse(SessionEvictionOrder.reportDue(
        SessionEvictionOrder.UNRESOLVED_REPORTS_PER_LOG_LINE + 1));
    assertTrue(SessionEvictionOrder.reportDue(
        3 * SessionEvictionOrder.UNRESOLVED_REPORTS_PER_LOG_LINE));
  }

  @Test
  @DisplayName("SweepingSessionStore: writes retire records nobody reads again, at most once per interval")
  void sweepOnSave() {
    SettableClock clock = new SettableClock(T0);
    InMemorySessionStore inner = new InMemorySessionStore(100, clock);
    TimeoutSessionPolicy<Object> policy = new TimeoutSessionPolicy<>(
        new TimeoutSessionPolicy.Config(Duration.ofMinutes(30), Duration.ofHours(12), false,
            "/login"), clock, null);
    SweepingSessionStore store = new SweepingSessionStore(inner, policy, Duration.ofDays(1),
        clock, null);
    store.save(record("forgotten", SessionStatus.ACTIVE, T0));
    store.save(record("ended", SessionStatus.REVOKED, T0));

    clock.advance(Duration.ofDays(2));
    store.save(record("next", SessionStatus.ACTIVE, clock.instant()));

    assertEquals(SessionStatus.EXPIRED,
        inner.findById(SessionId.of("forgotten")).orElseThrow().status(),
        "a record past its lifetime is retired by a write, without being read");
    assertFalse(inner.findById(SessionId.of("ended")).isPresent(),
        "a terminal record past its retention is deleted by a write");

    // the EXPIRED record's retention runs from its last activity, long past - any further sweep
    // deletes it, so its presence shows that a write within the interval does not sweep
    clock.advance(Duration.ofSeconds(10));
    store.save(record("still-within", SessionStatus.ACTIVE, clock.instant()));
    assertTrue(inner.findById(SessionId.of("forgotten")).isPresent(),
        "a write within the interval swept again");
    clock.advance(SweepingSessionStore.SAVE_SWEEP_INTERVAL);
    store.save(record("later", SessionStatus.ACTIVE, clock.instant()));
    assertFalse(inner.findById(SessionId.of("forgotten")).isPresent(),
        "the expired record is deleted once its retention ends");
  }

  @Test
  @DisplayName("SweepingSessionStore.sweepAll retires every stale record and reports how many")
  void sweepAllHook() {
    SettableClock clock = new SettableClock(T0);
    InMemorySessionStore inner = new InMemorySessionStore();
    inner.save(record("a", SessionStatus.ACTIVE, T0));
    inner.save(record("b", SessionStatus.ACTIVE, T0));
    inner.save(record("c", SessionStatus.REVOKED, T0));
    TimeoutSessionPolicy<Object> policy = new TimeoutSessionPolicy<>(
        new TimeoutSessionPolicy.Config(Duration.ofMinutes(30), Duration.ofHours(12), false,
            "/login"), clock, null);
    SweepingSessionStore store = new SweepingSessionStore(inner, policy, Duration.ofDays(1),
        clock, null);
    clock.advance(Duration.ofDays(2));

    assertEquals(3, store.sweepAll());
    assertEquals(List.of(SessionStatus.EXPIRED, SessionStatus.EXPIRED),
        inner.findAll().stream().map(SessionRecord::status).toList());
    assertEquals(2, store.sweepAll(), "the expired records are past their retention as well");
    assertEquals(0, store.sweepAll(), "nothing left to sweep");
  }
}
