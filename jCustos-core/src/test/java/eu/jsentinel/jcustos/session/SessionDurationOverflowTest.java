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

import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL058 (CWE-190, CWE-636): a duration beyond the time line - {@code ChronoUnit.FOREVER}, or
 * {@code Long.MAX_VALUE} seconds - no longer overflows the {@code Instant} arithmetic of
 * {@link SweepingSessionStore} and {@link TimeoutSessionPolicy}. Until 00.87.00 every read of a
 * terminal record threw, and the adapters skipped the revocation check for exactly the revoked
 * sessions. Real store, real sweep, real policy, a settable clock.
 */
@DisplayName("SL058: session durations beyond the time line do not overflow")
class SessionDurationOverflowTest {

  private static final Instant T0 = Instant.parse("2026-12-26T09:00:00Z");
  private static final SubjectId ALICE = SubjectId.of("alice-sl058");
  private static final List<Duration> ENDLESS =
      List.of(ChronoUnit.FOREVER.getDuration(), Duration.ofSeconds(Long.MAX_VALUE));

  @Test
  @DisplayName("revoked and expired records are read without exception and never purged")
  void terminalRecordsWithEndlessRetention() {
    for (Duration retention : ENDLESS) {
      for (boolean idleOptIn : List.of(false, true)) {
        InMemorySessionStore raw = new InMemorySessionStore();
        MutableClock clock = new MutableClock(T0);
        TimeoutSessionPolicy<String> policy = new TimeoutSessionPolicy<>(
            TimeoutSessionPolicy.Config.defaults(), clock, NoopJCustosAuditService.INSTANCE);
        SweepingSessionStore store = idleOptIn
            ? SweepingSessionStore.withRecordIdleExpiry(raw, policy, retention, clock,
                NoopJCustosAuditService.INSTANCE)
            : new SweepingSessionStore(raw, policy, retention, clock,
                NoopJCustosAuditService.INSTANCE);
        store.save(record("sid-revoked", SessionStatus.REVOKED));
        store.save(record("sid-expired", SessionStatus.EXPIRED));
        store.save(record("sid-active", SessionStatus.ACTIVE));
        String label = retention + " idleOptIn=" + idleOptIn;

        assertEquals(SessionStatus.REVOKED,
            store.findById(new SessionId("sid-revoked")).orElseThrow().status(), label);
        assertEquals(SessionStatus.EXPIRED,
            store.findById(new SessionId("sid-expired")).orElseThrow().status(), label);
        assertEquals(3, store.findBySubject(TenantId.DEFAULT, ALICE).size(), label);
        assertEquals(3, store.findAll().size(), label);

        // far into the future: the terminal records stay, the active one expires
        clock.now = T0.plus(Duration.ofDays(365L * 10_000));
        assertEquals(SessionStatus.REVOKED,
            store.findById(new SessionId("sid-revoked")).orElseThrow().status(), label);
        assertEquals(SessionStatus.EXPIRED,
            store.findById(new SessionId("sid-active")).orElseThrow().status(), label);
        assertEquals(3, store.findAll().size(), label);
        assertTrue(raw.findById(new SessionId("sid-expired")).isPresent(), label);
      }
    }
  }

  @Test
  @DisplayName("a finite retention still purges the terminal record once it has passed")
  void finiteRetentionStillPurges() {
    InMemorySessionStore raw = new InMemorySessionStore();
    MutableClock clock = new MutableClock(T0);
    SweepingSessionStore store = new SweepingSessionStore(raw,
        new TimeoutSessionPolicy<>(TimeoutSessionPolicy.Config.defaults(), clock,
            NoopJCustosAuditService.INSTANCE),
        Duration.ofHours(1), clock, NoopJCustosAuditService.INSTANCE);
    // SC080: an EXPIRED record keeps the retention alone; a REVOKED one also waits for the
    // absolute lifetime of its session (SweepingSessionStoreRevokedRetentionTest)
    store.save(record("sid-revoked", SessionStatus.EXPIRED));

    clock.now = T0.plus(Duration.ofHours(1));
    assertTrue(store.findById(new SessionId("sid-revoked")).isPresent(), "exactly at the end");
    clock.now = T0.plus(Duration.ofHours(1)).plusNanos(1);
    assertTrue(store.findById(new SessionId("sid-revoked")).isEmpty(), "just after the end");
    assertTrue(raw.findById(new SessionId("sid-revoked")).isEmpty());
  }

  @Test
  @DisplayName("an endless absolute lifetime: Active while fresh, IdleTimeout after the idle timeout")
  void endlessAbsoluteLifetime() {
    for (Duration endless : ENDLESS) {
      MutableClock clock = new MutableClock(T0);
      TimeoutSessionPolicy<String> policy = new TimeoutSessionPolicy<>(
          new TimeoutSessionPolicy.Config(Duration.ofMinutes(30), endless, false, "/login"),
          clock, NoopJCustosAuditService.INSTANCE);

      assertInstanceOf(SessionPolicyDecision.Active.class,
          policy.evaluate(new SessionMetadata("alice", T0, T0)), endless.toString());
      assertInstanceOf(SessionDecision.Continue.class,
          policy.beforeNavigation(context(T0, T0)), endless.toString());

      clock.now = T0.plus(Duration.ofMinutes(31));
      assertInstanceOf(SessionPolicyDecision.IdleTimeout.class,
          policy.evaluate(new SessionMetadata("alice", T0, T0)), endless.toString());
      assertInstanceOf(SessionDecision.Invalidate.class,
          policy.beforeNavigation(context(T0, T0)), endless.toString());
    }
  }

  @Test
  @DisplayName("an endless idle timeout: Active while within the lifetime, AbsoluteLifetimeExceeded after it")
  void endlessIdleTimeout() {
    for (Duration endless : ENDLESS) {
      MutableClock clock = new MutableClock(T0);
      TimeoutSessionPolicy<String> policy = new TimeoutSessionPolicy<>(
          new TimeoutSessionPolicy.Config(endless, Duration.ofHours(12), false, "/login"),
          clock, NoopJCustosAuditService.INSTANCE);

      clock.now = T0.plus(Duration.ofHours(11));
      assertInstanceOf(SessionPolicyDecision.Active.class,
          policy.evaluate(new SessionMetadata("alice", T0, T0)), endless.toString());
      assertInstanceOf(SessionDecision.Continue.class,
          policy.beforeNavigation(context(T0, T0)), endless.toString());

      clock.now = T0.plus(Duration.ofHours(13));
      assertInstanceOf(SessionPolicyDecision.AbsoluteLifetimeExceeded.class,
          policy.evaluate(new SessionMetadata("alice", T0, T0)), endless.toString());
    }
  }

  @Test
  @DisplayName("the comparison equals the Instant sum wherever the sum fits")
  void elapsedBeyondMatchesTheSum() {
    Instant since = T0;
    for (Duration limit : List.of(Duration.ZERO, Duration.ofNanos(1), Duration.ofHours(1),
        Duration.ofDays(30))) {
      for (Instant now : List.of(T0.minusSeconds(1), T0, T0.plus(limit), T0.plus(limit).plusNanos(1),
          T0.plus(limit).plusSeconds(3600))) {
        assertEquals(now.isAfter(since.plus(limit)),
            SessionDurations.elapsedBeyond(since, now, limit), limit + " " + now);
      }
    }
  }

  private static SessionRecord record(String id, SessionStatus status) {
    return new SessionRecord(new SessionId(id), ALICE, TenantId.DEFAULT, T0, T0,
        JCustosVersion.INITIAL, status);
  }

  private static SessionContext<String> context(Instant created, Instant lastActivity) {
    return new SessionContext<>("alice", "sess-sl058", created, lastActivity, "10.0.0.1",
        Map.of());
  }

  private static final class MutableClock extends Clock {
    Instant now;

    MutableClock(Instant now) {
      this.now = now;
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
}
