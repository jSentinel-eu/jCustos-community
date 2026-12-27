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
package eu.jsentinel.jcustos.demo.app.security.services;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.SweepingSessionStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL106 (CWE-770, CWE-613): the demo's inventory is bounded. The shared store sweeps: a record
 * past the absolute lifetime of the secure-default session policy (12 h) reads as
 * {@code EXPIRED}, so a session whose end was never reported does not stay {@code ACTIVE} for
 * the lifetime of the JVM, and a terminal record is dropped once the retention of 30 days has
 * passed. The retention is checked on a store built the way the shared one is, with a clock
 * the test moves forward instead of waiting.
 */
@DisplayName("SL106 — the demo's session store sweeps")
class DemoSessionStoreProviderTest {

  private static final SessionId RECORD = DemoSessionStoreProvider.recordIdOf("sl106-synthetic-id");
  private static final Instant T0 = Instant.parse("2026-12-27T08:00:00Z");

  @AfterEach
  void cleanUp() {
    DemoSessionStoreProvider.sessionStore().delete(RECORD);
  }

  @Test
  @DisplayName("the shared store is a SweepingSessionStore")
  void storeSweeps() {
    assertInstanceOf(SweepingSessionStore.class, DemoSessionStoreProvider.sessionStore());
  }

  @Test
  @DisplayName("a record past the absolute lifetime reads as EXPIRED")
  void recordPastTheLifetimeExpires() {
    SessionStore store = DemoSessionStoreProvider.sessionStore();
    Instant loggedIn = Instant.now().minus(Duration.ofHours(13));
    store.save(new SessionRecord(RECORD, SubjectId.of("7"), TenantId.DEFAULT,
        loggedIn, loggedIn, JCustosVersion.INITIAL, SessionStatus.ACTIVE));

    assertEquals(SessionStatus.EXPIRED, store.findById(RECORD).orElseThrow().status());
    assertTrue(store.findAll().stream().noneMatch(r -> r.sessionId().equals(RECORD)
            && r.status() == SessionStatus.ACTIVE),
        "the admin view's findAll must not list it as ACTIVE");
  }

  @Test
  @DisplayName("a fresh record stays ACTIVE")
  void freshRecordStaysActive() {
    SessionStore store = DemoSessionStoreProvider.sessionStore();
    Instant now = Instant.now();
    store.save(new SessionRecord(RECORD, SubjectId.of("7"), TenantId.DEFAULT,
        now, now, JCustosVersion.INITIAL, SessionStatus.ACTIVE));

    assertEquals(SessionStatus.ACTIVE, store.findById(RECORD).orElseThrow().status());
  }

  @Test
  @DisplayName("a REVOKED record stays for the 30-day retention and is dropped after it (fixed clock)")
  void revokedRecordIsDroppedAfterTheRetention() {
    MutableClock clock = new MutableClock(T0);
    SessionStore store = DemoSessionStoreProvider.newStore(clock);
    SessionRecord active = new SessionRecord(RECORD, SubjectId.of("7"), TenantId.DEFAULT,
        T0, T0, JCustosVersion.INITIAL, SessionStatus.ACTIVE);
    store.save(active);
    Instant revoked = T0.plus(Duration.ofHours(1));
    clock.now = revoked;
    store.save(active.revokedAt(revoked));

    clock.now = revoked.plus(SweepingSessionStore.DEFAULT_TERMINAL_RETENTION).minusSeconds(60);
    assertEquals(SessionStatus.REVOKED, store.findById(RECORD).orElseThrow().status(),
        "the revocation mark must outlive every session it refuses");

    clock.now = revoked.plus(SweepingSessionStore.DEFAULT_TERMINAL_RETENTION).plusSeconds(1);
    assertEquals(Optional.empty(), store.findById(RECORD), "the retention has passed");
    assertTrue(store.findAll().stream().noneMatch(r -> r.sessionId().equals(RECORD)));
  }

  @Test
  @DisplayName("an EXPIRED record is dropped once the retention has passed after the lifetime (fixed clock)")
  void expiredRecordIsDroppedAfterTheRetention() {
    MutableClock clock = new MutableClock(T0);
    SessionStore store = DemoSessionStoreProvider.newStore(clock);
    store.save(new SessionRecord(RECORD, SubjectId.of("7"), TenantId.DEFAULT,
        T0, T0, JCustosVersion.INITIAL, SessionStatus.ACTIVE));

    clock.now = T0.plus(Duration.ofHours(13));
    assertEquals(SessionStatus.EXPIRED, store.findById(RECORD).orElseThrow().status());

    clock.now = clock.now.plus(SweepingSessionStore.DEFAULT_TERMINAL_RETENTION).plusSeconds(1);
    assertEquals(Optional.empty(), store.findById(RECORD), "the retention has passed");
  }

  /** A clock the test moves forward; real time plays no part. */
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
