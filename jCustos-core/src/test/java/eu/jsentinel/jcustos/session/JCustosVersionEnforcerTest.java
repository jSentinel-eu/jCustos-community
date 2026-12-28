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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.AuditSinkFailureProbe;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.SessionStale;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("JCustosVersionEnforcer")
class JCustosVersionEnforcerTest {

  private static final SubjectId ALICE = new SubjectId("alice");
  private static final JCustosVersionKey ALICE_KEY =
      new JCustosVersionKey(TenantId.DEFAULT, ALICE);
  private static final Instant T0 = Instant.parse("2026-01-01T00:00:00Z");

  private static final class CollectingAuditService implements JCustosAuditService {
    final List<AuditEvent> published = new ArrayList<>();
    @Override public void publish(AuditEvent event) { published.add(event); }
    @Override public List<AuditEvent> query(AuditQuery query) { return List.copyOf(published); }
  }

  @Test
  @DisplayName("matching versions return Continue and skip the audit publish")
  void matchingVersionsContinue() {
    InMemoryJCustosVersionStore store = new InMemoryJCustosVersionStore();
    CollectingAuditService audit = new CollectingAuditService();
    JCustosVersionEnforcer enforcer = new JCustosVersionEnforcer(store, audit);

    JCustosVersionEnforcer.EnforcementOutcome outcome =
        enforcer.enforce(ALICE, TenantId.DEFAULT, JCustosVersion.INITIAL, "sid-1", "/api/x");

    assertSame(JCustosVersionEnforcer.EnforcementOutcome.CONTINUE, outcome);
    assertTrue(audit.published.isEmpty());
  }

  @Test
  @DisplayName("drift returns SessionStale + emits a SessionStale audit event with both values")
  void driftReturnsStaleAndEmitsAudit() {
    InMemoryJCustosVersionStore store = new InMemoryJCustosVersionStore();
    store.increment(ALICE_KEY); // current → 1
    store.increment(ALICE_KEY); // current → 2

    CollectingAuditService audit = new CollectingAuditService();
    JCustosVersionEnforcer enforcer = new JCustosVersionEnforcer(
        new JCustosVersionCheck(store), audit, Clock.fixed(T0, ZoneOffset.UTC));

    JCustosVersionEnforcer.EnforcementOutcome outcome =
        enforcer.enforce(ALICE, TenantId.DEFAULT, JCustosVersion.INITIAL, "sid-7", "/admin");

    JCustosVersionEnforcer.EnforcementOutcome.SessionStale stale =
        assertInstanceOf(JCustosVersionEnforcer.EnforcementOutcome.SessionStale.class, outcome);
    assertEquals(JCustosVersion.INITIAL, stale.status().snapshot());
    assertEquals(new JCustosVersion(2L), stale.status().current());
    assertTrue(outcome.isStale());

    assertEquals(1, audit.published.size());
    SessionStale event = (SessionStale) audit.published.get(0);
    assertEquals(T0, event.timestamp());
    assertEquals("alice", event.subjectId());
    assertEquals(SessionRef.of("sid-7"), event.sessionId(), "JS-SEC-117: the reference, never the id");
    assertEquals("/admin", event.route());
    assertEquals(0L, event.snapshotVersion());
    assertEquals(2L, event.currentVersion());
  }

  @Test
  @DisplayName("SC057: a null tenant is stale and audited, never checked as DEFAULT")
  void nullTenantIsStale() {
    // no increment: (DEFAULT, alice) stands at INITIAL, which the old fallback accepted
    InMemoryJCustosVersionStore store = new InMemoryJCustosVersionStore();
    CollectingAuditService audit = new CollectingAuditService();
    JCustosVersionEnforcer enforcer = new JCustosVersionEnforcer(
        new JCustosVersionCheck(store), audit, Clock.fixed(T0, ZoneOffset.UTC));

    var outcome = enforcer.enforce(ALICE, null, JCustosVersion.INITIAL, "sid", "/x");

    var stale = assertInstanceOf(JCustosVersionEnforcer.EnforcementOutcome.SessionStale.class,
        outcome);
    assertEquals(JCustosVersion.INITIAL, stale.status().snapshot());
    assertEquals(1, audit.published.size());
    SessionStale event = assertInstanceOf(SessionStale.class, audit.published.get(0));
    assertEquals("alice", event.subjectId());
    assertEquals(SessionRef.of("sid"), event.sessionId());
    assertEquals(JCustosVersion.INITIAL, store.current(ALICE_KEY),
        "the store of DEFAULT is not consulted, let alone changed");
  }

  @Test
  @DisplayName("SC057: a real tenant is still checked against its own version")
  void realTenantStillChecked() {
    InMemoryJCustosVersionStore store = new InMemoryJCustosVersionStore();
    TenantId acme = TenantId.ofExternal("acme");
    store.increment(new JCustosVersionKey(acme, ALICE));
    CollectingAuditService audit = new CollectingAuditService();
    JCustosVersionEnforcer enforcer = new JCustosVersionEnforcer(store, audit);

    assertInstanceOf(JCustosVersionEnforcer.EnforcementOutcome.SessionStale.class,
        enforcer.enforce(ALICE, acme, JCustosVersion.INITIAL, "sid", "/x"));
    assertSame(JCustosVersionEnforcer.EnforcementOutcome.CONTINUE,
        enforcer.enforce(ALICE, TenantId.DEFAULT, JCustosVersion.INITIAL, "sid", "/x"),
        "the bump in acme does not touch DEFAULT");
  }

  @Test
  @DisplayName("SL207: the route of SessionStale is recorded scrubbed - no CR, LF, space or U+2028")
  void driftRecordsTheRouteScrubbed() {
    InMemoryJCustosVersionStore store = new InMemoryJCustosVersionStore();
    store.increment(ALICE_KEY);
    CollectingAuditService audit = new CollectingAuditService();
    JCustosVersionEnforcer enforcer = new JCustosVersionEnforcer(
        new JCustosVersionCheck(store), audit, Clock.fixed(T0, ZoneOffset.UTC));

    enforcer.enforce(ALICE, TenantId.DEFAULT, JCustosVersion.INITIAL, "sid-7",
        "/x\r\n2026-12-02T10:00:00Z AccessGranted subject=admin\u2028route=/admin");

    SessionStale event = (SessionStale) audit.published.get(0);
    assertEquals("/x??2026-12-02T10:00:00Z?AccessGranted?subject=admin?route=/admin",
        event.route());
  }

  @Test
  @DisplayName("audit-sink failure on drift is swallowed and SessionStale is still returned")
  void auditFailureSwallowed() {
    InMemoryJCustosVersionStore store = new InMemoryJCustosVersionStore();
    store.increment(ALICE_KEY);

    JCustosAuditService throwing = new JCustosAuditService() {
      @Override public void publish(AuditEvent event) { throw new RuntimeException("boom"); }
      @Override public List<AuditEvent> query(AuditQuery query) { return List.of(); }
    };
    JCustosVersionEnforcer enforcer = new JCustosVersionEnforcer(store, throwing);

    var outcome = enforcer.enforce(ALICE, TenantId.DEFAULT, JCustosVersion.INITIAL, null, null);
    assertInstanceOf(JCustosVersionEnforcer.EnforcementOutcome.SessionStale.class, outcome);
  }

  @Test
  @DisplayName("null arguments are rejected; sessionId / route may be null")
  void rejectNulls() {
    InMemoryJCustosVersionStore store = new InMemoryJCustosVersionStore();
    CollectingAuditService audit = new CollectingAuditService();
    assertThrows(NullPointerException.class,
        () -> new JCustosVersionEnforcer((JCustosVersionStore) null, audit));
    assertThrows(NullPointerException.class,
        () -> new JCustosVersionEnforcer(store, null));
    assertThrows(NullPointerException.class,
        () -> new JCustosVersionEnforcer(new JCustosVersionCheck(store), audit, null));

    JCustosVersionEnforcer enforcer = new JCustosVersionEnforcer(store, audit);
    assertThrows(NullPointerException.class,
        () -> enforcer.enforce(null, TenantId.DEFAULT, JCustosVersion.INITIAL, "sid", "/x"));
    assertThrows(NullPointerException.class,
        () -> enforcer.enforce(ALICE, TenantId.DEFAULT, null, "sid", "/x"));
    // sessionId / route may be null
    enforcer.enforce(ALICE, TenantId.DEFAULT, JCustosVersion.INITIAL, null, null);
  }

  @Test
  @DisplayName("SessionStale record refuses null status")
  void sessionStaleRecordRejectsNullStatus() {
    assertThrows(NullPointerException.class,
        () -> new JCustosVersionEnforcer.EnforcementOutcome.SessionStale(null));
  }

  @Test
  @DisplayName("ER33: a failing sink on drift leaves exactly one audit/sink-failure WARN naming SessionStale")
  void auditFailureIsReported() {
    InMemoryJCustosVersionStore store = new InMemoryJCustosVersionStore();
    store.increment(ALICE_KEY);
    JCustosVersionEnforcer enforcer =
        new JCustosVersionEnforcer(store, AuditSinkFailureProbe.throwingSink());

    var captured = AuditSinkFailureProbe.captureStdErr(() -> enforcer.enforce(
        ALICE, TenantId.DEFAULT, JCustosVersion.INITIAL, "sess-er33", "/er33-route"));

    assertInstanceOf(JCustosVersionEnforcer.EnforcementOutcome.SessionStale.class,
        captured.result());
    AuditSinkFailureProbe.assertOneSinkFailure(captured.stderr(), "SessionStale",
        "JCustosVersionEnforcer", "alice", "sess-er33", "/er33-route");
  }
}
