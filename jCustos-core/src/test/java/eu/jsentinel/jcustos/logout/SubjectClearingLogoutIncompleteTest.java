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
package eu.jsentinel.jcustos.logout;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditSinkFailureProbe;
import eu.jsentinel.jcustos.audit.LogoutIncomplete;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.InMemorySubjectStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL057 (CWE-778, CWE-390): a session a {@link LogoutListener} failed for is audited as
 * {@link LogoutIncomplete}, not as {@link LogoutPerformed}, and a second logout of all sessions
 * of the subject reaches its listeners again. Real registries, a real session store and a
 * collecting audit service; the listener stands for a token store that is down.
 */
@DisplayName("SL057: SubjectClearingLogoutService reports and repeats an incomplete logout")
class SubjectClearingLogoutIncompleteTest {

  private static final SubjectId S = SubjectId.of("subject-sl057");
  private static final String S1 = "sess-sl057-one";
  private static final String S2 = "sess-sl057-two";

  @Test
  @DisplayName("in-memory registry: s1 is audited as incomplete, s2 as logged out, a second logout reaches s1 again")
  void inMemoryRegistry_incompleteSessionIsAuditedAndRepeated() {
    InMemorySubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
    registry.register(S, S1);
    registry.register(S, S2);
    SubjectClearingLogoutServiceTest.RecordingAudit audit =
        new SubjectClearingLogoutServiceTest.RecordingAudit();
    SubjectClearingLogoutService<String> service = new SubjectClearingLogoutService<>(
        new InMemorySubjectStore(), String.class, registry, audit);
    TokenStoreListener tokens = new TokenStoreListener(S1);
    service.addListener(tokens);

    var captured = AuditSinkFailureProbe.captureStdErr(
        () -> service.logoutWithOutcome(S, LogoutScope.AllSessionsOfSubject));

    LogoutOutcome first = captured.result();
    assertEquals(List.of(S2), first.endedSessions());
    assertEquals(List.of(S1), first.incompleteSessions());
    assertEquals(1, first.listenerFailures());
    assertFalse(first.complete());
    assertEquals(List.of(S2), tokens.revoked);
    assertEquals(1, performedFor(audit.events, S2), audit.events.toString());
    assertEquals(0, performedFor(audit.events, S1),
        "a session whose listener failed must not be audited as logged out: " + audit.events);
    List<LogoutIncomplete> incomplete = incompleteFor(audit.events, S1);
    assertEquals(1, incomplete.size(), audit.events.toString());
    assertEquals(1, incomplete.getFirst().failedListeners());
    assertEquals(LogoutScope.AllSessionsOfSubject, incomplete.getFirst().scope());
    assertEquals(S.value(), incomplete.getFirst().subjectId());

    List<String> lines = AuditSinkFailureProbe.linesWith(captured.stderr(),
        SubjectClearingLogoutService.LISTENER_FAILED);
    assertEquals(1, lines.size(), captured.stderr());
    assertFalse(lines.getFirst().contains(S1), lines.getFirst());
    assertFalse(lines.getFirst().contains(S.value()), lines.getFirst());
    assertFalse(lines.getFirst().contains(TokenStoreListener.MESSAGE), lines.getFirst());

    // the token store is back: the second logout reaches s1 although the registry forgot it
    tokens.down.clear();
    audit.events.clear();
    LogoutOutcome second = service.logoutWithOutcome(S, LogoutScope.AllSessionsOfSubject);

    assertEquals(List.of(S1), second.endedSessions());
    assertTrue(second.incompleteSessions().isEmpty());
    assertTrue(second.complete());
    assertEquals(List.of(S2, S1), tokens.revoked);
    assertEquals(1, performedFor(audit.events, S1), audit.events.toString());
    assertTrue(incompleteFor(audit.events, S1).isEmpty());

    // and once it is complete it is not targeted a third time: the registry knows no session,
    // so the listeners hear only the SB26 notification without a session and nothing is audited
    audit.events.clear();
    LogoutOutcome third = service.logoutWithOutcome(S, LogoutScope.AllSessionsOfSubject);
    assertEquals(List.of(S2, S1), tokens.revoked);
    assertTrue(third.endedSessions().isEmpty());
    assertTrue(third.incompleteSessions().isEmpty());
    assertTrue(audit.events.isEmpty(), audit.events.toString());
  }

  @Test
  @DisplayName("store-backed registry: s1 is REVOKED at once, yet a second logout reaches its listener again")
  void storeBackedRegistry_revokesAtOnceAndRepeatsTheListener() {
    InMemorySessionStore store = new InMemorySessionStore();
    Clock clock = Clock.fixed(Instant.parse("2026-12-26T10:00:00Z"), ZoneOffset.UTC);
    StoreBackedSubjectSessionRegistry registry =
        new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, clock);
    registry.register(S, S1);
    registry.register(S, S2);
    SubjectClearingLogoutServiceTest.RecordingAudit audit =
        new SubjectClearingLogoutServiceTest.RecordingAudit();
    SubjectClearingLogoutService<String> service = new SubjectClearingLogoutService<>(
        new InMemorySubjectStore(), String.class, registry, audit);
    TokenStoreListener tokens = new TokenStoreListener(S1);
    service.addListener(tokens);

    LogoutOutcome first = AuditSinkFailureProbe.captureStdErr(
        () -> service.logoutWithOutcome(S, LogoutScope.AllSessionsOfSubject)).result();

    assertEquals(List.of(S1), first.incompleteSessions());
    assertEquals(SessionStatus.REVOKED, store.findById(new SessionId(S1)).orElseThrow().status(),
        "the framework session is revoked without waiting for the listener");
    assertEquals(SessionStatus.REVOKED, store.findById(new SessionId(S2)).orElseThrow().status());
    assertTrue(registry.sessionsOf(S).isEmpty());
    assertEquals(0, performedFor(audit.events, S1), audit.events.toString());
    assertEquals(1, incompleteFor(audit.events, S1).size(), audit.events.toString());

    tokens.down.clear();
    audit.events.clear();
    LogoutOutcome second = service.logoutWithOutcome(S, LogoutScope.AllSessionsOfSubject);

    assertEquals(List.of(S1), second.endedSessions(),
        "the revoked record no longer comes from clearAll, the service still reaches it");
    assertEquals(List.of(S2, S1), tokens.revoked);
    assertEquals(1, performedFor(audit.events, S1), audit.events.toString());
    assertEquals(SessionStatus.REVOKED, store.findById(new SessionId(S1)).orElseThrow().status());
  }

  @Test
  @DisplayName("CurrentSession: a failing listener turns the single LogoutPerformed into LogoutIncomplete")
  void currentSession_failingListener_isIncomplete() {
    SubjectClearingLogoutServiceTest.RecordingAudit audit =
        new SubjectClearingLogoutServiceTest.RecordingAudit();
    SubjectClearingLogoutService<String> service = new SubjectClearingLogoutService<>(
        new InMemorySubjectStore(), String.class, new InMemorySubjectSessionRegistry(), audit);
    service.addListener((subjectId, sessionId, scope) -> {
      throw new IllegalStateException("down");
    });
    service.addListener((subjectId, sessionId, scope) -> {
      throw new IllegalStateException("down too");
    });

    LogoutOutcome outcome = AuditSinkFailureProbe.captureStdErr(
        () -> service.logoutWithOutcome(S, LogoutScope.CurrentSession)).result();

    assertEquals(2, outcome.listenerFailures());
    assertTrue(outcome.endedSessions().isEmpty());
    assertTrue(outcome.incompleteSessions().isEmpty());
    assertEquals(1, audit.events.size(), audit.events.toString());
    LogoutIncomplete event = (LogoutIncomplete) audit.events.getFirst();
    assertEquals(2, event.failedListeners());
    assertEquals(null, event.sessionId());
  }

  @Test
  @DisplayName("the audit event carries the session reference, never the session id")
  void incompleteEventCarriesTheReferenceOnly() {
    InMemorySubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
    registry.register(S, S1);
    SubjectClearingLogoutServiceTest.RecordingAudit audit =
        new SubjectClearingLogoutServiceTest.RecordingAudit();
    SubjectClearingLogoutService<String> service = new SubjectClearingLogoutService<>(
        new InMemorySubjectStore(), String.class, registry, audit);
    service.addListener(new TokenStoreListener(S1));

    AuditSinkFailureProbe.captureStdErr(() -> {
      service.logout(S, LogoutScope.AllSessionsOfSubject);
      return null;
    });

    LogoutIncomplete event = (LogoutIncomplete) audit.events.getFirst();
    assertEquals(SessionRef.of(S1), event.sessionId());
    assertFalse(event.toString().contains(S1), event.toString());
  }

  @Test
  @DisplayName("RF09: a logout without a tenant left s1 incomplete, the repeat with the bound tenant DEFAULT reaches it")
  void withoutTenantThenBoundTenant_reachesTheIncompleteSession() {
    InMemorySubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
    registry.register(S, S1);
    SubjectClearingLogoutServiceTest.RecordingAudit audit =
        new SubjectClearingLogoutServiceTest.RecordingAudit();
    SubjectClearingLogoutService<String> service = new SubjectClearingLogoutService<>(
        new InMemorySubjectStore(), String.class, registry, audit);
    TokenStoreListener tokens = new TokenStoreListener(S1);
    service.addListener(tokens);

    AuditSinkFailureProbe.captureStdErr(() -> {
      service.logout(S, LogoutScope.AllSessionsOfSubject);
      return null;
    });
    tokens.down.clear();
    audit.events.clear();
    LogoutOutcome second =
        service.logoutWithOutcome(TenantId.DEFAULT, S, LogoutScope.AllSessionsOfSubject);

    assertEquals(List.of(S1), second.endedSessions(),
        "the repeat through the overload with the bound tenant must reach s1: " + second);
    assertTrue(second.complete());
    assertEquals(List.of(S1, S1), tokens.attempts, "the listener hears s1 twice");
    assertEquals(List.of(S1), tokens.revoked);
    assertEquals(1, performedFor(audit.events, S1), audit.events.toString());
  }

  @Test
  @DisplayName("RF09: a logout with the bound tenant DEFAULT left s1 incomplete, the repeat without a tenant reaches it")
  void boundTenantThenWithoutTenant_reachesTheIncompleteSession() {
    InMemorySubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
    registry.register(S, S1);
    SubjectClearingLogoutServiceTest.RecordingAudit audit =
        new SubjectClearingLogoutServiceTest.RecordingAudit();
    SubjectClearingLogoutService<String> service = new SubjectClearingLogoutService<>(
        new InMemorySubjectStore(), String.class, registry, audit);
    TokenStoreListener tokens = new TokenStoreListener(S1);
    service.addListener(tokens);

    LogoutOutcome first = AuditSinkFailureProbe.captureStdErr(() -> service.logoutWithOutcome(
        TenantId.DEFAULT, S, LogoutScope.AllSessionsOfSubject)).result();
    assertEquals(List.of(S1), first.incompleteSessions());
    tokens.down.clear();
    LogoutOutcome second = service.logoutWithOutcome(S, LogoutScope.AllSessionsOfSubject);

    assertEquals(List.of(S1), second.endedSessions(),
        "the repeat without a tenant must reach s1: " + second);
    assertEquals(List.of(S1, S1), tokens.attempts, "the listener hears s1 twice");
  }

  @Test
  @DisplayName("RF09: a store-backed registry bound to acme shares the key with acme, not with DEFAULT")
  void storeBackedBoundToAcme_sharesTheKeyWithAcmeOnly() {
    TenantId acme = TenantId.of("acme-rf09");
    InMemorySessionStore store = new InMemorySessionStore();
    Clock clock = Clock.fixed(Instant.parse("2026-12-29T10:00:00Z"), ZoneOffset.UTC);
    StoreBackedSubjectSessionRegistry registry =
        new StoreBackedSubjectSessionRegistry(store, acme, clock);
    assertEquals(acme, registry.boundTenant());
    registry.register(S, S1);
    SubjectClearingLogoutService<String> service = new SubjectClearingLogoutService<>(
        new InMemorySubjectStore(), String.class, registry,
        new SubjectClearingLogoutServiceTest.RecordingAudit());
    TokenStoreListener tokens = new TokenStoreListener(S1);
    service.addListener(tokens);

    AuditSinkFailureProbe.captureStdErr(
        () -> service.logoutWithOutcome(S, LogoutScope.AllSessionsOfSubject));
    tokens.down.clear();

    // the same subject id in another tenant is another principal: s1 is not its session
    LogoutOutcome otherTenant = AuditSinkFailureProbe.captureStdErr(() -> service
        .logoutWithOutcome(TenantId.DEFAULT, S, LogoutScope.AllSessionsOfSubject)).result();
    assertTrue(otherTenant.endedSessions().isEmpty(), otherTenant.toString());
    assertEquals(List.of(S1), tokens.attempts);

    LogoutOutcome bound =
        service.logoutWithOutcome(acme, S, LogoutScope.AllSessionsOfSubject);
    assertEquals(List.of(S1), bound.endedSessions(), bound.toString());
    assertEquals(List.of(S1, S1), tokens.attempts);
  }

  @Test
  @DisplayName("RF09: a registry that does not know tenants is bound to DEFAULT")
  void registryWithoutTenants_isBoundToDefault() {
    SubjectSessionRegistry tenantless = new SubjectSessionRegistry() {
      @Override public void register(SubjectId subjectId, String sessionId) {
      }

      @Override public void unregister(SubjectId subjectId, String sessionId) {
      }

      @Override public java.util.Collection<String> sessionsOf(SubjectId subjectId) {
        return List.of();
      }

      @Override public java.util.Collection<String> clearAll(SubjectId subjectId) {
        return List.of();
      }
    };
    assertEquals(TenantId.DEFAULT, tenantless.boundTenant());
    assertEquals(TenantId.of("acme-rf09"),
        new InMemorySubjectSessionRegistry(TenantId.of("acme-rf09")).boundTenant());
    assertEquals(TenantId.DEFAULT, new InMemorySubjectSessionRegistry(null).boundTenant());
  }

  private static long performedFor(List<AuditEvent> events, String sessionId) {
    return events.stream()
        .filter(LogoutPerformed.class::isInstance)
        .map(LogoutPerformed.class::cast)
        .filter(e -> SessionRef.of(sessionId).equals(e.sessionId()))
        .count();
  }

  private static List<LogoutIncomplete> incompleteFor(List<AuditEvent> events, String sessionId) {
    return events.stream()
        .filter(LogoutIncomplete.class::isInstance)
        .map(LogoutIncomplete.class::cast)
        .filter(e -> SessionRef.of(sessionId).equals(e.sessionId()))
        .toList();
  }

  /** Revokes application-issued tokens; refuses the sessions in {@link #down} like a store that is unreachable. */
  static final class TokenStoreListener implements LogoutListener {
    static final String MESSAGE = "token store unreachable";
    final Set<String> down = ConcurrentHashMap.newKeySet();
    final List<String> revoked = new ArrayList<>();
    /** Every session the listener was told about, whether it could revoke it or not. */
    final List<String> attempts = new ArrayList<>();

    TokenStoreListener(String... unreachableFor) {
      down.addAll(List.of(unreachableFor));
    }

    @Override public void onLogout(SubjectId subjectId, String sessionId, LogoutScope scope) {
      if (sessionId != null) {
        attempts.add(sessionId);
      }
      if (sessionId != null && down.contains(sessionId)) {
        throw new IllegalStateException(MESSAGE + " for " + sessionId);
      }
      if (sessionId != null) {
        revoked.add(sessionId);
      }
    }
  }
}
