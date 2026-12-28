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
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.AuditSinkFailureProbe;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("SubjectClearingLogoutService")
class SubjectClearingLogoutServiceTest {

  @Test
  @DisplayName("CurrentSession deletes the subject and emits one LOGOUT audit event")
  void currentSession_clearsSubject() {
    RecordingSubjectStore store = new RecordingSubjectStore();
    RecordingAudit audit = new RecordingAudit();
    LogoutService service = new SubjectClearingLogoutService<>(
        store, String.class, new InMemorySubjectSessionRegistry(), audit);

    service.logout(SubjectId.of("alice"), LogoutScope.CurrentSession);

    assertEquals(String.class, store.deletedFor);
    assertEquals(1, audit.events.size());
    LogoutPerformed event = (LogoutPerformed) audit.events.get(0);
    assertEquals("alice", event.subjectId());
    assertEquals(LogoutScope.CurrentSession, event.scope());
  }

  @Test
  @DisplayName("AllSessionsOfSubject does NOT touch SubjectStore but enumerates the registry")
  void allSessions_clearsRegistryAndEmitsPerSession() {
    RecordingSubjectStore store = new RecordingSubjectStore();
    SubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
    registry.register(SubjectId.of("alice"), "token-1");
    registry.register(SubjectId.of("alice"), "token-2");
    RecordingAudit audit = new RecordingAudit();
    LogoutService service = new SubjectClearingLogoutService<>(
        store, String.class, registry, audit);

    service.logout(SubjectId.of("alice"), LogoutScope.AllSessionsOfSubject);

    assertEquals(null, store.deletedFor,
        "AllSessionsOfSubject does not clear the current-thread SubjectStore");
    assertEquals(2, audit.events.size());
    assertTrue(registry.sessionsOf(SubjectId.of("alice")).isEmpty(),
        "registry must have been cleared");
  }

  @Test
  @DisplayName("CurrentSession with no session ids in scope still emits one audit event with null sessionId")
  void currentSession_emptyRegistry_emitsOneEventWithNullSessionId() {
    RecordingAudit audit = new RecordingAudit();
    LogoutService service = new SubjectClearingLogoutService<>(
        new RecordingSubjectStore(), String.class,
        new InMemorySubjectSessionRegistry(), audit);

    service.logout(SubjectId.of("alice"), LogoutScope.CurrentSession);

    assertEquals(1, audit.events.size());
    assertEquals(null, ((LogoutPerformed) audit.events.get(0)).sessionId());
  }

  @Test
  @DisplayName("SB26: the convenience constructor audits no LogoutPerformed for AllSessionsOfSubject - it ends no session")
  void convenienceConstructor_allSessions_auditsNoLogout() {
    RecordingAudit audit = new RecordingAudit();
    JCustosServiceResolver.setJCustosAuditService(audit);
    try {
      LogoutService service = new SubjectClearingLogoutService<>(
          new RecordingSubjectStore(), String.class);

      service.logout(SubjectId.of("dave"), LogoutScope.AllSessionsOfSubject);

      assertTrue(audit.events.stream().noneMatch(LogoutPerformed.class::isInstance),
          "a LogoutPerformed with sessionId == null claimed a logout nobody performed: "
              + audit.events);

      // control: CurrentSession keeps its single event with a null session
      service.logout(SubjectId.of("dave"), LogoutScope.CurrentSession);
      assertEquals(1, audit.events.size());
      LogoutPerformed event = (LogoutPerformed) audit.events.get(0);
      assertEquals(LogoutScope.CurrentSession, event.scope());
      assertEquals(null, event.sessionId());
    } finally {
      JCustosServiceResolver.resetAll();
    }
  }

  @Test
  @DisplayName("Listeners are fanned out once per session id")
  void listeners_receiveOnePerSession() {
    SubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
    registry.register(SubjectId.of("alice"), "A");
    registry.register(SubjectId.of("alice"), "B");
    registry.register(SubjectId.of("alice"), "C");

    RecordingListener listener = new RecordingListener();
    LogoutService service = new SubjectClearingLogoutService<>(
        new RecordingSubjectStore(), String.class, registry, new RecordingAudit());
    service.addListener(listener);

    service.logout(SubjectId.of("alice"), LogoutScope.AllSessionsOfSubject);

    assertEquals(3, listener.invocations.size());
    assertEquals(LogoutScope.AllSessionsOfSubject, listener.invocations.get(0).scope);
  }

  @Test
  @DisplayName("Listener exception is swallowed and does not block downstream listeners")
  void listenerFailure_doesNotBlockOthers() {
    SubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
    registry.register(SubjectId.of("alice"), "X");

    LogoutListener throwing = (sid, sess, scope) -> {
      throw new RuntimeException("boom");
    };
    RecordingListener after = new RecordingListener();
    LogoutService service = new SubjectClearingLogoutService<>(
        new RecordingSubjectStore(), String.class, registry, new RecordingAudit());
    service.addListener(throwing);
    service.addListener(after);

    service.logout(SubjectId.of("alice"), LogoutScope.AllSessionsOfSubject);

    assertEquals(1, after.invocations.size(),
        "the second listener must still get invoked after the first one threw");
  }

  @Test
  @DisplayName("addListener is idempotent; removeListener removes the registration")
  void listenerLifecycle() {
    RecordingListener listener = new RecordingListener();
    LogoutService service = new SubjectClearingLogoutService<>(
        new RecordingSubjectStore(), String.class,
        new InMemorySubjectSessionRegistry(), new RecordingAudit());
    service.addListener(listener);
    service.addListener(listener); // dup
    service.logout(SubjectId.of("alice"), LogoutScope.CurrentSession);

    assertEquals(1, listener.invocations.size(),
        "duplicate addListener must NOT cause double notifications");

    service.removeListener(listener);
    service.logout(SubjectId.of("alice"), LogoutScope.CurrentSession);

    assertEquals(1, listener.invocations.size(),
        "after removeListener the listener must not be invoked again");
  }

  @Test
  @DisplayName("logout rejects null arguments")
  void rejectsNulls() {
    LogoutService service = new SubjectClearingLogoutService<>(
        new RecordingSubjectStore(), String.class);
    assertThrows(NullPointerException.class,
        () -> service.logout(null, LogoutScope.CurrentSession));
    assertThrows(NullPointerException.class,
        () -> service.logout(SubjectId.of("alice"), null));
  }

  // ── Fixtures ──────────────────────────────────────────────────

  @Test
  @DisplayName("SC099: a failing subject store no longer skips the listeners and the audit; its exception follows")
  void currentSession_storeFails_listenersAndAuditStillRun() {
    RecordingAudit audit = new RecordingAudit();
    SubjectStore failing = new RecordingSubjectStore() {
      @Override public <T> void deleteCurrentSubject(Class<T> subjectType) {
        throw new IllegalStateException("synthetic transient store failure");
      }
    };
    SubjectClearingLogoutService<String> service = new SubjectClearingLogoutService<>(
        failing, String.class, new InMemorySubjectSessionRegistry(), audit);
    List<String> notified = new ArrayList<>();
    service.addListener((subjectId, sessionId, scope) -> notified.add(subjectId.value()));

    IllegalStateException thrown = assertThrows(IllegalStateException.class,
        () -> service.logout(SubjectId.of("alice"), LogoutScope.CurrentSession));

    assertEquals("synthetic transient store failure", thrown.getMessage(), "the store's own exception");
    assertEquals(List.of("alice"), notified, "until 00.87.00 the listener was never called");
    assertEquals(1, audit.events.size(), audit.events.toString());
    assertEquals("alice", ((LogoutPerformed) audit.events.get(0)).subjectId());
  }

  static class RecordingSubjectStore implements SubjectStore {
    Class<?> deletedFor;

    @Override public <T> Optional<T> currentSubject(Class<T> subjectType) {
      return Optional.empty();
    }

    @Override public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
    }

    @Override public <T> void deleteCurrentSubject(Class<T> subjectType) {
      deletedFor = subjectType;
    }
  }

  static final class RecordingAudit implements JCustosAuditService {
    final List<AuditEvent> events = new ArrayList<>();

    @Override public void publish(AuditEvent event) {
      events.add(event);
    }

    @Override public List<AuditEvent> query(AuditQuery query) {
      return List.of();
    }
  }

  static final class RecordingListener implements LogoutListener {
    record Invocation(SubjectId subjectId, String sessionId, LogoutScope scope) {
    }

    final List<Invocation> invocations = new ArrayList<>();

    @Override public void onLogout(SubjectId subjectId, String sessionId, LogoutScope scope) {
      invocations.add(new Invocation(subjectId, sessionId, scope));
    }
  }

  @Test
  @DisplayName("ER33: a failing sink and a failing listener each leave a WARN, without subject or session")
  void failuresAreReported() {
    SubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
    registry.register(SubjectId.of("alice-er33"), "sess-er33");
    LogoutService service = new SubjectClearingLogoutService<>(
        new RecordingSubjectStore(), String.class, registry, AuditSinkFailureProbe.throwingSink());
    ThrowingListener throwing = new ThrowingListener();
    RecordingListener after = new RecordingListener();
    service.addListener(throwing);
    service.addListener(after);

    var captured = AuditSinkFailureProbe.captureStdErr(() -> {
      service.logout(SubjectId.of("alice-er33"), LogoutScope.AllSessionsOfSubject);
      return null;
    });

    assertEquals(1, after.invocations.size(), "the logout went on after both failures");
    String stderr = captured.stderr();
    // SL057: a session a listener failed for is audited as LogoutIncomplete
    AuditSinkFailureProbe.assertOneSinkFailure(stderr, "LogoutIncomplete",
        "SubjectClearingLogoutService", "alice-er33", "sess-er33");
    List<String> listenerLines = AuditSinkFailureProbe.linesWith(
        stderr, SubjectClearingLogoutService.LISTENER_FAILED);
    assertEquals(1, listenerLines.size(), stderr);
    String line = listenerLines.getFirst();
    assertTrue(line.contains(ThrowingListener.class.getName()), line);
    assertTrue(line.contains(IllegalStateException.class.getName()), line);
    assertTrue(line.contains("AllSessionsOfSubject"), line);
    // SB26: neither the subject id nor the session id - nor the message that carries them
    assertFalse(line.contains("alice-er33"), line);
    assertFalse(line.contains("sess-er33"), line);
  }

  @Test
  @DisplayName("ER33 (CWE-779): a permanently broken listener is logged once per interval, not per logout")
  void listenerWarningIsRateLimited() {
    SubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
    LogoutService service = new SubjectClearingLogoutService<>(
        new RecordingSubjectStore(), String.class, registry, AuditSinkFailureProbe.throwingSink());
    service.addListener(new ThrowingListener());
    service.addListener(new ThrowingListener());
    RecordingListener after = new RecordingListener();
    service.addListener(after);

    var captured = AuditSinkFailureProbe.captureStdErr(() -> {
      for (int i = 0; i < 5; i++) {
        String subject = "bob-er33-" + i;
        registry.register(SubjectId.of(subject), "sess-a-" + i);
        registry.register(SubjectId.of(subject), "sess-b-" + i);
        service.logout(SubjectId.of(subject), LogoutScope.AllSessionsOfSubject);
      }
      return null;
    });

    // 5 logouts x 2 sessions x 2 broken listeners = 20 failures, one line
    assertEquals(10, after.invocations.size(), "every logout reached the remaining listener");
    List<String> listenerLines = AuditSinkFailureProbe.linesWith(
        captured.stderr(), SubjectClearingLogoutService.LISTENER_FAILED);
    assertEquals(1, listenerLines.size(), captured.stderr());
    assertTrue(listenerLines.getFirst().contains("(1 listener failure(s) so far)"),
        listenerLines.getFirst());
  }

  /** A listener whose failure message names the subject and the session. */
  static final class ThrowingListener implements LogoutListener {
    @Override public void onLogout(SubjectId subjectId, String sessionId, LogoutScope scope) {
      throw new IllegalStateException("cannot end " + sessionId + " of " + subjectId.value());
    }
  }
}
