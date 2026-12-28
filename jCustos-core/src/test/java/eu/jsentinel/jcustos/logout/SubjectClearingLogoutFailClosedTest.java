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

import eu.jsentinel.jcustos.audit.AuditSinkFailureProbe;
import eu.jsentinel.jcustos.audit.LogoutIncomplete;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.InMemorySubjectStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC059 (CWE-390, CWE-778): with {@link SubjectClearingLogoutService#failClosed()} a listener
 * that throws reaches the caller - after every listener ran for every session and the audit was
 * written. Real registry, real subject store, a collecting audit service; the listener stands
 * for a remote token store that is down.
 */
@DisplayName("SC059: SubjectClearingLogoutService.failClosed() reports a failed listener to the caller")
class SubjectClearingLogoutFailClosedTest {

  private static final SubjectId S = SubjectId.of("subject-sc059");
  private static final String S1 = "raw-sid-sc059-one";
  private static final String S2 = "raw-sid-sc059-two";

  @Test
  @DisplayName("fail closed: IllegalStateException after the whole logout; both sessions notified, s2 audited as logged out")
  void failClosed_throwsAfterTheLogout() {
    InMemorySubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
    registry.register(S, S1);
    registry.register(S, S2);
    SubjectClearingLogoutServiceTest.RecordingAudit audit =
        new SubjectClearingLogoutServiceTest.RecordingAudit();
    SubjectClearingLogoutService<String> service = new SubjectClearingLogoutService<>(
        new InMemorySubjectStore(), String.class, registry, audit).failClosed();
    SubjectClearingLogoutIncompleteTest.TokenStoreListener tokens =
        new SubjectClearingLogoutIncompleteTest.TokenStoreListener(S1);
    RecordingListener seen = new RecordingListener();
    service.addListener(tokens);
    service.addListener(seen);

    assertTrue(service.failsClosed());
    IllegalStateException failure = AuditSinkFailureProbe.captureStdErr(() ->
        assertThrows(IllegalStateException.class,
            () -> service.logout(S, LogoutScope.AllSessionsOfSubject))).result();

    assertTrue(failure.getMessage().startsWith(SubjectClearingLogoutService.LISTENER_FAILED),
        failure.getMessage());
    assertFalse(failure.getMessage().contains(S1), "no session id: " + failure.getMessage());
    assertFalse(failure.getMessage().contains(S.value()), "no subject id: " + failure.getMessage());
    assertFalse(failure.getMessage().contains(SubjectClearingLogoutIncompleteTest.TokenStoreListener.MESSAGE),
        "not the listener's message: " + failure.getMessage());
    assertEquals(List.of(S1, S2), seen.sessions, "every listener heard of every session");
    assertEquals(List.of(S2), tokens.revoked);
    assertEquals(1, audit.events.stream().filter(LogoutPerformed.class::isInstance)
        .map(LogoutPerformed.class::cast)
        .filter(e -> SessionRef.of(S2).equals(e.sessionId())).count(), audit.events.toString());
    assertEquals(1, audit.events.stream().filter(LogoutIncomplete.class::isInstance).count(),
        audit.events.toString());

    // the incomplete session is still reached by the next logout, which succeeds and returns
    tokens.down.clear();
    LogoutOutcome second = service.logoutWithOutcome(S, LogoutScope.AllSessionsOfSubject);
    assertTrue(second.complete());
    assertEquals(List.of(S1), second.endedSessions());
  }

  @Test
  @DisplayName("default: the same failure never reaches the caller")
  void default_doesNotThrow() {
    InMemorySubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
    registry.register(S, S1);
    SubjectClearingLogoutService<String> service = new SubjectClearingLogoutService<>(
        new InMemorySubjectStore(), String.class, registry,
        new SubjectClearingLogoutServiceTest.RecordingAudit());
    service.addListener(new SubjectClearingLogoutIncompleteTest.TokenStoreListener(S1));

    assertFalse(service.failsClosed());
    LogoutOutcome outcome = AuditSinkFailureProbe.captureStdErr(
        () -> service.logoutWithOutcome(S, LogoutScope.AllSessionsOfSubject)).result();
    assertEquals(List.of(S1), outcome.incompleteSessions());
  }

  @Test
  @DisplayName("fail closed without a failing listener: the logout returns normally")
  void failClosed_noFailure_returns() {
    InMemorySubjectSessionRegistry registry = new InMemorySubjectSessionRegistry();
    registry.register(S, S1);
    SubjectClearingLogoutService<String> service = new SubjectClearingLogoutService<>(
        new InMemorySubjectStore(), String.class, registry,
        new SubjectClearingLogoutServiceTest.RecordingAudit()).failClosed();
    RecordingListener seen = new RecordingListener();
    service.addListener(seen);

    service.logout(S, LogoutScope.AllSessionsOfSubject);
    service.logout(S, LogoutScope.CurrentSession);

    assertEquals(Arrays.asList(S1, null), seen.sessions);
  }

  private static final class RecordingListener implements LogoutListener {
    final List<String> sessions = new ArrayList<>();

    @Override
    public void onLogout(SubjectId subjectId, String sessionId, LogoutScope scope) {
      sessions.add(sessionId);
    }
  }
}
