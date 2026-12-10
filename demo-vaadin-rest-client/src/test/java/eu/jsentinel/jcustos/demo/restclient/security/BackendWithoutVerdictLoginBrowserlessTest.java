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
package eu.jsentinel.jcustos.demo.restclient.security;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.notification.Notification;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import eu.jsentinel.jcustos.audit.BruteForceLimitReached;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.demo.restclient.LoginAnswerBackend;
import eu.jsentinel.jcustos.demo.restclient.LoginAnswerBackend.Answer;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendClientProvider;
import eu.jsentinel.jcustos.demo.restclient.backend.RemoteUser;
import eu.jsentinel.jcustos.demo.restclient.views.MainView;
import eu.jsentinel.jcustos.demo.restclient.views.MyLoginView;
import eu.jsentinel.jcustos.net.vaadin.VaadinClientAddress;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB75 / SB30-B (CWE-703, CWE-645) in the demo as shipped: when {@code demo-rest} gives no
 * verdict - it throttles or locks the sign-in (429), sheds the check (503) or is down - the
 * real {@link MyLoginView} gives the attempt back. Nothing is counted against the user, no
 * {@code LoginFailed} or {@code BruteForceLimitReached} is written and the user is told that
 * sign-in is temporarily unavailable; once the backend answers again the correct password
 * logs in at once. Wrong passwords (401) still count and lock the account. Before the fix
 * six such answers locked {@code alice} out locally, beyond the outage.
 *
 * <p>No mocks: the demo's own bootstrap with its {@link InMemoryLoginAttemptPolicy} (five
 * failures lock a user name), a recording audit sink, the real {@code HttpDemoBackendClient}
 * and a JDK {@code HttpServer} on {@code 127.0.0.1:0} as the backend.
 */
@DisplayName("SB75 — a backend without a verdict does not lock the demo's users out")
class BackendWithoutVerdictLoginBrowserlessTest extends BrowserlessTest {

  /** More than the five failures that would lock the account if they were counted. */
  private static final int ATTEMPTS = 6;

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private LoginAnswerBackend backend;

  @BeforeEach
  void setUp() throws IOException {
    BackendSessionTestSupport.runDemoBootstrap();
    JCustosServiceResolver.setJCustosAuditService(audit);
    backend = LoginAnswerBackend.start();
    BackendClientProvider.setClient(backend.client());
    audit.clear();
  }

  @AfterEach
  void tearDown() {
    backend.close();
    BackendClientProvider.reset();
    BackendSessionTestSupport.resetSecurity();
  }

  @Test
  @DisplayName("the demo runs with the in-memory policy: five failures lock")
  void secureDefaultPolicyIsInEffect() {
    assertInstanceOf(InMemoryLoginAttemptPolicy.class, JCustosServiceResolver.loginAttemptPolicy());
  }

  @Test
  @DisplayName("six 429 answers: no lockout, no LoginFailed, 'temporarily unavailable'; then alice signs in")
  void throttlingBackendDoesNotLockOut() {
    backend.answerLoginWith(Answer.status(HttpStatus.TOO_MANY_REQUESTS, "30"));

    attemptRepeatedly("alice");
    assertNothingCounted();
    assertEquals(ATTEMPTS, backend.loginCalls(), "every attempt reached the backend");
    assertCorrectPasswordLogsIn();
  }

  @Test
  @DisplayName("six 503 answers: no lockout, no LoginFailed, 'temporarily unavailable'; then alice signs in")
  void sheddingBackendDoesNotLockOut() {
    backend.answerLoginWith(Answer.status(HttpStatus.SERVICE_UNAVAILABLE, "5"));

    attemptRepeatedly("alice");
    assertNothingCounted();
    assertCorrectPasswordLogsIn();
  }

  @Test
  @DisplayName("a backend that is down: no lockout, no LoginFailed; alice signs in once it is back")
  void stoppedBackendDoesNotLockOut() throws IOException {
    backend.close();

    attemptRepeatedly("alice");
    assertNothingCounted();

    // the backend is back
    backend = LoginAnswerBackend.start();
    BackendClientProvider.setClient(backend.client());
    assertCorrectPasswordLogsIn();
  }

  @Test
  @DisplayName("counter-check: five 401 answers lock bob, five LoginFailed, one BruteForceLimitReached")
  void wrongPasswordsStillLock() {
    backend.answerLoginWith(Answer.status(HttpStatus.UNAUTHORIZED));

    for (int i = 0; i < 4; i++) {
      attempt("bob", "wrong-" + i);
      assertEquals(MyLoginView.MSG_NOT_ACCEPTED, lastNotificationText());
    }
    attempt("bob", "wrong-4");

    assertTrue(lastNotificationText().startsWith("Account locked"),
        "the fifth wrong password shows the lockout banner");
    assertEquals(5, audit.all(LoginFailed.class).size(), "every wrong password is audited");
    assertEquals(1, audit.all(BruteForceLimitReached.class).size());
    assertInstanceOf(LoginAttemptDecision.LockedOut.class, decisionFor("bob"),
        "five wrong passwords lock the account");
  }

  // ── helpers ────────────────────────────────────────────────────

  private void attemptRepeatedly(String username) {
    for (int i = 0; i < ATTEMPTS; i++) {
      attempt(username, "correct-password");
      assertEquals(MyLoginView.MSG_TEMPORARILY_UNAVAILABLE, lastNotificationText(),
          "the user is told to try again, not that the credentials were wrong");
    }
  }

  private void assertNothingCounted() {
    assertTrue(audit.all(LoginFailed.class).isEmpty(),
        "an answer without a verdict must not be audited as a failed login: " + audit.events());
    assertTrue(audit.all(BruteForceLimitReached.class).isEmpty(), "nobody may be locked out");
    assertInstanceOf(LoginAttemptDecision.Allowed.class, decisionFor("alice"),
        "nothing may be counted against alice");
    assertTrue(ClientJCustosContext.user().isEmpty(), "no user is signed in without a verdict");
    assertInstanceOf(MyLoginView.class, getCurrentView());
  }

  private void assertCorrectPasswordLogsIn() {
    backend.answerLoginWith(Answer.token("tok-alice"));

    attempt("alice", "correct-password");

    assertEquals(Optional.of("alice"), ClientJCustosContext.user().map(RemoteUser::subjectId),
        "the correct password logs in once the backend answers again");
    assertEquals(Optional.of("tok-alice"), ClientJCustosContext.token());
    assertInstanceOf(MainView.class, getCurrentView(), "navigateToApp was reached");
    assertTrue(audit.all(LoginFailed.class).isEmpty());
  }

  private LoginAttemptDecision decisionFor(String username) {
    return JCustosServiceResolver.loginAttemptPolicy().peek(
        LoginAttemptContext.now(username, VaadinClientAddress.current().orElse(null), null));
  }

  private void attempt(String username, String password) {
    navigate(MyLoginView.class);
    openNotifications().forEach(Notification::close);
    // the browserless testers run the round trip that attaches a shown notification
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue(username);
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(password);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
  }

  private static String lastNotificationText() {
    List<Notification> open = openNotifications();
    assertEquals(1, open.size(), "exactly one notification per attempt");
    return open.getFirst().getElement().getProperty("text");
  }

  private static List<Notification> openNotifications() {
    List<Notification> found = new ArrayList<>();
    collect(UI.getCurrent(), found);
    return found.stream().filter(Notification::isOpened).toList();
  }

  private static void collect(Component component, List<Notification> found) {
    if (component instanceof Notification notification) {
      found.add(notification);
    }
    component.getChildren().forEach(child -> collect(child, found));
  }
}
