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
package eu.jsentinel.jcustos.demo.skill.vaadin;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.notification.Notification;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.demo.skill.vaadin.LoginBackendServer.Answer;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.RestBackendClient;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.DashboardView;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.MyLoginView;
import eu.jsentinel.jcustos.net.vaadin.VaadinClientAddress;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB30 (CWE-703, CWE-645, CWE-307) in the demo as shipped: when the REST backend gives no
 * verdict - its rate limit answers 429, it fails with 503, it is down or does not answer in
 * time - the real {@link MyLoginView} gives the attempt back. Nothing is counted against the
 * user, no {@code LoginFailed} is written and the user is told to try again; a correct
 * password afterwards logs in. Wrong passwords (401) still count and lock the account.
 *
 * <p>No mocks: the demo's bootstrap with the secure default {@link InMemoryLoginAttemptPolicy}
 * ({@code LoginAttemptConfiguration.defaults()}: five failures lock), a recording audit sink,
 * and a JDK {@code HttpServer} on {@code 127.0.0.1:0} as the backend.
 */
@DisplayName("SB30 — a backend without a verdict does not lock the demo's users out")
class BackendUnavailableLoginBrowserlessTest extends BrowserlessTest {

  /** More than the five failures that would lock the account if they were counted. */
  private static final int ATTEMPTS = 6;

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private LoginBackendServer backend;

  @BeforeEach
  void setUp() throws IOException {
    backend = LoginBackendServer.start();
    System.setProperty(RestBackendClient.BACKEND_URL_PROPERTY, backend.baseUri().toString());
    System.setProperty(RestBackendClient.REQUEST_TIMEOUT_PROPERTY, "PT0.3S");
    SkillDemoTestSupport.runDemoBootstrap();
    JCustosServiceResolver.setJCustosAuditService(audit);
    audit.clear();
  }

  @AfterEach
  void tearDown() {
    backend.close();
    System.clearProperty(RestBackendClient.BACKEND_URL_PROPERTY);
    System.clearProperty(RestBackendClient.REQUEST_TIMEOUT_PROPERTY);
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("the demo runs with the secure default policy: five failures lock")
  void secureDefaultPolicyIsInEffect() {
    assertInstanceOf(InMemoryLoginAttemptPolicy.class, JCustosServiceResolver.loginAttemptPolicy());
  }

  @Test
  @DisplayName("six 429 answers (with Retry-After): no lockout, no LoginFailed, 'temporarily unavailable'")
  void rateLimitedBackendDoesNotLockOut() {
    backend.answerLoginWith(Answer.tooManyRequests());

    attemptRepeatedly("alice", "correct-password");
    assertNothingCounted();
    assertCorrectPasswordLogsIn();
  }

  @Test
  @DisplayName("six 503 answers: no lockout, no LoginFailed, 'temporarily unavailable'")
  void unavailableBackendDoesNotLockOut() {
    backend.answerLoginWith(Answer.status(HttpStatus.SERVICE_UNAVAILABLE,
        "{\"error\":\"temporarily unavailable, try again later\"}"));

    attemptRepeatedly("alice", "correct-password");
    assertNothingCounted();
    assertCorrectPasswordLogsIn();
  }

  @Test
  @DisplayName("a backend that is down (connection refused): no lockout, no LoginFailed")
  void unreachableBackendDoesNotLockOut() throws IOException {
    String address = backend.baseUri().toString();
    backend.close();
    System.setProperty(RestBackendClient.BACKEND_URL_PROPERTY, address);

    attemptRepeatedly("alice", "correct-password");
    assertNothingCounted();

    // the backend is back
    backend = LoginBackendServer.start();
    System.setProperty(RestBackendClient.BACKEND_URL_PROPERTY, backend.baseUri().toString());
    assertCorrectPasswordLogsIn();
  }

  @Test
  @DisplayName("a backend that does not answer within the request timeout: no lockout, no LoginFailed")
  void hangingBackendDoesNotLockOut() {
    backend.answerLoginWith(Answer.noAnswer());

    attemptRepeatedly("alice", "correct-password");
    assertNothingCounted();
  }

  @Test
  @DisplayName("counter-check: five 401 answers lock bob and write five LoginFailed")
  void wrongPasswordsStillLock() {
    backend.answerLoginWith(Answer.status(HttpStatus.UNAUTHORIZED, "{\"error\":\"denied\"}"));

    for (int i = 0; i < 5; i++) {
      attempt("bob", "wrong-" + i);
      assertEquals(MyLoginView.MSG_NOT_ACCEPTED, lastNotificationText());
    }

    assertEquals(5, audit.all(LoginFailed.class).size(), "every wrong password is audited");
    assertInstanceOf(LoginAttemptDecision.LockedOut.class, decisionFor("bob"),
        "five wrong passwords lock the account");
    assertEquals(5, backend.loginCalls());
  }

  // ── helpers ────────────────────────────────────────────────────

  private void attemptRepeatedly(String username, String password) {
    for (int i = 0; i < ATTEMPTS; i++) {
      attempt(username, password);
    }
  }

  private void assertNothingCounted() {
    assertTrue(audit.all(LoginFailed.class).isEmpty(),
        "an answer without a verdict must not be audited as a failed login: " + audit.events());
    assertInstanceOf(LoginAttemptDecision.Allowed.class, decisionFor("alice"),
        "nothing may be counted against alice");
    assertTrue(SubjectStores.subjectStore().currentSubject(User.class).isEmpty());
    assertEquals(MyLoginView.MSG_TEMPORARILY_UNAVAILABLE, lastNotificationText(),
        "the user is told to try again, not that the credentials were wrong");
  }

  private void assertCorrectPasswordLogsIn() {
    backend.answerLoginWith(Answer.token("tok-alice"));

    attempt("alice", "correct-password");

    assertTrue(SubjectStores.subjectStore().currentSubject(User.class).isPresent(),
        "the correct password logs in once the backend answers again");
    assertInstanceOf(DashboardView.class, getCurrentView(), "navigateToApp was reached");
    assertTrue(audit.all(LoginFailed.class).isEmpty());
  }

  private LoginAttemptDecision decisionFor(String username) {
    return JCustosServiceResolver.loginAttemptPolicy().peek(
        LoginAttemptContext.now(username, VaadinClientAddress.current().orElse(null), null));
  }

  private void attempt(String username, String password) {
    navigate(MyLoginView.class);
    openNotifications().forEach(Notification::close);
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
