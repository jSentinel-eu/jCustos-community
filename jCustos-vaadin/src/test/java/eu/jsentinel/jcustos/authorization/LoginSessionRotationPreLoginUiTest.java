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
package eu.jsentinel.jcustos.authorization;

import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.browserless.mocks.MockedUI;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinServletService;
import com.vaadin.flow.server.VaadinSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB65 (CWE-384, CWE-613): {@link LoginSessionRotation#afterLogin()} closes and removes every
 * UI the session held before the login, and a UI that cannot be closed turns the rotation
 * into a failed one, which {@link LoginView} answers by ending the session (fail closed).
 *
 * <p>Browserless with real Vaadin UIs and sessions; the UI whose {@code close()} fails is an
 * ordinary UI subclass, no mock.
 */
@DisplayName("SB65 — LoginSessionRotation removes the UIs opened before the login")
class LoginSessionRotationPreLoginUiTest extends BrowserlessTest {

  private final RecordingAuditSink audit = new RecordingAuditSink();

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(audit);
    Sb65FixtureLoginView.navigatedToApp = false;
    Sb65FixtureLoginView.failedLogins = 0;
  }

  @AfterEach
  void cleanUp() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a UI of the session other than the current one is closed and removed; the outcome counts it")
  void otherUi_isClosedAndRemoved() {
    VaadinSession session = VaadinSession.getCurrent();
    UI current = UI.getCurrent();
    UI planted = openUi(new MockedUI());
    String before = session.getSession().getId();
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);

    LoginSessionRotation.Outcome outcome = LoginSessionRotation.afterLogin();

    assertTrue(outcome.sessionBound());
    assertTrue(outcome.rotated(), "id changed and every other UI removed: " + outcome);
    assertNotEquals(before, outcome.currentSessionId());
    assertEquals(1, outcome.detachedUis(), "exactly the planted UI was removed");
    assertNull(session.getUIById(planted.getUIId()), "the planted UI is no longer found by its id");
    assertFalse(session.getUIs().contains(planted));
    assertTrue(planted.isClosing(), "the planted UI is closed");
    assertSame(current, session.getUIById(current.getUIId()), "the UI of the login lives on");
    assertSame(current, UI.getCurrent(), "the current UI is restored after the removal");
    assertEquals(1, audit.events().stream()
            .filter(SessionInvalidated.class::isInstance)
            .map(SessionInvalidated.class::cast)
            .filter(e -> LoginSessionRotation.REASON_PRE_LOGIN_UIS_DETACHED.equals(e.reason()))
            .count(),
        "one PreLoginUisDetached event: " + audit.events());
  }

  @Test
  @DisplayName("SC058 the outcome of a real rotation prints the references of both ids, never the ids")
  void outcomeOfARealRotation_printsReferencesOnly() {
    String before = VaadinSession.getCurrent().getSession().getId();
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);

    LoginSessionRotation.Outcome outcome = LoginSessionRotation.afterLogin();
    String after = VaadinSession.getCurrent().getSession().getId();

    assertTrue(outcome.rotated());
    assertNotEquals(before, after);
    String text = outcome.toString();
    // the ids of the browserless session are short numbers that also occur inside the hex
    // digits of a reference, so the printed values are compared, not substrings of the text
    List<String> values = Arrays.stream(text.substring(text.indexOf('[') + 1, text.lastIndexOf(']'))
            .split(", "))
        .map(component -> component.substring(component.indexOf('=') + 1))
        .toList();
    assertFalse(values.contains(before), "the retired id must not print: " + text);
    assertFalse(values.contains(after), "the live session cookie must not print: " + text);
    assertTrue(text.contains("previousSessionRef=" + SessionRef.of(before) + ","), text);
    assertTrue(text.contains("currentSessionRef=" + SessionRef.of(after) + ","), text);
    assertEquals(after, outcome.currentSessionId(), "the accessor still returns the id");
  }

  @Test
  @DisplayName("a UI whose close() fails makes the rotation fail, and it is removed all the same")
  void uiThatCannotBeClosed_failsTheRotation() {
    VaadinSession session = VaadinSession.getCurrent();
    UnclosableUi planted = openUi(new UnclosableUi());
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);

    LoginSessionRotation.Outcome outcome = LoginSessionRotation.afterLogin();

    assertTrue(outcome.sessionBound());
    assertFalse(outcome.rotated(), "a UI that could not be closed counts as a failed rotation: " + outcome);
    assertNotEquals(outcome.previousSessionId(), outcome.currentSessionId(),
        "the id itself did change; the outcome reports the live id");
    assertEquals(0, outcome.detachedUis());
    assertEquals(1, planted.closeAttempts.get());
    assertNull(session.getUIById(planted.getUIId()),
        "removed although close() failed, so no client message reaches it any more");
  }

  @Test
  @DisplayName("LoginView fails closed when a pre-login UI cannot be closed: RotationAfterLoginFailed, no navigation")
  void loginView_failsClosed_whenAPreLoginUiCannotBeClosed() {
    navigate(Sb65FixtureLoginView.class);
    openUi(new UnclosableUi());

    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue("alice");
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue("alice");
    // the plain click: the tester flushes the focus of a UI whose session this click ends
    $view(Button.class).id(LoginView.BTN_LOGIN_ID).click();

    assertFalse(Sb65FixtureLoginView.navigatedToApp, "the login must not proceed to the application");
    assertEquals(1, Sb65FixtureLoginView.failedLogins, "the user is told that the login failed");
    assertTrue(audit.events().stream()
            .filter(SessionInvalidated.class::isInstance)
            .map(SessionInvalidated.class::cast)
            .anyMatch(e -> LoginSessionRotation.REASON_ROTATION_FAILED.equals(e.reason())),
        "the session is ended with RotationAfterLoginFailed: " + audit.events());
  }

  @Test
  @DisplayName("the 00.84.00 constructor of Outcome reports no removed UI")
  void legacyOutcomeConstructor() {
    assertEquals(new LoginSessionRotation.Outcome(true, true, "a", "b", 0),
        new LoginSessionRotation.Outcome(true, true, "a", "b"));
  }

  /**
   * Opens a further UI in the current session - another tab of the same browser session - the
   * way {@code BootstrapHandler.createAndInitUI} does. The current UI stays the current one.
   */
  private static <U extends UI> U openUi(U tab) {
    VaadinSession session = VaadinSession.getCurrent();
    tab.getInternals().setSession(session);
    tab.doInit(VaadinRequest.getCurrent(), session.getNextUIid(), "ROOT-sb65-" + session.getUIs().size());
    session.addUI(tab);
    ((VaadinServletService) VaadinService.getCurrent()).fireUIInitListeners(tab);
    return tab;
  }

  /** A UI whose first {@code close()} fails - e.g. a detach listener of the application throws. */
  static final class UnclosableUi extends MockedUI {
    final AtomicInteger closeAttempts = new AtomicInteger();

    @Override
    public void close() {
      if (closeAttempts.incrementAndGet() == 1) {
        throw new IllegalStateException("close refused");
      }
      super.close();
    }
  }

  /** Test-only LoginView whose credential check always succeeds. */
  @Route("test/sb65-fixture-login")
  public static class Sb65FixtureLoginView extends LoginView {
    static boolean navigatedToApp;
    static int failedLogins;

    @Override public boolean checkCredentials() {
      SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
      return true;
    }

    @Override public void navigateToApp() {
      navigatedToApp = true;
    }

    @Override public void reactOnFailedLogin() {
      failedLogins++;
    }
  }
}
