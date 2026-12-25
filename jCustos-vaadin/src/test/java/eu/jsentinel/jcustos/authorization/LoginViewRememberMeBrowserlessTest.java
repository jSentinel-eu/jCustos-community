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

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.checkbox.Checkbox;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.internal.CurrentInstance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER44 acceptance (00.87.00, CWE-684): the remember-me checkbox of {@link LoginView} is hidden
 * unless the view offers it, and the user's wish reaches {@link LoginView#onRememberMe(SubjectId)}
 * - or {@link SecondFactorView#onRememberMe(SubjectId)} - only once the login has fully
 * completed.
 *
 * <p>Browserless with real routes, the Vaadin subject store, the real login-attempt protocol and
 * the real {@link SecondFactorLogin}; the second-factor component of the fixture stands in for a
 * verified factor adapter. No mocks.
 */
@DisplayName("ER44 - LoginView: remember-me is offered explicitly and fires after the login")
class LoginViewRememberMeBrowserlessTest extends BrowserlessTest {

  static final String PASSWORD = "correct horse battery";
  static final String CONFIRM_TOTP_ID = "er44-confirm-totp";
  static final LoginContinuation TOTP_REQUIRED = LoginContinuation.secondFactor(
      RememberingSecondFactorView.class, Set.of(ProofMethod.TOTP));

  private final RecordingAuditSink audit = new RecordingAuditSink();

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    RememberingLoginView.offer = true;
    RememberingLoginView.offerFails = false;
    RememberingLoginView.continuation = LoginContinuation.complete();
    RememberingLoginView.hookFails = false;
    RememberingSecondFactorView.hookFails = false;
  }

  @AfterEach
  void cleanUp() {
    SecondFactorLogin.abandon();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
  }

  private void submit(String username, String password, boolean tickRememberMe) {
    fill(username, password, tickRememberMe);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
  }

  /** As {@link #submit}, with the server-side click, for a login that ends the session. */
  private void submitEndingTheSession(String username, String password, boolean tickRememberMe) {
    fill(username, password, tickRememberMe);
    $view(Button.class).id(LoginView.BTN_LOGIN_ID).click();
  }

  private void fill(String username, String password, boolean tickRememberMe) {
    if (tickRememberMe) {
      test(checkbox()).click();
    }
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue(username);
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(password);
  }

  /** The checkbox of the current view, also when it is hidden ({@code $view} finds visible ones only). */
  private Checkbox checkbox() {
    return descendants((Component) getCurrentView())
        .filter(Checkbox.class::isInstance)
        .map(Checkbox.class::cast)
        .filter(box -> box.getId().filter(LoginView.CB_REMEMBER_ME_ID::equals).isPresent())
        .findFirst()
        .orElseThrow();
  }

  private static Stream<Component> descendants(Component root) {
    return Stream.concat(Stream.of(root),
        root.getChildren().flatMap(LoginViewRememberMeBrowserlessTest::descendants));
  }

  private static Optional<String> boundSubject() {
    return SubjectStores.subjectStore().currentSubject(String.class);
  }

  private static String liveId() {
    return VaadinSession.getCurrent().getSession().getId();
  }

  // ── the checkbox ──

  @Test
  @DisplayName("a view that does not offer remember-me hides the checkbox; a value set on it does not count")
  void notOffered_checkboxHidden_andIgnored() {
    PlainLoginView view = navigate(PlainLoginView.class);

    Checkbox box = checkbox();
    assertFalse(box.isVisible(), "the checkbox must not promise an unwired function");
    assertThrows(IllegalStateException.class, () -> test(box).click(),
        "a hidden checkbox cannot be ticked");
    box.setValue(true);
    assertFalse(view.rememberMe(), "the value of a checkbox that is not offered does not count");

    submit("alice", PASSWORD, false);

    assertTrue(view.navigated);
    assertEquals(Optional.of("alice"), boundSubject());
  }

  @Test
  @DisplayName("a view that offers remember-me shows the checkbox, and rememberMe() follows it")
  void offered_checkboxVisible() {
    RememberingLoginView view = navigate(RememberingLoginView.class);

    assertTrue(checkbox().isVisible());
    assertFalse(view.rememberMe());
    test(checkbox()).click();
    assertTrue(view.rememberMe());
  }

  @Test
  @DisplayName("an offerRememberMe that throws offers nothing: checkbox hidden, no hook")
  void throwingOffer_failsClosed() {
    RememberingLoginView.offerFails = true;
    RememberingLoginView view = navigate(RememberingLoginView.class);

    assertFalse(checkbox().isVisible());
    checkbox().setValue(true);
    submit("alice", PASSWORD, false);

    assertTrue(view.navigated, "the login itself is not affected");
    assertEquals(List.of(), view.remembered);
  }

  // ── without a second factor ──

  @Test
  @DisplayName("ticked + successful login: the hook is called once with the resolver's id, after the rotation and before navigateToApp")
  void ticked_successfulLogin_callsTheHookOnce() {
    RememberingLoginView view = navigate(RememberingLoginView.class);
    String before = liveId();

    submit("alice", PASSWORD, true);

    assertEquals(List.of(SubjectId.of("alice")), view.remembered);
    assertTrue(view.subjectBoundDuringHook, "the subject is bound when the hook runs");
    assertNotEquals(before, view.sessionIdDuringHook, "the hook runs after the session id rotated");
    assertEquals(List.of("onRememberMe", "navigateToApp"), view.order);
  }

  @Test
  @DisplayName("not ticked: a successful login does not call the hook")
  void notTicked_doesNotCallTheHook() {
    RememberingLoginView view = navigate(RememberingLoginView.class);

    submit("alice", PASSWORD, false);

    assertTrue(view.navigated);
    assertEquals(List.of(), view.remembered);
  }

  @Test
  @DisplayName("wrong credentials: the hook is not called")
  void wrongCredentials_doNotCallTheHook() {
    RememberingLoginView view = navigate(RememberingLoginView.class);

    submit("alice", "wrong", true);

    assertEquals(1, view.failedReactions);
    assertEquals(List.of(), view.remembered);
  }

  @Test
  @DisplayName("a lockout before the check: the hook is not called")
  void lockedOutBefore_doesNotCallTheHook() {
    FixedPolicy policy = new FixedPolicy();
    policy.before = LoginAttemptDecision.lockedOut(Duration.ofMinutes(5), 5);
    JCustosServiceResolver.setLoginAttemptPolicy(policy);
    RememberingLoginView view = navigate(RememberingLoginView.class);

    submit("alice", PASSWORD, true);

    assertEquals(1, view.failedReactions);
    assertEquals(List.of(), view.remembered);
  }

  @Test
  @DisplayName("a lockout found after the check: the login is undone and the hook is not called")
  void lockedOutAfter_doesNotCallTheHook() {
    FixedPolicy policy = new FixedPolicy();
    policy.confirm = LoginAttemptDecision.lockedOut(Duration.ofMinutes(5), 5);
    JCustosServiceResolver.setLoginAttemptPolicy(policy);
    RememberingLoginView view = navigate(RememberingLoginView.class);

    submitEndingTheSession("alice", PASSWORD, true);

    assertFalse(view.navigated);
    assertEquals(List.of(), view.remembered);
  }

  @Test
  @DisplayName("a refused continuation: the login is undone and the hook is not called")
  void refusedContinuation_doesNotCallTheHook() {
    RememberingLoginView.continuation = LoginContinuation.refused("test/refused");
    RememberingLoginView view = navigate(RememberingLoginView.class);

    submitEndingTheSession("alice", PASSWORD, true);

    assertFalse(view.navigated);
    assertEquals(1, view.failedReactions);
    assertEquals(List.of(), view.remembered);
  }

  @Test
  @DisplayName("a session id that cannot be rotated: the login is undone and the hook is not called")
  void failedRotation_doesNotCallTheHook() {
    RememberingLoginView view = navigate(RememberingLoginView.class);
    test(checkbox()).click();
    VaadinRequest request = VaadinRequest.getCurrent();
    // no request is bound: there is nothing whose session id could be changed
    CurrentInstance.set(VaadinRequest.class, null);
    try {
      submitEndingTheSession("alice", PASSWORD, false);
    } finally {
      CurrentInstance.set(VaadinRequest.class, request);
    }

    assertFalse(view.navigated);
    assertTrue(boundSubject().isEmpty());
    assertEquals(List.of(), view.remembered);
  }

  @Test
  @DisplayName("a hook that throws leaves the login completed")
  void throwingHook_leavesTheLoginCompleted() {
    RememberingLoginView.hookFails = true;
    RememberingLoginView view = navigate(RememberingLoginView.class);

    submit("alice", PASSWORD, true);

    assertEquals(List.of(SubjectId.of("alice")), view.remembered);
    assertTrue(view.navigated, "navigateToApp still runs");
    assertEquals(Optional.of("alice"), boundSubject());
    assertEquals(0, view.failedReactions);
  }

  // ── with a second factor ──

  @Test
  @DisplayName("second factor: no hook after the password step; the second-factor view's hook is called once after the factor")
  void secondFactor_hookOnlyAfterTheFactor() {
    RememberingLoginView.continuation = TOTP_REQUIRED;
    RememberingLoginView login = navigate(RememberingLoginView.class);

    submit("alice", PASSWORD, true);

    assertEquals(List.of(), login.remembered, "the login view's hook is not involved");
    RememberingSecondFactorView secondFactor =
        assertInstanceOf(RememberingSecondFactorView.class, getCurrentView());
    assertEquals(List.of(), secondFactor.remembered, "nothing is remembered before the factor");
    assertTrue(boundSubject().isEmpty());
    String before = liveId();

    test($view(Button.class).id(CONFIRM_TOTP_ID)).click();

    assertEquals(List.of(SubjectId.of("alice")), secondFactor.remembered);
    assertTrue(secondFactor.subjectBoundDuringHook);
    assertNotEquals(before, secondFactor.sessionIdDuringHook,
        "the hook runs after the session id rotated");
    assertEquals(List.of("onRememberMe", "navigateToApp"), secondFactor.order);
    assertEquals(List.of(), login.remembered);
  }

  @Test
  @DisplayName("second factor, not ticked: the factor completes the login without the hook")
  void secondFactor_notTicked_noHook() {
    RememberingLoginView.continuation = TOTP_REQUIRED;
    navigate(RememberingLoginView.class);

    submit("alice", PASSWORD, false);
    RememberingSecondFactorView secondFactor = (RememberingSecondFactorView) getCurrentView();
    test($view(Button.class).id(CONFIRM_TOTP_ID)).click();

    assertTrue(secondFactor.navigated);
    assertEquals(List.of(), secondFactor.remembered);
  }

  @Test
  @DisplayName("second factor, not offered: a value set on the hidden checkbox is not carried")
  void secondFactor_notOffered_noHook() {
    RememberingLoginView.offer = false;
    RememberingLoginView.continuation = TOTP_REQUIRED;
    navigate(RememberingLoginView.class);
    checkbox().setValue(true);

    submit("alice", PASSWORD, false);
    RememberingSecondFactorView secondFactor = (RememberingSecondFactorView) getCurrentView();
    test($view(Button.class).id(CONFIRM_TOTP_ID)).click();

    assertTrue(secondFactor.navigated);
    assertEquals(List.of(), secondFactor.remembered);
  }

  @Test
  @DisplayName("second factor: a failed factor and a login abandoned afterwards never reach the hook")
  void secondFactor_failedFactor_noHook() {
    RememberingLoginView.continuation = TOTP_REQUIRED;
    navigate(RememberingLoginView.class);
    submit("alice", PASSWORD, true);
    RememberingSecondFactorView secondFactor = (RememberingSecondFactorView) getCurrentView();

    secondFactor.fail();
    SecondFactorLogin.abandon();
    test($view(Button.class).id(CONFIRM_TOTP_ID)).click();

    assertFalse(secondFactor.navigated);
    assertEquals(List.of(), secondFactor.remembered);
    assertTrue(boundSubject().isEmpty());
  }

  @Test
  @DisplayName("second factor: a wish from a replaced login is not carried into the new one")
  void secondFactor_wishBelongsToItsLogin() {
    RememberingLoginView.continuation = TOTP_REQUIRED;
    navigate(RememberingLoginView.class);
    submit("alice", PASSWORD, true);
    PendingSecondFactor first = SecondFactorLogin.pending().orElseThrow();
    assertTrue(SecondFactorLogin.rememberMeRequested(first));

    // another tab of the same session starts a login without the wish
    navigate(RememberingLoginView.class);
    submit("alice", PASSWORD, false);
    PendingSecondFactor second = SecondFactorLogin.pending().orElseThrow();

    assertFalse(SecondFactorLogin.rememberMeRequested(first), "the replaced login is gone");
    assertFalse(SecondFactorLogin.rememberMeRequested(second));
  }

  @Test
  @DisplayName("second factor: a hook that throws leaves the login completed")
  void secondFactor_throwingHook_leavesTheLoginCompleted() {
    RememberingSecondFactorView.hookFails = true;
    RememberingLoginView.continuation = TOTP_REQUIRED;
    navigate(RememberingLoginView.class);
    submit("alice", PASSWORD, true);
    RememberingSecondFactorView secondFactor = (RememberingSecondFactorView) getCurrentView();

    test($view(Button.class).id(CONFIRM_TOTP_ID)).click();

    assertEquals(List.of(SubjectId.of("alice")), secondFactor.remembered);
    assertTrue(secondFactor.navigated);
    assertEquals(Optional.of("alice"), boundSubject());
  }

  // ── fixtures ──

  /** A view that does not offer remember-me (the default). */
  @Route("test/er44-plain-login")
  public static class PlainLoginView extends LoginView {
    boolean navigated;

    @Override public boolean checkCredentials() {
      boolean ok = PASSWORD.equals(password());
      if (ok) {
        SubjectStores.subjectStore().setCurrentSubject(username(), String.class);
      }
      return ok;
    }

    @Override public void navigateToApp() {
      navigated = true;
    }

    @Override public void reactOnFailedLogin() {
      // not counted here
    }
  }

  /** A view that offers remember-me and records its hook. */
  @Route("test/er44-login")
  public static class RememberingLoginView extends LoginView {
    static boolean offer = true;
    static boolean offerFails;
    static LoginContinuation continuation = LoginContinuation.complete();
    static boolean hookFails;

    final List<SubjectId> remembered = new ArrayList<>();
    final List<String> order = new ArrayList<>();
    boolean navigated;
    int failedReactions;
    boolean subjectBoundDuringHook;
    String sessionIdDuringHook;

    @Override protected boolean offerRememberMe() {
      if (offerFails) {
        throw new IllegalStateException("configuration unreadable");
      }
      return offer;
    }

    @Override protected void onRememberMe(SubjectId subjectId) {
      remembered.add(subjectId);
      order.add("onRememberMe");
      subjectBoundDuringHook = CurrentSubject.current().isPresent();
      sessionIdDuringHook = liveId();
      if (hookFails) {
        throw new IllegalStateException("token store unreachable: plain-token-material");
      }
    }

    @Override protected LoginContinuation afterCredentialsVerified() {
      return continuation;
    }

    @Override public boolean checkCredentials() {
      boolean ok = PASSWORD.equals(password());
      if (ok) {
        SubjectStores.subjectStore().setCurrentSubject(username(), String.class);
      }
      return ok;
    }

    @Override public void navigateToApp() {
      navigated = true;
      order.add("navigateToApp");
    }

    @Override public void reactOnFailedLogin() {
      failedReactions++;
    }
  }

  /** The second-factor view of the tests; its button completes the login as a verified TOTP. */
  @Route("test/er44-second-factor")
  public static class RememberingSecondFactorView extends SecondFactorView {
    static boolean hookFails;

    final List<SubjectId> remembered = new ArrayList<>();
    final List<String> order = new ArrayList<>();
    boolean navigated;
    boolean subjectBoundDuringHook;
    String sessionIdDuringHook;

    @Override protected Optional<Component> factorComponent(ProofMethod factor,
                                                            PendingSecondFactor pending) {
      Button button = new Button("confirm",
          event -> completeLogin(AuthenticationProof.totp(Instant.now())));
      button.setId(CONFIRM_TOTP_ID);
      return Optional.of(button);
    }

    void fail() {
      reportFailedFactor(ProofMethod.TOTP, "totp/code-invalid");
    }

    @Override protected void onRememberMe(SubjectId subjectId) {
      remembered.add(subjectId);
      order.add("onRememberMe");
      subjectBoundDuringHook = CurrentSubject.current().isPresent();
      sessionIdDuringHook = liveId();
      if (hookFails) {
        throw new IllegalStateException("token store unreachable");
      }
    }

    @Override protected Class<? extends Component> loginNavigationTarget() {
      return RememberingLoginView.class;
    }

    @Override protected void reactOnSecondFactorRefused(String code) {
      // stays on this view, so the test can press the button of the dropped login
    }

    @Override public void navigateToApp() {
      navigated = true;
      order.add("navigateToApp");
    }
  }

  /** A policy with fixed answers. */
  private static final class FixedPolicy implements LoginAttemptPolicy {
    LoginAttemptDecision before = LoginAttemptDecision.allowed();
    LoginAttemptDecision confirm = LoginAttemptDecision.allowed();

    @Override public LoginAttemptDecision beforeAttempt(LoginAttemptContext context) {
      return before;
    }

    @Override public void recordSuccess(LoginAttemptContext context) {
      // nothing to record
    }

    @Override public void recordFailure(LoginAttemptContext context) {
      // nothing to record
    }

    @Override public LoginAttemptDecision confirmSuccess(LoginAttemptContext context) {
      return confirm;
    }

    @Override public void abandonAttempt(LoginAttemptContext context) {
      // nothing to give back
    }
  }
}
