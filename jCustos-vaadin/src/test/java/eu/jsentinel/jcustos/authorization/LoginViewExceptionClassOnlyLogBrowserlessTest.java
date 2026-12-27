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

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.CredentialCheckGate;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.router.Route;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL210 (XR09-3, CWE-532, CWE-209): the catch blocks of the {@link LoginView} report the class
 * of an exception, never its message. The policy and the view below are real implementations
 * whose exceptions quote what was entered, as a database-backed policy keyed by the user name
 * does; the log is the real slf4j-simple output on {@code System.err}. Before the fix the three
 * paths logged {@code Throwable.toString()} - class and message - at WARN.
 */
@DisplayName("SL210 - the login view logs the class of a failing policy or reaction, not its message")
class LoginViewExceptionClassOnlyLogBrowserlessTest extends BrowserlessTest {

  /** What a user typed into the user-name field by mistake: the password. */
  private static final String TYPED_BY_MISTAKE = "S3cret-typed-by-mistake";
  private static final String PASSWORD = "correct horse battery";

  private final RecordingAuditSink audit = new RecordingAuditSink();

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(audit);
  }

  @AfterEach
  void cleanUp() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a deferred check: abandonAttempt fails with the user name in its message - the log names the class only")
  void deferredCheck_abandonFailure_logsTheClassOnly() {
    KeyQuotingPolicy policy = new KeyQuotingPolicy(singlePermitGate());
    JCustosServiceResolver.setLoginAttemptPolicy(policy);
    navigate(ClassOnlyLoginView.class);
    CredentialCheckGate.Admission.Entered held = assertInstanceOf(
        CredentialCheckGate.Admission.Entered.class, policy.gate.enter());
    try {
      String log = capturedLog(() -> submit(TYPED_BY_MISTAKE, PASSWORD));

      assertEquals(1, policy.abandoned, "the deferral gives the reservation back");
      assertTrue(log.contains("LoginAttemptPolicy.abandonAttempt failed: "
          + IllegalStateException.class.getName()), log);
      assertFalse(log.contains(TYPED_BY_MISTAKE), "the entered user name must not reach the log: " + log);
    } finally {
      held.close();
    }
  }

  @Test
  @DisplayName("an unverifiable check: abandonAttempt fails with the user name in its message - the log names the class only")
  void unavailableCheck_abandonFailure_logsTheClassOnly() {
    KeyQuotingPolicy policy = new KeyQuotingPolicy(null);
    JCustosServiceResolver.setLoginAttemptPolicy(policy);
    ClassOnlyLoginView view = navigate(ClassOnlyLoginView.class);
    view.unavailable = true;

    String log = capturedLog(() -> submit(TYPED_BY_MISTAKE, PASSWORD));

    assertEquals(1, policy.abandoned);
    assertTrue(log.contains("LoginAttemptPolicy.abandonAttempt failed: "
        + IllegalStateException.class.getName()), log);
    assertFalse(log.contains(TYPED_BY_MISTAKE), log);
  }

  @Test
  @DisplayName("locked during the check: reactOnLockedOut fails with the user name in its message - the log names the class only")
  void lockedDuringCheck_reactionFailure_logsTheClassOnly() {
    KeyQuotingPolicy policy = new KeyQuotingPolicy(null);
    policy.confirm = LoginAttemptDecision.lockedOut(Duration.ofMinutes(5), 5);
    JCustosServiceResolver.setLoginAttemptPolicy(policy);
    ClassOnlyLoginView view = navigate(ClassOnlyLoginView.class);
    view.failingLockoutReaction = true;

    // the undone login ends the session: the server-side click, as for every such login
    String log = capturedLog(() -> {
      fill(TYPED_BY_MISTAKE, PASSWORD);
      $view(Button.class).id(LoginView.BTN_LOGIN_ID).click();
    });

    assertFalse(view.navigated, "the lockout stands");
    assertTrue(log.contains("reactOnLockedOut failed after the login was undone: "
        + IllegalStateException.class.getName()), log);
    assertFalse(log.contains(TYPED_BY_MISTAKE), log);
  }

  // ── helpers ──

  private void submit(String username, String password) {
    fill(username, password);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
  }

  private void fill(String username, String password) {
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue(username);
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(password);
  }

  private static String capturedLog(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  private static CredentialCheckGate singlePermitGate() {
    return CredentialCheckGate.of(LoginAttemptLimits.defaults()
        .withMaxConcurrentCredentialChecks(1)
        .withGateWait(Duration.ZERO)
        .withGateRetryAfter(Duration.ofSeconds(4)), Clock.systemUTC(), null);
  }

  // ── fixtures ──

  /** A view whose check binds the user on the right password, or reports "cannot verify". */
  @Route("test/sl210-login")
  public static class ClassOnlyLoginView extends LoginView {
    boolean unavailable;
    boolean failingLockoutReaction;
    boolean navigated;

    @Override public boolean checkCredentials() {
      if (unavailable) {
        throw new CredentialVerificationUnavailableException();
      }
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
      // nothing to show in this test
    }

    @Override protected void reactOnVerificationUnavailable() {
      // nothing to show in this test
    }

    @Override protected void reactOnCredentialCheckDeferred(Duration retryAfter) {
      // nothing to show in this test
    }

    @Override protected void reactOnLockedOut(LoginAttemptDecision.LockedOut lockout) {
      if (failingLockoutReaction) {
        throw new IllegalStateException("cannot render the lockout notice for " + username());
      }
    }
  }

  /**
   * A policy keyed by the entered user name whose failures quote the key - as a policy backed by
   * a database table reports a constraint violation.
   */
  private static final class KeyQuotingPolicy implements LoginAttemptPolicy {
    final CredentialCheckGate gate;
    LoginAttemptDecision confirm = LoginAttemptDecision.allowed();
    int abandoned;

    KeyQuotingPolicy(CredentialCheckGate gate) {
      this.gate = gate;
    }

    @Override public LoginAttemptDecision beforeAttempt(LoginAttemptContext context) {
      return LoginAttemptDecision.allowed();
    }

    @Override public void recordSuccess(LoginAttemptContext context) {
      // nothing recorded
    }

    @Override public void recordFailure(LoginAttemptContext context) {
      // nothing recorded
    }

    @Override public LoginAttemptDecision confirmSuccess(LoginAttemptContext context) {
      return confirm;
    }

    @Override public void abandonAttempt(LoginAttemptContext context) {
      abandoned++;
      throw new IllegalStateException("constraint violated for key " + context.username());
    }

    @Override public CredentialCheckGate credentialCheckGate() {
      return gate == null ? LoginAttemptPolicy.super.credentialCheckGate() : gate;
    }
  }
}
