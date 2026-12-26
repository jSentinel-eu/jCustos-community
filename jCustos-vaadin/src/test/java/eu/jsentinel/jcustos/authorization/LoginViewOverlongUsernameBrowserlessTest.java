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
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.router.Route;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL015 (CWE-770, CWE-779): the maximum length of the user-name field binds the browser only. A
 * longer value - as a manipulated RPC call sends it - is refused on the server like wrong
 * credentials, without running the credential check, and audited with the bounded name.
 */
@DisplayName("SL015 - LoginView refuses an over-long user name on the server")
class LoginViewOverlongUsernameBrowserlessTest extends BrowserlessTest {

  private static final String PASSWORD = "correct horse battery";

  private final RecordingAuditSink audit = new RecordingAuditSink();

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setLoginAttemptPolicy(new InMemoryLoginAttemptPolicy(
        LoginAttemptConfiguration.defaults(), Clock.systemUTC(), audit));
  }

  @AfterEach
  void cleanUp() {
    JCustosServiceResolver.resetAll();
  }

  private void submit(String username, String password) {
    // setValue on the server side ignores maxLength, as a manipulated request does
    $view(TextField.class).id(LoginView.TF_USERNAME_ID).setValue(username);
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(password);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
  }

  private List<LoginFailed> failures() {
    return audit.events().stream()
        .filter(LoginFailed.class::isInstance)
        .map(LoginFailed.class::cast)
        .toList();
  }

  @Test
  @DisplayName("acceptance 5: a name of 10 000 characters is refused unchecked and audited bounded")
  void overlongNameIsRefusedWithoutACheck() {
    CountingLoginView view = navigate(CountingLoginView.class);
    String name = "a".repeat(10_000);

    submit(name, PASSWORD);

    assertEquals(0, view.checks, "the credential check must not run for an over-long name");
    assertEquals(1, view.failedReactions);
    assertFalse(view.navigated);
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty());
    List<LoginFailed> failures = failures();
    assertEquals(1, failures.size());
    assertEquals(SubjectKeyCanonicalizer.boundedForAudit(name), failures.getFirst().username());
    assertTrue(failures.getFirst().username().length() < 256);
  }

  @Test
  @DisplayName("a name at the field's maximum is checked as before")
  void nameAtTheMaximumIsChecked() {
    CountingLoginView view = navigate(CountingLoginView.class);
    String name = "b".repeat(SubjectKeyCanonicalizer.MAX_RAW_LENGTH);

    submit(name, PASSWORD);

    assertEquals(1, view.checks);
    assertTrue(view.navigated);
  }

  @Test
  @DisplayName("over-long attempts count towards the lockout of their key")
  void overlongAttemptsAreCounted() {
    CountingLoginView view = navigate(CountingLoginView.class);
    String name = "c".repeat(1_000);
    int threshold = LoginAttemptConfiguration.defaults().failureThreshold();

    for (int i = 0; i < threshold; i++) {
      submit(name, PASSWORD);
    }
    submit(name, PASSWORD);

    assertEquals(0, view.checks);
    assertEquals(threshold, view.failedReactions);
    assertEquals(1, view.lockouts, "the attempt after the threshold is locked out");
  }

  /** A view that counts its credential checks; the password is right for any user name. */
  @Route("test/sl015-overlong-login")
  public static class CountingLoginView extends LoginView {
    int checks;
    int failedReactions;
    int lockouts;
    boolean navigated;

    @Override public boolean checkCredentials() {
      checks++;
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
      failedReactions++;
    }

    @Override protected void reactOnLockedOut(
        eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision.LockedOut lockout) {
      lockouts++;
    }
  }
}
