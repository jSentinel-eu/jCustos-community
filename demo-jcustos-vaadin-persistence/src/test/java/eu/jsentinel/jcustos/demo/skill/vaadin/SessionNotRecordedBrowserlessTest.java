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

import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap.JCustosStorageProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.SessionStoreProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.MyLoginView;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
import eu.jsentinel.jcustos.persistence.eclipsestore.StorageLayout;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Instant;
import java.util.EnumSet;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL106 (CWE-390, CWE-613): a login whose session cannot be recorded in the inventory is
 * undone - a session no administrator sees cannot be revoked either. The session ends with
 * {@link MyLoginView#REASON_SESSION_NOT_RECORDED}, no subject stays bound, and the WARN line
 * names the exception class only, never its message or the session id.
 * <p>
 * No mocks: the real {@link MyLoginView} and a real Eclipse-Store storage pair whose session
 * store holds two records at most and is full of fresh revocations - a store in that state
 * refuses a new session with {@code persistence/session-store-capacity-exceeded} rather than
 * forget a revocation (JS-SEC-131). The pair is installed through the demo's own test seam
 * {@link JCustosStorageProvider#setPair(JCustosStoragePair)} and put back afterwards.
 */
@DisplayName("SL106 — a login whose session cannot be recorded is undone")
class SessionNotRecordedBrowserlessTest extends BrowserlessTest {

  private static final User ADMIN = new User(1L, "Admin",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final User BOB = new User(7L, "Bob", EnumSet.of(AuthorizationRole.USER));
  private static final String BOB_PASSWORD = "bob-pass-1234";
  private static final int CAPACITY = 2;

  private final RecordingAuditSink audit = new RecordingAuditSink();

  @BeforeAll
  static void isolateStorage() {
    TestDirectories.isolateStorage();
  }

  @BeforeEach
  void setUp() {
    SkillDemoTestSupport.runDemoBootstrap();
    JCustosServiceResolver.setJCustosAuditService(audit);
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
    // an administrator exists, so the first-administrator set-up is closed
    UserDirectoryProvider.directory().addUser("admin", "admin-pass-1234", ADMIN);
    UserDirectoryProvider.directory().addUser("bob", BOB_PASSWORD, BOB);
    TestDirectories.resetBootstrapWiring();
  }

  @AfterEach
  void tearDown() {
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
    TestDirectories.resetBootstrapWiring();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a session store full of revocations: the login is undone and a WARN names the exception class only")
  void fullStoreUndoesTheLogin() throws IOException {
    JCustosStoragePair shared = JCustosStorageProvider.pair();
    JCustosStoragePair full = JCustosStorageFactory.openAt(
        Files.createTempDirectory("jcustos-demo-full-inventory"), StorageLayout.DEFAULT, CAPACITY);
    VaadinSession session = VaadinSession.getCurrent();
    String output;
    String sessionId;
    try {
      JCustosStorageProvider.setPair(full);
      fillWithRevocations(SessionStoreProvider.sessionStore());
      navigate(MyLoginView.class);
      output = captureStdErr(this::submitIntoASessionThatMayEnd);
      sessionId = session.getSession() == null ? null : session.getSession().getId();
    } finally {
      JCustosStorageProvider.setPair(shared);
      full.close();
    }

    assertNotEquals(VaadinSessionState.OPEN, session.getState(),
        "an unrecorded session cannot be revoked, so it must not stay open");
    assertNull(session.getAttribute(User.class), "no subject stays bound");
    assertEquals(Optional.empty(), SubjectStores.subjectStore().currentSubject(User.class));
    assertTrue(audit.events().stream()
            .filter(SessionInvalidated.class::isInstance).map(SessionInvalidated.class::cast)
            .anyMatch(ended -> ended.reason().equals(MyLoginView.REASON_SESSION_NOT_RECORDED)),
        "the session ends with its own reason: " + audit.events());
    String warning = output.lines()
        .filter(line -> line.contains("could not be recorded in the session inventory"))
        .findFirst()
        .orElseThrow(() -> new AssertionError("no WARN line about the failed recording:\n" + output));
    assertTrue(warning.contains("WARN"), warning);
    assertTrue(warning.endsWith("The session could not be recorded in the session inventory ("
            + IllegalStateException.class.getName() + "); the login is undone, because an "
            + "unrecorded session cannot be revoked"),
        "the line carries the exception class and nothing else of the failure: " + warning);
    assertFalse(sessionId != null && output.contains(sessionId),
        "the session id is the session cookie and must not reach the log:\n" + output);
  }

  // ── helpers ────────────────────────────────────────────────────

  /** Fills the store with fresh revocations, which it never evicts for a new session. */
  private static void fillWithRevocations(SessionStore store) {
    Instant now = Instant.now();
    for (int i = 0; i < CAPACITY; i++) {
      SessionRecord active = TestDirectories.record("sl106-revoked-" + i, "9" + i);
      store.save(active.revokedAt(now));
    }
  }

  /**
   * The browserless UI may belong to a session the login has just ended; the harness can report
   * that as an error of its own, while what the product did is asserted by the caller.
   */
  private void submitIntoASessionThatMayEnd() {
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue("bob");
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(BOB_PASSWORD);
    try {
      test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
    } catch (AssertionError | RuntimeException uiOfAClosedSession) {
      // see above
    }
  }

  private static synchronized String captureStdErr(Runnable action) {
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
}
