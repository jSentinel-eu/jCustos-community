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
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.vaadin.InterruptibleVersionStore;
import eu.jsentinel.jcustos.session.vaadin.VaadinJCustosVersionContext;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.server.VaadinSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.lang.reflect.Method;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Phase 4c-Followup: verifies that {@link LoginView#validate()}
 * auto-captures the {@link JCustosVersion} snapshot into
 * {@link VaadinJCustosVersionContext} whenever both
 * {@code JCustosVersionStore} and {@code SubjectIdResolver} are
 * wired, and that the capture is a graceful no-op otherwise.
 */
@DisplayName("LoginView — auto JCustosVersion snapshot capture")
class LoginViewJCustosVersionCaptureTest {

  private static final String ALICE = "alice";

  @BeforeEach
  void setUp() {
    CurrentInstance.clearAll();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  @AfterEach
  void tearDown() {
    CurrentInstance.clearAll();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  @Test
  @DisplayName("both SPIs wired → validate() captures the current JCustosVersion onto the session")
  void captureWhenSpisWired() throws Exception {
    InMemoryVaadinSession session = bindSession();
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(subjectStore);
    subjectStore.setCurrentSubject(ALICE, String.class);

    InMemoryJCustosVersionStore versionStore = new InMemoryJCustosVersionStore();
    JCustosVersionKey aliceKey = new JCustosVersionKey(TenantId.DEFAULT, new SubjectId(ALICE));
    versionStore.increment(aliceKey); // current → 1
    versionStore.increment(aliceKey); // current → 2

    JCustosServiceResolver.setJCustosVersionStore(versionStore);
    JCustosServiceResolver.setSubjectIdResolver(stringSubjectIdResolver());

    TestLoginView view = new TestLoginView();
    view.acceptCredentials = true;
    setField(view, "username", TextField.class, "u");
    setField(view, "password", PasswordField.class, "p");

    invokeValidate(view);
    VaadinSession.setCurrent(session);   // restore — validate() may wipe CurrentInstance

    Optional<VaadinJCustosVersionContext.Snapshot> snapOpt =
        VaadinJCustosVersionContext.current(session);
    assertTrue(snapOpt.isPresent(),
        "snapshot must be recorded when both SPIs are configured");
    assertEquals(new SubjectId(ALICE), snapOpt.get().subjectId());
    assertEquals(TenantId.DEFAULT, snapOpt.get().tenant());
    assertEquals(new JCustosVersion(2L), snapOpt.get().snapshot(),
        "captured snapshot must equal the store's current value at login time");
  }

  @Test
  @DisplayName("no JCustosVersionStore → capture is skipped, session attribute stays unset")
  void noStoreSkipsCapture() throws Exception {
    InMemoryVaadinSession session = bindSession();
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(subjectStore);
    subjectStore.setCurrentSubject(ALICE, String.class);
    JCustosServiceResolver.setSubjectIdResolver(stringSubjectIdResolver());
    // intentionally: no setJCustosVersionStore()

    TestLoginView view = new TestLoginView();
    view.acceptCredentials = true;

    invokeValidate(view);
    VaadinSession.setCurrent(session);

    assertTrue(VaadinJCustosVersionContext.current(session).isEmpty());
  }

  @Test
  @DisplayName("no SubjectIdResolver → capture is skipped (framework cannot derive SubjectId)")
  void noResolverSkipsCapture() throws Exception {
    InMemoryVaadinSession session = bindSession();
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(subjectStore);
    subjectStore.setCurrentSubject(ALICE, String.class);
    JCustosServiceResolver.setJCustosVersionStore(new InMemoryJCustosVersionStore());
    // intentionally: no setSubjectIdResolver()

    TestLoginView view = new TestLoginView();
    view.acceptCredentials = true;

    invokeValidate(view);
    VaadinSession.setCurrent(session);

    assertTrue(VaadinJCustosVersionContext.current(session).isEmpty());
  }

  @Test
  @DisplayName("no current subject → capture is skipped even with both SPIs wired")
  void noSubjectSkipsCapture() throws Exception {
    InMemoryVaadinSession session = bindSession();
    SubjectStores.setSubjectStore(new InMemorySubjectStore()); // empty
    JCustosServiceResolver.setJCustosVersionStore(new InMemoryJCustosVersionStore());
    JCustosServiceResolver.setSubjectIdResolver(stringSubjectIdResolver());

    TestLoginView view = new TestLoginView();
    view.acceptCredentials = true;

    invokeValidate(view);
    VaadinSession.setCurrent(session);

    assertTrue(VaadinJCustosVersionContext.current(session).isEmpty());
  }

  @Test
  @DisplayName("SL212 a resolver that throws refuses the login: no session without a snapshot")
  void resolverException_refusesTheLogin() throws Exception {
    RecordingAuditSink audit = new RecordingAuditSink();
    JCustosServiceResolver.setJCustosAuditService(audit);
    InMemoryVaadinSession session = bindSession();
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(subjectStore);
    subjectStore.setCurrentSubject(ALICE, String.class);

    JCustosServiceResolver.setJCustosVersionStore(new InMemoryJCustosVersionStore());
    JCustosServiceResolver.setSubjectIdResolver(new SubjectIdResolver<String>() {
      @Override public SubjectId resolve(String s) {
        throw new IllegalStateException("directory lookup failed for " + s);
      }
    });

    TestLoginView view = new TestLoginView();
    view.acceptCredentials = true;

    String log = capturedLog(() -> invokeValidate(view));
    VaadinSession.setCurrent(session);

    // until 00.87.00 the login completed and the session was never checked for drift
    assertFalse(view.navigatedToApp, "the application must not be reached");
    assertEquals(1, view.failedReactions);
    assertTrue(subjectStore.currentSubject(String.class).isEmpty(), "the login is undone");
    assertTrue(VaadinJCustosVersionContext.current(session).isEmpty());
    assertEquals(LoginSessionRotation.REASON_SNAPSHOT_CAPTURE_FAILED,
        audit.single(SessionInvalidated.class).reason());
    assertTrue(log.contains(IllegalStateException.class.getName()), log);
    assertFalse(log.contains("directory lookup failed"), "SL210: the class only: " + log);
  }

  @Test
  @DisplayName("SC057 a resolver without a tenant refuses the login: no snapshot under DEFAULT")
  void nullTenant_refusesTheLogin() throws Exception {
    RecordingAuditSink audit = new RecordingAuditSink();
    JCustosServiceResolver.setJCustosAuditService(audit);
    InMemoryVaadinSession session = bindSession();
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(subjectStore);
    InMemoryJCustosVersionStore versionStore = new InMemoryJCustosVersionStore();
    JCustosServiceResolver.setJCustosVersionStore(versionStore);
    // the claim with the tenant is missing: the resolver breaks its "never null" contract
    JCustosServiceResolver.setSubjectIdResolver(new SubjectIdResolver<String>() {
      @Override public SubjectId resolve(String s) { return new SubjectId(s); }
      @Override public TenantId tenantFor(String s) { return null; }
    });

    TestLoginView view = new TestLoginView();
    view.acceptCredentials = true;
    view.bindOnCheck = subjectStore;

    String log = capturedLog(() -> invokeValidate(view));
    VaadinSession.setCurrent(session);

    // until 00.87.00 the snapshot (alice, DEFAULT, 0) was recorded and the login stood
    assertFalse(view.navigatedToApp, "the application must not be reached");
    assertEquals(1, view.failedReactions);
    assertTrue(subjectStore.currentSubject(String.class).isEmpty(), "the login is undone");
    assertTrue(VaadinJCustosVersionContext.current(session).isEmpty(),
        "no snapshot that a bump of (DEFAULT, alice) could decide");
    assertEquals(LoginSessionRotation.REASON_SNAPSHOT_CAPTURE_FAILED,
        audit.single(SessionInvalidated.class).reason());
    assertTrue(log.contains(JCustosVersionEnforcer.TENANT_UNRESOLVED), log);
    assertFalse(log.contains("subject=" + ALICE), "no subject id in the warning: " + log);

    // a bump of the unrelated DEFAULT account changes nothing for anybody
    versionStore.increment(new JCustosVersionKey(TenantId.DEFAULT, new SubjectId(ALICE)));
    assertTrue(VaadinJCustosVersionContext.current(session).isEmpty());
    assertTrue(subjectStore.currentSubject(String.class).isEmpty());
  }

  @Test
  @DisplayName("SC057 a resolver whose tenantFor throws refuses the login: no snapshot under DEFAULT")
  void throwingTenantFor_refusesTheLogin() throws Exception {
    RecordingAuditSink audit = new RecordingAuditSink();
    JCustosServiceResolver.setJCustosAuditService(audit);
    InMemoryVaadinSession session = bindSession();
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(subjectStore);
    JCustosServiceResolver.setJCustosVersionStore(new InMemoryJCustosVersionStore());
    // the subject resolves, only the tenant directory behind tenantFor is down
    JCustosServiceResolver.setSubjectIdResolver(new SubjectIdResolver<String>() {
      @Override public SubjectId resolve(String s) { return new SubjectId(s); }
      @Override public TenantId tenantFor(String s) {
        throw new IllegalStateException("tenant directory failed for " + s);
      }
    });

    TestLoginView view = new TestLoginView();
    view.acceptCredentials = true;
    view.bindOnCheck = subjectStore;

    String log = capturedLog(() -> invokeValidate(view));
    VaadinSession.setCurrent(session);

    assertFalse(view.navigatedToApp, "the application must not be reached");
    assertEquals(1, view.failedReactions);
    assertTrue(subjectStore.currentSubject(String.class).isEmpty(), "the login is undone");
    assertTrue(VaadinJCustosVersionContext.current(session).isEmpty(),
        "no snapshot under a tenant nobody resolved");
    assertEquals(LoginSessionRotation.REASON_SNAPSHOT_CAPTURE_FAILED,
        audit.single(SessionInvalidated.class).reason());
    assertTrue(log.contains(IllegalStateException.class.getName()), log);
    assertFalse(log.contains("tenant directory failed"), "SL210: the class only: " + log);
  }

  @Test
  @DisplayName("SL212 a version store that fails at the login refuses it; the next login with the store back succeeds")
  void failingStore_refusesTheLogin_untilTheStoreIsBack() throws Exception {
    RecordingAuditSink audit = new RecordingAuditSink();
    JCustosServiceResolver.setJCustosAuditService(audit);
    InMemoryVaadinSession session = bindSession();
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(subjectStore);
    InterruptibleVersionStore versionStore = new InterruptibleVersionStore();
    JCustosVersionKey aliceKey = new JCustosVersionKey(TenantId.DEFAULT, new SubjectId(ALICE));
    versionStore.delegate.increment(aliceKey);
    JCustosServiceResolver.setJCustosVersionStore(versionStore);
    JCustosServiceResolver.setSubjectIdResolver(stringSubjectIdResolver());

    TestLoginView first = new TestLoginView();
    first.acceptCredentials = true;
    first.bindOnCheck = subjectStore;
    versionStore.unavailable = true;
    invokeValidate(first);
    VaadinSession.setCurrent(session);

    assertFalse(first.navigatedToApp, "a login whose version cannot be recorded must not stand");
    assertEquals(1, first.failedReactions);
    assertTrue(subjectStore.currentSubject(String.class).isEmpty());
    assertEquals(LoginSessionRotation.REASON_SNAPSHOT_CAPTURE_FAILED,
        audit.single(SessionInvalidated.class).reason());

    // the store is reachable again: a fresh session logs in as usual
    audit.clear();
    InMemoryVaadinSession next = bindSession();
    versionStore.unavailable = false;
    TestLoginView second = new TestLoginView();
    second.acceptCredentials = true;
    second.bindOnCheck = subjectStore;
    invokeValidate(second);
    VaadinSession.setCurrent(next);

    assertTrue(second.navigatedToApp);
    assertEquals(new JCustosVersion(1L),
        VaadinJCustosVersionContext.current(next).orElseThrow().snapshot());
    assertTrue(audit.all(SessionInvalidated.class).stream()
        .noneMatch(event -> LoginSessionRotation.REASON_SNAPSHOT_CAPTURE_FAILED.equals(event.reason())));
  }

  @Test
  @DisplayName("SL212 Outcome: the 00.84.30 constructors report NOT_CONFIGURED, a null capture is refused")
  void outcome_constructors() {
    LoginSessionRotation.Outcome five = new LoginSessionRotation.Outcome(true, true, "a", "b", 2);
    LoginSessionRotation.Outcome four = new LoginSessionRotation.Outcome(true, true, "a", "b");
    assertEquals(LoginSessionRotation.SnapshotCapture.NOT_CONFIGURED, five.snapshotCapture());
    assertEquals(LoginSessionRotation.SnapshotCapture.NOT_CONFIGURED, four.snapshotCapture());
    assertFalse(five.snapshotCaptureFailed());
    assertTrue(new LoginSessionRotation.Outcome(true, true, "a", "b", 0,
        LoginSessionRotation.SnapshotCapture.FAILED).snapshotCaptureFailed());
    assertThrows(NullPointerException.class,
        () -> new LoginSessionRotation.Outcome(true, true, "a", "b", 0, null));
  }

  @Test
  @DisplayName("SL212 captureMissingSnapshot: records a missing snapshot, reports a failure, leaves an opted-out session alone")
  void captureMissingSnapshot_outcomes() {
    InMemoryVaadinSession session = bindSession();
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(subjectStore);
    subjectStore.setCurrentSubject(ALICE, String.class);
    JCustosServiceResolver.setSubjectIdResolver(stringSubjectIdResolver());

    assertEquals(LoginSessionRotation.SnapshotCapture.NOT_CONFIGURED,
        LoginSessionRotation.captureMissingSnapshot(), "no store: drift detection is not in use");

    InterruptibleVersionStore versionStore = new InterruptibleVersionStore();
    JCustosServiceResolver.setJCustosVersionStore(versionStore);
    versionStore.unavailable = true;
    assertEquals(LoginSessionRotation.SnapshotCapture.FAILED,
        LoginSessionRotation.captureMissingSnapshot());
    assertTrue(VaadinJCustosVersionContext.current(session).isEmpty());

    versionStore.unavailable = false;
    assertEquals(LoginSessionRotation.SnapshotCapture.CAPTURED,
        LoginSessionRotation.captureMissingSnapshot());
    assertEquals(JCustosVersion.INITIAL,
        VaadinJCustosVersionContext.current(session).orElseThrow().snapshot());
    versionStore.unavailable = true;
    assertEquals(LoginSessionRotation.SnapshotCapture.CAPTURED,
        LoginSessionRotation.captureMissingSnapshot(), "an existing snapshot is kept, the store not asked");

    subjectStore.deleteCurrentSubject(String.class);
    VaadinJCustosVersionContext.clear(session);
    assertEquals(LoginSessionRotation.SnapshotCapture.NO_SUBJECT,
        LoginSessionRotation.captureMissingSnapshot());
  }

  @Test
  @DisplayName("custom resolver (tenantFor != DEFAULT) is honored on the recorded snapshot")
  void customTenantOnSnapshot() throws Exception {
    InMemoryVaadinSession session = bindSession();
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(subjectStore);
    subjectStore.setCurrentSubject(ALICE, String.class);

    InMemoryJCustosVersionStore versionStore = new InMemoryJCustosVersionStore();
    TenantId acme = new TenantId("acme");
    versionStore.increment(new JCustosVersionKey(acme, new SubjectId(ALICE))); // acme/alice → 1
    JCustosServiceResolver.setJCustosVersionStore(versionStore);
    JCustosServiceResolver.setSubjectIdResolver(new SubjectIdResolver<String>() {
      @Override public SubjectId resolve(String s) { return new SubjectId(s); }
      @Override public TenantId tenantFor(String s) { return acme; }
    });

    TestLoginView view = new TestLoginView();
    view.acceptCredentials = true;

    invokeValidate(view);
    VaadinSession.setCurrent(session);

    VaadinJCustosVersionContext.Snapshot snap =
        VaadinJCustosVersionContext.current(session).orElseThrow();
    assertEquals(acme, snap.tenant());
    assertEquals(new JCustosVersion(1L), snap.snapshot());
  }

  // ── SC020: the snapshot is the version of the credential check ──

  @Test
  @DisplayName("SC020 a version raised after the check is drift: the snapshot stays at the check's version")
  void raiseAfterTheCheck_isDrift() throws Exception {
    InMemoryVaadinSession session = bindSession();
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(subjectStore);
    InMemoryJCustosVersionStore versionStore = new InMemoryJCustosVersionStore();
    JCustosServiceResolver.setJCustosVersionStore(versionStore);
    JCustosServiceResolver.setSubjectIdResolver(stringSubjectIdResolver());
    JCustosVersionKey aliceKey = new JCustosVersionKey(TenantId.DEFAULT, new SubjectId(ALICE));

    TestLoginView view = new TestLoginView();
    view.acceptCredentials = true;
    view.bindOnCheck = subjectStore;
    // a password reset after the check returned, before the login completes
    view.afterCheck = () -> versionStore.increment(aliceKey);

    invokeValidate(view);
    VaadinSession.setCurrent(session);

    assertTrue(view.navigatedToApp);
    VaadinJCustosVersionContext.Snapshot snap = VaadinJCustosVersionContext.current(session).orElseThrow();
    assertEquals(JCustosVersion.INITIAL, snap.snapshot(), "the version as it stood at the check");
    assertEquals(new JCustosVersion(1L), versionStore.current(aliceKey));
    assertInstanceOf(JCustosVersionEnforcer.EnforcementOutcome.SessionStale.class,
        new JCustosVersionEnforcer(versionStore, new RecordingAuditSink())
            .enforce(snap.subjectId(), snap.tenant(), snap.snapshot(), "sid", "/app"),
        "the first request of the session finds the drift");
  }

  @Test
  @DisplayName("SC020 versionKeyOf: a version raised during the check refuses the login")
  void versionKeyOf_raiseDuringTheCheck_refuses() throws Exception {
    RecordingAuditSink audit = new RecordingAuditSink();
    JCustosServiceResolver.setJCustosAuditService(audit);
    bindSession();
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(subjectStore);
    InMemoryJCustosVersionStore versionStore = new InMemoryJCustosVersionStore();
    JCustosServiceResolver.setJCustosVersionStore(versionStore);
    JCustosServiceResolver.setSubjectIdResolver(stringSubjectIdResolver());
    JCustosVersionKey aliceKey = new JCustosVersionKey(TenantId.DEFAULT, new SubjectId(ALICE));

    TestLoginView view = new TestLoginView();
    view.acceptCredentials = true;
    view.bindOnCheck = subjectStore;
    view.keyBeforeCheck = aliceKey;
    // the reset lands while the key derivation runs
    view.duringCheck = () -> versionStore.increment(aliceKey);

    invokeValidate(view);

    assertFalse(view.navigatedToApp, "the application must not be reached");
    assertEquals(1, view.failedReactions);
    assertTrue(subjectStore.currentSubject(String.class).isEmpty(), "the login is undone");
    assertEquals("Login refused after the credential check: " + LoginView.CREDENTIAL_CHANGED,
        audit.single(LoginFailed.class).reason());
  }

  @Test
  @DisplayName("SC020 versionKeyOf naming another account refuses the login")
  void versionKeyOf_otherAccount_refuses() throws Exception {
    RecordingAuditSink audit = new RecordingAuditSink();
    JCustosServiceResolver.setJCustosAuditService(audit);
    bindSession();
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(subjectStore);
    JCustosServiceResolver.setJCustosVersionStore(new InMemoryJCustosVersionStore());
    JCustosServiceResolver.setSubjectIdResolver(stringSubjectIdResolver());

    TestLoginView view = new TestLoginView();
    view.acceptCredentials = true;
    view.bindOnCheck = subjectStore;
    view.keyBeforeCheck = new JCustosVersionKey(TenantId.DEFAULT, new SubjectId("bob"));

    invokeValidate(view);

    assertFalse(view.navigatedToApp);
    assertEquals("Login refused after the credential check: " + LoginView.VERSION_KEY_MISMATCH,
        audit.single(LoginFailed.class).reason());
  }

  @Test
  @DisplayName("SC020 versionKeyOf without a change: the login completes with the version read before the check")
  void versionKeyOf_withoutChange_completes() throws Exception {
    InMemoryVaadinSession session = bindSession();
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(subjectStore);
    InMemoryJCustosVersionStore versionStore = new InMemoryJCustosVersionStore();
    JCustosVersionKey aliceKey = new JCustosVersionKey(TenantId.DEFAULT, new SubjectId(ALICE));
    versionStore.increment(aliceKey);
    JCustosServiceResolver.setJCustosVersionStore(versionStore);
    JCustosServiceResolver.setSubjectIdResolver(stringSubjectIdResolver());

    TestLoginView view = new TestLoginView();
    view.acceptCredentials = true;
    view.bindOnCheck = subjectStore;
    view.keyBeforeCheck = aliceKey;

    invokeValidate(view);
    VaadinSession.setCurrent(session);

    assertTrue(view.navigatedToApp);
    assertEquals(new JCustosVersion(1L), VaadinJCustosVersionContext.current(session).orElseThrow().snapshot());
  }

  /** What the real slf4j-simple logger writes to {@code System.err} while {@code action} runs. */
  private static String capturedLog(ThrowingRunnable action) throws Exception {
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

  @FunctionalInterface
  private interface ThrowingRunnable {
    void run() throws Exception;
  }

  // ── Reflection helpers (mirror LoginViewTest) ─────────────────

  private static <T> void setField(LoginView view, String name, Class<T> type, String value) throws Exception {
    Field f = LoginView.class.getDeclaredField(name);
    f.setAccessible(true);
    if (type == TextField.class) {
      ((TextField) f.get(view)).setValue(value);
    } else if (type == PasswordField.class) {
      ((PasswordField) f.get(view)).setValue(value);
    } else {
      throw new IllegalArgumentException("unsupported field type: " + type);
    }
  }

  private static void invokeValidate(LoginView view) throws Exception {
    Method m = LoginView.class.getDeclaredMethod("validate");
    m.setAccessible(true);
    m.invoke(view);
  }

  private static SubjectIdResolver<String> stringSubjectIdResolver() {
    return s -> new SubjectId(s);
  }

  private static InMemoryVaadinSession bindSession() {
    InMemoryVaadinSession session = new InMemoryVaadinSession();
    VaadinSession.setCurrent(session);
    return session;
  }

  /** Vaadin session stub mirroring the other tests. */
  static final class InMemoryVaadinSession extends VaadinSession {
    private final Map<Object, Object> attributes = new HashMap<>();
    InMemoryVaadinSession() { super(null); }
    @Override public void setAttribute(String name, Object value) {
      if (value == null) attributes.remove(name); else attributes.put(name, value);
    }
    @Override public <T> void setAttribute(Class<T> type, T value) {
      if (value == null) attributes.remove(type); else attributes.put(type, value);
    }
    @Override public Object getAttribute(String name) { return attributes.get(name); }
    @Override public <T> T getAttribute(Class<T> type) { return type.cast(attributes.get(type)); }
  }

  static final class TestLoginView extends LoginView {
    boolean acceptCredentials;
    boolean navigatedToApp;
    int failedReactions;
    InMemorySubjectStore bindOnCheck;
    JCustosVersionKey keyBeforeCheck;
    Runnable duringCheck = () -> { };
    Runnable afterCheck = () -> { };

    @Override public boolean checkCredentials() {
      duringCheck.run();
      if (acceptCredentials && bindOnCheck != null) {
        bindOnCheck.setCurrentSubject(ALICE, String.class);
      }
      return acceptCredentials;
    }

    @Override protected LoginContinuation afterCredentialsVerified() {
      afterCheck.run();
      return LoginContinuation.complete();
    }

    @Override protected Optional<JCustosVersionKey> versionKeyOf(String username) {
      return Optional.ofNullable(keyBeforeCheck);
    }

    @Override public void navigateToApp() { navigatedToApp = true; }
    @Override public void reactOnFailedLogin() { failedReactions++; }
  }
}
