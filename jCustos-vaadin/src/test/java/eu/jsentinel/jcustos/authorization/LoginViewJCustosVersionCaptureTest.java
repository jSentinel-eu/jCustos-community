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
import eu.jsentinel.jcustos.session.vaadin.VaadinJCustosVersionContext;
import eu.jsentinel.jcustos.audit.LoginFailed;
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

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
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
  @DisplayName("resolver exceptions are swallowed — login flow is not blocked")
  void resolverExceptionSwallowed() throws Exception {
    InMemoryVaadinSession session = bindSession();
    InMemorySubjectStore subjectStore = new InMemorySubjectStore();
    SubjectStores.setSubjectStore(subjectStore);
    subjectStore.setCurrentSubject(ALICE, String.class);

    JCustosServiceResolver.setJCustosVersionStore(new InMemoryJCustosVersionStore());
    JCustosServiceResolver.setSubjectIdResolver(new SubjectIdResolver<String>() {
      @Override public SubjectId resolve(String s) { throw new RuntimeException("boom"); }
    });

    TestLoginView view = new TestLoginView();
    view.acceptCredentials = true;

    invokeValidate(view);
    VaadinSession.setCurrent(session);

    // capture skipped, but validate() must have reached navigateToApp
    assertTrue(view.navigatedToApp,
        "login flow must complete even when snapshot capture throws");
    assertTrue(VaadinJCustosVersionContext.current(session).isEmpty());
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
