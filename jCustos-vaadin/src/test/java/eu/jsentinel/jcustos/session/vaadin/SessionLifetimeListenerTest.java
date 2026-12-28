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
package eu.jsentinel.jcustos.session.vaadin;

import eu.jsentinel.jcustos.audit.SessionExpired;
import eu.jsentinel.jcustos.authorization.LoginListener;
import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import eu.jsentinel.jcustos.session.SessionContext;
import eu.jsentinel.jcustos.session.SessionDecision;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.SessionPolicyDecision;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.Location;
import com.vaadin.flow.router.NavigationTrigger;
import com.vaadin.flow.router.Router;
import com.vaadin.flow.router.internal.AbstractRouteRegistry;
import com.vaadin.flow.server.VaadinContext;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.WrappedSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("SessionLifetimeListener")
class SessionLifetimeListenerTest {

  private static final Instant T0 = Instant.parse("2026-05-10T10:00:00Z");

  private final RecordingAuditSink audit = new RecordingAuditSink();

  /**
   * Strong reference to the session bound by {@link #bindSession(Instant)}.
   * {@code CurrentInstance} only holds a {@code WeakReference}; without this
   * field a GC pause between binding and {@code beforeEnter} made
   * {@code VaadinSession.getCurrent()} return {@code null} intermittently.
   */
  private InMemoryVaadinSession boundSession;

  @BeforeEach
  void resetState() {
    JCustosServiceResolver.resetAll();
    LoginListeners.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    CurrentInstance.clearAll();
  }

  @AfterEach
  void cleanUp() {
    JCustosServiceResolver.resetAll();
    LoginListeners.reset();
    CurrentInstance.clearAll();
    boundSession = null;
  }

  @Test
  @DisplayName("no current VaadinSession → listener is a safe no-op")
  void noSession_noop() {
    SessionLifetimeListener listener = new SessionLifetimeListener(
        Clock.fixed(T0, ZoneOffset.UTC));
    RecordingEvent event = new RecordingEvent();

    listener.beforeEnter(event);

    assertNull(event.forwardTarget);
    assertTrue(audit.events().isEmpty());
  }

  @Test
  @DisplayName("active session writes the current time back as the new lastActivity")
  void activeSession_advancesLastActivity() {
    InMemoryVaadinSession session = bindSession(T0);
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    JCustosServiceResolver.setSessionPolicy(new AlwaysActive<String>());

    Instant later = T0.plusSeconds(30);
    SessionLifetimeListener listener = new SessionLifetimeListener(
        Clock.fixed(later, ZoneOffset.UTC));
    RecordingEvent event = new RecordingEvent();

    listener.beforeEnter(event);

    assertEquals(later, session.getAttribute(SessionLifetimeListener.LAST_ACTIVITY_ATTRIBUTE));
    assertNull(event.forwardTarget);
    assertTrue(audit.events().isEmpty(), "active sessions must not emit SESSION_EXPIRED");
  }

  @Test
  @DisplayName("SC018: only a navigation the browser starts is activity")
  void personNavigationTriggers() {
    assertEquals(EnumSet.of(NavigationTrigger.PAGE_LOAD, NavigationTrigger.REFRESH,
            NavigationTrigger.ROUTER_LINK, NavigationTrigger.HISTORY, NavigationTrigger.CLIENT_SIDE),
        SessionLifetimeListener.PERSON_NAVIGATION_TRIGGERS);
    for (NavigationTrigger trigger : NavigationTrigger.values()) {
      assertEquals(SessionLifetimeListener.PERSON_NAVIGATION_TRIGGERS.contains(trigger),
          SessionLifetimeListener.isPersonNavigation(new RecordingEvent(trigger)), trigger.name());
    }
  }

  @Test
  @DisplayName("SC018: UI.navigate, a forward and refreshCurrentRoute are checked but do not extend the session")
  void serverSideNavigation_isNoActivity() {
    LoginListeners.setLoginListener(new TestLoginListener());
    for (NavigationTrigger trigger : List.of(NavigationTrigger.UI_NAVIGATE,
        NavigationTrigger.PROGRAMMATIC, NavigationTrigger.REFRESH_ROUTE)) {
      InMemoryVaadinSession session = bindSession(T0);
      SubjectStores.setSubjectStore(new InMemorySubjectStore());
      SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
      session.setAttribute(SessionLifetimeListener.LAST_ACTIVITY_ATTRIBUTE, T0);

      // within the idle timeout: checked, active, but the stamp stays where the person left it
      navigateAt(T0.plus(Duration.ofMinutes(20)), new RecordingEvent(trigger));
      assertEquals(T0, session.getAttribute(SessionLifetimeListener.LAST_ACTIVITY_ATTRIBUTE),
          trigger + " must not advance the activity");

      // a second rotation of the kiosk view 20 minutes later is past the idle timeout
      RecordingEvent late = new RecordingEvent(trigger);
      navigateAt(T0.plus(Duration.ofMinutes(40)), late);
      assertEquals(StubLoginView.class, late.forwardTarget, trigger + " still ends an idle session");
      assertTrue(audit.events().stream().anyMatch(SessionExpired.class::isInstance));
      audit.clear();
      CurrentInstance.clearAll();
    }
  }

  @Test
  @DisplayName("SC018: a router link within the idle timeout extends the session")
  void browserNavigation_isActivity() {
    InMemoryVaadinSession session = bindSession(T0);
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    LoginListeners.setLoginListener(new TestLoginListener());
    session.setAttribute(SessionLifetimeListener.LAST_ACTIVITY_ATTRIBUTE, T0);

    Instant first = T0.plus(Duration.ofMinutes(20));
    navigateAt(first, new RecordingEvent(NavigationTrigger.ROUTER_LINK));
    assertEquals(first, session.getAttribute(SessionLifetimeListener.LAST_ACTIVITY_ATTRIBUTE));

    RecordingEvent second = new RecordingEvent(NavigationTrigger.HISTORY);
    navigateAt(T0.plus(Duration.ofMinutes(40)), second);
    assertNull(second.forwardTarget, "the session was extended by the router link");
    assertTrue(audit.events().isEmpty());
  }

  @Test
  @DisplayName("SC088: a failing audit sink still ends the idle session; the lost SessionExpired is counted")
  void failingSink_idleSessionStillEnds_lossCounted() {
    JCustosServiceResolver.setJCustosAuditService(new ThrowingAuditService());
    bindSession(Instant.now().minus(java.time.Duration.ofMinutes(31)));
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    LoginListeners.setLoginListener(new TestLoginListener());
    long before = SessionLifetimeListener.auditPublisher().failures();
    RecordingEvent event = new RecordingEvent();

    new SessionLifetimeListener(Clock.systemUTC()).beforeEnter(event);

    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty(),
        "the idle session ends although its audit event is lost");
    assertSame(StubLoginView.class, event.forwardTarget);
    assertEquals(before + 1, SessionLifetimeListener.auditPublisher().failures());
  }

  @Test
  @DisplayName("SC088: a failing audit sink never stops a revocation's SessionInvalidated from being counted")
  void failingSink_revocationAuditCounted() {
    JCustosServiceResolver.setJCustosAuditService(new ThrowingAuditService());
    long before = VaadinSessionRevocation.auditPublisher().failures();

    VaadinSessionRevocation.auditRevoked("alice", "session-1");

    assertEquals(before + 1, VaadinSessionRevocation.auditPublisher().failures());
  }

  /** An audit service whose store is unavailable. */
  private static final class ThrowingAuditService
      implements eu.jsentinel.jcustos.audit.JCustosAuditService {
    @Override public void publish(eu.jsentinel.jcustos.audit.AuditEvent event) {
      throw new IllegalStateException("audit store unavailable");
    }

    @Override public java.util.List<eu.jsentinel.jcustos.audit.AuditEvent> query(
        eu.jsentinel.jcustos.audit.AuditQuery query) {
      return java.util.List.of();
    }
  }

  @Test
  @DisplayName("JS-SEC-065: with no registered policy the secure default expires an idle session")
  void defaultPolicy_idleTimeout_expires() {
    // The secure default runs on the system clock, so the session must be created relative to it:
    // 31 minutes of inactivity trips the 30-minute idle timeout, well inside the 12-hour cap.
    bindSession(Instant.now().minus(java.time.Duration.ofMinutes(31)));
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    LoginListeners.setLoginListener(new TestLoginListener());
    JCustosServiceResolver.<String>setSubjectIdResolver(s -> SubjectId.of("resolved-" + s));
    // no setSessionPolicy(...) — the resolver default must enforce the 30-minute idle timeout
    SessionLifetimeListener listener = new SessionLifetimeListener(Clock.systemUTC());
    RecordingEvent event = new RecordingEvent();
    listener.beforeEnter(event);
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty(),
        "the secure default must end the idle session");
    assertSame(StubLoginView.class, event.forwardTarget);
    assertTrue(audit.events().stream().anyMatch(e -> e instanceof SessionExpired ex
        && "IdleTimeout".equals(ex.reason()) && "resolved-alice".equals(ex.subjectId())),
        "SessionExpired(IdleTimeout) must be audited; got " + audit.events());
  }

  @Test
  @DisplayName("JS-SEC-065: with no registered policy a fresh session stays active")
  void defaultPolicy_freshSession_active() {
    bindSession(Instant.now().minusSeconds(60));
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    SessionLifetimeListener listener = new SessionLifetimeListener(Clock.systemUTC());
    RecordingEvent event = new RecordingEvent();
    listener.beforeEnter(event);
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isPresent());
    assertNull(event.forwardTarget);
    assertTrue(audit.events().isEmpty());
  }

  @Test
  @DisplayName("idle-timeout drops the subject, emits SESSION_EXPIRED, forwards to login")
  void idleTimeout_clearsSubjectAndForwards() {
    bindSession(T0);
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    LoginListeners.setLoginListener(new TestLoginListener());
    JCustosServiceResolver.setSessionPolicy(
        new AlwaysDecide<String>(SessionPolicyDecision.idleTimeout()));
    // JS-SEC-004: the audit subjectId must come from the resolver, not toString().
    JCustosServiceResolver.<String>setSubjectIdResolver(s -> SubjectId.of("resolved-" + s));

    SessionLifetimeListener listener = new SessionLifetimeListener(
        Clock.fixed(T0.plusSeconds(60), ZoneOffset.UTC));
    RecordingEvent event = new RecordingEvent();

    listener.beforeEnter(event);

    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty(),
        "subject must be removed on expiry");
    assertSame(StubLoginView.class, event.forwardTarget,
        "expired sessions must be forwarded to the configured login view");
    assertEquals(1, audit.events().size());
    SessionExpired ev = (SessionExpired) audit.events().get(0);
    assertEquals("IdleTimeout", ev.reason());
    assertEquals("resolved-alice", ev.subjectId(),
        "audit subjectId must be the resolver value, never subject.toString()");
  }

  @Test
  @DisplayName("JS-SEC-004: no resolver → audit subjectId is a non-PII handle, never subject.toString()")
  void noResolver_subjectIdFallsBackToNonPiiHandle() {
    bindSession(T0);
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    LoginListeners.setLoginListener(new TestLoginListener());
    JCustosServiceResolver.setSessionPolicy(
        new AlwaysDecide<String>(SessionPolicyDecision.idleTimeout()));
    // No SubjectIdResolver registered — SessionMetadata rejects a blank id, so
    // the listener must fall back to a non-blank, non-PII identity handle.

    SessionLifetimeListener listener = new SessionLifetimeListener(
        Clock.fixed(T0.plusSeconds(60), ZoneOffset.UTC));

    listener.beforeEnter(new RecordingEvent());

    SessionExpired ev = (SessionExpired) audit.events().get(0);
    assertNotEquals("alice", ev.subjectId(),
        "must never fall back to subject.toString() (JS-SEC-004)");
    assertTrue(ev.subjectId().startsWith("String@"),
        "fallback is a class@identityHashCode handle; got " + ev.subjectId());
  }

  @Test
  @DisplayName("JS-SEC-097 / XR05: a subject store that cannot be read stops the check - it is not 'no subject'")
  void unreadableSubjectStore_stopsTheCheck() {
    InMemoryVaadinSession session = bindSession(T0);
    SubjectStores.setSubjectStore(new UnreadableSubjectStore());
    JCustosServiceResolver.setSessionPolicy(
        new AlwaysDecide<String>(SessionPolicyDecision.idleTimeout()));
    SessionLifetimeListener listener = new SessionLifetimeListener(
        Clock.fixed(T0.plusSeconds(60), ZoneOffset.UTC));
    RecordingEvent event = new RecordingEvent();

    // CurrentSubject.current() would read the failure as "no subject" - for this check
    // "nothing to end" - and let the request through.
    IllegalStateException failure = assertThrows(IllegalStateException.class,
        () -> listener.beforeEnter(event));

    assertEquals(UnreadableSubjectStore.MESSAGE, failure.getMessage());
    assertNull(session.getAttribute(SessionLifetimeListener.LAST_ACTIVITY_ATTRIBUTE),
        "an unreadable store is no anonymous activity");
    assertNull(event.forwardTarget);
  }

  @Test
  @DisplayName("absolute-lifetime expiry uses the ABSOLUTE_LIFETIME audit label")
  void absoluteLifetime_label() {
    bindSession(T0);
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    LoginListeners.setLoginListener(new TestLoginListener());
    JCustosServiceResolver.setSessionPolicy(
        new AlwaysDecide<String>(SessionPolicyDecision.absoluteLifetimeExceeded()));

    SessionLifetimeListener listener = new SessionLifetimeListener(
        Clock.fixed(T0.plusSeconds(60), ZoneOffset.UTC));

    listener.beforeEnter(new RecordingEvent());

    assertEquals(1, audit.events().size());
    assertEquals("AbsoluteLifetimeExceeded",
        ((SessionExpired) audit.events().get(0)).reason());
  }

  @Test
  @DisplayName("no current subject → listener does not advance last-activity and does not audit")
  void noSubject_noop() {
    bindSession(T0);
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    // no setCurrentSubject

    SessionLifetimeListener listener = new SessionLifetimeListener(
        Clock.fixed(T0.plusSeconds(60), ZoneOffset.UTC));
    RecordingEvent event = new RecordingEvent();

    listener.beforeEnter(event);

    assertNull(event.forwardTarget);
    assertTrue(audit.events().isEmpty());
  }

  @Test
  @DisplayName("JS-SEC-155: Vaadin's last request timestamp is no activity signal, the listener's own attribute is")
  void vaadinLastRequestTimestamp_isNoActivitySignal() {
    InMemoryVaadinSession session = bindSession(T0);
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    LoginListeners.setLoginListener(new TestLoginListener());
    Instant now = T0.plus(Duration.ofMinutes(45));
    JCustosServiceResolver.setSessionPolicy(new TimeoutSessionPolicy<>(
        new TimeoutSessionPolicy.Config(Duration.ofMinutes(30), Duration.ofHours(12), false, "/login"),
        Clock.fixed(now, ZoneOffset.UTC), audit));
    SessionLifetimeListener listener = new SessionLifetimeListener(Clock.fixed(now, ZoneOffset.UTC));

    // the listener's own stamp, five minutes old: the session is active
    session.setAttribute(SessionLifetimeListener.LAST_ACTIVITY_ATTRIBUTE, T0.plus(Duration.ofMinutes(40)));
    RecordingEvent active = new RecordingEvent();
    listener.beforeEnter(active);
    assertNull(active.forwardTarget, "recorded user activity must keep the session alive");
    assertTrue(audit.events().isEmpty());

    // Vaadin stamps getLastRequestTimestamp() for every UIDL message, automatic polls
    // included. A fresh Vaadin stamp without recorded user activity is an idle session.
    session.setAttribute(SessionLifetimeListener.LAST_ACTIVITY_ATTRIBUTE, null);
    session.setLastRequestTimestamp(T0.plus(Duration.ofMinutes(44)).toEpochMilli());
    RecordingEvent expired = new RecordingEvent();
    listener.beforeEnter(expired);
    assertSame(StubLoginView.class, expired.forwardTarget);
    assertEquals("IdleTimeout", ((SessionExpired) audit.events().get(0)).reason());
  }

  @Test
  @DisplayName("SB28: a policy with beforeNavigation only is reported once, naming the policy, while it keeps a 30-day-old session")
  void beforeNavigationOnlyPolicy_warnsOnce() {
    bindSession(Instant.now().minus(Duration.ofDays(30)));
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    LoginListeners.setLoginListener(new TestLoginListener());
    BeforeNavigationOnlyPolicy policy = new BeforeNavigationOnlyPolicy();
    JCustosServiceResolver.setSessionPolicy(policy);
    SessionLifetimeListener listener = new SessionLifetimeListener(Clock.systemUTC());

    String log = capturingStdErr(() -> {
      for (int i = 0; i < 3; i++) {
        listener.beforeEnter(new RecordingEvent());
      }
    });

    String warning = "SessionPolicy " + BeforeNavigationOnlyPolicy.class.getName()
        + " does not override evaluate(SessionMetadata), the only lifetime check of "
        + "SessionLifetimeListener";
    assertEquals(1, occurrences(log, warning), "reported exactly once: " + log);
    assertTrue(log.contains("TimeoutSessionPolicy"), "the warning names the remedy: " + log);
    assertEquals(0, policy.calls, "no adapter calls beforeNavigation");
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isPresent(),
        "the inherited evaluate keeps the session - the warning is what makes that visible");
  }

  @Test
  @DisplayName("SB28 control: the secure default ends the idle session with exactly one SessionExpired and no SB28 warning")
  void secureDefault_oneSessionExpired_noWarning() {
    bindSession(Instant.now().minus(Duration.ofMinutes(31)));
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    LoginListeners.setLoginListener(new TestLoginListener());
    JCustosServiceResolver.setSessionPolicy(TimeoutSessionPolicy.secureDefault("/login"));
    SessionLifetimeListener listener = new SessionLifetimeListener(Clock.systemUTC());

    String log = capturingStdErr(() -> listener.beforeEnter(new RecordingEvent()));

    assertTrue(!log.contains("does not override evaluate"), log);
    assertEquals(1, audit.events().stream().filter(e -> e instanceof SessionExpired).count(),
        "one SessionExpired, none from beforeNavigation: " + audit.events());
  }

  // ── Helpers ───────────────────────────────────────────────────

  /** Runs {@code action} and returns what slf4j-simple wrote to {@code System.err} meanwhile. */
  private static String capturingStdErr(Runnable action) {
    java.io.PrintStream original = System.err;
    java.io.ByteArrayOutputStream captured = new java.io.ByteArrayOutputStream();
    System.setErr(new java.io.PrintStream(captured, true, java.nio.charset.StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(java.nio.charset.StandardCharsets.UTF_8);
  }

  private static int occurrences(String text, String part) {
    int count = 0;
    for (int at = text.indexOf(part); at >= 0; at = text.indexOf(part, at + part.length())) {
      count++;
    }
    return count;
  }

  /**
   * Runs the listener for {@code event} at {@code now}, with the 30-minute idle timeout of a
   * {@link TimeoutSessionPolicy} on the same fixed clock.
   */
  private void navigateAt(Instant now, RecordingEvent event) {
    JCustosServiceResolver.setSessionPolicy(new TimeoutSessionPolicy<>(
        new TimeoutSessionPolicy.Config(Duration.ofMinutes(30), Duration.ofHours(12), false, "/login"),
        Clock.fixed(now, ZoneOffset.UTC), audit));
    new SessionLifetimeListener(Clock.fixed(now, ZoneOffset.UTC)).beforeEnter(event);
  }

  private InMemoryVaadinSession bindSession(Instant createdAt) {
    InMemoryVaadinSession session = new InMemoryVaadinSession(createdAt);
    boundSession = session;
    VaadinSession.setCurrent(session);
    return session;
  }

  private static final class InMemoryVaadinSession extends VaadinSession {
    private final Map<Object, Object> attributes = new HashMap<>();
    private final WrappedSession wrappedSession;

    InMemoryVaadinSession(Instant createdAt) {
      super(null);
      this.wrappedSession = new StubWrappedSession(createdAt);
    }

    @Override public WrappedSession getSession() {
      return wrappedSession;
    }

    @Override public void setAttribute(String name, Object value) {
      if (value == null) attributes.remove(name);
      else attributes.put(name, value);
    }

    @Override public <T> void setAttribute(Class<T> type, T value) {
      if (value == null) attributes.remove(type);
      else attributes.put(type, value);
    }

    @Override public Object getAttribute(String name) {
      return attributes.get(name);
    }

    @Override public <T> T getAttribute(Class<T> type) {
      return type.cast(attributes.get(type));
    }

    // JS-SEC-082: plain field - the real implementation checks the session lock.
    private long lastRequestTimestamp;

    @Override public void setLastRequestTimestamp(long timestamp) {
      this.lastRequestTimestamp = timestamp;
    }

    @Override public long getLastRequestTimestamp() {
      return lastRequestTimestamp;
    }
  }

  private static final class StubWrappedSession implements WrappedSession {
    private final long creationTimeMillis;

    StubWrappedSession(Instant created) {
      this.creationTimeMillis = created.toEpochMilli();
    }

    @Override public int getMaxInactiveInterval() { return 0; }
    @Override public Object getAttribute(String name) { return null; }
    @Override public java.util.Set<String> getAttributeNames() { return java.util.Set.of(); }
    @Override public void invalidate() { }
    @Override public String getId() { return "stub-id"; }
    @Override public long getCreationTime() { return creationTimeMillis; }
    @Override public long getLastAccessedTime() { return creationTimeMillis; }
    @Override public boolean isNew() { return false; }
    @Override public void removeAttribute(String name) { }
    @Override public void setAttribute(String name, Object value) { }
    @Override public void setMaxInactiveInterval(int interval) { }
  }

  /** A SubjectStore whose backend is down. */
  static final class UnreadableSubjectStore implements SubjectStore {
    static final String MESSAGE = "subject store unreachable";

    @Override public <T> Optional<T> currentSubject(Class<T> subjectType) {
      throw new IllegalStateException(MESSAGE);
    }

    @Override public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
      throw new IllegalStateException(MESSAGE);
    }

    @Override public <T> void deleteCurrentSubject(Class<T> subjectType) {
      throw new IllegalStateException(MESSAGE);
    }
  }

  /** SB28: written after the class contract - the timeout lives in beforeNavigation alone. */
  static final class BeforeNavigationOnlyPolicy implements SessionPolicy<String> {
    int calls;

    @Override public SessionDecision beforeNavigation(SessionContext<String> context) {
      calls++;
      return new SessionDecision.Invalidate("idle", "/login");
    }
  }

  /** A SessionPolicy that always returns Active. */
  static final class AlwaysActive<U> implements SessionPolicy<U> {
    @Override public SessionDecision beforeNavigation(SessionContext<U> context) {
      return SessionDecision.Continue.INSTANCE;
    }

    @Override public SessionPolicyDecision evaluate(SessionMetadata metadata) {
      return SessionPolicyDecision.active();
    }
  }

  /** A SessionPolicy that always returns the decision passed in. */
  static final class AlwaysDecide<U> implements SessionPolicy<U> {
    private final SessionPolicyDecision decision;

    AlwaysDecide(SessionPolicyDecision decision) {
      this.decision = decision;
    }

    @Override public SessionDecision beforeNavigation(SessionContext<U> context) {
      return SessionDecision.Continue.INSTANCE;
    }

    @Override public SessionPolicyDecision evaluate(SessionMetadata metadata) {
      return decision;
    }
  }

  /** Recording BeforeEnterEvent — captures forwardTo target. */
  private static final class RecordingEvent extends BeforeEnterEvent {

    Class<? extends Component> forwardTarget;

    /** A navigation the browser starts, which is activity (SC018). */
    RecordingEvent() {
      this(NavigationTrigger.ROUTER_LINK);
    }

    RecordingEvent(NavigationTrigger trigger) {
      super(
          new Router(new TestRouteRegistry()),
          trigger,
          new Location(""),
          PlaceholderTarget.class,
          new UI(),
          List.of());
    }

    @Override
    public void forwardTo(Class<? extends Component> navigationTarget) {
      this.forwardTarget = navigationTarget;
    }
  }

  private static final class TestRouteRegistry extends AbstractRouteRegistry {
    @Override public VaadinContext getContext() { return null; }
  }

  static class PlaceholderTarget extends Component { }

  static class StubLoginView extends LoginView {
    @Override public boolean checkCredentials() { return false; }
    @Override public void navigateToApp() { }
    @Override public void reactOnFailedLogin() { }
  }

  static final class TestLoginListener extends LoginListener<String> {
    @Override public void notARestrictedTarget(Class<?> navigationTarget) { }
    @Override public Class<? extends LoginView> loginNavigationTarget() {
      return StubLoginView.class;
    }
    @Override public Class<? extends Component> defaultNavigationTarget() {
      return PlaceholderTarget.class;
    }
  }
}
