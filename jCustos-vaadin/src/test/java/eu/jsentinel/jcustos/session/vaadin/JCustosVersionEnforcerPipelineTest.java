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

import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionStale;
import eu.jsentinel.jcustos.authorization.LoginSessionRotation;
import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.vaadin.RequestPipeline.Exchange;
import eu.jsentinel.jcustos.session.vaadin.RequestPipeline.PushOutcome;
import eu.jsentinel.jcustos.session.vaadin.SessionLifetimePipelineTest.LockRecordingSubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * JS-SEC-155 (CWE-667, CWE-613): the security-version check per client message, through
 * {@code VaadinService.handleRequest} on a thread without the session lock and with the
 * strict lock check. The listener is wired the way an application wires it:
 * {@link JCustosVersionEnforcerListener#register}.
 */
@DisplayName("JS-SEC-155 — security-version drift on the real request path")
class JCustosVersionEnforcerPipelineTest {

  private static final SubjectId ALICE = new SubjectId("alice");
  private static final JCustosVersionKey ALICE_KEY = new JCustosVersionKey(TenantId.DEFAULT, ALICE);

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final LockRecordingSubjectStore subjects = new LockRecordingSubjectStore();
  private InMemoryJCustosVersionStore versionStore;

  private RequestPipeline pipeline;
  /** Strong reference: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession session;
  private DriftWorkView view;

  @BeforeEach
  void start() {
    JCustosServiceResolver.resetAll();
    LoginListeners.reset();
    SubjectStores.reset();
    VaadinSessionRevocation.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    SubjectStores.setSubjectStore(subjects);
    versionStore = new InMemoryJCustosVersionStore();
    DriftWorkView.ACTIONS.set(0);

    JCustosVersionEnforcerListener listener = new JCustosVersionEnforcerListener(
        new JCustosVersionEnforcer(versionStore, audit), DriftLoginView.class);
    pipeline = RequestPipeline.start(Clock.systemUTC(), List.of(listener::register),
        DriftWorkView.class, DriftLoginView.class, DriftPublicView.class);
    session = pipeline.session();
    view = pipeline.navigate(DriftWorkView.class);

    subjects.setCurrentSubject("alice", String.class);
    VaadinJCustosVersionContext.record(session, ALICE, TenantId.DEFAULT, JCustosVersion.INITIAL, "sid-155");
    audit.clear();
  }

  @AfterEach
  void stop() {
    try {
      pipeline.close();
    } finally {
      JCustosServiceResolver.resetAll();
      LoginListeners.reset();
      SubjectStores.reset();
      VaadinSessionRevocation.reset();
    }
  }

  @Test
  @DisplayName("a matching snapshot leaves the request, the subject and the session untouched")
  void matchingSnapshot_requestIsExecuted() {
    Exchange exchange = pipeline.fire(view, "privileged");

    assertNull(exchange.failure());
    assertFalse(exchange.internalError(), exchange.body());
    assertFalse(exchange.sessionExpired(), exchange.body());
    assertEquals(1, DriftWorkView.ACTIONS.get());
    assertEquals(Optional.of("alice"), subjects.currentSubject(String.class));
    assertTrue(VaadinJCustosVersionContext.current(session).isPresent());
    assertTrue(audit.events().isEmpty());
    assertEquals(VaadinSessionState.OPEN, session.getState());
  }

  @Test
  @DisplayName("a drifted snapshot consumes the request: no RPC, session-expired response, SessionStale audited")
  void drift_requestIsConsumed() {
    versionStore.increment(ALICE_KEY);

    Exchange exchange = pipeline.fire(view, "privileged");

    assertNull(exchange.failure(), "the request must not fail");
    assertFalse(exchange.internalError(),
        "with the strict lock check an unlocked session access answers 'Internal error': " + exchange.body());
    assertTrue(exchange.sessionExpired(), exchange.body());
    assertEquals(0, DriftWorkView.ACTIONS.get(), "the RPC of a session with revoked rights must not run");
    assertTrue(subjects.currentSubject(String.class).isEmpty(), "the subject is dropped");
    assertTrue(VaadinJCustosVersionContext.current(session).isEmpty(), "the stale snapshot is cleared");
    SessionStale stale = audit.single(SessionStale.class);
    assertEquals("alice", stale.subjectId());
    assertEquals(SessionRef.of("sid-155"), stale.sessionId(), "never the session id (JS-SEC-117)");
    assertNotEquals(VaadinSessionState.OPEN, session.getState(), "the session is closed");
    assertNull(session.getSession(), "the HTTP session is invalidated");
  }

  @Test
  @DisplayName("a drifted snapshot ends the session for a message over the push channel as well")
  void drift_pushMessage_isEnded() {
    assertTrue(pipeline.pushMessage().sessionFound(), "no drift yet");
    versionStore.increment(ALICE_KEY);

    PushOutcome outcome = pipeline.pushMessage();

    assertNull(outcome.failure());
    assertFalse(outcome.sessionFound(), "the push handler must find no session to run the RPC in");
    assertEquals("alice", audit.single(SessionStale.class).subjectId());
    assertTrue(subjects.currentSubject(String.class).isEmpty());
  }

  @Test
  @DisplayName("SL211: a heartbeat of a drifted session ends it - a tab that only receives push learns of the drift")
  void drift_heartbeat_endsTheSession() {
    Exchange live = pipeline.heartbeat();
    assertEquals(200, live.status(), "no drift yet: the heartbeat is answered normally");
    assertTrue(audit.events().isEmpty());
    versionStore.increment(ALICE_KEY);

    Exchange heartbeat = pipeline.heartbeat();

    assertNull(heartbeat.failure());
    assertEquals(403, heartbeat.status(), "until 00.86.00 the heartbeat passed unchecked");
    assertEquals(SessionTermination.SESSION_EXPIRED_MESSAGE, heartbeat.errorMessage());
    assertEquals("alice", audit.single(SessionStale.class).subjectId());
    assertTrue(subjects.currentSubject(String.class).isEmpty(), "the subject is dropped");
    assertTrue(VaadinJCustosVersionContext.current(session).isEmpty());
    assertNotEquals(VaadinSessionState.OPEN, session.getState(), "the session is closed");
  }

  @Test
  @DisplayName("SB63 (3) a drift found by a navigation ends the session for every tab")
  void drift_foundOnNavigation_endsTheOtherTabsToo() {
    UI otherTab = pipeline.openUi();
    versionStore.increment(ALICE_KEY);

    // a navigation that no checked request precedes: the page load with eagerServerLoad
    pipeline.navigate(otherTab, DriftPublicView.class);

    assertEquals("alice", audit.single(SessionStale.class).subjectId());
    assertTrue(subjects.currentSubject(String.class).isEmpty(), "the subject is dropped");
    assertNotEquals(VaadinSessionState.OPEN, session.getState(),
        "a drifted session must not live on as an anonymous one");

    Exchange click = pipeline.fire(view, "privileged");
    assertNull(click.failure(), "the request must not fail");
    assertTrue(click.sessionExpired(), "the other tab must receive session-expired: " + click.body());
    assertEquals(0, DriftWorkView.ACTIONS.get(), "the restricted view of the other tab must not execute");
  }

  // ── SL212: a session with a subject but without a snapshot ──

  @Test
  @DisplayName("SL212 a session without a snapshot, while the store fails, is ended on its next client message")
  void noSnapshot_failingStore_endsTheSession() {
    InterruptibleVersionStore failing = new InterruptibleVersionStore();
    failing.unavailable = true;
    JCustosServiceResolver.setJCustosVersionStore(failing);
    JCustosServiceResolver.setSubjectIdResolver(SL212_RESOLVER);
    VaadinJCustosVersionContext.clear(session);

    Exchange exchange = pipeline.fire(view, "privileged");

    assertNull(exchange.failure());
    assertTrue(exchange.sessionExpired(), "until 00.86.00 the request passed unchecked: " + exchange.body());
    assertEquals(0, DriftWorkView.ACTIONS.get(), "the RPC of an unverifiable session must not run");
    assertEquals(LoginSessionRotation.REASON_SNAPSHOT_CAPTURE_FAILED,
        audit.single(SessionInvalidated.class).reason());
    assertEquals("alice", audit.single(SessionInvalidated.class).subjectId());
    assertTrue(subjects.currentSubject(String.class).isEmpty(), "the subject is dropped");
    assertNotEquals(VaadinSessionState.OPEN, session.getState());
  }

  @Test
  @DisplayName("SL212 a missing snapshot is recorded on the next request, and a later drift is found")
  void noSnapshot_storeAvailable_snapshotIsRecordedAndEnforced() {
    JCustosServiceResolver.setJCustosVersionStore(versionStore);
    JCustosServiceResolver.setSubjectIdResolver(SL212_RESOLVER);
    VaadinJCustosVersionContext.clear(session);

    Exchange first = pipeline.fire(view, "privileged");
    assertFalse(first.sessionExpired(), first.body());
    assertEquals(1, DriftWorkView.ACTIONS.get());
    assertEquals(JCustosVersion.INITIAL,
        VaadinJCustosVersionContext.current(session).orElseThrow().snapshot());

    versionStore.increment(ALICE_KEY);
    Exchange second = pipeline.fire(view, "privileged");

    assertTrue(second.sessionExpired(), "the recorded snapshot is compared: " + second.body());
    assertEquals(1, DriftWorkView.ACTIONS.get());
    assertEquals("alice", audit.single(SessionStale.class).subjectId());
  }

  @Test
  @DisplayName("SL212 a navigation of a session without a snapshot, while the store fails, ends it")
  void noSnapshot_failingStore_navigationEndsTheSession() {
    InterruptibleVersionStore failing = new InterruptibleVersionStore();
    failing.unavailable = true;
    JCustosServiceResolver.setJCustosVersionStore(failing);
    JCustosServiceResolver.setSubjectIdResolver(SL212_RESOLVER);
    VaadinJCustosVersionContext.clear(session);

    pipeline.navigate(pipeline.openUi(), DriftPublicView.class);

    assertEquals(LoginSessionRotation.REASON_SNAPSHOT_CAPTURE_FAILED,
        audit.single(SessionInvalidated.class).reason());
    assertTrue(subjects.currentSubject(String.class).isEmpty());
    assertNotEquals(VaadinSessionState.OPEN, session.getState());
  }

  @Test
  @DisplayName("SL212 without a registered store a session without a snapshot still passes: drift detection is not in use")
  void noSnapshot_noRegisteredStore_passes() {
    JCustosServiceResolver.setSubjectIdResolver(SL212_RESOLVER);
    VaadinJCustosVersionContext.clear(session);

    Exchange exchange = pipeline.fire(view, "privileged");

    assertFalse(exchange.sessionExpired(), exchange.body());
    assertEquals(1, DriftWorkView.ACTIONS.get());
    assertTrue(audit.events().isEmpty());
    assertEquals(VaadinSessionState.OPEN, session.getState());
  }

  @Test
  @DisplayName("SL212 an anonymous session passes even when the SubjectIdResolver lookup throws: no SnapshotCaptureFailed, no reroute")
  void noSubject_throwingResolverLookup_sessionStaysOpen(@TempDir Path classPath) throws IOException {
    JCustosServiceResolver.setJCustosVersionStore(versionStore);
    makeSubjectIdResolverLookupAmbiguous(classPath);
    assertThrows(IllegalStateException.class, JCustosServiceResolver::findSubjectIdResolver,
        "precondition: the lookup throws on every thread - the ambiguity is remembered");
    subjects.deleteCurrentSubject(String.class);
    VaadinJCustosVersionContext.clear(session);

    Exchange click = pipeline.fire(view, "privileged");
    Exchange heartbeat = pipeline.heartbeat();
    pipeline.navigate(pipeline.openUi(), DriftPublicView.class);

    assertNull(click.failure());
    assertFalse(click.sessionExpired(), "an anonymous session has nothing to compare: " + click.body());
    assertEquals(1, DriftWorkView.ACTIONS.get());
    assertEquals(200, heartbeat.status(), "the heartbeat of an anonymous session is answered normally");
    assertTrue(audit.events().isEmpty(), "nothing is audited: " + audit.events());
    assertEquals(VaadinSessionState.OPEN, session.getState(), "the session stays open");
    assertNotNull(session.getSession(), "the HTTP session stays valid");
  }

  /**
   * Registers two {@link SubjectIdResolver} implementations through {@code META-INF/services}
   * of a real class loader and lets {@link JCustosServiceResolver#findSubjectIdResolver()} scan
   * it once: the lookup throws {@link IllegalStateException} and remembers the ambiguity, so it
   * throws again on the request threads of the pipeline.
   */
  private static void makeSubjectIdResolverLookupAmbiguous(Path classPath) throws IOException {
    Path services = Files.createDirectories(classPath.resolve("META-INF/services"));
    Files.writeString(services.resolve(SubjectIdResolver.class.getName()),
        FirstResolver.class.getName() + "\n" + SecondResolver.class.getName() + "\n");
    Thread thread = Thread.currentThread();
    ClassLoader original = thread.getContextClassLoader();
    try (URLClassLoader loader = new URLClassLoader(new URL[] {classPath.toUri().toURL()},
        JCustosVersionEnforcerPipelineTest.class.getClassLoader())) {
      thread.setContextClassLoader(loader);
      assertThrows(IllegalStateException.class, JCustosServiceResolver::findSubjectIdResolver);
    } finally {
      thread.setContextClassLoader(original);
    }
  }

  /** A subject id resolver registered through {@code META-INF/services}. */
  public static class FirstResolver implements SubjectIdResolver<String> {
    @Override
    public SubjectId resolve(String subject) {
      return new SubjectId(subject);
    }
  }

  /** A second registration of the same SPI. */
  public static final class SecondResolver extends FirstResolver {
  }

  private static final SubjectIdResolver<String> SL212_RESOLVER = SubjectId::new;

  @Route("sb63-drift-public")
  public static class DriftPublicView extends Div {
  }

  @Route("sa55-drift-work")
  public static class DriftWorkView extends Div {
    static final AtomicInteger ACTIONS = new AtomicInteger();

    public DriftWorkView() {
      getElement().addEventListener("privileged", event -> ACTIONS.incrementAndGet());
    }
  }

  @Route("sa55-drift-login")
  public static class DriftLoginView extends LoginView {
    @Override public boolean checkCredentials() {
      return false;
    }

    @Override public void navigateToApp() {
    }

    @Override public void reactOnFailedLogin() {
    }
  }
}
