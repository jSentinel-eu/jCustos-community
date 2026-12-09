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

import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinSessionSubjectStore;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.StoreBackedSubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.logout.vaadin.DefaultVaadinLogoutGateway;
import eu.jsentinel.jcustos.logout.vaadin.VaadinLogoutService;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.vaadin.RequestPipeline.Exchange;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.browserless.internal.SessionObjects;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB26 (CWE-613, CWE-778): {@code logout(subject, AllSessionsOfSubject)} through the
 * documented wiring - {@code new VaadinLogoutService<>(subjectStore, type)} - ends every session
 * of the subject, the caller's included, and audits per ended session. Until 00.84.30 it ended
 * none and audited a {@code LogoutPerformed} with {@code sessionId == null}.
 *
 * <p>Three real sessions of one service: alice's second session is the pipeline's, driven
 * through {@code VaadinService.handleRequest} on a thread without the session lock; alice's
 * first session, from whose thread the logout is issued, and bob's session are further
 * sessions of the same service. No mocking framework.
 */
@DisplayName("SB26 — logout of all sessions of a subject ends them")
class LogoutAllSessionsPipelineTest {

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemorySessionStore store = new InMemorySessionStore();
  private final VaadinSessionSubjectStore subjects = new VaadinSessionSubjectStore();

  private RequestPipeline pipeline;
  /** Strong references: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession aliceSecond;
  private SessionObjects aliceFirst;
  private SessionObjects bob;
  private UserView view;

  @BeforeEach
  void start() {
    JCustosServiceResolver.resetAll();
    LoginListeners.reset();
    SubjectStores.reset();
    VaadinSessionRevocation.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    SubjectStores.setSubjectStore(subjects);
    UserView.ACTIONS.set(0);

    pipeline = RequestPipeline.start(Clock.systemUTC(), UserView.class);
    aliceSecond = pipeline.session();
    view = pipeline.navigate(UserView.class);
    subjects.setCurrentSubject("alice", String.class);

    aliceFirst = pipeline.newSession();
    bob = pipeline.newSession();
    pipeline.releaseLock();
    bindSubject(bob, "bob");
    bindSubject(aliceFirst, "alice");
    CurrentInstance.clearAll();
    pipeline.reacquireLock();
    VaadinSession.setCurrent(aliceSecond);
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
  @DisplayName("one node with a SubjectIdResolver: both alice sessions end at once, bob's stays, alice's next RPC is refused")
  void resolver_endsEverySessionOfTheSubjectOnThisNode() {
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    assertFalse(pipeline.fire(view, "work").sessionExpired());
    assertEquals(1, UserView.ACTIONS.get());
    String aliceFirstId = aliceFirst.getHttpSession().getId();
    String aliceSecondId = pipeline.httpSessionId();

    logoutAllFrom(aliceFirst, "alice");

    VaadinSession first = aliceFirst.getSession();
    assertNotEquals(VaadinSessionState.OPEN, first.getState(), "the caller's own session is ended too");
    assertNotEquals(VaadinSessionState.OPEN, aliceSecond.getState(), "the other alice session is ended at once");
    assertNull(aliceSecond.getSession(), "its HTTP session is invalidated");
    assertEquals(VaadinSessionState.OPEN, bob.getSession().getState(), "bob is not logged out");
    assertEquals(Optional.of("bob"), subjectOf(bob));

    Set<String> ended = audit.events().stream()
        .filter(SessionInvalidated.class::isInstance).map(SessionInvalidated.class::cast)
        .peek(e -> assertEquals("alice", e.subjectId()))
        .peek(e -> assertEquals(VaadinSessionRevocation.REASON_LOGOUT_ALL_SESSIONS, e.reason()))
        .map(SessionInvalidated::sessionId).collect(Collectors.toSet());
    assertEquals(Set.of(SessionRef.of(aliceFirstId), SessionRef.of(aliceSecondId)), ended,
        "one SessionInvalidated per ended session, under its reference (JS-SEC-117)");
    assertNoLogoutWithoutSession();

    Exchange refused = pipeline.fire(view, "work");
    assertTrue(refused.sessionExpired(), refused.body());
    assertEquals(1, UserView.ACTIONS.get(), "the RPC of the logged-out session must not run");
  }

  @Test
  @DisplayName("store-backed: every alice record is kept as REVOKED and a node that never saw it refuses alice's first request")
  void store_revokesTheRecordsForEveryNode() {
    VaadinSessionRevocation.useSessionStore(store);
    String aliceFirstId = aliceFirst.getHttpSession().getId();
    String aliceSecondId = pipeline.httpSessionId();
    SessionRecord first = record(SessionRef.of(aliceFirstId), "alice");
    SessionRecord second = record(SessionRef.of(aliceSecondId), "alice");
    SessionRecord bobs = record(SessionRef.of(bob.getHttpSession().getId()), "bob");
    store.save(first);
    store.save(second);
    store.save(bobs);
    // alice's second session lives on node B: this node does not track it, and no request of
    // it has consulted the store yet
    VaadinSessionRevocation.untrack(aliceSecond);

    // without a resolver the caller's session is found through its record and ended at once
    logoutAllFrom(aliceFirst, "alice");
    assertNotEquals(VaadinSessionState.OPEN, aliceFirst.getSession().getState());

    for (SessionRecord record : List.of(first, second)) {
      assertEquals(SessionStatus.REVOKED, store.findById(record.sessionId()).orElseThrow(
          () -> new AssertionError("a revocation is a record, not a deletion")).status());
    }
    assertEquals(SessionStatus.ACTIVE, store.findById(bobs.sessionId()).orElseThrow().status());
    Set<String> loggedOut = audit.events().stream()
        .filter(LogoutPerformed.class::isInstance).map(LogoutPerformed.class::cast)
        .peek(e -> assertEquals(LogoutScope.AllSessionsOfSubject, e.scope()))
        .map(LogoutPerformed::sessionId).collect(Collectors.toSet());
    assertEquals(Set.of(SessionRef.of(aliceFirstId), SessionRef.of(aliceSecondId)), loggedOut,
        "one LogoutPerformed per revoked record, with its reference");
    assertNoLogoutWithoutSession();
    assertEquals(VaadinSessionState.OPEN, bob.getSession().getState());

    VaadinSessionRevocation.track(aliceSecond);
    Exchange refused = pipeline.fire(view, "work");
    assertTrue(refused.sessionExpired(), "node B refuses the first request after the logout: " + refused.body());
    assertEquals(0, UserView.ACTIONS.get(), "the RPC of the logged-out session must not run");
    assertNotEquals(VaadinSessionState.OPEN, aliceSecond.getState());
  }

  @Test
  @DisplayName("application registry over the registered store: the listener gets every session id, the sessions end, each audited once")
  void storeBackedApplicationRegistry_listenerStillGetsEverySession() {
    VaadinSessionRevocation.useSessionStore(store);
    String aliceFirstId = aliceFirst.getHttpSession().getId();
    String aliceSecondId = pipeline.httpSessionId();
    StoreBackedSubjectSessionRegistry registry = new StoreBackedSubjectSessionRegistry(store);
    registry.register(SubjectId.of("alice"), SessionRef.of(aliceFirstId));
    registry.register(SubjectId.of("alice"), SessionRef.of(aliceSecondId));
    List<String> perSession = new CopyOnWriteArrayList<>();
    VaadinLogoutService<String> service = new VaadinLogoutService<>(subjects, String.class,
        new DefaultVaadinLogoutGateway(), "/login", true, true, registry);
    // the DemoTokenStore pattern: revoke per session, nothing for a null id
    service.addListener((subject, sessionId, scope) -> perSession.add(String.valueOf(sessionId)));

    logoutAllFrom(service, aliceFirst, "alice");

    assertEquals(Set.of(SessionRef.of(aliceFirstId), SessionRef.of(aliceSecondId)), Set.copyOf(perSession),
        "one listener call per session id, never a single null: " + perSession);
    assertNotEquals(VaadinSessionState.OPEN, aliceFirst.getSession().getState(), "the caller's session is ended");
    assertNotEquals(VaadinSessionState.OPEN, aliceSecond.getState(), "the other alice session is ended");
    assertEquals(VaadinSessionState.OPEN, bob.getSession().getState());
    List<String> loggedOut = audit.events().stream()
        .filter(LogoutPerformed.class::isInstance).map(LogoutPerformed.class::cast)
        .map(LogoutPerformed::sessionId).toList();
    assertEquals(2, loggedOut.size(), "one LogoutPerformed per session: " + loggedOut);
    assertEquals(Set.of(SessionRef.of(aliceFirstId), SessionRef.of(aliceSecondId)), Set.copyOf(loggedOut));
  }

  @Test
  @DisplayName("neither resolver nor store nor listener: IllegalStateException, nothing audited, no session changed")
  void neitherResolverNorStore_failsLoudly() {
    VaadinLogoutService<String> service = new VaadinLogoutService<>(subjects, String.class);
    pipeline.releaseLock();
    try {
      actAs(aliceFirst);
      VaadinSession session = aliceFirst.getSession();
      session.lock();
      try {
        assertThrows(IllegalStateException.class,
            () -> service.logout(SubjectId.of("alice"), LogoutScope.AllSessionsOfSubject));
        assertEquals(Optional.of("alice"), subjects.currentSubject(String.class));
      } finally {
        session.unlock();
      }
    } finally {
      CurrentInstance.clearAll();
      pipeline.reacquireLock();
      VaadinSession.setCurrent(aliceSecond);
    }

    assertTrue(audit.events().isEmpty(), "a logout that did not happen must not be audited: " + audit.events());
    assertEquals(VaadinSessionState.OPEN, aliceFirst.getSession().getState());
    assertEquals(VaadinSessionState.OPEN, aliceSecond.getState());
    assertFalse(pipeline.fire(view, "work").sessionExpired());
  }

  @Test
  @DisplayName("terminateAllOf refuses to guess without a SubjectIdResolver")
  void terminateAllOf_withoutResolver_throws() {
    assertThrows(IllegalStateException.class, () -> VaadinSessionRevocation.terminateAllOf("alice"));
    assertEquals(VaadinSessionState.OPEN, aliceSecond.getState());
  }

  @Test
  @DisplayName("RF01: other subjects' live sessions no longer hide a logout that ended nothing")
  void nothingEnded_isWarnedAlthoughOtherSessionsLiveHere() {
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    VaadinSessionRevocation.useSessionStore(store);
    TenantId acme = TenantId.of("acme");
    SessionRecord aliceAcme = record(SessionRef.of(pipeline.httpSessionId()), "alice", acme);
    store.save(aliceAcme);
    // both alice sessions live on node B; node A, where the administrator bob works, has none
    VaadinSessionRevocation.untrack(aliceFirst.getSession());
    VaadinSessionRevocation.untrack(aliceSecond);
    VaadinLogoutService<String> service = new VaadinLogoutService<>(subjects, String.class);

    String log = capturingStdErr(() -> runAs(bob,
        () -> service.logout(SubjectId.of("alice"), LogoutScope.AllSessionsOfSubject)));

    assertTrue(log.contains(VaadinLogoutService.ALL_SESSIONS_NOTHING_ENDED),
        "bob's own live session must not suppress the warning: " + log);
    assertFalse(log.contains("alice"), "the warning carries no subject id: " + log);
    assertEquals(SessionStatus.ACTIVE, store.findById(aliceAcme.sessionId()).orElseThrow().status(),
        "the default tenant holds no record of alice; the acme record is not touched");

    // the tenant per call reaches the record, and nothing is reported as missed
    String perTenant = capturingStdErr(() -> runAs(bob,
        () -> service.logoutAllSessions(SubjectId.of("alice"), acme)));
    assertEquals(SessionStatus.REVOKED, store.findById(aliceAcme.sessionId()).orElseThrow().status());
    assertFalse(perTenant.contains(VaadinLogoutService.ALL_SESSIONS_NOTHING_ENDED), perTenant);
    assertFalse(perTenant.contains(VaadinLogoutService.ALL_SESSIONS_STORE_REVOKED_NOTHING), perTenant);
    assertEquals(VaadinSessionState.OPEN, bob.getSession().getState());
  }

  @Test
  @DisplayName("RF01: sessions ended on this node, but no record in the store's tenant: warned, other nodes are not reached")
  void storeRevokedNothing_isWarnedEvenWhenSessionsEndedHere() {
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    VaadinSessionRevocation.useSessionStore(store);
    store.save(record(SessionRef.of(pipeline.httpSessionId()), "alice", TenantId.of("acme")));
    VaadinLogoutService<String> service = new VaadinLogoutService<>(subjects, String.class);

    String log = capturingStdErr(() -> runAs(bob,
        () -> service.logout(SubjectId.of("alice"), LogoutScope.AllSessionsOfSubject)));

    assertNotEquals(VaadinSessionState.OPEN, aliceSecond.getState());
    finishRequestOf(aliceFirst);
    assertNotEquals(VaadinSessionState.OPEN, stateOf(aliceFirst));
    assertTrue(log.contains(VaadinLogoutService.ALL_SESSIONS_STORE_REVOKED_NOTHING),
        "an empty store lookup must be reported although sessions ended here: " + log);
    assertFalse(log.contains(VaadinLogoutService.ALL_SESSIONS_NOTHING_ENDED), log);
    assertFalse(log.contains("alice"), "the warning carries no subject id: " + log);
  }

  @Test
  @DisplayName("RF01: logoutAllSessions(alice, acme) ends alice@acme, revokes her acme record and leaves alice@beta - the caller - alone")
  void perTenant_endsOnlyTheSessionsOfThatTenant() {
    JCustosServiceResolver.setSubjectIdResolver(new TenantQualifiedResolver());
    VaadinSessionRevocation.useSessionStore(store);
    TenantId acme = TenantId.of("acme");
    subjects.setCurrentSubject("alice@acme", String.class);
    rebind(aliceFirst, "alice@beta");
    SessionRecord aliceAcme = record(SessionRef.of(pipeline.httpSessionId()), "alice", acme);
    SessionRecord aliceBeta = record(SessionRef.of(aliceFirst.getHttpSession().getId()), "alice",
        TenantId.of("beta"));
    store.save(aliceAcme);
    store.save(aliceBeta);
    VaadinLogoutService<String> service = new VaadinLogoutService<>(subjects, String.class);

    runAs(aliceFirst, () -> service.logoutAllSessions(SubjectId.of("alice"), acme));

    assertNotEquals(VaadinSessionState.OPEN, aliceSecond.getState(), "alice@acme is ended");
    assertEquals(SessionStatus.REVOKED, store.findById(aliceAcme.sessionId()).orElseThrow().status());
    assertEquals(VaadinSessionState.OPEN, aliceFirst.getSession().getState(),
        "alice@beta is another person and keeps her session, though she issued the call");
    assertEquals(Optional.of("alice@beta"), subjectOf(aliceFirst));
    assertEquals(SessionStatus.ACTIVE, store.findById(aliceBeta.sessionId()).orElseThrow().status());
    assertEquals(VaadinSessionState.OPEN, bob.getSession().getState());
    assertEquals(Set.of(SessionRef.of(aliceAcme.sessionId().value())), audit.events().stream()
        .filter(SessionInvalidated.class::isInstance).map(SessionInvalidated.class::cast)
        .map(SessionInvalidated::sessionId).collect(Collectors.toSet()));
  }

  @Test
  @DisplayName("RF01: logout(alice, AllSessionsOfSubject) without a tenant still ends alice's live sessions in every tenant")
  void withoutTenant_liveSessionsOfEveryTenantStillEnd() {
    JCustosServiceResolver.setSubjectIdResolver(new TenantQualifiedResolver());
    subjects.setCurrentSubject("alice@acme", String.class);
    rebind(aliceFirst, "alice@beta");
    VaadinLogoutService<String> service = new VaadinLogoutService<>(subjects, String.class);

    runAs(bob, () -> service.logout(SubjectId.of("alice"), LogoutScope.AllSessionsOfSubject));

    assertNotEquals(VaadinSessionState.OPEN, aliceSecond.getState());
    assertEquals(VaadinSessionState.OPEN, aliceFirst.getSession().getState(),
        "alice@beta is busy with a request; her check waits for its lock");
    finishRequestOf(aliceFirst);
    assertNotEquals(VaadinSessionState.OPEN, stateOf(aliceFirst),
        "the call without a tenant keeps its strict behaviour: alice@beta ends as well");
    assertEquals(VaadinSessionState.OPEN, bob.getSession().getState());
  }

  @Test
  @DisplayName("RF01: terminateAllOf counts the sessions ended at once and those whose check still waits - not the ones looked at")
  void terminateAllOf_countsEndedAndPendingSessions() {
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    AtomicInteger count = new AtomicInteger(-1);

    // from bob's click handler: alice's second session is idle and ends at once, alice's
    // first is busy with a request and its check waits; bob's own session is not alice's
    runAs(bob, () -> count.set(VaadinSessionRevocation.terminateAllOf("alice")));

    assertEquals(2, count.get());
    assertNotEquals(VaadinSessionState.OPEN, aliceSecond.getState());
    assertEquals(VaadinSessionState.OPEN, bob.getSession().getState());
    finishRequestOf(aliceFirst);
    assertNotEquals(VaadinSessionState.OPEN, stateOf(aliceFirst), "the waiting check ended it");
  }

  @Test
  @DisplayName("RF01: terminateAllOf from the subject's own session counts it; a subject without sessions counts 0")
  void terminateAllOf_countsTheCallersOwnSession() {
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    finishRequestOf(bob);
    AtomicInteger nobody = new AtomicInteger(-1);
    runAs(aliceFirst, () -> nobody.set(VaadinSessionRevocation.terminateAllOf("carol")));
    assertEquals(0, nobody.get(), "no session of carol: nothing ended, nothing waiting");

    AtomicInteger count = new AtomicInteger(-1);
    runAs(aliceFirst, () -> count.set(VaadinSessionRevocation.terminateAllOf("alice", TenantId.DEFAULT)));

    assertEquals(2, count.get(), "the caller's own session and alice's second one");
    assertNotEquals(VaadinSessionState.OPEN, aliceSecond.getState());
    assertEquals(VaadinSessionState.OPEN, stateOf(bob));
    assertEquals(2, audit.events().stream().filter(SessionInvalidated.class::isInstance).count());
  }

  // ── helpers ────────────────────────────────────────────────────

  /**
   * Issues the logout from alice's first session, as a click handler of that session would:
   * the session bound to the thread and its lock held. The service is the documented one.
   */
  private void logoutAllFrom(SessionObjects caller, String subject) {
    logoutAllFrom(new VaadinLogoutService<>(subjects, String.class), caller, subject);
  }

  private void logoutAllFrom(VaadinLogoutService<String> service, SessionObjects caller, String subject) {
    pipeline.releaseLock();
    try {
      actAs(caller);
      VaadinSession session = caller.getSession();
      session.lock();
      try {
        service.logout(SubjectId.of(subject), LogoutScope.AllSessionsOfSubject);
        assertEquals(Optional.empty(), subjects.currentSubject(String.class),
            "nothing later in the caller's request runs with the subject");
      } finally {
        session.unlock();
      }
    } finally {
      CurrentInstance.clearAll();
      pipeline.reacquireLock();
      VaadinSession.setCurrent(aliceSecond);
    }
  }

  /** Runs {@code action} from another session, as a click handler of that session would. */
  private void runAs(SessionObjects caller, Runnable action) {
    pipeline.releaseLock();
    try {
      actAs(caller);
      VaadinSession session = caller.getSession();
      session.lock();
      try {
        action.run();
      } finally {
        session.unlock();
      }
    } finally {
      CurrentInstance.clearAll();
      pipeline.reacquireLock();
      VaadinSession.setCurrent(aliceSecond);
    }
  }

  /**
   * Ends the request {@code other} is busy with: the browserless set-up leaves the lock of a
   * session it creates held by the test thread. Checks scheduled meanwhile run on the release.
   */
  private void finishRequestOf(SessionObjects other) {
    VaadinSession session = other.getSession();
    try {
      while (session.hasLock()) {
        session.unlock();
      }
    } finally {
      CurrentInstance.clearAll();
      VaadinSession.setCurrent(aliceSecond);
    }
  }

  private VaadinSessionState stateOf(SessionObjects other) {
    VaadinSession session = other.getSession();
    session.lock();
    try {
      return session.getState();
    } finally {
      session.unlock();
      CurrentInstance.clearAll();
      VaadinSession.setCurrent(aliceSecond);
    }
  }

  private void rebind(SessionObjects other, String subject) {
    runAs(other, () -> subjects.setCurrentSubject(subject, String.class));
  }

  /** Runs {@code action} and returns what slf4j-simple wrote to {@code System.err} meanwhile. */
  private static String capturingStdErr(Runnable action) {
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

  private void assertNoLogoutWithoutSession() {
    assertTrue(audit.events().stream().filter(LogoutPerformed.class::isInstance)
            .map(LogoutPerformed.class::cast).noneMatch(e -> e.sessionId() == null),
        "no LogoutPerformed without a session: " + audit.events());
  }

  private void bindSubject(SessionObjects other, String subject) {
    actAs(other);
    VaadinSession session = other.getSession();
    session.lock();
    try {
      subjects.setCurrentSubject(subject, String.class);
    } finally {
      session.unlock();
    }
  }

  private Optional<String> subjectOf(SessionObjects other) {
    pipeline.releaseLock();
    try {
      actAs(other);
      VaadinSession session = other.getSession();
      session.lock();
      try {
        return subjects.currentSubject(String.class);
      } finally {
        session.unlock();
      }
    } finally {
      CurrentInstance.clearAll();
      pipeline.reacquireLock();
      VaadinSession.setCurrent(aliceSecond);
    }
  }

  private static SessionRecord record(String sessionId, String subject) {
    return record(sessionId, subject, TenantId.DEFAULT);
  }

  private static SessionRecord record(String sessionId, String subject, TenantId tenant) {
    Instant now = Instant.now();
    return new SessionRecord(SessionId.of(sessionId), SubjectId.of(subject), tenant,
        now, now, JCustosVersion.INITIAL, SessionStatus.ACTIVE);
  }

  /** RF01: subjects written {@code id@tenant}; ids are unique only within a tenant. */
  private static final class TenantQualifiedResolver implements SubjectIdResolver<String> {
    @Override
    public SubjectId resolve(String subject) {
      int at = subject.indexOf('@');
      return SubjectId.of(at < 0 ? subject : subject.substring(0, at));
    }

    @Override
    public TenantId tenantFor(String subject) {
      int at = subject.indexOf('@');
      return at < 0 ? TenantId.DEFAULT : TenantId.of(subject.substring(at + 1));
    }
  }

  /** Binds another session to the test thread, as its request thread would have it. */
  private static void actAs(SessionObjects other) {
    CurrentInstance.clearAll();
    VaadinSession.setCurrent(other.getSession());
    CurrentInstance.set(VaadinRequest.class, other.getRequest());
  }

  @Route("sb26-user")
  public static class UserView extends Div {
    static final AtomicInteger ACTIONS = new AtomicInteger();

    public UserView() {
      getElement().addEventListener("work", event -> ACTIONS.incrementAndGet());
    }
  }
}
