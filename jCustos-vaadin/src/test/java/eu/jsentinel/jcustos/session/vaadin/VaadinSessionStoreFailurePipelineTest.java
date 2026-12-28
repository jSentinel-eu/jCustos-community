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

import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinSessionSubjectStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.StoreFailurePolicy;
import eu.jsentinel.jcustos.session.vaadin.JCustosVersionEnforcerPipelineTest.DriftLoginView;
import eu.jsentinel.jcustos.session.vaadin.RequestPipeline.Exchange;
import eu.jsentinel.jcustos.session.vaadin.RequestPipeline.PushOutcome;
import eu.jsentinel.jcustos.session.vaadin.SessionLifetimePipelineTest.WorkView;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocationPipelineTest.UserView;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC084 (CWE-636, CWE-613), Vaadin side: a {@link SessionStore} that throws used to skip the
 * revocation check without a choice, and logged one line per checked request. Since 00.87.00
 * {@link VaadinSessionRevocation#onStoreFailure(StoreFailurePolicy)} decides: with
 * {@link StoreFailurePolicy#REFUSE} a client message and a push message end the session; with
 * {@link StoreFailurePolicy#PROCEED} - the default - the session goes on and the failure is
 * logged at most once per interval. A real {@link InMemorySessionStore} behind a JDK dynamic
 * proxy whose {@code findById} throws while a flag is set; real sessions of a real service.
 */
@DisplayName("SC084 - a session store that cannot be read, on the Vaadin request path")
class VaadinSessionStoreFailurePipelineTest {

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemorySessionStore records = new InMemorySessionStore();
  private final AtomicBoolean storeDown = new AtomicBoolean();
  private final VaadinSessionSubjectStore subjects = new VaadinSessionSubjectStore();

  private RequestPipeline pipeline;
  /** Strong reference: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession session;

  @BeforeEach
  void start() {
    JCustosServiceResolver.resetAll();
    LoginListeners.reset();
    SubjectStores.reset();
    VaadinSessionRevocation.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    SubjectStores.setSubjectStore(subjects);
    VaadinSessionRevocation.useSessionStore(failing(records, storeDown));
    UserView.ACTIONS.set(0);
  }

  @AfterEach
  void stop() {
    try {
      if (pipeline != null) {
        pipeline.close();
      }
    } finally {
      JCustosServiceResolver.resetAll();
      LoginListeners.reset();
      SubjectStores.reset();
      VaadinSessionRevocation.reset();
    }
  }

  @Test
  @DisplayName("the policy: PROCEED by default, REFUSE when set, null and reset restore PROCEED")
  void policyHolder() {
    assertEquals(StoreFailurePolicy.PROCEED, VaadinSessionRevocation.storeFailurePolicy());
    VaadinSessionRevocation.onStoreFailure(StoreFailurePolicy.REFUSE);
    assertEquals(StoreFailurePolicy.REFUSE, VaadinSessionRevocation.storeFailurePolicy());
    VaadinSessionRevocation.onStoreFailure(null);
    assertEquals(StoreFailurePolicy.PROCEED, VaadinSessionRevocation.storeFailurePolicy());
    VaadinSessionRevocation.onStoreFailure(StoreFailurePolicy.REFUSE);
    VaadinSessionRevocation.reset();
    assertEquals(StoreFailurePolicy.PROCEED, VaadinSessionRevocation.storeFailurePolicy());
  }

  @Test
  @DisplayName("REFUSE, client message: the session ends, the RPC does not run, one SessionInvalidated(StoreUnavailable)")
  void refuse_clientMessage_endsTheSession() {
    UserView view = startXhr();
    String liveId = pipeline.httpSessionId();
    assertFalse(pipeline.fire(view, "work").sessionExpired(), "precondition: the store answers");
    assertEquals(1, UserView.ACTIONS.get());
    VaadinSessionRevocation.onStoreFailure(StoreFailurePolicy.REFUSE);
    storeDown.set(true);

    Exchange refused = pipeline.fire(view, "work");

    assertNull(refused.failure());
    assertTrue(refused.sessionExpired(), refused.body());
    assertEquals(1, UserView.ACTIONS.get(), "the RPC must not run while the store cannot be read");
    assertNotEquals(VaadinSessionState.OPEN, session.getState(), "the Vaadin session is closed");
    assertNull(session.getAttribute(String.class), "the subject is dropped");
    SessionInvalidated invalidated = audit.single(SessionInvalidated.class);
    assertEquals(VaadinSessionRevocation.REASON_STORE_UNAVAILABLE, invalidated.reason());
    assertEquals("bob", invalidated.subjectId());
    assertEquals(SessionRef.of(liveId), invalidated.sessionId(),
        "the audit carries the reference, never the session id (JS-SEC-117)");
    assertEquals(SessionStatus.ACTIVE, records.findById(SessionId.of(liveId)).orElseThrow().status(),
        "the check never writes the store: the record is not marked revoked");
  }

  @Test
  @DisplayName("REFUSE, push message: the session ends before the push handler runs the message")
  void refuse_pushMessage_endsTheSession() {
    pipeline = RequestPipeline.start(Clock.systemUTC(), List.of(), WorkView.class, DriftLoginView.class);
    session = pipeline.session();
    pipeline.navigate(WorkView.class);
    subjects.setCurrentSubject("alice", String.class);
    records.save(record(pipeline.httpSessionId(), "alice"));
    assertTrue(pipeline.pushMessage().sessionFound(), "precondition: the store answers");
    audit.clear();
    VaadinSessionRevocation.onStoreFailure(StoreFailurePolicy.REFUSE);
    storeDown.set(true);

    PushOutcome outcome = pipeline.pushMessage();

    assertNull(outcome.failure(), "requestStart must not fail");
    assertFalse(outcome.sessionFound(),
        "the push handler must find no session, so it drops the message instead of executing it");
    assertNotEquals(VaadinSessionState.OPEN, session.getState());
    assertNull(session.getSession(), "the HTTP session is invalidated");
    assertEquals(VaadinSessionRevocation.REASON_STORE_UNAVAILABLE,
        audit.single(SessionInvalidated.class).reason());
  }

  @Test
  @DisplayName("PROCEED (default): ten client messages with the store down are served, the warning writes at most one line")
  void proceed_sessionStays_warningIsRateLimited() {
    UserView view = startXhr();
    storeDown.set(true);
    long occurrencesBefore = VaadinSessionRevocation.STORE_FAILURES.occurrences();
    long linesBefore = VaadinSessionRevocation.STORE_FAILURES.warningsLogged();

    for (int i = 0; i < 10; i++) {
      assertFalse(pipeline.fire(view, "work").sessionExpired(), "a failing store must not log the user out");
    }

    assertEquals(10, UserView.ACTIONS.get());
    assertEquals(VaadinSessionState.OPEN, session.getState());
    assertEquals(Optional.of("bob"), subjects.currentSubject(String.class));
    assertTrue(audit.all(SessionInvalidated.class).isEmpty(), audit.events().toString());
    assertEquals(10L, VaadinSessionRevocation.STORE_FAILURES.occurrences() - occurrencesBefore,
        "every failure is counted");
    assertTrue(VaadinSessionRevocation.STORE_FAILURES.warningsLogged() - linesBefore <= 1L,
        "at most one line within the interval, not one per request");
  }

  // ── helpers ────────────────────────────────────────────────────

  private UserView startXhr() {
    pipeline = RequestPipeline.start(Clock.systemUTC(), UserView.class);
    session = pipeline.session();
    UserView view = pipeline.navigate(UserView.class);
    subjects.setCurrentSubject("bob", String.class);
    records.save(record(pipeline.httpSessionId(), "bob"));
    audit.clear();
    return view;
  }

  private static SessionRecord record(String sessionId, String subject) {
    Instant now = Instant.now();
    return new SessionRecord(SessionId.of(sessionId), SubjectId.of(subject), TenantId.DEFAULT,
        now, now, JCustosVersion.INITIAL, SessionStatus.ACTIVE);
  }

  /** A real store whose {@code findById} throws while {@code down} is set - a JDK proxy, no mock. */
  private static SessionStore failing(SessionStore delegate, AtomicBoolean down) {
    return (SessionStore) Proxy.newProxyInstance(SessionStore.class.getClassLoader(),
        new Class<?>[] {SessionStore.class}, (proxy, method, args) -> {
          if (method.getName().equals("findById") && down.get()) {
            throw new IllegalStateException("synthetic store outage");
          }
          try {
            return method.invoke(delegate, args);
          } catch (InvocationTargetException failure) {
            throw failure.getCause();
          }
        });
  }
}
