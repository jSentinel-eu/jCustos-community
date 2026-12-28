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
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinSessionSubjectStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.vaadin.RequestPipeline.Exchange;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC097 (CWE-613): a session this node does not track - as a container hands it back after a
 * restart or failover, restored from a persisted or replicated HTTP session without a
 * session-init event - is ended at its first checked request when its subject was logged out
 * of all sessions, or its reference revoked, meanwhile; otherwise it is adopted and every later
 * revocation reaches it at once. Without a session store; the restored state is that of the
 * real session after {@link VaadinSessionRevocation#untrack(VaadinSession)}, driven through
 * the real {@code VaadinService.handleRequest} and {@code SessionLifetimeListener}. No mocks.
 */
@DisplayName("SC097 - a restored session of a logged-out subject ends at its first request")
class RestoredSessionRevocationPipelineTest {

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final VaadinSessionSubjectStore subjects = new VaadinSessionSubjectStore();

  private RequestPipeline pipeline;
  /** Strong reference: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession restored;
  private UserView view;

  @BeforeEach
  void start() {
    JCustosServiceResolver.resetAll();
    LoginListeners.reset();
    SubjectStores.reset();
    VaadinSessionRevocation.reset();
    VaadinSessionRevocation.useSessionStore(null);
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    SubjectStores.setSubjectStore(subjects);
    UserView.ACTIONS.set(0);

    pipeline = RequestPipeline.start(Clock.systemUTC(), UserView.class);
    restored = pipeline.session();
    view = pipeline.navigate(UserView.class);
    subjects.setCurrentSubject("alice", String.class);
    assertFalse(pipeline.fire(view, "work").sessionExpired(), "precondition: alice works");
    // the restart: the instance the container hands back fired no session-init event
    VaadinSessionRevocation.untrack(restored);
    UserView.ACTIONS.set(0);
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

  /** Runs {@code action} from a thread that is not in the restored session's request. */
  private <T> T elsewhere(Supplier<T> action) {
    pipeline.releaseLock();
    try {
      CurrentInstance.clearAll();
      return action.get();
    } finally {
      CurrentInstance.clearAll();
      pipeline.reacquireLock();
      VaadinSession.setCurrent(restored);
    }
  }

  private List<SessionInvalidated> invalidated() {
    return audit.events().stream().filter(SessionInvalidated.class::isInstance)
        .map(SessionInvalidated.class::cast).toList();
  }

  @Test
  @DisplayName("logout of all sessions before the first request: the request is refused and audited")
  void logoutBeforeFirstRequest_endsTheRestoredSession() {
    String id = pipeline.httpSessionId();

    int ended = elsewhere(() -> VaadinSessionRevocation.terminateAllOf("alice", null));

    assertEquals(0, ended, "the restored session is not counted (RF01: 0 means nothing ended)");
    Exchange refused = pipeline.fire(view, "work");
    assertTrue(refused.sessionExpired(), "until 00.87.00 the request ran: " + refused.body());
    assertEquals(0, UserView.ACTIONS.get(), "the RPC of the logged-out subject does not run");
    assertNotEquals(VaadinSessionState.OPEN, restored.getState());
    SessionInvalidated event = invalidated().getFirst();
    assertEquals(1, invalidated().size());
    assertEquals("alice", event.subjectId());
    assertEquals(VaadinSessionRevocation.REASON_LOGOUT_ALL_SESSIONS, event.reason());
    assertEquals(SessionRef.of(id), event.sessionId());
  }

  @Test
  @DisplayName("revocation of the session id before the first request: the request is refused")
  void revokeBeforeFirstRequest_endsTheRestoredSession() {
    String id = pipeline.httpSessionId();

    boolean found = elsewhere(() -> VaadinSessionRevocation.terminate(SessionId.of(id), "alice"));

    assertFalse(found);
    assertTrue(pipeline.fire(view, "work").sessionExpired());
    assertEquals(0, UserView.ACTIONS.get());
    assertEquals(VaadinSessionRevocation.REASON_REVOKED, invalidated().getFirst().reason());
  }

  @Test
  @DisplayName("the first message arrives through push: the session is ended before the push handler finds it")
  void pushMessage_endsTheRestoredSession() {
    elsewhere(() -> VaadinSessionRevocation.terminateAllOf("alice", null));

    assertFalse(pipeline.pushMessage().sessionFound(), "the push handler finds no session");
    assertEquals(1, invalidated().size());
  }

  @Test
  @DisplayName("a restored session is adopted at its first request; a later logout ends it at once")
  void adoptedOnFirstRequest_laterLogoutEndsAtOnce() {
    assertFalse(pipeline.fire(view, "work").sessionExpired());
    assertEquals(1, UserView.ACTIONS.get());

    int ended = elsewhere(() -> VaadinSessionRevocation.terminateAllOf("alice", null));

    assertEquals(1, ended, "the adopted session is live again");
    assertNotEquals(VaadinSessionState.OPEN, restored.getState());
  }

  @Test
  @DisplayName("the logout of another subject, or of alice of another tenant, leaves the restored session running")
  void otherSubjectOrTenant_isAdopted() {
    TenantId acme = TenantId.of("acme");
    TenantId beta = TenantId.of("beta");
    JCustosServiceResolver.setSubjectIdResolver(new SubjectIdResolver<String>() {
      @Override public SubjectId resolve(String subject) {
        return SubjectId.of(subject);
      }

      @Override public TenantId tenantFor(String subject) {
        return beta;
      }
    });
    elsewhere(() -> VaadinSessionRevocation.terminateAllOf("bob", null));
    elsewhere(() -> VaadinSessionRevocation.terminateAllOf("alice", acme));

    assertFalse(pipeline.fire(view, "work").sessionExpired());
    assertEquals(1, UserView.ACTIONS.get());
    assertEquals(List.of(), invalidated());
    assertEquals(1, (int) elsewhere(() -> VaadinSessionRevocation.terminateAllOf("alice", beta)),
        "adopted: alice of beta is ended at once");
  }

  @Test
  @DisplayName("a resolver that fails while a logout is pending ends the restored session (fail closed)")
  void failingResolver_endsTheRestoredSession() {
    elsewhere(() -> VaadinSessionRevocation.terminateAllOf("bob", null));
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) subject -> {
      throw new IllegalStateException("directory down");
    });

    assertTrue(pipeline.fire(view, "work").sessionExpired());
    assertEquals(0, UserView.ACTIONS.get());
  }

  @Test
  @DisplayName("a logout that falls between the read of the pending list and the adoption still ends the restored session")
  void logoutDuringAdoption_reachesTheRestoredSession() {
    // a pending logout of bob makes the adoption read the list and resolve alice's id; the
    // resolver then runs a logout of alice on another thread - after the read of the list,
    // before the adoption returns: the interleaving the order "track, then read" closes
    elsewhere(() -> VaadinSessionRevocation.terminateAllOf("bob", null));
    AtomicBoolean raced = new AtomicBoolean();
    AtomicInteger endedByRace = new AtomicInteger(-1);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) subject -> {
      if (calledFromPendingCheck() && raced.compareAndSet(false, true)) {
        Thread logout = Thread.ofPlatform().start(() -> {
          CurrentInstance.clearAll();
          endedByRace.set(VaadinSessionRevocation.terminateAllOf("alice", null));
        });
        try {
          logout.join(Duration.ofSeconds(10));
        } catch (InterruptedException interrupted) {
          Thread.currentThread().interrupt();
          throw new IllegalStateException("interrupted", interrupted);
        }
      }
      return SubjectId.of(subject);
    });

    pipeline.fire(view, "work");

    assertTrue(raced.get(), "precondition: the logout ran inside the adoption");
    assertEquals(1, endedByRace.get(),
        "the logout reached the session through the live sessions; before the fix it saw none");
    assertNotEquals(VaadinSessionState.OPEN, restored.getState(),
        "before the fix the session stayed open and counted as tracked from then on");
    assertTrue(invalidated().stream().anyMatch(event -> "alice".equals(event.subjectId())
        && VaadinSessionRevocation.REASON_LOGOUT_ALL_SESSIONS.equals(event.reason())));
    UserView.ACTIONS.set(0);
    assertTrue(pipeline.fire(view, "work").sessionExpired(), "the next request is refused");
    assertEquals(0, UserView.ACTIONS.get());
  }

  private static boolean calledFromPendingCheck() {
    return StackWalker.getInstance().walk(frames -> frames.anyMatch(frame ->
        frame.getClassName().equals(VaadinSessionRevocation.class.getName())
            && frame.getMethodName().equals("adoptIfUntracked")));
  }

  @Test
  @DisplayName("a pending logout expires after its retention; the list stays bounded")
  void pendingLogout_expiresAndIsBounded() {
    Instant now = Instant.parse("2026-12-28T10:00:00Z");
    VaadinSessionRevocation.usePendingClock(Clock.fixed(now, ZoneOffset.UTC));
    elsewhere(() -> VaadinSessionRevocation.terminateAllOf("alice", null));
    VaadinSessionRevocation.usePendingClock(Clock.fixed(
        now.plus(Duration.ofHours(VaadinSessionRevocation.PENDING_RETENTION_HOURS)).plusSeconds(1),
        ZoneOffset.UTC));

    assertFalse(pipeline.fire(view, "work").sessionExpired(), "the entry has expired");
    assertEquals(0, VaadinSessionRevocation.pendingCount());

    elsewhere(() -> {
      for (int i = 0; i <= VaadinSessionRevocation.PENDING_LIMIT; i++) {
        VaadinSessionRevocation.terminate(SessionId.of("gone-" + i), "x");
      }
      return null;
    });
    assertEquals(VaadinSessionRevocation.PENDING_LIMIT, VaadinSessionRevocation.pendingCount());
  }

  @Route("sc097/user")
  public static class UserView extends Div {
    static final AtomicInteger ACTIONS = new AtomicInteger();

    public UserView() {
      getElement().addEventListener("work", event -> ACTIONS.incrementAndGet());
    }
  }
}
