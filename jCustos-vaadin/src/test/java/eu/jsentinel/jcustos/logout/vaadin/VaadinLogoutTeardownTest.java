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
package eu.jsentinel.jcustos.logout.vaadin;

import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import com.vaadin.flow.server.WrappedSession;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinSessionSubjectStore;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC099 end to end: the real {@link VaadinLogoutService} with the shipped
 * {@link DefaultVaadinLogoutGateway} and {@link VaadinSessionSubjectStore} on a Vaadin session
 * whose servlet session behaves as a container's does - a second {@code invalidate()} throws
 * {@link IllegalStateException}. The servlet session is a JDK dynamic proxy; no mocks.
 */
@DisplayName("SC099 - the logout of the current session takes the session down whatever a step throws")
class VaadinLogoutTeardownTest {

  private static final String ALICE = "alice";

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final List<String> calls = new ArrayList<>();
  private final boolean[] invalidated = {false};
  private WrappedSession servletSession;
  private Session session;

  /** A Vaadin session over the given servlet session, usable without a service or lock. */
  private static final class Session extends VaadinSession {
    private final WrappedSession wrapped;

    Session(WrappedSession wrapped) {
      super(null);
      this.wrapped = wrapped;
    }

    @Override public WrappedSession getSession() {
      return wrapped;
    }

    @Override public void checkHasLock() {
    }

    @Override public void checkHasLock(String message) {
    }
  }

  @BeforeEach
  void bindSession() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(audit);
    servletSession = (WrappedSession) Proxy.newProxyInstance(
        WrappedSession.class.getClassLoader(), new Class<?>[] {WrappedSession.class},
        (proxy, method, args) -> switch (method.getName()) {
          case "getId" -> "sc099-session";
          case "invalidate" -> {
            calls.add("invalidate");
            if (invalidated[0]) {
              throw new IllegalStateException("invalidate: Session already invalidated");
            }
            invalidated[0] = true;
            yield null;
          }
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == args[0];
          case "toString" -> "WrappedSession(sc099)";
          default -> null;
        });
    session = new Session(servletSession);
    VaadinSession.setCurrent(session);
    session.setAttribute(String.class, ALICE);
  }

  @AfterEach
  void unbindSession() {
    VaadinSession.setCurrent(null);
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("the shipped gateway does not throw on a servlet session that is invalidated already")
  void invalidateHttpSession_onInvalidatedSession_doesNotThrow() {
    servletSession.invalidate();

    assertDoesNotThrow(() -> new DefaultVaadinLogoutGateway().invalidateHttpSession());
    assertEquals(2, calls.size(), "the gateway did ask the container");
  }

  @Test
  @DisplayName("a listener that invalidated the servlet session first: the logout completes and the Vaadin session is closed")
  void listenerInvalidatesFirst_logoutCompletes() {
    VaadinLogoutService<String> service = new VaadinLogoutService<>(
        new VaadinSessionSubjectStore(), String.class, new DefaultVaadinLogoutGateway(),
        "/login", true, true);
    service.addListener((subjectId, sessionId, scope) -> servletSession.invalidate());

    assertDoesNotThrow(() -> service.logout(SubjectId.of(ALICE), LogoutScope.CurrentSession),
        "until 00.87.00 the second invalidate() reached the click handler");

    assertNotEquals(VaadinSessionState.OPEN, session.getState(),
        "until 00.87.00 the Vaadin session stayed open");
    assertEquals(null, session.getAttribute(String.class), "the subject is gone");
    assertTrue(invalidated[0]);
  }

  @Test
  @DisplayName("a subject store that throws: the session is closed and invalidated, the listener ran, then the failure")
  void storeFails_sessionTakenDownThenThrown() {
    SubjectStore failing = new SubjectStore() {
      @Override public <T> Optional<T> currentSubject(Class<T> subjectType) {
        return Optional.of(subjectType.cast(ALICE));
      }

      @Override public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
      }

      @Override public <T> void deleteCurrentSubject(Class<T> subjectType) {
        throw new IllegalStateException("synthetic store failure");
      }
    };
    VaadinLogoutService<String> service = new VaadinLogoutService<>(failing, String.class,
        new DefaultVaadinLogoutGateway(), "/login", true, true);
    service.addListener((subjectId, sessionId, scope) -> calls.add("listener"));

    assertThrows(IllegalStateException.class,
        () -> service.logout(SubjectId.of(ALICE), LogoutScope.CurrentSession));

    assertNotEquals(VaadinSessionState.OPEN, session.getState());
    assertTrue(invalidated[0], "the servlet session is invalidated");
    assertTrue(calls.contains("listener"), "the listener ran");
    assertEquals(1, audit.all(LogoutPerformed.class).size(), "the logout is audited");
  }
}
