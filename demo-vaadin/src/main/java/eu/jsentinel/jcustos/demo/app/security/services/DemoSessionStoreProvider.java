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
package eu.jsentinel.jcustos.demo.app.security.services;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.SweepingSessionStore;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import com.vaadin.flow.server.VaadinSession;

import java.time.Clock;
import java.util.Objects;

/**
 * Lazy singleton holder for the demo's {@link SessionStore}. Used by
 * {@code MyLoginView.onSessionRotated} to record a {@code SessionRecord}
 * after a successful login - once the session id has rotated - and by
 * {@code AdminSessionsView} to render the inventory through the framework's
 * {@link eu.jsentinel.jcustos.components.SessionManagementView}.
 * <p>
 * Demo-only — backs an {@link InMemorySessionStore} (records are never
 * persisted). A production deployment would wire a persistent
 * {@code SessionStore} (e.g. the Eclipse-Store reference implementation).
 * <p>
 * The records are kept under the reference of the session id, never
 * under the session cookie itself: {@code MyLoginView} records each
 * login under {@code SessionRef.of(id)} (JS-SEC-117). The library
 * matches live sessions by that reference. {@code BootstrapServiceInitListener}
 * registers this store for the per-request revocation check (JS-SEC-131).
 * <p>
 * SL106 (CWE-613, CWE-770): the inventory shows the sessions that live. A record leaves the
 * store when its session ends - {@code MainView} removes it at sign-out, and the
 * session-destroy listener of {@code BootstrapServiceInitListener} when the container ends
 * the session (idle timeout, invalidation) - see {@link #forget(VaadinSession)}. The store is a
 * {@link SweepingSessionStore} over {@link TimeoutSessionPolicy#secureDefault(String)}: a
 * record past the absolute lifetime turns {@code EXPIRED} on the next read, and a terminal
 * record is dropped after {@link SweepingSessionStore#DEFAULT_TERMINAL_RETENTION}. The idle
 * sweep stays off, because no adapter advances {@code lastActivityAt} (SB71).
 */
public final class DemoSessionStoreProvider {

  /**
   * Vaadin-session attribute that holds the id of the session's inventory record (SL106).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String RECORD_ATTRIBUTE = DemoSessionStoreProvider.class.getName() + ".record";

  /** Route the lifetime policy names for its {@code Invalidate} decisions. */
  private static final String LOGIN_ROUTE = "login";

  private static volatile SessionStore instance = defaultStore();

  private DemoSessionStoreProvider() {
  }

  /**
   * Returns the shared {@link SessionStore} for the demo.
   *
   * @return non-null shared instance
   */
  public static SessionStore sessionStore() {
    return instance;
  }

  /**
   * Notes in {@code session} under which id its inventory record is kept (SL106), so the
   * record can be removed when the session ends - also when the HTTP session is already being
   * invalidated and its id can no longer be read.
   *
   * @param session the Vaadin session of the login; {@code null} notes nothing
   * @param record  the id of the record, the reference of the HTTP session id
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static void remember(VaadinSession session, SessionId record) {
    if (session != null) {
      session.setAttribute(RECORD_ATTRIBUTE, Objects.requireNonNull(record, "record"));
    }
  }

  /**
   * Removes the {@code ACTIVE} inventory record noted in {@code session} (SL106). A record in a
   * terminal state stays: a {@code REVOKED} record tells every node that shares the store to
   * refuse the session (JS-SEC-131), and the sweep drops it after the retention period.
   *
   * @param session the ending Vaadin session; {@code null} removes nothing
   * @return {@code true} if a record was removed
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static boolean forget(VaadinSession session) {
    if (session == null || !(session.getAttribute(RECORD_ATTRIBUTE) instanceof SessionId record)) {
      return false;
    }
    session.setAttribute(RECORD_ATTRIBUTE, null);
    SessionStore store = instance;
    return store.findById(record)
        .filter(found -> found.status() == SessionStatus.ACTIVE)
        .map(found -> store.delete(record))
        .orElse(false);
  }

  /**
   * The id under which the record of the session with the given HTTP session id is kept: its
   * reference, never the id itself (JS-SEC-117).
   *
   * @param sessionId the HTTP session id; must not be {@code null}
   * @return the record id
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static SessionId recordIdOf(String sessionId) {
    return SessionId.of(SessionRef.of(sessionId));
  }

  /**
   * Replaces the shared store - a test seam only, deliberately package-private and not part
   * of the demo's API (SL106). The tests reach it through {@code DemoSessionStoreTestAccess}
   * in the test sources, to install a store whose {@code save} fails. Application code must
   * never swap the inventory store at run time: the per-request revocation check keeps the
   * store that was current when the bootstrap ran, so logins recorded in a swapped store
   * would land where the revocation check never looks. A test puts the previous store back
   * afterwards.
   *
   * @param store the store to hand out; must not be {@code null}
   * @return the store handed out until now
   */
  static SessionStore replaceForTest(SessionStore store) {
    SessionStore previous = instance;
    instance = Objects.requireNonNull(store, "store");
    return previous;
  }

  /**
   * Builds the demo's store - a {@link SweepingSessionStore} over a fresh
   * {@link InMemorySessionStore} with the thresholds of
   * {@link TimeoutSessionPolicy#secureDefault(String)} and the
   * {@link SweepingSessionStore#DEFAULT_TERMINAL_RETENTION} - with {@code clock} as the time
   * source of both the policy and the sweep. On the system UTC clock, which the shared store
   * uses, the policy is the secure default itself; a test passes its own clock to check the
   * lifetime and the retention without waiting.
   *
   * @param clock the time source of the lifetime policy and the sweep; must not be {@code null}
   * @return a new, empty store
   */
  static SessionStore newStore(Clock clock) {
    return new SweepingSessionStore(new InMemorySessionStore(),
        new TimeoutSessionPolicy<>(TimeoutSessionPolicy.Config.defaults(LOGIN_ROUTE), clock, null),
        SweepingSessionStore.DEFAULT_TERMINAL_RETENTION, clock, null);
  }

  private static SessionStore defaultStore() {
    return newStore(Clock.systemUTC());
  }
}
