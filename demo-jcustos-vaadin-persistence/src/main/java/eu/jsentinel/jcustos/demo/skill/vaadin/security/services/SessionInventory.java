package eu.jsentinel.jcustos.demo.skill.vaadin.security.services;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import com.vaadin.flow.server.SessionDestroyEvent;
import com.vaadin.flow.server.VaadinSession;

import java.util.Objects;

/**
 * Keeps the session inventory of {@link SessionStoreProvider#sessionStore()}
 * in step with the sessions that live (SL107, CWE-613, CWE-770).
 *
 * <p>The login view records each session under the reference of its id and
 * notes that record id in the Vaadin session ({@link #remember}). When the
 * session ends, its {@code ACTIVE} record goes with it ({@link #forget}): the
 * layout's "Sign out" removes it before the logout service closes the
 * session, and the session-destroy listener of the bootstrap
 * ({@link #forgetEndedSession}) when the container ends the session - idle
 * timeout, invalidation. So {@code /admin/sessions} shows no ended session as
 * {@code ACTIVE}, and the inventory does not grow with every login. The
 * per-request revocation check treats a record that was seen and is gone as
 * revoked.
 *
 * <p>A record in a terminal state stays: a {@code REVOKED} record - an
 * administrator's revocation - tells every node that shares the store to
 * refuse the session (JS-SEC-131), and the sweep of the store drops it after
 * the retention period. A sign-out deletes the record instead of marking it
 * {@code REVOKED} (decision SL107-D1): the logout invalidates the HTTP
 * session anyway, and a persistent store never evicts a {@code REVOKED}
 * record within its retention, so a revocation mark per sign-out would let
 * any signed-in user fill the store until every new login is refused.
 */
public final class SessionInventory {

  /**
   * Vaadin-session attribute that holds the id of the session's inventory
   * record (SL107).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String RECORD_ATTRIBUTE = SessionInventory.class.getName() + ".record";

  private SessionInventory() {
  }

  /**
   * The id under which the record of the session with the given HTTP session
   * id is kept: its reference, never the id itself, which is the session
   * cookie (JS-SEC-117).
   *
   * @param sessionId the HTTP session id; must not be {@code null}
   * @return the record id
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static SessionId recordIdOf(String sessionId) {
    return SessionId.of(SessionRef.of(Objects.requireNonNull(sessionId, "sessionId")));
  }

  /**
   * Notes in {@code session} under which id its inventory record is kept, so
   * the record can be removed when the session ends - also when the HTTP
   * session is already being invalidated and its id can no longer be read.
   *
   * @param session the Vaadin session of the login; {@code null} notes nothing
   * @param record  the id of the record; must not be {@code null}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static void remember(VaadinSession session, SessionId record) {
    Objects.requireNonNull(record, "record");
    if (session != null) {
      session.setAttribute(RECORD_ATTRIBUTE, record);
    }
  }

  /**
   * Removes the {@code ACTIVE} inventory record noted in {@code session} and
   * the note itself. A record in a terminal state stays (see the class
   * comment).
   *
   * <p>Reading the record and deleting it are two calls on the store, not one
   * atomic step: if an administrator marks the record {@code REVOKED} between
   * them, the delete removes that mark as well. This can only happen while
   * the session is already ending through a sign-out or its destruction, so
   * nothing is left for the mark to refuse; the per-request revocation check
   * treats the vanished record as revoked in any case.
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
    SessionStore store = SessionStoreProvider.sessionStore();
    return store.findById(record)
        .filter(found -> found.status() == SessionStatus.ACTIVE)
        .map(found -> store.delete(record))
        .orElse(false);
  }

  /**
   * Session-destroy listener: a session the container ends takes its
   * {@code ACTIVE} inventory record with it. A failure is logged with the
   * class of the exception only - its message may name the store key - and
   * never thrown: the session ends either way, and the sweep of the store
   * retires the record at the end of its absolute lifetime.
   *
   * @param event the destroy event of the Vaadin session
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static void forgetEndedSession(SessionDestroyEvent event) {
    try {
      forget(event.getSession());
    } catch (RuntimeException failure) {
      HasLogger.staticLogger().warn("The inventory record of an ended session could not be "
          + "removed ({})", failure.getClass().getName());
    }
  }
}
