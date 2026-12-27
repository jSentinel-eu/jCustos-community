package eu.jsentinel.jcustos.demo.skill.vaadin.security.services;

import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.SweepingSessionStore;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;

/**
 * Lazy singleton holder for the {@link SessionStore}. Records of
 * active sessions live here so the {@code /admin/sessions} view can
 * render them via the framework's {@code SessionManagementView}.
 *
 * <p>The library keeps no inventory of its own: {@code MyLoginView} records
 * each session in its {@code onSessionRotated} hook, after the session id
 * has rotated (SB72). The records are kept under the reference of the
 * session id, never under the session cookie itself: the login view records
 * each session under {@code SessionRef.of(id)} (JS-SEC-117). The library
 * matches live sessions by that reference, so no decorating store is
 * needed. The bootstrap registers this store for the per-request
 * revocation check ({@code JCustosBootstrapInitListener}, JS-SEC-131).
 *
 * <p>SL106 (CWE-770, CWE-613): the store is bounded. A
 * {@link SweepingSessionStore} over
 * {@link TimeoutSessionPolicy#secureDefault(String)} turns a record past the
 * absolute lifetime {@code EXPIRED} on the next read and drops a terminal
 * record after {@link SweepingSessionStore#DEFAULT_TERMINAL_RETENTION}, so a
 * session whose end was never reported does not stay {@code ACTIVE} for the
 * lifetime of the JVM. The idle sweep stays off: nothing advances
 * {@code lastActivityAt} (SB71).
 *
 * <p>Demo-only: in-memory, dropped on JVM exit. Swap in
 * {@code EclipseStoreSessionStore} (from
 * {@code jCustos-persistence-eclipsestore}) for a persistent
 * backend.
 */
public final class SessionStoreProvider {

  private static final SessionStore INSTANCE = new SweepingSessionStore(
      new InMemorySessionStore(), TimeoutSessionPolicy.secureDefault("login"));

  private SessionStoreProvider() {
  }

  public static SessionStore sessionStore() {
    return INSTANCE;
  }
}
