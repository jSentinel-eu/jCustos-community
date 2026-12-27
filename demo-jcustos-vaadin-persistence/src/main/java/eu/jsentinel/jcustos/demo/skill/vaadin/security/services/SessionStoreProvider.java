package eu.jsentinel.jcustos.demo.skill.vaadin.security.services;

import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.SweepingSessionStore;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import java.util.IdentityHashMap;
import java.util.Map;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap.JCustosStorageProvider;

/**
 * Replacement for the {@code vaadin-jcustos} provider — now
 * delegates to the Eclipse-Store-backed
 * {@link eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage}
 * via {@link JCustosStorageProvider}.
 *
 * <p>Session records survive JVM restarts as long as the
 * {@code ./data/jcustos-vaadin-persistence} directory survives. They are
 * kept under the reference of the session id, never under the session
 * cookie itself - the login view records each session under
 * {@code SessionRef.of(id)} (JS-SEC-117) - so the store files and their
 * backups hold nothing that opens a session. The library matches live
 * sessions by that reference; no decorating store is needed for that.
 *
 * <p>SL107 (CWE-613, CWE-770): the records are retired by a
 * {@link SweepingSessionStore} over
 * {@link TimeoutSessionPolicy#secureDefault(String)}, which the store itself
 * does not do: a record past the absolute lifetime turns {@code EXPIRED} on
 * the next read - also one a restart left behind, whose session is gone - and
 * a terminal record is dropped after
 * {@link SweepingSessionStore#DEFAULT_TERMINAL_RETENTION}. The idle sweep
 * stays off: nothing advances {@code lastActivityAt} (SB71). The record of a
 * session that ends leaves the store at once ({@link SessionInventory}).
 *
 * <p>The bootstrap, the per-request revocation check and
 * {@code /admin/sessions} see the same store: one sweeping store is built per
 * storage and handed out on every call for that storage, also after another
 * storage was in use meanwhile. A second instance over the same storage would
 * be a different store to the process-wide revocation holder, which refuses
 * it (ER43).
 */
public final class SessionStoreProvider {

  /** Route the lifetime policy names for its {@code Invalidate} decisions. */
  private static final String LOGIN_ROUTE = "login";

  /**
   * The sweeping store of each storage, by identity. An application opens one
   * storage per process, so the map holds one entry.
   *
   * <p>Entries are never removed, closed storages included: the storage has no
   * public sign of being closed, and dropping the entry of a storage that is
   * used again later would build a second store over it, which the revocation
   * holder refuses (ER43). A test run that opens many storages therefore keeps
   * each of them, with its sweeping store, reachable for the lifetime of the
   * JVM. That is accepted for the reference code; an application that opens
   * storages repeatedly should hold its sweeping store next to the storage and
   * release both together.
   */
  private static final Map<EclipseStoreJCustosStorage, SessionStore> SWEPT =
      new IdentityHashMap<>();

  private SessionStoreProvider() {
  }

  public static SessionStore sessionStore() {
    EclipseStoreJCustosStorage storage = JCustosStorageProvider.framework();
    synchronized (SWEPT) {
      return SWEPT.computeIfAbsent(storage, s -> new SweepingSessionStore(s.sessionStore(),
          TimeoutSessionPolicy.secureDefault(LOGIN_ROUTE)));
    }
  }

}
