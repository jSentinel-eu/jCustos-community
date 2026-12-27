package eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap;

import eu.jsentinel.jcustos.dx.bootstrap.AuditBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.SessionBootstrap;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.SessionStoreProvider;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage;

/**
 * Persistence-layer extension. Contributes the Eclipse-Store-backed
 * {@code audit} and {@code sessions} stores to the layer-1 bootstrap
 * chain.
 *
 * <p>Registered via
 * {@code META-INF/services/eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap.BootstrapExtension}
 * — the layer-1 {@code BootstrapBuilder} loads every registered
 * extension and applies all contributions inside a single
 * {@code .audit(...) / .sessions(...) / .credentials(...)} call,
 * so hardening (or any later layer) can stack its own contributions
 * without overwriting these.
 *
 * <p>The static initialiser eagerly opens the storage backend and
 * triggers {@link BootstrapWiring#instance()} so the bootstrap
 * token is written to the token file before the first request
 * arrives; stdout shows the path of that file, never the token (SL100).
 */
public final class PersistenceBootstrapExtension implements BootstrapExtension {

  private static final EclipseStoreJCustosStorage STORAGE;

  static {
    STORAGE = JCustosStorageProvider.framework();
    BootstrapWiring.instance();
  }

  @Override
  public void contributeAudit(AuditBootstrap a) {
    a.storeBacked(STORAGE.auditEventStore()).logging();
  }

  /**
   * Registers the persistent session store - through
   * {@link SessionStoreProvider}, so the records are kept under the
   * reference of the session id (JS-SEC-117). The bootstrap hands the same
   * store to the per-request revocation check: a record marked
   * {@code REVOKED} ends its session on the next request (JS-SEC-131).
   */
  @Override
  public void contributeSessions(SessionBootstrap s) {
    s.storeBacked(SessionStoreProvider.sessionStore());
  }

  @Override
  public int order() {
    return 10;
  }
}
