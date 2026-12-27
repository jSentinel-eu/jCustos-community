package eu.jsentinel.jcustos.demo.skill.rest.security;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.session.SessionContext;
import eu.jsentinel.jcustos.session.SessionDecision;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.SessionPolicyDecision;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.SweepingSessionStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.JCustosStorageProvider;

/**
 * Replacement for the layer-1 in-memory provider — now delegates to
 * the Eclipse-Store-backed
 * {@link eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage}
 * via {@link JCustosStorageProvider}.
 *
 * <p>SL110 (CWE-459, since 00.87.00): the store is wrapped in a
 * {@link SweepingSessionStore}. The Eclipse-Store session store keeps no
 * expiry of its own; every read through this provider marks an
 * {@code ACTIVE} record past the absolute lifetime of the registered
 * {@code SessionPolicy} {@code EXPIRED} and drops terminal records after the
 * retention. The {@code ACTIVE} records of an earlier run, whose tokens ended
 * with its JVM, are marked {@code EXPIRED} at start-up
 * ({@code TokenStore.expireOrphanedRecords()}).
 */
public final class SessionStoreProvider {

  private static volatile Wrapped current;

  private SessionStoreProvider() {
  }

  public static SessionStore sessionStore() {
    SessionStore framework = JCustosStorageProvider.framework().sessionStore();
    Wrapped local = current;
    if (local == null || local.framework() != framework) {
      // a test may install another storage; the wrapper follows it
      local = new Wrapped(framework,
          new SweepingSessionStore(framework, new ResolvedSessionPolicy()));
      current = local;
    }
    return local.sweeping();
  }

  private record Wrapped(SessionStore framework, SessionStore sweeping) {
  }

  /** The session policy {@link JCustosServiceResolver} holds, looked up per call. */
  private static final class ResolvedSessionPolicy implements SessionPolicy<Object> {

    @Override
    public SessionDecision onLogin(SessionContext<Object> context) {
      return JCustosServiceResolver.sessionPolicy().onLogin(context);
    }

    @Override
    public SessionDecision beforeNavigation(SessionContext<Object> context) {
      return JCustosServiceResolver.sessionPolicy().beforeNavigation(context);
    }

    @Override
    public void onLogout(SessionContext<Object> context) {
      JCustosServiceResolver.sessionPolicy().onLogout(context);
    }

    @Override
    public SessionPolicyDecision evaluate(SessionMetadata metadata) {
      return JCustosServiceResolver.sessionPolicy().evaluate(metadata);
    }
  }
}
