package eu.jsentinel.jcustos.demo.skill.rest.security;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.SessionContext;
import eu.jsentinel.jcustos.session.SessionDecision;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.SessionPolicyDecision;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.SweepingSessionStore;

/**
 * Lazy singleton {@link SessionStore} — backs the framework's
 * built-in session bookkeeping. Layer 2 swaps in the Eclipse-Store
 * variant. Demo-only — in-memory.
 *
 * <p>SL110 (CWE-459, since 00.87.00): the store is wrapped in a
 * {@link SweepingSessionStore}. Every read marks an {@code ACTIVE} record
 * past the absolute lifetime of the registered {@code SessionPolicy}
 * {@code EXPIRED} and drops terminal records after the retention, so a
 * record whose token was never presented again does not stay {@code ACTIVE}.
 * The sweep asks the policy the resolver holds at the time of the read.
 */
public final class SessionStoreProvider {

  private static final SessionStore INSTANCE =
      new SweepingSessionStore(new InMemorySessionStore(), new ResolvedSessionPolicy());

  private SessionStoreProvider() {
  }

  public static SessionStore sessionStore() {
    return INSTANCE;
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
