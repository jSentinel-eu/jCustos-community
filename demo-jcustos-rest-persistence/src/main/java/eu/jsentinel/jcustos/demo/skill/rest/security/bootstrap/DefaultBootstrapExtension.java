package eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.dx.bootstrap.AuditBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.CredentialBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.SessionBootstrap;
import eu.jsentinel.jcustos.demo.skill.rest.security.SessionStoreProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;

import java.time.Duration;

/**
 * Layer-1 defaults: in-memory ring buffer for audit, PBKDF2 for
 * password hashing, and the session store the login records every
 * session in. Registered via
 * {@code META-INF/services/eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapExtension}.
 *
 * <p>{@code .storeBacked(...)} hands the store to the REST filters,
 * which refuse a session whose record was revoked (JS-SEC-131). The
 * store comes from {@link SessionStoreProvider} — in-memory here, the
 * Eclipse-Store one once the persistence layer replaces the provider.
 *
 * <p>The session lifetimes are set explicitly (SL099, since 00.87.00):
 * {@link #SESSION_IDLE_TIMEOUT} idle and {@link TokenStore#MAX_TOKEN_LIFETIME}
 * absolute - the values of the library default, which a {@code PRODUCTION} or
 * {@code STRICT} bootstrap otherwise reports as
 * {@code sessions/no-timeout-policy}.
 */
public final class DefaultBootstrapExtension implements BootstrapExtension {

  /**
   * Idle timeout of a session (SL099): 30 minutes, the library default.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final Duration SESSION_IDLE_TIMEOUT = Duration.ofMinutes(30);

  @Override
  public void contributeAudit(AuditBootstrap a) {
    a.ringBuffer(256).logging();
  }

  @Override
  public void contributeSessions(SessionBootstrap s) {
    // SL099: the lifetimes are chosen, not defaulted (sessions/no-timeout-policy);
    // the absolute one is the token's, so record and token end together
    s.storeBacked(SessionStoreProvider.sessionStore())
        .timeout(SESSION_IDLE_TIMEOUT)
        .absoluteLifetime(TokenStore.MAX_TOKEN_LIFETIME);
  }

  @Override
  public void contributeCredentials(CredentialBootstrap c) {
    c.hashing(PasswordHashingServices.defaults());
  }

  @Override
  public int order() {
    return 0;
  }
}
