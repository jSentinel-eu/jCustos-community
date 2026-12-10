package eu.jsentinel.jcustos.demo.skill.vaadin.security;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.shared.Registration;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.logout.LogoutListener;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.Objects;

/**
 * Logout service of a Vaadin frontend whose sign-in is a token of the REST backend: it
 * revokes that token at the backend before the local logout ends the session (SB79,
 * CWE-613).
 *
 * <p>The local {@code VaadinLogoutService} only clears what this server holds - subject,
 * token credential, Vaadin and HTTP session. The bearer token stays valid at the backend
 * until it expires, so a token that was copied before the sign-out (network position
 * between frontend and backend, a log, a heap dump) could still be used with the user's
 * rights, and the backend audit would never record a {@code LogoutPerformed}. This
 * decorator therefore calls {@link RestBackendClient#logout()} first - while the session
 * and its token are still readable - and hands over to the delegate afterwards. The local
 * logout always runs: a backend that cannot be reached, answers an error or throws only
 * costs a warning in the log.
 *
 * <p>A session that ends without a sign-out - timeout, revocation in the session
 * administration, a logout of all sessions of the subject - never passes through
 * {@link #logout(SubjectId, LogoutScope)} for that session.
 * {@link #revokeOnSessionDestroy(VaadinService)} covers those: it revokes the token of
 * every Vaadin session that is destroyed while it still holds one.
 *
 * <p>Wiring: {@code .logout(new BackendRevokingLogoutService(new VaadinLogoutService<>(...)))}
 * in the bootstrap listener, and {@code BackendRevocationInitListener} for the session end.
 *
 * @since 00.85.00
 */
@ExperimentalJCustosApi
public final class BackendRevokingLogoutService implements LogoutService, HasLogger {

  private final LogoutService delegate;

  /**
   * @param delegate the local logout service, normally a {@code VaadinLogoutService}
   */
  public BackendRevokingLogoutService(LogoutService delegate) {
    this.delegate = Objects.requireNonNull(delegate, "delegate");
  }

  /**
   * For {@link LogoutScope#CurrentSession}: revokes the session's token at the backend, then
   * runs the local logout of the delegate. Other scopes go to the delegate unchanged; the
   * sessions they end are revoked at the backend when they are destroyed (see
   * {@link #revokeOnSessionDestroy(VaadinService)}).
   */
  @Override
  public void logout(SubjectId subjectId, LogoutScope scope) {
    try {
      if (scope == LogoutScope.CurrentSession) {
        // before the delegate: it clears the token credential and closes the session
        RestBackendClient.logout();
      }
    } catch (RuntimeException backendFailure) {
      logger().warn("Backend token could not be revoked ({}); signing out locally only",
          backendFailure.getClass().getName());
    } finally {
      delegate.logout(subjectId, scope);
    }
  }

  @Override
  public void addListener(LogoutListener listener) {
    delegate.addListener(listener);
  }

  @Override
  public void removeListener(LogoutListener listener) {
    delegate.removeListener(listener);
  }

  /**
   * Revokes the backend token of every Vaadin session of {@code service} that ends while it
   * still holds one: a timeout, a revocation in the session administration
   * ({@code VaadinSessionRevocation}) or a logout of all sessions of a subject. After a
   * regular sign-out the session holds no token any more and nothing is sent; a second
   * revocation would be harmless anyway, the backend answers a logout of an unknown token
   * with {@code 200}.
   *
   * <p>The call runs under the lock of the ending session and waits for the backend at most
   * for the request timeout of {@link RestBackendClient#revoke(String)}.
   *
   * @param service the Vaadin service whose sessions are watched
   * @return the registration of the session-destroy listener
   */
  public static Registration revokeOnSessionDestroy(VaadinService service) {
    return service.addSessionDestroyListener(event -> {
      String token = RestBackendClient.tokenOf(event.getSession());
      if (token != null) {
        RestBackendClient.revoke(token);
      }
    });
  }
}
