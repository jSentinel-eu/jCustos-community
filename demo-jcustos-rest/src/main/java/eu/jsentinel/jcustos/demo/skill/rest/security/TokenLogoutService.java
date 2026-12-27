package eu.jsentinel.jcustos.demo.skill.rest.security;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.logout.LogoutListener;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Supplier;

/**
 * The {@link LogoutService} of the REST demo (SL099, CWE-613, since 00.87.00):
 * a session is a bearer token of the {@link TokenStore}. {@code RestServer}
 * registers it with {@code .logout(...)}, so a {@code PRODUCTION} or
 * {@code STRICT} bootstrap no longer reports {@code logout/missing-service},
 * and {@code POST /api/auth/logout} runs through it.
 *
 * <ul>
 *   <li>{@link LogoutScope#CurrentSession}: REST has no session bound to a
 *       thread, so the caller names the token with
 *       {@link #inSessionOf(String, Supplier)}. The token is revoked, its
 *       session record deleted, {@code LogoutPerformed} audited and every
 *       {@link LogoutListener} told. A logout of the current session without a
 *       bound token, or with the token of another subject, ends nothing and
 *       throws {@link IllegalStateException}.</li>
 *   <li>{@link LogoutScope#AllSessionsOfSubject}: every token of the subject
 *       is revoked, its record deleted and its logout audited.</li>
 * </ul>
 *
 * <p>Until 00.87.00 {@code AuthHandler.logout} did this itself and no
 * {@code LogoutService} was registered; the logout worked, but a reference
 * switched to {@code STRICT} refused to start.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class TokenLogoutService implements LogoutService, HasLogger {

  private static final ScopedValue<String> CURRENT_TOKEN = ScopedValue.newInstance();

  private final CopyOnWriteArrayList<LogoutListener> listeners = new CopyOnWriteArrayList<>();

  /**
   * Runs {@code action} with {@code token} as the current session, so that a
   * {@link LogoutScope#CurrentSession} logout inside it ends that token.
   *
   * @param token  the bearer token of the request; non-{@code null}
   * @param action what to run, typically
   *               {@code () -> service.logout(subjectId, LogoutScope.CurrentSession)}
   * @return the answer of {@code action}
   */
  public static <T> T inSessionOf(String token, Supplier<T> action) {
    Objects.requireNonNull(token, "token");
    Objects.requireNonNull(action, "action");
    return ScopedValue.where(CURRENT_TOKEN, token).call(action::get);
  }

  @Override
  public void logout(SubjectId subjectId, LogoutScope scope) {
    Objects.requireNonNull(subjectId, "subjectId");
    Objects.requireNonNull(scope, "scope");
    Long userId = userId(subjectId);
    if (scope == LogoutScope.AllSessionsOfSubject) {
      for (TokenStore.Session session : TokenStore.INSTANCE.sessionsOf(userId)) {
        if (TokenStore.INSTANCE.revokeByReference(session.reference())) {
          ended(subjectId, session.reference(), scope);
        }
      }
      return;
    }
    String token = CURRENT_TOKEN.isBound() ? CURRENT_TOKEN.get() : null;
    if (token == null) {
      throw new IllegalStateException("A REST logout of the current session needs the "
          + "token: call it inside TokenLogoutService.inSessionOf(token, ...)");
    }
    Optional<TokenStore.Session> session = TokenStore.INSTANCE.resolve(token);
    if (session.isEmpty()) {
      return;
    }
    if (!session.get().userId().equals(userId)) {
      throw new IllegalStateException("The bound token belongs to another subject");
    }
    TokenStore.INSTANCE.revoke(token);
    ended(subjectId, session.get().reference(), scope);
  }

  @Override
  public void addListener(LogoutListener listener) {
    Objects.requireNonNull(listener, "listener");
    listeners.addIfAbsent(listener);
  }

  @Override
  public void removeListener(LogoutListener listener) {
    listeners.remove(listener);
  }

  /** The record of the session goes, the logout is audited and the listeners are told. */
  private void ended(SubjectId subjectId, String reference, LogoutScope scope) {
    SessionStoreProvider.sessionStore().delete(SessionId.of(reference));
    JCustosAuditService audit = JCustosServiceResolver.securityAuditService();
    try {
      audit.publish(new LogoutPerformed(Instant.now(Clock.systemUTC()), subjectId.value(),
          reference, scope));
    } catch (RuntimeException failure) {
      // never block a logout because the audit sink failed
      logger().warn("LogoutPerformed for {} could not be audited: {}", reference,
          failure.getClass().getName());
    }
    for (LogoutListener listener : listeners) {
      try {
        listener.onLogout(subjectId, reference, scope);
      } catch (RuntimeException failure) {
        logger().warn("Logout listener {} failed: {}", listener.getClass().getName(),
            failure.getClass().getName());
      }
    }
  }

  private static Long userId(SubjectId subjectId) {
    try {
      return Long.valueOf(subjectId.value());
    } catch (NumberFormatException notAnId) {
      throw new IllegalArgumentException("Not a user id of this application: " + subjectId);
    }
  }
}
