package eu.jsentinel.jcustos.demo.skill.vaadin.views;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.SessionStoreProvider;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.notification.Notification;
import com.vaadin.flow.router.Route;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;

@PublicRoute
@Route(MyLoginView.NAV)
public class MyLoginView extends LoginView implements HasLogger {
  public static final String NAV = "login";

  /** Shown when the backend rejected the credentials. */
  public static final String MSG_NOT_ACCEPTED = "Credentials not accepted.";

  /**
   * Shown when the backend could not check the credentials - rate limit, outage, timeout
   * (SB30). Nothing was counted against the user.
   *
   * @since 00.84.30
   */
  public static final String MSG_TEMPORARILY_UNAVAILABLE =
      "Sign-in is temporarily unavailable, please try again in a moment.";

  /**
   * Shown when this frontend's own credential-check gate deferred the attempt; {@code %d} is
   * the number of seconds to wait. Nothing was counted against the user.
   *
   * @since 00.84.30
   */
  public static final String MSG_TOO_MANY_SIGN_INS =
      "Too many sign-ins right now, please try again in %d seconds.";

  /**
   * Audit reason of a login whose session could not be recorded in the session inventory
   * (SL106): an unrecorded session cannot be revoked, so the login is undone.
   *
   * @since 00.87.00
   */
  public static final String REASON_SESSION_NOT_RECORDED = "session-not-recorded";

  /** SL106: set by {@link #onSessionRotated} when the session could not be recorded. */
  private boolean sessionNotRecorded;

  /**
   * {@inheritDoc}
   *
   * <p>Returns {@code false} only when the backend rejected the credentials. A backend that
   * could not check them makes {@code checkCredentials} of the authentication service throw
   * {@code CredentialVerificationUnavailableException}; it is deliberately not caught here,
   * so that {@link LoginView} gives the attempt back instead of counting it (SB30).
   */
  @Override
  public boolean checkCredentials() {
    Credentials credentials = new Credentials(username(), password());
    AuthenticationService<Credentials, User> authn =
        JCustosServiceResolver.authenticationService();
    boolean ok = authn.checkCredentials(credentials);
    if (ok) {
      User user = authn.loadSubject(credentials);
      if (user != null) {
        SubjectStores.subjectStore().setCurrentSubject(user, User.class);
      }
    }
    return ok;
  }

  @Override
  public void reactOnFailedLogin() {
    Notification.show(MSG_NOT_ACCEPTED);
  }

  /** SB30: "could not check" is not "wrong" - the user is asked to try again. */
  @Override
  protected void reactOnVerificationUnavailable() {
    Notification.show(MSG_TEMPORARILY_UNAVAILABLE);
  }

  /** SB30: the frontend's own gate was busy - the user is told when to try again. */
  @Override
  protected void reactOnCredentialCheckDeferred(Duration retryAfter) {
    long seconds = Math.max(1L, (retryAfter.toMillis() + 999L) / 1000L);
    Notification.show(String.format(Locale.ROOT, MSG_TOO_MANY_SIGN_INS, seconds));
  }

  @Override
  public void navigateToApp() {
    if (sessionNotRecorded) {
      // SL106: onSessionRotated has ended the session - the login is refused
      try {
        reactOnFailedLogin();
      } catch (RuntimeException reactionFailure) {
        // the session of this UI has just been ended; a reaction that cannot render in it
        // must not turn the refusal into an error page
        logger().warn("reactOnFailedLogin failed after the login was undone: {}",
            reactionFailure.getClass().getName());
      }
      return;
    }
    UI.getCurrent().navigate(DashboardView.class);
  }

  /**
   * Records the session once the HTTP session id has rotated (SB72, JS-SEC-131, CWE-613).
   * The library keeps no session inventory of its own: without this record the
   * {@code /admin/sessions} grid stays empty, Revoke has nothing to act on, and the
   * per-request revocation check finds no record to refuse. Recording only after the
   * rotation keeps the id that lives on, not the retired pre-login id (JS-SEC-060,
   * CWE-384); recording inside {@link #checkCredentials()} would persist the retired id.
   * <p>
   * SL106 (CWE-390, CWE-613): a session that cannot be recorded cannot be revoked by an
   * administrator either, so it does not stay signed in. The session ends with
   * {@value #REASON_SESSION_NOT_RECORDED} and {@link #navigateToApp()} refuses the login.
   */
  @Override
  protected void onSessionRotated(String previousSessionId, String currentSessionId) {
    sessionNotRecorded = false;
    SubjectStores.subjectStore().currentSubject(User.class)
        .filter(user -> !recordSession(user, currentSessionId))
        .ifPresent(user -> {
          sessionNotRecorded = true;
          VaadinSessionRevocation.endCurrentSession(REASON_SESSION_NOT_RECORDED);
        });
  }

  /**
   * Saves an {@code ACTIVE} {@link SessionRecord} for {@code user} into the store the
   * bootstrap registered. The record is keyed by the reference of the session id, never by
   * the id itself: the id is the session cookie, and whoever reads the inventory must not be
   * able to take the session over (JS-SEC-117, CWE-522). A failure is logged - with the
   * exception class only, never an id (XR09-3, CWE-532) - and reported as {@code false}: since
   * SL106 (CWE-390) the login does not go on, because an unrecorded session cannot be revoked.
   *
   * @return {@code false} if the store refused the record
   */
  private boolean recordSession(User user, String sessionId) {
    if (sessionId == null || sessionId.isBlank()) {
      return true;
    }
    try {
      Instant now = Instant.now(Clock.systemUTC());
      SessionStoreProvider.sessionStore().save(new SessionRecord(
          SessionId.of(SessionRef.of(sessionId)),
          SubjectId.of(user.id().toString()),
          TenantId.DEFAULT,
          now, now,
          JCustosVersion.INITIAL,
          SessionStatus.ACTIVE));
      return true;
    } catch (RuntimeException failure) {
      logger().warn("Could not record the session: {}; the login is undone",
          failure.getClass().getName());
      return false;
    }
  }
}
