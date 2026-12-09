package eu.jsentinel.jcustos.demo.skill.vaadin.views;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.notification.Notification;
import com.vaadin.flow.router.Route;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;

import java.time.Duration;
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
    UI.getCurrent().navigate(DashboardView.class);
  }
}
