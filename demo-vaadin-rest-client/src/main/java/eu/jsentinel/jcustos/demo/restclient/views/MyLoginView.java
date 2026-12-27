/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.demo.restclient.views;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendClientProvider;
import eu.jsentinel.jcustos.demo.restclient.backend.Credentials;
import eu.jsentinel.jcustos.demo.restclient.backend.RemoteUser;
import eu.jsentinel.jcustos.demo.restclient.security.RestBackedAuthenticationService;
import eu.jsentinel.jcustos.net.vaadin.VaadinClientAddress;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.notification.Notification;
import com.vaadin.flow.component.notification.NotificationVariant;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEnterObserver;
import com.vaadin.flow.router.Route;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;

import java.time.Duration;
import java.util.Locale;

@PublicRoute
@Route(MyLoginView.NAV)
public class MyLoginView extends LoginView implements HasLogger, BeforeEnterObserver {

  public static final String NAV = "login";

  /**
   * Shown when the backend gave no verdict about the credentials (SB75). Nothing was counted
   * against the user.
   *
   * @since 00.85.00
   */
  public static final String MSG_TEMPORARILY_UNAVAILABLE =
      "Sign-in is temporarily unavailable, please try again in a moment.";

  /**
   * Shown when this tier's own credential-check gate deferred the attempt; {@code %d} is the
   * number of seconds to wait. Nothing was counted against the user.
   *
   * @since 00.85.00
   */
  public static final String MSG_TOO_MANY_SIGN_INS =
      "Too many sign-ins right now, please try again in %d seconds.";

  /**
   * Shown when the backend rejected the credentials and the account is not (yet) locked.
   *
   * @since 00.85.00
   */
  public static final String MSG_NOT_ACCEPTED = "Credentials not accepted.";

  private final AuthenticationService<Credentials, RemoteUser> authenticationService =
      JCustosServiceResolver.authenticationService();

  @Override
  public void beforeEnter(BeforeEnterEvent event) {
    // If the backend has not yet been initialised, redirect to /setup.
    try {
      if (BackendClientProvider.client().bootstrapStatus().bootstrapRequired()) {
        event.forwardTo(SetupView.class);
      }
    } catch (RuntimeException ex) {
      // Backend unreachable — let the user try to log in; the form will
      // surface the transport error on submit.
    }
  }

  /**
   * {@inheritDoc}
   *
   * <p>Returns {@code false} only when the backend rejected the credentials. A backend that
   * could not check them makes {@link RestBackedAuthenticationService#checkCredentials} throw
   * {@code CredentialVerificationUnavailableException}; it is deliberately not caught here,
   * so that {@link LoginView} gives the attempt back instead of counting it (SB75).
   */
  @Override
  public boolean checkCredentials() {
    Credentials credentials = new Credentials(username(), password());
    boolean ok = authenticationService.checkCredentials(credentials);
    if (!ok) return false;
    // RestBackedAuthenticationService already cached the RemoteUser via
    // ClientJCustosContext / SubjectStore, so no extra step here.
    return true;
  }

  @Override
  public void reactOnFailedLogin() {
    // SL089 (CWE-117, CWE-532): the event type only - the user name is unfiltered client
    // input; the library's audit events record it filtered
    logger().info("Login failed");
    LoginAttemptDecision decision = currentLockoutDecision(username());
    if (decision instanceof LoginAttemptDecision.LockedOut lockout) {
      showLockoutBanner(lockout);
      return;
    }
    Notification.show(MSG_NOT_ACCEPTED);
  }

  /** SB75: "could not check" is not "wrong" - the user is asked to try again. */
  @Override
  protected void reactOnVerificationUnavailable() {
    logger().info("Login could not be checked by the backend"); // SL089: no user name
    Notification.show(MSG_TEMPORARILY_UNAVAILABLE);
  }

  /** SB75: this tier's own gate was busy - the user is told when to try again. */
  @Override
  protected void reactOnCredentialCheckDeferred(Duration retryAfter) {
    long seconds = Math.max(1L, (retryAfter.toMillis() + 999L) / 1000L);
    Notification.show(String.format(Locale.ROOT, MSG_TOO_MANY_SIGN_INS, seconds));
  }

  @Override
  public void navigateToApp() {
    UI.getCurrent().navigate(MainView.class);
  }

  /**
   * Queries the locally configured {@link LoginAttemptPolicy} for the
   * username. The library {@link LoginView} consults the same policy
   * <em>before</em> the backend is called and records the failure before
   * {@link #reactOnFailedLogin()} runs (JS-SEC-124), so a lockout found
   * here is the local-side throttle (defeats brute-force loops at the
   * Vaadin layer regardless of what the backend does).
   */
  private static LoginAttemptDecision currentLockoutDecision(String username) {
    if (username == null || username.isBlank()) {
      return LoginAttemptDecision.allowed();
    }
    try {
      LoginAttemptPolicy policy = JCustosServiceResolver.loginAttemptPolicy();
      // JS-SEC-123: peek, not beforeAttempt - since 00.84.00 beforeAttempt reserves
      // the attempt it allows, and a mere look must not hold a slot.
      return policy.peek(
          LoginAttemptContext.now(username, currentClientAddress(), null));
    } catch (RuntimeException ignored) {
      return LoginAttemptDecision.allowed();
    }
  }

  /** JS-SEC-061: resolved through the registered ClientAddressResolver, never getRemoteAddr() directly. */
  private static String currentClientAddress() {
    return VaadinClientAddress.current().orElse(null);
  }

  /**
   * JS-SEC-124: the library {@link LoginView} asks the {@link LoginAttemptPolicy} before
   * it checks the credentials and calls this method when the attempt is refused - the
   * decision arrives here, there is nothing to look up.
   */
  @Override
  protected void reactOnLockedOut(LoginAttemptDecision.LockedOut lockout) {
    logger().info("Login throttled"); // SL089: no user name
    showLockoutBanner(lockout);
  }

  private static void showLockoutBanner(LoginAttemptDecision.LockedOut lockout) {
    long seconds = Math.max(1L, lockout.remaining().toSeconds());
    String message = "Account locked — " + lockout.failedAttempts()
        + " failed attempts. Try again in " + formatDuration(seconds) + ".";
    Notification notification = Notification.show(
        message, 6000, Notification.Position.TOP_CENTER);
    notification.addThemeVariants(NotificationVariant.LUMO_ERROR);
  }

  private static String formatDuration(long seconds) {
    if (seconds < 60) {
      return seconds + " s";
    }
    long minutes = seconds / 60;
    long rest = seconds % 60;
    if (minutes < 60) {
      return rest == 0 ? minutes + " min" : minutes + " min " + rest + " s";
    }
    long hours = minutes / 60;
    long restMin = minutes % 60;
    return restMin == 0 ? hours + " h" : hours + " h " + restMin + " min";
  }
}
