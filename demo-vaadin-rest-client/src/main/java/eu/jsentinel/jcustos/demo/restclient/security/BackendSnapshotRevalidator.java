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
package eu.jsentinel.jcustos.demo.restclient.security;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendClientProvider;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendException;
import eu.jsentinel.jcustos.demo.restclient.backend.RemoteUser;
import eu.jsentinel.jcustos.demo.restclient.views.MyLoginView;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.notification.Notification;
import com.vaadin.flow.component.notification.NotificationVariant;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEnterListener;
import com.vaadin.flow.router.ListenerPriority;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.SessionDestroyEvent;
import com.vaadin.flow.server.UIInitEvent;
import com.vaadin.flow.server.UIInitListener;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinServiceInitListener;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.shared.Registration;

import java.io.Serial;
import java.io.Serializable;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Objects;
import java.util.Optional;

/**
 * Keeps the cached {@link RemoteUser} of a session in step with the backend (SB76, CWE-613,
 * CWE-672, CWE-863).
 * <p>
 * The roles and permissions the Vaadin tier decides with arrive with the login. Until 00.85.00
 * nothing asked the backend again: a user demoted, deleted or signed out at the backend kept
 * every view the Vaadin tier guards locally until the session ended - up to its absolute
 * lifetime of twelve hours. This listener closes that window down to {@link #interval()}:
 * <ul>
 *   <li><strong>Before a navigation</strong> to a route that is not {@link PublicRoute}, it
 *       calls {@code GET /api/me} with the session's token - at most once per interval and
 *       session; the instant of the last confirmation is kept with the session
 *       ({@link ClientJCustosContext#validatedAt()}). It runs ahead of the framework's
 *       {@code AuthorizationListener}, so the decision already rests on the fresh answer:
 *       <ul>
 *         <li>{@code 401}: the session ends ({@link BackendSessionGuard}) and the navigation
 *             goes to the login view.</li>
 *         <li>Other roles or permissions: the cached user is replaced and the authorisation
 *             check that follows judges the navigation against it.</li>
 *         <li>The backend cannot be reached, or answers anything else: the navigation is
 *             refused and goes to the login view. The cached user is not used for it; the
 *             session stays, and the next navigation asks the backend again.</li>
 *       </ul></li>
 *   <li><strong>Before an action inside an open view</strong> that the Vaadin tier decides
 *       itself - a click, a filter change - the view calls {@link #confirmCurrent()}. A click
 *       does not navigate, so the listener above never sees it; without that call a user the
 *       backend has revoked could keep pulling fresh data (the audit ring buffer) or keep
 *       having local decisions made with the stale rights for as long as the view stays
 *       open. The step shares the throttle and the outcomes of the navigation check.
 *       Actions that call the backend need no such step: the backend checks every call
 *       itself, and a {@code 401} from there ends the session as well.</li>
 *   <li><strong>When a session ends</strong>, a token still bound to it is signed out at the
 *       backend, so it does not outlive the session. A failure is only logged.</li>
 * </ul>
 * Registered as a {@link VaadinServiceInitListener} through {@code META-INF/services}, so it
 * is attached to every UI of every service instance.
 * <p>
 * The interval is read from the system property {@value #INTERVAL_PROPERTY} or the
 * environment variable {@value #INTERVAL_ENV} as an ISO-8601 duration ({@code PT30S});
 * the default is {@link #DEFAULT_INTERVAL}. {@code PT0S} asks the backend on every
 * navigation and every in-view action.
 *
 * @since 00.85.00
 */
@ExperimentalJCustosApi
@ListenerPriority(Integer.MAX_VALUE)
public final class BackendSnapshotRevalidator
    implements VaadinServiceInitListener, UIInitListener, BeforeEnterListener, HasLogger, Serializable {

  /** System property of the revalidation interval (ISO-8601 duration). */
  public static final String INTERVAL_PROPERTY = "demo.backend.revalidate-interval";

  /** Environment variable of the revalidation interval (ISO-8601 duration). */
  public static final String INTERVAL_ENV = "DEMO_BACKEND_REVALIDATE_INTERVAL";

  /** How long a confirmed snapshot is trusted without asking the backend again. */
  public static final Duration DEFAULT_INTERVAL = Duration.ofSeconds(30);

  /** Text of the notification shown when the backend cannot confirm the session's user. */
  public static final String UNAVAILABLE_MESSAGE =
      "The backend cannot confirm your access right now - please try again shortly.";

  @Serial
  private static final long serialVersionUID = 1L;

  /**
   * Why the backend did not confirm the session's cached user.
   *
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public enum Unconfirmed {
    /**
     * The backend rejected the token ({@code 401}), the token now names another subject, or
     * a user is bound without a token. The session must end.
     */
    Revoked,
    /**
     * The backend could not be reached or answered something else. Nothing may be decided
     * with the cached user; the session stays and the next check asks again.
     */
    Unavailable,
    /** No user is bound to the session: there is nothing to confirm and nothing to grant. */
    Anonymous
  }

  private final Duration interval;

  /** Reads the interval from {@value #INTERVAL_PROPERTY} / {@value #INTERVAL_ENV}. */
  public BackendSnapshotRevalidator() {
    this(intervalFromEnvironment());
  }

  /**
   * @param interval how long a confirmed snapshot is trusted; zero asks on every navigation
   */
  public BackendSnapshotRevalidator(Duration interval) {
    Objects.requireNonNull(interval, "interval");
    if (interval.isNegative()) {
      throw new IllegalArgumentException("interval must not be negative");
    }
    this.interval = interval;
  }

  /** @return how long a confirmed snapshot is trusted without asking the backend again */
  public Duration interval() {
    return interval;
  }

  @Override
  public void serviceInit(ServiceInitEvent event) {
    // the in-view step (confirmCurrent) finds the configured instance through the service
    event.getSource().getContext().setAttribute(BackendSnapshotRevalidator.class, this);
    event.getSource().addUIInitListener(this);
    event.getSource().addSessionDestroyListener(this::logOutRemainingToken);
  }

  @Override
  public void uiInit(UIInitEvent event) {
    UI ui = event.getUI();
    Registration registration = ui.addBeforeEnterListener(this);
    ui.addDetachListener(detach -> registration.remove());
  }

  @Override
  public void beforeEnter(BeforeEnterEvent event) {
    if (event.getNavigationTarget().isAnnotationPresent(PublicRoute.class)) {
      return;
    }
    confirm(Instant.now()).peekFailure(unconfirmed -> {
      switch (unconfirmed) {
        case Revoked -> BackendSessionGuard.onUnauthenticated(event);
        case Unavailable -> {
          // fail closed: without the backend's answer the cached user decides nothing
          event.forwardTo(MyLoginView.class);
          notifyUnavailable();
        }
        // Anonymous - nobody is bound: the authorisation check that follows has nothing
        // to grant
        default -> { }
      }
    });
  }

  /**
   * SB76: confirms the cached user of the current session before an action inside an open
   * view that the Vaadin tier decides itself - re-reading the audit ring buffer, evaluating
   * a policy or a permission guard with the cached rights. Uses the throttle and the
   * outcomes of the navigation check, with the configured interval of the current service.
   * On a failure it has already acted for a click handler:
   * <ul>
   *   <li>{@link Unconfirmed#Revoked}: the session ends and the browser goes to the login
   *       view ({@link BackendSessionGuard#onUnauthenticated()}).</li>
   *   <li>{@link Unconfirmed#Unavailable}: a notification tells the user; the session stays
   *       and the next action asks the backend again.</li>
   *   <li>{@link Unconfirmed#Anonymous}: the browser goes to the login view.</li>
   * </ul>
   * The caller runs its action only on a success, and decides it with the user returned -
   * the backend's current answer, which may hold fewer rights than the view was opened with.
   * The caller holds the session lock, as every click handler does.
   *
   * @return the confirmed user, or why it could not be confirmed
   * @since 00.85.00
   */
  public static Result<RemoteUser, Unconfirmed> confirmCurrent() {
    return current().confirm(Instant.now()).peekFailure(unconfirmed -> {
      switch (unconfirmed) {
        case Revoked -> BackendSessionGuard.onUnauthenticated();
        case Unavailable -> notifyUnavailable();
        // Anonymous - nobody is bound any more: the view has nothing to decide for
        default -> {
          UI ui = UI.getCurrent();
          if (ui != null) {
            ui.navigate(MyLoginView.class);
          }
        }
      }
    });
  }

  /**
   * Confirms the cached user of the current session against the backend, at most once per
   * {@link #interval()}. Has no effect on the session besides refreshing the cached user and
   * the confirmation instant; the caller acts on a failure.
   *
   * @param now the instant of the check
   * @return the confirmed - possibly replaced - user, or why it could not be confirmed
   */
  Result<RemoteUser, Unconfirmed> confirm(Instant now) {
    Optional<String> token = ClientJCustosContext.token();
    Optional<RemoteUser> cached = ClientJCustosContext.user();
    if (cached.isEmpty()) {
      return Result.failure(Unconfirmed.Anonymous);
    }
    if (token.isEmpty()) {
      // a user without a token cannot be confirmed - never decide with it
      return Result.failure(Unconfirmed.Revoked);
    }
    if (stillFresh(now)) {
      return Result.success(cached.get());
    }
    RemoteUser current;
    try {
      current = BackendClientProvider.client().currentUser(token.get());
    } catch (BackendException failure) {
      if (failure.kind() == BackendException.Kind.Unauthenticated) {
        return Result.failure(Unconfirmed.Revoked);
      }
      return unavailable(failure.kind().name());
    } catch (RuntimeException failure) {
      return unavailable(failure.getClass().getName());
    }
    if (!current.subjectId().equals(cached.get().subjectId())) {
      // the token speaks for somebody else now - this session is not that user's
      return Result.failure(Unconfirmed.Revoked);
    }
    if (current.equals(cached.get())) {
      ClientJCustosContext.markValidated(now);
    } else {
      ClientJCustosContext.setActiveLogin(token.get(), current);
    }
    return Result.success(current);
  }

  private boolean stillFresh(Instant now) {
    return ClientJCustosContext.validatedAt()
        .map(at -> now.isBefore(at.plus(interval)))
        .orElse(false);
  }

  private Result<RemoteUser, Unconfirmed> unavailable(String cause) {
    logger().warn("The backend could not confirm the session's user ({}); the cached user "
        + "decides nothing", cause);
    return Result.failure(Unconfirmed.Unavailable);
  }

  private static void notifyUnavailable() {
    Notification notification = Notification.show(UNAVAILABLE_MESSAGE,
        5000, Notification.Position.TOP_CENTER);
    notification.addThemeVariants(NotificationVariant.LUMO_ERROR);
  }

  /** The instance the current service registered, or one configured from the environment. */
  private static BackendSnapshotRevalidator current() {
    VaadinService service = VaadinService.getCurrent();
    BackendSnapshotRevalidator registered = service == null
        ? null
        : service.getContext().getAttribute(BackendSnapshotRevalidator.class);
    return registered != null ? registered : new BackendSnapshotRevalidator();
  }

  /** The session ends: a token the backend still accepts must not outlive it. */
  private void logOutRemainingToken(SessionDestroyEvent event) {
    VaadinSession session = event.getSession();
    Optional<String> token = ClientJCustosContext.token(session);
    if (token.isEmpty()) {
      return;
    }
    try {
      BackendClientProvider.client().logout(token.get());
    } catch (BackendException failure) {
      // Unauthenticated is the usual answer after a sign-out through the UI
      logger().debug("Backend logout of an ending session answered {}", failure.kind());
    } catch (RuntimeException failure) {
      logger().warn("Backend logout of an ending session failed: {}",
          failure.getClass().getName());
    }
  }

  private static Duration intervalFromEnvironment() {
    String raw = System.getProperty(INTERVAL_PROPERTY);
    if (raw == null || raw.isBlank()) {
      raw = System.getenv(INTERVAL_ENV);
    }
    if (raw == null || raw.isBlank()) {
      return DEFAULT_INTERVAL;
    }
    try {
      return Duration.parse(raw.trim());
    } catch (DateTimeParseException invalid) {
      throw new IllegalArgumentException("Invalid duration '" + raw + "' for "
          + INTERVAL_PROPERTY + ". Expected ISO-8601 (e.g. PT30S).", invalid);
    }
  }
}
