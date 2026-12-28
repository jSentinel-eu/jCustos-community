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
package eu.jsentinel.jcustos.authorization.impl;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.DeniedErrorNavigationException;
import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.internal.ReflectTools;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEvent;
import com.vaadin.flow.router.Location;
import com.vaadin.flow.router.NavigationHandler;
import com.vaadin.flow.router.NavigationState;
import com.vaadin.flow.router.RouteParameters;
import com.vaadin.flow.router.internal.ErrorTargetEntry;

import java.util.Optional;

/**
 * Maps core access decisions to Vaadin navigation operations.
 * <p>
 * <strong>Fail closed (JS-SEC-152, CWE-636, CWE-285):</strong> a decision that sends the
 * visitor to a route by name is applied only when that name resolves to a registered
 * server-side route. Vaadin treats {@code rerouteTo(String)} and {@code forwardTo(String)}
 * with an unknown route as "nothing to do" and goes on to render the navigation target, so
 * an unresolvable name is answered with {@link BeforeEnterEvent#rerouteToError} instead.
 * Since 00.84.00 a denial applied by this mapper therefore never leaves the event without
 * a target; {@link AuthorizationListener} enforces the same as a post-condition.
 * <p>
 * <strong>No denial to the denied view itself (JS-SEC-158, CWE-636, CWE-285):</strong> Vaadin
 * carries out a reroute or forward only when its target differs from the navigation in
 * progress. A target with the class and the route parameters of the navigation target is
 * skipped, and the navigation target is rendered - the view the decision denied. Such a
 * target therefore counts as no target: the mapper answers it with the error view, and
 * {@link #hasTarget(BeforeEvent)} does not count it. A reroute to a <em>different</em> route
 * is carried out and evaluated again on its own navigation, so a denial that points into the
 * same restricted layout ends in the error view one navigation later.
 * <p>
 * <strong>No error view to the denied error view itself (SB62, CWE-636, CWE-285):</strong> the
 * same holds for {@link BeforeEnterEvent#rerouteToError}, the answer to {@code Forbidden} and
 * the fail-closed fallback. On the error navigation to an application error view that is
 * denied - a restriction on the view or on a layout it is rendered in - the error view for the
 * denial is the navigation in progress. Vaadin would skip the reroute and render that view
 * inside the restricted layout. The mapper does not set such a reroute; it aborts the
 * navigation with {@link DeniedErrorNavigationException}, and Vaadin falls back to its own
 * error handling without the application's error view and layouts.
 * <p>
 * <strong>No internals in the error view (SC095, CWE-209, CWE-497):</strong> an error type of a
 * {@code RerouteToError} decision that cannot be instantiated - no accessible no-argument
 * constructor, or one that throws - is answered with the generic denial, the error view for
 * {@link SecurityException} with "Access denied". Until 00.87.00 the reflection failure was
 * chained as the cause of the reroute's exception, or escaped the listener, and Vaadin's
 * {@code InternalServerError} showed its class names and modifiers.
 */
public final class VaadinAccessDecisionMapper implements HasLogger {

  /** User-facing message of the fail-closed fallback - generic on purpose (R018). */
  static final String ACCESS_DENIED_MESSAGE = "Access denied";

  /** Creates a new mapper. */
  public VaadinAccessDecisionMapper() {
  }

  /**
   * Applies an access decision to a Vaadin before-enter event.
   * <p>
   * Every decision other than {@link AccessDecision.Granted} leaves the event with a
   * reroute or forward target. If the route a decision names is not registered, resolves to
   * the navigation target itself, or the reroute cannot be built, the event is rerouted to
   * the error view for {@link SecurityException}. If the error view a decision or that
   * fallback leads to is the navigation target itself (SB62), the navigation is aborted.
   *
   * @param decision the core decision
   * @param event    the Vaadin event
   * @throws DeniedErrorNavigationException if the error view for the denial is the
   *     navigation in progress - a denied error navigation
   */
  public void apply(AccessDecision decision, BeforeEnterEvent event) {
    switch (decision) {
      case AccessDecision.Granted() -> { /* nothing to do */ }
      case AccessDecision.Reroute(String route, boolean asForward) -> {
        // JS-SEC-152 (CWE-636, CWE-285): resolve the target first. rerouteTo(String) and
        // forwardTo(String) only record an "unknown" route when the name is not registered,
        // and the protected view is rendered.
        Optional<NavigationState> target = resolve(event, route);
        if (target.isEmpty()) {
          logger().warn("Access was denied, but the route '{}' the decision points to is not "
              + "registered - rerouting to the error view instead", route);
          failClosed(event);
        } else if (isNavigationTarget(event, target.get())) {
          // JS-SEC-158 (CWE-636, CWE-285): Vaadin skips a reroute or forward to the navigation
          // in progress and renders the view that was just denied.
          logSelfTarget(route);
          failClosed(event);
        } else if (asForward) {
          event.forwardTo(route);
        } else {
          event.rerouteTo(route);
        }
      }
      case AccessDecision.RerouteToError(Class<? extends Exception> errorType, String msg) -> {
        // SB62 (CWE-636, CWE-285): build the exception first, so the error view it leads to
        // can be compared with the navigation in progress before the reroute is set.
        if (msg != null) {
          Exception error;
          try {
            error = errorType.getDeclaredConstructor().newInstance();
          } catch (ReflectiveOperationException | RuntimeException notInstantiable) {
            // SC095 (CWE-209): never chain the reflection failure as the cause - Vaadin's
            // InternalServerError shows the end of the cause chain, class names and modifiers
            warnNotInstantiable(errorType, notInstantiable);
            failClosed(event);
            return;
          }
          abortIfErrorViewIsItself(event, error);
          event.rerouteToError(error, msg);
        } else {
          // probe with the instance BeforeEvent.rerouteToError(Class) creates as well
          Exception probe;
          try {
            probe = ReflectTools.createInstance(errorType);
          } catch (RuntimeException notInstantiable) {
            // SC095 (CWE-209): "Unable to create an instance of '<class>'" must not reach the page
            warnNotInstantiable(errorType, notInstantiable);
            failClosed(event);
            return;
          }
          abortIfErrorViewIsItself(event, probe);
          event.rerouteToError(errorType);
        }
      }
      case AccessDecision.RerouteWithParameter<?> reroute -> {
        try {
          event.rerouteTo(reroute.target(), reroute.parameter());
        } catch (RuntimeException unresolvable) {
          // JS-SEC-152: no route accepts the parameter - same answer as an unknown route.
          logger().warn("Access was denied, but the route '{}' does not accept the reroute "
              + "parameter - rerouting to the error view instead", reroute.target());
          failClosed(event);
        }
        failClosedIfRoutedToItself(event, reroute.target());
      }
      case AccessDecision.RerouteWithParameters<?> reroute -> {
        try {
          event.rerouteTo(reroute.target(), reroute.parameters());
        } catch (RuntimeException unresolvable) {
          // JS-SEC-152: see RerouteWithParameter.
          logger().warn("Access was denied, but the route '{}' does not accept the reroute "
              + "parameters - rerouting to the error view instead", reroute.target());
          failClosed(event);
        }
        failClosedIfRoutedToItself(event, reroute.target());
      }
    }
  }

  /**
   * JS-SEC-152 (CWE-636): tells whether {@code route} names a registered server-side route,
   * the same way {@link BeforeEvent#rerouteTo(String)} resolves it. A name the router cannot
   * even parse counts as unresolved.
   *
   * @param event the navigation event whose router is asked
   * @param route the route name of the decision; may be {@code null}
   * @return {@code true} when a reroute or forward to {@code route} would set a target
   */
  static boolean resolves(BeforeEvent event, String route) {
    return resolve(event, route).isPresent();
  }

  /**
   * Resolves {@code route} to the navigation state a reroute or forward to it would set,
   * the same way {@link BeforeEvent#rerouteTo(String)} does.
   *
   * @param event the navigation event whose router is asked
   * @param route the route name of the decision; may be {@code null}
   * @return the target state; empty when the name is {@code null}, unparsable or unknown
   */
  static Optional<NavigationState> resolve(BeforeEvent event, String route) {
    if (route == null) {
      return Optional.empty();
    }
    try {
      return event.getSource().resolveNavigationTarget(new Location(route));
    } catch (RuntimeException invalidLocation) {
      return Optional.empty();
    }
  }

  /**
   * JS-SEC-152 (CWE-636): tells whether {@code target} is registered as a route.
   * {@code BeforeEvent.forwardTo(Class)} accepts any class and fails only later, while
   * the forward is carried out.
   *
   * @param event  the navigation event whose router is asked
   * @param target the navigation target class; may be {@code null}
   * @return {@code true} when a route is registered for {@code target}
   */
  static boolean isRegistered(BeforeEvent event, Class<? extends Component> target) {
    if (target == null) {
      return false;
    }
    try {
      return event.getSource().getRegistry().getTemplate(target).isPresent();
    } catch (RuntimeException unreadable) {
      return false;
    }
  }

  /**
   * JS-SEC-152 (CWE-636): tells whether the event carries a target that makes Vaadin leave
   * the requested navigation target.
   * <p>
   * JS-SEC-158 (CWE-636, CWE-285): a reroute or forward target with the class and the route
   * parameters of the navigation target does not count. Vaadin's navigation skips it
   * ({@code AbstractNavigationStateRenderer.handleTriggeredBeforeEvent}) and renders the
   * navigation target, so for a denial it is as good as no target at all.
   *
   * @param event the navigation event
   * @return {@code true} when an external forward, or a reroute or forward target other than
   *     the navigation target itself, is set
   */
  static boolean hasTarget(BeforeEvent event) {
    return event.hasExternalForwardUrl()
        || (event.hasForwardTarget() && !isNavigationTarget(event,
            event.getForwardTargetType(), event.getForwardTargetRouteParameters()))
        || (event.hasRerouteTarget() && !isNavigationTarget(event,
            event.getRerouteTargetType(), event.getRerouteTargetRouteParameters()));
  }

  /**
   * JS-SEC-158 (CWE-636, CWE-285): tells whether a navigation state is the navigation target
   * of {@code event} itself.
   *
   * @param event the navigation event
   * @param state the state a reroute or forward would set
   * @return {@code true} when Vaadin would skip a reroute or forward to {@code state}
   */
  static boolean isNavigationTarget(BeforeEvent event, NavigationState state) {
    return isNavigationTarget(event, state.getNavigationTarget(), state.getRouteParameters());
  }

  /**
   * JS-SEC-158 (CWE-636, CWE-285): tells whether a target class with its route parameters is
   * the navigation target of {@code event} itself - the comparison Vaadin makes before it
   * carries out a reroute or forward. A missing parameter set counts as empty.
   *
   * @param event      the navigation event
   * @param target     the class of the reroute or forward target; may be {@code null}
   * @param parameters the route parameters of that target; may be {@code null}
   * @return {@code true} when the target is the navigation in progress
   */
  static boolean isNavigationTarget(BeforeEvent event, Class<? extends Component> target,
                                    RouteParameters parameters) {
    if (target == null || !target.equals(event.getNavigationTarget())) {
      return false;
    }
    RouteParameters own = event.getRouteParameters() == null
        ? RouteParameters.empty() : event.getRouteParameters();
    return (parameters == null ? RouteParameters.empty() : parameters).equals(own);
  }

  /**
   * JS-SEC-158: answers a reroute that a parameterised decision set to the navigation target
   * itself with the error view.
   */
  private void failClosedIfRoutedToItself(BeforeEvent event, String route) {
    if (event.hasRerouteTarget() && isNavigationTarget(event,
        event.getRerouteTargetType(), event.getRerouteTargetRouteParameters())) {
      logSelfTarget(route);
      failClosed(event);
    }
  }

  private void warnNotInstantiable(Class<? extends Exception> errorType, Exception failure) {
    logger().warn("The error type {} of an access denial cannot be instantiated ({}); using the "
        + "generic denial instead", errorType.getName(), failure.getClass().getName(), failure);
  }

  private void logSelfTarget(String route) {
    logger().warn("Access was denied, but the route '{}' the decision points to is the denied "
        + "view itself - rerouting to the error view instead", route);
  }

  /**
   * JS-SEC-152 (CWE-636): the fallback of every denial that could not be applied as
   * decided - reroute to the error view for {@link SecurityException} with a generic message.
   * A forward target set before is cleared (JS-SEC-158): Vaadin refuses an event that carries
   * a forward and a reroute target at the same time.
   * <p>
   * SB62 (CWE-636, CWE-285): the fallback is a reroute as well. When the error view for
   * {@link SecurityException} is the navigation in progress - the error navigation to an
   * application error view that was itself denied - Vaadin would skip the reroute and render
   * that view inside its layouts. The navigation is then aborted with
   * {@link DeniedErrorNavigationException} instead.
   *
   * @param event the navigation event
   * @throws DeniedErrorNavigationException if the error view is the navigation in progress
   */
  static void failClosed(BeforeEvent event) {
    failClosed(event, new SecurityException(ACCESS_DENIED_MESSAGE));
  }

  /**
   * SC095 (CWE-209): the fallback of {@link #failClosed(BeforeEvent)} with a given
   * {@link SecurityException} - the authorisation listener passes a
   * {@link eu.jsentinel.jcustos.authorization.NavigationCheckFailedException} that carries
   * only the reference of a logged check failure. Its message is the user-facing message of
   * the reroute; it must carry no cause and nothing internal, because Vaadin's
   * {@code InternalServerError} shows both.
   *
   * @param event the navigation event
   * @param error the exception the error view is chosen for; non-null, without a cause
   * @throws DeniedErrorNavigationException if the error view is the navigation in progress
   */
  static void failClosed(BeforeEvent event, SecurityException error) {
    if (event.hasForwardTarget()) {
      event.forwardTo((NavigationHandler) null, (NavigationState) null);
    }
    abortIfErrorViewIsItself(event, error);
    event.rerouteToError(error, error.getMessage());
  }

  /**
   * SB62 (CWE-636, CWE-285): aborts the navigation when the error view for {@code error} is
   * the navigation in progress; a reroute to it would be skipped by Vaadin.
   *
   * @param event the navigation event
   * @param error the exception whose error view the visitor would be sent to
   * @throws DeniedErrorNavigationException if the error view is the navigation in progress
   */
  private static void abortIfErrorViewIsItself(BeforeEvent event, Exception error) {
    if (wouldRerouteToItself(event, error)) {
      HasLogger.staticLogger().warn("Access to the error view {} was denied, and the error view "
          + "for the denial is that view itself - aborting the navigation",
          event.getNavigationTarget().getName());
      throw new DeniedErrorNavigationException();
    }
  }

  /**
   * SB62 (CWE-636, CWE-285): tells whether a reroute to the error view for {@code error}
   * would lead back to the navigation in progress. {@link BeforeEvent#rerouteToError} sets
   * the error view with empty route parameters; Vaadin skips that target when it equals the
   * navigation target (JS-SEC-158). On an error navigation
   * ({@link BeforeEnterEvent#isErrorEvent()}) the class alone decides: the error view is
   * rendered for the exception, never for route parameters.
   *
   * @param event the navigation event
   * @param error the exception whose error view a reroute would lead to
   * @return {@code true} when the error view for {@code error} is the navigation target of
   *     {@code event}; {@code false} when it is another view or none is registered
   */
  static boolean wouldRerouteToItself(BeforeEvent event, Exception error) {
    Optional<ErrorTargetEntry> target;
    try {
      target = event.getSource().getErrorNavigationTarget(error);
    } catch (RuntimeException unresolvable) {
      // rerouteToError resolves the target the same way and fails with the same exception
      return false;
    }
    if (target.isEmpty()) {
      return false;
    }
    Class<? extends Component> errorView = target.get().getNavigationTarget();
    boolean errorNavigation = event instanceof BeforeEnterEvent enter && enter.isErrorEvent();
    return (errorNavigation && errorView.equals(event.getNavigationTarget()))
        || isNavigationTarget(event, errorView, RouteParameters.empty());
  }
}
