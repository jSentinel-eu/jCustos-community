/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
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
package eu.jsentinel.jcustos.dx.vaadin.routes;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.internal.ReflectTools;
import com.vaadin.flow.router.HasErrorParameter;

import java.lang.reflect.Modifier;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Static publication point for Vaadin route hints that the
 * V00.74 fluent bootstrap collects:
 *
 * <ul>
 *   <li>{@link #errorView()} — the error view for a denied navigation: a
 *       non-abstract {@link Component} implementing
 *       {@code HasErrorParameter<SecurityException>}. The authorisation
 *       listener answers a denial with a reroute to the error view for
 *       {@link SecurityException}; {@code VaadinJCustosStarter.serviceInit(...)}
 *       (part {@code ACCESS_DENIED_VIEW}) registers the published class as
 *       that error view (SL209, since 00.87.00). Until 00.87.00 the class was
 *       published but never read, and a denial showed Vaadin's
 *       {@code InternalServerError}.</li>
 *   <li>{@link #afterLoginRoute()} and {@link #passwordResetRoute()} — deprecated
 *       for removal since 00.87.00 (SL209, decision SL209-D1): nothing in jCustos
 *       reads them. The login view's {@code navigateToApp()} decides where a
 *       successful login leads, and the application links its own
 *       password-reset view. They stay readable for application code that
 *       reads them itself.</li>
 * </ul>
 *
 * <p>Written by {@code VaadinJCustosBootstrapImpl} once during
 * {@code install()}.
 *
 * <p><strong>Process-global, conflict-protected (ER43, CWE-1108).</strong>
 * The holder is one per JVM. Publishing a value equal to the one already
 * published is idempotent; publishing a different value while one is
 * published throws {@link IllegalStateException} and keeps the first.
 * Until 00.87.00 a second bootstrap replaced the previous values silently
 * (as {@link SessionManagementContext} did). Run one bootstrap per JVM, or
 * call {@link #reset()} between intentional re-inits.
 *
 * @since 00.74.00
 */
public final class VaadinRouteContext {

  private static final AtomicReference<Class<?>> ERROR_VIEW = new AtomicReference<>();
  private static final AtomicReference<String> AFTER_LOGIN = new AtomicReference<>();
  private static final AtomicReference<String> PASSWORD_RESET = new AtomicReference<>();

  private VaadinRouteContext() {
    throw new AssertionError("no instances");
  }

  /**
   * Publishes the configured error-view component class.
   *
   * @param errorViewClass non-null class; a non-abstract {@link Component} implementing
   *                       {@code HasErrorParameter<SecurityException>} (SL209, since 00.87.00)
   * @throws IllegalArgumentException if the class is no such error view (SL209)
   * @throws IllegalStateException if a different error view is already published (ER43)
   */
  public static void publishErrorView(Class<?> errorViewClass) {
    publish(ERROR_VIEW, requireSecurityErrorView(errorViewClass), "error view");
  }

  /**
   * SL209 (CWE-684): checks that {@code errorViewClass} can be the error view of a denied
   * navigation - a non-abstract {@link Component} implementing {@link HasErrorParameter} for
   * exactly {@link SecurityException}, the exception the authorisation listener reroutes a
   * denial with. A view for a supertype such as {@code Exception} would take over every
   * navigation error; a view for a subtype is never chosen for a denial.
   *
   * @param errorViewClass the class to check; non-null
   * @return {@code errorViewClass} as a component class
   * @throws IllegalArgumentException if the class is no such error view
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static Class<? extends Component> requireSecurityErrorView(Class<?> errorViewClass) {
    Objects.requireNonNull(errorViewClass, "errorViewClass");
    if (!Component.class.isAssignableFrom(errorViewClass)
        || !HasErrorParameter.class.isAssignableFrom(errorViewClass)
        || Modifier.isAbstract(errorViewClass.getModifiers())
        || !SecurityException.class.equals(
            ReflectTools.getGenericInterfaceType(errorViewClass, HasErrorParameter.class))) {
      throw new IllegalArgumentException("The error view " + errorViewClass.getName()
          + " must be a non-abstract Component implementing HasErrorParameter<SecurityException>: "
          + "a denied navigation is rerouted to the error view for SecurityException.");
    }
    return errorViewClass.asSubclass(Component.class);
  }

  /**
   * Publishes the after-login route name.
   *
   * @param route non-null, non-blank route name (without leading slash)
   * @throws IllegalStateException if a different after-login route is already published (ER43)
   * @deprecated since 00.87.00, for removal (SL209): nothing in jCustos reads the route; the
   *     login view's {@code navigateToApp()} decides where a successful login leads
   */
  @Deprecated(since = "00.87.00", forRemoval = true)
  public static void publishAfterLoginRoute(String route) {
    publish(AFTER_LOGIN, Objects.requireNonNull(route, "route"), "after-login route");
  }

  /**
   * Publishes the password-reset route name.
   *
   * @param route non-null, non-blank route name (without leading slash)
   * @throws IllegalStateException if a different password-reset route is already published
   *     (ER43)
   * @deprecated since 00.87.00, for removal (SL209): nothing in jCustos reads the route; the
   *     application links its password-reset view itself
   */
  @Deprecated(since = "00.87.00", forRemoval = true)
  public static void publishPasswordResetRoute(String route) {
    publish(PASSWORD_RESET, Objects.requireNonNull(route, "route"), "password-reset route");
  }

  /**
   * Checks, without changing anything, that the given values could be published: for each
   * non-null argument, nothing is published yet or an equal value is. A {@code null} argument
   * is not checked. The Vaadin bootstrap calls this before it changes any process-global state,
   * so a conflicting second bootstrap leaves the first one intact (ER43, CWE-1108).
   *
   * @param errorViewClass     the error view about to be published, or {@code null}
   * @param afterLoginRoute    the after-login route about to be published, or {@code null}
   * @param passwordResetRoute the password-reset route about to be published, or {@code null}
   * @throws IllegalStateException if a different value is already published
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static void requireCompatible(Class<?> errorViewClass, String afterLoginRoute,
                                       String passwordResetRoute) {
    requireCompatible(ERROR_VIEW, errorViewClass, "error view");
    requireCompatible(AFTER_LOGIN, afterLoginRoute, "after-login route");
    requireCompatible(PASSWORD_RESET, passwordResetRoute, "password-reset route");
  }

  private static <T> void publish(AtomicReference<T> holder, T value, String what) {
    T existing = holder.compareAndExchange(null, value);
    if (existing != null && !existing.equals(value)) {
      throw conflict(what);
    }
  }

  private static <T> void requireCompatible(AtomicReference<T> holder, T value, String what) {
    T existing = holder.get();
    if (value != null && existing != null && !existing.equals(value)) {
      throw conflict(what);
    }
  }

  private static IllegalStateException conflict(String what) {
    return new IllegalStateException(
        "VaadinRouteContext already holds a different " + what + ". This holder is "
            + "process-global (one per JVM); use one bootstrap per JVM, or call reset() "
            + "between intentional re-inits.");
  }

  /** @return the configured error-view class, if any */
  public static Optional<Class<?>> errorView() {
    return Optional.ofNullable(ERROR_VIEW.get());
  }

  /**
   * @return the configured after-login route, if any
   * @deprecated since 00.87.00, for removal (SL209): nothing in jCustos reads the route
   */
  @Deprecated(since = "00.87.00", forRemoval = true)
  public static Optional<String> afterLoginRoute() {
    return Optional.ofNullable(AFTER_LOGIN.get());
  }

  /**
   * @return the configured password-reset route, if any
   * @deprecated since 00.87.00, for removal (SL209): nothing in jCustos reads the route
   */
  @Deprecated(since = "00.87.00", forRemoval = true)
  public static Optional<String> passwordResetRoute() {
    return Optional.ofNullable(PASSWORD_RESET.get());
  }

  /** Test helper: clears all published values. */
  public static void reset() {
    ERROR_VIEW.set(null);
    AFTER_LOGIN.set(null);
    PASSWORD_RESET.set(null);
  }
}
