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
package eu.jsentinel.jcustos.starter.errors;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.NavigationCheckFailedException;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.dx.vaadin.routes.VaadinRouteContext;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.Tag;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.ErrorParameter;
import com.vaadin.flow.router.HasErrorParameter;
import com.vaadin.flow.router.internal.DefaultErrorHandler;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.auth.AnonymousAllowed;
import com.vaadin.flow.server.startup.ApplicationRouteRegistry;

import java.io.Serial;
import java.util.Optional;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * The error view of a denied navigation (SL209, CWE-684, CWE-209, CWE-778).
 * <p>
 * The authorisation listener answers a navigation it denies with a reroute to the error view
 * for {@link SecurityException}. jCustos registered none, so Vaadin chose the error view for
 * {@code java.lang.Exception}: its {@code InternalServerError}, or the starter's
 * {@link JCustosInternalErrorView} - both answer 500 and log at ERROR. A signed-in visitor
 * could fill the error log and the 500 statistics at will by opening a route he may not see,
 * and real server errors went unnoticed in the noise. This view answers a denial instead:
 * <ol>
 *   <li>The response status is {@code 403}.</li>
 *   <li>The page shows the translation of {@value #MESSAGE_KEY}, or {@value #FALLBACK_MESSAGE},
 *       and nothing of the exception.</li>
 *   <li>It logs one WARN line without the exception and without the requested location; the
 *       authorisation listener has audited the denial with its subject and route already.</li>
 * </ol>
 * <p>
 * <strong>Registration.</strong> {@link #install(ServiceInitEvent, boolean)}, called by
 * {@code VaadinJCustosStarter.serviceInit(...)} (part {@code ACCESS_DENIED_VIEW}), registers
 * the error view of {@code VaadinSecurity.bootstrap().errorView(...)} for
 * {@code SecurityException}, or this view when none is configured. An error view of the
 * application for {@code SecurityException} stays in place. The view carries Vaadin's
 * default-handler marker, so in a servlet container that scans the class path for
 * {@code HasErrorParameter} implementations an error view of the application for
 * {@code SecurityException} still takes precedence over it. It carries no restriction and is
 * rendered in no layout, so the restriction check of the error navigation (SB62) passes it.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
@Tag(Tag.DIV)
@AnonymousAllowed
@DefaultErrorHandler
public class JCustosAccessDeniedView extends Component
    implements HasErrorParameter<SecurityException>, HasLogger {

  /** Element id of the view, for tests and styling. */
  public static final String VIEW_ID = "jcustos-access-denied";

  /** Translation key of the page text. */
  public static final String MESSAGE_KEY = "jcustos.error.access-denied";

  /** Page text when {@value #MESSAGE_KEY} has no translation. */
  public static final String FALLBACK_MESSAGE = "You do not have access to this page.";

  /** Failure code of {@link #install}: the error routes of the service are not registered yet. */
  public static final String ERROR_ROUTES_ABSENT = "starter/access-denied-view-routes-absent";

  /**
   * Failure code of {@link #install}: the application registered an error view of its own for
   * {@code SecurityException}; it is kept.
   */
  public static final String OWN_ERROR_VIEW = "starter/access-denied-view-own-view";

  /**
   * Failure code of {@link #install}: the application registered an error view of its own for
   * {@code SecurityException} that differs from the one of {@code .errorView(...)}; the
   * application's view is kept.
   */
  public static final String ERROR_VIEW_CONFLICT = "vaadin/error-view-conflict";

  /** Failure code of {@link #install}: neither a configured view nor the default is wanted. */
  public static final String NOT_WANTED = "starter/access-denied-view-not-wanted";

  /** Failure code of {@link #install}: the registration failed. */
  public static final String REGISTRATION_FAILED = "starter/access-denied-view-registration-failed";

  @Serial
  private static final long serialVersionUID = 1L;

  /** Creates the view; the router creates it for each denied navigation. */
  public JCustosAccessDeniedView() {
    getElement().setAttribute("id", VIEW_ID);
  }

  /**
   * Registers the error view for {@link SecurityException} on the service of {@code event}:
   * the class published by {@code VaadinSecurity.bootstrap().errorView(...)}
   * ({@link VaadinRouteContext#errorView()}), otherwise - when {@code withDefault} is set -
   * this view. Call it once per service, after the bootstrap's {@code install()}, from the
   * application's {@code VaadinServiceInitListener}; {@code VaadinJCustosStarter.serviceInit(...)}
   * does.
   *
   * @param event       the service-init event; non-null
   * @param withDefault whether this view is registered when no error view is configured
   * @return the error view registered for {@code SecurityException} afterwards, or one of
   *     {@value #ERROR_ROUTES_ABSENT}, {@value #OWN_ERROR_VIEW}, {@value #ERROR_VIEW_CONFLICT},
   *     {@value #NOT_WANTED}, {@value #REGISTRATION_FAILED}
   */
  public static Result<Class<? extends Component>, String> install(ServiceInitEvent event,
                                                                   boolean withDefault) {
    requireNonNull(event, "event must not be null");
    try {
      Optional<Class<? extends Component>> configured = VaadinRouteContext.errorView()
          .map(VaadinRouteContext::requireSecurityErrorView);
      if (configured.isEmpty() && !withDefault) {
        return Result.failure(NOT_WANTED);
      }
      Class<? extends Component> wanted = configured.orElse(JCustosAccessDeniedView.class);
      ApplicationRouteRegistry registry =
          ApplicationRouteRegistry.getInstance(event.getSource().getContext());
      if (registry.getConfiguration().getExceptionHandlerByClass(Exception.class) == null) {
        return Result.failure(ERROR_ROUTES_ABSENT);
      }
      Class<? extends Component> registered =
          registry.getConfiguration().getExceptionHandlerByClass(SecurityException.class);
      if (wanted.equals(registered)) {
        return Result.success(registered);
      }
      if (registered != null && !registered.isAnnotationPresent(DefaultErrorHandler.class)) {
        if (configured.isPresent()) {
          HasLogger.staticLogger().warn("{}: the application registered {} for "
                  + "SecurityException; the error view {} of .errorView(...) is not used",
              ERROR_VIEW_CONFLICT, registered.getName(), wanted.getName());
          return Result.failure(ERROR_VIEW_CONFLICT);
        }
        return Result.failure(OWN_ERROR_VIEW);
      }
      // Vaadin replaces a default error view for the same exception and keeps the other targets
      registry.setErrorNavigationTargets(Set.of(wanted));
      Class<? extends Component> now =
          registry.getConfiguration().getExceptionHandlerByClass(SecurityException.class);
      return wanted.equals(now) ? Result.success(now) : Result.failure(REGISTRATION_FAILED);
    } catch (RuntimeException registrationFailure) {
      HasLogger.staticLogger().warn("{}: {}", REGISTRATION_FAILED,
          registrationFailure.getClass().getName());
      return Result.failure(REGISTRATION_FAILED);
    }
  }

  /**
   * Shows the access-denied text and nothing of the exception. A denial because the access
   * check itself failed - a {@link NavigationCheckFailedException} of the authorisation
   * listener (SC095) - shows the reference text of {@link JCustosErrorHandler} with the
   * reference the listener logged the failure under, so a support request can be matched with
   * the log line; the exception's message and cause are never shown.
   *
   * @return {@code 403}
   */
  @Override
  public int setErrorParameter(BeforeEnterEvent event,
                               ErrorParameter<SecurityException> parameter) {
    logger().warn("Navigation denied, answered with {}", HttpStatus.FORBIDDEN.code());
    getElement().removeAllChildren();
    SecurityException exception = parameter == null ? null : parameter.getException();
    getElement().setText(exception instanceof NavigationCheckFailedException checkFailed
        ? JCustosErrorHandler.referenceText(event.getUI(), checkFailed.reference())
        : text(event.getUI()));
    return HttpStatus.FORBIDDEN.code();
  }

  private static String text(UI ui) {
    try {
      String translated = ui == null ? null : ui.getTranslation(MESSAGE_KEY);
      // a miss comes back as the key ("!{key}!", "!en: key", "key")
      if (translated != null && !translated.isBlank() && !translated.contains(MESSAGE_KEY)) {
        return translated;
      }
    } catch (RuntimeException translationFailure) {
      HasLogger.staticLogger().debug("The translation of {} failed ({}); the English text is shown",
          MESSAGE_KEY, translationFailure.getClass().getName());
    }
    return FALLBACK_MESSAGE;
  }
}
