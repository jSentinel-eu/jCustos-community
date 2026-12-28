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
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.Tag;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.ErrorParameter;
import com.vaadin.flow.router.InternalServerError;
import com.vaadin.flow.router.internal.DefaultErrorHandler;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.auth.AnonymousAllowed;
import com.vaadin.flow.server.startup.ApplicationRouteRegistry;

import java.io.Serial;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * The error view for an exception thrown while a view is created or entered - the counterpart
 * of {@link JCustosErrorHandler} on the navigation path (SL213, CWE-209).
 * <p>
 * An exception from a view's constructor, its {@code beforeEnter}, its {@code setParameter} or
 * a {@code BeforeEnterListener} never reaches the session's error handler: Vaadin's router
 * shows the error view registered for the nearest exception type instead, which is Vaadin's
 * {@link InternalServerError} for {@code java.lang.Exception}. That view writes the root cause
 * of the exception into the page - in production mode as well - and the stack trace outside
 * it, so a failing repository call put SQL, file paths or account data in front of the
 * visitor. This view shows a reference and nothing of the exception instead:
 * <ol>
 *   <li>It draws a reference with {@link JCustosErrorHandler#newReference()} and logs
 *       {@code "Unhandled navigation error, reference {}"} at ERROR with the exception; the
 *       stack trace, including the exception's own message, goes to the log only.</li>
 *   <li>The page shows the translation of {@value JCustosErrorHandler#MESSAGE_KEY} with the
 *       reference, or {@link JCustosErrorHandler#FALLBACK_MESSAGE}, the same text the session
 *       handler shows in its notification.</li>
 *   <li>The response status is {@code 500}.</li>
 * </ol>
 * <p>
 * <strong>Registration.</strong> {@link #install(ServiceInitEvent)}, called by
 * {@code VaadinJCustosStarter.serviceInit(...)} unless the application passes
 * {@code Options.withoutErrorView()}, registers this view for {@code java.lang.Exception} -
 * only when Vaadin's own {@code InternalServerError} is registered there. An error view of the
 * application for {@code Exception} stays in place. The view extends
 * {@code InternalServerError} - a {@code HasErrorParameter<Exception>} - and carries Vaadin's default-handler marker, so a servlet
 * container that scans the class path for {@code HasErrorParameter} implementations finds it
 * as the replacement of {@code InternalServerError} and an error view of the application
 * still takes precedence over it; in such a container {@code withoutErrorView()} does not
 * remove a view Vaadin's own scan registered - an application error view for
 * {@code Exception} does.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
@Tag(Tag.DIV)
@AnonymousAllowed
@DefaultErrorHandler
public class JCustosInternalErrorView extends InternalServerError implements HasLogger {

  /** Element id of the view, for tests and styling. */
  public static final String VIEW_ID = "jcustos-internal-error";

  /** Failure code of {@link #install}: the error routes of the service are not registered yet. */
  public static final String ERROR_ROUTES_ABSENT = "starter/error-view-routes-absent";

  /**
   * Failure code of {@link #install}: the application registered an error view of its own for
   * {@code java.lang.Exception}; it is kept.
   */
  public static final String OWN_ERROR_VIEW = "starter/error-view-own-view";

  /** Failure code of {@link #install}: the registration failed; Vaadin's view stays. */
  public static final String REGISTRATION_FAILED = "starter/error-view-registration-failed";

  @Serial
  private static final long serialVersionUID = 1L;

  /** Creates the view; the router creates it for each error navigation. */
  public JCustosInternalErrorView() {
    getElement().setAttribute("id", VIEW_ID);
  }

  /**
   * Registers this view for {@code java.lang.Exception} on the service of {@code event} when
   * Vaadin's {@link InternalServerError} is registered there, the error view every application
   * has unless it brings its own. Call it once per service, from the application's
   * {@code VaadinServiceInitListener}; {@code VaadinJCustosStarter.serviceInit(...)} does.
   *
   * @param event the service-init event; non-null
   * @return the error view registered for {@code Exception} afterwards - this view - or one of
   *     {@value #ERROR_ROUTES_ABSENT}, {@value #OWN_ERROR_VIEW}, {@value #REGISTRATION_FAILED}
   */
  public static Result<Class<? extends Component>, String> install(ServiceInitEvent event) {
    requireNonNull(event, "event must not be null");
    try {
      ApplicationRouteRegistry registry =
          ApplicationRouteRegistry.getInstance(event.getSource().getContext());
      Class<? extends Component> registered =
          registry.getConfiguration().getExceptionHandlerByClass(Exception.class);
      if (registered == null) {
        return Result.failure(ERROR_ROUTES_ABSENT);
      }
      if (JCustosInternalErrorView.class.isAssignableFrom(registered)) {
        return Result.success(registered);
      }
      if (!InternalServerError.class.equals(registered)) {
        return Result.failure(OWN_ERROR_VIEW);
      }
      // Vaadin replaces a default error view by a subclass of it and keeps the other targets
      registry.setErrorNavigationTargets(Set.of(JCustosInternalErrorView.class));
      Class<? extends Component> now =
          registry.getConfiguration().getExceptionHandlerByClass(Exception.class);
      return JCustosInternalErrorView.class.equals(now)
          ? Result.success(now)
          : Result.failure(REGISTRATION_FAILED);
    } catch (RuntimeException registrationFailure) {
      HasLogger.staticLogger().warn("{}: {}", REGISTRATION_FAILED,
          registrationFailure.getClass().getName());
      return Result.failure(REGISTRATION_FAILED);
    }
  }

  /**
   * Logs the exception under a fresh reference and shows the reference only. A
   * {@link NavigationCheckFailedException} of the authorisation listener (SC095) already
   * carries the reference its failure was logged under; that reference is shown instead of a
   * new one, and only a WARN line names it again.
   *
   * @return {@code 500}
   */
  @Override
  public int setErrorParameter(BeforeEnterEvent event, ErrorParameter<Exception> parameter) {
    Exception exception = parameter == null ? null : parameter.getException();
    if (exception instanceof NavigationCheckFailedException checkFailed) {
      // SC095: the authorisation listener logged the failure under this reference already
      logger().warn("Navigation check failed, reference {}", checkFailed.reference());
      getElement().removeAllChildren();
      getElement().setText(JCustosErrorHandler.referenceText(event.getUI(), checkFailed.reference()));
      return HttpStatus.INTERNAL_SERVER_ERROR.code();
    }
    String reference = JCustosErrorHandler.newReference();
    if (exception == null) {
      logger().error("Unhandled navigation error, reference {}", reference);
    } else {
      logger().error("Unhandled navigation error, reference {}", reference, exception);
    }
    getElement().removeAllChildren();
    getElement().setText(JCustosErrorHandler.referenceText(event.getUI(), reference));
    return HttpStatus.INTERNAL_SERVER_ERROR.code();
  }
}
