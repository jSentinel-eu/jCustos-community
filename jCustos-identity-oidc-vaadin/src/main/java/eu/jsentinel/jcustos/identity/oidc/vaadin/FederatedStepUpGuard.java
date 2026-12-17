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
package eu.jsentinel.jcustos.identity.oidc.vaadin;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import com.vaadin.flow.component.ComponentUtil;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEnterListener;
import com.vaadin.flow.router.BeforeEvent;
import com.vaadin.flow.router.BeforeLeaveEvent;
import com.vaadin.flow.router.BeforeLeaveListener;
import com.vaadin.flow.router.ListenerPriority;
import com.vaadin.flow.server.VaadinContext;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.shared.Registration;
import eu.jsentinel.jcustos.audit.StepUpChallenged;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.AuthorizationEvaluator;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.impl.RouteRestrictionResolver;
import eu.jsentinel.jcustos.authorization.impl.VaadinAccessContextFactory;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import eu.jsentinel.jcustos.identity.oidc.FederatedStepUpRequest;
import eu.jsentinel.jcustos.identity.oidc.OidcAuthenticated;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow.StartRequestParams;
import eu.jsentinel.jcustos.oauth2.vaadin.FederatedStepUp;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.Serial;
import java.io.Serializable;
import java.lang.annotation.Annotation;
import java.net.URI;
import java.time.Clock;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;

/**
 * Step-up at the identity provider for {@link OidcAuthenticated} routes in Vaadin (TOTP/bridge
 * concept B.1, item 4, since 00.86.00). Without the guard, a federated session that does not meet
 * {@code @OidcAuthenticated(acrValues = ..., minimumLevel = ..., maxAge = ...)} is sent to the
 * step-up route by the {@code AuthorizationListener}, where nothing can raise a login that happened
 * at the identity provider. With it, the browser is sent back to the identity provider with the
 * {@code acr_values}, {@code max_age} and {@code prompt} the annotation asks for
 * ({@link FederatedStepUpRequest}), and the callback ({@code AbstractOAuth2CallbackView}) returns
 * the user to the route they were going to - provided the provider answered for the same
 * {@code iss}/{@code sub}; any other subject ends the session (see {@link FederatedStepUp}).
 *
 * <ol>
 *   <li><strong>Navigation within the application.</strong> Before a view is left, the guard
 *       evaluates the restrictions of the target and its layouts with the context the
 *       {@code AuthorizationListener} will use. When the first restriction that does not grant is
 *       an {@code @OidcAuthenticated} that asks for a step-up, and every restriction before it
 *       grants, the navigation is postponed - the user stays on the current view - the step-up is
 *       audited ({@code StepUpChallenged}) and the browser is sent to the identity provider.</li>
 *   <li><strong>A first navigation</strong> (a link from outside, a reload) has no view to stay
 *       on. The guard sends the browser to the identity provider, and the
 *       {@code AuthorizationListener} refuses the navigation as before - it reroutes to the step-up
 *       route and audits {@code StepUpChallenged} once - while the browser leaves.</li>
 * </ol>
 *
 * <p><strong>Audit pairs (RF16).</strong> The guard hands the route and method of the challenge to
 * {@link FederatedStepUp} ({@link FederatedStepUp.Challenge}); a step-up that comes back for the
 * same subject is audited by the callback as {@code StepUpSatisfied} with the same route and method
 * and the proof {@code FEDERATED}, so every {@code StepUpChallenged} of a completed step-up has its
 * counterpart in the audit trail.
 *
 * <p><strong>The guard decides nothing.</strong> It never grants a navigation: after the return the
 * {@code AuthorizationListener} evaluates the route with the new facts. A navigation the guard does
 * not recognise - a restriction that refuses for another reason, an {@code @OidcAuthenticated} that
 * refuses because there is no federated login or the issuer is not accepted, a failure - is left to
 * the {@code AuthorizationListener} unchanged, and so is every case in which
 * {@link FederatedStepUp#begin(StartRequestParams, String)} offers no step-up (no recorded
 * subject, another identity provider, a step-up for the same route that just completed, a step-up
 * of the session that just failed). Because
 * the callback enforces the requested {@code acr_values}, the {@code acrForLevel} function must name
 * values the identity provider knows; see {@link FederatedStepUpRequest}.
 *
 * <p>A guard belongs to one UI: {@link #install(UI, FederatedStepUp)} for a UI,
 * {@link #installForEveryUi(VaadinService, FederatedStepUp)} from a
 * {@code VaadinServiceInitListener} for all of them. The guard travels with a serialised session;
 * its {@link FederatedStepUp} (which holds the flow) does not and is taken from the service again
 * after deserialisation when {@code installForEveryUi} registered it. A guard without one does
 * nothing.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@ListenerPriority(Integer.MAX_VALUE)
public final class FederatedStepUpGuard
    implements BeforeLeaveListener, BeforeEnterListener, HasLogger, Serializable {

  @Serial
  private static final long serialVersionUID = 1L;

  /** The standard-vocabulary warning is logged once per class loader, not once per UI. */
  private static final AtomicBoolean STANDARD_VOCABULARY_WARNED = new AtomicBoolean();

  private final UI ui;
  private transient Configuration configuration;
  private boolean removed;
  private transient List<Registration> registrations = List.of();
  private transient RouteRestrictionResolver resolver;
  private transient VaadinAccessContextFactory contextFactory;

  private FederatedStepUpGuard(UI ui, Configuration configuration) {
    this.ui = Objects.requireNonNull(ui, "ui must not be null");
    this.configuration = Objects.requireNonNull(configuration, "configuration must not be null");
  }

  /**
   * Installs a guard on {@code ui} with the standard vocabulary for the {@code acr} of a level
   * ({@link FederatedStepUpRequest#standardAcr}); a guard installed before is removed.
   *
   * <p>Use it only with an identity provider that knows these values ({@code urn:jcustos:acr:mfa},
   * {@code phr}, {@code phrh}).
   * The callback enforces the requested {@code acr_values}, so with any other provider every
   * step-up ends the user's session with a refused ID token; pass that provider's values with
   * {@link #install(UI, FederatedStepUp, Function)} instead. The first use logs a warning
   * ({@code step-up/federated-standard-vocabulary}).
   *
   * @param ui     the UI; non-null
   * @param stepUp the step-up of the identity provider; non-null
   * @return the guard
   */
  public static FederatedStepUpGuard install(UI ui, FederatedStepUp stepUp) {
    warnStandardVocabulary();
    return install(ui, stepUp, FederatedStepUpRequest::standardAcr);
  }

  /**
   * Installs a guard on {@code ui}; a guard installed before on the same UI is removed.
   *
   * @param ui          the UI; non-null
   * @param stepUp      the step-up of the identity provider; non-null
   * @param acrForLevel the {@code acr} the identity provider uses for a level; non-null. Answer
   *                    empty for a provider that knows no {@code acr} for it
   * @return the guard
   */
  public static FederatedStepUpGuard install(UI ui, FederatedStepUp stepUp,
                                             Function<AssuranceLevel, Optional<String>> acrForLevel) {
    Objects.requireNonNull(ui, "ui must not be null");
    Configuration configuration = new Configuration(stepUp, acrForLevel);
    of(ui).ifPresent(FederatedStepUpGuard::remove);
    FederatedStepUpGuard guard = new FederatedStepUpGuard(ui, configuration);
    guard.registrations = List.of(ui.addBeforeLeaveListener(guard),
        ui.addBeforeEnterListener(guard));
    ComponentUtil.setData(ui, FederatedStepUpGuard.class, guard);
    return guard;
  }

  /**
   * Installs a guard with the standard vocabulary on every UI {@code service} creates from now on.
   * The caveat of {@link #install(UI, FederatedStepUp)} applies: use it only with an identity
   * provider that knows the standard values; the call logs a warning
   * ({@code step-up/federated-standard-vocabulary}) once.
   *
   * @param service the service; non-null
   * @param stepUp  the step-up of the identity provider; non-null
   * @return the registration; removing it stops the installation and withdraws the step-up from
   *     the guards of deserialised UIs
   */
  public static Registration installForEveryUi(VaadinService service, FederatedStepUp stepUp) {
    warnStandardVocabulary();
    return installForEveryUi(service, stepUp, FederatedStepUpRequest::standardAcr);
  }

  /**
   * The standard vocabulary is an availability hazard with a provider that does not know it:
   * the callback refuses its ID tokens and ends the session. Said once, loudly, at start-up.
   */
  private static void warnStandardVocabulary() {
    if (STANDARD_VOCABULARY_WARNED.compareAndSet(false, true)) {
      HasLogger.staticLogger().warn("step-up/federated-standard-vocabulary: the step-up at the "
          + "identity provider requests the jCustos acr values (urn:jcustos:acr:mfa, phr, phrh). "
          + "The callback enforces them, so with a provider that does not know them every step-up "
          + "ends the user's session; pass the provider's own values as acrForLevel, or a "
          + "function that answers empty to request only prompt=login and max_age.");
    }
  }

  /**
   * Installs a guard on every UI {@code service} creates from now on.
   *
   * @param service     the service; non-null
   * @param stepUp      the step-up of the identity provider; non-null
   * @param acrForLevel the {@code acr} the identity provider uses for a level; non-null
   * @return the registration; removing it stops the installation and withdraws the step-up from
   *     the guards of deserialised UIs
   */
  public static Registration installForEveryUi(VaadinService service, FederatedStepUp stepUp,
                                               Function<AssuranceLevel, Optional<String>> acrForLevel) {
    Objects.requireNonNull(service, "service must not be null");
    Configuration configuration = new Configuration(stepUp, acrForLevel);
    VaadinContext context = service.getContext();
    if (context != null) {
      context.setAttribute(Configuration.class, configuration);
    }
    Registration listener = service.addUIInitListener(
        event -> install(event.getUI(), configuration.stepUp(), configuration.acrForLevel()));
    return () -> {
      listener.remove();
      if (context != null && context.getAttribute(Configuration.class) == configuration) {
        context.removeAttribute(Configuration.class);
      }
    };
  }

  /**
   * The guard of {@code ui}.
   *
   * @param ui the UI; non-null
   * @return the guard, or empty when none is installed
   */
  public static Optional<FederatedStepUpGuard> of(UI ui) {
    Objects.requireNonNull(ui, "ui must not be null");
    return Optional.ofNullable(ComponentUtil.getData(ui, FederatedStepUpGuard.class));
  }

  /** Removes the guard from its UI; step-ups go to the step-up route as without a guard. */
  public void remove() {
    removed = true;
    if (registrations != null) {
      registrations.forEach(Registration::remove);
    }
    registrations = List.of();
    if (ComponentUtil.getData(ui, FederatedStepUpGuard.class) == this) {
      ComponentUtil.setData(ui, FederatedStepUpGuard.class, null);
    }
  }

  // ---------------------------------------------------------------------------------------
  // navigation

  @Override
  public void beforeLeave(BeforeLeaveEvent event) {
    if (removed || event.isPostponed()
        || ui.getInternals().getActiveRouterTargetsChain().isEmpty()) {
      return;
    }
    Optional<Need> need = needOf(event);
    if (need.isEmpty() || !redirect(need.get(), event)) {
      return;
    }
    audit(need.get(), event.getNavigationTarget().getSimpleName());
    // the user stays on the current view while the browser leaves for the identity provider;
    // the navigation is repeated by the callback, never continued here
    event.postpone();
  }

  @Override
  public void beforeEnter(BeforeEnterEvent event) {
    if (removed || !ui.getInternals().getActiveRouterTargetsChain().isEmpty()) {
      // a navigation within the application was handled before the view was left
      return;
    }
    // the AuthorizationListener refuses the navigation and audits StepUpChallenged as before
    needOf(event).ifPresent(need -> redirect(need, event));
  }

  private boolean redirect(Need need, BeforeEvent event) {
    Optional<Configuration> current = configuration();
    if (current.isEmpty()) {
      return false;
    }
    String returnLocation = event.getLocation().getPathWithQueryParameters();
    Result<URI, String> started;
    try {
      // RF16: the callback audits StepUpSatisfied with the route and method of this challenge,
      // the values StepUpChallenged carries (here or in the AuthorizationListener)
      started = current.get().stepUp().redirect(ui,
          need.request().applyTo(StartRequestParams.empty()), returnLocation,
          new FederatedStepUp.Challenge(event.getNavigationTarget().getSimpleName(),
              need.decision().method()));
    } catch (RuntimeException startFailure) {
      logger().warn("step-up/federated-start-failed: {} is left to the AuthorizationListener ({})",
          event.getNavigationTarget().getName(), startFailure.getClass().getName());
      return false;
    }
    if (started.isFailure()) {
      logger().info("step-up/federated-not-offered: {} is left to the AuthorizationListener ({})",
          event.getNavigationTarget().getName(), started.fold(ok -> "", reason -> reason));
      return false;
    }
    return true;
  }

  /**
   * The step-up the navigation of {@code event} needs - present only when the first restriction
   * of the target and its layouts that does not grant is an {@link OidcAuthenticated} that asks for
   * a step-up the identity provider can deliver. Everything else, including a failure, is left to
   * the {@code AuthorizationListener}.
   */
  private Optional<Need> needOf(BeforeEvent event) {
    Optional<Configuration> current = configuration();
    if (current.isEmpty()) {
      return Optional.empty();
    }
    try {
      List<RouteRestrictionResolver.Restriction> restrictions =
          resolver().resolve(event.getNavigationTarget(), event.getLayouts());
      if (restrictions.isEmpty()) {
        return Optional.empty();
      }
      AccessContext context = contextFactory().create(event);
      for (RouteRestrictionResolver.Restriction restriction : restrictions) {
        Object evaluator = instantiate(restriction.evaluatorClass());
        Annotation annotation = restriction.annotation();
        if (evaluator instanceof AuthorizationEvaluator<?> authorizationEvaluator) {
          AuthorizationDecision decision = evaluate(authorizationEvaluator, context, annotation);
          if (decision instanceof AuthorizationDecision.Granted) {
            continue;
          }
          if (decision instanceof AuthorizationDecision.StepUpRequired stepUp
              && annotation instanceof OidcAuthenticated oidc) {
            return FederatedStepUpRequest.forAnnotation(oidc, current.get().acrForLevel())
                .map(request -> new Need(stepUp, request));
          }
          return Optional.empty();
        }
        if (evaluator instanceof AccessEvaluator<?> accessEvaluator
            && evaluateAccess(accessEvaluator, context, annotation) instanceof AccessDecision.Granted) {
          continue;
        }
        return Optional.empty();
      }
      return Optional.empty();
    } catch (RuntimeException evaluationFailure) {
      logger().warn("step-up/federated-evaluation-failed: {} is left to the AuthorizationListener "
          + "({})", event.getNavigationTarget().getName(), evaluationFailure.getClass().getName());
      return Optional.empty();
    }
  }

  @SuppressWarnings("unchecked")
  private static AuthorizationDecision evaluate(AuthorizationEvaluator<?> evaluator,
                                                AccessContext context, Annotation annotation) {
    return ((AuthorizationEvaluator<Annotation>) evaluator).evaluate(context, annotation);
  }

  @SuppressWarnings("unchecked")
  private static AccessDecision evaluateAccess(AccessEvaluator<?> evaluator,
                                               AccessContext context, Annotation annotation) {
    return ((AccessEvaluator<Annotation>) evaluator).evaluate(context, annotation);
  }

  /** The evaluator as the {@code AuthorizationListener} gets it: through Vaadin's instantiator. */
  private static Object instantiate(Class<?> evaluatorClass) {
    VaadinService service = VaadinService.getCurrent();
    if (service == null) {
      throw new IllegalStateException("no VaadinService is bound to the thread");
    }
    return Objects.requireNonNull(service.getInstantiator().getOrCreate(evaluatorClass),
        "evaluator");
  }

  private void audit(Need need, String route) {
    try {
      String subjectId = CurrentSubject.current().map(CurrentSubject::subjectIdOf).orElse(null);
      JCustosServiceResolver.securityAuditService().publish(new StepUpChallenged(
          Clock.systemUTC().instant(), subjectId, route, need.decision().method(),
          need.decision().reason()));
    } catch (RuntimeException auditFailure) {
      // the step-up is asked for regardless
      logger().warn("step-up/audit-failed: StepUpChallenged could not be published ({})",
          auditFailure.getClass().getName());
    }
  }

  private RouteRestrictionResolver resolver() {
    if (resolver == null) {
      resolver = new RouteRestrictionResolver();
    }
    return resolver;
  }

  private VaadinAccessContextFactory contextFactory() {
    if (contextFactory == null) {
      contextFactory = new VaadinAccessContextFactory();
    }
    return contextFactory;
  }

  /**
   * The configuration: the one given at installation, or after deserialisation the one
   * {@link #installForEveryUi} registered with the UI's service.
   */
  private Optional<Configuration> configuration() {
    if (configuration == null) {
      configuration = serviceConfiguration().orElse(null);
    }
    return Optional.ofNullable(configuration);
  }

  private Optional<Configuration> serviceConfiguration() {
    try {
      VaadinSession session = ui.getSession();
      VaadinService service = session != null ? session.getService() : null;
      if (service == null) {
        service = VaadinService.getCurrent();
      }
      if (service == null || service.getContext() == null) {
        return Optional.empty();
      }
      return Optional.ofNullable(service.getContext().getAttribute(Configuration.class));
    } catch (RuntimeException unresolvable) {
      logger().warn("step-up/federated-no-configuration: the step-up of the service could not be "
          + "read ({})", unresolvable.getClass().getName());
      return Optional.empty();
    }
  }

  @Serial
  private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
    in.defaultReadObject();
    registrations = List.of();
  }

  /** The step-up of the identity provider and the {@code acr} of a level. */
  private record Configuration(FederatedStepUp stepUp,
                               Function<AssuranceLevel, Optional<String>> acrForLevel) {
    private Configuration {
      Objects.requireNonNull(stepUp, "stepUp must not be null");
      Objects.requireNonNull(acrForLevel, "acrForLevel must not be null");
    }
  }

  /** A step-up a navigation needs: the decision of the evaluator and the request it leads to. */
  private record Need(AuthorizationDecision.StepUpRequired decision,
                      FederatedStepUpRequest request) {
  }
}
