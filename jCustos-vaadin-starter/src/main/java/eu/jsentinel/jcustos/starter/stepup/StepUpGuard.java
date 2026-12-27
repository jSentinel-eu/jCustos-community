/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.starter.stepup;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.vaadin.flow.component.ComponentUtil;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.router.AfterNavigationEvent;
import com.vaadin.flow.router.AfterNavigationListener;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEnterListener;
import com.vaadin.flow.router.BeforeEvent;
import com.vaadin.flow.router.BeforeLeaveEvent;
import com.vaadin.flow.router.BeforeLeaveListener;
import com.vaadin.flow.router.ListenerPriority;
import com.vaadin.flow.router.Location;
import com.vaadin.flow.server.VaadinContext;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.shared.Registration;
import eu.jsentinel.jcustos.audit.StepUpChallenged;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.impl.RouteRestrictionResolver;
import eu.jsentinel.jcustos.authorization.impl.VaadinAccessContextFactory;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.starter.routes.SecureRoute;
import eu.jsentinel.jcustos.starter.routes.SecureRouteEvaluator;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serial;
import java.io.Serializable;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.ArrayList;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Step-up instead of refusal in Vaadin (00.86.00, S5b; Architecture-WebAuthn 5.4, 7.1). Without
 * the guard, the {@code StepUpRequired} of a {@code @SecureRoute(policy = …)} sends the visitor to
 * the step-up route ({@code AuthorizationListener}); with it, the visitor stays where they are,
 * a {@link StepUpChallenger} asks for the fresh proof, and the navigation is repeated once the
 * session holds it.
 *
 * <ol>
 *   <li><strong>Navigation within the application.</strong> Before a view is left, the guard
 *       evaluates the restrictions of the target and its layouts with the context the
 *       {@code AuthorizationListener} will use. When every restriction is a {@link SecureRoute}
 *       and the only thing missing is the fresh proof of a fresh-proof policy
 *       ({@code JCustosPolicies.requireFreshProof}), the navigation is postponed, the step-up
 *       audited ({@code StepUpChallenged}) and the challenger opened. After the proof the
 *       requirements are evaluated again - a layout and its view may ask for two different
 *       proofs, at most {@value #MAX_ROUNDS} rounds - and the navigation is continued. A
 *       cancelled step-up leaves the visitor on the current view.</li>
 *   <li><strong>A first navigation</strong> (a link from outside, a reload) has no view to stay
 *       on. The {@code AuthorizationListener} sends the visitor to the step-up route as before;
 *       the guard remembers the target, and when the step-up route's view is shown it opens the
 *       challenger there and navigates to the remembered target after the proof
 *       ({@link #challengePending()}). Without a step-up route the visitor ends in the error
 *       view, unchanged (JS-SEC-152).</li>
 *   <li><strong>Actions.</strong> {@code SecuredUi.action(…).requiresPolicy(…)} asks the guard
 *       through {@link #challenge(StepUpRequirement, String, Runnable, Runnable)} and repeats
 *       the click after the proof.</li>
 * </ol>
 *
 * <p><strong>The guard decides nothing.</strong> It never grants a navigation or a click: after
 * the challenger reported success the {@code AuthorizationListener} evaluates the route when the
 * navigation is entered, and an action evaluates its policy again at the repeated click. A
 * navigation the guard does not recognise - another restriction annotation in the chain, a role
 * or permission that is missing, a step-up policy without a requirement
 * ({@code stepUpRequiredIf}) - is left to the {@code AuthorizationListener} unchanged. The REST
 * mapping ({@code HttpStatusDecisionMapper}) is not touched. A challenger that fails sends the
 * navigation on to the {@code AuthorizationListener}, which refuses it as before (fail
 * closed).</p>
 *
 * <p>A guard belongs to one UI: {@link #install(UI, StepUpChallenger)} for a UI,
 * {@link #installForEveryUi(VaadinService, StepUpChallenger)} from a
 * {@code VaadinServiceInitListener} for all of them. A new navigation or challenge makes the
 * callbacks of an open challenge void, so a dialog left open never continues an outdated
 * navigation.</p>
 *
 * <p><strong>Audit.</strong> Every challenge the guard opens is audited once as
 * {@code StepUpChallenged}. The challenge of a first navigation is the exception: the
 * {@code AuthorizationListener} audited it already when it rerouted to the step-up route, so
 * {@link #challengePending()} does not audit it a second time - one step-up, one
 * {@code StepUpChallenged}.</p>
 *
 * <p><strong>Session serialisation.</strong> The guard is kept in the UI and travels with the
 * session when the container serialises or replicates it. A challenger usually holds services
 * that are not serialisable - the ceremony service, the step-up service - so the guard does
 * not write it unless the challenger's class is {@link Serializable} itself;
 * {@link StepUpChallenger} does not extend {@link Serializable}, and a lambda is not.
 * After deserialisation the guard takes the challenger that
 * {@link #installForEveryUi(VaadinService, StepUpChallenger)} registered with the
 * {@link VaadinService}. A guard without a challenger - installed per UI with a
 * non-serialisable one and deserialised - opens nothing: every step-up goes to the
 * {@code AuthorizationListener}, which reroutes to the step-up route as without a guard.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@ListenerPriority(Integer.MAX_VALUE)
public final class StepUpGuard
    implements BeforeLeaveListener, BeforeEnterListener, AfterNavigationListener, HasLogger,
    Serializable {

  @Serial
  private static final long serialVersionUID = 1L;

  /** The most step-up dialogs one navigation opens; a requirement still missing after that is refused. */
  public static final int MAX_ROUNDS = 3;

  /** How long a target remembered from a first navigation waits for the step-up. */
  public static final Duration PENDING_TTL = StepUpRequirement.DEFAULT_MAX_AGE;

  private final UI ui;
  /** Written only when serialisable; see the type description. */
  private transient StepUpChallenger challenger;
  private final Clock clock;
  private boolean removed;
  private transient List<Registration> registrations = List.of();
  private transient RouteRestrictionResolver resolver;
  private transient VaadinAccessContextFactory contextFactory;
  private int generation;
  private transient PendingStepUp pending;

  private StepUpGuard(UI ui, StepUpChallenger challenger, Clock clock) {
    this.ui = Objects.requireNonNull(ui, "ui must not be null");
    this.challenger = Objects.requireNonNull(challenger, "challenger must not be null");
    this.clock = Objects.requireNonNull(clock, "clock must not be null");
  }

  /**
   * Installs a guard on {@code ui}; a guard installed before on the same UI is removed.
   *
   * @param ui         the UI; non-null
   * @param challenger the dialog of the step-up; non-null
   * @return the guard
   */
  public static StepUpGuard install(UI ui, StepUpChallenger challenger) {
    Objects.requireNonNull(ui, "ui must not be null");
    of(ui).ifPresent(StepUpGuard::remove);
    StepUpGuard guard = new StepUpGuard(ui, challenger, Clock.systemUTC());
    guard.registrations = List.of(ui.addBeforeLeaveListener(guard),
        ui.addBeforeEnterListener(guard), ui.addAfterNavigationListener(guard));
    ComponentUtil.setData(ui, StepUpGuard.class, guard);
    return guard;
  }

  /**
   * Installs a guard on every UI {@code service} creates from now on.
   *
   * @param service    the service; non-null
   * @param challenger the dialog of the step-up; non-null
   * @return the registration of the UI-init listener
   */
  public static Registration installForEveryUi(VaadinService service,
                                               StepUpChallenger challenger) {
    Objects.requireNonNull(service, "service must not be null");
    Objects.requireNonNull(challenger, "challenger must not be null");
    VaadinContext context = service.getContext();
    ServiceChallenger registered = new ServiceChallenger(challenger);
    if (context != null) {
      // the guards of deserialised UIs take the challenger from here (type description)
      context.setAttribute(ServiceChallenger.class, registered);
    }
    Registration listener = service.addUIInitListener(event -> install(event.getUI(), challenger));
    return () -> {
      listener.remove();
      if (context != null && context.getAttribute(ServiceChallenger.class) == registered) {
        context.removeAttribute(ServiceChallenger.class);
      }
    };
  }

  /**
   * The guard of {@code ui}.
   *
   * @param ui the UI; non-null
   * @return the guard, or empty when none is installed
   */
  public static Optional<StepUpGuard> of(UI ui) {
    Objects.requireNonNull(ui, "ui must not be null");
    return Optional.ofNullable(ComponentUtil.getData(ui, StepUpGuard.class));
  }

  /**
   * The guard of the current UI.
   *
   * @return the guard, or empty without a current UI or guard
   */
  public static Optional<StepUpGuard> current() {
    UI current = UI.getCurrent();
    return current == null ? Optional.empty() : of(current);
  }

  /** Removes the guard from its UI; navigations are refused as without a guard. */
  public void remove() {
    removed = true;
    generation++;
    pending = null;
    if (registrations != null) {
      registrations.forEach(Registration::remove);
    }
    registrations = List.of();
    if (ComponentUtil.getData(ui, StepUpGuard.class) == this) {
      ComponentUtil.setData(ui, StepUpGuard.class, null);
    }
  }

  // ---------------------------------------------------------------------------------------
  // challenges

  /**
   * Asks for a fresh proof through the challenger and audits {@code StepUpChallenged}. Exactly
   * one callback runs, and only while no newer navigation or challenge came in between; a
   * challenger that throws counts as cancelled.
   *
   * @param requirement the proof to ask for; non-null
   * @param route       the route or action that asks, for the audit; non-null
   * @param onSatisfied called after the challenger reported the proof; non-null
   * @param onCancelled called when it did not; non-null
   */
  public void challenge(StepUpRequirement requirement, String route, Runnable onSatisfied,
                        Runnable onCancelled) {
    challenge(requirement, route, onSatisfied, onCancelled, onCancelled, true);
  }

  private void challenge(StepUpRequirement requirement, String route, Runnable onSatisfied,
                         Runnable onCancelled, Runnable onFailure, boolean audited) {
    Objects.requireNonNull(requirement, "requirement must not be null");
    Objects.requireNonNull(route, "route must not be null");
    Objects.requireNonNull(onSatisfied, "onSatisfied must not be null");
    Objects.requireNonNull(onCancelled, "onCancelled must not be null");
    int id = ++generation;
    Optional<StepUpChallenger> current = challenger();
    if (current.isEmpty()) {
      logger().warn("step-up/no-challenger: the step-up for {} cannot be opened; the guard has "
          + "no challenger after deserialisation", route);
      generation++;
      onFailure.run();
      return;
    }
    if (audited) {
      audit(requirement, route);
    }
    AtomicBoolean answered = new AtomicBoolean();
    Runnable satisfied = () -> {
      if (answered.compareAndSet(false, true) && id == generation) {
        generation++;
        onSatisfied.run();
      }
    };
    Runnable cancelled = () -> {
      if (answered.compareAndSet(false, true) && id == generation) {
        generation++;
        onCancelled.run();
      }
    };
    try {
      current.get().challenge(requirement, route, satisfied, cancelled);
    } catch (RuntimeException challengerFailure) {
      logger().warn("step-up/challenger-failed: the step-up for {} could not be opened ({})",
          route, challengerFailure.getClass().getName());
      if (answered.compareAndSet(false, true) && id == generation) {
        generation++;
        onFailure.run();
      }
    }
  }

  /**
   * The target of a first navigation that waits for the step-up, when it is not older than
   * {@link #PENDING_TTL}.
   *
   * @return the pending navigation, or empty
   */
  public Optional<PendingStepUp> pending() {
    PendingStepUp waiting = pending;
    if (waiting == null || waiting.at().plus(PENDING_TTL).isBefore(clock.instant())) {
      return Optional.empty();
    }
    return Optional.of(waiting);
  }

  /**
   * Opens the challenger for the pending navigation and navigates to its target after the
   * proof; the step-up route's view calls it, or the guard itself when that view is shown. It
   * audits nothing: the {@code AuthorizationListener} audited the step-up as
   * {@code StepUpChallenged} when it rerouted the first navigation.
   *
   * @return {@code true} when a challenge was opened
   */
  public boolean challengePending() {
    Optional<PendingStepUp> waiting = pending();
    pending = null;
    if (waiting.isEmpty()) {
      return false;
    }
    PendingStepUp target = waiting.get();
    challenge(target.requirement(), target.route(),
        () -> ui.navigate(target.location().getPath(), target.location().getQueryParameters()),
        () -> logger().info("step-up/cancelled: the navigation to {} was not repeated",
            target.route()),
        () -> logger().info("step-up/cancelled: the navigation to {} was not repeated",
            target.route()),
        false);
    return true;
  }

  // ---------------------------------------------------------------------------------------
  // navigation

  @Override
  public void beforeLeave(BeforeLeaveEvent event) {
    // a new navigation makes the callbacks of an open challenge void
    generation++;
    if (removed || event.isPostponed()
        || ui.getInternals().getActiveRouterTargetsChain().isEmpty()) {
      return;
    }
    if (challenger().isEmpty()) {
      return;
    }
    Optional<StepUpRequirement> requirement = requirementOf(event, true);
    if (requirement.isEmpty()) {
      return;
    }
    NavigationStep step = new NavigationStep(event);
    challengeNavigation(step, requirement.get(), 1);
    if (step.early == Outcome.PROCEED) {
      // the challenger answered at once: the navigation goes on now
      return;
    }
    BeforeLeaveEvent.ContinueNavigationAction action = event.postpone();
    if (step.early == null) {
      step.action = action;
    }
    // Outcome.STAY: postponed and never continued
  }

  private void challengeNavigation(NavigationStep step, StepUpRequirement requirement,
                                   int round) {
    String route = step.event.getNavigationTarget().getSimpleName();
    logger().debug("step-up/dialog: {} needs a fresh proof (round {})", route, round);
    challenge(requirement, route,
        () -> {
          // SL218: audited only when the guard asks again; otherwise the AuthorizationListener
          // decides - and audits - the continued navigation
          Optional<StepUpRequirement> next = requirementOf(step.event, round < MAX_ROUNDS);
          if (next.isPresent() && round < MAX_ROUNDS) {
            challengeNavigation(step, next.get(), round + 1);
          } else {
            // the AuthorizationListener decides when the navigation is entered
            step.proceed();
          }
        },
        () -> {
          logger().info("step-up/cancelled: the navigation to {} is not continued", route);
          step.stay();
        },
        step::proceed, true);
  }

  /** What a challenger answered while the guard was still in {@link #beforeLeave}. */
  private enum Outcome { PROCEED, STAY }

  /**
   * One navigation that waits for its step-up. A challenger may answer at once, while the
   * navigation is still being left; then the navigation is either not postponed at all or
   * postponed for good. Otherwise the continuation is kept and used by the callbacks.
   */
  private static final class NavigationStep {
    private final BeforeEvent event;
    private BeforeLeaveEvent.ContinueNavigationAction action;
    private Outcome early;

    private NavigationStep(BeforeEvent event) {
      this.event = event;
    }

    private void proceed() {
      if (action != null) {
        action.proceed();
      } else {
        early = Outcome.PROCEED;
      }
    }

    private void stay() {
      if (action == null) {
        early = Outcome.STAY;
      }
    }
  }

  @Override
  public void beforeEnter(BeforeEnterEvent event) {
    if (removed || !ui.getInternals().getActiveRouterTargetsChain().isEmpty()) {
      // a navigation within the application was handled before the view was left
      return;
    }
    requirementOf(event).ifPresent(requirement -> pending = new PendingStepUp(requirement,
        event.getNavigationTarget().getSimpleName(), event.getLocation(), clock.instant()));
  }

  @Override
  public void afterNavigation(AfterNavigationEvent event) {
    if (removed || pending == null) {
      return;
    }
    String stepUpRoute;
    try {
      stepUpRoute = JCustosServiceResolver.stepUpRouteName();
    } catch (RuntimeException unresolvable) {
      return;
    }
    if (stepUpRoute != null && stepUpRoute.equals(event.getLocation().getPath())) {
      challengePending();
    }
  }

  /**
   * The requirement the navigation of {@code event} lacks - present only when every restriction
   * of the target and its layouts is a {@link SecureRoute}, none of them refuses for another
   * reason, and at least one asks for the fresh proof of a fresh-proof policy. Everything else,
   * including a failure, is left to the {@code AuthorizationListener}.
   */
  private Optional<StepUpRequirement> requirementOf(BeforeEvent event) {
    return requirementOf(event, false);
  }

  /**
   * {@link #requirementOf(BeforeEvent)}; with {@code takesOver} the guard is about to hold the
   * navigation for the step-up itself, so that no {@code AuthorizationListener} decides it: then
   * the {@code PolicyEvaluated} events of the decisions it acted on are written (SL218, CWE-778),
   * once per navigation and without evaluating the policies again. A navigation the guard leaves
   * to the {@code AuthorizationListener} is audited there.
   */
  private Optional<StepUpRequirement> requirementOf(BeforeEvent event, boolean takesOver) {
    try {
      List<RouteRestrictionResolver.Restriction> restrictions =
          resolver().resolve(event.getNavigationTarget(), event.getLayouts());
      if (restrictions.isEmpty() || !restrictions.stream().allMatch(StepUpGuard::isSecureRoute)) {
        return Optional.empty();
      }
      AccessContext context = contextFactory().create(event);
      SecureRouteEvaluator evaluator = new SecureRouteEvaluator();
      StepUpRequirement first = null;
      List<SecureRouteEvaluator.Preview> previews = new ArrayList<>(restrictions.size());
      for (RouteRestrictionResolver.Restriction restriction : restrictions) {
        // SL218: a look-ahead - the event is written only when the guard holds the navigation
        SecureRouteEvaluator.Preview preview =
            evaluator.preview(context, (SecureRoute) restriction.annotation());
        previews.add(preview);
        SecureRouteEvaluator.Assessment assessment = preview.assessment();
        switch (assessment.decision()) {
          case AuthorizationDecision.Granted ignored -> { }
          case AuthorizationDecision.StepUpRequired ignored -> {
            if (assessment.requirement().isEmpty()) {
              return Optional.empty();
            }
            if (first == null) {
              first = assessment.requirement().get();
            }
          }
          default -> {
            return Optional.empty();
          }
        }
      }
      if (first != null && takesOver) {
        previews.forEach(SecureRouteEvaluator.Preview::publishAudit);
      }
      return Optional.ofNullable(first);
    } catch (RuntimeException evaluationFailure) {
      logger().warn("step-up/evaluation-failed: {} is left to the AuthorizationListener ({})",
          event.getNavigationTarget().getName(), evaluationFailure.getClass().getName());
      return Optional.empty();
    }
  }

  private static boolean isSecureRoute(RouteRestrictionResolver.Restriction restriction) {
    return restriction.annotation() instanceof SecureRoute
        && restriction.evaluatorClass() == SecureRouteEvaluator.class;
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
   * The challenger: the one given at installation, or after deserialisation the one
   * {@link #installForEveryUi} registered with the UI's service.
   */
  private Optional<StepUpChallenger> challenger() {
    if (challenger == null) {
      challenger = serviceChallenger().orElse(null);
    }
    return Optional.ofNullable(challenger);
  }

  private Optional<StepUpChallenger> serviceChallenger() {
    try {
      VaadinSession session = ui.getSession();
      // a deserialised session has no service until the container refreshes it
      VaadinService service = session != null ? session.getService() : null;
      if (service == null) {
        service = VaadinService.getCurrent();
      }
      if (service == null || service.getContext() == null) {
        return Optional.empty();
      }
      return Optional.ofNullable(service.getContext().getAttribute(ServiceChallenger.class))
          .map(ServiceChallenger::challenger);
    } catch (RuntimeException unresolvable) {
      logger().warn("step-up/no-challenger: the challenger of the service could not be read ({})",
          unresolvable.getClass().getName());
      return Optional.empty();
    }
  }

  @Serial
  private void writeObject(ObjectOutputStream out) throws IOException {
    out.defaultWriteObject();
    // a challenger of a serialisable class travels; any other is taken from the service again
    out.writeObject(challenger instanceof Serializable ? challenger : null);
  }

  @Serial
  private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
    in.defaultReadObject();
    Object written = in.readObject();
    challenger = written instanceof StepUpChallenger serialised ? serialised : null;
    registrations = List.of();
  }

  /** The challenger {@link #installForEveryUi} registered with a service. */
  private record ServiceChallenger(StepUpChallenger challenger) {
  }

  private void audit(StepUpRequirement requirement, String route) {
    try {
      String subjectId = CurrentSubject.current().map(CurrentSubject::subjectIdOf).orElse(null);
      JCustosServiceResolver.securityAuditService().publish(new StepUpChallenged(
          clock.instant(), subjectId, route, requirement.stepUpMethod(), requirement.reason()));
    } catch (RuntimeException auditFailure) {
      // the step-up is asked for regardless
      logger().warn("step-up/audit-failed: StepUpChallenged could not be published ({})",
          auditFailure.getClass().getName());
    }
  }

  /**
   * A first navigation that waits for the step-up.
   *
   * @param requirement the proof it lacks; non-null
   * @param route       the simple name of its target, as the audit names routes; non-null
   * @param location    where it was going; non-null
   * @param at          when it was refused; non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public record PendingStepUp(StepUpRequirement requirement, String route, Location location,
                              Instant at) {

    /** Validates the components. */
    public PendingStepUp {
      Objects.requireNonNull(requirement, "requirement must not be null");
      Objects.requireNonNull(route, "route must not be null");
      Objects.requireNonNull(location, "location must not be null");
      Objects.requireNonNull(at, "at must not be null");
    }
  }
}
