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
package eu.jsentinel.jcustos.dx.vaadin.diagnostics;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.autoservice.api.JCustosAutoService;
import eu.jsentinel.jcustos.dx.diagnostics.DiagnosticContributor;
import eu.jsentinel.jcustos.dx.diagnostics.DiagnosticReportBuilder;
import eu.jsentinel.jcustos.dx.diagnostics.ServiceWarning;
import eu.jsentinel.jcustos.session.vaadin.CoreListeners;
import eu.jsentinel.jcustos.session.vaadin.VersionEnforcement;
import com.vaadin.flow.server.VaadinService;

import java.util.Optional;
import java.util.Set;

/**
 * Vaadin-side {@link DiagnosticContributor}. Adds Vaadin-specific
 * findings to {@code JCustosDiagnostics.inspect()}.
 * <p>
 * Rules:
 * <ul>
 *   <li>{@code vaadin/step-up-route-blank} — step-up route configured
 *       but the route name is empty/whitespace.</li>
 *   <li>{@code vaadin/login-route-unresolved} — no route is registered under
 *       {@code JCustosServiceResolver.loginRouteName()} (JS-SEC-152).</li>
 *   <li>{@code vaadin/step-up-route-unresolved} — no route is registered under
 *       {@code JCustosServiceResolver.stepUpRouteName()} (JS-SEC-152).</li>
 *   <li>{@code audit/no-subject-id-resolver} — no {@link SubjectIdResolver} can be
 *       resolved, so the Vaadin stack identifies subjects by their identity handle
 *       (JS-SEC-097). The bootstrap reports it as a warning, and as an error in STRICT.</li>
 *   <li>{@code vaadin/error-view-restricted} — a registered error view, or a layout it is
 *       rendered in, carries a restriction (SB62). A visitor that restriction denies gets
 *       Vaadin's built-in error page instead of the error view. One finding per error view;
 *       the bootstrap reports it as a warning, and as an error in STRICT and PRODUCTION.</li>
 *   <li>{@code vaadin/version-enforcer-missing} — a {@code JCustosVersionStore} is registered,
 *       but no {@code JCustosVersionEnforcerListener} is registered on the current
 *       {@code VaadinService} ({@link VersionEnforcement}), so security-version drift is not
 *       enforced (SB91). Needs a current {@code VaadinService}; without one it stays silent.
 *       The bootstrap does not report it: in the documented order
 *       {@code VaadinJCustosStarter.serviceInit(...)} runs after {@code install()}.</li>
 *   <li>{@code vaadin/core-listener-missing} — a required core listener of
 *       {@code jCustos-vaadin} ({@code AuthorizationListener}, {@code SessionLifetimeListener},
 *       {@code RetiredSessionIdGuard}, {@code ApplicationServiceInitListener}) has not marked the
 *       current {@code VaadinService} ({@link CoreListeners}), so route authorisation and the
 *       session checks are not enforced (SC103) - typically a merged jar that lost the
 *       {@code META-INF/services} file of {@code jCustos-vaadin}. Needs a current
 *       {@code VaadinService}; without one it stays silent. The bootstrap reports the same code
 *       from the service's {@code Instantiator}, as an ERROR in STRICT and PRODUCTION.</li>
 * </ul>
 * The two {@code -unresolved} rules and {@code vaadin/error-view-restricted} need Vaadin's
 * route registry. Where it cannot be read - {@code inspect()} called without a current
 * {@code VaadinService} - they stay silent; the bootstrap reports that case as
 * {@code vaadin/route-check-unavailable}. The bootstrap also carries the severity: a
 * warning, and an error in STRICT and PRODUCTION (see {@code VaadinJCustosBootstrap}).
 * Additional rules (SessionManagementView without SessionStore,
 * {@code @SecureRoute} referencing an unknown policy,
 * {@code subjectType} without store) require a route registry that is
 * not part of the V00.72 surface; they are reserved for V00.73 when
 * the starter's PolicyRegistry hook lands.
 *
 * @since 00.72.00
 */
@JCustosAutoService(DiagnosticContributor.class)
public final class VaadinDiagnosticContributor implements DiagnosticContributor {

  /**
   * Finding code: the login route name does not resolve to a registered route (JS-SEC-152).
   *
   * @since 00.84.00
   */
  public static final String LOGIN_ROUTE_UNRESOLVED = "vaadin/login-route-unresolved";

  /**
   * Finding code: the step-up route name does not resolve to a registered route (JS-SEC-152).
   *
   * @since 00.84.00
   */
  public static final String STEP_UP_ROUTE_UNRESOLVED = "vaadin/step-up-route-unresolved";

  /**
   * Suggested fix of {@link #LOGIN_ROUTE_UNRESOLVED}.
   *
   * @since 00.84.00
   */
  public static final String LOGIN_ROUTE_UNRESOLVED_FIX =
      "Register the login view under that route, or publish its real route name via "
          + "VaadinSecurity.bootstrap().loginRoute(...).";

  /**
   * Suggested fix of {@link #STEP_UP_ROUTE_UNRESOLVED}.
   *
   * @since 00.84.00
   */
  public static final String STEP_UP_ROUTE_UNRESOLVED_FIX =
      "Register a view under that route that renders the MFA / re-authentication challenge, or "
          + "publish its real route name via VaadinSecurity.bootstrap().stepUpRoute(...).";

  /**
   * Finding code: no {@link SubjectIdResolver} can be resolved; every subject id of the
   * Vaadin stack is the identity handle (JS-SEC-097, CWE-778).
   *
   * @since 00.84.00
   */
  public static final String NO_SUBJECT_ID_RESOLVER = "audit/no-subject-id-resolver";

  /**
   * Suggested fix of {@link #NO_SUBJECT_ID_RESOLVER}.
   *
   * @since 00.84.00
   */
  public static final String NO_SUBJECT_ID_RESOLVER_FIX =
      "Register exactly one SubjectIdResolver that maps the application's user to a stable id: "
          + "VaadinSecurity.bootstrap().sessions(s -> s.subjectIdResolver(...)), "
          + "@JCustosAutoService(SubjectIdResolver.class) or "
          + "META-INF/services/eu.jsentinel.jcustos.authorization.api.SubjectIdResolver.";

  /**
   * Finding code: an error view, or a layout it is rendered in, carries a restriction (SB62,
   * CWE-636, CWE-285); see {@link ErrorViewRestrictionCheck}.
   *
   * @since 00.84.30
   */
  public static final String ERROR_VIEW_RESTRICTED = "vaadin/error-view-restricted";

  /**
   * Suggested fix of {@link #ERROR_VIEW_RESTRICTED}.
   *
   * @since 00.84.30
   */
  public static final String ERROR_VIEW_RESTRICTED_FIX =
      "Render the error view in a layout without a restriction, or without a layout, and remove "
          + "any restriction from the error view itself: @ParentLayout must not point into a "
          + "restricted application shell.";

  /**
   * Finding code: a {@code JCustosVersionStore} is registered, but no
   * {@code JCustosVersionEnforcerListener} on the current {@code VaadinService} (SB91, CWE-636,
   * CWE-613).
   *
   * @since 00.85.00
   */
  public static final String VERSION_ENFORCER_MISSING = "vaadin/version-enforcer-missing";

  /**
   * Finding code: a required core listener of {@code jCustos-vaadin} is not registered on the
   * {@code VaadinService} (SC103, CWE-636, CWE-1188).
   *
   * @since 00.87.00
   */
  public static final String CORE_LISTENER_MISSING = CoreListeners.CORE_LISTENER_MISSING;

  /**
   * Suggested fix of {@link #CORE_LISTENER_MISSING}.
   *
   * @since 00.87.00
   */
  public static final String CORE_LISTENER_MISSING_FIX = CoreListeners.CORE_LISTENER_MISSING_FIX;

  /**
   * Finding code: a core listener is registered more than once on the {@code VaadinService}
   * (SC103); route decisions and their audit run twice.
   *
   * @since 00.87.00
   */
  public static final String CORE_LISTENER_DUPLICATE = CoreListeners.CORE_LISTENER_DUPLICATE;

  /**
   * Finding code: the bootstrap ran without a current {@code VaadinService}, so the core
   * listeners were not checked (SC103).
   *
   * @since 00.87.00
   */
  public static final String CORE_LISTENER_CHECK_UNAVAILABLE =
      CoreListeners.CORE_LISTENER_CHECK_UNAVAILABLE;

  /**
   * Message of {@link #CORE_LISTENER_MISSING}.
   *
   * @param missing the simple names of the missing listeners
   * @return the message
   * @since 00.87.00
   */
  public static String coreListenerMissingMessage(String missing) {
    return "The core listeners " + missing + " of jCustos-vaadin are not registered on this "
        + "VaadinService; route authorisation, deny-by-default and the session checks they "
        + "install are not enforced.";
  }

  /**
   * Message of {@link #VERSION_ENFORCER_MISSING}.
   *
   * @since 00.85.00
   */
  public static final String VERSION_ENFORCER_MISSING_MESSAGE =
      "A JCustosVersionStore is registered, but no JCustosVersionEnforcerListener is registered "
          + "on this VaadinService; security-version drift is not enforced.";

  /**
   * Suggested fix of {@link #VERSION_ENFORCER_MISSING}.
   *
   * @since 00.85.00
   */
  public static final String VERSION_ENFORCER_MISSING_FIX =
      "Call VaadinJCustosStarter.serviceInit(event, LoginView.class) after "
          + "VaadinSecurity.bootstrap()...install(), in the same VaadinServiceInitListener, or "
          + "register a JCustosVersionEnforcerListener with register(event).";

  /**
   * Code of the INFO the bootstrap adds to the runtime report when it registers a
   * {@code JCustosVersionStore} on a service that has no {@code JCustosVersionEnforcerListener}
   * yet (SB91): the store is enforced only once the listener is registered.
   *
   * @since 00.85.00
   */
  public static final String VERSION_ENFORCEMENT_NEEDS_LISTENER =
      "vaadin/version-enforcement-needs-listener";

  /**
   * Message of {@link #VERSION_ENFORCEMENT_NEEDS_LISTENER}.
   *
   * @since 00.85.00
   */
  public static final String VERSION_ENFORCEMENT_NEEDS_LISTENER_MESSAGE =
      "The JCustosVersionStore is registered; enforcement requires "
          + "VaadinJCustosStarter.serviceInit(...) or a registered JCustosVersionEnforcerListener.";

  /** ServiceLoader requires a public no-arg constructor. */
  public VaadinDiagnosticContributor() {
  }

  @Override
  public String id() {
    return "vaadin";
  }

  @Override
  public void contribute(DiagnosticReportBuilder builder) {
    try {
      String stepUp = JCustosServiceResolver.stepUpRouteName();
      if (stepUp == null || stepUp.isBlank()) {
        builder.addWarning(new ServiceWarning(
            "vaadin/step-up-route-blank",
            "Step-up route name is blank.",
            "Set a non-empty step-up route via VaadinSecurity.bootstrap().stepUpRoute(...)."));
      }
    } catch (RuntimeException e) {
      builder.addWarning(new ServiceWarning(
          "vaadin/rule-failed",
          "step-up-route check failed: " + e.getClass().getSimpleName() + ": " + e.getMessage(),
          "Inspect JCustosServiceResolver state."));
    }
    // JS-SEC-097 (CWE-778, CWE-1041): without a resolver every subject id is the identity
    // handle, which no other event of the same user carries.
    subjectIdResolverProblem().ifPresent(message -> builder.addWarning(new ServiceWarning(
        NO_SUBJECT_ID_RESOLVER, message, NO_SUBJECT_ID_RESOLVER_FIX)));
    // JS-SEC-152 (CWE-636, CWE-285): the listener reroutes a denied visitor to these two
    // names. A name without a registered route cannot be rerouted to; the visitor then
    // lands in the error view instead of the login or step-up screen.
    try {
      String login = JCustosServiceResolver.loginRouteName();
      if (RouteNameCheck.check(login) == RouteNameCheck.Result.UNREGISTERED) {
        builder.addWarning(new ServiceWarning(
            LOGIN_ROUTE_UNRESOLVED,
            loginRouteUnresolvedMessage(login),
            LOGIN_ROUTE_UNRESOLVED_FIX));
      }
      String stepUp = JCustosServiceResolver.stepUpRouteName();
      if (stepUp != null && !stepUp.isBlank()
          && RouteNameCheck.check(stepUp) == RouteNameCheck.Result.UNREGISTERED) {
        builder.addWarning(new ServiceWarning(
            STEP_UP_ROUTE_UNRESOLVED,
            stepUpRouteUnresolvedMessage(stepUp),
            STEP_UP_ROUTE_UNRESOLVED_FIX));
      }
    } catch (RuntimeException e) {
      builder.addWarning(new ServiceWarning(
          "vaadin/rule-failed",
          "route-name check failed: " + e.getClass().getSimpleName() + ": " + e.getMessage(),
          "Inspect JCustosServiceResolver state."));
    }
    // SB91 (CWE-636, CWE-613): a store without the listener that compares the login snapshot
    // with it looks like a working check, but a revoked subject keeps its session.
    try {
      if (versionEnforcerMissing()) {
        builder.addWarning(new ServiceWarning(
            VERSION_ENFORCER_MISSING, VERSION_ENFORCER_MISSING_MESSAGE, VERSION_ENFORCER_MISSING_FIX));
      }
    } catch (RuntimeException e) {
      builder.addWarning(new ServiceWarning(
          "vaadin/rule-failed",
          "version-enforcer check failed: " + e.getClass().getSimpleName() + ": " + e.getMessage(),
          "Inspect JCustosServiceResolver state."));
    }
    // SC103 (CWE-636, CWE-1188): without the core listeners nothing in the Vaadin layer checks
    // a navigation or a session, while every other rule looks fine.
    try {
      Set<Class<?>> missing = coreListenersMissing();
      if (!missing.isEmpty()) {
        builder.addWarning(new ServiceWarning(CORE_LISTENER_MISSING,
            coreListenerMissingMessage(CoreListeners.names(missing)), CORE_LISTENER_MISSING_FIX));
      }
    } catch (RuntimeException e) {
      builder.addWarning(new ServiceWarning(
          "vaadin/rule-failed",
          "core-listener check failed: " + e.getClass().getSimpleName() + ": " + e.getMessage(),
          "Inspect the service-init listeners of the VaadinService."));
    }
    // SB62 (CWE-636, CWE-285): an error view under a restriction is not shown to a visitor
    // that restriction denies - the listener aborts the error navigation instead.
    ErrorViewRestrictionCheck.check().peek(restricted -> restricted.forEach(finding ->
        builder.addWarning(new ServiceWarning(
            ERROR_VIEW_RESTRICTED,
            ErrorViewRestrictionCheck.message(finding),
            ERROR_VIEW_RESTRICTED_FIX))));
  }

  /**
   * Checks the rule {@link #CORE_LISTENER_MISSING} against the marks of the current
   * {@code VaadinService} (SC103).
   *
   * @return the required core listeners that did not mark the current service; empty also when
   *     there is no current service
   * @since 00.87.00
   */
  public static Set<Class<?>> coreListenersMissing() {
    VaadinService service = VaadinService.getCurrent();
    return service == null ? Set.of() : CoreListeners.missing(service);
  }

  /**
   * Checks the rule {@link #VERSION_ENFORCER_MISSING} against the current {@code VaadinService}.
   *
   * @return {@code true} when a {@code JCustosVersionStore} is registered and the current
   *     service carries no {@link VersionEnforcement} mark; {@code false} also when there is no
   *     current service
   * @since 00.85.00
   */
  public static boolean versionEnforcerMissing() {
    VaadinService service = VaadinService.getCurrent();
    return service != null
        && JCustosServiceResolver.findJCustosVersionStore().isPresent()
        && !VersionEnforcement.isRegistered(service);
  }

  /**
   * Checks whether a {@link SubjectIdResolver} can be resolved the way
   * {@code CurrentSubject.subjectIdOf(...)} resolves it at run time; shared with the
   * bootstrap finding {@link #NO_SUBJECT_ID_RESOLVER}.
   *
   * @return the message of {@link #NO_SUBJECT_ID_RESOLVER} when none can be resolved -
   *     none registered, or several - otherwise empty
   * @since 00.84.00
   */
  public static Optional<String> subjectIdResolverProblem() {
    String consequence = " Audit events and access contexts of the Vaadin stack identify a "
        + "subject by its identity handle (SimpleClassName@hash): it changes with every subject "
        + "object and cannot be correlated with the events of other sessions or adapters.";
    try {
      if (JCustosServiceResolver.findSubjectIdResolver().isPresent()) {
        return Optional.empty();
      }
      return Optional.of("No SubjectIdResolver is registered." + consequence);
    } catch (RuntimeException ambiguous) {
      return Optional.of("No SubjectIdResolver can be resolved ("
          + ambiguous.getClass().getSimpleName() + ", for instance several registered "
          + "implementations)." + consequence);
    }
  }

  /**
   * Message of {@link #LOGIN_ROUTE_UNRESOLVED}, shared with the bootstrap finding.
   *
   * @param routeName the unresolved login route name
   * @return the finding's message
   * @since 00.84.00
   */
  public static String loginRouteUnresolvedMessage(String routeName) {
    return "No route is registered under the login route name '" + routeName + "'. An "
        + "unauthenticated visitor of a restricted view is sent to the error view instead of "
        + "the login view.";
  }

  /**
   * Message of {@link #STEP_UP_ROUTE_UNRESOLVED}, shared with the bootstrap finding.
   *
   * @param routeName the unresolved step-up route name
   * @return the finding's message
   * @since 00.84.00
   */
  public static String stepUpRouteUnresolvedMessage(String routeName) {
    return "No route is registered under the step-up route name '" + routeName + "'. A "
        + "StepUpRequired decision sends the subject to the error view instead of a step-up "
        + "view.";
  }
}
