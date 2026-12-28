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
package eu.jsentinel.jcustos.dx.vaadin.bootstrap;

import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices;
import eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinSessionSubjectStore;
import eu.jsentinel.jcustos.components.SecuredVisibility.Requirement;
import eu.jsentinel.jcustos.components.SessionManagementScope;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.internal.GateClass;
import eu.jsentinel.jcustos.dx.internal.ServiceSource;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.dx.vaadin.diagnostics.ErrorViewRestrictionCheck;
import eu.jsentinel.jcustos.dx.vaadin.diagnostics.RouteNameCheck;
import eu.jsentinel.jcustos.dx.vaadin.diagnostics.VaadinDiagnosticContributor;
import eu.jsentinel.jcustos.dx.vaadin.routes.SecureRouteDiscovery;
import eu.jsentinel.jcustos.dx.vaadin.routes.SessionManagementContext;
import eu.jsentinel.jcustos.dx.vaadin.routes.SessionManagementRoute;
import eu.jsentinel.jcustos.dx.vaadin.routes.VaadinRouteContext;
import eu.jsentinel.jcustos.logout.vaadin.VaadinLogoutService;
import eu.jsentinel.jcustos.net.vaadin.SecurityHeaders;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.session.vaadin.CoreListeners;
import eu.jsentinel.jcustos.session.vaadin.VersionEnforcement;
import eu.jsentinel.jcustos.util.CapacityBound;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinServiceInitListener;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Package-private implementation of {@link VaadinJCustosBootstrap}.
 * <p>
 * Single-use: a second {@code install()} call throws. A second builder in the same JVM
 * whose configuration conflicts with the one already published into the process-global
 * Vaadin holders throws {@link IllegalStateException} before it changes anything (ER43).
 *
 * @since 00.72.00
 */
final class VaadinJCustosBootstrapImpl
    extends AbstractJCustosBootstrap<VaadinJCustosBootstrap>
    implements VaadinJCustosBootstrap {

  /**
   * SC015: {@code .sessions(s -> s.lifetimeBoundByToken())} on the Vaadin bootstrap, where it
   * has no effect (INFO).
   *
   * @since 00.87.00
   */
  static final String CODE_LIFETIME_DELEGATION_NOT_APPLICABLE =
      "vaadin/session-lifetime-delegation-not-applicable";

  /**
   * SL209: a deprecated route hint ({@code .afterLoginRoute(...)}, {@code .passwordResetRoute(...)})
   * that nothing in jCustos reads; WARNING, ERROR in STRICT.
   *
   * @since 00.87.00
   */
  static final String CODE_ROUTE_HINT_NOT_CONSUMED = "vaadin/route-hint-not-consumed";

  /**
   * SL080: a security response header of jCustos-vaadin switched off by configuration
   * ({@code jcustos.security-headers.*=off}); INFO in DEVELOPMENT, WARNING in
   * COMMUNITY_DEFAULTS and PRODUCTION, ERROR in STRICT (decision SL080-D2).
   *
   * @since 00.87.00
   */
  static final String CODE_SECURITY_HEADERS_DISABLED = "vaadin/security-headers-disabled";

  private Class<?> subjectType;
  private String loginRoute;
  private String stepUpRoute;
  private boolean securedComponents;
  private boolean sessionManagementView;
  private Requirement sessionManagementRequirement;
  private SessionManagementScope sessionManagementScope = SessionManagementScope.currentTenant();
  private boolean installed;

  private boolean discoverSecureRoutesEnabled;
  private SecureRouteDiscovery secureRouteDiscovery;

  private Class<?> errorView;
  private String afterLoginRoute;
  private String passwordResetRoute;

  @Override
  public VaadinJCustosBootstrap subjectType(Class<?> subjectType) {
    this.subjectType = Objects.requireNonNull(subjectType, "subjectType");
    return this;
  }

  @Override
  public VaadinJCustosBootstrap loginRoute(String route) {
    this.loginRoute = Objects.requireNonNull(route, "route");
    return this;
  }

  @Override
  public VaadinJCustosBootstrap stepUpRoute(String route) {
    this.stepUpRoute = Objects.requireNonNull(route, "route");
    return this;
  }

  @Override
  @Deprecated(since = "00.84.00", forRemoval = true)
  public VaadinJCustosBootstrap securedComponents() {
    this.securedComponents = true;
    return this;
  }

  @Override
  @SuppressWarnings("deprecation")
  public VaadinJCustosBootstrap sessionManagementView() {
    this.sessionManagementView = true;
    return this;
  }

  @Override
  public VaadinJCustosBootstrap sessionManagementView(Requirement requirement) {
    Objects.requireNonNull(requirement, "requirement");
    if (requirement.isEmpty()) {
      throw new IllegalArgumentException(
          "sessionManagementView(requirement) needs at least one role or permission; "
              + "an empty requirement would leave the route open to every visitor (JS-SEC-068)");
    }
    this.sessionManagementView = true;
    this.sessionManagementRequirement = requirement;
    return this;
  }

  @Override
  public VaadinJCustosBootstrap sessionManagementView(Requirement requirement,
                                                      SessionManagementScope scope) {
    Objects.requireNonNull(scope, "scope");
    sessionManagementView(requirement);
    this.sessionManagementScope = scope;
    return this;
  }

  @Override
  public VaadinJCustosBootstrap errorView(Class<?> errorViewClass) {
    // SL209 (CWE-684): only a HasErrorParameter<SecurityException> is ever shown for a denial
    this.errorView = VaadinRouteContext.requireSecurityErrorView(errorViewClass);
    return this;
  }

  @Override
  @Deprecated(since = "00.87.00", forRemoval = true)
  public VaadinJCustosBootstrap afterLoginRoute(String route) {
    this.afterLoginRoute = requireNonBlankRoute(route, "afterLoginRoute");
    return this;
  }

  @Override
  @Deprecated(since = "00.87.00", forRemoval = true)
  public VaadinJCustosBootstrap passwordResetRoute(String route) {
    this.passwordResetRoute = requireNonBlankRoute(route, "passwordResetRoute");
    return this;
  }

  private static String requireNonBlankRoute(String route, String name) {
    Objects.requireNonNull(route, name);
    if (route.isBlank()) {
      throw new IllegalArgumentException(name + " must not be blank");
    }
    return route;
  }

  @Override
  public VaadinJCustosBootstrap discoverSecureRoutes(boolean enabled) {
    this.discoverSecureRoutesEnabled = enabled;
    return this;
  }

  @Override
  public VaadinJCustosBootstrap discoverSecureRoutes(SecureRouteDiscovery discovery) {
    this.secureRouteDiscovery = Objects.requireNonNull(discovery, "discovery");
    this.discoverSecureRoutesEnabled = true;
    return this;
  }

  /**
   * Installs the configuration. SL119 (00.87.00, CWE-665, CWE-636): the body runs through
   * {@link #installAtomically}, as the REST bootstrap's has since ER46, so a refused start - the
   * {@code STRICT} gate, an extension that refuses the start, or any other
   * {@link RuntimeException} - puts every process-wide holder back: the services and flags of
   * the resolver (deny-by-default, login throttling, audit, login and step-up route names), the
   * subject store, and the Vaadin holders of {@link #captureAdapterState()}. Until 00.87.00 such
   * a start left the refused configuration in force behind the exception.
   */
  @Override
  public JCustosRuntime install() {
    if (installed) {
      throw new IllegalStateException("install() may only be called once on the same builder");
    }
    installed = true;

    // ER43 (CWE-1108): the Vaadin holders are process-global. A second bootstrap in the same
    // JVM with a different session store, revoke handler, access requirement or route hint is
    // refused here, before it changes any process-global state, so the first stays intact.
    rejectConflictingHolders();

    return installAtomically(this::installOnce);
  }

  /**
   * SL119: the Vaadin holders {@code install()} publishes into - the session-management
   * configuration, the store of the per-request revocation check, the route hints of
   * {@link VaadinRouteContext} and the assurance store of {@link VaadinAuthenticationAssurance}
   * - captured so a refused start can put them back. A holder is only touched when this install
   * changed it. Not undone: the session-destroy listener the security-key wiring adds to the
   * current {@code VaadinService}; it only forgets the assurance of an ended session.
   */
  @Override
  @SuppressWarnings("removal")
  protected Runnable captureAdapterState() {
    boolean managementPublished = SessionManagementContext.isPublished();
    SessionStore revocationStore = VaadinSessionRevocation.findSessionStore().orElse(null);
    Class<?> capturedErrorView = VaadinRouteContext.errorView().orElse(null);
    String capturedAfterLogin = VaadinRouteContext.afterLoginRoute().orElse(null);
    String capturedPasswordReset = VaadinRouteContext.passwordResetRoute().orElse(null);
    AuthenticationAssuranceStore assuranceStore =
        VaadinAuthenticationAssurance.store().orElse(null);
    return () -> {
      if (!managementPublished && SessionManagementContext.isPublished()) {
        SessionManagementContext.reset();
      }
      SessionStore currentRevocation = VaadinSessionRevocation.findSessionStore().orElse(null);
      if (currentRevocation != revocationStore) {
        VaadinSessionRevocation.useSessionStore(null);
        if (revocationStore != null) {
          VaadinSessionRevocation.useSessionStore(revocationStore);
        }
      }
      if (VaadinRouteContext.errorView().orElse(null) != capturedErrorView
          || !Objects.equals(VaadinRouteContext.afterLoginRoute().orElse(null), capturedAfterLogin)
          || !Objects.equals(VaadinRouteContext.passwordResetRoute().orElse(null),
              capturedPasswordReset)) {
        VaadinRouteContext.reset();
        if (capturedErrorView != null) {
          VaadinRouteContext.publishErrorView(capturedErrorView);
        }
        if (capturedAfterLogin != null) {
          VaadinRouteContext.publishAfterLoginRoute(capturedAfterLogin);
        }
        if (capturedPasswordReset != null) {
          VaadinRouteContext.publishPasswordResetRoute(capturedPasswordReset);
        }
      }
      if (VaadinAuthenticationAssurance.store().orElse(null) != assuranceStore) {
        if (assuranceStore == null) {
          VaadinAuthenticationAssurance.reset();
        } else {
          VaadinAuthenticationAssurance.useStore(assuranceStore);
        }
      }
    };
  }

  @SuppressWarnings("removal")
  private JCustosRuntime installOnce() {
    List<RegisteredJCustosService> services = new ArrayList<>();
    List<JCustosBootstrapWarning> warnings = new ArrayList<>();

    AuthenticationService<?, ?> authn = state.authenticationService();

    // The explicit service wins; otherwise the one registered through META-INF/services, as
    // the resolver finds it at run time. Until 00.84.00 an SPI-registered service was
    // reported as missing (ERROR) although the hint itself called the registration enough.
    applyAuthenticationAndAuthorization("VaadinSecurity.bootstrap()", services, warnings);

    if (loginRoute != null) {
      // JS-SEC-084 (CWE-684): .loginRoute(...) used to be discarded, so an application with a
      // differently named login view was still sent to "login" on Unauthenticated and landed
      // in RouteNotFoundError. The resolver is what AuthorizationListener, the lifetime
      // listener and the logout default consult.
      JCustosServiceResolver.setLoginRouteName(loginRoute);
      services.add(new RegisteredJCustosService(
          JCustosServiceResolver.class, String.class, ServiceSource.LOGIN_ROUTE.value(loginRoute),
          false));
    }
    if (subjectType != null && authn != null && authn.subjectType() != null
        && !subjectType.equals(authn.subjectType())) {
      // JS-SEC-084: .subjectType(...) now has a consumer - it is checked against the
      // authentication service instead of being silently dropped.
      warnings.add(new JCustosBootstrapWarning(
          Severity.WARNING,
          "bootstrap/subject-type-mismatch",
          ".subjectType(" + subjectType.getName() + ") differs from the authentication service's "
              + "subject type " + authn.subjectType().getName() + ".",
          "Remove .subjectType(...) or pass the type the AuthenticationService reports."));
    }
    if (stepUpRoute != null) {
      JCustosServiceResolver.setStepUpRouteName(stepUpRoute);
    }

    // R05-Rest (V00.76.10): the shared per-concern sub-builder consumption
    // (direct-set services, audit, sessions, roles, credentials, policies,
    // propagation, JWT) — identical across adapters — is hoisted into the base.
    applyCommonConfiguration(AdapterKind.VAADIN, services, warnings);

    // SC089 (CWE-1188): a development profile left in a production build
    checkProductionModeMismatch(warnings);

    // SB91 (CWE-636, CWE-613): the store alone does not enforce anything.
    noteVersionEnforcement(services, warnings);

    // SC103 (CWE-636, CWE-1188): without the core listeners of jCustos-vaadin nothing above is
    // enforced in the Vaadin layer.
    checkCoreListeners(warnings);

    // V00.73 (Prompt 012 / Konzept §8.5): deterministic SecureRoute
    // cross-validation if discovery is opt-in.
    crossCheckSecureRoutes(warnings);

    // JS-SEC-152 (CWE-636, CWE-285): the names the listener reroutes a denied visitor to
    // must resolve to registered routes.
    checkRerouteTargets(warnings);

    // SB62 (CWE-636, CWE-285): an error view under a restriction is never shown to a visitor
    // that restriction denies.
    checkErrorViews(warnings);

    // JS-SEC-097 (CWE-778, CWE-1041): after applyCommonConfiguration, so a resolver passed
    // through .sessions(s -> s.subjectIdResolver(...)) is already registered.
    checkSubjectIdResolver(warnings);

    // V00.73 (Prompt 009): auto-wire VaadinSessionSubjectStore as the
    // default SubjectStore when the consumer didn't register one.
    // Caller-provided SubjectStore (via SubjectStores.setSubjectStore
    // or @JCustosAutoService(SubjectStore.class)) always wins.
    if (SubjectStores.findSubjectStore().isEmpty()) {
      SubjectStore defaultStore = new VaadinSessionSubjectStore();
      SubjectStores.setSubjectStore(defaultStore);
      services.add(new RegisteredJCustosService(
          SubjectStore.class, defaultStore.getClass(), ServiceSource.DEFAULT.value(), true));
    } else {
      SubjectStore existing = SubjectStores.subjectStore();
      services.add(new RegisteredJCustosService(
          SubjectStore.class, existing.getClass(), ServiceSource.EXPLICIT.value(), false));
    }

    // JS-SEC-131 (CWE-613): store-backed sessions are revocable, with or without the
    // session-management view. The per-request check of SessionLifetimeListener reads the
    // store registered here, so a record that another node, a housekeeping job or an
    // administration tool marked REVOKED or removed ends the session on its next request.
    // Until 00.84.00 the store was registered only together with the view; an application
    // that kept its session inventory but built its own administration ran without the check.
    publishSessionStoreForRevocation(services);

    // SB26 (CWE-613): after the store is published - with neither a resolver nor a store a
    // logout of all sessions of a subject cannot find a single session.
    checkLogoutOfAllSessions(warnings);

    // SC015 (since 00.87.00): the declaration concerns REST tokens; Vaadin reads the lifetime
    // from its own session and keeps checking it
    if (state.sessionsConfigured() && state.sessionState().lifetimeBoundByToken()) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.INFO,
          CODE_LIFETIME_DELEGATION_NOT_APPLICABLE,
          ".sessions(s -> s.lifetimeBoundByToken()) has no effect on VaadinSecurity.bootstrap(): "
              + "the Vaadin adapter checks the session lifetime of its own sessions.",
          "Drop the call, or keep it for the REST bootstrap of the same application."));
    }

    // V00.73 (Prompt 008): SessionManagementView activation.
    // Validates the prerequisite (SessionStore present) and
    // publishes the store into SessionManagementContext so the
    // SessionManagementRoute can instantiate when Vaadin auto-
    // discovers it on the classpath.
    if (sessionManagementView) {
      var sessionStore = state.sessionState().sessionStore();
      if (sessionStore == null) {
        warnings.add(new JCustosBootstrapWarning(
            Severity.ERROR,
            "session-management-view-without-session-store",
            ".sessionManagementView() was set but no SessionStore is configured.",
            "Call .sessions(s -> s.storeBacked(yourSessionStore)) before .sessionManagementView()."));
      } else {
        // JS-SEC-068 (CWE-306): the route denies everyone until a requirement is
        // published. Opting in without one is a configuration error in PRODUCTION
        // and STRICT and a warning in DEVELOPMENT — never a silently open route.
        if (sessionManagementRequirement == null) {
          GateClass.BROKEN.warningIn(state.mode(),
              "session-management-view-without-requirement",
              ".sessionManagementView() was set without an access requirement; "
                  + "the route denies every subject.",
              "Call .sessionManagementView(SecuredVisibility.Requirement.permission(...)) "
                  + "(or .role(...)) so administrators can reach it.")
              .ifPresent(warnings::add);
        }
        if (sessionManagementScope.isAllTenants()) {
          // SC019 (CWE-639): an administration over every tenant stays visible
          warnings.add(new JCustosBootstrapWarning(
              Severity.WARNING,
              "session-management-view-all-tenants",
              "/session-management lists and revokes the sessions of every tenant.",
              "Use it for an operator who manages every tenant only; without a scope the route "
                  + "is limited to the administrator's tenant."));
        }
        SessionManagementContext.publish(sessionStore, null, sessionManagementRequirement,
            sessionManagementScope);
        services.add(new RegisteredJCustosService(
            SessionManagementRoute.class, SessionManagementRoute.class,
            ServiceSource.ACTIVATED.value(), false));
      }
    }

    // V00.74 (A2.1): publish the Vaadin route hints. SL209 (CWE-684): the error view is
    // registered for SecurityException by VaadinJCustosStarter.serviceInit(...); the two route
    // names have no reader, so they are reported instead of being listed as services.
    if (errorView != null) {
      VaadinRouteContext.publishErrorView(errorView);
      services.add(new RegisteredJCustosService(
          VaadinRouteContext.class, errorView, ServiceSource.ERROR_VIEW.value(), false));
    }
    if (afterLoginRoute != null) {
      VaadinRouteContext.publishAfterLoginRoute(afterLoginRoute);
      reportRouteHintNotConsumed(".afterLoginRoute(\"" + afterLoginRoute + "\")",
          "Implement navigateToApp() of your LoginView subclass and remove .afterLoginRoute(...).",
          warnings);
    }
    if (passwordResetRoute != null) {
      VaadinRouteContext.publishPasswordResetRoute(passwordResetRoute);
      reportRouteHintNotConsumed(".passwordResetRoute(\"" + passwordResetRoute + "\")",
          "Link the password-reset view from your login view and remove "
              + ".passwordResetRoute(...).",
          warnings);
    }

    // SL080 (CWE-1021, CWE-693): a security header switched off by configuration
    reportDisabledSecurityHeaders(warnings);

    // SA12-2-D1: editions learn the mode here and may add findings or refuse the start
    applyBootstrapExtensions(warnings);

    JCustosBootstrapMode mode = state.mode();

    if (mode == JCustosBootstrapMode.STRICT && warningsContainError(warnings)) {
      throw new JCustosBootstrapException(warnings);
    }

    // JS-SEC-084: loginRoute and subjectType are consumed above; the securedComponents opt-in
    // has no consumer (the secured components work without it) and is deprecated.
    discard(securedComponents);

    return new JCustosRuntime(services, warnings, mode);
  }

  /**
   * S9 (00.86.00): the Vaadin side of {@code .securityKeys(...)}. Publishes the assurance store
   * to {@link VaadinAuthenticationAssurance} - the bundle's, else the one already published,
   * else a new {@link InMemoryAuthenticationAssuranceStore} (session assurances are volatile by
   * design, open point 14) bounded by {@link #assuranceSessionLifetime()} (RF02) - so the
   * sign-in (S4a), the security-key components (S4b) and the step-up dialog record and read
   * proofs, and answers {@code VaadinAuthenticationAssurance::current} as the source of the role
   * withholding. The session-destroy cleanup is installed on the current {@code VaadinService};
   * without one (bootstrap outside a service init listener) the finding
   * {@code webauthn/assurance-cleanup-not-installed} asks the application to call
   * {@code VaadinAuthenticationAssurance.install(service)} itself - a WARNING since RF02, because
   * without the cleanup the assurances of ended sessions fill the bounded store until they age
   * out. It does not refuse {@code STRICT}: the bootstrap cannot see an {@code install} the
   * application makes later, and the store's age bound keeps a full store from refusing for
   * good.
   */
  @Override
  protected Optional<AdapterAssurance> adapterAssurance(WebAuthnServices bundle,
                                                        List<RegisteredJCustosService> services,
                                                        List<JCustosBootstrapWarning> warnings) {
    Optional<AuthenticationAssuranceStore> configured = bundle.assurances()
        .or(VaadinAuthenticationAssurance::store);
    AuthenticationAssuranceStore store = configured.orElseGet(() ->
        new InMemoryAuthenticationAssuranceStore(CapacityBound.DEFAULT_MAX_ENTRIES,
            assuranceSessionLifetime()));
    VaadinAuthenticationAssurance.useStore(store);
    services.add(new RegisteredJCustosService(AuthenticationAssuranceStore.class, store.getClass(),
        (configured.isPresent() ? ServiceSource.SECURITY_KEYS : ServiceSource.DEFAULT).value(),
        configured.isEmpty()));
    VaadinService service = VaadinService.getCurrent();
    if (service != null) {
      VaadinAuthenticationAssurance.install(service);
    } else {
      // RF02: a WARNING in every mode (was INFO); see the method comment for why not STRICT
      warnings.add(new JCustosBootstrapWarning(
          Severity.WARNING,
          SecurityKeyDiagnosticCodes.ASSURANCE_CLEANUP_NOT_INSTALLED,
          "No VaadinService is current at install(); the assurance of an ended session stays in "
              + "the bounded store until it ages out, and a store full of them refuses new "
              + "sign-ins until then.",
          "Call VaadinAuthenticationAssurance.install(event.getSource()) in your "
              + "VaadinServiceInitListener."));
    }
    return Optional.of(new AdapterAssurance(store, VaadinAuthenticationAssurance::current));
  }

  /**
   * SL080 (CWE-1021, CWE-693, decision SL080-D2): the security response headers the filter
   * {@code jcustos-security-headers} of jCustos-vaadin does not send because the configuration
   * switches them off ({@code jcustos.security-headers.<header>=off} or
   * {@code jcustos.security-headers.frame-ancestors=off}). Until the review of SL080 only one WARN
   * line per header and JVM recorded it, and the runtime report showed nothing. The
   * configuration is the one {@link SecurityHeaders#applied()} answers - the
   * initialiser runs, and a filter of {@code web.xml} is initialised, before the Vaadin servlet
   * and therefore before a bootstrap in a {@code VaadinServiceInitListener}. Nothing is
   * reported when neither has run.
   * <ul>
   *   <li>{@code vaadin/security-headers-disabled} - INFO in DEVELOPMENT, WARNING in
   *   COMMUNITY_DEFAULTS and PRODUCTION, ERROR in STRICT.</li>
   * </ul>
   */
  private void reportDisabledSecurityHeaders(List<JCustosBootstrapWarning> warnings) {
    List<String> disabled = SecurityHeaders.applied()
        .map(SecurityHeaders::disabled)
        .orElse(List.of());
    if (disabled.isEmpty()) {
      return;
    }
    List<String> keys = disabled.stream().map(SecurityHeaders::propertyOf).toList();
    GateClass.SECURE_DEFAULT_OFF.warningIn(state.mode(), CODE_SECURITY_HEADERS_DISABLED,
        "Responses of this application are sent without " + disabled
            + ": switched off by configuration " + keys + ".",
        "Remove the value 'off'. An application framed on purpose sets "
            + SecurityHeaders.FRAME_ANCESTORS_PROPERTY + " to 'self' or the framing origin; "
            + "behind a proxy that sets its own frame headers, let the proxy replace the "
            + "application's (docs/security/deployment/reverse-proxy.md).")
        .ifPresent(warnings::add);
  }

  /**
   * SC089 (CWE-1188, since 00.87.00): jCustos in {@code DEVELOPMENT} while Vaadin runs in
   * production mode - typically {@code developmentDefaults()} kept in a production build. The
   * mode downgrades diagnostics; nothing used to name the contradiction.
   * <ul>
   *   <li>{@value VaadinProductionModeCheck#CODE_DEVELOPMENT_MODE_IN_PRODUCTION} - WARNING in
   *   every mode it can occur in (only {@code DEVELOPMENT}); logged at start with the other
   *   findings, so the health check is {@code DEGRADED}. The start is not refused.</li>
   *   <li>{@value VaadinProductionModeCheck#CODE_CHECK_UNAVAILABLE} - INFO when no service is
   *   current and the system property does not report production mode ({@code false} included):
   *   skipped, not passed; {@code VaadinJCustosStarter.serviceInit(...)} repeats the check.</li>
   * </ul>
   * {@code COMMUNITY_DEFAULTS} is left to {@code bootstrap/mode-defaulted} (SL120), so a defaulted
   * mode is reported once.
   */
  private void checkProductionModeMismatch(List<JCustosBootstrapWarning> warnings) {
    if (state.mode() != JCustosBootstrapMode.DEVELOPMENT) {
      VaadinProductionModeCheck.pending(false);
      return;
    }
    VaadinProductionModeCheck.VaadinMode vaadinMode = VaadinProductionModeCheck.detect();
    VaadinProductionModeCheck.pending(vaadinMode == VaadinProductionModeCheck.VaadinMode.UNKNOWN);
    if (vaadinMode == VaadinProductionModeCheck.VaadinMode.PRODUCTION) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.WARNING,
          VaadinProductionModeCheck.CODE_DEVELOPMENT_MODE_IN_PRODUCTION,
          "Vaadin runs in production mode, but jCustos runs in DEVELOPMENT: diagnostics are "
              + "downgraded (allow-by-omission, security-key and error-view findings).",
          "Use VaadinJCustosStarter.productionDefaults() or .strictDefaults(), or call "
              + ".mode(JCustosBootstrapMode.PRODUCTION)."));
    } else if (vaadinMode == VaadinProductionModeCheck.VaadinMode.UNKNOWN) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.INFO,
          VaadinProductionModeCheck.CODE_CHECK_UNAVAILABLE,
          "jCustos runs in DEVELOPMENT, and no VaadinService is current at install(): whether "
              + "Vaadin runs in production mode could not be checked.",
          "Install the bootstrap in a VaadinServiceInitListener, or switch to a production "
              + "profile before going live; VaadinJCustosStarter.serviceInit(...) repeats the "
              + "check."));
    }
    // development on both sides - nothing to report
  }

  /**
   * SL209 (CWE-684): {@code .afterLoginRoute(...)} and {@code .passwordResetRoute(...)} are
   * published to {@link VaadinRouteContext}, but no class of jCustos reads them. Until 00.87.00
   * both were listed among the registered services, so the runtime report claimed an effect
   * that did not exist.
   * <ul>
   *   <li>{@code vaadin/route-hint-not-consumed} - WARNING; ERROR in STRICT.</li>
   * </ul>
   */
  private void reportRouteHintNotConsumed(String option, String fix,
                                          List<JCustosBootstrapWarning> warnings) {
    GateClass.UNSAFE.warningIn(state.mode(), CODE_ROUTE_HINT_NOT_CONSUMED,
        option + " is deprecated and has no effect: no class of jCustos reads the route.",
        fix).ifPresent(warnings::add);
  }

  /**
   * ER43 (CWE-1108): checks every process-global Vaadin holder this {@code install()} publishes
   * into - {@link VaadinSessionRevocation}, {@link SessionManagementContext} and
   * {@link VaadinRouteContext} - before anything is changed. Publishing what is already
   * published passes, so the same configuration may be installed twice; a different value
   * throws the holder's {@link IllegalStateException}. Until 00.87.00 the second bootstrap
   * replaced the first one's values silently, and {@code /session-management} of the first
   * application listed the sessions of the second.
   */
  private void rejectConflictingHolders() {
    SessionStore sessionStore = state.sessionState().sessionStore();
    if (sessionStore != null) {
      if (sessionManagementView) {
        SessionManagementContext.requireCompatible(sessionStore, null, sessionManagementRequirement,
            sessionManagementScope);
      } else {
        VaadinSessionRevocation.requireCompatibleSessionStore(sessionStore);
      }
    }
    VaadinRouteContext.requireCompatible(errorView, afterLoginRoute, passwordResetRoute);
  }

  /**
   * Registers the {@code SessionStore} of {@code .sessions(s -> s.storeBacked(...))} with
   * {@link VaadinSessionRevocation} (JS-SEC-131, CWE-613). Without a configured store
   * nothing is registered and nothing is cleared: an application may have called
   * {@link VaadinSessionRevocation#useSessionStore} itself.
   */
  private void publishSessionStoreForRevocation(List<RegisteredJCustosService> services) {
    SessionStore sessionStore = state.sessionState().sessionStore();
    if (sessionStore == null) {
      return;
    }
    VaadinSessionRevocation.useSessionStore(sessionStore);
    services.add(new RegisteredJCustosService(
        VaadinSessionRevocation.class, sessionStore.getClass(),
        ServiceSource.SESSION_REVOCATION.value(), false));
  }

  /** Key of the finding {@link #checkLogoutOfAllSessions(List)} reports (SB26). */
  static final String LOGOUT_ALL_SESSIONS_INEFFECTIVE = "logout/all-sessions-ineffective";

  /**
   * SB26 (CWE-613, CWE-684): {@code VaadinLogoutService} ends the sessions of a subject for
   * {@code LogoutScope.AllSessionsOfSubject} on this node through a {@code SubjectIdResolver}
   * and on every node through the session store registered with
   * {@link VaadinSessionRevocation}. With neither, such a call throws
   * {@link IllegalStateException}.
   * <ul>
   *   <li>{@code logout/all-sessions-ineffective} - WARNING in every mode, never an ERROR: the
   *       scope is optional, and an application that never logs a subject out everywhere needs
   *       neither. Reported only for a registered {@code VaadinLogoutService}; a custom
   *       {@code LogoutService} ends sessions its own way.</li>
   * </ul>
   */
  private void checkLogoutOfAllSessions(List<JCustosBootstrapWarning> warnings) {
    boolean vaadinLogout;
    try {
      vaadinLogout = JCustosServiceResolver.findLogoutService()
          .filter(VaadinLogoutService.class::isInstance).isPresent();
    } catch (RuntimeException ambiguous) {
      return;
    }
    if (!vaadinLogout || VaadinSessionRevocation.subjectIdResolverAvailable()
        || VaadinSessionRevocation.findSessionStore().isPresent()) {
      return;
    }
    warnings.add(new JCustosBootstrapWarning(
        Severity.WARNING,
        LOGOUT_ALL_SESSIONS_INEFFECTIVE,
        "VaadinLogoutService cannot log a subject out of all sessions: no SubjectIdResolver "
            + "identifies the subject's sessions on this node and no session store is registered "
            + "to revoke them on every node. logout(subject, AllSessionsOfSubject) throws "
            + "IllegalStateException.",
        "Register a SubjectIdResolver (.sessions(s -> s.subjectIdResolver(...))) and, for more "
            + "than one node, configure .sessions(s -> s.storeBacked(sessionStore))."));
  }

  @SuppressWarnings("unused")
  private static void discard(Object ignored) {
    // intentional no-op
  }

  /**
   * JS-SEC-097 (CWE-778, CWE-1041): without a {@code SubjectIdResolver} the Vaadin stack
   * identifies a subject by its identity handle ({@code SimpleClassName@hash}) - in
   * navigation and action audit events, session events, the login rotation and the
   * contexts the policies see. The handle never leaks the subject's {@code toString()}, but
   * it changes with every subject object and correlates with nothing outside the session
   * (decision F06 of 2026-11-17).
   * <ul>
   *   <li>{@code audit/no-subject-id-resolver} - WARNING; ERROR in STRICT, so a STRICT
   *       application without a resolver does not boot.</li>
   * </ul>
   */
  /**
   * SB91 (CWE-636, CWE-613): the bootstrap registers the {@code JCustosVersionStore}, but only
   * a {@code JCustosVersionEnforcerListener} compares the login snapshot with it. In the
   * documented order {@code VaadinJCustosStarter.serviceInit(...)} installs the listener after
   * {@code install()}, so a missing listener is not a finding here - the diagnostics
   * ({@code vaadin/version-enforcer-missing}) and the first login report it. The runtime report
   * carries the hint {@code vaadin/version-enforcement-needs-listener} (INFO) next to the store,
   * unless the current service already has the listener.
   */
  private static void noteVersionEnforcement(List<RegisteredJCustosService> services,
                                             List<JCustosBootstrapWarning> warnings) {
    boolean storeRegistered = services.stream()
        .anyMatch(service -> service.spi() == JCustosVersionStore.class);
    if (!storeRegistered) {
      return;
    }
    VaadinService current = VaadinService.getCurrent();
    if (current != null && VersionEnforcement.isRegistered(current)) {
      return;
    }
    warnings.add(new JCustosBootstrapWarning(
        Severity.INFO,
        VaadinDiagnosticContributor.VERSION_ENFORCEMENT_NEEDS_LISTENER,
        VaadinDiagnosticContributor.VERSION_ENFORCEMENT_NEEDS_LISTENER_MESSAGE,
        VaadinDiagnosticContributor.VERSION_ENFORCER_MISSING_FIX));
  }

  /**
   * SC103 (CWE-636, CWE-1188): route authorisation, deny-by-default, the session lifetime and
   * revocation checks and the SB65 refusal are enforced only by the core listeners that
   * {@code jCustos-vaadin} registers through {@code META-INF/services}. A merged jar that lost
   * that file, or an {@code Instantiator} that leaves the service-loader listeners out, started
   * without them and without a finding. Inside {@code serviceInit} the listeners are read a
   * second time from the service's {@code Instantiator} - the source {@code VaadinService.init()}
   * used - so the check depends neither on the order of the listeners nor on a mark already set:
   * <ul>
   *   <li>{@code vaadin/core-listener-missing} - a required listener is absent: WARNING, ERROR
   *       in STRICT and PRODUCTION; only {@code VaadinAuditCorrelation} absent: WARNING.</li>
   *   <li>{@code vaadin/core-listener-duplicate} - a core listener is registered twice:
   *       WARNING.</li>
   *   <li>{@code vaadin/core-listener-check-unavailable} - INFO without a current service
   *       ({@code ServletContextListener}, {@code main}); the starter's guard and the diagnostics
   *       cover that case.</li>
   * </ul>
   * Only the classes of the listeners are read; their {@code serviceInit} is not called. The
   * listeners are not the instances {@code VaadinService.init()} used, though: the default
   * {@code Instantiator} loads them again through the {@code ServiceLoader}, so the constructor
   * of every service-init listener of the application runs a second time here. Constructors of
   * service-init listeners must therefore be free of side effects - their work belongs in
   * {@code serviceInit}.
   */
  private void checkCoreListeners(List<JCustosBootstrapWarning> warnings) {
    VaadinService service = VaadinService.getCurrent();
    if (service == null || service.getInstantiator() == null) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.INFO,
          VaadinDiagnosticContributor.CORE_LISTENER_CHECK_UNAVAILABLE,
          "No VaadinService is current at bootstrap, so the core listeners of jCustos-vaadin "
              + "were not checked against the service-init listeners.",
          "Call install() from a VaadinServiceInitListener, or let "
              + "VaadinJCustosStarter.serviceInit(...) install its guard (Part.CORE_LISTENER_GUARD)."));
      return;
    }
    List<VaadinServiceInitListener> listeners =
        service.getInstantiator().getServiceInitListeners().toList();
    Set<Class<?>> missing = CoreListeners.missingFrom(listeners.stream());
    Set<Class<?>> missingRecommended = CoreListeners.missingRecommendedFrom(listeners.stream());
    if (!missing.isEmpty() || !missingRecommended.isEmpty()) {
      Set<Class<?>> all = new LinkedHashSet<>(missing);
      all.addAll(missingRecommended);
      (missing.isEmpty() ? GateClass.ADVISORY : GateClass.BROKEN).warningIn(state.mode(),
          VaadinDiagnosticContributor.CORE_LISTENER_MISSING,
          VaadinDiagnosticContributor.coreListenerMissingMessage(CoreListeners.names(all)),
          VaadinDiagnosticContributor.CORE_LISTENER_MISSING_FIX).ifPresent(warnings::add);
    }
    Set<Class<?>> duplicates = CoreListeners.duplicatesFrom(listeners.stream());
    if (!duplicates.isEmpty()) {
      GateClass.ADVISORY.warningIn(state.mode(),
          VaadinDiagnosticContributor.CORE_LISTENER_DUPLICATE,
          "The core listeners " + CoreListeners.names(duplicates) + " are registered more than "
              + "once on this VaadinService; each runs its checks and their audit once per "
              + "registration.",
          "Register each core listener once: keep it only in META-INF/services of jCustos-vaadin "
              + "and do not add it in an own Instantiator or listener.").ifPresent(warnings::add);
    }
  }

  private void checkSubjectIdResolver(List<JCustosBootstrapWarning> warnings) {
    VaadinDiagnosticContributor.subjectIdResolverProblem().ifPresent(message ->
        GateClass.UNSAFE.warningIn(state.mode(),
            VaadinDiagnosticContributor.NO_SUBJECT_ID_RESOLVER,
            message,
            VaadinDiagnosticContributor.NO_SUBJECT_ID_RESOLVER_FIX).ifPresent(warnings::add));
  }

  /**
   * JS-SEC-152 (CWE-636, CWE-285): {@code AuthorizationListener} answers
   * {@code Unauthenticated} with a reroute to the login route name and
   * {@code StepUpRequired} with a reroute to the step-up route name. Vaadin ignores a
   * reroute to a name no route is registered under, so the listener falls back to the
   * error view - safe, but the visitor never reaches the login or step-up screen.
   * <ul>
   *   <li>{@code vaadin/login-route-unresolved} - WARNING; ERROR in STRICT and PRODUCTION.</li>
   *   <li>{@code vaadin/step-up-route-unresolved} - WARNING; ERROR in STRICT and PRODUCTION
   *       when the name was configured explicitly ({@code .stepUpRoute(...)} or
   *       {@code JCustosServiceResolver.setStepUpRouteName}). An application that never
   *       configured a step-up route and issues no step-up decision keeps the default name
   *       {@code "step-up"} without a view; that stays a WARNING in every mode, so STRICT
   *       does not force an unused view into existence.</li>
   *   <li>{@code vaadin/route-check-unavailable} - INFO when the route registry cannot be
   *       read where {@code install()} runs; the two checks are then skipped. That is the
   *       case outside a service - a {@code ServletContextListener}, a {@code main} method -
   *       not inside {@code VaadinServiceInitListener.serviceInit}, where the service is the
   *       current instance and both checks run.</li>
   * </ul>
   */
  private void checkRerouteTargets(List<JCustosBootstrapWarning> warnings) {
    String login = JCustosServiceResolver.loginRouteName();
    RouteNameCheck.Result loginResult = RouteNameCheck.check(login);
    if (loginResult == RouteNameCheck.Result.UNAVAILABLE) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.INFO,
          "vaadin/route-check-unavailable",
          "The Vaadin route registry could not be read at bootstrap, so the login route '"
              + login + "' and the step-up route '" + JCustosServiceResolver.stepUpRouteName()
              + "' were not checked against the registered routes.",
          "Nothing to do if both routes exist. To have them checked, call install() from a "
              + "VaadinServiceInitListener - the service is current there - or run "
              + "JCustosDiagnostics.inspect() once a VaadinService is current."));
      return;
    }
    if (loginResult == RouteNameCheck.Result.UNREGISTERED) {
      GateClass.BROKEN.warningIn(state.mode(),
          VaadinDiagnosticContributor.LOGIN_ROUTE_UNRESOLVED,
          VaadinDiagnosticContributor.loginRouteUnresolvedMessage(login),
          VaadinDiagnosticContributor.LOGIN_ROUTE_UNRESOLVED_FIX).ifPresent(warnings::add);
    }
    String stepUp = JCustosServiceResolver.stepUpRouteName();
    if (RouteNameCheck.check(stepUp) == RouteNameCheck.Result.UNREGISTERED) {
      boolean configured = JCustosServiceResolver.findStepUpRouteName().isPresent();
      // an unconfigured default name is worth knowing, never a reason to refuse the start
      (configured ? GateClass.BROKEN : GateClass.ADVISORY).warningIn(state.mode(),
          VaadinDiagnosticContributor.STEP_UP_ROUTE_UNRESOLVED,
          VaadinDiagnosticContributor.stepUpRouteUnresolvedMessage(stepUp),
          VaadinDiagnosticContributor.STEP_UP_ROUTE_UNRESOLVED_FIX).ifPresent(warnings::add);
    }
  }

  /**
   * SB62 (CWE-636, CWE-285): {@code AuthorizationListener} enforces a restriction on an error
   * view and on every layout it is rendered in, on the error navigation as well. A visitor
   * that restriction denies is not shown the error view; the listener aborts the error
   * navigation and Vaadin shows its built-in error page.
   * <ul>
   *   <li>{@code vaadin/error-view-restricted} - one finding per restricted error view;
   *       WARNING, ERROR in STRICT and PRODUCTION.</li>
   * </ul>
   * The registry check is skipped when the route registry cannot be read where
   * {@code install()} runs; the login route check reports that case as
   * {@code vaadin/route-check-unavailable}. The error view of {@code .errorView(...)} is checked
   * in any case (SL209): the starter registers it only after {@code install()}.
   */
  private void checkErrorViews(List<JCustosBootstrapWarning> warnings) {
    List<ErrorViewRestrictionCheck.RestrictedErrorView> restricted = new ArrayList<>(
        ErrorViewRestrictionCheck.check().fold(found -> found, unreadable -> List.of()));
    // SL209: the error view of .errorView(...) is registered only later, by the starter
    if (errorView != null && restricted.stream().noneMatch(r -> r.errorView() == errorView)) {
      restricted.addAll(ErrorViewRestrictionCheck.check(List.of(errorView)));
    }
    restricted.forEach(finding ->
        GateClass.BROKEN.warningIn(state.mode(),
            VaadinDiagnosticContributor.ERROR_VIEW_RESTRICTED,
            ErrorViewRestrictionCheck.message(finding),
            VaadinDiagnosticContributor.ERROR_VIEW_RESTRICTED_FIX).ifPresent(warnings::add));
  }

  /**
   * Konzept §8.5 deterministic SecureRoute cross-validation.
   * Only runs when {@code .discoverSecureRoutes(true)} or a custom
   * {@link SecureRouteDiscovery} was configured. Without opt-in,
   * emits {@code secure-route/discovery-disabled} (INFO).
   */
  private void crossCheckSecureRoutes(List<JCustosBootstrapWarning> warnings) {
    // JS-SEC-024 (CWE-862): the deny-by-default startup safety-net must fire whenever
    // deny-by-default is enabled — independent of the @SecureRoute discovery opt-in.
    // Otherwise STRICT boots green while un-annotated routes would only be denied at first
    // navigation, contradicting setDenyByDefault's "surface at boot" contract. Uses the
    // explicit discovery if set, else the default impl (no-op when none is on the classpath).
    if (JCustosServiceResolver.isDenyByDefault()) {
      SecureRouteDiscovery denyDiscovery = secureRouteDiscovery != null
          ? secureRouteDiscovery
          : tryLoadDefaultDiscovery();
      if (denyDiscovery != null && !denyDiscovery.routesAvailable()) {
        // RF (exit-review, RF03): discovery could not read the route registry (e.g. no
        // active VaadinService at bootstrap). An empty result must NOT be trusted as
        // "no un-annotated routes" — that would let STRICT boot green while every
        // un-annotated route is denied only at first navigation. Surface it loudly.
        warnings.add(new JCustosBootstrapWarning(
            Severity.ERROR,
            "deny-by-default/discovery-unavailable",
            "deny-by-default is enabled but the Vaadin route registry could not be read at "
                + "bootstrap, so un-annotated routes cannot be surfaced now.",
            "Run VaadinSecurity.bootstrap().install() where a VaadinService is active (e.g. from "
                + "a VaadinServiceInitListener), or pass an explicit SecureRouteDiscovery."));
      } else if (denyDiscovery != null) {
        denyDiscovery.discoverUnannotatedRouteNames().forEach(routeName ->
            warnings.add(new JCustosBootstrapWarning(
                Severity.ERROR,
                "deny-by-default/unannotated-route",
                "Route " + routeName + " has no security annotation and is not @PublicRoute; "
                    + "deny-by-default will deny all navigation to it.",
                "Add a restriction annotation (@RequiresRole / @RequiresPermission / "
                    + "@SecureRoute), or mark it @PublicRoute if it is intentionally public.")));
      }
    }

    if (!discoverSecureRoutesEnabled) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.INFO,
          "secure-route/discovery-disabled",
          "@SecureRoute(policy=...) cross-validation is opt-in; deterministic STRICT checks are disabled.",
          "Call .discoverSecureRoutes(true) to enable Vaadin-router-based discovery."));
      return;
    }
    SecureRouteDiscovery discovery = secureRouteDiscovery != null
        ? secureRouteDiscovery
        : tryLoadDefaultDiscovery();
    if (discovery == null) {
      // discovery requested but no impl available — STRICT still
      // benefits, but at least surface the diagnostic
      warnings.add(new JCustosBootstrapWarning(
          Severity.ERROR,
          "secure-route/discovery-unavailable",
          ".discoverSecureRoutes(true) was set, but no SecureRouteDiscovery implementation is on the classpath.",
          "Add security-vaadin-starter, or pass an explicit SecureRouteDiscovery via .discoverSecureRoutes(impl)."));
      return;
    }
    java.util.Set<String> knownNames = state.policyState().knownPolicyNames();
    discovery.discoverPolicyNames().forEach(policyName -> {
      if (!knownNames.contains(policyName)) {
        warnings.add(new JCustosBootstrapWarning(
            Severity.ERROR,
            "secure-route/unknown-policy",
            "@SecureRoute(policy=\"" + policyName
                + "\") references an unknown policy.",
            "Register the policy via .policies(p -> p.register(Policy.named(\""
                + policyName + "\")...)), or fix the @SecureRoute annotation."));
      }
    });
    // R035: a constraint-less @SecureRoute is fail-closed to "any authenticated
    // subject" (safe), but a missing constraint is often an oversight — surface
    // it as a non-fatal advisory (WARNING, not STRICT-ERROR, so a deliberate
    // authenticated-only route is not blocked).
    discovery.discoverConstraintlessRouteNames().forEach(routeName ->
        warnings.add(new JCustosBootstrapWarning(
            Severity.WARNING,
            "secure-route/no-constraints",
            "@SecureRoute on " + routeName + " declares no roles, permissions or "
                + "policy; it grants any authenticated subject.",
            "Add roles/permissions/policy to restrict further, or keep it if an "
                + "authenticated-only route is intended.")));
  }

  private static SecureRouteDiscovery tryLoadDefaultDiscovery() {
    try {
      Class<?> defaultImpl = Class.forName(
          "eu.jsentinel.jcustos.starter.routes.VaadinRouterSecureRouteDiscovery");
      return (SecureRouteDiscovery) defaultImpl.getDeclaredConstructor().newInstance();
    } catch (ReflectiveOperationException ignored) {
      return null;
    }
  }
}
