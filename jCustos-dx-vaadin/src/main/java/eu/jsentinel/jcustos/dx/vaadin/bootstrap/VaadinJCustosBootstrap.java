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

import eu.jsentinel.jcustos.dx.bootstrap.CommonJCustosBootstrap;

/**
 * Vaadin-specific fluent bootstrap. Entry point:
 * {@link VaadinSecurity#bootstrap()}.
 *
 * @since 00.72.00
 */
public interface VaadinJCustosBootstrap
    extends CommonJCustosBootstrap<VaadinJCustosBootstrap> {

  /**
   * Records the configured subject type. Optional. Since 00.84.00 (JS-SEC-084) it
   * is checked against the authentication service's subject type at
   * {@code install()}; a mismatch is reported as
   * {@code bootstrap/subject-type-mismatch}.
   *
   * @param subjectType non-null subject Class
   * @return this builder
   */
  VaadinJCustosBootstrap subjectType(Class<?> subjectType);

  /**
   * Records the application's login route name. Optional. Since 00.84.00
   * (JS-SEC-084) {@code install()} publishes it through
   * {@code JCustosServiceResolver.setLoginRouteName}, so the authorisation
   * listener, the session-lifetime listener and the logout default send
   * unauthenticated or expired users to this route instead of {@code "login"}.
   * <p>
   * The name has to resolve to a registered route (JS-SEC-152). Where the route
   * registry is readable, {@code install()} reports a name without a route as
   * {@code vaadin/login-route-unresolved} - a warning, and an error in STRICT and
   * PRODUCTION. At run time the listener sends the visitor to the error view when
   * the login route does not resolve.
   *
   * @param route non-null route name (e.g. {@code "signin"})
   * @return this builder
   */
  VaadinJCustosBootstrap loginRoute(String route);

  /**
   * Configures the step-up authentication route. Forwarded to
   * {@code JCustosServiceResolver.setStepUpRouteName(...)}.
   * <p>
   * A view has to be registered under the name (JS-SEC-152). Where the route
   * registry is readable, {@code install()} reports a configured name without a
   * route as {@code vaadin/step-up-route-unresolved} - a warning, and an error in
   * STRICT and PRODUCTION. Without this call the default name {@code "step-up"}
   * applies; a missing view is then a warning in every mode. At run time a
   * {@code StepUpRequired} decision ends in the error view when the step-up route
   * does not resolve.
   *
   * @param route non-blank route name
   * @return this builder
   */
  VaadinJCustosBootstrap stepUpRoute(String route);

  /**
   * Marks the bootstrap as opting into the secured-UI components.
   *
   * @return this builder
   * @deprecated since 00.84.00 (JS-SEC-084): the flag never had a consumer - the
   *     secured components work without an opt-in. The method is a no-op and will
   *     be removed in a later release.
   */
  @Deprecated(since = "00.84.00", forRemoval = true)
  VaadinJCustosBootstrap securedComponents();

  /**
   * Opts into the framework's {@code SessionManagementRoute} without an
   * access requirement. Since 00.84.00 the route then denies every
   * subject and the bootstrap reports
   * {@code session-management-view-without-requirement} (an error in
   * PRODUCTION and STRICT) — use
   * {@link #sessionManagementView(eu.jsentinel.jcustos.components.SecuredVisibility.Requirement)}.
   *
   * @return this builder
   * @deprecated since 00.84.00; pass the requirement (JS-SEC-068, CWE-306)
   */
  @Deprecated(since = "00.84.00")
  VaadinJCustosBootstrap sessionManagementView();

  /**
   * Opts into the framework's {@code SessionManagementRoute} and names
   * the roles and permissions a subject must hold to open it and to
   * revoke sessions from it (JS-SEC-068, CWE-306). Requires a
   * store-backed session configuration.
   *
   * @param requirement non-empty roles/permissions requirement
   * @return this builder
   * @throws UnsupportedOperationException from the default method; every
   *     shipped implementation overrides it
   * @since 00.84.00
   */
  default VaadinJCustosBootstrap sessionManagementView(
      eu.jsentinel.jcustos.components.SecuredVisibility.Requirement requirement) {
    throw new UnsupportedOperationException(
        "sessionManagementView(Requirement) is not supported by " + getClass().getName());
  }

  /**
   * As {@link #sessionManagementView(eu.jsentinel.jcustos.components.SecuredVisibility.Requirement)},
   * with the scope of the route (SC019, CWE-639). Without a scope the route is limited to the
   * signed-in administrator's tenant; an operator who manages every tenant passes
   * {@code SessionManagementScope.allTenants()}, which the bootstrap reports as the warning
   * {@code session-management-view-all-tenants}.
   *
   * @param requirement non-empty roles/permissions requirement
   * @param scope       whose sessions the route lists and may revoke; non-null
   * @return this builder
   * @throws UnsupportedOperationException from the default method; every
   *     shipped implementation overrides it
   * @since 00.87.00
   */
  @eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi
  default VaadinJCustosBootstrap sessionManagementView(
      eu.jsentinel.jcustos.components.SecuredVisibility.Requirement requirement,
      eu.jsentinel.jcustos.components.SessionManagementScope scope) {
    throw new UnsupportedOperationException(
        "sessionManagementView(Requirement, SessionManagementScope) is not supported by "
            + getClass().getName());
  }

  /**
   * V00.74: Configures the error view a denied navigation is shown. The authorisation listener
   * answers a denial with a reroute to the error view for {@link SecurityException}; the class
   * is published to {@link eu.jsentinel.jcustos.dx.vaadin.routes.VaadinRouteContext}, and
   * {@code VaadinJCustosStarter.serviceInit(...)} registers it as that error view (part
   * {@code ACCESS_DENIED_VIEW}). Without this option the starter registers its
   * {@code JCustosAccessDeniedView}, which answers 403; an error view of the application for
   * {@code SecurityException} takes precedence over both. An application that does not use the
   * starter registers the view itself, for example with
   * {@code RouteConfiguration.forApplicationScope()}, or lets Vaadin find it on the class path.
   * <p>
   * SL209 (since 00.87.00, CWE-684): the class must be a non-abstract {@code Component}
   * implementing {@code HasErrorParameter<SecurityException>}; another class is refused at once
   * with {@link IllegalArgumentException}. Until 00.87.00 the class was published, reported as a
   * registered service and never read, so a denial still showed Vaadin's
   * {@code InternalServerError}. The view must carry no restriction and must not be rendered in
   * a restricted layout; the bootstrap reports such a view as {@code vaadin/error-view-restricted}
   * (SB62).
   *
   * @param errorViewClass non-null error view class
   * @return this builder
   * @throws IllegalArgumentException if the class is no {@code HasErrorParameter<SecurityException>}
   *     component (SL209)
   * @since 00.74.00
   */
  VaadinJCustosBootstrap errorView(Class<?> errorViewClass);

  /**
   * V00.74: Records a route name to navigate to after a successful login.
   *
   * @param route non-blank route name (without leading slash)
   * @return this builder
   * @since 00.74.00
   * @deprecated since 00.87.00, for removal (SL209, decision SL209-D1): nothing in jCustos reads
   *     the route - the login view's {@code navigateToApp()} decides where a successful login
   *     leads. Until 00.87.00 the route was reported as a registered service; now
   *     {@code install()} reports {@code vaadin/route-hint-not-consumed} (WARNING, ERROR in
   *     STRICT) and the route is no longer listed among the services. The value is still
   *     published to {@code VaadinRouteContext} for application code that reads it.
   */
  @Deprecated(since = "00.87.00", forRemoval = true)
  VaadinJCustosBootstrap afterLoginRoute(String route);

  /**
   * V00.74: Records the route name of the password-reset view.
   *
   * @param route non-blank route name (without leading slash)
   * @return this builder
   * @since 00.74.00
   * @deprecated since 00.87.00, for removal (SL209, decision SL209-D1): no login view of jCustos
   *     links the route - the application links its password-reset view itself. Until 00.87.00
   *     the route was reported as a registered service; now {@code install()} reports
   *     {@code vaadin/route-hint-not-consumed} (WARNING, ERROR in STRICT) and the route is no
   *     longer listed among the services. The value is still published to
   *     {@code VaadinRouteContext} for application code that reads it.
   */
  @Deprecated(since = "00.87.00", forRemoval = true)
  VaadinJCustosBootstrap passwordResetRoute(String route);

  /**
   * V00.73 (Konzept §8.5): opt into bootstrap-time discovery of
   * {@code @SecureRoute}-annotated classes. With {@code true}, the
   * default {@code VaadinRouterSecureRouteDiscovery} is used to
   * enumerate routes; the bootstrap then cross-checks every
   * {@code @SecureRoute(policy="…")} against the policy names
   * registered via {@code .policies(...)}. Mismatches surface as
   * {@code secure-route/unknown-policy} (STRICT throws).
   *
   * <p>Default: {@code false} — preserves V00.72 runtime-only
   * behaviour. When disabled, the bootstrap logs INFO
   * {@code secure-route/discovery-disabled}.
   *
   * @param enabled {@code true} to enable
   * @return this builder
   */
  VaadinJCustosBootstrap discoverSecureRoutes(boolean enabled);

  /**
   * V00.73 (Konzept §8.5): escape hatch — registers a custom
   * {@link eu.jsentinel.jcustos.dx.vaadin.routes.SecureRouteDiscovery}
   * instead of the default {@code VaadinRouterSecureRouteDiscovery}.
   * Useful for lazy-loading setups that do not have Vaadin's
   * {@code RouteConfiguration} available at install-time. Implies
   * {@code .discoverSecureRoutes(true)}.
   *
   * @param discovery non-null discovery implementation
   * @return this builder
   */
  VaadinJCustosBootstrap discoverSecureRoutes(
      eu.jsentinel.jcustos.dx.vaadin.routes.SecureRouteDiscovery discovery);

  /**
   * Applies a starter profile (e.g.
   * {@code VaadinJCustosStarter.developmentDefaults()}) to this
   * builder. The starter modules (downstream of
   * {@code security-dx-vaadin}) declare their profiles to implement
   * the {@link java.util.function.Consumer} contract on this builder
   * type; the profile sets defaults before any later builder calls so
   * user-provided overrides always win.
   *
   * @param profile starter profile that accepts this builder, never {@code null}
   * @return this builder
   */
  default VaadinJCustosBootstrap use(
      java.util.function.Consumer<? super VaadinJCustosBootstrap> profile) {
    java.util.Objects.requireNonNull(profile, "profile").accept(this);
    return this;
  }
}
