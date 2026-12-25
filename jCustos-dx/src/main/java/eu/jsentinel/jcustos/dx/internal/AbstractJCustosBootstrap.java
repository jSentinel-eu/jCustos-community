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
package eu.jsentinel.jcustos.dx.internal;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.AuditSink;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.audit.DefaultCompositeAuditService;
import eu.jsentinel.jcustos.audit.LoggingAuditSink;
import eu.jsentinel.jcustos.audit.RingBufferAuditSink;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authentication.ApiKeyAuthenticationService;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authentication.PasswordHasher;
import eu.jsentinel.jcustos.authentication.Pbkdf2PasswordHasher;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosContext;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.VersionBumpingRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices;
import eu.jsentinel.jcustos.credential.webauthn.requirement.RoleWithholdingService;
import eu.jsentinel.jcustos.credential.webauthn.requirement.SecurityKeyRequirementTracker;
import eu.jsentinel.jcustos.credential.webauthn.requirement.WithholdingAuthorizationService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import eu.jsentinel.jcustos.audit.CorrelationIdResolver;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import eu.jsentinel.jcustos.net.EndpointSecurity;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.ratelimiting.RateLimitPolicy;
import eu.jsentinel.jcustos.credential.password.DefaultPasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.audit.CredentialAuditPublisher;
import eu.jsentinel.jcustos.credential.password.limiter.KdfBudgetReport;
import eu.jsentinel.jcustos.credential.password.limiter.KdfResourceBudget;
import eu.jsentinel.jcustos.credential.password.limiter.SemaphoreKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2Defaults;
import eu.jsentinel.jcustos.credential.password.pepper.PepperReference;
import eu.jsentinel.jcustos.credential.password.pepper.PepperService;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.spi.PolicyRegistry;
import eu.jsentinel.jcustos.policy.spi.ResourceResolver;
import eu.jsentinel.jcustos.policy.spi.ResourceResolverRegistry;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionPolicies;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import eu.jsentinel.jcustos.dx.bootstrap.AuditBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.CommonJCustosBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.CredentialBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.bootstrap.PolicyBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.RoleBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.SessionBootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.SecurityKeyBootstrap;
import eu.jsentinel.jcustos.dx.diagnostics.OAuth2DiagnosticState;
import eu.jsentinel.jcustos.dx.diagnostics.OidcDiagnosticState;
import eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Skeleton implementation of {@link CommonJCustosBootstrap} shared by
 * the three adapter-specific bootstrap classes. Accumulates configuration
 * into a {@link BootstrapState}; the adapter subclass owns {@link #install()}
 * and supplies the concrete return type via the recursive type parameter.
 * <p>
 * <strong>Internal API.</strong> Not part of the public V00.72 surface.
 *
 * @param <B> the concrete adapter builder type
 *
 * @since 00.72.00
 */
public abstract class AbstractJCustosBootstrap<B extends CommonJCustosBootstrap<B>>
    implements CommonJCustosBootstrap<B> {

  protected final BootstrapState state = new BootstrapState();

  /**
   * @return {@code this} narrowed to the concrete builder type
   */
  @SuppressWarnings("unchecked")
  protected final B self() {
    return (B) this;
  }

  @Override
  public B authentication(AuthenticationService<?, ?> service) {
    state.authenticationService(Objects.requireNonNull(service, "service"));
    return self();
  }

  @Override
  public B authorization(AuthorizationService<?> service) {
    state.authorizationService(Objects.requireNonNull(service, "service"));
    return self();
  }

  @Override
  public B audit(Consumer<AuditBootstrap> config) {
    Objects.requireNonNull(config, "config").accept(new AuditBootstrapImpl(state.auditState()));
    state.markAuditConfigured();
    return self();
  }

  @Override
  public B sessions(Consumer<SessionBootstrap> config) {
    Objects.requireNonNull(config, "config").accept(new SessionBootstrapImpl(state.sessionState()));
    state.markSessionsConfigured();
    return self();
  }

  @Override
  public B policies(Consumer<PolicyBootstrap> config) {
    Objects.requireNonNull(config, "config")
        .accept(new PolicyBootstrapImpl(state.policyState()));
    state.markPoliciesConfigured();
    return self();
  }

  @Override
  public B roles(Consumer<RoleBootstrap> config) {
    Objects.requireNonNull(config, "config").accept(new RoleBootstrapImpl(state.roleState()));
    state.markRolesConfigured();
    return self();
  }

  @Override
  public B credentials(Consumer<CredentialBootstrap> config) {
    Objects.requireNonNull(config, "config")
        .accept(new CredentialBootstrapImpl(state.credentialState()));
    state.markCredentialsConfigured();
    return self();
  }

  @Override
  public B propagation(
      Consumer<eu.jsentinel.jcustos.dx.bootstrap.PropagationBootstrap> config) {
    Objects.requireNonNull(config, "config")
        .accept(new RecordingPropagationBootstrap(state.propagationState()));
    state.markPropagationConfigured();
    return self();
  }

  @Override
  public B jwt(Consumer<eu.jsentinel.jcustos.dx.bootstrap.JwtBootstrap> config) {
    Objects.requireNonNull(config, "config")
        .accept(new RecordingJwtBootstrap(state.jwtState()));
    state.markJwtConfigured();
    return self();
  }

  @Override
  public B oauth2(Consumer<eu.jsentinel.jcustos.dx.bootstrap.OAuth2Bootstrap> config) {
    Objects.requireNonNull(config, "config")
        .accept(new RecordingOAuth2Bootstrap(state.oauth2State()));
    state.markOAuth2Configured();
    return self();
  }

  @Override
  public B oidc(Consumer<eu.jsentinel.jcustos.dx.bootstrap.OidcBootstrap> config) {
    Objects.requireNonNull(config, "config")
        .accept(new RecordingOidcBootstrap(state.oidcState()));
    state.markOidcConfigured();
    return self();
  }

  @Override
  public B securityKeys(WebAuthnServices services, Consumer<SecurityKeyBootstrap> config) {
    Objects.requireNonNull(services, "services");
    Objects.requireNonNull(config, "config");
    SecurityKeyState securityKeys = state.securityKeyState();
    securityKeys.services(services);
    config.accept(new SecurityKeyBootstrapImpl(securityKeys));
    state.markSecurityKeysConfigured();
    return self();
  }

  @Override
  public B logout(LogoutService service) {
    state.logoutService(Objects.requireNonNull(service, "service"));
    return self();
  }

  @Override
  public B bruteForce(LoginAttemptPolicy policy) {
    state.loginAttemptPolicy(Objects.requireNonNull(policy, "policy"));
    return self();
  }

  @Override
  public B clientAddress(ClientAddressResolver resolver) {
    state.clientAddressResolver(Objects.requireNonNull(resolver, "resolver"));
    return self();
  }

  @Override
  public B correlationIds(CorrelationIdResolver resolver) {
    state.correlationIdResolver(Objects.requireNonNull(resolver, "resolver"));
    return self();
  }

  @Override
  public B rateLimit(RateLimitPolicy policy) {
    state.rateLimitPolicy(Objects.requireNonNull(policy, "policy"));
    return self();
  }

  @Override
  public B apiKeys(ApiKeyAuthenticationService service) {
    state.apiKeyAuthenticationService(Objects.requireNonNull(service, "service"));
    return self();
  }

  @Override
  public B refreshTokens(TokenService service) {
    state.tokenService(Objects.requireNonNull(service, "service"));
    return self();
  }

  @Override
  public B mode(JCustosBootstrapMode mode) {
    state.mode(Objects.requireNonNull(mode, "mode"));
    return self();
  }

  @Override
  public B denyByDefault(boolean enabled) {
    state.denyByDefault(enabled);
    return self();
  }

  /**
   * Default skeleton implementation: throws {@link UnsupportedOperationException}.
   * Adapter subclasses (Prompts 004-006) override this to perform the
   * actual {@code JCustosServiceResolver} registration and produce the
   * runtime result.
   */
  @Override
  public JCustosRuntime install() {
    throw new UnsupportedOperationException(
        "install() must be overridden by an adapter-specific bootstrap class");
  }

  /**
   * ER46 (CWE-665): runs an adapter's {@code install()} body as a transaction. Several checks
   * of the body read state the body has already published - the deny-by-default flag, an
   * installed origin guard - so the findings cannot all be collected before the first
   * publication. Instead, everything the body may change process-wide is captured first and
   * put back when the body throws, so a refused start
   * ({@link eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException} in
   * {@code STRICT}, an extension that refuses in any mode, or any other
   * {@link RuntimeException}) leaves the JVM as it found it, not half configured:
   * <ul>
   *   <li>every slot of the default {@link JCustosContext} behind
   *       {@link JCustosServiceResolver} ({@link JCustosContext#snapshot()}) - authentication,
   *       authorisation, audit, session policy, deny-by-default, hashers, registries, route
   *       names, propagation, the JWT validator and (ER36) the subject store that
   *       {@link eu.jsentinel.jcustos.authorization.api.SubjectStores} hands out;</li>
   *   <li>the bundle registered with {@link WebAuthnServices#register} and the diagnostic
   *       holders the base publishes ({@link OAuth2DiagnosticState},
   *       {@link OidcDiagnosticState}, {@link SecurityKeyCheckInputs});</li>
   *   <li>the adapter's own holders, through {@link #captureAdapterState()}.</li>
   * </ul>
   * A restore that fails itself is attached to the thrown exception as suppressed; the other
   * holders are restored all the same. Not undone: entries added to a registry instance that
   * existed before {@code install()} (a policy or resource resolver registered into an
   * application's own registry), and whatever a
   * {@link eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapExtension} publishes on its own.
   * The rollback does not close the window between a publication and the throw: requests must
   * not be served before {@code install()} has returned.
   *
   * @param body the adapter's install body; non-null
   * @return the runtime the body returned
   * @since 00.87.00
   */
  protected final JCustosRuntime installAtomically(Supplier<JCustosRuntime> body) {
    Objects.requireNonNull(body, "body");
    List<Runnable> restorers = new ArrayList<>();
    restorers.add(captureAdapterState());
    JCustosContext context = JCustosServiceResolver.current();
    JCustosContext.Snapshot contextState = context.snapshot();
    restorers.add(() -> context.restore(contextState));
    WebAuthnServices webAuthn = WebAuthnServices.registered().orElse(null);
    restorers.add(() -> {
      if (webAuthn == null) {
        WebAuthnServices.clearRegistration();
      } else {
        WebAuthnServices.register(webAuthn);
      }
    });
    OAuth2DiagnosticState.Snapshot oauth2 = OAuth2DiagnosticState.current().orElse(null);
    restorers.add(() -> OAuth2DiagnosticState.publish(oauth2));
    OidcDiagnosticState.Snapshot oidc = OidcDiagnosticState.current().orElse(null);
    restorers.add(() -> OidcDiagnosticState.publish(oidc));
    SecurityKeyCheckInputs.Snapshot keyInputs = SecurityKeyCheckInputs.current().orElse(null);
    restorers.add(() -> {
      if (keyInputs == null) {
        SecurityKeyCheckInputs.reset();
      } else {
        SecurityKeyCheckInputs.publish(keyInputs);
      }
    });
    try {
      return body.get();
    } catch (RuntimeException refused) {
      for (Runnable restorer : restorers) {
        try {
          restorer.run();
        } catch (RuntimeException restoreFailure) {
          refused.addSuppressed(restoreFailure);
        }
      }
      throw refused;
    }
  }

  /**
   * ER46: captures the process-wide holders an adapter publishes into beyond the shared ones
   * {@link #installAtomically(Supplier)} captures itself, and returns what puts them back. Called
   * once, before the install body runs; the returned action runs only when the body throws.
   * The default captures nothing.
   *
   * @return the action that restores the captured holders; non-null
   * @since 00.87.00
   */
  protected Runnable captureAdapterState() {
    return () -> { };
  }

  /**
   * R05-Rest (V00.76.10): the shared {@code install()} body. Each adapter's
   * {@code install()} performs its own adapter-specific pre-steps (the
   * once-only guard, mandatory authn/authz resolution) and post-steps (REST CORS
   * / OpenAPI, Vaadin secure-route discovery, the STRICT-mode error gate, the
   * {@link JCustosRuntime} result) — but the per-concern sub-builder
   * consumption in between was duplicated verbatim across all three adapters.
   * This template hoists that identical sequence into one place; the only
   * adapter-specific variation is the {@link AdapterKind} passed to
   * {@link #applySessionConfiguration}. Behaviour and ordering are unchanged.
   *
   * @param adapter  the adapter kind (drives session-store applicability)
   * @param services the running service registry to append to
   * @param warnings the running warning list to append to
   */
  protected final void applyCommonConfiguration(AdapterKind adapter,
      List<RegisteredJCustosService> services,
      List<JCustosBootstrapWarning> warnings) {
    // JS-SEC-085: first, so the adapters' deny-by-default cross-checks see the flag
    applyDenyByDefaultConfiguration(services, warnings);
    // direct-set services from CommonJCustosBootstrap
    // (logout / bruteForce / rateLimit / apiKeys / refreshTokens)
    applyDirectServiceConfiguration(services, warnings);
    applyAuditConfiguration(services, warnings);
    applySessionConfiguration(adapter, services, warnings);
    // JS-SEC-166, JS-SEC-062: after the sessions, so the store-backed session model is known
    reportLoginThrottleScope(adapter, warnings);
    applyRoleConfiguration(services, warnings);
    applyCredentialConfiguration(services, warnings);
    applyPolicyConfiguration(services, warnings);
    applyPropagationConfiguration(services, warnings);
    applyJwtConfiguration(services, warnings);
    applyOAuth2Configuration(services, warnings);
    applyOidcConfiguration(services, warnings);
    // S9 (00.86.00): last, so the audit service, the version store, the role hierarchy and the
    // authorization service it wraps are all in place
    applySecurityKeyConfiguration(services, warnings);
    // ER32: after every explicit wiring, so only a registration nothing overrides is reported;
    // a service that throws on every use is never started with (ER32-D1, option c)
    if (reportAmbiguousRegistrations(warnings)) {
      throw new JCustosBootstrapException(warnings);
    }
  }

  /**
   * ER32 (CWE-703, CWE-755, CWE-778, CWE-613): reports every optional service that is
   * registered more than once through {@code META-INF/services} and that the bootstrap has not
   * configured explicitly. The resolver accessors of these services
   * ({@code securityAuditService()}, {@code loginAttemptPolicy()}, {@code sessionPolicy()},
   * {@code passwordHashingService()}, {@code credentialHashingService()},
   * {@code clientAddressResolver()}, {@code logoutService()}, {@code policyRegistry()},
   * {@code resourceResolverRegistry()}, {@code roleHierarchy()},
   * {@code findSubjectIdResolver()}, {@code findJCustosVersionStore()}) refuse to pick one and
   * throw {@link IllegalStateException}: the audit trail would be lost, logout would not end
   * sessions and the role checks would fail on every request.
   *
   * <p>Each such registration is the ERROR {@code ambiguous-<concern>}, and the caller refuses
   * the start with {@link JCustosBootstrapException} in every mode (ER32-D1, option c), as
   * {@code cors/conflicting-configuration} does. Until 00.87.00 the same registrations either
   * failed {@code install()} with the raw exception in every mode (the audit service, the
   * login-attempt policy, the logout service, and depending on the configuration the policy
   * and resource resolver registries, the role hierarchy and the subject id resolver) or let
   * the application start with a service that throws on every use. A service set through the
   * bootstrap or {@link JCustosServiceResolver} wins over the registrations and is not
   * reported.
   *
   * @param warnings findings, appended to
   * @return {@code true} when at least one ambiguous registration was reported
   */
  private static boolean reportAmbiguousRegistrations(List<JCustosBootstrapWarning> warnings) {
    int before = warnings.size();
    reportAmbiguity(JCustosAuditService.class, "audit-service",
        ".audit(a -> a.securityAuditService(...))",
        JCustosServiceResolver::findJCustosAuditService, warnings);
    reportAmbiguity(LoginAttemptPolicy.class, "login-attempt-policy", ".bruteForce(...)",
        JCustosServiceResolver::findLoginAttemptPolicy, warnings);
    reportAmbiguity(SessionPolicy.class, "session-policy", ".sessions(s -> s.policy(...))",
        JCustosServiceResolver::findSessionPolicy, warnings);
    reportAmbiguity(PasswordHasher.class, "password-hasher",
        ".credentials(c -> c.passwordHasher(...))",
        JCustosServiceResolver::findPasswordHashingService, warnings);
    reportAmbiguity(PasswordHashingService.class, "credential-hashing-service",
        ".credentials(c -> c.hashing(...))",
        JCustosServiceResolver::findCredentialHashingService, warnings);
    reportAmbiguity(ClientAddressResolver.class, "client-address-resolver",
        ".clientAddress(...)", JCustosServiceResolver::findClientAddressResolver, warnings);
    reportAmbiguity(LogoutService.class, "logout-service", ".logout(...)",
        JCustosServiceResolver::findLogoutService, warnings);
    reportAmbiguity(PolicyRegistry.class, "policy-registry", ".policies(p -> p.registry(...))",
        JCustosServiceResolver::findPolicyRegistry, warnings);
    reportAmbiguity(ResourceResolverRegistry.class, "resource-resolver-registry",
        ".policies(p -> p.resourceRegistry(...))",
        JCustosServiceResolver::findResourceResolverRegistry, warnings);
    reportAmbiguity(RoleHierarchy.class, "role-hierarchy", ".roles(r -> r.hierarchy(...))",
        JCustosServiceResolver::findRoleHierarchy, warnings);
    reportAmbiguity(SubjectIdResolver.class, "subject-id-resolver",
        ".sessions(s -> s.subjectIdResolver(...))",
        JCustosServiceResolver::findSubjectIdResolver, warnings);
    reportAmbiguity(JCustosVersionStore.class, "version-store",
        ".sessions(s -> s.securityVersion(...))",
        JCustosServiceResolver::findJCustosVersionStore, warnings);
    return warnings.size() > before;
  }

  private static <T> void reportAmbiguity(Class<?> spi,
                                          String concern,
                                          String explicitCall,
                                          Supplier<Optional<T>> lookup,
                                          List<JCustosBootstrapWarning> warnings) {
    registration(lookup).peekFailure(ambiguity -> warnings.add(new JCustosBootstrapWarning(
        Severity.ERROR,
        AMBIGUOUS_REGISTRATION_PREFIX + concern,
        "Several " + spi.getSimpleName() + " implementations are registered and none was "
            + "configured explicitly; the resolver refuses to pick one and throws on every "
            + "use, so the start is refused: " + ambiguity,
        "Register exactly one " + spi.getSimpleName() + " via META-INF/services, or call "
            + explicitCall + ".")));
  }

  /**
   * ER32 (CWE-703): a resolver lookup that may meet several registrations. The
   * {@link IllegalStateException} the resolver throws then - it names the implementations -
   * becomes the failure, so the configuration pass can finish and name every ambiguity at once;
   * {@link #reportAmbiguousRegistrations(List)} reports them and the start is refused.
   */
  private static <T> Result<T, String> registration(Supplier<T> lookup) {
    try {
      return Result.success(lookup.get());
    } catch (IllegalStateException severalImplementations) {
      return Result.failure(severalImplementations.getMessage());
    }
  }

  /**
   * V00.74 — consume the {@link PropagationState} accumulated by
   * {@code .propagation(...)}. Registers the chosen credential store
   * (or the SPI default), the named strategies and the default
   * strategy via {@link JCustosServiceResolver}. Surfaces every
   * registration in {@code services} so {@link JCustosRuntime} lists
   * them.
   *
   * <p>ER50 (CWE-392): when no store is passed explicitly and several
   * {@code TokenCredentialStore} implementations are registered through
   * {@code META-INF/services}, no store is set and the finding
   * {@code propagation/credential-store-ambiguous} names them - WARNING,
   * ERROR in STRICT (ER50-D1, option a). Until 00.87.00 the ambiguity was
   * swallowed without a finding, and a STRICT bootstrap started with
   * propagation silently inactive.
   *
   * <p>Called by each adapter's {@code install()}.
   */
  protected final void applyPropagationConfiguration(
      List<RegisteredJCustosService> services,
      List<JCustosBootstrapWarning> warnings) {
    eu.jsentinel.jcustos.dx.internal.PropagationState propagation = state.propagationState();

    // Credential store: explicit chain wins over SPI default.
    if (propagation.credentialStore() != null) {
      JCustosServiceResolver.setTokenCredentialStore(propagation.credentialStore());
      services.add(new RegisteredJCustosService(
          eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore.class,
          propagation.credentialStore().getClass(),
          "bootstrap-explicit",
          false));
    } else {
      // SPI default. Applications that bring two adapter modules (e.g. Vaadin starter +
      // in-process REST backend) see several SPI providers; the resolver refuses to pick one.
      // ER50 (CWE-392): the store stays unset, and the ambiguity is reported - WARNING, ERROR in
      // STRICT (ER50-D1, option a) - instead of leaving propagation silently inactive.
      try {
        JCustosServiceResolver.findTokenCredentialStore().ifPresent(spi ->
            services.add(new RegisteredJCustosService(
                eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore.class,
                spi.getClass(),
                "spi-default",
                true)));
      } catch (IllegalStateException multipleSpi) {
        warnings.add(new JCustosBootstrapWarning(
            SecurityKeyChecks.Gravity.UNSAFE.severityIn(state.mode()),
            PROPAGATION_CREDENTIAL_STORE_AMBIGUOUS,
            "Several TokenCredentialStore implementations are registered and none was passed "
                + "explicitly; no store is set, so token propagation fails on every outbound "
                + "call: " + multipleSpi.getMessage(),
            "Call .propagation(p -> p.credentialStore(...)) or register exactly one "
                + "TokenCredentialStore via META-INF/services."));
      }
    }

    // Default strategy under "default" + "pass-through" alias when
    // .passThrough() was set explicitly.
    if (propagation.defaultStrategy() != null) {
      JCustosServiceResolver.registerOutboundTokenStrategy(
          "default", propagation.defaultStrategy());
      JCustosServiceResolver.registerOutboundTokenStrategy(
          propagation.defaultStrategy().name(), propagation.defaultStrategy());
      services.add(new RegisteredJCustosService(
          eu.jsentinel.jcustos.credential.propagation.OutboundTokenStrategy.class,
          propagation.defaultStrategy().getClass(),
          "bootstrap-default-strategy",
          false));
    }

    // Named strategies.
    propagation.namedStrategies().forEach((name, strategy) -> {
      JCustosServiceResolver.registerOutboundTokenStrategy(name, strategy);
      services.add(new RegisteredJCustosService(
          eu.jsentinel.jcustos.credential.propagation.OutboundTokenStrategy.class,
          strategy.getClass(),
          "bootstrap-strategy:" + name,
          false));
    });
  }

  /**
   * ER50: code of the finding for several registered {@code TokenCredentialStore}
   * implementations while none was passed through
   * {@code .propagation(p -> p.credentialStore(...))}.
   */
  private static final String PROPAGATION_CREDENTIAL_STORE_AMBIGUOUS =
      "propagation/credential-store-ambiguous";

  /**
   * Code of the finding for a JWKS URI the JWKS client refuses, or accepts only for local
   * development; also the error code passed to {@code EndpointSecurity.requireHttps}.
   */
  private static final String JWKS_URI_NOT_HTTPS = "jwks/uri-not-https";

  /**
   * SB28: code of the finding for a {@code .policy(...)} that inherits the default
   * {@code SessionPolicy.evaluate(SessionMetadata)} and therefore enforces no lifetime.
   */
  static final String SESSION_POLICY_WITHOUT_EVALUATE = "sessions/policy-without-evaluate";

  /**
   * SB66: code of the finding for an unbounded {@code InMemoryAuditEventStore} behind
   * {@code .audit(a -> a.storeBacked(...))}.
   */
  static final String AUDIT_IN_MEMORY_STORE_UNBOUNDED = "audit/in-memory-store-unbounded";

  /**
   * SB67: code of the finding for a {@code LoggingAuditSink} whose logger has
   * {@code INFO} disabled, so the audit stream writes nothing.
   */
  static final String AUDIT_LOGGING_SINK_DISABLED = "audit/logging-sink-disabled";

  /**
   * ER32: prefix of the findings for an optional service registered more than once through
   * {@code META-INF/services} - followed by the concern, for example
   * {@code ambiguous-audit-service}.
   */
  static final String AMBIGUOUS_REGISTRATION_PREFIX = "ambiguous-";

  /**
   * SB42: code of the finding for a pre-built {@code .validator(...)} recorded together with
   * values of the {@code .jwksUri(...)} shape, which the bootstrap cannot apply to it.
   */
  static final String JWT_EXPECTATIONS_IGNORED_WITH_VALIDATOR =
      "jwt/expectations-ignored-with-validator";

  /**
   * V00.76 — consume the {@link eu.jsentinel.jcustos.dx.internal.JwtState}
   * accumulated by {@code .jwt(...)}. The explicit {@code .validator(...)} wins;
   * otherwise a Nimbus validator is assembled from the {@code .jwksUri(...)} path
   * via the ServiceLoader-discovered {@code JwtValidatorFactory} (keeping this DX
   * layer free of any JOSE compile dependency). Emits the §13.2 STRICT codes.
   * Called by each adapter's {@code install()}.
   *
   * <p>SB42 (00.84.30): a pre-built validator beside any value of the {@code .jwksUri(...)}
   * shape (JWKS URI, algorithm selection, issuer, audience, clock skew, token type) is the
   * ERROR {@code jwt/expectations-ignored-with-validator}, and the validator is not
   * installed. {@link RecordingJwtBootstrap} already refuses that mix at configuration time;
   * this covers states written past it.
   */
  protected final void applyJwtConfiguration(
      List<RegisteredJCustosService> services,
      List<JCustosBootstrapWarning> warnings) {
    if (!state.jwtConfigured()) {
      return;
    }
    eu.jsentinel.jcustos.dx.internal.JwtState jwt = state.jwtState();
    if (!jwt.hasAnySelection()) {
      // empty .jwt(j -> {}) — silent on purpose
      return;
    }

    // Explicit validator wins.
    if (jwt.validator() != null) {
      // SB42: second line behind RecordingJwtBootstrap. A state that holds a pre-built validator
      // and values of the .jwksUri(...) shape (reachable through a foreign JwtBootstrap or direct
      // writes to JwtState) would drop the expectations without a word. Refuse to install the
      // validator instead, so STRICT stops the start and no path runs with weaker checks.
      java.util.List<String> ignored = jwt.jwksShapeSelection();
      if (!ignored.isEmpty()) {
        warnings.add(new JCustosBootstrapWarning(Severity.ERROR,
            JWT_EXPECTATIONS_IGNORED_WITH_VALIDATOR,
            ".jwt(...) has a pre-built .validator(...) and also " + String.join(", ", ignored)
                + "; the bootstrap cannot add these to a finished validator, so the validator "
                + "was not installed.",
            "Move the expectations into the pre-built validator (its ClaimExpectations / the "
                + "JwtValidatorSpec it is built from), or drop .validator(...) and use the "
                + ".jwksUri(...) shape."));
        return;
      }
      JCustosServiceResolver.setJwtValidator(jwt.validator());
      services.add(new RegisteredJCustosService(
          eu.jsentinel.jcustos.jwt.api.JwtValidator.class,
          jwt.validator().getClass(), "bootstrap-explicit", false));
      return;
    }

    // jwksUri path.
    if (jwt.jwksUri() == null) {
      warnings.add(new JCustosBootstrapWarning(Severity.ERROR,
          "jwt/missing-jwks-uri-or-validator",
          ".jwt(...) needs either .jwksUri(...) or .validator(...).",
          "Add .jwksUri(URI.create(\"https://idp/.well-known/jwks.json\")) or pass .validator(...)."));
      return;
    }

    eu.jsentinel.jcustos.jwt.api.AlgorithmAllowList allowList;
    if (jwt.allowList() != null) {
      allowList = jwt.allowList();
    } else if (jwt.profile() != null) {
      if (jwt.profile() == eu.jsentinel.jcustos.jwt.api.AlgorithmProfile.CUSTOM) {
        // RF02: CUSTOM has no intrinsic allow-list (toAllowList() would throw) — fail
        // gracefully as a STRICT-class warning instead of an uncaught exception.
        warnings.add(new JCustosBootstrapWarning(Severity.ERROR,
            "jwt/custom-profile-needs-allow-list",
            ".algorithmProfile(CUSTOM) has no intrinsic allow-list.",
            "Pass an explicit .algorithmAllowList(...) instead of the CUSTOM profile."));
        return;
      }
      allowList = jwt.profile().toAllowList();
    } else {
      warnings.add(new JCustosBootstrapWarning(Severity.ERROR,
          "jwt/no-algorithm-allow-list",
          ".jwt(...) was configured without an algorithm profile or allow-list.",
          "Add .algorithmProfile(AlgorithmProfile.STRICT_MODERN) or .algorithmAllowList(...)."));
      return;
    }

    // R11 (V00.76.10): a non-https JWKS URI fetches the entire JWT trust root over
    // cleartext, where a MITM can substitute its own JWKS and forge tokens that pass the
    // allow-list + family + signature checks against the attacker's key. That must not be a
    // mere warning in PRODUCTION — it is an ERROR there too (was WARNING). Only the local dev
    // modes (DEVELOPMENT / COMMUNITY_DEFAULTS) keep it at INFO for a local IdP - and since ER31
    // (JS-SEC-098) only where the JWKS client accepts the URI: plain http to a loopback host
    // with -Djcustos.dev=true. Everything else is an ERROR here rather than an exception out of
    // the validator factory. RF28: the decision is EndpointSecurity's, the rule the JWKS client
    // applies; until the exit review of 00.84.00 this compared the scheme alone, so
    // "https:///jwks" passed here and the factory threw out of install().
    String jwksRefusal = null;
    try {
      EndpointSecurity.requireHttps(jwt.jwksUri(), JWKS_URI_NOT_HTTPS);
    } catch (IllegalArgumentException refused) {
      jwksRefusal = refused.getMessage();
    }
    boolean acceptedOnlyForDevelopment =
        jwksRefusal == null && !EndpointSecurity.isHttpsEndpoint(jwt.jwksUri());
    if (jwksRefusal != null || acceptedOnlyForDevelopment) {
      Severity severity = switch (state.mode()) {
        case STRICT, PRODUCTION -> Severity.ERROR;
        default -> acceptedOnlyForDevelopment ? Severity.INFO : Severity.ERROR;
      };
      warnings.add(new JCustosBootstrapWarning(severity, JWKS_URI_NOT_HTTPS,
          jwksRefusal != null
              ? "JWKS URI is refused by the JWKS client: " + jwksRefusal
              : "JWKS URI is plain http to a loopback host (" + jwt.jwksUri().getHost()
                  + "), accepted only with -D" + EndpointSecurity.DEV_MODE_PROPERTY + "=true.",
          "Use an https JWKS endpoint. Plain http is accepted only to a loopback host "
              + "and only with -D" + EndpointSecurity.DEV_MODE_PROPERTY + "=true, never in "
              + "production."));
      if (severity == Severity.ERROR) {
        return;
      }
    }

    if (jwt.issuer() == null) {
      warnings.add(new JCustosBootstrapWarning(Severity.INFO, "jwt/issuer-missing",
          ".jwt(...) has no .issuer(...); inbound tokens will not be issuer-checked.",
          "Add .issuer(\"https://idp/\")."));
    }

    if (jwt.audiences() == null || jwt.audiences().isEmpty()) {
      // JS-SEC-005 (CWE-345): an empty acceptedAudiences accepts any aud. Surface
      // it (Konzept §567 / ClaimExpectations JavaDoc promised this INFO). Not an
      // ERROR — RFC 7519 makes aud validation conditional; STRICT stays on .oidc().
      warnings.add(new JCustosBootstrapWarning(Severity.INFO, "claims/audience-empty",
          ".jwt(...) has no .audience(...); inbound tokens will not be audience-checked "
              + "(any aud is accepted). Unsafe behind a multi-RP shared IdP.",
          "Add .audience(\"<your-client-id>\")."));
    }

    eu.jsentinel.jcustos.jwt.api.ClaimExpectations expectations =
        new eu.jsentinel.jcustos.jwt.api.ClaimExpectations(
            java.util.Optional.ofNullable(jwt.issuer()), jwt.audiences(),
            true, false, false, false,
            jwt.clockSkew() != null
                ? new eu.jsentinel.jcustos.jwt.api.ClockSkewPolicy(jwt.clockSkew())
                : eu.jsentinel.jcustos.jwt.api.ClockSkewPolicy.DEFAULT,
            // F4 (V00.76.10): optional typ-header check via .jwt(j -> j.tokenType(...)).
            java.util.Optional.ofNullable(jwt.tokenType()));

    java.util.Optional<eu.jsentinel.jcustos.jwt.api.JwtValidatorFactory> factory =
        java.util.ServiceLoader.load(eu.jsentinel.jcustos.jwt.api.JwtValidatorFactory.class)
            .findFirst();
    if (factory.isEmpty()) {
      warnings.add(new JCustosBootstrapWarning(Severity.ERROR, "jwt/factory-missing",
          "No JwtValidatorFactory on the classpath (the jCustos-jwt module).",
          "Add the jCustos-jwt dependency, or pass a pre-built .validator(...)."));
      return;
    }
    eu.jsentinel.jcustos.jwt.api.JwtValidator validator = factory.get().create(
        new eu.jsentinel.jcustos.jwt.api.JwtValidatorSpec(jwt.jwksUri(), allowList, expectations));
    JCustosServiceResolver.setJwtValidator(validator);
    services.add(new RegisteredJCustosService(
        eu.jsentinel.jcustos.jwt.api.JwtValidator.class,
        validator.getClass(), "bootstrap-jwks", false));
  }

  /**
   * SB41: code of the finding for a {@code .oauth2(...)} block. No shipped jCustos module reads
   * the recorded configuration, so it is reported instead of being listed as a service.
   */
  static final String OAUTH2_RECORDED_NOT_WIRED = "dx/oauth2-recorded-not-wired";

  /**
   * SB41: code of the finding for a {@code .oidc(...)} block; see
   * {@link #OAUTH2_RECORDED_NOT_WIRED}.
   */
  static final String OIDC_RECORDED_NOT_WIRED = "dx/oidc-recorded-not-wired";

  /** SB41: code of the finding for an OAuth2 endpoint that is not {@code https}. */
  static final String OAUTH2_ENDPOINT_NOT_HTTPS = "oauth2/endpoint-not-https";

  /** SB41: code of the finding for an OIDC issuer that is not an {@code https} URL. */
  static final String OIDC_ISSUER_NOT_HTTPS = "oidc/issuer-not-https";

  /**
   * SB41: appended to the messages of the gates that judge a recorded flag - the flag reaches no
   * flow that jCustos builds.
   */
  private static final String RECORDED_VALUE_ONLY =
      " (recorded value; applies only to a flow built from this configuration)";

  /**
   * V00.77 — validate the {@link OAuth2State} recorded by {@code .oauth2(...)}
   * and emit the Konzept §11.3 codes. It records and validates only: no adapter and no
   * {@code jCustos-oauth2-*} module builds a client or a flow from this state (SB41).
   *
   * <p>STRICT raises on {@code oauth2/missing-client-id}, {@code oauth2/missing-token-endpoint},
   * {@code oauth2/endpoint-not-https} (since 00.84.30: token, authorisation, revocation,
   * introspection and device-authorisation endpoint, by the rule of
   * {@link EndpointSecurity#requireHttps(java.net.URI, String)}) and
   * {@code oauth2/redirect-uri-not-https}; an empty scope is INFO only.
   *
   * <p>Since 00.84.30 every non-empty block ends in {@code dx/oauth2-recorded-not-wired} - a
   * WARNING, an ERROR in STRICT - and the state is no longer listed in
   * {@link JCustosRuntime#services()} as source {@code bootstrap-oauth2} (SB41, the sibling of
   * JS-SEC-055 for {@code .rateLimit(...)}).
   *
   * @param services the running service registry; this pass adds nothing to it since 00.84.30
   * @param warnings the running warning list to append to
   */
  protected final void applyOAuth2Configuration(
      List<RegisteredJCustosService> services,
      List<JCustosBootstrapWarning> warnings) {
    if (!state.oauth2Configured()) {
      return;
    }
    OAuth2State oauth2 = state.oauth2State();
    if (!oauth2.hasAnySelection()) {
      // empty .oauth2(o -> {}) — silent on purpose
      return;
    }
    validateOAuth2(oauth2, warnings);
    // SB41 (CWE-684): the recorded configuration reaches no flow. Say so - also after a failed
    // validation - instead of listing OAuth2State as a registered service.
    warnings.add(new JCustosBootstrapWarning(recordedNotWiredSeverity(), OAUTH2_RECORDED_NOT_WIRED,
        ".oauth2(...) was recorded and validated but is NOT consumed by any shipped jCustos "
            + "module — no authorization-code, refresh or device flow, no PKCE or "
            + "refresh-rotation setting and no state store is wired from it.",
        "Pass the values to the flow you build yourself (OAuth2ClientConfig, "
            + "HttpAuthorizationCodeFlow; see the jcustos-vaadin-oidc skill), or drop the "
            + ".oauth2(...) call."));
  }

  private void validateOAuth2(OAuth2State oauth2, List<JCustosBootstrapWarning> warnings) {
    if (oauth2.clientId() == null || oauth2.clientId().isBlank()) {
      warnings.add(new JCustosBootstrapWarning(Severity.ERROR, "oauth2/missing-client-id",
          ".oauth2(...) was configured without a .clientId(...).",
          "Add .oauth2(o -> o.clientId(\"my-rp\") ...)."));
      return;
    }
    if (oauth2.tokenEndpoint() == null) {
      warnings.add(new JCustosBootstrapWarning(Severity.ERROR, "oauth2/missing-token-endpoint",
          ".oauth2(...) has no .tokenEndpoint(...).",
          "Add .tokenEndpoint(URI.create(\"https://idp.example/token\"))."));
      return;
    }
    // SB41: until 00.84.30 only the redirect URI was checked, so a plain-http token endpoint
    // passed STRICT. Every endpoint is reported, then the first ERROR ends the validation.
    boolean endpointRefused = false;
    endpointRefused |= reportEndpointNotHttps(oauth2.tokenEndpoint(),
        OAUTH2_ENDPOINT_NOT_HTTPS, ".tokenEndpoint", warnings);
    endpointRefused |= reportEndpointNotHttps(oauth2.authorizationEndpoint(),
        OAUTH2_ENDPOINT_NOT_HTTPS, ".authorizationEndpoint", warnings);
    endpointRefused |= reportEndpointNotHttps(oauth2.revocationEndpoint(),
        OAUTH2_ENDPOINT_NOT_HTTPS, ".revocationEndpoint", warnings);
    endpointRefused |= reportEndpointNotHttps(oauth2.introspectionEndpoint(),
        OAUTH2_ENDPOINT_NOT_HTTPS, ".introspectionEndpoint", warnings);
    endpointRefused |= reportEndpointNotHttps(oauth2.deviceAuthorizationEndpoint(),
        OAUTH2_ENDPOINT_NOT_HTTPS, ".deviceAuthorizationEndpoint", warnings);
    if (endpointRefused) {
      return;
    }
    if (oauth2.redirectUri() != null && !isHttpsOrLoopback(oauth2.redirectUri())) {
      warnings.add(new JCustosBootstrapWarning(Severity.ERROR, "oauth2/redirect-uri-not-https",
          ".redirectUri(" + oauth2.redirectUri() + ") is neither https nor http://localhost*.",
          "Use an https redirect URI (or http://localhost... for local development)."));
      return;
    }
    if (oauth2.scopes().isEmpty()) {
      warnings.add(new JCustosBootstrapWarning(Severity.INFO, "oauth2/scope-empty",
          ".oauth2(...) requested no scopes.",
          "Add .scope(\"openid\", \"profile\") if the IdP expects scopes."));
    }

    // Publish a non-secret snapshot for OAuth2DiagnosticContributor (Konzept §13.3). Like the
    // gate below it judges the recorded values only (SB41).
    boolean publicClient = oauth2.clientAuthentication() == null
        || oauth2.clientAuthentication()
            instanceof eu.jsentinel.jcustos.oauth2.api.ClientAuthentication.NoneAuthentication;
    boolean introspectionCacheDisabled = oauth2.introspectionCacheTtl() != null
        && oauth2.introspectionCacheTtl().isZero();
    eu.jsentinel.jcustos.dx.diagnostics.OAuth2DiagnosticState.publish(
        new eu.jsentinel.jcustos.dx.diagnostics.OAuth2DiagnosticState.Snapshot(
            publicClient, oauth2.pkceRequired(),
            oauth2.introspectionEndpoint() != null, introspectionCacheDisabled));

    // JS-SEC-056 (CWE-1188): a public client with PKCE disabled is exposed to authorization-code
    // interception (RFC 7636). The opt-out is an ERROR in STRICT and PRODUCTION and INFO in local
    // development; only STRICT refuses to boot on it, PRODUCTION reports it in
    // JCustosRuntime.warnings() and the log. SB41: the gate judges the recorded flag - no shipped
    // flow reads it (HttpAuthorizationCodeFlow always sends an S256 challenge).
    if (publicClient && !oauth2.pkceRequired()) {
      Severity sev = switch (state.mode()) {
        case STRICT, PRODUCTION -> Severity.ERROR;
        default -> Severity.INFO;
      };
      warnings.add(new JCustosBootstrapWarning(sev, "oauth2/public-client-without-pkce",
          "OAuth2 public client (no client authentication) has PKCE disabled"
              + RECORDED_VALUE_ONLY + ".",
          "Enable PKCE with .pkceRequired(true) — a public client without PKCE is exposed to "
              + "authorization-code interception (RFC 7636)."));
    }
  }

  /**
   * SB41: the severity of {@code dx/oauth2-recorded-not-wired} and
   * {@code dx/oidc-recorded-not-wired} - the same rule as JS-SEC-055: ERROR in STRICT, so STRICT
   * refuses to boot on an inert sub-builder, WARNING otherwise.
   */
  private Severity recordedNotWiredSeverity() {
    return switch (state.mode()) {
      case STRICT -> Severity.ERROR;
      default -> Severity.WARNING;
    };
  }

  /**
   * SB41: reports an endpoint of a recorded RP configuration that the jCustos HTTP clients
   * refuse, or accept only for local development, by the rule of
   * {@link EndpointSecurity#requireHttps(java.net.URI, String)} - the rule the JWKS URI of
   * {@code .jwt(...)} follows as well. A refused endpoint is an ERROR in every mode; plain
   * {@code http} to a loopback host with {@code -Djcustos.dev=true} is an ERROR in STRICT and
   * PRODUCTION and INFO otherwise. Only scheme and host are named: the path or the query of a
   * misconfigured URI may carry a credential.
   *
   * @param endpoint the endpoint, or {@code null} when it was not configured
   * @param code     the finding code
   * @param setter   the builder method that recorded it, for the message
   * @param warnings the running warning list to append to
   * @return whether an ERROR was reported
   */
  private boolean reportEndpointNotHttps(java.net.URI endpoint, String code, String setter,
      List<JCustosBootstrapWarning> warnings) {
    if (endpoint == null) {
      return false;
    }
    String refusal = null;
    try {
      EndpointSecurity.requireHttps(endpoint, code);
    } catch (IllegalArgumentException refused) {
      refusal = refused.getMessage();
    }
    boolean acceptedOnlyForDevelopment =
        refusal == null && !EndpointSecurity.isHttpsEndpoint(endpoint);
    if (refusal == null && !acceptedOnlyForDevelopment) {
      return false;
    }
    Severity severity = switch (state.mode()) {
      case STRICT, PRODUCTION -> Severity.ERROR;
      default -> acceptedOnlyForDevelopment ? Severity.INFO : Severity.ERROR;
    };
    warnings.add(new JCustosBootstrapWarning(severity, code,
        refusal != null
            ? setter + "(...) is refused: " + refusal
            : setter + "(...) is plain http to a loopback host (" + endpoint.getHost()
                + "), accepted only with -D" + EndpointSecurity.DEV_MODE_PROPERTY + "=true.",
        "Use an https endpoint. Plain http is accepted only to a loopback host "
            + "and only with -D" + EndpointSecurity.DEV_MODE_PROPERTY + "=true, never in "
            + "production."));
    return severity == Severity.ERROR;
  }

  /**
   * A redirect URI that is https, or plain http to a loopback host. RFC 8252 (sections 7.3 and
   * 8.3) allows loopback redirect URIs for native applications, so the loopback form is accepted
   * without {@code -Djcustos.dev=true}, unlike an outgoing endpoint. The host is recognised by
   * {@link EndpointSecurity#isLoopbackHost(String)}, the one rule for every module (ER31):
   * {@code localhost}, all of {@code 127.0.0.0/8} and {@code ::1}. Until 00.84.00 this check
   * knew {@code 127.0.0.1} and {@code [::1]} only.
   */
  private static boolean isHttpsOrLoopback(java.net.URI uri) {
    if ("https".equalsIgnoreCase(uri.getScheme())) {
      return true;
    }
    return "http".equalsIgnoreCase(uri.getScheme())
        && EndpointSecurity.isLoopbackHost(uri.getHost());
  }

  /**
   * V00.78 — validate the {@link OidcState} recorded by {@code .oidc(...)} and emit
   * the Konzept §11.4 codes. It records and validates only: no adapter and no
   * {@code jCustos-identity-oidc-*} module builds a client or a flow from this state, so neither
   * the nonce flag, {@code max_age}, {@code acr_values}, a vendor profile's mappers nor the
   * post-logout redirect URI take effect (SB41).
   *
   * <p>STRICT raises for {@code oidc/missing-issuer}, {@code oidc/missing-client-id},
   * {@code oidc/issuer-not-https} (since 00.84.30, by the rule of
   * {@link EndpointSecurity#requireHttps(java.net.URI, String)}),
   * {@code oidc/scope-without-openid}, {@code oidc/redirect-uri-not-https} and
   * {@code oidc/logout-without-post-logout-redirect-uri}.
   *
   * <p>Since 00.84.30 every non-empty block ends in {@code dx/oidc-recorded-not-wired} - a
   * WARNING, an ERROR in STRICT - and the state is no longer listed in
   * {@link JCustosRuntime#services()} as source {@code bootstrap-oidc} (SB41).
   *
   * @param services the running service registry; this pass adds nothing to it since 00.84.30
   * @param warnings the running warning list to append to
   */
  protected final void applyOidcConfiguration(
      List<RegisteredJCustosService> services,
      List<JCustosBootstrapWarning> warnings) {
    if (!state.oidcConfigured()) {
      return;
    }
    OidcState oidc = state.oidcState();
    if (!oidc.hasAnySelection()) {
      // empty .oidc(o -> {}) — silent on purpose
      return;
    }
    validateOidc(oidc, warnings);
    // SB41 (CWE-684): see applyOAuth2Configuration.
    warnings.add(new JCustosBootstrapWarning(recordedNotWiredSeverity(), OIDC_RECORDED_NOT_WIRED,
        ".oidc(...) was recorded and validated but is NOT consumed by any shipped jCustos "
            + "module — no login flow, nonce, acr_values/max_age, vendor mapping or logout "
            + "allow-list is wired.",
        "Pass the values to the flow you build yourself (AbstractOAuth2CallbackView, "
            + "HttpAuthorizationCodeFlow, DefaultIdTokenValidator; see the jcustos-vaadin-oidc "
            + "skill), or drop the .oidc(...) call."));
  }

  private void validateOidc(OidcState oidc, List<JCustosBootstrapWarning> warnings) {
    if (oidc.issuer() == null || oidc.issuer().isBlank()) {
      warnings.add(new JCustosBootstrapWarning(Severity.ERROR, "oidc/missing-issuer",
          ".oidc(...) was configured without an .issuer(...).",
          "Add .oidc(o -> o.issuer(\"https://idp.example/realm\") ...)."));
      return;
    }
    if (oidc.clientId() == null || oidc.clientId().isBlank()) {
      warnings.add(new JCustosBootstrapWarning(Severity.ERROR, "oidc/missing-client-id",
          ".oidc(...) has no .clientId(...).",
          "Add .clientId(\"my-app\")."));
      return;
    }
    // SB41: OpenID Connect Discovery 1.0 requires an https issuer; until 00.84.30 a plain-http
    // issuer passed STRICT.
    java.net.URI issuer;
    try {
      issuer = new java.net.URI(oidc.issuer());
    } catch (java.net.URISyntaxException invalid) {
      warnings.add(new JCustosBootstrapWarning(Severity.ERROR, OIDC_ISSUER_NOT_HTTPS,
          ".issuer(...) is not a valid URI: " + invalid.getReason(),
          "Use the https issuer URL the provider publishes in its discovery document."));
      return;
    }
    if (reportEndpointNotHttps(issuer, OIDC_ISSUER_NOT_HTTPS, ".issuer", warnings)) {
      return;
    }
    if (!oidc.scopes().contains("openid")) {
      warnings.add(new JCustosBootstrapWarning(Severity.ERROR, "oidc/scope-without-openid",
          ".oidc(...) scope must include \"openid\" (it is an OIDC spec requirement).",
          "Add .scope(\"openid\", ...)."));
      return;
    }
    if (oidc.redirectUri() != null && !isHttpsOrLoopback(oidc.redirectUri())) {
      warnings.add(new JCustosBootstrapWarning(Severity.ERROR, "oidc/redirect-uri-not-https",
          ".redirectUri(" + oidc.redirectUri() + ") is neither https nor http://localhost*.",
          "Use an https redirect URI (or http://localhost... for local development)."));
      return;
    }
    if (oidc.logoutEnabled() && oidc.postLogoutRedirectUri() == null) {
      warnings.add(new JCustosBootstrapWarning(Severity.ERROR,
          "oidc/logout-without-post-logout-redirect-uri",
          ".logoutEnabled(true) needs a .postLogoutRedirectUri(...).",
          "Add .postLogoutRedirectUri(URI.create(\"https://app.example/\"))."));
      return;
    }

    // Publish a non-secret snapshot for OidcDiagnosticContributor. Like the gate below it judges
    // the recorded values only (SB41).
    eu.jsentinel.jcustos.dx.diagnostics.OidcDiagnosticState.publish(
        new eu.jsentinel.jcustos.dx.diagnostics.OidcDiagnosticState.Snapshot(
            oidc.requireNonce(), oidc.userInfoEnabled(), oidc.logoutEnabled(),
            !oidc.acrValues().isEmpty()));

    // JS-SEC-056 (CWE-1188): disabling the OIDC nonce removes the code-flow replay / login-CSRF
    // defence. Like the PKCE gate above it is an ERROR in STRICT and PRODUCTION; only STRICT
    // refuses to boot, PRODUCTION reports it. SB41: the gate judges the recorded flag - no
    // shipped flow reads it, and HttpAuthorizationCodeFlow sends a nonce only when the caller
    // passes one.
    if (!oidc.requireNonce()) {
      Severity sev = switch (state.mode()) {
        case STRICT, PRODUCTION -> Severity.ERROR;
        default -> Severity.INFO;
      };
      warnings.add(new JCustosBootstrapWarning(sev, "oidc/nonce-disabled",
          "OIDC nonce is disabled (.requireNonce(false))" + RECORDED_VALUE_ONLY + ".",
          "Keep the nonce enabled — it binds the id_token to this login and defends the code flow "
              + "against id_token replay / login-CSRF."));
    }
  }

  /** Registration source of a service the bootstrap found through {@code META-INF/services}. */
  protected static final String SOURCE_SPI_REGISTERED = "spi-registered";

  /**
   * Wires the {@link AuthenticationService} and the {@link AuthorizationService}: the one
   * passed to {@code .authentication(...)} / {@code .authorization(...)}, otherwise the one
   * registered through {@code META-INF/services} - {@code @JCustosAutoService} writes that
   * entry - as {@link JCustosServiceResolver} resolves it at run time.
   *
   * <p>Until 00.84.00 the REST and standalone bootstraps read the explicit calls only and
   * reported {@code missing-authentication-service} / {@code missing-authorization-service}
   * as an ERROR although the service was registered and their own hint called that
   * registration sufficient; a {@code STRICT} bootstrap therefore refused to start. The
   * findings now mean what they say: no service at all. Several registered implementations
   * are reported as {@code ambiguous-authentication-service} /
   * {@code ambiguous-authorization-service} (ERROR), the resolver refuses to pick one.
   *
   * @param bootstrapName the entry point named in the findings, e.g.
   *                      {@code RestSecurity.bootstrap()}
   * @param services      registered services, appended to
   * @param warnings      findings, appended to
   * @since 00.84.00
   */
  protected final void applyAuthenticationAndAuthorization(String bootstrapName,
                                                           List<RegisteredJCustosService> services,
                                                           List<JCustosBootstrapWarning> warnings) {
    AuthenticationService<?, ?> authn = state.authenticationService();
    if (authn != null) {
      JCustosServiceResolver.setAuthenticationService(authn);
      services.add(new RegisteredJCustosService(
          AuthenticationService.class, authn.getClass(), "bootstrap-explicit", false));
    } else {
      registeredService(AuthenticationService.class, "authentication", bootstrapName,
          JCustosServiceResolver::findAuthenticationService, services, warnings);
    }

    AuthorizationService<?> authz = state.authorizationService();
    if (authz != null) {
      JCustosServiceResolver.setAuthorizationService(authz);
      services.add(new RegisteredJCustosService(
          AuthorizationService.class, authz.getClass(), "bootstrap-explicit", false));
    } else {
      registeredService(AuthorizationService.class, "authorization", bootstrapName,
          JCustosServiceResolver::findAuthorizationService, services, warnings);
    }
  }

  private static void registeredService(Class<?> spi,
                                        String concern,
                                        String bootstrapName,
                                        Supplier<? extends Optional<?>> lookup,
                                        List<RegisteredJCustosService> services,
                                        List<JCustosBootstrapWarning> warnings) {
    String name = spi.getSimpleName();
    Optional<?> registered;
    try {
      registered = lookup.get();
    } catch (IllegalStateException severalImplementations) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.ERROR,
          AMBIGUOUS_REGISTRATION_PREFIX + concern + "-service",
          "Several " + name + " implementations are registered for " + bootstrapName
              + " and none was passed explicitly: " + severalImplementations.getMessage(),
          "Register exactly one via @JCustosAutoService(" + name + ".class), or call ."
              + concern + "(...)."));
      return;
    }
    if (registered.isPresent()) {
      services.add(new RegisteredJCustosService(
          spi, registered.get().getClass(), SOURCE_SPI_REGISTERED, false));
      return;
    }
    warnings.add(new JCustosBootstrapWarning(
        Severity.ERROR,
        "missing-" + concern + "-service",
        "No " + name + " configured for " + bootstrapName + ".",
        "Call ." + concern + "(...) or register an implementation via "
            + "@JCustosAutoService(" + name + ".class)."));
  }

  /**
   * JS-SEC-085 (CWE-1188): publishes {@code .denyByDefault(...)} to the resolver and
   * reports allow-by-omission. No builder offered the switch before, yet the resolver's
   * Javadoc asked production applications to turn it on at bootstrap; with the flag off
   * the adapters' cross-checks returned without a finding - a {@code .mode(STRICT)}
   * application booted green although every unannotated handler was public.
   */
  protected final void applyDenyByDefaultConfiguration(List<RegisteredJCustosService> services,
                                                       List<JCustosBootstrapWarning> warnings) {
    Boolean configured = state.denyByDefault();
    if (configured != null) {
      JCustosServiceResolver.setDenyByDefault(configured);
      services.add(new RegisteredJCustosService(
          JCustosServiceResolver.class, Boolean.class,
          "bootstrap-deny-by-default=" + configured, false));
    }
    if (JCustosServiceResolver.isDenyByDefault()) {
      return;
    }
    Severity severity = switch (state.mode()) {
      case STRICT -> Severity.ERROR;
      case PRODUCTION -> Severity.WARNING;
      default -> null;
    };
    if (severity != null) {
      warnings.add(new JCustosBootstrapWarning(
          severity,
          "authorization/allow-by-omission",
          "Deny-by-default is off: an element without a security annotation is served to everyone.",
          "Call .denyByDefault(true) and mark public entry points with @PublicRoute."));
    }
  }

  /**
   * Consumes the {@link AuditState} accumulated by {@code .audit(...)}
   * calls, applies the validation rules from Konzept §6.4, builds the
   * resulting {@link JCustosAuditService} (Konzept §6.2), registers
   * it via {@link JCustosServiceResolver#setJCustosAuditService(JCustosAuditService)}
   * and adds a {@link RegisteredJCustosService} entry plus any
   * required warnings.
   *
   * <p>Unless {@code .credentialEvents(false)} is set, it also builds a
   * {@link CredentialAuditPublisher} over the audit service in effect and
   * registers it through
   * {@link JCustosServiceResolver#setCredentialAuditPublisher(CredentialAuditPublisher)},
   * listed as {@code CredentialAuditPublisher} / {@code bootstrap-composed}
   * (SB19, since 00.84.30). The audit service in effect is the one
   * {@code .audit(...)} builds, or - without {@code .audit(...)}, or with
   * {@code .audit(...)} that only sets {@code .credentialEvents(...)} - the one
   * already registered through {@code META-INF/services} or
   * {@link JCustosServiceResolver#setJCustosAuditService(JCustosAuditService)}.
   * With {@code .credentialEvents(false)}, or when no audit service is in effect,
   * a publisher registered earlier is cleared, so it never keeps writing into an
   * audit service an earlier bootstrap configured.</p>
   *
   * <p>SB67 (since 00.85.00): a logging sink whose logger has {@code INFO}
   * disabled - composed by {@code .logging()}, or inside a
   * {@link DefaultCompositeAuditService} passed to {@code .securityAuditService(...)}
   * or registered elsewhere (also when {@code .audit(...)} only sets
   * {@code .credentialEvents(...)}) - is reported as {@code audit/logging-sink-disabled}.
   * A {@code CompositeAuditService} or a custom service holding a
   * {@link LoggingAuditSink} is not recognised here; the sink's own throttled
   * framework warning still reports it.</p>
   *
   * <p>Called by each adapter's {@code install()} immediately after
   * authn/authz wiring so the audit service is in place before any
   * other dependent setup.
   */
  protected final void applyAuditConfiguration(List<RegisteredJCustosService> services,
                                               List<JCustosBootstrapWarning> warnings) {
    if (!state.auditConfigured()) {
      Result<Optional<JCustosAuditService>, String> lookup =
          registration(JCustosServiceResolver::findJCustosAuditService);
      if (lookup.isFailure()) {
        // ER32: several registrations - reported as ambiguous-audit-service by
        // reportAmbiguousRegistrations, which refuses the start; until then no credential
        // publisher may keep writing into one an earlier bootstrap configured
        applyCredentialEvents(null, true, services);
        return;
      }
      Optional<JCustosAuditService> registered = lookup.getOrThrow();
      // JS-SEC-080 (CWE-778): no .audit(...) and nothing registered elsewhere means the
      // application runs without an audit trail. Say so - as an error in STRICT.
      if (registered.isEmpty()) {
        Severity severity = state.mode() == JCustosBootstrapMode.STRICT ? Severity.ERROR : Severity.WARNING;
        warnings.add(new JCustosBootstrapWarning(
            severity,
            "audit/noop-fallback",
            "No JCustosAuditService is configured; security events are discarded.",
            "Call .audit(a -> a.logging()) (or .ringBuffer(n), .storeBacked(...)) or register a "
                + "JCustosAuditService via META-INF/services."));
      }
      // SB67 (CWE-778): a DefaultCompositeAuditService from META-INF/services whose
      // logging sink writes nothing keeps events in the ring buffer only.
      if (registered.orElse(null) instanceof DefaultCompositeAuditService composite) {
        reportIneffectiveLoggingSink(composite.loggingSink(), false, warnings);
      }
      // SB19 (CWE-778): credential events are on by default for an audit service from
      // META-INF/services or JCustosServiceResolver.setJCustosAuditService as well, not
      // only for one built by .audit(...).
      applyCredentialEvents(registered.orElse(null), true, services);
      return;
    }
    AuditState audit = state.auditState();
    boolean credentialEvents = !audit.credentialEventsConfigured() || audit.credentialEventsEnabled();

    // SB19: .audit(a -> a.credentialEvents(...)) without a selection method switches the
    // credential events of the audit service already registered (META-INF/services or the
    // resolver); it must not replace that service with a fresh in-memory ring buffer.
    // Without a registered service it keeps composing the default, as before 00.84.30.
    if (audit.credentialEventsConfigured() && audit.directService() == null
        && !audit.hasCompositionInputs()) {
      Result<Optional<JCustosAuditService>, String> lookup =
          registration(JCustosServiceResolver::findJCustosAuditService);
      if (lookup.isFailure()) {
        // ER32: reported as ambiguous-audit-service, which refuses the start; composing a
        // default here would hide the registrations instead of naming them
        applyCredentialEvents(null, credentialEvents, services);
        return;
      }
      Optional<JCustosAuditService> registered = lookup.getOrThrow();
      if (registered.isPresent()) {
        // SB67: the registered service stays in effect, so its logging sink is diagnosed
        // exactly as in the branch without .audit(...).
        if (registered.get() instanceof DefaultCompositeAuditService composite) {
          reportIneffectiveLoggingSink(composite.loggingSink(), false, warnings);
        }
        applyCredentialEvents(registered.get(), credentialEvents, services);
        return;
      }
    }

    // empty .audit(a -> {})
    if (!audit.hasAnySelection()) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.ERROR,
          "audit/missing-service",
          ".audit(...) was called without a selection method.",
          "Choose one of .securityAuditService(...), .storeBacked(...), .logging(), .ringBuffer(n)."));
      return;
    }

    boolean directWithComposition = audit.directService() != null
        && audit.hasCompositionInputs();
    if (directWithComposition) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.ERROR,
          "audit/conflicting-direct-service",
          ".securityAuditService(...) was combined with another audit selection method.",
          "Either pass a pre-built service via .securityAuditService(...), or compose via .storeBacked(...) / .logging() / .ringBuffer(...). Not both."));
      // do not register anything when configuration is ambiguous
      return;
    }

    if (audit.storeBackedRequested() && audit.storeBackedStore() == null) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.ERROR,
          "audit/store-backed-without-store",
          ".storeBacked(null) is not a valid audit configuration.",
          "Pass a non-null AuditEventStore to .storeBacked(...)."));
      return;
    }

    reportUnboundedInMemoryAuditStore(audit, warnings);

    if (audit.ringBufferEnabled() && audit.ringBufferCapacityProvided()
        && audit.ringBufferCapacity() <= 0) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.ERROR,
          "audit/invalid-ring-buffer-capacity",
          ".ringBuffer(" + audit.ringBufferCapacity() + ") — capacity must be > 0.",
          "Pass a positive int (RingBufferAuditSink.DEFAULT_CAPACITY = 256)."));
      return;
    }

    JCustosAuditService finalService;
    String source;
    if (audit.directService() != null) {
      finalService = audit.directService();
      source = "bootstrap-explicit";
      if (finalService instanceof DefaultCompositeAuditService composite) {
        reportIneffectiveLoggingSink(composite.loggingSink(), false, warnings);
      }
    } else {
      LoggingAuditSink loggingSink = audit.loggingEnabled() ? new LoggingAuditSink() : null;
      finalService = buildComposedAuditService(audit, loggingSink);
      source = "bootstrap-composed";
      reportIneffectiveLoggingSink(loggingSink, audit.storeBackedRequested(), warnings);
    }

    JCustosServiceResolver.setJCustosAuditService(finalService);
    services.add(new RegisteredJCustosService(
        JCustosAuditService.class, finalService.getClass(), source, false));

    applyCredentialEvents(finalService, credentialEvents, services);
  }

  /**
   * SB66 (CWE-770, CWE-400): an unbounded {@link InMemoryAuditEventStore} behind
   * {@code .storeBacked(...)} keeps every audit event on the heap until the
   * application purges it, and many events can be triggered without a login.
   * Reported as {@code audit/in-memory-store-unbounded} - a WARNING in
   * {@code PRODUCTION}, an ERROR in {@code STRICT}, nothing in the other modes.
   * The finding does not stop the registration; {@code STRICT} fails at the
   * error gate. A store built with an explicit capacity is not reported.
   */
  private void reportUnboundedInMemoryAuditStore(AuditState audit,
                                                 List<JCustosBootstrapWarning> warnings) {
    if (!audit.storeBackedRequested()
        || !(audit.storeBackedStore() instanceof InMemoryAuditEventStore inMemory)
        || inMemory.capacity().isPresent()) {
      return;
    }
    Severity severity = switch (state.mode()) {
      case STRICT -> Severity.ERROR;
      case PRODUCTION -> Severity.WARNING;
      default -> null;
    };
    if (severity != null) {
      warnings.add(new JCustosBootstrapWarning(
          severity,
          AUDIT_IN_MEMORY_STORE_UNBOUNDED,
          "The audit store keeps every event on the heap; without a scheduled purgeOlderThan "
              + "an unauthenticated client can exhaust memory.",
          "Use a persistent AuditEventStore with a scheduled purgeOlderThan, or construct "
              + "InMemoryAuditEventStore with an explicit capacity."));
    }
  }

  /**
   * SB67 (CWE-778): a {@link LoggingAuditSink} whose logger has {@code INFO}
   * disabled writes nothing, and in the default composition it is the only
   * durable channel next to the in-memory ring buffer. Reported as
   * {@code audit/logging-sink-disabled}: without a store-backed service an ERROR
   * in {@code STRICT} and a WARNING otherwise; with {@code .storeBacked(...)} a
   * WARNING in every mode, because the store keeps a durable record. The finding
   * does not stop the registration; {@code STRICT} fails at the error gate.
   *
   * @param loggingSink the logging sink in effect, or {@code null} for none
   * @param storeBacked whether a store-backed audit service records the events too
   * @param warnings    the running finding list to append to
   */
  private void reportIneffectiveLoggingSink(LoggingAuditSink loggingSink, boolean storeBacked,
                                            List<JCustosBootstrapWarning> warnings) {
    if (loggingSink == null || loggingSink.isEffective()) {
      return;
    }
    Severity severity = !storeBacked && state.mode() == JCustosBootstrapMode.STRICT
        ? Severity.ERROR
        : Severity.WARNING;
    String message = storeBacked
        ? "Audit logging sink is configured but INFO is disabled for logger '"
            + LoggingAuditSink.AUDIT_LOGGER_NAME
            + "'; only the audit store and the in-memory ring buffer record events."
        : "Audit logging sink is configured but INFO is disabled for logger '"
            + LoggingAuditSink.AUDIT_LOGGER_NAME
            + "'; only the in-memory ring buffer records events.";
    warnings.add(new JCustosBootstrapWarning(
        severity,
        AUDIT_LOGGING_SINK_DISABLED,
        message,
        "Enable INFO for " + LoggingAuditSink.AUDIT_LOGGER_NAME
            + " (dedicated appender recommended) or add .storeBacked(...)."));
  }

  /**
   * SB19 (CWE-778, CWE-684): registers a {@link CredentialAuditPublisher} over
   * {@code auditService} when {@code enabled}, listed as
   * {@code CredentialAuditPublisher} / {@code bootstrap-composed}; otherwise, or
   * when there is no audit service, clears a publisher registered earlier. Until
   * 00.84.30 the flag was only listed as a marker entry and nothing built the
   * publisher, so no {@code CredentialVerification*} / {@code CredentialRehashed}
   * event was ever written.
   *
   * @param auditService the audit service in effect, or {@code null} for none
   * @param enabled      whether the credential events are on
   * @param services     the running service registry to append to
   */
  private static void applyCredentialEvents(JCustosAuditService auditService, boolean enabled,
                                            List<RegisteredJCustosService> services) {
    if (auditService == null || !enabled) {
      JCustosServiceResolver.setCredentialAuditPublisher(null);
      return;
    }
    JCustosServiceResolver.setCredentialAuditPublisher(new CredentialAuditPublisher(auditService));
    services.add(new RegisteredJCustosService(
        CredentialAuditPublisher.class, CredentialAuditPublisher.class,
        "bootstrap-composed", false));
  }

  private static JCustosAuditService buildComposedAuditService(AuditState audit,
                                                               LoggingAuditSink loggingSink) {
    boolean store = audit.storeBackedRequested();
    boolean ring = audit.ringBufferEnabled();
    boolean logging = loggingSink != null;

    JCustosAuditService storeService = store
        ? new StoreBackedJCustosAuditService(audit.storeBackedStore())
        : null;
    RingBufferAuditSink ringSink = ring
        ? new RingBufferAuditSink(audit.ringBufferCapacity())
        : null;

    // store-only
    if (store && !ring && !logging) {
      return storeService;
    }

    // sinks-only — core CompositeAuditService requires a ring buffer
    // in slot 1; if no ring buffer was requested but logging was,
    // create a default ring buffer so the core composite is satisfied.
    if (!store) {
      if (ringSink == null) {
        ringSink = new RingBufferAuditSink();
      }
      AuditSink[] extras = loggingSink == null ? new AuditSink[0] : new AuditSink[]{loggingSink};
      return new eu.jsentinel.jcustos.audit.CompositeAuditService(ringSink, extras);
    }

    // mixed: store-backed + at least one sink → tee them
    List<AuditSink> sinks = new ArrayList<>();
    if (ringSink != null) sinks.add(ringSink);
    if (loggingSink != null) sinks.add(loggingSink);
    JCustosAuditService sinksComposite;
    if (sinks.isEmpty()) {
      // unreachable here (store-only path returned above) but defensive
      return storeService;
    } else if (sinks.size() == 1 && sinks.get(0) instanceof RingBufferAuditSink rbs) {
      sinksComposite = new eu.jsentinel.jcustos.audit.CompositeAuditService(rbs);
    } else if (ringSink != null) {
      AuditSink[] extras = loggingSink != null ? new AuditSink[]{loggingSink} : new AuditSink[0];
      sinksComposite = new eu.jsentinel.jcustos.audit.CompositeAuditService(ringSink, extras);
    } else {
      // logging-only sinks with store-backed → need a synthetic ring buffer
      sinksComposite = new eu.jsentinel.jcustos.audit.CompositeAuditService(
          new RingBufferAuditSink(), loggingSink);
    }
    return new TeeingJCustosAuditService(storeService, sinksComposite);
  }

  /**
   * Identifies the kind of adapter calling
   * {@link #applySessionConfiguration} so adapter-specific INFO codes
   * (Konzept §4.1, §13.2) can be emitted from the shared helper.
   */
  protected enum AdapterKind {
    VAADIN, REST, STANDALONE
  }

  /**
   * Consumes the {@link SessionState} accumulated by
   * {@code .sessions(...)} calls and applies it per Konzept §7. The
   * {@code adapter} parameter selects the adapter-specific
   * informational codes:
   * <ul>
   *   <li>{@link AdapterKind#STANDALONE} — any selection produces
   *       {@code standalone/sessions-not-applicable} (INFO) and the
   *       resolver is not touched.</li>
   *   <li>{@link AdapterKind#REST} and {@link AdapterKind#VAADIN} — full
   *       consumption; the store of {@code storeBacked} is listed here and
   *       wired by the adapter's bootstrap (REST: the revocation check of the
   *       filters, JS-SEC-131; Vaadin: session management and revocation).
   *       On REST, lifetime and security-version drift additionally need a
   *       subject resolver that supplies the session data; the REST bootstrap
   *       reports one that does not (SB60, see
   *       {@link #sessionLifetimeEvaluated(List)}).</li>
   * </ul>
   */
  protected final void applySessionConfiguration(AdapterKind adapter,
                                                 List<RegisteredJCustosService> services,
                                                 List<JCustosBootstrapWarning> warnings) {
    if (!state.sessionsConfigured()) {
      return;
    }
    SessionState session = state.sessionState();
    if (!session.hasAnySelection()) {
      // empty .sessions(s -> {}) — silent on purpose; no diagnostic noise
      return;
    }

    if (adapter == AdapterKind.STANDALONE) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.INFO,
          "standalone/sessions-not-applicable",
          ".sessions(...) was configured on StandaloneSecurity.bootstrap(); the CLI adapter has no session model.",
          "Drop the .sessions(...) call or use Vaadin / REST adapters."));
      return;
    }

    // Validate timeout/lifetime up front
    if (session.timeoutConfigured() && !isValidDuration(session.idleTimeout())) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.ERROR,
          "sessions/invalid-timeout",
          ".timeout(" + session.idleTimeout() + ") — must be a positive, finite Duration.",
          "Pass Duration.ofMinutes(n) with n > 0."));
      return;
    }
    if (session.absoluteLifetimeConfigured() && !isValidDuration(session.absoluteLifetime())) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.ERROR,
          "sessions/invalid-timeout",
          ".absoluteLifetime(" + session.absoluteLifetime() + ") — must be a positive, finite Duration.",
          "Pass Duration.ofHours(n) with n > 0."));
      return;
    }

    // .timeout(...) without .storeBacked(...) AND without .policy(...) is invalid
    boolean timeoutWithoutHome = (session.timeoutConfigured() || session.absoluteLifetimeConfigured())
        && session.sessionStore() == null
        && session.policy() == null;
    if (timeoutWithoutHome) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.ERROR,
          "sessions/missing-store",
          ".timeout(...) / .absoluteLifetime(...) were configured without a SessionStore or SessionPolicy.",
          "Pair the timeout with .storeBacked(...) or .policy(...)."));
      return;
    }

    // BL06 (V00.81, CWE-613 / JS-SEC-035): store-backed sessions WITHOUT any
    // lifetime enforcement are a silent no-op — sessions never expire, even in
    // PRODUCTION/STRICT. 00.79.40 only shipped a log WARN; gate it the
    // JS-SEC-056 mode-dependent way so STRICT fails the boot and PRODUCTION
    // surfaces an ERROR finding, while local dev stays at INFO.
    boolean storeWithoutLifetime = session.sessionStore() != null
        && session.policy() == null
        && !session.timeoutConfigured()
        && !session.absoluteLifetimeConfigured();
    // SB60 (CWE-613): "the secure default applies" is only true where the adapter's request
    // path can evaluate the policy; REST says otherwise for a resolver without session
    // metadata and reports rest/session-lifetime-inert instead.
    if (storeWithoutLifetime && sessionLifetimeEvaluated(services)) {
      // JS-SEC-065 (CWE-1188): since 00.84.00 the resolver default is an enforcing
      // TimeoutSessionPolicy (30 min idle / 12 h absolute), so an unconfigured lifetime is no
      // longer a silent no-op and no longer gates STRICT or PRODUCTION; the finding stays as
      // INFO so the implicit choice is visible in the bootstrap report.
      warnings.add(new JCustosBootstrapWarning(Severity.INFO, "sessions/no-timeout-policy",
          ".storeBacked(...) sessions are configured without .timeout(...) / "
              + ".absoluteLifetime(...) / .policy(...) — the secure default applies "
              + "(30 min idle, 12 h absolute, rotation after login).",
          "Configure .timeout(Duration) and .absoluteLifetime(Duration) to choose your own "
              + "limits, or supply a custom .policy(...)."));
    }

    // SB28 (CWE-613, CWE-636): the Vaadin and REST adapters ask a policy only
    // evaluate(SessionMetadata); no adapter calls beforeNavigation(SessionContext), the
    // interface's only abstract method. A custom policy written against beforeNavigation
    // alone inherits an evaluate() that answers Active for every session - and, because a
    // custom .policy(...) wins below, it also replaces the secure default. NoopSessionPolicy
    // is the documented opt-out and is not reported here.
    if (session.policy() != null && SessionPolicies.inheritsDefaultEvaluate(session.policy())) {
      Severity severity = switch (state.mode()) {
        case STRICT, PRODUCTION -> Severity.ERROR;
        default -> Severity.WARNING;
      };
      warnings.add(new JCustosBootstrapWarning(severity, SESSION_POLICY_WITHOUT_EVALUATE,
          SessionPolicies.inheritedEvaluateMessage(session.policy(), "the Vaadin and REST adapters"),
          SessionPolicies.inheritedEvaluateRemedy()));
    }

    // Policy: custom .policy(...) wins; otherwise construct TimeoutSessionPolicy
    SessionPolicy<?> effectivePolicy = session.policy();
    if (effectivePolicy == null
        && (session.timeoutConfigured() || session.absoluteLifetimeConfigured())) {
      effectivePolicy = buildTimeoutSessionPolicy(session);
    }
    if (effectivePolicy != null) {
      registerSessionPolicy(effectivePolicy);
      services.add(new RegisteredJCustosService(
          SessionPolicy.class, effectivePolicy.getClass(),
          session.policy() != null ? "bootstrap-explicit" : "bootstrap-composed",
          false));
    }

    // JCustosVersion + SubjectIdResolver
    if (session.securityVersionStore() != null) {
      JCustosServiceResolver.setJCustosVersionStore(session.securityVersionStore());
      services.add(new RegisteredJCustosService(
          JCustosVersionStore.class, session.securityVersionStore().getClass(),
          "bootstrap-explicit", false));
      // ER32: an ambiguous registration is reported as ambiguous-subject-id-resolver, which
      // refuses the start once the configuration pass is complete
      if (session.subjectIdResolver() == null
          && registration(JCustosServiceResolver::findSubjectIdResolver)
              .map(Optional::isEmpty).getOrElse(false)) {
        warnings.add(new JCustosBootstrapWarning(
            Severity.ERROR,
            "security-version-without-subject-id-resolver",
            ".securityVersion(...) was configured without a SubjectIdResolver; drift detection cannot resolve subjects.",
            "Call .subjectIdResolver(...) or register one via @JCustosAutoService."));
      }
    }
    if (session.subjectIdResolver() != null) {
      registerSubjectIdResolver(session.subjectIdResolver());
      services.add(new RegisteredJCustosService(
          SubjectIdResolver.class, session.subjectIdResolver().getClass(),
          "bootstrap-explicit", false));
    }

    // SessionStore — recorded here, wired by the adapter: Vaadin hands it to the session
    // management route and the revocation check, REST to RestSessionRevocation (JS-SEC-131).
    // Until 00.84.00 REST did not read the store and was told so with the INFO
    // rest/session-store-unused, which its own bootstrap then had to filter out again.
    if (session.sessionStore() != null) {
      services.add(new RegisteredJCustosService(
          SessionStore.class, session.sessionStore().getClass(),
          "bootstrap-explicit", false));
    }
  }

  /**
   * Whether the adapter's request path can evaluate the session lifetime with what the
   * application wired so far. {@link #applySessionConfiguration} announces the secure
   * default (INFO {@code sessions/no-timeout-policy}) only when this answers {@code true}.
   *
   * <p>The default answers {@code true}: the Vaadin adapter reads the lifetime from its own
   * session. SB60 (CWE-613): the REST bootstrap overrides it, because the REST filters get
   * the lifetime only from a subject resolver that overrides
   * {@code RestSubjectResolver.resolveSessionMetadata}; it reports such a resolver itself.
   *
   * @param services the services registered so far, the subject resolver among them
   * @return whether the lifetime is evaluated on the adapter's request path
   * @since 00.84.30
   */
  protected boolean sessionLifetimeEvaluated(List<RegisteredJCustosService> services) {
    return true;
  }

  private static boolean isValidDuration(Duration d) {
    return d != null && !d.isNegative() && !d.isZero();
  }

  private static SessionPolicy<?> buildTimeoutSessionPolicy(SessionState session) {
    TimeoutSessionPolicy.Config defaults = TimeoutSessionPolicy.Config.defaults();
    Duration idle = session.idleTimeout() != null ? session.idleTimeout() : defaults.idleTimeout();
    Duration absolute = session.absoluteLifetime() != null
        ? session.absoluteLifetime() : defaults.absoluteLifetime();
    // JS-SEC-065: the login route follows the resolver, not the hardcoded default.
    TimeoutSessionPolicy.Config config = new TimeoutSessionPolicy.Config(
        idle, absolute, defaults.rotateSessionAfterLogin(),
        "/" + JCustosServiceResolver.loginRouteName());
    // ER32: an ambiguous audit registration is reported as ambiguous-audit-service, which
    // refuses the start once the configuration pass is complete
    JCustosAuditService audit = registration(JCustosServiceResolver::findJCustosAuditService)
        .getOrElse(Optional.empty())
        .orElseGet(NoopJCustosAuditService::new);
    return new TimeoutSessionPolicy<>(config, Clock.systemUTC(), audit);
  }

  @SuppressWarnings({"unchecked", "rawtypes"})
  private static void registerSessionPolicy(SessionPolicy<?> policy) {
    JCustosServiceResolver.setSessionPolicy((SessionPolicy) policy);
  }

  @SuppressWarnings({"unchecked", "rawtypes"})
  private static void registerSubjectIdResolver(SubjectIdResolver<?> resolver) {
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver) resolver);
  }

  /**
   * Helper: {@code true} iff the warning list contains any
   * {@link Severity#ERROR} entry. Provided here so adapter
   * subclasses don't each re-implement the same predicate.
   */
  protected static boolean warningsContainError(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().anyMatch(w -> w.severity() == Severity.ERROR);
  }

  /**
   * SA12-2-D1 (00.85.00): hands the mode of this bootstrap and the findings so
   * far to every registered
   * {@link eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapExtension}. Each
   * adapter's {@code install()} calls this once, after all of its own findings
   * and right before its {@code STRICT} gate, so that findings an extension adds
   * take part in that gate.
   *
   * @param warnings the running warning list to append to
   * @throws eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException when an
   *         extension refuses the start, in any mode
   */
  protected final void applyBootstrapExtensions(List<JCustosBootstrapWarning> warnings) {
    BootstrapExtensions.apply(state.mode(), warnings);
  }

  // ---- security keys (S9) -------------------------------------------------

  /**
   * What an adapter contributes to the security-key wiring: the assurance store it publishes
   * and the source of the current session's assurance (00.86.00, S9).
   *
   * @param store   the assurance store the adapter records proofs in; non-null
   * @param current the assurance of the current session; non-null
   * @since 00.86.00
   */
  protected record AdapterAssurance(AuthenticationAssuranceStore store,
                                    Supplier<Optional<AuthenticationAssurance>> current) {

    /** Validates the components. */
    public AdapterAssurance {
      Objects.requireNonNull(store, "store");
      Objects.requireNonNull(current, "current");
    }
  }

  /**
   * The maximum session lifetime a default assurance store of the bootstrap is bounded by
   * (RF02): the absolute lifetime of {@code .sessions(s -> s.absoluteLifetime(...))} when one is
   * configured, otherwise {@link AuthenticationAssuranceStore#DEFAULT_MAX_SESSION_LIFETIME} -
   * the absolute lifetime of the secure default policy. A full store drops the assurances older
   * than this before it refuses a new session.
   *
   * @return the lifetime; positive
   * @since 00.86.00
   */
  protected final Duration assuranceSessionLifetime() {
    SessionState session = state.sessionState();
    return session.absoluteLifetimeConfigured() && isValidDuration(session.absoluteLifetime())
        ? session.absoluteLifetime()
        : AuthenticationAssuranceStore.DEFAULT_MAX_SESSION_LIFETIME;
  }

  /**
   * Adapter hook of {@link #applySecurityKeyConfiguration}: publishes the assurance store where
   * the adapter records proofs and answers the source of the current session's assurance. The
   * default - REST and standalone - has none; the Vaadin bootstrap publishes the store to
   * {@code VaadinAuthenticationAssurance}.
   *
   * @param bundle   the bundle passed to {@code .securityKeys(...)}
   * @param services registered services, appended to
   * @param warnings findings, appended to
   * @return the adapter's assurance, or empty
   * @since 00.86.00
   */
  protected Optional<AdapterAssurance> adapterAssurance(WebAuthnServices bundle,
                                                        List<RegisteredJCustosService> services,
                                                        List<JCustosBootstrapWarning> warnings) {
    return Optional.empty();
  }

  /**
   * S9 (00.86.00, Architecture-WebAuthn 2.4, 5.5): consumes {@code .securityKeys(...)}.
   * <ol>
   *   <li>Checks the bundle ({@link SecurityKeyChecks}) and reports every finding with the
   *       severity its gravity has in the current mode; {@code STRICT} refuses to start on each
   *       one but the advisory findings ({@code webauthn/mds-stale},
   *       {@code webauthn/requiring-role-implied},
   *       {@code webauthn/withholding-without-assurance},
   *       {@code webauthn/assurance-cleanup-not-installed}) and the hint
   *       {@code webauthn/requiring-role-without-notification-sender}.</li>
   *   <li>Puts a {@link VersionBumpingRoleAssignmentStore} over the registered
   *       {@code JCustosVersionStore} in front of the bundle's role store - or keeps the one the
   *       bundle carries - and registers a {@link SecurityKeyRequirementTracker} on it. Without
   *       a version store the role store stays as it is: {@code webauthn/no-version-store}.</li>
   *   <li>When the policy has a role with a requirement: wraps the
   *       {@link AuthorizationService} in a {@link WithholdingAuthorizationService} (unless it is
   *       one already). Subjects are identified through the registered
   *       {@code SubjectIdResolver}, looked up at each call; without one, every requiring role is
   *       withheld (fail closed).</li>
   *   <li>Registers the bundle, with the decorated role store and the assurance store in
   *       effect, through {@link WebAuthnServices#register}, and publishes the check inputs
   *       ({@link SecurityKeyCheckInputs}) so the diagnostics judge it like this method.</li>
   * </ol>
   *
   * @param services registered services, appended to
   * @param warnings findings, appended to
   * @since 00.86.00
   */
  protected final void applySecurityKeyConfiguration(List<RegisteredJCustosService> services,
                                                     List<JCustosBootstrapWarning> warnings) {
    if (!state.securityKeysConfigured()) {
      return;
    }
    SecurityKeyState securityKeys = state.securityKeyState();
    WebAuthnServices bundle = securityKeys.services();
    Clock clock = securityKeys.clock();

    // ER32: an ambiguous hierarchy is reported as ambiguous-role-hierarchy, which refuses the
    // start; until then the checks see no inheritance, so every ambiguity is named at once
    RoleHierarchy hierarchy = registration(JCustosServiceResolver::roleHierarchy)
        .getOrElse((RoleHierarchy) NoopRoleHierarchy.INSTANCE);
    for (SecurityKeyChecks.Finding finding : SecurityKeyChecks.check(bundle,
        hierarchy, securityKeys.knownRoles(),
        securityKeys.configurationKeys(), clock.instant())) {
      warnings.add(new JCustosBootstrapWarning(finding.gravity().severityIn(state.mode()),
          finding.code(), finding.message(), finding.hint()));
    }

    RoleAssignmentStore roleStore = wireRoleChanges(bundle, clock, services, warnings);

    Optional<AdapterAssurance> adapter = adapterAssurance(bundle, services, warnings);
    AuthenticationAssuranceStore assuranceStore = bundle.assurances()
        .or(() -> adapter.map(AdapterAssurance::store))
        .orElse(null);

    if (SecurityKeyChecks.hasRequiringRule(bundle)) {
      Supplier<Optional<AuthenticationAssurance>> current = securityKeys.currentAssurance();
      if (current == null) {
        current = adapter.map(AdapterAssurance::current).orElse(null);
      }
      if (current == null) {
        current = Optional::empty;
        warnings.add(new JCustosBootstrapWarning(
            SecurityKeyChecks.Gravity.ADVISORY.severityIn(state.mode()),
            SecurityKeyDiagnosticCodes.WITHHOLDING_WITHOUT_ASSURANCE,
            "No source of the session assurance is configured: every role with a security-key "
                + "requirement is withheld from every request.",
            "Pass .securityKeys(services, k -> k.currentAssurance(...)) with the assurance of the "
                + "current request."));
      }
      wrapAuthorization(bundle, assuranceStore, current, clock, services, warnings);
    }

    WebAuthnServices registered = bundle;
    if (roleStore != bundle.roleStore()) {
      registered = registered.withRoleStore(roleStore);
    }
    if (bundle.assurances().isEmpty() && assuranceStore != null) {
      registered = registered.withAssurances(assuranceStore);
    }
    WebAuthnServices.register(registered);
    SecurityKeyCheckInputs.publish(new SecurityKeyCheckInputs.Snapshot(registered,
        securityKeys.knownRoles(), securityKeys.configurationKeys(), clock));
    services.add(new RegisteredJCustosService(WebAuthnServices.class,
        bundle.ceremonies().getClass(), "bootstrap-security-keys", false));
  }

  /**
   * The role store every role change must go through: the bundle's, decorated so a change
   * raises the subject's version, with the requirement tracker registered.
   */
  private RoleAssignmentStore wireRoleChanges(WebAuthnServices bundle, Clock clock,
                                              List<RegisteredJCustosService> services,
                                              List<JCustosBootstrapWarning> warnings) {
    RoleAssignmentStore roleStore = bundle.roleStore();
    VersionBumpingRoleAssignmentStore decorated;
    if (roleStore instanceof VersionBumpingRoleAssignmentStore alreadyDecorated) {
      decorated = alreadyDecorated;
    } else {
      Optional<JCustosVersionStore> versionStore;
      try {
        versionStore = JCustosServiceResolver.findJCustosVersionStore();
      } catch (IllegalStateException severalStores) {
        versionStore = Optional.empty();
      }
      if (versionStore.isEmpty()) {
        warnings.add(new JCustosBootstrapWarning(
            SecurityKeyChecks.Gravity.UNSAFE.severityIn(state.mode()),
            SecurityKeyDiagnosticCodes.NO_VERSION_STORE,
            "No single JCustosVersionStore is registered: a role change does not end the "
                + "subject's sessions, and no enrolment period starts when a role with a "
                + "requirement is granted.",
            "Call .sessions(s -> s.securityVersion(versionStore)) - an "
                + "ObservableJCustosVersionStore ends Vaadin sessions at once."));
        return roleStore;
      }
      decorated = new VersionBumpingRoleAssignmentStore(roleStore, versionStore.get());
    }
    decorated.addListener(new SecurityKeyRequirementTracker(bundle.evaluator(),
        bundle.accountStates(), bundle.inventory(), bundle.rpId(),
        auditResolvedPerRecord(), clock, new SecureRandom()));
    services.add(new RegisteredJCustosService(RoleAssignmentStore.class,
        VersionBumpingRoleAssignmentStore.class, "bootstrap-security-keys", false));
    return decorated;
  }

  /**
   * RF04: an audit service that resolves {@link JCustosServiceResolver#securityAuditService()}
   * for every record instead of capturing the service once at bootstrap. The security-key
   * requirement records then reach a decorator registered after the bootstrap - such as the
   * multi-factor audit bus bridge of {@code jCustos-events} - and an audit service configured
   * later, like the records of every other multi-factor producer.
   */
  private static JCustosAuditService auditResolvedPerRecord() {
    return new JCustosAuditService() {
      @Override
      public void publish(AuditEvent event) {
        JCustosServiceResolver.securityAuditService().publish(event);
      }

      @Override
      public List<AuditEvent> query(AuditQuery query) {
        return JCustosServiceResolver.securityAuditService().query(query);
      }
    };
  }

  /** Wraps the authorization service in effect in a {@link WithholdingAuthorizationService}. */
  @SuppressWarnings({"unchecked", "rawtypes"})
  private void wrapAuthorization(WebAuthnServices bundle,
                                 AuthenticationAssuranceStore assuranceStore,
                                 Supplier<Optional<AuthenticationAssurance>> current,
                                 Clock clock,
                                 List<RegisteredJCustosService> services,
                                 List<JCustosBootstrapWarning> warnings) {
    AuthorizationService<?> authorization = state.authorizationService();
    if (authorization == null) {
      try {
        authorization = JCustosServiceResolver.findAuthorizationService().orElse(null);
      } catch (IllegalStateException ambiguous) {
        // reported as ambiguous-authorization-service by the adapter
        return;
      }
    }
    if (authorization == null || authorization instanceof WithholdingAuthorizationService) {
      return;
    }
    RoleWithholdingService withholding = new RoleWithholdingService(bundle.evaluator(),
        bundle.accountStates(), bundle.inventory(),
        assuranceStore != null ? assuranceStore : new InMemoryAuthenticationAssuranceStore(),
        bundle.rpId(), auditResolvedPerRecord(), clock);
    SecurityKeyState securityKeys = state.securityKeyState();
    WithholdingAuthorizationService<?> wrapped = new WithholdingAuthorizationService(
        authorization, withholding,
        user -> registeredSubjectId(user),
        user -> registeredTenant(user),
        current,
        Optional.ofNullable(securityKeys.permissionMapping()));
    JCustosServiceResolver.setAuthorizationService(wrapped);
    services.add(new RegisteredJCustosService(AuthorizationService.class,
        WithholdingAuthorizationService.class, "bootstrap-security-keys", false));
  }

  /** The subject id of the registered resolver, or {@code null} (withholds every requiring role). */
  @SuppressWarnings({"unchecked", "rawtypes"})
  private static SubjectId registeredSubjectId(Object user) {
    try {
      Optional<SubjectIdResolver<Object>> resolver = JCustosServiceResolver.findSubjectIdResolver();
      return resolver.map(r -> r.resolve(user)).orElse(null);
    } catch (RuntimeException unavailable) {
      return null;
    }
  }

  /**
   * The tenant of the registered resolver, or {@code null} (withholds every requiring role):
   * without a resolver, and when the resolver answers {@code null} - never quietly the default
   * tenant.
   */
  private static TenantId registeredTenant(Object user) {
    try {
      Optional<SubjectIdResolver<Object>> resolver = JCustosServiceResolver.findSubjectIdResolver();
      return resolver.isPresent() ? resolver.get().tenantFor(user) : null;
    } catch (RuntimeException unavailable) {
      return null;
    }
  }

  // ---- sub-builder recorders ---------------------------------------------

  /**
   * Consumes the {@link RoleState} accumulated by
   * {@code .roles(...)} calls and applies it per Konzept §9.
   * Currently a single concern: {@code RoleHierarchy} wiring via
   * {@link JCustosServiceResolver#setRoleHierarchy(RoleHierarchy)}.
   * Missing hierarchy is INFO ({@code roles/missing-hierarchy}).
   * {@code RoleHierarchy.Builder.build()} surfaces cycle errors as
   * {@code IllegalStateException}; the helper translates that into
   * {@code roles/hierarchy-cycle} (STRICT throws).
   */
  protected final void applyRoleConfiguration(List<RegisteredJCustosService> services,
                                              List<JCustosBootstrapWarning> warnings) {
    if (!state.rolesConfigured()) {
      return;
    }
    RoleState roles = state.roleState();
    if (roles.hierarchy() == null) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.INFO,
          "roles/missing-hierarchy",
          ".roles(...) was called without .hierarchy(...).",
          "Configure a RoleHierarchy or drop the .roles(...) call."));
      return;
    }
    try {
      JCustosServiceResolver.setRoleHierarchy(roles.hierarchy());
      services.add(new RegisteredJCustosService(
          RoleHierarchy.class, roles.hierarchy().getClass(),
          "bootstrap-explicit", false));
    } catch (IllegalStateException cycle) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.ERROR,
          "roles/hierarchy-cycle",
          "Role hierarchy is invalid: " + cycle.getMessage(),
          "Inspect the RoleHierarchy.Builder includes() chain and remove the cycle."));
    }
  }

  /**
   * Consumes the {@link CredentialState} accumulated by
   * {@code .credentials(...)} calls and applies it per Konzept §10.
   * The legacy {@code PasswordHasher} path is wired through
   * {@link JCustosServiceResolver#setPasswordHashingService(PasswordHasher)};
   * the V00.71 {@link PasswordHashingService} — from {@code .hashing(...)},
   * {@code .modern()} or {@code .pbkdf2Defaults()} — is wired through
   * {@link JCustosServiceResolver#setCredentialHashingService(PasswordHashingService)}
   * since 00.84.00 (JS-SEC-073, CWE-684) and is never stuffed into the
   * legacy setter.
   *
   * <p>{@code .pepper(...)} is composed into the pipeline that {@code .modern()}
   * or {@code .pbkdf2Defaults()} builds (since 00.84.00), listed as a service and
   * checked: an active key id that does not resolve to a usable key is
   * {@code credentials/pepper-active-key-unresolvable} (ERROR), because every
   * hash would fail. A finished pipeline from {@code .hashing(...)} cannot be
   * peppered afterwards; there, and without any pipeline, the pepper stays
   * inert and is reported as {@code dx/credential-pepper-recorded-not-wired}.
   * {@code .credentialStore(...)}, {@code .passwordChange(...)} and
   * {@code .passwordReset(...)} have no resolver and no consumer inside the
   * bootstrap: they are recorded for the application's own wiring and reported
   * as {@code dx/credential-<entry>-recorded-not-wired} (WARNING; STRICT → ERROR),
   * exactly like {@code .rateLimit(...)} since JS-SEC-055 — never as an
   * active service.</p>
   */
  protected final void applyCredentialConfiguration(List<RegisteredJCustosService> services,
                                                    List<JCustosBootstrapWarning> warnings) {
    if (!state.credentialsConfigured()) {
      return;
    }
    CredentialState cred = state.credentialState();
    // A pipeline handed over ready-made through .hashing(...) cannot take the pepper; the
    // pipelines .modern() and .pbkdf2Defaults() build here can.
    PasswordHashingService handedOver = cred.hashingService();
    PepperService pepper = cred.pepperService();
    boolean pepperComposed = false;

    // .modern() probe: load BouncyCastleHashingServices.modern(...) reflectively
    if (cred.modernRequested()) {
      Object loaded = loadModernHashingService(handedOver == null ? pepper : null);
      if (loaded == null) {
        warnings.add(new JCustosBootstrapWarning(
            Severity.ERROR,
            "credentials/modern-without-bc",
            pepper == null
                ? ".modern() requires the jCustos-crypto-bc module on the classpath."
                : ".modern() with .pepper(...) requires the jCustos-crypto-bc module, version"
                    + " 00.84.00 or later, on the classpath.",
            "Add the dependency:\n"
                + "  <dependency>\n"
                + "    <groupId>eu.jsentinel.jcustos</groupId>\n"
                + "    <artifactId>jCustos-crypto-bc</artifactId>\n"
                + "    <version>${jcustos.version}</version>\n"
                + "  </dependency>"));
        // do not register anything further when the explicit modern
        // request can't be honored
        return;
      }
      if (cred.hashingService() == null) {
        cred.hashingService((PasswordHashingService) loaded);
        pepperComposed = pepper != null;
      }
    }

    // .pbkdf2Defaults(): set BOTH worlds; never overwrite an explicit choice
    if (cred.pbkdf2DefaultsRequested()) {
      if (cred.passwordHasher() == null) {
        cred.passwordHasher(new Pbkdf2PasswordHasher());
      }
      if (cred.hashingService() == null) {
        // the same pipeline as PasswordHashingServices.defaults(), with the pepper
        cred.hashingService(pepper == null
            ? PasswordHashingServices.defaults()
            : PasswordHashingServices.defaults(Pbkdf2Defaults.referencePolicy(),
                new SemaphoreKdfExecutionLimiter(KdfResourceBudget.defaults()), pepper));
        pepperComposed = pepper != null;
      }
    }

    // legacy hasher path
    if (cred.passwordHasher() != null) {
      JCustosServiceResolver.setPasswordHashingService(cred.passwordHasher());
      services.add(new RegisteredJCustosService(
          PasswordHasher.class, cred.passwordHasher().getClass(),
          "bootstrap-explicit", false));
    }

    // V00.71 pipeline. JS-SEC-073 (CWE-684): the hashing service IS wired —
    // through its own resolver slot, never the legacy PasswordHasher setter —
    // so .modern() really activates Argon2id for everything that resolves
    // JCustosServiceResolver.credentialHashingService().
    if (cred.hashingService() != null) {
      JCustosServiceResolver.setCredentialHashingService(cred.hashingService());
      services.add(new RegisteredJCustosService(
          PasswordHashingService.class, cred.hashingService().getClass(),
          "bootstrap-explicit", false));
      kdfBudgetProblem(cred.hashingService()).ifPresent(warnings::add);
    }
    // A pepper composed into that pipeline is active and listed as a service.
    // An uncomposed pepper and the remaining pipeline entries have no resolver and
    // no consumer inside the bootstrap. Before 00.84.00 they appeared in services()
    // as "bootstrap-explicit", indistinguishable from the wired entries above and
    // falsely reading as "configured and active" — the JS-SEC-055 pattern.
    // Report them as recorded-not-wired instead: WARNING, and in STRICT a hard
    // boot failure, so nobody ships an inert pepper or credential store.
    Severity credentialRecordedNotWired = switch (state.mode()) {
      case STRICT -> Severity.ERROR;
      default -> Severity.WARNING;
    };
    if (pepper != null) {
      if (pepperComposed) {
        // the pepper is part of the wired pipeline: an active service, no finding
        services.add(new RegisteredJCustosService(
            PepperService.class, pepper.getClass(), "bootstrap-explicit", false));
        pepperActiveKeyProblem(pepper).ifPresent(warnings::add);
      } else {
        warnings.add(pepperNotWired(credentialRecordedNotWired, pepper.getClass(),
            handedOver != null));
      }
    }
    if (cred.credentialStore() != null) {
      warnings.add(recordedNotWired(credentialRecordedNotWired, "store", ".credentialStore(...)",
          cred.credentialStore().getClass(),
          "Hand the store to your application's credential wiring; drop the call if nothing reads it."));
    }
    if (cred.passwordChangeService() != null) {
      warnings.add(recordedNotWired(credentialRecordedNotWired, "change", ".passwordChange(...)",
          cred.passwordChangeService().getClass(),
          "Expose the service through your application's wiring; drop the call if nothing reads it."));
    }
    if (cred.passwordResetService() != null) {
      warnings.add(recordedNotWired(credentialRecordedNotWired, "reset", ".passwordReset(...)",
          cred.passwordResetService().getClass(),
          "Expose the service through your application's wiring; drop the call if nothing reads it."));
    }

    // STRICT-ERROR validation: change/reset need a hashing service
    boolean needsHashing = cred.passwordChangeService() != null
        || cred.passwordResetService() != null;
    if (needsHashing && cred.hashingService() == null) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.ERROR,
          "credentials/missing-hashing",
          "PasswordChangeService / PasswordResetService configured without .hashing(...).",
          "Call .hashing(...) or .pbkdf2Defaults() before .passwordChange(...) / .passwordReset(...)."));
    }
  }

  /** Code of the finding for a pepper the bootstrap could not compose into a pipeline. */
  private static final String PEPPER_RECORDED_NOT_WIRED =
      "dx/credential-pepper-recorded-not-wired";

  private static JCustosBootstrapWarning recordedNotWired(Severity severity, String entry,
                                                        String call, Class<?> impl, String remedy) {
    return new JCustosBootstrapWarning(
        severity,
        "dx/credential-" + entry + "-recorded-not-wired",
        call + " recorded " + impl.getName() + " but NO shipped jCustos module consumes it from the "
            + "bootstrap; the entry is inert unless your application wires it itself (JS-SEC-073).",
        remedy);
  }

  /**
   * The pepper could not be composed: the pipeline came finished from {@code .hashing(...)},
   * or there is no pipeline at all and {@code credentialHashingService()} falls back to the
   * unpeppered PBKDF2 defaults.
   */
  private static JCustosBootstrapWarning pepperNotWired(Severity severity, Class<?> impl,
                                                       boolean handedOver) {
    return handedOver
        ? new JCustosBootstrapWarning(
            severity,
            PEPPER_RECORDED_NOT_WIRED,
            ".pepper(...) recorded " + impl.getName() + ", but .hashing(...) handed over a"
                + " finished PasswordHashingService, which cannot be peppered afterwards; that"
                + " pipeline hashes and verifies with the pepper it was built with, not with this"
                + " one (JS-SEC-073).",
            "Build the pipeline with the pepper and drop .pepper(...):"
                + " .hashing(BouncyCastleHashingServices.modern(policy, limiter, pepper)) or"
                + " .hashing(PasswordHashingServices.defaults(policy, limiter, pepper)); or replace"
                + " .hashing(...) with .modern() or .pbkdf2Defaults() next to .pepper(...).")
        : new JCustosBootstrapWarning(
            severity,
            PEPPER_RECORDED_NOT_WIRED,
            ".pepper(...) recorded " + impl.getName() + ", but neither .modern() nor"
                + " .pbkdf2Defaults() builds a pipeline it could be composed into;"
                + " credentialHashingService() falls back to the unpeppered PBKDF2 defaults"
                + " (JS-SEC-073).",
            "Add .modern() (Argon2id, jCustos-crypto-bc) or .pbkdf2Defaults() next to"
                + " .pepper(...).");
  }

  /**
   * A composed pepper whose active key id does not resolve to a key of at least
   * {@link PepperReference#MIN_KEY_BYTES} bytes makes every {@code hash(...)} throw; report it
   * at boot instead of at the first registration. A service without an active key id is not
   * reported: it verifies peppered hashes and writes unpeppered ones, the way out of a pepper.
   * Since 00.85.00 the check asks {@link PepperService#containsKey(String)}, so a source whose
   * keys never leave a token is checked without reading key material.
   */
  private static Optional<JCustosBootstrapWarning> pepperActiveKeyProblem(PepperService pepper) {
    String problem;
    try {
      Optional<String> active = pepper.activeKeyId();
      if (active == null || active.isEmpty()) {
        return Optional.empty();
      }
      if (pepper.containsKey(active.get())) {
        return Optional.empty();
      }
      problem = "the active key id '" + active.get() + "' does not resolve to a key of at least "
          + PepperReference.MIN_KEY_BYTES + " bytes";
    } catch (RuntimeException lookupFailed) {
      problem = "looking up the active key failed (" + lookupFailed.getClass().getName() + ")";
    }
    return Optional.of(new JCustosBootstrapWarning(
        Severity.ERROR,
        "credentials/pepper-active-key-unresolvable",
        ".pepper(...) recorded " + pepper.getClass().getName() + ": " + problem
            + "; every new password hash would fail.",
        "Provision the active key in the pepper source, or make a key the source holds active."));
  }

  /**
   * SB21 (CWE-400, CWE-770): {@code credentials/kdf-budget-exceeds-heap} when
   * the KDF limiter of the wired pipeline admits fewer concurrent preferred
   * derivations than its {@code maxConcurrent} because the memory budget
   * binds, or when the derivations it admits need more than half of the heap.
   * The first is safe - the limiter sheds load instead of exhausting the
   * heap - and stays a WARNING in every mode, so the default budget on a
   * small heap never stops a STRICT boot. The second means the budget does
   * not protect the node: WARNING, an ERROR in STRICT. Silent for pipelines
   * whose budget is not known - any {@link PasswordHashingService} other than
   * {@link DefaultPasswordHashingService}, or a limiter other than
   * {@code SemaphoreKdfExecutionLimiter}.
   */
  private Optional<JCustosBootstrapWarning> kdfBudgetProblem(PasswordHashingService service) {
    if (!(service instanceof DefaultPasswordHashingService pipeline)) {
      return Optional.empty();
    }
    Optional<KdfBudgetReport> report = pipeline.kdfBudgetReport()
        .filter(KdfBudgetReport::exceedsBudgetOrHeap);
    if (report.isEmpty()) {
      return Optional.empty();
    }
    KdfBudgetReport r = report.get();
    KdfResourceBudget budget = r.budget();
    long mib = KdfResourceBudget.MEMORY_UNIT_BYTES;
    StringBuilder message = new StringBuilder()
        .append("The KDF limiter of the password-hashing pipeline (maxConcurrent ")
        .append(budget.maxConcurrent()).append(", memory budget ")
        .append(budget.maxMemoryBytes() / mib).append(" MiB, heap ")
        .append(r.heapMaxBytes() / mib).append(" MiB) runs ")
        .append(r.concurrentRuns()).append(" preferred derivation(s) of about ")
        .append(r.bytesPerRun() / mib).append(" MiB at a time");
    if (r.memoryBound()) {
      message.append("; ").append(budget.maxConcurrent()).append(" would need ")
          .append(r.requiredBytes() / mib)
          .append(" MiB, so further logins wait and are refused after ")
          .append(budget.maxWait().toMillis()).append(" ms");
    }
    if (r.admitsMoreThanHalfHeap()) {
      message.append("; together they may hold ").append(r.admittedBytes() / mib)
          .append(" MiB, more than half of the heap, so an anonymous login burst can exhaust it");
    }
    message.append('.');
    Severity severity = state.mode() == JCustosBootstrapMode.STRICT && r.admitsMoreThanHalfHeap()
        ? Severity.ERROR
        : Severity.WARNING;
    return Optional.of(new JCustosBootstrapWarning(
        severity,
        "credentials/kdf-budget-exceeds-heap",
        message.toString(),
        "Enlarge the heap (heap >= baseline + maxConcurrent x " + r.bytesPerRun() / mib
            + " MiB), pass a SemaphoreKdfExecutionLimiter whose KdfResourceBudget matches"
            + " the heap (for example new KdfResourceBudget(" + r.concurrentRuns()
            + ", Duration.ofMillis(250))), or bound"
            + " LoginAttemptLimits.maxConcurrentCredentialChecks."));
  }

  /**
   * Reflective probe for {@code BouncyCastleHashingServices.modern()}, or
   * {@code modern(PepperService)} when a pepper is to be composed. Returns the
   * loaded {@link PasswordHashingService} or {@code null} when
   * {@code jCustos-crypto-bc} (in a version with the pepper overload, where
   * one is needed) is not on the classpath.
   */
  private static Object loadModernHashingService(PepperService pepper) {
    try {
      Class<?> bc = Class.forName(
          "eu.jsentinel.jcustos.credential.password.bouncycastle.BouncyCastleHashingServices");
      return pepper == null
          ? bc.getMethod("modern").invoke(null)
          : bc.getMethod("modern", PepperService.class).invoke(null, pepper);
    } catch (ClassNotFoundException | NoSuchMethodException
             | IllegalAccessException | java.lang.reflect.InvocationTargetException e) {
      return null;
    }
  }

  /**
   * Consumes the {@link PolicyState} accumulated by
   * {@code .policies(...)} calls and applies it per Konzept §8.
   *
   * <p>Wiring rules:
   * <ul>
   *   <li>{@code .registry(external)} → {@link JCustosServiceResolver#setPolicyRegistry(PolicyRegistry)}.</li>
   *   <li>{@code .resourceRegistry(external)} → {@link JCustosServiceResolver#setResourceResolverRegistry(ResourceResolverRegistry)}.</li>
   *   <li>{@code .register(policy)} → active registry's
   *       {@link PolicyRegistry#register(Policy)}.</li>
   *   <li>{@code .resourceResolver(r)} → active registry's
   *       {@link ResourceResolverRegistry#register(ResourceResolver)}.</li>
   * </ul>
   *
   * <p>Empty {@code .policies(p -> {})} is silently allowed (Konzept §13
   * marks the diagnostic as optional INFO; V00.73 drops it to avoid
   * noise).
   */
  protected final void applyPolicyConfiguration(List<RegisteredJCustosService> services,
                                                List<JCustosBootstrapWarning> warnings) {
    if (!state.policiesConfigured()) {
      return;
    }
    PolicyState policies = state.policyState();

    if (policies.registry() != null) {
      JCustosServiceResolver.setPolicyRegistry(policies.registry());
      services.add(new RegisteredJCustosService(
          PolicyRegistry.class, policies.registry().getClass(),
          "bootstrap-explicit", false));
    }
    if (policies.resourceRegistry() != null) {
      JCustosServiceResolver.setResourceResolverRegistry(policies.resourceRegistry());
      services.add(new RegisteredJCustosService(
          ResourceResolverRegistry.class, policies.resourceRegistry().getClass(),
          "bootstrap-explicit", false));
    }

    // ER32: with several registered registries there is no active one to register into; the
    // ambiguity is reported as ambiguous-policy-registry / ambiguous-resource-resolver-registry
    // and refuses the start, so the configured policies and resolvers are never lost silently
    PolicyRegistry activePolicyRegistry = policies.registry() != null
        ? policies.registry()
        : registration(JCustosServiceResolver::policyRegistry).getOrElse((PolicyRegistry) null);
    ResourceResolverRegistry activeResourceRegistry = policies.resourceRegistry() != null
        ? policies.resourceRegistry()
        : registration(JCustosServiceResolver::resourceResolverRegistry)
            .getOrElse((ResourceResolverRegistry) null);

    if (activePolicyRegistry != null) {
      for (Policy policy : policies.policies()) {
        activePolicyRegistry.register(policy);
      }
    }
    if (activeResourceRegistry != null) {
      for (ResourceResolver<?> resolver : policies.resolvers()) {
        activeResourceRegistry.register(resolver);
      }
    }
  }

  /**
   * JS-SEC-124 (CWE-1188, CWE-307): two protections that used to be absent without a word.
   *
   * <ul>
   *   <li>{@code bruteforce/noop-policy} - the effective {@link LoginAttemptPolicy} is the
   *       {@code NoopLoginAttemptPolicy}, set through {@code .bruteForce(...)}, the resolver or
   *       {@code META-INF/services}. Since 00.84.00 the resolver default throttles, so a
   *       bootstrap that configures no policy is <em>not</em> a finding; only the explicit
   *       opt-out is.</li>
   *   <li>{@code logout/missing-service} - no {@link LogoutService} is registered, so
   *       {@code JCustosServiceResolver.logoutService()} hands out the no-op and a logout
   *       request ends nothing.</li>
   * </ul>
   *
   * <p>Both are a WARNING, and an ERROR in PRODUCTION and STRICT - STRICT refuses to boot.
   */
  private void reportDisabledProtections(List<JCustosBootstrapWarning> warnings) {
    Severity severity = switch (state.mode()) {
      case STRICT, PRODUCTION -> Severity.ERROR;
      default -> Severity.WARNING;
    };
    // ER32: an ambiguous registration is reported as ambiguous-login-attempt-policy /
    // ambiguous-logout-service and refuses the start with JCustosBootstrapException in every
    // mode, as the raw exception thrown here did before 00.87.00
    if (registration(JCustosServiceResolver::isLoginThrottlingDisabled).getOrElse(false)) {
      warnings.add(new JCustosBootstrapWarning(
          severity,
          "bruteforce/noop-policy",
          "Login throttling is explicitly disabled: the registered LoginAttemptPolicy is "
              + "NoopLoginAttemptPolicy, so failed logins are neither counted nor limited.",
          "Remove the NoopLoginAttemptPolicy registration to get the default "
              + "InMemoryLoginAttemptPolicy, or pass a throttling policy to .bruteForce(...)."));
    }
    if (registration(JCustosServiceResolver::findLogoutService)
        .map(Optional::isEmpty).getOrElse(false)) {
      warnings.add(new JCustosBootstrapWarning(
          severity,
          "logout/missing-service",
          "No LogoutService is configured; logout requests are discarded and sessions stay valid.",
          "Call .logout(...) (for example with a SubjectClearingLogoutService) or register a "
              + "LogoutService via META-INF/services."));
    }
  }

  /**
   * Four findings about where the login throttle counts and where its limits come from. The
   * first two do not apply to {@link AdapterKind#STANDALONE}: the CLI adapter has neither a
   * session model nor a client address. The fourth applies to it alone: a CLI is typically
   * started once per login, so a throttle that lives in the heap ends with every attempt.
   *
   * <p>Without a registered policy the resolver default is created here (SB68): it reads
   * {@code security.login.attempts.*} / {@code SECURITY_LOGIN_ATTEMPTS_*}, and an invalid value
   * stops the start with the {@link IllegalArgumentException} of
   * {@link LoginAttemptConfigurationLoader#loadLimits()} instead of failing the first login.
   *
   * <ul>
   *   <li>{@code bruteforce/in-memory-with-shared-sessions} (JS-SEC-166, CWE-307) - sessions are
   *       store-backed ({@code .sessions(s -> s.storeBacked(...))}), so they are meant to
   *       outlive the process or to be shared between nodes, but the effective
   *       {@link LoginAttemptPolicy} is an {@link InMemoryLoginAttemptPolicy}, also the resolver
   *       default, or - since 00.85.00 (exit review RF02) - a {@link StoreBackedLoginAttemptPolicy}
   *       whose store is {@linkplain StoreBackedLoginAttemptPolicy#isStoreProcessScoped()
   *       process-scoped}, such as one over an {@code InMemoryLoginAttemptStore}. Every node then counts failed logins on its own: an attacker who spreads the
   *       guesses over the nodes multiplies the threshold by their number, and a restart forgets
   *       every lockout. A WARNING in PRODUCTION and STRICT; not reported in the development
   *       modes, which run on one node.</li>
   *   <li>{@code bruteforce/address-limit-without-resolver} (JS-SEC-062, CWE-307, CWE-348) - the
   *       effective policy counts failures per client address
   *       ({@link LoginAttemptLimits#perAddress()}), but no {@link ClientAddressResolver} was
   *       passed to {@code .clientAddress(...)} or registered. Behind a reverse proxy every client
   *       then has the proxy's address: all of them share one counter, and a few failed logins
   *       lock everybody out. A WARNING in every mode. Since 00.85.00 this includes the resolver
   *       default when {@code security.login.attempts.address.threshold} switches its address
   *       counter on.</li>
   *   <li>{@code bruteforce/config-keys-ignored} (SB68, CWE-684) - at least one key of
   *       {@link LoginAttemptConfigurationLoader#loginKeysSet()} is set, but the registered policy
   *       ({@code .bruteForce(...)}, the resolver or {@code META-INF/services}) does not take its
   *       limits from them: a shipped policy whose limits differ from
   *       {@link LoginAttemptConfigurationLoader#loadLimits()}, or a policy of another type,
   *       which jCustos cannot inspect. The keys then have no effect. A WARNING in every mode, on
   *       every adapter.</li>
   *   <li>{@code bruteforce/in-memory-standalone} (SB80, CWE-307) - the adapter is
   *       {@link AdapterKind#STANDALONE} and the effective policy is an
   *       {@link InMemoryLoginAttemptPolicy}, also the resolver default, or a
   *       {@link StoreBackedLoginAttemptPolicy} over a process-scoped store (exit review RF02):
   *       {@code new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore())} keeps its
   *       counters on the heap as well. Its counters end with
   *       the process: a CLI started once per guess never reaches the threshold, and a restart
   *       forgets every lockout. A WARNING in PRODUCTION and STRICT, INFO in the development
   *       modes; STRICT still boots. A long-running standalone process whose accounts end with
   *       it can ignore the finding.</li>
   * </ul>
   *
   * <p>A policy of another type than the two shipped ones is not inspected, and the no-op is
   * left to {@code bruteforce/noop-policy}. A {@link StoreBackedLoginAttemptPolicy} counts as
   * in-memory only when its store says so through
   * {@code LoginAttemptStore.isProcessScoped()}; a third-party store that keeps the default
   * {@code false} is not reported.
   *
   * @param adapter  the adapter kind
   * @param warnings findings, appended to
   * @since 00.84.00
   */
  private void reportLoginThrottleScope(AdapterKind adapter,
                                        List<JCustosBootstrapWarning> warnings) {
    Optional<LoginAttemptPolicy> registered;
    try {
      registered = JCustosServiceResolver.findLoginAttemptPolicy();
      if (registered.isEmpty() && JCustosServiceResolver.isLoginThrottlingDisabled()) {
        return;
      }
    } catch (IllegalStateException severalImplementations) {
      // ER32: reported as ambiguous-login-attempt-policy by reportAmbiguousRegistrations, which
      // refuses the start
      return;
    }
    // SB68: without a registration, create the resolver default now - it reads the keys, and an
    // invalid one throws here and stops the start (fail closed), not at the first login
    Optional<LoginAttemptLimits> effectiveLimits = registered.isPresent()
        ? registered.flatMap(AbstractJCustosBootstrap::loginAttemptLimits)
        : loginAttemptLimits(JCustosServiceResolver.loginAttemptPolicy());
    registered.ifPresent(policy -> reportIgnoredConfigKeys(policy, warnings));
    // without a registration the resolver default applies: an InMemoryLoginAttemptPolicy with
    // the limits of the login-throttle keys, or the default thresholds without them.
    // RF02: a StoreBackedLoginAttemptPolicy over a process-scoped store (InMemoryLoginAttemptStore)
    // keeps its counters on the heap just the same
    boolean inMemory = registered.isEmpty()
        || registered.get() instanceof InMemoryLoginAttemptPolicy
        || registered.get() instanceof StoreBackedLoginAttemptPolicy storeBacked
            && storeBacked.isStoreProcessScoped();
    boolean production = state.mode() == JCustosBootstrapMode.PRODUCTION
        || state.mode() == JCustosBootstrapMode.STRICT;
    if (adapter == AdapterKind.STANDALONE) {
      if (inMemory) {
        // SB80: also in the development modes - the shipped CLI demos run in DEVELOPMENT
        warnings.add(new JCustosBootstrapWarning(
            production ? Severity.WARNING : Severity.INFO,
            "bruteforce/in-memory-standalone",
            "The login throttle of this standalone application keeps its counters in process "
                + "memory (an InMemoryLoginAttemptPolicy, or a StoreBackedLoginAttemptPolicy over "
                + "a process-scoped store such as InMemoryLoginAttemptStore): they end with the "
                + "process, so a CLI started once per login never locks an account, and a "
                + "restart forgets every lockout.",
            "Pass .bruteForce(new StoreBackedLoginAttemptPolicy(store)) with a persistent "
                + "LoginAttemptStore (for example EclipseStoreJCustosStorage.loginAttemptStore()), "
                + "not an InMemoryLoginAttemptStore; a long-running process whose accounts end "
                + "with it can ignore this finding."));
      }
      return;
    }
    boolean sessionsStoreBacked = state.sessionsConfigured()
        && state.sessionState().sessionStore() != null;
    if (inMemory && sessionsStoreBacked && production) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.WARNING,
          "bruteforce/in-memory-with-shared-sessions",
          "Sessions are store-backed, but the login throttle keeps its counters in process "
              + "memory (an InMemoryLoginAttemptPolicy, or a StoreBackedLoginAttemptPolicy over "
              + "a process-scoped store such as InMemoryLoginAttemptStore): every node counts "
              + "failed logins on its own, and a restart forgets every lockout.",
          "Pass .bruteForce(new StoreBackedLoginAttemptPolicy(store, ...)) with a "
              + "LoginAttemptStore that every node shares (docs/security/deployment/cluster.md), "
              + "not an InMemoryLoginAttemptStore; a single node that may lose its lockouts on "
              + "restart can ignore this finding."));
    }
    boolean addressLimit = effectiveLimits.flatMap(LoginAttemptLimits::perAddress).isPresent();
    if (addressLimit && state.clientAddressResolver() == null && !clientAddressResolverRegistered()) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.WARNING,
          "bruteforce/address-limit-without-resolver",
          "The login policy counts failed logins per client address, but no "
              + "ClientAddressResolver is registered: behind a reverse proxy every client has the "
              + "proxy's address, shares one counter and is locked out with the others.",
          "Behind a proxy call .clientAddress(ClientAddressResolver.trustedProxies(...)) with "
              + "the proxy addresses; without one confirm the connection peer with "
              + ".clientAddress(ClientAddressResolver.remoteAddress())."));
    }
  }

  /**
   * SB68 (CWE-684): {@code bruteforce/config-keys-ignored}. Names the keys, never their values.
   *
   * @param policy   the registered policy
   * @param warnings findings, appended to
   */
  private static void reportIgnoredConfigKeys(LoginAttemptPolicy policy,
                                              List<JCustosBootstrapWarning> warnings) {
    LoginAttemptConfigurationLoader loader = new LoginAttemptConfigurationLoader();
    Set<String> keys = loader.loginKeysSet();
    if (keys.isEmpty()) {
      return;
    }
    Optional<LoginAttemptLimits> limits = loginAttemptLimits(policy);
    String invalid = "";
    boolean fromKeys;
    try {
      LoginAttemptLimits configured = loader.loadLimits();
      fromKeys = limits.map(configured::equals).orElse(false);
    } catch (IllegalArgumentException invalidKey) {
      fromKeys = false;
      // the loader's message carries the value; the finding names keys only
      invalid = " At least one of them is also invalid; "
          + "LoginAttemptConfigurationLoader.loadLimits() names it.";
    }
    if (fromKeys) {
      return;
    }
    String policyType = policy.getClass().getName();
    String effect = limits.isPresent()
        ? "the registered " + policyType + " was built in code with other limits; the keys have "
            + "no effect."
        : "the registered " + policyType + " is not a shipped policy, and jCustos cannot tell "
            + "whether it reads them.";
    warnings.add(new JCustosBootstrapWarning(
        Severity.WARNING,
        "bruteforce/config-keys-ignored",
        "Login throttle keys are set (" + String.join(", ", keys) + "), but " + effect + invalid,
        "Build the policy from new LoginAttemptConfigurationLoader().loadLimits() - for example "
            + "new InMemoryLoginAttemptPolicy(new LoginAttemptConfigurationLoader().loadLimits(), "
            + "clock, audit) -, use the no-argument constructor, or remove the keys."));
  }

  /** The limits of a shipped login policy; empty for any other implementation. */
  private static Optional<LoginAttemptLimits> loginAttemptLimits(LoginAttemptPolicy policy) {
    if (policy instanceof InMemoryLoginAttemptPolicy inMemory) {
      return Optional.of(inMemory.limits());
    }
    if (policy instanceof StoreBackedLoginAttemptPolicy storeBacked) {
      return Optional.of(storeBacked.limits());
    }
    return Optional.empty();
  }

  private static boolean clientAddressResolverRegistered() {
    try {
      return JCustosServiceResolver.findClientAddressResolver().isPresent();
    } catch (IllegalStateException severalImplementations) {
      return true;
    }
  }

  /**
   * V00.74: applies the direct-set services configured via the new
   * top-level methods on {@link CommonJCustosBootstrap}.
   *
   * <p>Two categories:
   * <ul>
   *   <li><strong>Resolver-wired</strong> — {@link LogoutService} via
   *       {@link JCustosServiceResolver#setLogoutService},
   *       {@link LoginAttemptPolicy} via
   *       {@link JCustosServiceResolver#setLoginAttemptPolicy}.</li>
   *   <li><strong>DX-state only</strong> — {@link RateLimitPolicy},
   *       {@link ApiKeyAuthenticationService}, {@link TokenService}.
   *       These types have no global resolver setter; the bootstrap does
   *       not touch any global singleton for them. They are recorded in
   *       {@link BootstrapState} for adapter-DX modules to consume, and
   *       (R029) surfaced as an {@code INFO} warning
   *       ({@code dx/<feature>-recorded-not-wired}) rather than a
   *       {@link JCustosRuntime#services()} entry — a recorded-but-unwired
   *       feature must not read as an actively-wired service.</li>
   * </ul>
   */
  @SuppressWarnings({"unchecked", "rawtypes"})
  protected final void applyDirectServiceConfiguration(
      List<RegisteredJCustosService> services,
      List<JCustosBootstrapWarning> warnings) {
    if (state.logoutService() != null) {
      LogoutService raw = state.logoutService();
      JCustosServiceResolver.setLogoutService(raw);
      services.add(new RegisteredJCustosService(
          LogoutService.class, raw.getClass(), "bootstrap-explicit", false));
    }
    if (state.loginAttemptPolicy() != null) {
      JCustosServiceResolver.setLoginAttemptPolicy(state.loginAttemptPolicy());
      services.add(new RegisteredJCustosService(
          LoginAttemptPolicy.class, state.loginAttemptPolicy().getClass(),
          "bootstrap-explicit", false));
    }
    reportDisabledProtections(warnings);
    if (state.clientAddressResolver() != null) {
      // JS-SEC-061 (CWE-348): the resolver decides which address keys throttles and audit lines.
      JCustosServiceResolver.setClientAddressResolver(state.clientAddressResolver());
      services.add(new RegisteredJCustosService(
          ClientAddressResolver.class, state.clientAddressResolver().getClass(),
          "bootstrap-explicit", false));
    }
    if (state.correlationIdResolver() != null) {
      // R5 (JS-SEC-066, CWE-778): the resolver decides which correlation id audit records carry.
      JCustosServiceResolver.setCorrelationIdResolver(state.correlationIdResolver());
      services.add(new RegisteredJCustosService(
          CorrelationIdResolver.class, state.correlationIdResolver().getClass(),
          "bootstrap-explicit", false));
    }
    // R029: rateLimit / apiKeys / refreshTokens have no global resolver setter,
    // so the bootstrap cannot wire them. Previously they were added to
    // services() with source "bootstrap-explicit" — indistinguishable from the
    // genuinely resolver-wired entries above, falsely reading as "configured
    // and active". They are recorded in BootstrapState for adapter-DX modules
    // to consume; surface that honestly as an INFO instead of a fake
    // registration.
    // JS-SEC-055 (CWE-684): .rateLimit(...) / .apiKeys(...) / .refreshTokens(...) are recorded but
    // NOT consumed by any shipped jCustos module — the earlier INFO falsely claimed "adapter-DX
    // modules read it from the bootstrap state", so a developer who opted into rate-limiting could
    // ship an inert control believing it active. State the truth, and raise the severity so it is
    // loud (WARNING) and, in STRICT, a hard boot failure — a developer cannot silently ship an inert
    // hardening control.
    Severity recordedNotWired = switch (state.mode()) {
      case STRICT -> Severity.ERROR;
      default -> Severity.WARNING;
    };
    if (state.rateLimitPolicy() != null) {
      warnings.add(new JCustosBootstrapWarning(
          recordedNotWired,
          "dx/rate-limit-recorded-not-wired",
          "RateLimitPolicy (" + state.rateLimitPolicy().getClass().getName()
              + ") was recorded via .rateLimit(...) but is NOT consumed by any shipped jCustos "
              + "module — no enforcement is wired.",
          "Read BootstrapState / JCustosRuntime and wire enforcement yourself, or drop the "
              + ".rateLimit(...) call so the control is not falsely assumed active."));
    }
    if (state.apiKeyAuthenticationService() != null) {
      warnings.add(new JCustosBootstrapWarning(
          recordedNotWired,
          "dx/api-keys-recorded-not-wired",
          "ApiKeyAuthenticationService ("
              + state.apiKeyAuthenticationService().getClass().getName()
              + ") was recorded via .apiKeys(...) but is NOT consumed by any shipped jCustos "
              + "module — no enforcement is wired.",
          "Read BootstrapState / JCustosRuntime and wire enforcement yourself, or drop the "
              + ".apiKeys(...) call."));
    }
    if (state.tokenService() != null) {
      warnings.add(new JCustosBootstrapWarning(
          recordedNotWired,
          "dx/refresh-tokens-recorded-not-wired",
          "TokenService (" + state.tokenService().getClass().getName()
              + ") was recorded via .refreshTokens(...) but is NOT consumed by any shipped "
              + "jCustos module — no enforcement is wired.",
          "Read BootstrapState / JCustosRuntime and wire enforcement yourself, or drop the "
              + ".refreshTokens(...) call."));
      // SB08 (CWE-613, CWE-285): without a sign-in gate the service renews the tokens
      // of a disabled, locked or compromised account, without end.
      if (!state.tokenService().checksAccountState()) {
        warnings.add(new JCustosBootstrapWarning(
            Severity.WARNING,
            "dx/refresh-tokens-without-account-check",
            "TokenService was registered without a SubjectSignInGate: rotate(...) and "
                + "issue(...) do not check the account, so a disabled, locked or compromised "
                + "account keeps renewing its refresh tokens.",
            "Build the service with .withSignInGate(new CredentialStatusSignInGate("
                + "credentialStore)), or check the account in the refresh handler before a "
                + "pair is handed out; wire a RevokingCredentialChangeListener into "
                + "CredentialLifecycleService as well."));
      }
    }
  }

}