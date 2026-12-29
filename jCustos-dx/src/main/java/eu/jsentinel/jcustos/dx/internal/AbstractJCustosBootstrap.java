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
import com.svenruppert.dependencies.core.logger.HasLogger;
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
import eu.jsentinel.jcustos.session.NoopSessionPolicy;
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
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.BooleanSupplier;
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
   * <p>
   * SL215 (since 00.87.00, CWE-778): every finding is logged here, for all three adapters -
   * see {@link #logFindings(List, JCustosBootstrapMode)} - followed by one summary line; a
   * start refused with {@link eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException} logs
   * its findings before the exception leaves {@code install()}. Until 00.87.00 the findings
   * reached only the returned {@link JCustosRuntime}, so a {@code PRODUCTION} start whose caller
   * discarded the runtime left its errors unseen.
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
      JCustosRuntime runtime = body.get();
      // SL215 (CWE-778): the findings reach the log without the caller's help
      logFindings(runtime.warnings(), runtime.mode());
      HasLogger.staticLogger().info("{} ({}): {}", FINDINGS_LOG_PREFIX, runtime.mode(),
          runtime.summary());
      return runtime;
    } catch (RuntimeException refused) {
      if (refused instanceof JCustosBootstrapException bootstrapRefusal) {
        // SL215: logged before the exception leaves, so a swallowed refusal still has its reason
        logFindings(bootstrapRefusal.warnings(), state.mode());
        HasLogger.staticLogger().error("{} ({}): start refused | {}", FINDINGS_LOG_PREFIX,
            state.mode(), findingCounts(bootstrapRefusal.warnings()));
      }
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
   * SL215: the prefix of every line {@link #logFindings(List, JCustosBootstrapMode)} and the
   * summary of {@link #installAtomically(Supplier)} write.
   *
   * @since 00.87.00
   */
  public static final String FINDINGS_LOG_PREFIX = "jCustos bootstrap";

  /**
   * SC101 (CWE-287): the suggested fix of {@code claims/audience-empty}. It names the resource
   * identifier of the API, not the OIDC client id - the client id is the {@code aud} of the ID
   * tokens issued to the application, so recommending it admitted those tokens as bearer
   * tokens (RFC 8725 §3.12). Until 00.87.00 the text was {@code Add .audience("<your-client-id>").}
   *
   * @since 00.87.00
   */
  public static final String AUDIENCE_EMPTY_REMEDY =
      "Add .audience(\"<this API's resource identifier>\") - the audience your IdP puts into "
          + "access tokens for this API, not the OIDC client id that ID tokens are issued to "
          + "(RFC 8725 §3.12).";

  /**
   * SC101: the suggested fix of {@code jwt/token-type-unset}.
   *
   * @since 00.87.00
   */
  public static final String TOKEN_TYPE_UNSET_REMEDY =
      "If your IdP issues RFC 9068 access tokens, add .tokenType(\"at+jwt\"). Otherwise make "
          + "sure .audience(...) names this API and never the OIDC client id.";

  /**
   * SC101: the suggested fix of {@code jwt/audience-is-client-id}.
   *
   * @since 00.87.00
   */
  public static final String AUDIENCE_IS_CLIENT_ID_REMEDY =
      "Set .audience(...) to the resource identifier of this API, or add "
          + ".tokenType(\"at+jwt\") where the IdP issues RFC 9068 access tokens. An IdP that "
          + "issues access tokens with aud = client id and typ JWT (Microsoft Entra ID v2) "
          + "needs an application id URI of its own for the API, used as the audience.";

  /**
   * SL215 (CWE-778, CWE-1188): writes each finding on the level of its severity -
   * {@link Severity#ERROR} as {@code error}, {@link Severity#WARNING} as {@code warn},
   * {@link Severity#INFO} as {@code debug} - with mode, code, message and suggested fix:
   * {@code jCustos bootstrap (<mode>) [<severity>] <code>: <message> Fix: <fix>}. A finding
   * carries what {@link JCustosRuntime#log()} carries - class names, route names, codes - and
   * never a credential or a value a visitor supplied.
   *
   * @param warnings the findings; non-null
   * @param mode     the mode of the start; non-null
   * @since 00.87.00
   */
  protected static void logFindings(List<JCustosBootstrapWarning> warnings,
                                    JCustosBootstrapMode mode) {
    Objects.requireNonNull(warnings, "warnings");
    Objects.requireNonNull(mode, "mode");
    for (JCustosBootstrapWarning finding : warnings) {
      String format = "{} ({}) [{}] {}: {} Fix: {}";
      Object[] arguments = {FINDINGS_LOG_PREFIX, mode, finding.severity(), finding.code(),
          finding.message(), finding.suggestedFix()};
      switch (finding.severity()) {
        case ERROR -> HasLogger.staticLogger().error(format, arguments);
        case WARNING -> HasLogger.staticLogger().warn(format, arguments);
        // INFO
        default -> HasLogger.staticLogger().debug(format, arguments);
      }
    }
  }

  private static String findingCounts(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().filter(w -> w.severity() == Severity.ERROR).count() + " errors | "
        + warnings.stream().filter(w -> w.severity() == Severity.WARNING).count() + " warnings | "
        + warnings.stream().filter(w -> w.severity() == Severity.INFO).count() + " INFO";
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
    // SL120 (CWE-1188): a bootstrap that never chose a mode is told so, first
    reportDefaultedMode(warnings);
    // JS-SEC-085: first, so the adapters' deny-by-default cross-checks see the flag
    applyDenyByDefaultConfiguration(services, warnings);
    // direct-set services from CommonJCustosBootstrap
    // (logout / bruteForce / rateLimit / apiKeys / refreshTokens)
    applyDirectServiceConfiguration(services, warnings);
    applyAuditConfiguration(services, warnings);
    applySessionConfiguration(adapter, services, warnings);
    // SL121 (CWE-613): after the sessions, so a .policy(...) of the builder is in force
    reportDisabledSessionLifetime(adapter, warnings);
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
   * SL120 (CWE-1188): a bootstrap that never calls {@code .mode(...)} runs as
   * {@link JCustosBootstrapMode#COMMUNITY_DEFAULTS}. That is reported as the WARNING
   * {@code bootstrap/mode-defaulted} and logged once per start at WARN (with the other
   * findings, SL215), so the choice that was
   * never made is visible in {@link JCustosRuntime#warnings()}, the health check and the log.
   * Until 00.87.00 nothing told the application that the mode had been defaulted.
   *
   * @param warnings findings, appended to
   */
  private void reportDefaultedMode(List<JCustosBootstrapWarning> warnings) {
    if (state.modeExplicit()) {
      return;
    }
    String message = "No bootstrap mode was chosen: .mode(...) was not called, so the bootstrap "
        + "runs as COMMUNITY_DEFAULTS.";
    String fix = "Call .mode(JCustosBootstrapMode.PRODUCTION) or "
        + ".mode(JCustosBootstrapMode.DEVELOPMENT).";
    // logged at WARN with every other finding by installAtomically (SL215), so only once
    report(warnings, FindingCode.BOOTSTRAP_MODE_DEFAULTED, message, fix);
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
  private boolean reportAmbiguousRegistrations(List<JCustosBootstrapWarning> warnings) {
    int before = warnings.size();
    reportAmbiguity(JCustosAuditService.class, FindingCode.AMBIGUOUS_AUDIT_SERVICE,
        ".audit(a -> a.securityAuditService(...))",
        JCustosServiceResolver::findJCustosAuditService, warnings);
    reportAmbiguity(LoginAttemptPolicy.class, FindingCode.AMBIGUOUS_LOGIN_ATTEMPT_POLICY,
        ".bruteForce(...)", JCustosServiceResolver::findLoginAttemptPolicy, warnings);
    reportAmbiguity(SessionPolicy.class, FindingCode.AMBIGUOUS_SESSION_POLICY,
        ".sessions(s -> s.policy(...))", JCustosServiceResolver::findSessionPolicy, warnings);
    reportAmbiguity(PasswordHasher.class, FindingCode.AMBIGUOUS_PASSWORD_HASHER,
        ".credentials(c -> c.passwordHasher(...))",
        JCustosServiceResolver::findPasswordHashingService, warnings);
    reportAmbiguity(PasswordHashingService.class,
        FindingCode.AMBIGUOUS_CREDENTIAL_HASHING_SERVICE, ".credentials(c -> c.hashing(...))",
        JCustosServiceResolver::findCredentialHashingService, warnings);
    reportAmbiguity(ClientAddressResolver.class, FindingCode.AMBIGUOUS_CLIENT_ADDRESS_RESOLVER,
        ".clientAddress(...)", JCustosServiceResolver::findClientAddressResolver, warnings);
    reportAmbiguity(LogoutService.class, FindingCode.AMBIGUOUS_LOGOUT_SERVICE, ".logout(...)",
        JCustosServiceResolver::findLogoutService, warnings);
    reportAmbiguity(PolicyRegistry.class, FindingCode.AMBIGUOUS_POLICY_REGISTRY,
        ".policies(p -> p.registry(...))", JCustosServiceResolver::findPolicyRegistry, warnings);
    reportAmbiguity(ResourceResolverRegistry.class,
        FindingCode.AMBIGUOUS_RESOURCE_RESOLVER_REGISTRY, ".policies(p -> p.resourceRegistry(...))",
        JCustosServiceResolver::findResourceResolverRegistry, warnings);
    reportAmbiguity(RoleHierarchy.class, FindingCode.AMBIGUOUS_ROLE_HIERARCHY,
        ".roles(r -> r.hierarchy(...))", JCustosServiceResolver::findRoleHierarchy, warnings);
    reportAmbiguity(SubjectIdResolver.class, FindingCode.AMBIGUOUS_SUBJECT_ID_RESOLVER,
        ".sessions(s -> s.subjectIdResolver(...))",
        JCustosServiceResolver::findSubjectIdResolver, warnings);
    reportAmbiguity(JCustosVersionStore.class, FindingCode.AMBIGUOUS_VERSION_STORE,
        ".sessions(s -> s.securityVersion(...))",
        JCustosServiceResolver::findJCustosVersionStore, warnings);
    return warnings.size() > before;
  }

  private <T> void reportAmbiguity(Class<?> spi,
                                   FindingCode code,
                                   String explicitCall,
                                   Supplier<Optional<T>> lookup,
                                   List<JCustosBootstrapWarning> warnings) {
    registration(lookup).peekFailure(ambiguity -> report(warnings, code,
        "Several " + spi.getSimpleName() + " implementations are registered and none was "
            + "configured explicitly; the resolver refuses to pick one and throws on every "
            + "use, so the start is refused: " + ambiguity,
        "Register exactly one " + spi.getSimpleName() + " via META-INF/services, or call "
            + explicitCall + "."));
  }

  /**
   * ER47: appends the finding {@code code} with the severity its {@link GateClass} has in the
   * mode of this bootstrap; nothing in a mode the class does not report in.
   *
   * @param warnings     findings, appended to
   * @param code         the finding
   * @param message      what is wrong, without secrets
   * @param suggestedFix how to fix it, without secrets
   */
  private void report(List<JCustosBootstrapWarning> warnings, FindingCode code, String message,
                      String suggestedFix) {
    report(warnings, code, false, message, suggestedFix);
  }

  /**
   * ER47: appends the finding {@code code}, or its milder form - see
   * {@link FindingCode#relaxedGate()} - when the caller has established the milder situation.
   *
   * @param warnings     findings, appended to
   * @param code         the finding
   * @param relaxed      whether the milder form applies; the finding must have one then
   * @param message      what is wrong, without secrets
   * @param suggestedFix how to fix it, without secrets
   * @return whether an ERROR was appended
   */
  private boolean report(List<JCustosBootstrapWarning> warnings, FindingCode code,
                         boolean relaxed, String message, String suggestedFix) {
    Optional<JCustosBootstrapWarning> finding = relaxed
        ? code.relaxedWarningIn(state.mode(), message, suggestedFix)
        : code.warningIn(state.mode(), message, suggestedFix);
    finding.ifPresent(warnings::add);
    return finding.filter(warning -> warning.severity() == Severity.ERROR).isPresent();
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
      // SC042: a process-wide store is reported, and in STRICT never installed - the STRICT
      // gate of the adapter runs only after this configuration
      if (!reportProcessWideStore(warnings, propagation.credentialStore())) {
        JCustosServiceResolver.setTokenCredentialStore(propagation.credentialStore());
        services.add(new RegisteredJCustosService(
            eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore.class,
            propagation.credentialStore().getClass(),
            ServiceSource.EXPLICIT.value(),
            false));
      }
    } else {
      // SPI default. Applications that bring two adapter modules (e.g. Vaadin starter +
      // in-process REST backend) see several SPI providers; the resolver refuses to pick one.
      // ER50 (CWE-392): the store stays unset, and the ambiguity is reported - WARNING, ERROR in
      // STRICT (ER50-D1, option a) - instead of leaving propagation silently inactive.
      try {
        JCustosServiceResolver.findTokenCredentialStore().ifPresent(spi -> {
          reportProcessWideStore(warnings, spi);
          services.add(new RegisteredJCustosService(
              eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore.class,
              spi.getClass(),
              ServiceSource.SPI_DEFAULT.value(),
              true));
        });
      } catch (IllegalStateException multipleSpi) {
        report(warnings, FindingCode.PROPAGATION_CREDENTIAL_STORE_AMBIGUOUS,
            "Several TokenCredentialStore implementations are registered and none was passed "
                + "explicitly; no store is set, so token propagation fails on every outbound "
                + "call: " + multipleSpi.getMessage(),
            "Call .propagation(p -> p.credentialStore(...)) or register exactly one "
                + "TokenCredentialStore via META-INF/services.");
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
          ServiceSource.DEFAULT_STRATEGY.value(),
          false));
    }

    // Named strategies.
    propagation.namedStrategies().forEach((name, strategy) -> {
      JCustosServiceResolver.registerOutboundTokenStrategy(name, strategy);
      services.add(new RegisteredJCustosService(
          eu.jsentinel.jcustos.credential.propagation.OutboundTokenStrategy.class,
          strategy.getClass(),
          ServiceSource.STRATEGY.value(name),
          false));
    });
  }

  /**
   * SC042 (CWE-488, CWE-668): reports a token credential store that holds one credential for the
   * whole process ({@link eu.jsentinel.jcustos.credential.propagation.ProcessWideTokenCredentialStore}),
   * such as {@code InMemoryTokenCredentialStore}: every user would send the token the last
   * sign-in bound, and every sign-out would clear it for all. ERROR in STRICT, WARNING in
   * PRODUCTION and without {@code .mode(...)}, INFO in DEVELOPMENT.
   *
   * @param warnings findings, appended to
   * @param store    the store about to be used; non-null
   * @return whether an ERROR was appended - the caller then does not install the store
   */
  private boolean reportProcessWideStore(List<JCustosBootstrapWarning> warnings,
                                         eu.jsentinel.jcustos.credential.propagation
                                             .TokenCredentialStore store) {
    if (!(store instanceof eu.jsentinel.jcustos.credential.propagation
        .ProcessWideTokenCredentialStore)) {
      return false;
    }
    return report(warnings, FindingCode.PROPAGATION_STORE_PROCESS_WIDE, false,
        "The TokenCredentialStore " + store.getClass().getName() + " keeps one slot for the "
            + "whole process; every user sends the last bound token, and every sign-out clears "
            + "it for all.",
        "Use VaadinSessionTokenCredentialStore for UI-originated calls or "
            + "ThreadLocalTokenCredentialStore for REST/standalone.");
  }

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
   *
   * <p>SC100 (00.87.00): exactly one {@code JwtValidatorFactory} must be visible; more than one
   * is {@code jwt/factory-ambiguous}, a registration that cannot be loaded
   * {@code jwt/factory-unloadable}, both ERRORs, and no validator is installed. "Cannot be
   * loaded" covers a {@link java.util.ServiceConfigurationError} (class missing, constructor
   * throws) and a {@link LinkageError} such as {@link NoClassDefFoundError} while the providers
   * are enumerated, instantiated or asked for the validator (a superclass or a library class
   * missing). The factory used is listed in the services beside the validator.
   *
   * <p>SC101 (00.87.00): without {@code .tokenType(...)} the INFO {@code jwt/token-type-unset}
   * is reported, or - when an accepted audience equals the client id of the recorded
   * {@code .oidc(...)} or {@code .oauth2(...)} block - {@code jwt/audience-is-client-id}
   * (WARNING, ERROR in STRICT; decision SC101-D1). A {@code .tokenType("JWT")} counts as no
   * token type, since ID tokens carry {@code typ} {@code JWT} as well (decision SC101-D2). The suggested fix of
   * {@code claims/audience-empty} is {@link #AUDIENCE_EMPTY_REMEDY}.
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
        report(warnings, FindingCode.JWT_EXPECTATIONS_IGNORED_WITH_VALIDATOR,
            ".jwt(...) has a pre-built .validator(...) and also " + String.join(", ", ignored)
                + "; the bootstrap cannot add these to a finished validator, so the validator "
                + "was not installed.",
            "Move the expectations into the pre-built validator (its ClaimExpectations / the "
                + "JwtValidatorSpec it is built from), or drop .validator(...) and use the "
                + ".jwksUri(...) shape.");
        return;
      }
      JCustosServiceResolver.setJwtValidator(jwt.validator());
      services.add(new RegisteredJCustosService(
          eu.jsentinel.jcustos.jwt.api.JwtValidator.class,
          jwt.validator().getClass(), ServiceSource.EXPLICIT.value(), false));
      return;
    }

    // jwksUri path.
    if (jwt.jwksUri() == null) {
      report(warnings, FindingCode.JWT_MISSING_JWKS_URI_OR_VALIDATOR,
          ".jwt(...) needs either .jwksUri(...) or .validator(...).",
          "Add .jwksUri(URI.create(\"https://idp/.well-known/jwks.json\")) or pass .validator(...).");
      return;
    }

    eu.jsentinel.jcustos.jwt.api.AlgorithmAllowList allowList;
    if (jwt.allowList() != null) {
      allowList = jwt.allowList();
    } else if (jwt.profile() != null) {
      if (jwt.profile() == eu.jsentinel.jcustos.jwt.api.AlgorithmProfile.CUSTOM) {
        // RF02: CUSTOM has no intrinsic allow-list (toAllowList() would throw) — fail
        // gracefully as a STRICT-class warning instead of an uncaught exception.
        report(warnings, FindingCode.JWT_CUSTOM_PROFILE_NEEDS_ALLOW_LIST,
            ".algorithmProfile(CUSTOM) has no intrinsic allow-list.",
            "Pass an explicit .algorithmAllowList(...) instead of the CUSTOM profile.");
        return;
      }
      allowList = jwt.profile().toAllowList();
    } else {
      report(warnings, FindingCode.JWT_NO_ALGORITHM_ALLOW_LIST,
          ".jwt(...) was configured without an algorithm profile or allow-list.",
          "Add .algorithmProfile(AlgorithmProfile.STRICT_MODERN) or .algorithmAllowList(...).");
      return;
    }

    // R11 (V00.76.10): a non-https JWKS URI fetches the entire JWT trust root over
    // cleartext, where a MITM can substitute its own JWKS and forge tokens that pass the
    // allow-list + family + signature checks against the attacker's key. That must not be a
    // mere warning in PRODUCTION — it is an ERROR there too (was WARNING). Only DEVELOPMENT
    // keeps it at INFO for a local IdP (since SL120 no longer COMMUNITY_DEFAULTS) - and since ER31
    // (JS-SEC-098) only where the JWKS client accepts the URI: plain http to a loopback host
    // with -Djcustos.dev=true. Everything else is an ERROR here rather than an exception out of
    // the validator factory. RF28: the decision is EndpointSecurity's, the rule the JWKS client
    // applies; until the exit review of 00.84.00 this compared the scheme alone, so
    // "https:///jwks" passed here and the factory threw out of install().
    String jwksRefusal = null;
    try {
      EndpointSecurity.requireHttps(jwt.jwksUri(), FindingCode.JWKS_URI_NOT_HTTPS.code());
    } catch (IllegalArgumentException refused) {
      jwksRefusal = refused.getMessage();
    }
    boolean acceptedOnlyForDevelopment =
        jwksRefusal == null && !EndpointSecurity.isHttpsEndpoint(jwt.jwksUri());
    if (jwksRefusal != null || acceptedOnlyForDevelopment) {
      boolean reportedAsError = report(warnings, FindingCode.JWKS_URI_NOT_HTTPS,
          acceptedOnlyForDevelopment,
          jwksRefusal != null
              ? "JWKS URI is refused by the JWKS client: " + jwksRefusal
              : "JWKS URI is plain http to a loopback host (" + jwt.jwksUri().getHost()
                  + "), accepted only with -D" + EndpointSecurity.DEV_MODE_PROPERTY + "=true.",
          "Use an https JWKS endpoint. Plain http is accepted only to a loopback host "
              + "and only with -D" + EndpointSecurity.DEV_MODE_PROPERTY + "=true, never in "
              + "production.");
      if (reportedAsError) {
        return;
      }
    }

    if (jwt.issuer() == null) {
      report(warnings, FindingCode.JWT_ISSUER_MISSING,
          ".jwt(...) has no .issuer(...); inbound tokens will not be issuer-checked.",
          "Add .issuer(\"https://idp/\").");
    }

    if (jwt.audiences() == null || jwt.audiences().isEmpty()) {
      // JS-SEC-005 (CWE-345): an empty acceptedAudiences accepts any aud. Surface
      // it (Konzept §567 / ClaimExpectations JavaDoc promised this INFO). Not an
      // ERROR — RFC 7519 makes aud validation conditional; STRICT stays on .oidc().
      // SC101 (CWE-287): the remedy names the API's resource identifier; until 00.87.00 it
      // recommended the OIDC client id, which is exactly the aud of the ID tokens.
      report(warnings, FindingCode.CLAIMS_AUDIENCE_EMPTY,
          ".jwt(...) has no .audience(...); inbound tokens will not be audience-checked "
              + "(any aud is accepted). Unsafe behind a multi-RP shared IdP.",
          AUDIENCE_EMPTY_REMEDY);
    }

    // SC101 (CWE-287, CWE-345): without a typ check the audience is the only feature that
    // keeps the ID tokens of the same issuer out. An audience equal to a recorded client id
    // admits them exactly (decision SC101-D1); otherwise a hint names the control. The generic
    // type JWT (or application/jwt) is no such check: ID tokens carry it as well (SC101-D2).
    if (!tokenTypeSeparatesIdTokens(jwt.tokenType())) {
      String typState = jwt.tokenType() == null || jwt.tokenType().isBlank()
          ? "has no .tokenType(...)"
          : "expects only the typ '" + jwt.tokenType() + "', which ID tokens carry as well";
      java.util.Optional<String> clientIdAudience = audienceEqualToRecordedClientId(jwt);
      if (clientIdAudience.isPresent()) {
        report(warnings, FindingCode.JWT_AUDIENCE_IS_CLIENT_ID,
            ".jwt(...) accepts the audience '" + clientIdAudience.get() + "', the client id of "
                + "the recorded .oidc(...)/.oauth2(...) block, and " + typState + "; the "
                + "ID tokens the IdP issues to that client pass as bearer tokens for this API "
                + "(RFC 8725 §3.12).",
            AUDIENCE_IS_CLIENT_ID_REMEDY);
      } else {
        report(warnings, FindingCode.JWT_TOKEN_TYPE_UNSET,
            ".jwt(...) " + typState + "; the typ header does not tell ID tokens from access "
                + "tokens of the same issuer.",
            TOKEN_TYPE_UNSET_REMEDY);
      }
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

    // SC076 (CWE-427): the factory builds the trust anchor for inbound tokens, so it is never
    // chosen by class-path order - every visible factory is collected (one per class name) and
    // more than one is an ERROR, with no validator installed.
    // SC100 (CWE-430): a registration that cannot be loaded is an ERROR as well, not an Error
    // out of install() - the ER46 rollback, which restores on RuntimeException, would let it
    // pass after the earlier steps had published. Two kinds of Error arise: a
    // ServiceConfigurationError (class missing, constructor throws) and a LinkageError such as
    // NoClassDefFoundError, which the ServiceLoader does not wrap - a class that exists while
    // its superclass, an interface or a class it uses does not (a stale entry in a shaded jar,
    // jCustos-jwt without its JOSE library).
    java.util.Map<String,
        java.util.ServiceLoader.Provider<eu.jsentinel.jcustos.jwt.api.JwtValidatorFactory>>
        factories = new java.util.LinkedHashMap<>();
    try {
      java.util.ServiceLoader.load(eu.jsentinel.jcustos.jwt.api.JwtValidatorFactory.class)
          .stream()
          .forEach(provider -> factories.putIfAbsent(provider.type().getName(), provider));
    } catch (java.util.ServiceConfigurationError | LinkageError unloadable) {
      reportFactoryUnloadable(warnings, unloadable);
      return;
    }
    if (factories.isEmpty()) {
      report(warnings, FindingCode.JWT_FACTORY_MISSING,
          "No JwtValidatorFactory on the classpath (the jCustos-jwt module).",
          "Add the jCustos-jwt dependency, or pass a pre-built .validator(...).");
      return;
    }
    if (factories.size() > 1) {
      report(warnings, FindingCode.JWT_FACTORY_AMBIGUOUS,
          factories.size() + " JwtValidatorFactory implementations are on the classpath ("
              + String.join(", ", factories.keySet()) + "); no validator is installed.",
          "Register exactly one implementation to avoid classpath-order dependent security "
              + "behavior, or pass a pre-built .validator(...).");
      return;
    }
    java.util.ServiceLoader.Provider<eu.jsentinel.jcustos.jwt.api.JwtValidatorFactory> provider =
        factories.values().iterator().next();
    eu.jsentinel.jcustos.jwt.api.JwtValidatorFactory factory;
    try {
      factory = provider.get();
    } catch (java.util.ServiceConfigurationError | LinkageError unloadable) {
      reportFactoryUnloadable(warnings, unloadable);
      return;
    }
    eu.jsentinel.jcustos.jwt.api.JwtValidator validator;
    try {
      // SC176 (CWE-757): the FIPS profile admits TLS 1.3 only for the JWKS endpoint; the
      // factory pins its client then instead of the JDK default, which also offers TLS 1.2.
      boolean tls13Only = jwt.profile() == eu.jsentinel.jcustos.jwt.api.AlgorithmProfile.FIPS_140_3;
      validator = factory.create(new eu.jsentinel.jcustos.jwt.api.JwtValidatorSpec(
          jwt.jwksUri(), allowList, expectations, tls13Only));
    } catch (LinkageError unbuildable) {
      // SC100: the factory loaded, but a class it needs to build the validator did not - the
      // case of jCustos-jwt on the class path without its JOSE library.
      report(warnings, FindingCode.JWT_FACTORY_UNLOADABLE,
          "The JwtValidatorFactory " + provider.type().getName() + " cannot build a validator, "
              + "a class it needs cannot be loaded (" + describe(unbuildable)
              + "); no validator is installed.",
          FACTORY_UNLOADABLE_REMEDY);
      return;
    }
    JCustosServiceResolver.setJwtValidator(validator);
    services.add(new RegisteredJCustosService(
        eu.jsentinel.jcustos.jwt.api.JwtValidator.class,
        validator.getClass(), ServiceSource.JWKS.value(), false));
    // SC100: the factory that built the trust anchor is listed as well, so the diagnostics
    // name it and not only the validator class.
    services.add(new RegisteredJCustosService(
        eu.jsentinel.jcustos.jwt.api.JwtValidatorFactory.class,
        provider.type(), ServiceSource.SPI_REGISTERED.value(), false));
  }

  /** SC100: the suggested fix of {@code jwt/factory-unloadable}. */
  private static final String FACTORY_UNLOADABLE_REMEDY =
      "Remove the broken META-INF/services entry and keep exactly one JwtValidatorFactory "
          + "provider on the class path (normally jCustos-jwt, with its dependencies), or pass "
          + "a pre-built .validator(...).";

  /**
   * SC100: a {@code JwtValidatorFactory} registration that cannot be loaded - a
   * {@link java.util.ServiceConfigurationError} or a {@link LinkageError} such as
   * {@link NoClassDefFoundError}.
   */
  private void reportFactoryUnloadable(List<JCustosBootstrapWarning> warnings,
                                       Error unloadable) {
    report(warnings, FindingCode.JWT_FACTORY_UNLOADABLE,
        "A JwtValidatorFactory registration in META-INF/services cannot be loaded ("
            + describe(unloadable) + "); no validator is installed.",
        FACTORY_UNLOADABLE_REMEDY);
  }

  /** SC100: the class and the message of a loading error, for a finding. */
  private static String describe(Error error) {
    return error.getClass().getSimpleName() + ": " + error.getMessage();
  }

  /**
   * SC101 (decision SC101-D2): whether the expected {@code typ} keeps ID tokens out. Unset,
   * blank and the generic type {@code JWT} - compared as the validator compares it, ignoring
   * case and an {@code application/} prefix - do not: ID tokens carry {@code typ} {@code JWT}
   * or none.
   */
  private static boolean tokenTypeSeparatesIdTokens(String tokenType) {
    if (tokenType == null || tokenType.isBlank()) {
      return false;
    }
    String normalized = tokenType.trim().toLowerCase(java.util.Locale.ROOT);
    if (normalized.startsWith(MEDIA_TYPE_APPLICATION_PREFIX)) {
      normalized = normalized.substring(MEDIA_TYPE_APPLICATION_PREFIX.length());
    }
    return !GENERIC_JWT_TYPE.equals(normalized);
  }

  /** SC101: the prefix a {@code typ} value may carry or omit (RFC 7515 §4.1.9). */
  private static final String MEDIA_TYPE_APPLICATION_PREFIX = "application/";

  /** SC101: the generic {@code typ} of RFC 7519 §5.1, normalised to lower case. */
  private static final String GENERIC_JWT_TYPE = "jwt";

  /**
   * SC101: the accepted audience that equals the client id of the recorded {@code .oidc(...)}
   * or {@code .oauth2(...)} block, if any.
   */
  private java.util.Optional<String> audienceEqualToRecordedClientId(
      eu.jsentinel.jcustos.dx.internal.JwtState jwt) {
    if (jwt.audiences() == null || jwt.audiences().isEmpty()) {
      return java.util.Optional.empty();
    }
    List<String> clientIds = new ArrayList<>();
    if (state.oidcConfigured() && state.oidcState().clientId() != null) {
      clientIds.add(state.oidcState().clientId());
    }
    if (state.oauth2Configured() && state.oauth2State().clientId() != null) {
      clientIds.add(state.oauth2State().clientId());
    }
    return jwt.audiences().stream().filter(clientIds::contains).findFirst();
  }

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
    report(warnings, FindingCode.OAUTH2_RECORDED_NOT_WIRED,
        ".oauth2(...) was recorded and validated but is NOT consumed by any shipped jCustos "
            + "module — no authorization-code, refresh or device flow, no PKCE or "
            + "refresh-rotation setting and no state store is wired from it.",
        "Pass the values to the flow you build yourself (OAuth2ClientConfig, "
            + "HttpAuthorizationCodeFlow; see the jcustos-vaadin-oidc skill), or drop the "
            + ".oauth2(...) call.");
  }

  private void validateOAuth2(OAuth2State oauth2, List<JCustosBootstrapWarning> warnings) {
    if (oauth2.clientId() == null || oauth2.clientId().isBlank()) {
      report(warnings, FindingCode.OAUTH2_MISSING_CLIENT_ID,
          ".oauth2(...) was configured without a .clientId(...).",
          "Add .oauth2(o -> o.clientId(\"my-rp\") ...).");
      return;
    }
    if (oauth2.tokenEndpoint() == null) {
      report(warnings, FindingCode.OAUTH2_MISSING_TOKEN_ENDPOINT,
          ".oauth2(...) has no .tokenEndpoint(...).",
          "Add .tokenEndpoint(URI.create(\"https://idp.example/token\")).");
      return;
    }
    // SB41: until 00.84.30 only the redirect URI was checked, so a plain-http token endpoint
    // passed STRICT. Every endpoint is reported, then the first ERROR ends the validation.
    boolean endpointRefused = false;
    endpointRefused |= reportEndpointNotHttps(oauth2.tokenEndpoint(),
        FindingCode.OAUTH2_ENDPOINT_NOT_HTTPS, ".tokenEndpoint", warnings);
    endpointRefused |= reportEndpointNotHttps(oauth2.authorizationEndpoint(),
        FindingCode.OAUTH2_ENDPOINT_NOT_HTTPS, ".authorizationEndpoint", warnings);
    endpointRefused |= reportEndpointNotHttps(oauth2.revocationEndpoint(),
        FindingCode.OAUTH2_ENDPOINT_NOT_HTTPS, ".revocationEndpoint", warnings);
    endpointRefused |= reportEndpointNotHttps(oauth2.introspectionEndpoint(),
        FindingCode.OAUTH2_ENDPOINT_NOT_HTTPS, ".introspectionEndpoint", warnings);
    endpointRefused |= reportEndpointNotHttps(oauth2.deviceAuthorizationEndpoint(),
        FindingCode.OAUTH2_ENDPOINT_NOT_HTTPS, ".deviceAuthorizationEndpoint", warnings);
    if (endpointRefused) {
      return;
    }
    if (oauth2.redirectUri() != null && !isHttpsOrLoopback(oauth2.redirectUri())) {
      report(warnings, FindingCode.OAUTH2_REDIRECT_URI_NOT_HTTPS,
          ".redirectUri(" + oauth2.redirectUri() + ") is neither https nor http://localhost*.",
          "Use an https redirect URI (or http://localhost... for local development).");
      return;
    }
    if (oauth2.scopes().isEmpty()) {
      report(warnings, FindingCode.OAUTH2_SCOPE_EMPTY,
          ".oauth2(...) requested no scopes.",
          "Add .scope(\"openid\", \"profile\") if the IdP expects scopes.");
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
      report(warnings, FindingCode.OAUTH2_PUBLIC_CLIENT_WITHOUT_PKCE,
          "OAuth2 public client (no client authentication) has PKCE disabled"
              + RECORDED_VALUE_ONLY + ".",
          "Enable PKCE with .pkceRequired(true) — a public client without PKCE is exposed to "
              + "authorization-code interception (RFC 7636).");
    }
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
   * @param code     the finding; refused is its {@link FindingCode#gate()}, plain {@code http}
   *                 to a loopback host its {@link FindingCode#relaxedGate()}
   * @param setter   the builder method that recorded it, for the message
   * @param warnings the running warning list to append to
   * @return whether an ERROR was reported
   */
  private boolean reportEndpointNotHttps(java.net.URI endpoint, FindingCode code, String setter,
      List<JCustosBootstrapWarning> warnings) {
    if (endpoint == null) {
      return false;
    }
    String refusal = null;
    try {
      EndpointSecurity.requireHttps(endpoint, code.code());
    } catch (IllegalArgumentException refused) {
      refusal = refused.getMessage();
    }
    boolean acceptedOnlyForDevelopment =
        refusal == null && !EndpointSecurity.isHttpsEndpoint(endpoint);
    if (refusal == null && !acceptedOnlyForDevelopment) {
      return false;
    }
    return report(warnings, code, acceptedOnlyForDevelopment,
        refusal != null
            ? setter + "(...) is refused: " + refusal
            : setter + "(...) is plain http to a loopback host (" + endpoint.getHost()
                + "), accepted only with -D" + EndpointSecurity.DEV_MODE_PROPERTY + "=true.",
        "Use an https endpoint. Plain http is accepted only to a loopback host "
            + "and only with -D" + EndpointSecurity.DEV_MODE_PROPERTY + "=true, never in "
            + "production.");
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
    report(warnings, FindingCode.OIDC_RECORDED_NOT_WIRED,
        ".oidc(...) was recorded and validated but is NOT consumed by any shipped jCustos "
            + "module — no login flow, nonce, acr_values/max_age, vendor mapping or logout "
            + "allow-list is wired.",
        "Pass the values to the flow you build yourself (AbstractOAuth2CallbackView, "
            + "HttpAuthorizationCodeFlow, DefaultIdTokenValidator; see the jcustos-vaadin-oidc "
            + "skill), or drop the .oidc(...) call.");
  }

  private void validateOidc(OidcState oidc, List<JCustosBootstrapWarning> warnings) {
    if (oidc.issuer() == null || oidc.issuer().isBlank()) {
      report(warnings, FindingCode.OIDC_MISSING_ISSUER,
          ".oidc(...) was configured without an .issuer(...).",
          "Add .oidc(o -> o.issuer(\"https://idp.example/realm\") ...).");
      return;
    }
    if (oidc.clientId() == null || oidc.clientId().isBlank()) {
      report(warnings, FindingCode.OIDC_MISSING_CLIENT_ID,
          ".oidc(...) has no .clientId(...).",
          "Add .clientId(\"my-app\").");
      return;
    }
    // SB41: OpenID Connect Discovery 1.0 requires an https issuer; until 00.84.30 a plain-http
    // issuer passed STRICT.
    java.net.URI issuer;
    try {
      issuer = new java.net.URI(oidc.issuer());
    } catch (java.net.URISyntaxException invalid) {
      report(warnings, FindingCode.OIDC_ISSUER_NOT_HTTPS,
          ".issuer(...) is not a valid URI: " + invalid.getReason(),
          "Use the https issuer URL the provider publishes in its discovery document.");
      return;
    }
    if (reportEndpointNotHttps(issuer, FindingCode.OIDC_ISSUER_NOT_HTTPS, ".issuer", warnings)) {
      return;
    }
    if (!oidc.scopes().contains("openid")) {
      report(warnings, FindingCode.OIDC_SCOPE_WITHOUT_OPENID,
          ".oidc(...) scope must include \"openid\" (it is an OIDC spec requirement).",
          "Add .scope(\"openid\", ...).");
      return;
    }
    if (oidc.redirectUri() != null && !isHttpsOrLoopback(oidc.redirectUri())) {
      report(warnings, FindingCode.OIDC_REDIRECT_URI_NOT_HTTPS,
          ".redirectUri(" + oidc.redirectUri() + ") is neither https nor http://localhost*.",
          "Use an https redirect URI (or http://localhost... for local development).");
      return;
    }
    if (oidc.logoutEnabled() && oidc.postLogoutRedirectUri() == null) {
      report(warnings, FindingCode.OIDC_LOGOUT_WITHOUT_POST_LOGOUT_REDIRECT_URI,
          ".logoutEnabled(true) needs a .postLogoutRedirectUri(...).",
          "Add .postLogoutRedirectUri(URI.create(\"https://app.example/\")).");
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
      report(warnings, FindingCode.OIDC_NONCE_DISABLED,
          "OIDC nonce is disabled (.requireNonce(false))" + RECORDED_VALUE_ONLY + ".",
          "Keep the nonce enabled — it binds the id_token to this login and defends the code flow "
              + "against id_token replay / login-CSRF.");
    }
  }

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
          AuthenticationService.class, authn.getClass(), ServiceSource.EXPLICIT.value(), false));
    } else {
      registeredService(AuthenticationService.class, "authentication",
          FindingCode.AMBIGUOUS_AUTHENTICATION_SERVICE, FindingCode.MISSING_AUTHENTICATION_SERVICE,
          bootstrapName,
          JCustosServiceResolver::findAuthenticationService, services, warnings);
    }

    AuthorizationService<?> authz = state.authorizationService();
    if (authz != null) {
      JCustosServiceResolver.setAuthorizationService(authz);
      services.add(new RegisteredJCustosService(
          AuthorizationService.class, authz.getClass(), ServiceSource.EXPLICIT.value(), false));
    } else {
      registeredService(AuthorizationService.class, "authorization",
          FindingCode.AMBIGUOUS_AUTHORIZATION_SERVICE, FindingCode.MISSING_AUTHORIZATION_SERVICE,
          bootstrapName,
          JCustosServiceResolver::findAuthorizationService, services, warnings);
    }
  }

  private void registeredService(Class<?> spi,
                                 String concern,
                                 FindingCode ambiguous,
                                 FindingCode missing,
                                 String bootstrapName,
                                 Supplier<? extends Optional<?>> lookup,
                                 List<RegisteredJCustosService> services,
                                 List<JCustosBootstrapWarning> warnings) {
    String name = spi.getSimpleName();
    Optional<?> registered;
    try {
      registered = lookup.get();
    } catch (IllegalStateException severalImplementations) {
      report(warnings, ambiguous,
          "Several " + name + " implementations are registered for " + bootstrapName
              + " and none was passed explicitly: " + severalImplementations.getMessage(),
          "Register exactly one via @JCustosAutoService(" + name + ".class), or call ."
              + concern + "(...).");
      return;
    }
    if (registered.isPresent()) {
      services.add(new RegisteredJCustosService(
          spi, registered.get().getClass(), ServiceSource.SPI_REGISTERED.value(), false));
      return;
    }
    report(warnings, missing,
        "No " + name + " configured for " + bootstrapName + ".",
        "Call ." + concern + "(...) or register an implementation via "
            + "@JCustosAutoService(" + name + ".class).");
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
          ServiceSource.DENY_BY_DEFAULT.value(configured), false));
    }
    if (JCustosServiceResolver.isDenyByDefault()) {
      return;
    }
    // SL120 (CWE-1188): SECURE_DEFAULT_OFF - reported in every mode, INFO only in DEVELOPMENT;
    // until 00.87.00 a bootstrap without .mode(...) did not learn of it at all
    report(warnings, FindingCode.AUTHORIZATION_ALLOW_BY_OMISSION,
        "Deny-by-default is off: an element without a security annotation is served to everyone.",
        "Call .denyByDefault(true) and mark public entry points with @PublicRoute.");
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
        report(warnings, FindingCode.AUDIT_NOOP_FALLBACK,
            "No JCustosAuditService is configured; security events are discarded.",
            "Call .audit(a -> a.logging()) (or .storeBacked(...); .ringBuffer(n) only together "
                + "with .logging() or .storeBacked(...)) or register a JCustosAuditService via "
                + "META-INF/services.");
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
      report(warnings, FindingCode.AUDIT_MISSING_SERVICE,
          ".audit(...) was called without a selection method.",
          "Choose one of .securityAuditService(...), .storeBacked(...), .logging(); add "
              + ".ringBuffer(n) only together with .logging() or .storeBacked(...).");
      return;
    }

    boolean directWithComposition = audit.directService() != null
        && audit.hasCompositionInputs();
    if (directWithComposition) {
      report(warnings, FindingCode.AUDIT_CONFLICTING_DIRECT_SERVICE,
          ".securityAuditService(...) was combined with another audit selection method.",
          "Either pass a pre-built service via .securityAuditService(...), or compose via .storeBacked(...) / .logging() / .ringBuffer(...). Not both.");
      // do not register anything when configuration is ambiguous
      return;
    }

    if (audit.storeBackedRequested() && audit.storeBackedStore() == null) {
      report(warnings, FindingCode.AUDIT_STORE_BACKED_WITHOUT_STORE,
          ".storeBacked(null) is not a valid audit configuration.",
          "Pass a non-null AuditEventStore to .storeBacked(...).");
      return;
    }

    reportUnboundedInMemoryAuditStore(audit, warnings);

    if (audit.ringBufferEnabled() && audit.ringBufferCapacityProvided()
        && audit.ringBufferCapacity() <= 0) {
      report(warnings, FindingCode.AUDIT_INVALID_RING_BUFFER_CAPACITY,
          ".ringBuffer(" + audit.ringBufferCapacity() + ") — capacity must be > 0.",
          "Pass a positive int (RingBufferAuditSink.DEFAULT_CAPACITY = 256).");
      return;
    }

    JCustosAuditService finalService;
    String source;
    if (audit.directService() != null) {
      finalService = audit.directService();
      source = ServiceSource.EXPLICIT.value();
      if (finalService instanceof DefaultCompositeAuditService composite) {
        reportIneffectiveLoggingSink(composite.loggingSink(), false, warnings);
      }
    } else {
      LoggingAuditSink loggingSink = audit.loggingEnabled() ? new LoggingAuditSink() : null;
      finalService = buildComposedAuditService(audit, loggingSink);
      source = ServiceSource.COMPOSED.value();
      reportIneffectiveLoggingSink(loggingSink, audit.storeBackedRequested(), warnings);
      reportVolatileOnlyAudit(loggingSink, audit.storeBackedRequested(), warnings);
    }

    reportDisplacedRegisteredAuditService(finalService, warnings);
    JCustosServiceResolver.setJCustosAuditService(finalService);
    services.add(new RegisteredJCustosService(
        JCustosAuditService.class, finalService.getClass(), source, false));
    // SL121 (CWE-778): the audit trail switched off through .securityAuditService(...) is the
    // same gap as no audit service at all (JS-SEC-080), which until 00.87.00 only the path
    // without .audit(...) reported; the source stays bootstrap-explicit
    if (finalService instanceof NoopJCustosAuditService) {
      report(warnings, FindingCode.AUDIT_NOOP_SERVICE,
          "The audit service passed to .audit(a -> a.securityAuditService(...)) is "
              + "NoopJCustosAuditService; security events are discarded.",
          "Configure .audit(a -> a.logging()) or .audit(a -> a.storeBacked(...)), or pass a real "
              + "JCustosAuditService.");
    }

    applyCredentialEvents(finalService, credentialEvents, services);
  }

  /**
   * SL068 (CWE-778, CWE-684, since 00.87.00): {@code .audit(...)} with a selection method
   * replaces the audit service the application registered through {@code META-INF/services}.
   * Until 00.87.00 that happened without a word, and an application whose own service - with its
   * own store and capacity - was documented as the audit trail ran with another one. Reported as
   * {@code audit/registered-service-displaced}, naming the displaced and the installed type: a
   * WARNING, an ERROR in {@code STRICT}. A registration of the same type as the installed
   * service - {@code .audit(a -> a.securityAuditService(...))} with the registered class - is
   * not reported. The registrations are read as provider types; none is instantiated.
   *
   * @param installed the audit service {@code .audit(...)} installs
   * @param warnings  the running finding list to append to
   */
  private void reportDisplacedRegisteredAuditService(JCustosAuditService installed,
                                                     List<JCustosBootstrapWarning> warnings) {
    List<String> displaced = registeredAuditServiceTypes().stream()
        .filter(type -> !type.equals(installed.getClass()))
        .map(Class::getName)
        .sorted()
        .toList();
    if (displaced.isEmpty()) {
      return;
    }
    report(warnings, FindingCode.AUDIT_REGISTERED_SERVICE_DISPLACED,
        ".audit(...) installs " + installed.getClass().getName() + " and displaces the "
            + "JCustosAuditService registered through META-INF/services: " + displaced,
        "Keep one audit configuration: remove .audit(...) so the registered service takes "
            + "effect, pass it explicitly with .audit(a -> a.securityAuditService(...)), or "
            + "remove the META-INF/services registration.");
  }

  /**
   * The {@link JCustosAuditService} types registered through {@code META-INF/services}, looked
   * up under the class loaders the resolver uses ({@code JCustosContext.services}, SL022): the
   * thread-context class loader first, and when it finds nothing and is not the class loader of
   * jCustos itself, that loader as well. A bootstrap on a thread whose context class loader is
   * the system or the platform loader therefore still sees a registration in the
   * {@code WEB-INF/lib} of a web application - the one the resolver would use and
   * {@code .audit(...)} displaces. None is instantiated; empty when the registrations cannot be
   * read.
   */
  private static List<Class<? extends JCustosAuditService>> registeredAuditServiceTypes() {
    return registeredProviderTypes(JCustosAuditService.class,
        Thread.currentThread().getContextClassLoader(), JCustosContext.class.getClassLoader());
  }

  /**
   * SL068: the provider types of {@code type} under {@code context}, or - when that finds none
   * and {@code own} is another loader - under {@code own}; the same two-loader order as
   * {@code JCustosContext.serviceProviders} (SL173). Nothing is instantiated.
   *
   * @param type    the service type
   * @param context the thread-context class loader of the bootstrap, may be {@code null}
   * @param own     the class loader of jCustos
   * @param <S>     the service type
   * @return the registered provider types, possibly empty; empty when a services file cannot
   *         be read
   */
  static <S> List<Class<? extends S>> registeredProviderTypes(Class<S> type, ClassLoader context,
                                                              ClassLoader own) {
    List<Class<? extends S>> found = providerTypes(type, context);
    if (!found.isEmpty() || context == own) {
      return found;
    }
    return providerTypes(type, own);
  }

  private static <S> List<Class<? extends S>> providerTypes(Class<S> type, ClassLoader loader) {
    try {
      return ServiceLoader.load(type, loader).stream()
          .<Class<? extends S>>map(ServiceLoader.Provider::type)
          .toList();
    } catch (ServiceConfigurationError unreadable) {
      return List.of();
    }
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
    // PRODUCTION_RISK: nothing in the development modes
    report(warnings, FindingCode.AUDIT_IN_MEMORY_STORE_UNBOUNDED,
        "The audit store keeps every event on the heap; without a scheduled purgeOlderThan "
            + "an unauthenticated client can exhaust memory.",
        "Use a persistent AuditEventStore with a scheduled purgeOlderThan, or construct "
            + "InMemoryAuditEventStore with an explicit capacity.");
  }

  /**
   * SL008 (CWE-778, CWE-770, since 00.87.00): a composed audit service with neither a
   * logging sink nor a store - {@code .audit(a -> a.ringBuffer(n))} alone - keeps events in
   * the in-memory ring buffer only. Any client can flush it without signing in, and nothing
   * survives a restart. Reported as {@code audit/volatile-only} - a WARNING in
   * {@code PRODUCTION}, an ERROR in {@code STRICT}, nothing in the other modes. The finding
   * does not stop the registration; {@code STRICT} fails at the error gate. Until 00.87.00
   * no finding named this composition, and the remedy of {@code audit/noop-fallback}
   * recommended {@code .ringBuffer(n)} as an alternative to {@code .logging()}.
   *
   * @param loggingSink the logging sink in effect, or {@code null} for none
   * @param storeBacked whether a store-backed audit service records the events
   * @param warnings    the running finding list to append to
   */
  private void reportVolatileOnlyAudit(LoggingAuditSink loggingSink, boolean storeBacked,
                                       List<JCustosBootstrapWarning> warnings) {
    if (loggingSink != null || storeBacked) {
      return;
    }
    // PRODUCTION_RISK: nothing in the development modes
    report(warnings, FindingCode.AUDIT_VOLATILE_ONLY,
        "The audit service keeps events in the in-memory ring buffer only; any client can "
            + "flush it without signing in, and nothing survives a restart.",
        "Add .logging() (with INFO enabled for " + LoggingAuditSink.AUDIT_LOGGER_NAME
            + ") or .storeBacked(...): .audit(a -> a.ringBuffer(n).logging()).");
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
    String message = storeBacked
        ? "Audit logging sink is configured but INFO is disabled for logger '"
            + LoggingAuditSink.AUDIT_LOGGER_NAME
            + "'; only the audit store and the in-memory ring buffer record events."
        : "Audit logging sink is configured but INFO is disabled for logger '"
            + LoggingAuditSink.AUDIT_LOGGER_NAME
            + "'; only the in-memory ring buffer records events.";
    // the relaxed form: the store keeps a durable record beside the silent sink
    report(warnings, FindingCode.AUDIT_LOGGING_SINK_DISABLED, storeBacked,
        message,
        "Enable INFO for " + LoggingAuditSink.AUDIT_LOGGER_NAME
            + " (dedicated appender recommended) or add .storeBacked(...).");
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
        ServiceSource.COMPOSED.value(), false));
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
      report(warnings, FindingCode.STANDALONE_SESSIONS_NOT_APPLICABLE,
          ".sessions(...) was configured on StandaloneSecurity.bootstrap(); the CLI adapter has no session model.",
          "Drop the .sessions(...) call or use Vaadin / REST adapters.");
      return;
    }

    // SL126 (CWE-636, CWE-613): .storeBacked(null) used to count as no selection at all and
    // passed every mode, STRICT included, while no adapter wired the revocation check of
    // JS-SEC-131 - the same gap as audit/store-backed-without-store. Only the missing store is
    // skipped: a custom .policy(...), the version store of .securityVersion(...) and the
    // .subjectIdResolver(...) are still wired below, so PRODUCTION, COMMUNITY_DEFAULTS and
    // DEVELOPMENT - which start despite the ERROR - keep these protections (decision SL126-D1).
    // Do not return here.
    boolean nullStoreReported = false;
    if (session.storeBackedRequested() && session.sessionStore() == null) {
      report(warnings, FindingCode.SESSIONS_MISSING_STORE,
          ".storeBacked(null) is not a valid session configuration.",
          "Pass a non-null SessionStore to .storeBacked(...).");
      nullStoreReported = true;
    }

    // Validate timeout/lifetime up front
    if (session.timeoutConfigured() && !isValidDuration(session.idleTimeout())) {
      report(warnings, FindingCode.SESSIONS_INVALID_TIMEOUT,
          ".timeout(" + session.idleTimeout() + ") — must be a positive, finite Duration.",
          "Pass Duration.ofMinutes(n) with n > 0.");
      return;
    }
    if (session.absoluteLifetimeConfigured() && !isValidDuration(session.absoluteLifetime())) {
      report(warnings, FindingCode.SESSIONS_INVALID_TIMEOUT,
          ".absoluteLifetime(" + session.absoluteLifetime() + ") — must be a positive, finite Duration.",
          "Pass Duration.ofHours(n) with n > 0.");
      return;
    }

    // .timeout(...) without .storeBacked(...) AND without .policy(...) is invalid
    boolean timeoutWithoutHome = (session.timeoutConfigured() || session.absoluteLifetimeConfigured())
        && session.sessionStore() == null
        && session.policy() == null;
    if (timeoutWithoutHome) {
      // SL126: a .storeBacked(null) next to the timeout has already been reported with the same
      // code; one sessions/missing-store per configuration
      if (!nullStoreReported) {
        report(warnings, FindingCode.SESSIONS_MISSING_STORE,
            ".timeout(...) / .absoluteLifetime(...) were configured without a SessionStore or SessionPolicy.",
            "Pair the timeout with .storeBacked(...) or .policy(...).");
      }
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
    // SL121 (CWE-1188): and only where the policy in force is the resolver's secure default -
    // a NoopSessionPolicy set on the resolver or registered through META-INF/services replaces
    // it, and is reported as sessions/noop-policy instead
    if (storeWithoutLifetime && sessionLifetimeEvaluated(services)
        && secureDefaultSessionPolicyInForce()) {
      // JS-SEC-065 (CWE-1188): since 00.84.00 the resolver default is an enforcing
      // TimeoutSessionPolicy (30 min idle / 12 h absolute), so an unconfigured lifetime is no
      // longer a silent no-op and no longer gates STRICT or PRODUCTION; the finding stays as
      // INFO so the implicit choice is visible in the bootstrap report.
      TimeoutSessionPolicy.Config secureDefault = TimeoutSessionPolicy.Config.defaults();
      report(warnings, FindingCode.SESSIONS_NO_TIMEOUT_POLICY,
          ".storeBacked(...) sessions are configured without .timeout(...) / "
              + ".absoluteLifetime(...) / .policy(...) — the secure default applies ("
              + secureDefault.idleTimeout().toMinutes() + " min idle, "
              + secureDefault.absoluteLifetime().toHours() + " h absolute"
              + (secureDefault.rotateSessionAfterLogin() ? ", rotation after login" : "")
              + ").",
          "Configure .timeout(Duration) and .absoluteLifetime(Duration) to choose your own "
              + "limits, or supply a custom .policy(...).");
    }

    // SB28 (CWE-613, CWE-636): the Vaadin and REST adapters ask a policy only
    // evaluate(SessionMetadata); no adapter calls beforeNavigation(SessionContext), the
    // interface's only abstract method. A custom policy written against beforeNavigation
    // alone inherits an evaluate() that answers Active for every session - and, because a
    // custom .policy(...) wins below, it also replaces the secure default. NoopSessionPolicy
    // is the documented opt-out and is not reported here, but as sessions/noop-policy (SL121).
    if (session.policy() != null && SessionPolicies.inheritsDefaultEvaluate(session.policy())) {
      report(warnings, FindingCode.SESSIONS_POLICY_WITHOUT_EVALUATE,
          SessionPolicies.inheritedEvaluateMessage(session.policy(), "the Vaadin and REST adapters"),
          SessionPolicies.inheritedEvaluateRemedy());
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
          (session.policy() != null ? ServiceSource.EXPLICIT : ServiceSource.COMPOSED).value(),
          false));
    }

    // JCustosVersion + SubjectIdResolver
    if (session.securityVersionStore() != null) {
      JCustosServiceResolver.setJCustosVersionStore(session.securityVersionStore());
      services.add(new RegisteredJCustosService(
          JCustosVersionStore.class, session.securityVersionStore().getClass(),
          ServiceSource.EXPLICIT.value(), false));
      // ER32: an ambiguous registration is reported as ambiguous-subject-id-resolver, which
      // refuses the start once the configuration pass is complete
      if (session.subjectIdResolver() == null
          && registration(JCustosServiceResolver::findSubjectIdResolver)
              .map(Optional::isEmpty).getOrElse(false)) {
        report(warnings, FindingCode.SECURITY_VERSION_WITHOUT_SUBJECT_ID_RESOLVER,
            ".securityVersion(...) was configured without a SubjectIdResolver; drift detection cannot resolve subjects.",
            "Call .subjectIdResolver(...) or register one via @JCustosAutoService.");
      }
    }
    if (session.subjectIdResolver() != null) {
      registerSubjectIdResolver(session.subjectIdResolver());
      services.add(new RegisteredJCustosService(
          SubjectIdResolver.class, session.subjectIdResolver().getClass(),
          ServiceSource.EXPLICIT.value(), false));
    }

    // SessionStore — recorded here, wired by the adapter: Vaadin hands it to the session
    // management route and the revocation check, REST to RestSessionRevocation (JS-SEC-131).
    // Until 00.84.00 REST did not read the store and was told so with the INFO
    // rest/session-store-unused, which its own bootstrap then had to filter out again.
    if (session.sessionStore() != null) {
      services.add(new RegisteredJCustosService(
          SessionStore.class, session.sessionStore().getClass(),
          ServiceSource.EXPLICIT.value(), false));
    }
  }

  /**
   * SL121 (CWE-613, CWE-1188): the session policy the resolver hands out, or empty when several
   * are registered through {@code META-INF/services} (reported as
   * {@code ambiguous-session-policy}).
   */
  private static Optional<SessionPolicy<Object>> effectiveSessionPolicy() {
    return registration(() -> JCustosServiceResolver.<Object>sessionPolicy())
        .map(Optional::of)
        .getOrElse(Optional.empty());
  }

  /**
   * SL121: whether the policy in force is the resolver's secure default - nothing set, nothing
   * registered, and no {@link NoopSessionPolicy} cached (which the lookup of a configured policy
   * hides as well).
   */
  private static boolean secureDefaultSessionPolicyInForce() {
    Optional<SessionPolicy<Object>> effective = effectiveSessionPolicy();
    return effective.isPresent()
        && !(effective.get() instanceof NoopSessionPolicy<?>)
        && registration(() -> JCustosServiceResolver.<Object>findSessionPolicy())
            .map(Optional::isEmpty).getOrElse(false);
  }

  /**
   * SL121 (CWE-613, CWE-1188): the Vaadin and REST adapters evaluate the session lifetime
   * through the policy the resolver hands out. When that is a {@link NoopSessionPolicy} -
   * passed to {@code .sessions(s -> s.policy(...))}, set through
   * {@code JCustosServiceResolver.setSessionPolicy(...)} or registered through
   * {@code META-INF/services}, with or without {@code .sessions(...)} - sessions never expire.
   * Reported as {@code sessions/noop-policy}, a WARNING and an ERROR in PRODUCTION and STRICT,
   * the gate of {@code bruteforce/noop-policy} (JS-SEC-124). Until 00.87.00 such a start passed
   * STRICT without a finding. The standalone adapter has no session model and is not checked.
   *
   * @param adapter  the adapter kind
   * @param warnings findings, appended to
   */
  private void reportDisabledSessionLifetime(AdapterKind adapter,
                                             List<JCustosBootstrapWarning> warnings) {
    if (adapter == AdapterKind.STANDALONE) {
      return;
    }
    if (effectiveSessionPolicy().orElse(null) instanceof NoopSessionPolicy<?>) {
      report(warnings, FindingCode.SESSIONS_NOOP_POLICY,
          "Session lifetime enforcement is disabled: the SessionPolicy in force is "
              + "NoopSessionPolicy, so sessions never expire and are not rotated after login.",
          "Remove the NoopSessionPolicy (from .sessions(s -> s.policy(...)), the resolver or "
              + "META-INF/services) to get the secure default, or configure "
              + ".sessions(s -> s.timeout(...).absoluteLifetime(...)).");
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

  /**
   * SL058 (CWE-190): the longest session duration {@code .sessions(...)} accepts - the span from
   * the epoch to {@link Instant#MAX}. A longer one, such as
   * {@code ChronoUnit.FOREVER.getDuration()}, is no finite limit: added to an instant it overflows.
   */
  private static final Duration MAX_SESSION_DURATION =
      Duration.between(Instant.EPOCH, Instant.MAX);

  /** Positive and finite (SL058): until 00.87.00 the promised finiteness was not checked. */
  private static boolean isValidDuration(Duration d) {
    return d != null && !d.isNegative() && !d.isZero() && d.compareTo(MAX_SESSION_DURATION) <= 0;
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
    // SL127 (CWE-778, follows JS-SEC-080): no audit service is captured here. A null service
    // makes the policy resolve JCustosServiceResolver.securityAuditService() on every event,
    // exactly like TimeoutSessionPolicy.secureDefault(...), so a service set or replaced after
    // install() (a hash-chain wrapper, a store opened late) receives the session events, and a
    // missing one is announced by the resolver instead of ending in a private no-op. Do not
    // replace this by a lookup at install time.
    return new TimeoutSessionPolicy<>(config, Clock.systemUTC(), null);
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
   * @param store   the assurance store the adapter records proofs in; {@code null} when the
   *                application keeps the proofs in a store of its own that the adapter reads
   *                through its lookup (REST: the store of the application's
   *                {@code RestAuthenticationAssurance}, since 00.87.00)
   * @param current the assurance of the current session; non-null
   * @param sourceMissing answers, whenever the diagnostics run, whether the source that
   *                {@code current} reads is missing at runtime - REST: no
   *                {@code RestAuthenticationAssurance} installed - so that
   *                {@code webauthn/withholding-without-assurance} still names it (SC014, since
   *                00.87.00); non-null
   * @since 00.86.00
   */
  protected record AdapterAssurance(AuthenticationAssuranceStore store,
                                    Supplier<Optional<AuthenticationAssurance>> current,
                                    BooleanSupplier sourceMissing) {

    /** Validates the components. */
    public AdapterAssurance {
      Objects.requireNonNull(current, "current");
      Objects.requireNonNull(sourceMissing, "sourceMissing");
    }

    /**
     * An adapter whose source is always present (Vaadin).
     *
     * @param store   as in the canonical constructor
     * @param current as in the canonical constructor
     */
    public AdapterAssurance(AuthenticationAssuranceStore store,
                            Supplier<Optional<AuthenticationAssurance>> current) {
      this(store, current, () -> false);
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
   * default - standalone - has none; the Vaadin bootstrap publishes the store to
   * {@code VaadinAuthenticationAssurance}; the REST bootstrap answers the assurance its
   * registered {@code RestAuthenticationAssurance} finds for the request in scope (SC014, since
   * 00.87.00).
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
      finding.gate().severityIn(state.mode()).ifPresent(severity -> warnings.add(
          new JCustosBootstrapWarning(severity, finding.code(), finding.message(),
              finding.hint())));
    }

    RoleAssignmentStore roleStore = wireRoleChanges(bundle, clock, services, warnings);

    Optional<AdapterAssurance> adapter = adapterAssurance(bundle, services, warnings);
    AuthenticationAssuranceStore assuranceStore = bundle.assurances()
        .or(() -> adapter.map(AdapterAssurance::store))
        .orElse(null);

    // SC014: the adapter's runtime source, which the diagnostics check whenever they run
    BooleanSupplier sourceMissing = SecurityKeyCheckInputs.Snapshot.SOURCE_PRESENT;
    if (SecurityKeyChecks.hasRequiringRule(bundle)) {
      Supplier<Optional<AuthenticationAssurance>> current = securityKeys.currentAssurance();
      if (current == null) {
        current = adapter.map(AdapterAssurance::current).orElse(null);
        sourceMissing = adapter.map(AdapterAssurance::sourceMissing)
            .orElse(SecurityKeyCheckInputs.Snapshot.SOURCE_PRESENT);
      }
      if (current == null) {
        current = Optional::empty;
        report(warnings, FindingCode.SECURITY_KEYS_WITHHOLDING_WITHOUT_ASSURANCE,
            "No source of the session assurance is configured: every role with a security-key "
                + "requirement is withheld from every request.",
            "Pass .securityKeys(services, k -> k.currentAssurance(...)) with the assurance of the "
                + "current request.");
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
        securityKeys.knownRoles(), securityKeys.configurationKeys(), clock, sourceMissing));
    services.add(new RegisteredJCustosService(WebAuthnServices.class,
        bundle.ceremonies().getClass(), ServiceSource.SECURITY_KEYS.value(), false));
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
        report(warnings, FindingCode.SECURITY_KEYS_NO_VERSION_STORE,
            "No single JCustosVersionStore is registered: a role change does not end the "
                + "subject's sessions, and no enrolment period starts when a role with a "
                + "requirement is granted.",
            "Call .sessions(s -> s.securityVersion(versionStore)) - an "
                + "ObservableJCustosVersionStore ends Vaadin sessions at once.");
        return roleStore;
      }
      decorated = new VersionBumpingRoleAssignmentStore(roleStore, versionStore.get());
    }
    decorated.addListener(new SecurityKeyRequirementTracker(bundle.evaluator(),
        bundle.accountStates(), bundle.inventory(), bundle.rpId(),
        auditResolvedPerRecord(), clock, new SecureRandom()));
    services.add(new RegisteredJCustosService(RoleAssignmentStore.class,
        VersionBumpingRoleAssignmentStore.class, ServiceSource.SECURITY_KEYS.value(), false));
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
        WithholdingAuthorizationService.class, ServiceSource.SECURITY_KEYS.value(), false));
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
      report(warnings, FindingCode.ROLES_MISSING_HIERARCHY,
          ".roles(...) was called without .hierarchy(...).",
          "Configure a RoleHierarchy or drop the .roles(...) call.");
      return;
    }
    try {
      JCustosServiceResolver.setRoleHierarchy(roles.hierarchy());
      services.add(new RegisteredJCustosService(
          RoleHierarchy.class, roles.hierarchy().getClass(),
          ServiceSource.EXPLICIT.value(), false));
    } catch (IllegalStateException cycle) {
      report(warnings, FindingCode.ROLES_HIERARCHY_CYCLE,
          "Role hierarchy is invalid: " + cycle.getMessage(),
          "Inspect the RoleHierarchy.Builder includes() chain and remove the cycle.");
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
   *
   * <p>{@code .modern()} without {@code jCustos-crypto-bc} is
   * {@code credentials/modern-without-bc} (ERROR, STRICT refuses the start) and
   * registers nothing - no PBKDF2 fallback, also not with
   * {@code .pbkdf2Defaults()} or {@code .hashing(...)} beside it. Since 00.87.00
   * (SC180, CWE-1188) the pass still reports what is left inert: a pepper as
   * {@code dx/credential-pepper-recorded-not-wired}, the recorded credential
   * entries, and {@code credentials/missing-hashing} when change or reset need
   * a pipeline that was not registered. Until then the pass returned after
   * {@code credentials/modern-without-bc}, and the pepper that the resolver's
   * PBKDF2 default no longer applied went unreported.</p>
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
    boolean builtWithoutPepper = false;
    // SC180: an explicit .modern() that cannot be honoured registers no pipeline at all, but
    // the findings below still name what is left inert
    boolean modernUnavailable = false;

    // .modern() probe: load BouncyCastleHashingServices.modern(...) reflectively
    if (cred.modernRequested()) {
      Object loaded = loadModernHashingService(handedOver == null ? pepper : null);
      if (loaded == null) {
        report(warnings, FindingCode.CREDENTIALS_MODERN_WITHOUT_BC,
            (pepper == null
                ? ".modern() requires the jCustos-crypto-bc module on the classpath."
                : ".modern() with .pepper(...) requires the jCustos-crypto-bc module, version"
                    + " 00.84.00 or later, on the classpath.")
                + " No password pipeline is registered; until this is fixed"
                + " JCustosServiceResolver.credentialHashingService() returns the PBKDF2 default"
                + " pipeline without a pepper.",
            "Add the dependency:\n"
                + "  <dependency>\n"
                + "    <groupId>eu.jsentinel.jcustos</groupId>\n"
                + "    <artifactId>jCustos-crypto-bc</artifactId>\n"
                + "    <version>${jcustos.version}</version>\n"
                + "  </dependency>\n"
                + "or, while BouncyCastle has to stay off the classpath, replace .modern() with"
                + " .pbkdf2Defaults() and keep .pepper(...) (see"
                + " docs/security/credentials/playbooks/provider-compromise.md).");
        // never a silent fallback: nothing is registered when the explicit modern request
        // can't be honoured
        modernUnavailable = true;
      } else if (cred.hashingService() == null) {
        cred.hashingService((PasswordHashingService) loaded);
        pepperComposed = pepper != null;
        builtWithoutPepper = pepper == null;
      }
    }

    // .pbkdf2Defaults(): set BOTH worlds; never overwrite an explicit choice
    if (cred.pbkdf2DefaultsRequested() && !modernUnavailable) {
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
        builtWithoutPepper = pepper == null;
      }
    }

    // legacy hasher path
    if (cred.passwordHasher() != null && !modernUnavailable) {
      JCustosServiceResolver.setPasswordHashingService(cred.passwordHasher());
      services.add(new RegisteredJCustosService(
          PasswordHasher.class, cred.passwordHasher().getClass(),
          ServiceSource.EXPLICIT.value(), false));
    }

    // V00.71 pipeline. JS-SEC-073 (CWE-684): the hashing service IS wired —
    // through its own resolver slot, never the legacy PasswordHasher setter —
    // so .modern() really activates Argon2id for everything that resolves
    // JCustosServiceResolver.credentialHashingService().
    boolean hashingRegistered = cred.hashingService() != null && !modernUnavailable;
    if (hashingRegistered) {
      JCustosServiceResolver.setCredentialHashingService(cred.hashingService());
      services.add(new RegisteredJCustosService(
          PasswordHashingService.class, cred.hashingService().getClass(),
          ServiceSource.EXPLICIT.value(), false));
      kdfBudgetProblem(cred.hashingService()).ifPresent(warnings::add);
    }
    // A pepper composed into that pipeline is active and listed as a service.
    // An uncomposed pepper and the remaining pipeline entries have no resolver and
    // no consumer inside the bootstrap. Before 00.84.00 they appeared in services()
    // as "bootstrap-explicit", indistinguishable from the wired entries above and
    // falsely reading as "configured and active" — the JS-SEC-055 pattern.
    // Report them as recorded-not-wired instead: WARNING, and in STRICT a hard
    // boot failure (GateClass.UNSAFE), so nobody ships an inert pepper or credential store.
    if (pepper != null) {
      if (pepperComposed) {
        // the pepper is part of the wired pipeline: an active service, no finding
        services.add(new RegisteredJCustosService(
            PepperService.class, pepper.getClass(), ServiceSource.EXPLICIT.value(), false));
        pepperActiveKeyProblem(pepper).ifPresent(warnings::add);
      } else if (modernUnavailable) {
        reportPepperNotWiredWithoutModern(pepper.getClass(), warnings);
      } else {
        reportPepperNotWired(pepper.getClass(), handedOver != null, warnings);
      }
    }
    if (builtWithoutPepper) {
      // SC171: the pipeline this pass built hashes without a secret salt
      report(warnings, FindingCode.CREDENTIALS_NO_PEPPER,
          (cred.modernRequested() ? ".modern()" : ".pbkdf2Defaults()")
              + " builds the password pipeline without .pepper(...): every hash is written"
              + " without a secret salt (ASVS 4.0.3 V2.4.5), and a stolen hash store can be"
              + " attacked offline without the key.",
          "Add .pepper(KeyStorePepperService.fromKeyStore(...)) and keep its key apart from the"
              + " hashes, or opt out deliberately with .pepper(NoOpPepperService.INSTANCE).");
    }
    if (cred.credentialStore() != null) {
      reportRecordedNotWired(FindingCode.CREDENTIAL_STORE_RECORDED_NOT_WIRED,
          ".credentialStore(...)", cred.credentialStore().getClass(),
          "Hand the store to your application's credential wiring; drop the call if nothing reads it.",
          warnings);
    }
    if (cred.passwordChangeService() != null) {
      reportRecordedNotWired(FindingCode.CREDENTIAL_CHANGE_RECORDED_NOT_WIRED,
          ".passwordChange(...)", cred.passwordChangeService().getClass(),
          "Expose the service through your application's wiring and throttle it with "
              + "withAbuseDetection(...) (SL046); drop the call if nothing reads it.",
          warnings);
    }
    if (cred.passwordResetService() != null) {
      reportRecordedNotWired(FindingCode.CREDENTIAL_RESET_RECORDED_NOT_WIRED,
          ".passwordReset(...)", cred.passwordResetService().getClass(),
          "Expose the service through your application's wiring and throttle it with "
              + "withAbuseDetection(...) (SL046); drop the call if nothing reads it.",
          warnings);
    }

    // STRICT-ERROR validation: change/reset need a hashing service
    // SC180: what counts is the pipeline that was registered, not the one that was asked for
    boolean needsHashing = cred.passwordChangeService() != null
        || cred.passwordResetService() != null;
    if (needsHashing && !hashingRegistered) {
      report(warnings, FindingCode.CREDENTIALS_MISSING_HASHING,
          modernUnavailable
              ? "PasswordChangeService / PasswordResetService configured, but no password"
                  + " pipeline is registered: .modern() could not be honoured without"
                  + " jCustos-crypto-bc."
              : "PasswordChangeService / PasswordResetService configured without .hashing(...).",
          "Call .hashing(...) or .pbkdf2Defaults() before .passwordChange(...) / .passwordReset(...).");
    }
  }

  /**
   * SC180: the pepper of a {@code .modern()} that cannot be honoured. No pipeline is registered,
   * so {@code credentialHashingService()} falls back to the unpeppered PBKDF2 defaults.
   */
  private void reportPepperNotWiredWithoutModern(Class<?> impl,
                                                 List<JCustosBootstrapWarning> warnings) {
    report(warnings, FindingCode.CREDENTIAL_PEPPER_RECORDED_NOT_WIRED,
        ".pepper(...) recorded " + impl.getName() + ", but .modern() registered no pipeline"
            + " without jCustos-crypto-bc; credentialHashingService() falls back to the"
            + " unpeppered PBKDF2 defaults, and every password set now is stored without the"
            + " pepper (SC180).",
        "Restore jCustos-crypto-bc, or replace .modern() with .pbkdf2Defaults() and keep this"
            + " .pepper(...) (see docs/security/credentials/playbooks/provider-compromise.md).");
  }

  private void reportRecordedNotWired(FindingCode code, String call, Class<?> impl,
                                      String remedy, List<JCustosBootstrapWarning> warnings) {
    report(warnings, code,
        call + " recorded " + impl.getName() + " but NO shipped jCustos module consumes it from the "
            + "bootstrap; the entry is inert unless your application wires it itself (JS-SEC-073).",
        remedy);
  }

  /**
   * The pepper could not be composed: the pipeline came finished from {@code .hashing(...)},
   * or there is no pipeline at all and {@code credentialHashingService()} falls back to the
   * unpeppered PBKDF2 defaults.
   */
  private void reportPepperNotWired(Class<?> impl, boolean handedOver,
                                    List<JCustosBootstrapWarning> warnings) {
    if (handedOver) {
      report(warnings, FindingCode.CREDENTIAL_PEPPER_RECORDED_NOT_WIRED,
          ".pepper(...) recorded " + impl.getName() + ", but .hashing(...) handed over a"
              + " finished PasswordHashingService, which cannot be peppered afterwards; that"
              + " pipeline hashes and verifies with the pepper it was built with, not with this"
              + " one (JS-SEC-073).",
          "Build the pipeline with the pepper and drop .pepper(...):"
              + " .hashing(BouncyCastleHashingServices.modern(policy, limiter, pepper)) or"
              + " .hashing(PasswordHashingServices.defaults(policy, limiter, pepper)); or replace"
              + " .hashing(...) with .modern() or .pbkdf2Defaults() next to .pepper(...).");
      return;
    }
    report(warnings, FindingCode.CREDENTIAL_PEPPER_RECORDED_NOT_WIRED,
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
  private Optional<JCustosBootstrapWarning> pepperActiveKeyProblem(PepperService pepper) {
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
    return FindingCode.CREDENTIALS_PEPPER_ACTIVE_KEY_UNRESOLVABLE.warningIn(state.mode(),
        ".pepper(...) recorded " + pepper.getClass().getName() + ": " + problem
            + "; every new password hash would fail.",
        "Provision the active key in the pepper source, or make a key the source holds active.");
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
    // the relaxed form: the memory budget binds, and the limiter sheds load instead of
    // exhausting the heap
    FindingCode code = FindingCode.CREDENTIALS_KDF_BUDGET_EXCEEDS_HEAP;
    String fix = "Enlarge the heap (heap >= baseline + maxConcurrent x " + r.bytesPerRun() / mib
        + " MiB), pass a SemaphoreKdfExecutionLimiter whose KdfResourceBudget matches"
        + " the heap (for example new KdfResourceBudget(" + r.concurrentRuns()
        + ", Duration.ofMillis(250))), or bound"
        + " LoginAttemptLimits.maxConcurrentCredentialChecks.";
    return r.admitsMoreThanHalfHeap()
        ? code.warningIn(state.mode(), message.toString(), fix)
        : code.relaxedWarningIn(state.mode(), message.toString(), fix);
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
   * <p>SL124 (since 00.87.00): every policy and resolver of {@code .policies(...)} in force
   * after the install is listed in the runtime report with its implementation class, the
   * source {@code bootstrap-policy:<name>} or {@code bootstrap-resolver:<resourceType>}, so the
   * report names the rule that decides a name. Collisions are refused as described below.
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
          ServiceSource.EXPLICIT.value(), false));
    }
    if (policies.resourceRegistry() != null) {
      JCustosServiceResolver.setResourceResolverRegistry(policies.resourceRegistry());
      services.add(new RegisteredJCustosService(
          ResourceResolverRegistry.class, policies.resourceRegistry().getClass(),
          ServiceSource.EXPLICIT.value(), false));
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

    // SL024 (CWE-694): a name configured twice, or one the active registry holds already, used
    // to replace the policy in force without a word. The collision is a finding: ERROR in STRICT
    // and PRODUCTION, WARNING otherwise. SL024-D2 (option a): an ERROR refuses the start in both
    // modes, before anything is registered - which policy is in force would otherwise depend on
    // the order of registration, and a weaker policy registered first stayed. Otherwise the first
    // policy stays and the second is not registered. The very same instance once more - a second
    // install() with the same .policies(...), two adapter bootstraps sharing the default context
    // - exchanges nothing and is skipped silently.
    boolean refused = false;
    List<Policy> policiesToRegister = new ArrayList<>();
    // SL124: the policies and resolvers of .policies(...) in force after this install - listed
    // in the report with their implementation, so that it names the rule that decides a name
    List<Policy> policiesInForce = new ArrayList<>();
    List<ResourceResolver<?>> resolversInForce = new ArrayList<>();
    if (activePolicyRegistry != null) {
      Map<String, Policy> configured = new java.util.HashMap<>();
      for (Policy policy : policies.policies()) {
        Policy first = configured.putIfAbsent(policy.name(), policy);
        Policy held = found(activePolicyRegistry.find(policy.name()));
        if (first == policy) {
          continue;
        }
        if (first == null && held == policy) {
          policiesInForce.add(policy);
          continue;
        }
        boolean twice = first != null;
        if (twice || held != null) {
          refused |= report(warnings, FindingCode.POLICIES_DUPLICATE_POLICY, false,
              "The policy name '" + policy.name() + "' is "
                  + (twice ? "configured twice in .policies(...)" : "already registered in the "
                  + "active policy registry") + "; the policy registered first stays in force "
                  + "and this one is not registered (in STRICT and PRODUCTION the start is "
                  + "refused). Two JCustosPolicies.ownerOrAdmin(...) policies of the same "
                  + "resource type share a name.",
              "Give each policy a name of its own (JCustosPolicies.namedOwnerOrAdmin(...)), or "
                  + "exchange it on purpose through InMemoryPolicyRegistry.replace(...).");
          continue;
        }
        policiesToRegister.add(policy);
        policiesInForce.add(policy);
      }
    }
    List<ResourceResolver<?>> resolversToRegister = new ArrayList<>();
    if (activeResourceRegistry != null) {
      Map<String, ResourceResolver<?>> configured = new java.util.HashMap<>();
      for (ResourceResolver<?> resolver : policies.resolvers()) {
        String type = resolver.resourceType();
        ResourceResolver<?> first = type == null ? null : configured.putIfAbsent(type, resolver);
        ResourceResolver<?> held = type == null ? null : found(activeResourceRegistry.find(type));
        if (type != null && first == resolver) {
          continue;
        }
        if (type != null && first == null && held == resolver) {
          resolversInForce.add(resolver);
          continue;
        }
        boolean twice = first != null;
        if (type != null && (twice || held != null)) {
          refused |= report(warnings, FindingCode.POLICIES_DUPLICATE_RESOURCE_RESOLVER, false,
              "The resource type '" + type + "' has "
                  + (twice ? "two resolvers in .policies(...)" : "a resolver in the active "
                  + "resource resolver registry already") + "; the resolver registered first "
                  + "stays in force and " + resolver.getClass().getName()
                  + " is not registered (in STRICT and PRODUCTION the start is refused).",
              "Register one resolver per resource type, or exchange it on purpose through "
                  + "InMemoryResourceResolverRegistry.replace(...).");
          continue;
        }
        resolversToRegister.add(resolver);
        resolversInForce.add(resolver);
      }
    }
    if (refused) {
      // nothing went into a registry, so the refused start leaves a pre-existing one untouched
      throw new JCustosBootstrapException(warnings);
    }
    for (Policy policy : policiesToRegister) {
      activePolicyRegistry.register(policy);
    }
    for (ResourceResolver<?> resolver : resolversToRegister) {
      activeResourceRegistry.register(resolver);
    }
    for (Policy policy : policiesInForce) {
      services.add(new RegisteredJCustosService(Policy.class, policy.getClass(),
          ServiceSource.POLICY.value(policy.name()), false));
    }
    for (ResourceResolver<?> resolver : resolversInForce) {
      services.add(new RegisteredJCustosService(ResourceResolver.class, resolver.getClass(),
          ServiceSource.RESOURCE_RESOLVER.value(String.valueOf(resolver.resourceType())), false));
    }
  }

  /** SL024: the entry a registry's {@code find(...)} answered with, or {@code null}. */
  private static <T> T found(Optional<T> found) {
    return found == null ? null : found.orElse(null);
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
    // ER32: an ambiguous registration is reported as ambiguous-login-attempt-policy /
    // ambiguous-logout-service and refuses the start with JCustosBootstrapException in every
    // mode, as the raw exception thrown here did before 00.87.00
    if (registration(JCustosServiceResolver::isLoginThrottlingDisabled).getOrElse(false)) {
      report(warnings, FindingCode.BRUTEFORCE_NOOP_POLICY,
          "Login throttling is explicitly disabled: the registered LoginAttemptPolicy is "
              + "NoopLoginAttemptPolicy, so failed logins are neither counted nor limited.",
          "Remove the NoopLoginAttemptPolicy registration to get the default "
              + "InMemoryLoginAttemptPolicy, or pass a throttling policy to .bruteForce(...).");
    }
    if (registration(JCustosServiceResolver::findLogoutService)
        .map(Optional::isEmpty).getOrElse(false)) {
      report(warnings, FindingCode.LOGOUT_MISSING_SERVICE,
          "No LogoutService is configured; logout requests are discarded and sessions stay valid.",
          "Call .logout(...) (for example with a SubjectClearingLogoutService) or register a "
              + "LogoutService via META-INF/services.");
    }
  }

  /**
   * Five findings about where the login throttle counts and where its limits come from. The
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
   *   <li>{@code bruteforce/store-not-atomic} (SL014, 00.87.00, CWE-367, CWE-307) - the effective
   *       policy is a {@link StoreBackedLoginAttemptPolicy} whose store extends
   *       {@code LegacyLoginAttemptStore} ({@link StoreBackedLoginAttemptPolicy#isStoreAtomic()}
   *       answers {@code false}): the store reserves no attempt, so parallel guesses are all
   *       evaluated against the threshold, and a late success can lift a lockout set meanwhile. A
   *       WARNING, an ERROR in STRICT; on every adapter.</li>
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
    // SL014: a store that chose the non-atomic adapter - on every adapter, before the early return
    if (registered.isPresent()
        && registered.get() instanceof StoreBackedLoginAttemptPolicy storeBacked
        && !storeBacked.isStoreAtomic()) {
      report(warnings, FindingCode.BRUTEFORCE_STORE_NOT_ATOMIC,
          "The login throttle's LoginAttemptStore extends LegacyLoginAttemptStore: it reserves no "
              + "attempt, so parallel guesses are all evaluated against the threshold, and a late "
              + "successful login can lift a lockout that was set in the meantime.",
          "Implement tryBeginAttempt, completeFailure, completeSuccess and abandonAttempt in the "
              + "store, each as one atomic step per key, and run AtomicLoginAttemptStoreContract "
              + "from jCustos-persistence-testkit against it.");
    }
    if (adapter == AdapterKind.STANDALONE) {
      if (inMemory) {
        // SB80: also in the development modes - the shipped CLI demos run in DEVELOPMENT
        report(warnings, FindingCode.BRUTEFORCE_IN_MEMORY_STANDALONE,
            "The login throttle of this standalone application keeps its counters in process "
                + "memory (an InMemoryLoginAttemptPolicy, or a StoreBackedLoginAttemptPolicy over "
                + "a process-scoped store such as InMemoryLoginAttemptStore): they end with the "
                + "process, so a CLI started once per login never locks an account, and a "
                + "restart forgets every lockout.",
            "Pass .bruteForce(new StoreBackedLoginAttemptPolicy(store)) with a persistent "
                + "LoginAttemptStore (for example EclipseStoreJCustosStorage.loginAttemptStore()), "
                + "not an InMemoryLoginAttemptStore; a long-running process whose accounts end "
                + "with it can ignore this finding.");
      }
      return;
    }
    boolean sessionsStoreBacked = state.sessionsConfigured()
        && state.sessionState().sessionStore() != null;
    // PRODUCTION_ADVISORY: nothing in the development modes
    if (inMemory && sessionsStoreBacked) {
      report(warnings, FindingCode.BRUTEFORCE_IN_MEMORY_WITH_SHARED_SESSIONS,
          "Sessions are store-backed, but the login throttle keeps its counters in process "
              + "memory (an InMemoryLoginAttemptPolicy, or a StoreBackedLoginAttemptPolicy over "
              + "a process-scoped store such as InMemoryLoginAttemptStore): every node counts "
              + "failed logins on its own, and a restart forgets every lockout.",
          "Pass .bruteForce(new StoreBackedLoginAttemptPolicy(store, ...)) with a "
              + "LoginAttemptStore that every node shares (docs/security/deployment/cluster.md), "
              + "not an InMemoryLoginAttemptStore; a single node that may lose its lockouts on "
              + "restart can ignore this finding.");
    }
    boolean addressLimit = effectiveLimits.flatMap(LoginAttemptLimits::perAddress).isPresent();
    if (addressLimit && state.clientAddressResolver() == null && !clientAddressResolverRegistered()) {
      report(warnings, FindingCode.BRUTEFORCE_ADDRESS_LIMIT_WITHOUT_RESOLVER,
          "The login policy counts failed logins per client address, but no "
              + "ClientAddressResolver is registered: behind a reverse proxy every client has the "
              + "proxy's address, shares one counter and is locked out with the others.",
          "Behind a proxy call .clientAddress(ClientAddressResolver.trustedProxies(...)) with "
              + "the proxy addresses; without one confirm the connection peer with "
              + ".clientAddress(ClientAddressResolver.remoteAddress()).");
    }
  }

  /**
   * SB68 (CWE-684): {@code bruteforce/config-keys-ignored}. Names the keys, never their values.
   *
   * @param policy   the registered policy
   * @param warnings findings, appended to
   */
  private void reportIgnoredConfigKeys(LoginAttemptPolicy policy,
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
    report(warnings, FindingCode.BRUTEFORCE_CONFIG_KEYS_IGNORED,
        "Login throttle keys are set (" + String.join(", ", keys) + "), but " + effect + invalid,
        "Build the policy from new LoginAttemptConfigurationLoader().loadLimits() - for example "
            + "new InMemoryLoginAttemptPolicy(new LoginAttemptConfigurationLoader().loadLimits(), "
            + "clock, audit) -, use the no-argument constructor, or remove the keys.");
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
          LogoutService.class, raw.getClass(), ServiceSource.EXPLICIT.value(), false));
    }
    if (state.loginAttemptPolicy() != null) {
      JCustosServiceResolver.setLoginAttemptPolicy(state.loginAttemptPolicy());
      services.add(new RegisteredJCustosService(
          LoginAttemptPolicy.class, state.loginAttemptPolicy().getClass(),
          ServiceSource.EXPLICIT.value(), false));
    }
    reportDisabledProtections(warnings);
    if (state.clientAddressResolver() != null) {
      // JS-SEC-061 (CWE-348): the resolver decides which address keys throttles and audit lines.
      JCustosServiceResolver.setClientAddressResolver(state.clientAddressResolver());
      services.add(new RegisteredJCustosService(
          ClientAddressResolver.class, state.clientAddressResolver().getClass(),
          ServiceSource.EXPLICIT.value(), false));
    }
    if (state.correlationIdResolver() != null) {
      // R5 (JS-SEC-066, CWE-778): the resolver decides which correlation id audit records carry.
      JCustosServiceResolver.setCorrelationIdResolver(state.correlationIdResolver());
      services.add(new RegisteredJCustosService(
          CorrelationIdResolver.class, state.correlationIdResolver().getClass(),
          ServiceSource.EXPLICIT.value(), false));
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
    // hardening control (GateClass.UNSAFE).
    if (state.rateLimitPolicy() != null) {
      report(warnings, FindingCode.RATE_LIMIT_RECORDED_NOT_WIRED,
          "RateLimitPolicy (" + state.rateLimitPolicy().getClass().getName()
              + ") was recorded via .rateLimit(...) but is NOT consumed by any shipped jCustos "
              + "module — no enforcement is wired.",
          "Read BootstrapState / JCustosRuntime and wire enforcement yourself, or drop the "
              + ".rateLimit(...) call so the control is not falsely assumed active.");
    }
    if (state.apiKeyAuthenticationService() != null) {
      report(warnings, FindingCode.API_KEYS_RECORDED_NOT_WIRED,
          "ApiKeyAuthenticationService ("
              + state.apiKeyAuthenticationService().getClass().getName()
              + ") was recorded via .apiKeys(...) but is NOT consumed by any shipped jCustos "
              + "module — no enforcement is wired.",
          "Read BootstrapState / JCustosRuntime and wire enforcement yourself, or drop the "
              + ".apiKeys(...) call.");
      // SC007 (CWE-613, CWE-285): without a sign-in gate a key of a disabled, locked or
      // compromised account keeps authenticating, without end when it has no expiry.
      if (!state.apiKeyAuthenticationService().checksAccountState()) {
        report(warnings, FindingCode.API_KEYS_WITHOUT_ACCOUNT_CHECK,
            "ApiKeyAuthenticationService was registered without a SubjectSignInGate: "
                + "authenticate(...) does not check the account, so a key of a disabled, "
                + "locked or compromised account keeps authenticating.",
            "Build the service with .withSignInGate(new CredentialStatusSignInGate("
                + "credentialStore)), and wire RevokingCredentialChangeListener.builder()"
                + ".apiKeys(apiKeyStore) into CredentialLifecycleService, so that the keys are "
                + "revoked when the account is closed.");
      }
    }
    if (state.tokenService() != null) {
      report(warnings, FindingCode.REFRESH_TOKENS_RECORDED_NOT_WIRED,
          "TokenService (" + state.tokenService().getClass().getName()
              + ") was recorded via .refreshTokens(...) but is NOT consumed by any shipped "
              + "jCustos module — no enforcement is wired.",
          "Read BootstrapState / JCustosRuntime and wire enforcement yourself, or drop the "
              + ".refreshTokens(...) call.");
      // SB08 (CWE-613, CWE-285): without a sign-in gate the service renews the tokens
      // of a disabled, locked or compromised account, without end.
      if (!state.tokenService().checksAccountState()) {
        report(warnings, FindingCode.REFRESH_TOKENS_WITHOUT_ACCOUNT_CHECK,
            "TokenService was registered without a SubjectSignInGate: rotate(...) and "
                + "issue(...) do not check the account, so a disabled, locked or compromised "
                + "account keeps renewing its refresh tokens.",
            "Build the service with .withSignInGate(new CredentialStatusSignInGate("
                + "credentialStore)), or check the account in the refresh handler before a "
                + "pair is handed out; wire a RevokingCredentialChangeListener into "
                + "CredentialLifecycleService as well.");
      }
      // SC055 (CWE-367, CWE-613): a store that keeps the legacy, non-atomic rotation loses a
      // logout everywhere that races a rotation; WARNING, ERROR in STRICT (decision SC055-D2).
      if (!state.tokenService().storeIsAtomic()) {
        report(warnings, FindingCode.REFRESH_TOKENS_STORE_NOT_ATOMIC,
            "TokenService runs over a RefreshTokenStore that extends LegacyRefreshTokenStore "
                + "and keeps a non-atomic rotate, saveUnlessInvalidated or deleteBySubject("
                + "tenant, subject, invalidBefore): a revocation that races a rotation or an "
                + "issuance can be lost.",
            "Implement the three operations atomically in the store (one transaction or one "
                + "lock with the marking deleteBySubject) and run RefreshTokenStoreContract "
                + "against it.");
      }
    }
  }

}