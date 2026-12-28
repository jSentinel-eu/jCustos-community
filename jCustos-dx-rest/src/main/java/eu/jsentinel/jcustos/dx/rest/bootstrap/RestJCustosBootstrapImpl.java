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
package eu.jsentinel.jcustos.dx.rest.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.internal.GateClass;
import eu.jsentinel.jcustos.dx.internal.ServiceSource;
import eu.jsentinel.jcustos.dx.internal.SessionState;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups;
import eu.jsentinel.jcustos.rest.RestAuthenticationAssurance;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestDecisionMapping;
import eu.jsentinel.jcustos.rest.RestOriginGuard;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestSessionRevocation;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.NoopSessionPolicy;
import eu.jsentinel.jcustos.session.SessionStore;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;
import java.util.function.Consumer;
import eu.jsentinel.jcustos.dx.rest.handlers.RestHandlerDiscovery;

/**
 * Package-private implementation of {@link RestJCustosBootstrap}.
 *
 * @since 00.72.00
 */
final class RestJCustosBootstrapImpl
    extends AbstractJCustosBootstrap<RestJCustosBootstrap>
    implements RestJCustosBootstrap {

  /**
   * {@code .storeBacked(...)} wires the REST revocation check, but the subject resolver keeps
   * the default {@code resolveSessionId}, so the check never finds a session. WARNING in
   * DEVELOPMENT and COMMUNITY_DEFAULTS, ERROR in PRODUCTION and STRICT since 00.87.00 (SC081,
   * CWE-613), like {@value #CODE_SESSION_LIFETIME_INERT} and
   * {@value #CODE_SECURITY_VERSION_INERT}; until 00.86.00 a WARNING in every mode, and STRICT
   * started with an inert revocation check.
   *
   * @since 00.84.00
   */
  static final String CODE_SESSION_REVOCATION_INERT = "rest/session-revocation-inert";

  /**
   * SB60 (CWE-613): a {@code SessionPolicy} is in effect - {@code .policy(...)},
   * {@code .timeout(...)} / {@code .absoluteLifetime(...)}, or the secure default of
   * {@code .storeBacked(...)} - but the subject resolver keeps the default
   * {@code resolveSessionMetadata}, so the REST filters cannot check the idle timeout and
   * the absolute lifetime at most through the session record. WARNING in DEVELOPMENT and
   * COMMUNITY_DEFAULTS, ERROR in PRODUCTION and STRICT.
   *
   * @since 00.84.30
   */
  static final String CODE_SESSION_LIFETIME_INERT = "rest/session-lifetime-inert";

  /**
   * SC015 (CWE-613): {@code .sessions(s -> s.lifetimeBoundByToken())} declares that the
   * application's tokens carry their own lifetime; reported as INFO in every mode in place of
   * {@value #CODE_SESSION_LIFETIME_INERT}, so the declaration stays visible.
   *
   * @since 00.87.00
   */
  static final String CODE_SESSION_LIFETIME_DELEGATED = "rest/session-lifetime-delegated";

  /**
   * SB60 (CWE-613): {@code .securityVersion(...)} is configured, but the subject resolver
   * keeps the default {@code resolveJCustosVersionContext}, so neither
   * {@code RestAuthorizationFilter} and {@code RestAuthenticationFilter} (which check the drift
   * themselves since 00.87.00, SC079) nor {@code RestJCustosVersionFilter} find a version context,
   * and every request passes. WARNING in DEVELOPMENT and COMMUNITY_DEFAULTS, ERROR in PRODUCTION
   * and STRICT.
   *
   * @since 00.84.30
   */
  static final String CODE_SECURITY_VERSION_INERT = "rest/security-version-inert";

  /**
   * SC081 (CWE-613): the one gate of the three inert session checks
   * ({@value #CODE_SESSION_REVOCATION_INERT}, {@value #CODE_SESSION_LIFETIME_INERT},
   * {@value #CODE_SECURITY_VERSION_INERT}) - WARNING in DEVELOPMENT and COMMUNITY_DEFAULTS,
   * ERROR in PRODUCTION and STRICT (JS-SEC-056).
   */
  private static final GateClass INERT_SESSION_CHECK = GateClass.BROKEN;

  /**
   * CORS allows credentials, so browsers call the API with a cookie from other origins, and no
   * {@link RestOriginGuard} is installed: WARNING in PRODUCTION and STRICT, INFO otherwise.
   *
   * @since 00.84.00
   */
  static final String CODE_CREDENTIALED_CORS_WITHOUT_ORIGIN_GUARD =
      "rest/credentialed-cors-without-origin-guard";

  /**
   * CORS allows credentials for an origin the installed {@link RestOriginGuard} does not
   * accept: the browser sends that origin's state-changing requests with the cookie, and the
   * guard refuses every one of them with {@code 403}. WARNING in every mode.
   *
   * @since 00.84.00
   */
  static final String CODE_CREDENTIALED_CORS_ORIGIN_NOT_ACCEPTED =
      "rest/credentialed-cors-origin-not-accepted";

  /**
   * ER46 (CWE-665): {@code .cors(...)} differs from the configuration already published in the
   * process-global {@link RestCorsContext}. ERROR, and the start is refused in every mode with
   * {@link JCustosBootstrapException}; until 00.87.00 the holder's {@link IllegalStateException}
   * escaped after most of the configuration was published.
   *
   * @since 00.87.00
   */
  static final String CODE_CORS_CONFLICTING_CONFIGURATION = "cors/conflicting-configuration";

  /** CORS origin values that are no origin; {@code cors/wildcard-with-credentials} reports them. */
  private static final String CORS_WILDCARD = "*";
  private static final String CORS_NULL_ORIGIN = "null";

  /** Source under which {@code .originGuard(...)} lists the installed guard. */
  static final String SOURCE_ORIGIN_GUARD = ServiceSource.ORIGIN_GUARD.value();

  private static final String RESOLVE_SESSION_ID = "resolveSessionId";
  private static final String RESOLVE_SESSION_METADATA = "resolveSessionMetadata";
  private static final String RESOLVE_JCUSTOS_VERSION_CONTEXT = "resolveJCustosVersionContext";

  private RestSubjectResolver subjectResolver;
  private RestHandlerDiscovery handlerDiscovery;
  private RestDecisionMapper decisionMapper;
  private RestErrorBodyStrategy errorBodies;
  private RestCorsConfiguration corsConfiguration;
  private RestOpenApiMetadata openApiMetadata;
  private RestOriginGuard originGuard;
  private boolean installed;
  /** ER46: whether this install published {@link #corsConfiguration}, for the rollback. */
  private boolean corsPublished;

  @Override
  public RestJCustosBootstrap subjectResolver(RestSubjectResolver resolver) {
    this.subjectResolver = Objects.requireNonNull(resolver, "resolver");
    return this;
  }

  /**
   * Registers a custom {@link RestDecisionMapper}.
   *
   * <p>Since V00.83 this reaches the enforcing {@code RestAuthorizationFilter}:
   * {@code install()} publishes the effective mapper to
   * {@code RestDecisionContext}, and the filter consults it per request
   * (JS-SEC-026 closed). A filter constructed with an explicit mapper still
   * wins over the published one.
   */
  @Override
  public RestJCustosBootstrap decisionMapper(RestDecisionMapper mapper) {
    this.decisionMapper = Objects.requireNonNull(mapper, "mapper");
    return this;
  }

  /**
   * Registers a custom {@link RestErrorBodyStrategy}.
   *
   * <p>Since V00.83 the default decision mapper renders denials through this
   * strategy, so it reaches the wire (JS-SEC-026 closed). All three denial
   * paths — including session expiry — use it. Supplying an explicit
   * {@link #decisionMapper(RestDecisionMapper)} takes over rendering entirely,
   * and that mapper is then responsible for the bodies.
   */
  @Override
  public RestJCustosBootstrap errorBodies(RestErrorBodyStrategy strategy) {
    this.errorBodies = Objects.requireNonNull(strategy, "strategy");
    return this;
  }

  @Override
  public RestJCustosBootstrap cors(Consumer<RestCorsConfigurationBuilder> consumer) {
    Objects.requireNonNull(consumer, "consumer");
    RestCorsConfigurationBuilder builder = new RestCorsConfigurationBuilder();
    consumer.accept(builder);
    this.corsConfiguration = builder.toConfiguration();
    return this;
  }

  @Override
  public RestJCustosBootstrap openApiMetadata(Consumer<RestOpenApiMetadataBuilder> consumer) {
    Objects.requireNonNull(consumer, "consumer");
    RestOpenApiMetadataBuilder builder = new RestOpenApiMetadataBuilder();
    consumer.accept(builder);
    this.openApiMetadata = builder.toMetadata();
    return this;
  }


  @Override
  public RestJCustosBootstrap discoverHandlers(RestHandlerDiscovery discovery) {
    this.handlerDiscovery = Objects.requireNonNull(discovery, "discovery");
    return this;
  }

  @Override
  public RestJCustosBootstrap originGuard(RestOriginGuard guard) {
    this.originGuard = Objects.requireNonNull(guard, "guard");
    return this;
  }

  /**
   * CSRF (CWE-352): installs the guard configured through {@code .originGuard(...)}. Without
   * one nothing is touched - an application may have installed a guard itself.
   */
  private void installOriginGuard(List<RegisteredJCustosService> services) {
    if (originGuard == null) {
      return;
    }
    RestOriginGuard.install(originGuard);
    services.add(new RegisteredJCustosService(
        RestOriginGuard.class, RestOriginGuard.class, SOURCE_ORIGIN_GUARD, false));
  }

  /**
   * CSRF (CWE-352): {@code allowCredentials(true)} says that browsers call this API from the
   * pages of other origins and send their cookies along. If the session rides on such a
   * cookie, every state-changing endpoint can be triggered by any page the user visits - CORS
   * decides who may <em>read</em> a response, not who may <em>send</em> a request. Reported
   * when no {@link RestOriginGuard} is installed, by {@code .originGuard(...)} or by the
   * application.
   */
  private void reportCredentialedCorsWithoutOriginGuard(List<JCustosBootstrapWarning> warnings) {
    if (!corsConfiguration.allowCredentials() || RestOriginGuard.installed().isPresent()) {
      return;
    }
    GateClass.PRODUCTION_NOTICE.warningIn(state.mode(),
        CODE_CREDENTIALED_CORS_WITHOUT_ORIGIN_GUARD,
        "CORS allows credentials, but no RestOriginGuard is installed: if the REST session "
            + "rides on a cookie, any web page can send state-changing requests in the "
            + "user's name (CSRF).",
        "Install the guard with .originGuard(RestOriginGuard.sameOrigin().withAllowedOrigins("
            + "Set.of(...))), naming the API's own public origin and the allowed CORS origins; "
            + "with bearer tokens only, drop allowCredentials(true).")
        .ifPresent(warnings::add);
  }

  /**
   * CSRF (CWE-352), RF30: the other side of {@link #reportCredentialedCorsWithoutOriginGuard}.
   * With a guard installed, every origin of a credentialed CORS configuration has to be one the
   * guard accepts as a cross-origin caller - in practice, one of its allowed origins. A guard
   * that compares with {@code Host} ({@code sameOrigin()} without an allowlist) accepts none:
   * a browser applies CORS only to requests from another origin. Until the exit review of
   * 00.84.00 such a configuration booted without a word and every state-changing request from
   * the partner origin got {@code 403}. The wildcard and the {@code null} origin are left to
   * {@code cors/wildcard-with-credentials}.
   */
  private void reportCredentialedCorsOriginsTheGuardRefuses(
      List<JCustosBootstrapWarning> warnings) {
    if (!corsConfiguration.allowCredentials()) {
      return;
    }
    RestOriginGuard guard = RestOriginGuard.installed().orElse(null);
    if (guard == null) {
      return;
    }
    List<String> refused = corsConfiguration.allowedOrigins().stream()
        .filter(origin -> !CORS_WILDCARD.equals(origin)
            && !CORS_NULL_ORIGIN.equalsIgnoreCase(origin))
        .filter(origin -> !guard.acceptsCrossOrigin(origin))
        .toList();
    if (refused.isEmpty()) {
      return;
    }
    warnings.add(new JCustosBootstrapWarning(
        Severity.WARNING,
        CODE_CREDENTIALED_CORS_ORIGIN_NOT_ACCEPTED,
        "CORS allows credentials for " + refused + ", but the installed RestOriginGuard does "
            + "not accept " + (refused.size() == 1 ? "this origin" : "these origins") + " ("
            + guard + "): every state-changing request from there is refused with 403.",
        "List the origins in .originGuard(RestOriginGuard.sameOrigin().withAllowedOrigins("
            + "Set.of(...))) together with the API's own public origin, or remove them from "
            + "the CORS configuration."));
  }

  /**
   * Deny-by-default startup check (CWE-862). Mirrors what Vaadin does from its
   * router; REST needs the application to supply the handler list because it
   * has no registry to walk.
   *
   * <p>Only consulted when deny-by-default is on — without it an unannotated
   * handler is served by design, and reporting it would be noise.
   */
  private void crossCheckHandlers(List<JCustosBootstrapWarning> warnings) {
    if (!JCustosServiceResolver.isDenyByDefault()) {
      return;
    }
    if (handlerDiscovery == null) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.INFO,
          "deny-by-default/discovery-disabled",
          "Deny-by-default is on, but no handler discovery is configured — unprotected "
              + "handlers surface on the first request instead of at startup.",
          "Pass .discoverHandlers(new ClassScanningRestHandlerDiscovery(YourHandlers.class))."));
      return;
    }
    if (!handlerDiscovery.handlersAvailable()) {
      // "Could not check" must not look like "checked, nothing found".
      warnings.add(new JCustosBootstrapWarning(
          Severity.ERROR,
          "deny-by-default/discovery-unavailable",
          "Handler discovery reported it could not enumerate handlers, so unprotected "
              + "handlers cannot be ruled out.",
          "Ensure the discovery has the handler classes available at bootstrap time."));
      return;
    }
    handlerDiscovery.discoverUnannotatedHandlerNames().forEach(name ->
        warnings.add(new JCustosBootstrapWarning(
            Severity.ERROR,
            "deny-by-default/unannotated-handler",
            "Handler '" + name + "' carries no security annotation and is not marked "
                + "@PublicRoute — deny-by-default refuses every request to it.",
            "Annotate it (@RequiresPermission / @RequiresRole / …) or mark it @PublicRoute "
                + "if it is meant to be reachable without a subject.")));
  }

  /**
   * JS-SEC-131 (CWE-613): hands the store configured through
   * {@code .sessions(s -> s.storeBacked(...))} to the REST filters, which refuse a request
   * whose session record was revoked. The shared base lists the store itself; this adds the
   * revocation wiring, as the Vaadin bootstrap does. Without a configured store nothing is
   * touched: an application may have registered its store with
   * {@link RestSessionRevocation} itself.
   *
   * <p>The check reads the session of a request through
   * {@link RestSubjectResolver#resolveSessionId}, whose default answers "no session". A
   * resolver that keeps the default leaves the check inert - every request passes, a
   * revoked session keeps working - although the bootstrap lists the wiring. That is
   * reported as {@value #CODE_SESSION_REVOCATION_INERT} since 00.84.00. SC081 (CWE-613, since
   * 00.87.00): the severity follows the same gate as the two SB60 codes - ERROR in PRODUCTION
   * and STRICT, so STRICT does not start; until 00.86.00 it was a WARNING in every mode.
   */
  private void publishSessionStore(List<RegisteredJCustosService> services,
                                   List<JCustosBootstrapWarning> warnings) {
    SessionStore sessionStore = state.sessionState().sessionStore();
    if (sessionStore == null) {
      return;
    }
    RestSessionRevocation.useSessionStore(sessionStore);
    services.add(new RegisteredJCustosService(
        RestSessionRevocation.class, sessionStore.getClass(),
        ServiceSource.SESSION_REVOCATION.value(), false));
    registeredResolverClass(services)
        .filter(resolverClass -> !overrides(resolverClass, RESOLVE_SESSION_ID))
        // SC081 (CWE-613): the same gate as the other inert session checks, so the three codes
        // cannot drift apart again - an inert revocation check refuses a STRICT start
        .flatMap(resolverClass -> INERT_SESSION_CHECK.warningIn(state.mode(),
            CODE_SESSION_REVOCATION_INERT,
            "A session store is configured, but the RestSubjectResolver "
                + resolverClass.getName() + " does not override resolveSessionId(...): the "
                + "REST revocation check finds no session for any request, so a revoked "
                + "session keeps working over REST.",
            "Override RestSubjectResolver.resolveSessionId(...) to return the SessionId the "
                + "session record is saved under, or drop .storeBacked(...) if REST does not "
                + "record sessions - REST then revokes no session."))
        .ifPresent(warnings::add);
  }

  /**
   * SB60 (CWE-613): the lifetime and drift checks of the REST filters read their data from
   * {@link RestSubjectResolver#resolveSessionMetadata} and
   * {@link RestSubjectResolver#resolveJCustosVersionContext}, whose defaults answer "no
   * data" - and a lambda resolver cannot override them. Until 00.84.30 the bootstrap listed
   * the {@code SessionPolicy} and the {@code JCustosVersionStore} as registered, announced
   * the secure default, and every REST request passed both checks. Reported independently of
   * a session store, as {@value #CODE_SESSION_LIFETIME_INERT} and
   * {@value #CODE_SECURITY_VERSION_INERT}; the severity follows JS-SEC-056, so STRICT does not
   * start.
   *
   * <p>SC015 (CWE-613, CWE-1188, since 00.87.00): reported independently of {@code .sessions(...)}
   * as well. Without it - or with an empty {@code .sessions(s -> {})} - the resolver's secure
   * default policy (30 min idle, 12 h absolute) is in effect, and a resolver without
   * {@code resolveSessionMetadata} leaves it as inert as a configured one. Until 00.86.00 the
   * check ran only after {@code .sessions(...)}, and a REST application without it started in
   * STRICT without a finding. An application whose tokens carry their own lifetime declares so
   * with {@code .sessions(s -> s.lifetimeBoundByToken())}: INFO
   * {@value #CODE_SESSION_LIFETIME_DELEGATED} in place of the finding.
   */
  private void reportInertSessionChecks(List<RegisteredJCustosService> services,
                                        List<JCustosBootstrapWarning> warnings) {
    Class<?> resolverClass = registeredResolverClass(services).orElse(null);
    if (resolverClass == null) {
      // missing-rest-subject-resolver / ambiguous-rest-subject-resolver already said so
      return;
    }
    GateClass gate = INERT_SESSION_CHECK;
    SessionState session = state.sessionState();
    boolean metadataMissing = !overrides(resolverClass, RESOLVE_SESSION_METADATA);
    if (session.lifetimeBoundByToken() && metadataMissing) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.INFO,
          CODE_SESSION_LIFETIME_DELEGATED,
          ".sessions(s -> s.lifetimeBoundByToken()) declares that the tokens carry their own "
              + "lifetime: the REST filters check no session lifetime for the RestSubjectResolver "
              + resolverClass.getName() + ", which does not override "
              + RESOLVE_SESSION_METADATA + "(...). The SessionPolicy of the resolver stays in "
              + "effect for every other check.",
          "Make sure every token expires - a signed token through exp, an opaque token through "
              + "its table entry - or override " + RESOLVE_SESSION_METADATA + "(...)."));
    } else if (sessionPolicyInEffect(session) && metadataMissing) {
      boolean recordFallback = session.sessionStore() != null
          && overrides(resolverClass, RESOLVE_SESSION_ID);
      gate.warningIn(state.mode(),
          CODE_SESSION_LIFETIME_INERT,
          (state.sessionsConfigured() && session.hasAnySelection()
              ? "A SessionPolicy is in effect"
              : "No session lifetime is configured, so the secure default SessionPolicy (30 min "
                  + "idle, 12 h absolute) applies")
              + ", but the RestSubjectResolver " + resolverClass.getName()
              + " does not override " + RESOLVE_SESSION_METADATA + "(...): the REST filters "
              + "cannot check the idle timeout, "
              + (recordFallback
                  ? "and the absolute lifetime only from the createdAt of the session record "
                      + "that resolveSessionId(...) finds."
                  : "nor the absolute lifetime - a session is served for as long as its token "
                      + "is accepted."),
          "Override RestSubjectResolver." + RESOLVE_SESSION_METADATA + "(...) in a resolver "
              + "class (a lambda cannot) to return the session's createdAt and "
              + "lastActivityAt, or declare with .sessions(s -> s.lifetimeBoundByToken()) that "
              + "your tokens carry their own lifetime.")
          .ifPresent(warnings::add);
    }
    boolean versionStoreRegistered = services.stream()
        .anyMatch(service -> service.spi() == JCustosVersionStore.class);
    if (versionStoreRegistered && !overrides(resolverClass, RESOLVE_JCUSTOS_VERSION_CONTEXT)) {
      gate.warningIn(state.mode(),
          CODE_SECURITY_VERSION_INERT,
          ".securityVersion(...) is configured, but the RestSubjectResolver "
              + resolverClass.getName() + " does not override "
              + RESOLVE_JCUSTOS_VERSION_CONTEXT + "(...): the REST filters find no version "
              + "context and pass every request, so a role change does not reach existing "
              + "sessions.",
          "Override RestSubjectResolver." + RESOLVE_JCUSTOS_VERSION_CONTEXT + "(...) in a "
              + "resolver class (a lambda cannot); RestAuthorizationFilter and "
              + "RestAuthenticationFilter then refuse a drifted session themselves, a "
              + "RestJCustosVersionFilter in front of them is optional. Or drop "
              + ".securityVersion(...).")
          .ifPresent(warnings::add);
    }
  }

  /**
   * Whether a {@code SessionPolicy} that enforces a lifetime is in effect. SC015 (since
   * 00.87.00): always, unless {@code .policy(NoopSessionPolicy.instance())} is configured or
   * the resolver answers a {@link NoopSessionPolicy} at install time (registered through
   * {@code META-INF/services} or {@code setSessionPolicy} outside the bootstrap) - with or
   * without {@code .sessions(...)} and a session store, because the resolver applies its secure
   * default either way. Until 00.86.00 the secure default counted only next to
   * {@code .storeBacked(...)}.
   */
  private static boolean sessionPolicyInEffect(SessionState session) {
    if (session.policy() instanceof NoopSessionPolicy) {
      return false;
    }
    try {
      return !(JCustosServiceResolver.sessionPolicy() instanceof NoopSessionPolicy);
    } catch (IllegalStateException ambiguous) {
      // ambiguous-session-policy refuses the start; whichever wins enforces as far as known
      return true;
    }
  }

  /**
   * SC014 (CWE-863, since 00.87.00): the source of the session assurance on REST is the
   * {@link RestAuthenticationAssurance} the application installs - read for the request in
   * scope, which {@code RestAuthorizationFilter} opens before it resolves the subject. A
   * resolver that reads its roles through the registered authorization service then sees the
   * proofs of its session, and {@code install()} no longer reports
   * {@code webauthn/withholding-without-assurance} for a REST application. Whether a
   * {@link RestAuthenticationAssurance} is installed is only known at runtime - the application
   * may install it after the bootstrap - so the diagnostics ask whenever they run and report
   * the code while none is. The store stays the application's: the bundle's assurance store,
   * when it carries one, is left as it is.
   */
  @Override
  protected Optional<AdapterAssurance> adapterAssurance(WebAuthnServices bundle,
                                                        List<RegisteredJCustosService> services,
                                                        List<JCustosBootstrapWarning> warnings) {
    return Optional.of(new AdapterAssurance(bundle.assurances().orElse(null),
        RestAuthenticationAssurance::ofCurrentRequest,
        RestJCustosBootstrapImpl::noRestAssuranceInstalled));
  }

  /** SC014: no {@link RestAuthenticationAssurance} is registered with the lookups. */
  private static boolean noRestAssuranceInstalled() {
    return AuthenticationAssuranceLookups.registered().stream()
        .noneMatch(RestAuthenticationAssurance.class::isInstance);
  }

  /**
   * SB60: the INFO "the secure default applies" of the shared base is only true when the
   * registered resolver supplies session metadata; otherwise
   * {@value #CODE_SESSION_LIFETIME_INERT} says what applies instead.
   */
  @Override
  protected boolean sessionLifetimeEvaluated(List<RegisteredJCustosService> services) {
    return registeredResolverClass(services)
        .map(resolverClass -> overrides(resolverClass, RESOLVE_SESSION_METADATA))
        .orElse(true);
  }

  /** The class of the subject resolver this bootstrap registered, if one was. */
  private static Optional<Class<?>> registeredResolverClass(
      List<RegisteredJCustosService> services) {
    return services.stream()
        .filter(service -> service.spi() == RestSubjectResolver.class)
        .<Class<?>>map(RegisteredJCustosService::impl)
        .findFirst();
  }

  /**
   * Whether {@code resolverClass} replaces the default {@code methodName(RestRequest)} of
   * {@link RestSubjectResolver}, itself or through a supertype. A lambda never does.
   */
  private static boolean overrides(Class<?> resolverClass, String methodName) {
    try {
      return resolverClass.getMethod(methodName, RestRequest.class)
          .getDeclaringClass() != RestSubjectResolver.class;
    } catch (NoSuchMethodException | SecurityException unknown) {
      // Not inspectable: do not claim the check is inert.
      return true;
    }
  }

  /**
   * The {@link RestSubjectResolver} registered through {@code META-INF/services}, which the
   * finding's own hint names as an alternative to {@code .subjectResolver(...)}: exactly one
   * is recorded, none is {@code missing-rest-subject-resolver}, several are
   * {@code ambiguous-rest-subject-resolver} (both ERROR). The filters take their resolver
   * from the application; the bootstrap only records which one is registered.
   */
  private static void registeredSubjectResolver(List<RegisteredJCustosService> services,
                                                List<JCustosBootstrapWarning> warnings) {
    List<Class<?>> registered = new ArrayList<>();
    try {
      for (RestSubjectResolver resolver : ServiceLoader.load(RestSubjectResolver.class)) {
        registered.add(resolver.getClass());
      }
    } catch (ServiceConfigurationError unloadable) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.ERROR,
          "missing-rest-subject-resolver",
          "The registered RestSubjectResolver cannot be loaded: " + unloadable.getMessage(),
          "Fix the META-INF/services entry, or call .subjectResolver(...)."));
      return;
    }
    if (registered.size() == 1) {
      services.add(new RegisteredJCustosService(
          RestSubjectResolver.class, registered.getFirst(), ServiceSource.SPI_REGISTERED.value(),
          false));
    } else if (registered.isEmpty()) {
      warnings.add(new JCustosBootstrapWarning(
          Severity.ERROR,
          "missing-rest-subject-resolver",
          "No RestSubjectResolver configured for RestSecurity.bootstrap().",
          "Call .subjectResolver(...) or register an implementation via "
              + "@JCustosAutoService(RestSubjectResolver.class)."));
    } else {
      warnings.add(new JCustosBootstrapWarning(
          Severity.ERROR,
          "ambiguous-rest-subject-resolver",
          "Several RestSubjectResolver implementations are registered and none was passed "
              + "explicitly: " + registered,
          "Register exactly one via @JCustosAutoService(RestSubjectResolver.class), or call "
              + ".subjectResolver(...)."));
    }
  }

  /**
   * Installs the configuration. ER46 (CWE-665): the body runs through
   * {@link #installAtomically}, so a refused start - the {@code STRICT} gate, an extension that
   * refuses, a conflicting CORS configuration ({@value #CODE_CORS_CONFLICTING_CONFIGURATION}) -
   * restores every process-wide holder it published into, the REST ones included
   * ({@link #captureAdapterState()}). Until 00.87.00 such a start left authentication,
   * authorisation, audit, session policy, deny-by-default, decision mapper, session store,
   * origin guard, CORS and OpenAPI metadata published behind the exception.
   */
  @Override
  public JCustosRuntime install() {
    if (installed) {
      throw new IllegalStateException("install() may only be called once on the same builder");
    }
    installed = true;
    return installAtomically(this::installOnce);
  }

  /**
   * ER46: the REST holders {@code install()} publishes into - decision mapper, CORS
   * configuration, OpenAPI metadata, origin guard and the session store of the revocation
   * check (with its required-record flag) - captured so a refused start can put them back.
   */
  @Override
  protected Runnable captureAdapterState() {
    RestDecisionMapping mapper = RestDecisionContext.mapper().orElse(null);
    RestCorsConfiguration cors = RestCorsContext.configuration().orElse(null);
    RestOpenApiMetadata openApi = RestOpenApiContext.metadata().orElse(null);
    RestOriginGuard guard = RestOriginGuard.installed().orElse(null);
    SessionStore sessionStore = RestSessionRevocation.findSessionStore().orElse(null);
    boolean recordRequired = RestSessionRevocation.isRecordRequired();
    return () -> {
      if (mapper == null) {
        RestDecisionContext.reset();
      } else {
        RestDecisionContext.publish(mapper);
      }
      // only what this install published: a configuration another bootstrap published after
      // the capture is not this install's to undo
      if (corsPublished) {
        RestCorsContext.reset();
        if (cors != null) {
          RestCorsContext.publish(cors);
        }
      }
      RestOpenApiContext.reset();
      if (openApi != null) {
        RestOpenApiContext.publish(openApi);
      }
      if (guard == null) {
        RestOriginGuard.reset();
      } else {
        RestOriginGuard.install(guard);
      }
      // only when it changed: registering a store forgets the records seen so far
      if (RestSessionRevocation.findSessionStore().orElse(null) != sessionStore) {
        RestSessionRevocation.useSessionStore(sessionStore);
      }
      RestSessionRevocation.requireRecord(recordRequired);
    };
  }

  /**
   * ER46: {@link RestCorsContext} is process-global and refuses a configuration that differs
   * from the published one (R06). Checked before anything is published, and reported as
   * {@value #CODE_CORS_CONFLICTING_CONFIGURATION} through {@link JCustosBootstrapException} in
   * every mode - the documented exception of a refused start - instead of the holder's
   * {@link IllegalStateException} halfway through {@code install()}. A configuration this
   * bootstrap does not publish (the credentialed wildcard in {@code PRODUCTION}) does not
   * conflict.
   */
  private void rejectConflictingCors() {
    if (corsConfiguration == null || refusesCorsPublication()) {
      return;
    }
    RestCorsContext.configuration()
        .filter(published -> !published.equals(corsConfiguration))
        .ifPresent(published -> {
          throw new JCustosBootstrapException(List.of(conflictingCors()));
        });
  }

  private static JCustosBootstrapWarning conflictingCors() {
    return new JCustosBootstrapWarning(
        Severity.ERROR,
        CODE_CORS_CONFLICTING_CONFIGURATION,
        "RestCorsContext already holds a different CORS configuration. The holder is "
            + "process-global (one per JVM): two applications with different CORS "
            + "configurations cannot share one JVM.",
        "Run one bootstrap per JVM, pass the same .cors(...) configuration, or call "
            + "RestCorsContext.reset() before an intentional re-initialisation.");
  }

  /**
   * R15 (V00.76.10): in {@code PRODUCTION} a credentialed wildcard is reported, never
   * published.
   */
  private boolean refusesCorsPublication() {
    return corsConfiguration.isCredentialedWildcard()
        && state.mode() == JCustosBootstrapMode.PRODUCTION;
  }

  private JCustosRuntime installOnce() {
    rejectConflictingCors();

    List<RegisteredJCustosService> services = new ArrayList<>();
    List<JCustosBootstrapWarning> warnings = new ArrayList<>();

    // The explicit service wins; otherwise the one registered through META-INF/services, as
    // the resolver finds it at run time. Until 00.84.00 an SPI-registered service was
    // reported as missing (ERROR) although the hint itself called the registration enough.
    applyAuthenticationAndAuthorization("RestSecurity.bootstrap()", services, warnings);

    if (subjectResolver != null) {
      services.add(new RegisteredJCustosService(
          RestSubjectResolver.class, subjectResolver.getClass(), ServiceSource.EXPLICIT.value(),
          false));
    } else {
      registeredSubjectResolver(services, warnings);
    }

    // Bodies first: the default mapper renders through them, so the
    // strategy has to be known before the mapper is built.
    RestErrorBodyStrategy effectiveErrorBodies = errorBodies;
    boolean errorBodiesDefaulted = false;
    if (effectiveErrorBodies == null) {
      effectiveErrorBodies = new DefaultRestErrorBodyStrategy();
      errorBodiesDefaulted = true;
    }
    services.add(new RegisteredJCustosService(
        RestErrorBodyStrategy.class,
        effectiveErrorBodies.getClass(),
        errorBodiesDefaulted ? ServiceSource.DEFAULT.value() : ServiceSource.EXPLICIT.value(),
        errorBodiesDefaulted));

    RestDecisionMapper effectiveDecisionMapper = decisionMapper;
    boolean decisionMapperDefaulted = false;
    if (effectiveDecisionMapper == null) {
      effectiveDecisionMapper = new DefaultRestDecisionMapper(effectiveErrorBodies);
      decisionMapperDefaulted = true;
    }
    services.add(new RegisteredJCustosService(
        RestDecisionMapper.class,
        effectiveDecisionMapper.getClass(),
        decisionMapperDefaulted ? ServiceSource.DEFAULT.value() : ServiceSource.EXPLICIT.value(),
        decisionMapperDefaulted));

    // JS-SEC-026: publish so the enforcing filter can pick it up. Until
    // V00.83 both values were recorded for diagnostics and never reached
    // RestAuthorizationFilter, which hard-wired its own mapper.
    RestDecisionContext.publish(effectiveDecisionMapper);

    // R05-Rest (V00.76.10): the shared per-concern sub-builder consumption is
    // hoisted into the base. REST symmetry is preserved inside the applyX
    // methods.
    applyCommonConfiguration(AdapterKind.REST, services, warnings);

    publishSessionStore(services, warnings);
    reportInertSessionChecks(services, warnings);

    installOriginGuard(services);

    // V00.74 (A2.2): publish CORS configuration when configured.
    if (corsConfiguration != null) {
      // R009: a wildcard origin combined with allowCredentials(true) is an
      // invalid/insecure CORS combination — browsers reject
      // "Access-Control-Allow-Origin: *" together with
      // "Access-Control-Allow-Credentials: true". Flag it as an ERROR so STRICT
      // mode rejects it; other modes record the warning.
      boolean credentialedWildcard = corsConfiguration.isCredentialedWildcard();
      if (credentialedWildcard) {
        warnings.add(new JCustosBootstrapWarning(
            Severity.ERROR,
            "cors/wildcard-with-credentials",
            "CORS is configured with a wildcard origin (\"*\") together with "
                + "allowCredentials(true).",
            "Browsers reject this combination. List explicit allowedOrigins(...) "
                + "instead of \"*\", or disable allowCredentials."));
      }
      // R15 (V00.76.10): in PRODUCTION, do NOT publish the dangerous
      // credentialed-wildcard config live — leave CORS unconfigured (no
      // cross-origin headers, the safe default) and rely on the ERROR warning
      // above, mirroring how the JWKS trust-root is refused in PRODUCTION (R11).
      // STRICT throws on the ERROR below; DEVELOPMENT / COMMUNITY_DEFAULTS still
      // publish so local cross-origin testing keeps working with the warning.
      if (refusesCorsPublication()) {
        services.add(new RegisteredJCustosService(
            RestCorsContext.class, RestCorsConfiguration.class,
            ServiceSource.CORS_REFUSED_CREDENTIALED_WILDCARD.value(), false));
      } else {
        try {
          RestCorsContext.publish(corsConfiguration);
          corsPublished = true;
        } catch (IllegalStateException publishedMeanwhile) {
          // ER46: another bootstrap published a different configuration after the check above
          warnings.add(conflictingCors());
          throw new JCustosBootstrapException(warnings);
        }
        services.add(new RegisteredJCustosService(
            RestCorsContext.class, RestCorsConfiguration.class,
            ServiceSource.CORS.value(), false));
      }
      reportCredentialedCorsWithoutOriginGuard(warnings);
      reportCredentialedCorsOriginsTheGuardRefuses(warnings);
    }
    // V00.74 (A2.2): publish OpenAPI metadata when configured.
    if (openApiMetadata != null) {
      RestOpenApiContext.publish(openApiMetadata);
      services.add(new RegisteredJCustosService(
          RestOpenApiContext.class, RestOpenApiMetadata.class,
          ServiceSource.OPENAPI_METADATA.value(), false));
    }

    crossCheckHandlers(warnings);

    // SA12-2-D1: editions learn the mode here and may add findings or refuse the start
    applyBootstrapExtensions(warnings);

    JCustosBootstrapMode mode = state.mode();
    if (mode == JCustosBootstrapMode.STRICT && warningsContainError(warnings)) {
      throw new JCustosBootstrapException(warnings);
    }

    return new JCustosRuntime(services, warnings, mode);
  }
}
