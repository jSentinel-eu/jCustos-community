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
package eu.jsentinel.jcustos.rest;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.SessionExpired;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.authorization.api.AuthorizationAuditReasons;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.AuthorizationEvaluator;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.StepUpChallengeHints;
import eu.jsentinel.jcustos.authorization.impl.AnnotationAccessEvaluatorPair;
import eu.jsentinel.jcustos.authorization.impl.JCustosAnnotationScanner;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionPolicyDecision;

import java.lang.annotation.Annotation;
import java.lang.reflect.AnnotatedElement;
import java.lang.reflect.Method;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.SequencedMap;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

/**
 * Authorizes a REST request before the protected handler is executed.
 *
 * <p><strong>Which overload (JS-SEC-114, CWE-862).</strong> A handler method is best
 * passed together with the class that serves it -
 * {@link #authorizeAndHandle(RestRequest, RestResponse, RestHandler, Method, Class)}. A
 * {@link Method} alone names the class that <em>declares</em> it; for a method the
 * handler class inherits that is a base class, and the restriction on the handler class
 * is then invisible: with {@code @RequiresRole("ADMIN") class AdminHandlers extends
 * CrudHandlers}, {@code AdminHandlers.class.getMethod("deleteAll")} is
 * {@code CrudHandlers#deleteAll}, and the overloads that take an
 * {@link AnnotatedElement} find no restriction for it. They remain correct for a class
 * and for a method that is declared by the handler class itself.
 *
 * <p>JS-SEC-131 (CWE-613): when a {@code SessionStore} is registered with
 * {@link RestSessionRevocation}, a request to a restricted handler whose session record
 * was revoked is answered as unauthenticated and audited with {@code SessionInvalidated};
 * the handler does not run.
 *
 * <p>RF02 (CWE-770): a refused revoked or expired session also leaves the assurance store of
 * the registered {@link RestAuthenticationAssurance}
 * ({@link RestAuthenticationAssurance#forgetSessionOf(RestRequest)}).
 *
 * <p>R5 (JS-SEC-066, CWE-778): every overload runs the decision and the handler inside the
 * correlation scope of the request ({@link RestAuditCorrelation}), so the audit events of the
 * request carry its correlation id.
 *
 * <p>CSRF (CWE-352): a {@link RestOriginGuard} installed for the process runs first, public
 * routes included; a request it refuses gets its {@code 403} and is not evaluated further.
 *
 * <p>SB61 (CWE-488, CWE-226): a subject resolver may bind the validated token into the REST
 * credential slot ({@code ThreadLocalTokenCredentialStore}) for outbound propagation. When the
 * request is then refused - revoked or expired session, {@code 403}, step-up, deny-by-default -
 * no handler and no {@code RestTokenCredentialFilter} runs to clear it, and the token would stay
 * on the pooled worker thread for the next request. Every overload therefore restores that slot
 * to its state on entry when it returns, normally or exceptionally (since 00.84.30): what the
 * resolver or the handler bound during this call is gone, a credential an enclosing
 * {@code RestTokenCredentialFilter} bound before the call is kept. Stores of other types (a
 * Vaadin session store, a store of the application's own) are not touched.
 *
 * <p>SB86 (CWE-863, CWE-636): the decision mapper renders a refusal, it does not decide it.
 * The handler runs only for a {@link AuthorizationDecision.Granted} decision that the mapper
 * also lets pass; a mapper may still veto a {@code Granted} decision by returning
 * {@code false}, but its {@code true} no longer turns {@code Unauthenticated},
 * {@code Forbidden} or {@code StepUpRequired} into a pass (since 00.85.00). Such a mapper
 * breaks the contract of {@link RestDecisionMapping#apply}; it is reported once per
 * {@link RestSessionRevocation#FAILURE_LOG_INTERVAL} under
 * {@code rest/decision-mapper-admitted-denial}.
 *
 * <p>00.86.00 (S10a): the access decision runs inside
 * {@link RestAuthenticationAssurance#withRequest(RestRequest, java.util.function.Supplier)}, so a
 * registered {@link RestAuthenticationAssurance} finds the assurance of the request's session
 * for a fresh-proof policy. Without a registered lookup nothing changes. Since 00.87.00 (SC014)
 * the scope covers the subject resolution and the session checks as well; the handler runs after
 * it has closed.
 *
 * <p>SC014 (CWE-863, CWE-308, since 00.87.00): when the registered authorization service is a
 * {@code WithholdingAuthorizationService} - {@code .securityKeys(...)} with a role that requires
 * a security key - the subject the resolver reports is restricted before anything is decided on
 * it: a role withheld in the request's session is taken out, and its permissions with it,
 * whatever source the resolver read the roles from. A request that
 * needs such a role is then refused like any other request without it ({@code 403}). Until
 * 00.86.00 the filter decided on the resolver's roles unchanged, and a resolver that read them
 * from a token claim granted a key-requiring role without a key.
 *
 * <p>SL206 (CWE-779, since 00.87.00): an {@code Unauthenticated} decision for a request without
 * a subject - an annotated route or deny-by-default - and a refused expired session are audited
 * through {@link RestRefusalAudit}: bundled per reason and client address, or per subject and
 * reason, with the number of refusals in {@code refusalCount()}. {@code Forbidden},
 * {@code StepUpRequired} and {@code AccessGranted} of a resolved subject stay one event per
 * request. SL207 (CWE-117): the route of every event is the request path scrubbed by
 * {@link RestAccessContextFactory} and bounded, the spelling of every REST producer.
 *
 * <p>SC079 (CWE-613, since 00.87.00, decision SC079-D1): when a {@code JCustosVersionStore} is
 * registered with {@link JCustosServiceResolver} and the resolver supplies a
 * {@link RestJCustosVersionContext}, a request to a restricted handler whose session drifted -
 * its security version was raised after the login - is refused after the lifetime check with
 * {@code 401} and {@code WWW-Authenticate: SessionStale}, audited as {@code SessionStale}, and
 * its assurance is removed (SC083). Until 00.86.00 only {@link RestJCustosVersionFilter} checked
 * the version, and a request chain without it served the session until its token expired.
 *
 * <p>SC082 (CWE-778, since 00.87.00): a request whose decision cannot be taken - an ambiguous or
 * repeated restriction, an evaluator that cannot be instantiated, is of the wrong type or throws,
 * a subject resolver or a session check that throws - is audited as {@code AccessDenied} with the
 * reason {@code Misconfigured:<exception class>} (route: the scrubbed request path), and the
 * exception then reaches the caller unchanged, as before. Until 00.86.00 such a refusal left no
 * audit event. An exception of the handler after a {@code Granted} decision is no refusal and
 * leaves none. Since the restriction is now resolved inside the request scope, an installed
 * {@link RestOriginGuard} refuses a cross-origin request to a misconfigured handler with its
 * {@code 403} before the restriction is looked at.
 */
public final class RestAuthorizationFilter {

  /** WARN code: a decision mapper returned {@code true} for a refusal (SB86). */
  static final String CODE_MAPPER_ADMITTED_DENIAL = "rest/decision-mapper-admitted-denial";

  /**
   * SB86: reports a mapper that answers a refusal with {@code true}. The line names the
   * mapper class and the decision type only - no subject, no request data.
   */
  static final RateLimitedWarning MAPPER_ADMITTED_DENIAL = new RateLimitedWarning(
      CODE_MAPPER_ADMITTED_DENIAL, RestSessionRevocation.FAILURE_LOG_INTERVAL,
      HasLogger.staticLogger());

  /**
   * Scanner behind {@link #isOpenByOmission(Method, Class)} and
   * {@link #isRestricted(Method, Class)}; scan results are cached.
   */
  private static final JCustosAnnotationScanner SHARED_SCANNER = new JCustosAnnotationScanner();

  /** SC082: the verdict of a request no restriction applies to and deny-by-default passes. */
  private static final Verdict.Open OPEN = new Verdict.Open();

  /** SC082: the verdict of a request a check refused and rendered itself. */
  private static final Verdict.Rendered RENDERED = new Verdict.Rendered();

  /** SB28 (CWE-613): policy classes already reported for inheriting {@code evaluate}. */
  private static final Set<Class<?>> INHERITED_EVALUATE_WARNED = ConcurrentHashMap.newKeySet();

  private final RestSubjectResolver subjectResolver;
  private final JCustosAnnotationScanner scanner;
  private final RestAccessContextFactory contextFactory;
  /**
   * Explicit override, or {@code null} to consult
   * {@link RestDecisionContext} per request (JS-SEC-026).
   */
  private final RestDecisionMapping decisionMapper;
  private final JCustosAuditService auditService;
  /** Where a mapper that admits a refusal is reported; {@link #MAPPER_ADMITTED_DENIAL} outside tests. */
  private final RateLimitedWarning mapperAdmittedDenial;

  /**
   * Creates a REST authorization filter.
   *
   * @param subjectResolver subject resolver
   */
  public RestAuthorizationFilter(RestSubjectResolver subjectResolver) {
    this(
        subjectResolver,
        new JCustosAnnotationScanner(),
        new RestAccessContextFactory(),
        null,
        null);
  }

  /**
   * Creates a filter that renders denials through {@code decisionMapper}
   * instead of consulting {@link RestDecisionContext}.
   *
   * @param subjectResolver subject resolver
   * @param decisionMapper  the mapper to enforce through (non-null)
   * @since 00.83.00
   */
  public RestAuthorizationFilter(RestSubjectResolver subjectResolver,
                                 RestDecisionMapping decisionMapper) {
    this(
        subjectResolver,
        new JCustosAnnotationScanner(),
        new RestAccessContextFactory(),
        java.util.Objects.requireNonNull(decisionMapper, "decisionMapper"),
        null);
  }

  RestAuthorizationFilter(
      RestSubjectResolver subjectResolver,
      JCustosAnnotationScanner scanner,
      RestAccessContextFactory contextFactory,
      RestDecisionMapping decisionMapper) {
    this(subjectResolver, scanner, contextFactory, decisionMapper, null);
  }

  RestAuthorizationFilter(
      RestSubjectResolver subjectResolver,
      JCustosAnnotationScanner scanner,
      RestAccessContextFactory contextFactory,
      RestDecisionMapping decisionMapper,
      JCustosAuditService auditService) {
    this(subjectResolver, scanner, contextFactory, decisionMapper, auditService,
        MAPPER_ADMITTED_DENIAL);
  }

  RestAuthorizationFilter(
      RestSubjectResolver subjectResolver,
      JCustosAnnotationScanner scanner,
      RestAccessContextFactory contextFactory,
      RestDecisionMapping decisionMapper,
      JCustosAuditService auditService,
      RateLimitedWarning mapperAdmittedDenial) {
    this.subjectResolver = subjectResolver;
    this.scanner = scanner;
    this.contextFactory = contextFactory;
    this.decisionMapper = decisionMapper;
    this.auditService = auditService;
    this.mapperAdmittedDenial = java.util.Objects.requireNonNull(
        mapperAdmittedDenial, "mapperAdmittedDenial");
  }

  /**
   * Authorizes and executes the handler when access is granted.
   *
   * @param request        request
   * @param response       response
   * @param handler        protected handler
   * @param securedElement method or class carrying a security annotation
   * @throws IllegalStateException if the restriction cannot be resolved or evaluated; the
   *                               refusal is audited as {@code AccessDenied} with the reason
   *                               {@code Misconfigured:<exception class>} first (SC082)
   */
  public void authorizeAndHandle(
      RestRequest request,
      RestResponse response,
      RestHandler handler,
      AnnotatedElement securedElement) {
    authorizeAndHandle(
        request,
        response,
        handler,
        securedElement,
        operationOf(request),
        Map.of());
  }

  /**
   * Derives the operation token from the request method. R006: a malformed
   * request may carry a {@code null} method (must not NPE before authorization
   * runs), and the lowercasing uses {@link Locale#ROOT} so the token is stable
   * across JVM default locales — on a Turkish-locale JVM
   * {@code "I".toLowerCase()} is {@code "ı"}, which would distort the operation
   * used in policy decisions.
   */
  static String operationOf(RestRequest request) {
    String method = request.method();
    return method == null ? "" : method.toLowerCase(Locale.ROOT);
  }

  /**
   * Authorizes and executes the handler when access is granted.
   *
   * @param request        request
   * @param response       response
   * @param handler        protected handler
   * @param securedElement method or class carrying a security annotation; for a method
   *                       the handler class inherits, use the overload that also takes
   *                       the handler class (JS-SEC-114)
   * @param operation      operation name
   * @param attributes     additional attributes
   * @throws IllegalStateException if the restriction cannot be resolved or evaluated; the
   *                               refusal is audited as {@code AccessDenied} with the reason
   *                               {@code Misconfigured:<exception class>} first (SC082)
   */
  public void authorizeAndHandle(
      RestRequest request,
      RestResponse response,
      RestHandler handler,
      AnnotatedElement securedElement,
      String operation,
      Map<String, Object> attributes) {
    // SC082 (CWE-778): the scan runs inside the request scope, where a restriction that cannot
    // be resolved is audited before its exception escapes
    authorize(request, response, handler,
        () -> scanner.scan(securedElement), () -> isPublicRoute(securedElement), operation,
        attributes);
  }

  /**
   * Authorizes a call of {@code handlerMethod} on {@code handlerClass} and executes the
   * handler when access is granted (JS-SEC-114, CWE-862).
   *
   * <p>The restriction is resolved for the method <em>as it runs on the handler
   * class</em>: the restriction written on the method (or on the override the handler
   * class has), otherwise the restriction of the handler class - also for a method the
   * class only inherits - otherwise the restriction on a declaration the method overrides
   * or implements. See {@link JCustosAnnotationScanner#scan(Method, Class)}.
   *
   * @param request       request
   * @param response      response
   * @param handler       protected handler
   * @param handlerMethod the handler method, declared by {@code handlerClass} or by one
   *                      of its supertypes
   * @param handlerClass  the class whose instance serves the request
   * @throws IllegalArgumentException if {@code handlerClass} does not inherit
   *                                  {@code handlerMethod}
   * @throws IllegalStateException if the restriction cannot be resolved or evaluated; the
   *                               refusal is audited as {@code AccessDenied} with the reason
   *                               {@code Misconfigured:<exception class>} first (SC082)
   * @since 00.84.00
   */
  public void authorizeAndHandle(
      RestRequest request,
      RestResponse response,
      RestHandler handler,
      Method handlerMethod,
      Class<?> handlerClass) {
    authorizeAndHandle(
        request,
        response,
        handler,
        handlerMethod,
        handlerClass,
        operationOf(request),
        Map.of());
  }

  /**
   * Authorizes a call of {@code handlerMethod} on {@code handlerClass} and executes the
   * handler when access is granted (JS-SEC-114, CWE-862). See
   * {@link #authorizeAndHandle(RestRequest, RestResponse, RestHandler, Method, Class)}.
   *
   * @param request       request
   * @param response      response
   * @param handler       protected handler
   * @param handlerMethod the handler method, declared by {@code handlerClass} or by one
   *                      of its supertypes
   * @param handlerClass  the class whose instance serves the request
   * @param operation     operation name
   * @param attributes    additional attributes
   * @throws IllegalArgumentException if {@code handlerClass} does not inherit
   *                                  {@code handlerMethod}
   * @throws IllegalStateException if the restriction cannot be resolved or evaluated; the
   *                               refusal is audited as {@code AccessDenied} with the reason
   *                               {@code Misconfigured:<exception class>} first (SC082)
   * @since 00.84.00
   */
  public void authorizeAndHandle(
      RestRequest request,
      RestResponse response,
      RestHandler handler,
      Method handlerMethod,
      Class<?> handlerClass,
      String operation,
      Map<String, Object> attributes) {
    // SC082 (CWE-778): see above - an ambiguous restriction (SB12, SB14) is audited as well
    authorize(request, response, handler,
        () -> scanner.scan(handlerMethod, handlerClass),
        () -> isPublicRoute(handlerMethod, handlerClass), operation, attributes);
  }

  /**
   * Tells whether the filter would serve {@code handlerMethod} on {@code handlerClass}
   * without looking at the subject: no restriction applies to it and neither the method
   * that runs, nor its declaring class, nor the handler class is marked
   * {@link PublicRoute}. These are exactly the handlers
   * deny-by-default (JS-SEC-024) refuses and allow-by-omission serves to everybody.
   *
   * <p>JS-SEC-114: the start-up discovery of the DX layer asks this method, and
   * {@link #authorizeAndHandle(RestRequest, RestResponse, RestHandler, Method, Class)}
   * decides with the same two lookups, so the start-up verdict is the verdict a request
   * meets.
   *
   * @param handlerMethod the handler method, declared by {@code handlerClass} or by one
   *                      of its supertypes; non-null
   * @param handlerClass  the class whose instance serves the request; non-null
   * @return {@code true} when the handler is neither restricted nor declared public
   * @throws IllegalArgumentException if {@code handlerClass} does not inherit
   *                                  {@code handlerMethod}
   * @throws IllegalStateException    if an element carries more than one restriction
   * @since 00.84.00
   */
  public static boolean isOpenByOmission(Method handlerMethod, Class<?> handlerClass) {
    return SHARED_SCANNER.scan(handlerMethod, handlerClass).isEmpty()
        && !isPublicRoute(handlerMethod, handlerClass);
  }

  /**
   * Tells whether a restriction applies to {@code handlerMethod} as it runs on
   * {@code handlerClass} - on the method, on a declaration it overrides or on the handler
   * class - exactly as the filter decides it. A restriction always wins over
   * {@link PublicRoute}: a method this answers {@code true} for has its restriction evaluated
   * even when {@link #isDeclaredPublic(Method, Class)} answers {@code true} as well.
   *
   * <p>SL105 (CWE-613, CWE-285): a router that skips checks for public routes - the drift
   * filter, the recording of session activity - asks this method, so that a
   * {@code @PublicRoute} on a handler class does not take those checks away from a method of
   * that class that carries a restriction.
   *
   * @param handlerMethod the handler method, declared by {@code handlerClass} or by one of its
   *                      supertypes; non-null
   * @param handlerClass  the class whose instance serves the request; non-null
   * @return {@code true} when a restriction applies
   * @throws IllegalArgumentException if {@code handlerClass} does not inherit
   *                                  {@code handlerMethod}
   * @throws IllegalStateException    if an element carries more than one restriction
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static boolean isRestricted(Method handlerMethod, Class<?> handlerClass) {
    java.util.Objects.requireNonNull(handlerMethod, "handlerMethod");
    java.util.Objects.requireNonNull(handlerClass, "handlerClass");
    return SHARED_SCANNER.scan(handlerMethod, handlerClass).isPresent();
  }

  /**
   * Tells whether {@code handlerMethod} on {@code handlerClass} is declared public with
   * {@link PublicRoute} - on the method that runs, on the class that declares it or on the handler
   * class - exactly as the filter decides it. The mark only matters when no restriction applies
   * ({@link JCustosAnnotationScanner#scan(Method, Class)} finds none): a restriction always wins.
   *
   * <p>SL205 (CWE-1068, CWE-684): the OpenAPI metadata generator asks this method, so that the
   * security section it describes is the decision a request meets.
   *
   * @param handlerMethod the handler method, declared by {@code handlerClass} or by one of its
   *                      supertypes; non-null
   * @param handlerClass  the class whose instance serves the request; non-null
   * @return {@code true} when the operation opts out with {@link PublicRoute}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static boolean isDeclaredPublic(Method handlerMethod, Class<?> handlerClass) {
    java.util.Objects.requireNonNull(handlerMethod, "handlerMethod");
    java.util.Objects.requireNonNull(handlerClass, "handlerClass");
    return isPublicRoute(handlerMethod, handlerClass);
  }

  private void authorize(
      RestRequest request,
      RestResponse response,
      RestHandler handler,
      Supplier<Optional<AnnotationAccessEvaluatorPair<Annotation>>> pair,
      BooleanSupplier publicRoute,
      String operation,
      Map<String, Object> attributes) {
    // SB61 (CWE-488): whatever the subject resolver or the handler binds into the REST credential
    // slot must not outlive this call - a refused request reaches no handler and no credential
    // filter that would clear it, and the worker thread serves the next caller.
    RestCredentialSlotScope.run(() ->
        // R5 (JS-SEC-066): one correlation scope per request, closed when the handler returns
        RestAuditCorrelation.run(request, () ->
            authorizeInScope(request, response, handler, pair, publicRoute, operation, attributes)));
  }

  private void authorizeInScope(
      RestRequest request,
      RestResponse response,
      RestHandler handler,
      Supplier<Optional<AnnotationAccessEvaluatorPair<Annotation>>> pair,
      BooleanSupplier publicRoute,
      String operation,
      Map<String, Object> attributes) {
    // CSRF (CWE-352): an installed RestOriginGuard runs before anything else is looked at and
    // renders its 403 through this filter's mapper. A no-op unless a guard is installed.
    if (RestOriginGuard.refuseIfCrossOrigin(request, response, decisionMapper(), auditService)) {
      return;
    }
    // SC014 (CWE-863): subject resolution, the session checks, the role withholding and the
    // evaluation share one request scope, so an assurance source that reads
    // RestAuthenticationAssurance.currentRequest() sees the request inside resolveSubject as
    // well. The handler runs after the scope has closed, as before.
    boolean proceed = RestAuthenticationAssurance.withRequest(request,
        () -> decideInScope(request, response, pair, publicRoute, operation, attributes));
    if (proceed) {
      handler.handle(request, response);
    }
  }

  /**
   * Decides the request and renders every refusal.
   *
   * <p>SC082 (CWE-778, since 00.87.00): a decision that cannot be taken - a restriction that
   * cannot be resolved (SB12, SB14), an evaluator that cannot be instantiated, is of the wrong
   * type or throws, a subject resolver or a session check that throws - refuses the request
   * with its exception, as before, and is audited first as {@code AccessDenied} with the reason
   * {@code Misconfigured:<exception class>}, the key of the method path (SB13). Only the
   * decision is guarded: the audit of a decision, the mapper and the handler run outside, so a
   * handler that throws after {@code Granted} is no refusal and leaves no such event.
   *
   * @return {@code true} when the handler is to run
   */
  private boolean decideInScope(
      RestRequest request,
      RestResponse response,
      Supplier<Optional<AnnotationAccessEvaluatorPair<Annotation>>> pair,
      BooleanSupplier publicRoute,
      String operation,
      Map<String, Object> attributes) {
    ResolvedSubject resolved = new ResolvedSubject();
    Verdict verdict;
    try {
      verdict = decide(request, response, pair, publicRoute, operation, attributes, resolved);
    } catch (RuntimeException refused) {
      auditRefused(request, resolved.subjectId, refused);
      throw refused;
    }
    return switch (verdict) {
      case Verdict.Open ignored -> true;
      case Verdict.Rendered ignored -> false;
      case Verdict.DeniedByDefault denied -> {
        audit(denied.decision(), denied.context(), denied.subject(), request);
        decisionMapper().apply(denied.decision(), response);
        yield false;
      }
      case Verdict.Decided decided -> render(decided, request, response);
    };
  }

  /**
   * Every step up to and including the decision (SC082): the scan, deny-by-default, the subject,
   * the revocation, lifetime and drift checks, the role withholding, the access context and the
   * evaluation. A check that refuses on its own renders and audits its refusal itself.
   */
  private Verdict decide(
      RestRequest request,
      RestResponse response,
      Supplier<Optional<AnnotationAccessEvaluatorPair<Annotation>>> scan,
      BooleanSupplier publicRoute,
      String operation,
      Map<String, Object> attributes,
      ResolvedSubject resolved) {
    Optional<AnnotationAccessEvaluatorPair<Annotation>> pair = scan.get();
    if (pair.isEmpty()) {
      // JS-SEC-024 (CWE-862): fail closed on an un-annotated handler when
      // deny-by-default is enabled, unless the element opts back in via
      // @PublicRoute. The default (allow-by-omission) keeps the handler public.
      if (JCustosServiceResolver.isDenyByDefault() && !publicRoute.getAsBoolean()) {
        Optional<JCustosSubject> denySubject = subjectResolver.resolveSubject(request);
        resolved.remember(denySubject);
        AccessContext denyContext =
            contextFactory.create(request, denySubject, operation, attributes);
        // RF (exit-review): a missing subject is Unauthenticated (401 + a re-auth
        // signal), not Forbidden (403) — matching every annotated endpoint, so a
        // client with an expired/absent token still triggers its standard re-auth
        // flow. Only a resolved-but-unauthorized subject maps to 403.
        // SC096: the one deny-by-default decision of every adapter
        return new Verdict.DeniedByDefault(
            AuthorizationAuditReasons.denyByDefault(denySubject.isPresent()),
            denyContext, denySubject);
      }
      return OPEN;
    }

    Optional<JCustosSubject> subject = subjectResolver.resolveSubject(request);
    resolved.remember(subject);

    if (subject.isPresent()) {
      // JS-SEC-131 (CWE-613): a session whose record was revoked is refused before lifetime
      // and authorisation are looked at. A no-op unless a SessionStore is registered and the
      // resolver reports a session id; RestSessionRevocation wrote the 401 and the one audit
      // event - no AccessDenied is added for the same request.
      RestSessionRevocation.Check revocation = RestSessionRevocation.check(
          subjectResolver, request, response, subject.get(), decisionMapper(), auditService);
      if (revocation.refused()) {
        return RENDERED;
      }
      // SB60 (CWE-613): without metadata from the resolver, the record the revocation check
      // found bounds the absolute lifetime; until 00.84.30 the lifetime check was skipped.
      Optional<SessionMetadata> metadata = RestSessionLifetime.metadata(
          subjectResolver, request, revocation);
      if (metadata.isPresent()) {
        SessionPolicyDecision sessionDecision = RestSessionLifetime.evaluate(
            metadata.get(), INHERITED_EVALUATE_WARNED, "RestAuthorizationFilter");
        if (!(sessionDecision instanceof SessionPolicyDecision.Active)) {
          auditSessionExpired(metadata.get(), subject.get(), sessionDecision);
          // RF02 (CWE-770): the ended session's proofs leave the bounded assurance store
          RestAuthenticationAssurance.forgetSessionOf(request);
          // JS-SEC-026: route the third denial path through the same mapper
          // as the other two. Writing status and body directly here meant a
          // configured strategy (problem+json, say) rendered two of three
          // denials and left this one as plain text.
          decisionMapper().apply(
              AuthorizationDecision.unauthenticated("session-expired"), response);
          return RENDERED;
        }
      }
      // SC079 (CWE-613, decision SC079-D1): with a registered JCustosVersionStore and a version
      // context from the resolver, a drifted session is refused here as well - a request chain
      // without RestJCustosVersionFilter no longer serves it. RestVersionDrift wrote the 401,
      // the SessionStale event and removed the session's assurance (SC083).
      if (RestVersionDrift.refuseIfStale(subjectResolver, request, response, decisionMapper(),
          auditService)) {
        return RENDERED;
      }
      // SC014 (CWE-863, CWE-308): the roles a resolver reports - from a token claim, a
      // directory or a cache - pass through the role withholding of .securityKeys(...) before
      // anything is decided on them; until 00.87.00 only Vaadin applied it.
      subject = Optional.of(RestRoleWithholding.restrict(request, subject.get()));
    }

    // SB82 (CWE-863): the facts of a federated login come from the resolver's session, never
    // from the registration attributes or the request
    Optional<FederatedLoginFacts> federatedLogin = subject.isPresent()
        ? subjectResolver.resolveFederatedLoginFacts(request)
        : Optional.empty();
    AccessContext context = contextFactory.create(
        request, subject, operation, attributes, federatedLogin);
    // S10a (S5a-D2): the assurance lookup reaches the request being decided through the scope
    // decideInScope runs in
    Evaluated evaluated = evaluate(pair.get().evaluatorClass(), context, pair.get().annotation());
    return new Verdict.Decided(evaluated, context, subject);
  }

  /** Audits a taken decision and renders it; only a {@code Granted} decision reaches the handler. */
  private boolean render(Verdict.Decided decided, RestRequest request, RestResponse response) {
    AuthorizationDecision decision = decided.evaluated().decision();
    audit(decision, decided.context(), decided.subject(), request);
    // The mapper renders the refusal, it does not decide it (SB86): only a Granted decision
    // can reach the handler, and the mapper may still veto it with false. B4 (00.86.00): a
    // step-up carries the hints its evaluator named (StepUpChallengeHints), e.g. acr_values.
    RestDecisionMapping mapper = decisionMapper();
    boolean proceed = mapper.apply(decision, response, decided.evaluated().stepUpHints());
    boolean granted = decision instanceof AuthorizationDecision.Granted;
    if (!granted && proceed) {
      mapperAdmittedDenial.warn("decision mapper " + mapper.getClass().getName()
          + " returned true for a " + decision.getClass().getSimpleName()
          + " decision; the request was refused all the same - a mapper renders a refusal,"
          + " it does not decide it");
    }
    return granted && proceed;
  }

  /**
   * SC082 (CWE-778): the {@code AccessDenied} of a request whose decision could not be taken.
   * The reason names the class of the exception only, never its message
   * ({@link AuthorizationAuditReasons#misconfigured(Throwable)}); the route is the scrubbed,
   * bounded request path (SL207), available when no access context could be built. A refusal
   * without a resolved subject is bundled per reason and client address like every anonymous
   * refusal (SL206). A failing sink never replaces the exception the caller receives.
   */
  private void auditRefused(RestRequest request, String subjectId, RuntimeException refused) {
    String route = RestAuditRoutes.of(request);
    String reason = AuthorizationAuditReasons.misconfigured(refused);
    try {
      if (subjectId == null) {
        RestRefusalAudit.current().accessDenied(auditService, request, route, reason);
        return;
      }
      JCustosAuditService sink = auditService != null
          ? auditService
          : JCustosServiceResolver.securityAuditService();
      sink.publish(new AccessDenied(Instant.now(Clock.systemUTC()), subjectId, route, reason));
    } catch (RuntimeException auditFailure) {
      RestSessionRevocation.auditFailed(AccessDenied.class, auditFailure);
    }
  }

  /** The subject id of the request once the resolver has answered (SC082); per call. */
  private static final class ResolvedSubject {
    private String subjectId;

    void remember(Optional<JCustosSubject> subject) {
      subjectId = subject == null ? null : subject.map(JCustosSubject::subjectId).orElse(null);
    }
  }

  /** What {@link #decide} found (SC082). */
  private sealed interface Verdict {

    /** No restriction applies, deny-by-default refuses. */
    record DeniedByDefault(AuthorizationDecision decision, AccessContext context,
                           Optional<JCustosSubject> subject) implements Verdict {
    }

    /** The evaluator decided. */
    record Decided(Evaluated evaluated, AccessContext context,
                   Optional<JCustosSubject> subject) implements Verdict {
    }

    /** No restriction applies and deny-by-default does not refuse: the handler runs. */
    record Open() implements Verdict {
    }

    /** A check refused the request and wrote its response and audit event itself. */
    record Rendered() implements Verdict {
    }
  }

  /**
   * Resolves the mapper for this request: an explicit constructor
   * argument wins, otherwise whatever the bootstrap published, otherwise
   * the conservative default. Read per call rather than cached so a
   * filter constructed before {@code install()} still picks up the
   * configured mapper.
   */
  private RestDecisionMapping decisionMapper() {
    if (decisionMapper != null) {
      return decisionMapper;
    }
    // JS-SEC-086: the same seam the authentication and version filters render through.
    return RestDecisionContext.mapperOrDefault();
  }

  private void auditSessionExpired(SessionMetadata metadata,
                                   JCustosSubject subject,
                                   SessionPolicyDecision decision) {
    String reason = switch (decision) {
      case SessionPolicyDecision.Active ignored -> "Active";
      case SessionPolicyDecision.IdleTimeout ignored -> SessionExpired.REASON_IDLE_TIMEOUT;
      case SessionPolicyDecision.AbsoluteLifetimeExceeded ignored -> SessionExpired.REASON_ABSOLUTE_LIFETIME;
    };
    // SL206 (CWE-779): every request of an expired session is refused; bundled per subject and
    // reason. A failing sink never blocks the filter (RestRefusalAudit reports it).
    RestRefusalAudit.current().sessionExpired(auditService,
        metadata.subjectId() == null ? "" : metadata.subjectId(), reason);
  }

  private void audit(AuthorizationDecision decision,
                     AccessContext context,
                     Optional<JCustosSubject> subject,
                     RestRequest request) {
    String subjectId = subject.map(JCustosSubject::subjectId).orElse(null);
    // SL207: the scrubbed path of RestAccessContextFactory, bounded as every REST producer does
    String route = RestAuditRoutes.of(context.resourceName());
    if (subject.isEmpty() && decision instanceof AuthorizationDecision.Unauthenticated unauth) {
      // SL206 (CWE-779): a request without a subject needs no credentials - its refusal is
      // bundled per reason and client address instead of one event per request. Events of a
      // resolved subject stay one per request, so their attribution is not lost.
      RestRefusalAudit.current().accessDenied(auditService, request, route,
          AuthorizationAuditReasons.reasonOf(unauth));
      return;
    }
    JCustosAuditService sink = auditService != null
        ? auditService
        : JCustosServiceResolver.securityAuditService();
    Instant now = Instant.now(Clock.systemUTC());

    // SC096: AccessGranted or AccessDenied with the shared reason key, and for a step-up a
    // structured StepUpChallenged after it, so audit consumers can pivot on method/reason
    // without parsing the AccessDenied.reason string
    for (AuditEvent event : AuthorizationAuditReasons.eventsOf(decision, subjectId, route, now)) {
      try {
        sink.publish(event);
      } catch (RuntimeException auditFailure) {
        // never block authorisation because the audit sink failed - but say so
        RestSessionRevocation.auditFailed(event.getClass(), auditFailure);
      }
    }
  }

  /** A decision and the hints of its step-up challenge (empty unless a step-up was named). */
  private record Evaluated(AuthorizationDecision decision, SequencedMap<String, String> stepUpHints) {
  }

  @SuppressWarnings("unchecked")
  private static Evaluated evaluate(
      Class<?> evaluatorClass,
      AccessContext context,
      Annotation annotation) {
    Object evaluator = instantiate(evaluatorClass);
    if (!(evaluator instanceof AuthorizationEvaluator<?> authorizationEvaluator)) {
      throw new IllegalStateException(
          "REST security requires AuthorizationEvaluator: " + evaluatorClass.getName());
    }
    AuthorizationDecision decision =
        ((AuthorizationEvaluator<Annotation>) authorizationEvaluator).evaluate(context, annotation);
    return new Evaluated(decision, stepUpHints(evaluator, context, annotation, decision));
  }

  /**
   * B4 (00.86.00): the auth-params a {@link StepUpChallengeHints} evaluator names for its
   * step-up. A failing or misbehaving evaluator gives no hints; the decision stands.
   */
  @SuppressWarnings("unchecked")
  private static SequencedMap<String, String> stepUpHints(Object evaluator, AccessContext context,
                                                          Annotation annotation,
                                                          AuthorizationDecision decision) {
    if (!(decision instanceof AuthorizationDecision.StepUpRequired stepUp)
        || !(evaluator instanceof StepUpChallengeHints<?> hints)) {
      return new LinkedHashMap<>();
    }
    try {
      SequencedMap<String, String> named =
          ((StepUpChallengeHints<Annotation>) hints).stepUpHints(context, annotation, stepUp);
      return named == null ? new LinkedHashMap<>() : new LinkedHashMap<>(named);
    } catch (RuntimeException hintFailure) {
      HasLogger.staticLogger().warn("rest/step-up-hints-failed: the step-up challenge is sent "
          + "without hints ({})", hintFailure.getClass().getName());
      return new LinkedHashMap<>();
    }
  }

  /**
   * RF (exit-review): {@code @PublicRoute} is {@code @Target({TYPE, METHOD})}, so a
   * handler class marked {@code @PublicRoute} must opt the endpoint back in even when the
   * call site passes the individual handler {@link Method} (the common wiring shape).
   * {@link Method#isAnnotationPresent} does not consult the declaring class, so check both
   * — otherwise a class-level {@code @PublicRoute} is invisible and deny-by-default would
   * 403 an intentionally-public endpoint (health check, login).
   */
  private static boolean isPublicRoute(AnnotatedElement securedElement) {
    if (securedElement.isAnnotationPresent(PublicRoute.class)) {
      return true;
    }
    return securedElement instanceof Method method
        && method.getDeclaringClass().isAnnotationPresent(PublicRoute.class);
  }

  /**
   * JS-SEC-114: the opt-out for a method as it runs on {@code handlerClass}. It counts on
   * the method that runs, on the class that declares that method and on the handler
   * class - the same places as above, with the handler class added. It does not count on
   * a declaration the method overrides: an override does not inherit the opt-out. The
   * opt-out only matters when no restriction applies, so a restriction on the handler
   * class still covers a method inherited from a {@code @PublicRoute} base class.
   */
  private static boolean isPublicRoute(Method handlerMethod, Class<?> handlerClass) {
    return isPublicRoute(JCustosAnnotationScanner.effectiveMethod(handlerMethod, handlerClass))
        || handlerClass.isAnnotationPresent(PublicRoute.class);
  }

  private static Object instantiate(Class<?> evaluatorClass) {
    try {
      return evaluatorClass.getDeclaredConstructor().newInstance();
    } catch (ReflectiveOperationException e) {
      throw new IllegalStateException(
          "Could not instantiate authorization evaluator " + evaluatorClass.getName(), e);
    }
  }
}
