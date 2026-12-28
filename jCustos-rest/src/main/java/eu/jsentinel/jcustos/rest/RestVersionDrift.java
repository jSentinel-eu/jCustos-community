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

import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer.EnforcementOutcome;
import eu.jsentinel.jcustos.session.JCustosVersionStore;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The security-version drift check shared by the three REST filters (SC079, SC083, since
 * 00.87.00).
 *
 * <p>SC079 (CWE-613): until 00.86.00 the drift check ran only in {@link RestJCustosVersionFilter},
 * which the application had to put into its request chain itself; the bootstrap registered the
 * {@link JCustosVersionStore} all the same and listed it as wired. A chain that called only
 * {@link RestAuthorizationFilter} or {@link RestAuthenticationFilter} served a session after a
 * role was withdrawn until its token expired. Both filters now run the check themselves through
 * {@link #refuseIfStale(RestSubjectResolver, RestRequest, RestResponse, RestDecisionMapping,
 * JCustosAuditService)} whenever a store is registered and the resolver supplies a version
 * context (decision SC079-D1).
 *
 * <p>SC083 (CWE-613, CWE-770): a drifted session is refused on every further request, so it has
 * ended; its assurance leaves the bounded store of the registered
 * {@link RestAuthenticationAssurance} with it, as for a revoked or expired session (RF02).
 */
final class RestVersionDrift {

  /** The reason of the {@code Unauthenticated} decision a drifted session is refused with. */
  static final String REASON_SESSION_STALE = "session-stale";

  /**
   * The enforcer last built for a registered store and audit sink. An enforcer carries the rate
   * limits of its warnings; one per request would reset them on every call.
   */
  private static final AtomicReference<CachedEnforcer> REGISTERED = new AtomicReference<>();

  private RestVersionDrift() {
    throw new AssertionError("no instances");
  }

  /**
   * The check of {@link RestAuthorizationFilter} and {@link RestAuthenticationFilter}: the
   * registered {@link JCustosVersionStore} against the snapshot the resolver reports. A no-op
   * when the resolver supplies no version context (the default of
   * {@link RestSubjectResolver#resolveJCustosVersionContext}) or no store is registered. The
   * resolver is asked first, so an application that does not track versions never looks the
   * store up.
   *
   * @param resolver the subject resolver; non-null
   * @param request  the request; non-null
   * @param response the response a refusal is written to; non-null
   * @param mapper   renders the {@code 401}; non-null
   * @param audit    the audit sink of the filter, or {@code null} for the registered one
   * @return {@code true} when the session drifted - the response is written, the
   *         {@code SessionStale} event published, the handler must not run
   */
  static boolean refuseIfStale(RestSubjectResolver resolver, RestRequest request,
                               RestResponse response, RestDecisionMapping mapper,
                               JCustosAuditService audit) {
    Optional<RestJCustosVersionContext> context = resolver.resolveJCustosVersionContext(request);
    if (context == null || context.isEmpty()) {
      return false;
    }
    Optional<JCustosVersionStore> store = JCustosServiceResolver.findJCustosVersionStore();
    if (store.isEmpty()) {
      return false;
    }
    JCustosAuditService sink = audit != null ? audit : JCustosServiceResolver.securityAuditService();
    return refuseIfStale(context.get(), enforcerFor(store.get(), sink), request, response, mapper,
        RestAuditRoutes.of(request));
  }

  /**
   * The check of {@link RestJCustosVersionFilter} and of the two filters: enforces the snapshot
   * of {@code context} and renders a drift.
   *
   * @param context  the version context the resolver reported; non-null
   * @param enforcer the enforcer; non-null
   * @param request  the request; non-null
   * @param response the response a refusal is written to; non-null
   * @param mapper   renders the {@code 401}; non-null
   * @param route    the route of the audit event; may be {@code null}
   * @return {@code true} when the session drifted and the request is refused
   */
  static boolean refuseIfStale(RestJCustosVersionContext context, JCustosVersionEnforcer enforcer,
                               RestRequest request, RestResponse response,
                               RestDecisionMapping mapper, String route) {
    // JS-SEC-117 (CWE-532, CWE-522): hash at the producer. The raw value - typically the bearer
    // token - must not reach any audit sink.
    EnforcementOutcome outcome = enforcer.enforce(
        context.subjectId(),
        context.tenant(),
        context.snapshot(),
        RestJCustosVersionFilter.sessionReference(context.sessionId()),
        route);
    if (!(outcome instanceof EnforcementOutcome.SessionStale)) {
      return false;
    }
    // SC083, RF02 (CWE-770): the drifted session's proofs leave the bounded assurance store with
    // it. Never throws; a no-op without a registered lookup.
    RestAuthenticationAssurance.forgetSessionOf(request);
    // JS-SEC-086: status and body come from the mapper (body strategy included); the more
    // specific challenge replaces the mapper's generic Bearer challenge.
    mapper.apply(AuthorizationDecision.unauthenticated(REASON_SESSION_STALE), response);
    response.header(RestHeaders.WWW_AUTHENTICATE, RestJCustosVersionFilter.SESSION_STALE_CHALLENGE);
    return true;
  }

  private static JCustosVersionEnforcer enforcerFor(JCustosVersionStore store,
                                                    JCustosAuditService audit) {
    CachedEnforcer cached = REGISTERED.get();
    if (cached != null && cached.store() == store && cached.audit() == audit) {
      return cached.enforcer();
    }
    CachedEnforcer built = new CachedEnforcer(store, audit, new JCustosVersionEnforcer(store, audit));
    REGISTERED.set(built);
    return built.enforcer();
  }

  /** An enforcer and the store and sink it was built for, compared by identity. */
  private record CachedEnforcer(JCustosVersionStore store, JCustosAuditService audit,
                                JCustosVersionEnforcer enforcer) {
  }
}
