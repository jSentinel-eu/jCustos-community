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

import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;

import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * REST adapter for {@link JCustosVersionEnforcer}.
 * <p>
 * Wire this filter <strong>before</strong>
 * {@link RestAuthorizationFilter} in the application's request
 * pipeline. {@link #allow(RestRequest, RestResponse, String)} returns
 * {@code true} when the request passes the drift check — the
 * caller proceeds with authorization. It returns {@code false} when
 * the session has drifted; in that case the filter has already
 * written the 401 response with a {@code WWW-Authenticate:
 * SessionStale} header (RFC 7235) and the
 * {@code SessionStale} audit event has been published. Callers
 * must <em>not</em> invoke the handler in that case.
 *
 * <p>JS-SEC-086: status and body of that 401 are rendered by the mapper a
 * bootstrap published to {@link RestDecisionContext} (falling back to
 * {@link HttpStatusDecisionMapper}), so a configured error-body strategy
 * applies here as well. The mapper only renders: a drifted session is
 * refused whatever the mapper returns.
 *
 * <p>JS-SEC-117 (CWE-532, CWE-522): the {@code SessionStale} audit event never
 * carries {@link RestJCustosVersionContext#sessionId()} itself. In a REST
 * integration that value is usually the bearer token — a credential that stays
 * valid in the token store after the drift — and an audit event is read by
 * people and systems that must not hold it (audit view, SIEM, signed export).
 * The filter hands the enforcer {@link #sessionReference(String)} instead: the
 * {@link SessionRef} of the value, which {@code LoggingAuditSink} recognises
 * and writes unchanged as {@code sessionRef=}, so the log line and the event
 * show the same reference. Stable per session, useless as a credential.
 *
 * <p>JS-SEC-131 (CWE-613): when a {@code SessionStore} is registered with
 * {@link RestSessionRevocation}, the filter first refuses a request whose
 * session record was revoked, exactly as {@link RestAuthenticationFilter} and
 * {@link RestAuthorizationFilter} do: {@code 401} through the published
 * mapper, a {@code SessionInvalidated} event with the session reference, and
 * {@code false} so the handler does not run. A record with the status
 * {@code EXPIRED} does not end the session, a failing store is logged and the
 * request proceeds, and the check never writes the store. Until 00.84.00 a
 * request path that ran only this filter served a revoked session. When the
 * filter runs in front of one of the other two, a revoked session is refused
 * here and the store is read once more for a session that is not.
 *
 * <p>R5 (JS-SEC-066, CWE-778): {@code allow} decides inside the correlation
 * scope of the request ({@link RestAuditCorrelation#call}), so its
 * {@code SessionInvalidated} and {@code SessionStale} events carry the
 * request's correlation id; inside a scope the application opened, that
 * scope's id.
 *
 * <p>CSRF (CWE-352): a {@link RestOriginGuard} installed for the process runs
 * first; {@code allow} returns {@code false} for a request it refuses.
 *
 * <p>SB61 (CWE-488, CWE-226): {@code allow} restores the REST credential slot
 * to its state on entry when it returns ({@link RestCredentialSlotScope}, since
 * 00.84.30). On a revoked session the check asks the resolver for the subject;
 * a resolver that binds the validated token would otherwise leave it on the
 * worker thread after the {@code 401}, and since this filter runs first, the
 * next request on the thread would start with it.
 *
 * <p>RF02, SC083 (CWE-613, CWE-770, since 00.87.00): a session refused as stale has ended - it is
 * refused on every further request - and its assurance leaves the bounded store of the registered
 * {@link RestAuthenticationAssurance} ({@link RestAuthenticationAssurance#forgetSessionOf}), as
 * for a revoked or expired session. Until 00.86.00 the proofs of a drifted session stayed in the
 * store until its age bound.
 *
 * <p>SC079 (CWE-613, since 00.87.00): {@link RestAuthorizationFilter} and
 * {@link RestAuthenticationFilter} run the same drift check themselves whenever a
 * {@code JCustosVersionStore} is registered with {@code JCustosServiceResolver} and the resolver
 * supplies a version context, so a request chain without this filter no longer serves a drifted
 * session. The filter remains supported - it checks routes the other two do not see, a public
 * route or a handler called without them, and it refuses before the authorisation runs - but it
 * is no longer required. A request this filter passes is checked once more by the next filter;
 * a drift refused here never reaches it, so the {@code SessionStale} event is not doubled.
 *
 * <p>If the {@link RestSubjectResolver} does not surface a
 * {@link RestJCustosVersionContext} (the default), the drift check is
 * skipped and the filter returns {@code true} unless the session was
 * revoked — applications that don't yet track per-session versions opt in
 * by overriding
 * {@link RestSubjectResolver#resolveJCustosVersionContext(RestRequest) resolveJCustosVersionContext}.
 */
@ExperimentalJCustosApi
public final class RestJCustosVersionFilter {

  /** Header value advertised when the session has drifted (RFC 7235 style). */
  public static final String SESSION_STALE_CHALLENGE = "SessionStale";

  private final RestSubjectResolver resolver;
  private final JCustosVersionEnforcer enforcer;

  /**
   * @param resolver subject / version-context resolver; non-null
   * @param enforcer adapter-neutral enforcer; non-null
   */
  public RestJCustosVersionFilter(RestSubjectResolver resolver,
                                   JCustosVersionEnforcer enforcer) {
    this.resolver = requireNonNull(resolver, "resolver must not be null");
    this.enforcer = requireNonNull(enforcer, "enforcer must not be null");
  }

  /**
   * Runs the drift check.
   *
   * @param request  current request; non-null
   * @param response response to populate on drift; non-null
   * @param route    route / path used in the audit event; may be
   *                 {@code null} — the filter passes through to
   *                 {@link JCustosVersionEnforcer#enforce enforce}
   * @return {@code true} when the request passes (caller proceeds);
   *         {@code false} when the session has drifted or was revoked
   *         (caller must skip the handler — the response is already
   *         written)
   */
  public boolean allow(RestRequest request, RestResponse response, String route) {
    requireNonNull(request, "request must not be null");
    requireNonNull(response, "response must not be null");
    // SB61 (CWE-488): the revocation check may ask the resolver for the subject, and a resolver
    // that binds the token would leave it on the worker thread after the 401 - and this filter
    // usually runs first, so the next request would start with it.
    return RestCredentialSlotScope.call(() ->
        // R5 (JS-SEC-066, CWE-778): the SessionInvalidated and SessionStale events of this filter
        // carry the request's correlation id, like the events of the other two filters.
        RestAuditCorrelation.call(request, () -> allowInScope(request, response, route)));
  }

  private boolean allowInScope(RestRequest request, RestResponse response, String route) {
    // CSRF (CWE-352): an installed RestOriginGuard runs before anything else is looked at and
    // writes its 403 itself. A no-op unless a guard is installed.
    if (RestOriginGuard.refuseIfCrossOrigin(request, response, null, null)) {
      return false;
    }
    // JS-SEC-131 (CWE-613): a revoked session is refused before anything else is looked at,
    // as in the other two filters. A no-op unless a SessionStore is registered and the resolver
    // reports a session id; RestSessionRevocation wrote the 401 and the audit event.
    if (RestSessionRevocation.refuseIfRevoked(resolver, request, response, null, null, null)) {
      return false;
    }
    Optional<RestJCustosVersionContext> ctx =
        resolver.resolveJCustosVersionContext(request);
    if (ctx.isEmpty()) {
      return true;
    }
    // JS-SEC-117: the enforcer records the session reference, never the raw value. JS-SEC-086:
    // the 401 renders through the published mapper. SC083 (RF02, CWE-770): a drifted session
    // leaves the assurance store with it - the drift check the other two filters share.
    return !RestVersionDrift.refuseIfStale(ctx.get(), enforcer, request, response,
        RestDecisionContext.mapperOrDefault(), route);
  }

  /**
   * The non-secret reference this filter records in place of a session
   * identifier (JS-SEC-117): {@link SessionRef#of(String)}, the marker
   * {@value SessionRef#PREFIX} and the first 16 hex characters of the SHA-256.
   * Every sink of the library prints exactly this value. Applications use the
   * same function to find the audit events of a session or token they know.
   * A value that already is a reference is returned unchanged.
   *
   * @param sessionId the raw session identifier or token; may be {@code null}
   * @return the reference, or {@code null} when {@code sessionId} is {@code null}
   * @since 00.84.00
   */
  public static String sessionReference(String sessionId) {
    return SessionRef.ofNullable(sessionId);
  }

  /**
   * Convenience overload that derives {@code route} from
   * {@link RestRequest#path() request.path()}.
   *
   * @param request  current request; non-null
   * @param response response to populate on drift; non-null
   * @return same semantics as {@link #allow(RestRequest, RestResponse, String)}
   */
  public boolean allow(RestRequest request, RestResponse response) {
    return allow(request, response, request == null ? null : request.path());
  }
}
