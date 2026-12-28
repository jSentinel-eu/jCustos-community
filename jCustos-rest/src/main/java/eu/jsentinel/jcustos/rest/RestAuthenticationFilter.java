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

import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.SessionExpired;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.SessionPolicyDecision;

import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Authenticated-only REST filter for endpoints that require any subject but
 * no specific permission.
 * <p>
 * Refuses the request with {@code 401} when no subject is resolved or when
 * the resolved session has exceeded its idle / absolute lifetime per the
 * configured {@link SessionPolicy}; delegates to the handler otherwise.
 * <p>
 * JS-SEC-086 (CWE-778): both refusals render through the mapper a bootstrap
 * published to {@link RestDecisionContext} (falling back to
 * {@link HttpStatusDecisionMapper}), so the configured error-body strategy
 * and the {@code WWW-Authenticate} challenge apply here as they do in
 * {@link RestAuthorizationFilter}. Both leave an audit event: a missing
 * subject an {@link AccessDenied} with reason
 * {@code Unauthenticated:no-subject}, an expired session a
 * {@link SessionExpired}. The handler never runs on a refusal, whatever the
 * mapper returns.
 * <p>
 * SL206 (CWE-779, since 00.87.00): both events are bundled by
 * {@link RestRefusalAudit} - the anonymous {@code AccessDenied} per reason and
 * client address, the {@code SessionExpired} per subject and reason - so a client
 * that repeats the request no longer adds one event per request; the events
 * carry the number of refusals they stand for in {@code refusalCount()}.
 * SL207 (CWE-117): the route of the {@code AccessDenied} is the request path
 * scrubbed and bounded like the route of {@link RestAuthorizationFilter}.
 * <p>
 * JS-SEC-131 (CWE-613): when a {@code SessionStore} is registered with
 * {@link RestSessionRevocation}, a request whose session record was revoked is
 * refused in the same way, with a {@code SessionInvalidated} event.
 * <p>
 * RF02 (CWE-770): a refused revoked or expired session also leaves the assurance
 * store of the registered {@link RestAuthenticationAssurance}
 * ({@link RestAuthenticationAssurance#forgetSessionOf(RestRequest)}).
 * <p>
 * SC079 (CWE-613, since 00.87.00, decision SC079-D1): when a {@code JCustosVersionStore} is
 * registered with {@code JCustosServiceResolver} and the resolver supplies a
 * {@link RestJCustosVersionContext}, a session whose security version drifted is refused after
 * the lifetime check with {@code 401} and {@code WWW-Authenticate: SessionStale}, audited as
 * {@code SessionStale}, and its assurance is removed (SC083) - as by
 * {@link RestJCustosVersionFilter}, which is no longer required in front of this filter. Until
 * 00.86.00 this filter did not check the version.
 * <p>
 * SB60 (CWE-613): the lifetime is checked against
 * {@link RestSubjectResolver#resolveSessionMetadata(RestRequest)}. A resolver that reports
 * none used to switch the check off; since 00.84.30 the record the revocation check found
 * stands in for it, so the absolute lifetime of the registered policy still applies (see
 * {@link RestSessionRevocation}).
 * <p>
 * An audit sink that fails does not change the decision; since 00.84.00 the
 * failure is logged as {@code rest/audit-failed}, at most once per
 * {@link RestSessionRevocation#FAILURE_LOG_INTERVAL}.
 * <p>
 * R5 (JS-SEC-066, CWE-778): the filter and the handler run inside the
 * correlation scope of the request ({@link RestAuditCorrelation}), so every
 * audit event of the request carries its correlation id.
 * <p>
 * CSRF (CWE-352): a {@link RestOriginGuard} installed for the process runs
 * first; a request it refuses gets its {@code 403} and is not looked at further.
 * <p>
 * SB61 (CWE-488, CWE-226): since 00.84.30 the REST credential slot
 * ({@code ThreadLocalTokenCredentialStore}) is restored to its state on entry
 * when the filter returns, as in {@link RestAuthorizationFilter}: a token the
 * subject resolver bound does not stay on the worker thread after a refusal.
 */
public final class RestAuthenticationFilter {

  /** SB28 (CWE-613): policy classes already reported for inheriting {@code evaluate}. */
  private static final Set<Class<?>> INHERITED_EVALUATE_WARNED = ConcurrentHashMap.newKeySet();

  private final RestSubjectResolver subjectResolver;

  public RestAuthenticationFilter(RestSubjectResolver subjectResolver) {
    this.subjectResolver = subjectResolver;
  }

  public void requireAuthenticated(RestRequest request, RestResponse response, RestHandler handler) {
    // SB61 (CWE-488): a credential the resolver binds must not outlive a refused request
    RestCredentialSlotScope.run(() ->
        // R5 (JS-SEC-066): one correlation scope per request, closed when the handler returns
        RestAuditCorrelation.run(request, () -> authenticate(request, response, handler)));
  }

  private void authenticate(RestRequest request, RestResponse response, RestHandler handler) {
    // CSRF (CWE-352): an installed RestOriginGuard runs before anything else is looked at and
    // writes its 403 itself. A no-op unless a guard is installed.
    if (RestOriginGuard.refuseIfCrossOrigin(request, response, null, null)) {
      return;
    }
    Optional<JCustosSubject> subject = subjectResolver.resolveSubject(request);
    if (subject.isEmpty()) {
      // JS-SEC-086 (CWE-778): render through the published mapper (status, challenge, body
      // strategy) and leave an AccessDenied in the audit trail - the anonymous request used to
      // be answered with a bare "Unauthorized" and no audit event at all.
      auditDenied(request, "Unauthenticated:no-subject");
      RestDecisionContext.mapperOrDefault()
          .apply(AuthorizationDecision.unauthenticated("no-subject"), response);
      return;
    }
    // JS-SEC-131 (CWE-613): a session whose record was revoked is refused before anything
    // else is looked at. A no-op unless a SessionStore is registered and the resolver
    // reports a session id; RestSessionRevocation wrote the 401 and the audit event.
    RestSessionRevocation.Check revocation = RestSessionRevocation.check(
        subjectResolver, request, response, subject.get(), null, null);
    if (revocation.refused()) {
      return;
    }
    // SB60 (CWE-613): a resolver without metadata no longer skips the lifetime check when the
    // revocation check found the session's record - its createdAt bounds the absolute lifetime.
    Optional<SessionMetadata> metadata = RestSessionLifetime.metadata(
        subjectResolver, request, revocation);
    if (metadata.isPresent()) {
      SessionPolicyDecision decision = RestSessionLifetime.evaluate(
          metadata.get(), INHERITED_EVALUATE_WARNED, "RestAuthenticationFilter");
      if (!(decision instanceof SessionPolicyDecision.Active)) {
        auditExpired(metadata.get(), subject.orElse(null), decision);
        // RF02 (CWE-770): the ended session's proofs leave the bounded assurance store with it
        RestAuthenticationAssurance.forgetSessionOf(request);
        RestDecisionContext.mapperOrDefault()
            .apply(AuthorizationDecision.unauthenticated("session-expired"), response);
        return;
      }
    }
    // SC079 (CWE-613, decision SC079-D1): with a registered JCustosVersionStore and a version
    // context from the resolver, a drifted session is refused here as well - a request chain
    // without RestJCustosVersionFilter no longer serves it. RestVersionDrift wrote the 401, the
    // SessionStale event and removed the session's assurance (SC083).
    if (RestVersionDrift.refuseIfStale(subjectResolver, request, response,
        RestDecisionContext.mapperOrDefault(), null)) {
      return;
    }
    handler.handle(request, response);
  }

  private static void auditDenied(RestRequest request, String reason) {
    // SL207 (CWE-117): the scrubbed, bounded route every REST producer records; SL206
    // (CWE-779): an anonymous refusal is bundled per reason and client address, never one event
    // per request. A failing sink never blocks the filter (RestRefusalAudit reports it).
    RestRefusalAudit.current().accessDenied(null, request, RestAuditRoutes.of(request), reason);
  }

  private static void auditExpired(SessionMetadata metadata,
                                   JCustosSubject subject,
                                   SessionPolicyDecision decision) {
    String reason = switch (decision) {
      case SessionPolicyDecision.Active ignored -> "Active";
      case SessionPolicyDecision.IdleTimeout ignored -> SessionExpired.REASON_IDLE_TIMEOUT;
      case SessionPolicyDecision.AbsoluteLifetimeExceeded ignored -> SessionExpired.REASON_ABSOLUTE_LIFETIME;
    };
    // SL206 (CWE-779): every request of an expired session is refused; bundled per subject and
    // reason. A failing sink never blocks the filter (RestRefusalAudit reports it).
    RestRefusalAudit.current().sessionExpired(null,
        metadata.subjectId() == null ? "" : metadata.subjectId(), reason);
  }
}
