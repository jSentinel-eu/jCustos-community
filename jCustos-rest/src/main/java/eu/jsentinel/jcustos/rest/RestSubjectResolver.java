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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionMetadata;

import java.util.Optional;

/**
 * Resolves the current security subject from a REST request.
 * <p>
 * The interface is functional so a lambda can answer {@link #resolveSubject(RestRequest)}.
 * The session checks of the REST filters need the other three methods, which a lambda
 * cannot override: {@link #resolveSessionMetadata(RestRequest)} for the session lifetime,
 * {@link #resolveJCustosVersionContext(RestRequest)} for the security-version drift and
 * {@link #resolveSessionId(RestRequest)} for revocation. {@code RestSecurity.bootstrap()}
 * reports each one that is missing while the matching session configuration is in effect
 * ({@code rest/session-lifetime-inert}, {@code rest/security-version-inert},
 * {@code rest/session-revocation-inert}).
 * <p>
 * <strong>Roles (since 00.87.00, SC014).</strong> The resolver may read the roles and
 * permissions of the subject from any source - the registered {@code AuthorizationService}, a
 * token claim, a directory. With {@code .securityKeys(...)} {@link RestAuthorizationFilter}
 * restricts the subject before it decides: a role withheld in the request's session, and its
 * permissions, are taken out. {@link #resolveSubject(RestRequest)} runs inside
 * {@link RestAuthenticationAssurance#withRequest(RestRequest, java.util.function.Supplier)}, so
 * a resolver that reads its roles through the registered service sees the proofs of the
 * session as well.
 */
@FunctionalInterface
public interface RestSubjectResolver {

  /**
   * Resolves the current subject.
   *
   * @param request request
   * @return subject, or empty if no subject is authenticated
   */
  Optional<JCustosSubject> resolveSubject(RestRequest request);

  /**
   * Resolves session metadata for the current request.
   * <p>
   * The default returns {@link Optional#empty()} so existing
   * implementations keep working. Implementations that want the
   * REST filters to enforce idle / absolute lifetime via
   * {@code SessionPolicy.evaluate(SessionMetadata)} should override
   * this and return a populated record built from their token
   * store's metadata (creation timestamp, last-activity timestamp).
   * <p>
   * SB60 (CWE-613): keeping the default is not neutral when the application configures a
   * session lifetime. Without metadata the filters cannot check the idle timeout at all;
   * since 00.84.30 they fall back to the record found through
   * {@link #resolveSessionId(RestRequest)} for the absolute lifetime (see
   * {@link RestSessionRevocation}), and nothing is checked without one either.
   * {@code RestSecurity.bootstrap()} reports a resolver that keeps this default while a
   * {@code SessionPolicy} is in effect as {@code rest/session-lifetime-inert}: WARNING in
   * DEVELOPMENT and COMMUNITY_DEFAULTS, ERROR in PRODUCTION and STRICT. A lambda cannot
   * override this method; write a class.
   *
   * @param request request
   * @return metadata for the current request, or empty when the
   *         resolver doesn't track session lifetime
   */
  default Optional<SessionMetadata> resolveSessionMetadata(RestRequest request) {
    return Optional.empty();
  }

  /**
   * Resolves the session's security-version snapshot for
   * {@link RestJCustosVersionFilter}.
   * <p>
   * The default returns {@link Optional#empty()} so existing
   * implementations keep working — the filter becomes a no-op for
   * them. Override this when your token / session store records
   * the {@link eu.jsentinel.jcustos.session.JCustosVersion}
   * captured at login time and you want drifted sessions refused
   * with {@code 401 + WWW-Authenticate: SessionStale}.
   * <p>
   * SB60 (CWE-613): {@code RestSecurity.bootstrap()} reports a resolver that keeps this
   * default while {@code .sessions(s -> s.securityVersion(...))} is configured as
   * {@code rest/security-version-inert}: WARNING in DEVELOPMENT and COMMUNITY_DEFAULTS,
   * ERROR in PRODUCTION and STRICT. The drift check also needs {@link RestJCustosVersionFilter} in the request
   * chain; the bootstrap does not install it.
   *
   * @param request request
   * @return security-version context, or empty when the resolver
   *         doesn't track per-session versions
   */
  default Optional<RestJCustosVersionContext> resolveJCustosVersionContext(RestRequest request) {
    return Optional.empty();
  }

  /**
   * Resolves the key under which the session of this request is recorded in the
   * {@link eu.jsentinel.jcustos.session.SessionStore} (JS-SEC-131, CWE-613).
   * <p>
   * The default returns {@link Optional#empty()} so existing implementations keep
   * working - the revocation check of {@link RestSessionRevocation} then passes every
   * request. Override this when the application saves a
   * {@link eu.jsentinel.jcustos.session.SessionRecord} per login and a revoked record is
   * to end the session: return the {@link SessionId} the record was saved under.
   * <p>
   * JS-SEC-117 (CWE-522): the id is a key, and it ends up in a store that administrators
   * list. Record a session under a non-secret identifier - a session row id, a token id
   * ({@code jti}), or {@code SessionRef.of(token)} - <strong>never under the bearer token
   * itself</strong>.
   * <p>
   * The method is only called while a store is registered with
   * {@link RestSessionRevocation#useSessionStore}.
   *
   * @param request request
   * @return the session id of the request, or empty when the request has no recorded
   *         session
   * @since 00.84.00
   */
  default Optional<SessionId> resolveSessionId(RestRequest request) {
    return Optional.empty();
  }

  /**
   * Resolves the facts of the federated (OIDC) login behind the subject of this request
   * (SB82, CWE-863).
   * <p>
   * {@link RestAuthorizationFilter} asks only when {@link #resolveSubject(RestRequest)} found
   * a subject, and puts the answer into the {@code AccessContext} under the {@code oidc.*} keys
   * of {@link FederatedLoginFacts}. {@code @OidcAuthenticated} grants access only when these
   * facts are present, and compares its {@code acrValues} with their {@code acr}. Record the
   * facts when the {@code OAuth2CallbackHandler.TokenSink} accepts a login - typically
   * {@code FederatedLoginFacts.from(validatedIdToken)} next to the session or token you issue -
   * and return them for every request of that session. Never derive them from the request
   * itself (a header, a query parameter): they must come from your session or token store.
   * <p>
   * The default returns {@link Optional#empty()}: subjects of a resolver that does not
   * override it are treated as not federated, so {@code @OidcAuthenticated} refuses them.
   *
   * @param request request
   * @return the facts of the federated login of this request's session, or empty when the
   *         session was not established by an OIDC login
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  default Optional<FederatedLoginFacts> resolveFederatedLoginFacts(RestRequest request) {
    return Optional.empty();
  }
}
