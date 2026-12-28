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
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookup;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.logout.LogoutListener;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMappers;
import eu.jsentinel.jcustos.session.SessionId;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * The {@link AuthenticationAssuranceLookup} of a REST application (00.86.00, S10a; decision
 * S5a-D2): it finds the assurance of the session a REST request belongs to, so that
 * {@code PolicyContext.authenticationAssurance()} - and with it
 * {@code JCustosPolicies.requireFreshProof} - sees the proofs of a bearer session.
 *
 * <p><strong>Which session.</strong> The session is the one the application's
 * {@link RestSubjectResolver#resolveSessionId(RestRequest)} reports for the request. The
 * assurance is stored under {@link #sessionKey(SessionId)} of that id - its
 * {@link SessionRef}, so a store that administrators list never holds a bearer token
 * (JS-SEC-117), and a resolver that already reports {@code SessionRef.of(token)} keeps its key
 * unchanged. {@code jCustos-webauthn-rest} records the proofs of a sign-in and of a step-up
 * under the same key; an application that records proofs itself uses
 * {@link #sessionKey(SessionId)} as well.</p>
 *
 * <p><strong>Token rotation.</strong> The assurance is found only while the resolver reports
 * the same session id. A resolver whose session id is stable across a refresh (the id of the
 * application's session record) needs nothing more. A resolver that reports the access token
 * itself sees a new session id after every {@code TokenService.rotate}: the refresh endpoint
 * then calls {@link #rekey(AuthenticationAssuranceStore, SessionId, SessionId)} with the old
 * and the new id, otherwise the proofs are lost with the first rotation and the session holds
 * every requirement-bearing role withheld until the next sign-in (fail closed).</p>
 *
 * <p><strong>Tenant and subject (CWE-384, CWE-863).</strong> A REST subject carries no tenant,
 * and the core can establish the tenant only for a subject bound in the {@code SubjectStore},
 * which a REST request normally is not. This lookup therefore checks it itself: an assurance
 * counts only when it belongs to the configured tenant <em>and</em> to the subject of the
 * request. Anything else - no request in scope, no subject, no session id, an assurance of
 * another tenant or subject, a failing store or resolver - reads as no assurance (fail
 * closed).</p>
 *
 * <p><strong>Request scope.</strong> An {@link AuthenticationAssuranceLookup} is handed the
 * {@link AccessContext} only. {@link RestAuthorizationFilter} runs every access decision inside
 * {@link #withRequest(RestRequest, Supplier)}, so the lookup reaches the request being decided;
 * code of its own that evaluates policies for a request wraps the evaluation the same way.</p>
 *
 * <p><strong>Federated logins (bridge concept B.1, item 2).</strong> A REST application that
 * signs its users in at an OpenID provider records the {@code FEDERATED} proof of the login with
 * {@link #recordFederatedLogin(SessionId, SubjectId, FederatedLoginFacts, Instant)} once it has
 * issued the session - next to the {@code FederatedLoginFacts} its
 * {@link RestSubjectResolver#resolveFederatedLoginFacts(RestRequest)} reports. The proof carries
 * the level the process-wide mapper assigns ({@link UpstreamAssuranceMappers#current()}; unknown
 * values give {@code SINGLE_FACTOR}, decision BR-2) - the mapper {@code @OidcAuthenticated}
 * rates the same facts with.</p>
 *
 * <p><strong>When the session ends (RF02).</strong> Every sign-in with a proof adds an assurance
 * to the bounded store, and REST has no session-destroy event to remove it. The assurance is
 * therefore removed
 * <ul>
 *   <li>by the application's logout: {@link #endSessionOf(RestRequest)} for the session of the
 *       logout request, {@link #endSession(SessionId)} for a session id it knows, and
 *       {@link #logoutListener()} on a {@code LogoutService} for a logout of all sessions of a
 *       subject;</li>
 *   <li>by {@link RestAuthenticationFilter}, {@link RestAuthorizationFilter} and
 *       {@link RestJCustosVersionFilter} when they refuse a request because its session was
 *       revoked, its lifetime ran out or its security version drifted (the drift since 00.87.00,
 *       SC083) - through the lookup registered with {@link #install()}
 *       ({@link #forgetSessionOf(RestRequest)});</li>
 *   <li>by the store's age bound, for a session that simply stopped being used: a full store
 *       drops the assurances older than its maximum session lifetime before it refuses a new
 *       sign-in.</li>
 * </ul>
 * Until the exit review of 00.86.00 none of these existed on REST: once the store had seen its
 * bound of sign-ins, every further second-factor and federated sign-in failed.</p>
 *
 * <pre>{@code
 *   RestAuthenticationAssurance assurance =
 *       new RestAuthenticationAssurance(assuranceStore, subjectResolver, TenantId.DEFAULT);
 *   assurance.install();
 *   logoutService.addListener(assurance.logoutListener());
 *   // in the application's own logout endpoint, before the token is withdrawn:
 *   assurance.endSessionOf(request);
 * }</pre>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class RestAuthenticationAssurance implements AuthenticationAssuranceLookup,
    HasLogger {

  /** The request whose access decision is being made on this thread. */
  private static final ThreadLocal<RestRequest> CURRENT = new ThreadLocal<>();

  private final AuthenticationAssuranceStore store;
  private final RestSubjectResolver subjectResolver;
  private final TenantId tenant;

  /**
   * @param store           the store of the session assurances; non-null
   * @param subjectResolver reports the session id of a request; non-null
   * @param tenant          the tenant of the application's subjects; non-null
   */
  public RestAuthenticationAssurance(AuthenticationAssuranceStore store,
                                     RestSubjectResolver subjectResolver,
                                     TenantId tenant) {
    this.store = Objects.requireNonNull(store, "store must not be null");
    this.subjectResolver = Objects.requireNonNull(subjectResolver,
        "subjectResolver must not be null");
    this.tenant = Objects.requireNonNull(tenant, "tenant must not be null");
  }

  /**
   * The key under which the assurance of a REST session is stored: the {@link SessionRef} of
   * the session id the resolver reports. Idempotent.
   *
   * @param resolved the session id of {@link RestSubjectResolver#resolveSessionId}; non-null
   * @return the key
   */
  public static SessionId sessionKey(SessionId resolved) {
    Objects.requireNonNull(resolved, "resolved must not be null");
    return SessionId.of(SessionRef.of(resolved.value()));
  }

  /**
   * Moves the assurance of a REST session to the session id the resolver reports after the
   * application rotated it - for a refresh endpoint whose session id changes with the access
   * token. Both ids are the resolver's; the keys are their {@link #sessionKey(SessionId)}.
   * Equal ids leave the assurance in place. The move is the store's atomic
   * {@link AuthenticationAssuranceStore#rekey}: it never merges into an existing assurance.
   *
   * @param store the store of the session assurances; non-null
   * @param from  the session id before the rotation; non-null
   * @param to    the session id after the rotation; non-null
   * @return the assurance under the new key; {@link AssuranceStoreRefusal.NotFound} when the
   *         old session held none (the new one then holds no proof either, fail closed);
   *         {@link AssuranceStoreRefusal.TargetOccupied} when the new id already holds one -
   *         nothing is moved then. A failing store throws, as the store does.
   */
  public static Result<AuthenticationAssurance, AssuranceStoreRefusal> rekey(
      AuthenticationAssuranceStore store, SessionId from, SessionId to) {
    Objects.requireNonNull(store, "store must not be null");
    Objects.requireNonNull(from, "from must not be null");
    Objects.requireNonNull(to, "to must not be null");
    return store.rekey(sessionKey(from), sessionKey(to));
  }

  /**
   * Records the {@code FEDERATED} proof of a federated login for a REST session, built by
   * {@link UpstreamAssuranceMappers#federatedProof(FederatedLoginFacts)}: rated by the
   * process-wide mapper and dated with the provider's {@code auth_time} - without one, with
   * {@link UpstreamAssuranceMappers#UNKNOWN_AUTH_TIME}, so the proof is never fresh. Call it after
   * the application issued the session and with the validated login's facts; the session id is
   * the one {@link RestSubjectResolver#resolveSessionId(RestRequest)} will report for the
   * session.
   *
   * @param resolvedSessionId the session id the resolver reports; non-null
   * @param subject           the subject the session belongs to; non-null
   * @param facts             the facts of the validated ID token; non-null
   * @param now               the time of the record; non-null
   * @return the assurance after the change, or the store's refusal (for instance a session that
   *         already holds another subject's proofs, or a federated proof of another issuer). A
   *         failing store throws, as the store does.
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public Result<AuthenticationAssurance, AssuranceStoreRefusal> recordFederatedLogin(
      SessionId resolvedSessionId, SubjectId subject, FederatedLoginFacts facts, Instant now) {
    Objects.requireNonNull(resolvedSessionId, "resolvedSessionId must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(facts, "facts must not be null");
    Objects.requireNonNull(now, "now must not be null");
    AuthenticationProof proof = UpstreamAssuranceMappers.federatedProof(facts);
    return store.recordProof(sessionKey(resolvedSessionId), tenant, subject, proof, now);
  }

  /**
   * Removes the assurance of a REST session that ended - at logout, or when the application
   * revokes the session itself (RF02). The id is the one the resolver reports; the key is its
   * {@link #sessionKey(SessionId)}. A failing store is logged and answers {@code false}; the
   * logout goes on.
   *
   * @param resolvedSessionId the session id the resolver reports; non-null
   * @return {@code true} when an assurance was removed
   * @since 00.86.00
   */
  public boolean endSession(SessionId resolvedSessionId) {
    Objects.requireNonNull(resolvedSessionId, "resolvedSessionId must not be null");
    try {
      return store.remove(sessionKey(resolvedSessionId));
    } catch (RuntimeException storeFailure) {
      logger().warn("The assurance of an ended session could not be removed ({}); the store's "
          + "age bound removes it later", storeFailure.getClass().getName());
      return false;
    }
  }

  /**
   * Removes the assurance of the session {@code request} belongs to - for the application's
   * logout endpoint (RF02). Call it before the token is withdrawn, while the resolver still
   * reports the session.
   *
   * @param request the logout request; non-null
   * @return {@code true} when an assurance was removed; {@code false} when the resolver reports
   *         no session, nothing was stored, or the store failed (logged)
   * @since 00.86.00
   */
  public boolean endSessionOf(RestRequest request) {
    Objects.requireNonNull(request, "request must not be null");
    Optional<SessionId> key = sessionKeyOf(request);
    if (key.isEmpty()) {
      return false;
    }
    try {
      return store.remove(key.get());
    } catch (RuntimeException storeFailure) {
      logger().warn("The assurance of an ended session could not be removed ({}); the store's "
          + "age bound removes it later", storeFailure.getClass().getName());
      return false;
    }
  }

  /**
   * Removes the assurance of every session of {@code subject} in the configured tenant - when
   * all its sessions are revoked (RF02).
   *
   * @param subject the subject; non-null
   * @return the number of assurances removed; {@code 0} when the store failed (logged)
   * @since 00.86.00
   */
  public int endAllSessionsOf(SubjectId subject) {
    Objects.requireNonNull(subject, "subject must not be null");
    try {
      return store.removeAllFor(tenant, subject);
    } catch (RuntimeException storeFailure) {
      logger().warn("The assurances of a subject whose sessions ended could not be removed ({}); "
          + "the store's age bound removes them later", storeFailure.getClass().getName());
      return 0;
    }
  }

  /**
   * A {@link LogoutListener} that removes the assurances of the sessions a {@code LogoutService}
   * logs out (RF02): the session of every session id it is told
   * ({@link #endSession(SessionId)}), and for {@link LogoutScope#AllSessionsOfSubject} every
   * assurance of the subject ({@link #endAllSessionsOf(SubjectId)}). The session ids are those
   * of the service's {@code SubjectSessionRegistry}; they must be the ids the resolver reports.
   * A {@link LogoutScope#CurrentSession} logout of the core service names no session - the
   * logout endpoint calls {@link #endSessionOf(RestRequest)} for it. Never throws.
   *
   * @return the listener
   * @since 00.86.00
   */
  public LogoutListener logoutListener() {
    return (subjectId, sessionId, scope) -> {
      if (sessionId != null && !sessionId.isBlank()) {
        endSession(SessionId.of(sessionId));
      }
      if (scope == LogoutScope.AllSessionsOfSubject && subjectId != null) {
        endAllSessionsOf(subjectId);
      }
    };
  }

  /**
   * Removes the assurance of the session of {@code request} through the lookup registered with
   * {@link #install()}, when it is a {@code RestAuthenticationAssurance} - for code that ends a
   * REST session without holding the lookup: the REST filters when they refuse a revoked,
   * expired or drifted session (the drift since 00.87.00, SC083), a logout handler (RF02). Without a registered lookup nothing happens.
   * Never throws.
   *
   * @param request the request whose session ended; non-null
   * @return {@code true} when an assurance was removed
   * @since 00.86.00
   */
  public static boolean forgetSessionOf(RestRequest request) {
    Objects.requireNonNull(request, "request must not be null");
    try {
      return AuthenticationAssuranceLookups.registered().stream()
          .filter(RestAuthenticationAssurance.class::isInstance)
          .map(RestAuthenticationAssurance.class::cast)
          .findFirst()
          .map(lookup -> lookup.endSessionOf(request))
          .orElse(false);
    } catch (RuntimeException failure) {
      HasLogger.staticLogger().warn("The assurance of an ended session could not be removed "
          + "({})", failure.getClass().getName());
      return false;
    }
  }

  /**
   * Runs {@code work} with {@code request} as the request of this thread's access decisions,
   * and restores the previous one afterwards, whatever the work throws.
   *
   * @param request the request; non-null
   * @param work    the evaluation; non-null
   * @param <T>     the result type
   * @return what {@code work} returned
   */
  public static <T> T withRequest(RestRequest request, Supplier<T> work) {
    Objects.requireNonNull(request, "request must not be null");
    Objects.requireNonNull(work, "work must not be null");
    RestRequest previous = CURRENT.get();
    CURRENT.set(request);
    try {
      return work.get();
    } finally {
      if (previous == null) {
        CURRENT.remove();
      } else {
        CURRENT.set(previous);
      }
    }
  }

  /**
   * The request of the access decision running on this thread.
   *
   * @return the request, or empty outside {@link #withRequest(RestRequest, Supplier)}
   */
  public static Optional<RestRequest> currentRequest() {
    return Optional.ofNullable(CURRENT.get());
  }

  /**
   * The assurance of the session of the request in scope, as the registered lookup finds it:
   * the source the REST bootstrap hands to {@code .securityKeys(...)} when the application names
   * none (SC014, since 00.87.00). The caller checks the subject - a
   * {@code WithholdingAuthorizationService} counts an assurance only for the subject it belongs
   * to.
   *
   * @return the stored assurance of the session, when it belongs to the tenant of the
   *         registered lookup; empty outside {@link #withRequest(RestRequest, Supplier)}, without
   *         a registered lookup, without a session id, or when the store fails (fail closed)
   * @since 00.87.00
   */
  public static Optional<AuthenticationAssurance> ofCurrentRequest() {
    RestRequest request = CURRENT.get();
    if (request == null) {
      return Optional.empty();
    }
    return RestRoleWithholding.registeredLookup().flatMap(lookup -> lookup.storedFor(request));
  }

  /** The stored assurance of the request's session, when it belongs to this lookup's tenant. */
  private Optional<AuthenticationAssurance> storedFor(RestRequest request) {
    Optional<SessionId> key = sessionKeyOf(request);
    if (key.isEmpty()) {
      return Optional.empty();
    }
    try {
      Optional<AuthenticationAssurance> stored = store.find(key.get());
      return stored == null
          ? Optional.empty()
          : stored.filter(assurance -> tenant.equals(assurance.tenant()));
    } catch (RuntimeException storeFailure) {
      logger().warn("The assurance store failed ({}); the request counts as holding no proof",
          storeFailure.getClass().getName());
      return Optional.empty();
    }
  }

  /**
   * Registers this lookup process-wide with
   * {@link AuthenticationAssuranceLookups#addReplacing}: it takes the place of a
   * {@code RestAuthenticationAssurance} installed before - one REST lookup per JVM, as until
   * now - while the lookups of other adapters stay registered, so a Vaadin UI in the same JVM
   * keeps finding the assurance of its sessions (RF03).
   */
  public void install() {
    AuthenticationAssuranceLookups.addReplacing(RestAuthenticationAssurance.class::isInstance,
        this);
  }

  /** Removes this lookup again, when it is registered; other lookups stay. */
  public void uninstall() {
    AuthenticationAssuranceLookups.remove(this);
  }

  /** @return the tenant the assurances must belong to */
  public TenantId tenant() {
    return tenant;
  }

  /**
   * The key of the session of {@code request}.
   *
   * @param request the request; non-null
   * @return {@link #sessionKey(SessionId)} of the resolved session id, or empty when the
   *         resolver reports none or fails
   */
  public Optional<SessionId> sessionKeyOf(RestRequest request) {
    Objects.requireNonNull(request, "request must not be null");
    try {
      Optional<SessionId> resolved = RestCredentialSlotScope.call(
          () -> subjectResolver.resolveSessionId(request));
      return resolved == null ? Optional.empty() : resolved.map(RestAuthenticationAssurance::sessionKey);
    } catch (RuntimeException resolverFailure) {
      logger().warn("The session id of the request could not be resolved ({}); the request "
          + "counts as holding no proof", resolverFailure.getClass().getName());
      return Optional.empty();
    }
  }

  /**
   * The assurance of the session of {@code request}, when it belongs to the configured tenant
   * and to {@code subject}.
   *
   * @param request the request; non-null
   * @param subject the subject of the request; non-null
   * @return the assurance, or empty (fail closed)
   */
  public Optional<AuthenticationAssurance> find(RestRequest request, JCustosSubject subject) {
    Objects.requireNonNull(request, "request must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Optional<SessionId> key = sessionKeyOf(request);
    if (key.isEmpty()) {
      return Optional.empty();
    }
    Optional<AuthenticationAssurance> stored;
    try {
      stored = store.find(key.get());
    } catch (RuntimeException storeFailure) {
      logger().warn("The assurance store failed ({}); the request counts as holding no proof",
          storeFailure.getClass().getName());
      return Optional.empty();
    }
    if (stored == null || stored.isEmpty()) {
      return Optional.empty();
    }
    if (!stored.get().belongsTo(tenant, SubjectId.of(subject.subjectId()))) {
      // S5a-D2, CWE-384/CWE-863: proofs of another tenant or subject never count
      logger().warn("The assurance of the session belongs to another tenant or subject; the "
          + "request counts as holding no proof");
      return Optional.empty();
    }
    return stored;
  }

  @Override
  public Optional<AuthenticationAssurance> find(AccessContext context) {
    Objects.requireNonNull(context, "context must not be null");
    RestRequest request = CURRENT.get();
    if (request == null || context.subject().isEmpty()) {
      return Optional.empty();
    }
    return find(request, context.subject().get());
  }

  @Override
  public String toString() {
    return "RestAuthenticationAssurance[tenant=" + tenant.value() + "]";
  }
}
