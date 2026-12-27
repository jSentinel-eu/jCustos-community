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
package eu.jsentinel.jcustos.oauth2.vaadin;

/*-
 * #%L
 * jCustos OAuth2 — Vaadin callback adapter
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.FederatedStepUpSubjectMismatch;
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.LoginSessionRotation;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinFederatedLogin;
import eu.jsentinel.jcustos.net.vaadin.VaadinClientAddress;
import eu.jsentinel.jcustos.oauth2.FederatedLoginAudit;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.CallbackResult;
import eu.jsentinel.jcustos.oauth2.api.OAuth2Error;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.oidc.api.FederatedSubject;
import eu.jsentinel.jcustos.oidc.api.IdTokenExpectations;
import eu.jsentinel.jcustos.oidc.api.IdTokenValidationError;
import eu.jsentinel.jcustos.oidc.api.IdTokenValidator;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMappers;
import eu.jsentinel.jcustos.oidc.api.ValidatedIdToken;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEnterObserver;
import com.vaadin.flow.router.InvalidLocationException;
import com.vaadin.flow.router.Location;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.WrappedSession;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Reusable base for the Vaadin OAuth2 redirect-callback route (Konzept §6.5,
 * V00.77). The consumer maps it to a {@code @Route} (e.g. {@code "oauth2/callback"})
 * and supplies the {@link AuthorizationCodeFlow}, a token sink and the post-login
 * navigation target. On entry it reads {@code code} + {@code state} (or
 * {@code error}) from the query string, drives the flow (single-use state + PKCE
 * exchange) and forwards to {@link #successTarget()} or {@link #errorTarget()} —
 * tokens are never rendered into the page.
 *
 * <p><strong>Session fixation (JS-SEC-146, CWE-384).</strong> After a successful
 * {@link #onTokens(CallbackResult)} the view runs
 * {@link LoginSessionRotation#afterLogin(LoginSessionRotation.RotationHook)}, the same
 * sequence {@code LoginView} runs: the HTTP session id is rotated, every other UI of the
 * session is closed and removed and the push connections are disconnected (SB65), the
 * {@code SessionPolicy} observes the login, the rotation is audited,
 * {@link #onSessionRotated(String, String)} is called and the security-version snapshot is
 * recorded. Until 00.84.00 the callback bound
 * the tokens into the session the browser had arrived with and kept its id, so an attacker
 * who had planted that id in the victim's browser was logged in as the victim. The rotation
 * is not optional and the view <em>fails closed</em>: when the id cannot be rotated or a UI
 * that existed before the login cannot be removed, the login is undone - subject, snapshot and token credential cleared, {@code SessionInvalidated}
 * audited with the reason {@value #REASON_ROTATION_FAILED}, the session closed and the HTTP
 * session invalidated - and the view forwards to {@link #errorTarget()}. A security-version
 * snapshot that cannot be captured while a {@code JCustosVersionStore} is registered ends the
 * login the same way (SL212, since 00.87.00), with the audit reason
 * {@code SnapshotCaptureFailed} and the refusal {@code oauth2/version-snapshot-failed}.
 *
 * <p><strong>A throwing {@code onTokens} (SL214, CWE-384, since 00.87.00).</strong>
 * {@link #onTokens(CallbackResult)} may throw to abandon a login. A {@link RuntimeException} from
 * it ends the session like a failed rotation, even when a subject was bound before the throw:
 * subject, snapshot and token credential cleared, {@code SessionInvalidated} audited with the
 * reason {@value #REASON_ON_TOKENS_FAILED}, the session closed and the HTTP session invalidated,
 * the refusal {@code oauth2/on-tokens-failed} audited, and the view forwards to
 * {@link #errorTarget()}. Only the class of the exception is logged, never its message. This also
 * covers {@code validateIdToken(...).getOrThrow()}. Up to 00.86.00 the exception left
 * {@code beforeEnter}, Vaadin showed its error view in the same session, and a subject bound
 * before the throw stayed on the pre-login session id.
 *
 * <p><strong>Repeated parameters (JS-SEC-098, CWE-1041).</strong> The view reads the callback
 * with {@link AuthorizationCodeFlow.CallbackParams#fromMultiValued(Map)}, the factory the REST
 * adapter uses as well: a callback that repeats {@code state}, {@code code}, {@code error},
 * {@code error_description}, {@code error_uri} or {@code iss} (RFC 6749 §3.1), or carries no
 * {@code state}, forwards to {@link #errorTarget()} without driving the flow. Up to 00.83.00 the
 * view refused a repeated {@code iss} only and took the first of several {@code state} or
 * {@code code} values.
 *
 * <p><strong>Facts of the federated login (SB82, CWE-863, since 00.85.00).</strong> An
 * {@link #onTokens(CallbackResult)} that validates the ID token passes the validated token to
 * {@link #recordFederatedLogin(ValidatedIdToken)}. Once the session id has rotated, the view
 * stores the {@link FederatedLoginFacts} - issuer, {@code acr}, {@code amr}, {@code auth_time} -
 * with the session ({@link VaadinFederatedLogin}), bound to the subject {@code onTokens} bound.
 * Without them {@code @OidcAuthenticated} refuses the session like one of a form login, and
 * its {@code acrValues} can never be met. A failed rotation stores nothing.
 *
 * <p><strong>Expectations from the request (bridge concept B.1, G17, since 00.86.00).</strong>
 * {@link #validateIdToken(CallbackResult, IdTokenValidator, String, String)} validates the ID token
 * of the callback against {@link IdTokenExpectations#forRequest(String, String, CallbackResult)}:
 * the nonce and the {@code acr_values}/{@code max_age} the request sent (typed
 * {@code StartRequestParams.withAcrValues}/{@code withMaxAge}) are taken from the state of the
 * request, so an ID token without a requested {@code acr}, with another {@code acr} or with a too
 * old {@code auth_time} is refused. A refused token is a failed login and the view <em>fails
 * closed</em>, as it does for a failed rotation: whatever {@link #onTokens(CallbackResult)} bound
 * before or after the validation - a subject, a token credential - is undone, no facts are
 * recorded, {@code SessionInvalidated} is audited with the reason {@value #REASON_ID_TOKEN_REFUSED},
 * the session is closed and the HTTP session invalidated, and the view forwards to
 * {@link #errorTarget()}, never to {@link #successTarget()}. The base cannot tell whether
 * {@code onTokens} bound its subject before it called {@code validateIdToken} or ignored the
 * refusal, so it never leaves the session the browser arrived with standing. Up to 00.85.00 this
 * class recommended {@code IdTokenExpectations.of(issuer, audience, result.nonce())}, which checks
 * neither.
 *
 * <p><strong>Federated proof in the assurance (bridge concept B.1, item 2, since 00.86.00).</strong>
 * Once the facts are recorded, the view also records a {@code FEDERATED}
 * {@link AuthenticationProof} in the session's assurance ({@link VaadinAuthenticationAssurance},
 * when a store is configured), built by {@link UpstreamAssuranceMappers#federatedProof(FederatedLoginFacts)}:
 * dated with the provider's {@code auth_time} - without one, with
 * {@link UpstreamAssuranceMappers#UNKNOWN_AUTH_TIME}, so it is never fresh - and rated by the
 * registered {@link UpstreamAssuranceMappers#current()}, under which unknown {@code acr}/{@code amr}
 * values and a missing mapper give {@code SINGLE_FACTOR} (decision BR-2). Step-up policies
 * ({@code JCustosPolicies.requireFreshProof}) then see the federated login next to local proofs
 * such as a security key or a TOTP code. {@code @OidcAuthenticated(minimumLevel = ...)} rates the
 * same facts with the same process-wide mapper; there is deliberately no per-view mapper, so both
 * rate a login alike (a provider of its own is registered through
 * {@code UpstreamAssuranceMapper.byIssuer(...)}). A proof that cannot be recorded is logged with
 * its code and never undoes the login: without it the session simply holds no federated proof
 * (fail closed for every policy that asks for one).
 *
 * <p><strong>Step-up at the identity provider (bridge concept B.1, item 4, since 00.86.00).</strong>
 * A callback whose {@code state} belongs to a step-up started with {@link FederatedStepUp} is
 * handled as a step-up: after {@link #onTokens(CallbackResult)} the {@code iss}/{@code sub} of the
 * validated ID token ({@link #recordFederatedLogin(ValidatedIdToken)} keeps them) are compared with
 * those of the session's federated login. Only when both are equal does the callback go on as a
 * login - rotation, facts and {@code FEDERATED} proof replaced - and forward to the route the
 * step-up started from instead of {@link #successTarget()}. Any other subject ends the session:
 * {@code FederatedStepUpSubjectMismatch} is audited, then the session is ended with
 * {@value #REASON_STEP_UP_SUBJECT_MISMATCH}, and the view forwards to {@link #errorTarget()}. A
 * step-up callback that hands the view no facts or no {@code sub} cannot be compared and ends the
 * session with {@value #REASON_STEP_UP_UNVERIFIED}. The callback of a step-up that no longer waits
 * in the session - older than {@link FederatedStepUp#PENDING_TTL}, dropped beyond
 * {@link FederatedStepUp#MAX_PENDING}, or begun in another session - is recognised by the step-up
 * nonce the flow returns with its {@code state}; it is refused before
 * {@link #onTokens(CallbackResult)} runs, leaves the session as it was and forwards to
 * {@link #errorTarget()}, never to {@link #successTarget()}. Callbacks of ordinary logins are
 * unchanged.
 *
 * <p><strong>Audit and retry guard of the step-up (RF16, since 00.86.00).</strong> A step-up that
 * came back for the same subject is audited as {@code StepUpSatisfied} once the session id has
 * rotated and the facts of the login are recorded: proof {@link ProofMethod#FEDERATED}, the
 * reference of the rotated session, and the route and method of the challenge the step-up was
 * begun with ({@link FederatedStepUp.Challenge}), so that the record pairs with the
 * {@code StepUpChallenged} audited when the browser left. The audit is failure-isolated: a sink
 * that fails is logged and never undoes the step-up. An error answer of the provider to a step-up
 * ({@code access_denied} after the user cancelled, {@code login_required},
 * {@code unmet_authentication_requirements}) is remembered with the session
 * ({@link FederatedStepUp#RETRY_INTERVAL}), so that a guarded {@link #errorTarget()} leads to the
 * step-up route instead of straight back to the identity provider.
 *
 * <p><strong>Audit of the federated login (SL183, CWE-778, since 00.87.00).</strong> A callback
 * that forwards to {@link #errorTarget()} is audited through {@link #federatedLoginAudit()} -
 * {@link FederatedLoginAudit#shared()} by default - as {@code LoginFailed} with the client address ({@link VaadinClientAddress#current()}) and a
 * fixed reason code: {@code oauth2/callback-refused} for refused parameters,
 * {@code oauth2/step-up-expired} for the callback of a step-up that no longer waits,
 * {@code oauth2/id-token-...} for a refused ID token, {@code oauth2/rotation-failed} for a failed
 * rotation, {@code oauth2/on-tokens-failed} for a throwing {@code onTokens} (SL214), and {@code oauth2/state-invalid}, {@code oauth2/issuer-mismatch},
 * {@code oauth2/authorization-denied} or {@code oauth2/token-endpoint} for the errors of the flow.
 * Refusals are throttled per reason and client address (one {@code LoginFailed} a second, the
 * rest counted in one {@code RateLimitExceeded}). A completed login that is no step-up is audited
 * as {@code LoginSucceeded} once the session id has rotated, with the subject
 * {@link #onTokens(CallbackResult)} bound ({@link CurrentSubject}) and the reference of the rotated
 * session, next to the {@code SessionInvalidated} of the rotation; without a bound subject it is
 * logged as {@code oauth2/login-unaudited}, at most once a minute. The step-up keeps its own
 * records. Up to 00.86.00 an ordinary federated login and every refused callback left no event.
 * The audit never changes where the view forwards to.
 */
public abstract class AbstractOAuth2CallbackView extends Div
    implements BeforeEnterObserver, HasLogger {

  /**
   * Audit reason when the login is undone because the session id could not be rotated; the
   * same value as {@link LoginSessionRotation#REASON_ROTATION_FAILED}, which {@code LoginView}
   * uses.
   *
   * @since 00.84.00
   */
  public static final String REASON_ROTATION_FAILED = LoginSessionRotation.REASON_ROTATION_FAILED;

  /**
   * Audit reason when the session is ended because
   * {@link #validateIdToken(CallbackResult, IdTokenValidator, String, String)} refused the ID token
   * of the callback (bridge concept B.1, G17).
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final String REASON_ID_TOKEN_REFUSED = "IdTokenRefused";

  /**
   * Audit reason when the session is ended because a step-up at the identity provider came back
   * for another {@code iss}/{@code sub} than the session's federated login (bridge concept B.1,
   * item 4); {@code FederatedStepUpSubjectMismatch} is audited before.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final String REASON_STEP_UP_SUBJECT_MISMATCH = "FederatedStepUpSubjectMismatch";

  /**
   * Audit reason when the session is ended because the callback of a step-up at the identity
   * provider handed the view no validated ID token to compare the subject with: an
   * {@link #onTokens(CallbackResult)} that called neither
   * {@link #validateIdToken(CallbackResult, IdTokenValidator, String, String)} nor
   * {@link #recordFederatedLogin(ValidatedIdToken)}, or a token without {@code sub}.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final String REASON_STEP_UP_UNVERIFIED = "FederatedStepUpUnverified";

  /**
   * Audit reason when the session is ended because {@link #onTokens(CallbackResult)} threw a
   * {@link RuntimeException} (SL214): whatever it bound before - a subject, a token credential -
   * is undone, and the view forwards to {@link #errorTarget()}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String REASON_ON_TOKENS_FAILED = "OnTokensFailed";

  /** SL220: one {@code oauth2/state-unbound} line a minute for views without the binding. */
  private static final RateLimitedWarning UNBOUND_STATE_WARNING =
      new RateLimitedWarning(Duration.ofMinutes(1));

  /** SL183: one {@code oauth2/login-unaudited} line a minute for all callback views. */
  private static final RateLimitedWarning LOGIN_UNAUDITED_WARNING =
      new RateLimitedWarning(Duration.ofMinutes(1));

  /**
   * SB82: the facts {@link #recordFederatedLogin(ValidatedIdToken)} handed over in this callback.
   * Lives only for one {@code beforeEnter}; transient, so a serialised UI never carries it.
   */
  private transient FederatedLoginFacts pendingFacts;

  /**
   * B4: the {@code iss}/{@code sub} of the token {@link #recordFederatedLogin(ValidatedIdToken)}
   * handed over in this callback; transient like {@link #pendingFacts}.
   */
  private transient FederatedSubject pendingUpstream;

  /** @return the configured authorization-code flow (state store + token client). */
  protected abstract AuthorizationCodeFlow flow();

  /**
   * Binds the callback outcome (e.g. into the session / subject store). JS-SEC-059: the argument is
   * a {@link CallbackResult} — {@code result.tokens()} plus the stored {@code nonce()} and
   * {@code resumeTarget()} — so an overriding view that validates the {@code id_token} can enforce
   * the nonce - and, since 00.86.00, the requested {@code acr_values}/{@code max_age} - with
   * {@link #validateIdToken(CallbackResult, IdTokenValidator, String, String)}, which builds the
   * expectations with {@code IdTokenExpectations.forRequest(issuer, audience, result)}. Bind no
   * subject when that validation fails; should one be bound regardless, the view ends the session
   * once {@code onTokens} returns ({@value #REASON_ID_TOKEN_REFUSED}).
   *
   * <p>The method may throw a {@link RuntimeException} to abandon the login (SL214, since
   * 00.87.00): the view then ends the session with {@value #REASON_ON_TOKENS_FAILED}, even when a
   * subject was bound before the throw, and forwards to {@link #errorTarget()}.
   */
  protected abstract void onTokens(CallbackResult result);

  /**
   * Hands the validated ID token of this login to the view, which records its
   * {@link FederatedLoginFacts} with the session once the session id has rotated (SB82). Call it
   * from {@link #onTokens(CallbackResult)}, with a token returned by an {@code IdTokenValidator}
   * for the nonce of {@code result.nonce()}, and bind the subject in the same method. A later
   * call within the same callback replaces the facts of an earlier one. Since 00.86.00 the
   * {@code iss}/{@code sub} of the token are kept with the facts
   * ({@link VaadinFederatedLogin#record(FederatedLoginFacts, FederatedSubject)}), so that a later
   * step-up at the identity provider ({@link FederatedStepUp}) can compare its subject.
   *
   * @param token the validated ID token; non-null
   * @return the facts that will be recorded, or a failure when the token carries no
   *     {@code iss} claim - then nothing is recorded
   * @since 00.85.00
   */
  protected final Result<FederatedLoginFacts, String> recordFederatedLogin(ValidatedIdToken token) {
    Result<FederatedLoginFacts, String> facts = FederatedLoginFacts.from(token);
    pendingFacts = facts.toOptional().orElse(null);
    pendingUpstream = pendingFacts == null
        ? null
        : FederatedSubject.from(token).toOptional().orElse(null);
    return facts;
  }

  /**
   * Set by a failed {@link #validateIdToken} within one {@code beforeEnter}; transient like
   * {@link #pendingFacts}.
   */
  private transient boolean idTokenRefused;

  /** SL183: the code of the refusal behind {@link #idTokenRefused}, for the audit. */
  private transient String idTokenRefusalCode;

  /**
   * Validates the ID token of this callback against the expectations of the request that was
   * sent - {@link IdTokenExpectations#forRequest(String, String, CallbackResult)}: the nonce and
   * the requested {@code acr_values}/{@code max_age} of the state (bridge concept B.1, G17). Call
   * it from {@link #onTokens(CallbackResult)}.
   *
   * <p>On success the facts of the validated token are handed to
   * {@link #recordFederatedLogin(ValidatedIdToken)}; bind the subject in the same
   * {@code onTokens}. On failure the login fails closed once {@code onTokens} returns: the
   * session the browser arrived with is ended - subject, snapshot and token credential cleared,
   * {@code SessionInvalidated} audited with {@value #REASON_ID_TOKEN_REFUSED}, session closed and
   * HTTP session invalidated - no facts are recorded and the view forwards to
   * {@link #errorTarget()}, never to {@link #successTarget()}. This holds even when
   * {@code onTokens} bound a subject before the call or ignores the returned failure, and when
   * {@code onTokens} throws on the failure - for instance through {@code getOrThrow()} - the
   * session is ended as well, with {@value #REASON_ON_TOKENS_FAILED} (SL214); bind the subject only
   * after a success all the same. The failure is logged with its code, never with the token.
   *
   * @param result    the callback outcome handed to {@code onTokens}
   * @param validator the ID-token validator of the identity provider
   * @param issuer    the issuer the ID token must carry
   * @param audience  the client id the ID token must be addressed to
   * @return the validated ID token, or the code of the refusal:
   *     {@link IdTokenValidationError#ID_TOKEN_MISSING} when the token response carried no ID
   *     token, otherwise the {@link IdTokenValidationError#code()}, e.g.
   *     {@code oidc/acr-unsatisfied} or {@code oidc/auth-time-stale}
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  protected final Result<ValidatedIdToken, String> validateIdToken(CallbackResult result,
                                                                    IdTokenValidator validator,
                                                                    String issuer,
                                                                    String audience) {
    Objects.requireNonNull(result, "result");
    Objects.requireNonNull(validator, "validator");
    IdTokenExpectations expectations = IdTokenExpectations.forRequest(issuer, audience, result);
    if (result.tokens().idToken().isEmpty()) {
      return refuse(IdTokenValidationError.ID_TOKEN_MISSING);
    }
    Result<ValidatedIdToken, IdTokenValidationError> validated =
        validator.validate(result.tokens().idToken().get(), expectations);
    if (validated.isFailure()) {
      return refuse(validated.fold(ok -> "", IdTokenValidationError::code));
    }
    ValidatedIdToken token = validated.getOrThrow();
    recordFederatedLogin(token);
    return Result.success(token);
  }

  private Result<ValidatedIdToken, String> refuse(String code) {
    idTokenRefused = true;
    idTokenRefusalCode = code;
    pendingFacts = null;
    pendingUpstream = null;
    logger().warn("OAuth2 login refused: the ID token does not meet the expectations of the "
        + "request ({})", code);
    return Result.failure(code);
  }

  /**
   * The clock that dates the record of the {@code FEDERATED} proof in the session's assurance
   * (its {@code updatedAt}); the proof itself carries the provider's {@code auth_time}.
   *
   * @return the clock; the default is the UTC system clock
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  protected Clock assuranceClock() {
    return Clock.systemUTC();
  }

  /** @return the route to forward to after a successful login. */
  protected abstract String successTarget();

  /** @return the route to forward to on any callback failure (default: the app root). */
  protected String errorTarget() {
    return "";
  }

  /**
   * Called once per successful login after the HTTP session id has rotated, with the id the
   * session had before and the id it carries now (JS-SEC-146, CWE-384). Override it to create
   * or re-key anything that is keyed by the session id - a {@code SessionStore} record, a
   * {@code SubjectSessionRegistry} entry - so revocation by id reaches the live session.
   * Records written inside {@link #onTokens(CallbackResult)} carry the pre-rotation id and
   * must be moved here. The ids are session cookies: store {@code SessionRef.of(id)}, never
   * the id itself (JS-SEC-117). Exceptions are logged and never block the login. The default
   * does nothing.
   *
   * @param previousSessionId the id before the rotation
   * @param currentSessionId  the surviving id
   * @since 00.84.00
   */
  protected void onSessionRotated(String previousSessionId, String currentSessionId) {
    // default: nothing to re-key
  }

  @Override
  public void beforeEnter(BeforeEnterEvent event) {
    Map<String, List<String>> query = event.getLocation().getQueryParameters().getParameters();
    // JS-SEC-098 (RFC 6749 §3.1): a repeated state, code or iss - or no state - is refused
    // before the flow runs. JS-SEC-150 (CWE-346, RFC 9207): the issuer of the response goes to
    // the flow, which compares it with the expected issuer before it consumes the state or
    // exchanges the code; a response naming several issuers is not the response of one
    // authorisation server.
    Result<AuthorizationCodeFlow.CallbackParams, OAuth2Error> callback =
        AuthorizationCodeFlow.CallbackParams.fromMultiValued(query);
    if (callback.isFailure()) {
      auditRefused(FederatedLoginAudit.REASON_CALLBACK_REFUSED);
      event.forwardTo(errorTarget());
      return;
    }

    pendingFacts = null;
    pendingUpstream = null;
    idTokenRefused = false;
    idTokenRefusalCode = null;
    AuthorizationCodeFlow.CallbackParams params = callback.getOrThrow();
    // SL220 (CWE-352, CWE-565): the state must belong to this browser, not only to the session
    // its cookie names - before the step-up is taken and before the flow consumes the state
    if (!stateBoundToBrowser(params.state())) {
      logger().warn("{}: the callback carries no matching binding cookie {}; refused, the state "
          + "is left unconsumed", VaadinCallbackBinding.LOG_STATE_UNBOUND,
          VaadinCallbackBinding.COOKIE_NAME);
      auditRefused(FederatedLoginAudit.REASON_BINDING_MISMATCH);
      event.forwardTo(errorTarget());
      return;
    }
    // B4: a step-up started with FederatedStepUp is recognised by its state; it is taken before
    // the flow runs, so it is gone whatever the callback turns out to be
    Optional<FederatedStepUp.Entry> stepUp =
        FederatedStepUp.take(VaadinSession.getCurrent(), params.state());
    Result<CallbackResult, OAuth2Error> result = flow().handleCallback(params);
    if (result.isSuccess()) {
      // SL220: the state is consumed; its binding cookie has served
      clearBindingCookie();
      CallbackResult tokens = result.toOptional().orElseThrow();
      if (stepUp.isEmpty() && FederatedStepUp.isStepUpNonce(tokens.nonce())) {
        // B4: the callback of a step-up that is no longer remembered (expired after PENDING_TTL,
        // dropped beyond MAX_PENDING, or begun in another session) while the flow still accepted
        // its state. Its subject cannot be compared, so it must not become an ordinary login:
        // refused before onTokens, nothing reaches the session.
        logger().warn("step-up/federated-expired: the callback belongs to a step-up that no "
            + "longer waits in this session; refused, the session is left as it was");
        auditRefused(FederatedLoginAudit.REASON_STEP_UP_EXPIRED);
        event.forwardTo(errorTarget());
        return;
      }
      try {
        onTokens(tokens);
      } catch (RuntimeException onTokensFailure) {
        // SL214 (CWE-384, CWE-460): a throwing onTokens may have bound a subject already; left
        // alone it would stay on the pre-login session id, outside rotation, audit and policy
        abortAfterOnTokensFailure(onTokensFailure, event);
        return;
      }
      if (idTokenRefused) {
        // G17: a refused ID token is a failed login. Fail closed like a failed rotation: the base
        // cannot know whether onTokens bound a subject before validating or ignored the refusal,
        // and a subject left on the pre-login session id would be an acr bypass plus session
        // fixation (JS-SEC-146, CWE-384). No rotation, no facts, no success target.
        idTokenRefused = false;
        pendingFacts = null;
        pendingUpstream = null;
        VaadinSessionRevocation.endCurrentSession(REASON_ID_TOKEN_REFUSED);
        auditRefused(FederatedLoginAudit.idTokenReason(idTokenRefusalCode));
        idTokenRefusalCode = null;
        event.forwardTo(errorTarget());
        return;
      }
      // SC020 (CWE-367): the security version as it stands when onTokens bound the subject is
      // the session's snapshot; a change until the rotation is drift the next request finds
      JCustosVersion boundVersion =
          LoginSessionRotation.securityVersionOfBoundSubject().orElse(null);
      if (stepUp.isPresent() && !sameSubject(stepUp.get())) {
        // B4 (bridge concept B.1, item 4): a step-up never changes the subject of a session
        event.forwardTo(errorTarget());
        return;
      }
      // JS-SEC-146 (CWE-384): a federated login rotates the session id like every other
      // login - unconditionally, and before the user reaches the application.
      LoginSessionRotation.Outcome rotation =
          LoginSessionRotation.afterLogin(this::onSessionRotated, boundVersion);
      if (rotation.snapshotCaptureFailed()) {
        // SL212 (CWE-636, CWE-613): afterLogin has ended the session - tokens of a session whose
        // security version cannot be compared would keep revoked rights
        logger().warn("OAuth2 login aborted: the security-version snapshot could not be captured "
            + "after the callback.");
        pendingFacts = null;
        pendingUpstream = null;
        auditRefused(FederatedLoginAudit.REASON_SNAPSHOT_CAPTURE_FAILED);
        event.forwardTo(errorTarget());
        return;
      }
      if (!rotation.rotated()) {
        // Fail closed: tokens bound to a session id an attacker may know are worse than a
        // failed login.
        logger().warn("OAuth2 login aborted: the session id could not be rotated after the "
            + "callback, so the login would have stayed on its pre-login session id.");
        pendingFacts = null;
        pendingUpstream = null;
        VaadinSessionRevocation.endCurrentSession(REASON_ROTATION_FAILED);
        auditRefused(FederatedLoginAudit.REASON_ROTATION_FAILED);
        event.forwardTo(errorTarget());
        return;
      }
      boolean factsRecorded = recordPendingFacts();
      if (stepUp.isPresent()) {
        if (factsRecorded) {
          // RF16: the counterpart of the StepUpChallenged audited when the browser left
          auditStepUpSatisfied(stepUp.get());
        }
        returnAfterStepUp(stepUp.get(), event);
        return;
      }
      auditLoginSucceeded();
      event.forwardTo(successTarget());
    } else {
      if (stepUp.isPresent()) {
        // RF16: the provider answered the step-up with an error (the user cancelled, or it cannot
        // deliver). Remember it, so that a guarded error target does not send the browser straight
        // back to the provider: for RETRY_INTERVAL the AuthorizationListener reroutes instead.
        logger().info("step-up/federated-failed: the identity provider answered the step-up with "
            + "an error; no new step-up at the provider is begun for {} seconds",
            FederatedStepUp.RETRY_INTERVAL.toSeconds());
        FederatedStepUp.failed(VaadinSession.getCurrent());
      }
      auditRefused(FederatedLoginAudit.reasonFor(result.fold(ok -> (OAuth2Error) null, e -> e)));
      event.forwardTo(errorTarget());
    }
  }

  /**
   * SL214: ends the login after {@link #onTokens(CallbackResult)} threw. Only the class of the
   * exception is logged - its message may carry claims or tokens (RF33). The session is ended
   * like after a failed rotation; should that fail as well, the HTTP session is invalidated as a
   * last resort. The view forwards to {@link #errorTarget()} in every case.
   */
  private void abortAfterOnTokensFailure(RuntimeException onTokensFailure, BeforeEnterEvent event) {
    logger().warn("OAuth2 login aborted: onTokens failed with {}; the session is ended",
        onTokensFailure.getClass().getName());
    idTokenRefused = false;
    idTokenRefusalCode = null;
    pendingFacts = null;
    pendingUpstream = null;
    try {
      VaadinSessionRevocation.endCurrentSession(REASON_ON_TOKENS_FAILED);
    } catch (RuntimeException endFailure) {
      logger().warn("OAuth2 login aborted: the session could not be ended after onTokens failed "
          + "({}); the HTTP session is invalidated", endFailure.getClass().getName());
      invalidateCurrentHttpSession();
    }
    auditRefused(FederatedLoginAudit.REASON_ON_TOKENS_FAILED);
    event.forwardTo(errorTarget());
  }

  /** SL214: the last resort when the session cannot be ended the regular way. */
  private void invalidateCurrentHttpSession() {
    try {
      VaadinSession session = VaadinSession.getCurrent();
      WrappedSession wrapped = session == null ? null : session.getSession();
      if (wrapped != null) {
        wrapped.invalidate();
      }
    } catch (RuntimeException invalidateFailure) {
      logger().warn("OAuth2 login aborted: the HTTP session could not be invalidated ({})",
          invalidateFailure.getClass().getName());
    }
  }

  /**
   * Whether the callback must carry the {@code __Host-JCustosOAuth2State} cookie of
   * {@link VaadinCallbackBinding} that matches its {@code state} (SL220, CWE-352, CWE-565). With
   * the default {@code true} a callback without the cookie, with two of them or with the cookie of
   * another {@code state} is refused before the flow runs: WARN
   * {@value VaadinCallbackBinding#LOG_STATE_UNBOUND}, audit reason
   * {@link FederatedLoginAudit#REASON_BINDING_MISMATCH}, forward to {@link #errorTarget()}, and the
   * state stays unconsumed for the browser that started the login.
   *
   * <p>Override with {@code false} only for a deliberately different binding of the state to the
   * browser - a {@code __Host-}-prefixed session cookie, say. The first callback without the
   * binding then logs {@value VaadinCallbackBinding#LOG_STATE_UNBOUND} once per minute for all
   * views, as {@code OAuth2CallbackHandler.withoutUserAgentBinding} does for REST.
   *
   * @return {@code true} by default
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  protected boolean userAgentBindingRequired() {
    return true;
  }

  /** SL220: whether the state is bound to the browser, or the binding is switched off. */
  private boolean stateBoundToBrowser(String state) {
    if (!userAgentBindingRequired()) {
      UNBOUND_STATE_WARNING.occurred(count -> logger().warn("{}: userAgentBindingRequired() is "
          + "false; the callback state is bound to the session cookie only and is open to login "
          + "CSRF from a sibling subdomain ({} so far)", VaadinCallbackBinding.LOG_STATE_UNBOUND,
          count));
      return true;
    }
    try {
      return VaadinCallbackBinding.matches(state);
    } catch (RuntimeException bindingFailure) {
      logger().warn("{}: the binding cookie could not be checked ({})",
          VaadinCallbackBinding.LOG_STATE_UNBOUND, bindingFailure.getClass().getName());
      return false;
    }
  }

  private void clearBindingCookie() {
    try {
      VaadinCallbackBinding.clear();
    } catch (RuntimeException clearFailure) {
      // the cookie expires with the state anyway
      logger().debug("the binding cookie could not be deleted ({})",
          clearFailure.getClass().getName());
    }
  }

  /**
   * The audit of this view's refused callbacks and completed logins (SL183). Override to keep the
   * counts of this route apart from the other adapters, for instance with a
   * {@link FederatedLoginAudit} of its own.
   *
   * @return {@link FederatedLoginAudit#shared()} by default
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  protected FederatedLoginAudit federatedLoginAudit() {
    return FederatedLoginAudit.shared();
  }

  /** SL183: audits a refused callback, throttled per reason and client address. */
  private void auditRefused(String reason) {
    try {
      federatedLoginAudit().callbackRefused(reason,
          VaadinClientAddress.current().orElse(null));
    } catch (RuntimeException auditFailure) {
      // the forward stands regardless
      logger().warn("oauth2/login-audit-failed: the refused callback could not be audited ({})",
          auditFailure.getClass().getName());
    }
  }

  /**
   * SL183: audits the completed login as {@code LoginSucceeded} with the subject {@code onTokens}
   * bound and the reference of the rotated session. Failure-isolated.
   */
  private void auditLoginSucceeded() {
    try {
      Optional<String> subjectId = CurrentSubject.current()
          .map(CurrentSubject::subjectIdOf)
          .filter(id -> !id.isBlank());
      if (subjectId.isEmpty()) {
        LOGIN_UNAUDITED_WARNING.occurred(count -> logger().warn("oauth2/login-unaudited: "
            + "onTokens bound no subject; LoginSucceeded is not published ({} so far)", count));
        return;
      }
      federatedLoginAudit().loginSucceeded(subjectId.get(),
          VaadinClientAddress.current().orElse(null), currentSessionId());
    } catch (RuntimeException auditFailure) {
      // the login stands regardless
      logger().warn("oauth2/login-audit-failed: LoginSucceeded could not be published ({})",
          auditFailure.getClass().getName());
    }
  }

  /**
   * SB82 (CWE-863): stores the facts of this login with the session - after the rotation, so
   * they belong to the surviving session id, and bound to the subject {@code onTokens} bound.
   *
   * @return whether facts were recorded
   */
  private boolean recordPendingFacts() {
    FederatedLoginFacts facts = pendingFacts;
    FederatedSubject upstream = pendingUpstream;
    pendingFacts = null;
    pendingUpstream = null;
    if (facts == null) {
      return false;
    }
    Result<FederatedLoginFacts, String> recorded = upstream == null
        ? VaadinFederatedLogin.record(facts)
        : VaadinFederatedLogin.record(facts, upstream);
    if (recorded.isFailure()) {
      String reason = recorded.fold(ok -> "", e -> e);
      logger().warn("The facts of the federated login were not recorded ({}); "
          + "@OidcAuthenticated will refuse this session", reason);
      return false;
    }
    recordFederatedProof(facts);
    return true;
  }

  /**
   * RF16: audits the step-up that came back for the same subject as {@code StepUpSatisfied}, with
   * the reference of the rotated session. Failure-isolated: the step-up stands regardless.
   */
  private void auditStepUpSatisfied(FederatedStepUp.Entry stepUp) {
    try {
      JCustosServiceResolver.securityAuditService().publish(new StepUpSatisfied(
          FederatedStepUp.now(VaadinSession.getCurrent()),
          stepUp.subjectId(),
          stepUp.auditRoute(),
          stepUp.auditMethod(),
          ProofMethod.FEDERATED,
          currentSessionId()));
    } catch (RuntimeException auditFailure) {
      // the step-up stands regardless
      logger().warn("step-up/audit-failed: StepUpSatisfied could not be published ({})",
          auditFailure.getClass().getName());
    }
  }

  /**
   * B3 (bridge concept B.1, item 2): records the {@code FEDERATED} proof of this login in the
   * session's assurance, rated by the process-wide mapper. Never undoes the login.
   */
  private void recordFederatedProof(FederatedLoginFacts facts) {
    if (VaadinAuthenticationAssurance.store().isEmpty()) {
      return;
    }
    try {
      AuthenticationProof proof = UpstreamAssuranceMappers.federatedProof(facts);
      Result<AuthenticationAssurance, String> recorded =
          VaadinAuthenticationAssurance.recordProof(proof, assuranceClock());
      if (recorded.isFailure()) {
        String code = recorded.fold(ok -> "", refusal -> refusal);
        logger().warn("The federated proof of the login was not recorded in the session's "
            + "assurance ({})", code);
      }
    } catch (RuntimeException recordFailure) {
      logger().warn("Recording the federated proof of the login failed ({})",
          recordFailure.getClass().getName());
    }
  }

  /**
   * B4: whether the step-up came back for the subject of the session. Otherwise the session is
   * ended - after the audit {@code FederatedStepUpSubjectMismatch} when the token named another
   * subject - and nothing of this callback is recorded.
   */
  private boolean sameSubject(FederatedStepUp.Entry stepUp) {
    FederatedSubject expected = stepUp.expected();
    FederatedSubject presented = pendingFacts == null ? null : pendingUpstream;
    if (presented == null) {
      logger().warn("step-up/federated-unverified: the step-up callback handed over no validated "
          + "ID token with iss and sub; the session is ended");
      pendingFacts = null;
      pendingUpstream = null;
      VaadinSessionRevocation.endCurrentSession(REASON_STEP_UP_UNVERIFIED);
      return false;
    }
    if (expected.sameAs(presented)) {
      return true;
    }
    logger().warn("step-up/federated-subject-mismatch: the identity provider answered the step-up "
        + "for another subject; the session is ended");
    pendingFacts = null;
    pendingUpstream = null;
    auditSubjectMismatch(stepUp, expected, presented);
    VaadinSessionRevocation.endCurrentSession(REASON_STEP_UP_SUBJECT_MISMATCH);
    return false;
  }

  private void auditSubjectMismatch(FederatedStepUp.Entry stepUp, FederatedSubject expected,
                                    FederatedSubject presented) {
    try {
      JCustosServiceResolver.securityAuditService().publish(new FederatedStepUpSubjectMismatch(
          Instant.now(),
          stepUp.subjectId(),
          expected.issuer(),
          expected.issuer().equals(presented.issuer()) ? null : presented.issuer(),
          expected.subject(),
          presented.subject(),
          currentSessionId()));
    } catch (RuntimeException auditFailure) {
      // the session is ended regardless
      logger().warn("step-up/audit-failed: FederatedStepUpSubjectMismatch could not be published "
          + "({})", auditFailure.getClass().getName());
    }
  }

  private static String currentSessionId() {
    VaadinSession session = VaadinSession.getCurrent();
    WrappedSession wrapped = session == null ? null : session.getSession();
    return wrapped == null ? null : wrapped.getId();
  }

  /** B4: forwards to the route the step-up started from, remembered with the session. */
  private void returnAfterStepUp(FederatedStepUp.Entry stepUp, BeforeEnterEvent event) {
    FederatedStepUp.completed(VaadinSession.getCurrent(), stepUp.returnLocation());
    try {
      Location location = new Location(stepUp.returnLocation());
      event.forwardTo(location.getPath(), location.getQueryParameters());
    } catch (InvalidLocationException invalid) {
      // checked when the step-up started; never sends the user anywhere but the success target
      event.forwardTo(successTarget());
    }
  }
}
