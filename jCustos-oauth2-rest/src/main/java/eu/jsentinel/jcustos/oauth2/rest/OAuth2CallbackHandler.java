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
package eu.jsentinel.jcustos.oauth2.rest;

/*-
 * #%L
 * jCustos OAuth2 — REST callback adapter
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
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.FederatedStepUpSubjectMismatch;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.oauth2.FederatedLoginAudit;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.CallbackResult;
import eu.jsentinel.jcustos.oauth2.api.OAuth2Error;
import eu.jsentinel.jcustos.oidc.api.FederatedSubject;
import eu.jsentinel.jcustos.oidc.api.IdTokenExpectations;
import eu.jsentinel.jcustos.oidc.api.IdTokenValidationError;
import eu.jsentinel.jcustos.oidc.api.IdTokenValidator;
import eu.jsentinel.jcustos.oidc.api.ValidatedIdToken;
import eu.jsentinel.jcustos.rest.RestClientAddress;
import eu.jsentinel.jcustos.rest.RestHandler;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

/**
 * The REST-side OAuth2 redirect-callback handler (V00.77). Reads {@code code} +
 * {@code state} (or {@code error}) from the callback query string, drives the
 * {@link AuthorizationCodeFlow} (single-use state validation + PKCE code
 * exchange) and hands the resulting tokens to a consumer-supplied
 * {@link TokenSink} — the handler itself never writes tokens into the response
 * body. Errors map to short, generic statuses + bodies; the OAuth
 * {@code error_description} is never echoed (no internals leak to the caller).
 *
 * <p><strong>Security — bind {@code state} to the user-agent (login-CSRF).</strong>
 * REST has no inherent per-browser store, so the default
 * {@code JdkInMemoryStateStore} is process-global: validating only that a
 * {@code state} exists does <em>not</em> prove the callback belongs to the
 * browser that started the flow. Since V00.81 (BL01, CWE-352) the handler
 * enforces this fail-closed through a {@link CallbackStateBinding} evaluated
 * <em>before</em> the flow runs — a non-matching callback is a generic
 * {@code 400} and the single-use {@code state} stays unconsumed. Use
 * {@link CallbackStateBinding#hostCookie()} together with
 * {@link CallbackStateBinding#hostCookieHeader(String)} on the start side.
 *
 * <p>JS-SEC-120 (CWE-352, CWE-565): since 00.84.00 the binding is the default.
 * The two-argument constructor binds with
 * {@link CallbackStateBinding#hostCookie()}; up to 00.83.00 it installed
 * {@link CallbackStateBinding#unbound()} and merely logged a warning, which
 * left the login-CSRF surface open for every integration that took the short
 * constructor. An integration that binds {@code state} itself (e.g. in the
 * {@link TokenSink}) says so by name through
 * {@link #withoutUserAgentBinding(AuthorizationCodeFlow, TokenSink)}; a handler
 * built without a binding logs {@code oauth2/state-unbound} at construction.
 * The Vaadin adapter binds {@code state} the same way since 00.87.00 (SL220): the
 * {@code VaadinSession} alone follows the container's session cookie, which a sibling
 * subdomain can plant, so {@code VaadinSessionStateStore} also writes the
 * {@code __Host-JCustosOAuth2State} cookie of {@code VaadinCallbackBinding} and
 * {@code AbstractOAuth2CallbackView} requires it on the callback (opt-out:
 * {@code userAgentBindingRequired()}). Up to 00.86.00 this sentence claimed the session
 * binding was enough.
 *
 * <p><strong>Repeated parameters (JS-SEC-098, CWE-1041).</strong> Since 00.84.00
 * the handler reads the callback through
 * {@link RestRequest#queryParameterValues()} and
 * {@link AuthorizationCodeFlow.CallbackParams#fromMultiValued(java.util.Map)}, the
 * factory the Vaadin adapter uses as well: a callback that repeats {@code state},
 * {@code code}, {@code error}, {@code error_description}, {@code error_uri} or
 * {@code iss} is answered with {@code 400} before the binding is checked or the
 * flow runs (RFC 6749 §3.1). The check sees what the adapter's
 * {@code queryParameterValues()} reports; an adapter that kept the lossy
 * default has collapsed a repetition before the handler runs.
 *
 * <p><strong>Expectations from the request (bridge concept B.1, G17, since 00.86.00).</strong>
 * A handler built with
 * {@link #validatingIdToken(AuthorizationCodeFlow, IdTokenValidator, String, String, ValidatedTokenSink)}
 * validates the ID token itself, against
 * {@link IdTokenExpectations#forRequest(String, String, CallbackResult)}: the nonce and the
 * {@code acr_values}/{@code max_age} the request sent come from the state of the request, so an
 * ID token without a requested {@code acr}, with another {@code acr} or with a too old
 * {@code auth_time} is answered with {@code 403} and never reaches the sink. A {@link TokenSink}
 * that validates the token itself builds its expectations with the same factory; up to 00.85.00
 * this class recommended {@code IdTokenExpectations.of(issuer, audience, result.nonce())}, which
 * checks neither.
 *
 * <p><strong>Step-up at the identity provider (bridge concept B.1, item 4, since 00.86.00).</strong>
 * A REST client meets a {@code 401} with {@code WWW-Authenticate: StepUp method="...",
 * acr_values="..."} by running a new authorisation request itself. A handler built with
 * {@link #validatingStepUp(AuthorizationCodeFlow, IdTokenValidator, String, String, FederatedSession, ValidatedTokenSink)}
 * then makes sure that such a callback never changes the subject of a session: when the callback
 * belongs to a session with a federated login ({@link FederatedSession#federatedSubject(RestRequest)}),
 * the validated ID token must name the same {@code iss} and {@code sub}. Only then does the sink
 * receive it - and replaces the facts of the login. Any other subject is audited as
 * {@code FederatedStepUpSubjectMismatch}, the session is ended ({@link FederatedSession#end(RestRequest)})
 * and the callback is answered with {@code 403}; the sink is not called. A validated token without
 * {@code iss} or {@code sub} cannot be compared and is treated the same way, without the audit
 * event (it names a presented subject) but logged as {@code oauth2/step-up-unverified}. A callback
 * without such a session is an ordinary login.
 *
 * <p><strong>Audit of the step-up (RF16, since 00.86.00).</strong> Once the sink has received the
 * token of a callback whose session named the same {@code iss}/{@code sub}, the step-up is audited
 * as {@code StepUpSatisfied}: proof {@code FEDERATED}, method
 * {@value #FEDERATED_METHOD} (the handler does not know the method of the {@code 401} that sent
 * the client), the raw path of the request's {@code resumeTarget} as route - without its query,
 * scrubbed and cut to 128 characters like any caller-supplied audit value - and the account and
 * session the {@link FederatedSession} names - asked after the sink returned, so a sink that
 * rotates the session is audited with the new id. The audit is failure-isolated, and it needs
 * {@link FederatedSession#subjectId(RestRequest)}: without an account it is skipped and logged as
 * {@code oauth2/step-up-unaudited}. The handler cannot tell a step-up from a renewed sign-in of the
 * same subject, so every such callback is audited, also one that no {@code StepUpChallenged}
 * preceded; the proof is recorded either way, as with a local step-up.
 *
 * <p><strong>Audit of the federated login (SL183, CWE-778, since 00.87.00).</strong> Every refused
 * callback is audited through {@link FederatedLoginAudit#shared()} as {@code LoginFailed} with the
 * client address ({@link RestClientAddress#resolve(RestRequest)}) and a fixed reason code - never a
 * value of the request: {@code oauth2/callback-refused} for refused parameters,
 * {@code oauth2/binding-mismatch} for a callback without the binding cookie (also logged as a
 * rate-limited WARN), {@code oauth2/state-invalid}, {@code oauth2/issuer-mismatch},
 * {@code oauth2/authorization-denied} and {@code oauth2/token-endpoint} for the errors of the
 * flow, and {@code oauth2/id-token-...} for a refused ID token. Refusals are throttled per reason
 * and client address: one {@code LoginFailed} a second, the rest counted in one
 * {@code RateLimitExceeded}. A completed login - also one with a validated ID token outside a
 * step-up - is audited as {@code LoginSucceeded} with the account and session the
 * {@link FederatedSession} names, or else the sink ({@link TokenSink#subjectId(RestRequest)},
 * {@link ValidatedTokenSink#subjectId(RestRequest)}); without an account it is skipped and logged
 * as {@code oauth2/login-unaudited}, at most once a minute (decision SL183-D1). Up to 00.86.00
 * neither outcome left an event. The audit never changes the answer.
 */
public final class OAuth2CallbackHandler implements RestHandler, HasLogger {

  /**
   * Receives the callback outcome (e.g. binds the tokens into a session / store). JS-SEC-059: the
   * argument is a {@link CallbackResult} — {@code result.tokens()} plus the stored {@code nonce()}
   * and {@code resumeTarget()} — so a sink that validates the {@code id_token} enforces the
   * nonce and, since 00.86.00, the requested {@code acr_values}/{@code max_age} via
   * {@code IdTokenExpectations.forRequest(issuer, audience, result)}.
   */
  @FunctionalInterface
  public interface TokenSink {
    void accept(CallbackResult result, RestRequest request);

    /**
     * The local account the login of {@code request} signed in, for {@code LoginSucceeded};
     * asked after {@link #accept(CallbackResult, RestRequest)} returned (SL183).
     *
     * @param request the callback request
     * @return the subject id; empty by default, then the login is not audited
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    default Optional<String> subjectId(RestRequest request) {
      return Optional.empty();
    }

    /**
     * The session the login opened, for {@code LoginSucceeded}; reduced to its
     * {@code SessionRef} there.
     *
     * @param request the callback request
     * @return the session id; empty by default
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    default Optional<String> sessionId(RestRequest request) {
      return Optional.empty();
    }
  }

  /**
   * Receives the outcome of a callback whose ID token the handler validated against the
   * expectations of the request
   * ({@link #validatingIdToken(AuthorizationCodeFlow, IdTokenValidator, String, String, ValidatedTokenSink)}).
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  @FunctionalInterface
  public interface ValidatedTokenSink {
    /**
     * @param result  the callback outcome
     * @param idToken the validated ID token of the callback
     * @param request the callback request
     */
    void accept(CallbackResult result, ValidatedIdToken idToken, RestRequest request);

    /**
     * The local account the login of {@code request} signed in, for {@code LoginSucceeded};
     * asked after {@code accept} returned, when the handler has no {@link FederatedSession} or it
     * names no account (SL183).
     *
     * @param request the callback request
     * @return the subject id; empty by default, then the login is not audited
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    default Optional<String> subjectId(RestRequest request) {
      return Optional.empty();
    }

    /**
     * The session the login opened, for {@code LoginSucceeded}; reduced to its
     * {@code SessionRef} there.
     *
     * @param request the callback request
     * @return the session id; empty by default
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    default Optional<String> sessionId(RestRequest request) {
      return Optional.empty();
    }
  }

  /**
   * The application's view of the session a callback belongs to, for a step-up at the identity
   * provider ({@link #validatingStepUp(AuthorizationCodeFlow, IdTokenValidator, String, String, FederatedSession, ValidatedTokenSink)}).
   * Implementations answer from their own session or token store - typically the store that also
   * answers {@code RestSubjectResolver.resolveFederatedLoginFacts}. They should not throw; an
   * exception refuses the callback with {@code 403} and leaves the session as it is.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public interface FederatedSession {
    /**
     * The {@code iss}/{@code sub} of the federated login of the session the callback belongs to.
     *
     * @param request the callback request
     * @return the subject at the identity provider; empty when the request belongs to no
     *     signed-in session (an ordinary login)
     */
    Optional<FederatedSubject> federatedSubject(RestRequest request);

    /**
     * Ends the session the callback belongs to, after a step-up came back for another subject.
     *
     * @param request the callback request
     */
    void end(RestRequest request);

    /**
     * The account of the session, for the audit: {@code FederatedStepUpSubjectMismatch} and, since
     * RF16, {@code StepUpSatisfied}, which is skipped without an account.
     *
     * @param request the callback request
     * @return the subject id; empty by default
     */
    default Optional<String> subjectId(RestRequest request) {
      return Optional.empty();
    }

    /**
     * The id of the session, for the audit; reduced to its {@code SessionRef} there.
     *
     * @param request the callback request
     * @return the session id; empty by default
     */
    default Optional<String> sessionId(RestRequest request) {
      return Optional.empty();
    }
  }

  static final String INVALID_CALLBACK_BODY = "Invalid callback";
  /** Body of the {@code 403} for a refused ID token; names no reason (G17). */
  static final String LOGIN_REFUSED_BODY = "Login refused";

  /**
   * The {@code method} of the {@code StepUpSatisfied} record of a step-up at the identity provider
   * (RF16); the same token as {@code FederatedStepUp.FEDERATED_METHOD} in the Vaadin adapter.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final String FEDERATED_METHOD = "FEDERATED";

  /** SL183: at most one WARN line of a kind per this interval. */
  private static final Duration WARNING_INTERVAL = Duration.ofMinutes(1);

  /** B4: the outcome of the subject comparison of a callback. */
  private enum SubjectCheck {
    /** No session with a federated login: an ordinary login. */
    LOGIN,
    /** A session with a federated login, and the token names the same subject: a step-up. */
    SAME_SUBJECT,
    /** Refused: another subject, no subject, or an unreadable session. */
    REFUSED
  }

  private final AuthorizationCodeFlow flow;
  private final TokenSink tokenSink;
  private final CallbackStateBinding stateBinding;
  /** G17: the ID-token step of a validating handler; empty for a plain {@link TokenSink}. */
  private final Optional<IdTokenStep> idTokenStep;
  /** SL183: the audit of refused callbacks and completed logins. */
  private final FederatedLoginAudit audit = FederatedLoginAudit.shared();
  private final RateLimitedWarning bindingMismatchWarning = new RateLimitedWarning(WARNING_INTERVAL);
  private final RateLimitedWarning loginUnauditedWarning = new RateLimitedWarning(WARNING_INTERVAL);

  /**
   * The ID-token validation of a handler built by {@code validatingIdToken} or
   * {@code validatingStepUp}; the latter carries the application's session view.
   */
  private record IdTokenStep(IdTokenValidator validator, String issuer, String audience,
                             ValidatedTokenSink sink, Optional<FederatedSession> session) {
    private IdTokenStep {
      Objects.requireNonNull(validator, "validator");
      Objects.requireNonNull(issuer, "issuer");
      Objects.requireNonNull(audience, "audience");
      Objects.requireNonNull(sink, "sink");
      Objects.requireNonNull(session, "session");
    }
  }

  /**
   * Binds the callback to the user-agent with
   * {@link CallbackStateBinding#hostCookie()}: the callback is accepted only
   * when it carries the {@code __Host-JCustosOAuth2State} cookie the
   * application set with {@link CallbackStateBinding#hostCookieHeader(String)}
   * when it started the flow.
   *
   * <p><strong>Behaviour change in 00.84.00 (JS-SEC-120, CWE-352).</strong> Up
   * to 00.83.00 this constructor installed no binding. An integration that
   * does not emit the cookie on the start side now receives {@code 400} on
   * every callback; either emit the cookie or state the exception explicitly
   * with {@link #withoutUserAgentBinding(AuthorizationCodeFlow, TokenSink)}.
   *
   * @param flow      the authorization-code flow
   * @param tokenSink receives the callback outcome
   */
  public OAuth2CallbackHandler(AuthorizationCodeFlow flow, TokenSink tokenSink) {
    // JS-SEC-120 (CWE-352): secure default - the short constructor no longer means "unbound".
    this(flow, tokenSink, CallbackStateBinding.hostCookie());
  }

  /**
   * @param flow         the authorization-code flow
   * @param tokenSink    receives the callback outcome
   * @param stateBinding binds the callback to the user-agent that started the
   *                     flow; evaluated fail-closed before the flow runs.
   *                     Passing {@link CallbackStateBinding#unbound()} is
   *                     allowed and logged as {@code oauth2/state-unbound}
   * @since 00.81.00
   */
  public OAuth2CallbackHandler(AuthorizationCodeFlow flow, TokenSink tokenSink,
                               CallbackStateBinding stateBinding) {
    this(flow, tokenSink, stateBinding, Optional.empty());
  }

  private OAuth2CallbackHandler(AuthorizationCodeFlow flow, TokenSink tokenSink,
                                CallbackStateBinding stateBinding, Optional<IdTokenStep> idTokenStep) {
    this.flow = Objects.requireNonNull(flow, "flow");
    this.tokenSink = Objects.requireNonNull(tokenSink, "tokenSink");
    this.stateBinding = Objects.requireNonNull(stateBinding, "stateBinding");
    this.idTokenStep = Objects.requireNonNull(idTokenStep, "idTokenStep");
    if (!isUserAgentBound()) {
      // JS-SEC-120 (CWE-352): choosing no binding is possible, never silent.
      logger().warn("oauth2/state-unbound: callback state is not bound to the user-agent — "
          + "any caller presenting a valid state completes the login (login-CSRF surface). "
          + "Use CallbackStateBinding.hostCookie() and emit "
          + "CallbackStateBinding.hostCookieHeader(state) at startRequest(...) time, "
          + "unless the TokenSink binds state to the caller itself.");
    }
  }

  /**
   * A handler <em>without</em> user-agent binding — the explicitly named way to
   * the pre-00.84.00 behaviour of the two-argument constructor (JS-SEC-120).
   * Only for integrations that bind {@code state} to the caller themselves,
   * for example in the {@link TokenSink} or in a wrapping filter. Logs
   * {@code oauth2/state-unbound} at construction.
   *
   * @param flow      the authorization-code flow
   * @param tokenSink receives the callback outcome
   * @return a handler that accepts every callback with a valid {@code state}
   * @since 00.84.00
   */
  public static OAuth2CallbackHandler withoutUserAgentBinding(AuthorizationCodeFlow flow,
                                                              TokenSink tokenSink) {
    return new OAuth2CallbackHandler(flow, tokenSink, CallbackStateBinding.unbound());
  }

  /**
   * A handler that validates the ID token of every callback against the expectations of the
   * request that was sent - {@link IdTokenExpectations#forRequest(String, String, CallbackResult)}
   * with the nonce and the requested {@code acr_values}/{@code max_age} of the state (bridge
   * concept B.1, G17) - and hands only a validated token to {@code sink}. A token response
   * without an ID token, or an ID token the validator refuses, is answered with {@code 403} and a
   * body that names no reason; the refusal code is logged, never the token. Binds the callback to
   * the user-agent with {@link CallbackStateBinding#hostCookie()}.
   *
   * @param flow      the authorization-code flow
   * @param validator the ID-token validator of the identity provider
   * @param issuer    the issuer the ID token must carry
   * @param audience  the client id the ID token must be addressed to
   * @param sink      receives the callback outcome with the validated ID token
   * @return the handler
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static OAuth2CallbackHandler validatingIdToken(AuthorizationCodeFlow flow,
                                                        IdTokenValidator validator,
                                                        String issuer, String audience,
                                                        ValidatedTokenSink sink) {
    return validatingIdToken(flow, validator, issuer, audience, sink,
        CallbackStateBinding.hostCookie());
  }

  /**
   * As {@link #validatingIdToken(AuthorizationCodeFlow, IdTokenValidator, String, String, ValidatedTokenSink)},
   * with an explicit user-agent binding.
   *
   * @param flow         the authorization-code flow
   * @param validator    the ID-token validator of the identity provider
   * @param issuer       the issuer the ID token must carry
   * @param audience     the client id the ID token must be addressed to
   * @param sink         receives the callback outcome with the validated ID token
   * @param stateBinding binds the callback to the user-agent that started the flow
   * @return the handler
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static OAuth2CallbackHandler validatingIdToken(AuthorizationCodeFlow flow,
                                                        IdTokenValidator validator,
                                                        String issuer, String audience,
                                                        ValidatedTokenSink sink,
                                                        CallbackStateBinding stateBinding) {
    return validating(flow, new IdTokenStep(validator, issuer, audience, sink, Optional.empty()),
        stateBinding);
  }

  /**
   * As {@link #validatingIdToken(AuthorizationCodeFlow, IdTokenValidator, String, String, ValidatedTokenSink)},
   * and a callback that belongs to a session with a federated login must name the same
   * {@code iss}/{@code sub} as that login (bridge concept B.1, item 4): the callback of a step-up
   * at the identity provider. Otherwise {@code FederatedStepUpSubjectMismatch} is audited, the
   * session is ended through {@code session}, the callback is answered with {@code 403} and the
   * sink is not called. Binds the callback to the user-agent with
   * {@link CallbackStateBinding#hostCookie()}.
   *
   * @param flow      the authorization-code flow
   * @param validator the ID-token validator of the identity provider
   * @param issuer    the issuer the ID token must carry
   * @param audience  the client id the ID token must be addressed to
   * @param session   the application's view of the session the callback belongs to
   * @param sink      receives the callback outcome with the validated ID token of a login or of a
   *                  step-up for the same subject
   * @return the handler
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static OAuth2CallbackHandler validatingStepUp(AuthorizationCodeFlow flow,
                                                       IdTokenValidator validator,
                                                       String issuer, String audience,
                                                       FederatedSession session,
                                                       ValidatedTokenSink sink) {
    return validatingStepUp(flow, validator, issuer, audience, session, sink,
        CallbackStateBinding.hostCookie());
  }

  /**
   * As {@link #validatingStepUp(AuthorizationCodeFlow, IdTokenValidator, String, String, FederatedSession, ValidatedTokenSink)},
   * with an explicit user-agent binding.
   *
   * @param flow         the authorization-code flow
   * @param validator    the ID-token validator of the identity provider
   * @param issuer       the issuer the ID token must carry
   * @param audience     the client id the ID token must be addressed to
   * @param session      the application's view of the session the callback belongs to
   * @param sink         receives the callback outcome with the validated ID token
   * @param stateBinding binds the callback to the user-agent that started the flow
   * @return the handler
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static OAuth2CallbackHandler validatingStepUp(AuthorizationCodeFlow flow,
                                                       IdTokenValidator validator,
                                                       String issuer, String audience,
                                                       FederatedSession session,
                                                       ValidatedTokenSink sink,
                                                       CallbackStateBinding stateBinding) {
    return validating(flow, new IdTokenStep(validator, issuer, audience, sink,
        Optional.of(Objects.requireNonNull(session, "session"))), stateBinding);
  }

  private static OAuth2CallbackHandler validating(AuthorizationCodeFlow flow, IdTokenStep step,
                                                  CallbackStateBinding stateBinding) {
    TokenSink unreachable = (result, request) -> {
      throw new IllegalStateException("a validating handler hands tokens to its ValidatedTokenSink");
    };
    return new OAuth2CallbackHandler(flow, unreachable, stateBinding, Optional.of(step));
  }

  /**
   * Whether this handler binds the callback to the user-agent, that is:
   * whether it was built with anything but {@link CallbackStateBinding#unbound()}.
   * For start-up diagnostics.
   *
   * @return {@code false} only for a handler without user-agent binding
   * @since 00.84.00
   */
  public boolean isUserAgentBound() {
    return !(stateBinding instanceof UnboundCallbackStateBinding);
  }

  @Override
  public void handle(RestRequest request, RestResponse response) {
    // JS-SEC-098 (RFC 6749 §3.1): every value of every parameter, so that a repeated state, code
    // or iss is refused instead of one value winning; a callback without state is refused too.
    // JS-SEC-150 (CWE-346, RFC 9207): the iss of the response travels to the flow, which
    // compares it with the expected issuer before it consumes the state or exchanges the code.
    Result<AuthorizationCodeFlow.CallbackParams, OAuth2Error> callback =
        AuthorizationCodeFlow.CallbackParams.fromMultiValued(request.queryParameterValues());
    if (callback.isFailure()) {
      // The detail names a parameter, never a value the caller sent.
      String reason = callback.fold(ok -> "",
          e -> e instanceof OAuth2Error.StateInvalid invalid ? invalid.detail() : e.code());
      logger().debug("oauth2/callback-refused: {}", reason);
      auditRefused(FederatedLoginAudit.REASON_CALLBACK_REFUSED, request);
      response.status(HttpStatus.BAD_REQUEST);
      response.body(INVALID_CALLBACK_BODY);
      return;
    }
    AuthorizationCodeFlow.CallbackParams params = callback.getOrThrow();
    // BL01 (CWE-352): reject an unbound callback BEFORE driving the flow — the
    // single-use state stays unconsumed, so the legitimate browser still wins.
    if (!stateBinding.matches(params.state(), request)) {
      // SL183: a login-CSRF attempt, or a browser that lost its cookie - never silent
      bindingMismatchWarning.occurred(count -> logger().warn("oauth2/binding-mismatch: a callback "
          + "without the binding cookie of the browser that started the flow was refused "
          + "({} so far)", count));
      auditRefused(FederatedLoginAudit.REASON_BINDING_MISMATCH, request);
      response.status(HttpStatus.BAD_REQUEST);
      response.body(INVALID_CALLBACK_BODY);
      return;
    }

    Result<CallbackResult, OAuth2Error> result = flow.handleCallback(params);
    if (result.isSuccess()) {
      CallbackResult outcome = result.toOptional().orElseThrow();
      if (idTokenStep.isPresent()) {
        deliverValidated(idTokenStep.get(), outcome, request, response);
        return;
      }
      tokenSink.accept(outcome, request);
      auditLogin(Optional.empty(), tokenSink::subjectId, tokenSink::sessionId, request);
      response.status(HttpStatus.NO_CONTENT);
      return;
    }
    OAuth2Error error = result.fold(ok -> (OAuth2Error) null, e -> e);
    auditRefused(FederatedLoginAudit.reasonFor(error), request);
    response.status(statusFor(error));
    response.body(messageFor(error));
  }

  /**
   * G17: validates the ID token against the expectations of the request and hands only a
   * validated token to the sink.
   */
  private void deliverValidated(IdTokenStep step, CallbackResult outcome, RestRequest request,
                                RestResponse response) {
    IdTokenExpectations expectations =
        IdTokenExpectations.forRequest(step.issuer(), step.audience(), outcome);
    Optional<String> idToken = outcome.tokens().idToken();
    if (idToken.isEmpty()) {
      refuse(IdTokenValidationError.ID_TOKEN_MISSING, request, response);
      return;
    }
    Result<ValidatedIdToken, IdTokenValidationError> validated =
        step.validator().validate(idToken.get(), expectations);
    if (validated.isFailure()) {
      refuse(validated.fold(ok -> "", IdTokenValidationError::code), request, response);
      return;
    }
    ValidatedIdToken token = validated.getOrThrow();
    SubjectCheck check = step.session().isPresent()
        ? sameSubject(step.session().get(), token, request)
        : SubjectCheck.LOGIN;
    if (check == SubjectCheck.REFUSED) {
      response.status(HttpStatus.FORBIDDEN);
      response.body(LOGIN_REFUSED_BODY);
      return;
    }
    step.sink().accept(outcome, token, request);
    if (check == SubjectCheck.SAME_SUBJECT) {
      auditStepUpSatisfied(step.session().orElseThrow(), outcome, request);
    } else {
      // SL183: an ordinary login; the step-up has its own record
      auditLogin(step.session(), step.sink()::subjectId, step.sink()::sessionId, request);
    }
    response.status(HttpStatus.NO_CONTENT);
  }

  /** SL183: audits a refused callback, throttled per reason and client address. */
  private void auditRefused(String reason, RestRequest request) {
    try {
      audit.callbackRefused(reason, RestClientAddress.resolve(request).orElse(null));
    } catch (RuntimeException auditFailure) {
      // the answer stands regardless
      logger().warn("oauth2/login-audit-failed: the refused callback could not be audited ({})",
          auditFailure.getClass().getName());
    }
  }

  /**
   * SL183 (decision SL183-D1): audits a completed login as {@code LoginSucceeded}. The account
   * and session come from the {@link FederatedSession}, else from the sink, asked after the sink
   * returned. Failure-isolated; skipped without an account.
   */
  private void auditLogin(Optional<FederatedSession> session,
                          Function<RestRequest, Optional<String>> sinkSubject,
                          Function<RestRequest, Optional<String>> sinkSession,
                          RestRequest request) {
    try {
      Optional<String> subjectId = session
          .flatMap(s -> Objects.requireNonNull(s.subjectId(request), "subjectId"))
          .filter(id -> !id.isBlank());
      Optional<String> sessionId;
      if (subjectId.isPresent()) {
        sessionId = Objects.requireNonNull(session.get().sessionId(request), "sessionId");
      } else {
        subjectId = Objects.requireNonNull(sinkSubject.apply(request), "subjectId")
            .filter(id -> !id.isBlank());
        sessionId = Objects.requireNonNull(sinkSession.apply(request), "sessionId");
      }
      if (subjectId.isEmpty()) {
        loginUnauditedWarning.occurred(count -> logger().warn("oauth2/login-unaudited: neither "
            + "the FederatedSession nor the sink names the account (subjectId); LoginSucceeded is "
            + "not published ({} so far)", count));
        return;
      }
      audit.loginSucceeded(subjectId.get(), RestClientAddress.resolve(request).orElse(null),
          sessionId.orElse(null));
    } catch (RuntimeException auditFailure) {
      // the login stands regardless
      logger().warn("oauth2/login-audit-failed: LoginSucceeded could not be published ({})",
          auditFailure.getClass().getName());
    }
  }

  /**
   * RF16: audits a step-up for the same subject as {@code StepUpSatisfied}, after the sink took the
   * token. Failure-isolated; skipped without an account.
   */
  private void auditStepUpSatisfied(FederatedSession session, CallbackResult outcome,
                                    RestRequest request) {
    try {
      Optional<String> subjectId = Objects.requireNonNull(session.subjectId(request), "subjectId")
          .filter(id -> !id.isBlank());
      if (subjectId.isEmpty()) {
        logger().warn("oauth2/step-up-unaudited: the session names no account "
            + "(FederatedSession.subjectId); StepUpSatisfied is not published");
        return;
      }
      String sessionId = Objects.requireNonNull(session.sessionId(request), "sessionId")
          .orElse(null);
      JCustosServiceResolver.securityAuditService().publish(new StepUpSatisfied(
          Clock.systemUTC().instant(),
          subjectId.get(),
          auditRoute(outcome.resumeTarget()),
          FEDERATED_METHOD,
          ProofMethod.FEDERATED,
          sessionId));
    } catch (RuntimeException auditFailure) {
      // the step-up stands regardless
      logger().warn("oauth2/step-up-audit-failed: StepUpSatisfied could not be published ({})",
          auditFailure.getClass().getName());
    }
  }

  /**
   * The route of a {@code StepUpSatisfied} record: the raw (still percent-encoded) path of the
   * resume target, without its query, scrubbed and bounded ({@link LogFieldScrubber#scrubAndBound(String)}).
   * The resume target may stem from client input, such as a {@code return_to} parameter of the
   * start endpoint, so it is neither decoded - {@link URI#getPath()} would turn {@code %0d%0a}
   * into a raw line break - nor trusted for its length (CWE-117; the boundary rule of
   * JS-SEC-031/JS-SEC-045 that the route of the paired {@code StepUpChallenged} follows).
   */
  static String auditRoute(Optional<URI> resumeTarget) {
    return resumeTarget.map(URI::getRawPath)
        .map(LogFieldScrubber::scrubAndBound)
        .orElse(null);
  }

  /**
   * B4: whether a callback within a session with a federated login names the same
   * {@code iss}/{@code sub}. A callback without such a session is a login and passes. A change of
   * subject is audited and ends the session. A token without {@code iss} or {@code sub} cannot be
   * compared: the session is ended as well, logged as {@code oauth2/step-up-unverified} and
   * without {@code FederatedStepUpSubjectMismatch}, which names a presented subject. A session
   * view that fails refuses the callback and leaves the session as it is.
   */
  private SubjectCheck sameSubject(FederatedSession session, ValidatedIdToken token,
                                   RestRequest request) {
    Optional<FederatedSubject> expected;
    try {
      expected = Objects.requireNonNull(session.federatedSubject(request), "federatedSubject");
    } catch (RuntimeException sessionFailure) {
      logger().warn("oauth2/step-up-session-unreadable: the callback is refused ({})",
          sessionFailure.getClass().getName());
      return SubjectCheck.REFUSED;
    }
    if (expected.isEmpty()) {
      return SubjectCheck.LOGIN;
    }
    Result<FederatedSubject, String> presented = FederatedSubject.from(token);
    if (presented.isFailure()) {
      // the validated token names no iss or no sub: nothing to compare and no presented subject
      // to audit (FederatedStepUpSubjectMismatch names one) - fail closed, as the Vaadin callback
      // view does with REASON_STEP_UP_UNVERIFIED
      logger().warn("oauth2/step-up-unverified: the validated ID token of a callback within a "
          + "federated session carries no iss or sub; the session is ended");
    } else if (expected.get().sameAs(presented.getOrThrow())) {
      return SubjectCheck.SAME_SUBJECT;
    } else {
      logger().warn("oauth2/step-up-subject-mismatch: the identity provider answered for another "
          + "subject than the session's federated login; the session is ended");
      auditSubjectMismatch(session, request, expected.get(), presented.getOrThrow());
    }
    try {
      session.end(request);
    } catch (RuntimeException endFailure) {
      logger().warn("oauth2/step-up-session-not-ended: ending the session failed ({})",
          endFailure.getClass().getName());
    }
    return SubjectCheck.REFUSED;
  }

  private void auditSubjectMismatch(FederatedSession session, RestRequest request,
                                    FederatedSubject expected, FederatedSubject presented) {
    try {
      JCustosServiceResolver.securityAuditService().publish(new FederatedStepUpSubjectMismatch(
          Clock.systemUTC().instant(),
          session.subjectId(request).orElse(null),
          expected.issuer(),
          expected.issuer().equals(presented.issuer()) ? null : presented.issuer(),
          expected.subject(),
          presented.subject(),
          session.sessionId(request).orElse(null)));
    } catch (RuntimeException auditFailure) {
      // the session is ended regardless
      logger().warn("oauth2/step-up-audit-failed: FederatedStepUpSubjectMismatch could not be "
          + "published ({})", auditFailure.getClass().getName());
    }
  }

  private void refuse(String code, RestRequest request, RestResponse response) {
    logger().warn("oauth2/id-token-refused: the ID token does not meet the expectations of the "
        + "request ({})", code);
    auditRefused(FederatedLoginAudit.idTokenReason(code), request);
    response.status(HttpStatus.FORBIDDEN);
    response.body(LOGIN_REFUSED_BODY);
  }

  private static int statusFor(OAuth2Error error) {
    return switch (error) {
      case OAuth2Error.AuthorizationDenied ignored -> HttpStatus.FORBIDDEN.code();
      case OAuth2Error.NetworkError ignored -> HttpStatus.BAD_GATEWAY.code();
      case OAuth2Error.EndpointError ignored -> HttpStatus.BAD_GATEWAY.code();
      // StateInvalid / ProtocolError / Malformed / ... → bad request
      default -> HttpStatus.BAD_REQUEST.code();
    };
  }

  private static String messageFor(OAuth2Error error) {
    return switch (error) {
      case OAuth2Error.AuthorizationDenied ignored -> "Authorization denied";
      case OAuth2Error.StateInvalid ignored -> "Invalid state";
      default -> "OAuth2 callback failed"; // never echoes error_description
    };
  }
}
