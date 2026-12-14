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
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.CallbackResult;
import eu.jsentinel.jcustos.oauth2.api.OAuth2Error;
import eu.jsentinel.jcustos.oidc.api.IdTokenExpectations;
import eu.jsentinel.jcustos.oidc.api.IdTokenValidationError;
import eu.jsentinel.jcustos.oidc.api.IdTokenValidator;
import eu.jsentinel.jcustos.oidc.api.ValidatedIdToken;
import eu.jsentinel.jcustos.rest.RestHandler;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;

import java.util.Objects;
import java.util.Optional;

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
 * The Vaadin adapter's {@code VaadinSessionStateStore} already binds state to
 * the {@code VaadinSession} and needs no extra step.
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
  }

  static final String INVALID_CALLBACK_BODY = "Invalid callback";
  /** Body of the {@code 403} for a refused ID token; names no reason (G17). */
  static final String LOGIN_REFUSED_BODY = "Login refused";

  private final AuthorizationCodeFlow flow;
  private final TokenSink tokenSink;
  private final CallbackStateBinding stateBinding;
  /** G17: the ID-token step of a validating handler; empty for a plain {@link TokenSink}. */
  private final Optional<IdTokenStep> idTokenStep;

  /** The ID-token validation of a handler built by {@code validatingIdToken}. */
  private record IdTokenStep(IdTokenValidator validator, String issuer, String audience,
                             ValidatedTokenSink sink) {
    private IdTokenStep {
      Objects.requireNonNull(validator, "validator");
      Objects.requireNonNull(issuer, "issuer");
      Objects.requireNonNull(audience, "audience");
      Objects.requireNonNull(sink, "sink");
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
    IdTokenStep step = new IdTokenStep(validator, issuer, audience, sink);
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
      response.status(HttpStatus.BAD_REQUEST.code());
      response.body(INVALID_CALLBACK_BODY);
      return;
    }
    AuthorizationCodeFlow.CallbackParams params = callback.getOrThrow();
    // BL01 (CWE-352): reject an unbound callback BEFORE driving the flow — the
    // single-use state stays unconsumed, so the legitimate browser still wins.
    if (!stateBinding.matches(params.state(), request)) {
      response.status(HttpStatus.BAD_REQUEST.code());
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
      response.status(HttpStatus.NO_CONTENT.code());
      return;
    }
    OAuth2Error error = result.fold(ok -> (OAuth2Error) null, e -> e);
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
      refuse(IdTokenValidationError.ID_TOKEN_MISSING, response);
      return;
    }
    Result<ValidatedIdToken, IdTokenValidationError> validated =
        step.validator().validate(idToken.get(), expectations);
    if (validated.isFailure()) {
      refuse(validated.fold(ok -> "", IdTokenValidationError::code), response);
      return;
    }
    step.sink().accept(outcome, validated.getOrThrow(), request);
    response.status(HttpStatus.NO_CONTENT.code());
  }

  private void refuse(String code, RestResponse response) {
    logger().warn("oauth2/id-token-refused: the ID token does not meet the expectations of the "
        + "request ({})", code);
    response.status(HttpStatus.FORBIDDEN.code());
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
