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
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.SequencedMap;

/**
 * Maps semantic authorization decisions to generic HTTP response behavior.
 * <p>
 * This is the REST row of the canonical cross-adapter mapping — see
 * {@link AuthorizationDecision} for the full table (R024). The switch is
 * exhaustive over the sealed type; {@code StepUpRequired} returns a
 * {@code 401} with an RFC&nbsp;7235 {@code WWW-Authenticate: StepUp} challenge
 * rather than a Vaadin reroute or a thrown exception, because HTTP has a
 * first-class challenge mechanism the other adapters lack.
 * <p>
 * <strong>Step-up hints (since 00.86.00).</strong> With
 * {@link #apply(AuthorizationDecision, RestResponse, SequencedMap)} the challenge carries the
 * auth-params the evaluator named ({@code StepUpChallengeHints}) after {@code method}, each as a
 * quoted string: {@code StepUp method="MFA", acr_values="urn:jcustos:acr:mfa"}. A hint whose
 * name is not an RFC 9110 token or is {@code method}, or whose value contains a double quote, a
 * backslash or a control character, is left out (CWE-113); the challenge is never split.
 */
public final class HttpStatusDecisionMapper implements RestDecisionMapping {

  /**
   * Auth scheme used in the {@code WWW-Authenticate} header when an
   * adapter challenges for a step-up. The full header value follows
   * RFC 7235 syntax: {@code StepUp method="<method>"}. The
   * {@code method} parameter carries the mechanism token (e.g.
   * {@code MFA}, {@code REAUTH}) lifted from
   * {@link AuthorizationDecision.StepUpRequired#method()}.
   */
  public static final String STEP_UP_SCHEME = "StepUp";

  /** The auth-param of the step-up challenge that carries the method token. */
  static final String METHOD_PARAM = "method";

  /** JS-SEC-086: challenge sent with every {@code Unauthenticated} 401. */
  public static final String BEARER_CHALLENGE = "Bearer";

  private final RestErrorBodies errorBodies;

  /** Uses the generic default bodies. */
  public HttpStatusDecisionMapper() {
    this(RestErrorBodies.generic());
  }

  /**
   * Uses application-supplied bodies while keeping the status codes and
   * the RFC 7235 challenge header this class already gets right.
   *
   * @param errorBodies body strategy for denied decisions (non-null)
   * @since 00.83.00
   */
  public HttpStatusDecisionMapper(RestErrorBodies errorBodies) {
    this.errorBodies = java.util.Objects.requireNonNull(errorBodies, "errorBodies");
  }

  /**
   * Applies a decision to the response.
   *
   * @param decision decision
   * @param response response
   * @return true if the protected handler may continue
   */
  @Override
  public boolean apply(AuthorizationDecision decision, RestResponse response) {
    return apply(decision, response, new LinkedHashMap<>());
  }

  /**
   * Applies a decision to the response; a {@code StepUpRequired} challenge carries
   * {@code stepUpHints} after its {@code method}.
   *
   * @param decision    decision
   * @param response    response
   * @param stepUpHints auth-params of the step-up challenge; non-null
   * @return true if the protected handler may continue
   * @since 00.86.00
   */
  @Override
  @ExperimentalJCustosApi
  public boolean apply(AuthorizationDecision decision, RestResponse response,
                       SequencedMap<String, String> stepUpHints) {
    java.util.Objects.requireNonNull(stepUpHints, "stepUpHints");
    return switch (decision) {
      case AuthorizationDecision.Granted() -> true;
      case AuthorizationDecision.Unauthenticated(String ignored) -> {
        // JS-SEC-086 (RFC 7235 §3.1): a 401 carries a challenge. Bearer is the REST adapter's
        // credential scheme; filters that know a more specific challenge (SessionStale) set it
        // after the mapper has run.
        response.status(HttpStatus.UNAUTHORIZED.code());
        response.header(RestHeaders.WWW_AUTHENTICATE, BEARER_CHALLENGE);
        response.body(errorBodies.bodyFor(decision));
        yield false;
      }
      case AuthorizationDecision.Forbidden(String ignored) -> {
        response.status(HttpStatus.FORBIDDEN.code());
        response.body(errorBodies.bodyFor(decision));
        yield false;
      }
      case AuthorizationDecision.StepUpRequired stepUp -> {
        // RFC 7235 — return 401 with a syntactically-conformant
        // challenge so strict HTTP clients (curl --location, Postman,
        // OWASP tools) accept the response without ad-hoc parsing.
        response.status(HttpStatus.UNAUTHORIZED.code());
        response.header(
            RestHeaders.WWW_AUTHENTICATE,
            stepUpChallenge(stepUp.method(), stepUpHints));
        response.body(errorBodies.bodyFor(decision));
        yield false;
      }
    };
  }

  /**
   * The value of the {@code WWW-Authenticate} header of a step-up: the scheme, the method and the
   * hints that are safe to write.
   *
   * @param method the method token of the decision (an RFC 9110 token, checked by the decision)
   * @param hints  further auth-params; non-null
   * @return the challenge
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static String stepUpChallenge(String method, SequencedMap<String, String> hints) {
    StringBuilder challenge = new StringBuilder(STEP_UP_SCHEME)
        .append(' ').append(METHOD_PARAM).append("=\"").append(method).append('"');
    for (Map.Entry<String, String> hint : hints.entrySet()) {
      if (isToken(hint.getKey()) && !METHOD_PARAM.equalsIgnoreCase(hint.getKey())
          && isQuotable(hint.getValue())) {
        challenge.append(", ").append(hint.getKey()).append("=\"").append(hint.getValue())
            .append('"');
      } else {
        HasLogger.staticLogger().warn("rest/step-up-hint-dropped: a step-up hint that cannot be "
            + "written safely into the challenge was left out");
      }
    }
    return challenge.toString();
  }

  /** An RFC 9110 token: one or more tchar. */
  private static boolean isToken(String name) {
    if (name == null || name.isEmpty()) {
      return false;
    }
    for (int i = 0; i < name.length(); i++) {
      char c = name.charAt(i);
      boolean tchar = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
          || "!#$%&'*+-.^_`|~".indexOf(c) >= 0;
      if (!tchar) {
        return false;
      }
    }
    return true;
  }

  /**
   * Content of a quoted string that needs no escaping: visible ASCII and the space, without the
   * double quote and the backslash. No CR/LF, so the header cannot be split (CWE-113).
   */
  private static boolean isQuotable(String value) {
    if (value == null) {
      return false;
    }
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (c < 0x20 || c >= 0x7f || c == '"' || c == '\\') {
        return false;
      }
    }
    return true;
  }
}
