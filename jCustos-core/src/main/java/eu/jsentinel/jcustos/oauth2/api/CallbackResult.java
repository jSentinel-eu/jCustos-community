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
package eu.jsentinel.jcustos.oauth2.api;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.net.URI;
import java.util.Objects;
import java.util.Optional;

/**
 * The outcome of {@link AuthorizationCodeFlow#handleCallback} (V00.79.41).
 *
 * <p><strong>JS-SEC-059 (CWE-287 / CWE-294):</strong> earlier releases returned a bare
 * {@link TokenResponse} from the callback, so the OIDC {@code nonce} (and the
 * {@code resumeTarget}) that {@code startRequest} stored in the {@code StateEntry} and sent to
 * the OP were <em>silently dropped</em> on {@code handleCallback}, and the single-use state was
 * consumed — leaving a relying party with no supported way to bind the returned {@code id_token}
 * to the nonce it issued. That made the OIDC nonce defence against id_token replay / cross-session
 * injection unreachable through the API. This record surfaces the stored {@code nonce} and
 * {@code resumeTarget} alongside the tokens, so a caller can enforce the nonce via
 * {@code IdTokenExpectations.forRequest(issuer, audience, callbackResult)} and resume the user to
 * the originally-requested target.
 *
 * <p><strong>Requested authentication (bridge concept B.1, G17, since 00.86.00).</strong> The
 * record carries the {@code acr_values} and {@code max_age} the request of this state sent
 * ({@link StateEntry#requestedAuthentication()}). Build the ID-token expectations with
 * {@code IdTokenExpectations.forRequest(issuer, audience, callbackResult)}: it takes the nonce and
 * the requested authentication from here, so an ID token without a requested {@code acr} or with
 * a too old {@code auth_time} is refused. Up to 00.85.00 the recommended
 * {@code IdTokenExpectations.of(...)} left both checks empty.
 *
 * @param tokens                  the token-endpoint response (the {@code id_token} slot is still
 *                                unvalidated here — validation, with the nonce below, is the
 *                                caller's step)
 * @param nonce                   the OIDC {@code nonce} bound at {@code startRequest} time, if any
 * @param resumeTarget            the post-login target bound at {@code startRequest} time, if any
 * @param requestedAuthentication the {@code acr_values}/{@code max_age} the request sent, if any
 *                                (since 00.86.00)
 * @since 00.79.41
 */
public record CallbackResult(
    TokenResponse tokens,
    Optional<String> nonce,
    Optional<URI> resumeTarget,
    Optional<RequestedAuthentication> requestedAuthentication) {

  public CallbackResult {
    Objects.requireNonNull(tokens, "tokens");
    Objects.requireNonNull(nonce, "nonce");
    Objects.requireNonNull(resumeTarget, "resumeTarget");
    Objects.requireNonNull(requestedAuthentication, "requestedAuthentication");
  }

  /**
   * The pre-00.86.00 shape: a callback whose request asked for no authentication context and no
   * {@code max_age}.
   *
   * @param tokens       the token-endpoint response
   * @param nonce        the OIDC {@code nonce} bound at {@code startRequest} time, if any
   * @param resumeTarget the post-login target bound at {@code startRequest} time, if any
   */
  public CallbackResult(TokenResponse tokens, Optional<String> nonce, Optional<URI> resumeTarget) {
    this(tokens, nonce, resumeTarget, Optional.empty());
  }

  /**
   * Builds the result from the consumed state of the request.
   *
   * @param tokens the token-endpoint response
   * @param state  the consumed state of the request
   * @return the result with the nonce, resume target and requested authentication of the state
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static CallbackResult of(TokenResponse tokens, StateEntry state) {
    Objects.requireNonNull(state, "state");
    return new CallbackResult(tokens, state.nonce(), state.resumeTarget(),
        state.requestedAuthentication());
  }

  /**
   * Masks the {@code nonce} (SL194, CWE-532) - it binds the ID token of this sign-in - and
   * prints the tokens through the masking {@link TokenResponse#toString()}.
   *
   * @return a description without the nonce and without token values
   * @since 00.87.00
   */
  @Override
  public String toString() {
    return "CallbackResult[tokens=" + tokens
        + ", nonce=" + (nonce.isPresent() ? "***" : "<none>")
        + ", resumeTarget=" + resumeTarget.map(URI::toString).orElse("<none>")
        + ", requestedAuthentication=" + requestedAuthentication.map(Object::toString)
            .orElse("<none>") + "]";
  }
}
