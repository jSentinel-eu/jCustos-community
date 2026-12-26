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
package eu.jsentinel.jcustos.oidc.api;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.jwt.api.JoseLimits;
import eu.jsentinel.jcustos.oauth2.api.CallbackResult;
import eu.jsentinel.jcustos.oauth2.api.RequestedAuthentication;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * The inputs an {@code IdTokenValidator} checks an ID token against (V00.78,
 * OIDC Core §3.1.3.7). {@code expectedIssuer} + {@code expectedAudience} are
 * mandatory; the rest enable the optional OIDC checks (nonce, azp, at_hash/c_hash,
 * max_age, acr).
 *
 * <p><strong>Which factory (bridge concept B.1, G17, since 00.86.00).</strong> A callback builds
 * its expectations with {@link #forRequest(String, String, CallbackResult)}: the nonce, the
 * {@code acr_values} and the {@code max_age} come from the state of the request that was actually
 * sent, so an ID token without a requested {@code acr}, with another {@code acr} or with a too old
 * {@code auth_time} is refused. {@link #of(String, String, Optional)} stays for callers that
 * requested neither; it leaves both checks empty, and up to 00.85.00 the callbacks recommended it,
 * so {@code acr_values} and {@code max_age} were never enforced.
 *
 * @param expectedIssuer        the issuer the ID token must carry
 * @param expectedAudience      the client_id the ID token must be addressed to
 * @param expectedNonce         the nonce bound at authorization time, if any
 * @param accessTokenForAtHash  the access token to verify {@code at_hash} against, if any
 * @param codeForCHash          the authorization code to verify {@code c_hash} against, if any
 * @param maxAge                the maximum acceptable age since {@code auth_time}, if any
 * @param requestedAcr          the acceptable {@code acr} values (empty = no acr check)
 * @param clockSkew             the allowed clock skew for time-based checks; not negative and,
 *                              since 00.87.00 (SL184), at most {@link JoseLimits#MAX_CLOCK_SKEW}
 * @since 00.78.00
 */
public record IdTokenExpectations(
    String expectedIssuer,
    String expectedAudience,
    Optional<String> expectedNonce,
    Optional<String> accessTokenForAtHash,
    Optional<String> codeForCHash,
    Optional<Duration> maxAge,
    Set<String> requestedAcr,
    Duration clockSkew) {

  /** OIDC Core §15.1 recommends a small leeway; default 60s if unspecified. */
  public static final Duration DEFAULT_CLOCK_SKEW = Duration.ofSeconds(60);

  public IdTokenExpectations {
    Objects.requireNonNull(expectedIssuer, "expectedIssuer");
    Objects.requireNonNull(expectedAudience, "expectedAudience");
    Objects.requireNonNull(expectedNonce, "expectedNonce");
    Objects.requireNonNull(accessTokenForAtHash, "accessTokenForAtHash");
    Objects.requireNonNull(codeForCHash, "codeForCHash");
    Objects.requireNonNull(maxAge, "maxAge");
    requestedAcr = Set.copyOf(Objects.requireNonNull(requestedAcr, "requestedAcr"));
    Objects.requireNonNull(clockSkew, "clockSkew");
    if (clockSkew.isNegative() || clockSkew.compareTo(JoseLimits.MAX_CLOCK_SKEW) > 0) {
      // SL184 (CWE-613): a wider window keeps an expired ID token valid for that long
      throw new IllegalArgumentException("clockSkew must be between 0 and "
          + JoseLimits.MAX_CLOCK_SKEW + ", was " + clockSkew);
    }
  }

  /**
   * Minimal expectations: issuer + audience + nonce, default skew, no hash/acr/max_age checks.
   * A callback uses {@link #forRequest(String, String, CallbackResult)} instead, which adds the
   * {@code acr} and {@code max_age} checks of the request.
   */
  public static IdTokenExpectations of(String issuer, String audience, Optional<String> nonce) {
    return new IdTokenExpectations(issuer, audience, nonce, Optional.empty(), Optional.empty(),
        Optional.empty(), Set.of(), DEFAULT_CLOCK_SKEW);
  }

  /**
   * The expectations for the ID token of a callback, built from the request that was sent: the
   * nonce and the requested authentication ({@code acr_values}, {@code max_age}) the flow
   * recorded with the state of the request (bridge concept B.1, G17). Default skew, no
   * {@code at_hash}/{@code c_hash} check.
   *
   * @param issuer   the issuer the ID token must carry
   * @param audience the client id the ID token must be addressed to
   * @param result   the outcome of {@code AuthorizationCodeFlow.handleCallback}
   * @return the expectations; with a requested {@code acr_values} the {@code acr} must be one of
   *     them, with a requested {@code max_age} the {@code auth_time} must be present and recent
   *     enough
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static IdTokenExpectations forRequest(String issuer, String audience, CallbackResult result) {
    Objects.requireNonNull(result, "result");
    return forRequest(issuer, audience, result.nonce(), result.requestedAuthentication());
  }

  /**
   * The expectations for an ID token answering a request with the given nonce and requested
   * authentication; for callers that keep the state of a request themselves.
   *
   * @param issuer    the issuer the ID token must carry
   * @param audience  the client id the ID token must be addressed to
   * @param nonce     the nonce sent with the request, if any
   * @param requested the {@code acr_values}/{@code max_age} sent with the request, if any
   * @return the expectations with the default skew and no hash checks
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static IdTokenExpectations forRequest(String issuer, String audience,
                                               Optional<String> nonce,
                                               Optional<RequestedAuthentication> requested) {
    Objects.requireNonNull(requested, "requested");
    return new IdTokenExpectations(issuer, audience, nonce, Optional.empty(), Optional.empty(),
        requested.flatMap(RequestedAuthentication::maxAge),
        requested.map(r -> Set.copyOf(r.acrValues())).orElse(Set.of()),
        DEFAULT_CLOCK_SKEW);
  }

  /**
   * Masks the access token and the authorisation code (JS-SEC-127, CWE-532): the
   * generated {@code toString()} printed both into any log line or exception message that
   * stringified the expectations. The nonce is shown only as present or absent.
   *
   * @return a description without token, code or nonce
   */
  @Override
  public String toString() {
    return "IdTokenExpectations[expectedIssuer=" + expectedIssuer
        + ", expectedAudience=" + expectedAudience
        + ", expectedNonce=" + masked(expectedNonce)
        + ", accessTokenForAtHash=" + masked(accessTokenForAtHash)
        + ", codeForCHash=" + masked(codeForCHash)
        + ", maxAge=" + maxAge.map(Duration::toString).orElse("<none>")
        + ", requestedAcr=" + requestedAcr
        + ", clockSkew=" + clockSkew + "]";
  }

  private static String masked(Optional<String> value) {
    return value.isPresent() ? "***" : "<none>";
  }
}
