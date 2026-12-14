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
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * The per-authorization-request state held between the redirect and the callback
 * (V00.77): the PKCE verifier, an optional OIDC nonce (V00.78 uses it), an
 * optional resume target and a creation timestamp for TTL enforcement. The PKCE
 * verifier value is masked in {@link #toString()}.
 *
 * @param pkceVerifier the PKCE {@code code_verifier} bound to this {@code state}
 * @param nonce        the OIDC {@code nonce}, if any (unused in V00.77)
 * @param resumeTarget where to send the user after a successful login, if any
 * @param extra        opaque caller key/value extras; the authorisation-code flow keeps the
 *                     issuer a request was sent to under {@link #EXTRA_EXPECTED_ISSUER} and the
 *                     requested authentication under {@link #EXTRA_REQUESTED_ACR_VALUES} and
 *                     {@link #EXTRA_REQUESTED_MAX_AGE}
 * @param createdAt    when this entry was created (for TTL)
 * @since 00.77.00
 */
public record StateEntry(
    String pkceVerifier,
    Optional<String> nonce,
    Optional<URI> resumeTarget,
    Map<String, String> extra,
    Instant createdAt) {

  /**
   * The {@link #extra()} key under which the authorisation-code flow records the issuer an
   * authorisation request was sent to (JS-SEC-150, CWE-346). Kept in {@code extra} rather than in
   * a new record component so that persistent {@link StateStore} implementations keep their
   * storage format.
   *
   * @since 00.84.00
   */
  public static final String EXTRA_EXPECTED_ISSUER = "jcustos.expected-issuer";

  /**
   * The {@link #extra()} key under which the authorisation-code flow records the
   * {@code acr_values} a request sent, space-separated as on the wire (bridge concept B.1, G17).
   * Kept in {@code extra} for the reason given at {@link #EXTRA_EXPECTED_ISSUER}.
   *
   * @see #requestedAuthentication()
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final String EXTRA_REQUESTED_ACR_VALUES = "jcustos.requested-acr-values";

  /**
   * The {@link #extra()} key under which the authorisation-code flow records the {@code max_age}
   * a request sent, in seconds (bridge concept B.1, G17).
   *
   * @see #requestedAuthentication()
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final String EXTRA_REQUESTED_MAX_AGE = "jcustos.requested-max-age";

  /**
   * Validates the components.
   *
   * @throws IllegalArgumentException since 00.86.00, when {@code extra} carries a malformed
   *                                  requested authentication ({@link #EXTRA_REQUESTED_ACR_VALUES},
   *                                  {@link #EXTRA_REQUESTED_MAX_AGE}): a state whose request
   *                                  cannot be read must not pass as one without requirements
   */
  public StateEntry {
    Objects.requireNonNull(pkceVerifier, "pkceVerifier");
    Objects.requireNonNull(nonce, "nonce");
    Objects.requireNonNull(resumeTarget, "resumeTarget");
    extra = Map.copyOf(Objects.requireNonNull(extra, "extra"));
    Objects.requireNonNull(createdAt, "createdAt");
    RequestedAuthentication.fromStateExtra(extra, createdAt);
  }

  /**
   * @return the issuer the authorisation request of this state was sent to, if the flow recorded
   *         one (JS-SEC-150)
   * @since 00.84.00
   */
  public Optional<String> expectedIssuer() {
    return Optional.ofNullable(extra.get(EXTRA_EXPECTED_ISSUER));
  }

  /**
   * What the authorisation request of this state asked of the authentication - its
   * {@code acr_values} and {@code max_age} - read from {@link #extra()}, with {@link #createdAt()}
   * as the time of the request. The callback builds its ID-token expectations from it
   * ({@code IdTokenExpectations.forRequest(...)}).
   *
   * @return the requested authentication, or empty when the request asked for neither
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public Optional<RequestedAuthentication> requestedAuthentication() {
    return RequestedAuthentication.fromStateExtra(extra, createdAt);
  }

  @Override
  public String toString() {
    return "StateEntry[pkceVerifier=***, nonce=" + (nonce.isPresent() ? "***" : "<none>")
        + ", resumeTarget=" + resumeTarget.map(URI::toString).orElse("<none>")
        + ", createdAt=" + createdAt + "]";
  }
}
