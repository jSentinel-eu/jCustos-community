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
package eu.jsentinel.jcustos.oauth2;

/*-
 * #%L
 * jCustos OAuth2 — RP flows (token endpoint, auth-code, refresh, device)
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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.jwt.api.JwtSigner;
import eu.jsentinel.jcustos.jwt.api.JwtSigningKey;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Builds a JWT-Secured Authorization Request object (V00.79, RFC 9101 §3): the
 * authorization-request parameters are signed into a JWT (the {@code request} object) so
 * the authorization server can verify integrity + authenticity before the user-agent is
 * involved. Reuses the V00.77 {@link JwtSigner} SPI — the request object is signed with
 * the asymmetric, allow-listed algorithm of {@link JwtSigningKey} (never {@code none}).
 * Per §3 the JWT carries {@code iss = client_id} and {@code aud = }authorization-server.
 *
 * <p><strong>Lifetime, identifier and type (SL182, CWE-294, CWE-345, since 00.87.00).</strong>
 * Every request object carries {@code iat} and {@code nbf} (the time of signing), {@code exp}
 * (the time of signing plus the lifetime, {@link #DEFAULT_LIFETIME} unless configured, at most
 * {@link #MAX_LIFETIME}) as epoch seconds, and a random {@code jti} of 128 bits, as RFC 9101
 * §10.8 and the FAPI profiles ask. Its {@code typ} header is {@link #REQUEST_OBJECT_TYPE}
 * ({@code oauth-authz-req+jwt}), so an authorisation server can tell it from a
 * {@code private_key_jwt} client assertion of the same key (RFC 8725 §3.11). Up to 00.86.00 the
 * object had neither lifetime nor identifier - a copy read from a browser history or an access
 * log stayed valid as long as the key - and carried the general type {@code JWT}. The
 * {@link JwtSigner} must implement {@link JwtSigner#sign(Map, JwtSigningKey, String)}; the
 * shipped {@code NimbusJwtSigner} does.
 *
 * <p>The claims this class sets are reserved: parameters named {@code iss}, {@code aud},
 * {@code exp}, {@code nbf}, {@code iat}, {@code jti} or {@code sub}, and a {@code client_id} other
 * than the configured one, are refused with {@link IllegalArgumentException}. So are
 * {@code request} and {@code request_uri}, which a request object must not contain (RFC 9101
 * §4; SC071, since 00.87.00).
 *
 * <p>Prefer pushed authorisation requests ({@code request_uri}, RFC 9126) to sending the object
 * through the browser. If the authorisation server does not check the {@code typ} header, do not
 * sign request objects with the key of the {@code private_key_jwt} client authentication.
 *
 * @since 00.79.20
 */
@ExperimentalJCustosApi
public final class AuthorizationRequestSigner {

  /**
   * The {@code typ} header of a request object (RFC 9101 §10.8).
   *
   * @since 00.87.00
   */
  public static final String REQUEST_OBJECT_TYPE = "oauth-authz-req+jwt";

  /**
   * The lifetime of a request object unless configured: 60 seconds.
   *
   * @since 00.87.00
   */
  public static final Duration DEFAULT_LIFETIME = Duration.ofSeconds(60);

  /**
   * The longest lifetime a request object may be given: 10 minutes.
   *
   * @since 00.87.00
   */
  public static final Duration MAX_LIFETIME = Duration.ofMinutes(10);

  private static final String CLAIM_CLIENT_ID = "client_id";
  private static final String CLAIM_ISSUER = "iss";
  private static final String CLAIM_AUDIENCE = "aud";
  private static final String CLAIM_EXPIRES = "exp";
  private static final String CLAIM_NOT_BEFORE = "nbf";
  private static final String CLAIM_ISSUED_AT = "iat";
  private static final String CLAIM_JWT_ID = "jti";
  // The claims the signer sets itself are reserved; so is sub. SC071: request and request_uri
  // must not appear inside a request object (RFC 9101 section 4).
  private static final Set<String> RESERVED_CLAIMS = Set.of(CLAIM_ISSUER, CLAIM_AUDIENCE,
      CLAIM_EXPIRES, CLAIM_NOT_BEFORE, CLAIM_ISSUED_AT, CLAIM_JWT_ID, "sub", "request",
      "request_uri");
  private static final int JTI_BYTES = 16;
  private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
  private static final SecureRandom RANDOM = new SecureRandom();

  private final JwtSigner signer;
  private final JwtSigningKey key;
  private final String clientId;
  private final Clock clock;
  private final Duration lifetime;

  /**
   * A signer with the system clock and {@link #DEFAULT_LIFETIME}.
   *
   * @param signer   the JWS signer; must support {@link JwtSigner#sign(Map, JwtSigningKey, String)}
   * @param key      the signing key
   * @param clientId the client id, non-blank
   */
  public AuthorizationRequestSigner(JwtSigner signer, JwtSigningKey key, String clientId) {
    this(signer, key, clientId, Clock.systemUTC(), DEFAULT_LIFETIME);
  }

  /**
   * A signer with its own clock and lifetime.
   *
   * @param signer   the JWS signer; must support {@link JwtSigner#sign(Map, JwtSigningKey, String)}
   * @param key      the signing key
   * @param clientId the client id, non-blank
   * @param clock    the clock for {@code iat}, {@code nbf} and {@code exp}
   * @param lifetime the lifetime of a request object; positive, at most {@link #MAX_LIFETIME}
   * @throws IllegalArgumentException for a blank client id or a lifetime outside the range
   * @since 00.87.00
   */
  public AuthorizationRequestSigner(JwtSigner signer, JwtSigningKey key, String clientId,
                                    Clock clock, Duration lifetime) {
    this.signer = Objects.requireNonNull(signer, "signer");
    this.key = Objects.requireNonNull(key, "key");
    this.clientId = Objects.requireNonNull(clientId, "clientId");
    if (clientId.isBlank()) {
      throw new IllegalArgumentException("clientId must not be blank");
    }
    this.clock = Objects.requireNonNull(clock, "clock");
    Objects.requireNonNull(lifetime, "lifetime");
    if (lifetime.isNegative() || lifetime.isZero() || lifetime.compareTo(MAX_LIFETIME) > 0) {
      throw new IllegalArgumentException(
          "lifetime must be positive and at most " + MAX_LIFETIME + ", was " + lifetime);
    }
    this.lifetime = lifetime;
  }

  /**
   * Signs {@code authorizationRequestParams} into a compact JWS {@code request} object
   * for {@code audience} (the authorization server's issuer identifier), with {@code iss},
   * {@code aud}, {@code client_id}, {@code iat}, {@code nbf}, {@code exp} and {@code jti} and the
   * header {@code typ: oauth-authz-req+jwt}.
   *
   * @param authorizationRequestParams the authorisation-request parameters
   * @param audience                   the issuer identifier of the authorisation server
   * @return the compact JWS
   * @throws IllegalArgumentException      if a parameter has a reserved name, or a
   *                                       {@code client_id} other than the configured one
   * @throws UnsupportedOperationException if the signer cannot set the {@code typ} header
   */
  public String sign(Map<String, String> authorizationRequestParams, String audience) {
    Objects.requireNonNull(authorizationRequestParams, "authorizationRequestParams");
    Objects.requireNonNull(audience, "audience");
    for (Map.Entry<String, String> param : authorizationRequestParams.entrySet()) {
      if (RESERVED_CLAIMS.contains(param.getKey())) {
        throw new IllegalArgumentException(
            "the request object claim " + param.getKey() + " is set by the signer");
      }
      if (CLAIM_CLIENT_ID.equals(param.getKey()) && !clientId.equals(param.getValue())) {
        throw new IllegalArgumentException("client_id differs from the configured client");
      }
    }
    Instant now = clock.instant();
    Map<String, Object> claims = new LinkedHashMap<>(authorizationRequestParams);
    claims.put(CLAIM_ISSUER, clientId);
    claims.put(CLAIM_AUDIENCE, audience);
    claims.put(CLAIM_CLIENT_ID, clientId);
    claims.put(CLAIM_ISSUED_AT, now.getEpochSecond());
    claims.put(CLAIM_NOT_BEFORE, now.getEpochSecond());
    claims.put(CLAIM_EXPIRES, now.plus(lifetime).getEpochSecond());
    claims.put(CLAIM_JWT_ID, newJti());
    return signer.sign(claims, key, REQUEST_OBJECT_TYPE);
  }

  private static String newJti() {
    byte[] nonce = new byte[JTI_BYTES];
    RANDOM.nextBytes(nonce);
    return B64.encodeToString(nonce);
  }
}
