package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.jwt.api.AlgorithmAllowList;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.JwtValidator;

import java.net.URI;
import java.time.Duration;

/**
 * V00.76 declarative JWT-validation sub-builder, exposed via {@code .jwt(...)} on
 * {@link CommonJCustosBootstrap}; all three adapter facades inherit it.
 *
 * <p>Two mutually-exclusive shapes:
 * <ul>
 *   <li>{@link #validator(JwtValidator)} — a fully pre-built validator. It must carry its
 *       own claim expectations (issuer, audience, {@code typ}, clock skew); the bootstrap
 *       does not add any.</li>
 *   <li>{@link #jwksUri(URI)} + an algorithm {@link #algorithmProfile(AlgorithmProfile)}
 *       /{@link #algorithmAllowList(AlgorithmAllowList)} (+ {@link #issuer(String)} /
 *       {@link #audience(String...)} / {@link #clockSkew(Duration)} /
 *       {@link #tokenType(String)}) — the bootstrap assembles a Nimbus validator via the
 *       ServiceLoader-discovered {@code JwtValidatorFactory}.</li>
 * </ul>
 * Issuer, audience, clock skew, token type and the algorithm selection belong to the
 * {@code jwksUri} shape. Mixing the two shapes — {@code validator(...)} with any of
 * {@code jwksUri}, {@code algorithmProfile}, {@code algorithmAllowList}, {@code issuer},
 * {@code audience}, {@code clockSkew} or {@code tokenType}, in either order — raises
 * {@link IllegalStateException} ({@code jwt/conflicting-validator-config}) at configuration
 * time, as does mixing a profile and an explicit allow-list
 * ({@code jwt/conflicting-algorithm-config}). Before 00.84.30 only {@code jwksUri} was
 * refused beside a validator; the expectations were recorded and then silently dropped
 * (SB42). A state that still reaches {@code install()} with such a mix is reported as the
 * ERROR {@code jwt/expectations-ignored-with-validator}, and the validator is not installed.
 *
 * <p>Own implementations of this interface must override {@link #tokenType(String)}: its
 * {@code default} is a no-op kept for binary compatibility.
 *
 * @since 00.76.00
 */
public interface JwtBootstrap {

  /**
   * Install a fully pre-built validator. Exclusive with {@link #jwksUri(URI)},
   * {@link #algorithmProfile(AlgorithmProfile)}, {@link #algorithmAllowList(AlgorithmAllowList)},
   * {@link #issuer(String)}, {@link #audience(String...)}, {@link #clockSkew(Duration)} and
   * {@link #tokenType(String)}. The pre-built validator must carry its own
   * {@code ClaimExpectations} (issuer, audience, {@code typ}, clock skew); the bootstrap does
   * not add them.
   *
   * @param validator the pre-built validator
   * @return this builder
   * @throws IllegalStateException {@code jwt/conflicting-validator-config} if a method of the
   *         {@code jwksUri} shape has already been called
   */
  JwtBootstrap validator(JwtValidator validator);

  /** The JWKS endpoint to fetch signing keys from (not allowed together with {@link #validator}). */
  JwtBootstrap jwksUri(URI jwksUri);

  /**
   * Select a named algorithm profile (exclusive with {@link #algorithmAllowList}; not allowed
   * together with {@link #validator}).
   */
  JwtBootstrap algorithmProfile(AlgorithmProfile profile);

  /**
   * Provide an explicit algorithm allow-list (exclusive with {@link #algorithmProfile}; not
   * allowed together with {@link #validator}).
   */
  JwtBootstrap algorithmAllowList(AlgorithmAllowList allowList);

  /** The expected {@code iss} (exact match; not allowed together with {@link #validator}). */
  JwtBootstrap issuer(String expectedIssuer);

  /**
   * The accepted {@code aud} values (any-match; not allowed together with {@link #validator}).
   *
   * <p>SC101 (since 00.87.00): the audience names the resource - this API, as the IdP writes
   * it into the access tokens for the API - and never the OIDC client id of the application.
   * The client id is the {@code aud} of the ID tokens the IdP issues to the application, so
   * with it an ID token of the same issuer passes as a bearer token unless
   * {@link #tokenType(String)} tells the two apart (RFC 8725 §3.12). An audience equal to the
   * client id of a recorded {@code .oidc(...)} or {@code .oauth2(...)} block without
   * {@code .tokenType(...)} is reported as {@code jwt/audience-is-client-id}.
   *
   * @param acceptedAudiences the accepted audiences
   * @return this builder
   */
  JwtBootstrap audience(String... acceptedAudiences);

  /**
   * The clock-skew leeway for {@code exp} / {@code nbf} (default 30s; not allowed together with
   * {@link #validator}).
   *
   * <p>Since 00.87.00 (SL184) the leeway must lie between zero and
   * {@code JoseLimits.MAX_CLOCK_SKEW} (5 minutes); a value outside is refused here, at
   * configuration time, with {@link IllegalArgumentException}. Until then any value was accepted
   * and silently kept expired tokens valid for that long, in every mode.
   *
   * @param leeway the leeway; not negative and at most 5 minutes
   * @return this builder
   * @throws IllegalArgumentException when the leeway is negative or longer than 5 minutes
   */
  JwtBootstrap clockSkew(Duration leeway);

  /**
   * F4 (V00.76.10): the expected {@code typ} header media type (e.g.
   * {@code "at+jwt"}). When set, a token whose {@code typ} header is absent or
   * does not match is rejected (RFC 8725 §3.11, cross-JWT-type confusion).
   * Unset by default — the {@code typ} header is not checked. Not allowed together
   * with {@link #validator}.
   *
   * <p>SC101 (since 00.87.00): set {@code "at+jwt"} where the IdP issues RFC 9068 access
   * tokens; the check then keeps the ID tokens of the same issuer out whatever the audience.
   * Some IdPs issue access tokens with {@code typ} {@code JWT} (Microsoft Entra ID v2, for
   * example); there {@code "at+jwt"} would refuse every real access token, and the audience
   * alone must name the API. Only a type other than the generic {@code JWT} separates the two:
   * ID tokens carry {@code typ} {@code JWT} as well, so {@code .tokenType("JWT")} (or
   * {@code "application/jwt"}) keeps none of them out, and the bootstrap treats it as unset
   * (decision SC101-D2). Unset, the bootstrap reports the INFO {@code jwt/token-type-unset},
   * or {@code jwt/audience-is-client-id} when an accepted audience equals a recorded client id.
   *
   * <p>Added as a {@code default} no-op for backwards compatibility; the in-tree
   * recording bootstrap overrides it. An own implementation of this interface must
   * override it too, or the expected type is dropped without a word.
   *
   * @param tokenType the expected media type
   * @return this builder
   */
  default JwtBootstrap tokenType(String tokenType) {
    return this;
  }
}
