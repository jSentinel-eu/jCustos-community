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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.ClaimExpectations;
import eu.jsentinel.jcustos.jwt.api.ClockSkewPolicy;
import eu.jsentinel.jcustos.jwt.api.JwksClient;
import eu.jsentinel.jcustos.jwt.api.JwksRefreshResult;
import eu.jsentinel.jcustos.jwt.api.JwsAlgorithm;
import eu.jsentinel.jcustos.jwt.api.JwtSigner;
import eu.jsentinel.jcustos.jwt.api.JwtSigningKey;
import eu.jsentinel.jcustos.jwt.api.JwtValidationError;
import eu.jsentinel.jcustos.jwt.api.ValidatedJwt;
import eu.jsentinel.jcustos.jwt.impl.NimbusJwtSigner;
import eu.jsentinel.jcustos.jwt.impl.NimbusJwtValidator;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * No-mock JAR: a real RSA key signs the request object via the V00.77
 * {@link NimbusJwtSigner}, and the real {@link NimbusJwtValidator} verifies it. Proves
 * the signed {@code request} object carries the authorization-request params plus
 * {@code iss}/{@code aud}/{@code client_id} and verifies under the client's public key
 * (RFC 9101).
 */
@DisplayName("JAR — AuthorizationRequestSigner (RFC 9101)")
class AuthorizationRequestSignerTest {

  private static final String CLIENT = "rp-client";
  private static final String AUD = "https://op.example.com";
  private static final String KID = "jar-1";
  private static final Instant NOW = Instant.parse("2026-06-27T12:00:00Z");

  private final RSAKey rsa = newKey();

  private static RSAKey newKey() {
    try {
      return new RSAKeyGenerator(2048).keyID(KID).generate();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static final Duration LIFETIME = Duration.ofSeconds(90);
  private static final Map<String, String> PARAMS = Map.of("response_type", "code",
      "scope", "openid", "redirect_uri", "https://rp.example.com/cb");

  private JwtSigningKey signingKey() throws Exception {
    return new JwtSigningKey(rsa.toRSAPrivateKey(), JwsAlgorithm.RS256, Optional.of(KID));
  }

  private AuthorizationRequestSigner fixedClockSigner() throws Exception {
    return new AuthorizationRequestSigner(new NimbusJwtSigner(), signingKey(), CLIENT,
        Clock.fixed(NOW, ZoneOffset.UTC), LIFETIME);
  }

  private JwksClient keys() {
    return new JwksClient() {
      @Override
      public Optional<PublicKey> findKey(String kid, JwsAlgorithm alg) {
        try {
          return KID.equals(kid) ? Optional.of(rsa.toRSAPublicKey()) : Optional.empty();
        } catch (Exception e) {
          throw new IllegalStateException(e);
        }
      }

      @Override
      public JwksRefreshResult refreshOnce() {
        return new JwksRefreshResult(1, NOW, Duration.ofMinutes(5), Optional.empty());
      }
    };
  }

  private NimbusJwtValidator validator(Optional<String> expectedTyp, Instant now) {
    ClaimExpectations expectations = new ClaimExpectations(
        Optional.of(CLIENT), Set.of(AUD), true, true, true, true,
        ClockSkewPolicy.DEFAULT, expectedTyp);
    return new NimbusJwtValidator(AlgorithmProfile.STRICT_MODERN.toAllowList(), keys(),
        expectations, () -> now);
  }

  private static String headerJson(String compact) {
    return new String(Base64.getUrlDecoder().decode(compact.substring(0, compact.indexOf('.'))),
        StandardCharsets.UTF_8);
  }

  @Test
  @DisplayName("SL182: the header carries typ oauth-authz-req+jwt; a JWT-typed validator refuses it")
  void requestObjectIsTyped() throws Exception {
    String requestObject = fixedClockSigner().sign(PARAMS, AUD);

    assertTrue(headerJson(requestObject).contains("\"typ\":\"oauth-authz-req+jwt\""),
        headerJson(requestObject));
    assertTrue(validator(Optional.of(AuthorizationRequestSigner.REQUEST_OBJECT_TYPE), NOW)
        .validate(requestObject).toOptional().isPresent(), "the typed validator accepts it");
    JwtValidationError refused = validator(Optional.of("JWT"), NOW).validate(requestObject)
        .fold(ok -> null, e -> e);
    assertTrue(refused != null, "a validator expecting typ JWT must refuse the request object");
  }

  @Test
  @DisplayName("SL182: iat, nbf and exp are numeric; exp - iat is the lifetime; nbf == iat")
  void requestObjectHasLifetime() throws Exception {
    String requestObject = fixedClockSigner().sign(PARAMS, AUD);
    validator(Optional.empty(), NOW).validate(requestObject).getOrThrow();

    String payload = payloadJson(requestObject);
    long iat = numericClaim(payload, "iat");
    long nbf = numericClaim(payload, "nbf");
    long exp = numericClaim(payload, "exp");
    assertEquals(NOW.getEpochSecond(), iat);
    assertEquals(iat, nbf);
    assertEquals(LIFETIME.getSeconds(), exp - iat);
  }

  private static String payloadJson(String compact) {
    String[] parts = compact.split("\\.");
    return new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
  }

  /** The claim as a JSON number on the wire; fails for a string or a missing claim. */
  private static long numericClaim(String payloadJson, String name) {
    java.util.regex.Matcher m = java.util.regex.Pattern
        .compile("\"" + name + "\":(\\d+)[,}]").matcher(payloadJson);
    assertTrue(m.find(), name + " is not a JSON number in " + payloadJson);
    return Long.parseLong(m.group(1));
  }

  @Test
  @DisplayName("SL182: the default lifetime is 60 seconds")
  void defaultLifetime() throws Exception {
    AuthorizationRequestSigner signer = new AuthorizationRequestSigner(new NimbusJwtSigner(),
        signingKey(), CLIENT);
    String payload = payloadJson(signer.sign(PARAMS, AUD));
    assertEquals(AuthorizationRequestSigner.DEFAULT_LIFETIME.getSeconds(),
        numericClaim(payload, "exp") - numericClaim(payload, "iat"));
  }

  @Test
  @DisplayName("SL182: two objects with the same parameters carry different jti values")
  void jtiIsFresh() throws Exception {
    AuthorizationRequestSigner signer = fixedClockSigner();
    NimbusJwtValidator validator = validator(Optional.empty(), NOW);
    String first = validator.validate(signer.sign(PARAMS, AUD)).getOrThrow().claim("jti", String.class)
        .orElseThrow();
    String second = validator.validate(signer.sign(PARAMS, AUD)).getOrThrow().claim("jti", String.class)
        .orElseThrow();
    assertNotEquals(first, second);
    assertTrue(Base64.getUrlDecoder().decode(first).length >= 16, "jti has at least 128 bits");
  }

  @Test
  @DisplayName("SL182: past its lifetime plus the clock skew the request object is refused")
  void expiredRequestObjectIsRefused() throws Exception {
    String requestObject = fixedClockSigner().sign(PARAMS, AUD);
    Instant later = NOW.plus(LIFETIME).plus(ClockSkewPolicy.DEFAULT.leeway()).plusSeconds(1);

    JwtValidationError error = validator(Optional.empty(), later).validate(requestObject)
        .fold(ok -> null, e -> e);

    assertInstanceOf(JwtValidationError.Expired.class, error);
  }

  @Test
  @DisplayName("SL182, SC071: reserved claims, request, request_uri and a foreign client_id are refused with IllegalArgumentException")
  void reservedClaimsAreRefused() throws Exception {
    AuthorizationRequestSigner signer = fixedClockSigner();
    for (String reserved : List.of("sub", "exp", "jti", "iss", "aud", "nbf", "iat",
        "request", "request_uri")) {
      assertThrows(IllegalArgumentException.class,
          () -> signer.sign(Map.of("response_type", "code", reserved, "1"), AUD), reserved);
    }
    assertThrows(IllegalArgumentException.class,
        () -> signer.sign(Map.of("client_id", "other-client"), AUD));
    validator(Optional.empty(), NOW).validate(signer.sign(Map.of("client_id", CLIENT), AUD))
        .getOrThrow();
  }

  @Test
  @DisplayName("SL182: a lifetime that is not positive or longer than 10 minutes is refused")
  void lifetimeIsBounded() throws Exception {
    JwtSigningKey key = signingKey();
    Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
    for (Duration bad : List.of(Duration.ZERO, Duration.ofSeconds(-1),
        AuthorizationRequestSigner.MAX_LIFETIME.plusSeconds(1))) {
      assertThrows(IllegalArgumentException.class,
          () -> new AuthorizationRequestSigner(new NimbusJwtSigner(), key, CLIENT, clock, bad));
    }
    new AuthorizationRequestSigner(new NimbusJwtSigner(), key, CLIENT, clock,
        AuthorizationRequestSigner.MAX_LIFETIME);
  }

  @Test
  @DisplayName("SL182: NimbusJwtSigner without a type still signs typ JWT; a signer without typ support is refused")
  void untypedSigningIsUnchanged() throws Exception {
    String compact = new NimbusJwtSigner().sign(Map.of("iss", CLIENT), signingKey());
    assertTrue(headerJson(compact).contains("\"typ\":\"JWT\""), headerJson(compact));

    JwtSigner legacy = (claims, key) -> "legacy";
    AuthorizationRequestSigner signer = new AuthorizationRequestSigner(legacy, signingKey(), CLIENT);
    assertThrows(UnsupportedOperationException.class, () -> signer.sign(PARAMS, AUD));
  }

  @Test
  @DisplayName("the signed request object verifies and carries the request params + iss/aud")
  void signedRequestVerifies() throws Exception {
    JwtSigningKey key = new JwtSigningKey(rsa.toRSAPrivateKey(), JwsAlgorithm.RS256, Optional.of(KID));
    AuthorizationRequestSigner signer = new AuthorizationRequestSigner(new NimbusJwtSigner(), key, CLIENT);

    String requestObject = signer.sign(
        Map.of("response_type", "code", "scope", "openid profile", "redirect_uri",
            "https://rp.example.com/cb", "state", "xyz"),
        AUD);

    JwksClient keys = new JwksClient() {
      @Override
      public Optional<PublicKey> findKey(String kid, JwsAlgorithm alg) {
        try {
          return KID.equals(kid) ? Optional.of(rsa.toRSAPublicKey()) : Optional.empty();
        } catch (Exception e) {
          throw new IllegalStateException(e);
        }
      }

      @Override
      public JwksRefreshResult refreshOnce() {
        return new JwksRefreshResult(1, NOW, Duration.ofMinutes(5), Optional.empty());
      }
    };
    ClaimExpectations expectations = new ClaimExpectations(
        Optional.of(CLIENT), Set.of(AUD), false, false, false, false,
        ClockSkewPolicy.DEFAULT, Optional.empty());
    // the three-argument constructor signs with the system clock (SL182: iat, nbf, exp)
    NimbusJwtValidator validator = new NimbusJwtValidator(
        AlgorithmProfile.STRICT_MODERN.toAllowList(), keys, expectations, Instant::now);

    ValidatedJwt jwt = validator.validate(requestObject).getOrThrow();
    assertEquals("code", jwt.claim("response_type", String.class).orElse(null));
    assertEquals("openid profile", jwt.claim("scope", String.class).orElse(null));
    assertEquals(CLIENT, jwt.claim("client_id", String.class).orElse(null));
    assertEquals(CLIENT, jwt.issuer().orElse(null));
    assertTrue(jwt.audience().orElse(java.util.List.of()).contains(AUD));
  }
}
