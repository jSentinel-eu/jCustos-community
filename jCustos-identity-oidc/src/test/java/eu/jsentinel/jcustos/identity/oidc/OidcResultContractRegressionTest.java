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
package eu.jsentinel.jcustos.identity.oidc;

/*-
 * #%L
 * jCustos OIDC — Relying-Party identity layer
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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.ClaimExpectations;
import eu.jsentinel.jcustos.jwt.api.ClockSkewPolicy;
import eu.jsentinel.jcustos.jwt.api.JweAlgorithmAllowList;
import eu.jsentinel.jcustos.jwt.api.JwksClient;
import eu.jsentinel.jcustos.jwt.api.JwksRefreshResult;
import eu.jsentinel.jcustos.jwt.api.JwsAlgorithm;
import eu.jsentinel.jcustos.jwt.api.JwtValidationError;
import eu.jsentinel.jcustos.jwt.api.JwtValidator;
import eu.jsentinel.jcustos.jwt.impl.JweUnwrappingJwtValidator;
import eu.jsentinel.jcustos.jwt.impl.NimbusJweDecoder;
import eu.jsentinel.jcustos.jwt.impl.NimbusJwtValidator;
import eu.jsentinel.jcustos.oidc.api.BackChannelLogoutOutcome;
import eu.jsentinel.jcustos.oidc.api.IdTokenExpectations;
import eu.jsentinel.jcustos.oidc.api.IdTokenValidationError;
import eu.jsentinel.jcustos.oidc.api.LogoutTokenValidationError;
import eu.jsentinel.jcustos.oidc.api.ValidatedIdToken;
import eu.jsentinel.jcustos.replay.impl.InMemoryJtiStore;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * SL188 and SL191 in {@code jCustos-identity-oidc}, no mocks: real RSA keys, the real JWE
 * decorator over a real {@link NimbusJwtValidator}, a real {@link InMemorySessionRegistry} and a
 * JDK {@link HttpServer} on loopback as the back-channel-logout endpoint.
 *
 * <ul>
 *   <li>SL188: an anonymous 34-character logout token whose JWE header makes Nimbus throw is
 *       {@code Rejected} (HTTP 400), not an exception (HTTP 500); a composed validator that throws
 *       is contained by both OIDC validators.</li>
 *   <li>SL191: a signed {@code auth_time} outside 1970..9999 is a claim failure, not a
 *       {@code DateTimeException} — with and without a {@code max_age} expectation.</li>
 * </ul>
 */
@DisplayName("OIDC validators keep the Result contract (SL188, SL191)")
class OidcResultContractRegressionTest {

  private static final String ISSUER = "https://op.example.com";
  private static final String CONTENT_TYPE = "Content-Type";
  private static final String CLIENT = "rp-client-1";
  private static final String KID = "k-oidc";
  private static final Instant NOW = Instant.parse("2026-06-27T12:00:00Z");
  /** Header {"alg":"RSA-OAEP-256"} without enc and four empty segments — the shortest trigger. */
  private static final String NO_ENC_TOKEN = "eyJhbGciOiJSU0EtT0FFUC0yNTYifQ....";
  /** The same header with filled segments, so it reaches the JOSE library. */
  private static final String NO_ENC_FILLED = "eyJhbGciOiJSU0EtT0FFUC0yNTYifQ.AAAA.AAAA.AAAA.AAAA";

  private static final RSAKey SIGN_KEY = newKey(KID);
  private static final RSAKey ENC_KEY = newKey("enc");

  private static RSAKey newKey(String kid) {
    try {
      return new RSAKeyGenerator(2048).keyID(kid).generate();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static NimbusJwtValidator jwtValidator() {
    JwksClient keys = new JwksClient() {
      @Override
      public Optional<PublicKey> findKey(String kid, JwsAlgorithm alg) {
        try {
          return KID.equals(kid) ? Optional.of(SIGN_KEY.toRSAPublicKey()) : Optional.empty();
        } catch (Exception e) {
          throw new IllegalStateException(e);
        }
      }

      @Override
      public JwksRefreshResult refreshOnce() {
        return new JwksRefreshResult(1, NOW, Duration.ofMinutes(5), Optional.empty());
      }
    };
    return new NimbusJwtValidator(AlgorithmProfile.STRICT_MODERN.toAllowList(), keys,
        new ClaimExpectations(Optional.of(ISSUER), Set.of(CLIENT), false, false, false, false,
            ClockSkewPolicy.DEFAULT, Optional.empty()),
        () -> NOW);
  }

  private static JwtValidator jweValidator() {
    try {
      RSAPrivateKey key = ENC_KEY.toRSAPrivateKey();
      return new JweUnwrappingJwtValidator(jwtValidator(),
          new NimbusJweDecoder(JweAlgorithmAllowList.defaults()), key);
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static BackChannelLogoutReceiver receiver(JwtValidator jwtValidator) {
    return new BackChannelLogoutReceiver(
        new DefaultLogoutTokenValidator(jwtValidator, ISSUER, CLIENT,
            new InMemoryJtiStore(1000, () -> NOW), () -> NOW),
        new InMemorySessionRegistry());
  }

  // ---- SL188 -----------------------------------------------------------------------------------

  @Test
  @DisplayName("SL188: a JWE header Nimbus throws for is Rejected by the back-channel receiver")
  void receiverRejectsThrowingHeader() {
    BackChannelLogoutReceiver receiver = receiver(jweValidator());
    for (String token : List.of(NO_ENC_TOKEN, NO_ENC_FILLED)) {
      BackChannelLogoutOutcome outcome = assertDoesNotThrow(() -> receiver.receive(token));
      assertInstanceOf(BackChannelLogoutOutcome.Rejected.class, outcome, token);
    }
  }

  @Test
  @DisplayName("SL188: a composed JwtValidator that throws is a JwtInvalid, in logout and ID-token validation")
  void throwingJwtValidatorIsContained() {
    JwtValidator throwing = compact -> {
      throw new IllegalArgumentException("a foreign validator failed");
    };
    BackChannelLogoutOutcome outcome = assertDoesNotThrow(() -> receiver(throwing).receive(NO_ENC_TOKEN));
    LogoutTokenValidationError logoutError =
        assertInstanceOf(BackChannelLogoutOutcome.Rejected.class, outcome).error();
    assertInstanceOf(LogoutTokenValidationError.JwtInvalid.class, logoutError);

    IdTokenValidationError idError = assertDoesNotThrow(() -> new DefaultIdTokenValidator(throwing, () -> NOW)
        .validate(NO_ENC_TOKEN, IdTokenExpectations.of(ISSUER, CLIENT, Optional.empty())))
        .fold(ok -> null, e -> e);
    assertInstanceOf(JwtValidationError.MalformedJwt.class,
        assertInstanceOf(IdTokenValidationError.JwtInvalid.class, idError).cause());
  }

  @Test
  @DisplayName("SL188: end to end, the loopback back-channel endpoint answers 400, not 500")
  void backChannelEndpointAnswers400() throws Exception {
    BackChannelLogoutReceiver receiver = receiver(jweValidator());
    HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/backchannel_logout", exchange -> respond(exchange, receiver));
    server.start();
    try (HttpClient client = HttpClient.newHttpClient()) {
      URI uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/backchannel_logout");
      HttpResponse<String> response = client.send(HttpRequest.newBuilder(uri)
              .header(CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED.mime())
              .POST(HttpRequest.BodyPublishers.ofString("logout_token=" + NO_ENC_TOKEN))
              .build(),
          HttpResponse.BodyHandlers.ofString());
      assertEquals(HttpStatus.BAD_REQUEST.code(), response.statusCode());
    } finally {
      server.stop(0);
    }
  }

  /** The endpoint as a container runs it: an escaping exception becomes a 500. */
  private static void respond(HttpExchange exchange, BackChannelLogoutReceiver receiver) throws IOException {
    int status;
    try {
      String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.US_ASCII);
      String token = URLDecoder.decode(body.substring(body.indexOf('=') + 1), StandardCharsets.UTF_8);
      status = receiver.receive(token) instanceof BackChannelLogoutOutcome.Accepted
          ? HttpStatus.OK.code()
          : HttpStatus.BAD_REQUEST.code();
    } catch (RuntimeException e) {
      status = HttpStatus.INTERNAL_SERVER_ERROR.code();
    }
    exchange.sendResponseHeaders(status, -1);
    try (OutputStream ignored = exchange.getResponseBody()) {
      exchange.close();
    }
  }

  // ---- SL191 -----------------------------------------------------------------------------------

  private static String idToken(long authTime) {
    try {
      JWTClaimsSet claims = new JWTClaimsSet.Builder()
          .issuer(ISSUER).audience(CLIENT).subject("alice")
          .expirationTime(Date.from(NOW.plusSeconds(300)))
          .claim("auth_time", authTime)
          .build();
      SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(KID).build(), claims);
      jwt.sign(new RSASSASigner(SIGN_KEY));
      return jwt.serialize();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static IdTokenExpectations withMaxAge(Duration maxAge) {
    return new IdTokenExpectations(ISSUER, CLIENT, Optional.empty(), Optional.empty(),
        Optional.empty(), Optional.of(maxAge), Set.of(), IdTokenExpectations.DEFAULT_CLOCK_SKEW);
  }

  @Test
  @DisplayName("SL191: a signed auth_time of Long.MAX_VALUE is a claim failure without max_age")
  void hugeAuthTimeWithoutMaxAge() {
    DefaultIdTokenValidator validator = new DefaultIdTokenValidator(jwtValidator(), () -> NOW);
    Result<ValidatedIdToken, IdTokenValidationError> result = assertDoesNotThrow(() ->
        validator.validate(idToken(Long.MAX_VALUE), IdTokenExpectations.of(ISSUER, CLIENT, Optional.empty())));
    assertAuthTimeOutOfRange(result);
  }

  @Test
  @DisplayName("SL191: a signed auth_time of Long.MAX_VALUE or below 0 is a claim failure with max_age")
  void hugeAuthTimeWithMaxAge() {
    DefaultIdTokenValidator validator = new DefaultIdTokenValidator(jwtValidator(), () -> NOW);
    for (long authTime : new long[]{Long.MAX_VALUE, -1L, Long.MIN_VALUE}) {
      assertAuthTimeOutOfRange(assertDoesNotThrow(() ->
          validator.validate(idToken(authTime), withMaxAge(Duration.ofMinutes(10)))));
    }
  }

  @Test
  @DisplayName("SL191 control: a valid auth_time within max_age is still accepted")
  void validAuthTimeAccepted() {
    DefaultIdTokenValidator validator = new DefaultIdTokenValidator(jwtValidator(), () -> NOW);
    Result<ValidatedIdToken, IdTokenValidationError> result =
        validator.validate(idToken(NOW.minusSeconds(60).getEpochSecond()), withMaxAge(Duration.ofMinutes(10)));
    assertTrue(result.isSuccess());
    assertEquals(Optional.of(NOW.minusSeconds(60)), result.fold(ValidatedIdToken::authTime, e -> null));
  }

  private static void assertAuthTimeOutOfRange(Result<ValidatedIdToken, IdTokenValidationError> result) {
    IdTokenValidationError error = result.fold(ok -> null, e -> e);
    JwtValidationError cause = assertInstanceOf(IdTokenValidationError.JwtInvalid.class, error).cause();
    assertEquals("claims/auth-time-out-of-range", cause.code());
  }
}
