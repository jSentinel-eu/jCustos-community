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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.jwt.api.JwtValidationError;
import eu.jsentinel.jcustos.jwt.api.ValidatedJwt;
import eu.jsentinel.jcustos.jwt.api.JwtValidator;
import eu.jsentinel.jcustos.oidc.api.IdTokenExpectations;
import eu.jsentinel.jcustos.oidc.api.IdTokenValidationError;
import eu.jsentinel.jcustos.oidc.api.IdTokenValidator;
import eu.jsentinel.jcustos.oidc.api.ValidatedIdToken;
import eu.jsentinel.jcustos.util.json.BoundedJson;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * The default OIDC {@link IdTokenValidator} (V00.78). Per the A.0 review-gate it
 * <em>composes</em> a V00.76 {@link JwtValidator} (the Nimbus impl is {@code final})
 * rather than subtyping it: the JWT-standard validation (signature / exp / iss /
 * aud) runs first, then the OIDC Core §3.1.3.7 checks layer on top —
 * {@code nonce}, {@code azp}, {@code at_hash} / {@code c_hash} (§3.1.3.6),
 * {@code auth_time} vs {@code max_age}, and {@code acr}. No JOSE library is
 * imported here; the hash checks use the JDK {@link MessageDigest}.
 */
public final class DefaultIdTokenValidator implements IdTokenValidator {

  private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();

  private final JwtValidator jwtValidator;
  private final Supplier<Instant> clock;

  public DefaultIdTokenValidator(JwtValidator jwtValidator) {
    this(jwtValidator, Instant::now);
  }

  public DefaultIdTokenValidator(JwtValidator jwtValidator, Supplier<Instant> clock) {
    this.jwtValidator = Objects.requireNonNull(jwtValidator, "jwtValidator");
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  @Override
  public Result<ValidatedIdToken, IdTokenValidationError> validate(
      String compactIdToken, IdTokenExpectations expectations) {
    Objects.requireNonNull(compactIdToken, "compactIdToken");
    Objects.requireNonNull(expectations, "expectations");
    try {
      return validateChecked(compactIdToken, expectations);
    } catch (ArithmeticException | DateTimeException e) {
      // SL191 (CWE-248): back-stop for the Result contract — every time value read below is
      // range-checked, so a future claim that slips past that rule still ends in the error channel.
      return Result.failure(new IdTokenValidationError.JwtInvalid(new JwtValidationError.ClaimInvalid(
          "claims/time-out-of-range", "a time claim is not usable")));
    }
  }

  private Result<ValidatedIdToken, IdTokenValidationError> validateChecked(
      String compactIdToken, IdTokenExpectations expectations) {

    // 1. JWT-standard validation (signature, exp, iss, aud) via the composed SPI. SL188
    // (CWE-248, CWE-755): a composed validator that throws ends in the error channel.
    Result<ValidatedJwt, JwtValidationError> jwtResult;
    try {
      jwtResult = jwtValidator.validate(compactIdToken);
    } catch (RuntimeException e) {
      return Result.failure(new IdTokenValidationError.JwtInvalid(
          new JwtValidationError.MalformedJwt("id token could not be validated")));
    }
    Optional<ValidatedJwt> ok = jwtResult.toOptional();
    if (ok.isEmpty()) {
      return Result.failure(new IdTokenValidationError.JwtInvalid(
          jwtResult.fold(v -> null, e -> e)));
    }
    ValidatedJwt jwt = ok.get();

    // 1b. OIDC-layer iss/aud backstop (JS-SEC-007 / CWE-287): enforce the
    // mandatory issuer + audience here, independently of the composed
    // JwtValidator's ClaimExpectations, so an id_token minted for another
    // client (or a mis-wired validator) cannot pass.
    if (jwt.issuer().isEmpty()
        || !jwt.issuer().get().equals(expectations.expectedIssuer())) {
      return Result.failure(new IdTokenValidationError.IssuerMismatch());
    }
    List<String> audiences = jwt.audience().orElse(List.of());
    if (!audiences.contains(expectations.expectedAudience())) {
      return Result.failure(new IdTokenValidationError.AudienceMismatch());
    }
    Optional<String> azp = jwt.claim("azp", String.class);

    // 2. nonce — must equal the value bound at authorization time.
    if (expectations.expectedNonce().isPresent()) {
      Optional<String> nonce = jwt.claim("nonce", String.class);
      // R-EXIT: constant-time compare (consistency with the hash checks); a missing
      // nonce claim is rejected.
      if (nonce.isEmpty()
          || !constantTimeEquals(expectations.expectedNonce().get(), nonce.get())) {
        return Result.failure(new IdTokenValidationError.NonceMismatch());
      }
    }

    // 3. azp — required when aud has multiple entries or azp is present; must match the client.
    if (audiences.size() > 1 || azp.isPresent()) {
      if (!azp.equals(Optional.of(expectations.expectedAudience()))) {
        return Result.failure(new IdTokenValidationError.AuthorizedPartyInvalid());
      }
    }

    // 4. at_hash — OIDC Core §3.1.3.6.
    if (expectations.accessTokenForAtHash().isPresent()) {
      Optional<String> atHash = jwt.claim("at_hash", String.class);
      String expected = leftHalfHash(expectations.accessTokenForAtHash().get(), jwt.header().alg());
      if (expected == null || atHash.isEmpty() || !constantTimeEquals(expected, atHash.get())) {
        return Result.failure(new IdTokenValidationError.AccessTokenHashMismatch());
      }
    }

    // 5. c_hash — same construction over the authorization code (hybrid flow; SPI-ready).
    if (expectations.codeForCHash().isPresent()) {
      Optional<String> cHash = jwt.claim("c_hash", String.class);
      String expected = leftHalfHash(expectations.codeForCHash().get(), jwt.header().alg());
      if (expected == null || cHash.isEmpty() || !constantTimeEquals(expected, cHash.get())) {
        return Result.failure(new IdTokenValidationError.CodeHashMismatch());
      }
    }

    // 6. auth_time vs max_age — re-authentication freshness. RF15: the deadline saturates at
    // Instant.MIN for a max_age that reaches back further than an Instant can (such as the
    // Long.MAX_VALUE seconds of an unlimited @OidcAuthenticated maxAge) instead of throwing a
    // DateTimeException out of the callback; a missing auth_time is still refused. SL191
    // (CWE-190, CWE-248): RF15 covered the deadline only — the auth_time claim itself is read with
    // a range check too, so a signed auth_time outside 1970..9999 is a claim failure, with or
    // without a max_age expectation (the value is handed out in ValidatedIdToken either way).
    Result<Optional<Instant>, IdTokenValidationError> authTimeClaim = epochSecondClaim(jwt, "auth_time");
    if (authTimeClaim.isFailure()) {
      return Result.failure(authTimeClaim.fold(v -> null, e -> e));
    }
    Optional<Instant> authTime = authTimeClaim.toOptional().flatMap(v -> v);
    if (expectations.maxAge().isPresent()) {
      Duration maxAge = expectations.maxAge().get();
      Instant deadline = saturatingMinus(
          saturatingMinus(clock.get(), maxAge), expectations.clockSkew());
      if (authTime.isEmpty() || authTime.get().isBefore(deadline)) {
        return Result.failure(new IdTokenValidationError.AuthTimeStale());
      }
    }

    // 7. acr — must be one of the requested authentication-context classes.
    Optional<String> acr = jwt.claim("acr", String.class);
    if (!expectations.requestedAcr().isEmpty()
        && (acr.isEmpty() || !expectations.requestedAcr().contains(acr.get()))) {
      return Result.failure(new IdTokenValidationError.AcrUnsatisfied());
    }

    return Result.success(new ValidatedIdToken(
        jwt,
        jwt.claim("nonce", String.class),
        authTime,
        acr,
        amr(jwt),
        azp,
        jwt.claim("session_state", String.class)));
  }

  /**
   * {@code instant} minus {@code amount}, saturated at {@link Instant#MIN} (or {@link Instant#MAX}
   * for a negative {@code amount}) where the exact result lies outside the range of an
   * {@link Instant}. Every value inside the range is computed exactly, so the freshness check
   * stays as strict as before for every representable deadline.
   */
  static Instant saturatingMinus(Instant instant, Duration amount) {
    if (amount.isNegative()) {
      // between(MAX, instant) is <= 0: an amount below it would carry the result past MAX
      return amount.compareTo(Duration.between(Instant.MAX, instant)) < 0
          ? Instant.MAX
          : instant.minus(amount);
    }
    return amount.compareTo(Duration.between(Instant.MIN, instant)) > 0
        ? Instant.MIN
        : instant.minus(amount);
  }

  /** OIDC §3.1.3.6: base64url(left-most half of HASH(ascii(value))), hash chosen by the JWS alg. */
  private static String leftHalfHash(String value, String alg) {
    String digestName = switch (alg) {
      case "RS256", "ES256", "PS256", "HS256" -> "SHA-256";
      case "RS384", "ES384", "PS384", "HS384" -> "SHA-384";
      case "RS512", "ES512", "PS512", "HS512", "EdDSA" -> "SHA-512";
      default -> null;
    };
    if (digestName == null) {
      return null;
    }
    try {
      byte[] digest = MessageDigest.getInstance(digestName)
          .digest(value.getBytes(StandardCharsets.US_ASCII));
      return B64URL.encodeToString(Arrays.copyOfRange(digest, 0, digest.length / 2));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(digestName + " unavailable", e);
    }
  }

  /**
   * SL191: a numeric epoch-second claim, range-checked before {@link Instant#ofEpochSecond(long)}
   * (which throws beyond {@link Instant#MAX}). Absent or non-numeric is empty, as before; a
   * fraction is truncated, as before (RFC 7519 §2 permits a non-integer NumericDate); a value
   * outside {@code 1970..9999} is a {@code claims/<name>-out-of-range} claim failure.
   */
  private static Result<Optional<Instant>, IdTokenValidationError> epochSecondClaim(
      ValidatedJwt jwt, String name) {
    Object value = jwt.claims().get(name);
    if (!(value instanceof Number n)) {
      return Result.success(Optional.empty());
    }
    long seconds = n.longValue();
    if (!BoundedJson.isEpochSecondInRange(seconds)) {
      return Result.failure(new IdTokenValidationError.JwtInvalid(new JwtValidationError.ClaimInvalid(
          "claims/" + name.replace('_', '-') + "-out-of-range", name + " is not a usable epoch second")));
    }
    return Result.success(Optional.of(Instant.ofEpochSecond(seconds)));
  }

  private static List<String> amr(ValidatedJwt jwt) {
    Object value = jwt.claims().get("amr");
    if (value instanceof List<?> list) {
      List<String> out = new ArrayList<>(list.size());
      for (Object o : list) {
        if (o instanceof String s) {
          out.add(s);
        }
      }
      return List.copyOf(out);
    }
    return List.of();
  }

  private static boolean constantTimeEquals(String a, String b) {
    return MessageDigest.isEqual(
        a.getBytes(StandardCharsets.US_ASCII), b.getBytes(StandardCharsets.US_ASCII));
  }
}
