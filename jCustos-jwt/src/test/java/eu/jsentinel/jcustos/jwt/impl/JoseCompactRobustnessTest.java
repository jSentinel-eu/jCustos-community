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
package eu.jsentinel.jcustos.jwt.impl;

/*-
 * #%L
 * jCustos JWT — standardized JWT validation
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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.ClaimExpectations;
import eu.jsentinel.jcustos.jwt.api.ClockSkewPolicy;
import eu.jsentinel.jcustos.jwt.api.JoseLimits;
import eu.jsentinel.jcustos.jwt.api.JweAlgorithmAllowList;
import eu.jsentinel.jcustos.jwt.api.JweDecoder;
import eu.jsentinel.jcustos.jwt.api.JweDecodingError;
import eu.jsentinel.jcustos.jwt.api.JwksClient;
import eu.jsentinel.jcustos.jwt.api.JwksRefreshResult;
import eu.jsentinel.jcustos.jwt.api.JwsAlgorithm;
import eu.jsentinel.jcustos.jwt.api.JwtValidationError;
import eu.jsentinel.jcustos.jwt.api.JwtValidator;
import eu.jsentinel.jcustos.jwt.api.ValidatedJwt;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import java.util.Set;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * SL188 (CWE-248, CWE-755) and SL189 (CWE-347, CWE-20), no mocks: real RSA keys, real Nimbus
 * encryption and signing, the real {@link NimbusJweDecoder}, {@link JweUnwrappingJwtValidator}
 * and {@link NimbusJwtValidator}.
 *
 * <ul>
 *   <li>SL188: hand-written JWE headers that make Nimbus throw while it builds the
 *       {@code JWEHeader} end in an error {@link Result}, never in an exception.</li>
 *   <li>SL189: a signed or encrypted token is accepted in its canonical spelling only.</li>
 * </ul>
 */
@DisplayName("JOSE compact values — never throw, one spelling (SL188, SL189)")
class JoseCompactRobustnessTest {

  private static final String ISSUER = "https://op.example.com";
  private static final String AUD = "rp-client";
  private static final String SIGKID = "sig-1";
  private static final Instant NOW = Instant.parse("2026-06-27T12:00:00Z");
  private static final String FILLED = ".AAAA.AAAA.AAAA.AAAA";

  private static final RSAKey SIGN_KEY = gen(SIGKID);
  private static final RSAKey ENC_KEY = gen("enc-1");

  private static RSAKey gen(String kid) {
    try {
      return new RSAKeyGenerator(2048).keyID(kid).generate();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static String b64(String json) {
    return Base64URL.encode(json.getBytes(StandardCharsets.UTF_8)).toString();
  }

  private static NimbusJwtValidator innerValidator() {
    JwksClient keys = new JwksClient() {
      @Override
      public Optional<PublicKey> findKey(String kid, JwsAlgorithm alg) {
        try {
          return SIGKID.equals(kid) ? Optional.of(SIGN_KEY.toRSAPublicKey()) : Optional.empty();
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
        Optional.of(ISSUER), Set.of(AUD), false, false, false, false,
        ClockSkewPolicy.DEFAULT, Optional.empty());
    return new NimbusJwtValidator(AlgorithmProfile.STRICT_MODERN.toAllowList(), keys, expectations, () -> NOW);
  }

  private static String signedJws() {
    try {
      JWTClaimsSet claims = new JWTClaimsSet.Builder()
          .issuer(ISSUER).audience(AUD).subject("alice").issueTime(Date.from(NOW)).build();
      SignedJWT jws = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(SIGKID).build(), claims);
      jws.sign(new RSASSASigner(SIGN_KEY));
      return jws.serialize();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static String encryptedJwt() {
    try {
      JWEObject jwe = new JWEObject(
          new JWEHeader.Builder(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM).contentType("JWT").build(),
          new Payload(signedJws()));
      jwe.encrypt(new RSAEncrypter((RSAPublicKey) ENC_KEY.toRSAPublicKey()));
      return jwe.serialize();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static RSAPrivateKey encPriv() {
    try {
      return ENC_KEY.toRSAPrivateKey();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static NimbusJweDecoder decoder() {
    return new NimbusJweDecoder(JweAlgorithmAllowList.defaults());
  }

  private static JweUnwrappingJwtValidator unwrapping() {
    return new JweUnwrappingJwtValidator(innerValidator(), decoder(), encPriv());
  }

  // ---- SL188 -----------------------------------------------------------------------------------

  @ParameterizedTest(name = "header {0}")
  @ValueSource(strings = {
      "{\"alg\":\"RSA-OAEP-256\"}",
      "{\"alg\":\"none\",\"enc\":\"A256GCM\"}",
      "{\"alg\":\"RSA-OAEP-256\",\"enc\":\"A256GCM\",\"p2c\":-1}",
      "{\"alg\":\"RSA-OAEP-256\",\"enc\":\"A256GCM\",\"epk\":{\"kty\":\"oct\",\"k\":\"AAAA\"}}"
  })
  @DisplayName("SL188: a header Nimbus throws for ends in an error Result in decoder and validator")
  void throwingHeadersEndInAResult(String header) {
    for (String jwe : List.of(b64(header) + FILLED, b64(header) + "....")) {
      Result<String, JweDecodingError> decoded =
          assertDoesNotThrow(() -> decoder().decode(jwe, encPriv()));
      assertTrue(decoded.isFailure(), "decode must fail for " + header);

      Result<ValidatedJwt, JwtValidationError> validated =
          assertDoesNotThrow(() -> unwrapping().validate(jwe));
      JwtValidationError error = validated.fold(ok -> null, e -> e);
      assertTrue(error instanceof JwtValidationError.MalformedJwt
              || error instanceof JwtValidationError.UnsupportedAlgorithm,
          "MalformedJwt or UnsupportedAlgorithm, was " + error);
    }
  }

  @ParameterizedTest(name = "form [{0}]")
  @ValueSource(strings = {".AAAA.AAAA.AAAA.AAAA", "...."})
  @DisplayName("SL188: an empty or missing header is an error Result")
  void emptyHeaderForms(String jwe) {
    assertTrue(assertDoesNotThrow(() -> decoder().decode(jwe, encPriv())).isFailure());
    assertTrue(assertDoesNotThrow(() -> unwrapping().validate(jwe)).isFailure());
  }

  @Test
  @DisplayName("SL188: the decorator keeps the Result contract for a JweDecoder that throws")
  void throwingDecoderIsContained() {
    JweDecoder throwing = (String compact, PrivateKey key) -> {
      throw new IllegalStateException("a foreign decoder failed");
    };
    JweUnwrappingJwtValidator validator = new JweUnwrappingJwtValidator(innerValidator(), throwing, encPriv());
    JwtValidationError error = assertDoesNotThrow(() -> validator.validate(encryptedJwt()))
        .fold(ok -> null, e -> e);
    assertInstanceOf(JwtValidationError.MalformedJwt.class, error);
  }

  @Test
  @DisplayName("SL188: a fixed-seed sweep over JWE header members with wrong types never throws")
  void headerSweepNeverThrows() {
    String[] names = {"alg", "enc", "zip", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256",
        "typ", "cty", "crit", "epk", "apu", "apv", "iv", "tag", "p2s", "p2c", "iss", "sub", "aud"};
    String[] values = {"null", "true", "-1", "0", "9223372036854775807", "1.5e308", "\"\"",
        "\"none\"", "\"RSA-OAEP-256\"", "\"A256GCM\"", "\"DEF\"", "[]", "[1]", "[\"x\"]", "{}",
        "{\"kty\":\"oct\",\"k\":\"AAAA\"}", "{\"kty\":\"RSA\"}", "{\"kty\":\"EC\",\"crv\":\"P-256\"}",
        "\"https://evil.example\"", "\"AAAA\""};
    Random random = new Random(188L);
    NimbusJweDecoder decoder = decoder();
    JweUnwrappingJwtValidator validator = unwrapping();
    for (int i = 0; i < 3000; i++) {
      StringBuilder header = new StringBuilder("{");
      int members = 1 + random.nextInt(5);
      for (int m = 0; m < members; m++) {
        if (m > 0) {
          header.append(',');
        }
        header.append('"').append(names[random.nextInt(names.length)]).append("\":")
            .append(values[random.nextInt(values.length)]);
      }
      String jwe = b64(header.append('}').toString()) + FILLED;
      assertDoesNotThrow(() -> decoder.decode(jwe, encPriv()), header::toString);
      assertDoesNotThrow(() -> validator.validate(jwe), header::toString);
    }
  }

  @Test
  @DisplayName("control: a valid JWE(JWS) is still decrypted and validated")
  void validJweStillValidates() {
    assertTrue(unwrapping().validate(encryptedJwt()).isSuccess());
    assertTrue(decoder().decode(encryptedJwt(), encPriv()).isSuccess());
  }

  // ---- SL189 -----------------------------------------------------------------------------------

  private static List<String> spellings(String token) {
    int lastDot = token.lastIndexOf('.');
    String starInSignature = token.substring(0, lastDot + 3) + "*" + token.substring(lastDot + 3);
    return List.of(token + "=", token + "!", token + "~~~", token + "ä", " " + token, token + "\t",
        starInSignature);
  }

  @Test
  @DisplayName("SL189: NimbusJwtValidator accepts the issued JWS and refuses every other spelling")
  void jwsHasOneSpelling() {
    String token = signedJws();
    NimbusJwtValidator validator = innerValidator();
    assertTrue(validator.validate(token).isSuccess(), "the token as issued");
    assertEquals(token, validator.validate(token).fold(ValidatedJwt::compact, e -> null));
    for (String variant : spellings(token)) {
      JwtValidationError error = validator.validate(variant).fold(ok -> null, e -> e);
      assertInstanceOf(JwtValidationError.MalformedJwt.class, error, "variant [" + variant + "]");
    }
  }

  @Test
  @DisplayName("SL189: the alg:none refusal keeps its own code although the signature segment is empty")
  void algNoneKeepsItsCode() {
    String none = b64("{\"alg\":\"none\"}") + "." + b64("{\"sub\":\"alice\"}") + ".";
    JwtValidationError error = innerValidator().validate(none).fold(ok -> null, e -> e);
    assertEquals("jwt/algorithm-none-attempted", error.code());
  }

  @Test
  @DisplayName("SL189: JweUnwrappingJwtValidator and NimbusJweDecoder refuse every other spelling of a JWE")
  void jweHasOneSpelling() {
    String jwe = encryptedJwt();
    assertTrue(unwrapping().validate(jwe).isSuccess());
    for (String variant : spellings(jwe)) {
      if (variant.chars().filter(c -> c == '.').count() != 4) {
        continue;
      }
      assertInstanceOf(JwtValidationError.MalformedJwt.class,
          unwrapping().validate(variant).fold(ok -> null, e -> e), "validator, variant [" + variant + "]");
      assertInstanceOf(JweDecodingError.Malformed.class,
          decoder().decode(variant, encPriv()).fold(ok -> null, e -> e), "decoder, variant [" + variant + "]");
    }
  }

  @Test
  @DisplayName("SL189: an empty encrypted-key segment (dir) is canonical and reaches the allow-list")
  void emptyEncryptedKeyIsCanonical() {
    String dir = b64("{\"alg\":\"dir\",\"enc\":\"A256GCM\"}") + "..AAAAAAAAAAAAAAAA.AAAA.AAAAAAAAAAAAAAAAAAAAAA";
    JweDecodingError error = decoder().decode(dir, encPriv()).fold(ok -> null, e -> e);
    assertInstanceOf(JweDecodingError.UnsupportedAlgorithm.class, error,
        "dir is refused by the allow-list, not as a non-canonical value");
  }

  @Test
  @DisplayName("RF02: a JWE whose 22-character tag (or ciphertext) has set unused bits is refused by decorator and decoder")
  void jweUnusedBitsRefused() {
    String jwe = encryptedJwt();
    assertTrue(unwrapping().validate(jwe).isSuccess(), "the JWE as issued");
    assertTrue(decoder().decode(jwe, encPriv()).isSuccess(), "the JWE as issued");
    String[] parts = jwe.split("\\.", -1);
    assertEquals(22, parts[4].length(), "A256GCM tag: 16 bytes");
    List<String> variants = new java.util.ArrayList<>(UnusedBitVariants.of(jwe, 4));
    assertEquals(15, variants.size());
    variants.addAll(UnusedBitVariants.of(jwe, 3));
    for (String variant : variants) {
      assertFalse(JoseLimits.isCanonicalCompact(variant, JoseLimits.JWE_SEGMENTS), variant);
      assertInstanceOf(JwtValidationError.MalformedJwt.class,
          unwrapping().validate(variant).fold(ok -> null, e -> e), "validator");
      assertInstanceOf(JweDecodingError.Malformed.class,
          decoder().decode(variant, encPriv()).fold(ok -> null, e -> e), "decoder");
    }
  }
}
