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
package eu.jsentinel.jcustos.dpop;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import eu.jsentinel.jcustos.dpop.DpopValidationError.ProofMalformed;
import eu.jsentinel.jcustos.replay.impl.InMemoryJtiStore;

import java.net.URI;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * SL189 (CWE-347, CWE-20), no mocks: a DPoP proof is accepted in its canonical spelling only. The
 * JOSE library skips characters outside the base64url alphabet and trims whitespace, so the same
 * signed proof used to validate under any number of raw values.
 */
@DisplayName("DPoP proof — one spelling per proof (SL189)")
class DpopCanonicalProofTest {

  private static final URI RESOURCE = URI.create("https://api.example.com/resource");
  private static final Instant NOW = Instant.parse("2026-11-10T12:00:00Z");

  private final AtomicInteger jti = new AtomicInteger();

  private String proof(ECKey key) throws Exception {
    JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256)
        .type(new JOSEObjectType("dpop+jwt"))
        .jwk(key.toPublicJWK())
        .build();
    JWTClaimsSet claims = new JWTClaimsSet.Builder()
        .jwtID("jti-" + jti.incrementAndGet())
        .claim("htm", "GET")
        .claim("htu", DpopHttpUri.normalize(RESOURCE).getOrThrow())
        .issueTime(Date.from(NOW))
        .build();
    SignedJWT jws = new SignedJWT(header, claims);
    jws.sign(new ECDSASigner(key));
    return jws.serialize();
  }

  private static NimbusDpopProofValidator validator() {
    return new NimbusDpopProofValidator(Set.of("ES256"), new InMemoryJtiStore(1000, () -> NOW), () -> NOW);
  }

  @Test
  @DisplayName("the issued proof is accepted; '=', '!', '~~~', non-ASCII, blanks and '*' are ProofMalformed")
  void proofHasOneSpelling() throws Exception {
    ECKey key = new ECKeyGenerator(Curve.P_256).generate();
    assertTrue(validator().validate(DpopValidationRequest.of(proof(key), "GET", RESOURCE)).isSuccess());

    String token = proof(key);
    int lastDot = token.lastIndexOf('.');
    List<String> variants = List.of(token + "=", token + "!", token + "~~~", token + "ä",
        " " + token, token + "\t",
        token.substring(0, lastDot + 3) + "*" + token.substring(lastDot + 3));
    for (String variant : variants) {
      // a fresh validator per variant, so a refusal can only come from the spelling, not a replay
      DpopValidationError error = validator().validate(DpopValidationRequest.of(variant, "GET", RESOURCE))
          .fold(ok -> null, e -> e);
      assertInstanceOf(ProofMalformed.class, error, "variant [" + variant + "]");
      assertEquals("proof is not a canonical compact JWS", ((ProofMalformed) error).detail());
    }
  }

  private static final String ALPHABET =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  @Test
  @DisplayName("RF02: an ES256 proof signature (86 characters) with set unused bits in its last character is ProofMalformed")
  void proofSignatureUnusedBitsRefused() throws Exception {
    ECKey key = new ECKeyGenerator(Curve.P_256).generate();
    String token = proof(key);
    String signature = token.substring(token.lastIndexOf('.') + 1);
    assertEquals(86, signature.length(), "ES256: 64 bytes, four unused bits in the last character");
    String head = token.substring(0, token.length() - 1);
    int last = ALPHABET.indexOf(token.charAt(token.length() - 1));
    assertEquals(0, last & 0x0F, "the issued spelling has the unused bits clear");
    assertTrue(validator().validate(DpopValidationRequest.of(token, "GET", RESOURCE)).isSuccess());
    for (int bits = 1; bits <= 0x0F; bits++) {
      String variant = head + ALPHABET.charAt(last | bits);
      DpopValidationError error = validator().validate(DpopValidationRequest.of(variant, "GET", RESOURCE))
          .fold(ok -> null, e -> e);
      assertInstanceOf(ProofMalformed.class, error, "unused bits " + bits);
      assertEquals("proof is not a canonical compact JWS", ((ProofMalformed) error).detail());
    }
  }
}
