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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.jwt.api.JoseHeader;
import eu.jsentinel.jcustos.jwt.api.ValidatedJwt;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("SB82 — FederatedLoginFacts: taken from a validated ID token, the only source of oidc.* attributes")
class FederatedLoginFactsTest {

  private static final Instant AUTH_TIME = Instant.parse("2026-12-10T09:00:00Z");

  private static ValidatedIdToken token(Map<String, Object> claims, Optional<String> acr,
                                        List<String> amr) {
    ValidatedJwt jwt = new ValidatedJwt("h.p.s",
        new JoseHeader("RS256", Optional.empty(), Optional.empty()), claims, AUTH_TIME);
    return new ValidatedIdToken(jwt, Optional.empty(), Optional.of(AUTH_TIME), acr, amr,
        Optional.empty(), Optional.empty());
  }

  @Test
  @DisplayName("from(token) takes iss, acr, amr and auth_time")
  void fromToken() {
    Result<FederatedLoginFacts, String> facts = FederatedLoginFacts.from(token(
        Map.of("iss", "https://idp.example", "sub", "alice"), Optional.of("mfa"), List.of("pwd", "otp")));

    FederatedLoginFacts f = facts.toOptional().orElseThrow();
    assertEquals("https://idp.example", f.issuer());
    assertEquals(Optional.of("mfa"), f.acr());
    assertEquals(List.of("pwd", "otp"), f.amr());
    assertEquals(Optional.of(AUTH_TIME), f.authTime());
  }

  @Test
  @DisplayName("from(token) fails without an iss claim")
  void fromTokenWithoutIssuer() {
    assertTrue(FederatedLoginFacts.from(token(Map.of("sub", "alice"), Optional.empty(), List.of()))
        .isFailure());
    assertTrue(FederatedLoginFacts.from(token(Map.of("iss", " "), Optional.empty(), List.of()))
        .isFailure());
  }

  @Test
  @DisplayName("the issuer must not be blank")
  void blankIssuerRejected() {
    assertThrows(IllegalArgumentException.class, () -> new FederatedLoginFacts(
        "", Optional.empty(), List.of(), Optional.empty()));
  }

  @Test
  @DisplayName("toAttributes() carries issuer and amr always, acr and auth_time when present")
  void toAttributes() {
    Map<String, Object> full = new FederatedLoginFacts("https://idp.example", Optional.of("mfa"),
        List.of("otp"), Optional.of(AUTH_TIME)).toAttributes();
    assertEquals(Map.of(
        FederatedLoginFacts.ISSUER_ATTRIBUTE, "https://idp.example",
        FederatedLoginFacts.ACR_ATTRIBUTE, "mfa",
        FederatedLoginFacts.AMR_ATTRIBUTE, List.of("otp"),
        FederatedLoginFacts.AUTH_TIME_ATTRIBUTE, AUTH_TIME), full);

    Map<String, Object> minimal = new FederatedLoginFacts("https://idp.example", Optional.empty(),
        List.of(), Optional.empty()).toAttributes();
    assertEquals(Set.of(FederatedLoginFacts.ISSUER_ATTRIBUTE, FederatedLoginFacts.AMR_ATTRIBUTE),
        minimal.keySet());
  }

  @Test
  @DisplayName("applyTo removes planted oidc.* keys and adds only the given facts")
  void applyToRemovesPlantedKeys() {
    Map<String, Object> attributes = new LinkedHashMap<>(Map.of(
        FederatedLoginFacts.ISSUER_ATTRIBUTE, "https://attacker.example",
        FederatedLoginFacts.ACR_ATTRIBUTE, "mfa",
        "path", "/admin"));

    FederatedLoginFacts.applyTo(attributes, Optional.empty());
    assertEquals(Map.of("path", "/admin"), attributes);

    Map<String, Object> withFacts = new HashMap<>(Map.of(FederatedLoginFacts.ACR_ATTRIBUTE, "mfa"));
    FederatedLoginFacts.applyTo(withFacts, Optional.of(new FederatedLoginFacts(
        "https://idp.example", Optional.of("pwd"), List.of(), Optional.empty())));
    assertEquals("pwd", withFacts.get(FederatedLoginFacts.ACR_ATTRIBUTE));
    assertEquals("https://idp.example", withFacts.get(FederatedLoginFacts.ISSUER_ATTRIBUTE));
    assertFalse(withFacts.containsKey(FederatedLoginFacts.AUTH_TIME_ATTRIBUTE));
  }

  @Test
  @DisplayName("the acr key stays oidc.acr (compatible with 00.78.00)")
  void keysAreStable() {
    assertEquals("oidc.acr", FederatedLoginFacts.ACR_ATTRIBUTE);
    assertEquals(Set.of("oidc.issuer", "oidc.acr", "oidc.amr", "oidc.auth_time"),
        FederatedLoginFacts.ATTRIBUTE_KEYS);
  }
}
