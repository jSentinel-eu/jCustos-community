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

import eu.jsentinel.jcustos.jwt.api.JoseHeader;
import eu.jsentinel.jcustos.jwt.api.ValidatedJwt;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("B4 — FederatedSubject: iss and sub of a validated ID token, compared exactly")
class FederatedSubjectTest {

  private static final String ISSUER = "https://idp.example";

  private static ValidatedIdToken token(Map<String, Object> claims) {
    ValidatedJwt jwt = new ValidatedJwt("h.p.s",
        new JoseHeader("RS256", Optional.empty(), Optional.empty()), claims, Instant.EPOCH);
    return new ValidatedIdToken(jwt, Optional.empty(), Optional.empty(), Optional.empty(),
        List.of(), Optional.empty(), Optional.empty());
  }

  @Test
  @DisplayName("from(token) takes iss and sub")
  void fromToken() {
    FederatedSubject subject = FederatedSubject.from(token(Map.of("iss", ISSUER, "sub", "alice")))
        .toOptional().orElseThrow();

    assertEquals(new FederatedSubject(ISSUER, "alice"), subject);
  }

  @Test
  @DisplayName("from(token) fails without iss or sub, and with a blank one")
  void fromTokenWithoutClaims() {
    assertEquals("the validated ID token carries no iss claim",
        FederatedSubject.from(token(Map.of("sub", "alice"))).fold(ok -> "", e -> e));
    assertEquals("the validated ID token carries no sub claim",
        FederatedSubject.from(token(Map.of("iss", ISSUER))).fold(ok -> "", e -> e));
    assertTrue(FederatedSubject.from(token(Map.of("iss", " ", "sub", "alice"))).isFailure());
    assertTrue(FederatedSubject.from(token(Map.of("iss", ISSUER, "sub", " "))).isFailure());
  }

  @Test
  @DisplayName("sameAs: equal only when issuer and subject are both equal, case-sensitive")
  void sameAs() {
    FederatedSubject alice = new FederatedSubject(ISSUER, "alice");

    assertTrue(alice.sameAs(new FederatedSubject(ISSUER, "alice")));
    assertFalse(alice.sameAs(new FederatedSubject(ISSUER, "mallory")), "another sub");
    assertFalse(alice.sameAs(new FederatedSubject(ISSUER, "Alice")), "sub is case-sensitive");
    assertFalse(alice.sameAs(new FederatedSubject("https://other.example", "alice")),
        "the same sub at another provider is another person");
  }

  @Test
  @DisplayName("blank or null components are refused")
  void blankRefused() {
    assertThrows(IllegalArgumentException.class, () -> new FederatedSubject("", "alice"));
    assertThrows(IllegalArgumentException.class, () -> new FederatedSubject(ISSUER, " "));
    assertThrows(NullPointerException.class, () -> new FederatedSubject(null, "alice"));
    assertThrows(NullPointerException.class, () -> new FederatedSubject(ISSUER, null));
    assertThrows(NullPointerException.class,
        () -> new FederatedSubject(ISSUER, "alice").sameAs(null));
  }
}
