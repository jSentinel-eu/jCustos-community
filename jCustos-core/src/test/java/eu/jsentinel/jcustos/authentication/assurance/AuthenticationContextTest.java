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
package eu.jsentinel.jcustos.authentication.assurance;

import com.svenruppert.functional.result.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel.HARDWARE_BOUND;
import static eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel.MULTI_FACTOR;
import static eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel.PHISHING_RESISTANT;
import static eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel.SINGLE_FACTOR;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** B1: the context derived from a session's proofs. */
@DisplayName("B1 - AuthenticationContext")
class AuthenticationContextTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final Instant T1 = T0.plusSeconds(20);
  private static final String IDP = "https://idp.example";
  private static final AssuranceVocabulary STANDARD = AssuranceVocabulary.standard();

  private static AuthenticationProof federated(String issuer, Instant at, AssuranceLevel level,
                                               String... amr) {
    return AuthenticationProof.federated(at, new UpstreamAuthentication(issuer,
        Optional.of("upstream-acr"), new LinkedHashSet<>(List.of(amr)), level));
  }

  private static String failureOf(Result<AuthenticationContext, String> result) {
    assertTrue(result.isFailure());
    return result.fold(ok -> "", error -> error);
  }

  @Test
  @DisplayName("password and TOTP: earliest time, both methods, mfa, MULTI_FACTOR, its acr")
  void passwordAndTotp() {
    AuthenticationContext context = AuthenticationContext.from(List.of(
        AuthenticationProof.totp(T1), AuthenticationProof.password(T0)), STANDARD).getOrThrow();

    assertEquals(T0, context.authTime(), "the earliest proof, not the first in the list");
    assertEquals(EnumSet.of(ProofMethod.PASSWORD, ProofMethod.TOTP), context.methods());
    assertEquals(List.of("otp", "pwd", "mfa"), List.copyOf(context.amr()));
    assertEquals(MULTI_FACTOR, context.level());
    assertEquals(Optional.of("urn:jcustos:acr:mfa"), context.acr());
    assertEquals(Optional.empty(), context.upstreamIssuer());
    assertTrue(context.satisfies(SINGLE_FACTOR));
    assertTrue(context.satisfies(MULTI_FACTOR));
    assertFalse(context.satisfies(PHISHING_RESISTANT));
  }

  @Test
  @DisplayName("a device-bound key gives HARDWARE_BOUND and phrh")
  void hardwareKey() {
    AuthenticationContext context = AuthenticationContext.from(List.of(
        AuthenticationProof.password(T0), AuthenticationProof.deviceBoundKey(T1, true)),
        STANDARD).getOrThrow();

    assertEquals(HARDWARE_BOUND, context.level());
    assertEquals(Optional.of("phrh"), context.acr());
    assertEquals(List.of("pwd", "hwk", "user", "mfa"), List.copyOf(context.amr()));
    assertTrue(context.satisfies(HARDWARE_BOUND));
  }

  @Test
  @DisplayName("a federated login names its issuer and keeps the provider's amr")
  void federatedLogin() {
    AuthenticationContext context = AuthenticationContext.from(List.of(
        federated(IDP, T0, PHISHING_RESISTANT, "pwd", "mfa", "hwk"),
        federated(IDP, T1, SINGLE_FACTOR, "pwd")), STANDARD).getOrThrow();

    assertEquals(Optional.of(IDP), context.upstreamIssuer());
    assertEquals(Set.of(ProofMethod.FEDERATED), context.methods());
    assertEquals(List.of("pwd", "mfa", "hwk"), List.copyOf(context.amr()));
    assertEquals(PHISHING_RESISTANT, context.level());
    assertEquals(Optional.of("phr"), context.acr(), "the acr of jCustos, not the upstream one");
    assertEquals(T0, context.authTime());
  }

  @Test
  @DisplayName("a federated login alone keeps the level its mapper assigned, whatever its amr")
  void federatedLevelIsBinding() {
    AuthenticationContext context = AuthenticationContext.from(List.of(
        federated(IDP, T0, SINGLE_FACTOR, "pwd", "otp")), STANDARD).getOrThrow();

    assertEquals(SINGLE_FACTOR, context.level());
    assertFalse(context.satisfies(MULTI_FACTOR));
    assertEquals(List.of("pwd", "otp"), List.copyOf(context.amr()), "no mfa added");
    assertEquals(Optional.of("urn:jcustos:acr:sf"), context.acr());
  }

  @Test
  @DisplayName("a vocabulary that breaks its contract gives a failure, not an exception")
  void brokenVocabulary() {
    assertTrue(failureOf(AuthenticationContext.from(List.of(AuthenticationProof.password(T0)),
        new FixedVocabulary(Set.of(" "), SINGLE_FACTOR, Optional.empty())))
        .contains("broke its contract"), "blank amr");
    assertTrue(failureOf(AuthenticationContext.from(List.of(AuthenticationProof.password(T0)),
        new FixedVocabulary(Set.of("pwd"), SINGLE_FACTOR, Optional.of(" "))))
        .contains("broke its contract"), "blank acr");
    assertTrue(failureOf(AuthenticationContext.from(List.of(AuthenticationProof.password(T0)),
        new FixedVocabulary(Set.of("pwd"), null, Optional.empty())))
        .contains("broke its contract"), "no level");
    assertTrue(failureOf(AuthenticationContext.from(List.of(AuthenticationProof.password(T0)),
        new FixedVocabulary(Set.of("pwd"), SINGLE_FACTOR, null)))
        .contains("FixedVocabulary"), "no acr Optional");
  }

  /** An application vocabulary with fixed answers, used to break the contract on purpose. */
  private record FixedVocabulary(Set<String> amr, AssuranceLevel level, Optional<String> acr)
      implements AssuranceVocabulary {

    @Override
    public Set<String> amrOf(List<AuthenticationProof> proofs) {
      return amr;
    }

    @Override
    public AssuranceLevel levelOf(List<AuthenticationProof> proofs) {
      return level;
    }

    @Override
    public Optional<String> acrOf(AssuranceLevel ignored) {
      return acr;
    }

    @Override
    public Optional<AssuranceLevel> levelOfAcr(String issuer, String value) {
      return Optional.empty();
    }
  }

  @Test
  @DisplayName("a vocabulary without acr for the level gives no acr")
  void noAcr() {
    DefaultAssuranceVocabulary vocabulary = DefaultAssuranceVocabulary
        .withAcrValues(Map.of(HARDWARE_BOUND, "gold")).getOrThrow();
    AuthenticationContext context = AuthenticationContext.from(List.of(
        AuthenticationProof.password(T0)), vocabulary).getOrThrow();
    assertEquals(SINGLE_FACTOR, context.level());
    assertEquals(Optional.empty(), context.acr());
  }

  @Test
  @DisplayName("from refuses an empty list and federated logins of two issuers")
  void fromFailures() {
    assertTrue(failureOf(AuthenticationContext.from(List.of(), STANDARD))
        .contains("at least one proof"));
    assertTrue(failureOf(AuthenticationContext.from(List.of(
        federated(IDP, T0, SINGLE_FACTOR, "pwd"),
        federated("https://other.example", T1, SINGLE_FACTOR, "pwd")), STANDARD))
        .contains("more than one issuer"));
    assertThrows(NullPointerException.class, () -> AuthenticationContext.from(null, STANDARD));
    assertThrows(NullPointerException.class, () -> AuthenticationContext.from(List.of(), null));
  }

  @Test
  @DisplayName("from works on a copy of the list")
  void fromCopies() {
    List<AuthenticationProof> proofs = new ArrayList<>(List.of(AuthenticationProof.password(T0)));
    AuthenticationContext context = AuthenticationContext.from(proofs, STANDARD).getOrThrow();
    proofs.add(AuthenticationProof.deviceBoundKey(T1, true));
    assertEquals(SINGLE_FACTOR, context.level());
    assertEquals(Set.of(ProofMethod.PASSWORD), context.methods());
  }

  @Test
  @DisplayName("the constructor copies the sets and keeps the amr order")
  void constructorCopies() {
    Set<ProofMethod> methods = EnumSet.of(ProofMethod.PASSWORD);
    Set<String> amr = new LinkedHashSet<>(List.of("pwd", "otp", "mfa"));
    AuthenticationContext context = new AuthenticationContext(T0, methods, amr, MULTI_FACTOR,
        Optional.empty(), Optional.empty());
    methods.add(ProofMethod.TOTP);
    amr.add("x");
    assertEquals(Set.of(ProofMethod.PASSWORD), context.methods());
    assertEquals(List.of("pwd", "otp", "mfa"), List.copyOf(context.amr()));
    assertThrows(UnsupportedOperationException.class,
        () -> context.methods().add(ProofMethod.TOTP));
    assertThrows(UnsupportedOperationException.class, () -> context.amr().add("x"));
  }

  @Test
  @DisplayName("the constructor refuses inconsistent or blank components")
  void constructorValidation() {
    Set<ProofMethod> password = Set.of(ProofMethod.PASSWORD);
    Set<ProofMethod> federated = Set.of(ProofMethod.FEDERATED);
    assertThrows(IllegalArgumentException.class, () -> new AuthenticationContext(T0, Set.of(),
        Set.of(), SINGLE_FACTOR, Optional.empty(), Optional.empty()));
    assertThrows(IllegalArgumentException.class, () -> new AuthenticationContext(T0, password,
        Set.of(""), SINGLE_FACTOR, Optional.empty(), Optional.empty()));
    assertThrows(IllegalArgumentException.class, () -> new AuthenticationContext(T0, password,
        Set.of(), SINGLE_FACTOR, Optional.of(" "), Optional.empty()));
    assertThrows(IllegalArgumentException.class, () -> new AuthenticationContext(T0, federated,
        Set.of(), SINGLE_FACTOR, Optional.empty(), Optional.of(" ")));
    assertThrows(IllegalArgumentException.class, () -> new AuthenticationContext(T0, password,
        Set.of(), SINGLE_FACTOR, Optional.empty(), Optional.of(IDP)), "issuer without FEDERATED");
    assertThrows(IllegalArgumentException.class, () -> new AuthenticationContext(T0, federated,
        Set.of(), SINGLE_FACTOR, Optional.empty(), Optional.empty()), "FEDERATED without issuer");
    assertEquals(Optional.of(IDP), new AuthenticationContext(T0, federated, Set.of(),
        SINGLE_FACTOR, Optional.of("phr"), Optional.of(IDP)).upstreamIssuer());
    assertThrows(NullPointerException.class, () -> new AuthenticationContext(null, password,
        Set.of(), SINGLE_FACTOR, Optional.empty(), Optional.empty()));
    assertThrows(NullPointerException.class, () -> new AuthenticationContext(T0, null,
        Set.of(), SINGLE_FACTOR, Optional.empty(), Optional.empty()));
    assertThrows(NullPointerException.class, () -> new AuthenticationContext(T0, password,
        null, SINGLE_FACTOR, Optional.empty(), Optional.empty()));
    assertThrows(NullPointerException.class, () -> new AuthenticationContext(T0, password,
        Set.of(), null, Optional.empty(), Optional.empty()));
    assertThrows(NullPointerException.class, () -> new AuthenticationContext(T0, password,
        Set.of(), SINGLE_FACTOR, null, Optional.empty()));
    assertThrows(NullPointerException.class, () -> new AuthenticationContext(T0, password,
        Set.of(), SINGLE_FACTOR, Optional.empty(), null));
  }
}
