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
package eu.jsentinel.jcustos.identity.vendor.keycloak;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.identity.oidc.FederatedStepUpRequest;
import eu.jsentinel.jcustos.identity.oidc.OidcAuthenticated;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMappers;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * B3 (TOTP/bridge concept B.1, item 2): the {@code acr}/{@code amr} preset of {@link KeycloakProfile},
 * applied through {@link UpstreamAssuranceMappers#assess}. Real tables; no mocks.
 */
@DisplayName("B3 — KeycloakProfile assurance preset")
class KeycloakProfileAssurancePresetTest {

  private static final String ISSUER = "https://kc.example/realms/app";

  @OidcAuthenticated(minimumLevel = AssuranceLevel.MULTI_FACTOR)
  private static final class MultiFactor {
  }

  @OidcAuthenticated(minimumLevel = AssuranceLevel.HARDWARE_BOUND)
  private static final class HardwareBound {
  }

  private static FederatedStepUpRequest stepUp(UpstreamAssuranceMapper mapper, Class<?> holder) {
    return FederatedStepUpRequest.forAnnotation(holder.getAnnotation(OidcAuthenticated.class),
        level -> mapper.acrOf(ISSUER, level)).orElseThrow();
  }

  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
  }

  private static AssuranceLevel rate(UpstreamAssuranceMapper mapper, String issuer, String acr,
                                     String... amr) {
    return UpstreamAssuranceMappers.assess(mapper,
        new FederatedLoginFacts(issuer, Optional.ofNullable(acr), List.of(amr), Optional.empty()))
        .level();
  }

  @Test
  @DisplayName("without a LoA mapping no acr is rated; the RFC 8176 amr values rate")
  void defaultPreset() {
    UpstreamAssuranceMapper mapper =
        KeycloakProfile.INSTANCE.assuranceMapper(ISSUER).orElseThrow();
    assertEquals(AssuranceLevel.MULTI_FACTOR, rate(mapper, ISSUER, "1", "pwd", "otp"));
    assertEquals(AssuranceLevel.SINGLE_FACTOR, rate(mapper, ISSUER, "2", "pwd"));
    assertFalse(mapper.recognizesAcr(ISSUER, KeycloakProfile.ACR_ACTIVE_LOGIN));
  }

  @Test
  @DisplayName("the realm's LoA mapping decides over the amr values")
  void loaMapping() {
    UpstreamAssuranceMapper mapper = KeycloakProfile.assuranceTable(ISSUER, Map.of(
        KeycloakProfile.ACR_SSO_SESSION, AssuranceLevel.SINGLE_FACTOR,
        KeycloakProfile.ACR_ACTIVE_LOGIN, AssuranceLevel.SINGLE_FACTOR,
        "gold", AssuranceLevel.HARDWARE_BOUND)).getOrThrow();
    assertEquals(AssuranceLevel.HARDWARE_BOUND, rate(mapper, ISSUER, "gold"));
    assertEquals(AssuranceLevel.SINGLE_FACTOR, rate(mapper, ISSUER, "0", "pwd", "otp"),
        "a reused SSO session is no new multi-factor login");
    assertTrue(KeycloakProfile.assuranceTable(ISSUER,
        Map.of("x", AssuranceLevel.SINGLE_FACTOR)).isSuccess());
    assertTrue(KeycloakProfile.assuranceTable(ISSUER, Map.of(" ", AssuranceLevel.SINGLE_FACTOR))
        .isFailure());
  }

  @Test
  @DisplayName("a LoA mapping that rates the SSO-session acr \"0\" above SINGLE_FACTOR is refused")
  void inflatedSsoSessionIsRefused() {
    for (AssuranceLevel level : List.of(AssuranceLevel.MULTI_FACTOR,
        AssuranceLevel.PHISHING_RESISTANT, AssuranceLevel.HARDWARE_BOUND)) {
      String failure = KeycloakProfile.assuranceTable(ISSUER, Map.of(
              KeycloakProfile.ACR_SSO_SESSION, level, "gold", AssuranceLevel.HARDWARE_BOUND))
          .fold(table -> "", reason -> reason);
      assertTrue(failure.contains("SSO session") && failure.contains(level.name()),
          "refused for " + level + ": " + failure);
    }
    assertTrue(KeycloakProfile.assuranceTable(ISSUER,
        Map.of(KeycloakProfile.ACR_SSO_SESSION, AssuranceLevel.SINGLE_FACTOR)).isSuccess());
  }

  @Test
  @DisplayName("B1-D2 and BR-2: bound to its issuer; another issuer and unknown values give SINGLE_FACTOR")
  void boundToItsIssuer() {
    UpstreamAssuranceMapper mapper = KeycloakProfile.INSTANCE.assuranceMapper(ISSUER).orElseThrow();
    assertEquals(AssuranceLevel.SINGLE_FACTOR,
        rate(mapper, "https://evil.example", "phrh", "mfa", "ngcmfa"));
    assertEquals(AssuranceLevel.SINGLE_FACTOR, rate(mapper, ISSUER, "unknown-acr", "unknown-amr"));
    assertTrue(KeycloakProfile.INSTANCE.assuranceMapper(" ").isEmpty(), "a blank issuer yields no preset");
  }

  @Test
  @DisplayName("RF17: the way back follows the LoA mapping - a level with one value requests it, an ambiguous one none")
  void wayBack() {
    UpstreamAssuranceMapper plain = KeycloakProfile.INSTANCE.assuranceMapper(ISSUER).orElseThrow();
    for (AssuranceLevel level : AssuranceLevel.values()) {
      assertEquals(Optional.empty(), plain.acrOf(ISSUER, level),
          "without a LoA mapping the realm's acr values are unknown: " + level);
    }

    UpstreamAssuranceMapper mapped = KeycloakProfile.assuranceTable(ISSUER, Map.of(
            KeycloakProfile.ACR_SSO_SESSION, AssuranceLevel.SINGLE_FACTOR,
            KeycloakProfile.ACR_ACTIVE_LOGIN, AssuranceLevel.SINGLE_FACTOR,
            "2", AssuranceLevel.MULTI_FACTOR,
            "3", AssuranceLevel.HARDWARE_BOUND,
            "gold", AssuranceLevel.HARDWARE_BOUND))
        .getOrThrow();
    assertEquals(Optional.of("2"), mapped.acrOf(ISSUER, AssuranceLevel.MULTI_FACTOR));
    assertEquals(Optional.empty(), mapped.acrOf(ISSUER, AssuranceLevel.PHISHING_RESISTANT));
    assertEquals(Optional.empty(), mapped.acrOf(ISSUER, AssuranceLevel.HARDWARE_BOUND),
        "two values for one level: which one the realm prefers cannot be told");
    assertEquals(Optional.empty(), mapped.acrOf(ISSUER, AssuranceLevel.SINGLE_FACTOR),
        "a step-up never asks for SINGLE_FACTOR");
    assertEquals(Optional.empty(), mapped.acrOf("https://evil.example", AssuranceLevel.MULTI_FACTOR));

    UpstreamAssuranceMapper unsafe = KeycloakProfile.assuranceTable(ISSUER,
        Map.of("two words", AssuranceLevel.MULTI_FACTOR)).getOrThrow();
    assertEquals(AssuranceLevel.MULTI_FACTOR, rate(unsafe, ISSUER, "two words"),
        "a value that cannot be requested is still rated as before");
    assertEquals(Optional.empty(), unsafe.acrOf(ISSUER, AssuranceLevel.MULTI_FACTOR));
  }

  @Test
  @DisplayName("RF17: an ambiguous required level asks for prompt=login only, even when a stronger level has one value")
  void ambiguousRequiredLevelBelowAnUnambiguousOne() {
    UpstreamAssuranceMapper mapped = KeycloakProfile.assuranceTable(ISSUER, Map.of(
            "a", AssuranceLevel.MULTI_FACTOR,
            "b", AssuranceLevel.MULTI_FACTOR,
            "c", AssuranceLevel.HARDWARE_BOUND))
        .getOrThrow();
    assertEquals(Optional.empty(), mapped.acrOf(ISSUER, AssuranceLevel.MULTI_FACTOR));
    assertEquals(Optional.of("c"), mapped.acrOf(ISSUER, AssuranceLevel.HARDWARE_BOUND));

    FederatedStepUpRequest multiFactor = stepUp(mapped, MultiFactor.class);
    assertEquals(List.of(), multiFactor.acrValues(),
        "asking for \"c\" alone would demand a hardware-bound login and refuse the realm's MFA acr");
    assertEquals(Map.of("prompt", "login"), multiFactor.challengeHints());

    assertEquals(Map.of("acr_values", "c"), stepUp(mapped, HardwareBound.class).challengeHints(),
        "the unambiguous level itself is still requested");
  }

  @Test
  @DisplayName("RF17: an ambiguous stronger level is left out of a weaker level's request")
  void ambiguousStrongerLevelIsLeftOut() {
    UpstreamAssuranceMapper mapped = KeycloakProfile.assuranceTable(ISSUER, Map.of(
            "2", AssuranceLevel.MULTI_FACTOR,
            "3", AssuranceLevel.HARDWARE_BOUND,
            "gold", AssuranceLevel.HARDWARE_BOUND))
        .getOrThrow();
    assertEquals(Map.of("acr_values", "2"), stepUp(mapped, MultiFactor.class).challengeHints());
    assertEquals(Map.of("prompt", "login"), stepUp(mapped, HardwareBound.class).challengeHints());
  }
}
