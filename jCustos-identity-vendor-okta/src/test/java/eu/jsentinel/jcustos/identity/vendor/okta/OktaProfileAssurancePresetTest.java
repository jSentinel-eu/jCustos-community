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
package eu.jsentinel.jcustos.identity.vendor.okta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMappers;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * B3 (TOTP/bridge concept B.1, item 2): the {@code acr}/{@code amr} preset of {@link OktaProfile},
 * applied through {@link UpstreamAssuranceMappers#assess}. Real tables; no mocks.
 */
@DisplayName("B3 — OktaProfile assurance preset")
class OktaProfileAssurancePresetTest {

  private static final String ISSUER = "https://example.okta.com/oauth2/default";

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
  @DisplayName("the Okta LoA URNs and phr/phrh decide; 2fa:any:ifpossible is not guaranteed")
  void acrValues() {
    UpstreamAssuranceMapper mapper = OktaProfile.INSTANCE.assuranceMapper(ISSUER).orElseThrow();
    assertEquals(AssuranceLevel.SINGLE_FACTOR, rate(mapper, ISSUER, OktaProfile.ACR_1FA_ANY, "mfa"));
    assertEquals(AssuranceLevel.SINGLE_FACTOR, rate(mapper, ISSUER, OktaProfile.ACR_1FA_PWD));
    assertEquals(AssuranceLevel.MULTI_FACTOR, rate(mapper, ISSUER, OktaProfile.ACR_2FA_ANY));
    assertEquals(AssuranceLevel.SINGLE_FACTOR,
        rate(mapper, ISSUER, OktaProfile.ACR_2FA_ANY_IF_POSSIBLE));
    assertEquals(AssuranceLevel.PHISHING_RESISTANT, rate(mapper, ISSUER, "phr"));
    assertEquals(AssuranceLevel.HARDWARE_BOUND, rate(mapper, ISSUER, "phrh"));
  }

  @Test
  @DisplayName("without a known acr the RFC 8176 amr values rate, at most MULTI_FACTOR")
  void amrValues() {
    UpstreamAssuranceMapper mapper = OktaProfile.assuranceTable(ISSUER).getOrThrow();
    assertEquals(AssuranceLevel.MULTI_FACTOR, rate(mapper, ISSUER, null, "pwd", "mfa"));
    assertEquals(AssuranceLevel.MULTI_FACTOR, rate(mapper, ISSUER, null, "hwk", "pin"));
    assertEquals(AssuranceLevel.SINGLE_FACTOR, rate(mapper, ISSUER, "urn:okta:unknown", "pwd"));
  }

  @Test
  @DisplayName("B1-D2 and BR-2: bound to its issuer; another issuer and unknown values give SINGLE_FACTOR")
  void boundToItsIssuer() {
    UpstreamAssuranceMapper mapper = OktaProfile.INSTANCE.assuranceMapper(ISSUER).orElseThrow();
    assertEquals(AssuranceLevel.SINGLE_FACTOR,
        rate(mapper, "https://evil.example", "phrh", "mfa", "ngcmfa"));
    assertEquals(AssuranceLevel.SINGLE_FACTOR, rate(mapper, ISSUER, "unknown-acr", "unknown-amr"));
    assertTrue(OktaProfile.INSTANCE.assuranceMapper(" ").isEmpty(), "a blank issuer yields no preset");
  }

  @Test
  @DisplayName("RF17: a step-up requests 2fa:any, phr and phrh - never 2fa:any:ifpossible - and nothing of another issuer")
  void wayBack() {
    UpstreamAssuranceMapper mapper = OktaProfile.INSTANCE.assuranceMapper(ISSUER).orElseThrow();
    assertEquals(Optional.of(OktaProfile.ACR_2FA_ANY),
        mapper.acrOf(ISSUER, AssuranceLevel.MULTI_FACTOR));
    assertEquals(Optional.of("phr"), mapper.acrOf(ISSUER, AssuranceLevel.PHISHING_RESISTANT));
    assertEquals(Optional.of("phrh"), mapper.acrOf(ISSUER, AssuranceLevel.HARDWARE_BOUND));
    assertEquals(Optional.empty(), mapper.acrOf(ISSUER, AssuranceLevel.SINGLE_FACTOR));
    assertEquals(Optional.empty(),
        mapper.acrOf("https://evil.example", AssuranceLevel.MULTI_FACTOR));
    for (AssuranceLevel level : AssuranceLevel.values()) {
      mapper.acrOf(ISSUER, level).ifPresent(acr -> assertEquals(level, rate(mapper, ISSUER, acr),
          "the requested acr is rated at its own level: " + acr));
    }
  }
}
