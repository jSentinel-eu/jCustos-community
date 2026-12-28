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
package eu.jsentinel.jcustos.identity.vendor.auth0;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMappers;

import java.net.URI;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * B3 (TOTP/bridge concept B.1, item 2): the {@code acr}/{@code amr} preset of {@link Auth0Profile},
 * applied through {@link UpstreamAssuranceMappers#assess}. Real tables; no mocks.
 */
@DisplayName("B3 — Auth0Profile assurance preset")
class Auth0ProfileAssurancePresetTest {

  private static final Auth0Profile PROFILE =
      Auth0Profile.forNamespace(URI.create("https://app.example/roles")).getOrThrow();

  private static final String ISSUER = "https://example.auth0.com/";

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
  @DisplayName("the PAPE multi-factor acr and amr mfa are MULTI_FACTOR")
  void multiFactor() {
    UpstreamAssuranceMapper mapper = PROFILE.assuranceMapper(ISSUER).orElseThrow();
    assertEquals(AssuranceLevel.MULTI_FACTOR, rate(mapper, ISSUER, Auth0Profile.ACR_MULTI_FACTOR));
    assertEquals(AssuranceLevel.MULTI_FACTOR, rate(mapper, ISSUER, null, "mfa"));
    assertEquals(AssuranceLevel.SINGLE_FACTOR, rate(mapper, ISSUER, null, "pwd"));
    assertTrue(mapper.recognizesAcr(ISSUER, Auth0Profile.ACR_MULTI_FACTOR));
  }

  @Test
  @DisplayName("B1-D2 and BR-2: bound to its issuer; another issuer and unknown values give SINGLE_FACTOR")
  void boundToItsIssuer() {
    UpstreamAssuranceMapper mapper = PROFILE.assuranceMapper(ISSUER).orElseThrow();
    assertEquals(AssuranceLevel.SINGLE_FACTOR,
        rate(mapper, "https://evil.example", "phrh", "mfa", "ngcmfa"));
    assertEquals(AssuranceLevel.SINGLE_FACTOR, rate(mapper, ISSUER, "unknown-acr", "unknown-amr"));
    assertTrue(PROFILE.assuranceMapper(" ").isEmpty(), "a blank issuer yields no preset");
  }

  @Test
  @DisplayName("RF17: a step-up for MULTI_FACTOR requests the PAPE multi-factor acr; the stronger levels none")
  void wayBack() {
    UpstreamAssuranceMapper mapper = PROFILE.assuranceMapper(ISSUER).orElseThrow();
    assertEquals(Optional.of(Auth0Profile.ACR_MULTI_FACTOR),
        mapper.acrOf(ISSUER, AssuranceLevel.MULTI_FACTOR));
    assertEquals(Optional.empty(), mapper.acrOf(ISSUER, AssuranceLevel.PHISHING_RESISTANT));
    assertEquals(Optional.empty(), mapper.acrOf(ISSUER, AssuranceLevel.HARDWARE_BOUND));
    assertEquals(Optional.empty(),
        mapper.acrOf("https://evil.example", AssuranceLevel.MULTI_FACTOR));
  }
}
