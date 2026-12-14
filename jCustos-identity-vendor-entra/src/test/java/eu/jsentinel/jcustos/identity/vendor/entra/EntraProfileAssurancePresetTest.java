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
package eu.jsentinel.jcustos.identity.vendor.entra;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
 * B3 (TOTP/bridge concept B.1, item 2): the {@code acr}/{@code amr} preset of {@link EntraProfile},
 * applied through {@link UpstreamAssuranceMappers#assess}. Real tables; no mocks.
 */
@DisplayName("B3 — EntraProfile assurance preset")
class EntraProfileAssurancePresetTest {

  private static final String ISSUER = "https://login.microsoftonline.com/0000-tenant/v2.0";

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
  @DisplayName("mfa and ngcmfa are MULTI_FACTOR; fido stays MULTI_FACTOR (conservative)")
  void multiFactorValues() {
    UpstreamAssuranceMapper mapper = EntraProfile.INSTANCE.assuranceMapper(ISSUER).orElseThrow();
    assertEquals(AssuranceLevel.MULTI_FACTOR, rate(mapper, ISSUER, null, "pwd", "mfa"));
    assertEquals(AssuranceLevel.MULTI_FACTOR, rate(mapper, ISSUER, null, "ngcmfa"));
    assertEquals(AssuranceLevel.MULTI_FACTOR, rate(mapper, ISSUER, null, "fido"));
    assertEquals(AssuranceLevel.SINGLE_FACTOR, rate(mapper, ISSUER, null, "pwd"));
    assertEquals(AssuranceLevel.SINGLE_FACTOR, rate(mapper, ISSUER, null, "wiaormfa"));
  }

  @Test
  @DisplayName("Entra's acr is not rated: acr 1 neither lowers nor raises the amr rating")
  void acrIsNotRated() {
    UpstreamAssuranceMapper mapper = EntraProfile.assuranceTable(ISSUER).getOrThrow();
    assertEquals(AssuranceLevel.MULTI_FACTOR, rate(mapper, ISSUER, "1", "mfa"));
    assertFalse(mapper.recognizesAcr(ISSUER, "1"));
    assertTrue(mapper.recognizesAmr(ISSUER, EntraProfile.AMR_NGCMFA));
    assertTrue(mapper.recognizesAmr(ISSUER, "otp"));
  }

  @Test
  @DisplayName("B1-D2 and BR-2: bound to its issuer; another issuer and unknown values give SINGLE_FACTOR")
  void boundToItsIssuer() {
    UpstreamAssuranceMapper mapper = EntraProfile.INSTANCE.assuranceMapper(ISSUER).orElseThrow();
    assertEquals(AssuranceLevel.SINGLE_FACTOR,
        rate(mapper, "https://evil.example", "phrh", "mfa", "ngcmfa"));
    assertEquals(AssuranceLevel.SINGLE_FACTOR, rate(mapper, ISSUER, "unknown-acr", "unknown-amr"));
    assertTrue(EntraProfile.INSTANCE.assuranceMapper(" ").isEmpty(), "a blank issuer yields no preset");
  }
}
