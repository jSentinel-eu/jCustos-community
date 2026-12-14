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
package eu.jsentinel.jcustos.identity.vendor.google;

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
 * B3 (TOTP/bridge concept B.1, item 2): the {@code acr}/{@code amr} preset of {@link GoogleProfile},
 * applied through {@link UpstreamAssuranceMappers#assess}. Real tables; no mocks.
 */
@DisplayName("B3 — GoogleProfile assurance preset")
class GoogleProfileAssurancePresetTest {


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
  @DisplayName("Google asserts nothing reliable: every value counts as SINGLE_FACTOR")
  void everythingSingleFactor() {
    UpstreamAssuranceMapper mapper =
        GoogleProfile.INSTANCE.assuranceMapper(GoogleProfile.ISSUER).orElseThrow();
    assertEquals(AssuranceLevel.SINGLE_FACTOR,
        rate(mapper, GoogleProfile.ISSUER, "phrh", "mfa", "hwk"));
    assertEquals(AssuranceLevel.SINGLE_FACTOR, rate(mapper, GoogleProfile.ISSUER, null));
    assertFalse(mapper.recognizesAmr(GoogleProfile.ISSUER, "mfa"));
    assertEquals("https://accounts.google.com", GoogleProfile.ISSUER);
  }
}
