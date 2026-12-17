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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.oidc.api.ClaimsToRolesMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceTable;
import eu.jsentinel.jcustos.oidc.api.VendorProfile;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * The Okta vendor profile (V00.79). Okta delivers group memberships in the
 * {@code groups} claim (when the authorization server is configured to include it),
 * mapped here to roles. Reads only the signed ID-token claims.
 */
public final class OktaProfile implements VendorProfile {

  public static final OktaProfile INSTANCE = new OktaProfile();

  /** Okta {@code acr}: one factor of any kind. */
  @ExperimentalJCustosApi
  public static final String ACR_1FA_ANY = "urn:okta:loa:1fa:any";

  /** Okta {@code acr}: one factor, the password. */
  @ExperimentalJCustosApi
  public static final String ACR_1FA_PWD = "urn:okta:loa:1fa:pwd";

  /** Okta {@code acr}: two factors of any kind. */
  @ExperimentalJCustosApi
  public static final String ACR_2FA_ANY = "urn:okta:loa:2fa:any";

  /** Okta {@code acr}: two factors where the user has them enrolled - not guaranteed. */
  @ExperimentalJCustosApi
  public static final String ACR_2FA_ANY_IF_POSSIBLE = "urn:okta:loa:2fa:any:ifpossible";

  public OktaProfile() {
  }

  @Override
  public String id() {
    return "okta";
  }

  @Override
  public Optional<ClaimsToRolesMapper> rolesMapper() {
    return Optional.of((idToken, userInfo) -> {
      Set<RoleName> roles = new LinkedHashSet<>();
      if (idToken.jwt().claims().get("groups") instanceof List<?> list) {
        for (Object o : list) {
          if (o instanceof String s) {
            roles.add(new RoleName(s));
          }
        }
      }
      return roles;
    });
  }

  /**
   * {@inheritDoc}
   *
   * <p>The preset of {@link #assuranceTable(String)}.
   *
   * @since 00.86.00
   */
  @Override
  @ExperimentalJCustosApi
  public Optional<UpstreamAssuranceMapper> assuranceMapper(String issuer) {
    return assuranceTable(issuer).toOptional().map(UpstreamAssuranceMapper.class::cast);
  }

  /**
   * The {@code acr}/{@code amr} preset for Okta (bridge concept B.1, item 2). Okta answers a
   * request's {@code acr_values} with the honoured value in {@code acr}; that value decides:
   * <ul>
   *   <li>{@value #ACR_1FA_ANY}, {@value #ACR_1FA_PWD} - {@link AssuranceLevel#SINGLE_FACTOR};</li>
   *   <li>{@value #ACR_2FA_ANY} - {@link AssuranceLevel#MULTI_FACTOR};</li>
   *   <li>{@value #ACR_2FA_ANY_IF_POSSIBLE} - {@link AssuranceLevel#SINGLE_FACTOR}: Okta may have
   *       skipped the second factor;</li>
   *   <li>{@code phr} - {@link AssuranceLevel#PHISHING_RESISTANT}, {@code phrh} -
   *       {@link AssuranceLevel#HARDWARE_BOUND} (OpenID Extended Authentication Profile).</li>
   * </ul>
   * Without a known {@code acr}, the RFC 8176 {@code amr} values Okta sends ({@code pwd},
   * {@code mfa}, {@code otp}, {@code hwk}, ...) are rated by the standard vocabulary, at most
   * {@link AssuranceLevel#MULTI_FACTOR}. Anything else is unknown and gives
   * {@link AssuranceLevel#SINGLE_FACTOR} (decision BR-2).
   *
   * <p>A step-up requests {@value #ACR_2FA_ANY} for {@link AssuranceLevel#MULTI_FACTOR},
   * {@code phr} for {@link AssuranceLevel#PHISHING_RESISTANT} and {@code phrh} for
   * {@link AssuranceLevel#HARDWARE_BOUND} ({@link UpstreamAssuranceTable#acrOf}, RF17), so a step-up
   * for {@code MULTI_FACTOR} names {@code acr_values="urn:okta:loa:2fa:any phr phrh"}. Never
   * {@value #ACR_2FA_ANY_IF_POSSIBLE}: Okta may skip its second factor.
   *
   * @param issuer the Okta authorisation server's issuer, such as
   *               {@code https://<org>.okta.com/oauth2/default}; non-blank
   * @return the preset, or a failure for a blank issuer
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static Result<UpstreamAssuranceTable, String> assuranceTable(String issuer) {
    return UpstreamAssuranceTable.forIssuer(issuer)
        .acr(ACR_1FA_ANY, AssuranceLevel.SINGLE_FACTOR)
        .acr(ACR_1FA_PWD, AssuranceLevel.SINGLE_FACTOR)
        .acr(ACR_2FA_ANY, AssuranceLevel.MULTI_FACTOR)
        .acr(ACR_2FA_ANY_IF_POSSIBLE, AssuranceLevel.SINGLE_FACTOR)
        .acr("phr", AssuranceLevel.PHISHING_RESISTANT)
        .acr("phrh", AssuranceLevel.HARDWARE_BOUND)
        .acrForLevel(AssuranceLevel.MULTI_FACTOR, ACR_2FA_ANY)
        .acrForLevel(AssuranceLevel.PHISHING_RESISTANT, "phr")
        .acrForLevel(AssuranceLevel.HARDWARE_BOUND, "phrh")
        .amrValuesOf(AssuranceVocabulary.standard())
        .build();
  }
}
