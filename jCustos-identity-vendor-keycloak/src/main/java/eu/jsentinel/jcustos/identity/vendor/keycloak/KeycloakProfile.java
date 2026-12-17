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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.oidc.api.ClaimsToRolesMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceTable;
import eu.jsentinel.jcustos.oidc.api.VendorProfile;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * The Keycloak vendor profile (V00.79): supplies the {@link KeycloakRolesMapper}, so the
 * callback that maps the validated ID token gets Keycloak realm + client roles from
 * {@code KeycloakProfile.INSTANCE.rolesMapper()}. {@code .oidc(o -> o.vendor(...))} on the
 * bootstrap only records the profile (SB41). Keycloak follows the OIDC spec for
 * the rest (subject, tenant), so only the roles mapper is overridden.
 *
 * @see <a href="https://www.keycloak.org/docs/latest/server_admin/#_role_scope_mappings">Keycloak roles</a>
 */
public final class KeycloakProfile implements VendorProfile {

  /** The shared, stateless Keycloak profile instance. */
  public static final KeycloakProfile INSTANCE = new KeycloakProfile();

  /** Keycloak {@code acr} of a login answered from an existing SSO session. */
  @ExperimentalJCustosApi
  public static final String ACR_SSO_SESSION = "0";

  /** Keycloak {@code acr} of a login with an active authentication in this request. */
  @ExperimentalJCustosApi
  public static final String ACR_ACTIVE_LOGIN = "1";

  public KeycloakProfile() {
  }

  @Override
  public String id() {
    return "keycloak";
  }

  @Override
  public Optional<ClaimsToRolesMapper> rolesMapper() {
    return Optional.of(new KeycloakRolesMapper());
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
   * The {@code acr}/{@code amr} preset for a Keycloak realm (bridge concept B.1, item 2) without
   * a level-of-authentication mapping: Keycloak's {@code acr} is a realm-specific level of
   * authentication ({@code "0"} for a reused SSO session, {@code "1"} for an active login, higher
   * values as the realm's step-up flows define them), so no {@code acr} value is rated unless the
   * realm's mapping is passed to {@link #assuranceTable(String, Map)}. The RFC 8176 {@code amr}
   * values of Keycloak's AMR protocol mapper ({@code pwd}, {@code otp}, {@code hwk}, ...) are
   * rated by the standard vocabulary, at most {@link AssuranceLevel#MULTI_FACTOR}. Anything else
   * is unknown and gives {@link AssuranceLevel#SINGLE_FACTOR} (decision BR-2).
   *
   * @param issuer the realm's issuer, such as {@code https://<host>/realms/<realm>}; non-blank
   * @return the preset, or a failure for a blank issuer
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static Result<UpstreamAssuranceTable, String> assuranceTable(String issuer) {
    return assuranceTable(issuer, Map.of());
  }

  /**
   * The preset of {@link #assuranceTable(String)} plus the realm's own level-of-authentication
   * mapping: the {@code acr} values the realm's "ACR to LoA mapping" and step-up flows produce,
   * each with the level its flow really enforces. A known {@code acr} decides over the
   * {@code amr} values. {@value #ACR_SSO_SESSION} marks a login answered from an existing SSO
   * session without a new authentication, so a mapping that rates it higher than
   * {@link AssuranceLevel#SINGLE_FACTOR} is refused.
   *
   * <p>The way back for a step-up ({@link UpstreamAssuranceTable#acrOf}, RF17) comes from the same
   * mapping: a level above {@link AssuranceLevel#SINGLE_FACTOR} that exactly one {@code acr} value
   * is rated at requests that value (when it can be requested at all:
   * {@link UpstreamAssuranceTable#isRequestableAcr}). A level several values are rated at
   * requests none of them - which of them the realm's flows prefer cannot be told from the
   * mapping. A step-up that requires such a level asks for {@code prompt=login} only, without
   * {@code acr_values}, even when a stronger level has a value of its own
   * ({@code FederatedStepUpRequest} never requests a stronger level alone); a step-up for a
   * weaker level leaves the ambiguous level out of its {@code acr_values}, so a realm that
   * answers with one of its values is refused by the callback. Name the value with
   * {@link UpstreamAssuranceTable.Builder#acrForLevel} on a table of your own in that case.
   *
   * @param issuer    the realm's issuer; non-blank
   * @param loaLevels the level per {@code acr} value; non-null
   * @return the preset, or a failure for a blank issuer, a blank value, a {@code null} level, or
   *     {@value #ACR_SSO_SESSION} rated above {@link AssuranceLevel#SINGLE_FACTOR}
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static Result<UpstreamAssuranceTable, String> assuranceTable(
      String issuer, Map<String, AssuranceLevel> loaLevels) {
    Objects.requireNonNull(loaLevels, "loaLevels");
    AssuranceLevel ssoSession = loaLevels.get(ACR_SSO_SESSION);
    if (ssoSession != null && ssoSession != AssuranceLevel.SINGLE_FACTOR) {
      return Result.failure("acr value '" + ACR_SSO_SESSION + "' marks a reused SSO session and "
          + "must not be rated above SINGLE_FACTOR, got " + ssoSession);
    }
    UpstreamAssuranceTable.Builder builder = UpstreamAssuranceTable.forIssuer(issuer);
    loaLevels.forEach(builder::acr);
    Map<AssuranceLevel, List<String>> valuesByLevel = new EnumMap<>(AssuranceLevel.class);
    loaLevels.forEach((value, level) -> {
      if (UpstreamAssuranceTable.isRequestableAcr(value) && level != null
          && level != AssuranceLevel.SINGLE_FACTOR) {
        valuesByLevel.computeIfAbsent(level, unused -> new ArrayList<>()).add(value);
      }
    });
    valuesByLevel.forEach((level, values) -> {
      if (values.size() == 1) {
        builder.acrForLevel(level, values.getFirst());
      }
    });
    return builder.amrValuesOf(AssuranceVocabulary.standard()).build();
  }
}
