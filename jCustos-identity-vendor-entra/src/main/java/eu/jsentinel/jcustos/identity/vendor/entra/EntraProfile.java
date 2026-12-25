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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.oidc.api.ClaimsToRolesMapper;
import eu.jsentinel.jcustos.oidc.api.ClaimsToTenantMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceTable;
import eu.jsentinel.jcustos.oidc.api.UserInfoResponse;
import eu.jsentinel.jcustos.oidc.api.ValidatedIdToken;
import eu.jsentinel.jcustos.oidc.api.VendorProfile;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The Entra ID (Azure AD) vendor profile (V00.79). Entra emits app roles in
 * {@code roles}, directory roles in {@code wids} and group memberships in
 * {@code groups} (depending on app configuration); {@link RolesMapper} maps all three,
 * each in its own namespace. The tenant is the {@code tid} claim. Reads only the signed
 * ID-token claims.
 */
public final class EntraProfile implements VendorProfile {

  public static final EntraProfile INSTANCE = new EntraProfile();

  /** Entra {@code amr}: multi-factor authentication was performed. */
  @ExperimentalJCustosApi
  public static final String AMR_MFA = "mfa";

  /** Entra {@code amr}: Windows Hello for Business or another passwordless multi-factor sign-in. */
  @ExperimentalJCustosApi
  public static final String AMR_NGCMFA = "ngcmfa";

  /** Entra {@code amr}: a FIDO2 security key or passkey was used. */
  @ExperimentalJCustosApi
  public static final String AMR_FIDO = "fido";

  public EntraProfile() {
  }

  @Override
  public String id() {
    return "entra";
  }

  @Override
  public Optional<ClaimsToRolesMapper> rolesMapper() {
    return Optional.of(new RolesMapper());
  }

  @Override
  public Optional<ClaimsToTenantMapper> tenantMapper() {
    return Optional.of(new TenantMapper());
  }

  /**
   * Maps the three Entra role sources to {@link RoleName}s, each in its own namespace.
   *
   * <p><strong>ER53 (CWE-269):</strong> the three claims come from authorities of different
   * trust. {@code roles} are app roles that the owner of this application defines and assigns;
   * {@code wids} are the template ids of the user's directory roles, which tenant administrators
   * assign; {@code groups} are group memberships, and in a default tenant every user may create
   * security groups and add members to them. Merging them into one unqualified role space let a
   * group, or a directory role, whose identifier equals an app role name satisfy
   * {@code @RequiresRole} for that app role - the privilege escalation that the Keycloak profile
   * closed with JS-SEC-042. Since 00.87.00 the mapper therefore emits:
   * <ul>
   *   <li>each {@code roles} value unqualified, for example {@code admin};</li>
   *   <li>each {@code wids} value as {@value #DIRECTORY_ROLE_PREFIX}{@code <id>};</li>
   *   <li>each {@code groups} value as {@value #GROUP_PREFIX}{@code <id>}.</li>
   * </ul>
   * A token with {@code roles=["admin"]} and {@code groups=["admin"]} therefore maps to
   * <code>{admin, group:admin}</code>, and a token with only {@code groups=["admin"]} does not
   * satisfy {@code @RequiresRole("admin")}. An application that authorises by group or
   * directory role names the namespaced role, for example
   * {@code @RequiresRole("group:6f1e...")}. There is no opt-in for the former flat merging
   * (decision ER53-D1). A claim that is missing or not an array of strings contributes no
   * roles; blank and non-string entries are skipped.
   */
  public static final class RolesMapper implements ClaimsToRolesMapper {

    /**
     * Namespace of the directory roles taken from the {@code wids} claim.
     *
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public static final String DIRECTORY_ROLE_PREFIX = "wid:";

    /**
     * Namespace of the group memberships taken from the {@code groups} claim.
     *
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public static final String GROUP_PREFIX = "group:";

    private static final String CLAIM_ROLES = "roles";
    private static final String CLAIM_WIDS = "wids";
    private static final String CLAIM_GROUPS = "groups";
    private static final String NO_PREFIX = "";

    @Override
    public Set<RoleName> mapRoles(ValidatedIdToken idToken, Optional<UserInfoResponse> userInfo) {
      Map<String, Object> claims = idToken.jwt().claims();
      Set<RoleName> roles = new LinkedHashSet<>();
      addStrings(claims.get(CLAIM_ROLES), NO_PREFIX, roles);
      addStrings(claims.get(CLAIM_WIDS), DIRECTORY_ROLE_PREFIX, roles);
      addStrings(claims.get(CLAIM_GROUPS), GROUP_PREFIX, roles);
      return roles;
    }

    private static void addStrings(Object value, String prefix, Set<RoleName> roles) {
      if (value instanceof List<?> list) {
        for (Object o : list) {
          if (o instanceof String s && !s.isBlank()) {
            roles.add(new RoleName(prefix + s));
          }
        }
      }
    }
  }

  /** Maps the Entra {@code tid} claim to a {@link TenantId}. */
  public static final class TenantMapper implements ClaimsToTenantMapper {
    @Override
    public Optional<TenantId> mapTenant(ValidatedIdToken idToken, Optional<UserInfoResponse> userInfo) {
      return idToken.jwt().claim("tid", String.class).map(TenantId::of);
    }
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
   * The {@code acr}/{@code amr} preset for Entra ID (bridge concept B.1, item 2). Entra rates a
   * sign-in by its {@code amr} values (v1.0 tokens; v2.0 tokens carry them only when configured);
   * its {@code acr} ({@code "1"} in v1.0 tokens) says nothing about the factors and is not rated,
   * and the authentication-context claim {@code acrs} names application-defined contexts, not
   * levels. Conservative reading, so that no claim overstates the sign-in:
   * <ul>
   *   <li>{@value #AMR_MFA} and {@value #AMR_NGCMFA} (Windows Hello / passwordless with
   *       multi-factor) - {@link AssuranceLevel#MULTI_FACTOR};</li>
   *   <li>{@value #AMR_FIDO} (FIDO2 security key or passkey) - {@link AssuranceLevel#MULTI_FACTOR}
   *       as well: the claim says neither whether the key is device-bound nor which policy
   *       enforced it, so it does not count as phishing-resistant on its own;</li>
   *   <li>{@code pwd}, {@code rsa}, {@code otp}, {@code fed}, {@code wia}, {@code wiaormfa},
   *       {@code none} - {@link AssuranceLevel#SINGLE_FACTOR};</li>
   *   <li>other RFC 8176 values through the standard vocabulary (at most
   *       {@link AssuranceLevel#MULTI_FACTOR}); anything else is unknown and gives
   *       {@link AssuranceLevel#SINGLE_FACTOR} (decision BR-2).</li>
   * </ul>
   *
   * @param issuer the tenant's issuer, such as
   *               {@code https://login.microsoftonline.com/<tenant-id>/v2.0}; non-blank
   * @return the preset, or a failure for a blank issuer
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static Result<UpstreamAssuranceTable, String> assuranceTable(String issuer) {
    return UpstreamAssuranceTable.forIssuer(issuer)
        .amr("pwd", AssuranceLevel.SINGLE_FACTOR)
        .amr("rsa", AssuranceLevel.SINGLE_FACTOR)
        .amr("otp", AssuranceLevel.SINGLE_FACTOR)
        .amr("fed", AssuranceLevel.SINGLE_FACTOR)
        .amr("wia", AssuranceLevel.SINGLE_FACTOR)
        .amr("wiaormfa", AssuranceLevel.SINGLE_FACTOR)
        .amr("none", AssuranceLevel.SINGLE_FACTOR)
        .amr(AMR_MFA, AssuranceLevel.MULTI_FACTOR)
        .amr(AMR_NGCMFA, AssuranceLevel.MULTI_FACTOR)
        .amr(AMR_FIDO, AssuranceLevel.MULTI_FACTOR)
        .amrValuesOf(AssuranceVocabulary.standard())
        .build();
  }
}
