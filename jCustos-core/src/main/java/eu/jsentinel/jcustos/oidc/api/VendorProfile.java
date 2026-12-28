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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Optional;

/**
 * A vendor-specific bundle of OIDC claim mappers (V00.79). Real IdPs diverge from
 * the spec on where they put roles / groups / tenant — Keycloak uses
 * {@code realm_access.roles}, Entra uses {@code wids}/{@code roles}/{@code groups},
 * Auth0 uses a namespaced custom claim. A {@code VendorProfile} packages the
 * matching {@link ClaimsToRolesMapper} / {@link ClaimsToPermissionsMapper} /
 * {@link ClaimsToTenantMapper} / {@link ClaimsToSubjectMapper} so a consumer takes the
 * mappers from one object instead of choosing each individually. The callback that turns the
 * validated ID token into a subject applies them; {@code .oidc(o -> o.vendor(...))} on the
 * bootstrap only records the profile and applies nothing (SB41). Each override is optional;
 * an empty {@link Optional} means "keep the spec-clean default". The concrete profiles live in the opt-in
 * {@code jCustos-identity-vendor-*} modules.
 *
 * @since 00.79.00
 */
@ExperimentalJCustosApi
public interface VendorProfile {

  /** @return a stable vendor id (e.g. {@code "keycloak"}, {@code "entra"}). */
  String id();

  /** @return the vendor roles mapper, if the profile overrides role extraction. */
  default Optional<ClaimsToRolesMapper> rolesMapper() {
    return Optional.empty();
  }

  /** @return the vendor permissions mapper, if any. */
  default Optional<ClaimsToPermissionsMapper> permissionsMapper() {
    return Optional.empty();
  }

  /** @return the vendor tenant mapper, if any. */
  default Optional<ClaimsToTenantMapper> tenantMapper() {
    return Optional.empty();
  }

  /**
   * A subject mapper that replaces the issuer-prefixed default. Such a mapper must bind the
   * subject id to the issuing instance as the default does (R-EXIT-1; SC072, since 00.87.00):
   * an account id that is unique per instance only - GitHub's numeric id on github.com and on
   * each Enterprise Server - must never meet the same id of another instance in one subject.
   *
   * @return a fully custom subject mapper, if the vendor needs more than role/tenant overrides.
   */
  default Optional<ClaimsToSubjectMapper> subjectMapper() {
    return Optional.empty();
  }

  /**
   * The preset that rates the {@code acr}/{@code amr} claims of this vendor for one issuer
   * (TOTP/bridge concept B.1, item 2). The preset is bound to {@code issuer} and rates no other
   * issuer's claims; register it with {@link UpstreamAssuranceMappers#use(UpstreamAssuranceMapper)}
   * (or combine several with {@link UpstreamAssuranceMapper#byIssuer(java.util.Map)}). Values the
   * preset does not know count as {@code SINGLE_FACTOR} (decision BR-2). Like
   * {@link #rolesMapper()}, the answer is an {@code Optional}; the static
   * {@code assuranceTable(...)} factories of the vendor modules return a {@code Result} that names
   * why a preset could not be built.
   *
   * @param issuer the {@code iss} of the ID tokens of this vendor's tenant or realm; non-blank
   * @return the preset, or empty when the vendor has none (the default) or {@code issuer} is
   *     blank
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  default Optional<UpstreamAssuranceMapper> assuranceMapper(String issuer) {
    return Optional.empty();
  }
}
