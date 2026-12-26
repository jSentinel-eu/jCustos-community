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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.oidc.api.ClaimsToTenantMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceTable;
import eu.jsentinel.jcustos.oidc.api.VendorProfile;

import java.util.Optional;

/**
 * The Google vendor profile (V00.79). Google does not emit roles, but Workspace
 * tokens carry the hosted-domain {@code hd} claim, mapped here to the tenant — the
 * natural multi-tenant boundary for Workspace logins. (Google's other quirks —
 * mandatory PKCE for confidential clients, a missing {@code at_hash} on some v1
 * endpoints, strict {@code email_verified} — are configuration concerns documented
 * for the consumer, not claim mappings.)
 *
 * <p>SL195: what this profile does <em>not</em> do. It does not check
 * {@code email_verified} - an application that links a federated login to a local account
 * by e-mail address checks the claim itself -, it does not restrict {@code hd} to a domain
 * (a token without {@code hd} or with another domain is mapped all the same), and it does
 * not enforce PKCE. Until 00.86.00 the published module description claimed the first and
 * the last.</p>
 */
public final class GoogleProfile implements VendorProfile {

  public static final GoogleProfile INSTANCE = new GoogleProfile();

  public GoogleProfile() {
  }

  @Override
  public String id() {
    return "google";
  }

  @Override
  public Optional<ClaimsToTenantMapper> tenantMapper() {
    return Optional.of((idToken, userInfo) ->
        idToken.jwt().claim("hd", String.class).map(TenantId::of));
  }

  /** The issuer of Google's ID tokens. */
  @ExperimentalJCustosApi
  public static final String ISSUER = "https://accounts.google.com";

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
   * The {@code acr}/{@code amr} preset for Google (bridge concept B.1, item 2). Google's ID tokens
   * carry no reliable statement about the factors of a sign-in - 2-Step Verification is an account
   * setting, not a claim - so the preset rates no value: every Google login counts as
   * {@link AssuranceLevel#SINGLE_FACTOR}, and a value Google does send is logged as unknown
   * (decision BR-2). A route that needs more combines the Google login with a local second
   * factor (security key or TOTP, concept B.1, item 5).
   *
   * @param issuer Google's issuer, {@value #ISSUER}; non-blank
   * @return the preset, or a failure for a blank issuer
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static Result<UpstreamAssuranceTable, String> assuranceTable(String issuer) {
    return UpstreamAssuranceTable.forIssuer(issuer).build();
  }
}
