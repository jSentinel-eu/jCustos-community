package eu.jsentinel.jcustos.dx.internal;

import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oidc.api.ClaimsToPermissionsMapper;
import eu.jsentinel.jcustos.oidc.api.ClaimsToRolesMapper;
import eu.jsentinel.jcustos.oidc.api.ClaimsToSubjectMapper;
import eu.jsentinel.jcustos.oidc.api.ClaimsToTenantMapper;
import eu.jsentinel.jcustos.oidc.api.IdTokenValidator;
import eu.jsentinel.jcustos.oidc.api.OidcDiscoveryClient;
import eu.jsentinel.jcustos.oidc.api.UserInfoClient;

import java.net.URI;
import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Mutable accumulator for the V00.78 {@code .oidc(...)} sub-builder. Holds the
 * recorded OIDC Relying-Party configuration; validated by
 * {@code AbstractJCustosBootstrap.applyOidcConfiguration(...)}. {@code nonce} is
 * required by default (the secure default).
 *
 * <p>SB41: no shipped jCustos module reads this state - not the nonce flag, {@code max_age},
 * {@code acr_values}, the mappers of a vendor profile nor the post-logout redirect URI. The
 * bootstrap validates it and reports {@code dx/oidc-recorded-not-wired}; it is not listed in
 * {@code JCustosRuntime.services()}.
 */
public final class OidcState {

  /** Set by every setter; see {@link #hasAnySelection()}. */
  private boolean touched;
  private String issuer;
  private String clientId;
  private ClientAuthentication clientAuthentication;
  private URI redirectUri;
  private final Set<String> scopes = new LinkedHashSet<>();
  private boolean requireNonce = true;
  private Duration maxAge;
  private final Set<String> acrValues = new LinkedHashSet<>();
  private boolean userInfoEnabled;
  private boolean logoutEnabled;
  private URI postLogoutRedirectUri;
  private ClaimsToSubjectMapper claimsMapper;
  private ClaimsToRolesMapper rolesMapper;
  private ClaimsToPermissionsMapper permissionsMapper;
  private ClaimsToTenantMapper tenantMapper;
  private OidcDiscoveryClient discoveryClient;
  private IdTokenValidator idTokenValidator;
  private UserInfoClient userInfoClient;

  public String issuer() {
    return issuer;
  }

  public void issuer(String value) {
    touched = true;
    this.issuer = value;
  }

  public String clientId() {
    return clientId;
  }

  public void clientId(String value) {
    touched = true;
    this.clientId = value;
  }

  public ClientAuthentication clientAuthentication() {
    return clientAuthentication;
  }

  public void clientAuthentication(ClientAuthentication value) {
    touched = true;
    this.clientAuthentication = value;
  }

  public URI redirectUri() {
    return redirectUri;
  }

  public void redirectUri(URI value) {
    touched = true;
    this.redirectUri = value;
  }

  public Set<String> scopes() {
    return Set.copyOf(scopes);
  }

  public void addScopes(String... values) {
    touched = true;
    if (values != null) {
      for (String v : values) {
        if (v != null && !v.isBlank()) {
          scopes.add(v);
        }
      }
    }
  }

  public boolean requireNonce() {
    return requireNonce;
  }

  public void requireNonce(boolean value) {
    touched = true;
    this.requireNonce = value;
  }

  public Duration maxAge() {
    return maxAge;
  }

  public void maxAge(Duration value) {
    touched = true;
    this.maxAge = value;
  }

  public Set<String> acrValues() {
    return Set.copyOf(acrValues);
  }

  public void addAcrValues(String... values) {
    touched = true;
    if (values != null) {
      for (String v : values) {
        if (v != null && !v.isBlank()) {
          acrValues.add(v);
        }
      }
    }
  }

  public boolean userInfoEnabled() {
    return userInfoEnabled;
  }

  public void userInfoEnabled(boolean value) {
    touched = true;
    this.userInfoEnabled = value;
  }

  public boolean logoutEnabled() {
    return logoutEnabled;
  }

  public void logoutEnabled(boolean value) {
    touched = true;
    this.logoutEnabled = value;
  }

  public URI postLogoutRedirectUri() {
    return postLogoutRedirectUri;
  }

  public void postLogoutRedirectUri(URI value) {
    touched = true;
    this.postLogoutRedirectUri = value;
  }

  public ClaimsToSubjectMapper claimsMapper() {
    return claimsMapper;
  }

  public void claimsMapper(ClaimsToSubjectMapper value) {
    touched = true;
    this.claimsMapper = value;
  }

  public ClaimsToRolesMapper rolesMapper() {
    return rolesMapper;
  }

  public void rolesMapper(ClaimsToRolesMapper value) {
    touched = true;
    this.rolesMapper = value;
  }

  public ClaimsToPermissionsMapper permissionsMapper() {
    return permissionsMapper;
  }

  public void permissionsMapper(ClaimsToPermissionsMapper value) {
    touched = true;
    this.permissionsMapper = value;
  }

  public ClaimsToTenantMapper tenantMapper() {
    return tenantMapper;
  }

  public void tenantMapper(ClaimsToTenantMapper value) {
    touched = true;
    this.tenantMapper = value;
  }

  public OidcDiscoveryClient discoveryClient() {
    return discoveryClient;
  }

  public void discoveryClient(OidcDiscoveryClient value) {
    touched = true;
    this.discoveryClient = value;
  }

  public IdTokenValidator idTokenValidator() {
    return idTokenValidator;
  }

  public void idTokenValidator(IdTokenValidator value) {
    touched = true;
    this.idTokenValidator = value;
  }

  public UserInfoClient userInfoClient() {
    return userInfoClient;
  }

  public void userInfoClient(UserInfoClient value) {
    touched = true;
    this.userInfoClient = value;
  }

  /**
   * Records that the builder was used without setting a field, as {@code .vendor(...)} does
   * for a profile that supplies no mapper (SB41).
   */
  public void markTouched() {
    touched = true;
  }

  /**
   * Whether any setter of the sub-builder, or {@code .vendor(...)}, was called. Until 00.84.30
   * only a few fields counted, so a block that set only a flag (for example
   * {@code requireNonce(false)}) was skipped without a finding (SB41). An empty
   * {@code .oidc(o->{})} stays silent.
   *
   * @return {@code true} once any setter was called
   */
  public boolean hasAnySelection() {
    return touched;
  }
}
