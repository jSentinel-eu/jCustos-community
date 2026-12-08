package eu.jsentinel.jcustos.dx.internal;

import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.RefreshTokenFamilyStore;
import eu.jsentinel.jcustos.oauth2.api.StateStore;

import java.net.URI;
import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Mutable accumulator for the V00.77 {@code .oauth2(...)} sub-builder. Holds the
 * recorded Relying-Party configuration; validated by
 * {@code AbstractJCustosBootstrap.applyOAuth2Configuration(...)}. PKCE and
 * refresh-rotation default to {@code true} (the secure defaults).
 *
 * <p>SB41: no shipped jCustos module reads this state. The bootstrap validates it and reports
 * {@code dx/oauth2-recorded-not-wired}; it is not listed in {@code JCustosRuntime.services()}.
 */
public final class OAuth2State {

  /** Set by every setter; see {@link #hasAnySelection()}. */
  private boolean touched;
  private String clientId;
  private ClientAuthentication clientAuthentication;
  private URI authorizationEndpoint;
  private URI tokenEndpoint;
  private URI revocationEndpoint;
  private URI introspectionEndpoint;
  private URI deviceAuthorizationEndpoint;
  private URI redirectUri;
  private final Set<String> scopes = new LinkedHashSet<>();
  private boolean pkceRequired = true;
  private boolean refreshTokenRotation = true;
  private StateStore stateStore;
  private Duration stateTtl;
  private RefreshTokenFamilyStore refreshTokenFamilyStore;
  private Duration introspectionCacheTtl;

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

  public URI authorizationEndpoint() {
    return authorizationEndpoint;
  }

  public void authorizationEndpoint(URI value) {
    touched = true;
    this.authorizationEndpoint = value;
  }

  public URI tokenEndpoint() {
    return tokenEndpoint;
  }

  public void tokenEndpoint(URI value) {
    touched = true;
    this.tokenEndpoint = value;
  }

  public URI revocationEndpoint() {
    return revocationEndpoint;
  }

  public void revocationEndpoint(URI value) {
    touched = true;
    this.revocationEndpoint = value;
  }

  public URI introspectionEndpoint() {
    return introspectionEndpoint;
  }

  public void introspectionEndpoint(URI value) {
    touched = true;
    this.introspectionEndpoint = value;
  }

  public URI deviceAuthorizationEndpoint() {
    return deviceAuthorizationEndpoint;
  }

  public void deviceAuthorizationEndpoint(URI value) {
    touched = true;
    this.deviceAuthorizationEndpoint = value;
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

  public boolean pkceRequired() {
    return pkceRequired;
  }

  public void pkceRequired(boolean value) {
    touched = true;
    this.pkceRequired = value;
  }

  public boolean refreshTokenRotation() {
    return refreshTokenRotation;
  }

  public void refreshTokenRotation(boolean value) {
    touched = true;
    this.refreshTokenRotation = value;
  }

  public StateStore stateStore() {
    return stateStore;
  }

  public void stateStore(StateStore value) {
    touched = true;
    this.stateStore = value;
  }

  public Duration stateTtl() {
    return stateTtl;
  }

  public void stateTtl(Duration value) {
    touched = true;
    this.stateTtl = value;
  }

  public RefreshTokenFamilyStore refreshTokenFamilyStore() {
    return refreshTokenFamilyStore;
  }

  public void refreshTokenFamilyStore(RefreshTokenFamilyStore value) {
    touched = true;
    this.refreshTokenFamilyStore = value;
  }

  public Duration introspectionCacheTtl() {
    return introspectionCacheTtl;
  }

  public void introspectionCacheTtl(Duration value) {
    touched = true;
    this.introspectionCacheTtl = value;
  }

  /**
   * Whether any setter of the sub-builder was called. Until 00.84.30 only a few fields
   * counted, so a block that set only a flag (for example {@code pkceRequired(false)}) was
   * skipped without a finding (SB41). An empty
   * {@code .oauth2(o->{})} stays silent.
   *
   * @return {@code true} once any setter was called
   */
  public boolean hasAnySelection() {
    return touched;
  }
}
