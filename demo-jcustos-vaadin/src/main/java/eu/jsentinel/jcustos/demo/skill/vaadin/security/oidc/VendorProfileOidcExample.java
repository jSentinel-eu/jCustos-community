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
package eu.jsentinel.jcustos.demo.skill.vaadin.security.oidc;

import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.dx.bootstrap.OidcBootstrap;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinJCustosBootstrap;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinSecurity;
import eu.jsentinel.jcustos.identity.vendor.auth0.Auth0Profile;
import eu.jsentinel.jcustos.identity.vendor.entra.EntraProfile;
import eu.jsentinel.jcustos.identity.vendor.keycloak.KeycloakProfile;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oidc.api.VendorProfile;

import java.net.URI;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * V00.79.20 B9 — reference wiring for an OIDC Relying Party against the three most
 * common IdPs via their {@link VendorProfile}. One line per vendor selects the
 * IdP-specific claim mappers (Keycloak realm/resource roles, Entra app roles unqualified
 * with {@code wid:}/{@code group:} namespaced directory roles and groups + tid tenant,
 * Auth0 roles under a namespace of this application); everything else (discovery, JWKS rotation,
 * ID-token validation, auth-code + PKCE) is identical.
 *
 * <p>This class is a compile-checked example of the public vendor-profile API — it does
 * not auto-run (a live login needs a real IdP). The demo's default login stays
 * username/password; call {@link #configure} from your own init when you have a provider.
 *
 * <p>SB41: {@code .oidc(...)} records and validates this configuration only. No jCustos module
 * builds discovery, the flow or the ID-token validation from it, and the profile's mappers are
 * applied only by a callback that takes them from the {@link VendorProfile} itself (see the
 * {@code jcustos-vaadin-oidc} skill). {@code install()} reports
 * {@code dx/oidc-recorded-not-wired}, an ERROR in STRICT.
 */
public final class VendorProfileOidcExample {

  /** The vendors this demo shows a one-line profile for. */
  public enum Idp {
    KEYCLOAK, ENTRA, AUTH0;
  }

  private VendorProfileOidcExample() {
  }

  /**
   * The profile for {@code idp}. For Auth0 the roles are read under a namespace of this
   * application, {@code https://<host of the redirect URI>/roles} (SC070): every Auth0 Action of
   * the tenant may write the claim, and under the shared jCustos default namespace two jCustos
   * applications of one tenant would read each other's roles. Let the Action that writes the
   * roles check {@code event.client.client_id} as well. An unusable namespace stops the wiring
   * (fail closed); there is no fallback to the deprecated {@code Auth0Profile.INSTANCE}.
   */
  static VendorProfile profileFor(Idp idp, URI redirectUri) {
    return switch (idp) {
      case KEYCLOAK -> KeycloakProfile.INSTANCE;
      case ENTRA -> EntraProfile.INSTANCE;
      case AUTH0 -> Auth0Profile.forNamespace(auth0RolesNamespace(redirectUri))
          .fold(profile -> profile, reason -> {
            throw new IllegalStateException(reason);
          });
    };
  }

  /** {@code https://<host of the redirect URI>/roles}, the Auth0 roles namespace of this application. */
  static URI auth0RolesNamespace(URI redirectUri) {
    return URI.create("https://" + redirectUri.getHost() + "/roles");
  }

  /**
   * The {@code .oidc(...)} recording lambda for {@code idp}: issuer + client + redirect +
   * scopes + the vendor profile. An explicit {@code .rolesMapper(...)} after
   * {@code .vendor(...)} would still win.
   */
  public static Consumer<OidcBootstrap> wiring(
      Idp idp, String issuer, String clientId, String clientSecret, URI redirectUri) {
    Objects.requireNonNull(idp, "idp");
    Objects.requireNonNull(issuer, "issuer");
    Objects.requireNonNull(clientId, "clientId");
    Objects.requireNonNull(clientSecret, "clientSecret");
    Objects.requireNonNull(redirectUri, "redirectUri");
    VendorProfile profile = profileFor(idp, redirectUri);
    return o -> o
        .issuer(issuer)
        .clientId(clientId)
        .clientAuthentication(new ClientAuthentication.ClientSecretBasic(
            clientId, SecretValue.ofString(clientSecret)))
        .redirectUri(redirectUri)
        .scope("openid", "profile", "email")
        .vendor(profile);
  }

  /**
   * Builds (but does not {@code install()}) a Vaadin bootstrap with the vendor OIDC
   * profile recorded — so the caller decides when/whether to install against a live IdP.
   */
  public static VaadinJCustosBootstrap configure(
      Idp idp, String issuer, String clientId, String clientSecret, URI redirectUri) {
    return VaadinSecurity.bootstrap()
        .oidc(wiring(idp, issuer, clientId, clientSecret, redirectUri));
  }
}
