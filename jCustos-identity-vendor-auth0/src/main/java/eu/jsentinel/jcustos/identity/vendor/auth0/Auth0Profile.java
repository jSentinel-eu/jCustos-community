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
package eu.jsentinel.jcustos.identity.vendor.auth0;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.oidc.api.ClaimsToPermissionsMapper;
import eu.jsentinel.jcustos.oidc.api.ClaimsToRolesMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceTable;
import eu.jsentinel.jcustos.oidc.api.VendorProfile;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * The Auth0 vendor profile (V00.79). Roles are read from a custom claim whose name is a
 * namespace URL (e.g. {@code https://my-app.example/roles}), written into the ID token by an Auth0
 * Action; Auth0 RBAC permissions arrive in the {@code permissions} claim.
 *
 * <p><strong>The namespace belongs to the application (SC070, CWE-1188, CWE-269, since
 * 00.87.00).</strong> Build the profile with {@link #forNamespace(URI)} and a URL the application
 * controls, unique per application of the tenant: an Auth0 Action runs for every client of the
 * tenant unless it checks {@code event.client.client_id}, and every application reads the
 * namespace claim as its own roles. With the shared jCustos default namespace of
 * {@link #INSTANCE} two jCustos applications of one tenant read each other's role claims - a
 * role meant for one application grants rights in the other. Actions that write
 * application-specific roles filter on {@code event.client.client_id} as well. {@link #INSTANCE}
 * and {@link #DEFAULT_NAMESPACE} are kept for compatibility only and will be removed; the public
 * constructor checks its namespace as {@link #forNamespace(URI)} does (decision SC070-D1).
 */
public final class Auth0Profile implements VendorProfile {

  /**
   * The shared jCustos roles namespace of {@link #INSTANCE}.
   *
   * @deprecated shared by every jCustos application (SC070); use {@link #forNamespace(URI)} with
   *     a namespace of the application's own
   */
  @Deprecated(since = "00.87.00", forRemoval = true)
  public static final String DEFAULT_NAMESPACE = "https://jsentinel.eu/roles";

  /**
   * Profile with the shared default namespace.
   *
   * @deprecated two jCustos applications of one Auth0 tenant read each other's role claims under
   *     this namespace (SC070); use {@link #forNamespace(URI)} with a namespace of the
   *     application's own
   */
  @Deprecated(since = "00.87.00", forRemoval = true)
  public static final Auth0Profile INSTANCE = new Auth0Profile(DEFAULT_NAMESPACE, true);

  /** The PAPE multi-factor policy URI Auth0 returns as {@code acr} after multi-factor login. */
  @ExperimentalJCustosApi
  public static final String ACR_MULTI_FACTOR =
      "http://schemas.openid.net/pape/policies/2007/06/multi-factor";

  private static final String HTTPS = "https";
  private static final String SHARED_DOMAIN = "jsentinel.eu";
  /** Domains Auth0 itself reserves for custom claims. */
  private static final List<String> AUTH0_RESERVED_DOMAINS =
      List.of("auth0.com", "webtask.io", "webtask.run");

  private final String rolesNamespace;

  /**
   * A profile reading roles under {@code rolesNamespace}. Since 00.87.00 (SC070, decision
   * SC070-D1) the namespace is checked as by {@link #forNamespace(URI)}.
   *
   * @param rolesNamespace the roles claim name: an absolute {@code https} URL of the application
   * @throws IllegalArgumentException if the namespace is not such a URL, is under
   *                                  {@code jsentinel.eu}, or under a domain Auth0 reserves
   */
  public Auth0Profile(String rolesNamespace) {
    Objects.requireNonNull(rolesNamespace, "rolesNamespace");
    URI uri;
    try {
      uri = new URI(rolesNamespace);
    } catch (URISyntaxException notAUri) {
      throw new IllegalArgumentException("auth0: the roles namespace is not a URI");
    }
    this.rolesNamespace = checkNamespace(uri).fold(URI::toString, reason -> {
      throw new IllegalArgumentException(reason);
    });
  }

  private Auth0Profile(String rolesNamespace, boolean unchecked) {
    this.rolesNamespace = rolesNamespace;
  }

  /**
   * A profile reading roles under the application's own {@code namespace} (SC070). The namespace
   * must be an absolute {@code https} URI with a host the application controls; refused are the
   * shared jCustos namespace (any host under {@code jsentinel.eu}) and hosts under
   * {@code auth0.com}, {@code webtask.io} and {@code webtask.run}, which Auth0 reserves.
   *
   * @param namespace the roles namespace, such as {@code https://app-b.example/roles}
   * @return the profile, or a failure naming the reason
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static Result<Auth0Profile, String> forNamespace(URI namespace) {
    if (namespace == null) {
      return Result.failure("auth0: the roles namespace is required");
    }
    return checkNamespace(namespace).fold(
        checked -> Result.success(new Auth0Profile(checked.toString(), true)),
        Result::failure);
  }

  /**
   * The namespace the roles are read from.
   *
   * @return the roles claim name
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public String rolesNamespace() {
    return rolesNamespace;
  }

  private static Result<URI, String> checkNamespace(URI namespace) {
    if (!namespace.isAbsolute() || !HTTPS.equalsIgnoreCase(namespace.getScheme())) {
      return Result.failure("auth0: the roles namespace must be an absolute https URL");
    }
    String host = namespace.getHost();
    if (host == null || host.isBlank()) {
      return Result.failure("auth0: the roles namespace must name a host");
    }
    String lower = host.toLowerCase(Locale.ROOT);
    if (isUnder(lower, SHARED_DOMAIN)) {
      return Result.failure("auth0: the roles namespace must belong to the application, not to "
          + "the shared jCustos domain " + SHARED_DOMAIN);
    }
    for (String reserved : AUTH0_RESERVED_DOMAINS) {
      if (isUnder(lower, reserved)) {
        return Result.failure("auth0: the roles namespace must not be under " + reserved
            + ", which Auth0 reserves for custom claims");
      }
    }
    return Result.success(namespace);
  }

  private static boolean isUnder(String host, String domain) {
    return host.equals(domain) || host.endsWith("." + domain);
  }

  @Override
  public String id() {
    return "auth0";
  }

  @Override
  public Optional<ClaimsToRolesMapper> rolesMapper() {
    String ns = rolesNamespace;
    return Optional.of((idToken, userInfo) -> {
      Set<RoleName> roles = new LinkedHashSet<>();
      if (idToken.jwt().claims().get(ns) instanceof List<?> list) {
        for (Object o : list) {
          if (o instanceof String s) {
            roles.add(new RoleName(s));
          }
        }
      }
      return roles;
    });
  }

  @Override
  public Optional<ClaimsToPermissionsMapper> permissionsMapper() {
    return Optional.of((idToken, userInfo) -> {
      Set<PermissionName> perms = new LinkedHashSet<>();
      if (idToken.jwt().claims().get("permissions") instanceof List<?> list) {
        for (Object o : list) {
          if (o instanceof String s) {
            perms.add(new PermissionName(s));
          }
        }
      }
      return perms;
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
   * The {@code acr}/{@code amr} preset for Auth0 (bridge concept B.1, item 2). Auth0 confirms a
   * multi-factor login with the {@code acr} {@value #ACR_MULTI_FACTOR} (when requested through
   * {@code acr_values}) and the {@code amr} value {@code mfa}:
   * <ul>
   *   <li>{@value #ACR_MULTI_FACTOR} - {@link AssuranceLevel#MULTI_FACTOR};</li>
   *   <li>without that {@code acr}, the RFC 8176 {@code amr} values through the standard
   *       vocabulary ({@code mfa} - {@link AssuranceLevel#MULTI_FACTOR}, at most that);</li>
   *   <li>anything else is unknown and gives {@link AssuranceLevel#SINGLE_FACTOR} (decision
   *       BR-2).</li>
   * </ul>
   * A step-up for {@link AssuranceLevel#MULTI_FACTOR} requests {@value #ACR_MULTI_FACTOR}
   * ({@link UpstreamAssuranceTable#acrOf}, RF17). Auth0 has no {@code acr} for the stronger
   * levels, so a step-up for them requests {@code prompt=login} only.
   *
   * @param issuer the tenant's issuer, such as {@code https://<tenant>.auth0.com/}; non-blank
   * @return the preset, or a failure for a blank issuer
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static Result<UpstreamAssuranceTable, String> assuranceTable(String issuer) {
    return UpstreamAssuranceTable.forIssuer(issuer)
        .acr(ACR_MULTI_FACTOR, AssuranceLevel.MULTI_FACTOR)
        .acrForLevel(AssuranceLevel.MULTI_FACTOR, ACR_MULTI_FACTOR)
        .amrValuesOf(AssuranceVocabulary.standard())
        .build();
  }
}
