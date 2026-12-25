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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.roles.RequiresRoleEvaluator;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.jwt.api.JoseHeader;
import eu.jsentinel.jcustos.jwt.api.ValidatedJwt;
import eu.jsentinel.jcustos.oidc.api.ValidatedIdToken;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@DisplayName("EntraProfile — namespaced roles from roles/wids/groups + tenant from tid")
class EntraProfileTest {

  private static ValidatedIdToken idToken(Map<String, Object> claims) {
    return new ValidatedIdToken(new ValidatedJwt("c",
        new JoseHeader("RS256", Optional.empty(), Optional.empty()), claims, Instant.now()),
        Optional.empty(), Optional.empty(), Optional.empty(), List.of(), Optional.empty(),
        Optional.empty());
  }

  private static Set<RoleName> mapRoles(Map<String, Object> claims) {
    return EntraProfile.INSTANCE.rolesMapper().orElseThrow().mapRoles(idToken(claims), Optional.empty());
  }

  private static Set<RoleName> roleNames(String... names) {
    return Set.copyOf(Arrays.stream(names).map(RoleName::new).toList());
  }

  private static AuthorizationDecision requireAdmin(Set<RoleName> roles) throws NoSuchMethodException {
    RequiresRole annotation = Fixtures.class.getDeclaredMethod("admin").getAnnotation(RequiresRole.class);
    JCustosSubject subject = new JCustosSubject("entra-user", "Entra User", roles, Set.of());
    return new RequiresRoleEvaluator().evaluate(
        new AccessContext(Optional.of(subject), "rest-endpoint", "/admin", "access", Map.of()),
        annotation);
  }

  @Test
  @DisplayName("keeps app roles unqualified and namespaces wids and groups (ER53)")
  void namespacesRoleSources() {
    Set<RoleName> roles = mapRoles(Map.of("roles", List.of("App.Admin"), "wids", List.of("wid-1"),
        "groups", List.of("grp-a")));
    assertEquals(roleNames("App.Admin", "wid:wid-1", "group:grp-a"), roles);
  }

  @Test
  @DisplayName("an app role and a group of the same name stay apart (ER53)")
  void appRoleAndGroupOfSameNameStayApart() {
    Set<RoleName> roles = mapRoles(Map.of("roles", List.of("admin"), "groups", List.of("admin")));
    assertEquals(roleNames("admin", "group:admin"), roles);
  }

  @Test
  @DisplayName("a group named like an app role does not satisfy @RequiresRole (ER53, CWE-269)")
  void groupNamedLikeAppRoleDoesNotSatisfyRequiresRole() throws NoSuchMethodException {
    Set<RoleName> roles = mapRoles(Map.of("groups", List.of("admin")));
    assertEquals(roleNames("group:admin"), roles);
    assertFalse(roles.contains(new RoleName("admin")));
    assertInstanceOf(AuthorizationDecision.Forbidden.class, requireAdmin(roles));
  }

  @Test
  @DisplayName("a directory role id equal to an app role does not satisfy @RequiresRole (ER53)")
  void directoryRoleNamedLikeAppRoleDoesNotSatisfyRequiresRole() throws NoSuchMethodException {
    Set<RoleName> roles = mapRoles(Map.of("wids", List.of("admin")));
    assertEquals(roleNames("wid:admin"), roles);
    assertInstanceOf(AuthorizationDecision.Forbidden.class, requireAdmin(roles));
  }

  @Test
  @DisplayName("the app role itself still satisfies @RequiresRole")
  void appRoleSatisfiesRequiresRole() throws NoSuchMethodException {
    assertInstanceOf(AuthorizationDecision.Granted.class,
        requireAdmin(mapRoles(Map.of("roles", List.of("admin")))));
  }

  @Test
  @DisplayName("the namespaces are published as constants")
  void prefixConstants() {
    assertEquals("wid:", EntraProfile.RolesMapper.DIRECTORY_ROLE_PREFIX);
    assertEquals("group:", EntraProfile.RolesMapper.GROUP_PREFIX);
    assertEquals(roleNames(EntraProfile.RolesMapper.GROUP_PREFIX + "grp-a"),
        mapRoles(Map.of("groups", List.of("grp-a"))));
  }

  @Test
  @DisplayName("missing, wrong-typed, blank and non-string claim values give no roles")
  void missingOrWrongTypedClaimsGiveNoRoles() {
    assertEquals(Set.of(), mapRoles(Map.of()));
    assertEquals(Set.of(), mapRoles(Map.of("roles", "admin", "wids", Map.of("x", "y"),
        "groups", 42)));
    assertEquals(Set.of(), mapRoles(Map.of("roles", List.of(" ", ""), "wids", List.of(7),
        "groups", List.of(""))));
  }

  @Test
  @DisplayName("maps the tid claim to the tenant")
  void mapsTid() {
    Optional<TenantId> tenant = EntraProfile.INSTANCE.tenantMapper().orElseThrow().mapTenant(
        idToken(Map.of("tid", "contoso-tenant")), Optional.empty());
    assertEquals(Optional.of(TenantId.of("contoso-tenant")), tenant);
  }

  @Test
  @DisplayName("profile id is entra")
  void id() {
    assertEquals("entra", EntraProfile.INSTANCE.id());
  }

  static class Fixtures {
    @RequiresRole("admin")
    void admin() {
    }
  }
}
