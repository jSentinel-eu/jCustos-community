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
package eu.jsentinel.jcustos.credential.webauthn.requirement;

import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.StaticRoleHierarchy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC024 (00.87.00): {@link AccountSecurityKeyRules#impliedRoles} - the role set the admission
 * checks grant rights for, offered publicly so that a rule outside this package (the consent
 * step-up of the authorisation server) asks the same set. Real hierarchies, no stubs.
 */
@DisplayName("SC024 - AccountSecurityKeyRules.impliedRoles")
class AccountSecurityKeyRulesImpliedRolesTest {

  private static final RoleName CHIEF = new RoleName("CHIEF");
  private static final RoleName FINANCE = new RoleName("FINANCE");
  private static final RoleName OFFICE = new RoleName("OFFICE");
  private static final RoleName USER = new RoleName("USER");

  @Test
  @DisplayName("the assigned roles and every role they imply")
  void closureUnderTheHierarchy() {
    RoleHierarchy hierarchy = StaticRoleHierarchy.builder()
        .role(CHIEF).inheritsFrom(FINANCE)
        .role(FINANCE).inheritsFrom(OFFICE)
        .build();

    assertEquals(Set.of(CHIEF, FINANCE, OFFICE, USER),
        AccountSecurityKeyRules.impliedRoles(Set.of(CHIEF, USER), () -> hierarchy).getOrThrow());
  }

  @Test
  @DisplayName("without a hierarchy the assigned roles alone; no roles, no roles")
  void withoutHierarchy() {
    assertEquals(Set.of(CHIEF), AccountSecurityKeyRules.impliedRoles(Set.of(CHIEF),
        () -> NoopRoleHierarchy.INSTANCE).getOrThrow());
    assertEquals(Set.of(), AccountSecurityKeyRules.impliedRoles(Set.of(),
        () -> NoopRoleHierarchy.INSTANCE).getOrThrow());
  }

  @Test
  @DisplayName("a failing or missing hierarchy is a failure, never the assigned roles")
  void failingHierarchy_failsClosed() {
    RoleHierarchy failing = role -> {
      throw new IllegalStateException("hierarchy store down");
    };

    assertTrue(AccountSecurityKeyRules.impliedRoles(Set.of(CHIEF), () -> failing).isFailure());
    assertTrue(AccountSecurityKeyRules.impliedRoles(Set.of(CHIEF), () -> null).isFailure());
  }
}
