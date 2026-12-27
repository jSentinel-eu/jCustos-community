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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.VersionBumpingRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.testkit.RoleAssignmentStoreContract;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionCheck;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S5c (00.86.00): {@link VersionBumpingRoleAssignmentStore} around the Eclipse Store role and
 * version stores - the store contract holds, every change raises the persisted version, and a
 * session that predates a role grant stays stale across a restart (Architecture-WebAuthn 2.6,
 * 5.5).
 */
@DisplayName("VersionBumpingRoleAssignmentStore over Eclipse Store (S5c)")
class EclipseStoreVersionBumpingRoleAssignmentStoreTest
    extends EclipseStoreContractTestBase
    implements RoleAssignmentStoreContract {

  /** Closes the storage and opens it again at the same directory: a real restart (SL199). */
  @Override
  public RoleAssignmentStore reopen(RoleAssignmentStore store) {
    return restart(reopened -> new VersionBumpingRoleAssignmentStore(
        reopened.roleAssignmentStore(), reopened.securityVersionStore()));
  }

  private static final RoleName OFFICE = new RoleName("office");
  private static final SubjectId ALICE = new SubjectId("alice");
  private static final RoleAssignmentKey ALICE_ROLES =
      new RoleAssignmentKey(TenantId.DEFAULT, ALICE);
  private static final JCustosVersionKey ALICE_VERSION =
      new JCustosVersionKey(TenantId.DEFAULT, ALICE);

  @Override
  public RoleAssignmentStore newStore() {
    return new VersionBumpingRoleAssignmentStore(storage.roleAssignmentStore(),
        storage.securityVersionStore());
  }

  @Test
  @DisplayName("assign, revoke, set and clear raise the persisted version")
  void everyChangeRaisesThePersistedVersion() {
    RoleAssignmentStore store = newStore();

    assertTrue(store.assignRole(ALICE_ROLES, OFFICE));
    assertFalse(store.assignRole(ALICE_ROLES, OFFICE));
    assertTrue(store.revokeRole(ALICE_ROLES, OFFICE));
    store.setRoles(ALICE_ROLES, Set.of(OFFICE));
    store.clearRoles(ALICE_ROLES);

    assertEquals(new JCustosVersion(4L), storage.securityVersionStore().current(ALICE_VERSION));
  }

  @Test
  @DisplayName("a session from before the grant is still stale after a restart")
  void grantSurvivesRestart() {
    JCustosVersion atLogin = storage.securityVersionStore().current(ALICE_VERSION);
    newStore().assignRole(ALICE_ROLES, OFFICE);
    storage.close();
    storage = EclipseStoreJCustosStorage.openAt(tempDir);

    assertEquals(Set.of(OFFICE), storage.roleAssignmentStore().findRoles(ALICE_ROLES));
    JCustosVersionStatus status = new JCustosVersionCheck(storage.securityVersionStore())
        .check(ALICE_VERSION, atLogin);
    assertTrue(status instanceof JCustosVersionStatus.Drifted,
        "the pre-grant session must not come back after a restart");
  }
}
