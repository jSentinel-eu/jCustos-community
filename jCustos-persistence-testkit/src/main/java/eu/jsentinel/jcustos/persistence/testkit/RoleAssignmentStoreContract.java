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
package eu.jsentinel.jcustos.persistence.testkit;

import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Contract every {@link RoleAssignmentStore} implementation must
 * satisfy.
 *
 * <p>Concurrency cases covered (SL200, since 00.87.00): a revocation racing an
 * assignment of another role to the same key, in 50 rounds
 * ({@code revocationSurvivesConcurrentAssignment}), and {@value #CONCURRENT_CALLS}
 * concurrent assignments of different roles to one key
 * ({@code concurrentAssignmentsAreAllKept}). A store that reads the role set,
 * changes the copy and writes it back without a lock passes every sequential
 * test and fails them: it brings a revoked role back or loses an
 * assignment.</p>
 *
 * <p>Restart (SL199, since 00.87.00): {@code sl199RevocationSurvivesARestart} restarts the
 * store with {@link #reopen(RoleAssignmentStore)}: a revoked role and cleared roles do not come
 * back, granted ones are still there. A durable store overrides {@code reopen}, a store that
 * lives as long as its process {@link #processScoped()}; a binding that does neither fails it
 * (see {@link StoreRestart}).</p>
 */
@DisplayName("RoleAssignmentStore — contract")
public interface RoleAssignmentStoreContract {

  /**
   * @return a fresh, empty {@code RoleAssignmentStore}
   */
  RoleAssignmentStore newStore();

  RoleName ADMIN = new RoleName("ADMIN");
  RoleName EDITOR = new RoleName("EDITOR");
  RoleName VIEWER = new RoleName("VIEWER");

  /**
   * Builds an assignment key in the default tenant.
   *
   * @param subject username
   * @return new key
   */
  default RoleAssignmentKey key(String subject) {
    return new RoleAssignmentKey(TenantId.DEFAULT, new SubjectId(subject));
  }

  @Test
  @DisplayName("findRoles returns an empty set for an unknown key")
  default void unknownKeyReturnsEmpty() {
    RoleAssignmentStore store = newStore();
    assertTrue(store.findRoles(key("ghost")).isEmpty());
  }

  @Test
  @DisplayName("findRoles returns an immutable defensive copy")
  default void findRolesImmutable() {
    RoleAssignmentStore store = newStore();
    store.assignRole(key("alice"), ADMIN);
    Set<RoleName> roles = store.findRoles(key("alice"));
    assertThrows(UnsupportedOperationException.class, () -> roles.add(EDITOR));
  }

  @Test
  @DisplayName("setRoles replaces the role set wholesale")
  default void setRolesReplaces() {
    RoleAssignmentStore store = newStore();
    store.setRoles(key("alice"), Set.of(ADMIN, EDITOR));
    store.setRoles(key("alice"), Set.of(VIEWER));
    assertEquals(Set.of(VIEWER), store.findRoles(key("alice")));
  }

  @Test
  @DisplayName("setRoles with an empty set clears the entry")
  default void setRolesEmptyClears() {
    RoleAssignmentStore store = newStore();
    store.setRoles(key("alice"), Set.of(ADMIN));
    store.setRoles(key("alice"), Set.of());
    assertTrue(store.findRoles(key("alice")).isEmpty());
  }

  @Test
  @DisplayName("setRoles with null is treated as empty")
  default void setRolesNullClears() {
    RoleAssignmentStore store = newStore();
    store.setRoles(key("alice"), Set.of(ADMIN));
    store.setRoles(key("alice"), null);
    assertTrue(store.findRoles(key("alice")).isEmpty());
  }

  @Test
  @DisplayName("assignRole adds a role and returns true the first time")
  default void assignRoleFirstTime() {
    RoleAssignmentStore store = newStore();
    assertTrue(store.assignRole(key("alice"), ADMIN));
    assertEquals(Set.of(ADMIN), store.findRoles(key("alice")));
  }

  @Test
  @DisplayName("assignRole returns false on a duplicate add")
  default void assignRoleDuplicate() {
    RoleAssignmentStore store = newStore();
    store.assignRole(key("alice"), ADMIN);
    assertFalse(store.assignRole(key("alice"), ADMIN));
  }

  @Test
  @DisplayName("assignRole preserves existing roles")
  default void assignRolePreservesExisting() {
    RoleAssignmentStore store = newStore();
    store.assignRole(key("alice"), ADMIN);
    store.assignRole(key("alice"), EDITOR);
    assertEquals(Set.of(ADMIN, EDITOR), store.findRoles(key("alice")));
  }

  @Test
  @DisplayName("revokeRole removes a present role and returns true")
  default void revokePresent() {
    RoleAssignmentStore store = newStore();
    store.assignRole(key("alice"), ADMIN);
    store.assignRole(key("alice"), EDITOR);
    assertTrue(store.revokeRole(key("alice"), ADMIN));
    assertEquals(Set.of(EDITOR), store.findRoles(key("alice")));
  }

  @Test
  @DisplayName("revokeRole returns false for a role not held")
  default void revokeAbsent() {
    RoleAssignmentStore store = newStore();
    store.assignRole(key("alice"), ADMIN);
    assertFalse(store.revokeRole(key("alice"), EDITOR));
  }

  @Test
  @DisplayName("revoking the last role drops the whole entry")
  default void revokingLastRoleDropsEntry() {
    RoleAssignmentStore store = newStore();
    store.assignRole(key("alice"), ADMIN);
    store.revokeRole(key("alice"), ADMIN);
    assertTrue(store.findRoles(key("alice")).isEmpty());
  }

  @Test
  @DisplayName("clearRoles drops every role for the key")
  default void clearRolesDrops() {
    RoleAssignmentStore store = newStore();
    store.assignRole(key("alice"), ADMIN);
    store.assignRole(key("alice"), EDITOR);
    store.clearRoles(key("alice"));
    assertTrue(store.findRoles(key("alice")).isEmpty());
  }

  @Test
  @DisplayName("assignments are tenant-scoped")
  default void tenantScopedAssignments() {
    RoleAssignmentStore store = newStore();
    SubjectId alice = new SubjectId("alice");
    RoleAssignmentKey defaultScope = new RoleAssignmentKey(TenantId.DEFAULT, alice);
    RoleAssignmentKey acmeScope = new RoleAssignmentKey(new TenantId("acme"), alice);

    store.assignRole(defaultScope, ADMIN);
    store.assignRole(acmeScope, VIEWER);

    assertEquals(Set.of(ADMIN), store.findRoles(defaultScope));
    assertEquals(Set.of(VIEWER), store.findRoles(acmeScope));
  }

  @Test
  @DisplayName("all methods reject null key / role")
  default void rejectNulls() {
    RoleAssignmentStore store = newStore();
    assertThrows(NullPointerException.class, () -> store.findRoles(null));
    assertThrows(NullPointerException.class, () -> store.assignRole(null, ADMIN));
    assertThrows(NullPointerException.class, () -> store.assignRole(key("a"), null));
    assertThrows(NullPointerException.class, () -> store.revokeRole(null, ADMIN));
    assertThrows(NullPointerException.class, () -> store.revokeRole(key("a"), null));
    assertThrows(NullPointerException.class, () -> store.clearRoles(null));
    assertThrows(NullPointerException.class, () -> store.setRoles(null, Set.of()));
  }

  /**
   * Number of concurrent calls of the SL200 races.
   *
   * @since 00.87.00
   */
  int CONCURRENT_CALLS = 16;

  @Test
  @DisplayName("SL200: a revocation racing an assignment of another role is never undone, in 50 rounds")
  default void revocationSurvivesConcurrentAssignment() throws Exception {
    RoleAssignmentStore store = newStore();
    for (int round = 0; round < 50; round++) {
      RoleAssignmentKey key = key("racer-" + round);
      store.setRoles(key, Set.of(ADMIN));
      ContractRace.<Boolean>run(2, i -> i == 0
          ? () -> store.revokeRole(key, ADMIN)
          : () -> store.assignRole(key, VIEWER));
      assertEquals(Set.of(VIEWER), store.findRoles(key),
          "round " + round + ": the revoked role came back or the assignment was lost");
    }
  }

  @Test
  @DisplayName("SL200: concurrent assignments of different roles to one key are all kept")
  default void concurrentAssignmentsAreAllKept() throws Exception {
    RoleAssignmentStore store = newStore();
    RoleAssignmentKey key = key("alice");
    List<Boolean> outcomes = ContractRace.run(CONCURRENT_CALLS,
        i -> () -> store.assignRole(key, new RoleName("ROLE_" + i)));

    assertEquals(CONCURRENT_CALLS, outcomes.stream().filter(Boolean::booleanValue).count(),
        "every assignment of a new role reports true");
    assertEquals(IntStream.range(0, CONCURRENT_CALLS)
            .mapToObj(i -> new RoleName("ROLE_" + i))
            .collect(Collectors.toSet()),
        store.findRoles(key), "an assignment was lost");
  }

  // ── SL199: restart (the SB90 pattern) ─────────────────────────────────

  /**
   * The store after a restart, for the restart tests of SL199 (since 00.87.00); see
   * {@link StoreRestart}. A durable store closes {@code store} and returns a new instance over
   * the same storage; a store that lives as long as its process overrides
   * {@link #processScoped()} instead. A binding that does neither fails the restart tests with
   * {@link StoreRestart#UNDECLARED}.
   *
   * @param store the store the test wrote to
   * @return the restarted store
   * @since 00.87.00
   */
  default RoleAssignmentStore reopen(RoleAssignmentStore store) {
    return store;
  }

  /**
   * @return {@code true} for a store that lives as long as its process, whose restart tests then
   *     read from the same instance; {@code false} (the default) for a durable store
   * @since 00.87.00
   */
  default boolean processScoped() {
    return false;
  }

  @Test
  @DisplayName("SL199: a revoked role and cleared roles stay gone after a restart")
  default void sl199RevocationSurvivesARestart() {
    RoleAssignmentStore store = newStore();
    store.setRoles(key("alice"), Set.of(ADMIN, VIEWER));
    assertTrue(store.revokeRole(key("alice"), ADMIN));
    assertTrue(store.assignRole(key("bob"), EDITOR));
    store.setRoles(key("carol"), Set.of(ADMIN));
    store.clearRoles(key("carol"));

    RoleAssignmentStore restarted = StoreRestart.requireRestarted(store, reopen(store), processScoped());

    assertEquals(Set.of(VIEWER), restarted.findRoles(key("alice")),
        "a revoked role came back or a granted one was lost in the restart");
    assertEquals(Set.of(EDITOR), restarted.findRoles(key("bob")));
    assertTrue(restarted.findRoles(key("carol")).isEmpty(), "cleared roles came back");
  }
}
