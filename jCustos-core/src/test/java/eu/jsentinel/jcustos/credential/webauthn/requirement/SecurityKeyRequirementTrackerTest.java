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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.SecurityKeyRequirementAdded;
import eu.jsentinel.jcustos.audit.SecurityKeyRequirementUnmet;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyStoreRefusal;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.ADMIN;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.ALICE;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.ALICE_ROLES;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.EDITOR;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.FINANCE;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.KIOSK;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.OFFICE;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.RP_ID;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.T0;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S5c (00.86.00): the enrolment deadline and {@code SecurityKeyRequirementAdded} when a role with
 * a requirement is assigned (Architecture-WebAuthn 3.3, 5.1, 5.5). Real stores, no mocks.
 */
@DisplayName("SecurityKeyRequirementTracker - enrolment deadline on role assignment (S5c)")
class SecurityKeyRequirementTrackerTest {

  private static final Instant DEADLINE = T0.plus(Duration.ofDays(7));

  @Test
  @DisplayName("a required role on an account without keys records since + deadline and audits it")
  void requiredRoleStartsEnrolmentPeriod() {
    RequirementFixture f = new RequirementFixture();

    f.roles.assignRole(ALICE_ROLES, OFFICE);

    SecurityKeyAccountState state = f.accountState().orElseThrow();
    assertEquals(Optional.of(T0), state.requirementSince());
    assertEquals(Optional.of(DEADLINE), state.enrolmentDeadline(), "seven days (open point 6)");
    List<SecurityKeyRequirementAdded> added = f.audited(SecurityKeyRequirementAdded.class);
    assertEquals(1, added.size());
    assertEquals("alice", added.getFirst().subjectId());
    assertEquals("office", added.getFirst().role());
    assertEquals(DEADLINE, added.getFirst().enrolmentDeadline());
    assertTrue(f.audited(SecurityKeyRequirementUnmet.class).isEmpty());
  }

  @Test
  @DisplayName("an account that already meets the rule gets no deadline; the audit says so")
  void compliantAccountGetsNoDeadline() {
    RequirementFixture f = new RequirementFixture();
    f.registerHardwareKey();
    f.registerHardwareKey();

    f.roles.assignRole(ALICE_ROLES, OFFICE);

    SecurityKeyAccountState state = f.accountState().orElseThrow();
    assertEquals(Optional.of(T0), state.requirementSince(), "the requirement is on record");
    assertEquals(Optional.empty(), state.enrolmentDeadline());
    assertNull(f.audited(SecurityKeyRequirementAdded.class).getFirst().enrolmentDeadline());
  }

  @Test
  @DisplayName("a stricter role on a compliant account starts the period and keeps the since")
  void stricterRoleOnCompliantAccount() {
    RequirementFixture f = new RequirementFixture();
    f.activateTotp();
    f.roles.assignRole(ALICE_ROLES, FINANCE);
    f.clock.advance(Duration.ofDays(2));

    f.roles.assignRole(ALICE_ROLES, OFFICE);

    SecurityKeyAccountState state = f.accountState().orElseThrow();
    assertEquals(Optional.of(T0), state.requirementSince());
    assertEquals(Optional.of(f.clock.instant().plus(Duration.ofDays(7))),
        state.enrolmentDeadline());
  }

  @Test
  @DisplayName("a role that implies a requiring role starts the period (role hierarchy)")
  void impliedRequirementStartsPeriod() {
    RequirementFixture f = new RequirementFixture(RequirementFixture.ADMIN_IMPLIES_OFFICE);

    f.roles.assignRole(ALICE_ROLES, ADMIN);

    assertEquals(Optional.of(DEADLINE), f.accountState().orElseThrow().enrolmentDeadline());
    assertEquals(List.of("office"), f.audited(SecurityKeyRequirementAdded.class).stream()
        .map(SecurityKeyRequirementAdded::role).toList());

    f.roles.assignRole(ALICE_ROLES, OFFICE);
    assertEquals(1, f.audited(SecurityKeyRequirementAdded.class).size(),
        "office was reached already");

    f.roles.revokeRole(ALICE_ROLES, ADMIN);
    assertEquals(Optional.of(DEADLINE), f.accountState().orElseThrow().enrolmentDeadline(),
        "office is still assigned");
    f.roles.revokeRole(ALICE_ROLES, OFFICE);
    assertEquals(Optional.empty(), f.accountState().orElseThrow().requirementSince());
  }

  @Test
  @DisplayName("an unreadable hierarchy falls back to the assigned roles")
  void failingHierarchyFallsBackToAssignedRoles() {
    RequirementFixture f = new RequirementFixture(held -> {
      throw new IllegalStateException("hierarchy down");
    });

    f.roles.assignRole(ALICE_ROLES, OFFICE);

    assertEquals(Optional.of(DEADLINE), f.accountState().orElseThrow().enrolmentDeadline());
  }

  @Test
  @DisplayName("keys that do not match the rule's class do not count")
  void nonCompliantKeysDoNotCount() {
    RequirementFixture f = new RequirementFixture();
    f.registerHardwareKey();
    f.registerSyncedPasskey();

    f.roles.assignRole(ALICE_ROLES, OFFICE);

    assertEquals(Optional.of(DEADLINE), f.accountState().orElseThrow().enrolmentDeadline(),
        "one attested key and a synced passkey are one key short of the hardware rule");
  }

  @Test
  @DisplayName("an active TOTP credential meets a second-factor requirement")
  void totpMeetsSecondFactorRule() {
    RequirementFixture f = new RequirementFixture();
    f.activateTotp();

    f.roles.assignRole(ALICE_ROLES, FINANCE);

    assertNull(f.audited(SecurityKeyRequirementAdded.class).getFirst().enrolmentDeadline());
  }

  @Test
  @DisplayName("an optional role records nothing and audits nothing")
  void optionalRoleRecordsNothing() {
    RequirementFixture f = new RequirementFixture();

    f.roles.assignRole(ALICE_ROLES, EDITOR);

    assertEquals(Optional.empty(), f.accountState());
    assertTrue(f.audit.events.isEmpty());
  }

  @Test
  @DisplayName("a second required role keeps the running deadline - it is never extended")
  void secondRequiredRoleKeepsDeadline() {
    RequirementFixture f = new RequirementFixture();
    f.roles.assignRole(ALICE_ROLES, OFFICE);
    f.clock.advance(Duration.ofDays(3));

    f.roles.assignRole(ALICE_ROLES, FINANCE);

    assertEquals(Optional.of(DEADLINE), f.accountState().orElseThrow().enrolmentDeadline());
    List<SecurityKeyRequirementAdded> added = f.audited(SecurityKeyRequirementAdded.class);
    assertEquals(2, added.size());
    assertEquals("finance", added.get(1).role());
    assertEquals(DEADLINE, added.get(1).enrolmentDeadline());
  }

  @Test
  @DisplayName("setRoles audits every newly required role; re-setting the same roles adds none")
  void setRolesAuditsNewlyRequiredRoles() {
    RequirementFixture f = new RequirementFixture();

    f.roles.setRoles(ALICE_ROLES, Set.of(OFFICE, FINANCE, EDITOR));
    assertEquals(List.of("finance", "office"), f.audited(SecurityKeyRequirementAdded.class)
        .stream().map(SecurityKeyRequirementAdded::role).toList());

    f.roles.setRoles(ALICE_ROLES, Set.of(OFFICE, FINANCE, EDITOR));
    assertEquals(2, f.audited(SecurityKeyRequirementAdded.class).size());
  }

  @Test
  @DisplayName("losing the last required role removes the requirement; a new grant starts anew")
  void revokingLastRequiredRoleRemovesRequirement() {
    RequirementFixture f = new RequirementFixture();
    f.roles.setRoles(ALICE_ROLES, Set.of(OFFICE, FINANCE, EDITOR));

    f.roles.revokeRole(ALICE_ROLES, OFFICE);
    assertEquals(Optional.of(DEADLINE), f.accountState().orElseThrow().enrolmentDeadline(),
        "FINANCE still requires a factor");

    f.roles.revokeRole(ALICE_ROLES, FINANCE);
    SecurityKeyAccountState cleared = f.accountState().orElseThrow();
    assertEquals(Optional.empty(), cleared.requirementSince());
    assertEquals(Optional.empty(), cleared.enrolmentDeadline());

    f.clock.advance(Duration.ofDays(30));
    f.roles.assignRole(ALICE_ROLES, OFFICE);
    assertEquals(Optional.of(f.clock.instant().plus(Duration.ofDays(7))),
        f.accountState().orElseThrow().enrolmentDeadline());

    f.roles.clearRoles(ALICE_ROLES);
    assertEquals(Optional.empty(), f.accountState().orElseThrow().enrolmentDeadline());
  }

  @Test
  @DisplayName("an unmergeable role set records nothing and audits POLICY_CONFLICT")
  void conflictAuditsUnmet() {
    RequirementFixture f = new RequirementFixture();
    assertTrue(f.evaluator.effectiveRule(Set.of(OFFICE, KIOSK)).isFailure(),
        "precondition: the rules conflict");
    f.roles.assignRole(ALICE_ROLES, OFFICE);
    f.audit.events.clear();

    f.roles.assignRole(ALICE_ROLES, KIOSK);

    List<SecurityKeyRequirementUnmet> unmet = f.audited(SecurityKeyRequirementUnmet.class);
    assertEquals(1, unmet.size());
    assertEquals(SecurityKeyRequirementUnmet.Reason.POLICY_CONFLICT, unmet.getFirst().reason());
    assertNull(unmet.getFirst().role());
    assertTrue(f.audited(SecurityKeyRequirementAdded.class).isEmpty());
  }

  @Test
  @DisplayName("a failing account-state store leaves no deadline: audited as overdue, role change stands")
  void failingStoreReadsAsOverdue() {
    RequirementFixture f = new RequirementFixture();
    SecurityKeyRequirementTracker tracker = new SecurityKeyRequirementTracker(f.evaluator,
        new RefusingAccountStateStore(), f.inventory, RP_ID, f.audit, f.clock,
        new SecureRandom());
    f.roles.removeListener(f.tracker);
    f.roles.addListener(tracker);

    f.roles.assignRole(ALICE_ROLES, OFFICE);

    assertEquals(Set.of(OFFICE), f.roles.findRoles(ALICE_ROLES));
    assertNull(f.audited(SecurityKeyRequirementAdded.class).getFirst().enrolmentDeadline());
    SecurityKeyRequirementUnmet unmet = f.audited(SecurityKeyRequirementUnmet.class).getFirst();
    assertEquals(SecurityKeyRequirementUnmet.Reason.ENROLMENT_OVERDUE, unmet.reason());
    assertEquals("office", unmet.role());
  }

  @Test
  @DisplayName("a store that keeps answering stale gives up after a bounded number of attempts")
  void staleStoreGivesUp() {
    RequirementFixture f = new RequirementFixture();
    StaleAccountStateStore stale = new StaleAccountStateStore();
    SecurityKeyRequirementTracker tracker = new SecurityKeyRequirementTracker(f.evaluator, stale,
        f.inventory, RP_ID, f.audit, f.clock, new SecureRandom());
    f.roles.removeListener(f.tracker);
    f.roles.addListener(tracker);

    f.roles.assignRole(ALICE_ROLES, OFFICE);

    assertEquals(SecurityKeyRequirementTracker.MAX_ATTEMPTS, stale.updates);
    assertEquals(SecurityKeyRequirementUnmet.Reason.ENROLMENT_OVERDUE,
        f.audited(SecurityKeyRequirementUnmet.class).getFirst().reason());
  }

  @Test
  @DisplayName("null arguments are refused")
  void nullArguments() {
    RequirementFixture f = new RequirementFixture();
    assertThrows(NullPointerException.class, () -> f.tracker.onRoleAssignmentChanged(null));
    assertThrows(NullPointerException.class, () -> new SecurityKeyRequirementTracker(null,
        f.accountStates, f.inventory, RP_ID));
    assertThrows(NullPointerException.class, () -> new SecurityKeyRequirementTracker(f.evaluator,
        f.accountStates, f.inventory, null));
  }

  /** An account-state store that fails on every call. */
  private static final class RefusingAccountStateStore implements SecurityKeyAccountStateStore {
    @Override
    public Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> createIfAbsent(
        SecurityKeyAccountState initial) {
      throw new IllegalStateException("store down");
    }

    @Override
    public Optional<SecurityKeyAccountState> find(TenantId tenant, SubjectId subject,
                                                  String rpId) {
      throw new IllegalStateException("store down");
    }

    @Override
    public Optional<SecurityKeyAccountState> findByUserHandle(TenantId tenant, String rpId,
                                                              UserHandle userHandle) {
      throw new IllegalStateException("store down");
    }

    @Override
    public Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> update(
        SecurityKeyAccountState expected, SecurityKeyAccountState updated) {
      throw new IllegalStateException("store down");
    }

    @Override
    public boolean remove(TenantId tenant, SubjectId subject, String rpId) {
      throw new IllegalStateException("store down");
    }
  }

  /** A real in-memory store whose compare-and-set always loses, as under constant contention. */
  private static final class StaleAccountStateStore implements SecurityKeyAccountStateStore {
    private final InMemorySecurityKeyAccountStateStore delegate =
        new InMemorySecurityKeyAccountStateStore();
    int updates;

    @Override
    public Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> createIfAbsent(
        SecurityKeyAccountState initial) {
      return delegate.createIfAbsent(initial);
    }

    @Override
    public Optional<SecurityKeyAccountState> find(TenantId tenant, SubjectId subject,
                                                  String rpId) {
      return delegate.find(tenant, subject, rpId);
    }

    @Override
    public Optional<SecurityKeyAccountState> findByUserHandle(TenantId tenant, String rpId,
                                                              UserHandle userHandle) {
      return delegate.findByUserHandle(tenant, rpId, userHandle);
    }

    @Override
    public Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> update(
        SecurityKeyAccountState expected, SecurityKeyAccountState updated) {
      updates++;
      return Result.failure(new SecurityKeyStoreRefusal.Stale());
    }

    @Override
    public boolean remove(TenantId tenant, SubjectId subject, String rpId) {
      return delegate.remove(tenant, subject, rpId);
    }
  }
}
