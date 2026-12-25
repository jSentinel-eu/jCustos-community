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

import eu.jsentinel.jcustos.audit.SecurityKeyRequirementUnmet;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.policy.AccountKeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorInventory;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.ADMIN;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.ALICE;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.ALICE_ROLES;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.EDITOR;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.FINANCE;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.KIOSK;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.OFFICE;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.SESSION;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.T0;
import static eu.jsentinel.jcustos.credential.webauthn.requirement.RequirementFixture.TENANT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S5c (00.86.00): the roles a session does not get while their security-key requirement is not
 * met (Architecture-WebAuthn 3.5, 5.1, 5.5, 5.6, open point 5). Real stores, no mocks.
 */
@DisplayName("RoleWithholdingService - withheldRoles per session (S5c)")
class RoleWithholdingServiceTest {

  private static final Set<RoleName> OFFICE_AND_EDITOR = Set.of(OFFICE, EDITOR);

  private static RoleWithholding applied(RequirementFixture f, Set<RoleName> roles) {
    return f.withholding.apply(SESSION, TENANT, ALICE, roles).getOrThrow();
  }

  @Test
  @DisplayName("during the enrolment period the required role is withheld (ENROLMENT_PENDING)")
  void pendingWithholds() {
    RequirementFixture f = new RequirementFixture();
    f.roles.setRoles(ALICE_ROLES, OFFICE_AND_EDITOR);
    f.signInWithPassword();

    RoleWithholding decision = applied(f, OFFICE_AND_EDITOR);

    assertEquals(Set.of(OFFICE), decision.withheldRoles(), "the optional role stays");
    assertEquals(Optional.of(SecurityKeyRequirementUnmet.Reason.ENROLMENT_PENDING),
        decision.reason());
    assertInstanceOf(AccountKeyStatus.EnrolmentPending.class, decision.accountStatus().orElseThrow());
    assertEquals(Set.of(OFFICE), f.assurance().orElseThrow().withheldRoles(), "stored");
    SecurityKeyRequirementUnmet unmet = f.audited(SecurityKeyRequirementUnmet.class).getFirst();
    assertEquals("office", unmet.role());
    assertEquals(SecurityKeyRequirementUnmet.Reason.ENROLMENT_PENDING, unmet.reason());
    assertEquals(SessionRef.of(SESSION.value()), unmet.sessionRef(), "the reference, never the id");
    assertEquals(Optional.of(TENANT), f.audit.tenantOf(unmet),
        "SC022: published in the audit tenant scope of the account");
  }

  @Test
  @DisplayName("one key of two is UNDER_PROVISIONED; after the deadline the account is OVERDUE")
  void underProvisionedThenOverdue() {
    RequirementFixture f = new RequirementFixture();
    f.roles.assignRole(ALICE_ROLES, OFFICE);
    f.registerHardwareKey();
    f.signInWithPassword();
    f.proveHardwareKey();

    assertEquals(Optional.of(SecurityKeyRequirementUnmet.Reason.UNDER_PROVISIONED),
        applied(f, Set.of(OFFICE)).reason(), "a key proof does not lift the minimum of two");

    f.clock.advance(Duration.ofDays(7));
    RoleWithholding overdue = applied(f, Set.of(OFFICE));
    assertEquals(Set.of(OFFICE), overdue.withheldRoles());
    assertEquals(Optional.of(SecurityKeyRequirementUnmet.Reason.ENROLMENT_OVERDUE),
        overdue.reason());
    assertInstanceOf(AccountKeyStatus.EnrolmentOverdue.class, overdue.accountStatus().orElseThrow());
  }

  @Test
  @DisplayName("an account without a recorded deadline reads as overdue (fail closed)")
  void missingDeadlineIsOverdue() {
    RequirementFixture f = new RequirementFixture();
    f.plainRoles.assignRole(ALICE_ROLES, OFFICE);  // past the decorator: no deadline recorded
    f.signInWithPassword();

    assertEquals(Optional.of(SecurityKeyRequirementUnmet.Reason.ENROLMENT_OVERDUE),
        applied(f, Set.of(OFFICE)).reason());
  }

  @Test
  @DisplayName("keys registered but no key proof in the session: PROOF_MISSING until the step-up")
  void proofMissingUntilStepUp() {
    RequirementFixture f = new RequirementFixture();
    f.roles.assignRole(ALICE_ROLES, OFFICE);
    f.signInWithPassword();
    f.registerHardwareKey();
    f.registerHardwareKey();

    RoleWithholding withheld = applied(f, Set.of(OFFICE));
    assertEquals(Set.of(OFFICE), withheld.withheldRoles());
    assertEquals(Optional.of(SecurityKeyRequirementUnmet.Reason.PROOF_MISSING), withheld.reason());
    assertInstanceOf(AccountKeyStatus.Satisfied.class, withheld.accountStatus().orElseThrow());

    f.proveHardwareKey();
    RoleWithholding released = applied(f, Set.of(OFFICE));
    assertFalse(released.withholdsAny());
    assertEquals(Set.of(), f.assurance().orElseThrow().withheldRoles(), "released in the session");
    assertEquals(1, f.audited(SecurityKeyRequirementUnmet.class).size(), "nothing new to audit");
  }

  @Test
  @DisplayName("an account without a required role withholds nothing")
  void notRequiredWithholdsNothing() {
    RequirementFixture f = new RequirementFixture();
    f.signInWithPassword();

    RoleWithholding decision = applied(f, Set.of(EDITOR));

    assertFalse(decision.withholdsAny());
    assertInstanceOf(AccountKeyStatus.NotRequired.class, decision.accountStatus().orElseThrow());
    assertTrue(f.audited(SecurityKeyRequirementUnmet.class).isEmpty());
  }

  @Test
  @DisplayName("roles that cannot be merged are all withheld (POLICY_CONFLICT, one record)")
  void conflictWithholdsEveryRole() {
    RequirementFixture f = new RequirementFixture();
    f.signInWithPassword();

    RoleWithholding decision = applied(f, Set.of(OFFICE, KIOSK, EDITOR));

    assertEquals(Set.of(OFFICE, KIOSK, EDITOR), decision.withheldRoles());
    assertEquals(Optional.empty(), decision.accountStatus());
    List<SecurityKeyRequirementUnmet> unmet = f.audited(SecurityKeyRequirementUnmet.class);
    assertEquals(1, unmet.size());
    assertNull(unmet.getFirst().role());
    assertEquals(SecurityKeyRequirementUnmet.Reason.POLICY_CONFLICT, unmet.getFirst().reason());
    assertEquals(Optional.of(TENANT), f.audit.tenantOf(unmet.getFirst()),
        "SC022: published in the audit tenant scope of the account");
  }

  @Test
  @DisplayName("a session without assurance or of another subject is refused; nothing is stored")
  void missingOrForeignAssuranceIsRefused() {
    RequirementFixture f = new RequirementFixture();
    assertInstanceOf(AssuranceStoreRefusal.NotFound.class, f.withholding.apply(SESSION, TENANT,
        ALICE, Set.of(OFFICE)).fold(ignored -> null, refusal -> refusal));

    f.signInWithPassword();
    assertInstanceOf(AssuranceStoreRefusal.SubjectMismatch.class, f.withholding.apply(SESSION,
        TENANT, SubjectId.of("mallory"), Set.of(OFFICE)).fold(ignored -> null, r -> r));
    assertInstanceOf(AssuranceStoreRefusal.SubjectMismatch.class, f.withholding.apply(SESSION,
        TenantId.of("acme"), ALICE, Set.of(OFFICE)).fold(ignored -> null, r -> r));
    assertEquals(Set.of(), f.assurance().orElseThrow().withheldRoles());
    assertTrue(f.audit.events.isEmpty());
  }

  @Test
  @DisplayName("evaluate reads a missing or foreign assurance as a session without proof")
  void evaluateFailsClosed() {
    RequirementFixture f = new RequirementFixture();
    f.roles.assignRole(ALICE_ROLES, OFFICE);
    f.registerHardwareKey();
    f.registerHardwareKey();
    AuthenticationAssurance foreign = AuthenticationAssurance.first(new SessionId("other"),
        TENANT, SubjectId.of("mallory"), AuthenticationProof.deviceBoundKey(T0, true), T0);

    assertEquals(Set.of(OFFICE), f.withholding.evaluate(TENANT, ALICE, Set.of(OFFICE),
        Optional.empty()).withheldRoles());
    assertEquals(Set.of(OFFICE), f.withholding.evaluate(TENANT, ALICE, Set.of(OFFICE),
        Optional.of(foreign)).withheldRoles());
  }

  @Test
  @DisplayName("a failing inventory reads as an account that holds nothing")
  void failingInventoryWithholds() {
    RequirementFixture f = new RequirementFixture();
    f.roles.assignRole(ALICE_ROLES, OFFICE);
    f.registerHardwareKey();
    f.registerHardwareKey();
    f.signInWithPassword();
    f.proveHardwareKey();
    RoleWithholdingService broken = new RoleWithholdingService(f.evaluator, f.accountStates,
        (tenant, subject, rule) -> {
          throw new IllegalStateException("inventory down");
        }, f.assurances, RequirementFixture.RP_ID, f.audit, f.clock);

    assertEquals(Optional.of(SecurityKeyRequirementUnmet.Reason.ENROLMENT_PENDING),
        broken.apply(SESSION, TENANT, ALICE, Set.of(OFFICE)).getOrThrow().reason());
  }

  @Test
  @DisplayName("apply checks again after its write: a key removed meanwhile is not lost")
  void applyRechecksAfterWrite() {
    RequirementFixture f = new RequirementFixture();
    f.roles.assignRole(ALICE_ROLES, OFFICE);
    f.registerHardwareKey();
    WebAuthnCredentialRecord second = f.registerHardwareKey();
    f.signInWithPassword();
    f.proveHardwareKey();
    AtomicInteger calls = new AtomicInteger();
    SecondFactorInventorySource racing = (tenant, subject, rule) -> {
      SecondFactorInventory counted = f.inventory.inventoryOf(tenant, subject, rule);
      if (calls.incrementAndGet() == 1) {
        f.removeKey(second);  // a concurrent removal right after this call counted two keys
      }
      return counted;
    };
    RoleWithholdingService service = new RoleWithholdingService(f.evaluator, f.accountStates,
        racing, f.assurances, RequirementFixture.RP_ID, f.audit, f.clock);

    RoleWithholding decision = service.apply(SESSION, TENANT, ALICE, Set.of(OFFICE))
        .getOrThrow();

    assertEquals(Set.of(OFFICE), decision.withheldRoles());
    assertEquals(Optional.of(SecurityKeyRequirementUnmet.Reason.UNDER_PROVISIONED),
        decision.reason());
    assertEquals(Set.of(OFFICE), f.assurance().orElseThrow().withheldRoles(),
        "the stale empty set written first was corrected");
    assertEquals(1, f.audited(SecurityKeyRequirementUnmet.class).size());
  }

  @Test
  @DisplayName("apply that does not settle stores the union of every decision it saw")
  void applyThatDoesNotSettleWithholdsTheUnion() {
    RequirementFixture f = new RequirementFixture();
    f.registerHardwareKey();
    f.registerHardwareKey();
    f.roles.assignRole(ALICE_ROLES, OFFICE);
    f.signInWithPassword();
    f.proveHardwareKey();
    AtomicInteger calls = new AtomicInteger();
    SecondFactorInventorySource flapping = (tenant, subject, rule) ->
        calls.incrementAndGet() % 2 == 0
            ? new SecondFactorInventory(0, false)
            : f.inventory.inventoryOf(tenant, subject, rule);
    RoleWithholdingService service = new RoleWithholdingService(f.evaluator, f.accountStates,
        flapping, f.assurances, RequirementFixture.RP_ID, f.audit, f.clock);

    RoleWithholding decision = service.apply(SESSION, TENANT, ALICE, Set.of(OFFICE))
        .getOrThrow();

    assertEquals(RoleWithholdingService.MAX_APPLY_ROUNDS, calls.get());
    assertEquals(Set.of(OFFICE), decision.withheldRoles());
    assertEquals(Set.of(OFFICE), f.assurance().orElseThrow().withheldRoles());
  }

  @Test
  @DisplayName("a requirement reached through the role hierarchy withholds the implying role too")
  void hierarchyIsExpanded() {
    RequirementFixture f = new RequirementFixture(RequirementFixture.ADMIN_IMPLIES_OFFICE);
    f.roles.assignRole(ALICE_ROLES, ADMIN);
    f.signInWithPassword();

    RoleWithholding decision = applied(f, Set.of(ADMIN, EDITOR));

    assertEquals(Set.of(ADMIN, OFFICE), decision.withheldRoles());
    assertEquals(Optional.of(SecurityKeyRequirementUnmet.Reason.ENROLMENT_PENDING),
        decision.reason());
    assertEquals(List.of("admin", "office"), f.audited(SecurityKeyRequirementUnmet.class).stream()
        .map(SecurityKeyRequirementUnmet::role).toList());
  }

  @Test
  @DisplayName("an unreadable role hierarchy withholds every role (POLICY_CONFLICT)")
  void failingHierarchyIsConflict() {
    RequirementFixture f = new RequirementFixture(held -> null);

    RoleWithholding decision = f.withholding.evaluate(TENANT, ALICE, Set.of(EDITOR),
        Optional.empty());

    assertEquals(Set.of(EDITOR), decision.withheldRoles());
    assertEquals(Optional.of(SecurityKeyRequirementUnmet.Reason.POLICY_CONFLICT),
        decision.reason());
  }

  @Test
  @DisplayName("which session proofs meet a rule")
  void provesRule() {
    RequirementFixture f = new RequirementFixture();
    EffectiveSecurityKeyRule hardware = f.evaluator.effectiveRule(Set.of(OFFICE)).getOrThrow();
    EffectiveSecurityKeyRule secondFactor = f.evaluator.effectiveRule(Set.of(FINANCE)).getOrThrow();

    AuthenticationAssurance password = assurance(AuthenticationProof.password(T0));
    AuthenticationAssurance passwordAndKey = password.withProof(
        AuthenticationProof.deviceBoundKey(T0, true), T0);
    AuthenticationAssurance passwordAndUnverifiedKey = password.withProof(
        AuthenticationProof.deviceBoundKey(T0, false), T0);
    AuthenticationAssurance passwordAndPasskey = password.withProof(
        AuthenticationProof.syncedPasskey(T0, true), T0);
    AuthenticationAssurance passwordAndTotp = password.withProof(AuthenticationProof.totp(T0), T0);
    AuthenticationAssurance passwordAndRecovery = password.withProof(
        AuthenticationProof.recoveryCode(T0), T0);
    AuthenticationAssurance keyOnly = assurance(AuthenticationProof.deviceBoundKey(T0, true));
    AuthenticationAssurance totpOnly = assurance(AuthenticationProof.totp(T0));

    assertFalse(RoleWithholdingService.provesRule(hardware, password));
    assertTrue(RoleWithholdingService.provesRule(hardware, passwordAndKey));
    assertFalse(RoleWithholdingService.provesRule(hardware, passwordAndUnverifiedKey),
        "the hardware rule requires user verification");
    assertFalse(RoleWithholdingService.provesRule(hardware, passwordAndPasskey),
        "a synchronised passkey is not device-bound");
    assertFalse(RoleWithholdingService.provesRule(hardware, passwordAndTotp),
        "no TOTP for a hardware requirement");
    assertFalse(RoleWithholdingService.provesRule(hardware, keyOnly),
        "the hardware rule is second factor only: the password comes first");

    assertTrue(RoleWithholdingService.provesRule(secondFactor, passwordAndTotp));
    assertTrue(RoleWithholdingService.provesRule(secondFactor, passwordAndPasskey));
    assertTrue(RoleWithholdingService.provesRule(secondFactor, passwordAndUnverifiedKey),
        "user verification is only preferred");
    assertFalse(RoleWithholdingService.provesRule(secondFactor, totpOnly));
    assertFalse(RoleWithholdingService.provesRule(secondFactor, passwordAndRecovery),
        "a recovery code never meets a requirement");
  }

  @Test
  @DisplayName("a decision has a reason exactly when it withholds")
  void decisionInvariant() {
    assertThrows(IllegalArgumentException.class, () -> new RoleWithholding(Set.of(OFFICE),
        Optional.empty(), Optional.empty()));
    assertThrows(IllegalArgumentException.class, () -> new RoleWithholding(Set.of(),
        Optional.of(SecurityKeyRequirementUnmet.Reason.PROOF_MISSING), Optional.empty()));
  }

  private static AuthenticationAssurance assurance(AuthenticationProof first) {
    return AuthenticationAssurance.first(SESSION, TENANT, ALICE, first, T0);
  }
}
