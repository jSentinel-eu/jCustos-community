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
package eu.jsentinel.jcustos.authorization;

import com.vaadin.flow.component.html.Div;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.StaticRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.HeldSecondFactors;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorInventory;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.requirement.SecondFactorInventorySource;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SC024 (00.87.00): {@link LoginContinuation#forAccount(SecurityKeyPolicyEvaluator,
 * SecondFactorInventorySource, TenantId, SubjectId, Set, Class)} merges the rule from the
 * assigned roles <em>and every role they imply</em> under the hierarchy registered in
 * {@link JCustosServiceResolver} - the role set the admission checks grant rights for. Before,
 * it merged the assigned roles alone, so a person holding {@code chief}, which implies
 * {@code finance} with a hardware requirement, was judged by the optional fallback rule.
 * Real evaluator, real hierarchy and in-memory stores; the resolver is reset around every test.
 */
@DisplayName("SC024 - LoginContinuation judges the roles a person holds through the hierarchy")
class LoginContinuationHierarchyTest {

  private static final RoleName CHIEF = new RoleName("CHIEF");
  private static final RoleName FINANCE = new RoleName("FINANCE");
  private static final RoleName USER = new RoleName("USER");
  private static final UUID NITROKEY = UUID.fromString("ec99db19-cd1f-4c06-a2a9-940f17a6a30b");
  private static final SecurityKeyPolicyEvaluator EVALUATOR = SecurityKeyPolicyEvaluator.of(
      SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.required(FINANCE, Set.of(NITROKEY)))));
  private static final TenantId TENANT = TenantId.DEFAULT;
  private static final SubjectId BOB = SubjectId.of("bob");
  private static final String RP_ID = "login.example.test";
  private static final Instant NOW = Instant.parse("2026-12-24T10:00:00Z");

  /** The account holds exactly what the inventory reports. */
  private record FixedInventory(SecondFactorInventory accepted, HeldSecondFactors held)
      implements SecondFactorInventorySource {

    @Override public SecondFactorInventory inventoryOf(TenantId tenant, SubjectId subject,
                                                       EffectiveSecurityKeyRule rule) {
      return accepted;
    }

    @Override public HeldSecondFactors heldFactors(TenantId tenant, SubjectId subject) {
      return held;
    }
  }

  private static SecondFactorInventorySource holding(int keys, boolean totp) {
    return new FixedInventory(new SecondFactorInventory(keys, totp),
        new HeldSecondFactors(keys, totp));
  }

  private static LoginContinuation answer(SecondFactorInventorySource inventory,
                                          RoleName... roles) {
    return LoginContinuation.forAccount(EVALUATOR, inventory, TENANT, BOB, Set.of(roles),
        Div.class);
  }

  @BeforeEach
  void registerHierarchy() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setRoleHierarchy(StaticRoleHierarchy.builder()
        .role(CHIEF).inheritsFrom(FINANCE)
        .build());
  }

  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("an inherited hardware requirement refuses the TOTP credential the person holds")
  void inheritedHardwareRequirement_refusesTotp() {
    // before 00.87.00: the optional fallback accepted TOTP and asked for it
    assertEquals(LoginContinuation.refused(LoginContinuation.HELD_FACTOR_NOT_ACCEPTED),
        answer(holding(0, true), CHIEF));
    assertEquals(answer(holding(0, true), FINANCE), answer(holding(0, true), CHIEF));
  }

  @Test
  @DisplayName("an inherited hardware requirement asks for the key alone, without recovery codes")
  void inheritedHardwareRequirement_asksForTheKeyOnly() {
    LoginContinuation keyOnly = LoginContinuation.secondFactor(Div.class,
        Set.of(ProofMethod.SECURITY_KEY));
    assertEquals(keyOnly, answer(holding(1, false), CHIEF));
    assertEquals(answer(holding(1, false), FINANCE), answer(holding(1, false), CHIEF));
  }

  @Test
  @DisplayName("an inherited requirement whose enrolment period ended refuses the login")
  void inheritedRequirement_afterThePeriod_isRefused() {
    InMemorySecurityKeyAccountStateStore states = new InMemorySecurityKeyAccountStateStore();
    SecurityKeyAccountState created = states.createIfAbsent(SecurityKeyAccountState.initial(
        TENANT, BOB, RP_ID, UserHandle.random(new SecureRandom()))).getOrThrow();
    states.update(created, created.withRequirement(NOW.minus(Duration.ofDays(37)),
        NOW.minus(Duration.ofDays(30)))).getOrThrow();

    // before 00.87.00: Complete - the requirement on FINANCE was not seen
    assertEquals(LoginContinuation.refused(LoginContinuation.ENROLMENT_OVERDUE),
        LoginContinuation.forAccount(EVALUATOR, holding(0, false), states, RP_ID,
            Clock.fixed(NOW, ZoneOffset.UTC), TENANT, BOB, Set.of(CHIEF), Div.class));
  }

  @Test
  @DisplayName("a role without an implied requirement keeps the optional fallback")
  void roleWithoutImpliedRequirement_isUnchanged() {
    assertEquals(LoginContinuation.secondFactor(Div.class,
            Set.of(ProofMethod.TOTP, ProofMethod.RECOVERY_CODE)),
        answer(holding(0, true), USER));
  }

  @Test
  @DisplayName("a failing hierarchy refuses the login as undecidable")
  void failingHierarchy_isUndecidable() {
    RoleHierarchy failing = new RoleHierarchy() {
      @Override
      public Set<RoleName> impliedRoles(RoleName role) {
        throw new IllegalStateException("hierarchy store down");
      }

      @Override
      public boolean impliesRole(RoleName held, RoleName required) {
        throw new IllegalStateException("hierarchy store down");
      }
    };
    JCustosServiceResolver.setRoleHierarchy(failing);

    assertEquals(LoginContinuation.refused(LoginContinuation.SECOND_FACTOR_UNDECIDABLE),
        answer(holding(0, true), CHIEF));
  }
}
