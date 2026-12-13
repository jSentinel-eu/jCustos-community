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
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.PolicyConflict;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorInventory;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorKind;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyMode;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyRequirement;
import eu.jsentinel.jcustos.credential.webauthn.requirement.SecondFactorInventorySource;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * S4a (00.86.00): {@link LoginContinuation} - the answers of the neutral login hook and the
 * translation of the security-key policy into one. Table-driven over the real
 * {@link SecurityKeyPolicyEvaluator}; the inventory sources are plain lambdas over fixed data.
 */
@DisplayName("S4a - LoginContinuation")
class LoginContinuationTest {

  private static final RoleName ADMIN = new RoleName("ADMIN");
  private static final RoleName EDITOR = new RoleName("EDITOR");
  private static final RoleName USER = new RoleName("USER");
  private static final RoleName PUBLISHER = new RoleName("PUBLISHER");
  private static final UUID NITROKEY = UUID.fromString("ec99db19-cd1f-4c06-a2a9-940f17a6a30b");

  private static final SecurityKeyPolicyEvaluator EVALUATOR = SecurityKeyPolicyEvaluator.of(
      SecurityKeyPolicy.of(List.of(
          RoleSecurityKeyRule.required(ADMIN, Set.of(NITROKEY)),
          RoleSecurityKeyRule.requiredSecondFactor(EDITOR),
          RoleSecurityKeyRule.optional(USER),
          RoleSecurityKeyRule.requiredSecondFactor(PUBLISHER)
              .withMode(SecurityKeyMode.PASSWORDLESS))));

  private static final TenantId TENANT = TenantId.DEFAULT;
  private static final SubjectId ALICE = SubjectId.of("alice");

  private static SecondFactorInventorySource holding(int keys, boolean totp) {
    return (tenant, subject, rule) -> new SecondFactorInventory(keys, totp);
  }

  static Stream<Arguments> accounts() {
    return Stream.of(
        // roles, keys, totp, expected factors (empty = Complete)
        // no role: the optional fallback of SecurityKeyPolicy.of - an enrolled factor is asked for
        Arguments.of(Set.of(), 2, true,
            Set.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP, ProofMethod.RECOVERY_CODE)),
        Arguments.of(Set.of(), 0, false, Set.of()),
        Arguments.of(Set.of(ADMIN), 2, true, Set.of(ProofMethod.SECURITY_KEY)),
        Arguments.of(Set.of(ADMIN), 1, false, Set.of(ProofMethod.SECURITY_KEY)),
        Arguments.of(Set.of(ADMIN), 0, true, Set.of()),
        Arguments.of(Set.of(EDITOR), 1, false,
            Set.of(ProofMethod.SECURITY_KEY, ProofMethod.RECOVERY_CODE)),
        Arguments.of(Set.of(EDITOR), 0, true,
            Set.of(ProofMethod.TOTP, ProofMethod.RECOVERY_CODE)),
        Arguments.of(Set.of(EDITOR), 3, true,
            Set.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP, ProofMethod.RECOVERY_CODE)),
        Arguments.of(Set.of(EDITOR), 0, false, Set.of()),
        Arguments.of(Set.of(USER), 0, true, Set.of(ProofMethod.TOTP, ProofMethod.RECOVERY_CODE)),
        Arguments.of(Set.of(USER), 0, false, Set.of()),
        // the hardware requirement wins: no TOTP, no recovery codes
        Arguments.of(Set.of(ADMIN, EDITOR, USER), 2, true, Set.of(ProofMethod.SECURITY_KEY)));
  }

  @ParameterizedTest(name = "{0} with {1} key(s), TOTP {2} -> {3}")
  @MethodSource("accounts")
  @DisplayName("the factors asked for are those the merged rule accepts and the account holds")
  void factorsFollowRuleAndInventory(Set<RoleName> roles, int keys, boolean totp,
                                     Set<ProofMethod> expected) {
    LoginContinuation answer = LoginContinuation.forAccount(EVALUATOR, holding(keys, totp),
        TENANT, ALICE, roles, Div.class);

    if (expected.isEmpty()) {
      assertInstanceOf(LoginContinuation.Complete.class, answer);
    } else {
      LoginContinuation.SecondFactorRequired required =
          assertInstanceOf(LoginContinuation.SecondFactorRequired.class, answer);
      assertEquals(expected, required.factors());
      assertEquals(Div.class, required.view());
    }
  }

  @Test
  @DisplayName("a passwordless-only rule asks for no second factor after the password")
  void passwordlessOnlyRule_completes() {
    EffectiveSecurityKeyRule passwordless = new EffectiveSecurityKeyRule(Set.of(PUBLISHER),
        SecurityKeyRequirement.REQUIRED, SecurityKeyMode.PASSWORDLESS,
        new AcceptedKeyClass.AnyAuthenticator(), 1, true, true,
        EnumSet.allOf(SecondFactorKind.class), Set.of(PUBLISHER));

    assertInstanceOf(LoginContinuation.Complete.class,
        LoginContinuation.forAccount(passwordless, new SecondFactorInventory(2, true), Div.class));
  }

  @Test
  @DisplayName("a disabled rule completes even when the account holds factors")
  void disabledRule_completes() {
    assertInstanceOf(LoginContinuation.Complete.class, LoginContinuation.forAccount(
        EffectiveSecurityKeyRule.disabled(Set.of()), new SecondFactorInventory(3, true),
        Div.class));
  }

  @Test
  @DisplayName("roles whose rules cannot be merged refuse the login with the conflict's code")
  void conflict_refusesWithItsCode() {
    LoginContinuation answer = LoginContinuation.forAccount(EVALUATOR, holding(2, true), TENANT,
        ALICE, Set.of(EDITOR, PUBLISHER), Div.class);

    LoginContinuation.Refused refused = assertInstanceOf(LoginContinuation.Refused.class, answer);
    assertEquals(PolicyConflict.WEBAUTHN_CODE, refused.code());
  }

  @Test
  @DisplayName("an inventory that cannot be read refuses the login - fail closed")
  void failingInventory_refuses() {
    SecondFactorInventorySource failing = (tenant, subject, rule) -> {
      throw new IllegalStateException("key store unreachable");
    };

    LoginContinuation answer = LoginContinuation.forAccount(EVALUATOR, failing, TENANT, ALICE,
        Set.of(USER), Div.class);

    assertEquals(new LoginContinuation.Refused(LoginContinuation.SECOND_FACTOR_UNDECIDABLE),
        answer);
  }

  @Test
  @DisplayName("an inventory that answers null refuses the login - fail closed")
  void nullInventory_refuses() {
    assertEquals(new LoginContinuation.Refused(LoginContinuation.SECOND_FACTOR_UNDECIDABLE),
        LoginContinuation.forAccount(EVALUATOR, (tenant, subject, rule) -> null, TENANT, ALICE,
            Set.of(USER), Div.class));
  }

  @Test
  @DisplayName("the inventory is asked with the account and its merged rule")
  void inventoryIsAskedForTheAccount() {
    AtomicInteger asked = new AtomicInteger();
    SecondFactorInventorySource source = (tenant, subject, rule) -> {
      asked.incrementAndGet();
      assertEquals(TENANT, tenant);
      assertEquals(ALICE, subject);
      assertEquals(Set.of(SecondFactorKind.SECURITY_KEY), rule.acceptedSecondFactors());
      return new SecondFactorInventory(2, false);
    };

    LoginContinuation.forAccount(EVALUATOR, source, TENANT, ALICE, Set.of(ADMIN), Div.class);

    assertEquals(1, asked.get());
  }

  @Test
  @DisplayName("SecondFactorRequired keeps the factors in a fixed order and refuses anything but a second factor")
  void secondFactorRequired_validates() {
    LoginContinuation.SecondFactorRequired required = new LoginContinuation.SecondFactorRequired(
        Div.class, Set.of(ProofMethod.RECOVERY_CODE, ProofMethod.SECURITY_KEY, ProofMethod.TOTP));
    assertEquals(List.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP, ProofMethod.RECOVERY_CODE),
        List.copyOf(required.factors()));
    assertThrows(UnsupportedOperationException.class,
        () -> required.factors().add(ProofMethod.PASSWORD));

    assertThrows(IllegalArgumentException.class,
        () -> LoginContinuation.secondFactor(Div.class, Set.of()));
    assertThrows(IllegalArgumentException.class,
        () -> LoginContinuation.secondFactor(Div.class, Set.of(ProofMethod.PASSWORD)));
    assertThrows(IllegalArgumentException.class,
        () -> LoginContinuation.secondFactor(Div.class, Set.of(ProofMethod.ENROLMENT_LINK)));
    assertThrows(IllegalArgumentException.class,
        () -> LoginContinuation.secondFactor(Div.class, Set.of(ProofMethod.FEDERATED)));
    assertThrows(NullPointerException.class,
        () -> LoginContinuation.secondFactor(null, Set.of(ProofMethod.TOTP)));
  }

  @Test
  @DisplayName("Refused needs a non-blank code; Complete is the default answer")
  void refusedAndComplete() {
    assertThrows(IllegalArgumentException.class, () -> LoginContinuation.refused(" "));
    assertThrows(NullPointerException.class, () -> LoginContinuation.refused(null));
    assertEquals(new LoginContinuation.Complete(), LoginContinuation.complete());
    assertEquals(EnumSet.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP, ProofMethod.RECOVERY_CODE),
        LoginContinuation.SECOND_FACTORS);
  }
}
