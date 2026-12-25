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
package eu.jsentinel.jcustos.credential.webauthn.policy;

import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyMergeTest.ADMIN;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyMergeTest.EDITOR;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyMergeTest.NK3_A;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyMergeTest.NK3_B;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyMergeTest.OFFICE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Table-driven tests of {@link SecurityKeyPolicyEvaluator#statusOf} (Architecture 3.3 of
 * 00.86.00): where an account stands against its effective rule.
 */
@DisplayName("S2a: SecurityKeyPolicyEvaluator account status")
class SecurityKeyAccountStatusTest {

  private static final Instant NOW = Instant.parse("2026-12-13T12:00:00Z");
  private static final Instant DEADLINE = NOW.plus(Duration.ofDays(7));

  private static final SecurityKeyPolicyEvaluator EVALUATOR = SecurityKeyPolicyEvaluator.of(
      SecurityKeyPolicy.of(List.of(
          RoleSecurityKeyRule.required(ADMIN, Set.of(NK3_A, NK3_B)),
          RoleSecurityKeyRule.requiredSecondFactor(OFFICE),
          RoleSecurityKeyRule.optional(EDITOR),
          RoleSecurityKeyRule.requiredSecondFactor(new RoleName("totp-only"))
              .withAcceptedSecondFactors(EnumSet.of(SecondFactorKind.TOTP)).withMinimumKeys(0),
          new RoleSecurityKeyRule(new RoleName("passwordless"), SecurityKeyRequirement.REQUIRED,
              SecurityKeyMode.PASSWORDLESS, new AcceptedKeyClass.AnyAuthenticator(), 1, true,
              true, EnumSet.of(SecondFactorKind.TOTP)))));

  private static EffectiveSecurityKeyRule rule(String role) {
    return EVALUATOR.effectiveRule(Set.of(new RoleName(role))).getOrThrow();
  }

  static Stream<Arguments> table() {
    Optional<Instant> deadline = Optional.of(DEADLINE);
    return Stream.of(
        Arguments.of("optional role: nothing required", "editor", 0, false, deadline,
            new AccountKeyStatus.NotRequired()),
        Arguments.of("hardware role with two keys", "admin", 2, false, deadline,
            new AccountKeyStatus.Satisfied()),
        Arguments.of("hardware role with three keys", "admin", 3, false, deadline,
            new AccountKeyStatus.Satisfied()),
        Arguments.of("hardware role with one key in the period", "admin", 1, false, deadline,
            new AccountKeyStatus.UnderProvisioned(1, 2, DEADLINE)),
        Arguments.of("hardware role without keys in the period", "admin", 0, false, deadline,
            new AccountKeyStatus.EnrolmentPending(DEADLINE)),
        Arguments.of("hardware role: TOTP does not count", "admin", 0, true, deadline,
            new AccountKeyStatus.EnrolmentPending(DEADLINE)),
        Arguments.of("hardware role with one key at the deadline", "admin", 1, false,
            Optional.of(NOW), new AccountKeyStatus.EnrolmentOverdue(1, 2)),
        Arguments.of("hardware role after the deadline", "admin", 0, false,
            Optional.of(NOW.minusSeconds(1)), new AccountKeyStatus.EnrolmentOverdue(0, 2)),
        Arguments.of("hardware role one second before the deadline", "admin", 0, false,
            Optional.of(NOW.plusSeconds(1)),
            new AccountKeyStatus.EnrolmentPending(NOW.plusSeconds(1))),
        Arguments.of("no recorded deadline fails closed", "admin", 1, false, Optional.empty(),
            new AccountKeyStatus.EnrolmentOverdue(1, 2)),
        Arguments.of("second-factor role with one key", "office", 1, false, deadline,
            new AccountKeyStatus.Satisfied()),
        Arguments.of("second-factor role with TOTP", "office", 0, true, deadline,
            new AccountKeyStatus.Satisfied()),
        Arguments.of("second-factor role with nothing", "office", 0, false, deadline,
            new AccountKeyStatus.EnrolmentPending(DEADLINE)),
        Arguments.of("TOTP-only role: keys do not count", "totp-only", 4, false, deadline,
            new AccountKeyStatus.EnrolmentPending(DEADLINE)),
        Arguments.of("TOTP-only role with TOTP", "totp-only", 0, true, deadline,
            new AccountKeyStatus.Satisfied()),
        Arguments.of("passwordless role: TOTP after the password is not offered", "passwordless",
            0, true, deadline, new AccountKeyStatus.EnrolmentPending(DEADLINE)),
        Arguments.of("passwordless role with a key", "passwordless", 1, false, deadline,
            new AccountKeyStatus.Satisfied()));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("table")
  @DisplayName("status table")
  void status(String name, String role, int keys, boolean totp, Optional<Instant> deadline,
              AccountKeyStatus expected) {
    AccountKeyStatus actual = EVALUATOR.statusOf(rule(role),
        new SecondFactorInventory(keys, totp), deadline, NOW);
    assertEquals(expected, actual);
    assertEquals(expected instanceof AccountKeyStatus.NotRequired
        || expected instanceof AccountKeyStatus.Satisfied, actual.meetsRule());
  }

  @Test
  @DisplayName("a requirement with a minimum of zero still needs one key")
  void minimumZeroStillNeedsAKey() {
    EffectiveSecurityKeyRule zero = new EffectiveSecurityKeyRule(Set.of(ADMIN),
        SecurityKeyRequirement.REQUIRED, SecurityKeyMode.SECOND_FACTOR,
        new AcceptedKeyClass.AnyAuthenticator(), 0, false, false,
        EnumSet.of(SecondFactorKind.SECURITY_KEY), Set.of(ADMIN));
    assertEquals(new AccountKeyStatus.EnrolmentPending(DEADLINE),
        EVALUATOR.statusOf(zero, new SecondFactorInventory(0, false), Optional.of(DEADLINE), NOW));
    assertEquals(new AccountKeyStatus.Satisfied(),
        EVALUATOR.statusOf(zero, new SecondFactorInventory(1, false), Optional.of(DEADLINE), NOW));
  }

  @Test
  @DisplayName("statusOf refuses null arguments")
  void nulls() {
    EffectiveSecurityKeyRule rule = rule("admin");
    SecondFactorInventory inventory = new SecondFactorInventory(0, false);
    Optional<Instant> deadline = Optional.of(DEADLINE);
    assertThrows(NullPointerException.class,
        () -> EVALUATOR.statusOf(null, inventory, deadline, NOW));
    assertThrows(NullPointerException.class,
        () -> EVALUATOR.statusOf(rule, null, deadline, NOW));
    assertThrows(NullPointerException.class,
        () -> EVALUATOR.statusOf(rule, inventory, null, NOW));
    assertThrows(NullPointerException.class,
        () -> EVALUATOR.statusOf(rule, inventory, deadline, null));
  }

  @Test
  @DisplayName("status records validate their components")
  void statusRecords() {
    assertThrows(NullPointerException.class, () -> new AccountKeyStatus.EnrolmentPending(null));
    assertThrows(NullPointerException.class,
        () -> new AccountKeyStatus.UnderProvisioned(1, 2, null));
    assertThrows(IllegalArgumentException.class,
        () -> new AccountKeyStatus.UnderProvisioned(0, 2, DEADLINE));
    assertThrows(IllegalArgumentException.class,
        () -> new AccountKeyStatus.UnderProvisioned(2, 2, DEADLINE));
    assertTrue(new AccountKeyStatus.UnderProvisioned(1, 2, DEADLINE).active() == 1);
    assertFalse(new AccountKeyStatus.EnrolmentOverdue(0, 1).meetsRule());
    // SC004: the overdue status tells "nothing enrolled" from "too few keys"
    assertTrue(new AccountKeyStatus.EnrolmentOverdue(0, 2).nothingEnrolled());
    assertFalse(new AccountKeyStatus.EnrolmentOverdue(1, 2).nothingEnrolled());
    assertThrows(IllegalArgumentException.class,
        () -> new AccountKeyStatus.EnrolmentOverdue(-1, 2));
    assertThrows(IllegalArgumentException.class,
        () -> new AccountKeyStatus.EnrolmentOverdue(2, 2));
    assertThrows(IllegalArgumentException.class,
        () -> new AccountKeyStatus.EnrolmentOverdue(0, 0));
    assertFalse(new AccountKeyStatus.UnderProvisioned(1, 2, DEADLINE).meetsRule());
    assertFalse(new AccountKeyStatus.EnrolmentPending(DEADLINE).meetsRule());
    assertThrows(IllegalArgumentException.class, () -> new SecondFactorInventory(-1, false));
    assertEquals(0, new SecondFactorInventory(0, true).compliantActiveKeys());
  }
}
