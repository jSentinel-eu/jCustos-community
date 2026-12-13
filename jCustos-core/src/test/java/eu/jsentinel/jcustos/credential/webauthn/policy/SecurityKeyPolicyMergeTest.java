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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;

import static eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorKind.SECURITY_KEY;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorKind.TOTP;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyMode.EITHER;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyMode.PASSWORDLESS;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyMode.SECOND_FACTOR;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyRequirement.DISABLED;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyRequirement.OPTIONAL;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyRequirement.REQUIRED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Table-driven tests of the merge "the strictest wins" (Architecture 4.2 of 00.86.00, open
 * point 9; TOTP and bridge concept A.1). Each row names the rules of the policy, the roles of
 * the account and the expected effective rule or conflict. No mocks: the shipped evaluator over
 * real policies.
 */
@DisplayName("S2a: SecurityKeyPolicyEvaluator merge")
class SecurityKeyPolicyMergeTest {

  static final RoleName ADMIN = new RoleName("admin");
  static final RoleName EDITOR = new RoleName("editor");
  static final RoleName OFFICE = new RoleName("office");
  static final RoleName READER = new RoleName("reader");
  static final RoleName GUEST = new RoleName("guest");

  static final UUID NK3_A = UUID.fromString("2cd2f727-f6ca-44da-8f48-5c2e5da000a2");
  static final UUID NK3_B = UUID.fromString("ec99db19-cd1f-4c06-a2a9-940f17a6a30b");
  static final UUID OTHER = UUID.fromString("00000000-0000-0000-0000-0000000000aa");

  static final AcceptedKeyClass ANY = new AcceptedKeyClass.AnyAuthenticator();
  static final AcceptedKeyClass BOUND = new AcceptedKeyClass.DeviceBound();

  static AcceptedKeyClass hw(UUID... models) {
    return new AcceptedKeyClass.AttestedHardware(Set.of(models));
  }

  static RoleSecurityKeyRule rule(RoleName role, SecurityKeyRequirement requirement,
                                  SecurityKeyMode mode, AcceptedKeyClass keys, int minimum,
                                  boolean uv, boolean recovery, Set<SecondFactorKind> factors) {
    return new RoleSecurityKeyRule(role, requirement, mode, keys, minimum, uv, recovery, factors);
  }

  /** Expected effective rule. */
  record Effective(SecurityKeyRequirement requirement, SecurityKeyMode mode,
                   AcceptedKeyClass keys, int minimum, boolean uv, boolean recovery,
                   Set<SecondFactorKind> factors, Set<RoleName> requiring) {
  }

  static Effective effective(SecurityKeyRequirement requirement, SecurityKeyMode mode,
                             AcceptedKeyClass keys, int minimum, boolean uv, boolean recovery,
                             Set<SecondFactorKind> factors, RoleName... requiring) {
    return new Effective(requirement, mode, keys, minimum, uv, recovery, factors,
        Set.of(requiring));
  }

  static Set<SecondFactorKind> none() {
    return EnumSet.noneOf(SecondFactorKind.class);
  }

  static Arguments row(String name, List<RoleSecurityKeyRule> rules, Set<RoleName> roles,
                       Object expected) {
    return Arguments.of(name, rules, roles, expected);
  }

  static Stream<Arguments> table() {
    RoleSecurityKeyRule hardwareAdmin = RoleSecurityKeyRule.required(ADMIN, Set.of(NK3_A, NK3_B));
    RoleSecurityKeyRule optionalEditor = RoleSecurityKeyRule.optional(EDITOR);
    RoleSecurityKeyRule mfaOffice = RoleSecurityKeyRule.requiredSecondFactor(OFFICE);
    RoleSecurityKeyRule disabledGuest = RoleSecurityKeyRule.disabled(GUEST);
    return Stream.of(
        // ----------------------------------------------------------- requirement
        row("single hardware rule keeps its defaults", List.of(hardwareAdmin), Set.of(ADMIN),
            effective(REQUIRED, SECOND_FACTOR, hw(NK3_A, NK3_B), 2, true, false,
                EnumSet.of(SECURITY_KEY), ADMIN)),
        row("REQUIRED beats OPTIONAL", List.of(hardwareAdmin, optionalEditor),
            Set.of(ADMIN, EDITOR),
            effective(REQUIRED, SECOND_FACTOR, hw(NK3_A, NK3_B), 2, true, false,
                EnumSet.of(SECURITY_KEY), ADMIN)),
        row("OPTIONAL beats DISABLED, which contributes nothing",
            List.of(optionalEditor, disabledGuest), Set.of(EDITOR, GUEST),
            effective(OPTIONAL, EITHER, ANY, 1, false, true, EnumSet.of(SECURITY_KEY, TOTP))),
        row("DISABLED alone offers nothing", List.of(disabledGuest), Set.of(GUEST),
            effective(DISABLED, SECOND_FACTOR, ANY, 0, false, false, none())),
        row("REQUIRED beats DISABLED", List.of(mfaOffice, disabledGuest), Set.of(OFFICE, GUEST),
            effective(REQUIRED, SECOND_FACTOR, ANY, 1, false, true,
                EnumSet.of(SECURITY_KEY, TOTP), OFFICE)),
        // ----------------------------------------------------------- mode
        row("EITHER and SECOND_FACTOR intersect to SECOND_FACTOR",
            List.of(rule(ADMIN, OPTIONAL, EITHER, ANY, 1, false, true, EnumSet.of(SECURITY_KEY)),
                rule(EDITOR, OPTIONAL, SECOND_FACTOR, ANY, 1, false, true,
                    EnumSet.of(SECURITY_KEY))),
            Set.of(ADMIN, EDITOR),
            effective(OPTIONAL, SECOND_FACTOR, ANY, 1, false, true, EnumSet.of(SECURITY_KEY))),
        row("EITHER and PASSWORDLESS intersect to PASSWORDLESS, which requires UV",
            List.of(rule(ADMIN, OPTIONAL, EITHER, ANY, 1, false, true, EnumSet.of(SECURITY_KEY)),
                rule(EDITOR, OPTIONAL, PASSWORDLESS, ANY, 1, false, true,
                    EnumSet.of(SECURITY_KEY))),
            Set.of(ADMIN, EDITOR),
            effective(OPTIONAL, PASSWORDLESS, ANY, 1, true, true, EnumSet.of(SECURITY_KEY))),
        row("EITHER and EITHER stay EITHER without UV",
            List.of(optionalEditor, RoleSecurityKeyRule.optional(READER)),
            Set.of(EDITOR, READER),
            effective(OPTIONAL, EITHER, ANY, 1, false, true, EnumSet.of(SECURITY_KEY, TOTP))),
        row("SECOND_FACTOR and PASSWORDLESS conflict",
            List.of(rule(ADMIN, OPTIONAL, SECOND_FACTOR, ANY, 1, false, true,
                    EnumSet.of(SECURITY_KEY)),
                rule(EDITOR, OPTIONAL, PASSWORDLESS, ANY, 1, false, true, EnumSet.of(SECURITY_KEY))),
            Set.of(ADMIN, EDITOR), PolicyConflict.Reason.MODES_DISJOINT),
        row("a DISABLED rule does not narrow the mode",
            List.of(rule(EDITOR, OPTIONAL, PASSWORDLESS, ANY, 1, false, true,
                    EnumSet.of(SECURITY_KEY)), disabledGuest),
            Set.of(EDITOR, GUEST),
            effective(OPTIONAL, PASSWORDLESS, ANY, 1, true, true, EnumSet.of(SECURITY_KEY))),
        // ----------------------------------------------------------- key class
        row("DeviceBound beats AnyAuthenticator",
            List.of(rule(EDITOR, OPTIONAL, EITHER, BOUND, 1, false, true, EnumSet.of(SECURITY_KEY)),
                rule(READER, OPTIONAL, EITHER, ANY, 1, false, true, EnumSet.of(SECURITY_KEY))),
            Set.of(EDITOR, READER),
            effective(OPTIONAL, EITHER, BOUND, 1, false, true, EnumSet.of(SECURITY_KEY))),
        row("AnyAuthenticator after DeviceBound keeps DeviceBound",
            List.of(rule(READER, OPTIONAL, EITHER, ANY, 1, false, true, EnumSet.of(SECURITY_KEY)),
                rule(EDITOR, OPTIONAL, EITHER, BOUND, 1, false, true, EnumSet.of(SECURITY_KEY))),
            Set.of(EDITOR, READER),
            effective(OPTIONAL, EITHER, BOUND, 1, false, true, EnumSet.of(SECURITY_KEY))),
        row("AttestedHardware beats DeviceBound",
            List.of(rule(EDITOR, OPTIONAL, EITHER, BOUND, 1, false, true, EnumSet.of(SECURITY_KEY)),
                rule(READER, OPTIONAL, EITHER, hw(NK3_A), 1, false, true,
                    EnumSet.of(SECURITY_KEY))),
            Set.of(EDITOR, READER),
            effective(OPTIONAL, EITHER, hw(NK3_A), 1, false, true, EnumSet.of(SECURITY_KEY))),
        row("two allow lists intersect",
            List.of(hardwareAdmin, rule(OFFICE, REQUIRED, SECOND_FACTOR, hw(NK3_B, OTHER), 2, true,
                false, EnumSet.of(SECURITY_KEY))),
            Set.of(ADMIN, OFFICE),
            effective(REQUIRED, SECOND_FACTOR, hw(NK3_B), 2, true, false, EnumSet.of(SECURITY_KEY),
                ADMIN, OFFICE)),
        row("disjoint allow lists conflict",
            List.of(hardwareAdmin, rule(OFFICE, REQUIRED, SECOND_FACTOR, hw(OTHER), 2, true, false,
                EnumSet.of(SECURITY_KEY))),
            Set.of(ADMIN, OFFICE), PolicyConflict.Reason.AAGUID_ALLOW_LISTS_DISJOINT),
        row("the metadata service is consulted when one list asks for it",
            List.of(hardwareAdmin, rule(OFFICE, REQUIRED, SECOND_FACTOR,
                new AcceptedKeyClass.AttestedHardware(Set.of(NK3_A), true), 2, true, false,
                EnumSet.of(SECURITY_KEY))),
            Set.of(ADMIN, OFFICE),
            effective(REQUIRED, SECOND_FACTOR,
                new AcceptedKeyClass.AttestedHardware(Set.of(NK3_A), true), 2, true, false,
                EnumSet.of(SECURITY_KEY), ADMIN, OFFICE)),
        // ----------------------------------------------------------- minimum keys
        row("the larger minimum wins",
            List.of(rule(EDITOR, OPTIONAL, EITHER, ANY, 3, false, true, EnumSet.of(SECURITY_KEY)),
                rule(READER, OPTIONAL, EITHER, ANY, 1, false, true, EnumSet.of(SECURITY_KEY))),
            Set.of(EDITOR, READER),
            effective(OPTIONAL, EITHER, ANY, 3, false, true, EnumSet.of(SECURITY_KEY))),
        row("a hardware requirement from the combination lifts the minimum to two",
            List.of(mfaOffice.withAcceptedSecondFactors(EnumSet.of(SECURITY_KEY)),
                rule(EDITOR, OPTIONAL, EITHER, BOUND, 1, false, true, EnumSet.of(SECURITY_KEY))),
            Set.of(OFFICE, EDITOR),
            effective(REQUIRED, SECOND_FACTOR, BOUND, 2, false, false, EnumSet.of(SECURITY_KEY),
                OFFICE)),
        // ----------------------------------------------------------- user verification
        row("UV is required when one rule requires it",
            List.of(rule(EDITOR, OPTIONAL, EITHER, ANY, 1, true, true, EnumSet.of(SECURITY_KEY)),
                rule(READER, OPTIONAL, EITHER, ANY, 1, false, true, EnumSet.of(SECURITY_KEY))),
            Set.of(EDITOR, READER),
            effective(OPTIONAL, EITHER, ANY, 1, true, true, EnumSet.of(SECURITY_KEY))),
        row("UV required by the second rule only",
            List.of(rule(READER, OPTIONAL, EITHER, ANY, 1, false, true, EnumSet.of(SECURITY_KEY)),
                rule(EDITOR, OPTIONAL, EITHER, ANY, 1, true, true, EnumSet.of(SECURITY_KEY))),
            Set.of(EDITOR, READER),
            effective(OPTIONAL, EITHER, ANY, 1, true, true, EnumSet.of(SECURITY_KEY))),
        // ----------------------------------------------------------- recovery codes
        row("recovery codes only when every rule allows them",
            List.of(rule(EDITOR, OPTIONAL, EITHER, ANY, 1, false, false, EnumSet.of(SECURITY_KEY)),
                rule(READER, OPTIONAL, EITHER, ANY, 1, false, true, EnumSet.of(SECURITY_KEY))),
            Set.of(EDITOR, READER),
            effective(OPTIONAL, EITHER, ANY, 1, false, false, EnumSet.of(SECURITY_KEY))),
        row("no recovery codes and no TOTP for a hardware requirement from the combination",
            List.of(mfaOffice, rule(EDITOR, OPTIONAL, EITHER, BOUND, 2, false, true,
                EnumSet.of(SECURITY_KEY, TOTP))),
            Set.of(OFFICE, EDITOR),
            effective(REQUIRED, SECOND_FACTOR, BOUND, 2, false, false, EnumSet.of(SECURITY_KEY),
                OFFICE)),
        // ----------------------------------------------------------- second factors
        row("second factors intersect",
            List.of(mfaOffice, rule(EDITOR, OPTIONAL, EITHER, ANY, 1, false, true,
                EnumSet.of(TOTP))),
            Set.of(OFFICE, EDITOR),
            effective(REQUIRED, SECOND_FACTOR, ANY, 1, false, true, EnumSet.of(TOTP), OFFICE)),
        row("no common second factor while one is demanded conflicts",
            List.of(mfaOffice.withAcceptedSecondFactors(EnumSet.of(TOTP)),
                rule(EDITOR, OPTIONAL, EITHER, ANY, 1, false, true, EnumSet.of(SECURITY_KEY))),
            Set.of(OFFICE, EDITOR), PolicyConflict.Reason.NO_COMMON_SECOND_FACTOR),
        row("no common second factor is fine while nothing is demanded",
            List.of(rule(EDITOR, OPTIONAL, EITHER, ANY, 1, false, true, EnumSet.of(TOTP)),
                rule(READER, OPTIONAL, EITHER, ANY, 1, false, true, EnumSet.of(SECURITY_KEY))),
            Set.of(EDITOR, READER),
            effective(OPTIONAL, EITHER, ANY, 1, false, true, none())),
        row("TOTP-only requirement merged with a device-bound rule loses its only factor",
            List.of(mfaOffice.withAcceptedSecondFactors(EnumSet.of(TOTP)),
                rule(EDITOR, OPTIONAL, EITHER, BOUND, 1, false, true,
                    EnumSet.of(SECURITY_KEY, TOTP))),
            Set.of(OFFICE, EDITOR), PolicyConflict.Reason.NO_COMMON_SECOND_FACTOR),
        row("a passwordless requirement needs no second factor",
            List.of(rule(ADMIN, REQUIRED, PASSWORDLESS, ANY, 1, true, true, none())),
            Set.of(ADMIN),
            effective(REQUIRED, PASSWORDLESS, ANY, 1, true, true, none(), ADMIN)),
        // ----------------------------------------------------------- single-rule conflicts
        row("a hardware requirement with TOTP conflicts",
            List.of(hardwareAdmin.withAcceptedSecondFactors(EnumSet.of(SECURITY_KEY, TOTP))),
            Set.of(ADMIN), PolicyConflict.Reason.TOTP_WITH_HARDWARE_REQUIREMENT),
        row("a hardware requirement with recovery codes conflicts",
            List.of(hardwareAdmin.withRecoveryCodesAllowed(true)),
            Set.of(ADMIN), PolicyConflict.Reason.RECOVERY_CODES_WITH_HARDWARE_REQUIREMENT),
        row("a hardware requirement with one key conflicts",
            List.of(hardwareAdmin.withMinimumKeys(1)),
            Set.of(ADMIN), PolicyConflict.Reason.HARDWARE_REQUIREMENT_BELOW_TWO_KEYS),
        row("a device-bound requirement is a hardware requirement too",
            List.of(rule(ADMIN, REQUIRED, SECOND_FACTOR, BOUND, 1, true, false,
                EnumSet.of(SECURITY_KEY))),
            Set.of(ADMIN), PolicyConflict.Reason.HARDWARE_REQUIREMENT_BELOW_TWO_KEYS),
        row("a requirement after the password without any factor conflicts",
            List.of(mfaOffice.withAcceptedSecondFactors(none())),
            Set.of(OFFICE), PolicyConflict.Reason.NO_COMMON_SECOND_FACTOR),
        row("a requirement in either mode without any factor conflicts even where the merge "
                + "narrows to passwordless",
            List.of(rule(ADMIN, REQUIRED, EITHER, ANY, 1, true, true, none()),
                rule(EDITOR, OPTIONAL, PASSWORDLESS, ANY, 1, false, true,
                    EnumSet.of(SECURITY_KEY))),
            Set.of(ADMIN, EDITOR), PolicyConflict.Reason.NO_COMMON_SECOND_FACTOR),
        row("a key requirement with a minimum of zero conflicts",
            List.of(mfaOffice.withMinimumKeys(0)),
            Set.of(OFFICE), PolicyConflict.Reason.REQUIRED_WITHOUT_KEYS),
        row("a passwordless requirement with a minimum of zero conflicts",
            List.of(rule(ADMIN, REQUIRED, PASSWORDLESS, ANY, 0, true, true, none())),
            Set.of(ADMIN), PolicyConflict.Reason.REQUIRED_WITHOUT_KEYS),
        row("a TOTP-only requirement needs no key",
            List.of(mfaOffice.withAcceptedSecondFactors(EnumSet.of(TOTP)).withMinimumKeys(0)),
            Set.of(OFFICE),
            effective(REQUIRED, SECOND_FACTOR, ANY, 0, false, true, EnumSet.of(TOTP), OFFICE)),
        row("an optional rule is never a single-rule conflict",
            List.of(rule(EDITOR, OPTIONAL, EITHER, BOUND, 0, false, true,
                EnumSet.of(SECURITY_KEY, TOTP))),
            Set.of(EDITOR),
            effective(OPTIONAL, EITHER, BOUND, 0, false, true, EnumSet.of(SECURITY_KEY, TOTP))),
        row("a conflicting rule poisons every combination it takes part in",
            List.of(optionalEditor, hardwareAdmin.withMinimumKeys(1)),
            Set.of(EDITOR, ADMIN), PolicyConflict.Reason.HARDWARE_REQUIREMENT_BELOW_TWO_KEYS),
        // ----------------------------------------------------------- fallback
        row("an account without roles takes the fallback (optional)", List.of(hardwareAdmin),
            Set.of(),
            effective(OPTIONAL, EITHER, ANY, 1, false, true, EnumSet.of(SECURITY_KEY, TOTP))),
        row("an unlisted role adds the fallback to the merge", List.of(hardwareAdmin),
            Set.of(ADMIN, READER),
            effective(REQUIRED, SECOND_FACTOR, hw(NK3_A, NK3_B), 2, true, false,
                EnumSet.of(SECURITY_KEY), ADMIN)),
        row("an account with listed roles only does not take the fallback",
            List.of(rule(EDITOR, OPTIONAL, SECOND_FACTOR, ANY, 0, false, false,
                EnumSet.of(SECURITY_KEY))),
            Set.of(EDITOR),
            effective(OPTIONAL, SECOND_FACTOR, ANY, 0, false, false, EnumSet.of(SECURITY_KEY))),
        row("an unlisted role merges the fallback's minimum of one key",
            List.of(rule(EDITOR, OPTIONAL, SECOND_FACTOR, ANY, 0, false, false,
                EnumSet.of(SECURITY_KEY))),
            Set.of(EDITOR, READER),
            effective(OPTIONAL, SECOND_FACTOR, ANY, 1, false, false, EnumSet.of(SECURITY_KEY))));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("table")
  @DisplayName("merge table")
  void merge(String name, List<RoleSecurityKeyRule> rules, Set<RoleName> roles,
             Object expected) {
    SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(SecurityKeyPolicy.of(rules));
    Result<EffectiveSecurityKeyRule, PolicyConflict> result = evaluator.effectiveRule(roles);
    switch (expected) {
      case Effective e -> {
        EffectiveSecurityKeyRule actual = switch (result) {
          case Result.Success<EffectiveSecurityKeyRule, PolicyConflict> s -> s.value();
          case Result.Failure<EffectiveSecurityKeyRule, PolicyConflict> f ->
              fail(name + ": unexpected conflict " + f.error());
        };
        assertEquals(roles, actual.roles(), "roles");
        assertEquals(e.requirement(), actual.requirement(), "requirement");
        assertEquals(e.mode(), actual.mode(), "mode");
        assertEquals(e.keys(), actual.acceptedKeys(), "key class");
        assertEquals(e.minimum(), actual.minimumKeys(), "minimum keys");
        assertEquals(e.uv(), actual.userVerificationRequired(), "user verification");
        assertEquals(e.recovery(), actual.recoveryCodesAllowed(), "recovery codes");
        assertEquals(e.factors(), actual.acceptedSecondFactors(), "second factors");
        assertEquals(e.requiring(), actual.requiringRoles(), "requiring roles");
      }
      case PolicyConflict.Reason reason -> {
        if (!(result instanceof Result.Failure<EffectiveSecurityKeyRule, PolicyConflict> f)) {
          fail(name + ": expected a conflict, got " + result);
          return;
        }
        PolicyConflict conflict = f.error();
        assertEquals(reason, conflict.reason(), "reason");
        assertEquals(roles, conflict.roles(), "the conflict names the account's roles");
      }
      default -> fail("bad row " + name);
    }
  }

  @Test
  @DisplayName("an unlisted role with a strict fallback makes the account strict")
  void strictFallback() {
    SecurityKeyPolicy policy = SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.optional(EDITOR)))
        .withFallback(RoleSecurityKeyRule.requiredSecondFactor(SecurityKeyPolicy.FALLBACK_ROLE));
    EffectiveSecurityKeyRule rule = SecurityKeyPolicyEvaluator.of(policy)
        .effectiveRule(Set.of(EDITOR, READER)).getOrThrow();
    assertEquals(REQUIRED, rule.requirement());
    assertEquals(Set.of(READER), rule.requiringRoles(),
        "the unlisted role brought the requirement and is the one to withhold");
    EffectiveSecurityKeyRule withoutRoles = SecurityKeyPolicyEvaluator.of(policy)
        .effectiveRule(Set.of()).getOrThrow();
    assertEquals(REQUIRED, withoutRoles.requirement());
    assertEquals(Set.of(), withoutRoles.requiringRoles());
  }

  @Test
  @DisplayName("effectiveRule refuses null roles and null elements")
  void nullRoles() {
    SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(SecurityKeyPolicy.of(List.of()));
    assertThrows(NullPointerException.class, () -> evaluator.effectiveRule(null));
    Set<RoleName> withNull = new HashSet<>();
    withNull.add(null);
    assertThrows(NullPointerException.class, () -> evaluator.effectiveRule(withNull));
  }

  @Test
  @DisplayName("the evaluator keeps its policy")
  void keepsPolicy() {
    SecurityKeyPolicy policy = SecurityKeyPolicy.of(List.of());
    assertEquals(policy, SecurityKeyPolicyEvaluator.of(policy).policy());
    assertThrows(NullPointerException.class, () -> SecurityKeyPolicyEvaluator.of(null));
  }
}
