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

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyMergeTest.ADMIN;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyMergeTest.EDITOR;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyMergeTest.NK3_A;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyMergeTest.NK3_B;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyMergeTest.OFFICE;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyMergeTest.OTHER;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyMergeTest.READER;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The start-up check {@link SecurityKeyPolicyEvaluator#conflicts()} (open point 9): every
 * combination of configured rules and the fallback that cannot be merged, reduced to the
 * smallest combinations, with the diagnostic code of the bootstrap.
 */
@DisplayName("S2a: SecurityKeyPolicyEvaluator start-up conflicts")
class SecurityKeyPolicyConflictsTest {

  private static List<PolicyConflict> conflicts(SecurityKeyPolicy policy) {
    return SecurityKeyPolicyEvaluator.of(policy).conflicts();
  }

  private static RoleSecurityKeyRule hardware(RoleName role, UUID... models) {
    return RoleSecurityKeyRule.required(role, Set.of(models));
  }

  @Test
  @DisplayName("the defaults of 00.86.00 are consistent")
  void defaultsAreConsistent() {
    SecurityKeyPolicy policy = SecurityKeyPolicy.of(List.of(
        hardware(ADMIN, NK3_A, NK3_B).withMode(SecurityKeyMode.EITHER),
        RoleSecurityKeyRule.requiredSecondFactor(OFFICE),
        RoleSecurityKeyRule.optional(EDITOR),
        RoleSecurityKeyRule.disabled(READER)));
    assertEquals(List.of(), conflicts(policy));
  }

  @Test
  @DisplayName("a pair with disjoint modes is reported once, with both roles")
  void disjointModes() {
    SecurityKeyPolicy policy = SecurityKeyPolicy.of(List.of(
        RoleSecurityKeyRule.optional(EDITOR).withMode(SecurityKeyMode.SECOND_FACTOR),
        RoleSecurityKeyRule.optional(READER).withMode(SecurityKeyMode.PASSWORDLESS)));
    List<PolicyConflict> found = conflicts(policy);
    assertEquals(1, found.size(), found.toString());
    assertEquals(PolicyConflict.Reason.MODES_DISJOINT, found.getFirst().reason());
    assertEquals(Set.of(EDITOR, READER), found.getFirst().roles());
    assertEquals(PolicyConflict.WEBAUTHN_CODE, found.getFirst().code());
  }

  @Test
  @DisplayName("a single conflicting rule is reported alone, not again in every combination")
  void singleRuleReportedOnce() {
    SecurityKeyPolicy policy = SecurityKeyPolicy.of(List.of(
        hardware(ADMIN, NK3_A).withAcceptedSecondFactors(
            EnumSet.of(SecondFactorKind.SECURITY_KEY, SecondFactorKind.TOTP)),
        RoleSecurityKeyRule.optional(EDITOR),
        RoleSecurityKeyRule.optional(READER)));
    List<PolicyConflict> found = conflicts(policy);
    assertEquals(1, found.size(), found.toString());
    assertEquals(PolicyConflict.Reason.TOTP_WITH_HARDWARE_REQUIREMENT, found.getFirst().reason());
    assertEquals(Set.of(ADMIN), found.getFirst().roles());
    assertEquals(PolicyConflict.TOTP_CODE, found.getFirst().code());
  }

  @Test
  @DisplayName("allow lists that meet pairwise but not all three are found as a triple")
  void tripleOnlyConflict() {
    UUID x = UUID.fromString("00000000-0000-0000-0000-000000000001");
    UUID y = UUID.fromString("00000000-0000-0000-0000-000000000002");
    UUID z = UUID.fromString("00000000-0000-0000-0000-000000000003");
    SecurityKeyPolicy policy = SecurityKeyPolicy.of(List.of(
        hardware(ADMIN, x, y), hardware(OFFICE, y, z), hardware(EDITOR, x, z)));
    List<PolicyConflict> found = conflicts(policy);
    assertEquals(1, found.size(), found.toString());
    assertEquals(PolicyConflict.Reason.AAGUID_ALLOW_LISTS_DISJOINT, found.getFirst().reason());
    assertEquals(Set.of(ADMIN, OFFICE, EDITOR), found.getFirst().roles());
  }

  @Test
  @DisplayName("a conflict with the fallback names the fallback's label")
  void fallbackTakesPart() {
    SecurityKeyPolicy policy = SecurityKeyPolicy.of(List.of(
            RoleSecurityKeyRule.optional(EDITOR).withMode(SecurityKeyMode.PASSWORDLESS)))
        .withFallback(RoleSecurityKeyRule.optional(SecurityKeyPolicy.FALLBACK_ROLE)
            .withMode(SecurityKeyMode.SECOND_FACTOR));
    List<PolicyConflict> found = conflicts(policy);
    assertEquals(1, found.size(), found.toString());
    assertEquals(Set.of(EDITOR, SecurityKeyPolicy.FALLBACK_ROLE), found.getFirst().roles());
  }

  @Test
  @DisplayName("a conflicting fallback alone is reported")
  void conflictingFallback() {
    SecurityKeyPolicy policy = SecurityKeyPolicy.of(List.of())
        .withFallback(RoleSecurityKeyRule.requiredSecondFactor(SecurityKeyPolicy.FALLBACK_ROLE)
            .withMinimumKeys(0));
    List<PolicyConflict> found = conflicts(policy);
    assertEquals(1, found.size(), found.toString());
    assertEquals(PolicyConflict.Reason.REQUIRED_WITHOUT_KEYS, found.getFirst().reason());
    assertEquals(Set.of(SecurityKeyPolicy.FALLBACK_ROLE), found.getFirst().roles());
  }

  @Test
  @DisplayName("several independent conflicts are all reported, in a stable order")
  void severalConflicts() {
    SecurityKeyPolicy policy = SecurityKeyPolicy.of(List.of(
        hardware(ADMIN, NK3_A),
        hardware(OFFICE, OTHER),
        RoleSecurityKeyRule.optional(EDITOR).withMode(SecurityKeyMode.PASSWORDLESS)));
    List<PolicyConflict> found = conflicts(policy);
    assertEquals(List.of(
            PolicyConflict.Reason.AAGUID_ALLOW_LISTS_DISJOINT,
            PolicyConflict.Reason.MODES_DISJOINT,
            PolicyConflict.Reason.MODES_DISJOINT),
        found.stream().map(PolicyConflict::reason).toList());
    assertEquals(List.of(Set.of(ADMIN, OFFICE), Set.of(ADMIN, EDITOR), Set.of(OFFICE, EDITOR)),
        found.stream().map(PolicyConflict::roles).toList());
  }

  @Test
  @DisplayName("exhaustive up to 16 rules: a conflict of four rules is found")
  void exhaustiveFindsFourRuleConflict() {
    List<RoleSecurityKeyRule> rules = fourRuleConflict();
    // filler up to 15 rules + fallback = 16 units: still exhaustive
    for (int i = rules.size(); i < 15; i++) {
      rules.add(RoleSecurityKeyRule.optional(new RoleName("filler-" + i)));
    }
    List<PolicyConflict> found = conflicts(SecurityKeyPolicy.of(rules));
    assertEquals(1, found.size(), found.toString());
    assertEquals(4, found.getFirst().roles().size());
  }

  @Test
  @DisplayName("beyond 16 rules only combinations of up to three are checked")
  void boundedBeyondSixteen() {
    List<RoleSecurityKeyRule> rules = fourRuleConflict();
    for (int i = rules.size(); i < 16; i++) {
      rules.add(RoleSecurityKeyRule.optional(new RoleName("filler-" + i)));
    }
    SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(SecurityKeyPolicy.of(rules));
    assertEquals(List.of(), evaluator.conflicts(),
        "a conflict of four rules is beyond the bounded check");
    Set<RoleName> four = Set.of(new RoleName("w"), new RoleName("x"), new RoleName("y"),
        new RoleName("z"));
    assertTrue(evaluator.effectiveRule(four).isFailure(),
        "but the sign-in of such an account still fails closed");

    rules.add(RoleSecurityKeyRule.optional(EDITOR).withMode(SecurityKeyMode.PASSWORDLESS));
    rules.add(RoleSecurityKeyRule.optional(OFFICE).withMode(SecurityKeyMode.SECOND_FACTOR));
    assertTrue(SecurityKeyPolicyEvaluator.of(SecurityKeyPolicy.of(rules)).conflicts().stream()
            .anyMatch(conflict -> conflict.roles().equals(Set.of(EDITOR, OFFICE))),
        "pairs are still checked beyond the bound");
  }

  /** Four attested-hardware roles whose allow lists meet in every triple but not all four. */
  private static List<RoleSecurityKeyRule> fourRuleConflict() {
    UUID a = UUID.fromString("00000000-0000-0000-0000-00000000000a");
    UUID b = UUID.fromString("00000000-0000-0000-0000-00000000000b");
    UUID c = UUID.fromString("00000000-0000-0000-0000-00000000000c");
    UUID d = UUID.fromString("00000000-0000-0000-0000-00000000000d");
    List<RoleSecurityKeyRule> rules = new ArrayList<>();
    rules.add(hardware(new RoleName("w"), b, c, d));
    rules.add(hardware(new RoleName("x"), a, c, d));
    rules.add(hardware(new RoleName("y"), a, b, d));
    rules.add(hardware(new RoleName("z"), a, b, c));
    return rules;
  }
}
