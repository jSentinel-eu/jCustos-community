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
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorKind.SECURITY_KEY;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorKind.TOTP;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyMergeTest.ADMIN;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyMergeTest.EDITOR;
import static eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyMergeTest.NK3_A;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The value types of the security-key policy (Architecture 4.2 of 00.86.00): defaults of the
 * decisions WebAuthn-2 to -5 and open points 3 and 6, validation and helpers.
 */
@DisplayName("S2a: security-key policy model")
class SecurityKeyPolicyModelTest {

  @Nested
  @DisplayName("enumerations")
  class Enumerations {

    @Test
    @DisplayName("requirement ranks REQUIRED > OPTIONAL > DISABLED")
    void requirementRank() {
      assertEquals(2, SecurityKeyRequirement.REQUIRED.strictness());
      assertEquals(1, SecurityKeyRequirement.OPTIONAL.strictness());
      assertEquals(0, SecurityKeyRequirement.DISABLED.strictness());
      for (SecurityKeyRequirement a : SecurityKeyRequirement.values()) {
        for (SecurityKeyRequirement b : SecurityKeyRequirement.values()) {
          SecurityKeyRequirement expected = a.strictness() >= b.strictness() ? a : b;
          assertSame(expected, a.stricterOf(b), a + " vs " + b);
        }
      }
    }

    @Test
    @DisplayName("modes allow their ways")
    void modes() {
      assertTrue(SecurityKeyMode.SECOND_FACTOR.allowsSecondFactor());
      assertFalse(SecurityKeyMode.SECOND_FACTOR.allowsPasswordless());
      assertFalse(SecurityKeyMode.PASSWORDLESS.allowsSecondFactor());
      assertTrue(SecurityKeyMode.PASSWORDLESS.allowsPasswordless());
      assertTrue(SecurityKeyMode.EITHER.allowsSecondFactor());
      assertTrue(SecurityKeyMode.EITHER.allowsPasswordless());
    }
  }

  @Nested
  @DisplayName("AcceptedKeyClass")
  class KeyClasses {

    @Test
    @DisplayName("ranks and device binding")
    void ranks() {
      AcceptedKeyClass any = new AcceptedKeyClass.AnyAuthenticator();
      AcceptedKeyClass bound = new AcceptedKeyClass.DeviceBound();
      AcceptedKeyClass hardware = new AcceptedKeyClass.AttestedHardware(Set.of(NK3_A));
      assertEquals(0, any.strictness());
      assertEquals(1, bound.strictness());
      assertEquals(2, hardware.strictness());
      assertFalse(any.requiresDeviceBound());
      assertTrue(bound.requiresDeviceBound());
      assertTrue(hardware.requiresDeviceBound());
    }

    @Test
    @DisplayName("attested hardware needs a non-empty allow list and copies it")
    void allowList() {
      assertThrows(NullPointerException.class,
          () -> new AcceptedKeyClass.AttestedHardware(null, false));
      IllegalArgumentException empty = assertThrows(IllegalArgumentException.class,
          () -> new AcceptedKeyClass.AttestedHardware(Set.of()));
      assertTrue(empty.getMessage().startsWith("webauthn/required-role-without-allowlist"));
      Set<UUID> models = new HashSet<>(Set.of(NK3_A));
      AcceptedKeyClass.AttestedHardware hardware = new AcceptedKeyClass.AttestedHardware(models);
      models.add(UUID.randomUUID());
      assertEquals(Set.of(NK3_A), hardware.aaguidAllowList());
      assertFalse(hardware.consultMetadataService());
      assertTrue(new AcceptedKeyClass.AttestedHardware(Set.of(NK3_A), true)
          .consultMetadataService());
    }
  }

  @Nested
  @DisplayName("RoleSecurityKeyRule")
  class Rules {

    @Test
    @DisplayName("required: the defaults of WebAuthn-2 to -5")
    void required() {
      RoleSecurityKeyRule rule = RoleSecurityKeyRule.required(ADMIN, Set.of(NK3_A));
      assertEquals(ADMIN, rule.role());
      assertEquals(SecurityKeyRequirement.REQUIRED, rule.requirement());
      assertEquals(SecurityKeyMode.SECOND_FACTOR, rule.mode());
      assertEquals(new AcceptedKeyClass.AttestedHardware(Set.of(NK3_A)), rule.acceptedKeys());
      assertEquals(2, rule.minimumKeys());
      assertTrue(rule.userVerificationRequired());
      assertFalse(rule.recoveryCodesAllowed());
      assertEquals(Set.of(SECURITY_KEY), rule.acceptedSecondFactors());
      assertTrue(rule.isHardwareRequirement());
    }

    @Test
    @DisplayName("optional: the defaults of open point 3")
    void optional() {
      RoleSecurityKeyRule rule = RoleSecurityKeyRule.optional(EDITOR);
      assertEquals(SecurityKeyRequirement.OPTIONAL, rule.requirement());
      assertEquals(SecurityKeyMode.EITHER, rule.mode());
      assertEquals(new AcceptedKeyClass.AnyAuthenticator(), rule.acceptedKeys());
      assertEquals(1, rule.minimumKeys());
      assertFalse(rule.userVerificationRequired());
      assertTrue(rule.recoveryCodesAllowed());
      assertEquals(Set.of(SECURITY_KEY, TOTP), rule.acceptedSecondFactors());
      assertFalse(rule.isHardwareRequirement());
    }

    @Test
    @DisplayName("requiredSecondFactor: key or TOTP, no hardware requirement")
    void requiredSecondFactor() {
      RoleSecurityKeyRule rule = RoleSecurityKeyRule.requiredSecondFactor(EDITOR);
      assertEquals(SecurityKeyRequirement.REQUIRED, rule.requirement());
      assertEquals(SecurityKeyMode.SECOND_FACTOR, rule.mode());
      assertEquals(1, rule.minimumKeys());
      assertFalse(rule.userVerificationRequired());
      assertTrue(rule.recoveryCodesAllowed());
      assertEquals(Set.of(SECURITY_KEY, TOTP), rule.acceptedSecondFactors());
      assertFalse(rule.isHardwareRequirement());
      assertTrue(rule.withAcceptedKeys(new AcceptedKeyClass.DeviceBound()).isHardwareRequirement());
    }

    @Test
    @DisplayName("disabled offers nothing")
    void disabled() {
      RoleSecurityKeyRule rule = RoleSecurityKeyRule.disabled(EDITOR);
      assertEquals(SecurityKeyRequirement.DISABLED, rule.requirement());
      assertEquals(0, rule.minimumKeys());
      assertFalse(rule.recoveryCodesAllowed());
      assertEquals(Set.of(), rule.acceptedSecondFactors());
      assertFalse(rule.withAcceptedKeys(new AcceptedKeyClass.DeviceBound()).isHardwareRequirement());
    }

    @Test
    @DisplayName("withers change one component only")
    void withers() {
      RoleSecurityKeyRule base = RoleSecurityKeyRule.optional(EDITOR);
      assertEquals(SecurityKeyMode.PASSWORDLESS,
          base.withMode(SecurityKeyMode.PASSWORDLESS).mode());
      assertEquals(new AcceptedKeyClass.DeviceBound(),
          base.withAcceptedKeys(new AcceptedKeyClass.DeviceBound()).acceptedKeys());
      assertEquals(4, base.withMinimumKeys(4).minimumKeys());
      assertTrue(base.withUserVerificationRequired(true).userVerificationRequired());
      assertFalse(base.withRecoveryCodesAllowed(false).recoveryCodesAllowed());
      assertEquals(Set.of(TOTP), base.withAcceptedSecondFactors(Set.of(TOTP))
          .acceptedSecondFactors());
      assertEquals(ADMIN, base.forRole(ADMIN).role());
      RoleSecurityKeyRule same = base.withMode(base.mode()).withMinimumKeys(base.minimumKeys())
          .withAcceptedKeys(base.acceptedKeys())
          .withUserVerificationRequired(base.userVerificationRequired())
          .withRecoveryCodesAllowed(base.recoveryCodesAllowed())
          .withAcceptedSecondFactors(base.acceptedSecondFactors()).forRole(base.role());
      assertEquals(base, same);
      assertNotSame(base, same);
    }

    @Test
    @DisplayName("the constructor checks the shape")
    void validation() {
      AcceptedKeyClass any = new AcceptedKeyClass.AnyAuthenticator();
      Set<SecondFactorKind> factors = EnumSet.of(SECURITY_KEY);
      assertThrows(NullPointerException.class, () -> new RoleSecurityKeyRule(null,
          SecurityKeyRequirement.OPTIONAL, SecurityKeyMode.EITHER, any, 1, false, true, factors));
      assertThrows(NullPointerException.class, () -> new RoleSecurityKeyRule(EDITOR, null,
          SecurityKeyMode.EITHER, any, 1, false, true, factors));
      assertThrows(NullPointerException.class, () -> new RoleSecurityKeyRule(EDITOR,
          SecurityKeyRequirement.OPTIONAL, null, any, 1, false, true, factors));
      assertThrows(NullPointerException.class, () -> new RoleSecurityKeyRule(EDITOR,
          SecurityKeyRequirement.OPTIONAL, SecurityKeyMode.EITHER, null, 1, false, true, factors));
      assertThrows(IllegalArgumentException.class, () -> new RoleSecurityKeyRule(EDITOR,
          SecurityKeyRequirement.OPTIONAL, SecurityKeyMode.EITHER, any, -1, false, true, factors));
      assertThrows(NullPointerException.class, () -> new RoleSecurityKeyRule(EDITOR,
          SecurityKeyRequirement.OPTIONAL, SecurityKeyMode.EITHER, any, 1, false, true, null));
      Set<SecondFactorKind> withNull = new HashSet<>();
      withNull.add(null);
      assertThrows(NullPointerException.class, () -> new RoleSecurityKeyRule(EDITOR,
          SecurityKeyRequirement.OPTIONAL, SecurityKeyMode.EITHER, any, 1, false, true,
          withNull));
      Set<SecondFactorKind> mutable = EnumSet.of(SECURITY_KEY);
      RoleSecurityKeyRule rule = new RoleSecurityKeyRule(EDITOR, SecurityKeyRequirement.OPTIONAL,
          SecurityKeyMode.EITHER, any, 0, false, true, mutable);
      mutable.add(TOTP);
      assertEquals(Set.of(SECURITY_KEY), rule.acceptedSecondFactors());
      assertThrows(UnsupportedOperationException.class,
          () -> rule.acceptedSecondFactors().add(TOTP));
    }
  }

  @Nested
  @DisplayName("SecurityKeyPolicy")
  class Policies {

    @Test
    @DisplayName("of(...) uses the defaults of open point 6 and WebAuthn-5")
    void defaults() {
      SecurityKeyPolicy policy = SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.optional(EDITOR)));
      assertEquals(Duration.ofDays(7), policy.enrolmentGracePeriod());
      assertEquals(Duration.ofMinutes(5), policy.stepUpMaxAge());
      assertEquals(10, policy.recoveryCodeCount());
      assertEquals(RoleSecurityKeyRule.optional(SecurityKeyPolicy.FALLBACK_ROLE), policy.fallback());
      assertEquals(Optional.of(RoleSecurityKeyRule.optional(EDITOR)), policy.ruleFor(EDITOR));
      assertEquals(Optional.empty(), policy.ruleFor(ADMIN));
      assertThrows(NullPointerException.class, () -> policy.ruleFor(null));
    }

    @Test
    @DisplayName("the constructor validates and copies")
    void validation() {
      RoleSecurityKeyRule fallback = RoleSecurityKeyRule.optional(SecurityKeyPolicy.FALLBACK_ROLE);
      Duration week = Duration.ofDays(7);
      Duration minutes = Duration.ofMinutes(5);
      assertThrows(NullPointerException.class,
          () -> new SecurityKeyPolicy(null, fallback, week, minutes, 10));
      assertThrows(NullPointerException.class,
          () -> new SecurityKeyPolicy(List.of(), null, week, minutes, 10));
      assertThrows(NullPointerException.class,
          () -> new SecurityKeyPolicy(List.of(), fallback, null, minutes, 10));
      assertThrows(IllegalArgumentException.class,
          () -> new SecurityKeyPolicy(List.of(), fallback, Duration.ofSeconds(-1), minutes, 10));
      assertEquals(Duration.ZERO,
          new SecurityKeyPolicy(List.of(), fallback, Duration.ZERO, minutes, 10)
              .enrolmentGracePeriod());
      assertThrows(NullPointerException.class,
          () -> new SecurityKeyPolicy(List.of(), fallback, week, null, 10));
      assertThrows(IllegalArgumentException.class,
          () -> new SecurityKeyPolicy(List.of(), fallback, week, Duration.ZERO, 10));
      assertThrows(IllegalArgumentException.class,
          () -> new SecurityKeyPolicy(List.of(), fallback, week, Duration.ofSeconds(-1), 10));
      assertThrows(IllegalArgumentException.class,
          () -> new SecurityKeyPolicy(List.of(), fallback, week, minutes, 0));
      assertThrows(IllegalArgumentException.class,
          () -> new SecurityKeyPolicy(List.of(), fallback, week, minutes, 101));
      assertEquals(1, new SecurityKeyPolicy(List.of(), fallback, week, minutes, 1)
          .recoveryCodeCount());
      assertEquals(100, new SecurityKeyPolicy(List.of(), fallback, week, minutes, 100)
          .recoveryCodeCount());
      IllegalArgumentException duplicate = assertThrows(IllegalArgumentException.class,
          () -> SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.optional(EDITOR),
              RoleSecurityKeyRule.disabled(EDITOR))));
      assertTrue(duplicate.getMessage().startsWith("webauthn/policy-duplicate-role"));
    }

    @Test
    @DisplayName("withFallback keeps the rest")
    void withFallback() {
      SecurityKeyPolicy policy = SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.optional(EDITOR)));
      RoleSecurityKeyRule strict = RoleSecurityKeyRule.requiredSecondFactor(new RoleName("*"));
      SecurityKeyPolicy changed = policy.withFallback(strict);
      assertEquals(strict, changed.fallback());
      assertEquals(policy.rules(), changed.rules());
      assertEquals(policy.enrolmentGracePeriod(), changed.enrolmentGracePeriod());
      assertEquals(policy.stepUpMaxAge(), changed.stepUpMaxAge());
      assertEquals(policy.recoveryCodeCount(), changed.recoveryCodeCount());
    }
  }

  @Nested
  @DisplayName("EffectiveSecurityKeyRule")
  class Effective {

    private EffectiveSecurityKeyRule rule(SecurityKeyRequirement requirement,
                                          SecurityKeyMode mode, AcceptedKeyClass keys,
                                          Set<SecondFactorKind> factors) {
      return new EffectiveSecurityKeyRule(Set.of(EDITOR), requirement, mode, keys, 1, false,
          true, factors, Set.of());
    }

    @Test
    @DisplayName("disabled offers nothing")
    void disabled() {
      EffectiveSecurityKeyRule rule = EffectiveSecurityKeyRule.disabled(Set.of(EDITOR));
      assertEquals(Set.of(EDITOR), rule.roles());
      assertFalse(rule.isRequired());
      assertFalse(rule.offersSecurityKeys());
      assertFalse(rule.allowsPasswordless());
      assertFalse(rule.acceptsSecondFactor(SECURITY_KEY));
      assertFalse(rule.isHardwareRequirement());
      EffectiveSecurityKeyRule disabledEither = rule(SecurityKeyRequirement.DISABLED,
          SecurityKeyMode.EITHER, new AcceptedKeyClass.AnyAuthenticator(),
          EnumSet.allOf(SecondFactorKind.class));
      assertFalse(disabledEither.allowsPasswordless());
      assertFalse(disabledEither.acceptsSecondFactor(TOTP));
      assertFalse(disabledEither.offersSecurityKeys());
    }

    @Test
    @DisplayName("helpers follow mode and factors")
    void helpers() {
      AcceptedKeyClass any = new AcceptedKeyClass.AnyAuthenticator();
      EffectiveSecurityKeyRule totpOnly = rule(SecurityKeyRequirement.OPTIONAL,
          SecurityKeyMode.SECOND_FACTOR, any, EnumSet.of(TOTP));
      assertFalse(totpOnly.offersSecurityKeys());
      assertTrue(totpOnly.acceptsSecondFactor(TOTP));
      assertFalse(totpOnly.acceptsSecondFactor(SECURITY_KEY));
      EffectiveSecurityKeyRule passwordless = rule(SecurityKeyRequirement.OPTIONAL,
          SecurityKeyMode.PASSWORDLESS, any, EnumSet.of(TOTP));
      assertTrue(passwordless.offersSecurityKeys());
      assertTrue(passwordless.allowsPasswordless());
      assertFalse(passwordless.acceptsSecondFactor(TOTP), "no second factor without that mode");
      EffectiveSecurityKeyRule keys = rule(SecurityKeyRequirement.REQUIRED,
          SecurityKeyMode.SECOND_FACTOR, new AcceptedKeyClass.DeviceBound(),
          EnumSet.of(SECURITY_KEY));
      assertTrue(keys.offersSecurityKeys());
      assertTrue(keys.isRequired());
      assertTrue(keys.isHardwareRequirement());
      assertFalse(rule(SecurityKeyRequirement.OPTIONAL, SecurityKeyMode.SECOND_FACTOR,
          new AcceptedKeyClass.DeviceBound(), EnumSet.of(SECURITY_KEY)).isHardwareRequirement());
      assertFalse(rule(SecurityKeyRequirement.REQUIRED, SecurityKeyMode.SECOND_FACTOR, any,
          EnumSet.of(SECURITY_KEY)).isHardwareRequirement());
      assertTrue(keys.userVerificationRequiredFor(true));
      assertFalse(keys.userVerificationRequiredFor(false));
      assertThrows(NullPointerException.class, () -> keys.acceptsSecondFactor(null));
    }

    @Test
    @DisplayName("the constructor validates and copies")
    void validation() {
      AcceptedKeyClass any = new AcceptedKeyClass.AnyAuthenticator();
      Set<SecondFactorKind> f = EnumSet.of(SECURITY_KEY);
      SecurityKeyRequirement opt = SecurityKeyRequirement.OPTIONAL;
      SecurityKeyMode mode = SecurityKeyMode.EITHER;
      assertThrows(NullPointerException.class, () -> new EffectiveSecurityKeyRule(null, opt, mode,
          any, 1, false, true, f, Set.of()));
      assertThrows(NullPointerException.class, () -> new EffectiveSecurityKeyRule(Set.of(), null,
          mode, any, 1, false, true, f, Set.of()));
      assertThrows(NullPointerException.class, () -> new EffectiveSecurityKeyRule(Set.of(), opt,
          null, any, 1, false, true, f, Set.of()));
      assertThrows(NullPointerException.class, () -> new EffectiveSecurityKeyRule(Set.of(), opt,
          mode, null, 1, false, true, f, Set.of()));
      assertThrows(IllegalArgumentException.class, () -> new EffectiveSecurityKeyRule(Set.of(),
          opt, mode, any, -1, false, true, f, Set.of()));
      assertThrows(NullPointerException.class, () -> new EffectiveSecurityKeyRule(Set.of(), opt,
          mode, any, 1, false, true, null, Set.of()));
      assertThrows(NullPointerException.class, () -> new EffectiveSecurityKeyRule(Set.of(), opt,
          mode, any, 1, false, true, f, null));
      assertEquals(0, new EffectiveSecurityKeyRule(Set.of(), opt, mode, any, 0, false, true, f,
          Set.of()).minimumKeys());
    }
  }

  @Nested
  @DisplayName("PolicyConflict")
  class Conflicts {

    @Test
    @DisplayName("codes per reason")
    void codes() {
      for (PolicyConflict.Reason reason : PolicyConflict.Reason.values()) {
        String expected = reason == PolicyConflict.Reason.TOTP_WITH_HARDWARE_REQUIREMENT
            ? "totp/policy-conflict"
            : "webauthn/policy-conflict";
        assertEquals(expected, new PolicyConflict(reason, Set.of(EDITOR), "x").code());
      }
    }

    @Test
    @DisplayName("the constructor validates and copies")
    void validation() {
      assertThrows(NullPointerException.class, () -> new PolicyConflict(null, Set.of(), "x"));
      assertThrows(NullPointerException.class,
          () -> new PolicyConflict(PolicyConflict.Reason.MODES_DISJOINT, null, "x"));
      assertThrows(NullPointerException.class,
          () -> new PolicyConflict(PolicyConflict.Reason.MODES_DISJOINT, Set.of(), null));
      Set<RoleName> roles = new HashSet<>(Set.of(EDITOR));
      PolicyConflict conflict = new PolicyConflict(PolicyConflict.Reason.MODES_DISJOINT, roles, "x");
      roles.add(ADMIN);
      assertEquals(Set.of(EDITOR), conflict.roles());
    }
  }
}
