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

import java.time.Instant;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;

/**
 * The {@link SecurityKeyPolicyEvaluator} shipped with jCustos; see there for the rules.
 * Immutable and thread-safe.
 *
 * @since 00.86.00
 */
final class DefaultSecurityKeyPolicyEvaluator implements SecurityKeyPolicyEvaluator {

  /** Largest number of rules (fallback included) that {@link #conflicts()} checks exhaustively. */
  static final int MAX_EXHAUSTIVE_UNITS = 16;

  /** Largest combination {@link #conflicts()} checks for a larger policy. */
  static final int BOUNDED_COMBINATION_SIZE = 3;

  private final SecurityKeyPolicy policy;
  private final Map<RoleName, RoleSecurityKeyRule> byRole;

  DefaultSecurityKeyPolicyEvaluator(SecurityKeyPolicy policy) {
    this.policy = Objects.requireNonNull(policy, "policy must not be null");
    Map<RoleName, RoleSecurityKeyRule> rules = new HashMap<>();
    policy.rules().forEach(rule -> rules.put(rule.role(), rule));
    this.byRole = Map.copyOf(rules);
  }

  @Override
  public SecurityKeyPolicy policy() {
    return policy;
  }

  @Override
  public Result<EffectiveSecurityKeyRule, PolicyConflict> effectiveRule(Set<RoleName> roles) {
    Set<RoleName> accountRoles =
        Set.copyOf(Objects.requireNonNull(roles, "roles must not be null"));
    List<Contribution> contributions = new ArrayList<>();
    Set<RoleName> unlisted = new HashSet<>();
    for (RoleName role : accountRoles) {
      RoleSecurityKeyRule rule = byRole.get(role);
      if (rule == null) {
        unlisted.add(role);
      } else {
        contributions.add(new Contribution(rule, Set.of(role)));
      }
    }
    if (accountRoles.isEmpty() || !unlisted.isEmpty()) {
      contributions.add(new Contribution(policy.fallback(), unlisted));
    }
    return merge(accountRoles, contributions);
  }

  @Override
  public List<PolicyConflict> conflicts() {
    List<Contribution> units = new ArrayList<>();
    policy.rules().forEach(rule -> units.add(new Contribution(rule, Set.of(rule.role()))));
    units.add(new Contribution(policy.fallback(), Set.of(policy.fallback().role())));
    int largest = units.size() <= MAX_EXHAUSTIVE_UNITS
        ? units.size()
        : BOUNDED_COMBINATION_SIZE;
    List<BitSet> reported = new ArrayList<>();
    List<PolicyConflict> conflicts = new ArrayList<>();
    for (int size = 1; size <= largest; size++) {
      combinations(units.size(), size, new int[size], 0, 0, indices -> {
        BitSet combination = new BitSet(units.size());
        List<Contribution> chosen = new ArrayList<>(indices.length);
        Set<RoleName> roles = new LinkedHashSet<>();
        for (int index : indices) {
          combination.set(index);
          chosen.add(units.get(index));
          roles.addAll(units.get(index).roles());
        }
        if (containsReported(reported, combination)) {
          return;
        }
        Result<EffectiveSecurityKeyRule, PolicyConflict> merged = merge(roles, chosen);
        if (merged instanceof Result.Failure<EffectiveSecurityKeyRule, PolicyConflict> failure) {
          reported.add(combination);
          conflicts.add(failure.error());
        }
      });
    }
    return List.copyOf(conflicts);
  }

  @Override
  public AccountKeyStatus statusOf(EffectiveSecurityKeyRule rule, SecondFactorInventory inventory,
                                   Optional<Instant> enrolmentDeadline, Instant now) {
    Objects.requireNonNull(rule, "rule must not be null");
    Objects.requireNonNull(inventory, "inventory must not be null");
    Objects.requireNonNull(enrolmentDeadline, "enrolmentDeadline must not be null");
    Objects.requireNonNull(now, "now must not be null");
    if (!rule.isRequired()) {
      return new AccountKeyStatus.NotRequired();
    }
    boolean keysCount = rule.offersSecurityKeys();
    int minimum = Math.max(1, rule.minimumKeys());
    int keys = inventory.compliantActiveKeys();
    boolean keysMeetRule = keysCount && keys >= minimum;
    boolean totpMeetsRule = inventory.totpActive()
        && rule.acceptsSecondFactor(SecondFactorKind.TOTP);
    if (keysMeetRule || totpMeetsRule) {
      return new AccountKeyStatus.Satisfied();
    }
    if (enrolmentDeadline.isEmpty() || !now.isBefore(enrolmentDeadline.get())) {
      return new AccountKeyStatus.EnrolmentOverdue(keysCount ? keys : 0, minimum);
    }
    if (keysCount && keys > 0) {
      return new AccountKeyStatus.UnderProvisioned(keys, minimum, enrolmentDeadline.get());
    }
    return new AccountKeyStatus.EnrolmentPending(enrolmentDeadline.get());
  }

  /** Merges the contributions; the rule of the attribute table in the interface. */
  private static Result<EffectiveSecurityKeyRule, PolicyConflict> merge(
      Set<RoleName> roles, List<Contribution> contributions) {
    for (Contribution contribution : contributions) {
      PolicyConflict single = checkRule(contribution.rule(), roles);
      if (single != null) {
        return Result.failure(single);
      }
    }
    SecurityKeyRequirement requirement = SecurityKeyRequirement.DISABLED;
    boolean secondFactor = true;
    boolean passwordless = true;
    AcceptedKeyClass keys = new AcceptedKeyClass.AnyAuthenticator();
    int minimumKeys = 0;
    boolean userVerification = false;
    boolean recoveryCodes = true;
    Set<SecondFactorKind> factors = EnumSet.allOf(SecondFactorKind.class);
    Set<RoleName> requiring = new HashSet<>();
    boolean contributed = false;
    for (Contribution contribution : contributions) {
      RoleSecurityKeyRule rule = contribution.rule();
      if (rule.requirement() == SecurityKeyRequirement.DISABLED) {
        continue;
      }
      contributed = true;
      requirement = requirement.stricterOf(rule.requirement());
      secondFactor &= rule.mode().allowsSecondFactor();
      passwordless &= rule.mode().allowsPasswordless();
      keys = stricter(keys, rule.acceptedKeys());
      if (keys == null) {
        return Result.failure(new PolicyConflict(PolicyConflict.Reason.AAGUID_ALLOW_LISTS_DISJOINT,
            roles, "the roles' attested-hardware allow lists share no AAGUID"));
      }
      minimumKeys = Math.max(minimumKeys, rule.minimumKeys());
      userVerification |= rule.userVerificationRequired();
      recoveryCodes &= rule.recoveryCodesAllowed();
      factors.retainAll(rule.acceptedSecondFactors());
      if (rule.requirement() == SecurityKeyRequirement.REQUIRED) {
        requiring.addAll(contribution.roles());
      }
    }
    if (!contributed) {
      return Result.success(EffectiveSecurityKeyRule.disabled(roles));
    }
    if (!secondFactor && !passwordless) {
      return Result.failure(new PolicyConflict(PolicyConflict.Reason.MODES_DISJOINT, roles,
          "one role allows only the second-factor mode, another only the passwordless mode"));
    }
    SecurityKeyMode mode = secondFactor
        ? (passwordless ? SecurityKeyMode.EITHER : SecurityKeyMode.SECOND_FACTOR)
        : SecurityKeyMode.PASSWORDLESS;
    if (requirement == SecurityKeyRequirement.REQUIRED && keys.requiresDeviceBound()) {
      // a hardware requirement from the combination: the strictest reading wins
      factors.remove(SecondFactorKind.TOTP);
      recoveryCodes = false;
      minimumKeys = Math.max(minimumKeys, RoleSecurityKeyRule.HARDWARE_MINIMUM_KEYS);
    }
    userVerification |= mode == SecurityKeyMode.PASSWORDLESS;
    if (requirement == SecurityKeyRequirement.REQUIRED && mode.allowsSecondFactor()
        && factors.isEmpty()) {
      return Result.failure(new PolicyConflict(PolicyConflict.Reason.NO_COMMON_SECOND_FACTOR,
          roles, "a second factor is demanded after the password, but the roles share none"));
    }
    return Result.success(new EffectiveSecurityKeyRule(roles, requirement, mode, keys,
        minimumKeys, userVerification, recoveryCodes, factors, requiring));
  }

  /** The conflict a single rule carries by itself, or {@code null}. */
  private static PolicyConflict checkRule(RoleSecurityKeyRule rule, Set<RoleName> roles) {
    if (rule.requirement() != SecurityKeyRequirement.REQUIRED) {
      return null;
    }
    String role = "role '" + rule.role().value() + "' ";
    if (rule.isHardwareRequirement()) {
      if (rule.acceptedSecondFactors().contains(SecondFactorKind.TOTP)) {
        return new PolicyConflict(PolicyConflict.Reason.TOTP_WITH_HARDWARE_REQUIREMENT, roles,
            role + "has a hardware requirement and must not accept TOTP");
      }
      if (rule.recoveryCodesAllowed()) {
        return new PolicyConflict(PolicyConflict.Reason.RECOVERY_CODES_WITH_HARDWARE_REQUIREMENT,
            roles, role + "has a hardware requirement and must not allow recovery codes");
      }
      if (rule.minimumKeys() < RoleSecurityKeyRule.HARDWARE_MINIMUM_KEYS) {
        return new PolicyConflict(PolicyConflict.Reason.HARDWARE_REQUIREMENT_BELOW_TWO_KEYS,
            roles, role + "has a hardware requirement and must demand at least "
            + RoleSecurityKeyRule.HARDWARE_MINIMUM_KEYS + " keys");
      }
    }
    if (rule.mode().allowsSecondFactor() && rule.acceptedSecondFactors().isEmpty()) {
      return new PolicyConflict(PolicyConflict.Reason.NO_COMMON_SECOND_FACTOR, roles,
          role + "demands a second factor after the password but accepts none");
    }
    boolean usesKeys = rule.mode().allowsPasswordless()
        || rule.acceptedSecondFactors().contains(SecondFactorKind.SECURITY_KEY);
    if (usesKeys && rule.minimumKeys() < 1) {
      return new PolicyConflict(PolicyConflict.Reason.REQUIRED_WITHOUT_KEYS, roles,
          role + "demands security keys but a minimum of no key");
    }
    return null;
  }

  /** The stricter key class, or {@code null} when two allow lists share no model. */
  private static AcceptedKeyClass stricter(AcceptedKeyClass current, AcceptedKeyClass next) {
    if (current instanceof AcceptedKeyClass.AttestedHardware a
        && next instanceof AcceptedKeyClass.AttestedHardware b) {
      Set<UUID> common = new HashSet<>(a.aaguidAllowList());
      common.retainAll(b.aaguidAllowList());
      return common.isEmpty()
          ? null
          : new AcceptedKeyClass.AttestedHardware(common,
              a.consultMetadataService() || b.consultMetadataService());
    }
    return next.strictness() > current.strictness() ? next : current;
  }

  private static boolean containsReported(List<BitSet> reported, BitSet combination) {
    for (BitSet conflict : reported) {
      BitSet outside = (BitSet) conflict.clone();
      outside.andNot(combination);
      if (outside.isEmpty()) {
        return true;
      }
    }
    return false;
  }

  /** Calls {@code action} for every combination of {@code size} indices below {@code n}. */
  private static void combinations(int n, int size, int[] chosen, int depth, int start,
                                   Consumer<int[]> action) {
    if (depth == size) {
      action.accept(chosen.clone());
      return;
    }
    for (int index = start; index <= n - (size - depth); index++) {
      chosen[depth] = index;
      combinations(n, size, chosen, depth + 1, index + 1, action);
    }
  }

  /** A rule and the roles of the account it stands for. */
  private record Contribution(RoleSecurityKeyRule rule, Set<RoleName> roles) {
    private Contribution {
      roles = Collections.unmodifiableSet(new LinkedHashSet<>(roles));
    }
  }
}
