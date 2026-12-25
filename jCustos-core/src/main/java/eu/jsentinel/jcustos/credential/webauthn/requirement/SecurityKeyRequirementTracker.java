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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.SecurityKeyRequirementAdded;
import eu.jsentinel.jcustos.audit.SecurityKeyRequirementUnmet;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentChange;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentChangeListener;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.PolicyConflict;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorInventory;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyStoreRefusal;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Records the security-key requirement that a newly assigned role brings with it
 * (Architecture-WebAuthn 3.3, 5.1, 5.5 of 00.86.00, work package S5c). Registered as a
 * {@link RoleAssignmentChangeListener} on a
 * {@link eu.jsentinel.jcustos.authorization.api.roles.VersionBumpingRoleAssignmentStore}, one
 * tracker per RP ID.
 *
 * <p>The roles before and after the change are expanded through the {@link RoleHierarchy} - the
 * expansion the admission checks apply - so a role that reaches a requiring role only through
 * the hierarchy (a requirement on {@code finance}, assigned {@code admin} implying it) starts the
 * period as well. When a change makes the account reach a role that is among the
 * {@linkplain EffectiveSecurityKeyRule#requiringRoles() requiring roles} of its effective rule
 * and that it did not reach before:</p>
 * <ul>
 *   <li>If the account already meets the rule, its {@link SecurityKeyAccountState} receives
 *       {@code requirementSince} without a deadline (kept when already recorded), and
 *       {@code SecurityKeyRequirementAdded} is audited without a deadline.</li>
 *   <li>Otherwise the account state receives {@code requirementSince} (kept when already
 *       recorded) and {@code enrolmentDeadline = now + enrolmentGracePeriod}, and
 *       {@code SecurityKeyRequirementAdded} is audited with the deadline. A deadline already
 *       recorded is kept, never extended: a second role with a requirement does not prolong a
 *       running period.</li>
 * </ul>
 * <p>The account state is created with a random user handle when the account has none yet. The
 * replacement period after a lost key (Architecture 5.6) is not started here but by the
 * key-removal path ({@code DefaultSecurityKeyAccountService#remove}, S4c), which records
 * {@code now + enrolmentGracePeriod} when a removal leaves an account that met the rule short of
 * it; until a deadline is recorded, such an account reads as overdue.</p>
 * <p>When a change leaves the account without any requiring role, a recorded requirement is
 * removed ({@link SecurityKeyAccountState#withoutRequirement()}); a later assignment starts a new
 * period, audited again.</p>
 *
 * <p>Fail closed: when the role hierarchy cannot be read, the tracker falls back to the assigned
 * roles alone (the withholding withholds every role then). When the rules of the account's
 * roles cannot be merged, the tracker records
 * nothing and audits {@code SecurityKeyRequirementUnmet} with {@code POLICY_CONFLICT} (the
 * sign-in fails closed anyway). When the deadline cannot be stored - the store refuses or fails
 * - the account has no deadline, which
 * {@link SecurityKeyPolicyEvaluator#statusOf} reads as overdue; the tracker then audits
 * {@code SecurityKeyRequirementAdded} without a deadline and {@code SecurityKeyRequirementUnmet}
 * with {@code ENROLMENT_OVERDUE}. A failing inventory reads as an account that holds nothing.
 * The tracker never throws into the role change: it runs after the change was stored.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class SecurityKeyRequirementTracker implements RoleAssignmentChangeListener, HasLogger {

  /** How often a compare-and-set of the account state is tried before the tracker gives up. */
  static final int MAX_ATTEMPTS = 8;

  private final SecurityKeyPolicyEvaluator evaluator;
  private final SecurityKeyAccountStateStore accountStates;
  private final SecondFactorInventorySource inventory;
  private final String rpId;
  private final Supplier<JCustosAuditService> audit;
  private final Clock clock;
  private final SecureRandom random;
  private final Supplier<RoleHierarchy> hierarchy;

  /**
   * A tracker with the registered audit service
   * ({@link JCustosServiceResolver#securityAuditService()}), the registered role hierarchy
   * ({@link JCustosServiceResolver#roleHierarchy()}), the UTC system clock and a new
   * {@link SecureRandom} for user handles.
   *
   * @param evaluator     evaluates the security-key policy; non-null
   * @param accountStates the account states of the RP ID; non-null
   * @param inventory     counts what an account holds; non-null
   * @param rpId          the RP ID; non-null
   */
  public SecurityKeyRequirementTracker(SecurityKeyPolicyEvaluator evaluator,
                                       SecurityKeyAccountStateStore accountStates,
                                       SecondFactorInventorySource inventory,
                                       String rpId) {
    this(evaluator, accountStates, inventory, rpId, JCustosServiceResolver::securityAuditService,
        Clock.systemUTC(), new SecureRandom(), JCustosServiceResolver::roleHierarchy);
  }

  /**
   * A tracker with the registered role hierarchy ({@link JCustosServiceResolver#roleHierarchy()}).
   *
   * @param evaluator     evaluates the security-key policy; non-null
   * @param accountStates the account states of the RP ID; non-null
   * @param inventory     counts what an account holds; non-null
   * @param rpId          the RP ID; non-null
   * @param audit         receives the audit records; non-null
   * @param clock         the time of the records and the start of the period; non-null
   * @param random        the source of new user handles; non-null
   */
  public SecurityKeyRequirementTracker(SecurityKeyPolicyEvaluator evaluator,
                                       SecurityKeyAccountStateStore accountStates,
                                       SecondFactorInventorySource inventory,
                                       String rpId,
                                       JCustosAuditService audit,
                                       Clock clock,
                                       SecureRandom random) {
    this(evaluator, accountStates, inventory, rpId, fixed(audit), clock, random,
        JCustosServiceResolver::roleHierarchy);
  }

  /**
   * @param evaluator     evaluates the security-key policy; non-null
   * @param accountStates the account states of the RP ID; non-null
   * @param inventory     counts what an account holds; non-null
   * @param rpId          the RP ID; non-null
   * @param audit         receives the audit records; non-null
   * @param clock         the time of the records and the start of the period; non-null
   * @param random        the source of new user handles; non-null
   * @param hierarchy     the role hierarchy the admission checks use; non-null
   */
  public SecurityKeyRequirementTracker(SecurityKeyPolicyEvaluator evaluator,
                                       SecurityKeyAccountStateStore accountStates,
                                       SecondFactorInventorySource inventory,
                                       String rpId,
                                       JCustosAuditService audit,
                                       Clock clock,
                                       SecureRandom random,
                                       RoleHierarchy hierarchy) {
    this(evaluator, accountStates, inventory, rpId, fixed(audit), clock, random,
        fixedHierarchy(hierarchy));
  }

  private SecurityKeyRequirementTracker(SecurityKeyPolicyEvaluator evaluator,
                                        SecurityKeyAccountStateStore accountStates,
                                        SecondFactorInventorySource inventory,
                                        String rpId,
                                        Supplier<JCustosAuditService> audit,
                                        Clock clock,
                                        SecureRandom random,
                                        Supplier<RoleHierarchy> hierarchy) {
    this.evaluator = Objects.requireNonNull(evaluator, "evaluator must not be null");
    this.accountStates = Objects.requireNonNull(accountStates, "accountStates must not be null");
    this.inventory = Objects.requireNonNull(inventory, "inventory must not be null");
    this.rpId = Objects.requireNonNull(rpId, "rpId must not be null");
    this.audit = Objects.requireNonNull(audit, "audit must not be null");
    this.clock = Objects.requireNonNull(clock, "clock must not be null");
    this.random = Objects.requireNonNull(random, "random must not be null");
    this.hierarchy = Objects.requireNonNull(hierarchy, "hierarchy must not be null");
  }

  @Override
  public void onRoleAssignmentChanged(RoleAssignmentChange change) {
    Objects.requireNonNull(change, "change must not be null");
    if (change.added().isEmpty() && change.removed().isEmpty()) {
      return;
    }
    TenantId tenant = change.key().tenant();
    SubjectId subject = change.key().subjectId();
    Set<RoleName> before = new HashSet<>(change.rolesAfter());
    before.removeAll(change.added());
    before.addAll(change.removed());
    Set<RoleName> reachedAfter = closureOf(change.rolesAfter()).all();
    Set<RoleName> reachedBefore = closureOf(before).all();
    Result<EffectiveSecurityKeyRule, PolicyConflict> merged =
        evaluator.effectiveRule(reachedAfter);
    if (merged.isFailure()) {
      PolicyConflict conflict = merged.fold(ignored -> null, failure -> failure);
      logger().warn("{}: the rules of the account's roles cannot be merged ({}); no requirement "
          + "is recorded and the sign-in fails closed", conflict.code(), conflict.reason());
      if (!change.added().isEmpty()) {
        publish(tenant, new SecurityKeyRequirementUnmet(clock.instant(), subject.value(), null,
            SecurityKeyRequirementUnmet.Reason.POLICY_CONFLICT, null));
      }
      return;
    }
    EffectiveSecurityKeyRule rule = merged.getOrThrow();
    Set<RoleName> newlyRequiring = new HashSet<>(rule.requiringRoles());
    newlyRequiring.removeAll(reachedBefore);
    if (!newlyRequiring.isEmpty()) {
      recordRequirement(tenant, subject, rule, newlyRequiring);
    } else if (rule.requiringRoles().isEmpty() && !change.removed().isEmpty()) {
      removeRequirement(tenant, subject);
    }
  }

  private void recordRequirement(TenantId tenant, SubjectId subject,
                                 EffectiveSecurityKeyRule rule, Set<RoleName> newlyRequiring) {
    Instant now = clock.instant();
    Instant candidate = now.plus(evaluator.policy().enrolmentGracePeriod());
    boolean meets = evaluator.statusOf(rule, inventoryOf(tenant, subject, rule),
        Optional.of(candidate), now).meetsRule();
    Optional<Instant> deadline = meets
        ? recordSince(tenant, subject, now)
        : ensureDeadline(tenant, subject, now, candidate);
    List<RoleName> roles = newlyRequiring.stream()
        .sorted(Comparator.comparing(RoleName::value)).toList();
    for (RoleName role : roles) {
      publish(tenant, new SecurityKeyRequirementAdded(now, subject.value(), role.value(),
          deadline.orElse(null), null, null));
    }
    if (!meets && deadline.isEmpty()) {
      for (RoleName role : roles) {
        publish(tenant, new SecurityKeyRequirementUnmet(now, subject.value(), role.value(),
            SecurityKeyRequirementUnmet.Reason.ENROLMENT_OVERDUE, null));
      }
    }
  }

  /**
   * The deadline of the account: the one recorded, or {@code candidate} once stored. Empty when
   * it cannot be stored (the account then reads as overdue).
   */
  private Optional<Instant> ensureDeadline(TenantId tenant, SubjectId subject, Instant now,
                                           Instant candidate) {
    try {
      for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
        Optional<SecurityKeyAccountState> current = currentState(tenant, subject);
        if (current.isEmpty()) {
          continue;
        }
        SecurityKeyAccountState state = current.get();
        if (state.requirementSince().isPresent() && state.enrolmentDeadline().isPresent()) {
          return state.enrolmentDeadline();
        }
        Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> stored = accountStates.update(
            state, state.withRequirement(state.requirementSince().orElse(now), candidate));
        if (stored.isSuccess()) {
          return Optional.of(candidate);
        }
      }
      logger().warn("webauthn/enrolment-deadline-not-recorded: the account state did not settle "
          + "after {} attempts; the account reads as overdue", MAX_ATTEMPTS);
    } catch (RuntimeException storeFailure) {
      logger().warn("webauthn/enrolment-deadline-not-recorded: the account state store failed "
          + "({}); the account reads as overdue", storeFailure.getClass().getName());
    }
    return Optional.empty();
  }

  /** The account's state, created when it has none; empty when the creation was refused. */
  private Optional<SecurityKeyAccountState> currentState(TenantId tenant, SubjectId subject) {
    Optional<SecurityKeyAccountState> found = accountStates.find(tenant, subject, rpId);
    if (found.isPresent()) {
      return found;
    }
    Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> created = accountStates.createIfAbsent(
        SecurityKeyAccountState.initial(tenant, subject, rpId, UserHandle.random(random)));
    if (created.isFailure()) {
      SecurityKeyStoreRefusal refusal = created.fold(ignored -> null, failure -> failure);
      if (refusal instanceof SecurityKeyStoreRefusal.CapacityExceeded) {
        throw new IllegalStateException("webauthn/account-state-capacity: no account state "
            + "can be created");
      }
      return Optional.empty();
    }
    return Optional.of(created.getOrThrow());
  }

  /**
   * Records {@code requirementSince} without a deadline for an account that meets the rule at
   * the grant; a recorded requirement is kept as it is. Always empty: such an account has no
   * deadline. A failure only loses the record - the account reads as overdue when it later
   * falls short, which never widens access.
   */
  private Optional<Instant> recordSince(TenantId tenant, SubjectId subject, Instant now) {
    try {
      for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
        Optional<SecurityKeyAccountState> current = currentState(tenant, subject);
        if (current.isEmpty()) {
          continue;
        }
        SecurityKeyAccountState state = current.get();
        if (state.requirementSince().isPresent()) {
          return Optional.empty();
        }
        SecurityKeyAccountState since = new SecurityKeyAccountState(state.tenant(),
            state.subject(), state.rpId(), state.userHandle(), state.preferredMode(),
            state.passwordSignInDisabled(), Optional.of(now), Optional.empty(),
            state.recoveryGeneration(), state.version() + 1);
        if (accountStates.update(state, since).isSuccess()) {
          return Optional.empty();
        }
      }
      logger().warn("webauthn/requirement-since-not-recorded: the account state did not settle "
          + "after {} attempts", MAX_ATTEMPTS);
    } catch (RuntimeException storeFailure) {
      logger().warn("webauthn/requirement-since-not-recorded: the account state store failed "
          + "({})", storeFailure.getClass().getName());
    }
    return Optional.empty();
  }

  private RoleClosure closureOf(Set<RoleName> roles) {
    Result<RoleClosure, String> closure = RoleClosure.of(roles, hierarchy);
    if (closure.isFailure()) {
      logger().warn("webauthn/role-hierarchy-unreadable: {}; the requirement follows the "
          + "assigned roles alone", closure.fold(ignored -> "", reason -> reason).toString());
      return RoleClosure.direct(roles);
    }
    return closure.getOrThrow();
  }

  private void removeRequirement(TenantId tenant, SubjectId subject) {
    try {
      for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
        Optional<SecurityKeyAccountState> found = accountStates.find(tenant, subject, rpId);
        if (found.isEmpty() || found.get().requirementSince().isEmpty()) {
          return;
        }
        SecurityKeyAccountState state = found.get();
        if (accountStates.update(state, state.withoutRequirement()).isSuccess()) {
          return;
        }
      }
      logger().warn("webauthn/requirement-not-removed: the account state did not settle after "
          + "{} attempts", MAX_ATTEMPTS);
    } catch (RuntimeException storeFailure) {
      // keeping a recorded requirement never widens access
      logger().warn("webauthn/requirement-not-removed: the account state store failed ({})",
          storeFailure.getClass().getName());
    }
  }

  private SecondFactorInventory inventoryOf(TenantId tenant, SubjectId subject,
                                            EffectiveSecurityKeyRule rule) {
    try {
      SecondFactorInventory counted = inventory.inventoryOf(tenant, subject, rule);
      return counted == null ? new SecondFactorInventory(0, false) : counted;
    } catch (RuntimeException inventoryFailure) {
      logger().warn("The second-factor inventory failed ({}); the account reads as holding "
          + "nothing", inventoryFailure.getClass().getName());
      return new SecondFactorInventory(0, false);
    }
  }

  private void publish(TenantId tenant, AuditEvent event) {
    try {
      // SC022: the record carries the tenant of the account to consumers such as the bus bridge
      AuditTenant.run(tenant, () -> audit.get().publish(event));
    } catch (RuntimeException sinkFailure) {
      logger().warn("{} could not be audited: {}", event.getClass().getSimpleName(),
          sinkFailure.getClass().getName());
    }
  }

  private static Supplier<JCustosAuditService> fixed(JCustosAuditService audit) {
    Objects.requireNonNull(audit, "audit must not be null");
    return () -> audit;
  }

  private static Supplier<RoleHierarchy> fixedHierarchy(RoleHierarchy hierarchy) {
    Objects.requireNonNull(hierarchy, "hierarchy must not be null");
    return () -> hierarchy;
  }
}
