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
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.SecurityKeyRequirementUnmet;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.policy.AccountKeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.PolicyConflict;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorInventory;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorKind;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

import java.time.Clock;
import java.time.Instant;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Decides which roles a session does not get because their security-key requirement is not met,
 * and stores them as the session's {@code withheldRoles} (Architecture-WebAuthn 3.5, 5.1, 5.5,
 * 5.6 of 00.86.00, open point 5, work package S5c).
 *
 * <p>The account's roles are first expanded through the {@link RoleHierarchy} - the expansion
 * the admission checks apply - so a rule on a role that the account reaches only through
 * another role counts as well. The {@linkplain EffectiveSecurityKeyRule#requiringRoles()
 * requiring roles} of the effective rule are withheld unless both hold:</p>
 * <ol>
 *   <li>the account meets the rule ({@link SecurityKeyPolicyEvaluator#statusOf} answers
 *       {@code Satisfied}); otherwise the reason is {@code ENROLMENT_PENDING},
 *       {@code UNDER_PROVISIONED} or {@code ENROLMENT_OVERDUE} - the rights of a role with a
 *       requirement stay withheld during the enrolment period, too (open point 5);</li>
 *   <li>the session has proved an accepted factor ({@link #provesRule}); otherwise the reason is
 *       {@code PROOF_MISSING} - a session that signed in with the password before the keys were
 *       registered gets the role only after a step-up or a new sign-in.</li>
 * </ol>
 * <p>Together with a withheld requiring role, every assigned role that implies it under the
 * hierarchy is withheld: otherwise the implying role would still pass {@code @RequiresRole} for
 * the requiring one. When the rules of the account's roles cannot be merged, or the hierarchy
 * cannot be read, <em>every</em> role of the account is withheld ({@code POLICY_CONFLICT}); the
 * sign-in fails closed anyway. A failing inventory or account-state store reads as an account
 * without factors and without a deadline - overdue.</p>
 *
 * <p>The adapters call {@link #apply} after a sign-in recorded its proof, and again after a
 * step-up or an enrolment recorded a new one. {@link WithholdingAuthorizationService} takes the
 * withheld roles out of the roles an {@code AuthorizationService} answers; it evaluates the
 * account again at every lookup and treats the stored {@code withheldRoles} only as an
 * additional restriction, so a stored set that is missing, stale or not yet written never
 * grants a role.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class RoleWithholdingService implements HasLogger {

  /**
   * How often {@link #apply} writes the decision and checks it again before it settles on the
   * union of every decision it saw - the most restrictive one.
   */
  static final int MAX_APPLY_ROUNDS = 3;

  private final SecurityKeyPolicyEvaluator evaluator;
  private final SecurityKeyAccountStateStore accountStates;
  private final SecondFactorInventorySource inventory;
  private final AuthenticationAssuranceStore assurances;
  private final String rpId;
  private final Supplier<JCustosAuditService> audit;
  private final Clock clock;
  private final Supplier<RoleHierarchy> hierarchy;

  /**
   * A service with the registered audit service
   * ({@link JCustosServiceResolver#securityAuditService()}), the registered role hierarchy
   * ({@link JCustosServiceResolver#roleHierarchy()}) and the UTC system clock.
   *
   * @param evaluator     evaluates the security-key policy; non-null
   * @param accountStates the account states of the RP ID; non-null
   * @param inventory     counts what an account holds; non-null
   * @param assurances    the session assurances; non-null
   * @param rpId          the RP ID; non-null
   */
  public RoleWithholdingService(SecurityKeyPolicyEvaluator evaluator,
                                SecurityKeyAccountStateStore accountStates,
                                SecondFactorInventorySource inventory,
                                AuthenticationAssuranceStore assurances,
                                String rpId) {
    this(evaluator, accountStates, inventory, assurances, rpId,
        JCustosServiceResolver::securityAuditService, Clock.systemUTC(),
        JCustosServiceResolver::roleHierarchy);
  }

  /**
   * A service with the registered role hierarchy ({@link JCustosServiceResolver#roleHierarchy()}).
   *
   * @param evaluator     evaluates the security-key policy; non-null
   * @param accountStates the account states of the RP ID; non-null
   * @param inventory     counts what an account holds; non-null
   * @param assurances    the session assurances; non-null
   * @param rpId          the RP ID; non-null
   * @param audit         receives {@code SecurityKeyRequirementUnmet}; non-null
   * @param clock         the time of the decisions; non-null
   */
  public RoleWithholdingService(SecurityKeyPolicyEvaluator evaluator,
                                SecurityKeyAccountStateStore accountStates,
                                SecondFactorInventorySource inventory,
                                AuthenticationAssuranceStore assurances,
                                String rpId,
                                JCustosAuditService audit,
                                Clock clock) {
    this(evaluator, accountStates, inventory, assurances, rpId, fixed(audit), clock,
        JCustosServiceResolver::roleHierarchy);
  }

  /**
   * @param evaluator     evaluates the security-key policy; non-null
   * @param accountStates the account states of the RP ID; non-null
   * @param inventory     counts what an account holds; non-null
   * @param assurances    the session assurances; non-null
   * @param rpId          the RP ID; non-null
   * @param audit         receives {@code SecurityKeyRequirementUnmet}; non-null
   * @param clock         the time of the decisions; non-null
   * @param hierarchy     the role hierarchy the admission checks use; non-null
   */
  public RoleWithholdingService(SecurityKeyPolicyEvaluator evaluator,
                                SecurityKeyAccountStateStore accountStates,
                                SecondFactorInventorySource inventory,
                                AuthenticationAssuranceStore assurances,
                                String rpId,
                                JCustosAuditService audit,
                                Clock clock,
                                RoleHierarchy hierarchy) {
    this(evaluator, accountStates, inventory, assurances, rpId, fixed(audit), clock,
        fixedHierarchy(hierarchy));
  }

  private RoleWithholdingService(SecurityKeyPolicyEvaluator evaluator,
                                 SecurityKeyAccountStateStore accountStates,
                                 SecondFactorInventorySource inventory,
                                 AuthenticationAssuranceStore assurances,
                                 String rpId,
                                 Supplier<JCustosAuditService> audit,
                                 Clock clock,
                                 Supplier<RoleHierarchy> hierarchy) {
    this.evaluator = Objects.requireNonNull(evaluator, "evaluator must not be null");
    this.accountStates = Objects.requireNonNull(accountStates, "accountStates must not be null");
    this.inventory = Objects.requireNonNull(inventory, "inventory must not be null");
    this.assurances = Objects.requireNonNull(assurances, "assurances must not be null");
    this.rpId = Objects.requireNonNull(rpId, "rpId must not be null");
    this.audit = Objects.requireNonNull(audit, "audit must not be null");
    this.clock = Objects.requireNonNull(clock, "clock must not be null");
    this.hierarchy = Objects.requireNonNull(hierarchy, "hierarchy must not be null");
  }

  /**
   * Decides which roles to withhold; stores nothing and audits nothing.
   *
   * @param tenant    the account's tenant; non-null
   * @param subject   the account; non-null
   * @param roles     the account's assigned roles; non-null
   * @param assurance the session's assurance; empty or another subject's reads as a session
   *                  without proof; non-null
   * @return the decision; its withheld roles may include roles the account reaches only through
   *         the hierarchy
   */
  public RoleWithholding evaluate(TenantId tenant, SubjectId subject, Set<RoleName> roles,
                                  Optional<AuthenticationAssurance> assurance) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(roles, "roles must not be null");
    Objects.requireNonNull(assurance, "assurance must not be null");
    Result<RoleClosure, String> expanded = closureOf(roles);
    if (expanded.isFailure()) {
      return conflict(roles);
    }
    RoleClosure closure = expanded.getOrThrow();
    Result<EffectiveSecurityKeyRule, PolicyConflict> merged =
        evaluator.effectiveRule(closure.all());
    if (merged.isFailure()) {
      return conflict(closure.all());
    }
    EffectiveSecurityKeyRule rule = merged.getOrThrow();
    if (!rule.isRequired()) {
      return RoleWithholding.none(new AccountKeyStatus.NotRequired());
    }
    Instant now = clock.instant();
    AccountKeyStatus status = evaluator.statusOf(rule, inventoryOf(tenant, subject, rule),
        deadlineOf(tenant, subject), now);
    if (rule.requiringRoles().isEmpty()) {
      return RoleWithholding.none(status);
    }
    Optional<SecurityKeyRequirementUnmet.Reason> reason = reasonFor(status);
    if (reason.isEmpty() && !assurance.filter(a -> a.belongsTo(tenant, subject))
        .map(a -> provesRule(rule, a)).orElse(false)) {
      reason = Optional.of(SecurityKeyRequirementUnmet.Reason.PROOF_MISSING);
    }
    return reason.isEmpty()
        ? RoleWithholding.none(status)
        : new RoleWithholding(closure.carriersOf(rule.requiringRoles()), reason,
            Optional.of(status));
  }

  /**
   * Decides which roles to withhold for a session, stores them as the session's
   * {@code withheldRoles} and audits {@code SecurityKeyRequirementUnmet} for each withheld role
   * (one record without a role for a policy conflict). Called by the adapters after a proof was
   * recorded: at sign-in, after a step-up, after an enrolment.
   *
   * <p>The store replaces the set without a compare-and-set, so two concurrent calls could
   * otherwise leave the decision of the older account state behind. {@code apply} therefore
   * checks again after each write - with the assurance and the account read anew - and writes
   * once more when the decision changed; after {@value #MAX_APPLY_ROUNDS} rounds without a
   * stable answer it stores the union of every decision it saw. The last call to finish has thus
   * checked the account after its own write. {@link WithholdingAuthorizationService} does not
   * rely on the stored set to grant a role in any case.</p>
   *
   * @param session the session; non-null
   * @param tenant  the account's tenant; non-null
   * @param subject the account; non-null
   * @param roles   the account's assigned roles; non-null
   * @return the decision; {@link AssuranceStoreRefusal.NotFound} when the session has no
   *         assurance yet, {@link AssuranceStoreRefusal.SubjectMismatch} when it belongs to
   *         another tenant or subject - nothing is stored then, and the consumers read the
   *         session fail-closed
   */
  public Result<RoleWithholding, AssuranceStoreRefusal> apply(SessionId session, TenantId tenant,
                                                               SubjectId subject,
                                                               Set<RoleName> roles) {
    Objects.requireNonNull(session, "session must not be null");
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(roles, "roles must not be null");
    Set<RoleName> written = null;
    Set<RoleName> seen = new HashSet<>();
    RoleWithholding lastWithholding = null;
    for (int round = 0; round < MAX_APPLY_ROUNDS; round++) {
      Optional<AuthenticationAssurance> assurance = assurances.find(session);
      if (assurance.isEmpty()) {
        return Result.failure(new AssuranceStoreRefusal.NotFound());
      }
      if (!assurance.get().belongsTo(tenant, subject)) {
        return Result.failure(new AssuranceStoreRefusal.SubjectMismatch());
      }
      RoleWithholding decision = evaluate(tenant, subject, roles, assurance);
      if (decision.withheldRoles().equals(written)) {
        auditUnmet(tenant, session, subject, decision);
        return Result.success(decision);
      }
      seen.addAll(decision.withheldRoles());
      if (decision.withholdsAny()) {
        lastWithholding = decision;
      }
      Result<AuthenticationAssurance, AssuranceStoreRefusal> stored =
          assurances.withholdRoles(session, decision.withheldRoles(), clock.instant());
      if (stored.isFailure()) {
        return Result.failure(stored.fold(ignored -> null, refusal -> refusal));
      }
      written = decision.withheldRoles();
    }
    // Not settled: two consecutive decisions differed, so at least one of them withheld a role
    // and lastWithholding is set.
    logger().warn("webauthn/withholding-not-settled: the account changed during {} rounds; the "
        + "union of every decision is withheld", MAX_APPLY_ROUNDS);
    RoleWithholding union = new RoleWithholding(seen, lastWithholding.reason(),
        lastWithholding.accountStatus());
    Result<AuthenticationAssurance, AssuranceStoreRefusal> stored =
        assurances.withholdRoles(session, union.withheldRoles(), clock.instant());
    if (stored.isFailure()) {
      return Result.failure(stored.fold(ignored -> null, refusal -> refusal));
    }
    auditUnmet(tenant, session, subject, union);
    return Result.success(union);
  }

  /**
   * The roles to withhold when the account cannot be looked at - unknown tenant or subject:
   * every requiring role reached through the hierarchy and every assigned role that implies
   * one; every role on a conflict or an unreadable hierarchy. Empty exactly when no role of
   * {@code roles} carries a requirement, which needs no store access to find out.
   *
   * @param roles the assigned roles; non-null
   * @return the roles to withhold
   */
  Set<RoleName> withheldWithoutAccount(Set<RoleName> roles) {
    Result<RoleClosure, String> expanded = closureOf(roles);
    if (expanded.isFailure()) {
      return Set.copyOf(roles);
    }
    RoleClosure closure = expanded.getOrThrow();
    Result<EffectiveSecurityKeyRule, PolicyConflict> merged =
        evaluator.effectiveRule(closure.all());
    if (merged.isFailure()) {
      return closure.all();
    }
    return closure.carriersOf(merged.getOrThrow().requiringRoles());
  }

  /**
   * The role hierarchy, read anew on each call.
   *
   * @return the hierarchy; fails when the source fails
   */
  RoleHierarchy hierarchy() {
    return hierarchy.get();
  }

  /**
   * Whether the session's proofs meet the rule (Architecture-WebAuthn 5.2, 5.3): a key proof
   * while the rule offers keys - device-bound when the key class demands it, with user
   * verification when the rule demands it, and after a password proof unless the rule allows a
   * passwordless sign-in, which always verifies the user - or a TOTP proof after a password proof
   * while the rule accepts TOTP. Recovery codes, enrolment links and federated proofs never meet
   * a requirement here.
   *
   * <p>The proof does not name its key, so an allow list of models cannot be checked against it;
   * the ceremony adapters offer only keys of the rule's class.</p>
   *
   * @param rule      the effective rule; non-null
   * @param assurance the session's assurance; non-null
   * @return {@code true} when the session proved an accepted factor
   */
  public static boolean provesRule(EffectiveSecurityKeyRule rule,
                                   AuthenticationAssurance assurance) {
    Objects.requireNonNull(rule, "rule must not be null");
    Objects.requireNonNull(assurance, "assurance must not be null");
    boolean password = assurance.proof(ProofMethod.PASSWORD).isPresent();
    Optional<AuthenticationProof> key = assurance.proof(ProofMethod.SECURITY_KEY);
    if (key.isPresent() && rule.offersSecurityKeys()) {
      AuthenticationProof proof = key.get();
      boolean classOk = !rule.acceptedKeys().requiresDeviceBound() || proof.deviceBound();
      boolean secondFactor = password && rule.acceptsSecondFactor(SecondFactorKind.SECURITY_KEY)
          && (!rule.userVerificationRequired() || proof.userVerified());
      boolean passwordless = rule.allowsPasswordless() && proof.userVerified();
      if (classOk && (secondFactor || passwordless)) {
        return true;
      }
    }
    return password && assurance.proof(ProofMethod.TOTP).isPresent()
        && rule.acceptsSecondFactor(SecondFactorKind.TOTP);
  }

  private static Optional<SecurityKeyRequirementUnmet.Reason> reasonFor(AccountKeyStatus status) {
    return switch (status) {
      case AccountKeyStatus.NotRequired ignored -> Optional.empty();
      case AccountKeyStatus.Satisfied ignored -> Optional.empty();
      case AccountKeyStatus.EnrolmentPending ignored ->
          Optional.of(SecurityKeyRequirementUnmet.Reason.ENROLMENT_PENDING);
      case AccountKeyStatus.UnderProvisioned ignored ->
          Optional.of(SecurityKeyRequirementUnmet.Reason.UNDER_PROVISIONED);
      case AccountKeyStatus.EnrolmentOverdue ignored ->
          Optional.of(SecurityKeyRequirementUnmet.Reason.ENROLMENT_OVERDUE);
    };
  }

  private void auditUnmet(TenantId tenant, SessionId session, SubjectId subject,
                          RoleWithholding decision) {
    if (decision.reason().isEmpty()) {
      return;
    }
    SecurityKeyRequirementUnmet.Reason reason = decision.reason().get();
    Instant now = clock.instant();
    if (reason == SecurityKeyRequirementUnmet.Reason.POLICY_CONFLICT) {
      publish(tenant, new SecurityKeyRequirementUnmet(now, subject.value(), null, reason,
          session.value()));
      return;
    }
    decision.withheldRoles().stream()
        .sorted(Comparator.comparing(RoleName::value))
        .forEach(role -> publish(tenant, new SecurityKeyRequirementUnmet(now, subject.value(),
            role.value(), reason, session.value())));
  }

  private Result<RoleClosure, String> closureOf(Set<RoleName> roles) {
    Result<RoleClosure, String> closure = RoleClosure.of(roles, hierarchy);
    if (closure.isFailure()) {
      logger().warn("webauthn/role-hierarchy-unreadable: {}; every role of the account is "
          + "withheld", closure.fold(ignored -> "", reason -> reason).toString());
    }
    return closure;
  }

  private static RoleWithholding conflict(Set<RoleName> roles) {
    return roles.isEmpty()
        ? new RoleWithholding(Set.of(), Optional.empty(), Optional.empty())
        : new RoleWithholding(roles,
            Optional.of(SecurityKeyRequirementUnmet.Reason.POLICY_CONFLICT), Optional.empty());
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

  private Optional<Instant> deadlineOf(TenantId tenant, SubjectId subject) {
    try {
      return accountStates.find(tenant, subject, rpId)
          .flatMap(SecurityKeyAccountState::enrolmentDeadline);
    } catch (RuntimeException storeFailure) {
      logger().warn("The account state store failed ({}); the account reads as overdue",
          storeFailure.getClass().getName());
      return Optional.empty();
    }
  }

  private void publish(TenantId tenant, SecurityKeyRequirementUnmet event) {
    try {
      // SC022: the record carries the tenant of the account to consumers such as the bus bridge
      AuditTenant.run(tenant, () -> audit.get().publish(event));
    } catch (RuntimeException sinkFailure) {
      logger().warn("SecurityKeyRequirementUnmet could not be audited: {}",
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
