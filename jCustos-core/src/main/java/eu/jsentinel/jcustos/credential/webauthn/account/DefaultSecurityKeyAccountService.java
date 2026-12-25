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
package eu.jsentinel.jcustos.credential.webauthn.account;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.SecurityKeyRemoved;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StepUpService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.policy.AccountKeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorInventory;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.requirement.AccountSecurityKeyRules;
import eu.jsentinel.jcustos.credential.webauthn.requirement.SecondFactorInventorySource;
import eu.jsentinel.jcustos.credential.webauthn.requirement.StoreSecondFactorInventorySource;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyStoreRefusal;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * {@link SecurityKeyAccountService} over the jCustos stores (00.86.00, S4c; Architecture 3.3,
 * 4.5, 5.1, 5.6).
 *
 * <ul>
 *   <li><strong>List</strong> ({@link #myKeys}): the account's keys at the RP ID and its
 *       status against the effective rule of its roles - the assigned roles and every role they
 *       imply ({@link AccountSecurityKeyRules}), rated by
 *       {@link SecurityKeyPolicyEvaluator#statusOf} with the deadline of the account state.</li>
 *   <li><strong>Rename</strong> ({@link #rename}): compare-and-set on the key, re-read and
 *       retried when a parallel sign-in moved the key on.</li>
 *   <li><strong>Remove</strong> ({@link #remove}), in this order: the key must belong to the
 *       account; the rule must be decidable (otherwise {@link KeyChangeError.Unavailable}, fail
 *       closed); the last key that meets a requirement is refused
 *       ({@link KeyChangeError.LastRequiredKey}) and so is the last active key of an account
 *       whose password sign-in is switched off ({@link KeyChangeError.LastPasswordlessKey});
 *       then the session must hold a fresh proof ({@link #DEFAULT_REMOVAL_PROOF}: a security
 *       key, a TOTP code or a recovery code of the last five minutes - never the password
 *       alone). The store counts and removes in one atomic step
 *       ({@link WebAuthnCredentialStore#remove} with the number of active keys that must
 *       remain), so two parallel removals cannot together take the last key of a
 *       requirement.</li>
 *   <li><strong>Replacement period</strong> (Architecture 5.6): when the account met its
 *       requirement before the removal and falls short of it afterwards, the account state
 *       receives {@code withRequirement(since, now + enrolmentGracePeriod)} - {@code since}
 *       kept when recorded. An account that already fell short keeps its running deadline; a
 *       removal never extends it. When the deadline cannot be stored, the account has none and
 *       reads as overdue (fail closed).</li>
 * </ul>
 *
 * <p><strong>Revocation.</strong> A removal calls the {@link CredentialChangeListener} with
 * {@link CredentialChangeListener.Cause#SECURITY_KEY_REMOVED}; the default is
 * {@link CredentialChangeListener#noop()}, and the sessions and tokens obtained with the removed
 * key are revoked only once {@link #withChangeListener} names a
 * {@code RevokingCredentialChangeListener}. Such a listener ends the holder's own session as
 * well; the sessions that keep running otherwise keep the roles they were granted until their
 * next evaluation.</p>
 *
 * <p><strong>Audit.</strong> {@link SecurityKeyRemoved} with the holder as actor and the session
 * reference; a refused removal is logged, not audited. Neither carries a credential id or a
 * label (Architecture 6.8).</p>
 *
 * <p><strong>Administration</strong> (S6). {@link DefaultSecurityKeyAdministration} works over
 * this service: it removes keys of other accounts with the same rules (the administrator's fresh
 * proof replaces the holder's) and uses this service's stores, clock, audit sink and change
 * listener for the reset. The reset depends on that listener to end the account's sessions and
 * tokens: without {@link #withChangeListener} it is refused (fail closed, RF01 of 00.86.00).</p>
 *
 * <p>Immutable and thread-safe as far as the stores are; the {@code with…} methods return a
 * configured copy.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class DefaultSecurityKeyAccountService implements SecurityKeyAccountService,
    HasLogger {

  /** Reason of {@link #DEFAULT_REMOVAL_PROOF}. */
  public static final String REMOVAL_REASON =
      "Confirmation with a second factor required to remove a security key";

  /**
   * The fresh proof a removal needs by default: a security key, a TOTP code or a recovery code
   * of the last five minutes. A recovery code is accepted so that a holder who lost the only key
   * of an optional rule can sign in with the code and remove it (Architecture 5.6).
   */
  public static final StepUpRequirement DEFAULT_REMOVAL_PROOF = new StepUpRequirement(
      StepUpRequirement.DEFAULT_MAX_AGE,
      EnumSet.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP, ProofMethod.RECOVERY_CODE),
      false, REMOVAL_REASON);

  /** The route the step-up of {@link #confirmFreshProof} is audited with. */
  public static final String STEP_UP_ROUTE = "security-keys";

  /** How often a compare-and-set is tried before the service gives up. */
  static final int MAX_ATTEMPTS = 8;

  private final WebAuthnCredentialStore credentials;
  private final SecurityKeyAccountStateStore accountStates;
  private final SecurityKeyPolicyEvaluator evaluator;
  private final BiFunction<TenantId, SubjectId, Set<RoleName>> roles;
  private final Supplier<RoleHierarchy> hierarchy;
  private final StepUpService stepUp;
  private final String rpId;
  private final Clock clock;
  private final Supplier<JCustosAuditService> audit;
  private final StepUpRequirement removalProof;
  private final SecondFactorInventorySource inventory;
  private final CredentialChangeListener changeListener;
  /** Whether {@link #withChangeListener} replaced the default listener that does nothing. */
  private final boolean changeListenerConfigured;
  private final BiFunction<TenantId, SubjectId, String> usernameResolver;
  private final SecureRandom random;

  /**
   * A service over the jCustos role store with the registered role hierarchy
   * ({@link JCustosServiceResolver#roleHierarchy()}), {@link #DEFAULT_REMOVAL_PROOF}, an
   * inventory of the security keys only, no change listener, the subject id as user name, the
   * UTC system clock and the registered audit service
   * ({@link JCustosServiceResolver#securityAuditService()}).
   *
   * @param credentials   the keys; non-null
   * @param accountStates the account states of the RP ID; non-null
   * @param evaluator     evaluates the security-key policy; non-null
   * @param roles         the role assignments; non-null
   * @param stepUp        checks and records the fresh proofs; non-null
   * @param rpId          the RP ID; non-blank
   */
  public DefaultSecurityKeyAccountService(WebAuthnCredentialStore credentials,
                                          SecurityKeyAccountStateStore accountStates,
                                          SecurityKeyPolicyEvaluator evaluator,
                                          RoleAssignmentStore roles,
                                          StepUpService stepUp,
                                          String rpId) {
    this(credentials, accountStates, evaluator, rolesOf(roles), stepUp, rpId);
  }

  /**
   * A service over any source of the assigned roles; otherwise as the constructor over a
   * {@link RoleAssignmentStore}.
   *
   * @param credentials   the keys; non-null
   * @param accountStates the account states of the RP ID; non-null
   * @param evaluator     evaluates the security-key policy; non-null
   * @param roles         the assigned roles of an account; may throw or answer {@code null},
   *                      which makes the rule undecidable; non-null
   * @param stepUp        checks and records the fresh proofs; non-null
   * @param rpId          the RP ID; non-blank
   */
  public DefaultSecurityKeyAccountService(WebAuthnCredentialStore credentials,
                                          SecurityKeyAccountStateStore accountStates,
                                          SecurityKeyPolicyEvaluator evaluator,
                                          BiFunction<TenantId, SubjectId, Set<RoleName>> roles,
                                          StepUpService stepUp,
                                          String rpId) {
    this(credentials, accountStates, evaluator, roles, JCustosServiceResolver::roleHierarchy,
        stepUp, requireRpId(rpId), Clock.systemUTC(), JCustosServiceResolver::securityAuditService,
        DEFAULT_REMOVAL_PROOF,
        new StoreSecondFactorInventorySource(
            Objects.requireNonNull(credentials, "credentials must not be null"), rpId),
        CredentialChangeListener.noop(), false, (tenant, subject) -> subject.value(),
        new SecureRandom());
  }

  private DefaultSecurityKeyAccountService(WebAuthnCredentialStore credentials,
                                           SecurityKeyAccountStateStore accountStates,
                                           SecurityKeyPolicyEvaluator evaluator,
                                           BiFunction<TenantId, SubjectId, Set<RoleName>> roles,
                                           Supplier<RoleHierarchy> hierarchy,
                                           StepUpService stepUp,
                                           String rpId,
                                           Clock clock,
                                           Supplier<JCustosAuditService> audit,
                                           StepUpRequirement removalProof,
                                           SecondFactorInventorySource inventory,
                                           CredentialChangeListener changeListener,
                                           boolean changeListenerConfigured,
                                           BiFunction<TenantId, SubjectId, String> usernameResolver,
                                           SecureRandom random) {
    this.credentials = Objects.requireNonNull(credentials, "credentials must not be null");
    this.accountStates = Objects.requireNonNull(accountStates, "accountStates must not be null");
    this.evaluator = Objects.requireNonNull(evaluator, "evaluator must not be null");
    this.roles = Objects.requireNonNull(roles, "roles must not be null");
    this.hierarchy = Objects.requireNonNull(hierarchy, "hierarchy must not be null");
    this.stepUp = Objects.requireNonNull(stepUp, "stepUp must not be null");
    this.rpId = requireRpId(rpId);
    this.clock = Objects.requireNonNull(clock, "clock must not be null");
    this.audit = Objects.requireNonNull(audit, "audit must not be null");
    this.removalProof = requireSecondFactor(removalProof);
    this.inventory = Objects.requireNonNull(inventory, "inventory must not be null");
    this.changeListener = Objects.requireNonNull(changeListener, "changeListener must not be null");
    this.changeListenerConfigured = changeListenerConfigured;
    this.usernameResolver = Objects.requireNonNull(usernameResolver,
        "usernameResolver must not be null");
    this.random = Objects.requireNonNull(random, "random must not be null");
  }

  private static String requireRpId(String rpId) {
    Objects.requireNonNull(rpId, "rpId must not be null");
    if (rpId.isBlank()) {
      throw new IllegalArgumentException("rpId must not be blank");
    }
    return rpId;
  }

  /** The removal of a factor never rests on the password alone. */
  private static StepUpRequirement requireSecondFactor(StepUpRequirement requirement) {
    Objects.requireNonNull(requirement, "removalProof must not be null");
    if (requirement.accepted().contains(ProofMethod.PASSWORD)
        || requirement.accepted().contains(ProofMethod.FEDERATED)) {
      throw new IllegalArgumentException("the removal of a security key needs a second factor, "
          + "not a password or a federated sign-in");
    }
    return requirement;
  }

  private static BiFunction<TenantId, SubjectId, Set<RoleName>> rolesOf(RoleAssignmentStore store) {
    Objects.requireNonNull(store, "roles must not be null");
    return (tenant, subject) -> store.findRoles(new RoleAssignmentKey(tenant, subject));
  }

  private DefaultSecurityKeyAccountService copy(Supplier<RoleHierarchy> newHierarchy,
                                                Clock newClock,
                                                Supplier<JCustosAuditService> newAudit,
                                                StepUpRequirement newRemovalProof,
                                                SecondFactorInventorySource newInventory,
                                                CredentialChangeListener newListener,
                                                BiFunction<TenantId, SubjectId, String> newResolver) {
    return new DefaultSecurityKeyAccountService(credentials, accountStates, evaluator, roles,
        newHierarchy, stepUp, rpId, newClock, newAudit, newRemovalProof, newInventory, newListener,
        changeListenerConfigured, newResolver, random);
  }

  /**
   * @param newHierarchy the role hierarchy the admission checks use; non-null
   * @return a copy that expands the roles through {@code newHierarchy}
   */
  public DefaultSecurityKeyAccountService withHierarchy(RoleHierarchy newHierarchy) {
    Objects.requireNonNull(newHierarchy, "hierarchy must not be null");
    return copy(() -> newHierarchy, clock, audit, removalProof, inventory, changeListener,
        usernameResolver);
  }

  /**
   * @param newClock the clock of the removal, the status and the replacement period; non-null
   * @return a copy with the clock
   */
  public DefaultSecurityKeyAccountService withClock(Clock newClock) {
    return copy(hierarchy, Objects.requireNonNull(newClock, "clock must not be null"), audit,
        removalProof, inventory, changeListener, usernameResolver);
  }

  /**
   * @param auditService receives the audit records; non-null
   * @return a copy that publishes there
   */
  public DefaultSecurityKeyAccountService withAudit(JCustosAuditService auditService) {
    Objects.requireNonNull(auditService, "auditService must not be null");
    return copy(hierarchy, clock, () -> auditService, removalProof, inventory, changeListener,
        usernameResolver);
  }

  /**
   * @param requirement the fresh proof a removal needs; must not accept the password or a
   *                    federated sign-in; non-null
   * @return a copy with the requirement
   * @throws IllegalArgumentException when the requirement accepts the password or a federated
   *                                  sign-in
   */
  public DefaultSecurityKeyAccountService withRemovalProof(StepUpRequirement requirement) {
    return copy(hierarchy, clock, audit, requireSecondFactor(requirement), inventory,
        changeListener, usernameResolver);
  }

  /**
   * The inventory that decides whether the account meets its rule before and after a removal.
   * The default counts the security keys only; an application with TOTP passes
   * {@code new StoreSecondFactorInventorySource(keys, rpId, totpStore)}.
   *
   * @param source the inventory; non-null
   * @return a copy with the inventory
   */
  public DefaultSecurityKeyAccountService withInventory(SecondFactorInventorySource source) {
    return copy(hierarchy, clock, audit, removalProof,
        Objects.requireNonNull(source, "inventory must not be null"), changeListener,
        usernameResolver);
  }

  /**
   * @param listener informed of every removal with
   *                 {@link CredentialChangeListener.Cause#SECURITY_KEY_REMOVED} and of every
   *                 administrative reset ({@link DefaultSecurityKeyAdministration#resetKeys}) with
   *                 {@link CredentialChangeListener.Cause#SECURITY_KEYS_RESET} - usually a
   *                 {@code RevokingCredentialChangeListener} built with {@code failClosed()}, so
   *                 that a failed revocation fails the reset; required for the reset. It
   *                 receives the tenant of the account
   *                 ({@link CredentialChangeListener#credentialChanged(TenantId, String,
   *                 CredentialChangeListener.Cause, Instant)}, SC002); non-null
   * @return a copy with the listener
   */
  public DefaultSecurityKeyAccountService withChangeListener(CredentialChangeListener listener) {
    return new DefaultSecurityKeyAccountService(credentials, accountStates, evaluator, roles,
        hierarchy, stepUp, rpId, clock, audit, removalProof, inventory,
        Objects.requireNonNull(listener, "listener must not be null"), true, usernameResolver,
        random);
  }

  /**
   * @return whether {@link #withChangeListener} configured a change listener; without one a
   *     removal revokes no session or token, and {@link DefaultSecurityKeyAdministration#resetKeys}
   *     refuses to run (RF01 of 00.86.00)
   */
  public boolean hasChangeListener() {
    return changeListenerConfigured;
  }

  /**
   * @param resolver the user name the change listener receives for a subject; non-null
   * @return a copy with the resolver
   */
  public DefaultSecurityKeyAccountService withUsernameResolver(
      Function<SubjectId, String> resolver) {
    Objects.requireNonNull(resolver, "resolver must not be null");
    return withUsernameResolver((tenant, subject) -> resolver.apply(subject));
  }

  /**
   * @param resolver the user name the change listener receives for a subject of a tenant
   *                 (SC002); non-null
   * @return a copy with the resolver
   * @since 00.87.00
   */
  public DefaultSecurityKeyAccountService withUsernameResolver(
      BiFunction<TenantId, SubjectId, String> resolver) {
    return copy(hierarchy, clock, audit, removalProof, inventory, changeListener,
        Objects.requireNonNull(resolver, "resolver must not be null"));
  }

  /** @return the RP ID whose keys the service manages */
  public String rpId() {
    return rpId;
  }

  @Override
  public StepUpRequirement removalProof() {
    return removalProof;
  }

  // ---------------------------------------------------------------------------------------
  // list

  @Override
  public Result<AccountKeys, KeyChangeError> myKeys(TenantId tenant, SubjectId subject) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    List<WebAuthnCredentialRecord> keys;
    try {
      keys = credentials.listFor(tenant, subject, rpId);
    } catch (RuntimeException storeFailure) {
      return unavailable("the keys could not be read", storeFailure);
    }
    Optional<EffectiveSecurityKeyRule> rule = ruleOf(tenant, subject);
    if (rule.isEmpty()) {
      return Result.success(new AccountKeys(
          keys.stream().map(key -> SecurityKeySummary.of(key, false)).toList(),
          Optional.empty(), Optional.empty()));
    }
    EffectiveSecurityKeyRule effective = rule.get();
    Optional<SecurityKeyAccountState> state = stateOf(tenant, subject);
    AccountKeyStatus status = statusOf(effective, inventoryOf(tenant, subject, effective),
        state.flatMap(SecurityKeyAccountState::enrolmentDeadline), clock.instant());
    return Result.success(new AccountKeys(summaries(keys, effective), rule, Optional.of(status)));
  }

  // ---------------------------------------------------------------------------------------
  // rename

  @Override
  public Result<SecurityKeySummary, KeyChangeError> rename(TenantId tenant, SubjectId subject,
                                                           CredentialId key, String label) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(key, "key must not be null");
    Objects.requireNonNull(label, "label must not be null");
    String normalized;
    try {
      normalized = WebAuthnCredentialRecord.normalizeLabel(label);
    } catch (IllegalArgumentException invalid) {
      return Result.failure(new KeyChangeError.InvalidLabel());
    }
    try {
      for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
        Optional<WebAuthnCredentialRecord> found = ownKey(tenant, subject, key);
        if (found.isEmpty()) {
          return Result.failure(new KeyChangeError.KeyNotFound());
        }
        WebAuthnCredentialRecord current = found.get();
        if (current.label().equals(normalized)) {
          return Result.success(summaryOf(tenant, subject, current));
        }
        Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> stored =
            credentials.update(current, current.withLabel(normalized));
        if (stored instanceof Result.Failure<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> no) {
          if (no.error() instanceof SecurityKeyStoreRefusal.NotFound) {
            return Result.failure(new KeyChangeError.KeyNotFound());
          }
          continue;
        }
        WebAuthnCredentialRecord renamed = stored.getOrThrow();
        logger().info("webauthn/key-renamed: {} of subject '{}'", renamed.keyRef(),
            LogFieldScrubber.scrub(subject.value()));
        return Result.success(summaryOf(tenant, subject, renamed));
      }
      logger().warn("webauthn/key-rename-unsettled: the key did not settle after {} attempts",
          MAX_ATTEMPTS);
      return Result.failure(new KeyChangeError.Unavailable());
    } catch (RuntimeException storeFailure) {
      return unavailable("the key could not be renamed", storeFailure);
    }
  }

  // ---------------------------------------------------------------------------------------
  // remove

  @Override
  public Result<KeyRemoved, KeyChangeError> remove(TenantId tenant, SubjectId subject,
                                                   CredentialId key, SessionId freshSession) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(key, "key must not be null");
    Objects.requireNonNull(freshSession, "freshSession must not be null");
    return removeKey(tenant, subject, key, () -> holderProofMissing(freshSession, tenant, subject),
        subject.value(), null, freshSession.value());
  }

  /**
   * The removal of a key by an administrator (00.86.00, S6; Architecture 4.5, 5.6): every rule
   * of {@link #remove} - ownership, a decidable rule, the last required key, the last key of a
   * passwordless account, the atomic count of the store and the replacement period - except the
   * holder's own fresh proof, which {@link DefaultSecurityKeyAdministration} replaces with the
   * administrator's fresh proof and the four-eyes rule before it calls this method. Audited as
   * {@link SecurityKeyRemoved} with the administrator as actor and the reason.
   *
   * @param tenant     the account's tenant; non-null
   * @param subject    the account; non-null
   * @param key        the key; non-null
   * @param actor      the administrator's subject id; non-blank
   * @param reason     the administrator's justification; non-blank
   * @param sessionRef the administrator's session id for the audit trail; may be {@code null}
   * @return as {@link #remove}, never {@link KeyChangeError.FreshProofRequired}
   */
  Result<KeyRemoved, KeyChangeError> removeOnBehalf(TenantId tenant, SubjectId subject,
                                                    CredentialId key, String actor,
                                                    String reason, String sessionRef) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(key, "key must not be null");
    return removeKey(tenant, subject, key, Optional::empty, actor, reason, sessionRef);
  }

  /** The holder's fresh proof: empty when the session holds it, the refusal otherwise. */
  private Optional<KeyChangeError> holderProofMissing(SessionId freshSession, TenantId tenant,
                                                      SubjectId subject) {
    StepUpCheck check;
    try {
      check = stepUp.check(freshSession, tenant, subject, removalProof);
    } catch (RuntimeException stepUpFailure) {
      logger().warn("webauthn/unavailable: the fresh proof could not be checked: {}",
          stepUpFailure.getClass().getName());
      return Optional.of(new KeyChangeError.Unavailable());
    }
    return check instanceof StepUpCheck.Satisfied
        ? Optional.empty()
        : Optional.of(new KeyChangeError.FreshProofRequired(removalProof));
  }

  private Result<KeyRemoved, KeyChangeError> removeKey(TenantId tenant, SubjectId subject,
                                                       CredentialId key,
                                                       Supplier<Optional<KeyChangeError>> proof,
                                                       String actor, String reason,
                                                       String sessionRef) {
    WebAuthnCredentialRecord target;
    List<WebAuthnCredentialRecord> keys;
    Optional<SecurityKeyAccountState> state;
    try {
      Optional<WebAuthnCredentialRecord> found = ownKey(tenant, subject, key);
      if (found.isEmpty()) {
        return Result.failure(new KeyChangeError.KeyNotFound());
      }
      target = found.get();
      keys = credentials.listFor(tenant, subject, rpId);
      state = accountStates.find(tenant, subject, rpId);
    } catch (RuntimeException storeFailure) {
      return unavailable("the key could not be read for its removal", storeFailure);
    }
    Optional<EffectiveSecurityKeyRule> decided = ruleOf(tenant, subject);
    if (decided.isEmpty()) {
      // fail closed: without a rule the service cannot tell the last required key
      return Result.failure(new KeyChangeError.Unavailable());
    }
    EffectiveSecurityKeyRule rule = decided.get();
    Removal removal = Removal.of(rule, target, keys,
        state.map(SecurityKeyAccountState::passwordSignInDisabled).orElse(false));
    if (removal.lastRequired()) {
      logger().info("webauthn/last-required-key: subject '{}' tried to remove {}, the last key "
          + "of its requirement", LogFieldScrubber.scrub(subject.value()), target.keyRef());
      return Result.failure(removal.lastRequiredError());
    }
    if (removal.lastPasswordless()) {
      logger().info("webauthn/last-passwordless-key: subject '{}' tried to remove {}, the last "
          + "key of a passwordless account", LogFieldScrubber.scrub(subject.value()),
          target.keyRef());
      return Result.failure(new KeyChangeError.LastPasswordlessKey());
    }
    Optional<KeyChangeError> proofMissing = proof.get();
    if (proofMissing.isPresent()) {
      return Result.failure(proofMissing.get());
    }
    Instant now = clock.instant();
    boolean metBefore = statusOf(rule, inventoryOf(tenant, subject, rule),
        state.flatMap(SecurityKeyAccountState::enrolmentDeadline), now).meetsRule();
    Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> removed;
    try {
      removed = credentials.remove(tenant, subject, rpId, key, removal.keepActive());
    } catch (RuntimeException storeFailure) {
      return unavailable("the key could not be removed", storeFailure);
    }
    if (removed instanceof Result.Failure<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> no) {
      return Result.failure(switch (no.error()) {
        case SecurityKeyStoreRefusal.NotFound ignored -> new KeyChangeError.KeyNotFound();
        case SecurityKeyStoreRefusal.BelowMinimum ignored -> removal.belowMinimumError();
        default -> new KeyChangeError.Unavailable();
      });
    }
    WebAuthnCredentialRecord gone = removed.getOrThrow();
    publish(tenant, new SecurityKeyRemoved(now, subject.value(), gone.keyRef(), actor, reason,
        sessionRef));
    Optional<Instant> deadline = Optional.empty();
    SecondFactorInventory after = inventoryOf(tenant, subject, rule);
    if (rule.isRequired() && metBefore
        && !statusOf(rule, after, Optional.empty(), now).meetsRule()) {
      deadline = startReplacementPeriod(tenant, subject, now);
    }
    Optional<Instant> recorded = deadline.isPresent()
        ? deadline
        : stateOf(tenant, subject).flatMap(SecurityKeyAccountState::enrolmentDeadline);
    AccountKeyStatus statusAfter = statusOf(rule, after, recorded, now);
    notifyListener(tenant, subject, now, CredentialChangeListener.Cause.SECURITY_KEY_REMOVED);
    return Result.success(new KeyRemoved(SecurityKeySummary.of(gone, removal.compliant()),
        Optional.of(statusAfter), deadline, now));
  }

  // ---------------------------------------------------------------------------------------
  // shared with DefaultSecurityKeyAdministration (S6)

  /**
   * Removes every key of the account at the RP ID - the administrative reset.
   *
   * @return the number of keys removed; a failing store propagates
   */
  int removeAllKeys(TenantId tenant, SubjectId subject) {
    return credentials.removeAllFor(tenant, subject, rpId);
  }

  /** @return the current instant of this service's clock */
  Instant now() {
    return clock.instant();
  }

  /**
   * Publishes to this service's audit sink in the audit tenant scope of {@code tenant}
   * ({@link AuditTenant}, SC022); a failing sink is logged.
   */
  void publishAudit(TenantId tenant, AuditEvent event) {
    publish(tenant, event);
  }

  /**
   * Informs this service's change listener for the administrative reset, which depends on it:
   * unlike a removal, the outcome is reported.
   *
   * @return {@code true} when the listener was told and returned normally; {@code false} when no
   *     listener is configured ({@link #hasChangeListener()}), the subject has no user name or the
   *     listener threw - each logged
   */
  boolean notifyChange(TenantId tenant, SubjectId subject, Instant at,
                       CredentialChangeListener.Cause cause) {
    if (!changeListenerConfigured) {
      logger().warn("webauthn/change-listener-missing: no change listener (withChangeListener) "
          + "for {}", cause);
      return false;
    }
    return notifyListener(tenant, subject, at, cause);
  }

  /**
   * Whether the change listener can be told about {@code subject} at all: a listener is
   * configured and the subject has a user name. The administrative reset asks before it changes
   * anything, so that a reset which could never revoke the sessions removes no key.
   *
   * @return {@code false} when no listener is configured or the user name is missing or cannot
   *     be resolved - logged
   */
  boolean canNotify(TenantId tenant, SubjectId subject) {
    if (!changeListenerConfigured) {
      return false;
    }
    try {
      String username = usernameResolver.apply(tenant, subject);
      if (username == null || username.isBlank()) {
        logger().warn("webauthn/change-listener-skipped: no user name for subject '{}'",
            LogFieldScrubber.scrub(subject.value()));
        return false;
      }
      return true;
    } catch (RuntimeException resolverFailure) {
      logger().warn("webauthn/change-listener-failed: the user name could not be resolved: {}",
          resolverFailure.getClass().getName());
      return false;
    }
  }

  /** @return the configured change listener, {@link CredentialChangeListener#noop()} by default */
  CredentialChangeListener changeListener() {
    return changeListener;
  }

  @Override
  public Result<StepUpCheck, KeyChangeError> confirmFreshProof(SessionId session, TenantId tenant,
                                                               SubjectId subject,
                                                               AuthenticationProof proof) {
    Objects.requireNonNull(session, "session must not be null");
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(proof, "proof must not be null");
    Result<StepUpCheck, AssuranceStoreRefusal> completed;
    try {
      completed = stepUp.completeStepUp(session, tenant, subject, proof, removalProof,
          STEP_UP_ROUTE);
    } catch (RuntimeException stepUpFailure) {
      return unavailable("the fresh proof could not be recorded", stepUpFailure);
    }
    if (completed instanceof Result.Failure<StepUpCheck, AssuranceStoreRefusal> refused) {
      logger().warn("webauthn/fresh-proof-not-recorded: {}", refused.error().code());
      return Result.failure(new KeyChangeError.Unavailable());
    }
    return Result.success(completed.getOrThrow());
  }

  /**
   * Records the replacement period of a removal: {@code since} kept, deadline
   * {@code now + enrolmentGracePeriod}. Empty when it cannot be stored (the account then reads
   * as overdue, which never widens access).
   */
  private Optional<Instant> startReplacementPeriod(TenantId tenant, SubjectId subject,
                                                   Instant now) {
    Instant deadline = now.plus(evaluator.policy().enrolmentGracePeriod());
    try {
      for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
        Optional<SecurityKeyAccountState> current = currentState(tenant, subject);
        if (current.isEmpty()) {
          continue;
        }
        SecurityKeyAccountState state = current.get();
        Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> stored = accountStates.update(
            state, state.withRequirement(state.requirementSince().orElse(now), deadline));
        if (stored.isSuccess()) {
          logger().info("webauthn/replacement-period-started: subject '{}' has until {} to "
              + "register a replacement key", LogFieldScrubber.scrub(subject.value()), deadline);
          return Optional.of(deadline);
        }
      }
      logger().warn("webauthn/replacement-deadline-not-recorded: the account state did not "
          + "settle after {} attempts; the account reads as overdue", MAX_ATTEMPTS);
    } catch (RuntimeException storeFailure) {
      logger().warn("webauthn/replacement-deadline-not-recorded: the account state store failed "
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
    if (created instanceof Result.Failure<SecurityKeyAccountState, SecurityKeyStoreRefusal> no) {
      if (no.error() instanceof SecurityKeyStoreRefusal.CapacityExceeded) {
        throw new IllegalStateException("webauthn/account-state-capacity: no account state can "
            + "be created");
      }
      return Optional.empty();
    }
    return Optional.of(created.getOrThrow());
  }

  // ---------------------------------------------------------------------------------------
  // helpers

  /** The key, when it exists at the RP ID and belongs to the account. */
  private Optional<WebAuthnCredentialRecord> ownKey(TenantId tenant, SubjectId subject,
                                                    CredentialId key) {
    return credentials.find(tenant, rpId, key)
        .filter(record -> record.subject().equals(subject) && record.tenant().equals(tenant));
  }

  private Optional<EffectiveSecurityKeyRule> ruleOf(TenantId tenant, SubjectId subject) {
    Set<RoleName> assigned;
    try {
      assigned = roles.apply(tenant, subject);
    } catch (RuntimeException rolesFailure) {
      logger().warn("webauthn/rule-undecidable: the roles could not be read: {}",
          rolesFailure.getClass().getName());
      return Optional.empty();
    }
    if (assigned == null) {
      logger().warn("webauthn/rule-undecidable: the roles of the account are unknown");
      return Optional.empty();
    }
    Result<EffectiveSecurityKeyRule, String> rule =
        AccountSecurityKeyRules.effectiveRule(evaluator, assigned, hierarchy);
    if (rule instanceof Result.Failure<EffectiveSecurityKeyRule, String> undecided) {
      logger().warn("webauthn/rule-undecidable: {}", undecided.error());
      return Optional.empty();
    }
    return Optional.of(rule.getOrThrow());
  }

  private Optional<SecurityKeyAccountState> stateOf(TenantId tenant, SubjectId subject) {
    try {
      return accountStates.find(tenant, subject, rpId);
    } catch (RuntimeException storeFailure) {
      logger().warn("The account state could not be read ({}); the account reads as having no "
          + "deadline", storeFailure.getClass().getName());
      return Optional.empty();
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

  private AccountKeyStatus statusOf(EffectiveSecurityKeyRule rule, SecondFactorInventory counted,
                                    Optional<Instant> deadline, Instant now) {
    try {
      AccountKeyStatus status = evaluator.statusOf(rule, counted, deadline, now);
      return status == null ? overdue(rule) : status;
    } catch (RuntimeException evaluatorFailure) {
      logger().warn("The status of the account could not be rated ({}); it reads as overdue",
          evaluatorFailure.getClass().getName());
      return rule.isRequired()
          ? overdue(rule)
          : new AccountKeyStatus.NotRequired();
    }
  }

  /** Overdue with nothing counted - the fail-closed reading of a status that is not known. */
  private static AccountKeyStatus overdue(EffectiveSecurityKeyRule rule) {
    return new AccountKeyStatus.EnrolmentOverdue(0, Math.max(1, rule.minimumKeys()));
  }

  private List<SecurityKeySummary> summaries(List<WebAuthnCredentialRecord> keys,
                                             EffectiveSecurityKeyRule rule) {
    return keys.stream()
        .map(key -> SecurityKeySummary.of(key,
            StoreSecondFactorInventorySource.accepts(rule.acceptedKeys(), key)))
        .toList();
  }

  private SecurityKeySummary summaryOf(TenantId tenant, SubjectId subject,
                                       WebAuthnCredentialRecord key) {
    return SecurityKeySummary.of(key, ruleOf(tenant, subject)
        .map(rule -> StoreSecondFactorInventorySource.accepts(rule.acceptedKeys(), key))
        .orElse(false));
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

  /**
   * Informs the change listener; a failing listener is logged. A removal ignores the outcome and
   * is never failed by it; the administrative reset ({@link #notifyChange}) depends on it.
   *
   * @return {@code true} when the listener was told and returned normally
   */
  private boolean notifyListener(TenantId tenant, SubjectId subject, Instant at,
                                 CredentialChangeListener.Cause cause) {
    try {
      String username = usernameResolver.apply(tenant, subject);
      if (username == null || username.isBlank()) {
        logger().warn("webauthn/change-listener-skipped: no user name for subject '{}'",
            LogFieldScrubber.scrub(subject.value()));
        return false;
      }
      // SC002: the tenant of the account, so that one service may serve every tenant
      changeListener.credentialChanged(tenant, username, cause, at);
      return true;
    } catch (RuntimeException listenerFailure) {
      logger().warn("webauthn/change-listener-failed: {}", listenerFailure.getClass().getName());
      return false;
    }
  }

  private <T> Result<T, KeyChangeError> unavailable(String what, RuntimeException failure) {
    logger().warn("webauthn/unavailable: {}: {}", what, failure.getClass().getName());
    return Result.failure(new KeyChangeError.Unavailable());
  }

  /**
   * What a removal must leave behind: the number of active keys the store keeps, and why.
   *
   * @param keepActive       the active keys that must remain, for the atomic store check
   * @param compliant        whether the key counts for the rule
   * @param requiredKey      whether the key is one of the keys that meet the requirement
   * @param compliantActive  the active keys of the account that count for the rule
   * @param minimum          the rule's minimum, at least one
   * @param passwordless     whether the password sign-in of the account is switched off and the
   *                         key is active
   * @param otherActive      the active keys of the account besides the key
   */
  private record Removal(int keepActive, boolean compliant, boolean requiredKey,
                         int compliantActive, int minimum, boolean passwordless,
                         int otherActive) {

    static Removal of(EffectiveSecurityKeyRule rule, WebAuthnCredentialRecord target,
                      List<WebAuthnCredentialRecord> keys, boolean passwordSignInDisabled) {
      boolean compliant = StoreSecondFactorInventorySource.accepts(rule.acceptedKeys(), target);
      int compliantActive = 0;
      int otherActive = 0;
      int otherActiveNotCompliant = 0;
      for (WebAuthnCredentialRecord key : keys) {
        boolean counts = StoreSecondFactorInventorySource.accepts(rule.acceptedKeys(), key);
        boolean other = !key.credentialId().equals(target.credentialId());
        if (counts) {
          compliantActive++;
        }
        if (other && key.usable()) {
          otherActive++;
          if (!counts) {
            otherActiveNotCompliant++;
          }
        }
      }
      boolean requiredKey = rule.isRequired() && rule.offersSecurityKeys() && compliant;
      int keep = 0;
      if (requiredKey) {
        // at least one key of the rule's class stays; the store counts all active keys, so the
        // active keys outside the class are added to the bound (over-refusal under a race,
        // never under-refusal)
        keep = otherActiveNotCompliant + 1;
      }
      boolean passwordless = passwordSignInDisabled && target.usable();
      if (passwordless) {
        keep = Math.max(keep, 1);
      }
      return new Removal(keep, compliant, requiredKey, compliantActive,
          Math.max(1, rule.minimumKeys()), passwordless, otherActive);
    }

    /** @return {@code true} when the key is the last one that meets the requirement */
    boolean lastRequired() {
      return requiredKey && compliantActive <= 1;
    }

    /**
     * @return {@code true} when the key is the last active key of a passwordless account; the
     *     store's atomic count decides again at the removal itself
     */
    boolean lastPasswordless() {
      return passwordless && otherActive == 0;
    }

    KeyChangeError lastRequiredError() {
      return new KeyChangeError.LastRequiredKey(compliantActive, minimum);
    }

    KeyChangeError belowMinimumError() {
      return requiredKey
          ? new KeyChangeError.LastRequiredKey(compliantActive, minimum)
          : new KeyChangeError.LastPasswordlessKey();
    }
  }
}
