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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import com.vaadin.flow.component.Component;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.policy.AccountKeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.HeldSecondFactors;
import eu.jsentinel.jcustos.credential.webauthn.policy.PolicyConflict;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorInventory;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorKind;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyRequirement;
import eu.jsentinel.jcustos.credential.webauthn.requirement.AccountSecurityKeyRules;
import eu.jsentinel.jcustos.credential.webauthn.requirement.SecondFactorInventorySource;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Clock;
import java.time.Instant;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * What {@link LoginView} does once the credentials were verified and the
 * {@code LoginAttemptPolicy} confirmed the attempt (00.86.00, S4a; Architecture-WebAuthn 5.2,
 * 7.1). The answer of {@link LoginView#afterCredentialsVerified()}:
 * <ul>
 *   <li>{@link Complete} - the login completes as it always did: session id rotation,
 *       {@code SessionPolicy}, rotation audit, snapshot, {@code navigateToApp()}. The default,
 *       so a view that does not override the hook behaves exactly as before.</li>
 *   <li>{@link SecondFactorRequired} - the subject the credential check bound is taken out of
 *       the session again, the login waits as a {@link PendingSecondFactor} and the view
 *       navigates to the second-factor view. Nothing is rotated and nothing is bound until a
 *       second factor completes the login through {@link SecondFactorLogin#complete}.</li>
 *   <li>{@link Refused} - the login must not stand although the password was right, for
 *       instance because the security-key rules of the account's roles cannot be merged
 *       (Architecture 4.2: the sign-in fails closed). It is undone like a login the policy
 *       refused afterwards.</li>
 * </ul>
 *
 * <p>The type is neutral: {@code LoginView} knows nothing of security keys or TOTP. The helpers
 * {@link #forAccount(EffectiveSecurityKeyRule, SecondFactorInventory, HeldSecondFactors, Class)},
 * {@link #forAccount(SecurityKeyPolicyEvaluator, SecondFactorInventorySource, TenantId,
 * SubjectId, Set, Class)} and - with the enrolment period of the account (SC004, 00.87.00) -
 * {@link #forAccount(SecurityKeyPolicyEvaluator, SecondFactorInventorySource,
 * SecurityKeyAccountStateStore, String, Clock, TenantId, SubjectId, Set, Class)} translate the
 * security-key policy into an answer.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface LoginContinuation {

  /**
   * The proof methods a second factor can be: {@link ProofMethod#SECURITY_KEY},
   * {@link ProofMethod#TOTP} and {@link ProofMethod#RECOVERY_CODE}.
   */
  Set<ProofMethod> SECOND_FACTORS = Collections.unmodifiableSet(
      EnumSet.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP, ProofMethod.RECOVERY_CODE));

  /**
   * Code of {@link Refused} when the evaluator could not answer, or the inventory of the
   * account could not be read: the login fails closed.
   */
  String SECOND_FACTOR_UNDECIDABLE = "second-factor/undecidable";

  /**
   * Code of {@link Refused} when the account holds a second factor, but none its effective rule
   * accepts after the password - for instance a TOTP credential or a synced passkey after the
   * account received a role with a hardware requirement, a key outside a tightened allow list, or
   * any factor under a passwordless rule (SC001, 00.87.00). The login fails closed instead of
   * dropping the enrolled factor; an administrator restores access with an enrolment link or by
   * adjusting the roles.
   *
   * @since 00.87.00
   */
  String HELD_FACTOR_NOT_ACCEPTED = "second-factor/held-factor-not-accepted";

  /**
   * Code of {@link Refused} when the account holds no second factor at all, its effective rule
   * requires one, and its enrolment period has ended or was never recorded
   * ({@link AccountKeyStatus.EnrolmentOverdue}; Architecture-WebAuthn 5.1, SC004, 00.87.00).
   * The password alone no longer opens a session; an administrator restores access with an
   * enrolment link.
   *
   * @since 00.87.00
   */
  String ENROLMENT_OVERDUE = "webauthn/enrolment-overdue";

  /**
   * Code of {@link Refused} when {@link LoginView#afterCredentialsVerified()} threw or answered
   * {@code null}.
   */
  String CONTINUATION_FAILED = "login/continuation-failed";

  /**
   * Code under which {@link LoginView} undoes a login whose second-factor view could not be
   * shown ({@link LoginView#navigateToSecondFactor(SecondFactorRequired)} threw).
   */
  String SECOND_FACTOR_VIEW_FAILED = "second-factor/view-failed";

  /**
   * The login completes without a second factor - the behaviour of every release before
   * 00.86.00.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Complete() implements LoginContinuation {
  }

  /**
   * The login waits for a second factor.
   *
   * @param view    the route of the second-factor view, usually a subclass of
   *                {@link SecondFactorView}; non-null
   * @param factors the methods the user may complete the login with; a non-empty subset of
   *                {@link #SECOND_FACTORS}, kept in the order of {@link ProofMethod}
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record SecondFactorRequired(Class<? extends Component> view, Set<ProofMethod> factors)
      implements LoginContinuation {

    /**
     * Validates the components and copies the factors.
     *
     * @throws IllegalArgumentException when no factor is given or one is not a second factor
     */
    public SecondFactorRequired {
      Objects.requireNonNull(view, "view must not be null");
      factors = secondFactorsOf(factors);
    }
  }

  /**
   * The login is refused although the credentials were right.
   *
   * @param code a stable code for the log and the audit, never a secret or a user name;
   *             non-blank
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Refused(String code) implements LoginContinuation {

    /** Validates the code. */
    public Refused {
      Objects.requireNonNull(code, "code must not be null");
      if (code.isBlank()) {
        throw new IllegalArgumentException("code must not be blank");
      }
    }
  }

  /**
   * @return {@link Complete}
   */
  static LoginContinuation complete() {
    return new Complete();
  }

  /**
   * @param view    the route of the second-factor view; non-null
   * @param factors the methods offered; see {@link SecondFactorRequired}
   * @return {@link SecondFactorRequired}
   */
  static LoginContinuation secondFactor(Class<? extends Component> view,
                                        Set<ProofMethod> factors) {
    return new SecondFactorRequired(view, factors);
  }

  /**
   * @param code see {@link Refused}
   * @return {@link Refused}
   */
  static LoginContinuation refused(String code) {
    return new Refused(code);
  }

  /**
   * The answer for an account under the security-key policy of 00.86.00, as amended by SC001
   * (00.87.00).
   * <ul>
   *   <li>A {@link SecurityKeyRequirement#DISABLED DISABLED} rule: {@link Complete}.</li>
   *   <li>Otherwise the factors the rule accepts after the password <em>and</em> the account
   *       holds: {@link ProofMethod#SECURITY_KEY} with at least one compliant active key,
   *       {@link ProofMethod#TOTP} with an active TOTP credential; when the rule allows
   *       recovery codes, {@link ProofMethod#RECOVERY_CODE} as well. A rule that is only
   *       {@code OPTIONAL} asks for a factor the account enrolled, too.</li>
   *   <li>An account that holds none of the accepted factors <em>and no other second factor
   *       either</em> ({@code held} reports nothing) completes with the password
   *       ({@link Complete}): during the enrolment period it must be able to sign in and
   *       enrol. The roles that brought a requirement stay withheld then
   *       ({@code WithholdingAuthorizationService}, S5c), because the session holds no proof
   *       of a second factor. This helper does not know the enrolment period; the variant
   *       with {@link SecurityKeyAccountStateStore} refuses such an account once the period
   *       has ended ({@value #ENROLMENT_OVERDUE}, SC004).</li>
   *   <li>An account that holds a second factor the rule does not accept - a TOTP credential
   *       under a hardware requirement, a key outside the rule's key class or allow list, any
   *       factor under a passwordless rule - is {@link Refused} with
   *       {@value #HELD_FACTOR_NOT_ACCEPTED}. The enrolled factor is never silently dropped in
   *       favour of the password alone.</li>
   * </ul>
   *
   * @param rule      the account's effective rule; non-null
   * @param inventory what the account holds of the factors the rule accepts; non-null
   * @param held      every second factor the account holds, whatever the rule accepts; non-null
   * @param view      the route of the second-factor view; non-null
   * @return the continuation; never {@code null}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  static LoginContinuation forAccount(EffectiveSecurityKeyRule rule,
                                      SecondFactorInventory inventory,
                                      HeldSecondFactors held,
                                      Class<? extends Component> view) {
    Objects.requireNonNull(rule, "rule must not be null");
    Objects.requireNonNull(inventory, "inventory must not be null");
    Objects.requireNonNull(held, "held must not be null");
    Objects.requireNonNull(view, "view must not be null");
    if (rule.requirement() == SecurityKeyRequirement.DISABLED) {
      return complete();
    }
    Set<ProofMethod> usable = EnumSet.noneOf(ProofMethod.class);
    if (rule.acceptsSecondFactor(SecondFactorKind.SECURITY_KEY)
        && inventory.compliantActiveKeys() > 0) {
      usable.add(ProofMethod.SECURITY_KEY);
    }
    if (rule.acceptsSecondFactor(SecondFactorKind.TOTP) && inventory.totpActive()) {
      usable.add(ProofMethod.TOTP);
    }
    if (usable.isEmpty()) {
      return held.holdsAny() ? refused(HELD_FACTOR_NOT_ACCEPTED) : complete();
    }
    if (rule.recoveryCodesAllowed()) {
      usable.add(ProofMethod.RECOVERY_CODE);
    }
    return secondFactor(view, usable);
  }

  /**
   * {@link #forAccount(EffectiveSecurityKeyRule, SecondFactorInventory, HeldSecondFactors, Class)}
   * without the view of every held factor. It cannot tell an account without a second factor
   * from one whose factors the rule no longer accepts, so it fails closed and treats the
   * account as holding one ({@link HeldSecondFactors#assumedHeld()}): when no accepted factor is
   * held the answer is {@link Refused} with {@value #HELD_FACTOR_NOT_ACCEPTED}, never
   * {@link Complete} (SC001, 00.87.00 - before, this case completed with the password alone).
   *
   * @param rule      the account's effective rule; non-null
   * @param inventory what the account holds of the factors the rule accepts; non-null
   * @param view      the route of the second-factor view; non-null
   * @return the continuation; never {@code null}
   * @deprecated since 00.87.00: pass what the account holds with
   *     {@link #forAccount(EffectiveSecurityKeyRule, SecondFactorInventory, HeldSecondFactors,
   *     Class)}, or use
   *     {@link #forAccount(SecurityKeyPolicyEvaluator, SecondFactorInventorySource, TenantId,
   *     SubjectId, Set, Class)}
   */
  @Deprecated(since = "00.87.00")
  static LoginContinuation forAccount(EffectiveSecurityKeyRule rule,
                                      SecondFactorInventory inventory,
                                      Class<? extends Component> view) {
    return forAccount(rule, inventory, HeldSecondFactors.assumedHeld(), view);
  }

  /**
   * {@link #forAccount(EffectiveSecurityKeyRule, SecondFactorInventory, HeldSecondFactors, Class)}
   * with the rule merged from the account's roles and every role they imply under the hierarchy
   * registered in {@link JCustosServiceResolver#roleHierarchy()} (SC024, since 00.87.00: before,
   * the assigned roles alone, so a requirement on a role reached only through the hierarchy was
   * missed), the inventory read from {@code inventory}
   * with {@link SecondFactorInventorySource#inventoryOf} and every held factor read with
   * {@link SecondFactorInventorySource#heldFactors}. Fails closed: roles whose rules cannot be
   * merged answer {@link Refused} with the conflict's code ({@code webauthn/policy-conflict} or
   * {@code totp/policy-conflict}); a hierarchy that fails, or an evaluator or an inventory
   * source that throws or answers
   * {@code null} answers {@link Refused} with {@value #SECOND_FACTOR_UNDECIDABLE} - an account
   * that may have enrolled a factor must not sign in without it because its store failed. An
   * account that holds a second factor the merged rule does not accept answers {@link Refused}
   * with {@value #HELD_FACTOR_NOT_ACCEPTED}.
   *
   * <p>A source that does not override {@link SecondFactorInventorySource#heldFactors} (a
   * lambda, for instance) treats every account as holding a factor, so an account without an
   * accepted factor is refused rather than let in for enrolment.
   * {@code StoreSecondFactorInventorySource} overrides it.</p>
   *
   * @param evaluator the evaluator of the policy; non-null
   * @param inventory the source of what the account holds; non-null
   * @param tenant    the account's tenant; non-null
   * @param subject   the account; non-null
   * @param roles     the account's roles; non-null
   * @param view      the route of the second-factor view; non-null
   * @return the continuation; never {@code null}
   */
  static LoginContinuation forAccount(SecurityKeyPolicyEvaluator evaluator,
                                      SecondFactorInventorySource inventory,
                                      TenantId tenant, SubjectId subject, Set<RoleName> roles,
                                      Class<? extends Component> view) {
    Objects.requireNonNull(evaluator, "evaluator must not be null");
    Objects.requireNonNull(inventory, "inventory must not be null");
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(roles, "roles must not be null");
    Objects.requireNonNull(view, "view must not be null");
    try {
      Result<Set<RoleName>, String> closure = withImpliedRoles(roles);
      if (closure.isFailure()) {
        HasLogger.staticLogger().warn("The roles of a login could not be expanded under the role "
            + "hierarchy; the login is refused");
        return refused(SECOND_FACTOR_UNDECIDABLE);
      }
      Result<EffectiveSecurityKeyRule, PolicyConflict> rule =
          evaluator.effectiveRule(closure.getOrThrow());
      if (rule.isFailure()) {
        return refused(rule.fold(ignored -> SECOND_FACTOR_UNDECIDABLE, PolicyConflict::code));
      }
      EffectiveSecurityKeyRule effective = rule.getOrThrow();
      SecondFactorInventory accepted = inventory.inventoryOf(tenant, subject, effective);
      if (accepted == null) {
        return refused(SECOND_FACTOR_UNDECIDABLE);
      }
      HeldSecondFactors held = inventory.heldFactors(tenant, subject);
      if (held == null) {
        return refused(SECOND_FACTOR_UNDECIDABLE);
      }
      LoginContinuation answer = forAccount(effective, accepted, held, view);
      if (answer instanceof Refused(String code) && HELD_FACTOR_NOT_ACCEPTED.equals(code)) {
        HasLogger.staticLogger().warn("A login is refused: the account holds a second factor its "
            + "effective security-key rule (requirement {}, mode {}) does not accept",
            effective.requirement(), effective.mode());
      }
      return answer;
    } catch (RuntimeException undecidable) {
      HasLogger.staticLogger().warn("The second factor of a login could not be decided ({}); the "
          + "login is refused", undecidable.getClass().getName());
      return refused(SECOND_FACTOR_UNDECIDABLE);
    }
  }

  /**
   * {@link #forAccount(SecurityKeyPolicyEvaluator, SecondFactorInventorySource, TenantId,
   * SubjectId, Set, Class)}, which also closes the password window of the first enrolment when
   * the period has ended (Architecture-WebAuthn 5.1, SC004, 00.87.00). Where that helper answers
   * {@link Complete} for an account under a required rule - the account holds no second factor
   * at all - the enrolment deadline is read from {@code deadlines} and the status computed with
   * {@link SecurityKeyPolicyEvaluator#statusOf}; for {@link AccountKeyStatus.EnrolmentOverdue}
   * (the deadline has passed, or none was recorded) the answer is {@link Refused} with
   * {@value #ENROLMENT_OVERDUE}. During the period the login still completes, so the holder can
   * enrol. An account that holds an accepted factor is asked for it as before - also after the
   * period, so the holder who lost one of two keys replaces it in self-service (5.6). A store,
   * evaluator or clock that throws answers {@link Refused} with
   * {@value #SECOND_FACTOR_UNDECIDABLE}.
   *
   * <p>The trade-off of the refusal: the account loses its roles without a requirement as well,
   * until an administrator issues an enrolment link (5.8) or adjusts its roles.</p>
   *
   * @param evaluator the evaluator of the policy; non-null
   * @param inventory the source of what the account holds; non-null
   * @param deadlines the account states with the enrolment deadline; non-null
   * @param rpId      the relying party the account states are kept for; non-blank
   * @param clock     the clock the deadline is compared with; non-null
   * @param tenant    the account's tenant; non-null
   * @param subject   the account; non-null
   * @param roles     the account's roles; non-null
   * @param view      the route of the second-factor view; non-null
   * @return the continuation; never {@code null}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  static LoginContinuation forAccount(SecurityKeyPolicyEvaluator evaluator,
                                      SecondFactorInventorySource inventory,
                                      SecurityKeyAccountStateStore deadlines, String rpId,
                                      Clock clock, TenantId tenant, SubjectId subject,
                                      Set<RoleName> roles, Class<? extends Component> view) {
    Objects.requireNonNull(deadlines, "deadlines must not be null");
    Objects.requireNonNull(rpId, "rpId must not be null");
    if (rpId.isBlank()) {
      throw new IllegalArgumentException("rpId must not be blank");
    }
    Objects.requireNonNull(clock, "clock must not be null");
    LoginContinuation answer = forAccount(evaluator, inventory, tenant, subject, roles, view);
    if (!(answer instanceof Complete)) {
      return answer;
    }
    try {
      EffectiveSecurityKeyRule effective =
          evaluator.effectiveRule(withImpliedRoles(roles).getOrThrow()).getOrThrow();
      if (!effective.isRequired()) {
        return answer;
      }
      SecondFactorInventory accepted = inventory.inventoryOf(tenant, subject, effective);
      Optional<Instant> deadline = deadlines.find(tenant, subject, rpId)
          .flatMap(SecurityKeyAccountState::enrolmentDeadline);
      AccountKeyStatus status = evaluator.statusOf(effective, accepted, deadline, clock.instant());
      if (status instanceof AccountKeyStatus.EnrolmentOverdue) {
        HasLogger.staticLogger().warn("{}: a login is refused - the account holds no second "
            + "factor and its enrolment period has ended", ENROLMENT_OVERDUE);
        return refused(ENROLMENT_OVERDUE);
      }
      return answer;
    } catch (RuntimeException undecidable) {
      HasLogger.staticLogger().warn("The enrolment period of a login could not be decided ({}); "
          + "the login is refused", undecidable.getClass().getName());
      return refused(SECOND_FACTOR_UNDECIDABLE);
    }
  }

  /**
   * The assigned roles and every role they imply under the hierarchy registered in
   * {@link JCustosServiceResolver#roleHierarchy()} (SC024, since 00.87.00): the roles the
   * admission checks grant rights for, so that a requirement on a role reached only through the
   * hierarchy is not missed. The hierarchy is read for every login, so one registered later is
   * used.
   */
  private static Result<Set<RoleName>, String> withImpliedRoles(Set<RoleName> roles) {
    return AccountSecurityKeyRules.impliedRoles(roles, JCustosServiceResolver::roleHierarchy);
  }

  /**
   * Validates and copies a set of second factors.
   *
   * @param factors the factors; non-null, not empty, every element in {@link #SECOND_FACTORS}
   * @return an unmodifiable copy in the order of {@link ProofMethod}
   * @throws IllegalArgumentException when the set is empty or holds another method
   */
  static Set<ProofMethod> secondFactorsOf(Set<ProofMethod> factors) {
    Objects.requireNonNull(factors, "factors must not be null");
    if (factors.isEmpty()) {
      throw new IllegalArgumentException("at least one second factor is required");
    }
    EnumSet<ProofMethod> copy = EnumSet.noneOf(ProofMethod.class);
    for (ProofMethod factor : factors) {
      Objects.requireNonNull(factor, "factors must not contain null");
      if (!SECOND_FACTORS.contains(factor)) {
        throw new IllegalArgumentException(factor + " is not a second factor");
      }
      copy.add(factor);
    }
    return Collections.unmodifiableSet(copy);
  }
}
