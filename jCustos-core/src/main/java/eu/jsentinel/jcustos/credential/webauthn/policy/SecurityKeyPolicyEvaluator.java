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
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Evaluates a {@link SecurityKeyPolicy}: merges the rules of an account's roles into one
 * {@link EffectiveSecurityKeyRule}, reports the combinations that cannot be merged, and rates
 * an account against its rule (Architecture 4.2 of 00.86.00, open point 9).
 *
 * <p><strong>Merge</strong> ("the strictest wins"):</p>
 * <table>
 *   <caption>How the rules of several roles merge</caption>
 *   <tr><th>Attribute</th><th>Merge</th></tr>
 *   <tr><td>requirement</td><td>{@code REQUIRED} &gt; {@code OPTIONAL} &gt; {@code DISABLED};
 *       a {@code DISABLED} rule contributes nothing else</td></tr>
 *   <tr><td>mode</td><td>intersection of the allowed ways; empty is
 *       {@link PolicyConflict.Reason#MODES_DISJOINT}</td></tr>
 *   <tr><td>key class</td><td>{@code AttestedHardware} &gt; {@code DeviceBound} &gt;
 *       {@code AnyAuthenticator}; two allow lists intersect, empty is
 *       {@link PolicyConflict.Reason#AAGUID_ALLOW_LISTS_DISJOINT}</td></tr>
 *   <tr><td>minimum keys</td><td>maximum; at least two for a hardware requirement</td></tr>
 *   <tr><td>user verification</td><td>required when one rule requires it; always for a
 *       passwordless-only rule</td></tr>
 *   <tr><td>recovery codes</td><td>only when every rule allows them, never for a hardware
 *       requirement</td></tr>
 *   <tr><td>second factors</td><td>intersection, without TOTP for a hardware requirement;
 *       empty while a second factor is demanded after the password is
 *       {@link PolicyConflict.Reason#NO_COMMON_SECOND_FACTOR}</td></tr>
 * </table>
 *
 * <p>Roles without a rule of their own, and an account without roles, take the policy's
 * fallback. A single rule that contradicts the decisions of 00.86.00 (a hardware requirement
 * with TOTP, with recovery codes or with fewer than two keys; a requirement with no factor or
 * without keys) is a conflict wherever it takes part.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface SecurityKeyPolicyEvaluator {

  /**
   * The evaluator shipped with jCustos.
   *
   * @param policy the policy; non-null
   * @return an evaluator of the policy
   */
  static SecurityKeyPolicyEvaluator of(SecurityKeyPolicy policy) {
    return new DefaultSecurityKeyPolicyEvaluator(policy);
  }

  /**
   * @return the policy this evaluator evaluates
   */
  SecurityKeyPolicy policy();

  /**
   * Merges the rules of an account's roles.
   *
   * @param roles the roles of the account; non-null, no {@code null} element; may be empty
   * @return the effective rule, or the conflict that makes the sign-in fail closed
   */
  Result<EffectiveSecurityKeyRule, PolicyConflict> effectiveRule(Set<RoleName> roles);

  /**
   * The start-up check: every combination of the configured rules and the fallback that
   * cannot be merged, reduced to the smallest combinations (a combination that contains a
   * reported one is not reported again). Policies with up to 16 rules (the fallback counted)
   * are checked exhaustively; larger ones in every combination of up to three rules, and
   * {@link #effectiveRule(Set)} still fails closed for a larger conflicting combination.
   *
   * @return the conflicts in a stable order; empty when the policy is consistent
   */
  List<PolicyConflict> conflicts();

  /**
   * Rates an account against its effective rule.
   *
   * <p>Not required: {@link AccountKeyStatus.NotRequired}. The rule is met when the account
   * holds at least the minimum of accepted keys (at least one) while the rule accepts keys, or
   * an active TOTP credential while the rule accepts TOTP after the password:
   * {@link AccountKeyStatus.Satisfied}. Otherwise, before the deadline,
   * {@link AccountKeyStatus.UnderProvisioned} when some keys are there and
   * {@link AccountKeyStatus.EnrolmentPending} when none are; from the deadline on, or without a
   * recorded deadline (fail closed), {@link AccountKeyStatus.EnrolmentOverdue} with the accepted
   * keys the account holds (none when the rule does not count keys).</p>
   *
   * @param rule              the account's effective rule; non-null
   * @param inventory         what the account holds; non-null
   * @param enrolmentDeadline end of the account's enrolment period, when one is recorded;
   *                          non-null
   * @param now               the current instant; non-null
   * @return the status
   */
  AccountKeyStatus statusOf(EffectiveSecurityKeyRule rule, SecondFactorInventory inventory,
                            Optional<Instant> enrolmentDeadline, Instant now);
}
