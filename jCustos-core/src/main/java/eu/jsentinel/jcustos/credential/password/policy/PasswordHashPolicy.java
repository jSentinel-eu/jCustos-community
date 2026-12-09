/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.password.policy;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashFormatVersion;

import java.util.Map;
import java.util.Set;

/**
 * Active password-hashing policy.
 *
 * <p>The policy is the single source of truth for which algorithm,
 * provider and parameters are used for newly produced hashes and which
 * envelope shapes are accepted on verify. It also defines the
 * <em>minimum</em> and <em>maximum</em> parameter bounds that the
 * validator enforces before any KDF runs.</p>
 *
 * <p><strong>Defaults within the bounds (SB24, since 00.84.30).</strong>
 * The default parameters of the preferred algorithm must lie inside its
 * minimum and maximum; otherwise the pipeline would write hashes that it
 * later rejects. {@link DefaultPasswordHashPolicy} and
 * {@code DefaultPasswordHashingService} refuse such a policy at construction
 * (see {@link PasswordHashPolicyConsistency}).</p>
 *
 * <p>The policy is intentionally adapter-neutral: it never references
 * Vaadin, HTTP, JPA or specific provider implementations.</p>
 */
public interface PasswordHashPolicy {

  /**
   * Monotonically increasing version of this policy. Stored in every
   * envelope. An envelope with an <em>older</em> version than the active
   * one is reported for a {@code POLICY_VERSION_OUTDATED} rehash.
   *
   * <p>An envelope with a <em>newer</em> version &mdash; written by a node
   * that already runs the next policy, or before a rollback to this one
   * &mdash; is not rehashed. By default it is refused, as before 00.84.30,
   * but since 00.84.30 (SB25) the refusal is reported as its own internal
   * type with a WARN line instead of looking like a wrong password. A policy
   * that sets {@link #rejectNewerPolicyVersions()} to {@code false} verifies
   * it as long as its algorithm is acceptable and its parameters lie within
   * this policy's bounds. Without that, rolling back a version increment
   * locks out every account rehashed in the meantime: where a rollback must
   * stay possible, roll out a version increment in two stages (see the
   * algorithm-compromise playbook).</p>
   */
  int policyVersion();

  /**
   * Envelope wire format the policy emits for new hashes. Older known
   * format versions remain readable but may be flagged for rehash.
   */
  PasswordHashFormatVersion preferredFormatVersion();

  /**
   * Algorithm identifier the policy emits for new hashes.
   */
  String preferredAlgorithm();

  /**
   * Provider identifier the policy emits for new hashes.
   */
  String preferredProviderId();

  /**
   * Returns whether the given algorithm is acceptable for verification
   * under this policy.
   */
  boolean isAlgorithmAcceptable(String algorithm);

  /**
   * Returns whether the given provider identifier is acceptable for
   * verification under this policy.
   */
  boolean isProviderAcceptable(String providerId);

  /**
   * Algorithm identifiers that are still accepted by this policy. The
   * preferred algorithm is always part of this set.
   */
  Set<String> acceptableAlgorithms();

  /**
   * Provider identifiers that are still accepted by this policy. The
   * preferred provider is always part of this set.
   */
  Set<String> acceptableProviderIds();

  /**
   * Default parameters the policy emits when producing a fresh hash
   * with the given algorithm.
   *
   * @throws PasswordHashValidationException if the algorithm is unknown
   *                                          to this policy
   */
  Map<String, String> defaultParameters(String algorithm);

  /**
   * Lower bound for each parameter value of <em>newly written</em> hashes.
   *
   * <p>Since 00.84.30 (SB24) a stored envelope below it still verifies, as
   * long as it is not below the absolute floor of the primitive, and is
   * reported for a rehash (audit event
   * {@code VERIFICATION_SUCCEEDED_BELOW_MINIMUM}), unless
   * {@link #rejectBelowMinimumOnVerify()} is set. Raising a minimum thus
   * migrates the stored hashes on their next successful login instead of
   * locking their accounts out. From 00.75.20 to 00.84.20 the verify path
   * rejected such an envelope as a wrong password.</p>
   *
   * @throws PasswordHashValidationException if the algorithm is unknown
   *                                          to this policy
   */
  Map<String, String> minimumParameters(String algorithm);

  /**
   * Upper bound for each parameter value. Validation rejects envelopes
   * whose parameters exceed these values; this is the primary defence
   * against parameter-driven resource exhaustion (CWE-400).
   *
   * @throws PasswordHashValidationException if the algorithm is unknown
   *                                          to this policy
   */
  Map<String, String> maximumParameters(String algorithm);

  /**
   * Whether a stored envelope whose parameters fall below
   * {@link #minimumParameters(String)} is rejected on verify, like a wrong
   * password, instead of being verified and reported for a rehash (SB24).
   *
   * <p>For operators who deliberately no longer accept weak legacy hashes;
   * the affected accounts then need a password reset. Default:
   * {@code false} &mdash; below-minimum envelopes verify down to the
   * absolute floor of the primitive.</p>
   *
   * @return {@code true} to enforce the minimum on stored envelopes as well
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  default boolean rejectBelowMinimumOnVerify() {
    return false;
  }

  /**
   * Whether a stored envelope whose policy version is higher than
   * {@link #policyVersion()} is refused on verify, like a wrong password
   * (SB25). The pipeline reports such a refusal internally as
   * {@code VERIFICATION_FAILED_NEWER_POLICY_VERSION} and logs both versions
   * at WARN; the public outcome stays {@code INVALID_CREDENTIALS}.
   *
   * <p>Default: {@code true} &mdash; the behaviour of 00.84.20 and earlier,
   * kept for custom implementations as well. Mind that a rollback of a
   * version increment then locks out every account rehashed since.
   * Operators who need such a rollback, or nodes that still run the previous
   * policy during a rolling deployment, return {@code false} on the older
   * nodes: a newer envelope then verifies when its algorithm and parameters
   * satisfy this policy (two-stage roll-out, see the algorithm-compromise
   * playbook). Until 00.84.30 the refusal was unconditional.</p>
   *
   * @return {@code true} to refuse envelopes of a newer policy version
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  default boolean rejectNewerPolicyVersions() {
    return true;
  }

  /**
   * Envelope format versions the operator has explicitly rejected.
   * Envelopes whose {@code formatVersion} appears here fail validation
   * outright; older versions that are <em>not</em> in this set remain
   * verifiable and are flagged for rehash by the rehash engine.
   *
   * <p>Default: empty (no formats explicitly rejected).</p>
   */
  default Set<Integer> rejectedFormatVersions() {
    return Set.of();
  }

  /**
   * Policy versions the operator has explicitly rejected.
   * Envelopes whose {@code policyVersion} appears here fail validation
   * outright; other versions remain verifiable (and are flagged for rehash
   * if they are below the active policy version). Since 00.84.30 (SB25) this
   * set also refuses a single newer version when
   * {@link #rejectNewerPolicyVersions()} is {@code false}.
   *
   * <p>Default: empty (no policy versions explicitly rejected).</p>
   */
  default Set<Integer> rejectedPolicyVersions() {
    return Set.of();
  }
}
