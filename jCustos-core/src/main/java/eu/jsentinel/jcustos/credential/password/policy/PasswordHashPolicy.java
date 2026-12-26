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
   *
   * <p>Enforced since 00.87.00 (SL030, CWE-684): {@link DefaultPasswordHashValidator}
   * refuses a stored envelope whose provider is not acceptable, like a wrong
   * password, and the pipeline reports it internally as
   * {@code VERIFICATION_FAILED_PROVIDER_NOT_ACCEPTED}. Until 00.86.00 the answer
   * had no effect on verification; every registered provider verified every
   * envelope that named it.</p>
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
   *
   * <p>Since 00.87.00 (SL030) a stored hash verifies only through a provider in
   * this set; one that is accepted but not preferred still verifies and is
   * reported for a {@code PROVIDER_DEPRECATED} rehash. A policy must therefore
   * list every provider whose stored hashes are to remain verifiable. Leaving a
   * provider out refuses its hashes without removing it from the registry, which
   * is a way to contain a provider that turned out to be faulty (see the
   * provider-compromise playbook).</p>
   *
   * <p>The set applies to every stored hash the pipeline verifies, not only to
   * the credential store: {@code PasswordHistoryService} verifies each retained
   * history entry through the same pipeline, and a refused entry makes the
   * history check indeterminate, so password change and reset of that account
   * are refused (fail-closed) until the entry leaves the history. History entries
   * are never rehashed. Before a provider is left out, check the password history
   * store and the emergency PUKs for hashes of that provider as well.</p>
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

  /**
   * Whether every stored hash must carry a pepper (SL051, CWE-757, CWE-345).
   *
   * <p>With {@code true}, a stored envelope without a pepper key id is refused
   * on verify, like a wrong password, and reported internally as
   * {@code VERIFICATION_FAILED_PEPPER_REQUIRED}; the dummy KDF runs as for
   * every refusal. Without it, the stored envelope decides whether the pepper
   * applies: a hash without one verifies and is reported for a
   * {@code PEPPER_KEY_ROTATED} rehash, so that a store can be migrated after a
   * pepper is introduced &mdash; but then anyone who can write to the
   * credential store without holding the pepper key can plant a hash without
   * a pepper. Switch it on once the store is migrated (see the
   * pepper-compromise playbook). {@code DefaultPasswordHashingService} refuses
   * a policy with this setting when its pepper service has no active key; like
   * the check of {@link #acceptedPepperKeyIds()} it runs once, at construction.</p>
   *
   * <p>"Migrated" covers every store whose hashes this pipeline verifies, not
   * only the credential store: the emergency PUKs and, with
   * {@code withPasswordHistory}, the password history. {@code PasswordHistoryService}
   * verifies every retained entry through the same pipeline and never rehashes
   * one; an entry without a pepper is then refused, the history check becomes
   * indeterminate, and password change ({@code VerificationUnavailable}) and
   * reset ({@code UNAVAILABLE}) of that account fail closed &mdash; the forced
   * reset of the migration included, and the entry never ages out because no new
   * password can be recorded. Scan the history store for entries without a
   * pepper key id and purge them before switching this on; left alone, an entry
   * leaves the history only after {@code retainLast} further password changes
   * made while the setting is still off.</p>
   *
   * <p>Default: {@code false} &mdash; the behaviour of 00.86.00 and earlier.</p>
   *
   * @return {@code true} to refuse stored hashes without a pepper
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default boolean pepperRequired() {
    return false;
  }

  /**
   * Pepper key ids a stored hash may name (SL051, CWE-757).
   *
   * <p>A non-empty set refuses on verify a stored envelope whose pepper key id
   * is not in it, like a wrong password, reported internally as
   * {@code VERIFICATION_FAILED_PEPPER_KEY_NOT_ACCEPTED} &mdash; a retired key
   * can thus be refused without deleting it from the pepper source. An
   * envelope without a pepper is governed by {@link #pepperRequired()} alone.
   * {@code DefaultPasswordHashingService} refuses a policy whose non-empty set
   * does not contain the active key of its pepper service. That check runs once,
   * at construction, against the key that is active then; the shipped pepper
   * services never change their active key, but an own {@code PepperService}
   * whose active key changes at runtime is not checked again and must keep it
   * inside this set.</p>
   *
   * <p>Like {@link #pepperRequired()}, the set also governs the emergency PUKs
   * and the retained entries of the password history: a history entry under a
   * refused key makes the history check indeterminate and blocks password change
   * and reset of the account. Purge or replace such entries before restricting
   * the keys.</p>
   *
   * <p>Default: empty &mdash; no restriction; every key id the pepper service
   * holds is accepted, as in 00.86.00 and earlier.</p>
   *
   * @return the accepted pepper key ids; empty for no restriction
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default Set<String> acceptedPepperKeyIds() {
    return Set.of();
  }
}
