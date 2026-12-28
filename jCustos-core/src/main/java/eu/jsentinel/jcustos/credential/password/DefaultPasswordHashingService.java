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
package eu.jsentinel.jcustos.credential.password;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.PublicFailureType;
import eu.jsentinel.jcustos.credential.input.PasswordInputPolicy;
import eu.jsentinel.jcustos.credential.input.PasswordInputViolation;
import eu.jsentinel.jcustos.credential.input.PasswordNormalizer;
import eu.jsentinel.jcustos.credential.password.dummy.DummyVerificationContext;
import eu.jsentinel.jcustos.credential.password.dummy.DummyVerificationService;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashFormatException;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashRecord;
import eu.jsentinel.jcustos.credential.password.limiter.KdfBudgetReport;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.limiter.SemaphoreKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pepper.PepperApplicator;
import eu.jsentinel.jcustos.credential.password.pepper.PepperMac;
import eu.jsentinel.jcustos.credential.password.pepper.PepperMacFailure;
import eu.jsentinel.jcustos.credential.password.pepper.PepperReference;
import eu.jsentinel.jcustos.credential.password.pepper.PepperService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperUnavailableException;
import eu.jsentinel.jcustos.credential.password.policy.NewerPolicyVersionException;
import eu.jsentinel.jcustos.credential.password.policy.PepperKeyNotAcceptedException;
import eu.jsentinel.jcustos.credential.password.policy.PepperRequiredException;
import eu.jsentinel.jcustos.credential.password.policy.ProviderNotAcceptedException;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicyConsistency;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashValidationException;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashValidator;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProvider;
import eu.jsentinel.jcustos.credential.password.provider.PasswordHashProviderRegistry;
import eu.jsentinel.jcustos.credential.password.provider.PasswordNotRepresentableException;
import eu.jsentinel.jcustos.credential.password.provider.ResourceEstimate;
import eu.jsentinel.jcustos.credential.password.rehash.RehashDecisionEngine;
import org.slf4j.Logger;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.LongSupplier;

/**
 * Reference {@link PasswordHashingService}.
 *
 * <p>Each {@code verify(...)} call walks the pipeline in this strict
 * order:</p>
 *
 * <ol>
 *   <li><strong>parse</strong> &mdash; decode the envelope through
 *       {@link PasswordHashCodec};</li>
 *   <li><strong>validate</strong> &mdash; gate the envelope through
 *       {@link PasswordHashValidator} (rejects parameters above the
 *       policy's maximum or below the primitive's absolute floor cheaply,
 *       CWE-400; see SB24 below for the policy's minimum);</li>
 *   <li><strong>resolveProvider</strong> &mdash; look up the provider
 *       that produced the envelope (CWE-693);</li>
 *   <li><strong>acquire limiter permit</strong> &mdash; one
 *       {@link KdfExecutionLimiter} permit, weighed with the
 *       {@link ResourceEstimate} of the work to come, covers the rest of
 *       the call, including any dummy KDF taken on failure;</li>
 *   <li><strong>resolvePepper</strong> &mdash; ask the
 *       {@link PepperService} whether it holds the stored pepper key
 *       ({@link PepperService#containsKey(String)}); a key id the
 *       service does not hold (with {@code NoOpPepperService}: every
 *       key id) fails verification through the dummy path rather than
 *       being silently downgraded. Since 00.85.00 the provider receives a
 *       {@link PepperReference} without key bytes, and the tag is computed
 *       by {@link PepperService#mac(String, byte[])} &mdash; on a PKCS#11
 *       token in store mode by the token itself; no key byte leaves the
 *       pepper source;</li>
 *   <li><strong>verify</strong> &mdash; delegate the constant-time
 *       comparison to the provider;</li>
 *   <li><strong>rehashDecision</strong> &mdash; on success, compute
 *       whether the envelope should be transparently upgraded.</li>
 * </ol>
 *
 * <p>Every failure path executes a comparable
 * {@link DummyVerificationService} call before returning so that
 * &quot;user does not exist&quot;, &quot;envelope is malformed&quot;
 * and &quot;provider is missing&quot; collapse onto the same
 * observable timing profile (CWE-203, CWE-208). Every public failure
 * of an evaluated credential collapses onto
 * {@link PublicFailureType#INVALID_CREDENTIALS}; the differentiated
 * {@link InternalAuditEventType} is kept in the result for logs and audit
 * sinks &mdash; see &quot;Observed and logged outcomes&quot; below for who
 * actually receives it.</p>
 *
 * <p><strong>Load shedding is not a wrong password</strong> (JS-SEC-126,
 * CWE-703, CWE-645): when the {@link KdfExecutionLimiter} grants no
 * permit, nothing was evaluated, and the result is
 * {@link PublicFailureType#TEMPORARILY_UNAVAILABLE} with
 * {@link InternalAuditEventType#VERIFICATION_REJECTED_KDF_LIMIT}. Until
 * 00.83.00 it was {@code INVALID_CREDENTIALS}, so a flood of anonymous
 * requests that kept the permits busy made correct logins count as
 * failures and locked the accounts behind them. Callers must not record
 * such a result as a failed attempt; see
 * {@link CredentialVerificationResult#temporarilyUnavailable()}.</p>
 *
 * <p><strong>Verification time floor (SB18, JS-SEC-009, CWE-208, CWE-203,
 * since 00.84.30):</strong> the dummy KDF runs the <em>preferred</em>
 * algorithm under the policy's <em>default</em> parameters, so a stored hash
 * on another algorithm, another provider or older parameters verifies at a
 * different cost. During a lazy migration, or after the KDF parameters were
 * raised, that difference is measurable from outside and separates
 * &quot;existing but unmigrated&quot; from &quot;no such user&quot; &mdash;
 * the very distinction the dummy path exists to hide. Every evaluated
 * verification therefore returns no earlier than a
 * {@link VerificationCostFloor} after its permit was granted; the wait takes
 * place after the permit has been returned. By default the floor is
 * calibrated at construction against every registered provider whose
 * algorithm the policy accepts, under the policy's default parameters; the
 * constructor that takes a {@link VerificationCostFloor} replaces the
 * calibration. A shed verification is not padded. From 00.82.00 to 00.84.20
 * a verification against a non-preferred envelope ran an additional
 * preferred-cost dummy KDF instead; that <em>added</em> a KDF round rather
 * than equalising the cost, made unmigrated accounts slower than every other
 * outcome and left older parameters on the preferred algorithm uncovered.</p>
 *
 * <p><strong>Memory-weighted permits (SB21, CWE-400, CWE-770, since
 * 00.84.30):</strong> the permit is acquired through
 * {@link KdfExecutionLimiter#acquire(ResourceEstimate)} with the cost of the
 * derivation that follows, so a memory-aware limiter bounds the working
 * memory of concurrent memory-hard derivations, not only their number. The
 * three steps before the permit are cheap and bound the parameters to the
 * policy's maximum. A verification weighs the larger of the stored
 * envelope's estimate and the dummy estimate &mdash; the preferred
 * algorithm under the policy's default parameters, computed once at
 * construction &mdash; because a pepper failure under the permit runs the
 * dummy KDF; an envelope rejected before the permit weighs the dummy
 * estimate, and {@link #verifyAgainstNothing(char[])} as well. Until
 * 00.84.30 the permit was a plain count: sixteen concurrent anonymous
 * Argon2id runs of 64&nbsp;MiB each passed the default limiter and could
 * exhaust a small heap.</p>
 *
 * <p><strong>Pepper source unavailable (F26, CWE-703, CWE-636, since
 * 00.85.00):</strong> when the pepper source cannot compute the tag at the
 * moment ({@link PepperMacFailure#UNAVAILABLE}, typically an unreachable
 * PKCS#11 token), nothing was evaluated: verification answers
 * {@link PublicFailureType#TEMPORARILY_UNAVAILABLE} with
 * {@link InternalAuditEventType#VERIFICATION_FAILED_PEPPER_UNAVAILABLE}, so a
 * caller does not count a correct password as a failed attempt, and
 * {@link #hash(char[])} throws {@link PepperUnavailableException} instead of
 * writing a hash. The pipeline records the failure itself, so the outcome
 * holds even for a provider that turns the exception into a provider
 * error. The WARN line under {@code credential/verification-system-failure}
 * is written at most once per second, with the number suppressed in
 * between.</p>
 *
 * <p><strong>The dummy path asks the pepper source too (SC006, CWE-204,
 * CWE-203, CWE-208, since 00.87.00):</strong> with an active pepper key every
 * dummy run &mdash; {@link #verifyAgainstNothing(char[])}, a stored hash
 * rejected before the KDF and a stored hash whose pepper key the source does
 * not hold &mdash; hands the reference of the active key to the
 * {@link DummyVerificationService}, so the source computes one tag, as for a
 * real verification of a peppered hash; a dummy service that ignores the
 * reference is followed by one tag the pipeline requests itself. A stored hash
 * without a pepper key is followed by one discarded tag of the active key as
 * well (decision SC006-D1, option a). During an outage of the source every one
 * of these outcomes is therefore {@link PublicFailureType#TEMPORARILY_UNAVAILABLE}
 * with {@link InternalAuditEventType#VERIFICATION_FAILED_PEPPER_UNAVAILABLE},
 * for a known, an unknown or a damaged account alike, and the round trip of
 * the source is part of every path and of the calibrated
 * {@link VerificationCostFloor}. Until 00.86.00 the dummy path never asked
 * the source: an unknown user answered {@code INVALID_CREDENTIALS} where an
 * existing one answered {@code TEMPORARILY_UNAVAILABLE}, and answered faster
 * by the round trip of an HSM or KMS. Without an active pepper key nothing
 * changes and no tag is requested.</p>
 *
 * <p><strong>Observed and logged outcomes (SB19, CWE-778, CWE-223, since
 * 00.84.30):</strong> every outcome of {@code verify(...)},
 * {@link #verifyAgainstNothing(char[])} and of a shed verification is
 * passed exactly once to the {@link CredentialVerificationObserver} given to
 * the constructor or to {@link #withObserver(CredentialVerificationObserver)}
 * ({@link CredentialVerificationObserver#NONE} by default);
 * an observer that throws is logged as {@code credential/observer-failure}
 * and never breaks the login. Independently of the observer, every
 * <em>system-side</em> failure is logged at WARN as
 * {@code credential/verification-system-failure} with the internal type,
 * provider id, algorithm, pepper key id and provider message, each through
 * {@link LogFieldScrubber#scrub(String)} and never the password or the hash:
 * an undecodable stored hash (not a missing or blank one), an unsupported
 * format version or algorithm, an unknown provider or pepper key, parameters
 * outside the policy, a refused newer policy version (SB25, with both
 * version numbers) and a provider error. These states hang on a stored
 * hash, not on a request, and last for every sign-in of the affected
 * accounts; since 00.87.00 (SC038, CWE-779, decision SC038-D1) their line is
 * therefore throttled per failure type, provider id, pepper key id and, for a
 * newer policy version, the stored version: the first line of each passes at
 * once, then at most one a minute, carrying {@code suppressedSinceLastLine}
 * with the number held back since the previous one; counts per account come
 * from the audit event, not from the log. Until 00.86.00 every such
 * verification wrote a line, so after the removal of a pepper key the log
 * followed the sign-in volume of every peppered account. A shed verification
 * and an unavailable pepper source are logged with the same key, at most
 * once per second with the number suppressed in between. A mismatch and the
 * dummy path are not logged
 * &mdash; their volume follows the attacker, and a log line per unknown
 * user name would enumerate them. A provider's message is kept in
 * {@link CredentialVerificationResult.Failed#diagnostic()}; until 00.84.30
 * it was discarded, and no verification outcome reached any log or audit
 * sink although this class promised the latter.</p>
 *
 * <p><strong>Stored hashes below the policy minimum (SB24, CWE-703, CWE-440,
 * since 00.84.30):</strong> the validate step checks a stored envelope against
 * the policy's maximum, its structure and the primitive's absolute floor, but
 * not against the policy's minimum, which bounds newly written hashes (unless
 * {@link PasswordHashPolicy#rejectBelowMinimumOnVerify()} is set). A hash
 * written under an older, weaker policy therefore verifies; the pipeline then
 * raises {@link InternalAuditEventType#VERIFICATION_SUCCEEDED_BELOW_MINIMUM}
 * through {@link CredentialVerificationObserver#onAuditEvent} and logs it at
 * INFO as {@code credential/verified-below-policy-minimum}, and
 * {@link #needsRehash(String)} answers
 * {@link RehashReason#PARAMETERS_OUTDATED}. From 00.75.20 to 00.84.20 such a
 * hash &mdash; for example scrypt with the pre-00.75.20 default
 * {@code N = 2^15} &mdash; failed as a wrong password, and the rehash R044
 * promised never happened. The constructors also refuse a policy whose
 * default parameters for the preferred algorithm lie outside its own bounds
 * ({@link PasswordHashPolicyConsistency}), since it would write hashes it
 * cannot verify. The event is raised by every verify call, including the
 * password-history check against retained history entries, which are never
 * rehashed; it counts verify calls, not accounts still to be migrated.</p>
 *
 * <p><strong>Stored hashes of a newer policy version (SB25, CWE-693, CWE-703,
 * since 00.84.30):</strong> a stored hash whose policy version is higher than
 * the active one &mdash; written by a node on the next policy, or before a
 * rollback &mdash; is left alone by {@link #needsRehash(String)}. By default
 * ({@link PasswordHashPolicy#rejectNewerPolicyVersions()}) it is refused: the
 * dummy KDF runs as for every refusal, the public outcome stays
 * {@link PublicFailureType#INVALID_CREDENTIALS}, the internal type is
 * {@link InternalAuditEventType#VERIFICATION_FAILED_NEWER_POLICY_VERSION}, and
 * a WARN line names both versions. A policy that sets the switch to
 * {@code false} verifies such a hash when its algorithm and parameters
 * satisfy the active policy, so a rollback of a version increment does not
 * lock out the accounts rehashed in the meantime. Until 00.84.30 every such
 * hash was refused as {@code VERIFICATION_FAILED_INVALID_PARAMETERS}, without
 * a log line, in a way indistinguishable from a wrong password.</p>
 *
 * <p><strong>Providers the policy does not accept (SL030, CWE-684, CWE-1059,
 * since 00.87.00):</strong> a stored hash whose provider is registered but not
 * in {@link PasswordHashPolicy#acceptableProviderIds()} is refused through the
 * dummy KDF as {@link InternalAuditEventType#VERIFICATION_FAILED_PROVIDER_NOT_ACCEPTED},
 * publicly {@link PublicFailureType#INVALID_CREDENTIALS}, with a WARN line; a
 * provider that is not registered stays
 * {@link InternalAuditEventType#VERIFICATION_FAILED_UNKNOWN_PROVIDER}. Until
 * 00.86.00 every registered provider verified the hashes that named it,
 * whatever the policy listed.</p>
 *
 * <p><strong>Required pepper (SL051, CWE-757, CWE-345, since 00.87.00):</strong>
 * without a pepper setting in the policy the stored envelope decides whether
 * the pepper applies, so hashes written before a pepper was introduced keep
 * verifying and are reported for a rehash. A policy with
 * {@link PasswordHashPolicy#pepperRequired()} refuses a stored hash without a
 * pepper as {@link InternalAuditEventType#VERIFICATION_FAILED_PEPPER_REQUIRED},
 * and a non-empty {@link PasswordHashPolicy#acceptedPepperKeyIds()} refuses
 * any other key id as
 * {@link InternalAuditEventType#VERIFICATION_FAILED_PEPPER_KEY_NOT_ACCEPTED};
 * both run the dummy KDF, answer
 * {@link PublicFailureType#INVALID_CREDENTIALS} and log a WARN line. The
 * constructors refuse such a policy when the pepper service has no active key,
 * or when the active key is not among the accepted ones, because every hash
 * the pipeline wrote would then be refused. The check runs once, against the
 * key active at construction; an own {@code PepperService} whose active key
 * changes at runtime is not checked again. The settings apply to every hash
 * this pipeline verifies, so the retained entries of the password history and
 * the emergency PUKs are refused under them too.</p>
 *
 * <h2>Unicode normalisation (since 00.87.00)</h2>
 * <p>The pipeline hashes and verifies the password in the form
 * {@link PasswordNormalizer#normalizedCopy(char[], PasswordInputPolicy)} gives
 * under its {@link #inputPolicy() input policy} - {@link PasswordInputPolicy#defaults()},
 * NFKC, unless {@link #withInputPolicy(PasswordInputPolicy)} set another - so a
 * password set with a precomposed {@code ö} verifies when a client sends
 * {@code o} and a combining diaeresis, and a full-width spelling verifies as
 * its ASCII form (SL045, CWE-176). Up to and including 00.86.00 nothing was
 * normalised, although {@link PasswordInputPolicy} and the standards mappings
 * said so. A hash written then from a password whose normalised form differs
 * keeps verifying: when the two forms differ, both are verified under the one
 * KDF permit, which then weighs two derivations, and a match of the form as
 * entered is reported once by {@link #needsRehash(String)} as
 * {@link RehashReason#INPUT_NOT_NORMALISED}, so the caller rewrites the hash
 * from the normalised form (decision SL045-D2). Both forms always run, and the
 * dummy paths run twice as well, so the duration depends only on the input. A
 * password whose forms do not differ - every ASCII password - costs one
 * derivation as before.</p>
 *
 * <h2>Input the preferred provider cannot hash (since 00.87.00)</h2>
 * <p>{@link #inputViolation(char[])} asks the preferred provider, without a KDF
 * run, whether it can hash a new password in its normalised form - bcrypt
 * cannot take more than 71 UTF-8 bytes, U+0000 or the empty password. The
 * password change and reset services ask before they verify the current
 * password or redeem a link (SL032, CWE-203, CWE-755). {@link #hash(char[])}
 * passes the provider's {@link PasswordNotRepresentableException} on
 * unchanged.</p>
 */
public final class DefaultPasswordHashingService
    implements PasswordHashingService, HasLogger {

  /** Key of the WARN line for a system-side verification failure (SB19). */
  static final String SYSTEM_FAILURE_LOG_KEY = "credential/verification-system-failure";

  /**
   * SC043: key of the WARN line for defaults of the preferred algorithm below the OWASP baseline
   * of the primitive, logged once when the pipeline is built.
   */
  static final String BELOW_OWASP_BASELINE_LOG_KEY = "credential/kdf-below-owasp-baseline";

  /** Key of the INFO line for a verified hash below the policy minimum (SB24). */
  static final String BELOW_MINIMUM_LOG_KEY = "credential/verified-below-policy-minimum";

  private final PasswordHashCodec codec;
  private final PasswordHashValidator validator;
  private final PasswordHashProviderRegistry providerRegistry;
  private final PepperService pepperService;
  private final PasswordHashPolicy policy;
  private final RehashDecisionEngine rehashEngine;
  private final KdfExecutionLimiter limiter;
  private final DummyVerificationService dummyService;
  private final ResourceEstimate dummyEstimate;
  private final VerificationCostFloor costFloor;
  private final CredentialVerificationObserver observer;
  private final PasswordInputPolicy inputPolicy;
  private final RawFormMatches rawFormMatches;
  private final LogSeams logSeams;
  private final ShedLogThrottle shedLogThrottle;
  private final ShedLogThrottle pepperLogThrottle;
  /** SC038: the lines of the system-side failures that hang on a stored hash. */
  private final SystemFailureLogThrottle systemFailureLogThrottle;

  /**
   * Wires the pipeline with a {@link VerificationCostFloor} calibrated
   * against the registered providers and the policy (SB18). Calibration
   * runs a few KDFs per accepted algorithm at construction.
   */
  public DefaultPasswordHashingService(
      PasswordHashCodec codec,
      PasswordHashValidator validator,
      PasswordHashProviderRegistry providerRegistry,
      PepperService pepperService,
      PasswordHashPolicy policy,
      RehashDecisionEngine rehashEngine,
      KdfExecutionLimiter limiter,
      DummyVerificationService dummyService) {
    this(codec, validator, providerRegistry, pepperService, policy, rehashEngine, limiter,
        dummyService, null, true, CredentialVerificationObserver.NONE,
        PasswordInputPolicy.defaults(), new RawFormMatches(), LogSeams.SYSTEM);
  }


  /**
   * Wires the pipeline with an explicit {@link VerificationCostFloor}, which
   * replaces the calibration &mdash; for operators who size the floor
   * themselves and for tests on a controlled clock.
   *
   * @param costFloor the minimum duration of every evaluated verification
   * @since 00.84.30
   */
  public DefaultPasswordHashingService(
      PasswordHashCodec codec,
      PasswordHashValidator validator,
      PasswordHashProviderRegistry providerRegistry,
      PepperService pepperService,
      PasswordHashPolicy policy,
      RehashDecisionEngine rehashEngine,
      KdfExecutionLimiter limiter,
      DummyVerificationService dummyService,
      VerificationCostFloor costFloor) {
    this(codec, validator, providerRegistry, pepperService, policy, rehashEngine, limiter,
        dummyService, Objects.requireNonNull(costFloor, "costFloor"), false,
        CredentialVerificationObserver.NONE, PasswordInputPolicy.defaults(), new RawFormMatches(),
        LogSeams.SYSTEM);
  }

  /**
   * Wires the pipeline with an explicit {@link VerificationCostFloor} and an
   * {@link CredentialVerificationObserver} that receives every verification
   * outcome (SB19).
   *
   * @param costFloor the minimum duration of every evaluated verification
   * @param observer  receives every outcome; {@link CredentialVerificationObserver#NONE}
   *                  for none
   * <p>Experimental like {@link #withObserver(CredentialVerificationObserver)};
   * {@link ExperimentalJCustosApi} does not target constructors.</p>
   *
   * @since 00.84.30
   */
  public DefaultPasswordHashingService(
      PasswordHashCodec codec,
      PasswordHashValidator validator,
      PasswordHashProviderRegistry providerRegistry,
      PepperService pepperService,
      PasswordHashPolicy policy,
      RehashDecisionEngine rehashEngine,
      KdfExecutionLimiter limiter,
      DummyVerificationService dummyService,
      VerificationCostFloor costFloor,
      CredentialVerificationObserver observer) {
    this(codec, validator, providerRegistry, pepperService, policy, rehashEngine, limiter,
        dummyService, Objects.requireNonNull(costFloor, "costFloor"), false, observer,
        PasswordInputPolicy.defaults(), new RawFormMatches(), LogSeams.SYSTEM);
  }

  private DefaultPasswordHashingService(
      PasswordHashCodec codec,
      PasswordHashValidator validator,
      PasswordHashProviderRegistry providerRegistry,
      PepperService pepperService,
      PasswordHashPolicy policy,
      RehashDecisionEngine rehashEngine,
      KdfExecutionLimiter limiter,
      DummyVerificationService dummyService,
      VerificationCostFloor costFloor,
      boolean calibrate,
      CredentialVerificationObserver observer,
      PasswordInputPolicy inputPolicy,
      RawFormMatches rawFormMatches,
      LogSeams logSeams) {
    this.logSeams = Objects.requireNonNull(logSeams, "logSeams");
    this.shedLogThrottle = new ShedLogThrottle(logSeams.nanoClock());
    this.pepperLogThrottle = new ShedLogThrottle(logSeams.nanoClock());
    this.systemFailureLogThrottle = new SystemFailureLogThrottle(logSeams.nanoClock(),
        SystemFailureLogThrottle.PERSISTENT_STATE_INTERVAL);
    this.observer = Objects.requireNonNull(observer, "observer");
    this.inputPolicy = Objects.requireNonNull(inputPolicy, "inputPolicy");
    this.rawFormMatches = Objects.requireNonNull(rawFormMatches, "rawFormMatches");
    this.codec = Objects.requireNonNull(codec, "codec");
    this.validator = Objects.requireNonNull(validator, "validator");
    this.providerRegistry = Objects.requireNonNull(
        providerRegistry, "providerRegistry");
    this.pepperService = Objects.requireNonNull(pepperService, "pepperService");
    this.policy = Objects.requireNonNull(policy, "policy");
    this.rehashEngine = Objects.requireNonNull(rehashEngine, "rehashEngine");
    this.limiter = Objects.requireNonNull(limiter, "limiter");
    this.dummyService = Objects.requireNonNull(dummyService, "dummyService");

    // SB24: a policy that writes hashes it cannot verify is refused up front.
    PasswordHashPolicyConsistency.check(policy).peekFailure(reason -> {
      throw new IllegalStateException(reason);
    });
    // SC043 (CWE-916): defaults and minimum lowered together pass the consistency check; the
    // OWASP baseline of the primitive is reported, never a reason to refuse the start
    validator.baselineAdvisory(policy).ifPresent(advisory -> logger().warn(
        "{}: algorithm={} {}; new hashes are written with these defaults",
        BELOW_OWASP_BASELINE_LOG_KEY, policy.preferredAlgorithm(), advisory));
    // SL051: the same for the pepper - a policy that requires one, or accepts only some keys,
    // would refuse every hash this pipeline writes without a usable active key
    requireUsablePepperKey(policy, pepperService);

    PasswordHashProvider preferred = providerRegistry.resolve(
        policy.preferredProviderId(), policy.preferredAlgorithm())
        .orElseThrow(() -> new IllegalStateException(
            "policy's preferred provider is not registered"));
    if (!preferred.algorithm().equals(policy.preferredAlgorithm())
        || !preferred.providerId().equals(policy.preferredProviderId())) {
      throw new IllegalStateException(
          "preferred provider does not advertise the preferred algorithm");
    }
    this.dummyEstimate = preferredEstimate(preferred);
    this.costFloor = calibrate
        ? VerificationCostFloor.calibrate(providerRegistry, policy, codec,
            calibrationPepper())
        : costFloor;
  }

  /**
   * SL051: refuses a policy whose pepper settings the pepper service cannot satisfy for new
   * hashes - one that requires a pepper while the service has no active key, or one whose
   * non-empty set of accepted key ids does not contain the active key. Either way every hash
   * this pipeline writes would be refused on its next verification. The check runs once, here:
   * the shipped pepper services never change their active key, but an own PepperService whose
   * active key changes at runtime is not checked again.
   */
  private static void requireUsablePepperKey(
      PasswordHashPolicy policy, PepperService pepperService) {
    Set<String> accepted = policy.acceptedPepperKeyIds();
    if (!policy.pepperRequired() && accepted.isEmpty()) {
      // no pepper setting: the pipeline behaves as before 00.87.00
      return;
    }
    Optional<String> activeKey = pepperService.activeKeyId();
    if (policy.pepperRequired() && (activeKey == null || activeKey.isEmpty())) {
      throw new IllegalStateException(
          "policy requires a pepper but the pepper service has no active key");
    }
    if (activeKey != null && activeKey.isPresent() && !accepted.isEmpty()
        && !accepted.contains(activeKey.get())) {
      throw new IllegalStateException(
          "the active pepper key is not among the pepper key ids the policy accepts");
    }
  }

  /**
   * SC006: the floor is measured with the tag of the active pepper key, so it
   * covers the round trip of the pepper source. A source that cannot be asked
   * at construction calibrates without a pepper; the floor reports that.
   */
  private Optional<PepperReference> calibrationPepper() {
    try {
      return dummyPepperMac().map(TrackedPepperMac::reference);
    } catch (RuntimeException sourceFailure) {
      HasLogger.staticLogger().warn(
          "credential/verification-floor-pepper-uncalibrated: the pepper source could not be"
              + " asked for its active key: {}", sourceFailure.getClass().getName());
      return Optional.empty();
    }
  }

  /**
   * The same pipeline &mdash; same providers, policy, limiter and the floor
   * this one already calibrated &mdash; reporting every verification outcome
   * to {@code observer} (SB19). This pipeline is left unchanged. Use it to
   * attach an observer to a pipeline built by
   * {@link PasswordHashingServices} without a second calibration.
   *
   * @param observer receives every outcome; {@link CredentialVerificationObserver#NONE}
   *                 for none
   * @return a pipeline that reports to {@code observer}
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public DefaultPasswordHashingService withObserver(CredentialVerificationObserver observer) {
    return new DefaultPasswordHashingService(codec, validator, providerRegistry, pepperService,
        policy, rehashEngine, limiter, dummyService, costFloor, false, observer, inputPolicy,
        rawFormMatches, logSeams);
  }

  /**
   * The same pipeline &mdash; same providers, policy, limiter, observer and
   * floor &mdash; normalising passwords under {@code inputPolicy} instead of
   * {@link PasswordInputPolicy#defaults()} (SL045, CWE-176). Pass the policy
   * that the password change and reset services validate with, so that the
   * form that is measured is the form that is hashed. A policy with
   * {@link PasswordInputPolicy#unicodeNormalisationEnabled()} {@code false}
   * hashes and verifies passwords as they are entered, as every pipeline did
   * up to and including 00.86.00. This pipeline is left unchanged.
   *
   * @param inputPolicy the policy whose normalisation applies; non-null
   * @return a pipeline that normalises under {@code inputPolicy}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public DefaultPasswordHashingService withInputPolicy(PasswordInputPolicy inputPolicy) {
    return new DefaultPasswordHashingService(codec, validator, providerRegistry, pepperService,
        policy, rehashEngine, limiter, dummyService, costFloor, false, observer,
        Objects.requireNonNull(inputPolicy, "inputPolicy"), rawFormMatches, logSeams);
  }

  /**
   * Test seam (SC038): the same pipeline with the clock of its log throttles and the logger
   * its lines go to. {@code logger} {@code null} keeps the class logger.
   */
  DefaultPasswordHashingService withLogSeams(LongSupplier nanoClock, Logger logger) {
    return new DefaultPasswordHashingService(codec, validator, providerRegistry, pepperService,
        policy, rehashEngine, limiter, dummyService, costFloor, false, observer, inputPolicy,
        rawFormMatches, new LogSeams(nanoClock, logger));
  }

  @Override
  public Logger logger() {
    return logSeams.logger() != null ? logSeams.logger() : HasLogger.super.logger();
  }

  /**
   * The input policy whose Unicode normalisation this pipeline applies before
   * it hashes or verifies a password (SL045).
   *
   * @return the input policy; {@link PasswordInputPolicy#defaults()} unless
   *         {@link #withInputPolicy(PasswordInputPolicy)} set another
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public PasswordInputPolicy inputPolicy() {
    return inputPolicy;
  }

  @Override
  public PasswordHashResult hash(char[] password) {
    Objects.requireNonNull(password, "password");
    // SL045 (CWE-176): the normalised form is what is stored, so equivalent spellings verify.
    char[] hashed = PasswordNormalizer.normalizedCopy(password, inputPolicy);
    try {
      return hashNormalized(hashed);
    } finally {
      Arrays.fill(hashed, '\0');
    }
  }

  /**
   * SL032 (CWE-203, CWE-755): asks the preferred provider, with the password in
   * the normalised form {@link #hash(char[])} would hand it. A check that fails
   * is logged and reported as "no violation"; {@code hash} then still refuses
   * the password, through a {@link PasswordNotRepresentableException} the
   * callers of the library catch.
   */
  @Override
  public Optional<PasswordInputViolation> inputViolation(char[] password) {
    Objects.requireNonNull(password, "password");
    Optional<PasswordHashProvider> provider = providerRegistry
        .resolve(policy.preferredProviderId(), policy.preferredAlgorithm());
    if (provider.isEmpty()) {
      return Optional.empty();
    }
    char[] hashed = PasswordNormalizer.normalizedCopy(password, inputPolicy);
    try {
      return Objects.requireNonNull(provider.get().inputViolation(hashed), "inputViolation");
    } catch (RuntimeException checkFailure) {
      logger().warn("credential/input-check-failed: provider {} could not check a new"
              + " password: {}", LogFieldScrubber.scrub(provider.get().providerId()),
          checkFailure.getClass().getName());
      return Optional.empty();
    } finally {
      Arrays.fill(hashed, '\0');
    }
  }

  private PasswordHashResult hashNormalized(char[] password) {
    PasswordHashProvider provider = providerRegistry
        .resolve(policy.preferredProviderId(), policy.preferredAlgorithm())
        .orElseThrow(() -> new IllegalStateException(
            "preferred provider disappeared after construction"));
    Optional<TrackedPepperMac> activeMac = activePepperMac();
    Optional<PepperReference> pepper = activeMac.map(TrackedPepperMac::reference);
    Optional<KdfExecutionLimiter.Lease> lease = limiter.acquire(preferredEstimate(provider));
    if (lease.isEmpty()) {
      throw new KdfLimitExceededException();
    }
    try (KdfExecutionLimiter.Lease l = lease.get()) {
      PasswordHashResult result;
      try {
        result = provider.hash(password, policy, pepper);
      } catch (PepperUnavailableException unavailable) {
        throw unavailable;
      } catch (RuntimeException failure) {
        // F26: a provider that wrapped the pepper failure must not hide an unreachable token
        if (activeMac.map(TrackedPepperMac::unavailable).orElse(false)) {
          throw new PepperUnavailableException();
        }
        // RF09: a recorded tag failure (unknown key, refused key, tag of the wrong length)
        // surfaces the same way whatever exception the provider wrapped it in
        if (activeMac.isPresent() && activeMac.get().failure() != null) {
          throw new IllegalStateException(
              "the pepper tag of the new hash could not be computed", failure);
        }
        throw failure;
      }
      if (activeMac.isPresent() && activeMac.get().failure() != null) {
        // the provider swallowed a failed tag and still produced a hash: never hand it out
        if (activeMac.get().unavailable()) {
          throw new PepperUnavailableException();
        }
        throw new IllegalStateException("the pepper tag of the new hash could not be computed");
      }
      return result;
    }
  }

  @Override
  public CredentialVerificationResult verify(
      char[] password, String encodedHash) {
    Objects.requireNonNull(password, "password");
    // SL045 (CWE-176): the normalised form first; the form as entered as well when the two
    // differ, because every hash up to 00.86.00 was derived from the form as entered.
    char[] normalized = PasswordNormalizer.normalizedCopy(password, inputPolicy);
    try {
      return verifyForms(normalized,
          Arrays.equals(normalized, password) ? null : password, encodedHash);
    } finally {
      Arrays.fill(normalized, '\0');
    }
  }

  /**
   * The verification pipeline for one or two forms of the password.
   *
   * @param normalized the normalised form; always evaluated
   * @param asEntered  the form as entered when it differs from {@code normalized},
   *                   otherwise {@code null}
   */
  private CredentialVerificationResult verifyForms(
      char[] normalized, char[] asEntered, String encodedHash) {
    // SB21: decode, validate and resolve first - all cheap, no KDF - so the
    // permit can be weighed with the cost of what follows.
    PreparedVerification prepared = prepare(encodedHash);
    // SL045-D2: two forms run two KDFs under the one lease, which weighs both.
    ResourceEstimate estimate = asEntered == null
        ? prepared.estimate()
        : twice(prepared.estimate());
    Optional<KdfExecutionLimiter.Lease> lease = limiter.acquire(estimate);
    if (lease.isEmpty()) {
      return report(shed(), Optional.empty(), true);
    }
    // SB18: every evaluated outcome takes at least the floor; the wait starts
    // only once the lease is closed, so it holds no limiter capacity.
    long start = costFloor.start();
    try {
      CredentialVerificationResult result;
      try (KdfExecutionLimiter.Lease l = lease.get()) {
        result = switch (prepared) {
          case PreparedVerification.Rejected rejected ->
              dummyForms(normalized, asEntered, rejected.context(), rejected.event());
          case PreparedVerification.Ready ready ->
              verifyReadyForms(normalized, asEntered, ready, encodedHash);
        };
      }
      // SB19: logged and observed after the lease is returned, inside the floor.
      report(result, prepared.envelope(),
          encodedHash != null && !encodedHash.isBlank());
      // SB24: a stored hash below the policy minimum verified; make the
      // pending migration visible. No KDF runs here.
      if (result instanceof CredentialVerificationResult.Verified verified
          && prepared instanceof PreparedVerification.Ready ready
          && !meetsPolicyMinimum(ready.record().envelope())) {
        reportBelowMinimum(verified);
      }
      return result;
    } finally {
      costFloor.awaitFloor(start);
    }
  }

  /**
   * SL045-D2 (CWE-176, CWE-208): the real verification of one or both forms. With
   * two forms both always run, so the duration depends on the input and not on
   * which form the stored hash was derived from. The normalised form wins; a match
   * of the form as entered only is a hash written before 00.87.00, which
   * {@link #needsRehash(String)} then reports once as
   * {@link RehashReason#INPUT_NOT_NORMALISED}. A first run that could not be
   * carried out - a pepper source that is down - ends the attempt.
   */
  private CredentialVerificationResult verifyReadyForms(
      char[] normalized, char[] asEntered, PreparedVerification.Ready ready,
      String encodedHash) {
    CredentialVerificationResult first =
        verifyUnderLease(normalized, ready.record(), ready.provider());
    if (asEntered == null || first.temporarilyUnavailable()) {
      return first;
    }
    CredentialVerificationResult second =
        verifyUnderLease(asEntered, ready.record(), ready.provider());
    if (first instanceof CredentialVerificationResult.Verified) {
      return first;
    }
    if (second instanceof CredentialVerificationResult.Verified) {
      // keyed by the caller's string, which is what needsRehash receives
      rawFormMatches.remember(encodedHash);
      return second;
    }
    // "could not tell" for the form as entered is no mismatch (JS-SEC-126, CWE-636)
    return second.temporarilyUnavailable() ? second : first;
  }

  /**
   * SL045-D2 (CWE-203, CWE-208): the dummy KDF once per form, so that a password
   * whose normalised form differs costs as much for an unknown user or a damaged
   * hash as for a real one - otherwise such a password would enumerate accounts.
   */
  private CredentialVerificationResult.Failed dummyForms(
      char[] normalized, char[] asEntered, DummyVerificationContext context,
      InternalAuditEventType event) {
    CredentialVerificationResult.Failed first = dummyUnderLease(normalized, context, event);
    if (asEntered == null || first.temporarilyUnavailable()) {
      return first;
    }
    CredentialVerificationResult.Failed second = dummyUnderLease(asEntered, context, event);
    return second.temporarilyUnavailable() ? second : first;
  }

  @Override
  public CredentialVerificationResult verifyAgainstNothing(char[] password) {
    Objects.requireNonNull(password, "password");
    char[] normalized = PasswordNormalizer.normalizedCopy(password, inputPolicy);
    char[] asEntered = Arrays.equals(normalized, password) ? null : password;
    try {
      Optional<KdfExecutionLimiter.Lease> lease =
          limiter.acquire(asEntered == null ? dummyEstimate : twice(dummyEstimate));
      if (lease.isEmpty()) {
        return report(shed(), Optional.empty(), false);
      }
      long start = costFloor.start();
      try {
        CredentialVerificationResult.Failed result;
        try (KdfExecutionLimiter.Lease l = lease.get()) {
          result = dummyForms(normalized, asEntered, DummyVerificationContext.UNKNOWN_USER,
              InternalAuditEventType.VERIFICATION_DUMMY_PATH);
        }
        return report(result, Optional.empty(), false);
      } finally {
        costFloor.awaitFloor(start);
      }
    } finally {
      Arrays.fill(normalized, '\0');
    }
  }

  @Override
  public RehashDecision needsRehash(String encodedHash) {
    if (encodedHash == null) {
      return RehashDecision.NotRequired.INSTANCE;
    }
    // SL045-D2: verified only in the form as entered - rewrite it from the normalised form.
    if (rawFormMatches.consume(encodedHash)) {
      return new RehashDecision.Required(
          RehashReason.INPUT_NOT_NORMALISED, policy.policyVersion());
    }
    try {
      PasswordHashRecord record = codec.decode(encodedHash);
      RehashDecision decision = rehashEngine.decide(
          record.envelope(), policy, pepperService.activeKeyId(),
          providerHint(record.envelope()));
      // SB24: the engine compares with the defaults, which lie inside the
      // bounds; a parameter it does not compare (a salt length, say) can still
      // fall below the minimum and must be rehashed as well.
      if (decision instanceof RehashDecision.NotRequired
          && !meetsPolicyMinimum(record.envelope())) {
        return new RehashDecision.Required(
            RehashReason.PARAMETERS_OUTDATED, policy.policyVersion());
      }
      return decision;
    } catch (PasswordHashFormatException e) {
      return RehashDecision.NotRequired.INSTANCE;
    }
  }

  /**
   * SB24: whether the envelope reaches the policy's minimum. A validator that
   * fails here is logged and treated as "meets", because this runs after a
   * successful login and must not break it.
   */
  private boolean meetsPolicyMinimum(PasswordHashEnvelope envelope) {
    try {
      return validator.meetsPolicyMinimum(envelope, policy);
    } catch (RuntimeException checkFailure) {
      logger().warn("credential/minimum-check-failed: the policy minimum of a stored hash"
              + " could not be checked for algorithm {}: {}",
          LogFieldScrubber.scrub(envelope.algorithm()), checkFailure.getClass().getName());
      return true;
    }
  }

  /**
   * SB24: logs a verified hash below the policy minimum at INFO and passes
   * {@link InternalAuditEventType#VERIFICATION_SUCCEEDED_BELOW_MINIMUM} to the
   * observer. An observer that throws cannot break the login.
   */
  private void reportBelowMinimum(CredentialVerificationResult.Verified verified) {
    InternalAuditEventType type = InternalAuditEventType.VERIFICATION_SUCCEEDED_BELOW_MINIMUM;
    logger().info("{}: type={} providerId={} algorithm={} policyVersion={}",
        BELOW_MINIMUM_LOG_KEY, type,
        LogFieldScrubber.scrub(verified.providerId()),
        LogFieldScrubber.scrub(verified.algorithm()),
        verified.policyVersion());
    try {
      observer.onAuditEvent(type, verified);
    } catch (RuntimeException observerFailure) {
      logger().warn("credential/observer-failure: observer {} failed on audit event {}: {}",
          LogFieldScrubber.scrub(observer.getClass().getName()), type,
          observerFailure.getClass().getName());
    }
  }

  /**
   * JS-SEC-133 (CWE-327, CWE-521): the rehash reason the envelope's own provider reports,
   * whatever the policy's defaults say - so a legacy bcrypt hash is rehashed under a policy
   * whose bcrypt defaults were assembled without {@code term=1}. A provider that is not
   * registered reports nothing; a hint that fails is logged and treated as none, because
   * {@code needsRehash} runs after a successful login and must not break it.
   */
  private Optional<RehashReason> providerHint(PasswordHashEnvelope envelope) {
    try {
      return providerRegistry.resolve(envelope.providerId(), envelope.algorithm())
          .flatMap(provider -> provider.rehashHint(envelope));
    } catch (RuntimeException hintFailure) {
      HasLogger.staticLogger().warn(
          "credential/rehash-hint-failed: provider {} could not assess a stored hash: {}",
          LogFieldScrubber.scrub(envelope.providerId()), hintFailure.getClass().getName());
      return Optional.empty();
    }
  }

  /**
   * The floor every evaluated verification is padded to (SB18) &mdash;
   * calibrated at construction unless one was passed in. Not part of
   * {@link PasswordHashingService}.
   *
   * @return the floor of this pipeline
   * @since 00.84.30
   */
  public VerificationCostFloor verificationCostFloor() {
    return costFloor;
  }

  /**
   * How the limiter's budget fits the preferred derivation and the
   * heap of this JVM (SB21). Read by the DX bootstrap, which reports
   * {@code credentials/kdf-budget-exceeds-heap}; not part of
   * {@link PasswordHashingService}.
   *
   * @return the report when the limiter is a
   *         {@link SemaphoreKdfExecutionLimiter}, whose budget is known;
   *         empty for any other limiter
   * @since 00.84.30
   */
  public Optional<KdfBudgetReport> kdfBudgetReport() {
    if (limiter instanceof SemaphoreKdfExecutionLimiter semaphoreLimiter) {
      return Optional.of(KdfBudgetReport.of(semaphoreLimiter.budget(), dummyEstimate));
    }
    return Optional.empty();
  }

  /**
   * The cheap steps before the permit: decode, validate, resolve the
   * provider. A failure here is carried to the lease, where the dummy KDF
   * runs as before, so every path keeps the same observable profile
   * (CWE-203, CWE-208).
   */
  private PreparedVerification prepare(String encodedHash) {
    if (encodedHash == null) {
      return rejected(DummyVerificationContext.ENVELOPE_DECODE_ERROR,
          InternalAuditEventType.VERIFICATION_FAILED_DECODE_ERROR);
    }

    PasswordHashRecord record;
    try {
      record = codec.decode(encodedHash);
    } catch (PasswordHashFormatException e) {
      return rejected(DummyVerificationContext.ENVELOPE_DECODE_ERROR,
          InternalAuditEventType.VERIFICATION_FAILED_DECODE_ERROR);
    }

    PasswordHashEnvelope envelope = record.envelope();

    try {
      validator.validate(envelope, policy);
    } catch (NewerPolicyVersionException e) {
      // SB25: distinguishable from damaged parameters; same dummy path
      return rejected(DummyVerificationContext.ENVELOPE_VALIDATION_ERROR,
          InternalAuditEventType.VERIFICATION_FAILED_NEWER_POLICY_VERSION, envelope);
    } catch (ProviderNotAcceptedException e) {
      // SL030: a provider that is not registered at all stays an unknown provider, as
      // before 00.87.00; a registered one the policy no longer lists is refused as such
      InternalAuditEventType event = providerRegistry
          .resolve(envelope.providerId(), envelope.algorithm()).isEmpty()
          ? InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PROVIDER
          : InternalAuditEventType.VERIFICATION_FAILED_PROVIDER_NOT_ACCEPTED;
      DummyVerificationContext context =
          event == InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PROVIDER
              ? DummyVerificationContext.PROVIDER_MISSING
              : DummyVerificationContext.ENVELOPE_VALIDATION_ERROR;
      return rejected(context, event, envelope);
    } catch (PepperRequiredException e) {
      // SL051: the policy, not the stored envelope, decides whether the pepper applies
      return rejected(DummyVerificationContext.PEPPER_NOT_ACCEPTED,
          InternalAuditEventType.VERIFICATION_FAILED_PEPPER_REQUIRED, envelope);
    } catch (PepperKeyNotAcceptedException e) {
      return rejected(DummyVerificationContext.PEPPER_NOT_ACCEPTED,
          InternalAuditEventType.VERIFICATION_FAILED_PEPPER_KEY_NOT_ACCEPTED, envelope);
    } catch (PasswordHashValidationException e) {
      return rejected(DummyVerificationContext.ENVELOPE_VALIDATION_ERROR,
          InternalAuditEventType.VERIFICATION_FAILED_INVALID_PARAMETERS, envelope);
    }

    Optional<PasswordHashProvider> resolvedProvider = providerRegistry
        .resolve(envelope.providerId(), envelope.algorithm());
    if (resolvedProvider.isEmpty()) {
      return rejected(DummyVerificationContext.PROVIDER_MISSING,
          InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PROVIDER, envelope);
    }
    PasswordHashProvider provider = resolvedProvider.get();
    // A pepper failure under the lease runs the dummy KDF instead of the
    // provider's, so the permit weighs at least the dummy estimate.
    ResourceEstimate estimate = larger(
        estimateOf(provider, envelope.parameters()), dummyEstimate);
    return new PreparedVerification.Ready(record, provider, estimate);
  }

  private PreparedVerification rejected(
      DummyVerificationContext context, InternalAuditEventType event) {
    return new PreparedVerification.Rejected(context, event, dummyEstimate, Optional.empty());
  }

  private PreparedVerification rejected(
      DummyVerificationContext context, InternalAuditEventType event,
      PasswordHashEnvelope envelope) {
    return new PreparedVerification.Rejected(context, event, dummyEstimate,
        Optional.of(envelope));
  }

  /**
   * SB19 (CWE-778, CWE-223): logs a system-side failure, passes the outcome
   * to the observer and returns it unchanged. An observer that throws cannot
   * break the verification.
   *
   * @param envelope         the decoded stored envelope, when there was one
   * @param storedHashGiven  whether a non-blank stored hash was supplied; a
   *                         decode error without one is the caller's missing
   *                         account, not a damaged hash, and is not logged
   */
  private CredentialVerificationResult report(
      CredentialVerificationResult result, Optional<PasswordHashEnvelope> envelope,
      boolean storedHashGiven) {
    logOutcome(result, envelope, storedHashGiven);
    try {
      observer.onOutcome(result);
    } catch (RuntimeException observerFailure) {
      // never let an observer break the login, but say that it failed
      logger().warn("credential/observer-failure: observer {} failed on a verification outcome: {}",
          LogFieldScrubber.scrub(observer.getClass().getName()),
          observerFailure.getClass().getName());
    }
    return result;
  }

  private void logOutcome(
      CredentialVerificationResult result, Optional<PasswordHashEnvelope> envelope,
      boolean storedHashGiven) {
    if (!(result instanceof CredentialVerificationResult.Failed failed)) {
      return;
    }
    InternalAuditEventType type = failed.internalAuditEventType();
    switch (type) {
      case VERIFICATION_REJECTED_KDF_LIMIT -> {
        long suppressed = shedLogThrottle.tryAcquire();
        if (suppressed != ShedLogThrottle.SUPPRESSED) {
          logger().warn("{}: type={} suppressedSinceLastLine={}",
              SYSTEM_FAILURE_LOG_KEY, type, suppressed);
        }
      }
      case VERIFICATION_FAILED_PEPPER_UNAVAILABLE -> {
        long suppressed = pepperLogThrottle.tryAcquire();
        if (suppressed != ShedLogThrottle.SUPPRESSED) {
          logger().warn("{}: type={} pepperKeyId={} suppressedSinceLastLine={}",
              SYSTEM_FAILURE_LOG_KEY, type,
              LogFieldScrubber.scrub(
                  envelope.flatMap(PasswordHashEnvelope::pepperKeyId).orElse("-")),
              suppressed);
        }
      }
      case VERIFICATION_FAILED_DECODE_ERROR -> {
        if (storedHashGiven) {
          logSystemFailure(failed, envelope);
        }
      }
      case VERIFICATION_FAILED_UNSUPPORTED_FORMAT_VERSION,
           VERIFICATION_FAILED_UNSUPPORTED_ALGORITHM,
           VERIFICATION_FAILED_UNKNOWN_PROVIDER,
           VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY,
           VERIFICATION_FAILED_INVALID_PARAMETERS,
           VERIFICATION_FAILED_PROVIDER_ERROR,
           VERIFICATION_FAILED_PROVIDER_NOT_ACCEPTED,
           VERIFICATION_FAILED_PEPPER_REQUIRED,
           VERIFICATION_FAILED_PEPPER_KEY_NOT_ACCEPTED -> logSystemFailure(failed, envelope);
      case VERIFICATION_FAILED_NEWER_POLICY_VERSION -> logNewerPolicyVersion(failed, envelope);
      // a mismatch and the dummy path follow the attacker's volume and would
      // enumerate user names; success is not a failure
      default -> { }
    }
  }

  /**
   * SC038 (CWE-779): throttled per type, provider id and pepper key id - the first line of
   * each passes at once, then at most one per
   * {@link SystemFailureLogThrottle#PERSISTENT_STATE_INTERVAL} with the number suppressed.
   */
  private void logSystemFailure(
      CredentialVerificationResult.Failed failed, Optional<PasswordHashEnvelope> envelope) {
    String providerId =
        LogFieldScrubber.scrub(envelope.map(PasswordHashEnvelope::providerId).orElse("-"));
    String pepperKeyId =
        LogFieldScrubber.scrub(envelope.flatMap(PasswordHashEnvelope::pepperKeyId).orElse("-"));
    long suppressed = systemFailureLogThrottle.tryAcquire(new SystemFailureLogThrottle.Key(
        failed.internalAuditEventType(), providerId, pepperKeyId, "-"));
    if (suppressed == ShedLogThrottle.SUPPRESSED) {
      return;
    }
    logger().warn("{}: type={} providerId={} algorithm={} pepperKeyId={} message={}"
            + " suppressedSinceLastLine={}",
        SYSTEM_FAILURE_LOG_KEY,
        failed.internalAuditEventType(),
        providerId,
        LogFieldScrubber.scrub(envelope.map(PasswordHashEnvelope::algorithm).orElse("-")),
        pepperKeyId,
        LogFieldScrubber.scrub(failed.diagnostic().orElse("-")),
        suppressed);
  }

  /**
   * SB25: names the stored and the active policy version, so the operator can
   * see a rollback or a rolling deployment at work instead of a wave of
   * apparently wrong passwords. No hash, salt or user data.
   */
  private void logNewerPolicyVersion(
      CredentialVerificationResult.Failed failed, Optional<PasswordHashEnvelope> envelope) {
    String envelopeVersion = envelope.map(e -> Integer.toString(e.policyVersion())).orElse("-");
    String providerId =
        LogFieldScrubber.scrub(envelope.map(PasswordHashEnvelope::providerId).orElse("-"));
    // SC038: throttled per stored version and provider like the other system-side failures
    long suppressed = systemFailureLogThrottle.tryAcquire(new SystemFailureLogThrottle.Key(
        failed.internalAuditEventType(), providerId, "-", envelopeVersion));
    if (suppressed == ShedLogThrottle.SUPPRESSED) {
      return;
    }
    logger().warn("{}: type={} envelopePolicyVersion={} activePolicyVersion={}"
            + " providerId={} algorithm={} suppressedSinceLastLine={}",
        SYSTEM_FAILURE_LOG_KEY,
        failed.internalAuditEventType(),
        envelopeVersion,
        policy.policyVersion(),
        providerId,
        LogFieldScrubber.scrub(envelope.map(PasswordHashEnvelope::algorithm).orElse("-")),
        suppressed);
  }

  /**
   * SC038: the seams of the log lines - the monotonic clock of the throttles and, in tests,
   * the logger the lines go to ({@code null} for the class logger).
   */
  record LogSeams(LongSupplier nanoClock, Logger logger) {
    static final LogSeams SYSTEM = new LogSeams(System::nanoTime, null);

    LogSeams {
      Objects.requireNonNull(nanoClock, "nanoClock");
    }
  }

  private CredentialVerificationResult verifyUnderLease(
      char[] password, PasswordHashRecord record, PasswordHashProvider provider) {
    PasswordHashEnvelope envelope = record.envelope();

    // F26: the pipeline never asks for key bytes; the provider gets a reference
    // whose tag the pepper source computes - on a token in store mode, the token.
    Optional<TrackedPepperMac> pepperMac;
    if (envelope.pepperKeyId().isPresent()) {
      String keyId = envelope.pepperKeyId().get();
      if (!pepperService.containsKey(keyId)) {
        return dummyUnderLease(password, DummyVerificationContext.PEPPER_KEY_UNKNOWN,
            InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY);
      }
      pepperMac = Optional.of(new TrackedPepperMac(pepperService, keyId));
    } else {
      pepperMac = Optional.empty();
    }

    // One KDF only, whatever the algorithm, provider or parameters of the
    // stored hash (SB18): the difference to the dummy path's cost is evened
    // out by the verification time floor in verify(), not by a second KDF.
    ProviderVerificationResult providerResult;
    try {
      providerResult = provider
          .verify(password, envelope, pepperMac.map(TrackedPepperMac::reference));
    } catch (PepperUnavailableException unavailable) {
      return pepperUnavailable();
    }
    // SC006-D1 (option a): a stored hash without a pepper key, while a pepper is active, asks
    // the source for one discarded tag - otherwise such an account answered differently, and
    // faster, than every other one during an outage of the source
    if (pepperMac.isEmpty() && legacyHashMeetsAnOutage()) {
      return pepperUnavailable();
    }
    // F26: recorded by the pipeline itself, so a provider that turned the
    // failure into a provider error cannot make an outage a wrong password or a
    // match; a key that vanished since containsKey (wiped) is an unknown key; a
    // refused key stays the provider error the provider reported
    PepperMacFailure macFailure = pepperMac.map(TrackedPepperMac::failure).orElse(null);
    if (macFailure == PepperMacFailure.UNAVAILABLE) {
      return pepperUnavailable();
    }
    if (macFailure == PepperMacFailure.UNKNOWN_KEY) {
      return failed(InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY);
    }
    // RF09: a refused key or a tag of the wrong length is never a match, and not a wrong
    // password either - even behind a provider that ignored the failure
    if (macFailure == PepperMacFailure.KEY_REJECTED
        && !(providerResult instanceof ProviderVerificationResult.ProviderError)) {
      return failed(InternalAuditEventType.VERIFICATION_FAILED_PROVIDER_ERROR);
    }

    return switch (providerResult) {
      case ProviderVerificationResult.Matched ignored ->
          new CredentialVerificationResult.Verified(
              record.encoded(),
              envelope.credentialType(),
              envelope.algorithm(),
              envelope.providerId(),
              envelope.formatVersion().wireValue(),
              envelope.policyVersion(),
              envelope.pepperKeyId());
      case ProviderVerificationResult.NotMatched ignored ->
          failed(InternalAuditEventType.VERIFICATION_FAILED_MISMATCH);
      // SB19 (CWE-223): the provider's message is kept for the operator's log
      case ProviderVerificationResult.ProviderError err ->
          new CredentialVerificationResult.Failed(
              PublicFailureType.INVALID_CREDENTIALS, err.internalAuditEventType(),
              Optional.of(err.message()));
    };
  }

  /**
   * Estimate of one derivation of {@code provider} under the policy's
   * default parameters for the preferred algorithm - what {@code hash} and
   * the dummy KDF compute.
   */
  private ResourceEstimate preferredEstimate(PasswordHashProvider provider) {
    Map<String, String> defaults;
    try {
      defaults = policy.defaultParameters(policy.preferredAlgorithm());
    } catch (RuntimeException policyFailure) {
      HasLogger.staticLogger().warn(
          "credential/kdf-estimate-failed: the policy names no default parameters for the"
              + " preferred algorithm: {}", policyFailure.getClass().getName());
      return ResourceEstimate.UNKNOWN;
    }
    return estimateOf(provider, defaults);
  }

  /**
   * The provider's estimate; a provider that fails to estimate weighs as
   * {@link ResourceEstimate#UNKNOWN} - the pipeline then still weighs at
   * least the dummy estimate.
   */
  private static ResourceEstimate estimateOf(
      PasswordHashProvider provider, Map<String, String> parameters) {
    try {
      return Objects.requireNonNull(provider.resourceEstimate(parameters), "resourceEstimate");
    } catch (RuntimeException estimateFailure) {
      HasLogger.staticLogger().warn(
          "credential/kdf-estimate-failed: provider {} could not estimate its cost: {}",
          LogFieldScrubber.scrub(provider.providerId()), estimateFailure.getClass().getName());
      return ResourceEstimate.UNKNOWN;
    }
  }

  /** SL045-D2: two derivations in a row - twice the time, the memory of one. */
  private static ResourceEstimate twice(ResourceEstimate estimate) {
    long cpu = estimate.estimatedCpuTimeMicros();
    return new ResourceEstimate(
        cpu > Long.MAX_VALUE / 2 ? Long.MAX_VALUE : cpu * 2,
        estimate.estimatedMemoryBytes());
  }

  private static ResourceEstimate larger(ResourceEstimate a, ResourceEstimate b) {
    return new ResourceEstimate(
        Math.max(a.estimatedCpuTimeMicros(), b.estimatedCpuTimeMicros()),
        Math.max(a.estimatedMemoryBytes(), b.estimatedMemoryBytes()));
  }

  private static CredentialVerificationResult.Failed failed(
      InternalAuditEventType internal) {
    return new CredentialVerificationResult.Failed(
        PublicFailureType.INVALID_CREDENTIALS, internal);
  }

  /**
   * JS-SEC-126 (CWE-703, CWE-645): no permit, so no verdict. The outcome says "try again", not
   * "wrong password", and it is the same whatever the supplied credential was.
   */
  private static CredentialVerificationResult.Failed shed() {
    return new CredentialVerificationResult.Failed(
        PublicFailureType.TEMPORARILY_UNAVAILABLE,
        InternalAuditEventType.VERIFICATION_REJECTED_KDF_LIMIT);
  }

  /**
   * F26 (CWE-703, CWE-636): the pepper source could not compute the tag. Nothing
   * was evaluated, so the answer is "try again", whatever the password was.
   */
  private static CredentialVerificationResult.Failed pepperUnavailable() {
    return new CredentialVerificationResult.Failed(
        PublicFailureType.TEMPORARILY_UNAVAILABLE,
        InternalAuditEventType.VERIFICATION_FAILED_PEPPER_UNAVAILABLE);
  }

  /**
   * SC006: one dummy run under the lease, with the reference of the active
   * pepper key. An unavailable pepper source makes the outcome
   * {@link #pepperUnavailable()}, as for a real verification of a peppered
   * hash; otherwise the outcome is {@code event}, publicly
   * {@link PublicFailureType#INVALID_CREDENTIALS} (a refused key stays that
   * too, as in the real path). A dummy service that did not use the reference
   * is followed by one tag requested here, so the dependency on the source
   * holds for implementations written before 00.87.00.
   */
  private CredentialVerificationResult.Failed dummyUnderLease(
      char[] password, DummyVerificationContext context, InternalAuditEventType event) {
    Optional<TrackedPepperMac> mac;
    try {
      mac = dummyPepperMac();
    } catch (RuntimeException sourceFailure) {
      // the source failed before a tag was asked for: the KDF still runs, the answer is "later"
      dummyService.runDummyKdf(password, context);
      return pepperUnavailable();
    }
    try {
      dummyService.runDummyKdf(password, context, mac.map(TrackedPepperMac::reference));
    } catch (PepperUnavailableException unavailable) {
      return pepperUnavailable();
    }
    if (mac.isPresent()) {
      TrackedPepperMac tracked = mac.get();
      if (!tracked.called()) {
        tracked.probe();
      }
      if (tracked.unavailable()) {
        return pepperUnavailable();
      }
    }
    return failed(event);
  }

  /**
   * SC006-D1: whether a stored hash without a pepper key meets an outage of
   * the active pepper key's source; one discarded tag is requested. Without an
   * active key there is nothing to ask and the answer is {@code false}.
   */
  private boolean legacyHashMeetsAnOutage() {
    Optional<TrackedPepperMac> mac;
    try {
      mac = dummyPepperMac();
    } catch (RuntimeException sourceFailure) {
      return true;
    }
    if (mac.isEmpty()) {
      return false;
    }
    mac.get().probe();
    return mac.get().unavailable();
  }

  /**
   * SC006: the tracked tag of the active pepper key for a dummy run, empty
   * without an active key or when the source does not hold it (then the real
   * path cannot ask it either). Unlike {@link #activePepperMac()} it does not
   * refuse a key that does not resolve; a runtime exception of
   * {@link PepperService#activeKeyId()} or
   * {@link PepperService#containsKey(String)} reaches the caller, which
   * treats it as an unavailable source.
   */
  private Optional<TrackedPepperMac> dummyPepperMac() {
    Optional<String> activeKey = pepperService.activeKeyId();
    if (activeKey == null || activeKey.isEmpty()
        || !pepperService.containsKey(activeKey.get())) {
      return Optional.empty();
    }
    return Optional.of(new TrackedPepperMac(pepperService, activeKey.get()));
  }

  private Optional<TrackedPepperMac> activePepperMac() {
    Optional<String> activeKey = pepperService.activeKeyId();
    if (activeKey.isEmpty()) {
      return Optional.empty();
    }
    if (!pepperService.containsKey(activeKey.get())) {
      throw new IllegalStateException(
          "active pepper key id does not resolve in the pepper service");
    }
    return Optional.of(new TrackedPepperMac(pepperService, activeKey.get()));
  }

  /**
   * F26: the {@link PepperMac} of one hash or verify call. It asks the pepper
   * service for the tag and records a failure, so the pipeline can tell an
   * unreachable source from a wrong password even when a provider folds the
   * resulting exception into a provider error. A runtime exception of the
   * source counts as {@link PepperMacFailure#UNAVAILABLE}; a successful answer
   * whose tag is {@code null} or not {@link PepperApplicator#TAG_BYTES} long
   * counts as {@link PepperMacFailure#KEY_REJECTED} (RF09) and is handed on
   * unchanged, so {@link PepperApplicator} refuses it with its own message.
   * Never holds key bytes.
   */
  private static final class TrackedPepperMac implements PepperMac {

    /** The fixed input of a tag requested only for its cost and its outage (SC006). */
    private static final int PROBE_INPUT_BYTES = 32;

    private final PepperService service;
    private final String keyId;
    private volatile PepperMacFailure failure;
    private volatile boolean called;

    private TrackedPepperMac(PepperService service, String keyId) {
      this.service = service;
      this.keyId = keyId;
    }

    @Override
    public Result<byte[], PepperMacFailure> mac(byte[] input) {
      called = true;
      Result<byte[], PepperMacFailure> tag;
      try {
        tag = Objects.requireNonNull(service.mac(keyId, input), "PepperService.mac returned null");
      } catch (RuntimeException sourceFailure) {
        // a source that throws instead of answering UNAVAILABLE (or whose backend fails
        // between containsKey and mac) is an outage, not a wrong
        // password: recorded here, so no provider can fold it into a provider error. The
        // throttled WARN of the verification outcome reports it; only the class is logged.
        HasLogger.staticLogger().debug(
            "credential/pepper-source-failure: pepperKeyId={} exception={}",
            LogFieldScrubber.scrub(keyId), sourceFailure.getClass().getName());
        failure = PepperMacFailure.UNAVAILABLE;
        return Result.failure(PepperMacFailure.UNAVAILABLE);
      }
      if (tag.isFailure()) {
        failure = tag.fold(ignored -> PepperMacFailure.KEY_REJECTED, f -> f);
      } else if (tag.fold(t -> t == null || t.length != PepperApplicator.TAG_BYTES,
          ignored -> false)) {
        // RF09: a third-party source that answers with a truncated or missing tag
        HasLogger.staticLogger().debug(
            "credential/pepper-tag-wrong-length: pepperKeyId={}", LogFieldScrubber.scrub(keyId));
        failure = PepperMacFailure.KEY_REJECTED;
      }
      return tag;
    }

    PepperReference reference() {
      return new PepperReference(keyId, this);
    }

    /** Whether {@link #mac(byte[])} was asked for a tag. */
    boolean called() {
      return called;
    }

    /**
     * SC006: asks the source for one tag over a fixed input and discards it;
     * a failure is recorded as by {@link #mac(byte[])}.
     */
    void probe() {
      Result<byte[], PepperMacFailure> tag = mac(new byte[PROBE_INPUT_BYTES]);
      if (tag.isSuccess() && tag.getOrThrow() != null) {
        Arrays.fill(tag.getOrThrow(), (byte) 0);
      }
    }

    PepperMacFailure failure() {
      return failure;
    }

    boolean unavailable() {
      return failure == PepperMacFailure.UNAVAILABLE;
    }
  }

  /**
   * Outcome of the cheap steps before the permit, with the estimate the
   * permit is weighed by.
   */
  private sealed interface PreparedVerification {

    ResourceEstimate estimate();

    /** The decoded stored envelope, if decoding got that far (for the SB19 log). */
    Optional<PasswordHashEnvelope> envelope();

    /** Rejected before the KDF; under the lease only the dummy KDF runs. */
    record Rejected(
        DummyVerificationContext context, InternalAuditEventType event,
        ResourceEstimate estimate, Optional<PasswordHashEnvelope> envelope)
        implements PreparedVerification { }

    /** Decoded, validated and resolved; the real verification follows. */
    record Ready(
        PasswordHashRecord record, PasswordHashProvider provider,
        ResourceEstimate estimate) implements PreparedVerification {

      @Override
      public Optional<PasswordHashEnvelope> envelope() {
        return Optional.of(record.envelope());
      }
    }
  }

  /**
   * SL045-D2: the stored hashes that verified in the form as entered only, so
   * that the next {@link #needsRehash(String)} of each asks for a rewrite from
   * the normalised form. Bounded; the oldest entry gives way first. Shared by
   * the copies {@link #withObserver} and {@link #withInputPolicy} build. The
   * entries are encoded hashes the caller holds anyway, never a password.
   */
  private static final class RawFormMatches {

    /** At most this many hashes wait for their rewrite at a time. */
    private static final int CAPACITY = 1024;

    private final Map<String, Boolean> pending = new LinkedHashMap<>() {
      @Override
      protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
        return size() > CAPACITY;
      }
    };

    synchronized void remember(String encodedHash) {
      pending.put(encodedHash, Boolean.TRUE);
    }

    synchronized boolean consume(String encodedHash) {
      return pending.remove(encodedHash) != null;
    }
  }

  /**
   * Thrown by {@link #hash(char[])} when the limiter is saturated.
   * Verification paths do not throw; they return a
   * {@link PublicFailureType#TEMPORARILY_UNAVAILABLE} result instead.
   */
  public static final class KdfLimitExceededException extends RuntimeException {
    public KdfLimitExceededException() {
      super("KDF execution limiter rejected the request");
    }
  }
}
