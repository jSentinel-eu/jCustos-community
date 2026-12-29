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
package eu.jsentinel.jcustos.credential.change;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.CompromisedPasswordCheckFailed;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.PasswordChangeRejected;
import eu.jsentinel.jcustos.audit.PasswordChanged;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptContext;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDecision;
import eu.jsentinel.jcustos.credential.abuse.AbuseDetectionService;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.AttemptOutcome;
import eu.jsentinel.jcustos.credential.compromised.CheckFailurePolicy;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordPolicy;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordScreen;
import eu.jsentinel.jcustos.credential.history.PasswordHistoryCheck;
import eu.jsentinel.jcustos.credential.history.PasswordHistoryPolicy;
import eu.jsentinel.jcustos.credential.history.PasswordHistoryService;
import eu.jsentinel.jcustos.credential.input.ContextAwarePasswordValidator;
import eu.jsentinel.jcustos.credential.input.PasswordContext;
import eu.jsentinel.jcustos.credential.input.PasswordInputPolicy;
import eu.jsentinel.jcustos.credential.input.PasswordInputValidationResult;
import eu.jsentinel.jcustos.credential.input.PasswordInputValidator;
import eu.jsentinel.jcustos.credential.input.PasswordInputViolation;
import eu.jsentinel.jcustos.credential.input.PasswordNormalizer;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleDecision;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService;
import eu.jsentinel.jcustos.credential.lifecycle.InvalidStatusTransitionException;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.DefaultPasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.pepper.PepperUnavailableException;
import eu.jsentinel.jcustos.credential.password.provider.PasswordNotRepresentableException;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStore;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

/**
 * Atomic, policy-driven password change.
 *
 * <h2>Flow</h2>
 * <ol>
 *   <li>Load the credential by username. When abuse detection is configured
 *       ({@link #withAbuseDetection}), admit the attempt as
 *       {@link AbuseAttemptType#PASSWORD_CHANGE}; a refused attempt →
 *       {@code VerificationUnavailable} without a KDF run (see "Throttle"
 *       below).</li>
 *   <li>Missing credential → {@code NotFound}, after a dummy verification
 *       ({@link PasswordHashingService#verifyAgainstNothing(SecretValue)}).</li>
 *   <li>Consult the lifecycle service; status that forbids change
 *       (LOCKED / COMPROMISED / DISABLED) → {@code Blocked}, after a dummy
 *       verification.</li>
 *   <li>A credential that still holds a secret declared compromised
 *       ({@link CredentialRecord#secretRotationRequired()}, typically
 *       {@code COMPROMISED -> MUST_CHANGE}) → {@code ResetRequired}, after a
 *       dummy verification: the leaked password must not authorise its own
 *       replacement, the reset is the only way out (JS-SEC-161, CWE-620,
 *       CWE-640).</li>
 *   <li>Validate the proposed new password through the input policy and,
 *       when configured ({@link #withContextAwareValidation}), through the
 *       context-aware rules - user name, e-mail parts, forbidden terms. A
 *       rejection here surfaces the structural reason. Since 00.87.00 the
 *       hashing service is asked in the same step whether its algorithm can
 *       hash the new password at all
 *       ({@link PasswordHashingService#inputViolation(SecretValue)}; bcrypt
 *       cannot take more than 71 UTF-8 bytes or U+0000) - before the
 *       verification, so that the answer says nothing about the current
 *       password (SL032, CWE-203).</li>
 *   <li>When a compromised-password check is configured
 *       ({@link #withCompromisedPasswordCheck}), ask it: a listed password →
 *       {@code NewPasswordRejected(COMPROMISED)}; a check that could not be
 *       carried out under {@link CheckFailurePolicy#BLOCK} →
 *       {@code VerificationUnavailable}.</li>
 *   <li>Re-authenticate by verifying the supplied current password
 *       (CWE-620). A verification that could not be carried out - shed by
 *       the KDF limiter - → {@code VerificationUnavailable}: "could not
 *       verify" is not "wrong" (JS-SEC-126, CWE-703). Anything else but
 *       {@code Verified} → {@code CurrentPasswordRejected}.</li>
 *   <li>A new password equal to the verified current one →
 *       {@code NewPasswordRejected(SAME_AS_CURRENT)}, compared in constant
 *       time without a further KDF run: a change that changes nothing would
 *       clear {@code MUST_CHANGE} and record a rotation that did not happen
 *       (SB22, CWE-620). Nothing is written. The comparison runs only after
 *       the verification, so the answer tells the caller nothing about the
 *       current password that the caller has not just proven (CWE-203).</li>
 *   <li>When a password history is configured ({@link #withPasswordHistory}),
 *       a new password that verifies against a retained earlier password →
 *       {@code NewPasswordRejected(REUSED)}; a history that could not be
 *       checked → {@code VerificationUnavailable}. Like the comparison above
 *       it runs only after the verification (SL043, CWE-203).</li>
 *   <li>Hash the new password through {@link PasswordHashingService}. A hash the
 *       KDF limiter sheds ({@link DefaultPasswordHashingService.KdfLimitExceededException})
 *       → {@code VerificationUnavailable}, the answer of a shed verification,
 *       so that it does not single out a right guess of the current password
 *       (since 00.84.00); likewise a hash whose pepper source cannot compute
 *       the tag ({@code PepperUnavailableException}, since 00.85.00). A
 *       {@code PasswordNotRepresentableException} of a provider that refuses
 *       input only inside {@code hash} → {@code NewPasswordRejected} with its
 *       reason, nothing written (since 00.87.00, defence in depth behind the
 *       check above).</li>
 *   <li>Compare-and-swap the new hash with the record read at the start as
 *       witness - the whole record, version included - through
 *       {@link CredentialStore#replaceSecretIfUnchanged}: the change time is
 *       recorded and a compromise marker cleared in the same step
 *       (JS-SEC-161). Any change of the record since it was judged, a status
 *       change included, → {@code Conflict} and nothing written (CWE-362,
 *       SL044, since 00.87.00).</li>
 *   <li>Record the new envelope in the password history, when one is
 *       configured. A failure there is logged and does not undo the change.</li>
 *   <li>If the credential was {@code MUST_CHANGE}, clear it to
 *       {@code ACTIVE} through the lifecycle service. Failure to clear
 *       does <em>not</em> roll back the hash update — the password is
 *       already new; the next login will trigger the same clear.</li>
 *   <li>Retire every open reset link of the account when a
 *       {@link ResetTokenStore} is configured, and notify the
 *       {@link CredentialChangeListener} when one is configured
 *       (JS-SEC-128, CWE-613, CWE-640).</li>
 *   <li>Return {@code Succeeded(INVALIDATE_OTHER_SESSIONS)}.</li>
 * </ol>
 *
 * <h2>Cheap checks before the KDF</h2>
 * <p>Since 00.84.00 the new password is checked - structure, then the
 * compromised-password list - before the current password is verified. Up to
 * 00.83.00 the verification came first: whoever held a foreign session could
 * send a guess of the current password with a new password the policy refuses
 * and tell {@code CurrentPasswordRejected} from {@code NewPasswordRejected} - an
 * oracle for the current password that changed nothing - and every such call
 * took a KDF permit (CWE-203, CWE-400). A listed new password would have opened
 * the same oracle. Now a refused new password is reported without a KDF run,
 * whatever the current password is. The context-aware rules are free as well and
 * run with the structural check. The password history is the exception: it costs
 * a KDF run per retained entry and its answer tells which passwords the account
 * used before, so it runs only after the verification.</p>
 *
 * <h2>Password history and context-aware rules</h2>
 * <p>Since 00.87.00 (SL043, CWE-521, CWE-203)
 * {@link #withPasswordHistory(PasswordHistoryService, PasswordHistoryPolicy)} and
 * {@link #withContextAwareValidation(ContextAwarePasswordValidator, Function)} build
 * the two optional rules into the change. Until 00.86.00 there was no hook for
 * either: an adapter that followed the history contract had to call
 * {@link PasswordHistoryService#check} before {@link #change}, that is before the
 * current password was verified - an oracle for earlier passwords to whoever holds
 * a foreign session, at up to {@code retainLast} KDF runs per guess.</p>
 *
 * <h2>Throttle</h2>
 * <p>Since 00.87.00 (SL046, CWE-307, CWE-799)
 * {@link #withAbuseDetection(AbuseDetectionService)} gives the service a throttle
 * seam. Every call is admitted as {@link AbuseAttemptType#PASSWORD_CHANGE} with the
 * user name - the record's own, or the command's for an unknown one - and the client
 * address handed to {@link #change(PasswordChangeCommand, String)}, through
 * {@link AbuseDetectionService#admit}, before any KDF run.
 * {@link AbuseDecision.Block} and {@link AbuseDecision.RequireAdditionalCheck} refuse
 * the attempt with {@link PasswordChangeResult.VerificationUnavailable} and the audit
 * reason {@link PasswordChangeRejected.Reason#THROTTLED}: the current password is not
 * verified, so a refused guess learns nothing and costs no KDF run (decision
 * SL046-D1). Since SC183 (CWE-799, decision SC183-D2) {@link AbuseDecision.Delay}
 * refuses the attempt in the same way and counts it as {@link AttemptOutcome#FAILURE}:
 * the service cannot pause, and {@link PasswordChangeResult} cannot tell the adapter
 * about a pause, so a delay that let the attempt pass left only the block threshold in
 * force. The service reports every admitted attempt back: a rejected
 * current password and an unknown user name as {@link AttemptOutcome#FAILURE}, a
 * verified current password as {@link AttemptOutcome#SUCCESS}, which clears the
 * account's failure counter; an attempt that says nothing about the current password
 * - a refused new password, a blocked credential, a shed verification (JS-SEC-126) -
 * is given back ({@link AbuseDetectionService#abandon}). {@link AbuseLimitsPolicy#defaults()}
 * delays after three and blocks after six failures within 15 minutes, so an account gets
 * three verified guesses of its current password per 15 minutes; the attempts refused on
 * the delay count on until the block is reached.</p>
 *
 * <p>Without the seam nothing is counted. Up to 00.86.00 the class said "refusals are
 * not throttled: a change needs an authenticated session, and every guess of the
 * current password costs a KDF run". Neither limits guessing: the service does not
 * check a session, and the KDF limiter sheds load globally, not per account. Whoever
 * took over a session could guess the current password without bound and, on a hit,
 * turn the session into a lasting account. An adapter that does not configure the
 * seam must throttle per account itself.</p>
 *
 * <h2>One key per account</h2>
 * <p>The {@link CredentialStore} decides which spellings of a user name are
 * the same account (JS-SEC-123, CWE-178). The reset links, the password history and
 * the {@link CredentialChangeListener} are therefore addressed with
 * {@link CredentialRecord#username()} of the record the store returned, not
 * with the spelling of the command: a change requested as {@code ALICE}
 * retires the links and revokes the tokens of the account {@code alice}.</p>
 *
 * <h2>Uniform cost</h2>
 * <p>Since 00.87.00 (SL046, CWE-208) an unknown user name, a blocked credential and
 * a credential that requires a reset run a dummy verification
 * ({@link PasswordHashingService#verifyAgainstNothing(SecretValue)}), so they cost a
 * KDF run like a wrong current password with an acceptable new password. A dummy
 * verification the KDF limiter shed answers an unknown user name with
 * {@code VerificationUnavailable}, as a shed real verification is answered. The user
 * name of the command must come from the authenticated session, never from a form
 * field; see {@link PasswordChangeCommand}.</p>
 *
 * <h2>Audit</h2>
 * <p>Since 00.84.30 (SB23, CWE-778, CWE-223) every call publishes exactly one
 * audit event: {@link PasswordChanged} for a change that replaced the stored
 * password, {@link PasswordChangeRejected} with the structural reason for every
 * refusal - the reason the adapter must not tell the caller (CWE-203, CWE-209).
 * Up to 00.84.20 nothing was published, so a password changed through a stolen
 * session and a series of guesses of the current password left no trace. The
 * events name the account with {@link CredentialRecord#username()}; for an
 * unknown user name, the name of the command scrubbed and bounded
 * ({@link LogFieldScrubber#scrubAndBound(String)}). No password is carried. The
 * events go to the audit service set with
 * {@link #withAuditService(JCustosAuditService)}, otherwise to
 * {@link JCustosServiceResolver#securityAuditService()}, resolved per event. An
 * audit service that throws is logged at WARN and never changes the result.
 * Since 00.87.00 (SL034) a compromised-password check that gave no verdict adds
 * a {@link CompromisedPasswordCheckFailed} before that event, whether the policy
 * let the new password pass or not.</p>
 *
 * <h2>Optional collaborators</h2>
 * <p>{@link #withResetTokenStore(ResetTokenStore)},
 * {@link #withCredentialChangeListener(CredentialChangeListener)},
 * {@link #withCompromisedPasswordCheck(CompromisedPasswordChecker, CompromisedPasswordPolicy)},
 * {@link #withAuditService(JCustosAuditService)},
 * {@link #withAbuseDetection(AbuseDetectionService)},
 * {@link #withPasswordHistory(PasswordHistoryService, PasswordHistoryPolicy)} and
 * {@link #withContextAwareValidation(ContextAwarePasswordValidator, Function)}
 * return a copy of the service with the collaborator set. Without them the
 * service behaves as before 00.84.00: a reset link issued earlier stays valid
 * after the change, no session or token is revoked — the returned
 * {@link SessionHandlingDecision} is then only a recommendation to the
 * adapter — no new password is checked against a list, the history or the
 * context-aware rules, and nothing is throttled.</p>
 *
 * <p>Tenancy (SC181): the service addresses accounts by user name and serves one tenant per
 * instance, like the {@link CredentialStore} it works on - see the section "Tenancy" there.</p>
 */
public final class PasswordChangeService implements HasLogger {

  /** Failure of {@link #checkContext}: the password context of the account could not be built. */
  private static final String CONTEXT_UNAVAILABLE = "password context unavailable";

  private final CredentialStore store;
  private final PasswordHashingService hashingService;
  private final PasswordInputValidator inputValidator;
  private final PasswordInputPolicy inputPolicy;
  private final CredentialLifecycleService lifecycleService;
  private final Clock clock;
  /** The optional collaborators; never {@code null}. */
  private final Seams seams;

  public PasswordChangeService(
      CredentialStore store,
      PasswordHashingService hashingService,
      PasswordInputValidator inputValidator,
      PasswordInputPolicy inputPolicy,
      CredentialLifecycleService lifecycleService,
      Clock clock) {
    this(store, hashingService, inputValidator, inputPolicy, lifecycleService, clock,
        Seams.NONE);
  }

  private PasswordChangeService(
      CredentialStore store,
      PasswordHashingService hashingService,
      PasswordInputValidator inputValidator,
      PasswordInputPolicy inputPolicy,
      CredentialLifecycleService lifecycleService,
      Clock clock,
      Seams seams) {
    this.store = Objects.requireNonNull(store, "store");
    this.hashingService = Objects.requireNonNull(hashingService, "hashingService");
    this.inputValidator = Objects.requireNonNull(inputValidator, "inputValidator");
    this.inputPolicy = Objects.requireNonNull(inputPolicy, "inputPolicy");
    this.lifecycleService = Objects.requireNonNull(lifecycleService, "lifecycleService");
    this.clock = Objects.requireNonNull(clock, "clock");
    this.seams = Objects.requireNonNull(seams, "seams");
  }

  /** A copy of this service with {@code changed} as its collaborators. */
  private PasswordChangeService with(Seams changed) {
    return new PasswordChangeService(store, hashingService, inputValidator, inputPolicy,
        lifecycleService, clock, changed);
  }

  /**
   * Returns a copy of this service that retires every open reset link of the
   * account after a successful change (JS-SEC-128, CWE-640): a link that was
   * issued — or intercepted — before the change must not replace the new
   * password afterwards.
   *
   * @param resetTokenStore the store the reset service issues its tokens into; non-null
   * @return a new service; this instance is unchanged
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  public PasswordChangeService withResetTokenStore(ResetTokenStore resetTokenStore) {
    Objects.requireNonNull(resetTokenStore, "resetTokenStore");
    return with(seams.withResetTokenStore(resetTokenStore));
  }

  /**
   * Returns a copy of this service that notifies {@code listener} after every
   * successful change (JS-SEC-128, CWE-613).
   * {@link RevokingCredentialChangeListener} raises the subject's security
   * version and revokes remember-me and refresh tokens.
   *
   * @param listener the hook; non-null
   * @return a new service; this instance is unchanged
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  public PasswordChangeService withCredentialChangeListener(CredentialChangeListener listener) {
    Objects.requireNonNull(listener, "listener");
    return with(seams.withChangeListener(listener));
  }

  /**
   * Returns a copy of this service that checks every new password against
   * {@code checker} before it is hashed (NIST SP 800-63B §5.1.1.2, CWE-521).
   *
   * <p>The check runs after the structural check and before the current
   * password is verified, so it costs no KDF run. A listed password is
   * answered with {@link PasswordChangeResult.NewPasswordRejected} carrying
   * {@link eu.jsentinel.jcustos.credential.input.PasswordInputViolation#COMPROMISED};
   * a check that could not be carried out is decided by
   * {@link CompromisedPasswordPolicy#onFailure()}: {@code ALLOW} and {@code WARN}
   * let the change proceed, {@code BLOCK} answers
   * {@link PasswordChangeResult.VerificationUnavailable}; in every case the service
   * publishes {@link CompromisedPasswordCheckFailed} (since 00.87.00, SL034). For an
   * online checker, {@code WARN} or {@link CompromisedPasswordPolicy#failClosed()}
   * makes an outage visible on every attempt; {@code ALLOW} logs it once a minute. With
   * {@link CompromisedPasswordPolicy#checkOnSetOrChange()} {@code false} the
   * checker is not asked. Typical checker: a
   * {@link eu.jsentinel.jcustos.credential.compromised.CompositeCompromisedPasswordChecker}
   * over a {@link eu.jsentinel.jcustos.credential.compromised.LocalBlocklistCompromisedPasswordChecker}
   * and the HaveIBeenPwned range query, built with the policy's
   * {@link CheckFailurePolicy}.</p>
   *
   * @param checker the checker; non-null
   * @param policy  when it runs and how a failed check counts; non-null
   * @return a new service; this instance is unchanged
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  public PasswordChangeService withCompromisedPasswordCheck(
      CompromisedPasswordChecker checker, CompromisedPasswordPolicy policy) {
    return with(seams.withCompromisedScreen(new CompromisedPasswordScreen(checker, policy)));
  }

  /**
   * Returns a copy of this service that publishes its audit events -
   * {@link PasswordChanged} and {@link PasswordChangeRejected} - to
   * {@code auditService} (SB23, CWE-778). Without it the events go to
   * {@link JCustosServiceResolver#securityAuditService()}, resolved per event,
   * which is the no-op service when none is registered.
   *
   * @param auditService the audit service; non-null
   * @return a new service; this instance is unchanged
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public PasswordChangeService withAuditService(JCustosAuditService auditService) {
    Objects.requireNonNull(auditService, "auditService");
    return with(seams.withAuditService(auditService));
  }

  /**
   * Returns a copy of this service that admits every change through
   * {@code abuseDetection} before the current password is verified (SL046,
   * CWE-307, CWE-799); see "Throttle" in the class description.
   *
   * <p>The attempt is admitted as {@link AbuseAttemptType#PASSWORD_CHANGE} with
   * the user name, the client address handed to
   * {@link #change(PasswordChangeCommand, String)} and {@link TenantId#DEFAULT}.
   * The service reports every admitted attempt back exactly once, so the adapter
   * must not record {@code PASSWORD_CHANGE} a second time. A refused attempt is
   * answered with {@link PasswordChangeResult.VerificationUnavailable} - "try
   * again later", which adapters must not count as a failed attempt either.</p>
   *
   * @param abuseDetection the throttle, for instance an
   *                       {@link eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService}
   *                       over {@link AbuseLimitsPolicy#defaults()}; non-null
   * @return a new service; this instance is unchanged
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public PasswordChangeService withAbuseDetection(AbuseDetectionService abuseDetection) {
    Objects.requireNonNull(abuseDetection, "abuseDetection");
    return with(seams.withAbuseDetection(abuseDetection));
  }

  /**
   * Returns a copy of this service that refuses a new password the account used
   * before and records every new password in the history (SL043, CWE-521).
   *
   * <p>The check runs after the current password has been verified and after the
   * comparison with it (SB22), before the new password is hashed: a retained
   * entry that verifies → {@link PasswordChangeResult.NewPasswordRejected} with
   * {@link PasswordInputViolation#REUSED}; a history that could not be checked
   * ({@link PasswordHistoryCheck.Indeterminate}) →
   * {@link PasswordChangeResult.VerificationUnavailable}, nothing written. Run
   * before the verification, the answer would tell whoever holds a foreign
   * session which candidates were earlier passwords, and every guess would take
   * up to {@code retainLast} KDF runs (CWE-203, CWE-400). After the stored hash
   * was replaced, the new envelope is recorded with
   * {@link PasswordHistoryService#recordNew} under the record's user name; a
   * failure there is logged and does not undo the change. With a disabled policy
   * nothing is checked or recorded.</p>
   *
   * @param history the history service; non-null
   * @param policy  the active history policy; non-null
   * @return a new service; this instance is unchanged
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public PasswordChangeService withPasswordHistory(
      PasswordHistoryService history, PasswordHistoryPolicy policy) {
    Objects.requireNonNull(history, "history");
    Objects.requireNonNull(policy, "policy");
    return with(seams.withHistory(history, policy));
  }

  /**
   * Returns a copy of this service that checks every new password against the
   * context-aware rules of {@code validator} - the user name, the parts of the
   * e-mail address and the operator's forbidden terms (SL043, CWE-521).
   *
   * <p>The check is free and runs with the structural check, before the current
   * password is verified; a violation →
   * {@link PasswordChangeResult.NewPasswordRejected} with its
   * {@link PasswordInputViolation}. {@code contextOf} builds the context from
   * the stored record, so the user name is the account's own. A
   * {@code contextOf} that throws or returns {@code null} refuses the change
   * with {@link PasswordChangeResult.VerificationUnavailable}: a rule that could
   * not be applied is not passed.</p>
   *
   * @param validator the context-aware validator; non-null
   * @param contextOf the context of an account, for instance
   *                  {@code record -> PasswordContext.fromEmail(record.username(),
   *                  directory.email(record.username()), TenantId.DEFAULT, terms)};
   *                  non-null
   * @return a new service; this instance is unchanged
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public PasswordChangeService withContextAwareValidation(
      ContextAwarePasswordValidator validator,
      Function<CredentialRecord, PasswordContext> contextOf) {
    Objects.requireNonNull(validator, "validator");
    Objects.requireNonNull(contextOf, "contextOf");
    return with(seams.withContextRules(validator, contextOf));
  }

  /**
   * Changes the password of {@code command.username()}; see the class
   * description for the steps. Every call publishes exactly one audit event,
   * {@link PasswordChanged} or {@link PasswordChangeRejected} (SB23).
   *
   * <p>Equivalent to {@link #change(PasswordChangeCommand, String)} without a
   * client address.</p>
   *
   * @param command the change; non-null
   * @return the outcome; adapters surface one generic response for every failure
   */
  public PasswordChangeResult change(PasswordChangeCommand command) {
    return change(command, null);
  }

  /**
   * Changes the password of {@code command.username()} for a request that came
   * from {@code clientAddress}; see the class description for the steps. The
   * address is handed only to the throttle ({@link #withAbuseDetection}).
   *
   * @param command       the change; non-null
   * @param clientAddress resolved client address for the per-address limits of the
   *                      throttle, or {@code null} when unknown
   * @return the outcome; adapters surface one generic response for every failure
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public PasswordChangeResult change(PasswordChangeCommand command, String clientAddress) {
    Objects.requireNonNull(command, "command");

    Optional<CredentialRecord> existing = store.findByUsername(command.username());
    AbuseDetectionService abuseDetection = seams.abuseDetection();
    if (abuseDetection == null) {
      return changeAdmitted(command, existing).result();
    }
    // SL046 (CWE-307, CWE-799): admitted before any KDF run. The record's own name
    // keys the account, so that every spelling of it shares one counter (JS-SEC-123).
    AbuseAttemptContext attempt = new AbuseAttemptContext(AbuseAttemptType.PASSWORD_CHANGE,
        Optional.of(existing.map(CredentialRecord::username).orElse(command.username())),
        Optional.ofNullable(clientAddress), TenantId.DEFAULT, Instant.now(clock));
    AbuseDecision decision = abuseDetection.admit(attempt);
    if (decision instanceof AbuseDecision.Block
        || decision instanceof AbuseDecision.RequireAdditionalCheck
        || decision instanceof AbuseDecision.Delay) {
      if (decision instanceof AbuseDecision.RequireAdditionalCheck) {
        // The service cannot run a step-up: refused, and the admission given back.
        abandonAttempt(abuseDetection, attempt);
      } else if (decision instanceof AbuseDecision.Delay) {
        // SC183 (CWE-799, decision SC183-D2): the service cannot pause and its result
        // cannot carry the pause - refused, and counted, so the block stays reachable.
        completeAttempt(abuseDetection, attempt, AttemptOutcome.FAILURE);
      }
      // Decision SL046-D1: "try again later" - no verification, no KDF run.
      return rejected(subjectOf(existing, command),
          PasswordChangeRejected.Reason.THROTTLED,
          PasswordChangeResult.VerificationUnavailable.INSTANCE);
    }
    // XR09-6 (CWE-755): an exception between admission and outcome counts as a
    // failure - given back instead, input that makes the change throw would buy
    // free guesses.
    Verdict verdict = null;
    try {
      verdict = changeAdmitted(command, existing);
      return verdict.result();
    } finally {
      if (verdict == null) {
        completeAttempt(abuseDetection, attempt, AttemptOutcome.FAILURE);
      } else if (verdict.counted() == null) {
        abandonAttempt(abuseDetection, attempt);
      } else {
        completeAttempt(abuseDetection, attempt, verdict.counted());
      }
    }
  }

  /**
   * Everything of {@link #change(PasswordChangeCommand, String)} after the admission:
   * the result, and how the attempt counts for the throttle.
   */
  private Verdict changeAdmitted(PasswordChangeCommand command,
                                 Optional<CredentialRecord> existing) {
    if (existing.isEmpty()) {
      // SL046 (CWE-208): an unknown name costs the KDF run of a wrong password, and a
      // shed dummy run answers as a shed verification does.
      CredentialVerificationResult dummy =
          hashingService.verifyAgainstNothing(command.currentPassword());
      String subject = subjectOf(existing, command);
      if (dummy.temporarilyUnavailable()) {
        return Verdict.notCounted(unavailable(subject));
      }
      // SB23 (CWE-117): the name of the command names no account - scrubbed and bounded.
      return Verdict.failure(rejected(subject,
          PasswordChangeRejected.Reason.NOT_FOUND, PasswordChangeResult.NotFound.INSTANCE));
    }
    CredentialRecord record = existing.get();
    // JS-SEC-123 (CWE-178): every event names the account as its record does.
    final String account = record.username();

    CredentialLifecycleDecision lifecycle = lifecycleService.decide(record.status());
    if (lifecycle instanceof CredentialLifecycleDecision.BlockedTemporary
        || lifecycle instanceof CredentialLifecycleDecision.BlockedPermanent) {
      hashingService.verifyAgainstNothing(command.currentPassword());
      return Verdict.notCounted(rejected(account, PasswordChangeRejected.Reason.BLOCKED,
          new PasswordChangeResult.Blocked(lifecycle)));
    }
    // JS-SEC-161 (CWE-620, CWE-640): COMPROMISED -> MUST_CHANGE keeps the
    // compromised secret. Verified here, it would let whoever holds the leak set
    // a password of their own and take the account over - with the change then
    // counted as the rotation. Checked before the verification, so the answer
    // says nothing about the password; the dummy run only evens out the cost.
    if (record.secretRotationRequired()) {
      hashingService.verifyAgainstNothing(command.currentPassword());
      return Verdict.notCounted(rejected(account, PasswordChangeRejected.Reason.RESET_REQUIRED,
          PasswordChangeResult.ResetRequired.INSTANCE));
    }

    // The free checks of the new password run before the KDF (CWE-203, CWE-400):
    // after the verification, a new password the policy refuses would tell a
    // caller who holds a foreign session whether the guessed current password
    // was right - without changing anything - and every such guess would take a
    // KDF permit. Structure first, so the list is never asked for an overlong or
    // empty input.
    PasswordInputValidationResult inputCheck =
        inputValidator.validate(command.newPassword(), inputPolicy);
    if (inputCheck instanceof PasswordInputValidationResult.Rejected rejected) {
      return Verdict.notCounted(newPasswordRejected(account, rejected.violation()));
    }
    // SL032 (CWE-203, CWE-755): what the hashing algorithm cannot take - bcrypt's
    // 71 UTF-8 bytes, U+0000 - is refused here, before the verification. Found only
    // when the new password is hashed, it told a right guess of the current password
    // from a wrong one.
    Optional<PasswordInputViolation> unrepresentable =
        hashingService.inputViolation(command.newPassword());
    if (unrepresentable.isPresent()) {
      return Verdict.notCounted(newPasswordRejected(account, unrepresentable.get()));
    }
    // SL043 (CWE-521): the context-aware rules are free as well.
    Result<PasswordInputValidationResult, String> contextCheck =
        checkContext(record, command.newPassword());
    if (contextCheck.isFailure()) {
      return Verdict.notCounted(unavailable(account));
    }
    if (contextCheck.getOrThrow() instanceof PasswordInputValidationResult.Rejected rejected) {
      return Verdict.notCounted(newPasswordRejected(account, rejected.violation()));
    }
    // NIST SP 800-63B §5.1.1.2 (CWE-521): a listed password is refused before it
    // is hashed. "Could not check" under BLOCK is "try again later", not "listed".
    CompromisedPasswordScreen screen = seams.compromisedScreen();
    CompromisedPasswordScreen.Screening screened = screen.assess(command.newPassword());
    // SL034 (CWE-778): a check without a verdict is audited, accepted or not.
    publishUncheckedScreening(account, screen, screened);
    if (screened.outcome() == CompromisedPasswordScreen.Outcome.LISTED) {
      return Verdict.notCounted(newPasswordRejected(account, PasswordInputViolation.COMPROMISED));
    }
    if (screened.outcome() == CompromisedPasswordScreen.Outcome.UNAVAILABLE) {
      return Verdict.notCounted(unavailable(account));
    }

    CredentialVerificationResult verifyResult = hashingService.verify(
        command.currentPassword(), record.encodedHash());
    // JS-SEC-126 (CWE-703, CWE-645): a verification the KDF limiter shed says
    // nothing about the password. Reported as "wrong", the adapter would count
    // a failed attempt and audit a rejected password for a user who typed the
    // right one - under load, that locks correct users out of the change.
    if (verifyResult.temporarilyUnavailable()) {
      return Verdict.notCounted(unavailable(account));
    }
    if (!(verifyResult instanceof CredentialVerificationResult.Verified)) {
      return Verdict.failure(rejected(account,
          PasswordChangeRejected.Reason.CURRENT_PASSWORD_REJECTED,
          PasswordChangeResult.CurrentPasswordRejected.INSTANCE));
    }
    // From here on the current password is proven: every outcome counts as a success
    // for the throttle (SL046) - it is what the failure counter is about.
    return Verdict.success(changeVerified(command, record, account));
  }

  /** The steps of a change after the current password verified. */
  private PasswordChangeResult changeVerified(PasswordChangeCommand command,
                                              CredentialRecord record, String account) {
    // SB22 (CWE-620): the store records every write through replaceSecretIfUnchanged
    // as a new secret - it cannot tell, since a fresh salt changes every hash.
    // Writing the verified current password again would clear MUST_CHANGE with
    // the initial password still valid. Compared only now, after the
    // verification: before it, the answer would be a KDF-free oracle for the
    // current password (CWE-203). Since 00.87.00 the hashing service hashes the
    // normalised form (SL045), so the two passwords are compared in that form.
    if (sameSecret(command.currentPassword(), command.newPassword())) {
      return newPasswordRejected(account, PasswordInputViolation.SAME_AS_CURRENT);
    }
    // SL043 (CWE-521, CWE-203): the history only after the verification - before it,
    // "reused" would tell a caller with a foreign session which candidates were
    // earlier passwords, at up to retainLast KDF runs per guess.
    PasswordHistoryService history = seams.history();
    if (history != null) {
      PasswordHistoryCheck reuse =
          history.check(account, command.newPassword(), seams.historyPolicy());
      if (reuse instanceof PasswordHistoryCheck.Reused) {
        return newPasswordRejected(account, PasswordInputViolation.REUSED);
      }
      if (reuse instanceof PasswordHistoryCheck.Indeterminate) {
        // JS-SEC-126 (CWE-636): "could not tell" is no "not reused".
        return unavailable(account);
      }
    }

    PasswordHashResult newHash;
    try {
      newHash = hashingService.hash(command.newPassword());
    } catch (DefaultPasswordHashingService.KdfLimitExceededException shed) {
      // JS-SEC-126 (CWE-203, CWE-703): the limiter shed the hash of the new password after
      // the current one verified. Escaping as an exception, it told a caller who guessed the
      // current password that the guess was right - a wrong guess ends above as
      // CurrentPasswordRejected - while nothing changed. "Try again later" is the answer a
      // shed verification of any password gets; nothing is written, nobody is notified.
      return unavailable(account);
    } catch (PepperUnavailableException pepperUnavailable) {
      // F26 (CWE-703): the pepper source - a token in store mode - could not compute the tag
      // of the new hash. Same answer as a shed hash: try again later, nothing written.
      return unavailable(account);
    } catch (PasswordNotRepresentableException notRepresentable) {
      // SL032 (CWE-755): defence in depth behind the check before the verification, for a
      // hashing service or provider that refuses only inside hash. An orderly refusal of the
      // new password, nothing written.
      return newPasswordRejected(account, notRepresentable.violation());
    }

    Instant now = Instant.now(clock);
    // JS-SEC-161 (CWE-620): a new secret, not a rehash - the store records the
    // change and clears the compromise marker together with the hash.
    // SL044 (CWE-367): the witness is the whole record the lifecycle and the
    // rotation duty were judged on. A status change since the read - an
    // administrator's ACTIVE -> COMPROMISED -> DISABLED during the two KDF runs -
    // leaves the hash alone, and with the hash as the only witness this write
    // would clear the compromise marker it never saw.
    CredentialUpdateResult update =
        store.replaceSecretIfUnchanged(record, newHash.encodedHash(), now);
    if (!(update instanceof CredentialUpdateResult.Updated)) {
      return rejected(account, PasswordChangeRejected.Reason.CONFLICT,
          PasswordChangeResult.Conflict.INSTANCE);
    }
    // SB23 (CWE-778): the password is replaced - recorded before the follow-up steps,
    // whose failures are logged but do not undo the change.
    publish(new PasswordChanged(now, account));

    // SL043: the new envelope joins the history under the record's own name.
    if (history != null) {
      try {
        history.recordNew(account, newHash.encodedHash(), now, seams.historyPolicy());
      } catch (RuntimeException failure) {
        logger().warn("credential/change-history-not-recorded: the new password of user '{}'"
                + " could not be recorded in the password history: {}",
            LogFieldScrubber.scrub(account), failure.getClass().getName());
      }
    }

    // Clear MUST_CHANGE if applicable. Failure here is non-fatal:
    // the password update has already succeeded, and the next
    // verification will re-evaluate the lifecycle.
    if (record.status() == CredentialStatus.MUST_CHANGE) {
      try {
        lifecycleService.transition(command.username(),
            CredentialStatus.MUST_CHANGE, CredentialStatus.ACTIVE,
            "password-changed");
      } catch (InvalidStatusTransitionException refused) {
        // JS-SEC-161: the change is refused while a compromise is recorded, so
        // only a compromise recorded concurrently with this change gets here.
        // The password is new; the credential stays MUST_CHANGE.
        logger().warn("credential/rotation-not-recorded: the password of user '{}' was"
            + " changed, but the credential store did not record the new secret, so the"
            + " credential stays {}: {}", LogFieldScrubber.scrub(account),
            CredentialStatus.MUST_CHANGE, refused.getClass().getName());
      }
    }

    // JS-SEC-128 (CWE-640, CWE-613): the change is done. A reset link issued
    // before it must not write another password afterwards, and whatever was
    // obtained with the old password is handed to the listener for revocation.
    // Both steps run after the hash is stored, so a failure in them cannot
    // undo the change; it is logged instead of being lost.
    // JS-SEC-123 (CWE-178): both are addressed with the record's own name. The
    // reset service keys its links on it, and with the spelling of the command
    // a change requested as "ALICE" would leave the links of "alice" open.
    // SL052 (CWE-117): the name is scrubbed - neither the store nor a foreign listener
    // vouches for what it contains. SL210 (CWE-532): of the failure the class only; its
    // message may repeat the account or the secret it was given.
    ResetTokenStore resetTokenStore = seams.resetTokenStore();
    if (resetTokenStore != null) {
      try {
        resetTokenStore.retireOpenTokens(account);
      } catch (RuntimeException failure) {
        logger().warn("credential/change-reset-links-not-retired: open reset links of "
            + "user '{}' could not be retired after the password change: {}",
            LogFieldScrubber.scrub(account), failure.getClass().getName());
      }
    }
    try {
      seams.changeListener().credentialChanged(account,
          CredentialChangeListener.Cause.PASSWORD_CHANGED, now);
    } catch (RuntimeException failure) {
      logger().warn("credential/change-listener-failed: listener failed after the "
              + "password change of user '{}': {}", LogFieldScrubber.scrub(account),
          failure.getClass().getName());
    }

    return new PasswordChangeResult.Succeeded(
        SessionHandlingDecision.INVALIDATE_OTHER_SESSIONS);
  }

  /**
   * The context-aware check of {@code newPassword} for {@code record} (SL043, CWE-521):
   * {@code Accepted} without configured rules; a failure when the context could not be
   * built - a rule that could not be applied is not passed.
   */
  private Result<PasswordInputValidationResult, String> checkContext(
      CredentialRecord record, SecretValue newPassword) {
    if (seams.contextValidator() == null) {
      return Result.success(PasswordInputValidationResult.Accepted.INSTANCE);
    }
    PasswordContext context;
    try {
      context = seams.contextOf().apply(record);
    } catch (RuntimeException failure) {
      logger().warn("credential/change-context-unavailable: the password context of user '{}'"
              + " could not be built: {}", LogFieldScrubber.scrub(record.username()),
          failure.getClass().getName());
      return Result.failure(CONTEXT_UNAVAILABLE);
    }
    if (context == null) {
      logger().warn("credential/change-context-unavailable: no password context for user '{}'",
          LogFieldScrubber.scrub(record.username()));
      return Result.failure(CONTEXT_UNAVAILABLE);
    }
    return Result.success(seams.contextValidator().validate(newPassword, inputPolicy, context));
  }

  /**
   * The subject of an audit event: the record's own name, or the command's name scrubbed
   * and bounded when no record exists (SB23, CWE-117).
   */
  private static String subjectOf(Optional<CredentialRecord> existing,
                                  PasswordChangeCommand command) {
    return existing.map(CredentialRecord::username)
        .orElseGet(() -> LogFieldScrubber.scrubAndBound(command.username()));
  }

  /** Reports the outcome of an admitted attempt to the throttle (SL046). */
  private void completeAttempt(AbuseDetectionService abuseDetection,
                               AbuseAttemptContext attempt, AttemptOutcome outcome) {
    try {
      abuseDetection.complete(attempt, outcome);
    } catch (RuntimeException failure) {
      // The change itself is decided; a counter that could not be updated must not
      // turn its result into an error.
      logger().warn("credential/change-throttle-record-failed: {}",
          failure.getClass().getName());
    }
  }

  /** Gives an admitted attempt without a verdict on the password back to the throttle (SL046). */
  private void abandonAttempt(AbuseDetectionService abuseDetection, AbuseAttemptContext attempt) {
    try {
      abuseDetection.abandon(attempt);
    } catch (RuntimeException failure) {
      logger().warn("credential/change-throttle-abandon-failed: {}",
          failure.getClass().getName());
    }
  }

  /**
   * Publishes a {@link CompromisedPasswordCheckFailed} when the compromised-password check gave
   * no verdict on the new password (SL034, CWE-778).
   */
  private void publishUncheckedScreening(String account, CompromisedPasswordScreen screen,
                                         CompromisedPasswordScreen.Screening screened) {
    screened.failureReason().ifPresent(reason -> publish(new CompromisedPasswordCheckFailed(
        Instant.now(clock), account, reason, screen.policy().onFailure(), screened.checker(),
        screened.outcome() == CompromisedPasswordScreen.Outcome.ACCEPTED_UNCHECKED)));
  }

  /** Publishes the refusal of a new password and returns its result (SB23). */
  private PasswordChangeResult newPasswordRejected(
      String account, PasswordInputViolation violation) {
    publish(new PasswordChangeRejected(Instant.now(clock), account,
        PasswordChangeRejected.Reason.NEW_PASSWORD_REJECTED, violation));
    return new PasswordChangeResult.NewPasswordRejected(violation);
  }

  /** Publishes a check that could not be carried out and returns its result (SB23). */
  private PasswordChangeResult unavailable(String account) {
    return rejected(account, PasswordChangeRejected.Reason.UNAVAILABLE,
        PasswordChangeResult.VerificationUnavailable.INSTANCE);
  }

  /** Publishes a refusal and returns {@code result} (SB23). */
  private PasswordChangeResult rejected(
      String subjectId, PasswordChangeRejected.Reason reason, PasswordChangeResult result) {
    publish(new PasswordChangeRejected(Instant.now(clock), subjectId, reason));
    return result;
  }

  /**
   * Publishes {@code event} to the configured audit service, or to the one
   * {@link JCustosServiceResolver} resolves. An audit failure never changes the
   * outcome of a change; it is logged at WARN with the event type only (SB23,
   * CWE-778, CWE-390).
   */
  private void publish(AuditEvent event) {
    try {
      JCustosAuditService sink = seams.auditService() != null
          ? seams.auditService()
          : JCustosServiceResolver.securityAuditService();
      sink.publish(event);
    } catch (RuntimeException auditFailure) {
      logger().warn("credential/change-audit-failed: the audit event {} of a password change"
              + " could not be published: {}", event.getClass().getSimpleName(),
          auditFailure.getClass().getName());
    }
  }

  /**
   * Compares two passwords in constant time over their UTF-8 encoding and
   * zeroes the copies afterwards (SB22).
   */
  /**
   * SB22, SL045 (CWE-620, CWE-176): whether the two passwords are one secret for the
   * hashing service - equal in the normalised form of the input policy, compared in
   * constant time over their UTF-8 bytes. Every temporary is zeroed (CWE-226).
   */
  private boolean sameSecret(SecretValue current, SecretValue proposed) {
    char[] currentChars = current.asChars();
    char[] proposedChars = proposed.asChars();
    char[] currentForm = null;
    char[] proposedForm = null;
    byte[] currentBytes = null;
    byte[] proposedBytes = null;
    try {
      currentForm = PasswordNormalizer.normalizedCopy(currentChars, inputPolicy);
      proposedForm = PasswordNormalizer.normalizedCopy(proposedChars, inputPolicy);
      currentBytes = utf8(currentForm);
      proposedBytes = utf8(proposedForm);
      return MessageDigest.isEqual(currentBytes, proposedBytes);
    } finally {
      Arrays.fill(currentChars, '\0');
      Arrays.fill(proposedChars, '\0');
      zero(currentForm);
      zero(proposedForm);
      if (currentBytes != null) {
        Arrays.fill(currentBytes, (byte) 0);
      }
      if (proposedBytes != null) {
        Arrays.fill(proposedBytes, (byte) 0);
      }
    }
  }

  private static byte[] utf8(char[] chars) {
    ByteBuffer encoded = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
    byte[] out = new byte[encoded.remaining()];
    encoded.get(out);
    if (encoded.hasArray()) {
      Arrays.fill(encoded.array(), (byte) 0);
    }
    return out;
  }

  private static void zero(char[] chars) {
    if (chars != null) {
      Arrays.fill(chars, '\0');
    }
  }

  /**
   * The result of a change and how it counts for the throttle: {@code counted}
   * {@code null} gives the admission back (SL046).
   */
  private record Verdict(PasswordChangeResult result, AttemptOutcome counted) {

    static Verdict failure(PasswordChangeResult result) {
      return new Verdict(result, AttemptOutcome.FAILURE);
    }

    static Verdict success(PasswordChangeResult result) {
      return new Verdict(result, AttemptOutcome.SUCCESS);
    }

    static Verdict notCounted(PasswordChangeResult result) {
      return new Verdict(result, null);
    }
  }

  /**
   * The optional collaborators of a service; each {@code with...} method of the
   * service returns a copy with one of them set.
   *
   * @param resetTokenStore   JS-SEC-128: open reset links are retired after a change when
   *                          present; may be {@code null}
   * @param changeListener    JS-SEC-128: notified after a change; never {@code null}
   * @param compromisedScreen the compromised-password step for the new password; never
   *                          {@code null}
   * @param auditService      SB23: the audit service; {@code null} resolves
   *                          {@link JCustosServiceResolver#securityAuditService()} per event
   * @param abuseDetection    SL046: the throttle; may be {@code null}
   * @param history           SL043: the password history; may be {@code null}
   * @param historyPolicy     SL043: the policy of {@code history}; {@code null} without it
   * @param contextValidator  SL043: the context-aware rules; may be {@code null}
   * @param contextOf         SL043: the context of an account; {@code null} without
   *                          {@code contextValidator}
   */
  private record Seams(
      ResetTokenStore resetTokenStore,
      CredentialChangeListener changeListener,
      CompromisedPasswordScreen compromisedScreen,
      JCustosAuditService auditService,
      AbuseDetectionService abuseDetection,
      PasswordHistoryService history,
      PasswordHistoryPolicy historyPolicy,
      ContextAwarePasswordValidator contextValidator,
      Function<CredentialRecord, PasswordContext> contextOf) {

    static final Seams NONE = new Seams(null, CredentialChangeListener.noop(),
        CompromisedPasswordScreen.none(), null, null, null, null, null, null);

    Seams {
      Objects.requireNonNull(changeListener, "changeListener");
      Objects.requireNonNull(compromisedScreen, "compromisedScreen");
    }

    Seams withResetTokenStore(ResetTokenStore store) {
      return new Seams(store, changeListener, compromisedScreen, auditService, abuseDetection,
          history, historyPolicy, contextValidator, contextOf);
    }

    Seams withChangeListener(CredentialChangeListener listener) {
      return new Seams(resetTokenStore, listener, compromisedScreen, auditService,
          abuseDetection, history, historyPolicy, contextValidator, contextOf);
    }

    Seams withCompromisedScreen(CompromisedPasswordScreen screen) {
      return new Seams(resetTokenStore, changeListener, screen, auditService, abuseDetection,
          history, historyPolicy, contextValidator, contextOf);
    }

    Seams withAuditService(JCustosAuditService audit) {
      return new Seams(resetTokenStore, changeListener, compromisedScreen, audit,
          abuseDetection, history, historyPolicy, contextValidator, contextOf);
    }

    Seams withAbuseDetection(AbuseDetectionService throttle) {
      return new Seams(resetTokenStore, changeListener, compromisedScreen, auditService,
          throttle, history, historyPolicy, contextValidator, contextOf);
    }

    Seams withHistory(PasswordHistoryService service, PasswordHistoryPolicy policy) {
      return new Seams(resetTokenStore, changeListener, compromisedScreen, auditService,
          abuseDetection, service, policy, contextValidator, contextOf);
    }

    Seams withContextRules(ContextAwarePasswordValidator validator,
                           Function<CredentialRecord, PasswordContext> context) {
      return new Seams(resetTokenStore, changeListener, compromisedScreen, auditService,
          abuseDetection, history, historyPolicy, validator, context);
    }
  }
}
