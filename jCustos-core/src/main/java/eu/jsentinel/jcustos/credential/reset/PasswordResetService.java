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
package eu.jsentinel.jcustos.credential.reset;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditCorrelation;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.CompromisedPasswordCheckFailed;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.PasswordResetCompleted;
import eu.jsentinel.jcustos.audit.PasswordResetRejected;
import eu.jsentinel.jcustos.audit.PasswordResetRequested;
import eu.jsentinel.jcustos.audit.RefusalAuditThrottle;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptContext;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDecision;
import eu.jsentinel.jcustos.credential.abuse.AbuseDetectionService;
import eu.jsentinel.jcustos.credential.abuse.AttemptOutcome;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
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
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService;
import eu.jsentinel.jcustos.credential.lifecycle.InvalidStatusTransitionException;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.provider.PasswordNotRepresentableException;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;
import eu.jsentinel.jcustos.credential.token.SelectorVerifierToken;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.IssueRefusal;
import eu.jsentinel.jcustos.credential.token.single.RedeemRefusal;
import eu.jsentinel.jcustos.credential.token.single.SelectorVerifierTokenFormat;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenService;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * Password reset core service.
 *
 * <h2>Issue</h2>
 * <p>{@link #issue(String, Duration)} mints a {@link SelectorVerifierToken}
 * through {@link TokenDigestService}, retires every still-open token of
 * the same credential (JS-SEC-074, CWE-640: only the newest link works),
 * persists the digest with the supplied TTL and emits
 * {@link PasswordResetRequested}. The verifier is returned to
 * the caller exactly once; the store retains only the digest
 * (CWE-522 / CWE-209 / CWE-640).</p>
 *
 * <p>Since 00.85.00 (NB04, CWE-362) retiring the open tokens and storing the
 * new one are a single store operation,
 * {@link ResetTokenStore#replaceOpenTokens(ResetTokenRecord)}. Before, they
 * were two steps without a common lock, so concurrent requests for one account
 * that the throttle admitted could each leave their link open. A store full of
 * other open links now refuses before anything is retired; the link the owner
 * already holds stays valid. Since 00.85.00 (NB04-1, CWE-203, CWE-770) such a
 * request is answered with {@link ResetTokenCreationResult.Blocked} and audited
 * as {@link PasswordResetRejected} with
 * {@link PasswordResetRejected.Reason#CAPACITY_EXCEEDED}; until then it failed
 * with an {@link IllegalStateException} carrying the store's capacity-exceeded
 * code, which adapters typically turned into a server error that differed from
 * the generic answer of every other refusal.</p>
 *
 * <h2>Single-use token core (ER07-B)</h2>
 * <p>Since 00.86.00 the links are minted, issued and redeemed through
 * {@link SingleUseTokenService} over {@link ResetTokenStores#asSingleUse} of the
 * {@link ResetTokenStore}; the public API and the answers are unchanged. Redeeming a link is
 * one store step that consumes it and retires every other open link of the account
 * ({@link ResetTokenStore#consumeRetiringOpenTokens(String)}); up to 00.85.00 the siblings
 * were retired one by one after the new password was written, so a second open link of the
 * account could be claimed in that window and write a second password. A link that was displaced by a newer one or retired is audited as
 * {@link PasswordResetRejected.Reason#RETIRED} (until 00.85.00 {@code NOT_ISSUED}). The
 * precise reason of a refused link - expired, spent, retired - is recorded only once its
 * verifier matched; a wrong verifier is {@code VERIFIER_MISMATCH} whatever state the link is
 * in. A presented link with a wrong verifier still runs the lapse check of JS-SEC-121, as an
 * expired link did up to 00.85.00.</p>
 *
 * <h2>Tenancy (SC181)</h2>
 * <p>The service serves one tenant per instance. It addresses accounts by user name over a
 * {@link CredentialStore} and a {@link ResetTokenStore} that carry no tenant, counts its
 * throttle attempts under {@link eu.jsentinel.jcustos.authorization.api.tenant.TenantId#DEFAULT}
 * and redeems its links under that tenant. A multi-tenant application runs one service with its
 * own stores per tenant, or qualifies the user name with the tenant before it reaches the
 * service; see {@link CredentialStore}.</p>
 *
 * <p>A reset request is unauthenticated, so it must not take anything away
 * from the account's owner (JS-SEC-121, CWE-645, CWE-640). Since 00.84.00 the
 * request therefore leaves the status of a usable credential untouched: the
 * reset runs <em>alongside</em> the password login until {@link #consume}
 * replaces the password. Before, the request moved an {@code ACTIVE}
 * credential to {@link CredentialStatus#RESET_PENDING}, which locked the
 * owner out of the password login for as long as anyone kept asking.</p>
 *
 * <p>The one path that still enters {@code RESET_PENDING} is the way out of
 * {@link CredentialStatus#COMPROMISED} (JS-SEC-076): that credential is
 * blocked anyway and stays blocked until the link is consumed. When the last
 * open link of such a credential lapses unused, the credential returns to
 * {@code COMPROMISED} — see {@link #releaseLapsedReset(String)}.</p>
 *
 * <h2>One key per account</h2>
 * <p>The {@link CredentialStore} decides which spellings of a user name are
 * the same account; {@code InMemoryCredentialStore} folds {@code alice} and
 * {@code ALICE} onto one record (JS-SEC-123, CWE-178). Since 00.84.00 the
 * service therefore keys everything it stores for an account - the reset
 * tokens, the status remembered for {@code RESET_PENDING} - and the audit
 * events on {@link CredentialRecord#username()} of the record the store
 * returned, not on the spelling of the request. Before, a link requested as
 * {@code ALICE} did not retire the link requested as {@code alice}, so
 * "only the newest link works" (JS-SEC-074) held per spelling, not per
 * account. The throttle receives the name as it was typed, as its contract
 * asks; {@code InMemoryAbuseDetectionService} canonicalises it itself.</p>
 *
 * <h2>Throttle</h2>
 * <p>{@link #withAbuseDetection(AbuseDetectionService)} gives the service a
 * throttle seam. With it, every request is admitted as
 * {@link AbuseAttemptType#RESET_REQUEST} <em>before</em> anything is
 * touched; a request the throttle refuses issues no token and — the point
 * of JS-SEC-121 — retires no sibling, so a flood of requests cannot keep
 * invalidating the link the owner just received. Since 00.84.30 (SB02,
 * CWE-367) the request is admitted through
 * {@link AbuseDetectionService#admit}, which decides and counts in one step;
 * until then it was evaluated with the read-only
 * {@link AbuseDetectionService#evaluate} and counted only once the link was
 * issued, so a concurrent burst passed several times the per-account limit.
 * Without the seam every request is accepted and the adapter is expected to
 * throttle before it calls the service.</p>
 *
 * <p>Since 00.87.00 (SL046, CWE-799, decision SL046-D2) the same seam limits the
 * consumes of links per client: {@link #consume(String, SecretValue, String)} admits every
 * presented link as {@link AbuseAttemptType#RESET_CONSUME} with the client address, before
 * the token is parsed or anything is looked up. A consume the throttle refuses fails with
 * {@link PasswordResetConsumeResult.Failed} and the audit reason
 * {@link PasswordResetRejected.Reason#THROTTLED}, without a store access or a KDF run.
 * {@link eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy#defaults()} delays after
 * ten and blocks after thirty consumes of one address within 15 minutes; since SC183 the
 * delay refuses as well, so an address gets ten consumes per 15 minutes. Without
 * a client address - {@link #consume(String, SecretValue)} - the address dimension counts
 * nothing; until 00.86.00 the consume was never throttled, and the shipped limit for
 * {@code RESET_CONSUME} applied to nothing.</p>
 *
 * <h2>Consume</h2>
 * <p>{@link #consume(String, SecretValue)} parses the wire token,
 * looks up the digest record by selector, checks expiry and status,
 * verifies the verifier digest in constant time
 * ({@link TokenDigestService#verifyVerifier}), validates the new
 * password against the input policy and - with
 * {@link #withCompromisedPasswordCheck} - against the compromised-password
 * check, then <em>claims</em> the token by
 * CAS-marking it CONSUMED and only after a successful claim hashes the
 * password and performs a compare-and-swap on the credential's encoded
 * hash (JS-SEC-128, CWE-367: one token writes at most one password) through
 * {@link CredentialStore#replaceSecretIfUnchanged}, which records the change and
 * clears a compromise marker in the same step (JS-SEC-161). Its witness is the
 * whole credential record the claim checked, so a status set after the claim -
 * {@code COMPROMISED}, then {@code DISABLED} - fails the reset with
 * {@link PasswordResetRejected.Reason#UPDATE_CONFLICT} instead of being
 * overwritten (SL044, since 00.87.00); the link stays spent. Open
 * siblings are retired and {@link PasswordResetCompleted} is emitted
 * (JS-SEC-074). A credential that was {@code RESET_PENDING} or
 * {@link CredentialStatus#MUST_CHANGE} returns to {@code ACTIVE}; since
 * {@code PasswordChangeService} refuses to replace a secret declared
 * compromised, the reset is the way out of {@code COMPROMISED -> MUST_CHANGE}
 * (JS-SEC-161).</p>
 *
 * <p>Every failure variant collapses to the same generic public
 * response at the adapter boundary; the differentiated reason stays
 * inside the audit trail (CWE-209): since 00.84.30 (SB23) every refused
 * request and every failed consume publishes {@link PasswordResetRejected}
 * with its reason - see "Audit" below.</p>
 *
 * <p>A new password that the input policy or the compromised-password check
 * refuses fails the consume <em>before</em> the token is claimed and before
 * anything is hashed: the link stays usable, and the user can choose another
 * password with it. Since 00.87.00 (SL032, CWE-755) the same holds for a new
 * password the hashing algorithm cannot take
 * ({@link PasswordHashingService#inputViolation(SecretValue)} - bcrypt refuses
 * more than 71 UTF-8 bytes and U+0000): up to 00.86.00 it was found only by
 * the hash after the claim, so the link was spent, no password was set and the
 * exception reached the caller. Should a hashing service still refuse inside
 * {@code hash}, the consume fails with
 * {@link PasswordResetRejected.Reason#NEW_PASSWORD_REJECTED} instead of
 * throwing.</p>
 *
 * <h2>The same secret is no new secret</h2>
 * <p>Since 00.84.30 (SB22, CWE-620) a new password that verifies against the
 * stored hash fails the consume as well, before the token is claimed and
 * before anything is written; the link stays usable for another password. The
 * store records every write through
 * {@link CredentialStore#replaceSecretIfUnchanged} as a new secret and cannot
 * tell otherwise, because a fresh salt changes every hash: until 00.84.20 a
 * reset of a credential declared {@code COMPROMISED} that wrote the leaked
 * password again returned it to {@code ACTIVE} and cleared the rotation proof,
 * and a reset with the initial password cleared {@code MUST_CHANGE}. The check
 * costs one KDF run, taken only for a link whose verifier matched. A link that
 * is refused for the same secret {@value #MAX_SAME_SECRET_REFUSALS} times is
 * retired like an expired one, so an open link does not answer unlimited
 * guesses of the current password. The refusals are counted in this service
 * instance, per link: they do not survive a restart and are not shared between
 * nodes.</p>
 *
 * <h2>Password history and context-aware rules</h2>
 * <p>Since 00.87.00 (SL043, CWE-521)
 * {@link #withPasswordHistory(PasswordHistoryService, PasswordHistoryPolicy)} and
 * {@link #withContextAwareValidation(ContextAwarePasswordValidator, Function)} apply the two
 * optional rules to the new password of a reset. Until 00.86.00 a reset bypassed both: the
 * account is resolved only inside {@link #consume}, so an adapter could neither check the
 * history or the user name in the password before the write nor record the new envelope
 * afterwards. The context-aware rules are free and run once the credential is resolved; the
 * history check costs a KDF run per retained entry and runs after the comparison with the
 * stored password, for a verified link only. A refused password fails the consume before the
 * claim, so the link stays usable for another password. A refusal for reuse counts towards
 * the same {@value #MAX_SAME_SECRET_REFUSALS} refusals per link as one for the stored
 * password, so an open link is no unlimited oracle for the account's earlier passwords
 * either. After the write the new envelope is recorded in the history under the record's
 * user name.</p>
 *
 * <p>An adapter that wants to say why it refused runs the same steps first -
 * {@link PasswordInputValidator} and {@link CompromisedPasswordScreen} - and
 * the consume answers only {@link PasswordResetConsumeResult.Failed}. The
 * comparison with the stored password has no such counterpart; it runs only
 * inside the consume, for a verified link.</p>
 *
 * <h2>Audit</h2>
 * <p>An issued link publishes {@link PasswordResetRequested}, a consumed one
 * {@link PasswordResetCompleted}. Since 00.84.30 (SB23, CWE-778, CWE-223) a
 * refused request - throttled, unknown user name, disabled account - and every
 * failed consume publish {@link PasswordResetRejected} with the structural
 * reason. Up to 00.84.20 they published nothing, so probing user names,
 * flooding the request into the throttle and trying guessed, expired or spent
 * links left no trace. The event names the account as its record does; a user
 * name or selector that names nothing known is scrubbed and bounded
 * ({@link LogFieldScrubber#scrubAndBound(String)}). Neither the verifier, the
 * wire token nor any password is carried.</p>
 *
 * <p>The refusals need no authentication, so they are throttled like
 * {@code RateLimitExceeded} (CWE-779, the technique of RF11): per reason, at
 * most one event per account and selector and
 * {@link RefusalAuditThrottle#INTERVAL}, carrying in
 * {@link PasswordResetRejected#refusals()} the refusals it stands for; per
 * reason the counts of at most {@value #MAX_TRACKED_REFUSAL_KEYS} keys are kept,
 * beyond that they are counted in one event of the reason with empty account
 * and selector. Counts held back within the second are published by the next
 * refusal of the same key, by the first call of {@link #issue} or
 * {@link #consume} a second or more after the previous sweep - at most
 * {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} events, on the thread of
 * that call - or by {@link #publishDueRefusalAudit()}, which belongs on a
 * thread of its own, for instance a schedule once a minute. They live in
 * memory: call {@link #flushRefusalAudit()} when the product shuts down, or the
 * last second's counts are lost. Each copy made with a {@code with...} method
 * starts with counts of its own. Events of the request's own key carry its
 * correlation id; those of a sweep or of the aggregate carry none
 * ({@link AuditCorrelation#withoutCorrelation}).</p>
 *
 * <p>An audit service that throws never changes the outcome; the failure is
 * logged at WARN with the event type only (since 00.84.30; until then it was
 * dropped silently).</p>
 */
public final class PasswordResetService implements HasLogger {

  /** Failure of {@link #checkContext}: the password context of the account could not be built. */
  private static final String CONTEXT_UNAVAILABLE = "password context unavailable";

  /** Lifecycle reason key of the transition back out of {@code RESET_PENDING} (JS-SEC-121). */
  static final String REASON_RESET_LAPSED = "reset-lapsed";

  /**
   * Refusals of the stored password as the new one after which a link is
   * retired (SB22, CWE-620, CWE-307).
   */
  static final int MAX_SAME_SECRET_REFUSALS = 5;

  /** Size of the refusal counter above which entries of lapsed links are dropped (SB22). */
  static final int SAME_SECRET_PRUNE_THRESHOLD = 1024;

  /**
   * Keys - account and selector - whose refusal counts are kept individually per
   * reason (SB23, CWE-779); beyond that they are counted in the aggregate.
   */
  static final int MAX_TRACKED_REFUSAL_KEYS = 1024;

  /**
   * SB23 (CWE-779): per reason, at most one {@link PasswordResetRejected} per
   * key and {@link RefusalAuditThrottle#INTERVAL}.
   */
  private final Map<PasswordResetRejected.Reason, RefusalAuditThrottle<RefusalKey>> refusalAudit =
      newRefusalAudit();
  /** Instant of the last sweep of {@link #refusalAudit}; {@code null} before the first. */
  private final AtomicReference<Instant> lastRefusalSweep = new AtomicReference<>();
  /** Reason the next sweep starts at, modulo the number of reasons (RF12 technique). */
  private final AtomicInteger nextRefusalSweepStart = new AtomicInteger();

  /**
   * SB22: refusals of the stored password per link selector. An entry exists
   * only for a link whose verifier matched, so it cannot be created without a
   * valid link; it is dropped when the link is consumed or retired, and
   * entries of lapsed links are pruned once the map grows past
   * {@link #SAME_SECRET_PRUNE_THRESHOLD}.
   */
  private final Map<String, SameSecretRefusals> sameSecretRefusals = new ConcurrentHashMap<>();

  private final CredentialStore credentialStore;
  private final ResetTokenStore resetStore;
  private final TokenDigestService tokens;
  /**
   * ER07-B: the links of the service on the single-use token core, over
   * {@link ResetTokenStores#asSingleUse} of {@link #resetStore}. Issuing and redeeming run
   * through it; one instance is shared by the copies of the {@code with...} methods.
   */
  private final SingleUseTokenService<BasicSingleUseToken> links;
  private final PasswordHashingService hashingService;
  private final PasswordInputValidator inputValidator;
  private final PasswordInputPolicy inputPolicy;
  private final CredentialLifecycleService lifecycleService;
  private final Clock clock;
  private final JCustosAuditService auditService;
  /** Optional throttle seam (JS-SEC-121); {@code null} when the adapter throttles itself. */
  private final AbuseDetectionService abuseDetection;
  /** Optional hook after a consumed reset (JS-SEC-128); never {@code null}. */
  private final CredentialChangeListener changeListener;
  /** Optional compromised-password step for the new password; never {@code null}. */
  private final CompromisedPasswordScreen compromisedScreen;
  /** Optional password rules of SL043 - history and context; never {@code null}. */
  private final PasswordRules rules;

  public PasswordResetService(
      CredentialStore credentialStore,
      ResetTokenStore resetStore,
      TokenDigestService tokens,
      PasswordHashingService hashingService,
      PasswordInputValidator inputValidator,
      PasswordInputPolicy inputPolicy,
      CredentialLifecycleService lifecycleService,
      Clock clock) {
    this(credentialStore, resetStore, tokens, hashingService, inputValidator,
        inputPolicy, lifecycleService, clock, null);
  }

  /**
   * Full constructor with an explicit audit sink.
   *
   * @param auditService sink for {@link PasswordResetRequested} /
   *                     {@link PasswordResetCompleted}, or {@code null} to resolve
   *                     {@link JCustosServiceResolver#securityAuditService()} per event
   * @since 00.84.00
   */
  public PasswordResetService(
      CredentialStore credentialStore,
      ResetTokenStore resetStore,
      TokenDigestService tokens,
      PasswordHashingService hashingService,
      PasswordInputValidator inputValidator,
      PasswordInputPolicy inputPolicy,
      CredentialLifecycleService lifecycleService,
      Clock clock,
      JCustosAuditService auditService) {
    this(credentialStore, resetStore, tokens, links(resetStore, tokens, clock), hashingService,
        inputValidator, inputPolicy, lifecycleService, clock, auditService,
        null, CredentialChangeListener.noop(), CompromisedPasswordScreen.none(),
        PasswordRules.NONE);
  }

  /**
   * ER07-B: the single-use service over {@code resetStore} - selector/verifier links of the
   * purpose {@link TokenPurpose#PASSWORD_RESET}; issuing and redeeming a link retire the
   * account's other open links ({@link SiblingRule#RETIRE_ON_ISSUE_AND_CLAIM}).
   */
  private static SingleUseTokenService<BasicSingleUseToken> links(
      ResetTokenStore resetStore, TokenDigestService tokens, Clock clock) {
    return new SingleUseTokenService<>(
        ResetTokenStores.asSingleUse(Objects.requireNonNull(resetStore, "resetStore"),
            Objects.requireNonNull(clock, "clock")),
        TokenPurpose.PASSWORD_RESET, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM,
        new SelectorVerifierTokenFormat(Objects.requireNonNull(tokens, "tokens")), clock);
  }

  private PasswordResetService(
      CredentialStore credentialStore,
      ResetTokenStore resetStore,
      TokenDigestService tokens,
      SingleUseTokenService<BasicSingleUseToken> links,
      PasswordHashingService hashingService,
      PasswordInputValidator inputValidator,
      PasswordInputPolicy inputPolicy,
      CredentialLifecycleService lifecycleService,
      Clock clock,
      JCustosAuditService auditService,
      AbuseDetectionService abuseDetection,
      CredentialChangeListener changeListener,
      CompromisedPasswordScreen compromisedScreen,
      PasswordRules rules) {
    this.auditService = auditService;
    this.credentialStore = Objects.requireNonNull(credentialStore, "credentialStore");
    this.resetStore = Objects.requireNonNull(resetStore, "resetStore");
    this.tokens = Objects.requireNonNull(tokens, "tokens");
    this.links = Objects.requireNonNull(links, "links");
    this.hashingService = Objects.requireNonNull(hashingService, "hashingService");
    this.inputValidator = Objects.requireNonNull(inputValidator, "inputValidator");
    this.inputPolicy = Objects.requireNonNull(inputPolicy, "inputPolicy");
    this.lifecycleService = Objects.requireNonNull(lifecycleService, "lifecycleService");
    this.clock = Objects.requireNonNull(clock, "clock");
    this.abuseDetection = abuseDetection;
    this.changeListener = Objects.requireNonNull(changeListener, "changeListener");
    this.compromisedScreen = Objects.requireNonNull(compromisedScreen, "compromisedScreen");
    this.rules = Objects.requireNonNull(rules, "rules");
  }

  /**
   * Returns a copy of this service that asks {@code abuseDetection} before it
   * accepts a reset request (JS-SEC-121, CWE-799).
   *
   * <p>The request is admitted as {@link AbuseAttemptType#RESET_REQUEST}
   * with the username, the client address handed to
   * {@link #issue(String, Duration, String)} and {@link TenantId#DEFAULT}.
   * {@link AbuseDecision.Block} and
   * {@link AbuseDecision.RequireAdditionalCheck} refuse the request with
   * {@link ResetTokenCreationResult.Blocked} — the service cannot perform an
   * additional check itself, so it fails closed; an adapter that offers a
   * step-up evaluates the throttle itself and uses a service without this
   * seam. Since 00.87.00 (SC183, CWE-799, decision SC183-D1)
   * {@link AbuseDecision.Delay} refuses the request in the same way and counts
   * it as {@link AttemptOutcome#FAILURE}: the service cannot pause, and
   * {@link ResetTokenCreationResult} cannot tell the adapter about a pause, so
   * a delay that let the request pass left only the block threshold in force.
   * With {@code AbuseLimitsPolicy.defaults()} an account gets three links and
   * a client address ten per hour; until 00.86.00 a delayed request was issued
   * and the limits were six and thirty. The service reports every request it
   * admitted back to the throttle - through
   * {@link AbuseDetectionService#complete}, or
   * {@link AbuseDetectionService#abandon} for one it refuses on a step-up
   * decision - so the adapter must not record {@code RESET_REQUEST} a second
   * time. Since 00.84.30 (SB02, CWE-367) the request is admitted through
   * {@link AbuseDetectionService#admit}, which an implementation such as
   * {@code InMemoryAbuseDetectionService} makes atomic, so a concurrent burst
   * passes no more requests than the limit; an exception between the admission
   * and the outcome is reported as a failure.</p>
   *
   * @param abuseDetection the throttle; non-null
   * @return a new service; this instance is unchanged
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  public PasswordResetService withAbuseDetection(AbuseDetectionService abuseDetection) {
    return new PasswordResetService(credentialStore, resetStore, tokens, links, hashingService,
        inputValidator, inputPolicy, lifecycleService, clock, auditService,
        Objects.requireNonNull(abuseDetection, "abuseDetection"), changeListener,
        compromisedScreen, rules);
  }

  /**
   * Returns a copy of this service that notifies {@code listener} after every
   * consumed reset (JS-SEC-128, CWE-613).
   * {@link eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener}
   * raises the subject's security version and revokes remember-me and
   * refresh tokens.
   *
   * @param listener the hook; non-null
   * @return a new service; this instance is unchanged
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  public PasswordResetService withCredentialChangeListener(CredentialChangeListener listener) {
    return new PasswordResetService(credentialStore, resetStore, tokens, links, hashingService,
        inputValidator, inputPolicy, lifecycleService, clock, auditService,
        abuseDetection, Objects.requireNonNull(listener, "listener"), compromisedScreen,
        rules);
  }

  /**
   * Returns a copy of this service that checks the new password of every
   * consumed reset against {@code checker} before it is hashed (NIST SP
   * 800-63B §5.1.1.2, CWE-521).
   *
   * <p>The check runs after the token and the structure of the new password
   * have been checked and before the token is claimed: a listed password, and
   * a check that could not be carried out under
   * {@link eu.jsentinel.jcustos.credential.compromised.CheckFailurePolicy#BLOCK},
   * fail the consume with {@link PasswordResetConsumeResult.Failed}, the link
   * stays usable and nothing is hashed. {@code ALLOW} and {@code WARN} let a
   * reset whose check failed proceed. Since 00.87.00 (SL034) every check without a
   * verdict publishes
   * {@link eu.jsentinel.jcustos.audit.CompromisedPasswordCheckFailed}. With
   * {@link CompromisedPasswordPolicy#checkOnSetOrChange()} {@code false} the
   * checker is not asked.</p>
   *
   * @param checker the checker; non-null
   * @param policy  when it runs and how a failed check counts; non-null
   * @return a new service; this instance is unchanged
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  public PasswordResetService withCompromisedPasswordCheck(
      CompromisedPasswordChecker checker, CompromisedPasswordPolicy policy) {
    return new PasswordResetService(credentialStore, resetStore, tokens, links, hashingService,
        inputValidator, inputPolicy, lifecycleService, clock, auditService,
        abuseDetection, changeListener, new CompromisedPasswordScreen(checker, policy), rules);
  }

  /**
   * Returns a copy of this service that refuses a new password the account used before and
   * records the new password of every consumed reset in the history (SL043, CWE-521).
   *
   * <p>The check runs on a link whose verifier matched, after the comparison with the stored
   * password (SB22) and before the link is claimed: a retained entry that verifies fails the
   * consume with {@link PasswordResetConsumeResult.Failed} and the audit reason
   * {@link PasswordResetRejected.Reason#REUSED_PASSWORD}; a history that could not be checked
   * ({@link PasswordHistoryCheck.Indeterminate}) fails it with
   * {@link PasswordResetRejected.Reason#UNAVAILABLE}. In both cases the link stays usable for
   * another password; refusals for reuse count towards the
   * {@value #MAX_SAME_SECRET_REFUSALS} refusals after which a link is retired. Once the new
   * password is written, its envelope is recorded with {@link PasswordHistoryService#recordNew}
   * under the record's user name; a failure there is logged and does not undo the reset. With
   * a disabled policy nothing is checked or recorded.</p>
   *
   * @param history the history service; non-null
   * @param policy  the active history policy; non-null
   * @return a new service; this instance is unchanged
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public PasswordResetService withPasswordHistory(
      PasswordHistoryService history, PasswordHistoryPolicy policy) {
    return new PasswordResetService(credentialStore, resetStore, tokens, links, hashingService,
        inputValidator, inputPolicy, lifecycleService, clock, auditService,
        abuseDetection, changeListener, compromisedScreen, rules.withHistory(
            Objects.requireNonNull(history, "history"),
            Objects.requireNonNull(policy, "policy")));
  }

  /**
   * Returns a copy of this service that checks the new password of every consume against the
   * context-aware rules of {@code validator} - the user name, the parts of the e-mail address
   * and the operator's forbidden terms (SL043, CWE-521).
   *
   * <p>The check is free and runs on a link whose verifier matched, once the credential of the
   * link is resolved and before the link is claimed; {@code contextOf} builds the context from
   * the stored record. A violation fails the consume with
   * {@link PasswordResetConsumeResult.Failed} and the audit reason
   * {@link PasswordResetRejected.Reason#NEW_PASSWORD_REJECTED}; the link stays usable. A
   * {@code contextOf} that throws or returns {@code null} fails it with
   * {@link PasswordResetRejected.Reason#UNAVAILABLE}: a rule that could not be applied is not
   * passed.</p>
   *
   * @param validator the context-aware validator; non-null
   * @param contextOf the context of an account; non-null
   * @return a new service; this instance is unchanged
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public PasswordResetService withContextAwareValidation(
      ContextAwarePasswordValidator validator,
      Function<CredentialRecord, PasswordContext> contextOf) {
    return new PasswordResetService(credentialStore, resetStore, tokens, links, hashingService,
        inputValidator, inputPolicy, lifecycleService, clock, auditService,
        abuseDetection, changeListener, compromisedScreen, rules.withContextRules(
            Objects.requireNonNull(validator, "validator"),
            Objects.requireNonNull(contextOf, "contextOf")));
  }

  /**
   * Issues a fresh reset token. Returns either a {@code Created} with
   * the wire token, or an opaque failure — callers must surface the
   * same generic message in both cases (CWE-203).
   *
   * <p>Equivalent to {@link #issue(String, Duration, String)} without a
   * client address.</p>
   */
  public ResetTokenCreationResult issue(String username, Duration ttl) {
    return issue(username, ttl, null);
  }

  /**
   * Issues a fresh reset token for a request that came from
   * {@code clientAddress}.
   *
   * <p>The status of a usable credential is not changed (JS-SEC-121): the
   * owner can keep signing in with the current password while the link is
   * open. Only a {@link CredentialStatus#COMPROMISED} credential moves to
   * {@link CredentialStatus#RESET_PENDING}.</p>
   *
   * <p>When a throttle is configured
   * ({@link #withAbuseDetection(AbuseDetectionService)}) and refuses the
   * request, the result is {@link ResetTokenCreationResult.Blocked} for known
   * and unknown usernames alike; no token is issued and no open link is
   * retired.</p>
   *
   * <p>The status is read again once the new link is stored (SB20, CWE-367).
   * Since 00.84.30 a link whose account was moved meanwhile to
   * {@link CredentialStatus#DISABLED}, or to
   * {@link CredentialStatus#COMPROMISED} by a change that retires reset links
   * ({@link CredentialLifecycleService#retiresResetLinks}), is retired at once
   * and the result is {@link ResetTokenCreationResult.Blocked}: the lifecycle
   * service writes the status before it retires the open links and could
   * otherwise miss the link stored in between, which would become redeemable
   * once the account is re-enabled. A credential on the reset service's own
   * way back from {@code RESET_PENDING} to {@code COMPROMISED} keeps its link
   * as before.</p>
   *
   * <p>A reset-token store that is full of other open links refuses to store
   * the link of an account that holds none (NB04): the result is
   * {@link ResetTokenCreationResult.Blocked}, nothing is retired, and
   * {@link PasswordResetRejected} with
   * {@link PasswordResetRejected.Reason#CAPACITY_EXCEEDED} is audited. Since
   * 00.85.00 (NB04-1, CWE-203) this replaces the
   * {@link IllegalStateException} with the store's capacity-exceeded code, so
   * a full store is no longer visible to the caller as a different answer.
   * With a throttle the request counts as a failed attempt, as it did when it
   * threw.</p>
   *
   * @param username      the credential's username; non-null
   * @param ttl           lifetime of the link; positive
   * @param clientAddress resolved client address for the per-address
   *                      throttle, or {@code null} when unknown
   * @return the outcome; adapters surface the same public response for all
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  public ResetTokenCreationResult issue(String username, Duration ttl, String clientAddress) {
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(ttl, "ttl");
    if (ttl.isZero() || ttl.isNegative()) {
      throw new IllegalArgumentException("ttl must be positive");
    }
    Instant now = Instant.now(clock);
    sweepRefusalAuditIfDue(now);

    // JS-SEC-121 (CWE-799, CWE-645): ask the throttle before anything is
    // touched. A refused request must neither mint a token nor retire the link
    // the owner already holds — otherwise repeating the request is all it takes
    // to keep every delivered link dead. The answer is the same for known and
    // unknown usernames (CWE-203).
    AbuseAttemptContext attempt = abuseDetection == null ? null
        : new AbuseAttemptContext(AbuseAttemptType.RESET_REQUEST,
            Optional.of(username), Optional.ofNullable(clientAddress),
            TenantId.DEFAULT, now);
    if (attempt == null) {
      return issueAdmitted(username, ttl, now);
    }
    // SB02 (CWE-367, CWE-362): admit decides and counts in one step - the
    // read-only evaluate let every request of a concurrent burst see the same
    // count. Every admitted request is reported back exactly once below.
    AbuseDecision decision = abuseDetection.admit(attempt);
    if (decision instanceof AbuseDecision.Block) {
      refused(now, LogFieldScrubber.scrubAndBound(username), null,
          PasswordResetRejected.Reason.THROTTLED);
      return ResetTokenCreationResult.Blocked.INSTANCE;
    }
    if (decision instanceof AbuseDecision.RequireAdditionalCheck) {
      // The service cannot run a step-up: refused, and the admission given back.
      abandonAttempt(attempt);
      refused(now, LogFieldScrubber.scrubAndBound(username), null,
          PasswordResetRejected.Reason.THROTTLED);
      return ResetTokenCreationResult.Blocked.INSTANCE;
    }
    if (decision instanceof AbuseDecision.Delay) {
      // SC183 (CWE-799, decision SC183-D1): the service cannot pause and its result
      // cannot carry the pause - refused, and counted, so the block stays reachable.
      completeAttempt(attempt, AttemptOutcome.FAILURE);
      refused(now, LogFieldScrubber.scrubAndBound(username), null,
          PasswordResetRejected.Reason.THROTTLED);
      return ResetTokenCreationResult.Blocked.INSTANCE;
    }
    // XR09-6 (CWE-755): an exception between admission and outcome counts as a
    // failure - given back instead, input that makes the issue throw would buy
    // free requests.
    AttemptOutcome outcome = AttemptOutcome.FAILURE;
    try {
      ResetTokenCreationResult result = issueAdmitted(username, ttl, now);
      if (result instanceof ResetTokenCreationResult.Created) {
        outcome = AttemptOutcome.SUCCESS;
      }
      return result;
    } finally {
      completeAttempt(attempt, outcome);
    }
  }

  /**
   * Issues the token for a request the throttle admitted (or for a service
   * without a throttle): everything of {@link #issue(String, Duration, String)}
   * after the admission.
   */
  private ResetTokenCreationResult issueAdmitted(String username, Duration ttl, Instant now) {
    Optional<CredentialRecord> credential = credentialStore.findByUsername(username);
    if (credential.isEmpty()) {
      // SB23 (CWE-117): the name of the request names no account - scrubbed and bounded.
      refused(now, LogFieldScrubber.scrubAndBound(username), null,
          PasswordResetRejected.Reason.UNKNOWN_USER);
      return ResetTokenCreationResult.UnknownUser.INSTANCE;
    }
    // JS-SEC-123 (CWE-178): from here on the account is named the way its
    // record names it. The store decided that the requested spelling is this
    // account; keying the tokens on the request's spelling instead would give
    // every spelling a link of its own that the next request does not retire.
    final String account = credential.get().username();
    CredentialStatus status = credential.get().status();
    // SB20 (CWE-367): whether a RESET_PENDING credential is on the reset
    // service's own way out of COMPROMISED - see the check after the save. A
    // concurrent releaseLapsedReset writes COMPROMISED first and forgets the
    // origin after it, so the origin is read between two reads of the status:
    // a status still RESET_PENDING on the second read vouches for the origin
    // read before it.
    CredentialStatus originBeforeSave = null;
    if (status == CredentialStatus.RESET_PENDING) {
      originBeforeSave = resetStore.statusBeforeReset(account).orElse(null);
      status = credentialStore.findByUsername(account)
          .map(CredentialRecord::status).orElse(status);
    }
    // JS-SEC-076 (CWE-284): a reset IS the way out of COMPROMISED — it rotates
    // the secret. Only DISABLED stays blocked; re-enabling is an administrative
    // decision, not something a password-reset link may perform.
    if (status == CredentialStatus.DISABLED) {
      refused(now, account, null, PasswordResetRejected.Reason.ACCOUNT_DISABLED);
      return ResetTokenCreationResult.Blocked.INSTANCE;
    }

    // JS-SEC-074 (CWE-640): only the newest link may work - an older
    // intercepted link dies the moment the user asks again. JS-SEC-121: this
    // point is only reached by a request that passed the throttle above.
    // NB04 (CWE-362): retiring the open siblings and storing the new link are
    // one store operation. As two steps, overlapping admitted requests each
    // retired the siblings they saw and then stored their own link, so several
    // links stayed open. A full store refuses without retiring anything.
    // ER07-B: the single-use core mints the link and issues it through
    // ResetTokenStore.replaceOpenTokens.
    Result<SingleUseTokenService.IssuedToken<BasicSingleUseToken>, IssueRefusal> stored =
        links.issue(TokenOwner.of(account), ttl, null, BasicSingleUseToken::of);
    if (stored.isFailure()) {
      // NB04-1 (CWE-203, CWE-770): the same Blocked as every other refusal - an
      // exception here surfaced as a server error that told the caller that the
      // account exists and held no open link. The reason goes to the audit.
      refused(now, account, null, PasswordResetRejected.Reason.CAPACITY_EXCEEDED);
      return ResetTokenCreationResult.Blocked.INSTANCE;
    }
    SelectorVerifierToken token = wireToken(stored.getOrThrow().token());

    // The status is read again after the token is stored. JS-SEC-121: a
    // concurrent releaseLapsedReset which just returned the credential to
    // COMPROMISED must not strand the new link (handled below).
    CredentialStatus current = credentialStore.findByUsername(account)
        .map(CredentialRecord::status).orElse(status);
    // SB20 (CWE-367, CWE-613, CWE-640): a status change that retires the open
    // links - DISABLED, or COMPROMISED on any route but the reset service's
    // own way back from RESET_PENDING - may have landed between the read above
    // and the save. The lifecycle service writes the status first and retires
    // the links after it, so its retirement can miss the link just stored, and
    // that link would be redeemable once the account is re-enabled within its
    // lifetime. The link is retired here and the request refused instead.
    // A credential read as RESET_PENDING on the reset service's own way out of
    // COMPROMISED keeps the link when a concurrent releaseLapsedReset returns
    // it to COMPROMISED - the lifecycle service keeps the links on that move
    // as well. That release may already have forgotten the origin, so the
    // origin is the one read before the save.
    boolean ownWayBack = status == CredentialStatus.RESET_PENDING
        && current == CredentialStatus.COMPROMISED
        && originBeforeSave == CredentialStatus.COMPROMISED;
    if (current != status && !ownWayBack
        && CredentialLifecycleService.retiresResetLinks(resetStore, account, status, current)) {
      resetStore.markExpiredIfCurrent(token.selector(), ResetTokenStatus.ISSUED);
      refused(now, account, null, current == CredentialStatus.DISABLED
          ? PasswordResetRejected.Reason.ACCOUNT_DISABLED
          : PasswordResetRejected.Reason.CREDENTIAL_STATE);
      return ResetTokenCreationResult.Blocked.INSTANCE;
    }
    publish(new PasswordResetRequested(now, account, token.selector()));

    // JS-SEC-121 (CWE-645, CWE-640): an unauthenticated request does not change
    // the status of a usable credential — ACTIVE, MUST_CHANGE, REHASH_REQUIRED,
    // DEPRECATED_ALGORITHM and LOCKED stay what they are, and the password
    // login keeps working until consume replaces the password. The only
    // transition left is COMPROMISED -> RESET_PENDING (JS-SEC-076): that
    // credential is blocked either way, and RESET_PENDING tells consume that
    // the reset was requested after the compromise was recorded.
    if (current == CredentialStatus.COMPROMISED) {
      enterResetPending(account);
    }
    return new ResetTokenCreationResult.Created(token);
  }

  /**
   * The issued link as the token the caller hands out; the single-use secret is destroyed once
   * it is read (CWE-226).
   */
  private SelectorVerifierToken wireToken(SecretValue issued) {
    char[] wire = issued.asChars();
    try {
      return tokens.parse(new String(wire)).orElseThrow(() -> new IllegalStateException(
          "the single-use core issued a link that is not a selector/verifier token"));
    } finally {
      java.util.Arrays.fill(wire, '\0');
      issued.destroy();
    }
  }

  /**
   * Returns a credential to the status it had before a reset moved it to
   * {@link CredentialStatus#RESET_PENDING}, once no open reset link is left
   * for it (JS-SEC-121, CWE-645).
   *
   * <p>There is no timer in the core. The check runs when an expired link, or
   * a stored link with a wrong verifier, is presented to {@link #consume}, and
   * adapters call this method where a
   * {@code RESET_PENDING} credential shows up — typically in the login path
   * before the lifecycle decision is evaluated — or from a housekeeping job.
   * It is cheap and idempotent.</p>
   *
   * <p>Only a credential whose earlier status the {@link ResetTokenStore}
   * recorded is touched ({@link ResetTokenStore#statusBeforeReset}); the
   * reset service records it for the path out of {@code COMPROMISED}. A
   * credential that is {@code RESET_PENDING} for another reason — set by an
   * administrator, or by a version before 00.84.00 — is left alone and
   * leaves that status through a consumed reset.</p>
   *
   * @param username the credential's username; non-null
   * @return the credential's status after the check, empty for an unknown username
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  public Optional<CredentialStatus> releaseLapsedReset(String username) {
    Objects.requireNonNull(username, "username");
    Optional<CredentialRecord> credential = credentialStore.findByUsername(username);
    if (credential.isEmpty()) {
      return Optional.empty();
    }
    // JS-SEC-123 (CWE-178): the tokens are keyed on the record's own name.
    String account = credential.get().username();
    releaseIfLapsed(account, Instant.now(clock));
    return credentialStore.findByUsername(account).map(CredentialRecord::status);
  }

  /**
   * Consumes the supplied wire token, atomically replacing the
   * credential's hash with the supplied new password and marking the
   * token CONSUMED.
   *
   * <p>Returns {@code Succeeded} only when every step succeeded; any
   * failure path returns {@code Failed} so the public response stays
   * generic (CWE-203 / CWE-209).</p>
   *
   * <p>The token is claimed before the password is hashed and written
   * (JS-SEC-128, CWE-367). A token whose claim succeeded stays consumed even
   * when the write that follows fails; the user then asks for a new link.</p>
   *
   * <p>A new password that verifies against the stored hash is refused with
   * {@code Failed} before the claim (SB22, CWE-620): writing it would count as
   * a rotation that did not happen. The link stays usable for another
   * password until it has been refused for the stored password
   * {@value #MAX_SAME_SECRET_REFUSALS} times; then it is retired like an
   * expired link. A verification the KDF limiter sheds fails the consume
   * without a claim as well.</p>
   *
   * <p>Every failure publishes {@link PasswordResetRejected} with its reason,
   * throttled per reason, account and selector (SB23); see the class
   * description.</p>
   *
   * <p>Equivalent to {@link #consume(String, SecretValue, String)} without a client
   * address.</p>
   *
   * @return {@link PasswordResetConsumeResult.Succeeded} with the account's name, which the
   *     adapter does not show to the holder of the link, or
   *     {@link PasswordResetConsumeResult.Failed}
   */
  public PasswordResetConsumeResult consume(
      String wireToken, SecretValue newPassword) {
    return consume(wireToken, newPassword, null);
  }

  /**
   * Consumes the supplied wire token for a request that came from {@code clientAddress}; see
   * {@link #consume(String, SecretValue)}. With a throttle
   * ({@link #withAbuseDetection(AbuseDetectionService)}) every call is admitted as
   * {@link AbuseAttemptType#RESET_CONSUME} with the client address before the token is parsed;
   * a refused call fails with {@link PasswordResetConsumeResult.Failed} and the audit reason
   * {@link PasswordResetRejected.Reason#THROTTLED} (SL046, CWE-799). {@link AbuseDecision.Block},
   * {@link AbuseDecision.RequireAdditionalCheck} and, since SC183 (decision SC183-D1),
   * {@link AbuseDecision.Delay} refuse; a delayed call counts as a failure. The service reports
   * every admitted call back, so the adapter must not record {@code RESET_CONSUME} a second
   * time.
   *
   * @param wireToken     the link as the holder presents it
   * @param newPassword   the new password; non-null
   * @param clientAddress resolved client address for the per-address limit of the throttle, or
   *                      {@code null} when unknown
   * @return {@link PasswordResetConsumeResult.Succeeded} with the account's name, or
   *     {@link PasswordResetConsumeResult.Failed}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public PasswordResetConsumeResult consume(
      String wireToken, SecretValue newPassword, String clientAddress) {
    Objects.requireNonNull(newPassword, "newPassword");
    Instant now = Instant.now(clock);
    sweepRefusalAuditIfDue(now);
    if (abuseDetection == null) {
      return consumeAdmitted(wireToken, newPassword, now);
    }
    // SL046 (CWE-799, decision SL046-D2): every presented link counts against the
    // client's RESET_CONSUME budget before anything is parsed or looked up, so a flood of
    // guessed links costs neither store accesses nor KDF runs once it is refused.
    AbuseAttemptContext attempt = new AbuseAttemptContext(AbuseAttemptType.RESET_CONSUME,
        Optional.empty(), Optional.ofNullable(clientAddress), TenantId.DEFAULT, now);
    AbuseDecision decision = abuseDetection.admit(attempt);
    if (decision instanceof AbuseDecision.Block
        || decision instanceof AbuseDecision.RequireAdditionalCheck
        || decision instanceof AbuseDecision.Delay) {
      if (decision instanceof AbuseDecision.RequireAdditionalCheck) {
        // The service cannot run a step-up: refused, and the admission given back.
        abandonAttempt(attempt);
      } else if (decision instanceof AbuseDecision.Delay) {
        // SC183 (decision SC183-D1): no pause is possible - refused and counted.
        completeAttempt(attempt, AttemptOutcome.FAILURE);
      }
      return failed(now, null, null, PasswordResetRejected.Reason.THROTTLED);
    }
    // XR09-6 (CWE-755): an exception between admission and outcome counts as a failure.
    AttemptOutcome outcome = AttemptOutcome.FAILURE;
    try {
      PasswordResetConsumeResult result = consumeAdmitted(wireToken, newPassword, now);
      if (result instanceof PasswordResetConsumeResult.Succeeded) {
        outcome = AttemptOutcome.SUCCESS;
      }
      return result;
    } finally {
      completeAttempt(attempt, outcome);
    }
  }

  /**
   * Consumes a link the throttle admitted (or for a service without a throttle): everything
   * of {@link #consume(String, SecretValue, String)} after the admission.
   */
  private PasswordResetConsumeResult consumeAdmitted(
      String wireToken, SecretValue newPassword, Instant now) {
    Optional<SelectorVerifierToken> parsed = tokens.parse(wireToken);
    if (parsed.isEmpty()) {
      // SB23: nothing of a token that does not parse is recorded - it may be anything.
      return failed(now, null, null, PasswordResetRejected.Reason.MALFORMED_TOKEN);
    }
    SelectorVerifierToken token = parsed.get();

    Optional<ResetTokenRecord> stored = resetStore.findBySelector(token.selector());
    if (stored.isEmpty()) {
      // SB23 (CWE-117): a selector nobody issued - scrubbed and bounded.
      return failed(now, null, LogFieldScrubber.scrubAndBound(token.selector()),
          PasswordResetRejected.Reason.UNKNOWN_SELECTOR);
    }
    final String account = stored.get().username();
    final String selector = stored.get().selector();

    // ER07-B: the single-use core verifies the verifier in constant time
    // (TokenDigestService.verifyVerifier), runs the checks of the new password on the
    // open link and only then claims it. The claim is ResetTokenStore.consumeRetiringOpenTokens:
    // JS-SEC-128 (CWE-367, CWE-640) the token is claimed FIRST - hashing and writing the
    // password happen only for the caller whose claim succeeded; in the order used before
    // 00.84.00 (hash write first, claim second) one token could write two passwords.
    // JS-SEC-074 (CWE-640): the same step retires every other open link of the account, so
    // no other link may reset the password a second time. Until 00.85.00 the siblings were
    // retired one by one after the write, so a sibling claimed in that window could write a
    // second password.
    ConsumeCheck check = new ConsumeCheck(newPassword, now);
    Result<BasicSingleUseToken, RedeemRefusal<BasicSingleUseToken>> redeemed;
    try (SecretValue presented = SecretValue.ofString(wireToken)) {
      redeemed = links.redeem(TenantId.DEFAULT, presented, check);
    }
    publishUncheckedScreening(now, account, check.screening);
    if (redeemed instanceof Result.Failure<BasicSingleUseToken,
        RedeemRefusal<BasicSingleUseToken>> refused) {
      return refusedConsume(refused.error(), check, account, selector, token.selector(), now);
    }
    CredentialRecord credentialRecord = check.credential;
    sameSecretRefusals.remove(selector);

    // From here on the token is spent. If hashing throws or the compare-and-swap
    // loses against a concurrent credential change, the reset fails and the
    // token stays consumed — a link must never become usable again.
    PasswordHashResult newHash;
    try {
      newHash = hashingService.hash(newPassword);
    } catch (PasswordNotRepresentableException notRepresentable) {
      // SL032 (CWE-755): defence in depth behind the check on the open link, for a hashing
      // service or provider that refuses only inside hash. The link stays spent, but the
      // holder gets an orderly refusal instead of an exception.
      return failed(now, account, selector, PasswordResetRejected.Reason.NEW_PASSWORD_REJECTED);
    }
    // JS-SEC-161 (CWE-620): a new secret - the store records the change and
    // clears the compromise marker in the same step as the hash.
    // SL044 (CWE-367): the witness is the whole record the claim checked. A status
    // set since then - COMPROMISED, then DISABLED - leaves the hash alone; with the
    // hash as the only witness the write would clear the marker it never saw.
    CredentialUpdateResult credUpdate = credentialStore.replaceSecretIfUnchanged(
        credentialRecord,
        newHash.encodedHash(),
        now);
    if (!(credUpdate instanceof CredentialUpdateResult.Updated)) {
      return failed(now, account, selector, PasswordResetRejected.Reason.UPDATE_CONFLICT);
    }

    // JS-SEC-074 (CWE-640): the claim above already retired the other open links.
    publish(new PasswordResetCompleted(now, account, selector));

    // SL043: the new envelope joins the history under the record's own name.
    PasswordHistoryService history = rules.history();
    if (history != null) {
      try {
        history.recordNew(account, newHash.encodedHash(), now, rules.historyPolicy());
      } catch (RuntimeException failure) {
        logger().warn("credential/reset-history-not-recorded: the new password of user '{}'"
                + " could not be recorded in the password history: {}",
            LogFieldScrubber.scrub(account), failure.getClass().getName());
      }
    }

    // Move the credential back to ACTIVE. JS-SEC-161 (CWE-620): MUST_CHANGE is
    // cleared too - the reset wrote a secret only the owner of the recovery
    // channel chose, which is what MUST_CHANGE asks for, and for a credential
    // that went COMPROMISED -> MUST_CHANGE the reset is the only way back,
    // because PasswordChangeService refuses a change while the compromise is
    // recorded.
    CredentialStatus statusBefore = credentialRecord.status();
    if ((statusBefore == CredentialStatus.RESET_PENDING
        || statusBefore == CredentialStatus.MUST_CHANGE)
        && lifecycleService.isAllowed(statusBefore, CredentialStatus.ACTIVE)) {
      try {
        lifecycleService.transition(account,
            statusBefore, CredentialStatus.ACTIVE,
            "reset-consumed");
      } catch (InvalidStatusTransitionException refused) {
        // JS-SEC-161: only a store that does not record the new secret gets here
        // (replaceSecretIfUnchanged left the compromise marker in place). The
        // password is replaced; the credential keeps its status.
        logger().warn("credential/rotation-not-recorded: the password of user '{}' was"
            + " reset, but the credential store did not record the new secret, so the"
            + " credential stays {}: {}", LogFieldScrubber.scrub(account),
            statusBefore, refused.getClass().getName());
      }
    }
    // JS-SEC-121: the reset completed; there is no earlier status to return to.
    resetStore.forgetStatusBeforeReset(account);

    // JS-SEC-128 (CWE-613): whatever was obtained with the old password is
    // handed to the listener for revocation. The password is already replaced,
    // so a failing listener is logged and does not turn the reset into a failure.
    // SL052 (CWE-117): the name is scrubbed; SL210 (CWE-532): of the failure the class only.
    try {
      changeListener.credentialChanged(account,
          CredentialChangeListener.Cause.PASSWORD_RESET, now);
    } catch (RuntimeException failure) {
      logger().warn("credential/reset-listener-failed: listener failed after the "
              + "password reset of user '{}': {}", LogFieldScrubber.scrub(account),
          failure.getClass().getName());
    }
    // SL043: the adapter learns which account the link belonged to, for its own follow-up.
    return new PasswordResetConsumeResult.Succeeded(account);
  }

  /**
   * SB22 (CWE-620, CWE-307): counts a refusal of the stored password for the
   * link of {@code record} and retires the link at
   * {@link #MAX_SAME_SECRET_REFUSALS}, so that an open link is no unlimited
   * oracle for the current password. A retired link of a credential on the path
   * out of {@code COMPROMISED} returns it there, as a lapsed link does.
   */
  private void refuseSameSecret(BasicSingleUseToken link, Instant now) {
    String account = link.owner().key();
    int count = countRefusal(link, now);
    logger().warn("credential/reset-same-secret-refused: a password reset of user '{}' was"
            + " refused because the new password is the stored one (refusal {} of {})",
        LogFieldScrubber.scrub(account), count, MAX_SAME_SECRET_REFUSALS);
    retireAfterRefusals(link, count, now);
  }

  /**
   * SL043 (CWE-521, CWE-203): counts a refusal of an earlier password of the account for the
   * link of {@code link} towards the same bound as a refusal of the stored password, so that an
   * open link is no unlimited oracle for the account's history either.
   */
  private void refuseReused(BasicSingleUseToken link, Instant now) {
    String account = link.owner().key();
    int count = countRefusal(link, now);
    logger().warn("credential/reset-reused-password-refused: a password reset of user '{}' was"
            + " refused because the new password is a retained earlier one (refusal {} of {})",
        LogFieldScrubber.scrub(account), count, MAX_SAME_SECRET_REFUSALS);
    retireAfterRefusals(link, count, now);
  }

  /** Counts one refusal of an oracle answer for the link and returns the count (SB22, SL043). */
  private int countRefusal(BasicSingleUseToken link, Instant now) {
    if (sameSecretRefusals.size() > SAME_SECRET_PRUNE_THRESHOLD) {
      sameSecretRefusals.values().removeIf(entry -> !entry.expiresAt().isAfter(now));
    }
    SameSecretRefusals counted = sameSecretRefusals.merge(link.lookupKey(),
        new SameSecretRefusals(1, link.expiresAt()),
        (earlier, one) -> new SameSecretRefusals(earlier.count() + 1, earlier.expiresAt()));
    return counted.count();
  }

  /** Retires the link once {@code count} reached {@link #MAX_SAME_SECRET_REFUSALS} (SB22). */
  private void retireAfterRefusals(BasicSingleUseToken link, int count, Instant now) {
    String selector = link.lookupKey();
    String account = link.owner().key();
    if (count < MAX_SAME_SECRET_REFUSALS) {
      return;
    }
    sameSecretRefusals.remove(selector);
    ResetTokenUpdateResult retired =
        resetStore.markExpiredIfCurrent(selector, ResetTokenStatus.ISSUED);
    if (retired instanceof ResetTokenUpdateResult.Updated) {
      logger().warn("credential/reset-link-retired-same-secret: the password reset link of"
              + " user '{}' was retired after {} refusals of the stored or an earlier password",
          LogFieldScrubber.scrub(account), MAX_SAME_SECRET_REFUSALS);
    }
    // JS-SEC-121: like a lapsed link - the last open link of a credential on the
    // path out of COMPROMISED takes it back there.
    releaseIfLapsed(account, now);
  }

  /** Refusals of the stored password for one link, and when the link lapses (SB22). */
  private record SameSecretRefusals(int count, Instant expiresAt) {
  }

  /**
   * COMPROMISED -> RESET_PENDING, remembering where the credential came from
   * (JS-SEC-076, JS-SEC-121).
   */
  private void enterResetPending(String username) {
    if (!lifecycleService.isAllowed(
        CredentialStatus.COMPROMISED, CredentialStatus.RESET_PENDING)) {
      return;
    }
    // Record the origin before the transition: a crash in between leaves a
    // record for a credential that is not RESET_PENDING, which releaseIfLapsed
    // ignores; the other order could leave RESET_PENDING without a way back.
    resetStore.rememberStatusBeforeReset(username, CredentialStatus.COMPROMISED);
    lifecycleService.transition(
        username, CredentialStatus.COMPROMISED, CredentialStatus.RESET_PENDING,
        "reset-issued");
  }

  /**
   * JS-SEC-121 (CWE-645): returns a RESET_PENDING credential to its recorded
   * earlier status when it has no open, unexpired link left.
   */
  private void releaseIfLapsed(String username, Instant now) {
    Optional<CredentialStatus> origin = resetStore.statusBeforeReset(username);
    if (origin.isEmpty() || hasOpenToken(username, now)) {
      return;
    }
    Optional<CredentialRecord> credential = credentialStore.findByUsername(username);
    if (credential.isEmpty()
        || credential.get().status() != CredentialStatus.RESET_PENDING) {
      return;
    }
    CredentialStatus target = origin.get();
    if (!lifecycleService.isAllowed(CredentialStatus.RESET_PENDING, target)) {
      return;
    }
    CredentialUpdateResult released = lifecycleService.transition(
        username, CredentialStatus.RESET_PENDING, target, REASON_RESET_LAPSED);
    if (!(released instanceof CredentialUpdateResult.Updated)) {
      return;
    }
    // A request that stored a new link while the credential was still
    // RESET_PENDING saw nothing to do. Look again now that the status is
    // written: issue reads the status after it stored its token, this method
    // reads the tokens after it wrote the status — one of the two sees the other.
    if (target == CredentialStatus.COMPROMISED && hasOpenToken(username, now)) {
      enterResetPending(username);
      return;
    }
    resetStore.forgetStatusBeforeReset(username);
  }

  /**
   * @return whether {@code username} has a link that is still ISSUED and not
   *     past its expiry at {@code now}; links past their expiry are marked
   *     EXPIRED on the way
   */
  private boolean hasOpenToken(String username, Instant now) {
    boolean open = false;
    for (ResetTokenRecord candidate : resetStore.findByUsername(username)) {
      if (candidate.status() != ResetTokenStatus.ISSUED) {
        continue;
      }
      if (candidate.isExpired(now)) {
        resetStore.markExpiredIfCurrent(candidate.selector(), ResetTokenStatus.ISSUED);
      } else {
        open = true;
      }
    }
    return open;
  }

  /**
   * Reports the outcome of an admitted request to the throttle (SB02); gives
   * the admission back with it.
   */
  private void completeAttempt(AbuseAttemptContext attempt, AttemptOutcome outcome) {
    try {
      abuseDetection.complete(attempt, outcome);
    } catch (RuntimeException failure) {
      // The request itself is decided; a counter that could not be updated
      // must not turn an issued link into an error. SL210 (CWE-532): the class only - the
      // throttle is keyed by the requested address, and its message may repeat the key.
      logger().warn("credential/reset-throttle-record-failed: {}",
          failure.getClass().getName());
    }
  }

  /** Gives an admitted request that was refused after all back to the throttle (SB02). */
  private void abandonAttempt(AbuseAttemptContext attempt) {
    try {
      abuseDetection.abandon(attempt);
    } catch (RuntimeException failure) {
      // The request is refused either way. SL210 (CWE-532): the class only, as above.
      logger().warn("credential/reset-throttle-abandon-failed: {}",
          failure.getClass().getName());
    }
  }

  /**
   * ER07-B: the audit reason of a refused redemption. Every refusal is the same
   * {@link PasswordResetConsumeResult.Failed} for the caller (CWE-203); the reason goes to the
   * audit (SB23). A link whose checks passed but whose claim found it no longer open lost
   * against a concurrent change ({@link PasswordResetRejected.Reason#CLAIM_LOST}).
   */
  private PasswordResetConsumeResult refusedConsume(RedeemRefusal<BasicSingleUseToken> refusal,
                                                    ConsumeCheck check, String account,
                                                    String selector, String presentedSelector,
                                                    Instant now) {
    return switch (refusal) {
      case RedeemRefusal.Malformed<BasicSingleUseToken> malformed ->
          failed(now, null, null, PasswordResetRejected.Reason.MALFORMED_TOKEN);
      case RedeemRefusal.Unknown<BasicSingleUseToken> unknown ->
          // SB23 (CWE-117): the link was purged meanwhile - recorded like an unknown selector.
          failed(now, null, LogFieldScrubber.scrubAndBound(presentedSelector),
              PasswordResetRejected.Reason.UNKNOWN_SELECTOR);
      case RedeemRefusal.Mismatch<BasicSingleUseToken> mismatch -> {
        // JS-SEC-121: up to 00.85.00 an expired link released its credential whatever the
        // verifier; the check stays here, without telling the caller or the audit whether the
        // link was still open (no state oracle for a wrong verifier).
        releaseIfLapsed(account, now);
        yield failed(now, account, selector, PasswordResetRejected.Reason.VERIFIER_MISMATCH);
      }
      case RedeemRefusal.CheckFailed<BasicSingleUseToken> checkFailed ->
          failed(now, account, selector, check.refusal);
      case RedeemRefusal.AlreadyUsed<BasicSingleUseToken> used ->
          failed(now, account, selector, check.passed
              ? PasswordResetRejected.Reason.CLAIM_LOST : PasswordResetRejected.Reason.NOT_ISSUED);
      case RedeemRefusal.Retired<BasicSingleUseToken> retired ->
          // ER07-B acceptance 1: a displaced or retired link is recorded as such.
          failed(now, account, selector, check.passed
              ? PasswordResetRejected.Reason.CLAIM_LOST : PasswordResetRejected.Reason.RETIRED);
      case RedeemRefusal.Expired<BasicSingleUseToken> expired -> {
        sameSecretRefusals.remove(selector);
        // JS-SEC-121: the link lapsed unused. If it was the last open one of a
        // credential on the path out of COMPROMISED, the credential goes back.
        releaseIfLapsed(account, now);
        yield failed(now, account, selector, check.passed
            ? PasswordResetRejected.Reason.CLAIM_LOST : PasswordResetRejected.Reason.EXPIRED);
      }
    };
  }

  /**
   * The context-aware check of {@code newPassword} for {@code record} (SL043, CWE-521):
   * {@code Accepted} without configured rules; a failure when the context could not be built -
   * a rule that could not be applied is not passed.
   */
  private Result<PasswordInputValidationResult, String> checkContext(
      CredentialRecord record, SecretValue newPassword) {
    if (rules.contextValidator() == null) {
      return Result.success(PasswordInputValidationResult.Accepted.INSTANCE);
    }
    PasswordContext context;
    try {
      context = rules.contextOf().apply(record);
    } catch (RuntimeException failure) {
      logger().warn("credential/reset-context-unavailable: the password context of user '{}'"
              + " could not be built: {}", LogFieldScrubber.scrub(record.username()),
          failure.getClass().getName());
      return Result.failure(CONTEXT_UNAVAILABLE);
    }
    if (context == null) {
      logger().warn("credential/reset-context-unavailable: no password context for user '{}'",
          LogFieldScrubber.scrub(record.username()));
      return Result.failure(CONTEXT_UNAVAILABLE);
    }
    return Result.success(rules.contextValidator().validate(newPassword, inputPolicy, context));
  }

  /**
   * The optional password rules of SL043.
   *
   * @param history          the password history; may be {@code null}
   * @param historyPolicy    the policy of {@code history}; {@code null} without it
   * @param contextValidator the context-aware rules; may be {@code null}
   * @param contextOf        the context of an account; {@code null} without
   *                         {@code contextValidator}
   */
  private record PasswordRules(
      PasswordHistoryService history,
      PasswordHistoryPolicy historyPolicy,
      ContextAwarePasswordValidator contextValidator,
      Function<CredentialRecord, PasswordContext> contextOf) {

    static final PasswordRules NONE = new PasswordRules(null, null, null, null);

    PasswordRules withHistory(PasswordHistoryService service, PasswordHistoryPolicy policy) {
      return new PasswordRules(service, policy, contextValidator, contextOf);
    }

    PasswordRules withContextRules(ContextAwarePasswordValidator validator,
                                   Function<CredentialRecord, PasswordContext> context) {
      return new PasswordRules(history, historyPolicy, validator, context);
    }
  }

  /**
   * The checks of a consume that run on the open link after its verifier matched and before it
   * is claimed (ER07-B): the new password against the input policy, the credential, the
   * context-aware rules (SL043), the compromised-password check, the stored password (SB22) and
   * the password history (SL043). A failed check leaves the link
   * open, so the holder can choose another password with it; the reason is kept for the audit.
   */
  private final class ConsumeCheck implements Predicate<BasicSingleUseToken> {

    private final SecretValue newPassword;
    private final Instant now;
    /** Why the check refused; {@code null} while it did not. */
    private PasswordResetRejected.Reason refusal;
    /** The credential the checks passed on; {@code null} until they did. */
    private CredentialRecord credential;
    /** Whether every check passed, so that a refused claim lost a race. */
    private boolean passed;
    /** The compromised-password step, once it ran; {@code null} before (SL034). */
    private CompromisedPasswordScreen.Screening screening;

    private ConsumeCheck(SecretValue newPassword, Instant now) {
      this.newPassword = newPassword;
      this.now = now;
    }

    @Override
    public boolean test(BasicSingleUseToken link) {
      PasswordInputValidationResult inputCheck =
          inputValidator.validate(newPassword, inputPolicy);
      if (inputCheck instanceof PasswordInputValidationResult.Rejected) {
        return refuse(PasswordResetRejected.Reason.NEW_PASSWORD_REJECTED);
      }
      // SL032 (CWE-755): what the hashing algorithm cannot take - bcrypt's 71 UTF-8 bytes,
      // U+0000 - is refused on the open link. Found only by hash, after the claim, it spent
      // the link without setting a password.
      if (hashingService.inputViolation(newPassword).isPresent()) {
        return refuse(PasswordResetRejected.Reason.NEW_PASSWORD_REJECTED);
      }
      Optional<CredentialRecord> found = credentialStore.findByUsername(link.owner().key());
      if (found.isEmpty()) {
        return refuse(PasswordResetRejected.Reason.CREDENTIAL_MISSING);
      }
      CredentialRecord record = found.get();
      if (record.status() == CredentialStatus.DISABLED
          || record.status() == CredentialStatus.COMPROMISED) {
        return refuse(PasswordResetRejected.Reason.CREDENTIAL_STATE);
      }
      // SL043 (CWE-521): the context-aware rules need the account, which is known only now;
      // they are free, so they run before the list and the KDF.
      Result<PasswordInputValidationResult, String> contextCheck =
          checkContext(record, newPassword);
      if (contextCheck.isFailure()) {
        return refuse(PasswordResetRejected.Reason.UNAVAILABLE);
      }
      if (contextCheck.getOrThrow() instanceof PasswordInputValidationResult.Rejected) {
        return refuse(PasswordResetRejected.Reason.NEW_PASSWORD_REJECTED);
      }
      // NIST SP 800-63B §5.1.1.2 (CWE-521): a listed new password is refused like
      // a structurally invalid one - before the claim, so the link stays usable,
      // and before the KDF. Asked only for a token that verified, so an
      // unauthenticated request never reaches the online service.
      CompromisedPasswordScreen.Screening screened = compromisedScreen.assess(newPassword);
      // SL034 (CWE-778): kept for the audit event published after the redeem, outside the
      // store's claim.
      screening = screened;
      CompromisedPasswordScreen.Outcome outcome = screened.outcome();
      if (outcome == CompromisedPasswordScreen.Outcome.LISTED) {
        return refuse(PasswordResetRejected.Reason.COMPROMISED_PASSWORD);
      }
      // SL034: a check without a verdict that the policy lets pass is no refusal; any other
      // outcome is "could not check".
      if (outcome != CompromisedPasswordScreen.Outcome.ACCEPTED
          && outcome != CompromisedPasswordScreen.Outcome.ACCEPTED_UNCHECKED) {
        return refuse(PasswordResetRejected.Reason.UNAVAILABLE);
      }
      // SB22 (CWE-620): replaceSecretIfUnchanged records every write as a new secret
      // and clears the compromise marker; a fresh salt hides that the password is
      // the stored one. Writing the leaked password of a COMPROMISED credential
      // again would return it to ACTIVE with the rotation proof erased, and the
      // initial password would clear MUST_CHANGE. Checked before the claim, so the
      // link stays usable for another password, and only for a verified link, so
      // the KDF run is never spent on an unauthenticated request.
      CredentialVerificationResult sameSecret =
          hashingService.verify(newPassword, record.encodedHash());
      if (sameSecret.temporarilyUnavailable()) {
        return refuse(PasswordResetRejected.Reason.UNAVAILABLE);
      }
      if (sameSecret instanceof CredentialVerificationResult.Verified) {
        refuseSameSecret(link, now);
        return refuse(PasswordResetRejected.Reason.SAME_AS_CURRENT);
      }
      // SL043 (CWE-521): an earlier password of the account is no new secret either.
      // After the comparison with the stored one and only for a verified link, so the
      // KDF runs of the history are never spent on an unauthenticated request.
      PasswordHistoryService history = rules.history();
      if (history != null) {
        PasswordHistoryCheck reuse =
            history.check(record.username(), newPassword, rules.historyPolicy());
        if (reuse instanceof PasswordHistoryCheck.Reused) {
          refuseReused(link, now);
          return refuse(PasswordResetRejected.Reason.REUSED_PASSWORD);
        }
        if (reuse instanceof PasswordHistoryCheck.Indeterminate) {
          // JS-SEC-126 (CWE-636): "could not tell" is no "not reused".
          return refuse(PasswordResetRejected.Reason.UNAVAILABLE);
        }
      }
      credential = record;
      passed = true;
      return true;
    }

    private boolean refuse(PasswordResetRejected.Reason reason) {
      refusal = reason;
      return false;
    }
  }

  /**
   * Publishes the counted refusals whose second is over, of every account and
   * selector, one {@link PasswordResetRejected} per key and reason (SB23). Calls
   * of {@link #issue} and {@link #consume} do this themselves at most once a
   * second and for at most {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP}
   * events; a service that may see no further call - a quiet system after a
   * burst - needs this scheduled, for instance once a minute. It publishes every
   * due count before it returns: call it on a thread of its own, not on the
   * thread of a request.
   *
   * @return the number of events published
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public int publishDueRefusalAudit() {
    return flushRefusalAudit(Instant.now(clock), false, 0, Integer.MAX_VALUE);
  }

  /**
   * Publishes every counted refusal - whether its second is over or not - one
   * {@link PasswordResetRejected} per key and reason (SB23). The counts live in
   * memory only: call it when the product shuts down, after the last request, or
   * the refusals counted since the last event of their key are lost with the
   * process.
   *
   * @return the number of events published
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public int flushRefusalAudit() {
    return flushRefusalAudit(Instant.now(clock), true, 0, Integer.MAX_VALUE);
  }

  /** Account and selector a refusal is counted under (SB23); empty strings for none. */
  private record RefusalKey(String subjectId, String selector) {
  }

  private static Map<PasswordResetRejected.Reason, RefusalAuditThrottle<RefusalKey>>
      newRefusalAudit() {
    Map<PasswordResetRejected.Reason, RefusalAuditThrottle<RefusalKey>> throttles =
        new EnumMap<>(PasswordResetRejected.Reason.class);
    for (PasswordResetRejected.Reason reason : PasswordResetRejected.Reason.values()) {
      throttles.put(reason,
          new RefusalAuditThrottle<>(RefusalAuditThrottle.INTERVAL, MAX_TRACKED_REFUSAL_KEYS));
    }
    return throttles;
  }

  /** Counts a failed consume (SB23) and returns {@code Failed}. */
  private PasswordResetConsumeResult failed(Instant now, String subjectId, String selector,
                                            PasswordResetRejected.Reason reason) {
    refused(now, subjectId, selector, reason);
    return PasswordResetConsumeResult.Failed.INSTANCE;
  }

  /**
   * SB23 (CWE-778, CWE-779): counts one refusal and publishes what the throttle
   * of {@code reason} releases. The event of the refusal's own key belongs to
   * this request and keeps its correlation id; an aggregate event stands for
   * refusals of other requests and carries none.
   */
  private void refused(Instant now, String subjectId, String selector,
                       PasswordResetRejected.Reason reason) {
    RefusalKey key = new RefusalKey(subjectId == null ? "" : subjectId,
        selector == null ? "" : selector);
    for (RefusalAuditThrottle.Publication<RefusalKey> publication
        : refusalAudit.get(reason).refused(key, now)) {
      switch (publication) {
        case RefusalAuditThrottle.Publication.OfKey<RefusalKey> ofKey ->
            publish(rejection(now, reason, ofKey.key(), ofKey.refusals()));
        case RefusalAuditThrottle.Publication.Aggregate<RefusalKey> aggregate ->
            publishUncorrelated(rejection(now, reason, null, aggregate.refusals()));
      }
    }
  }

  /**
   * Publishes the held-back refusals whose second is over, at most once per
   * {@link RefusalAuditThrottle#INTERVAL} - or at once when {@code now} lies
   * before the previous sweep - and at most
   * {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} events, each sweep
   * starting at the next reason (the RF12 technique). One call sweeps;
   * concurrent ones skip.
   */
  private void sweepRefusalAuditIfDue(Instant now) {
    Instant last = lastRefusalSweep.get();
    boolean due = last == null
        || Duration.between(last, now).compareTo(RefusalAuditThrottle.INTERVAL) >= 0
        || now.isBefore(last);
    if (!due || !lastRefusalSweep.compareAndSet(last, now)) {
      return;
    }
    int start = Math.floorMod(nextRefusalSweepStart.getAndIncrement(),
        PasswordResetRejected.Reason.values().length);
    flushRefusalAudit(now, false, start, RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP);
  }

  /**
   * Publishes what the refusal throttles release - only what is due unless
   * {@code all} - starting at reason {@code start}; stops once {@code maxEvents}
   * events are published unless {@code all}. Every event stands for refusals of
   * other requests and carries no correlation id.
   *
   * @return the number of events published
   */
  private int flushRefusalAudit(Instant now, boolean all, int start, int maxEvents) {
    PasswordResetRejected.Reason[] reasons = PasswordResetRejected.Reason.values();
    int published = 0;
    for (int i = 0; i < reasons.length && (all || published < maxEvents); i++) {
      PasswordResetRejected.Reason reason = reasons[(start + i) % reasons.length];
      RefusalAuditThrottle<RefusalKey> throttle = refusalAudit.get(reason);
      List<RefusalAuditThrottle.Publication<RefusalKey>> publications = all
          ? throttle.flushAll(now)
          : throttle.flushDue(now, maxEvents - published);
      List<AuditEvent> events = new ArrayList<>(publications.size());
      for (RefusalAuditThrottle.Publication<RefusalKey> publication : publications) {
        RefusalKey key =
            publication instanceof RefusalAuditThrottle.Publication.OfKey<RefusalKey> ofKey
                ? ofKey.key() : null;
        events.add(rejection(now, reason, key, publication.refusals()));
      }
      events.forEach(this::publishUncorrelated);
      published += publications.size();
    }
    return published;
  }

  private static PasswordResetRejected rejection(Instant now, PasswordResetRejected.Reason reason,
                                                 RefusalKey key, int refusals) {
    return key == null
        ? new PasswordResetRejected(now, "", "", reason, refusals)
        : new PasswordResetRejected(now, key.subjectId(), key.selector(), reason, refusals);
  }

  /**
   * Publishes a {@link CompromisedPasswordCheckFailed} when the compromised-password check of a
   * consume gave no verdict on the new password (SL034, CWE-778).
   */
  private void publishUncheckedScreening(Instant now, String account,
                                         CompromisedPasswordScreen.Screening screened) {
    if (screened == null) {
      return;
    }
    screened.failureReason().ifPresent(reason -> publish(new CompromisedPasswordCheckFailed(
        now, account, reason, compromisedScreen.policy().onFailure(), screened.checker(),
        screened.outcome() == CompromisedPasswordScreen.Outcome.ACCEPTED_UNCHECKED)));
  }

  /** Publishes an event that stands for other requests, without a correlation id (RF11). */
  private void publishUncorrelated(AuditEvent event) {
    AuditCorrelation.withoutCorrelation(() -> {
      publish(event);
      return null;
    });
  }

  /**
   * Publishes {@code event}. An audit failure never blocks a reset; since
   * 00.84.30 (SB23, ER33, CWE-390) it is logged at WARN with the event type
   * and the exception class only, instead of being dropped silently.
   */
  private void publish(AuditEvent event) {
    try {
      JCustosAuditService sink = auditService != null
          ? auditService
          : JCustosServiceResolver.securityAuditService();
      sink.publish(event);
    } catch (RuntimeException auditFailure) {
      logger().warn("credential/reset-audit-failed: the audit event {} of a password reset"
              + " could not be published: {}", event.getClass().getSimpleName(),
          auditFailure.getClass().getName());
    }
  }
}
