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
package eu.jsentinel.jcustos.accountlifecycle;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.PasswordResetCompleted;
import eu.jsentinel.jcustos.audit.PasswordResetRejected;
import eu.jsentinel.jcustos.audit.PasswordResetRequested;
import eu.jsentinel.jcustos.authentication.PasswordHasher;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDecision;
import eu.jsentinel.jcustos.credential.abuse.AbuseDetectionService;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.TokenHasher;
import eu.jsentinel.jcustos.credential.token.TokenHashers;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.IssueRefusal;
import eu.jsentinel.jcustos.credential.token.single.RedeemRefusal;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenService;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenFormat;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

import static java.util.Objects.requireNonNull;

/**
 * Password-reset workflow of the account lifecycle, keyed by {@link SubjectId}.
 * <p>
 * Three-step lifecycle:
 * <ol>
 *   <li>{@link #request(SubjectId, Duration, String) request(subject, ttl, clientAddress)}
 *       — asks the throttle, if one is configured, generates a fresh
 *       plain token, stores only its hash as the subject's only open token
 *       (JS-SEC-074, CWE-640: only the newest link works; the earlier
 *       tokens are retired only once the new one is stored),
 *       publishes a {@link PasswordResetRequested} audit event, and
 *       hands the plain token to the {@link JCustosNotificationSender}
 *       so the application can deliver it (mail, SMS, log).</li>
 *   <li>{@link #validate(String) validate(plain)} — looks the token
 *       up by its hash and returns the record only when it exists,
 *       is in the configured tenant, has not expired, and has not
 *       been consumed or retired.</li>
 *   <li>{@link #consume(String) consume(plain)} — marks the record
 *       consumed exactly once, retires every other token of the
 *       subject and publishes a {@link PasswordResetCompleted} audit
 *       event. Subsequent attempts on the same token return empty.</li>
 * </ol>
 *
 * <p>The plain token is generated server-side, returned exactly
 * once from {@link #request request}, and never persisted — only
 * the hash reaches the store. An attacker who exfiltrates the
 * store cannot derive the plain token.
 *
 * <p>Bound to one {@link TenantId} at construction. Multi-tenant
 * deployments instantiate one service per tenant.
 *
 * <h2>Single-use token core (ER07-B)</h2>
 * <p>Since 00.86.00 the service keeps its links through {@link SingleUseTokenService} in a
 * {@link SingleUseTokenStore} of the purpose {@link TokenPurpose#PASSWORD_RESET_SUBJECT}, for
 * example an {@link eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore}
 * ({@link #PasswordResetService(SingleUseTokenStore, TokenHasher, JCustosAuditService,
 * JCustosNotificationSender, TenantId, Clock)}). Over such a store, issuing a link and
 * redeeming one are each one atomic step that retires the subject's other open links
 * ({@link SiblingRule#RETIRE_ON_ISSUE_AND_CLAIM}); a displaced link stays stored as retired
 * and is refused as such. The constructors that take a {@link PasswordResetTokenStore} reach
 * it through {@link AccountLifecycleTokenStores#asSingleUse(PasswordResetTokenStore)} and keep
 * its behaviour - see there for what the old interface cannot do.</p>
 *
 * <h2>Audit</h2>
 * <p>An issued link publishes {@link PasswordResetRequested}, a redeemed one
 * {@link PasswordResetCompleted}. Since 00.86.00 (ER07-B, CWE-778) a refused request -
 * throttled, store full - and every refused redemption - blank or unknown token, expired, used
 * or retired link - publish {@link PasswordResetRejected} with the reason; until 00.85.00 they
 * were not audited. The refusals are throttled like those of the reset of the credential store
 * (SB23, CWE-779): per reason at most one event per subject, token hash and second, carrying the
 * number of refusals it stands for. Counts held back are published by the next refusal of the
 * same key, by the first call a second or more after the previous sweep, by
 * {@link #publishDueRefusalAudit()} - which belongs on a schedule of its own - or by
 * {@link #flushRefusalAudit()}, which belongs in the shutdown of the product. A refused request
 * names its subject scrubbed and bounded; a token that names no record is recorded without
 * subject and hash. An audit sink that throws never changes the outcome.</p>
 *
 * <h2>What the adapter owes (SB17)</h2>
 * <p>A request for a link is usually unauthenticated, and every accepted
 * request retires the link the subject holds. Without a throttle, anybody
 * who knows a subject id can therefore keep that subject's delivered links
 * dead and flood its mailbox (CWE-799, CWE-640), and invented subject ids
 * fill the bounded token store (CWE-770). The service takes a resolved
 * {@link SubjectId} and does not check that the account exists. An adapter
 * that exposes a "forgot password" endpoint on this service must
 * therefore</p>
 * <ul>
 *   <li>resolve the subject id from an existing account before it calls
 *       {@link #request(SubjectId, Duration, String) request} and end a
 *       request for an unknown account with the same public response,
 *       without calling the service, and</li>
 *   <li>configure a throttle with
 *       {@link #withAbuseDetection(AbuseDetectionService)} and pass the
 *       resolved client address - or throttle per subject and per client
 *       address itself before it calls the service.</li>
 * </ul>
 * <p>The answer to the client is the same for an issued link and for every
 * {@link TokenRequestRefusal} (CWE-203).</p>
 *
 * @deprecated since 00.86.00 (ER07-B, decision ER07-B-1): for a "forgot password" flow use
 *     {@link eu.jsentinel.jcustos.credential.reset.PasswordResetService}, which resolves the
 *     account itself, checks the new password and replaces it. This service stays available
 *     and maintained; no removal is scheduled.
 */
@ExperimentalJCustosApi
@Deprecated(since = "00.86.00")
public final class PasswordResetService implements HasLogger {

  /** Default token entropy in bytes (256 bits). */
  public static final int DEFAULT_TOKEN_BYTES = SuppliedTokenFormat.TOKEN_BYTES;

  private final SingleUseTokenStore<BasicSingleUseToken> store;
  private final TokenFormat format;
  private final JCustosAuditService auditService;
  private final JCustosNotificationSender notificationSender;
  private final TenantId tenant;
  private final Clock clock;
  /** ER07-B: issuing and redeeming; carries the throttle when one is configured (SB17). */
  private final SingleUseTokenService<BasicSingleUseToken> links;
  /** ER07-B (CWE-778, CWE-779): the throttled refusal audit of this instance. */
  private final LifecycleRefusalAudit<PasswordResetRejected.Reason> refusalAudit;

  /**
   * Convenience constructor: tenant {@link TenantId#DEFAULT},
   * system clock, 256-bit token source.
   *
   * @param store              backing token store; non-null
   * @param hasher             deterministic token hasher; non-null
   * @param auditService       audit sink; non-null
   * @param notificationSender notification dispatcher; non-null
   * @deprecated since 00.86.00 - the store reaches the single-use core through
   *     {@link AccountLifecycleTokenStores#asSingleUse(PasswordResetTokenStore)}; pass a
   *     {@link SingleUseTokenStore} to
   *     {@link #PasswordResetService(SingleUseTokenStore, TokenHasher, JCustosAuditService,
   *     JCustosNotificationSender, TenantId, Clock)} instead.
   */
  @Deprecated(since = "00.86.00")
  public PasswordResetService(PasswordResetTokenStore store,
                              TokenHasher hasher,
                              JCustosAuditService auditService,
                              JCustosNotificationSender notificationSender) {
    this(store, hasher, auditService, notificationSender,
        TenantId.DEFAULT, Clock.systemUTC(), SuppliedTokenFormat.secureSource());
  }

  /**
   * Full constructor over a token store of the old interface.
   *
   * @param store              backing token store; non-null
   * @param hasher             deterministic token hasher used to hash tokens
   *                           before persistence; non-null
   * @param auditService       audit sink; non-null
   * @param notificationSender notification dispatcher; non-null
   * @param tenant             tenant scope; {@code null} becomes
   *                           {@link TenantId#DEFAULT}
   * @param clock              time source; non-null
   * @param tokenSource        supplier producing plain token strings
   *                           handed to the notification sender;
   *                           non-null, must return non-blank values
   * @deprecated since 00.86.00 - see
   *     {@link #PasswordResetService(PasswordResetTokenStore, TokenHasher, JCustosAuditService,
   *     JCustosNotificationSender)}.
   */
  @Deprecated(since = "00.86.00")
  public PasswordResetService(PasswordResetTokenStore store,
                              TokenHasher hasher,
                              JCustosAuditService auditService,
                              JCustosNotificationSender notificationSender,
                              TenantId tenant,
                              Clock clock,
                              Supplier<String> tokenSource) {
    this(AccountLifecycleTokenStores.asSingleUse(store),
        new SuppliedTokenFormat(hasher, tokenSource), auditService, notificationSender,
        tenant, clock, null);
  }

  /**
   * Constructor over the single-use token core (ER07-B): issuing and redeeming are atomic in
   * {@code store}, and a displaced link stays stored as retired. Tokens are 256 bits from
   * {@link java.security.SecureRandom}.
   *
   * @param store              token store of the purpose
   *                           {@link TokenPurpose#PASSWORD_RESET_SUBJECT}; non-null
   * @param hasher             deterministic token hasher; non-null
   * @param auditService       audit sink; non-null
   * @param notificationSender notification dispatcher; non-null
   * @param tenant             tenant scope; {@code null} becomes {@link TenantId#DEFAULT}
   * @param clock              time source; non-null
   * @since 00.86.00
   */
  public PasswordResetService(SingleUseTokenStore<BasicSingleUseToken> store,
                              TokenHasher hasher,
                              JCustosAuditService auditService,
                              JCustosNotificationSender notificationSender,
                              TenantId tenant,
                              Clock clock) {
    this(store, new SuppliedTokenFormat(hasher, SuppliedTokenFormat.secureSource()),
        auditService, notificationSender, tenant, clock, null);
  }

  private PasswordResetService(SingleUseTokenStore<BasicSingleUseToken> store,
                               TokenFormat format,
                               JCustosAuditService auditService,
                               JCustosNotificationSender notificationSender,
                               TenantId tenant,
                               Clock clock,
                               AbuseDetectionService abuseDetection) {
    this.store = requireNonNull(store, "store must not be null");
    this.format = requireNonNull(format, "format must not be null");
    this.auditService = requireNonNull(auditService, "auditService must not be null");
    this.notificationSender = requireNonNull(notificationSender,
        "notificationSender must not be null");
    this.tenant = tenant == null ? TenantId.DEFAULT : tenant;
    this.clock = requireNonNull(clock, "clock must not be null");
    SingleUseTokenService<BasicSingleUseToken> base = new SingleUseTokenService<>(store,
        TokenPurpose.PASSWORD_RESET_SUBJECT, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM, format, clock);
    this.links = abuseDetection == null ? base
        : base.withAbuseDetection(abuseDetection, AbuseAttemptType.RESET_REQUEST);
    this.refusalAudit = new LifecycleRefusalAudit<>(PasswordResetRejected.Reason.class,
        (at, reason, subjectId, tokenHash, refusals) ->
            new PasswordResetRejected(at, subjectId, tokenHash, reason, refusals),
        auditService);
  }

  /**
   * @param store              backing token store; non-null
   * @param hasher             <strong>deterministic</strong> password hasher;
   *                           non-null
   * @param auditService       audit sink; non-null
   * @param notificationSender notification dispatcher; non-null
   * @deprecated since 00.75.10 — pass a {@link TokenHasher} (e.g.
   *     {@link eu.jsentinel.jcustos.credential.token.Sha256TokenHasher}).
   *     A salted KDF is rejected at construction (CWE-208 / CWE-640).
   */
  @Deprecated(forRemoval = true)
  public PasswordResetService(PasswordResetTokenStore store,
                              PasswordHasher hasher,
                              JCustosAuditService auditService,
                              JCustosNotificationSender notificationSender) {
    this(store, TokenHashers.fromPasswordHasher(hasher), auditService, notificationSender);
  }

  /**
   * @param store              backing token store; non-null
   * @param hasher             <strong>deterministic</strong> password hasher;
   *                           non-null
   * @param auditService       audit sink; non-null
   * @param notificationSender notification dispatcher; non-null
   * @param tenant             tenant scope; {@code null} becomes
   *                           {@link TenantId#DEFAULT}
   * @param clock              time source; non-null
   * @param tokenSource        plain-token supplier; non-null
   * @deprecated since 00.75.10 — pass a {@link TokenHasher}; a salted
   *     {@link PasswordHasher} is rejected at construction.
   */
  @Deprecated(forRemoval = true)
  public PasswordResetService(PasswordResetTokenStore store,
                              PasswordHasher hasher,
                              JCustosAuditService auditService,
                              JCustosNotificationSender notificationSender,
                              TenantId tenant,
                              Clock clock,
                              Supplier<String> tokenSource) {
    this(store, TokenHashers.fromPasswordHasher(hasher), auditService, notificationSender,
        tenant, clock, tokenSource);
  }

  /**
   * Returns a copy of this service that asks {@code abuseDetection} before it
   * issues a token (SB17, CWE-799).
   *
   * <p>Every request is admitted as {@link AbuseAttemptType#RESET_REQUEST}
   * with the subject id as user name, the client address handed to
   * {@link #request(SubjectId, Duration, String)} and this service's tenant,
   * <em>before</em> the store is touched. {@link AbuseDecision.Block} and
   * {@link AbuseDecision.RequireAdditionalCheck} refuse the request with
   * {@link TokenRequestRefusal.Throttled}: no token is minted, the subject's
   * open link stays valid and nothing is sent; since 00.86.00 the refusal is
   * audited ({@link PasswordResetRejected.Reason#THROTTLED}). The
   * service cannot run a step-up itself, so it fails closed.
   * {@link AbuseDecision.Delay} lets the request pass; the pause is the
   * adapter's to apply. The service reports every admitted request back
   * through {@link AbuseDetectionService#complete} (or
   * {@link AbuseDetectionService#abandon} for a step-up refusal), so the
   * adapter must not record {@code RESET_REQUEST} a second time. With
   * {@code InMemoryAbuseDetectionService} the per-subject counter of
   * {@code RESET_REQUEST} counts every request, accepted ones included.</p>
   *
   * @param abuseDetection the throttle; non-null
   * @return a new service; this instance is unchanged
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public PasswordResetService withAbuseDetection(AbuseDetectionService abuseDetection) {
    return new PasswordResetService(store, format, auditService, notificationSender, tenant,
        clock, requireNonNull(abuseDetection, "abuseDetection must not be null"));
  }

  /**
   * Issues a new reset token. Returns the plain token exactly once
   * (also delivered to the notification sender).
   *
   * <p>Equivalent to {@link #request(SubjectId, Duration, String)} without a
   * client address, with the refusal turned into an exception: a throttle
   * configured through {@link #withAbuseDetection(AbuseDetectionService)}
   * still applies (per subject), and a refused request throws. Adapters that
   * serve unauthenticated callers use the overload with the client address -
   * see the class comment for what they owe (SB17).</p>
   *
   * @param subjectId subject the reset is for; non-null
   * @param ttl       lifetime; must be strictly positive
   * @return issued token (plain value + persisted record)
   * @throws IllegalStateException when the request is refused; the message
   *     starts with {@link TokenRequestRefusal#code()}, for a full store
   *     the store's capacity-exceeded code
   */
  public IssuedToken request(SubjectId subjectId, Duration ttl) {
    return request(subjectId, ttl, null).getOrElse(refusal -> {
      throw new IllegalStateException(refusal.code());
    });
  }

  /**
   * Issues a new reset token for a request that came from
   * {@code clientAddress}, or says why it issued none (SB17).
   *
   * <p>When a throttle is configured
   * ({@link #withAbuseDetection(AbuseDetectionService)}), it is asked before
   * anything is touched; a refusal is
   * {@link TokenRequestRefusal.Throttled}. The token is then stored as the
   * subject's only open token in one store step: the earlier tokens are
   * retired only once the new one is stored, and a store full of other open
   * links answers {@link TokenRequestRefusal.CapacityExceeded} instead of
   * throwing. A refused request changes nothing - no token, no notification,
   * and the subject's open link stays valid - and is audited as
   * {@link PasswordResetRejected} (since 00.86.00).</p>
   *
   * <p>The service does not check that the subject exists - resolve it from
   * an existing account first and answer the client the same way for every
   * outcome (CWE-203).</p>
   *
   * @param subjectId     subject the reset is for, resolved from an existing
   *                      account; non-null
   * @param ttl           lifetime; must be strictly positive
   * @param clientAddress resolved client address for the per-address
   *                      throttle, or {@code null} when unknown
   * @return the issued token, or why none was issued
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public Result<IssuedToken, TokenRequestRefusal> request(SubjectId subjectId, Duration ttl,
                                                          String clientAddress) {
    requireNonNull(subjectId, "subjectId must not be null");
    requireNonNull(ttl, "ttl must not be null");
    if (ttl.isZero() || ttl.isNegative()) {
      throw new IllegalArgumentException("ttl must be strictly positive");
    }
    refusalAudit.sweepIfDue(clock.instant());
    // SB17 (CWE-799, CWE-640): the throttle of the single-use service is asked before anything
    // is touched; JS-SEC-074: the new link and the retirement of the subject's open ones are
    // one store step (ER07-B).
    Result<SingleUseTokenService.IssuedToken<BasicSingleUseToken>, IssueRefusal> issued =
        links.issue(new TokenOwner(tenant, subjectId.value()), ttl, clientAddress,
            BasicSingleUseToken::of);
    if (issued instanceof Result.Failure<SingleUseTokenService.IssuedToken<BasicSingleUseToken>,
        IssueRefusal> refused) {
      return Result.failure(refuseRequest(subjectId, refused.error()));
    }
    SingleUseTokenService.IssuedToken<BasicSingleUseToken> token = issued.getOrThrow();
    String plain = reveal(token.token());
    PasswordResetTokenRecord record = legacy(token.record(), null);
    Instant now = record.createdAt();
    publishRequested(now, subjectId, record.tokenHash());
    notify(JCustosNotification.Kind.PASSWORD_RESET_REQUESTED,
        subjectId, now,
        Map.of(
            "tokenPlain", plain,
            "expiresAt", record.expiresAt().toString()));
    return Result.success(new IssuedToken(plain, record));
  }

  /** Maps and audits the refusal of a request (ER07-B). */
  private TokenRequestRefusal refuseRequest(SubjectId subjectId, IssueRefusal refusal) {
    // SB23 technique (CWE-117): the subject of a refused request may be anything the caller
    // typed - scrubbed and bounded.
    String subject = LogFieldScrubber.scrubAndBound(subjectId.value());
    Instant now = clock.instant();
    return switch (refusal) {
      case IssueRefusal.Throttled throttled -> {
        refusalAudit.refused(now, subject, null, PasswordResetRejected.Reason.THROTTLED);
        yield new TokenRequestRefusal.Throttled();
      }
      case IssueRefusal.CapacityExceeded full -> {
        refusalAudit.refused(now, subject, null, PasswordResetRejected.Reason.CAPACITY_EXCEEDED);
        yield new TokenRequestRefusal.CapacityExceeded(full.cause().code());
      }
    };
  }

  /**
   * Validates a candidate plain token. Returns the record only
   * when it is known, in this service's tenant, not expired and
   * neither consumed nor retired. Nothing is audited and nothing changes.
   *
   * @param plainToken plain token from the carrier; null/blank
   *                   yields {@link Optional#empty()}
   * @return matching live record, if any
   */
  public Optional<PasswordResetTokenRecord> validate(String plainToken) {
    if (plainToken == null || plainToken.isBlank()) {
      return Optional.empty();
    }
    try (SecretValue presented = SecretValue.ofString(plainToken)) {
      return links.validate(tenant, presented).fold(
          record -> Optional.of(legacy(record, null)), refusal -> Optional.empty());
    }
  }

  /**
   * Marks the supplied plain token consumed and publishes a
   * {@link PasswordResetCompleted} audit + a
   * {@link JCustosNotification.Kind#PASSWORD_RESET_COMPLETED}
   * notification. Returns the consumed record exactly once;
   * subsequent calls on the same token yield empty.
   *
   * <p>Since 00.86.00 (ER07-B) the redemption retires the subject's other open
   * links in the same store step, and a refused token is audited as
   * {@link PasswordResetRejected}.</p>
   *
   * @param plainToken plain token; null/blank yields empty
   * @return consumed record on the successful transition, empty
   *         otherwise (unknown token, wrong tenant, already
   *         consumed, retired, expired)
   */
  public Optional<PasswordResetTokenRecord> consume(String plainToken) {
    Instant now = clock.instant();
    refusalAudit.sweepIfDue(now);
    if (plainToken == null || plainToken.isBlank()) {
      refusalAudit.refused(now, null, null, PasswordResetRejected.Reason.MALFORMED_TOKEN);
      return Optional.empty();
    }
    Result<BasicSingleUseToken, RedeemRefusal<BasicSingleUseToken>> redeemed;
    try (SecretValue presented = SecretValue.ofString(plainToken)) {
      redeemed = links.redeem(tenant, presented);
    }
    if (redeemed instanceof Result.Failure<BasicSingleUseToken,
        RedeemRefusal<BasicSingleUseToken>> refused) {
      auditRefusedRedemption(refused.error(), now);
      return Optional.empty();
    }
    // Over an old store the record keeps the time of the claim; the answer carries the same.
    BasicSingleUseToken consumed = redeemed.getOrThrow();
    Instant at = LegacySubjectTokenStoreAdapter.storedConsumedAt(store, consumed.lookupKey())
        .orElse(now);
    PasswordResetTokenRecord record = legacy(consumed, at);
    publishCompleted(at, record.subjectId(), record.tokenHash());
    notify(JCustosNotification.Kind.PASSWORD_RESET_COMPLETED,
        record.subjectId(), at, Map.of());
    return Optional.of(record);
  }

  /** Audits a refused redemption with its reason (ER07-B, CWE-778). */
  private void auditRefusedRedemption(RedeemRefusal<BasicSingleUseToken> refusal, Instant now) {
    PasswordResetRejected.Reason reason = switch (refusal) {
      case RedeemRefusal.Malformed<BasicSingleUseToken> malformed ->
          PasswordResetRejected.Reason.MALFORMED_TOKEN;
      case RedeemRefusal.Unknown<BasicSingleUseToken> unknown ->
          PasswordResetRejected.Reason.UNKNOWN_SELECTOR;
      case RedeemRefusal.Mismatch<BasicSingleUseToken> mismatch ->
          PasswordResetRejected.Reason.VERIFIER_MISMATCH;
      case RedeemRefusal.CheckFailed<BasicSingleUseToken> checkFailed ->
          PasswordResetRejected.Reason.NOT_ISSUED;
      case RedeemRefusal.AlreadyUsed<BasicSingleUseToken> used ->
          PasswordResetRejected.Reason.NOT_ISSUED;
      case RedeemRefusal.Expired<BasicSingleUseToken> expired ->
          PasswordResetRejected.Reason.EXPIRED;
      case RedeemRefusal.Retired<BasicSingleUseToken> retired ->
          PasswordResetRejected.Reason.RETIRED;
    };
    Optional<BasicSingleUseToken> record = refusal.record();
    refusalAudit.refused(now, record.map(r -> r.owner().key()).orElse(null),
        record.map(BasicSingleUseToken::lookupKey).orElse(null), reason);
  }

  /**
   * Retires every open token of {@code subjectId} in this service's tenant.
   * Over a store of the old interface the subject's tokens are deleted, consumed
   * ones included, as before 00.86.00.
   *
   * @param subjectId subject; non-null
   * @return number of tokens retired (or, over a store of the old interface, removed)
   */
  public int revokeAll(SubjectId subjectId) {
    requireNonNull(subjectId, "subjectId must not be null");
    return links.retireOpen(new TokenOwner(tenant, subjectId.value()));
  }

  /**
   * Purges every expired record in the backing store. Spans all
   * tenants — call once globally rather than per-tenant.
   *
   * @return number of records purged
   */
  public int purgeExpired() {
    return links.purgeExpired();
  }

  /**
   * Publishes the counted refusals whose second is over, one {@link PasswordResetRejected} per
   * reason, subject and token (ER07-B). Calls of {@link #request} and {@link #consume} do this
   * themselves at most once a second and for a bounded number of events; a service that may
   * see no further call needs this scheduled, for instance once a minute, on a thread of its
   * own.
   *
   * @return the number of events published
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public int publishDueRefusalAudit() {
    return refusalAudit.publishDue(clock.instant());
  }

  /**
   * Publishes every counted refusal, whether its second is over or not (ER07-B). The counts live
   * in memory only: call this when the product shuts down.
   *
   * @return the number of events published
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public int flushRefusalAudit() {
    return refusalAudit.flushAll(clock.instant());
  }

  /**
   * The record in the form of the old interface. {@code consumedAt} is {@code null} for an open
   * record; the old record wants it strictly after the creation, which a clock that did not move
   * between issue and redemption cannot give, so it is then the creation plus one nanosecond.
   */
  private static PasswordResetTokenRecord legacy(BasicSingleUseToken record, Instant consumedAt) {
    Optional<Instant> consumed = consumedAt == null ? Optional.empty()
        : Optional.of(consumedAt.isAfter(record.issuedAt())
            ? consumedAt : record.issuedAt().plusNanos(1));
    return new PasswordResetTokenRecord(record.lookupKey(), record.owner().tenant(),
        new SubjectId(record.owner().key()), record.issuedAt(), record.expiresAt(), consumed);
  }

  /** The plain token, read once; the secret is destroyed (CWE-226). */
  private static String reveal(SecretValue token) {
    try {
      return new String(token.asChars());
    } finally {
      token.destroy();
    }
  }

  private void publishRequested(Instant at, SubjectId subjectId, String hash) {
    try {
      auditService.publish(new PasswordResetRequested(at, subjectId.value(), hash));
    } catch (RuntimeException e) {
      // sinks must not block the lifecycle flow — surface for diagnostics
      logger().warn("audit sink failed during PasswordResetRequested publish", e);
    }
  }

  private void publishCompleted(Instant at, SubjectId subjectId, String hash) {
    try {
      auditService.publish(new PasswordResetCompleted(at, subjectId.value(), hash));
    } catch (RuntimeException e) {
      logger().warn("audit sink failed during PasswordResetCompleted publish", e);
    }
  }

  private void notify(JCustosNotification.Kind kind,
                      SubjectId subjectId,
                      Instant at,
                      Map<String, String> attributes) {
    try {
      notificationSender.send(new JCustosNotification(
          kind, subjectId, tenant, at, attributes));
    } catch (RuntimeException e) {
      logger().warn("notification sender failed during {} dispatch", kind, e);
    }
  }

  /**
   * Tuple returned from {@link #request request}: the plain token
   * (caller forwards it to the user via the notification sender)
   * and the persisted record (handy for tests / audit hooks).
   *
   * @param plainToken plain token value
   * @param record     persisted record (hash + metadata)
   */
  public record IssuedToken(String plainToken, PasswordResetTokenRecord record) {
    /** Validates the components. */
    public IssuedToken {
      if (plainToken == null || plainToken.isBlank()) {
        throw new IllegalArgumentException("plainToken must not be blank");
      }
      requireNonNull(record, "record must not be null");
    }

    /**
     * Masks the plain token; the compiler-generated {@code toString()} would
     * print a reusable secret into any log line that stringifies the tuple
     * (JS-SEC-127, CWE-532). The record carries the hash only and stays readable.
     *
     * @return a description without the plain token
     */
    @Override
    public String toString() {
      return "IssuedToken[plainToken=***, record=" + record + "]";
    }
  }
}
