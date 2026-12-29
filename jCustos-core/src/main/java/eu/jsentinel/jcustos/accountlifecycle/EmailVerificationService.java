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
import eu.jsentinel.jcustos.audit.EmailVerificationRejected;
import eu.jsentinel.jcustos.audit.EmailVerificationRequested;
import eu.jsentinel.jcustos.audit.EmailVerified;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDecision;
import eu.jsentinel.jcustos.credential.abuse.AbuseDetectionService;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.TokenHasher;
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
import java.util.function.BiPredicate;

import static java.util.Objects.requireNonNull;

/**
 * Email-verification workflow of the account lifecycle.
 * <p>
 * Mirrors {@link PasswordResetService} but carries the verified
 * email address on the record (a password-reset record has no such
 * field). Three-step lifecycle:
 * <ol>
 *   <li>{@link #request(SubjectId, String, Duration, String) request(subject, email, ttl, clientAddress)}
 *       — asks the throttle, if one is configured, generates a plain
 *       token, stores only its hash with the email it confirms as the
 *       subject's only open token (JS-SEC-074, CWE-640; the earlier tokens
 *       are retired only once the new one is stored), emits
 *       {@link EmailVerificationRequested}, hands the plain token
 *       to the {@link JCustosNotificationSender}.</li>
 *   <li>{@link #validate(String) validate(plain)} — looks the
 *       token up; returns the record only when live, in this
 *       tenant, neither consumed nor retired, not expired.</li>
 *   <li>{@link #consume(String, BiPredicate) consume(plain, addressStillCurrent)} — checks
 *       that the address the token confirms is still the account's address, then marks the
 *       token consumed exactly once, retires every other token of the
 *       subject and emits {@link EmailVerified}.</li>
 * </ol>
 *
 * <p>Bound to one {@link TenantId} at construction.
 *
 * <h2>Single-use token core (ER07-B)</h2>
 * <p>Since 00.86.00 the service keeps its links through {@link SingleUseTokenService} in a
 * {@link SingleUseTokenStore} of the purpose {@link TokenPurpose#EMAIL_VERIFICATION} with
 * {@link EmailVerificationToken} records, for example an
 * {@link eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore}
 * ({@link #EmailVerificationService(SingleUseTokenStore, TokenHasher, JCustosAuditService,
 * JCustosNotificationSender, TenantId, Clock)}). Over such a store, issuing and verifying are
 * each one atomic step that retires the subject's other open links
 * ({@link SiblingRule#RETIRE_ON_ISSUE_AND_CLAIM}); a displaced link stays stored as retired and
 * is refused as such. Since 00.86.00 (RF08-D3) this is the only store the service takes: the
 * constructors over the earlier {@code EmailVerificationTokenStore} are removed, because that
 * interface cannot bind a claim to the record whose token was verified.</p>
 *
 * <h2>Audit</h2>
 * <p>An issued link publishes {@link EmailVerificationRequested}, a verification
 * {@link EmailVerified}. Since 00.86.00 (ER07-B, CWE-778) a refused request and every refused
 * verification publish {@link EmailVerificationRejected} with the reason, throttled per reason,
 * subject and token hash to one event a second (CWE-779) - see {@link PasswordResetService} for
 * when held-back counts are published, and {@link #publishDueRefusalAudit()} and
 * {@link #flushRefusalAudit()}.</p>
 *
 * <h2>What the adapter owes (SB17)</h2>
 * <p>Every accepted request retires the link the subject holds. A "send the
 * confirmation mail again" endpoint that anybody can call therefore lets a
 * caller who knows a subject id keep that subject's links dead and flood
 * the mailbox (CWE-799, CWE-640), and invented subject ids fill the bounded
 * token store (CWE-770). The service takes a resolved {@link SubjectId} and
 * does not check that the account exists. An adapter must therefore resolve
 * the subject id from an existing account before it calls
 * {@link #request(SubjectId, String, Duration, String) request} (an unknown
 * account ends with the same public response, without calling the
 * service) and configure a throttle with
 * {@link #withAbuseDetection(AbuseDetectionService)} - or throttle per
 * subject and per client address itself. The answer to the client is the
 * same for an issued link and for every {@link TokenRequestRefusal}
 * (CWE-203).</p>
 *
 * <p><strong>Address changes (SC039, CWE-863, CWE-640, since 00.87.00).</strong> A link
 * confirms {@link EmailVerificationTokenRecord#email()} for
 * {@link EmailVerificationTokenRecord#subjectId()} - the address it was issued for, not the
 * address the account holds when the link is opened. A refused request (throttled, store full)
 * leaves the subject's open link valid, so after an address change the link for the old
 * address can still be consumed. The adapter therefore</p>
 * <ul>
 *   <li>calls {@link #revokeAll(SubjectId)} on every change of the account's address, before
 *       and independently of whether it requests a link for the new address, and</li>
 *   <li>consumes through {@link #consume(String, BiPredicate)} with a check that the address
 *       is still the account's address; a link for an address that is no longer current is
 *       refused, audited as {@link EmailVerificationRejected.Reason#ADDRESS_CHANGED} and stays
 *       open.</li>
 * </ul>
 * <p>It never derives "the current address is verified" from a consumed record without
 * comparing the two. Up to and including 00.86.00 the service offered only
 * {@link #consume(String)}, which consumes a link for any address.</p>
 */
@ExperimentalJCustosApi
public final class EmailVerificationService implements HasLogger {

  /** Default token entropy in bytes (256 bits). */
  public static final int DEFAULT_TOKEN_BYTES = SuppliedTokenFormat.TOKEN_BYTES;

  private final SingleUseTokenStore<EmailVerificationToken> store;
  private final TokenFormat format;
  private final JCustosAuditService auditService;
  private final JCustosNotificationSender notificationSender;
  private final TenantId tenant;
  private final Clock clock;
  /** ER07-B: issuing and verifying; carries the throttle when one is configured (SB17). */
  private final SingleUseTokenService<EmailVerificationToken> links;
  /** SC065: guards the audit publications of this service. */
  private final SafeAuditPublisher audit =
      new SafeAuditPublisher(EmailVerificationService.class);
  /** SC065: guards the notifications of this service. */
  private final NotificationDispatch notifications;
  /** ER07-B (CWE-778, CWE-779): the throttled refusal audit of this instance. */
  private final LifecycleRefusalAudit<EmailVerificationRejected.Reason> refusalAudit;

  /**
   * Constructor over the single-use token core (ER07-B): issuing and verifying are atomic in
   * {@code store}, and a displaced link stays stored as retired. Tokens are 256 bits from
   * {@link java.security.SecureRandom}.
   *
   * @param store              token store of the purpose
   *                           {@link TokenPurpose#EMAIL_VERIFICATION}; non-null
   * @param hasher             deterministic token hasher; non-null
   * @param auditService       audit sink; non-null
   * @param notificationSender notification dispatcher; non-null
   * @param tenant             tenant scope; {@code null} becomes {@link TenantId#DEFAULT}
   * @param clock              time source; non-null
   * @since 00.86.00
   */
  public EmailVerificationService(SingleUseTokenStore<EmailVerificationToken> store,
                                  TokenHasher hasher,
                                  JCustosAuditService auditService,
                                  JCustosNotificationSender notificationSender,
                                  TenantId tenant,
                                  Clock clock) {
    this(store, new SuppliedTokenFormat(hasher, SuppliedTokenFormat.secureSource()),
        auditService, notificationSender, tenant, clock, null);
  }

  private EmailVerificationService(SingleUseTokenStore<EmailVerificationToken> store,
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
    this.notifications =
        new NotificationDispatch(this.notificationSender, EmailVerificationService.class);
    this.tenant = tenant == null ? TenantId.DEFAULT : tenant;
    this.clock = requireNonNull(clock, "clock must not be null");
    SingleUseTokenService<EmailVerificationToken> base = new SingleUseTokenService<>(store,
        TokenPurpose.EMAIL_VERIFICATION, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM, format, clock);
    this.links = abuseDetection == null ? base
        : base.withAbuseDetection(abuseDetection, AbuseAttemptType.VERIFICATION_REQUEST);
    this.refusalAudit = new LifecycleRefusalAudit<>(EmailVerificationRejected.Reason.class,
        (at, reason, subjectId, tokenHash, refusals) ->
            new EmailVerificationRejected(at, subjectId, tokenHash, reason, refusals),
        auditService);
  }

  /**
   * Returns a copy of this service that asks {@code abuseDetection} before it
   * issues a token (SB17, CWE-799).
   *
   * <p>Every request is admitted as
   * {@link AbuseAttemptType#VERIFICATION_REQUEST} - its own budget, so a wave
   * of verification requests does not use up the reset budget of the same
   * subject - with the subject id as user name, the client address handed to
   * {@link #request(SubjectId, String, Duration, String)} and this service's
   * tenant, <em>before</em> the store is touched. {@link AbuseDecision.Block}
   * and {@link AbuseDecision.RequireAdditionalCheck} refuse the request with
   * {@link TokenRequestRefusal.Throttled}: no token is minted, the subject's
   * open link stays valid and nothing is sent; since 00.86.00 the refusal is
   * audited ({@link EmailVerificationRejected.Reason#THROTTLED}). On an address
   * change, call {@link #revokeAll(SubjectId)} first: a throttled request for the
   * new address leaves the link for the old one open (SC039).
   * Since 00.87.00 (SC183, CWE-799, decision SC183-D1)
   * {@link AbuseDecision.Delay} refuses the request in the same way and
   * counts it as a failure: the service cannot pause, and its result cannot
   * tell the adapter about a pause. With {@code AbuseLimitsPolicy.defaults()}
   * a subject gets three links and a client address ten per hour; until
   * 00.86.00 a delayed request was issued and the limits were six and thirty.
   * The service reports every admitted request back
   * through {@link AbuseDetectionService#complete} (or
   * {@link AbuseDetectionService#abandon}), so the adapter must not record
   * {@code VERIFICATION_REQUEST} a second time.</p>
   *
   * @param abuseDetection the throttle; non-null
   * @return a new service; this instance is unchanged
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public EmailVerificationService withAbuseDetection(AbuseDetectionService abuseDetection) {
    return new EmailVerificationService(store, format, auditService, notificationSender, tenant,
        clock, requireNonNull(abuseDetection, "abuseDetection must not be null"));
  }

  /**
   * Issues a verification token for {@code subjectId} / {@code email}.
   *
   * <p>Equivalent to {@link #request(SubjectId, String, Duration, String)}
   * without a client address, with the refusal turned into an exception: a
   * throttle configured through
   * {@link #withAbuseDetection(AbuseDetectionService)} still applies (per
   * subject), and a refused request throws (SB17).</p>
   *
   * @param subjectId subject whose email is being verified; non-null
   * @param email     email address being verified; non-blank
   * @param ttl       token lifetime; strictly positive
   * @return issued token (plain value + persisted record)
   * @throws IllegalStateException when the request is refused; the message
   *     starts with {@link TokenRequestRefusal#code()}, for a full store
   *     the store's capacity-exceeded code
   */
  public IssuedToken request(SubjectId subjectId, String email, Duration ttl) {
    return request(subjectId, email, ttl, null).getOrElse(refusal -> {
      throw new IllegalStateException(refusal.code());
    });
  }

  /**
   * Issues a verification token for a request that came from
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
   * {@link EmailVerificationRejected} (since 00.86.00). When the request follows
   * a change of the account's address, call {@link #revokeAll(SubjectId)} before
   * it, so that a refused request does not leave the link for the old address
   * open (SC039).</p>
   *
   * @param subjectId     subject whose email is being verified, resolved
   *                      from an existing account; non-null
   * @param email         email address being verified; non-blank
   * @param ttl           token lifetime; strictly positive
   * @param clientAddress resolved client address for the per-address
   *                      throttle, or {@code null} when unknown
   * @return the issued token, or why none was issued
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public Result<IssuedToken, TokenRequestRefusal> request(SubjectId subjectId, String email,
                                                          Duration ttl, String clientAddress) {
    requireNonNull(subjectId, "subjectId must not be null");
    if (email == null || email.isBlank()) {
      throw new IllegalArgumentException("email must not be blank");
    }
    requireNonNull(ttl, "ttl must not be null");
    if (ttl.isZero() || ttl.isNegative()) {
      throw new IllegalArgumentException("ttl must be strictly positive");
    }
    refusalAudit.sweepIfDue(clock.instant());
    // SB17 (CWE-799, CWE-640): the throttle of the single-use service is asked before anything
    // is touched; JS-SEC-074: the new link and the retirement of the subject's open ones are
    // one store step (ER07-B).
    Result<SingleUseTokenService.IssuedToken<EmailVerificationToken>, IssueRefusal> issued =
        links.issue(new TokenOwner(tenant, subjectId.value()), ttl, clientAddress,
            material -> EmailVerificationToken.of(material, email));
    if (issued instanceof Result.Failure<SingleUseTokenService.IssuedToken<EmailVerificationToken>,
        IssueRefusal> refused) {
      return Result.failure(refuseRequest(subjectId, refused.error()));
    }
    SingleUseTokenService.IssuedToken<EmailVerificationToken> token = issued.getOrThrow();
    String plain = reveal(token.token());
    EmailVerificationTokenRecord record = legacy(token.record(), null);
    Instant now = record.createdAt();
    publishRequested(now, subjectId, email, record.tokenHash());
    notify(JCustosNotification.Kind.EMAIL_VERIFICATION_REQUESTED,
        subjectId, now,
        Map.of(
            JCustosNotification.ATTRIBUTE_TOKEN_PLAIN, plain,
            JCustosNotification.ATTRIBUTE_EMAIL, email,
            JCustosNotification.ATTRIBUTE_EXPIRES_AT, record.expiresAt().toString()));
    return Result.success(new IssuedToken(plain, record));
  }

  /** Maps and audits the refusal of a request (ER07-B). */
  private TokenRequestRefusal refuseRequest(SubjectId subjectId, IssueRefusal refusal) {
    String subject = LogFieldScrubber.scrubAndBound(subjectId.value());
    Instant now = clock.instant();
    return switch (refusal) {
      case IssueRefusal.Throttled throttled -> {
        refusalAudit.refused(now, subject, null, EmailVerificationRejected.Reason.THROTTLED);
        yield new TokenRequestRefusal.Throttled();
      }
      case IssueRefusal.CapacityExceeded full -> {
        refusalAudit.refused(now, subject, null,
            EmailVerificationRejected.Reason.CAPACITY_EXCEEDED);
        yield new TokenRequestRefusal.CapacityExceeded(full.cause().code());
      }
    };
  }

  /**
   * Validates a candidate plain token. Live records only; nothing is audited and nothing
   * changes.
   *
   * @param plainToken plain token; null/blank yields empty
   * @return matching live record, if any
   */
  public Optional<EmailVerificationTokenRecord> validate(String plainToken) {
    if (plainToken == null || plainToken.isBlank()) {
      return Optional.empty();
    }
    try (SecretValue presented = SecretValue.ofString(plainToken)) {
      return links.validate(tenant, presented).fold(
          record -> Optional.of(legacy(record, null)), refusal -> Optional.empty());
    }
  }

  /**
   * Marks the token consumed exactly once, emits {@link EmailVerified}
   * and a {@link JCustosNotification.Kind#EMAIL_VERIFIED}
   * notification - without checking the address.
   *
   * <p>Since 00.86.00 (ER07-B) the verification retires the subject's other open
   * links in the same store step, and a refused token is audited as
   * {@link EmailVerificationRejected}.</p>
   *
   * <p><strong>The result confirms {@code record.email()} for
   * {@code record.subjectId()} only</strong> (SC039): it says nothing about the
   * address the account holds now. Prefer
   * {@link #consume(String, BiPredicate)}; an adapter that uses this method
   * compares {@code record.email()} with the account's address itself before it
   * marks anything as verified. It is the same as
   * {@code consume(plainToken, (subject, address) -> true)}.</p>
   *
   * @param plainToken plain token; null/blank yields empty
   * @return consumed record on the successful transition, empty
   *         otherwise
   * @deprecated since 00.87.00 (SC039, decision SC039-D1): use
   *             {@link #consume(String, BiPredicate)} with a check of the
   *             account's current address; a flow without an account address
   *             passes {@code (subject, address) -> true} to say so
   */
  @Deprecated(since = "00.87.00")
  public Optional<EmailVerificationTokenRecord> consume(String plainToken) {
    return consume(plainToken, (subject, address) -> true);
  }

  /**
   * Marks the token consumed exactly once if {@code addressStillCurrent} accepts
   * the subject and the address the link confirms, emits {@link EmailVerified}
   * and a {@link JCustosNotification.Kind#EMAIL_VERIFIED} notification (SC039,
   * CWE-863, CWE-640).
   *
   * <p>The check runs after the token was verified and before it is consumed, on
   * the open link only. A refusal - the check answers {@code false} or throws -
   * consumes nothing: the link stays open, can still be consumed once the
   * address is current again, and the refusal is audited as
   * {@link EmailVerificationRejected.Reason#ADDRESS_CHANGED}. A check that
   * throws is logged as {@code email-verification/address-check-failed} with
   * the class of the exception only. The other links of the subject are retired
   * only by a successful verification.</p>
   *
   * <p>A typical check looks the account up by the subject id and compares its
   * current address: {@code (subject, address) -> accounts.find(subject)
   * .map(account -> account.email().equalsIgnoreCase(address)).orElse(false)}.</p>
   *
   * @param plainToken          plain token; null/blank yields empty
   * @param addressStillCurrent whether {@code address} is still the address of
   *                            the account of {@code subject}; non-null
   * @return consumed record on the successful transition, empty otherwise
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Optional<EmailVerificationTokenRecord> consume(
      String plainToken, BiPredicate<SubjectId, String> addressStillCurrent) {
    requireNonNull(addressStillCurrent, "addressStillCurrent must not be null");
    Instant now = clock.instant();
    refusalAudit.sweepIfDue(now);
    if (plainToken == null || plainToken.isBlank()) {
      refusalAudit.refused(now, null, null, EmailVerificationRejected.Reason.MALFORMED_TOKEN);
      return Optional.empty();
    }
    Result<EmailVerificationToken, RedeemRefusal<EmailVerificationToken>> redeemed;
    try (SecretValue presented = SecretValue.ofString(plainToken)) {
      redeemed = links.redeem(tenant, presented,
          record -> addressIsCurrent(addressStillCurrent, record));
    }
    if (redeemed instanceof Result.Failure<EmailVerificationToken,
        RedeemRefusal<EmailVerificationToken>> refused) {
      auditRefusedVerification(refused.error(), now);
      return Optional.empty();
    }
    EmailVerificationToken consumed = redeemed.getOrThrow();
    EmailVerificationTokenRecord record = legacy(consumed, now);
    publishVerified(now, record.subjectId(), record.email(), record.tokenHash());
    notify(JCustosNotification.Kind.EMAIL_VERIFIED,
        record.subjectId(), now,
        Map.of(JCustosNotification.ATTRIBUTE_EMAIL, record.email()));
    return Optional.of(record);
  }

  /** SC039: asks the adapter's check; a check that throws refuses (fail-closed). */
  private boolean addressIsCurrent(BiPredicate<SubjectId, String> addressStillCurrent,
                                   EmailVerificationToken record) {
    try {
      return addressStillCurrent.test(new SubjectId(record.owner().key()), record.email());
    } catch (RuntimeException checkFailed) {
      logger().warn("email-verification/address-check-failed: the address check threw {};"
          + " the link was not consumed", checkFailed.getClass().getName());
      return false;
    }
  }

  /** Audits a refused verification with its reason (ER07-B, CWE-778). */
  private void auditRefusedVerification(RedeemRefusal<EmailVerificationToken> refusal,
                                        Instant now) {
    EmailVerificationRejected.Reason reason = switch (refusal) {
      case RedeemRefusal.Malformed<EmailVerificationToken> malformed ->
          EmailVerificationRejected.Reason.MALFORMED_TOKEN;
      case RedeemRefusal.Unknown<EmailVerificationToken> unknown ->
          EmailVerificationRejected.Reason.UNKNOWN_TOKEN;
      case RedeemRefusal.Mismatch<EmailVerificationToken> mismatch ->
          EmailVerificationRejected.Reason.UNKNOWN_TOKEN;
      // SC039: the only check is the address check of consume(String, BiPredicate)
      case RedeemRefusal.CheckFailed<EmailVerificationToken> checkFailed ->
          EmailVerificationRejected.Reason.ADDRESS_CHANGED;
      case RedeemRefusal.AlreadyUsed<EmailVerificationToken> used ->
          EmailVerificationRejected.Reason.ALREADY_USED;
      case RedeemRefusal.Expired<EmailVerificationToken> expired ->
          EmailVerificationRejected.Reason.EXPIRED;
      case RedeemRefusal.Retired<EmailVerificationToken> retired ->
          EmailVerificationRejected.Reason.RETIRED;
    };
    Optional<EmailVerificationToken> record = refusal.record();
    refusalAudit.refused(now, record.map(r -> r.owner().key()).orElse(null),
        record.map(EmailVerificationToken::lookupKey).orElse(null), reason);
  }

  /**
   * Retires every open token of {@code subjectId} in this service's tenant.
   *
   * <p>Call it on every change of the account's address (SC039), before and
   * independently of a request for a link to the new address: a throttled or
   * refused request leaves the link for the old address open.</p>
   *
   * @param subjectId subject; non-null
   * @return number of tokens retired
   */
  public int revokeAll(SubjectId subjectId) {
    requireNonNull(subjectId, "subjectId must not be null");
    return links.retireOpen(new TokenOwner(tenant, subjectId.value()));
  }

  /**
   * Purges every expired record in the backing store. Spans all
   * tenants.
   *
   * @return number of records purged
   */
  public int purgeExpired() {
    return links.purgeExpired();
  }

  /**
   * Publishes the counted refusals whose second is over, one {@link EmailVerificationRejected}
   * per reason, subject and token (ER07-B); see {@link PasswordResetService#publishDueRefusalAudit()}.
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
   * The consumed token in the form of the record the service answers with; see the reset
   * service for {@code consumedAt}.
   */
  private static EmailVerificationTokenRecord legacy(EmailVerificationToken record,
                                                     Instant consumedAt) {
    Optional<Instant> consumed = consumedAt == null ? Optional.empty()
        : Optional.of(consumedAt.isAfter(record.issuedAt())
            ? consumedAt : record.issuedAt().plusNanos(1));
    return new EmailVerificationTokenRecord(record.lookupKey(), record.owner().tenant(),
        new SubjectId(record.owner().key()), record.email(), record.issuedAt(),
        record.expiresAt(), consumed);
  }

  /** The plain token, read once; the secret is destroyed (CWE-226). */
  private static String reveal(SecretValue token) {
    try {
      return new String(token.asChars());
    } finally {
      token.destroy();
    }
  }

  private void publishRequested(Instant at, SubjectId subjectId, String email, String hash) {
    // SC065 (CWE-532, CWE-779): sinks must not block the lifecycle flow; the shared guard logs
    // the event type and the exception class only, throttled.
    audit.publish(auditService,
        () -> new EmailVerificationRequested(at, subjectId.value(), email, hash));
  }

  private void publishVerified(Instant at, SubjectId subjectId, String email, String hash) {
    // SC065 (CWE-532, CWE-779): sinks must not block the lifecycle flow; the shared guard logs
    // the event type and the exception class only, throttled.
    audit.publish(auditService,
        () -> new EmailVerified(at, subjectId.value(), email, hash));
  }

  private void notify(JCustosNotification.Kind kind,
                      SubjectId subjectId,
                      Instant at,
                      Map<String, String> attributes) {
    // SC065 (CWE-532): the notification carries the plain token; a failing sender is reported
    // with the kind and the exception class only, never with its message or stack trace.
    notifications.send(kind,
        () -> new JCustosNotification(kind, subjectId, tenant, at, attributes));
  }

  /**
   * Tuple returned from {@link #request request}: the plain token
   * (caller forwards it via the notification sender) and the
   * persisted record (handy for tests / audit hooks).
   *
   * @param plainToken plain token value
   * @param record     persisted record (hash + metadata)
   */
  public record IssuedToken(String plainToken, EmailVerificationTokenRecord record) {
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
