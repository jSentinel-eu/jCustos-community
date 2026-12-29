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
package eu.jsentinel.jcustos.credential.token.single;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptContext;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDecision;
import eu.jsentinel.jcustos.credential.abuse.AbuseDetectionService;
import eu.jsentinel.jcustos.credential.abuse.AttemptOutcome;
import eu.jsentinel.jcustos.credential.secret.SecretValue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * The common workflow of a token that is redeemed at most once (ER07-B): mint, store as the
 * owner's only open token(s), hand the plain token out exactly once, and redeem it exactly once.
 *
 * <p>One service serves one {@link TokenPurpose} with one {@link SiblingRule} and one
 * {@link TokenFormat}. The atomicity lives in the {@link SingleUseTokenStore}: issuing is one
 * {@link SingleUseTokenStore#issueReplacingOpen} call, redeeming one
 * {@link SingleUseTokenStore#claim(SingleUseTokenRecord, Instant, SiblingRule)} call
 * of exactly the record the secret was verified against, so the service holds no lock of its
 * own.</p>
 *
 * <ul>
 *   <li>{@link #issue} asks the throttle, if one is configured, before anything is touched;
 *       mints a token; lets the purpose's factory build the record from the
 *       {@link TokenMaterial}; stores it; audits through the {@link SingleUseAuditMapper}; and
 *       returns the plain token once as a {@link SecretValue}. A refusal changes nothing.</li>
 *   <li>{@link #redeem} reads the presented token, finds the record in the caller's tenant,
 *       verifies the secret (constant time for selector/verifier tokens), runs the caller's
 *       check and claims the record. Every refusal is one {@link RedeemRefusal}; the caller
 *       answers the client the same way for all of them (CWE-203).</li>
 *   <li>{@link #validate} does the same without claiming - for a page that shows the form behind
 *       a link before the holder submits it.</li>
 *   <li>{@link #issueGeneration} issues several tokens in one atomic store call - a generation
 *       of recovery codes ({@link SiblingRule#RETIRE_ON_ISSUE}, decision ER07-B.1-D1) - and
 *       {@link #redeemFor} redeems a token for one owner only, for formats whose lookup key is
 *       unique per owner.</li>
 * </ul>
 *
 * <p>Immutable; the {@code with…} methods return a configured copy.</p>
 *
 * @param <R> the record type
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class SingleUseTokenService<R extends SingleUseTokenRecord<R>> implements HasLogger {

  /**
   * Upper bound on the size of one generation ({@link #issueGeneration}): {@value}.
   *
   * @since 00.86.00
   */
  public static final int MAX_GENERATION_SIZE = 100;

  /**
   * How often {@link #issueGeneration} mints again for one token whose lookup key collides with
   * another token of the generation or with a stored record, before it gives up: {@value}.
   * Only formats with short, owner-scoped lookup keys (recovery codes) ever collide.
   */
  static final int MAX_MINT_ATTEMPTS = 16;

  /**
   * Diagnostic code logged when a claim finds its lookup key issued again for another record
   * after the secret was verified (RF08); the redemption is refused as unknown.
   */
  static final String STALE_CLAIM_CODE = "credential/single-use-token-claim-stale";

  private final SingleUseTokenStore<R> store;
  private final TokenPurpose purpose;
  private final SiblingRule siblings;
  private final TokenFormat format;
  private final Clock clock;
  /** Audit sink; {@code null} when none is configured. */
  private final JCustosAuditService auditService;
  private final SingleUseAuditMapper<R> auditMapper;
  /** Throttle asked before a token is issued; {@code null} when none is configured. */
  private final AbuseDetectionService abuseDetection;
  private final AbuseAttemptType issueAttemptType;

  /**
   * A service without audit and without throttle.
   *
   * @param store    the store; non-null
   * @param purpose  the purpose this service issues and redeems; non-null
   * @param siblings what issuing and redeeming do to the owner's other open tokens; non-null
   * @param format   how tokens are minted and checked; non-null
   * @param clock    the time source; non-null
   */
  public SingleUseTokenService(SingleUseTokenStore<R> store, TokenPurpose purpose,
                               SiblingRule siblings, TokenFormat format, Clock clock) {
    this(store, purpose, siblings, format, clock, null, SingleUseAuditMapper.none(), null, null);
  }

  private SingleUseTokenService(SingleUseTokenStore<R> store, TokenPurpose purpose,
                                SiblingRule siblings, TokenFormat format, Clock clock,
                                JCustosAuditService auditService,
                                SingleUseAuditMapper<R> auditMapper,
                                AbuseDetectionService abuseDetection,
                                AbuseAttemptType issueAttemptType) {
    this.store = Objects.requireNonNull(store, "store");
    this.purpose = Objects.requireNonNull(purpose, "purpose");
    this.siblings = Objects.requireNonNull(siblings, "siblings");
    this.format = Objects.requireNonNull(format, "format");
    this.clock = Objects.requireNonNull(clock, "clock");
    this.auditService = auditService;
    this.auditMapper = auditMapper;
    this.abuseDetection = abuseDetection;
    this.issueAttemptType = issueAttemptType;
  }

  /**
   * Returns a copy that publishes what {@code mapper} makes of every issue and redemption to
   * {@code auditService}. A failing sink or mapper is logged and never fails the flow.
   *
   * @param auditService the audit sink; non-null
   * @param mapper       the purpose's mapping; non-null
   * @return the configured copy
   */
  public SingleUseTokenService<R> withAudit(JCustosAuditService auditService,
                                            SingleUseAuditMapper<R> mapper) {
    return new SingleUseTokenService<>(store, purpose, siblings, format, clock,
        Objects.requireNonNull(auditService, "auditService"),
        Objects.requireNonNull(mapper, "mapper"), abuseDetection, issueAttemptType);
  }

  /**
   * Returns a copy that asks {@code abuseDetection} before it issues a token (CWE-799), with the
   * semantics of the reset services (SB17): the request is admitted as {@code attemptType} with
   * the owner's key as user name, the client address and the owner's tenant, before the store
   * is touched. {@link AbuseDecision.Block} and {@link AbuseDecision.RequireAdditionalCheck}
   * refuse with {@link IssueRefusal.Throttled} (the service cannot run a step-up, so it fails
   * closed). Since 00.87.00 (SC183, CWE-799, decision SC183-D1) {@link AbuseDecision.Delay}
   * refuses with {@link IssueRefusal.Throttled} as well and is reported as
   * {@link AttemptOutcome#FAILURE}: the service cannot pause, and its result cannot hand a pause
   * to the adapter, so a delay that let the request pass would leave only the block threshold in
   * force. Until 00.86.00 a delayed request was issued. Every admitted request is reported back
   * through {@link AbuseDetectionService#complete}, a step-up refusal through
   * {@link AbuseDetectionService#abandon}.
   *
   * @param abuseDetection the throttle; non-null
   * @param attemptType    the attempt type of an issue request; non-null
   * @return the configured copy
   */
  public SingleUseTokenService<R> withAbuseDetection(AbuseDetectionService abuseDetection,
                                                     AbuseAttemptType attemptType) {
    return new SingleUseTokenService<>(store, purpose, siblings, format, clock, auditService,
        auditMapper, Objects.requireNonNull(abuseDetection, "abuseDetection"),
        Objects.requireNonNull(attemptType, "attemptType"));
  }

  /** @return the purpose this service serves */
  public TokenPurpose purpose() {
    return purpose;
  }

  /** @return the sibling rule this service applies */
  public SiblingRule siblingRule() {
    return siblings;
  }

  /**
   * Issues a token for {@code owner}, or says why none was issued.
   *
   * <p>Stores exactly one record. A purpose that issues a generation of several tokens at once
   * (recovery codes, {@link SiblingRule#RETIRE_ON_ISSUE}) uses {@link #issueGeneration}.</p>
   *
   * @param owner         whom the token belongs to; non-null
   * @param ttl           lifetime; strictly positive
   * @param clientAddress resolved client address for the throttle, or {@code null} when unknown
   * @param factory       builds the {@link SingleUseState#OPEN} record of the purpose from the
   *                      material, keeping every component of it; non-null
   * @return the plain token (exactly once) and the stored record, or the refusal
   * @throws IllegalArgumentException when {@code ttl} is not positive
   * @throws IllegalStateException    when the factory builds a record that does not match the
   *                                  material
   */
  public Result<IssuedToken<R>, IssueRefusal> issue(TokenOwner owner, Duration ttl,
                                                    String clientAddress,
                                                    Function<? super TokenMaterial, ? extends R> factory) {
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(ttl, "ttl");
    Objects.requireNonNull(factory, "factory");
    requirePositive(ttl);
    return throttled(owner, clientAddress, () -> mintAndStore(owner, ttl, factory));
  }

  /**
   * Issues a generation of {@code count} tokens for {@code owner} in one atomic store call
   * (decision ER07-B.1-D1): every record is stored by the same
   * {@link SingleUseTokenStore#issueReplacingOpen} call, so with
   * {@link SiblingRule#RETIRE_ON_ISSUE} the new generation replaces the owner's open tokens of
   * the purpose - all of them or none. The plain tokens are handed out exactly once.
   *
   * <p>The throttle, the factory check and the destruction of the plain tokens on every failure
   * path are those of {@link #issue}. The tokens of one generation get distinct lookup keys, and
   * none that is already stored: a colliding token is minted again (only formats with short,
   * owner-scoped lookup keys ever collide). The audit mapper is asked once, through
   * {@link SingleUseAuditMapper#generationIssued}.</p>
   *
   * @param owner         whom the tokens belong to; non-null
   * @param count         how many tokens; 1 to {@value #MAX_GENERATION_SIZE}
   * @param ttl           lifetime of every token; strictly positive
   * @param clientAddress resolved client address for the throttle, or {@code null} when unknown
   * @param factory       builds the {@link SingleUseState#OPEN} record of the purpose from the
   *                      material of each token, keeping every component of it; non-null
   * @return the plain tokens (exactly once) and the stored records, or the refusal
   * @throws IllegalArgumentException when {@code ttl} is not positive or {@code count} out of
   *                                  range
   * @throws IllegalStateException    when the factory builds a record that does not match the
   *                                  material, or no free lookup key could be minted
   * @since 00.86.00
   */
  public Result<IssuedGeneration<R>, IssueRefusal> issueGeneration(
      TokenOwner owner, int count, Duration ttl, String clientAddress,
      Function<? super TokenMaterial, ? extends R> factory) {
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(ttl, "ttl");
    Objects.requireNonNull(factory, "factory");
    requirePositive(ttl);
    if (count < 1 || count > MAX_GENERATION_SIZE) {
      throw new IllegalArgumentException("count must be between 1 and " + MAX_GENERATION_SIZE
          + ", was " + count);
    }
    return throttled(owner, clientAddress,
        () -> mintAndStoreGeneration(owner, count, ttl, factory));
  }

  private static void requirePositive(Duration ttl) {
    if (ttl.isZero() || ttl.isNegative()) {
      throw new IllegalArgumentException("ttl must be strictly positive");
    }
  }

  /**
   * Runs an issue step behind the throttle, if one is configured, with the semantics of the
   * reset services (SB17).
   */
  private <T> Result<T, IssueRefusal> throttled(TokenOwner owner, String clientAddress,
                                                Supplier<Result<T, IssueRefusal>> step) {
    if (abuseDetection == null) {
      return step.get();
    }
    // SB17 (CWE-799, CWE-640): ask the throttle before anything is touched, so a refused
    // request neither mints a token nor retires the owner's open one.
    AbuseAttemptContext attempt = new AbuseAttemptContext(issueAttemptType,
        Optional.of(owner.key()), Optional.ofNullable(clientAddress), owner.tenant(),
        clock.instant());
    AbuseDecision decision = abuseDetection.admit(attempt);
    if (decision instanceof AbuseDecision.Block) {
      return refuseIssue(owner, new IssueRefusal.Throttled());
    }
    if (decision instanceof AbuseDecision.RequireAdditionalCheck) {
      reportToThrottle("abandon", () -> abuseDetection.abandon(attempt));
      return refuseIssue(owner, new IssueRefusal.Throttled());
    }
    if (decision instanceof AbuseDecision.Delay) {
      // SC183 (CWE-799, decision SC183-D1): the service cannot pause and its result cannot
      // carry the pause, so a delay is refused - and counted, so the block stays reachable.
      reportToThrottle("complete", () -> abuseDetection.complete(attempt, AttemptOutcome.FAILURE));
      return refuseIssue(owner, new IssueRefusal.Throttled());
    }
    AttemptOutcome outcome = AttemptOutcome.FAILURE;
    try {
      Result<T, IssueRefusal> issued = step.get();
      if (issued.isSuccess()) {
        outcome = AttemptOutcome.SUCCESS;
      }
      return issued;
    } finally {
      AttemptOutcome reported = outcome;
      reportToThrottle("complete", () -> abuseDetection.complete(attempt, reported));
    }
  }

  /**
   * Mints, stores and audits the token of an admitted request. The plain token leaves this
   * method only inside a successful result; on every other path - a capacity refusal, a failing
   * factory, a record that does not match the material, a store that throws - it is destroyed
   * before the method returns or throws (CWE-226).
   */
  private Result<IssuedToken<R>, IssueRefusal> mintAndStore(
      TokenOwner owner, Duration ttl, Function<? super TokenMaterial, ? extends R> factory) {
    TokenFormat.MintedToken minted = format.mint(owner);
    Instant now = clock.instant();
    R record;
    Result<Integer, TokenCapacityExceeded> stored;
    try {
      TokenMaterial material = new TokenMaterial(purpose, owner, minted.lookupKey(),
          minted.verifierDigest(), now, now.plus(ttl));
      record = requireBuiltFrom(material, factory.apply(material));
      stored = store.issueReplacingOpen(owner, List.of(record), now, siblings);
    } catch (RuntimeException | Error failure) {
      minted.token().destroy();
      throw failure;
    }
    if (stored instanceof Result.Failure<Integer, TokenCapacityExceeded> refused) {
      minted.token().destroy();
      return refuseIssue(owner, new IssueRefusal.CapacityExceeded(refused.error()));
    }
    int retired = stored.getOrThrow();
    publish("issued", () -> auditMapper.issued(record, retired, now));
    return Result.success(new IssuedToken<>(minted.token(), record, retired));
  }

  /**
   * Mints, stores and audits the tokens of an admitted generation. As in
   * {@link #mintAndStore}, the plain tokens leave this method only inside a successful result
   * and are destroyed on every other path (CWE-226).
   */
  private Result<IssuedGeneration<R>, IssueRefusal> mintAndStoreGeneration(
      TokenOwner owner, int count, Duration ttl,
      Function<? super TokenMaterial, ? extends R> factory) {
    List<TokenFormat.MintedToken> minted = new ArrayList<>(count);
    Instant now = clock.instant();
    List<R> records = new ArrayList<>(count);
    Result<Integer, TokenCapacityExceeded> stored;
    try {
      Set<String> lookupKeys = new HashSet<>();
      for (int i = 0; i < count; i++) {
        TokenFormat.MintedToken token = mintFree(owner, lookupKeys);
        minted.add(token);
        TokenMaterial material = new TokenMaterial(purpose, owner, token.lookupKey(),
            token.verifierDigest(), now, now.plus(ttl));
        records.add(requireBuiltFrom(material, factory.apply(material)));
      }
      stored = store.issueReplacingOpen(owner, List.copyOf(records), now, siblings);
    } catch (RuntimeException | Error failure) {
      destroyAll(minted);
      throw failure;
    }
    if (stored instanceof Result.Failure<Integer, TokenCapacityExceeded> refused) {
      destroyAll(minted);
      return refuseIssue(owner, new IssueRefusal.CapacityExceeded(refused.error()));
    }
    int retired = stored.getOrThrow();
    List<R> issuedRecords = List.copyOf(records);
    publish("generation-issued",
        () -> auditMapper.generationIssued(issuedRecords, retired, now));
    return Result.success(new IssuedGeneration<>(
        minted.stream().map(TokenFormat.MintedToken::token).toList(), issuedRecords, retired));
  }

  /**
   * Mints a token whose lookup key is neither among {@code taken} nor stored for the purpose,
   * and adds its key to {@code taken}. A colliding token is destroyed and minted again.
   */
  private TokenFormat.MintedToken mintFree(TokenOwner owner, Set<String> taken) {
    for (int attempt = 0; attempt < MAX_MINT_ATTEMPTS; attempt++) {
      TokenFormat.MintedToken token = format.mint(owner);
      boolean free;
      try {
        free = !taken.contains(token.lookupKey())
            && store.find(purpose, token.lookupKey()).isEmpty();
      } catch (RuntimeException | Error failure) {
        token.token().destroy();
        throw failure;
      }
      if (free) {
        taken.add(token.lookupKey());
        return token;
      }
      token.token().destroy();
    }
    throw new IllegalStateException("no free lookup key for purpose " + purpose.name()
        + " after " + MAX_MINT_ATTEMPTS + " attempts");
  }

  private static void destroyAll(List<TokenFormat.MintedToken> minted) {
    minted.forEach(token -> token.token().destroy());
  }

  private <T> Result<T, IssueRefusal> refuseIssue(TokenOwner owner, IssueRefusal refusal) {
    Instant at = clock.instant();
    publish("issue-refused", () -> auditMapper.issueRefused(owner, refusal, at));
    return Result.failure(refusal);
  }

  /** The factory's record, checked to carry the material unchanged. */
  private static <R extends SingleUseTokenRecord<R>> R requireBuiltFrom(TokenMaterial material,
                                                                       R record) {
    if (record == null
        || record.state() != SingleUseState.OPEN
        || record.version() != 0
        || !record.purpose().equals(material.purpose())
        || !record.owner().equals(material.owner())
        || !record.lookupKey().equals(material.lookupKey())
        || !record.issuedAt().equals(material.issuedAt())
        || !record.expiresAt().equals(material.expiresAt())
        || !Arrays.equals(record.verifierDigest(), material.verifierDigest())) {
      throw new IllegalStateException(
          "the record factory must build an OPEN record of version 0 from the token material"
              + " unchanged");
    }
    return record;
  }

  /**
   * Redeems a presented token.
   *
   * @param tenant    the tenant the token is presented in; a token of another tenant is unknown
   * @param presented the token as the holder presented it; non-null. The service does not
   *                  destroy it.
   * @return the consumed record, or why the token was refused
   */
  public Result<R, RedeemRefusal<R>> redeem(TenantId tenant, SecretValue presented) {
    return redeem(tenant, presented, record -> true);
  }

  /**
   * Redeems a presented token if {@code check} accepts its record - for example, that the
   * address of an e-mail verification is still the account's address. The check runs on the
   * open record after the secret was verified and before the claim; a failed check leaves the
   * token open.
   *
   * @param tenant    the tenant the token is presented in; a token of another tenant is unknown
   * @param presented the token as the holder presented it; non-null. The service does not
   *                  destroy it.
   * @param check     the caller's check of the record; non-null
   * @return the consumed record, or why the token was refused
   */
  public Result<R, RedeemRefusal<R>> redeem(TenantId tenant, SecretValue presented,
                                            Predicate<? super R> check) {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(check, "check");
    return claimVerified(verified(presented, format::read,
        record -> record.owner().tenant().equals(tenant)), check);
  }

  /**
   * Redeems a token that {@code owner} presented: a token of any other owner - another subject
   * of the same tenant included - counts as unknown and costs as much as one
   * ({@link TokenFormat#absorbUnknown}). The token is read with
   * {@link TokenFormat#read(TokenOwner, SecretValue)}, so a format whose lookup key is only
   * unique per owner (recovery codes) finds it. Otherwise as
   * {@link #redeem(TenantId, SecretValue)}.
   *
   * @param owner     who presents the token; non-null
   * @param presented the token as the holder presented it; non-null. The service does not
   *                  destroy it.
   * @return the consumed record, or why the token was refused
   * @since 00.86.00
   */
  public Result<R, RedeemRefusal<R>> redeemFor(TokenOwner owner, SecretValue presented) {
    Objects.requireNonNull(owner, "owner");
    return claimVerified(verified(presented, raw -> format.read(owner, raw),
        record -> record.owner().equals(owner)), record -> true);
  }

  /** Runs the caller's check on a verified record and claims it. */
  private Result<R, RedeemRefusal<R>> claimVerified(Result<R, RedeemRefusal<R>> verified,
                                                    Predicate<? super R> check) {
    Instant now = clock.instant();
    if (verified instanceof Result.Failure<R, RedeemRefusal<R>> refused) {
      return refuseRedeem(refused.error(), now);
    }
    R record = verified.getOrThrow();
    if (record.isRedeemableAt(now) && !check.test(record)) {
      return refuseRedeem(new RedeemRefusal.CheckFailed<>(record), now);
    }
    // Claim exactly the record the secret was verified against (RF08): if its key names
    // another record by now, the store consumes nothing.
    ClaimOutcome<R> outcome = store.claim(record, now, siblings);
    return switch (outcome) {
      case ClaimOutcome.Claimed<R> claimed -> {
        publish("redeemed",
            () -> auditMapper.redeemed(claimed.record(), claimed.retiredSiblings(), now));
        yield Result.success(claimed.record());
      }
      case ClaimOutcome.Unknown<R> unknown -> refuseRedeem(new RedeemRefusal.Unknown<>(), now);
      case ClaimOutcome.AlreadyUsed<R> used ->
          refuseRedeem(new RedeemRefusal.AlreadyUsed<>(used.record()), now);
      case ClaimOutcome.Expired<R> expired ->
          refuseRedeem(new RedeemRefusal.Expired<>(expired.record()), now);
      case ClaimOutcome.Retired<R> retired ->
          refuseRedeem(new RedeemRefusal.Retired<>(retired.record()), now);
      case ClaimOutcome.Stale<R> stale -> {
        // The verified record is gone; to its holder the token is unknown.
        logger().warn("{}: {} the lookup key was issued again before the claim; nothing was"
            + " consumed", STALE_CLAIM_CODE, purpose.name());
        yield refuseRedeem(new RedeemRefusal.Unknown<>(), now);
      }
    };
  }

  /**
   * Checks a presented token without redeeming it and without auditing.
   *
   * @param tenant    the tenant the token is presented in; a token of another tenant is unknown
   * @param presented the token as the holder presented it; non-null
   * @return the open, unexpired record, or why the token would be refused
   */
  public Result<R, RedeemRefusal<R>> validate(TenantId tenant, SecretValue presented) {
    Objects.requireNonNull(tenant, "tenant");
    Instant now = clock.instant();
    Result<R, RedeemRefusal<R>> verified = verified(presented, format::read,
        record -> record.owner().tenant().equals(tenant));
    if (verified.isFailure()) {
      return verified;
    }
    R record = verified.getOrThrow();
    return switch (record.state()) {
      case OPEN -> record.isExpiredAt(now)
          ? Result.failure(new RedeemRefusal.Expired<>(record))
          : Result.success(record);
      case CONSUMED -> Result.failure(new RedeemRefusal.AlreadyUsed<>(record));
      case RETIRED -> Result.failure(new RedeemRefusal.Retired<>(record));
      case EXPIRED -> Result.failure(new RedeemRefusal.Expired<>(record));
    };
  }

  /**
   * Confirms that a record is the evidence of a redemption: the store still holds it unchanged
   * as {@link SingleUseState#CONSUMED}, and its lifetime has not run out. A step that follows a
   * redemption (for example the registrations an enrolment link admits) checks this, so that a
   * record a caller built or changed itself - an open record from {@link #validate} moved to
   * {@code CONSUMED} with {@link SingleUseTokenRecord#withState}, say - is not taken for one.
   * Not audited; a store that throws propagates, and the caller fails closed.
   *
   * @param redeemed the record {@link #redeem} returned; non-null
   * @return {@code true} only when the record has this service's purpose, is consumed, is not
   *     expired, and equals the stored record with its lookup key
   * @since 00.86.00
   */
  public boolean confirmsRedeemed(R redeemed) {
    Objects.requireNonNull(redeemed, "redeemed");
    if (!redeemed.purpose().equals(purpose) || redeemed.state() != SingleUseState.CONSUMED
        || redeemed.isExpiredAt(clock.instant())) {
      return false;
    }
    return store.find(purpose, redeemed.lookupKey()).filter(redeemed::equals).isPresent();
  }

  /**
   * Reads the token, finds its record, refuses a record {@code visible} does not accept as
   * unknown (another tenant, another owner) and verifies the secret.
   */
  private Result<R, RedeemRefusal<R>> verified(
      SecretValue presented,
      Function<SecretValue, Optional<TokenFormat.PresentedToken>> reader,
      Predicate<R> visible) {
    Objects.requireNonNull(presented, "presented");
    Optional<TokenFormat.PresentedToken> read = reader.apply(presented);
    if (read.isEmpty()) {
      return Result.failure(new RedeemRefusal.Malformed<>());
    }
    TokenFormat.PresentedToken token = read.get();
    try {
      Optional<R> found = store.find(purpose, token.lookupKey());
      if (found.isEmpty() || !visible.test(found.get())) {
        format.absorbUnknown(token);
        return Result.failure(new RedeemRefusal.Unknown<>());
      }
      R record = found.get();
      if (!format.matches(token, record.verifierDigest())) {
        return Result.failure(new RedeemRefusal.Mismatch<>());
      }
      return Result.success(record);
    } finally {
      if (token.secret() != presented) {
        token.secret().destroy();
      }
    }
  }

  private Result<R, RedeemRefusal<R>> refuseRedeem(RedeemRefusal<R> refusal, Instant at) {
    publish("redeem-refused", () -> auditMapper.redeemRefused(refusal, at));
    return Result.failure(refusal);
  }

  /**
   * The owner's open, unexpired tokens of this purpose.
   *
   * @param owner the owner; non-null
   * @return the records
   */
  public List<R> openFor(TokenOwner owner) {
    return store.openFor(owner, purpose, clock.instant());
  }

  /**
   * Retires the owner's open tokens of this purpose - when the account is locked or its
   * password changed. Not audited here; the caller audits the event that caused it.
   *
   * @param owner the owner; non-null
   * @return the number of tokens retired
   */
  public int retireOpen(TokenOwner owner) {
    return store.retireOpen(owner, purpose, clock.instant());
  }

  /**
   * Removes the expired records of the store - of every purpose the store holds.
   *
   * @return the number of records removed
   */
  public int purgeExpired() {
    return store.purgeExpired(clock.instant());
  }

  /** Publishes what the mapper makes of an outcome; a failing mapper or sink is only logged. */
  private void publish(String what, Supplier<Optional<AuditEvent>> event) {
    if (auditService == null) {
      return;
    }
    try {
      event.get().ifPresent(auditService::publish);
    } catch (RuntimeException failure) {
      logger().warn("credential/single-use-token-audit-failed: {} {} {}", purpose.name(), what,
          failure.getClass().getName());
    }
  }

  /** Reports to the throttle; a failing counter never turns the decided request into an error. */
  private void reportToThrottle(String what, Runnable report) {
    try {
      report.run();
    } catch (RuntimeException failure) {
      logger().warn("credential/single-use-token-throttle-{}-failed: {} {}", what,
          purpose.name(), failure.getClass().getName());
    }
  }

  /**
   * An issued token: the plain token, handed out exactly once, and the stored record.
   *
   * @param token           the plain token for the holder; the caller destroys it once it is
   *                        delivered
   * @param record          the stored record
   * @param retiredSiblings how many open siblings the issue retired
   * @param <R>             the record type
   */
  public record IssuedToken<R extends SingleUseTokenRecord<R>>(SecretValue token, R record,
                                                               int retiredSiblings) {

    /** Validates the components. */
    public IssuedToken {
      Objects.requireNonNull(token, "token");
      Objects.requireNonNull(record, "record");
    }

    /**
     * Masks the token (JS-SEC-127, CWE-532).
     *
     * @return a description without the token
     */
    @Override
    public String toString() {
      return "IssuedToken[token=***, record=" + record + ", retiredSiblings=" + retiredSiblings
          + "]";
    }
  }

  /**
   * An issued generation ({@link #issueGeneration}): the plain tokens, handed out exactly once,
   * and the stored records in the same order.
   *
   * @param tokens          the plain tokens for the holder; the caller destroys them once they
   *                        are delivered
   * @param records         the stored records; {@code records.get(i)} belongs to
   *                        {@code tokens.get(i)}
   * @param retiredSiblings how many open siblings the issue retired
   * @param <R>             the record type
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public record IssuedGeneration<R extends SingleUseTokenRecord<R>>(List<SecretValue> tokens,
                                                                    List<R> records,
                                                                    int retiredSiblings) {

    /** Validates and copies the components. */
    public IssuedGeneration {
      tokens = List.copyOf(Objects.requireNonNull(tokens, "tokens"));
      records = List.copyOf(Objects.requireNonNull(records, "records"));
      if (tokens.isEmpty() || tokens.size() != records.size()) {
        throw new IllegalArgumentException("a generation holds one record per token, and at "
            + "least one");
      }
    }

    /** Destroys every plain token - once they are delivered or when delivery failed. */
    public void destroyTokens() {
      tokens.forEach(SecretValue::destroy);
    }

    /**
     * Masks the tokens (JS-SEC-127, CWE-532).
     *
     * @return a description without the tokens
     */
    @Override
    public String toString() {
      return "IssuedGeneration[tokens=" + tokens.size() + "x***, records=" + records
          + ", retiredSiblings=" + retiredSiblings + "]";
    }
  }
}
