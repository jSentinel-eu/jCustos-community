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
package eu.jsentinel.jcustos.credential.reset;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.TokenDigestRecord;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.ClaimOutcome;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecords;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenCapacityExceeded;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * {@link SingleUseTokenStore} view of a {@link ResetTokenStore} (ER07-B); see
 * {@link ResetTokenStores#asSingleUse}. Holds no state of its own: every call goes to the store.
 */
final class LegacyResetTokenStoreAdapter
    implements SingleUseTokenStore<BasicSingleUseToken>, HasLogger {

  private static final TokenPurpose PURPOSE = TokenPurpose.PASSWORD_RESET;
  /** Bound on the re-reads after a lost compare-and-swap; records never return to ISSUED. */
  private static final int MAX_SETTLE_ATTEMPTS = 8;

  private final ResetTokenStore store;
  private final Clock clock;

  LegacyResetTokenStoreAdapter(ResetTokenStore store, Clock clock) {
    this.store = Objects.requireNonNull(store, "store");
    this.clock = Objects.requireNonNull(clock, "clock");
    if (!ResetTokenStores.isAtomic(store)) {
      logger().warn("{}: the reset-token store {} keeps a default of replaceOpenTokens or"
              + " consumeRetiringOpenTokens; issuing or redeeming a link is not atomic over it."
              + " Implement both atomically, or move to a SingleUseTokenStore.",
          ResetTokenStores.NOT_ATOMIC_CODE, store.getClass().getName());
    }
  }

  @Override
  public Result<Integer, TokenCapacityExceeded> issueReplacingOpen(
      TokenOwner owner, List<BasicSingleUseToken> fresh, Instant now, SiblingRule siblings) {
    Objects.requireNonNull(siblings, "siblings");
    TokenPurpose purpose = SingleUseTokenRecords.requireIssuable(owner, fresh, now);
    requirePurpose(purpose);
    requireDefaultTenant(owner);
    if (fresh.size() != 1) {
      throw new IllegalArgumentException("a reset-token store issues one link at a time");
    }
    BasicSingleUseToken token = fresh.getFirst();
    if (store.findBySelector(token.lookupKey()).isPresent()) {
      throw new IllegalStateException("lookup key already stored for purpose " + PURPOSE.name());
    }
    ResetTokenRecord record = new ResetTokenRecord(
        new TokenDigestRecord(token.lookupKey(), token.verifierDigest()), owner.key(),
        token.issuedAt(), token.expiresAt(), ResetTokenStatus.ISSUED, 1L);
    if (siblings.retiresOnIssue()) {
      Result<Integer, ResetTokenCapacityExceeded> stored = store.replaceOpenTokens(record);
      if (stored instanceof Result.Failure<Integer, ResetTokenCapacityExceeded> refused) {
        return Result.failure(storeFull(refused.error().code()));
      }
      return Result.success(stored.getOrThrow());
    }
    String capacityCode =
        CapacityBound.capacityExceededCode(InMemoryResetTokenStore.CAPACITY_NAMESPACE);
    try {
      store.save(record);
    } catch (IllegalStateException failure) {
      String message = failure.getMessage();
      if (message != null && message.startsWith(capacityCode)) {
        return Result.failure(storeFull(capacityCode));
      }
      throw failure;
    }
    return Result.success(0);
  }

  /**
   * {@inheritDoc}
   *
   * <p>The comparison with {@code verified} runs on every read of the link. The old interface
   * changes a link by its selector and status only, so a link purged and issued again under the
   * same selector between that read and the store's compare-and-swap is not caught there; the
   * selectors of the reset links are random and wide, so that needs a collision of them.</p>
   */
  @Override
  public ClaimOutcome<BasicSingleUseToken> claim(BasicSingleUseToken verified, Instant now,
                                                 SiblingRule siblings) {
    Objects.requireNonNull(verified, "verified");
    Objects.requireNonNull(now, "now");
    Objects.requireNonNull(siblings, "siblings");
    if (!PURPOSE.equals(verified.purpose())) {
      return new ClaimOutcome.Unknown<>();
    }
    String lookupKey = verified.lookupKey();
    for (int attempt = 0; attempt < MAX_SETTLE_ATTEMPTS; attempt++) {
      Optional<ResetTokenRecord> found = store.findBySelector(lookupKey);
      if (found.isEmpty()) {
        return new ClaimOutcome.Unknown<>();
      }
      ResetTokenRecord current = found.get();
      if (!SingleUseTokenRecords.isSameRecord(view(current, now), verified)) {
        return new ClaimOutcome.Stale<>();
      }
      if (current.status() != ResetTokenStatus.ISSUED) {
        return settled(current, now);
      }
      if (current.isExpired(now)) {
        if (store.markExpiredIfCurrent(lookupKey, ResetTokenStatus.ISSUED)
            instanceof ResetTokenUpdateResult.Updated expired) {
          return new ClaimOutcome.Expired<>(view(expired.newRecord(), now));
        }
        continue;
      }
      if (siblings.retiresOnClaim()) {
        Optional<ResetTokenClaim> claimed = store.consumeRetiringOpenTokens(lookupKey);
        if (claimed.isPresent()) {
          return new ClaimOutcome.Claimed<>(view(claimed.get().consumed(), now),
              claimed.get().retiredSiblings());
        }
      } else if (store.markConsumedIfCurrent(lookupKey, ResetTokenStatus.ISSUED)
          instanceof ResetTokenUpdateResult.Updated consumed) {
        return new ClaimOutcome.Claimed<>(view(consumed.newRecord(), now), 0);
      }
      // Lost against a concurrent change: read the state it left behind.
    }
    throw new IllegalStateException("the reset-token store did not settle the link");
  }

  /** The outcome for a record that is no longer ISSUED. */
  private ClaimOutcome<BasicSingleUseToken> settled(ResetTokenRecord current, Instant now) {
    BasicSingleUseToken record = view(current, now);
    return switch (record.state()) {
      case CONSUMED -> new ClaimOutcome.AlreadyUsed<>(record);
      case EXPIRED -> new ClaimOutcome.Expired<>(record);
      case RETIRED, OPEN -> new ClaimOutcome.Retired<>(record);
    };
  }

  @Override
  public Optional<BasicSingleUseToken> find(TokenPurpose purpose, String lookupKey) {
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(lookupKey, "lookupKey");
    if (!PURPOSE.equals(purpose)) {
      return Optional.empty();
    }
    Instant now = clock.instant();
    return store.findBySelector(lookupKey).map(record -> view(record, now));
  }

  @Override
  public List<BasicSingleUseToken> openFor(TokenOwner owner, TokenPurpose purpose, Instant now) {
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(now, "now");
    if (!PURPOSE.equals(purpose) || !TenantId.DEFAULT.equals(owner.tenant())) {
      return List.of();
    }
    List<BasicSingleUseToken> open = new ArrayList<>();
    for (ResetTokenRecord record : store.findByUsername(owner.key())) {
      if (record.status() == ResetTokenStatus.ISSUED && !record.isExpired(now)) {
        open.add(view(record, now));
      }
    }
    return List.copyOf(open);
  }

  @Override
  public int retireOpen(TokenOwner owner, TokenPurpose purpose, Instant now) {
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(now, "now");
    if (!PURPOSE.equals(purpose) || !TenantId.DEFAULT.equals(owner.tenant())) {
      return 0;
    }
    int retired = 0;
    for (ResetTokenRecord record : store.findByUsername(owner.key())) {
      if (record.status() == ResetTokenStatus.ISSUED
          && store.markExpiredIfCurrent(record.selector(), ResetTokenStatus.ISSUED)
          instanceof ResetTokenUpdateResult.Updated
          && !record.isExpired(now)) {
        retired++;
      }
    }
    return retired;
  }

  /**
   * {@inheritDoc}
   *
   * <p>A {@link ResetTokenStore} has no purge operation; it removes expired records itself when
   * it needs the room. Nothing is removed here.</p>
   */
  @Override
  public int purgeExpired(Instant now) {
    Objects.requireNonNull(now, "now");
    return 0;
  }

  /**
   * The single-use form of a stored link. A link marked EXPIRED before its expiry was displaced
   * or retired; one marked REVOKED was withdrawn - both are reported as RETIRED.
   */
  private static BasicSingleUseToken view(ResetTokenRecord record, Instant now) {
    SingleUseState state = switch (record.status()) {
      case ISSUED -> SingleUseState.OPEN;
      case CONSUMED -> SingleUseState.CONSUMED;
      case REVOKED -> SingleUseState.RETIRED;
      case EXPIRED -> record.isExpired(now) ? SingleUseState.EXPIRED : SingleUseState.RETIRED;
    };
    return new BasicSingleUseToken(PURPOSE, TokenOwner.of(record.username()), record.selector(),
        record.digest().copyVerifierDigest(), record.issuedAt(), record.expiresAt(), state,
        record.version() - 1L);
  }

  private static TokenCapacityExceeded storeFull(String code) {
    return new TokenCapacityExceeded(code, TokenCapacityExceeded.Scope.STORE);
  }

  private static void requirePurpose(TokenPurpose purpose) {
    if (!PURPOSE.equals(purpose)) {
      throw new IllegalArgumentException(
          "a reset-token store keeps the purpose " + PURPOSE.name() + " only");
    }
  }

  private static void requireDefaultTenant(TokenOwner owner) {
    if (!TenantId.DEFAULT.equals(owner.tenant())) {
      throw new IllegalArgumentException("a reset-token store keeps the default tenant only");
    }
  }
}
