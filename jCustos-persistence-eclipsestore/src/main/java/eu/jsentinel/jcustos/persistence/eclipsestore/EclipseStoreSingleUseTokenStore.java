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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.token.single.ClaimOutcome;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecords;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenCapacityExceeded;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Eclipse-Store-backed {@link SingleUseTokenStore} (ER07-B.3, CWE-362, CWE-640, CWE-770).
 *
 * <p>The records live in one {@link SingleUsePurposeTable} per
 * {@link TokenPurpose}, kept in {@code EclipseStoreJCustosRoot.Tables#singleUseTokens} under
 * the purpose's name. A table is created by the first issue of its purpose, or by the move of
 * earlier tokens into it. Every view returned by
 * {@link EclipseStoreJCustosStorage#singleUseTokenStore(Class)} works on the same tables, so a
 * purpose means the same records through each of them.</p>
 *
 * <p><strong>Earlier tokens (ER07-B-2 a).</strong> Before an operation on
 * {@link TokenPurpose#PASSWORD_RESET_SUBJECT} or {@link TokenPurpose#EMAIL_VERIFICATION}, a
 * view of the record type the account lifecycle uses for it moves the open tokens the earlier
 * store of that purpose still holds into the table, under the write lock and in the
 * transaction of the operation ({@link EclipseStoreJCustosStorage#moveEarlierTokens}); a read
 * takes the write lock for that only while such tokens are pending.</p>
 *
 * <p><strong>Atomicity.</strong> {@link #issueReplacingOpen} and {@link #claim} run under the
 * storage's write lock, and what they changed is stored in one transaction when they end: the
 * capacity check, the retirement of the siblings and the insertion, or the consumption and the
 * retirement of the siblings, reach the disk together or not at all.</p>
 *
 * <p><strong>A failed transaction (SL196, decision SL196-D1).</strong> An issue grants: should
 * its transaction fail, it is taken back - the new records are gone and the retired siblings
 * are open again. {@link #claim}, {@link #retireOpen} and {@link #purgeExpired} only close or
 * remove records: they keep their effect in this process and are stored with the next
 * successful write.</p>
 *
 * <p><strong>Bounds.</strong> Each purpose holds at most
 * {@link EclipseStoreJCustosStorage#maxEntries()} records, of every state; a full purpose
 * purges records that are no longer open or have expired before it refuses with
 * {@link TokenCapacityExceeded.Scope#STORE}, and it never displaces an open, unexpired record.
 * The purge is gated as in {@link InMemorySingleUseTokenStore}: a purpose full of open,
 * unexpired records refuses without a scan (CWE-400). A purpose filling up never refuses
 * another. A view may further bound the open records per owner and purpose
 * ({@link EclipseStoreJCustosStorage#singleUseTokenStore(Class, int)}). The view of the
 * recovery codes ({@link EclipseStoreJCustosStorage#recoveryCodeStore(int)}) has a bound of
 * its own on the records of the purpose, so that the storage's bound counts accounts rather
 * than codes (RF05), and keeps at most one generation of closed codes per account, so that an
 * account that regenerates again and again cannot fill that bound with its own retired codes
 * (SC109).</p>
 *
 * <p><strong>Record types.</strong> A table holds records of exactly one class, the one of the
 * view that created it. A view of another record type refuses to touch it with
 * {@value #RECORD_TYPE_MISMATCH_CODE} rather than handing out records of the wrong type; the
 * purpose {@link TokenPurpose#PASSWORD_RESET} belongs to the store returned by
 * {@link EclipseStoreJCustosStorage#resetTokenStore()}. {@link #purgeExpired(Instant)} purges
 * the tables of this view's record type.</p>
 *
 * @param <R> the record type
 */
final class EclipseStoreSingleUseTokenStore<R extends SingleUseTokenRecord<R>>
    implements SingleUseTokenStore<R> {

  /** Stable code of the refusal to work on a purpose whose records are of another type. */
  static final String RECORD_TYPE_MISMATCH_CODE = "persistence/single-use-record-type-mismatch";

  private final EclipseStoreJCustosStorage storage;
  private final Class<R> recordType;
  private final int maxOpenPerOwner;
  private final int maxRecordsPerPurpose;
  private final int maxClosedPerOwner;

  /**
   * A view whose purposes hold at most {@link EclipseStoreJCustosStorage#maxEntries()} records.
   *
   * @param storage         the storage whose tables the view works on
   * @param recordType      the class of the records; final, so that every record is exactly
   *                        of it
   * @param maxOpenPerOwner upper bound on the open, unexpired records one owner may hold of one
   *                        purpose after an issue; at least 1
   */
  EclipseStoreSingleUseTokenStore(EclipseStoreJCustosStorage storage, Class<R> recordType,
                                  int maxOpenPerOwner) {
    this(storage, recordType, maxOpenPerOwner, storage.maxEntries());
  }

  /**
   * A view with a bound of its own on the records of a purpose - for a purpose whose records
   * are issued in generations of several records per owner and live for years, such as the
   * recovery codes (RF05): there the storage's bound counts records, not accounts.
   *
   * @param storage              the storage whose tables the view works on
   * @param recordType           the class of the records; final, so that every record is
   *                             exactly of it
   * @param maxOpenPerOwner      upper bound on the open, unexpired records one owner may hold of
   *                             one purpose after an issue; at least 1
   * @param maxRecordsPerPurpose upper bound on the records of every state that one purpose
   *                             holds when an issue through this view ends; at least 1
   */
  EclipseStoreSingleUseTokenStore(EclipseStoreJCustosStorage storage, Class<R> recordType,
                                  int maxOpenPerOwner, int maxRecordsPerPurpose) {
    this(storage, recordType, maxOpenPerOwner, maxRecordsPerPurpose, Integer.MAX_VALUE);
  }

  /**
   * A view that also bounds the closed records of an owner (SC109): after an issue through this
   * view an owner keeps at most {@code maxClosedPerOwner} records of the purpose that are no
   * longer open - the most recently issued ones; older closed records are removed in the same
   * transaction. The recovery codes keep one generation, so that a code of the last retired
   * generation is still refused as retired.
   *
   * @param storage              the storage whose tables the view works on
   * @param recordType           the class of the records; final, so that every record is
   *                             exactly of it
   * @param maxOpenPerOwner      upper bound on the open, unexpired records one owner may hold of
   *                             one purpose after an issue; at least 1
   * @param maxRecordsPerPurpose upper bound on the records of every state that one purpose
   *                             holds when an issue through this view ends; at least 1
   * @param maxClosedPerOwner    upper bound on the records one owner keeps of one purpose that
   *                             are no longer open, after an issue; at least 1;
   *                             {@link Integer#MAX_VALUE} for no bound
   */
  EclipseStoreSingleUseTokenStore(EclipseStoreJCustosStorage storage, Class<R> recordType,
                                  int maxOpenPerOwner, int maxRecordsPerPurpose,
                                  int maxClosedPerOwner) {
    this.storage = Objects.requireNonNull(storage, "storage");
    this.recordType = Objects.requireNonNull(recordType, "recordType");
    this.maxOpenPerOwner = CapacityBound.requirePositiveCapacity(maxOpenPerOwner);
    this.maxRecordsPerPurpose = CapacityBound.requirePositiveCapacity(maxRecordsPerPurpose);
    this.maxClosedPerOwner = CapacityBound.requirePositiveCapacity(maxClosedPerOwner);
  }

  /**
   * {@inheritDoc}
   *
   * <p>Under the write lock and in one transaction: duplicate check, per-owner bound, capacity
   * check with the retirable siblings counted as free (and one purge of dead records of the
   * purpose if needed and if the purge can free anything), retirement of the siblings,
   * insertion, and - with a bound on the closed records per owner - removal of the owner's
   * oldest closed records beyond it (SC109). A refusal returns before anything is changed - apart from the move of earlier
   * tokens that precedes every operation on their purpose; the table of a purpose is created
   * only when a record is stored in it.</p>
   */
  @Override
  public Result<Integer, TokenCapacityExceeded> issueReplacingOpen(
      TokenOwner owner, List<R> fresh, Instant now, SiblingRule siblings) {
    Objects.requireNonNull(siblings, "siblings");
    TokenPurpose purpose = SingleUseTokenRecords.requireIssuable(owner, fresh, now);
    for (R record : fresh) {
      if (record.getClass() != recordType) {
        throw new IllegalArgumentException("fresh records must be of class "
            + recordType.getName() + ", was " + record.getClass().getName());
      }
    }
    return storage.write(() -> {
      storage.moveEarlierTokens(purpose, recordType);
      SingleUsePurposeTable table = tableOf(purpose);
      if (table != null) {
        for (R record : fresh) {
          if (table.contains(record.lookupKey())) {
            throw new IllegalStateException(
                "lookup key already stored for purpose " + purpose.name());
          }
        }
      }
      boolean retire = siblings.retiresOnIssue();
      List<R> open = openRecordsOf(table, owner);
      int openAfterIssue = fresh.size() + (retire ? 0 : countLive(open, now));
      if (openAfterIssue > maxOpenPerOwner) {
        return Result.failure(new TokenCapacityExceeded(
            CapacityBound.capacityExceededCode(
                InMemorySingleUseTokenStore.OWNER_CAPACITY_NAMESPACE),
            TokenCapacityExceeded.Scope.OWNER));
      }
      int maxEntries = maxRecordsPerPurpose;
      if (sizeOf(table) - freedBy(retire, open) + fresh.size() > maxEntries) {
        if (table != null && table.purgeCanFree(now)) {
          table.purge(now, true);
          open = openRecordsOf(table, owner);
        }
        if (sizeOf(table) - freedBy(retire, open) + fresh.size() > maxEntries) {
          return Result.failure(new TokenCapacityExceeded(
              CapacityBound.capacityExceededCode(InMemorySingleUseTokenStore.CAPACITY_NAMESPACE),
              TokenCapacityExceeded.Scope.STORE));
        }
      }
      if (table == null) {
        table = createTable(purpose);
      }
      int retired = retire ? close(table, open, now) : 0;
      if (table.size() + fresh.size() > maxEntries) {
        // The siblings just closed are dead now and make the room the check above promised.
        table.removeAll(open);
      }
      for (R record : fresh) {
        table.insert(record);
      }
      trimClosed(table, owner);
      return Result.success(retired);
    });
  }

  /**
   * SC109 (CWE-770): removes the owner's oldest records that are no longer open, beyond
   * {@code maxClosedPerOwner}. Walks the owner's records only. Caller holds the write lock.
   */
  private void trimClosed(SingleUsePurposeTable table, TokenOwner owner) {
    if (maxClosedPerOwner == Integer.MAX_VALUE) {
      return;
    }
    List<SingleUseTokenRecord<?>> closed = table.closedOf(owner);
    int excess = closed.size() - maxClosedPerOwner;
    if (excess > 0) {
      table.removeAll(new ArrayList<>(closed.subList(0, excess)));
    }
  }

  /**
   * {@inheritDoc}
   *
   * <p>Under the write lock and in one transaction: the comparison with {@code verified}, the
   * state check, the transition and the retirement of the siblings are one step.</p>
   *
   * <p>SL196, decision SL196-D1: a claim only closes records - it consumes or expires the
   * verified one and retires its siblings; whatever the token grants, the caller grants after
   * the claim has returned. Should the transaction fail, the closure is therefore kept in this
   * process and stored with the next successful write, like a revocation: the caller sees the
   * failure and grants nothing, and the token stays closed. A caller that claims in order to
   * burn a token - such as the interim token of a second factor used up by failed attempts -
   * relies on that; taking the claim back would reopen the token while the storage cannot
   * write.</p>
   */
  @Override
  public ClaimOutcome<R> claim(R verified, Instant now, SiblingRule siblings) {
    Objects.requireNonNull(verified, "verified");
    Objects.requireNonNull(now, "now");
    Objects.requireNonNull(siblings, "siblings");
    TokenPurpose purpose = verified.purpose();
    String lookupKey = verified.lookupKey();
    return storage.writeRestriction(() -> {
      storage.moveEarlierTokens(purpose, recordType);
      SingleUsePurposeTable table = tableOf(purpose);
      R current = table == null ? null : cast(table.get(lookupKey));
      if (current == null) {
        return new ClaimOutcome.Unknown<>();
      }
      if (!SingleUseTokenRecords.isSameRecord(current, verified)) {
        return new ClaimOutcome.Stale<>();
      }
      return switch (current.state()) {
        case CONSUMED -> new ClaimOutcome.AlreadyUsed<>(current);
        case RETIRED -> new ClaimOutcome.Retired<>(current);
        case EXPIRED -> new ClaimOutcome.Expired<>(current);
        case OPEN -> claimOpen(table, current, now, siblings);
      };
    });
  }

  /** Consumes or expires an open record. Caller holds the write lock. */
  private ClaimOutcome<R> claimOpen(SingleUsePurposeTable table, R current, Instant now,
                                    SiblingRule siblings) {
    if (current.isExpiredAt(now)) {
      R expired = SingleUseTokenRecords.transition(current, SingleUseState.EXPIRED);
      table.replace(current, expired);
      return new ClaimOutcome.Expired<>(expired);
    }
    R consumed = SingleUseTokenRecords.transition(current, SingleUseState.CONSUMED);
    table.replace(current, consumed);
    int retired = siblings.retiresOnClaim()
        ? close(table, openRecordsOf(table, current.owner()), now)
        : 0;
    return new ClaimOutcome.Claimed<>(consumed, retired);
  }

  @Override
  public Optional<R> find(TokenPurpose purpose, String lookupKey) {
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(lookupKey, "lookupKey");
    moveEarlierTokensIfPending(purpose);
    return storage.read(() -> {
      SingleUsePurposeTable table = tableOf(purpose);
      return table == null ? Optional.<R>empty() : Optional.ofNullable(cast(table.get(lookupKey)));
    });
  }

  @Override
  public List<R> openFor(TokenOwner owner, TokenPurpose purpose, Instant now) {
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(now, "now");
    moveEarlierTokensIfPending(purpose);
    return storage.read(() -> {
      List<R> redeemable = new ArrayList<>();
      for (R record : openRecordsOf(tableOf(purpose), owner)) {
        if (!record.isExpiredAt(now)) {
          redeemable.add(record);
        }
      }
      return List.copyOf(redeemable);
    });
  }

  @Override
  public int retireOpen(TokenOwner owner, TokenPurpose purpose, Instant now) {
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(now, "now");
    return storage.writeRestriction(() -> {
      storage.moveEarlierTokens(purpose, recordType);
      SingleUsePurposeTable table = tableOf(purpose);
      return table == null ? 0 : close(table, openRecordsOf(table, owner), now);
    });
  }

  /**
   * {@inheritDoc}
   *
   * <p>Purges the tables whose records are of this view's type; the tables of other record
   * types belong to other views and are left to them.</p>
   */
  @Override
  public int purgeExpired(Instant now) {
    Objects.requireNonNull(now, "now");
    return storage.writeRestriction(() -> {
      int removed = 0;
      for (SingleUsePurposeTable table : storage.tables().singleUseTokens.values()) {
        if (table.recordType().equals(recordType.getName())) {
          removed += table.purge(now, false);
        }
      }
      return removed;
    });
  }

  // ── helpers; the caller holds a lock ────────────────────────────────

  /**
   * Before a read: moves the earlier tokens of {@code purpose} under the write lock while some
   * are pending, so that a read never misses a link the earlier store still holds. Takes no
   * lock once nothing is pending. The caller holds no lock.
   */
  private void moveEarlierTokensIfPending(TokenPurpose purpose) {
    if (storage.earlierTokensPending(purpose)
        && EclipseStoreJCustosStorage.earlierRecordTypeOf(purpose) == recordType) {
      storage.write(() -> storage.moveEarlierTokens(purpose, recordType));
    }
  }

  /**
   * The table of {@code purpose}, or {@code null} when none was created yet.
   *
   * @throws IllegalStateException {@value #RECORD_TYPE_MISMATCH_CODE} when the table holds
   *                               records of another type
   */
  private SingleUsePurposeTable tableOf(TokenPurpose purpose) {
    SingleUsePurposeTable table = storage.tables().singleUseTokens.get(purpose.name());
    if (table != null && !table.recordType().equals(recordType.getName())) {
      throw new IllegalStateException(RECORD_TYPE_MISMATCH_CODE + ": the purpose "
          + purpose.name() + " holds records of type " + table.recordType()
          + ", this store keeps " + recordType.getName());
    }
    return table;
  }

  /** Creates, attaches and stores the table of {@code purpose}. Caller holds the write lock. */
  private SingleUsePurposeTable createTable(TokenPurpose purpose) {
    SingleUsePurposeTable table = new SingleUsePurposeTable(recordType.getName());
    table.attach(storage.journal());
    storage.tables().singleUseTokens.put(purpose.name(), table);
    return table;
  }

  private R cast(SingleUseTokenRecord<?> record) {
    return record == null ? null : recordType.cast(record);
  }

  /** Records of the owner that are still OPEN, expired or not. */
  private List<R> openRecordsOf(SingleUsePurposeTable table, TokenOwner owner) {
    if (table == null) {
      return List.of();
    }
    List<R> open = new ArrayList<>();
    for (SingleUseTokenRecord<?> record : table.openOf(owner)) {
      open.add(cast(record));
    }
    return open;
  }

  private static int sizeOf(SingleUsePurposeTable table) {
    return table == null ? 0 : table.size();
  }

  /** How many of {@code open} are unexpired at {@code now}. */
  private static <R extends SingleUseTokenRecord<R>> int countLive(List<R> open, Instant now) {
    int live = 0;
    for (R record : open) {
      if (!record.isExpiredAt(now)) {
        live++;
      }
    }
    return live;
  }

  /** The records an issue frees by retiring the open siblings. */
  private static int freedBy(boolean retire, List<?> open) {
    return retire ? open.size() : 0;
  }

  /**
   * Closes the open records: expired ones become EXPIRED, the others RETIRED.
   *
   * @return the number of records retired
   */
  private int close(SingleUsePurposeTable table, List<R> open, Instant now) {
    int retired = 0;
    for (R record : open) {
      boolean expired = record.isExpiredAt(now);
      R next = SingleUseTokenRecords.transition(record,
          expired ? SingleUseState.EXPIRED : SingleUseState.RETIRED);
      table.replace(record, next);
      if (!expired) {
        retired++;
      }
    }
    return retired;
  }
}
