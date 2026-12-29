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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * In-memory {@link SingleUseTokenStore} (ER07-B): one lock per store, a bound on the number of
 * records (CWE-770) and an optional bound on the open records per owner and purpose.
 *
 * <p>Every operation runs under the store's lock, so {@link #issueReplacingOpen} and
 * {@link #claim} are atomic with respect to each other and to themselves. A full store purges
 * records that are no longer open or have expired before it refuses; it never displaces an open,
 * unexpired record.</p>
 *
 * <p>The purge is gated as in the reset-token stores (JS-SEC-074): the store keeps the number of
 * records that are no longer open and a lower bound of the earliest expiry, and scans only when
 * the scan can free something. A store full of open, unexpired records therefore refuses an
 * issue without touching the other records, so a flood of anonymous issue requests cannot hold
 * the lock for a full scan per request (CWE-400, CWE-770).</p>
 *
 * <p>Closed records per owner (SC109, since 00.87.00): a store built with
 * {@link #InMemorySingleUseTokenStore(int, int, int)} keeps at most {@code maxClosedPerOwner}
 * records of an owner and purpose that are no longer open; an issue removes the owner's oldest
 * closed records beyond that, so that one owner who issues again and again - a new generation
 * of recovery codes retires the last one - cannot fill the store with its own retired records.
 * The other constructors keep every closed record until it expires or a full store purges it,
 * as before.</p>
 *
 * <p>The records live as long as the process. A deployment with several nodes needs either
 * session affinity or a shared implementation of {@link SingleUseTokenStore}.</p>
 *
 * @param <R> the record type
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class InMemorySingleUseTokenStore<R extends SingleUseTokenRecord<R>>
    implements SingleUseTokenStore<R> {

  /** Diagnostic namespace of the store-wide capacity code. */
  public static final String CAPACITY_NAMESPACE = "credential/single-use-token-store";
  /** Diagnostic namespace of the per-owner capacity code. */
  public static final String OWNER_CAPACITY_NAMESPACE = "credential/single-use-token-owner";

  private final Map<Key, R> records = new HashMap<>();
  /** owner and purpose to lookup keys, in issue order; keeps sibling handling proportional. */
  private final Map<OwnerKey, Set<String>> byOwner = new HashMap<>();
  private final int maxEntries;
  private final int maxOpenPerOwner;
  private final int maxClosedPerOwner;
  /**
   * Lower bound of the earliest expiry among the stored records; {@link Instant#MAX} when none
   * is stored. Lets a full store refuse without a scan when nothing has expired (JS-SEC-074).
   */
  private Instant earliestExpiry = Instant.MAX;
  /** Stored records that are no longer {@link SingleUseState#OPEN} - the others a purge frees. */
  private int closedCount;
  /** Number of full scans; read by the tests that pin the purge gate. */
  private long scans;

  /** Bounded to {@link CapacityBound#DEFAULT_MAX_ENTRIES} records, no bound per owner. */
  public InMemorySingleUseTokenStore() {
    this(CapacityBound.DEFAULT_MAX_ENTRIES);
  }

  /**
   * @param maxEntries upper bound on stored records, of every state; at least 1
   */
  public InMemorySingleUseTokenStore(int maxEntries) {
    this(maxEntries, Integer.MAX_VALUE);
  }

  /**
   * @param maxEntries      upper bound on stored records, of every state; at least 1
   * @param maxOpenPerOwner upper bound on the open, unexpired records one owner may hold of one
   *                        purpose after an issue; at least 1
   */
  public InMemorySingleUseTokenStore(int maxEntries, int maxOpenPerOwner) {
    this(maxEntries, maxOpenPerOwner, Integer.MAX_VALUE);
  }

  /**
   * A store that also bounds the closed records of an owner (SC109): after an issue, an owner
   * keeps at most {@code maxClosedPerOwner} records of the purpose that are no longer open - the
   * most recently issued ones; older closed records are removed. A claim or a lookup of a removed
   * record then finds nothing ({@link ClaimOutcome.Unknown}) instead of
   * {@link ClaimOutcome.Retired} or {@link ClaimOutcome.AlreadyUsed}, the NB04-1 trade-off of a
   * full store.
   *
   * @param maxEntries        upper bound on stored records, of every state; at least 1
   * @param maxOpenPerOwner   upper bound on the open, unexpired records one owner may hold of
   *                          one purpose after an issue; at least 1
   * @param maxClosedPerOwner upper bound on the records one owner keeps of one purpose that are
   *                          no longer open, after an issue; at least 1;
   *                          {@link Integer#MAX_VALUE} for no bound
   * @since 00.87.00
   */
  public InMemorySingleUseTokenStore(int maxEntries, int maxOpenPerOwner, int maxClosedPerOwner) {
    this.maxEntries = CapacityBound.requirePositiveCapacity(maxEntries);
    this.maxOpenPerOwner = CapacityBound.requirePositiveCapacity(maxOpenPerOwner);
    this.maxClosedPerOwner = CapacityBound.requirePositiveCapacity(maxClosedPerOwner);
  }

  /**
   * {@inheritDoc}
   *
   * <p>Under the store's lock: duplicate check, per-owner bound, capacity check with the
   * retirable siblings counted as free (and one purge of dead records if needed and if the purge
   * can free anything), retirement of the siblings, insertion, and - with a bound on the closed
   * records per owner - removal of the owner's oldest closed records beyond it (SC109). A refusal
   * returns before anything is changed.</p>
   */
  @Override
  public synchronized Result<Integer, TokenCapacityExceeded> issueReplacingOpen(
      TokenOwner owner, List<R> fresh, Instant now, SiblingRule siblings) {
    Objects.requireNonNull(siblings, "siblings");
    TokenPurpose purpose = SingleUseTokenRecords.requireIssuable(owner, fresh, now);
    for (R record : fresh) {
      if (records.containsKey(new Key(purpose, record.lookupKey()))) {
        throw new IllegalStateException("lookup key already stored for purpose " + purpose.name());
      }
    }
    boolean retire = siblings.retiresOnIssue();
    List<R> open = openRecordsOf(owner, purpose);
    int openAfterIssue = fresh.size() + (retire ? 0 : countLive(open, now));
    if (openAfterIssue > maxOpenPerOwner) {
      return Result.failure(new TokenCapacityExceeded(
          CapacityBound.capacityExceededCode(OWNER_CAPACITY_NAMESPACE),
          TokenCapacityExceeded.Scope.OWNER));
    }
    if (records.size() - freedBy(retire, open) + fresh.size() > maxEntries) {
      if (purgeCanFree(now)) {
        purgeDead(now);
        open = openRecordsOf(owner, purpose);
      }
      if (records.size() - freedBy(retire, open) + fresh.size() > maxEntries) {
        return Result.failure(new TokenCapacityExceeded(
            CapacityBound.capacityExceededCode(CAPACITY_NAMESPACE),
            TokenCapacityExceeded.Scope.STORE));
      }
    }
    int retired = retire ? close(open, now) : 0;
    if (records.size() + fresh.size() > maxEntries) {
      // The siblings just closed are dead now and make the room the check above promised.
      // Dropping exactly them keeps this path proportional to the owner's records.
      remove(open);
    }
    for (R record : fresh) {
      insert(purpose, record);
    }
    trimClosed(owner, purpose);
    return Result.success(retired);
  }

  /**
   * SC109 (CWE-770): removes the owner's oldest records of the purpose that are no longer open,
   * beyond {@code maxClosedPerOwner}. Walks the owner's records only. Caller holds the lock.
   */
  private void trimClosed(TokenOwner owner, TokenPurpose purpose) {
    if (maxClosedPerOwner == Integer.MAX_VALUE) {
      return;
    }
    Set<String> keys = byOwner.get(new OwnerKey(owner, purpose));
    if (keys == null) {
      return;
    }
    List<R> closed = new ArrayList<>();
    for (String lookupKey : keys) {
      R record = records.get(new Key(purpose, lookupKey));
      if (record != null && record.state() != SingleUseState.OPEN) {
        closed.add(record);
      }
    }
    int excess = closed.size() - maxClosedPerOwner;
    if (excess > 0) {
      remove(new ArrayList<>(closed.subList(0, excess)));
    }
  }

  /**
   * {@inheritDoc}
   *
   * <p>Under the store's lock: the comparison with {@code verified}, the state check, the
   * transition and the retirement of the siblings are one step.</p>
   */
  @Override
  public synchronized ClaimOutcome<R> claim(R verified, Instant now, SiblingRule siblings) {
    Objects.requireNonNull(verified, "verified");
    Objects.requireNonNull(now, "now");
    Objects.requireNonNull(siblings, "siblings");
    Key key = new Key(verified.purpose(), verified.lookupKey());
    R current = records.get(key);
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
      case OPEN -> claimOpen(key, current, now, siblings);
    };
  }

  /** Consumes or expires an open record. Caller holds the lock. */
  private ClaimOutcome<R> claimOpen(Key key, R current, Instant now, SiblingRule siblings) {
    if (current.isExpiredAt(now)) {
      R expired = SingleUseTokenRecords.transition(current, SingleUseState.EXPIRED);
      records.put(key, expired);
      closedCount++;
      return new ClaimOutcome.Expired<>(expired);
    }
    R consumed = SingleUseTokenRecords.transition(current, SingleUseState.CONSUMED);
    records.put(key, consumed);
    closedCount++;
    int retired = siblings.retiresOnClaim()
        ? close(openRecordsOf(current.owner(), current.purpose()), now)
        : 0;
    return new ClaimOutcome.Claimed<>(consumed, retired);
  }

  @Override
  public synchronized Optional<R> find(TokenPurpose purpose, String lookupKey) {
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(lookupKey, "lookupKey");
    return Optional.ofNullable(records.get(new Key(purpose, lookupKey)));
  }

  @Override
  public synchronized List<R> openFor(TokenOwner owner, TokenPurpose purpose, Instant now) {
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(now, "now");
    List<R> redeemable = new ArrayList<>();
    for (R record : openRecordsOf(owner, purpose)) {
      if (!record.isExpiredAt(now)) {
        redeemable.add(record);
      }
    }
    return List.copyOf(redeemable);
  }

  @Override
  public synchronized int retireOpen(TokenOwner owner, TokenPurpose purpose, Instant now) {
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(now, "now");
    return close(openRecordsOf(owner, purpose), now);
  }

  @Override
  public synchronized int purgeExpired(Instant now) {
    Objects.requireNonNull(now, "now");
    return removeIf(now, false);
  }

  /**
   * Number of stored records, of every state.
   *
   * @return the number of records
   */
  public synchronized int size() {
    return records.size();
  }

  /** Number of full scans so far; lets the tests pin the purge gate. */
  synchronized long scanCount() {
    return scans;
  }

  /** Number of lookup keys in the owner index; equals {@link #size()} when nothing leaks. */
  synchronized int indexedKeys() {
    int keys = 0;
    for (Set<String> lookupKeys : byOwner.values()) {
      keys += lookupKeys.size();
    }
    return keys;
  }

  /**
   * Whether a purge at {@code now} can free anything: a record is no longer open, or the
   * earliest expiry has passed. Caller holds the lock.
   */
  private boolean purgeCanFree(Instant now) {
    return closedCount > 0 || !now.isBefore(earliestExpiry);
  }

  /** Records of the owner and purpose that are still OPEN, expired or not. Caller holds the lock. */
  private List<R> openRecordsOf(TokenOwner owner, TokenPurpose purpose) {
    Set<String> keys = byOwner.get(new OwnerKey(owner, purpose));
    if (keys == null) {
      return List.of();
    }
    List<R> open = new ArrayList<>(keys.size());
    for (String lookupKey : keys) {
      R record = records.get(new Key(purpose, lookupKey));
      if (record != null && record.state() == SingleUseState.OPEN) {
        open.add(record);
      }
    }
    return open;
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
   * Closes the open records: expired ones become EXPIRED, the others RETIRED. Caller holds the
   * lock.
   *
   * @return the number of records retired
   */
  private int close(List<R> open, Instant now) {
    int retired = 0;
    for (R record : open) {
      boolean expired = record.isExpiredAt(now);
      R next = SingleUseTokenRecords.transition(record,
          expired ? SingleUseState.EXPIRED : SingleUseState.RETIRED);
      records.put(new Key(record.purpose(), record.lookupKey()), next);
      closedCount++;
      if (!expired) {
        retired++;
      }
    }
    return retired;
  }

  /** Stores and indexes a fresh record. Caller holds the lock. */
  private void insert(TokenPurpose purpose, R record) {
    records.put(new Key(purpose, record.lookupKey()), record);
    byOwner.computeIfAbsent(new OwnerKey(record.owner(), purpose), k -> new LinkedHashSet<>())
        .add(record.lookupKey());
    // Fresh records are OPEN (requireIssuable), so they never add to closedCount.
    if (record.expiresAt().isBefore(earliestExpiry)) {
      earliestExpiry = record.expiresAt();
    }
  }

  /**
   * Removes the given records, which the caller has just closed, without a scan. The earliest
   * expiry stays a valid lower bound. Caller holds the lock.
   */
  private void remove(List<R> closed) {
    for (R record : closed) {
      if (records.remove(new Key(record.purpose(), record.lookupKey())) != null) {
        unindex(record);
        closedCount--;
      }
    }
  }

  /** Drops records that are no longer open or have expired. Caller holds the lock. */
  private void purgeDead(Instant now) {
    removeIf(now, true);
  }

  /**
   * Removes the expired records and, with {@code alsoClosed}, the records that are no longer
   * open. Caller holds the lock.
   *
   * @return the number of records removed
   */
  private int removeIf(Instant now, boolean alsoClosed) {
    scans++;
    int removed = 0;
    Instant nextExpiry = Instant.MAX;
    Iterator<Map.Entry<Key, R>> entries = records.entrySet().iterator();
    while (entries.hasNext()) {
      R record = entries.next().getValue();
      boolean closed = record.state() != SingleUseState.OPEN;
      boolean dead = record.isExpiredAt(now) || (alsoClosed && closed);
      if (dead) {
        entries.remove();
        unindex(record);
        removed++;
        if (closed) {
          closedCount--;
        }
      } else if (record.expiresAt().isBefore(nextExpiry)) {
        nextExpiry = record.expiresAt();
      }
    }
    earliestExpiry = nextExpiry;
    return removed;
  }

  /** Removes a record from the owner index. Caller holds the lock. */
  private void unindex(R record) {
    OwnerKey ownerKey = new OwnerKey(record.owner(), record.purpose());
    Set<String> keys = byOwner.get(ownerKey);
    if (keys != null) {
      keys.remove(record.lookupKey());
      if (keys.isEmpty()) {
        byOwner.remove(ownerKey);
      }
    }
  }

  private record Key(TokenPurpose purpose, String lookupKey) {
  }

  private record OwnerKey(TokenOwner owner, TokenPurpose purpose) {
  }
}
