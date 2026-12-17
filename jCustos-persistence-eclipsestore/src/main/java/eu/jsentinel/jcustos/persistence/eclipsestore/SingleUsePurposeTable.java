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

import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecords;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

/**
 * The records of one {@link eu.jsentinel.jcustos.credential.token.single.TokenPurpose} in the
 * Eclipse-Store security store (ER07-B.3): lookup key to record, in a {@link StoredTable} of
 * its own, so that one purpose filling up never refuses another and a change writes the slot
 * or segment it touched only (JS-SEC-125).
 *
 * <p>A stored type: its name and its non-transient fields - {@link #recordType} and
 * {@link #records} - are part of the stored format, and so are the records it holds: the
 * single-use records of {@code jCustos-core} are stored as they are, not through mirror types of
 * this module, because {@code singleUseTokenStore(Class)} accepts any final record class. Their
 * shape, and that of every jCustos type reachable from their components, is pinned by
 * {@code SingleUseRecordLayoutGuardTest} (RF14), so that a change in {@code jCustos-core} fails
 * the build of this module instead of the stored data. Everything else is working state that
 * {@link #attach} rebuilds after a restart from the records themselves:</p>
 * <ul>
 *   <li>the owner index (owner to lookup keys, in issue order), which keeps the handling of
 *       siblings proportional to the owner's records;</li>
 *   <li>the number of records that are no longer open and a lower bound of the earliest
 *       expiry, which gate the purge of a full table as in the in-memory store (JS-SEC-074):
 *       a table full of open, unexpired records refuses without a scan.</li>
 * </ul>
 *
 * <p>Not thread-safe: readers hold the storage's read lock, writers its write lock. The table
 * does not write either; it reports what changed to the sink handed to {@link #attach}.</p>
 */
final class SingleUsePurposeTable {

  /**
   * Binary name of the record class the table holds; every record is of exactly this class.
   * A store view of another record type refuses the table instead of handing out records of
   * the wrong type.
   */
  private final String recordType;

  /** lookup key to record. */
  private final StoredTable<String, SingleUseTokenRecord<?>> records = new StoredTable<>();

  // ── working state: not persisted, rebuilt by attach ────────────────
  private transient Map<TokenOwner, LinkedHashSet<String>> byOwner;
  private transient int closedCount;
  private transient Instant earliestExpiry;
  private transient long scans;

  /**
   * @param recordType binary name of the record class the table holds
   */
  SingleUsePurposeTable(String recordType) {
    this.recordType = recordType;
  }

  /**
   * Builds the working state. Called once per opened storage, and for a table created in this
   * process before it is used.
   *
   * @param changedSink receives every object that has to be stored
   */
  void attach(Consumer<Object> changedSink) {
    records.attach(changedSink, null);
    byOwner = new HashMap<>();
    closedCount = 0;
    earliestExpiry = Instant.MAX;
    for (SingleUseTokenRecord<?> record : records.values()) {
      index(record);
      if (record.state() != SingleUseState.OPEN) {
        closedCount++;
      }
      noteExpiry(record);
    }
  }

  /** @return binary name of the record class the table holds */
  String recordType() {
    return recordType;
  }

  // ── reads ──────────────────────────────────────────────────────────

  int size() {
    return records.size();
  }

  boolean contains(String lookupKey) {
    return records.containsKey(lookupKey);
  }

  /** @return the record with the lookup key, or {@code null} */
  SingleUseTokenRecord<?> get(String lookupKey) {
    return records.get(lookupKey);
  }

  /** @return every record of the owner, of any state, in issue order */
  List<SingleUseTokenRecord<?>> allOf(TokenOwner owner) {
    Set<String> keys = byOwner.get(owner);
    if (keys == null) {
      return List.of();
    }
    List<SingleUseTokenRecord<?>> found = new ArrayList<>(keys.size());
    for (String lookupKey : keys) {
      SingleUseTokenRecord<?> record = records.get(lookupKey);
      if (record != null) {
        found.add(record);
      }
    }
    return found;
  }

  /** @return the owner's records that are still {@link SingleUseState#OPEN}, expired or not */
  List<SingleUseTokenRecord<?>> openOf(TokenOwner owner) {
    List<SingleUseTokenRecord<?>> open = new ArrayList<>();
    for (SingleUseTokenRecord<?> record : allOf(owner)) {
      if (record.state() == SingleUseState.OPEN) {
        open.add(record);
      }
    }
    return open;
  }

  /** @return every record, in issue order; a live view for the holder of a lock */
  Iterable<SingleUseTokenRecord<?>> values() {
    return records.values();
  }

  /** @return number of full scans of this table since it was attached; read by the tests */
  long scanCount() {
    return scans;
  }

  // ── writes ─────────────────────────────────────────────────────────

  /**
   * Stores a record under a lookup key that is not stored yet.
   *
   * @throws IllegalStateException when the lookup key is already stored; nothing is changed
   */
  void insert(SingleUseTokenRecord<?> record) {
    if (records.containsKey(record.lookupKey())) {
      throw new IllegalStateException("lookup key already stored for purpose "
          + record.purpose().name());
    }
    records.put(record.lookupKey(), record);
    index(record);
    if (record.state() != SingleUseState.OPEN) {
      closedCount++;
    }
    noteExpiry(record);
  }

  /**
   * Replaces the stored record with its next state; the lookup key and the owner stay. Writes
   * the record's slot only.
   */
  void replace(SingleUseTokenRecord<?> current, SingleUseTokenRecord<?> next) {
    records.put(next.lookupKey(), next);
    boolean wasOpen = current.state() == SingleUseState.OPEN;
    boolean isOpen = next.state() == SingleUseState.OPEN;
    if (wasOpen && !isOpen) {
      closedCount++;
    } else if (!wasOpen && isOpen) {
      closedCount--;
    }
  }

  /**
   * Closes the given open records of this table: an expired one becomes
   * {@link SingleUseState#EXPIRED}, any other {@link SingleUseState#RETIRED}, each with its
   * version increased by one. Used for the write-through of the stores of the earlier
   * interfaces, which do not know the record type.
   *
   * @param open the records to close; each stored in this table and still open
   * @param now  the instant expiry is judged against
   * @return the number of records retired
   */
  int close(List<? extends SingleUseTokenRecord<?>> open, Instant now) {
    int retired = 0;
    for (SingleUseTokenRecord<?> record : open) {
      boolean expired = record.isExpiredAt(now);
      replace(record, closed(record, expired ? SingleUseState.EXPIRED : SingleUseState.RETIRED));
      if (!expired) {
        retired++;
      }
    }
    return retired;
  }

  /**
   * The record in {@code target} state. Every record type of the single-use core is declared
   * as {@code X implements SingleUseTokenRecord<X>}, so a record of {@code SingleUseTokenRecord<R>}
   * is an {@code R}; the transition checks that only state and version change.
   */
  @SuppressWarnings("unchecked")
  private static <R extends SingleUseTokenRecord<R>> SingleUseTokenRecord<?> closed(
      SingleUseTokenRecord<R> record, SingleUseState target) {
    return SingleUseTokenRecords.transition((R) record, target);
  }

  /**
   * Removes the given records, which the caller has just closed, without a scan. The earliest
   * expiry stays a valid lower bound.
   */
  void removeAll(List<? extends SingleUseTokenRecord<?>> closed) {
    for (SingleUseTokenRecord<?> record : closed) {
      SingleUseTokenRecord<?> removed = records.remove(record.lookupKey());
      if (removed != null) {
        unindex(removed);
        if (removed.state() != SingleUseState.OPEN) {
          closedCount--;
        }
      }
    }
  }

  /**
   * Whether a purge at {@code now} can free anything: a record is no longer open, or the
   * earliest expiry has passed.
   */
  boolean purgeCanFree(Instant now) {
    return closedCount > 0 || !now.isBefore(earliestExpiry);
  }

  /**
   * Removes the records that have expired at {@code now} and, with {@code alsoClosed}, the
   * records that are no longer open.
   *
   * @return the number of records removed
   */
  int purge(Instant now, boolean alsoClosed) {
    scans++;
    Instant[] nextExpiry = {Instant.MAX};
    int removed = records.removeIf((lookupKey, record) -> {
      boolean closed = record.state() != SingleUseState.OPEN;
      if (record.isExpiredAt(now) || (alsoClosed && closed)) {
        unindex(record);
        if (closed) {
          closedCount--;
        }
        return true;
      }
      if (record.expiresAt().isBefore(nextExpiry[0])) {
        nextExpiry[0] = record.expiresAt();
      }
      return false;
    });
    earliestExpiry = nextExpiry[0];
    return removed;
  }

  // ── working state ──────────────────────────────────────────────────

  private void index(SingleUseTokenRecord<?> record) {
    byOwner.computeIfAbsent(record.owner(), owner -> new LinkedHashSet<>())
        .add(record.lookupKey());
  }

  private void unindex(SingleUseTokenRecord<?> record) {
    Set<String> keys = byOwner.get(record.owner());
    if (keys != null) {
      keys.remove(record.lookupKey());
      if (keys.isEmpty()) {
        byOwner.remove(record.owner());
      }
    }
  }

  private void noteExpiry(SingleUseTokenRecord<?> record) {
    if (record.expiresAt().isBefore(earliestExpiry)) {
      earliestExpiry = record.expiresAt();
    }
  }
}
