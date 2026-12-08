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
package eu.jsentinel.jcustos.authentication;

import java.time.Instant;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * A map keyed on a token hash with lock-free reads and an insertion order for
 * eviction, shared by the in-memory token stores of this package (JS-SEC-125,
 * SB05, CWE-770). Reads may run concurrently; every mutation runs under the
 * owning store's lock.
 *
 * <p>Overwriting a key that is already held keeps its place in the insertion
 * order and never evicts anything - a claim, a revocation or a rotation mark
 * changes a record, it does not add one.</p>
 *
 * @param <V> value type
 */
final class BoundedTokenTable<V> {

  /** One eviction warning for the first eviction and for every further block of this many. */
  static final long EVICTIONS_PER_LOG_LINE = 1_000;

  private final ConcurrentHashMap<String, V> values = new ConcurrentHashMap<>();
  /** Keys in insertion order; the head is evicted first. */
  private final LinkedHashSet<String> order = new LinkedHashSet<>();
  private final Function<V, Instant> expiryOf;
  /** No entry expires before this instant; {@code null} while that is not known. */
  private Instant noExpiryBefore;
  private long evictions;

  /**
   * @param expiryOf the instant at and after which a value counts as expired
   */
  BoundedTokenTable(Function<V, Instant> expiryOf) {
    this.expiryOf = expiryOf;
  }

  V get(String key) {
    return values.get(key);
  }

  int size() {
    return values.size();
  }

  /** Stores {@code value}; a known key keeps its place in the insertion order. */
  void put(String key, V value) {
    Instant expiry = expiryOf.apply(value);
    if (noExpiryBefore != null && expiry.isBefore(noExpiryBefore)) {
      noExpiryBefore = expiry;
    }
    if (values.put(key, value) == null) {
      order.add(key);
    }
  }

  V remove(String key) {
    V removed = values.remove(key);
    if (removed != null) {
      order.remove(key);
    }
    return removed;
  }

  int removeIf(Predicate<V> filter) {
    int removed = 0;
    Iterator<String> keys = order.iterator();
    while (keys.hasNext()) {
      String key = keys.next();
      if (filter.test(values.get(key))) {
        keys.remove();
        values.remove(key);
        removed++;
      }
    }
    return removed;
  }

  /**
   * Removes at most {@code limit} expired entries from the head of the
   * insertion order and stops at the first entry that has not expired. The
   * cost is bounded, so a store can call it on every mutation and does not
   * depend on a full purge that nobody schedules (SB05). Entries stored with
   * one lifetime expire in insertion order, so the head is where expired
   * entries collect.
   *
   * @param now   the instant to judge expiry against
   * @param limit the most entries removed by this call
   * @return the number of entries removed
   */
  int pruneExpiredHead(Instant now, int limit) {
    int removed = 0;
    Iterator<String> keys = order.iterator();
    while (removed < limit && keys.hasNext()) {
      String key = keys.next();
      V value = values.get(key);
      if (now.isBefore(expiryOf.apply(value))) {
        break;
      }
      keys.remove();
      values.remove(key);
      removed++;
    }
    return removed;
  }

  /**
   * Makes room for {@code incoming}: nothing happens for a known key or below
   * the bound; otherwise expired entries go first and then, while the table
   * is still full, the entry stored first. The scan for expired entries is
   * skipped while the earliest expiry seen by the last scan lies ahead.
   *
   * @param incoming   the key about to be stored
   * @param maxEntries the bound
   * @param now        the instant to judge expiry against
   * @param onEvict    receives every entry evicted although it had not expired
   * @return {@code true} when a live entry was evicted and a warning is due -
   *     for the first eviction and then once per {@link #EVICTIONS_PER_LOG_LINE}
   */
  boolean makeRoomFor(String incoming, int maxEntries, Instant now, Consumer<V> onEvict) {
    if (values.size() < maxEntries || values.containsKey(incoming)) {
      return false;
    }
    if (noExpiryBefore == null || !now.isBefore(noExpiryBefore)) {
      Instant[] earliest = {Instant.MAX};
      removeIf(value -> {
        Instant expiry = expiryOf.apply(value);
        if (!now.isBefore(expiry)) {
          return true;
        }
        if (expiry.isBefore(earliest[0])) {
          earliest[0] = expiry;
        }
        return false;
      });
      noExpiryBefore = earliest[0];
    }
    long before = evictions;
    while (values.size() >= maxEntries) {
      onEvict.accept(remove(order.iterator().next()));
      evictions++;
    }
    return evictions > before
        && (before == 0 || before / EVICTIONS_PER_LOG_LINE != evictions / EVICTIONS_PER_LOG_LINE);
  }
}
