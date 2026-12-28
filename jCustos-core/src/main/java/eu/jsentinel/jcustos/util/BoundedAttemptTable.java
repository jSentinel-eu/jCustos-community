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
package eu.jsentinel.jcustos.util;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;
import java.util.function.BiConsumer;
import java.util.function.BiPredicate;
import java.util.function.Consumer;

/**
 * The bounded map behind the in-memory login throttles and the in-memory abuse detection.
 *
 * <p><strong>Internal - not part of the supported API.</strong> The class is public only so that
 * {@code eu.jsentinel.jcustos.bruteforce} and {@code eu.jsentinel.jcustos.credential.abuse} share
 * one implementation (SB03, decision 201ce585); it may change or move in any release without
 * notice. Until 00.84.30 it was package-private in {@code eu.jsentinel.jcustos.bruteforce}, and the
 * abuse detection kept a map of its own whose bound had the flaw this class was built to close.</p>
 *
 * <p>JS-SEC-122 (CWE-307, CWE-770): the keys are user names and client addresses an attacker
 * chooses freely, so the map needs a bound - and the bound must not become the way around the
 * throttle. Two earlier shapes failed in opposite directions: evicting the oldest entry dropped
 * a victim's live lockout as soon as enough new keys arrived, and sparing every locked entry
 * left no bound at all once only locked entries remained. This table keeps both promises:
 *
 * <ul>
 *   <li><strong>hard bound</strong> - {@link #size()} never exceeds the configured capacity;</li>
 *   <li><strong>a protected entry is never evicted</strong> - an entry is protected until the
 *       instant its owner names (a live lockout, an attempt in flight);</li>
 *   <li><strong>expired entries go first</strong> - every access drops what has expired, driven
 *       by an expiry index, not by a scan;</li>
 *   <li>when room is still needed, an unprotected entry is evicted - first among the entries
 *       that carry little (SL012), the one written longest ago, and only when none of those is
 *       left, the one written longest ago among the entries their owner asked to
 *       {@linkplain #put(Comparable, Object, Instant, Instant, boolean, Instant) retain longer};</li>
 *   <li>when every entry is protected, a new key is <strong>refused</strong> -
 *       {@link #put} returns {@code false} and the caller denies the attempt.</li>
 * </ul>
 *
 * <p>SL012 (CWE-307, CWE-770): the age of the last write alone is the wrong order for the
 * entries that are not protected. A counter one failure short of its threshold and the lockout
 * level of a key whose lockout has just ended carry what the throttle needs, and a flood of
 * throwaway keys - each written once - used to push them out within one round of
 * {@code maxEntries} writes. The owner marks such entries with {@code retainLonger}; they keep
 * their place as long as an entry without the mark is left to evict. This is an order, not a
 * promise: when the table is full of marked entries and none is protected, the marked entry
 * written longest ago goes. Every eviction is reported to the eviction listener with the state
 * it carried, so its owner can count and report evictions that lost information.</p>
 *
 * <p>All operations are O(log n). The table is <strong>not</strong> thread-safe; its owner
 * serialises access, which is also what makes "check the counter, reserve the attempt" one step.
 *
 * <p>SL016 (CWE-407): the key type is {@link Comparable}, consistent with {@code equals}. The keys
 * carry text an attacker chooses, and keys with one {@link Object#hashCode()} are cheap to produce;
 * the {@link HashMap} behind the table keeps such a bucket as a balanced tree only for comparable
 * keys and would otherwise walk every key of it on each access, under the owner's one lock.
 *
 * @param <K> key type; comparable, consistent with {@code equals} (since 00.87.00)
 * @param <S> state type; owned and mutated by the caller, who reports the entry's deadlines on
 *            every {@link #put}
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public final class BoundedAttemptTable<K extends Comparable<? super K>, S> {

  private static final class Node<K extends Comparable<? super K>, S> {
    private final K key;
    private final long sequence;
    private S state;
    private Instant expiresAt;
    /** {@code null} when the entry is not protected. */
    private Instant protectedUntil;
    /** SL012: evicted only after every unprotected entry without the mark. */
    private boolean retainLonger;

    private Node(K key, long sequence) {
      this.key = key;
      this.sequence = sequence;
    }
  }

  private final int maxEntries;
  private final Consumer<K> removalListener;
  private final BiConsumer<K, S> evictionListener;
  private final Map<K, Node<K, S>> nodes = new HashMap<>();
  private final TreeSet<Node<K, S>> byExpiry = new TreeSet<>(
      Comparator.<Node<K, S>, Instant>comparing(node -> node.expiresAt)
          .thenComparingLong(node -> node.sequence));
  private final TreeSet<Node<K, S>> byProtection = new TreeSet<>(
      Comparator.<Node<K, S>, Instant>comparing(node -> node.protectedUntil)
          .thenComparingLong(node -> node.sequence));
  /** Unprotected entries without the retain-longer mark, least recently written first. */
  private final LinkedHashSet<Node<K, S>> evictable = new LinkedHashSet<>();
  /** SL012: unprotected entries with the retain-longer mark, least recently written first. */
  private final LinkedHashSet<Node<K, S>> retained = new LinkedHashSet<>();
  private long nextSequence;

  /**
   * @param maxEntries      hard upper bound on the number of entries
   * @param removalListener told about every key that leaves the table for any reason, or
   *                        {@code null}
   */
  public BoundedAttemptTable(int maxEntries, Consumer<K> removalListener) {
    this(maxEntries, removalListener, null);
  }

  /**
   * @param maxEntries       hard upper bound on the number of entries
   * @param removalListener  told about every key that leaves the table for any reason, or
   *                         {@code null}
   * @param evictionListener told about every entry the bound evicts to make room - not about
   *                         expired or removed ones - with the state it carried, before the
   *                         removal listener; or {@code null}. It runs inside {@link #put} and
   *                         must not modify the table (SL012).
   * @since 00.87.00
   */
  public BoundedAttemptTable(int maxEntries, Consumer<K> removalListener,
                             BiConsumer<K, S> evictionListener) {
    this.maxEntries = CapacityBound.requirePositiveCapacity(maxEntries);
    this.removalListener = removalListener;
    this.evictionListener = evictionListener;
  }

  public int size() {
    return nodes.size();
  }

  /**
   * Returns the state stored under {@code key}, after dropping everything that has expired at
   * {@code now}.
   *
   * @return the state, or {@code null} when the key is unknown or its entry had expired
   */
  public S get(K key, Instant now) {
    dropExpired(now);
    Node<K, S> node = nodes.get(key);
    return node == null ? null : node.state;
  }

  /** Returns the state stored under {@code key} without consulting a clock. */
  public S peek(K key) {
    Node<K, S> node = nodes.get(key);
    return node == null ? null : node.state;
  }

  /**
   * Stores {@code state} under {@code key} with fresh deadlines.
   *
   * @param expiresAt      the instant from which the entry carries no information any more
   * @param protectedUntil the instant until which the entry must not be evicted, or
   *                       {@code null} when it may be evicted at once
   * @return {@code false} when {@code key} is new, the table is full and every entry is
   *         protected - nothing was stored
   */
  public boolean put(K key, S state, Instant expiresAt, Instant protectedUntil, Instant now) {
    return put(key, state, expiresAt, protectedUntil, false, now);
  }

  /**
   * Stores {@code state} under {@code key} with fresh deadlines and an eviction class (SL012).
   *
   * @param expiresAt      the instant from which the entry carries no information any more
   * @param protectedUntil the instant until which the entry must not be evicted, or
   *                       {@code null} when it may be evicted at once
   * @param retainLonger   {@code true} when the entry, once unprotected, is to be evicted only
   *                       after every unprotected entry without the mark - a counter close to its
   *                       threshold, a remembered lockout level
   * @return {@code false} when {@code key} is new, the table is full and every entry is
   *         protected - nothing was stored
   * @since 00.87.00
   */
  public boolean put(K key, S state, Instant expiresAt, Instant protectedUntil,
                     boolean retainLonger, Instant now) {
    dropExpired(now);
    Node<K, S> node = nodes.get(key);
    if (node == null) {
      if (nodes.size() >= maxEntries && !evictOne(now)) {
        return false;
      }
      node = new Node<>(key, nextSequence++);
      nodes.put(key, node);
    } else {
      unindex(node);
    }
    node.state = state;
    node.expiresAt = expiresAt;
    node.protectedUntil = protectedUntil != null && protectedUntil.isAfter(now) ? protectedUntil : null;
    node.retainLonger = retainLonger;
    byExpiry.add(node);
    if (node.protectedUntil != null) {
      byProtection.add(node);
    } else {
      unprotectedClass(node).add(node);
    }
    return true;
  }

  /**
   * Whether a {@link #put} of {@code key} at {@code now} would find room - the key is present,
   * the table is below its bound, or an entry that is not (or no longer) protected could be
   * evicted. Changes nothing but what {@link #get} changes as well: expired entries are dropped.
   *
   * @return {@code false} when {@code key} is new, the table is full and every entry is
   *         protected - a {@code put} would be refused
   */
  public boolean hasRoomFor(K key, Instant now) {
    dropExpired(now);
    if (nodes.containsKey(key) || nodes.size() < maxEntries || !evictable.isEmpty()
        || !retained.isEmpty()) {
      return true;
    }
    return !byProtection.isEmpty() && !byProtection.first().protectedUntil.isAfter(now);
  }

  /** Removes {@code key}; unknown keys are ignored. */
  public void remove(K key) {
    Node<K, S> node = nodes.get(key);
    if (node != null) {
      drop(node);
    }
  }

  /**
   * The instant at which the first protected entry stops being protected - the earliest moment
   * a refused key can find room.
   */
  public Optional<Instant> earliestProtectionEnd() {
    return byProtection.isEmpty() ? Optional.empty() : Optional.of(byProtection.first().protectedUntil);
  }

  /** Visits every entry; the visitor must not modify the table. */
  public void forEach(BiConsumer<K, S> visitor) {
    nodes.forEach((key, node) -> visitor.accept(key, node.state));
  }

  /**
   * Visits the protected entries - live lockouts and attempts in flight - in the order their
   * protection ends, soonest first, until the visitor returns {@code false} (SB07). Entries whose
   * protection has run out since they were written may still be among them; the visitor checks
   * its own state. Unprotected entries are not visited, so listing the lockouts of a full table
   * does not walk every key. The visitor must not modify the table.
   *
   * @param visitor called per entry; returns {@code false} to stop
   * @since 00.84.30
   */
  public void forEachProtected(BiPredicate<K, S> visitor) {
    for (Node<K, S> node : byProtection) {
      if (!visitor.test(node.key, node.state)) {
        return;
      }
    }
  }

  private void dropExpired(Instant now) {
    while (!byExpiry.isEmpty() && !byExpiry.first().expiresAt.isAfter(now)) {
      drop(byExpiry.first());
    }
  }

  /**
   * Makes room for one entry by evicting the unprotected entry written longest ago - among the
   * entries without the retain-longer mark first (SL012).
   */
  private boolean evictOne(Instant now) {
    // a lockout or reservation that has run out since its entry was written no longer protects it
    while (!byProtection.isEmpty() && !byProtection.first().protectedUntil.isAfter(now)) {
      Node<K, S> lapsed = byProtection.pollFirst();
      lapsed.protectedUntil = null;
      unprotectedClass(lapsed).add(lapsed);
    }
    var candidates = evictable.isEmpty() ? retained.iterator() : evictable.iterator();
    if (!candidates.hasNext()) {
      return false;
    }
    Node<K, S> victim = candidates.next();
    if (evictionListener != null) {
      evictionListener.accept(victim.key, victim.state);
    }
    drop(victim);
    return true;
  }

  private LinkedHashSet<Node<K, S>> unprotectedClass(Node<K, S> node) {
    return node.retainLonger ? retained : evictable;
  }

  private void drop(Node<K, S> node) {
    unindex(node);
    nodes.remove(node.key);
    if (removalListener != null) {
      removalListener.accept(node.key);
    }
  }

  private void unindex(Node<K, S> node) {
    byExpiry.remove(node);
    if (node.protectedUntil != null) {
      byProtection.remove(node);
    } else {
      unprotectedClass(node).remove(node);
    }
  }
}
