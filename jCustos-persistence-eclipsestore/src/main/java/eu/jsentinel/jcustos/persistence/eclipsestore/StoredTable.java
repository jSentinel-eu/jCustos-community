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

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.function.BiPredicate;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * A persistent map whose mutations write the changed part only (JS-SEC-125,
 * CWE-770, CWE-400).
 *
 * <p>Eclipse Store writes a {@code java.util} map as one unit: every key and
 * value reference, on every {@code store(map)}. With one map per store a
 * single failed login or a single new rate-limit key rewrote the whole map —
 * 16 bytes per entry, under the write lock all security stores share. This
 * table spreads its entries over {@value #SEGMENTS} segments and gives each
 * entry a {@link Slot} of its own:</p>
 *
 * <ul>
 *   <li>a new or a removed key writes one segment — a
 *       {@value #SEGMENTS}th of the table;</li>
 *   <li>a changed value writes its slot, a constant amount.</li>
 * </ul>
 *
 * <p>Eclipse Store offers no way to store a single entry of a
 * {@code java.util} map, and its own {@code LazyHashMap} loads and unloads
 * its segments while it is read, which the read lock of the storage does not
 * allow; hence a segmentation of our own, with everything in memory.</p>
 *
 * <p><strong>What is persisted</strong> is the directory of segments — in
 * {@value #GROUPS} groups that are created when their first segment is, so
 * that an empty table costs next to nothing — and, through it, the slots.
 * <strong>What is rebuilt</strong> by {@link #attach} after a restart is the
 * index — one map over all slots in insertion order, which serves every read
 * and every iteration; the SPIs promise insertion order and the slots carry
 * a sequence number to restore it - and, for a table with {@link #groupBy groups},
 * the keys of every group in the same order (SC110, since 00.87.00).</p>
 *
 * <p>This class and {@link Slot} are stored types: their names and their
 * non-transient fields are part of the stored format. Renaming either needs
 * an Eclipse-Store refactoring mapping.</p>
 *
 * <p>The table does not write. It reports the objects that have to be stored
 * to the {@link WriteJournal} handed to {@link #attach} —
 * {@link EclipseStoreJCustosStorage} collects them and stores them in one
 * transaction at the end of the write operation. Before it changes a stored
 * object - the directory, a group, a segment, a slot - it preserves the
 * object's previous state with the journal; should the transaction fail, the
 * storage puts those objects back and the table rebuilds its index from the
 * restored segments (SL196, CWE-460). The order of use that {@link #touch}
 * kept is lost then: the index follows the insertion order again, as after a
 * restart. It is not thread-safe either: readers hold the storage's read
 * lock, writers the write lock.</p>
 *
 * @param <K> key type; {@code equals}/{@code hashCode} as for any map key
 * @param <V> value type
 */
final class StoredTable<K, V> {

  /** Number of segment groups; a group is allocated with the first of its segments. */
  static final int GROUPS = 32;

  /** Segments per group. */
  static final int SEGMENTS_PER_GROUP = 32;

  /** Number of segments; a key insert or removal writes one of them. */
  static final int SEGMENTS = GROUPS * SEGMENTS_PER_GROUP;

  /** One log line for the first eviction and for every further block of this many. */
  static final long EVICTIONS_PER_LOG_LINE = 1_000;

  /**
   * One entry. The value is replaced in place, so that an update stores this
   * object instead of the segment that holds it.
   *
   * @param <V> value type
   */
  static final class Slot<V> {
    /** Position in insertion order; ascending, never reused while the entry exists. */
    private final long sequence;
    private V value;
    /** Index of the segment that holds this slot; rebuilt by {@link StoredTable#attach}. */
    private transient int segment;

    Slot(long sequence, V value) {
      this.sequence = sequence;
      this.value = value;
    }
  }

  /** {@code [group][segment in group]}; a group and a segment are {@code null} until used. */
  private final HashMap<K, Slot<V>>[][] segments;

  // ── working state: not persisted, rebuilt by attach ────────────────
  private transient LinkedHashMap<K, Slot<V>> index;
  private transient long nextSequence;
  private transient WriteJournal journal;
  private transient Function<V, Instant> deadline;
  /** No entry has a deadline before this instant; {@code null} when that is not known. */
  private transient Instant noDeadlineBefore;
  private transient long evictions;
  private transient boolean evictionLogDue;
  private transient long refusals;
  /** The group of a value for {@link #valuesInGroup}; {@code null} for a table without groups. */
  private transient Function<? super V, ?> groupOf;
  /** The keys of every group in iteration order; rebuilt with the index (SC110). */
  private transient HashMap<Object, LinkedHashSet<K>> groups;

  @SuppressWarnings("unchecked")
  StoredTable() {
    this.segments = new HashMap[GROUPS][];
  }

  /**
   * Builds the working state. Called once per opened storage, before the
   * table is used; a table created in this process is attached the same way.
   *
   * @param journal    receives every object that has to be stored and the
   *                   previous state of every object about to change
   * @param deadlineOf the instant from which a value is dead and may be
   *                   dropped by {@link #dropDead}; {@code null} for a table
   *                   whose values do not expire
   */
  void attach(WriteJournal journal, Function<V, Instant> deadlineOf) {
    this.journal = journal;
    this.deadline = deadlineOf;
    reindex();
  }

  /**
   * Rebuilds the index, the next sequence number and the slots' segment numbers from the
   * segments, and forgets the earliest deadline - the working state after a restart. Runs when
   * the table is attached and when the storage took back a failed write operation (SL196).
   */
  private void reindex() {
    this.noDeadlineBefore = null;
    List<Map.Entry<K, Slot<V>>> all = new ArrayList<>();
    for (int segment = 0; segment < SEGMENTS; segment++) {
      HashMap<K, Slot<V>> entries = segment(segment);
      if (entries == null) {
        continue;
      }
      for (Map.Entry<K, Slot<V>> entry : entries.entrySet()) {
        entry.getValue().segment = segment;
        all.add(entry);
      }
    }
    all.sort(Comparator.comparingLong(entry -> entry.getValue().sequence));
    this.index = new LinkedHashMap<>(Math.max(16, all.size() * 2));
    for (Map.Entry<K, Slot<V>> entry : all) {
      index.put(entry.getKey(), entry.getValue());
    }
    this.nextSequence = all.isEmpty() ? 0L : all.get(all.size() - 1).getValue().sequence + 1;
    regroup();
  }

  /**
   * Keeps an index of the keys by the group {@code groupOf} assigns to their values, so that
   * {@link #valuesInGroup} reads one group without a walk over the table (SC110, CWE-400). The
   * index is working state like the main index: not persisted, built here and again whenever the
   * main index is rebuilt - after a restart and after a failed write operation (SL196). Called
   * once, after {@link #attach}.
   *
   * @param groupOf the group of a value; equal groups are {@code equals}
   */
  void groupBy(Function<? super V, ?> groupOf) {
    this.groupOf = groupOf;
    regroup();
  }

  /** Rebuilds the group index from the main index, in its iteration order. */
  private void regroup() {
    if (groupOf == null) {
      this.groups = null;
      return;
    }
    this.groups = new HashMap<>();
    for (Map.Entry<K, Slot<V>> entry : index.entrySet()) {
      joinGroup(entry.getKey(), entry.getValue().value);
    }
  }

  private void joinGroup(K key, V value) {
    if (groups != null) {
      groups.computeIfAbsent(groupOf.apply(value), group -> new LinkedHashSet<>()).add(key);
    }
  }

  private void leaveGroup(K key, V value) {
    if (groups == null) {
      return;
    }
    Object group = groupOf.apply(value);
    LinkedHashSet<K> keys = groups.get(group);
    if (keys != null && keys.remove(key) && keys.isEmpty()) {
      groups.remove(group);
    }
  }

  /** @return the segment with that number, or {@code null} when it was never used */
  private HashMap<K, Slot<V>> segment(int number) {
    HashMap<K, Slot<V>>[] group = segments[number / SEGMENTS_PER_GROUP];
    return group == null ? null : group[number % SEGMENTS_PER_GROUP];
  }

  /** @return the segment with that number, created - and reported with its group - on first use */
  @SuppressWarnings("unchecked")
  private HashMap<K, Slot<V>> segmentForInsert(int number) {
    int groupNumber = number / SEGMENTS_PER_GROUP;
    HashMap<K, Slot<V>>[] group = segments[groupNumber];
    if (group == null) {
      preserveArray(segments);
      group = new HashMap[SEGMENTS_PER_GROUP];
      segments[groupNumber] = group;
      journal.changed(segments);
    }
    HashMap<K, Slot<V>> entries = group[number % SEGMENTS_PER_GROUP];
    if (entries == null) {
      preserveArray(group);
      entries = new HashMap<>(4);
      group[number % SEGMENTS_PER_GROUP] = entries;
      journal.changed(group);
    }
    return entries;
  }

  // ── preservation for a failed write operation (SL196) ──────────────

  /**
   * Preserves the key set of the table: should the write operation fail, the index is rebuilt
   * after the segments were restored. Called before the first change of a segment, so that the
   * rebuild runs after their restoration.
   */
  private void preserveKeys() {
    journal.preserve(this, () -> this::reindex);
  }

  /** Preserves the entries of a segment before one is added or removed. */
  private void preserveSegment(HashMap<K, Slot<V>> segment) {
    journal.preserve(segment, () -> {
      HashMap<K, Slot<V>> before = new HashMap<>(segment);
      return () -> {
        segment.clear();
        segment.putAll(before);
      };
    });
  }

  /** Preserves the directory or a group before a new group or segment is set into it. */
  private void preserveArray(Object[] array) {
    journal.preserve(array, () -> {
      Object[] before = array.clone();
      return () -> System.arraycopy(before, 0, array, 0, before.length);
    });
  }

  /** Preserves the value of a slot before it is replaced. */
  private void preserveSlot(Slot<V> slot) {
    journal.preserve(slot, () -> {
      V before = slot.value;
      return () -> slot.value = before;
    });
  }

  // ── reads ──────────────────────────────────────────────────────────

  int size() {
    return index.size();
  }

  boolean containsKey(K key) {
    return index.containsKey(key);
  }

  V get(K key) {
    Slot<V> slot = index.get(key);
    return slot == null ? null : slot.value;
  }

  /** @return the values in insertion order; a live view for the holder of a lock */
  Iterable<V> values() {
    return () -> {
      Iterator<Slot<V>> slots = index.values().iterator();
      return new Iterator<>() {
        @Override
        public boolean hasNext() {
          return slots.hasNext();
        }

        @Override
        public V next() {
          return slots.next().value;
        }
      };
    };
  }

  /** @return a copy of the keys in iteration order */
  List<K> keys() {
    return new ArrayList<>(index.keySet());
  }

  /** @return the key at the head of the iteration order, or {@code null} for an empty table */
  K eldestKey() {
    Iterator<K> keys = index.keySet().iterator();
    return keys.hasNext() ? keys.next() : null;
  }

  /**
   * The values of one group in iteration order, read from the group index without a walk over
   * the table (SC110, CWE-400).
   *
   * @param group the group, as the function given to {@link #groupBy} assigns it
   * @return a copy of the values of the group; empty for an unknown group
   * @throws IllegalStateException for a table without {@link #groupBy groups}
   */
  List<V> valuesInGroup(Object group) {
    if (groups == null) {
      throw new IllegalStateException("persistence/table-without-groups");
    }
    LinkedHashSet<K> keys = groups.get(group);
    if (keys == null) {
      return List.of();
    }
    List<V> values = new ArrayList<>(keys.size());
    for (K key : keys) {
      values.add(index.get(key).value);
    }
    return values;
  }

  // ── writes ─────────────────────────────────────────────────────────

  /**
   * Stores {@code value} under {@code key}. A known key keeps its place in the
   * order and writes its slot; a new key goes to the end and writes one segment.
   *
   * @return the previous value, or {@code null}
   */
  V put(K key, V value) {
    noteDeadline(value);
    Slot<V> slot = index.get(key);
    if (slot != null) {
      V previous = slot.value;
      if (groups != null && !groupOf.apply(previous).equals(groupOf.apply(value))) {
        preserveKeys(); // a rollback rebuilds the group index as well
        leaveGroup(key, previous);
        joinGroup(key, value);
      }
      preserveSlot(slot);
      slot.value = value;
      journal.changed(slot);
      return previous;
    }
    preserveKeys();
    slot = new Slot<>(nextSequence++, value);
    slot.segment = (int) (slot.sequence % SEGMENTS); // round robin: every segment gets its share
    HashMap<K, Slot<V>> entries = segmentForInsert(slot.segment);
    preserveSegment(entries);
    entries.put(key, slot);
    index.put(key, slot);
    joinGroup(key, value);
    journal.changed(entries);
    return null;
  }

  /** @return the removed value, or {@code null} when the key was unknown */
  V remove(K key) {
    Slot<V> slot = index.get(key);
    if (slot == null) {
      return null;
    }
    preserveKeys();
    index.remove(key);
    leaveGroup(key, slot.value);
    HashMap<K, Slot<V>> entries = segment(slot.segment);
    preserveSegment(entries);
    entries.remove(key);
    journal.changed(entries);
    return slot.value;
  }

  /** @return number of entries removed because {@code filter} accepted them */
  int removeIf(BiPredicate<K, V> filter) {
    int removed = 0;
    Iterator<Map.Entry<K, Slot<V>>> entries = index.entrySet().iterator();
    while (entries.hasNext()) {
      Map.Entry<K, Slot<V>> entry = entries.next();
      Slot<V> slot = entry.getValue();
      if (filter.test(entry.getKey(), slot.value)) {
        preserveKeys();
        entries.remove();
        leaveGroup(entry.getKey(), slot.value);
        HashMap<K, Slot<V>> segment = segment(slot.segment);
        preserveSegment(segment);
        segment.remove(entry.getKey());
        journal.changed(segment);
        removed++;
      }
    }
    return removed;
  }

  /**
   * Moves {@code key} to the end of the iteration order, so that
   * {@link #eldestKey()} names the key that was used least recently. The order
   * of use is working state: nothing is written, and after a restart the order
   * is the insertion order again.
   */
  void touch(K key) {
    Slot<V> slot = index.remove(key);
    if (slot != null) {
      index.put(key, slot);
      leaveGroup(key, slot.value);
      joinGroup(key, slot.value);
    }
  }

  // ── expiry and bound ───────────────────────────────────────────────

  /**
   * Tells the table that a value it holds was changed in place and is now dead
   * from {@code instant} on. Values handed to {@link #put} are noted by the
   * table itself.
   */
  void noteDeadline(Instant instant) {
    if (noDeadlineBefore != null && instant.isBefore(noDeadlineBefore)) {
      noDeadlineBefore = instant;
    }
  }

  private void noteDeadline(V value) {
    if (deadline != null && noDeadlineBefore != null) {
      noteDeadline(deadline.apply(value));
    }
  }

  /**
   * Removes every entry whose deadline is at or before {@code now}. The scan is
   * skipped while the earliest deadline seen by the last scan lies ahead, so a
   * caller that hammers a full table does not buy a scan per call.
   *
   * @return number of entries removed
   */
  int dropDead(Instant now) {
    if (deadline == null || (noDeadlineBefore != null && now.isBefore(noDeadlineBefore))) {
      return 0;
    }
    Instant[] earliest = {Instant.MAX};
    int removed = removeIf((key, value) -> {
      Instant deadAt = deadline.apply(value);
      if (!now.isBefore(deadAt)) {
        return true;
      }
      if (deadAt.isBefore(earliest[0])) {
        earliest[0] = deadAt;
      }
      return false;
    });
    noDeadlineBefore = earliest[0];
    return removed;
  }

  /**
   * Makes room for {@code incoming} in a table bounded to {@code maxEntries}:
   * nothing happens for a known key or below the bound; otherwise dead entries
   * go first and then, while the table is still full, the entry at the head of
   * the iteration order.
   *
   * @return number of entries that were evicted although they were not dead
   */
  int makeRoomFor(K incoming, int maxEntries, Instant now) {
    if (hasRoomFor(incoming, maxEntries)) {
      return 0;
    }
    dropDead(now);
    int evicted = evictEldest(incoming, maxEntries, value -> true);
    recordEvictions(evicted);
    return evicted;
  }

  /**
   * @return {@code true} when {@code key} can be stored in a table bounded to
   *     {@code maxEntries}: the key is known, or the table is below the bound
   */
  boolean hasRoomFor(K key, int maxEntries) {
    return index.size() < maxEntries || index.containsKey(key);
  }

  /**
   * Makes room for {@code incoming} in a table whose entries are not all equally expendable
   * (JS-SEC-131, CWE-613): nothing happens for a known key or below the bound; otherwise the
   * entries {@code evictable} accepts are evicted from the head of the iteration order until
   * the table is below the bound. An entry the predicate refuses is never evicted, so the table
   * can stay full - {@link #hasRoomFor} tells the caller, who has to refuse the new key then.
   * The evictions are not counted; report them with {@link #recordEvictions(int)}.
   *
   * @return number of entries evicted
   */
  int evictEldest(K incoming, int maxEntries, Predicate<? super V> evictable) {
    int evicted = 0;
    Iterator<Map.Entry<K, Slot<V>>> entries = index.entrySet().iterator();
    while (!hasRoomFor(incoming, maxEntries) && entries.hasNext()) {
      Map.Entry<K, Slot<V>> entry = entries.next();
      Slot<V> slot = entry.getValue();
      if (evictable.test(slot.value)) {
        preserveKeys();
        entries.remove();
        leaveGroup(entry.getKey(), slot.value);
        HashMap<K, Slot<V>> segment = segment(slot.segment);
        preserveSegment(segment);
        segment.remove(entry.getKey());
        journal.changed(segment);
        evicted++;
      }
    }
    return evicted;
  }

  /**
   * Counts {@code evicted} entries that were evicted although they were not dead and decides
   * {@link #evictionLogDue()} for the operation that evicted them.
   */
  void recordEvictions(int evicted) {
    long before = evictions;
    evictions += evicted;
    evictionLogDue = evicted > 0
        && (before == 0 || before / EVICTIONS_PER_LOG_LINE != evictions / EVICTIONS_PER_LOG_LINE);
  }

  /**
   * @return {@code true} when the last {@link #makeRoomFor} call evicted the first live entry
   *     since the storage was opened or crossed a further {@value #EVICTIONS_PER_LOG_LINE} -
   *     the moments at which the caller logs, so that a flood of keys is not a flood of lines
   */
  boolean evictionLogDue() {
    return evictionLogDue;
  }

  /**
   * Counts a new key the caller refused because the table is full of entries it must keep.
   *
   * @return {@code true} for the first refusal since the storage was opened and for every
   *     further {@value #EVICTIONS_PER_LOG_LINE}th - the moments at which the caller logs
   */
  boolean recordRefusal() {
    refusals++;
    return refusals == 1 || refusals % EVICTIONS_PER_LOG_LINE == 0;
  }
}
