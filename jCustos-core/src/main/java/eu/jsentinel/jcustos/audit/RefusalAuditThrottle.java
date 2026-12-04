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
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;

import static java.util.Objects.requireNonNull;

/**
 * Decides which refusals a producer publishes as {@link RateLimitExceeded}: at most one event per
 * key and {@link #INTERVAL}, carrying the number of refusals it stands for (exit review RF11,
 * CWE-779). A producer that published one event per refusal let the audit sink - and with it an
 * audit chain or an event store - grow at an attacker's pace under the very flood the refusal
 * exists for.
 *
 * <p>Introduced in 00.84.00 as a package-private helper of {@code InMemoryRateLimitPolicy} for
 * the refusals of blocked keys; public and generic in its key since 00.84.20, so that the
 * throttles of a policy without escalation and the reactions of
 * {@code InMemoryAbuseDetectionService} are bounded the same way. The key type {@code K} needs a
 * consistent {@link Object#equals(Object) equals} and {@link Object#hashCode() hashCode}.</p>
 *
 * <p>Per key: the first refusal is published at once with a count of one. Refusals within the
 * following {@link #INTERVAL} are counted, not published. The first refusal at or after the end of
 * the interval is published with the refusals counted since the previous event, itself included,
 * and starts the next interval. A clock that went back behind the previous event ends the interval
 * as well - fail towards more audit. Refusals counted after the last event of a key are published
 * by its next refusal, or by {@link #flushDue(Instant)}; {@link #flushDue(Instant, int)} returns
 * at most {@code maxEvents} events per call, the aggregate's included, those of the keys with the
 * oldest event first (since 00.84.20, exit review RF12); {@link #flushAll(Instant)} publishes them
 * whether due or not, for a producer that is shutting down (since 00.84.20, exit review RF10).
 * The throttle keeps its counts in memory only: what is still counted when the process ends
 * without such a flush is lost.</p>
 *
 * <p>Immediate refusals (since 00.84.20, exit review RF09): a producer that must not hold a
 * refusal back - {@code InMemoryAbuseDetectionService} for the start of a stronger reaction,
 * such as the first block after delays - passes it to {@link #refused(Object, Instant, boolean)}
 * with {@code immediately} set. It is published at once with the refusals counted before it, as
 * if its interval were over, and starts the next interval. {@link #lastEventAt(Object)} tells
 * such a producer when a key last published. Immediate refusals of tracked keys are outside the
 * bound of events per interval below; the producer bounds them itself. For a key that is not
 * tracked because every slot is taken the flag has no effect: the aggregate has lost the key
 * anyway, so the refusal is counted there like any other, and the aggregate keeps to one event
 * per interval whatever a producer passes - a flood of immediate refusals beyond the bound cannot
 * drive the audit volume.</p>
 *
 * <p>Bounded: at most {@code maxTrackedKeys} keys ({@link #MAX_TRACKED_KEYS} by default), ordered
 * by their last event. A key that refuses for the first time while every slot is taken makes room
 * by evicting the key whose last event is the oldest - if that event is at least one interval old.
 * The evicted key's counted refusals are not dropped: they move to the aggregate, published as
 * {@link Publication.Aggregate}. When every tracked key has published within the last interval,
 * the new key is not tracked and its refusal is counted in the aggregate. The aggregate is
 * throttled like any other key. A key leaves only once its last event is an interval old, so
 * within any interval there is at most one event per place in the bound plus one aggregate event
 * - {@code maxTrackedKeys + 1}, however many keys a flood brings. The aggregate loses only the key
 * of the refusals it folds in. No refusal is lost while the throttle lives.</p>
 *
 * <p>Thread-safe: every decision runs under one lock, so concurrent refusals of one key produce
 * exactly one event per interval and every refusal is counted once. The caller publishes the
 * returned {@link Publication}s after the lock is released, with the scope, limit and window of
 * its own events and {@link Publication#refusals()} as {@link RateLimitExceeded#eventsInWindow()}.
 * </p>
 *
 * @param <K> the key the refusals are counted under
 * @since 00.84.20
 */
@ExperimentalJCustosApi
public final class RefusalAuditThrottle<K> {

  /**
   * At most one {@link RateLimitExceeded} per key within this interval by default: one second.
   * The producers of jCustos use it as a fixed value - not configurable - so that the audit volume
   * of a flood does not depend on configuration.
   */
  public static final Duration INTERVAL = Duration.ofSeconds(1);

  /**
   * Keys whose counts are kept individually by default: 10 000. Beyond that, refusals are counted
   * in the aggregate; see the class description.
   */
  public static final int MAX_TRACKED_KEYS = 10_000;

  /**
   * Events a flush on a request thread publishes at most: 256 (exit review RF12 of 00.84.20). A
   * producer that flushes from the thread of an unrelated request - a sweep, or a clean-up the
   * request triggers - passes it to {@link #flushDue(Instant, int)}, so that this request does not
   * carry the audit work of every held-back key - up to {@code MAX_TRACKED_KEYS + 1} synchronous
   * publications - before its own answer returns. What is left over is published by the next
   * flush.
   *
   * @since 00.84.20
   */
  public static final int MAX_EVENTS_PER_SWEEP = 256;

  /**
   * One event to publish.
   *
   * @param <K> the key type of the throttle
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public sealed interface Publication<K> permits Publication.OfKey, Publication.Aggregate {

    /** @return the refusals the event stands for; at least one */
    int refusals();

    /**
     * Refusals counted under their own key.
     *
     * @param key      the key the refusals belong to; non-null
     * @param refusals the refusals the event stands for; at least one
     * @param <K>      the key type of the throttle
     */
    record OfKey<K>(K key, int refusals) implements Publication<K> {

      /** Validates the components. */
      public OfKey {
        requireNonNull(key, "key must not be null");
        requirePositive(refusals);
      }
    }

    /**
     * Refusals that could not be counted under their own key: of keys beyond the bound, and the
     * counted refusals of evicted keys.
     *
     * @param refusals the refusals the event stands for; at least one
     * @param <K>      the key type of the throttle
     */
    record Aggregate<K>(int refusals) implements Publication<K> {

      /** Validates the component. */
      public Aggregate {
        requirePositive(refusals);
      }
    }

    private static void requirePositive(int refusals) {
      if (refusals < 1) {
        throw new IllegalArgumentException("refusals must be >= 1, was " + refusals);
      }
    }
  }

  /** Counting state of one key; guarded by the lock of the throttle. */
  private static final class Slot {
    /** Instant of the last event; {@code null} before the first. */
    private Instant lastPublished;
    /** First instant at which the next event may be published. */
    private Instant due;
    /** Refusals counted since the last event. */
    private long pending;

    private boolean isDue(Instant now) {
      return lastPublished == null || !now.isBefore(due) || now.isBefore(lastPublished);
    }

    /**
     * Counts {@code refusals} and decides whether they are published now.
     *
     * @param immediately publish now, even within the interval of the last event
     * @return the refusals to publish now, or {@code 0} to hold them back
     */
    private int count(Instant now, Duration interval, long refusals, boolean immediately) {
      long total = pending + refusals;
      if (immediately || isDue(now) || total >= Integer.MAX_VALUE) {
        return publish(now, interval, total);
      }
      pending = total;
      return 0;
    }

    /**
     * @param all publish the counted refusals even when they are not yet due
     * @return the counted refusals to publish now, or {@code 0} when none or not yet due
     */
    private int flush(Instant now, Duration interval, boolean all) {
      return pending > 0 && (all || isDue(now)) ? publish(now, interval, pending) : 0;
    }

    /** @return {@code true} when nothing is counted and the interval of the last event is over */
    private boolean isIdle(Instant now) {
      return pending == 0 && isDue(now);
    }

    private int publish(Instant now, Duration interval, long total) {
      int published = (int) Math.min(total, Integer.MAX_VALUE);
      pending = total - published;
      lastPublished = now;
      due = plusSaturating(now, interval);
      return published;
    }
  }

  private final Duration interval;
  private final int maxTrackedKeys;
  private final ReentrantLock lock = new ReentrantLock();
  /** The tracked keys, the one with the oldest last event first. */
  private final LinkedHashMap<K, Slot> slots = new LinkedHashMap<>();
  /** Refusals that are not counted under their own key. */
  private final Slot aggregate = new Slot();

  /** A throttle with the defaults: {@link #INTERVAL} and {@link #MAX_TRACKED_KEYS}. */
  public RefusalAuditThrottle() {
    this(INTERVAL, MAX_TRACKED_KEYS);
  }

  /**
   * A throttle with another interval or bound - for tests, or for a producer whose keys need a
   * smaller bound.
   *
   * @param interval       at most one event per key within this interval; strictly positive
   * @param maxTrackedKeys keys whose counts are kept individually; at least one
   */
  public RefusalAuditThrottle(Duration interval, int maxTrackedKeys) {
    requireNonNull(interval, "interval must not be null");
    if (interval.isZero() || interval.isNegative()) {
      throw new IllegalArgumentException("interval must be strictly positive");
    }
    if (maxTrackedKeys < 1) {
      throw new IllegalArgumentException("maxTrackedKeys must be >= 1, was " + maxTrackedKeys);
    }
    this.interval = interval;
    this.maxTrackedKeys = maxTrackedKeys;
  }

  /**
   * Counts one refusal of {@code key}.
   *
   * @param key the refused key; non-null
   * @param now the instant of the refusal, from the producer's clock; non-null
   * @return the events to publish now - none, one for {@code key}, one for the aggregate, or one
   *         for each when the refusal also evicted a key with counted refusals; never
   *         {@code null}
   */
  public List<Publication<K>> refused(K key, Instant now) {
    return refused(key, now, false);
  }

  /**
   * Counts one refusal of {@code key}, published at once when {@code immediately} is set.
   *
   * <p>With {@code immediately} the refusal of a tracked key - or of a key that gets a slot now -
   * is published together with the refusals counted before it, even within the interval of the
   * key's last event, and starts the next interval. If the key is not tracked because every slot
   * is taken, the flag is ignored: the refusal is counted in the aggregate like any other, which
   * publishes at most once per interval (CWE-779). Without the flag, this is
   * {@link #refused(Object, Instant)}.</p>
   *
   * @param key         the refused key; non-null
   * @param now         the instant of the refusal, from the producer's clock; non-null
   * @param immediately publish now instead of holding the refusal back within the interval;
   *                    ignored for a key beyond the bound
   * @return the events to publish now; never {@code null}
   * @since 00.84.20
   */
  public List<Publication<K>> refused(K key, Instant now, boolean immediately) {
    requireNonNull(key, "key must not be null");
    requireNonNull(now, "now must not be null");
    List<Publication<K>> publications = new ArrayList<>(1);
    lock.lock();
    try {
      Slot slot = slots.get(key);
      if (slot == null) {
        if (slots.size() >= maxTrackedKeys && !evictOldest(now, publications)) {
          // every tracked key published within the last interval: count it in the aggregate.
          // RF09 (CWE-779): never immediately - the aggregate has lost the key, and an immediate
          // aggregate event per refusal would let a flood of untracked keys drive the volume
          addAggregateIfAny(publications, aggregate.count(now, interval, 1, false));
          return publications;
        }
        slot = new Slot();
        slots.put(key, slot);
      }
      int refusals = slot.count(now, interval, 1, immediately);
      if (refusals > 0) {
        slots.putLast(key, slot); // ordered by the last event
        publications.add(new Publication.OfKey<>(key, refusals));
      }
      return publications;
    } finally {
      lock.unlock();
    }
  }

  /**
   * Publishes what is counted and due - for every tracked key and the aggregate - and forgets the
   * keys that have nothing counted and whose interval is over. Unbounded: up to
   * {@code maxTrackedKeys + 1} events. Meant for a call on a thread of its own, for instance a
   * schedule; a flush on a request thread - a sweep, or a clean-up the request triggers - uses
   * {@link #flushDue(Instant, int)}.
   *
   * @param now the current instant, from the producer's clock; non-null
   * @return the events to publish now; never {@code null}
   */
  public List<Publication<K>> flushDue(Instant now) {
    return flush(now, false, Integer.MAX_VALUE);
  }

  /**
   * Publishes what is counted and due, at most {@code maxEvents} events (exit review RF12 of
   * 00.84.20). The aggregate keeps its place among them, so that it is never starved by the keys;
   * the keys follow the order of their last event, the oldest first. The flush stops as soon as
   * {@code maxEvents} events are collected: the due keys it did not reach keep their counts and
   * their place at the front of the order, and the next flush publishes them first. No count is
   * lost or merged with another key's; a held-back count can only be published later - by the
   * key's next refusal, or by a later flush. Idle keys are forgotten as far as the flush gets.
   *
   * @param now       the current instant, from the producer's clock; non-null
   * @param maxEvents the most events to return; at least one -
   *                  {@link #MAX_EVENTS_PER_SWEEP} for a sweep on a request thread
   * @return the events to publish now, at most {@code maxEvents}; never {@code null}
   * @since 00.84.20
   */
  public List<Publication<K>> flushDue(Instant now, int maxEvents) {
    if (maxEvents < 1) {
      throw new IllegalArgumentException("maxEvents must be >= 1, was " + maxEvents);
    }
    return flush(now, false, maxEvents);
  }

  /**
   * Publishes everything counted - for every tracked key and the aggregate - whether its interval
   * is over or not, and forgets the keys that have nothing counted and whose interval is over
   * (exit review RF10). Meant for the end of a producer's life, typically its shutdown: the
   * throttle lives in memory, so refusals still counted when the process ends are lost unless
   * they are published here first. Each published key starts a new interval, as with any event,
   * so calling it repeatedly bounds the audit volume no more than the caller's schedule does.
   *
   * @param now the current instant, from the producer's clock; non-null
   * @return the events to publish now; never {@code null}
   * @since 00.84.20
   */
  public List<Publication<K>> flushAll(Instant now) {
    return flush(now, true, Integer.MAX_VALUE);
  }

  /**
   * Publishes what is counted - only what is due unless {@code all}, at most {@code maxEvents}
   * events - and forgets the idle keys it passes.
   */
  private List<Publication<K>> flush(Instant now, boolean all, int maxEvents) {
    requireNonNull(now, "now must not be null");
    List<Publication<K>> publications = new ArrayList<>();
    lock.lock();
    try {
      // RF12: the aggregate is decided first and keeps its place within maxEvents - at most one
      // event, never starved by a backlog of keys; it is still returned after them
      int aggregateRefusals = aggregate.flush(now, interval, all);
      int maxKeyEvents = aggregateRefusals > 0 ? maxEvents - 1 : maxEvents;
      List<Map.Entry<K, Slot>> published = new ArrayList<>();
      Iterator<Map.Entry<K, Slot>> entries = slots.entrySet().iterator();
      while (publications.size() < maxKeyEvents && entries.hasNext()) {
        Map.Entry<K, Slot> entry = entries.next();
        Slot slot = entry.getValue();
        if (slot.isIdle(now)) {
          entries.remove();
          continue;
        }
        int refusals = slot.flush(now, interval, all);
        if (refusals > 0) {
          entries.remove();
          published.add(entry);
          publications.add(new Publication.OfKey<>(entry.getKey(), refusals));
        }
      }
      for (Map.Entry<K, Slot> entry : published) {
        slots.putLast(entry.getKey(), entry.getValue()); // ordered by the last event
      }
      addAggregateIfAny(publications, aggregateRefusals);
      return publications;
    } finally {
      lock.unlock();
    }
  }

  /**
   * The instant of the last event of {@code key}.
   *
   * @param key the key; non-null
   * @return the instant of the key's last event; empty when the key is not tracked - it never
   *     published, or it was forgotten or evicted since
   * @since 00.84.20
   */
  public Optional<Instant> lastEventAt(K key) {
    requireNonNull(key, "key must not be null");
    lock.lock();
    try {
      Slot slot = slots.get(key);
      return slot == null ? Optional.empty() : Optional.ofNullable(slot.lastPublished);
    } finally {
      lock.unlock();
    }
  }

  /** @return the number of keys tracked individually */
  public int trackedKeyCount() {
    lock.lock();
    try {
      return slots.size();
    } finally {
      lock.unlock();
    }
  }

  /** @return refusals counted and not yet published, the aggregate included */
  public long pendingRefusals() {
    lock.lock();
    try {
      long pending = aggregate.pending;
      for (Slot slot : slots.values()) {
        pending += slot.pending;
      }
      return pending;
    } finally {
      lock.unlock();
    }
  }

  /**
   * Evicts the key with the oldest last event if its interval is over; its counted refusals move
   * to the aggregate.
   *
   * @return {@code false} when the oldest key is still within its interval - so is every other
   */
  private boolean evictOldest(Instant now, List<Publication<K>> publications) {
    Map.Entry<K, Slot> oldest = slots.firstEntry();
    if (oldest == null || !oldest.getValue().isDue(now)) {
      return false;
    }
    slots.pollFirstEntry();
    long carried = oldest.getValue().pending;
    if (carried > 0) {
      addAggregateIfAny(publications, aggregate.count(now, interval, carried, false));
    }
    return true;
  }

  private static <K> void addAggregateIfAny(List<Publication<K>> publications, int refusals) {
    if (refusals > 0) {
      publications.add(new Publication.Aggregate<>(refusals));
    }
  }

  private static Instant plusSaturating(Instant instant, Duration duration) {
    try {
      return instant.plus(duration);
    } catch (DateTimeException | ArithmeticException beyondTheTimeline) {
      return Instant.MAX;
    }
  }
}
