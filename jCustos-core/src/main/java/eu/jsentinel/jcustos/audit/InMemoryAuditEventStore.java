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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.OptionalInt;
import java.util.UUID;
import java.util.concurrent.locks.ReentrantReadWriteLock;

import static java.util.Objects.requireNonNull;

/**
 * In-memory {@link AuditEventStore} backed by a single queue shared by every
 * tenant. Suitable for tests and demos.
 * <p>
 * <strong>Retention is the application's job.</strong> Built with the
 * no-argument constructor, the store is unbounded: it keeps every envelope on
 * the heap until {@link #purgeOlderThan(Instant)} removes it, and audit events
 * can be triggered by unauthenticated requests (failed logins, denied
 * requests, rate-limit hits). In a long-running application, scheduling
 * {@code purgeOlderThan(Instant)} is therefore mandatory; a missing sweep ends
 * in heap exhaustion, which takes authentication and authorisation down with
 * it. The content is lost on every restart in any case; for a durable trail
 * use a persistent store (e.g. the Eclipse-Store adapter). The DX bootstrap
 * reports an unbounded instance behind {@code .audit(a -> a.storeBacked(...))}
 * as {@code audit/in-memory-store-unbounded} (WARNING in {@code PRODUCTION},
 * ERROR in {@code STRICT}; SB66).
 * <p>
 * Built with {@link #InMemoryAuditEventStore(int)}, the store holds at most
 * {@code maxEntries} envelopes and evicts the oldest one when a new envelope
 * would exceed that bound. Eviction is an explicit opt-in, because an audit
 * trail is not shortened behind the operator's back by default: each evicted
 * envelope is counted ({@link #evictedCount()}) and the first eviction, and
 * from then on at most one eviction per minute, is logged at {@code WARN}
 * ({@code audit/in-memory-store-evicting}, without any field values).
 * <p>
 * Thread-safety: a {@link ReentrantReadWriteLock} serialises writes
 * and lets concurrent queries proceed in parallel.
 * <p>
 * Identifiers are random UUIDs; query results are returned in
 * insertion order (oldest first).
 */
@ExperimentalJCustosApi
public final class InMemoryAuditEventStore implements AuditEventStore, HasLogger {

  /** Minimum interval between two {@code audit/in-memory-store-evicting} log lines. */
  private static final long EVICTION_WARN_INTERVAL_NANOS = Duration.ofMinutes(1).toNanos();

  /** {@code 0} = unbounded. */
  private final int maxEntries;
  private final Deque<AuditEnvelope> envelopes = new ArrayDeque<>();
  private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
  /** Guarded by the write lock. */
  private long evicted;
  /** Guarded by the write lock; only meaningful once {@link #evictionWarned} is set. */
  private long lastEvictionWarnNanos;
  /** Guarded by the write lock. */
  private boolean evictionWarned;

  /**
   * Creates an empty, <strong>unbounded</strong> store. The application has to
   * schedule {@link #purgeOlderThan(Instant)}; see the class documentation.
   */
  public InMemoryAuditEventStore() {
    this.maxEntries = 0;
  }

  /**
   * Creates an empty store that holds at most {@code maxEntries} envelopes and
   * evicts the oldest envelope (across every tenant) when the bound is reached
   * (SB66).
   *
   * @param maxEntries the capacity; must be greater than zero
   * @throws IllegalArgumentException if {@code maxEntries <= 0}
   * @since 00.85.00
   */
  public InMemoryAuditEventStore(int maxEntries) {
    if (maxEntries <= 0) {
      throw new IllegalArgumentException("maxEntries must be > 0, was " + maxEntries);
    }
    this.maxEntries = maxEntries;
  }

  @Override
  public AuditEnvelope append(TenantId tenant, AuditEvent event) {
    return append(tenant, event, null);
  }

  /**
   * Stores the correlation id with the envelope (R5, JS-SEC-066).
   *
   * @since 00.84.00
   */
  @Override
  public AuditEnvelope append(TenantId tenant, AuditEvent event, String correlationId) {
    requireNonNull(tenant, "tenant must not be null");
    requireNonNull(event, "event must not be null");
    AuditEnvelope envelope =
        new AuditEnvelope(UUID.randomUUID().toString(), tenant, event, correlationId);
    lock.writeLock().lock();
    try {
      if (maxEntries > 0 && envelopes.size() >= maxEntries) {
        envelopes.removeFirst();
        evicted++;
        warnEvictionThrottled();
      }
      envelopes.addLast(envelope);
    } finally {
      lock.writeLock().unlock();
    }
    return envelope;
  }

  /** Called under the write lock. Logs no field values, only counts. */
  private void warnEvictionThrottled() {
    long now = System.nanoTime();
    if (evictionWarned && now - lastEvictionWarnNanos < EVICTION_WARN_INTERVAL_NANOS) {
      return;
    }
    evictionWarned = true;
    lastEvictionWarnNanos = now;
    logger().warn("audit/in-memory-store-evicting: the audit store reached its capacity of {} "
            + "envelopes and evicts the oldest ones ({} evicted so far); use a persistent "
            + "AuditEventStore for a complete trail",
        maxEntries, evicted);
  }

  @Override
  public List<AuditEnvelope> query(TenantId tenant, AuditQuery query) {
    requireNonNull(tenant, "tenant must not be null");
    requireNonNull(query, "query must not be null");
    lock.readLock().lock();
    try {
      List<AuditEnvelope> result = new ArrayList<>();
      int limit = query.limit();
      for (AuditEnvelope envelope : envelopes) {
        if (envelope.tenant().equals(tenant) && query.matches(envelope.event())) {
          result.add(envelope);
          // R039: honour AuditQuery.limit (0 = unlimited), matching
          // RingBufferAuditSink — previously the limit was silently ignored.
          if (limit > 0 && result.size() >= limit) {
            break;
          }
        }
      }
      return List.copyOf(result);
    } finally {
      lock.readLock().unlock();
    }
  }

  @Override
  public int purgeOlderThan(Instant cutoff) {
    requireNonNull(cutoff, "cutoff must not be null");
    lock.writeLock().lock();
    try {
      int before = envelopes.size();
      envelopes.removeIf(envelope -> envelope.event().timestamp().isBefore(cutoff));
      return before - envelopes.size();
    } finally {
      lock.writeLock().unlock();
    }
  }

  /**
   * Returns the current store size (across every tenant). Test seam.
   *
   * @return number of envelopes
   */
  public int size() {
    lock.readLock().lock();
    try {
      return envelopes.size();
    } finally {
      lock.readLock().unlock();
    }
  }

  /**
   * Returns the capacity this store was built with, or an empty value for the
   * unbounded store of the no-argument constructor. The DX bootstrap reads it
   * to decide whether to report {@code audit/in-memory-store-unbounded}.
   *
   * @return the capacity, or empty when the store is unbounded
   * @since 00.85.00
   */
  public OptionalInt capacity() {
    return maxEntries > 0 ? OptionalInt.of(maxEntries) : OptionalInt.empty();
  }

  /**
   * Returns how many envelopes were evicted because the capacity was reached.
   * Always {@code 0} for the unbounded store; envelopes removed by
   * {@link #purgeOlderThan(Instant)} are not counted.
   *
   * @return the number of evicted envelopes since construction
   * @since 00.85.00
   */
  public long evictedCount() {
    lock.readLock().lock();
    try {
      return evicted;
    } finally {
      lock.readLock().unlock();
    }
  }
}
