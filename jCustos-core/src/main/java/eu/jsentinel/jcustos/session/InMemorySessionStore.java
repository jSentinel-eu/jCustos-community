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
package eu.jsentinel.jcustos.session;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Predicate;

import static java.util.Objects.requireNonNull;

/**
 * In-memory {@link SessionStore} backed by a
 * {@link LinkedHashMap} so {@link #findBySubject(TenantId, SubjectId)}
 * returns insertion-ordered results.
 * <p>
 * Thread-safety: a {@link ReentrantReadWriteLock} serialises writes
 * and lets queries proceed in parallel.
 *
 * <p><strong>Bounded (SL053, CWE-770, since 00.87.00).</strong> Until 00.87.00 the store grew
 * without limit, and with a wiring in which nothing deletes a record - one record per login, as
 * in the Vaadin reference application - a long-running process ran out of heap. Now it holds at
 * most {@code maxEntries} records ({@link CapacityBound#DEFAULT_MAX_ENTRIES} by default). A new
 * session at the bound makes room in the order of {@link SessionEvictionOrder}: the oldest
 * expired record or revoked record past {@link SessionEvictionOrder#REVOKED_RETENTION} - or,
 * since 00.87.00 (SC110), past its absolute lifetime and {@link SessionEvictionOrder#REVOKED_GRACE}
 * - else the oldest active record; a {@code REVOKED} record within its retention is never evicted, so
 * filling the store cannot bring a revoked session back. A store full of such records refuses
 * the new record with an {@link IllegalStateException} carrying the code
 * {@value #CAPACITY_EXCEEDED_CODE}. An update of a known session never evicts. Every eviction
 * is counted ({@link #evictionCount()}) and logged as the warning {@value #EVICTED} at most
 * once per {@link SafeAuditPublisher#WARNING_INTERVAL}, without session or subject ids.
 *
 * <p>The bound caps the heap; it does not retire records. Wrap the store in a
 * {@link SweepingSessionStore} so that expired and terminal records leave it by policy.
 */
@ExperimentalJCustosApi
public final class InMemorySessionStore implements SessionStore {

  /**
   * Capacity namespace of the store (SL053).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String CAPACITY_NAMESPACE = "sessions/in-memory-store";

  /**
   * Code of the refusal when only revoked records within their retention are left (SL053).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String CAPACITY_EXCEEDED_CODE =
      CAPACITY_NAMESPACE + CapacityBound.CAPACITY_EXCEEDED_SUFFIX;

  /**
   * Key of the warning logged when a record is evicted at the bound (SL053).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String EVICTED = "sessions/in-memory-store-evicted";

  private final Map<SessionId, SessionRecord> sessions = new LinkedHashMap<>();
  private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
  private final int maxEntries;
  private final Clock clock;
  /** Records that are not {@code ACTIVE}; guarded by the write lock. */
  private int terminalRecords;
  /** Guarded by the write lock. */
  private long evictions;
  private final RateLimitedWarning evictionWarnings =
      new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);
  private final RateLimitedWarning refusalWarnings =
      new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);

  /** Creates an empty store bounded to {@link CapacityBound#DEFAULT_MAX_ENTRIES} records. */
  public InMemorySessionStore() {
    this(CapacityBound.DEFAULT_MAX_ENTRIES);
  }

  /**
   * Creates an empty store bounded to {@code maxEntries} records (SL053).
   *
   * @param maxEntries the bound; positive
   * @throws IllegalArgumentException when {@code maxEntries} is not positive
   * @since 00.87.00
   */
  public InMemorySessionStore(int maxEntries) {
    this(maxEntries, Clock.systemUTC());
  }

  /**
   * Creates an empty store bounded to {@code maxEntries} records, judging the retention of
   * revoked records by {@code clock} (SL053).
   *
   * @param maxEntries the bound; positive
   * @param clock      the time source of the eviction order; non-null
   * @throws IllegalArgumentException when {@code maxEntries} is not positive
   * @since 00.87.00
   */
  public InMemorySessionStore(int maxEntries, Clock clock) {
    this.maxEntries = CapacityBound.requirePositiveCapacity(maxEntries);
    this.clock = requireNonNull(clock, "clock must not be null");
  }

  /**
   * The bound of the store.
   *
   * @return the maximum number of records
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public int maxEntries() {
    return maxEntries;
  }

  /**
   * The number of records evicted at the bound so far (SL053).
   *
   * @return the eviction count of this instance
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public long evictionCount() {
    lock.readLock().lock();
    try {
      return evictions;
    } finally {
      lock.readLock().unlock();
    }
  }

  /**
   * {@inheritDoc}
   *
   * <p>A new session at the bound evicts in the order of {@link SessionEvictionOrder}, or is
   * refused with {@value #CAPACITY_EXCEEDED_CODE} when only revoked records within their
   * retention are left (SL053).
   *
   * @throws IllegalStateException when the store is full of revoked records within their
   *     retention
   */
  @Override
  public void save(SessionRecord session) {
    requireNonNull(session, "session must not be null");
    boolean evicted;
    lock.writeLock().lock();
    try {
      evicted = makeRoomFor(session.sessionId());
      SessionRecord previous = sessions.put(session.sessionId(), session);
      count(previous, -1);
      count(session, 1);
    } finally {
      lock.writeLock().unlock();
    }
    if (evicted) {
      evictionWarnings.occurred(count -> HasLogger.staticLogger().warn("{}: the session store is"
              + " at its bound of {} records; for a new session the oldest expired record, or"
              + " else the oldest active record, was dropped - revoked records within their"
              + " retention are kept ({} eviction(s) so far)", EVICTED, maxEntries, count));
    }
  }

  /**
   * Makes room for {@code incoming}; the caller holds the write lock.
   *
   * @return whether a record was evicted
   */
  private boolean makeRoomFor(SessionId incoming) {
    if (sessions.size() < maxEntries || sessions.containsKey(incoming)) {
      return false;
    }
    Instant now = clock.instant();
    // SC110: a revocation whose session is past its absolute lifetime makes room as well
    SessionPolicy<?> policy = terminalRecords > 0
        ? SessionEvictionOrder.registeredPolicy().orElse(null)
        : null;
    if (terminalRecords > 0
        && evictFirst(record -> SessionEvictionOrder.isRetired(record, now, policy))) {
      return true;
    }
    if (evictFirst(record -> record.status() == SessionStatus.ACTIVE)) {
      return true;
    }
    refusalWarnings.occurred(count -> HasLogger.staticLogger().error("{}: the session store is"
            + " full of revoked sessions within their retention of {} or their absolute lifetime"
            + " ({} records); new sessions are refused until the first of them ends or the bound"
            + " is raised ({} refusal(s) so far)", CAPACITY_EXCEEDED_CODE,
        SessionEvictionOrder.REVOKED_RETENTION, maxEntries,
        count));
    throw new IllegalStateException(CAPACITY_EXCEEDED_CODE + ": " + maxEntries);
  }

  /** Evicts the oldest record {@code evictable} accepts; the caller holds the write lock. */
  private boolean evictFirst(Predicate<SessionRecord> evictable) {
    Iterator<SessionRecord> records = sessions.values().iterator();
    while (records.hasNext()) {
      SessionRecord record = records.next();
      if (evictable.test(record)) {
        records.remove();
        count(record, -1);
        evictions++;
        return true;
      }
    }
    return false;
  }

  /** Keeps {@link #terminalRecords} in step; the caller holds the write lock. */
  private void count(SessionRecord record, int delta) {
    if (record != null && record.status() != SessionStatus.ACTIVE) {
      terminalRecords += delta;
    }
  }

  @Override
  public Optional<SessionRecord> findById(SessionId sessionId) {
    requireNonNull(sessionId, "sessionId must not be null");
    lock.readLock().lock();
    try {
      return Optional.ofNullable(sessions.get(sessionId));
    } finally {
      lock.readLock().unlock();
    }
  }

  @Override
  public List<SessionRecord> findBySubject(TenantId tenant, SubjectId subjectId) {
    requireNonNull(tenant, "tenant must not be null");
    requireNonNull(subjectId, "subjectId must not be null");
    lock.readLock().lock();
    try {
      List<SessionRecord> result = new ArrayList<>();
      for (SessionRecord record : sessions.values()) {
        if (record.tenant().equals(tenant) && record.subjectId().equals(subjectId)) {
          result.add(record);
        }
      }
      return List.copyOf(result);
    } finally {
      lock.readLock().unlock();
    }
  }

  @Override
  public boolean delete(SessionId sessionId) {
    requireNonNull(sessionId, "sessionId must not be null");
    lock.writeLock().lock();
    try {
      SessionRecord removed = sessions.remove(sessionId);
      count(removed, -1);
      return removed != null;
    } finally {
      lock.writeLock().unlock();
    }
  }

  @Override
  public List<SessionRecord> findAll() {
    lock.readLock().lock();
    try {
      return List.copyOf(sessions.values());
    } finally {
      lock.readLock().unlock();
    }
  }

  @Override
  public List<SessionRecord> findByTenant(TenantId tenant) {
    requireNonNull(tenant, "tenant must not be null");
    lock.readLock().lock();
    try {
      List<SessionRecord> result = new ArrayList<>();
      for (SessionRecord record : sessions.values()) {
        if (record.tenant().equals(tenant)) {
          result.add(record);
        }
      }
      return List.copyOf(result);
    } finally {
      lock.readLock().unlock();
    }
  }
}
