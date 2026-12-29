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
import java.util.HashMap;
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
 * <p><strong>A quota per account (RF08, completes SL053 and SC110, CWE-770, since
 * 00.87.00).</strong> One account - tenant and subject id - holds at most
 * {@code maxRecordsPerSubject} records ({@value #DEFAULT_MAX_RECORDS_PER_SUBJECT} by default,
 * as in the Eclipse-Store adapter). A new active session of an account at its quota makes room
 * among that account's own records, in the order of {@link SessionEvictionOrder}: its oldest
 * retired record, else its oldest active record - that session ends, as at the bound. A
 * revocation of the account within its retention is never evicted; an account whose quota is
 * full of such records is refused the new session with an {@link IllegalStateException}
 * carrying the code {@value #SUBJECT_QUOTA_EXCEEDED_CODE}, and every other account goes on
 * signing in. A record that is not active - a revocation, an expiry - is never refused by the
 * quota, and an update of a known session never evicts. Until the quota one account that
 * signed in as often as the bound evicted the active sessions of every other account and, by
 * signing out everywhere, turned the store into revocations that refused every new session
 * of every account. The records of an account are kept in an index by account beside the
 * store, so the quota counts the account's own records instead of walking the store, and
 * {@link #findBySubject(TenantId, SubjectId)} reads the same index.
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

  /**
   * How many records one account (tenant and subject id) holds at most by default: 64, the
   * quota of the Eclipse-Store adapter (RF08, SC110-D1).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int DEFAULT_MAX_RECORDS_PER_SUBJECT = 64;

  /**
   * Code of the refusal of a new session of an account whose quota is full of revocations
   * within their retention (RF08).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String SUBJECT_QUOTA_EXCEEDED_CODE =
      CAPACITY_NAMESPACE + "-subject-quota-exceeded";

  private final Map<SessionId, SessionRecord> sessions = new LinkedHashMap<>();
  /** The records of {@link #sessions} by account, in insertion order; guarded like it (RF08). */
  private final Map<Account, Map<SessionId, SessionRecord>> byAccount = new HashMap<>();
  private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
  private final int maxEntries;
  private final int maxRecordsPerSubject;
  private final Clock clock;
  /** Records that are not {@code ACTIVE}; guarded by the write lock. */
  private int terminalRecords;
  /** Guarded by the write lock. */
  private long evictions;
  private final RateLimitedWarning evictionWarnings =
      new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);
  private final RateLimitedWarning refusalWarnings =
      new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);
  private final RateLimitedWarning quotaEvictionWarnings =
      new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);
  private final RateLimitedWarning quotaRefusalWarnings =
      new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);

  /** An account of the store: tenant and subject id (RF08). */
  private record Account(TenantId tenant, SubjectId subjectId) {

    static Account of(SessionRecord record) {
      return new Account(record.tenant(), record.subjectId());
    }
  }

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
    this(maxEntries, DEFAULT_MAX_RECORDS_PER_SUBJECT, clock);
  }

  /**
   * Creates an empty store bounded to {@code maxEntries} records in all and to
   * {@code maxRecordsPerSubject} records per account (tenant and subject id), judging the
   * retention of revoked records by {@code clock} (RF08).
   *
   * @param maxEntries           the bound; positive
   * @param maxRecordsPerSubject the quota of one account; positive
   * @param clock                the time source of the eviction order; non-null
   * @throws IllegalArgumentException when {@code maxEntries} or {@code maxRecordsPerSubject} is
   *     not positive
   * @since 00.87.00
   */
  public InMemorySessionStore(int maxEntries, int maxRecordsPerSubject, Clock clock) {
    this.maxEntries = CapacityBound.requirePositiveCapacity(maxEntries);
    this.maxRecordsPerSubject = CapacityBound.requirePositiveCapacity(maxRecordsPerSubject);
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
   * The quota of one account (RF08).
   *
   * @return the maximum number of records of one tenant and subject id
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public int maxRecordsPerSubject() {
    return maxRecordsPerSubject;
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
   * <p>A new active session of an account at its quota evicts among that account's records,
   * or is refused with {@value #SUBJECT_QUOTA_EXCEEDED_CODE} when only its revocations within
   * their retention are left (RF08). A new session at the bound evicts in the order of
   * {@link SessionEvictionOrder}, or is refused with {@value #CAPACITY_EXCEEDED_CODE} when only
   * revoked records within their retention are left (SL053).
   *
   * @throws IllegalStateException when the account's quota or the store is full of revoked
   *     records within their retention
   */
  @Override
  public void save(SessionRecord session) {
    requireNonNull(session, "session must not be null");
    boolean evictedByQuota = false;
    boolean evicted;
    lock.writeLock().lock();
    try {
      if (session.status() == SessionStatus.ACTIVE && !sessions.containsKey(session.sessionId())) {
        evictedByQuota = makeRoomInQuotaOf(session);
      }
      evicted = makeRoomFor(session.sessionId());
      SessionRecord previous = sessions.put(session.sessionId(), session);
      if (previous != null && !Account.of(previous).equals(Account.of(session))) {
        // an update keeps its place in the index, as in the store; a moved record leaves its
        // former account
        unindex(previous);
      }
      byAccount.computeIfAbsent(Account.of(session), account -> new LinkedHashMap<>())
          .put(session.sessionId(), session);
      count(previous, -1);
      count(session, 1);
    } finally {
      lock.writeLock().unlock();
    }
    if (evictedByQuota) {
      quotaEvictionWarnings.occurred(count -> HasLogger.staticLogger().warn("{}: an account"
              + " reached its quota of {} session records; for its new session its oldest expired"
              + " record, or else its oldest active record, was dropped - revoked records within"
              + " their retention are kept ({} eviction(s) so far)", EVICTED, maxRecordsPerSubject,
          count));
    }
    if (evicted) {
      evictionWarnings.occurred(count -> HasLogger.staticLogger().warn("{}: the session store is"
              + " at its bound of {} records; for a new session the oldest expired record, or"
              + " else the oldest active record, was dropped - revoked records within their"
              + " retention are kept ({} eviction(s) so far)", EVICTED, maxEntries, count));
    }
  }

  /**
   * RF08 (CWE-770): keeps the account of {@code incoming}, a new active session, within its
   * quota - evicts the account's oldest retired record, else its oldest active record; throws
   * {@value #SUBJECT_QUOTA_EXCEEDED_CODE} when the quota holds revocations within their
   * retention only. The caller holds the write lock.
   *
   * @return whether a record was evicted
   */
  private boolean makeRoomInQuotaOf(SessionRecord incoming) {
    Map<SessionId, SessionRecord> own = byAccount.get(Account.of(incoming));
    if (own == null || own.size() < maxRecordsPerSubject) {
      return false;
    }
    SessionRecord firstActive = null;
    List<SessionRecord> terminal = new ArrayList<>();
    for (SessionRecord record : own.values()) {
      if (record.status() != SessionStatus.ACTIVE) {
        terminal.add(record);
      } else if (firstActive == null) {
        firstActive = record;
      }
    }
    Instant now = clock.instant();
    SessionPolicy<?> policy = terminal.isEmpty()
        ? null
        : SessionEvictionOrder.registeredPolicy().orElse(null);
    SessionRecord evict = terminal.stream()
        .filter(record -> SessionEvictionOrder.isRetired(record, now, policy))
        .findFirst()
        .orElse(firstActive);
    if (evict != null) {
      sessions.remove(evict.sessionId());
      unindex(evict);
      count(evict, -1);
      evictions++;
      return true;
    }
    quotaRefusalWarnings.occurred(count -> HasLogger.staticLogger().error("{}: an account holds"
            + " {} revoked sessions within their retention of {} or their absolute lifetime; its"
            + " new sessions are refused until the first of them ends, other accounts are not"
            + " affected ({} refusal(s) so far)", SUBJECT_QUOTA_EXCEEDED_CODE, maxRecordsPerSubject,
        SessionEvictionOrder.REVOKED_RETENTION, count));
    throw new IllegalStateException(SUBJECT_QUOTA_EXCEEDED_CODE + ": " + maxRecordsPerSubject);
  }

  /** Removes {@code record} from the index by account; the caller holds the write lock. */
  private void unindex(SessionRecord record) {
    Account account = Account.of(record);
    Map<SessionId, SessionRecord> own = byAccount.get(account);
    if (own != null) {
      own.remove(record.sessionId());
      if (own.isEmpty()) {
        byAccount.remove(account);
      }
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
        unindex(record);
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
      // RF08: the index by account keeps the insertion order of the store
      Map<SessionId, SessionRecord> own = byAccount.get(new Account(tenant, subjectId));
      return own == null ? List.of() : List.copyOf(own.values());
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
      if (removed != null) {
        unindex(removed);
      }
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
