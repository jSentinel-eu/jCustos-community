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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.util.CapacityBound;
import org.slf4j.Logger;

import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

import static java.util.Objects.requireNonNull;

/**
 * In-memory {@link RefreshTokenStore} backed by a {@link ConcurrentHashMap}
 * keyed on the token hash. Reads are lock-free; every mutation runs under one
 * lock, because a rotation touches two records and a subject-wide revocation
 * touches many — per-key atomicity is not enough to keep a revocation from
 * slipping between the claim of a token and the storing of its successor
 * (JS-SEC-129, CWE-367).
 *
 * <h2>Bounds (SB05, CWE-770)</h2>
 * <p>The store holds at most {@code maxEntries} records -
 * {@link CapacityBound#DEFAULT_MAX_ENTRIES} unless the constructor says
 * otherwise, the bound of the Eclipse-Store store. Every rotation keeps the
 * consumed record as the replay anchor of {@link TokenService#rotate} and adds
 * its successor, so the store grows by one record per rotation; until 00.84.30
 * it had no bound, and one refresh token rotated in a loop grew the heap
 * without limit.</p>
 *
 * <p>When a new record would exceed the bound, expired records go first; if
 * none is expired the record stored first is dropped. Overwriting a record that
 * is already held - a claim, a revocation or a rotation mark - never evicts and
 * keeps its place in the order. Evictions are logged as
 * {@code authentication/refresh-token-store-capacity} for the first one and
 * then once per {@value #EVICTIONS_PER_LOG_LINE}. A dropped record has two
 * consequences:</p>
 * <ul>
 *   <li>a dropped active record means that its holder has to sign in
 *       again;</li>
 *   <li>a dropped record that was rotated and has not expired is a lost
 *       replay anchor: a replay of that token is refused as unknown instead of
 *       being recognised as a replay, and its successors are not revoked.
 *       Every such eviction is counted and logged as
 *       {@code authentication/refresh-token-replay-anchor-evicted} for the
 *       first one and then once per {@value #ANCHOR_EVICTIONS_PER_LOG_LINE}.
 *       Raise the bound or shorten the refresh-token lifetime when it
 *       appears.</li>
 * </ul>
 *
 * <p>Every record stored under a new key - by {@link #save},
 * {@link #saveUnlessInvalidated} or as the successor of {@link #rotate}, the
 * only operations that let the store grow - first removes up to
 * {@value #OPPORTUNISTIC_PURGE_LIMIT} expired records from the head of the
 * insertion order, so the store sheds expired records without a scheduled
 * {@link #purgeExpired(Instant)}. Records stored with one lifetime expire in
 * insertion order; the refresh-token lifetime of {@link TokenService}
 * therefore decides how long a replay anchor stays. {@link #purgeExpired}
 * remains a full pass under the lock.</p>
 *
 * <p>The "invalid before" marks of
 * {@link #deleteBySubject(TenantId, SubjectId, Instant)} are one entry per
 * subject that was ever revoked wholesale and are not bounded: a dropped mark
 * would let a token from an overtaken operation through.</p>
 */
@ExperimentalJCustosApi
public final class InMemoryRefreshTokenStore implements RefreshTokenStore, HasLogger {

  /** One capacity warning for the first eviction and for every further block of this many. */
  static final long EVICTIONS_PER_LOG_LINE = BoundedTokenTable.EVICTIONS_PER_LOG_LINE;

  /** One anchor warning for the first evicted replay anchor and for every further block of this many. */
  static final long ANCHOR_EVICTIONS_PER_LOG_LINE = 1_000;

  /** The most expired records one mutation removes from the head of the insertion order. */
  static final int OPPORTUNISTIC_PURGE_LIMIT = 8;

  private final int maxEntries;
  private final Logger logger;
  private final BoundedTokenTable<RefreshTokenRecord> tokens =
      new BoundedTokenTable<>(RefreshTokenRecord::expiresAt);
  /**
   * (tenant, subject) → instant before which the subject's tokens are invalid
   * (JS-SEC-129). One entry per subject that was ever revoked wholesale, so
   * the map is bounded by the number of subjects.
   */
  private final ConcurrentHashMap<SubjectScope, Instant> invalidBefore =
      new ConcurrentHashMap<>();
  /** Key of the invalidation mark. */
  private record SubjectScope(TenantId tenant, SubjectId subjectId) {
  }

  /** Serialises every mutation; see the class comment. */
  private final ReentrantLock mutation = new ReentrantLock();

  /** Rotated, unexpired records evicted at the bound; guarded by {@link #mutation}. */
  private long replayAnchorsEvicted;

  /** Creates an empty store bounded at {@link CapacityBound#DEFAULT_MAX_ENTRIES} records. */
  public InMemoryRefreshTokenStore() {
    this(CapacityBound.DEFAULT_MAX_ENTRIES);
  }

  /**
   * Creates an empty store with an explicit bound (SB05, CWE-770).
   *
   * @param maxEntries upper bound on the records held, active and rotated
   *                   alike; at least 1
   * @throws IllegalArgumentException if {@code maxEntries < 1}
   * @since 00.84.30
   */
  public InMemoryRefreshTokenStore(int maxEntries) {
    this(maxEntries, null);
  }

  /**
   * Package-visible for tests: a store that logs to {@code logger}.
   *
   * @param maxEntries upper bound on the records held; at least 1
   * @param logger     logger for the capacity warnings; {@code null} uses the
   *                   class logger
   */
  InMemoryRefreshTokenStore(int maxEntries, Logger logger) {
    this.maxEntries = CapacityBound.requirePositiveCapacity(maxEntries);
    this.logger = logger;
  }

  @Override
  public Logger logger() {
    return logger != null ? logger : HasLogger.super.logger();
  }

  @Override
  public Optional<RefreshTokenRecord> findByHash(String tokenHash) {
    requireNonBlank(tokenHash, "tokenHash");
    return Optional.ofNullable(tokens.get(tokenHash));
  }

  @Override
  public void save(RefreshTokenRecord record) {
    requireNonNull(record, "record must not be null");
    mutation.lock();
    try {
      putNew(record, record.createdAt());
    } finally {
      mutation.unlock();
    }
  }

  @Override
  public boolean saveUnlessInvalidated(RefreshTokenRecord record) {
    requireNonNull(record, "record must not be null");
    mutation.lock();
    try {
      if (isInvalidated(record)) {
        return false;
      }
      putNew(record, record.createdAt());
      return true;
    } finally {
      mutation.unlock();
    }
  }

  @Override
  public boolean rotate(String oldHash, RefreshTokenRecord successor, Instant now) {
    requireNonBlank(oldHash, "oldHash");
    requireNonNull(successor, "successor must not be null");
    requireNonNull(now, "now must not be null");
    if (oldHash.equals(successor.tokenHash())) {
      throw new IllegalArgumentException("successor must not reuse the old hash");
    }
    // JS-SEC-129 (CWE-367): claim and successor in one critical section. The
    // claim looks at the record as it is NOW — revoked, replaced, expired or
    // deleted in the meantime all refuse it.
    mutation.lock();
    try {
      RefreshTokenRecord prev = tokens.get(oldHash);
      if (prev == null || !prev.isActive(now) || isInvalidated(successor)) {
        return false;
      }
      // the claim first: an overwrite keeps its place and never evicts, so
      // making room for the successor judges the claimed record as an anchor
      tokens.put(oldHash, prev.withReplacedBy(successor.tokenHash()));
      putNew(successor, now);
      return true;
    } finally {
      mutation.unlock();
    }
  }

  /**
   * Caller holds {@link #mutation}. A record created at the instant of the mark
   * is not invalidated - see {@link RefreshTokenStore#saveUnlessInvalidated}.
   */
  private boolean isInvalidated(RefreshTokenRecord record) {
    Instant mark = invalidBefore.get(
        new SubjectScope(record.tenant(), record.subjectId()));
    return mark != null && record.createdAt().isBefore(mark);
  }

  @Override
  public boolean markReplaced(String oldHash, String newHash, Instant at) {
    requireNonBlank(oldHash, "oldHash");
    requireNonBlank(newHash, "newHash");
    requireNonNull(at, "at must not be null");
    mutation.lock();
    try {
      RefreshTokenRecord prev = tokens.get(oldHash);
      if (prev == null || prev.isReplaced()) {
        return false;
      }
      tokens.put(oldHash, prev.withReplacedBy(newHash));
      return true;
    } finally {
      mutation.unlock();
    }
  }

  @Override
  public boolean markRevoked(String tokenHash, Instant at) {
    requireNonBlank(tokenHash, "tokenHash");
    requireNonNull(at, "at must not be null");
    mutation.lock();
    try {
      RefreshTokenRecord prev = tokens.get(tokenHash);
      if (prev == null || prev.isRevoked()) {
        return false;
      }
      tokens.put(tokenHash, prev.withRevokedAt(at));
      return true;
    } finally {
      mutation.unlock();
    }
  }

  @Override
  public int deleteBySubject(TenantId tenant, SubjectId subjectId) {
    requireNonNull(tenant, "tenant must not be null");
    requireNonNull(subjectId, "subjectId must not be null");
    mutation.lock();
    try {
      return removeBySubject(tenant, subjectId);
    } finally {
      mutation.unlock();
    }
  }

  @Override
  public int deleteBySubject(TenantId tenant, SubjectId subjectId, Instant invalidBefore) {
    requireNonNull(tenant, "tenant must not be null");
    requireNonNull(subjectId, "subjectId must not be null");
    requireNonNull(invalidBefore, "invalidBefore must not be null");
    // JS-SEC-129 (CWE-613): deletion and mark under the same lock as rotate and
    // saveUnlessInvalidated, so an operation that read its clock earlier cannot
    // store a token for this subject afterwards.
    mutation.lock();
    try {
      this.invalidBefore.merge(new SubjectScope(tenant, subjectId), invalidBefore,
          (known, candidate) -> candidate.isAfter(known) ? candidate : known);
      return removeBySubject(tenant, subjectId);
    } finally {
      mutation.unlock();
    }
  }

  /** Caller holds {@link #mutation}. */
  private int removeBySubject(TenantId tenant, SubjectId subjectId) {
    return tokens.removeIf(record ->
        record.tenant().equals(tenant) && record.subjectId().equals(subjectId));
  }

  /**
   * {@inheritDoc}
   *
   * <p>A full pass under the mutation lock; the store also removes a few
   * expired records on every mutation (see the class comment), so a scheduled
   * purge is a supplement, not a precondition of the bound.</p>
   */
  @Override
  public int purgeExpired(Instant now) {
    requireNonNull(now, "now must not be null");
    mutation.lock();
    try {
      return tokens.removeIf(record -> record.isExpired(now));
    } finally {
      mutation.unlock();
    }
  }

  /** Package-visible for tests: number of records held (SB05 bound). */
  int size() {
    mutation.lock();
    try {
      return tokens.size();
    } finally {
      mutation.unlock();
    }
  }

  /** Package-visible for tests: the bound of this store. */
  int maxEntries() {
    return maxEntries;
  }

  /** Package-visible for tests: rotated, unexpired records evicted at the bound so far. */
  long replayAnchorsEvicted() {
    mutation.lock();
    try {
      return replayAnchorsEvicted;
    } finally {
      mutation.unlock();
    }
  }

  /**
   * Caller holds {@link #mutation}. Stores a record under a new key: sheds a
   * few expired records, then makes room at the bound, counting and reporting
   * every evicted replay anchor (SB05, CWE-770, CWE-294).
   */
  private void putNew(RefreshTokenRecord record, Instant now) {
    tokens.pruneExpiredHead(now, OPPORTUNISTIC_PURGE_LIMIT);
    long anchorsBefore = replayAnchorsEvicted;
    boolean capacityLogDue = tokens.makeRoomFor(record.tokenHash(), maxEntries, now, victim -> {
      if (victim.isReplaced() && !victim.isExpired(now)) {
        replayAnchorsEvicted++;
      }
    });
    if (capacityLogDue) {
      logger().warn("authentication/refresh-token-store-capacity: the refresh-token store is at"
          + " its bound of {} records; the oldest record is dropped for every new token", maxEntries);
    }
    if (replayAnchorsEvicted > anchorsBefore
        && (anchorsBefore == 0 || anchorsBefore / ANCHOR_EVICTIONS_PER_LOG_LINE
            != replayAnchorsEvicted / ANCHOR_EVICTIONS_PER_LOG_LINE)) {
      logger().warn("authentication/refresh-token-replay-anchor-evicted: the refresh-token store"
          + " is at its bound of {} records and dropped a rotated token that has not expired"
          + " ({} so far); a replay of such a token is refused as unknown instead of revoking"
          + " its successors. Raise the bound or shorten the refresh-token lifetime.",
          maxEntries, replayAnchorsEvicted);
    }
    tokens.put(record.tokenHash(), record);
  }

  private static void requireNonBlank(String value, String name) {
    if (value == null || value.isBlank()) {
      throw new IllegalArgumentException(name + " must not be blank");
    }
  }
}
