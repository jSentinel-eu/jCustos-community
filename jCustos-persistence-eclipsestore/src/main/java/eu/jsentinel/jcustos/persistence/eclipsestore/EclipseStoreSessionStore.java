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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionEvictionOrder;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.SweepingSessionStore;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * Eclipse-Store-backed {@link SessionStore}.
 *
 * <p>JS-SEC-125 (CWE-770): a new session writes one segment of the table, an
 * update of a known session — the last-activity instant, a status change —
 * writes that session's slot. The store holds at most
 * {@link EclipseStoreJCustosStorage#maxEntries()} records.</p>
 *
 * <p>JS-SEC-131 (CWE-613): at the bound the records are not equally
 * expendable. A {@link SessionStatus#REVOKED} record is what tells every node
 * that the session is over; dropping it would bring the session back on every
 * node that has not seen the record before - after a restart, on a node
 * without the seen-memory of the adapter. A new session therefore makes room
 * in this order:</p>
 * <ol>
 *   <li>the oldest record that is {@link SessionStatus#EXPIRED}, or
 *       {@code REVOKED} for longer than {@link #REVOKED_RETENTION}, or - since 00.87.00
 *       (SC110) - {@code REVOKED} for longer than {@link SessionEvictionOrder#REVOKED_GRACE}
 *       once the registered session policy calls the session's absolute lifetime over;</li>
 *   <li>the oldest {@link SessionStatus#ACTIVE} record - the adapters treat a
 *       record that disappeared as a revocation, so the oldest session ends;</li>
 *   <li>none: a store full of revoked records within their retention refuses
 *       the new session with {@code persistence/session-store-capacity-exceeded}
 *       instead of forgetting a revocation.</li>
 * </ol>
 *
 * <p>The order is {@link SessionEvictionOrder}, shared with {@code InMemorySessionStore} since
 * 00.87.00 (SL053).</p>
 *
 * <p><strong>A quota per subject (SC110, CWE-770, since 00.87.00).</strong> One account holds
 * at most {@link #MAX_RECORDS_PER_SUBJECT} records per tenant. A new active session of an
 * account at its quota makes room among that account's own records, in the same order: its
 * oldest retired record, else its oldest active record - that session ends, as at the bound.
 * A revocation of the account within its retention is never evicted; an account whose quota is
 * full of such records is refused the new session with
 * {@code persistence/session-store-subject-quota-exceeded}, and every other account goes on
 * signing in. Until 00.87.00 one account could fill the whole store with its own records and,
 * by signing out everywhere, turn them into revocations that refused every new session for 30
 * days. A record that is not active - a revocation, an expiry - is never refused by the quota.
 * The records of an account are read from a transient index by account that the table keeps
 * beside its own and rebuilds on open, so a sign-in counts the account's own records and does
 * not walk the store (CWE-400); {@link #findBySubject} reads the same index.
 * {@code InMemorySessionStore} applies the same quota since 00.87.00 (RF08).</p>
 *
 * <p>Records carry no expiry of their own — wrap the store in a
 * {@code SweepingSessionStore} to retire stale and terminal records by
 * policy.</p>
 */
final class EclipseStoreSessionStore implements SessionStore, HasLogger {

  /**
   * How long a {@link SessionStatus#REVOKED} record is kept at the bound, counted from its
   * {@link SessionRecord#lastActivityAt()}: 30 days, the default terminal retention of
   * {@link SweepingSessionStore}. Within it the record is never evicted for a new session. The
   * anchor is the instant of the revocation: every shipped revocation writes it with
   * {@link SessionRecord#revokedAt(java.time.Instant)}, and the TOTP and WebAuthn step-up
   * handlers take it from their configurable clock since 00.87.00 (SL059, SC080).
   */
  static final Duration REVOKED_RETENTION = SessionEvictionOrder.REVOKED_RETENTION;

  /** Capacity namespace of the refusal code {@code persistence/session-store-capacity-exceeded}. */
  static final String CAPACITY_NAMESPACE = "persistence/session-store";

  /**
   * How many records one account (tenant and subject id) holds at most: 64 (SC110).
   *
   * @since 00.87.00
   */
  static final int MAX_RECORDS_PER_SUBJECT = 64;

  /** Refusal code of a new session of an account whose quota is full of revocations (SC110). */
  static final String SUBJECT_QUOTA_EXCEEDED_CODE =
      "persistence/session-store-subject-quota-exceeded";

  private final EclipseStoreJCustosStorage storage;
  private final int maxRecordsPerSubject;

  EclipseStoreSessionStore(EclipseStoreJCustosStorage storage) {
    this(storage, MAX_RECORDS_PER_SUBJECT);
  }

  /**
   * A view with a quota of its own per account (tests).
   *
   * @param storage              the storage
   * @param maxRecordsPerSubject records one account holds at most; at least 1
   */
  EclipseStoreSessionStore(EclipseStoreJCustosStorage storage, int maxRecordsPerSubject) {
    this.storage = storage;
    this.maxRecordsPerSubject = CapacityBound.requirePositiveCapacity(maxRecordsPerSubject);
  }

  /**
   * Two stores are equal when they are views onto the same storage: {@link
   * EclipseStoreJCustosStorage#sessionStore()} returns a new view on every call, and the
   * process-global Vaadin holders accept an equal store again instead of refusing it as a
   * conflicting configuration (ER43, since 00.87.00).
   */
  @Override
  public boolean equals(Object other) {
    return other instanceof EclipseStoreSessionStore that && that.storage == storage
        && that.maxRecordsPerSubject == maxRecordsPerSubject;
  }

  @Override
  public int hashCode() {
    return System.identityHashCode(storage);
  }

  /**
   * {@inheritDoc}
   *
   * <p>SL196: should the storage fail to write, an active record - a new session or a refresh
   * of one - is taken back, so the session does not exist in this process either; a record that
   * is no longer active - a revocation or an expiry - keeps its effect in this process and is
   * written with the next successful write.
   */
  @Override
  public void save(SessionRecord session) {
    requireNonNull(session, "session must not be null");
    Runnable store = () -> {
      StoredTable<SessionId, SessionRecord> sessions = storage.tables().sessions;
      if (session.status() == SessionStatus.ACTIVE && !sessions.containsKey(session.sessionId())) {
        makeRoomInQuotaOf(sessions, session);
      }
      makeRoomFor(sessions, session.sessionId());
      sessions.put(session.sessionId(), session);
    };
    if (session.status() == SessionStatus.ACTIVE) {
      storage.update(store);
    } else {
      storage.updateRestriction(store);
    }
  }

  /**
   * JS-SEC-131 (CWE-613): makes room for {@code incoming} without dropping a revocation; throws
   * when only revoked records within their retention are left. The caller holds the write lock.
   */
  private void makeRoomFor(StoredTable<SessionId, SessionRecord> sessions, SessionId incoming) {
    int maxEntries = storage.maxEntries();
    if (sessions.hasRoomFor(incoming, maxEntries)) {
      return;
    }
    Instant now = storage.now();
    SessionPolicy<?> policy = SessionEvictionOrder.registeredPolicy().orElse(null);
    int evicted = sessions.evictEldest(incoming, maxEntries,
        record -> SessionEvictionOrder.isRetired(record, now, policy));
    evicted += sessions.evictEldest(incoming, maxEntries, record -> record.status() == SessionStatus.ACTIVE);
    sessions.recordEvictions(evicted);
    if (evicted > 0 && sessions.evictionLogDue()) {
      logger().warn("persistence/session-store-capacity: the session store is at its bound of {}"
          + " records; for every new session the oldest expired record, or else the oldest active"
          + " record, is dropped - revoked records are kept", maxEntries);
    }
    if (!sessions.hasRoomFor(incoming, maxEntries)) {
      if (sessions.recordRefusal()) {
        logger().error("persistence/session-store-capacity: the session store is full of revoked"
            + " sessions within their retention of {} or their absolute lifetime ({} records); new"
            + " sessions are refused until the first of them ends or the bound is raised",
            REVOKED_RETENTION, maxEntries);
      }
      throw new IllegalStateException(
          CapacityBound.capacityExceededCode(CAPACITY_NAMESPACE) + ": " + maxEntries);
    }
  }

  /**
   * The account of a record, the group of the transient index by account of the session table
   * (SC110): tenant and subject id.
   *
   * @param record the record
   * @return the account
   */
  static Account accountOf(SessionRecord record) {
    return new Account(record.tenant(), record.subjectId());
  }

  /**
   * An account of the session table: tenant and subject id (SC110).
   *
   * @param tenant    the tenant
   * @param subjectId the subject id
   */
  record Account(TenantId tenant, SubjectId subjectId) {
  }

  /**
   * SC110 (CWE-770): keeps the account of {@code incoming}, a new active session, within its
   * quota - evicts the account's oldest retired record, else its oldest active record; throws
   * {@value #SUBJECT_QUOTA_EXCEEDED_CODE} when the quota holds revocations within their
   * retention only. The caller holds the write lock.
   */
  private void makeRoomInQuotaOf(StoredTable<SessionId, SessionRecord> sessions,
                                 SessionRecord incoming) {
    List<SessionRecord> own = sessions.valuesInGroup(accountOf(incoming));
    if (own.size() < maxRecordsPerSubject) {
      return;
    }
    SessionRecord firstActive = null;
    List<SessionRecord> terminal = new ArrayList<>();
    for (SessionRecord record : own) {
      if (record.status() != SessionStatus.ACTIVE) {
        terminal.add(record);
      } else if (firstActive == null) {
        firstActive = record;
      }
    }
    Instant now = storage.now();
    SessionPolicy<?> policy = terminal.isEmpty()
        ? null
        : SessionEvictionOrder.registeredPolicy().orElse(null);
    SessionRecord evict = terminal.stream()
        .filter(record -> SessionEvictionOrder.isRetired(record, now, policy))
        .findFirst()
        .orElse(firstActive);
    if (evict != null) {
      sessions.remove(evict.sessionId());
      sessions.recordEvictions(1);
      if (sessions.evictionLogDue()) {
        logger().warn("persistence/session-store-capacity: an account reached its quota of {}"
            + " session records; for its new session its oldest expired record, or else its"
            + " oldest active record, is dropped - revoked records are kept", maxRecordsPerSubject);
      }
      return;
    }
    if (sessions.recordRefusal()) {
      logger().error("{}: an account holds {} revoked sessions within their retention; its new"
          + " sessions are refused until the first of them ends, other accounts are not affected",
          SUBJECT_QUOTA_EXCEEDED_CODE, maxRecordsPerSubject);
    }
    throw new IllegalStateException(SUBJECT_QUOTA_EXCEEDED_CODE + ": " + maxRecordsPerSubject);
  }

  /**
   * @return {@code true} for a record that may make room before any active one: expired, or
   *     revoked longer than {@link #REVOKED_RETENTION} ago (the rule without a session policy)
   */
  static boolean isRetired(SessionRecord record, Instant now) {
    // SL053: the rule lives in jCustos-core and is shared with InMemorySessionStore
    return SessionEvictionOrder.isRetired(record, now);
  }

  @Override
  public Optional<SessionRecord> findById(SessionId sessionId) {
    requireNonNull(sessionId, "sessionId must not be null");
    return storage.read(() -> Optional.ofNullable(storage.tables().sessions.get(sessionId)));
  }

  @Override
  public List<SessionRecord> findBySubject(TenantId tenant, SubjectId subjectId) {
    requireNonNull(tenant, "tenant must not be null");
    requireNonNull(subjectId, "subjectId must not be null");
    // SC110: the transient index by account, in the iteration order of the table
    return storage.read(() -> List.copyOf(
        storage.tables().sessions.valuesInGroup(new Account(tenant, subjectId))));
  }

  @Override
  public boolean delete(SessionId sessionId) {
    requireNonNull(sessionId, "sessionId must not be null");
    return storage.writeRestriction(() -> storage.tables().sessions.remove(sessionId) != null);
  }

  @Override
  public List<SessionRecord> findByTenant(TenantId tenant) {
    requireNonNull(tenant, "tenant must not be null");
    return storage.read(() -> {
      List<SessionRecord> result = new ArrayList<>();
      for (SessionRecord record : storage.tables().sessions.values()) {
        if (record.tenant().equals(tenant)) {
          result.add(record);
        }
      }
      return List.copyOf(result);
    });
  }

  @Override
  public List<SessionRecord> findAll() {
    return storage.read(() -> {
      List<SessionRecord> result = new ArrayList<>(storage.tables().sessions.size());
      storage.tables().sessions.values().forEach(result::add);
      return List.copyOf(result);
    });
  }
}
