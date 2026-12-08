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
package eu.jsentinel.jcustos.logout;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;

import java.time.Clock;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import static java.util.Objects.requireNonNull;

/**
 * {@link SubjectSessionRegistry} that stores its
 * (subject, sessionId) associations as full
 * {@link SessionRecord}s in a {@link SessionStore}.
 * <p>
 * The registry contract is narrower than what
 * {@code SessionStore} can represent — it does not track
 * {@code createdAt} / {@code lastActivityAt} / status — so this
 * adapter fills the missing fields with sensible defaults at
 * {@link #register(SubjectId, String) register} time:
 * timestamps from the supplied clock,
 * {@link JCustosVersion#INITIAL} (or the subject's current
 * value when a {@link JCustosVersionStore} is supplied), status
 * {@link SessionStatus#ACTIVE}. Calling
 * {@link #register(SubjectId, String) register} again for an
 * existing session id refreshes the {@code lastActivityAt} via
 * upsert (idempotent in observable effect, as the contract
 * requires).
 *
 * <p><strong>A revoked id stays revoked (JS-SEC-131, CWE-613).</strong>
 * {@code register} never turns a {@link SessionStatus#REVOKED} record back
 * into an {@code ACTIVE} one: the record is what tells every node that the
 * session is over, and a request of the revoked session that registers its
 * id again would otherwise undo the revocation. Such a call leaves the
 * record as it is and logs a warning; the adapters end the session on its
 * next request. The mutating methods are serialised on the registry, so two
 * registrations of one id cannot interleave. {@link SessionStore} offers no
 * conditional write, though: a writer that bypasses this registry and marks
 * the record {@code REVOKED} between the read and the write of a refresh can
 * still be overwritten by it.
 *
 * <p><strong>Ending a session is a revocation by status (SB26, SB29, CWE-613).</strong>
 * {@link #unregister(SubjectId, String) unregister} and
 * {@link #clearAll(SubjectId) clearAll} never delete a record: they mark it
 * {@link SessionStatus#REVOKED}, move its {@code lastActivityAt} to the instant of the call
 * and leave a record that is already {@code REVOKED} untouched. The record stays in the store
 * until the retention sweep of a
 * {@link eu.jsentinel.jcustos.session.SweepingSessionStore SweepingSessionStore} removes it
 * (30 days by default), so every node refuses the session, including one that never saw it,
 * and administration views over {@link SessionStore#findAll()} show it as {@code REVOKED}.
 * Without such a sweep the terminal records accumulate; run the store with one.
 *
 * <p>Bound to one {@link TenantId} at construction. Multi-tenant
 * deployments instantiate one registry per tenant.
 *
 * <p>For Phase 4c (JCustosVersionCheck-driven session refresh),
 * pass a {@link JCustosVersionStore} so each fresh session
 * captures the subject's current security version as its
 * {@link SessionRecord#securityVersionAtLogin() snapshot}.
 * Without one, every snapshot defaults to
 * {@link JCustosVersion#INITIAL} — fine for adapters that don't
 * enforce drift but useless for the Vaadin/REST drift interceptors.
 */
@ExperimentalJCustosApi
public final class StoreBackedSubjectSessionRegistry implements SubjectSessionRegistry {

  private final SessionStore store;
  private final TenantId tenant;
  private final Clock clock;
  private final JCustosVersionStore versionStore;

  /**
   * Builds a registry bound to {@link TenantId#DEFAULT} using a
   * system clock and no version-store integration — every new
   * session is recorded with {@link JCustosVersion#INITIAL}.
   *
   * @param store backing session store; non-null
   */
  public StoreBackedSubjectSessionRegistry(SessionStore store) {
    this(store, TenantId.DEFAULT, Clock.systemUTC(), null);
  }

  /**
   * Version-store-free constructor.
   *
   * @param store  backing session store; non-null
   * @param tenant tenant scope; {@code null} becomes
   *               {@link TenantId#DEFAULT}
   * @param clock  time source; non-null
   */
  public StoreBackedSubjectSessionRegistry(SessionStore store,
                                           TenantId tenant,
                                           Clock clock) {
    this(store, tenant, clock, null);
  }

  /**
   * Full constructor.
   *
   * @param store        backing session store; non-null
   * @param tenant       tenant scope; {@code null} becomes
   *                     {@link TenantId#DEFAULT}
   * @param clock        time source; non-null
   * @param versionStore optional version store consulted at
   *                     register-time to capture the subject's
   *                     current {@link JCustosVersion} as the
   *                     session snapshot; {@code null} falls back
   *                     to {@link JCustosVersion#INITIAL}
   */
  public StoreBackedSubjectSessionRegistry(SessionStore store,
                                           TenantId tenant,
                                           Clock clock,
                                           JCustosVersionStore versionStore) {
    this.store = requireNonNull(store, "store must not be null");
    this.tenant = tenant == null ? TenantId.DEFAULT : tenant;
    this.clock = requireNonNull(clock, "clock must not be null");
    this.versionStore = versionStore;
  }

  @Override
  public synchronized void register(SubjectId subjectId, String sessionId) {
    requireNonNull(subjectId, "subjectId must not be null");
    SessionId sid = sessionIdFrom(sessionId);
    java.time.Instant now = clock.instant();
    SessionRecord existing = store.findById(sid).orElse(null);
    if (existing != null && existing.status() == SessionStatus.REVOKED) {
      // JS-SEC-131 (CWE-613): a revocation is final for the id. Replacing the record would
      // revive the session on every node that consults the store.
      HasLogger.staticLogger().warn("Session registry: session {} is revoked; the registration is"
          + " ignored and the record stays REVOKED", SessionRef.of(sessionId));
      return;
    }
    // JS-SEC-075 (CWE-613 / CWE-384): refresh only a record that is still this
    // subject's live session. A record bound to another subject (the container
    // reused the id) or one that is EXPIRED is replaced by a fresh ACTIVE record
    // with the new subject's own version snapshot — otherwise clearAll(A) would
    // end B's session, sessionsOf(B) would not know it and drift detection would
    // compare B against A's snapshot.
    SessionRecord record = existing != null
        && existing.subjectId().equals(subjectId)
        && existing.status().isActive()
        ? existing.withLastActivityAt(now)
        : new SessionRecord(sid, subjectId, tenant, now, now,
            snapshotVersionFor(subjectId), SessionStatus.ACTIVE);
    store.save(record);
  }

  private JCustosVersion snapshotVersionFor(SubjectId subjectId) {
    if (versionStore == null) {
      return JCustosVersion.INITIAL;
    }
    return versionStore.current(new JCustosVersionKey(tenant, subjectId));
  }

  /**
   * Ends one session of the subject by status: its record is kept with the status
   * {@link SessionStatus#REVOKED} and its {@link SessionRecord#lastActivityAt() last activity}
   * moved to the instant of the call, which anchors the retention of the terminal record.
   *
   * <p><strong>A revocation is a record, not a deletion (SB29, CWE-613).</strong> Until
   * 00.84.30 the record was deleted, an already {@code REVOKED} one included. A missing
   * record ends a session only on a node that saw the record on an earlier request, and a
   * later {@link #register(SubjectId, String) register} of the id wrote a fresh
   * {@code ACTIVE} record. A record that is already {@code REVOKED} is left exactly as it is,
   * {@code lastActivityAt} included. A record of another subject, or an unknown id, is not
   * touched. The record is removed by the retention sweep of a
   * {@link eu.jsentinel.jcustos.session.SweepingSessionStore SweepingSessionStore}, never
   * here.
   *
   * @param subjectId the subject the session belongs to; non-null
   * @param sessionId the session id; non-blank
   */
  @Override
  public synchronized void unregister(SubjectId subjectId, String sessionId) {
    requireNonNull(subjectId, "subjectId must not be null");
    SessionId sid = sessionIdFrom(sessionId);
    store.findById(sid).ifPresent(record -> {
      if (record.subjectId().equals(subjectId) && record.status() != SessionStatus.REVOKED) {
        store.save(revoked(record, clock.instant()));
      }
    });
  }

  @Override
  public Collection<String> sessionsOf(SubjectId subjectId) {
    requireNonNull(subjectId, "subjectId must not be null");
    List<SessionRecord> records = store.findBySubject(tenant, subjectId);
    List<String> ids = new ArrayList<>(records.size());
    for (SessionRecord record : records) {
      if (record.status().isActive()) {
        ids.add(record.sessionId().value());
      }
    }
    return List.copyOf(ids);
  }

  /**
   * Ends every session of the subject in the store by status: each record that is not yet
   * {@link SessionStatus#REVOKED} is kept with that status and its
   * {@link SessionRecord#lastActivityAt() last activity} moved to the instant of the call,
   * which anchors the retention of the terminal record.
   *
   * <p><strong>A revocation is a record, not a deletion (SB26, SB29, JS-SEC-131,
   * CWE-613).</strong> Until 00.84.30 the records were deleted, those already
   * {@code REVOKED} included. A missing record ends a session only on a node that saw the
   * record on an earlier request; a node that never saw it, or restarted since, kept serving
   * the session, and an earlier revocation by status was undone. A {@code REVOKED} record is
   * refused on every node, also on its first request, and
   * {@link #register(SubjectId, String) register} does not revive it.
   *
   * <ul>
   *   <li>An {@code ACTIVE} record becomes {@code REVOKED}.</li>
   *   <li>An {@link SessionStatus#EXPIRED} record becomes {@code REVOKED} as well (SB29). The
   *       REST and Vaadin adapters do not refuse a session for an {@code EXPIRED} record, and
   *       {@code register} replaces such a record with a fresh {@code ACTIVE} one; only
   *       {@code REVOKED} keeps the id ended.</li>
   *   <li>A record that is already {@code REVOKED} is left exactly as it is and is not part
   *       of the result, so a second call audits nothing again.</li>
   * </ul>
   * The records are removed by the retention sweep of a
   * {@link eu.jsentinel.jcustos.session.SweepingSessionStore SweepingSessionStore}, never
   * here.
   *
   * @param subjectId the subject; non-null
   * @return the ids of the records this call revoked, that is those that were not
   *         {@code REVOKED} before the call
   */
  @Override
  public synchronized Collection<String> clearAll(SubjectId subjectId) {
    requireNonNull(subjectId, "subjectId must not be null");
    List<SessionRecord> records = store.findBySubject(tenant, subjectId);
    List<String> revoked = new ArrayList<>(records.size());
    java.time.Instant now = clock.instant();
    for (SessionRecord record : records) {
      if (record.status() == SessionStatus.REVOKED) {
        continue;
      }
      store.save(revoked(record, now));
      revoked.add(record.sessionId().value());
    }
    return List.copyOf(revoked);
  }

  /**
   * The record with the status {@code REVOKED}; its {@code lastActivityAt} moves to
   * {@code now} when that lies later, the anchor of the retention of terminal records.
   */
  private static SessionRecord revoked(SessionRecord record, java.time.Instant now) {
    SessionRecord terminal = record.withStatus(SessionStatus.REVOKED);
    return now.isAfter(terminal.lastActivityAt()) ? terminal.withLastActivityAt(now) : terminal;
  }

  private static SessionId sessionIdFrom(String sessionId) {
    if (sessionId == null || sessionId.isBlank()) {
      throw new IllegalArgumentException("sessionId must not be blank");
    }
    return new SessionId(sessionId);
  }
}
