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
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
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
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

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
 * <p><strong>Tenants (SL055, since 00.87.00).</strong> The registry is bound to one
 * {@link TenantId} at construction; the methods without a tenant address it, the overloads with
 * a {@link TenantId} the given one. Either way a record is only refreshed, revoked, listed or
 * cleared for the tenant it carries. Until 00.87.00 {@code register} and {@code unregister}
 * looked a record up by its id alone and compared only the subject id, so the registry of
 * tenant {@code beta} refreshed - and kept under {@code acme}, with the version snapshot of
 * {@code acme/admin} - a record that {@code acme} had written for the same session id and the
 * same subject id, and {@code unregister} revoked it across the tenant boundary (an incomplete
 * fix of JS-SEC-075). Now:
 * <ul>
 *   <li>{@code register} replaces an {@code ACTIVE} or {@code EXPIRED} record of another
 *       tenant by a fresh {@code ACTIVE} record of its own tenant with that tenant's version
 *       snapshot and logs the warning {@value #FOREIGN_TENANT_RECORD} with the session
 *       reference;</li>
 *   <li>{@code unregister} leaves a record of another tenant untouched and logs the same
 *       warning;</li>
 *   <li>a {@code REVOKED} record blocks the registration of its id in every tenant - the
 *       lock of JS-SEC-131 stays tenant-blind on purpose, it fails closed;</li>
 *   <li>a tenant-scoped {@code sessionsOf} or {@code clearAll} for a tenant other than the
 *       bound one that meets active records of the same subject id under the bound tenant logs
 *       the warning {@value InMemorySubjectSessionRegistry#REGISTERED_UNDER_BOUND_TENANT}, at
 *       most once per {@link SafeAuditPublisher#WARNING_INTERVAL}, without the subject id; it
 *       never revokes them.</li>
 * </ul>
 * The mutating methods are serialised per instance only; registries of different tenants over
 * one store are not serialised against each other.
 *
 * <p><strong>Session references, never credentials (JS-SEC-117, SL056, CWE-522).</strong> The
 * registered value becomes the {@link SessionId} of a record, so it is written to the store,
 * its backups and every administration view over {@link SessionStore#findAll()}. Register a
 * non-secret identifier such as {@code SessionRef.of(id)}, a session row id or a token id -
 * never the session cookie or the bearer token. A value that is not a
 * {@link SessionRef#isReference(String) reference} is stored unchanged, so a lookup under the
 * registered value keeps working, but the first one per instance logs the warning
 * {@value #RAW_SESSION_ID} with its reference only (since 00.87.00).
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

  /**
   * Key of the warning logged once per instance when a registered value is not a
   * {@link SessionRef} (SL056).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String RAW_SESSION_ID = "session-registry/raw-session-id";

  /**
   * Key of the warning logged when {@code register} or {@code unregister} meets a record of
   * the session id that belongs to another tenant (SL055).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String FOREIGN_TENANT_RECORD = "session-registry/foreign-tenant-record";

  private final AtomicBoolean rawIdReported = new AtomicBoolean();
  private final RateLimitedWarning foreignTenantWarnings =
      new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);
  private final BoundTenantMissWarning boundTenantWarning = new BoundTenantMissWarning();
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

  /**
   * {@inheritDoc}
   *
   * @return the tenant given at construction, {@link TenantId#DEFAULT} for {@code null}
   * @since 00.87.00
   */
  @Override
  @ExperimentalJCustosApi
  public TenantId boundTenant() {
    return tenant;
  }

  @Override
  public void register(SubjectId subjectId, String sessionId) {
    register(tenant, subjectId, sessionId);
  }

  /**
   * Registers the session for {@code subjectId} of {@code tenant}, as described in the class
   * comment (SL055).
   *
   * @param tenant    the tenant of the subject; non-null
   * @param subjectId the subject; non-null
   * @param sessionId the session reference; non-blank
   * @since 00.87.00
   */
  @Override
  @ExperimentalJCustosApi
  public synchronized void register(TenantId tenant, SubjectId subjectId, String sessionId) {
    requireNonNull(tenant, "tenant must not be null");
    requireNonNull(subjectId, "subjectId must not be null");
    SessionId sid = sessionIdFrom(sessionId);
    reportRawSessionId(sessionId);
    Instant now = clock.instant();
    SessionRecord existing = store.findById(sid).orElse(null);
    if (existing != null && existing.status() == SessionStatus.REVOKED) {
      // JS-SEC-131 (CWE-613): a revocation is final for the id, in every tenant (SL055: fails
      // closed). Replacing the record would revive the session on every node that consults
      // the store.
      HasLogger.staticLogger().warn("Session registry: session {} is revoked; the registration is"
          + " ignored and the record stays REVOKED", SessionRef.of(sessionId));
      return;
    }
    if (existing != null && !existing.tenant().equals(tenant)) {
      // SL055 (CWE-613): the id is taken over by another tenant; the record of the old one is
      // replaced, not refreshed under the wrong tenant and snapshot
      reportForeignTenant("replaced by a fresh record of tenant", sessionId, existing, tenant);
    }
    // JS-SEC-075 (CWE-613 / CWE-384): refresh only a record that is still this
    // principal's live session. A record bound to another subject (the container
    // reused the id), to another tenant (SL055) or one that is EXPIRED is replaced by a
    // fresh ACTIVE record with the new principal's own version snapshot — otherwise
    // clearAll(A) would end B's session, sessionsOf(B) would not know it and drift detection
    // would compare B against A's snapshot.
    SessionRecord record = existing != null
        && existing.tenant().equals(tenant)
        && existing.subjectId().equals(subjectId)
        && existing.status().isActive()
        ? existing.withLastActivityAt(now)
        : new SessionRecord(sid, subjectId, tenant, now, now,
            snapshotVersionFor(tenant, subjectId), SessionStatus.ACTIVE);
    store.save(record);
  }

  private JCustosVersion snapshotVersionFor(TenantId recordTenant, SubjectId subjectId) {
    if (versionStore == null) {
      return JCustosVersion.INITIAL;
    }
    return versionStore.current(new JCustosVersionKey(recordTenant, subjectId));
  }

  /** SL056 (CWE-522): once per instance, with the reference only - never the value itself. */
  private void reportRawSessionId(String sessionId) {
    if (!SessionRef.isReference(sessionId) && rawIdReported.compareAndSet(false, true)) {
      HasLogger.staticLogger().warn("{}: a session was registered under a value that is not a"
              + " session reference ({}); the value becomes the key of a record in the session"
              + " store and is listed by administration views. Register SessionRef.of(id), a"
              + " session row id or a token id - never the session cookie or the bearer token"
              + " (JS-SEC-117; reported once per registry)", RAW_SESSION_ID,
          SessionRef.of(sessionId));
    }
  }

  /** SL055: rate-limited, with the session reference and both tenants, without the subject. */
  private void reportForeignTenant(String action, String sessionId, SessionRecord existing,
                                   TenantId requested) {
    foreignTenantWarnings.occurred(count -> HasLogger.staticLogger().warn("{}: the record of"
            + " session {} belongs to tenant {}; it is {} {} ({} occurrence(s) so far)",
        FOREIGN_TENANT_RECORD, SessionRef.of(sessionId), existing.tenant().value(), action,
        requested.value(), count));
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
   * touched; since 00.87.00 neither is a record of another tenant (SL055), which logs the
   * warning {@value #FOREIGN_TENANT_RECORD}. The record is removed by the retention sweep of a
   * {@link eu.jsentinel.jcustos.session.SweepingSessionStore SweepingSessionStore}, never
   * here.
   *
   * @param subjectId the subject the session belongs to; non-null
   * @param sessionId the session id; non-blank
   */
  @Override
  public void unregister(SubjectId subjectId, String sessionId) {
    unregister(tenant, subjectId, sessionId);
  }

  /**
   * Ends one session of {@code subjectId} of {@code tenant} by status, as
   * {@link #unregister(SubjectId, String)} does for the bound tenant (SL055).
   *
   * @param tenant    the tenant of the subject; non-null
   * @param subjectId the subject the session belongs to; non-null
   * @param sessionId the session id; non-blank
   * @since 00.87.00
   */
  @Override
  @ExperimentalJCustosApi
  public synchronized void unregister(TenantId tenant, SubjectId subjectId, String sessionId) {
    requireNonNull(tenant, "tenant must not be null");
    requireNonNull(subjectId, "subjectId must not be null");
    SessionId sid = sessionIdFrom(sessionId);
    store.findById(sid).ifPresent(record -> {
      if (!record.subjectId().equals(subjectId) || record.status() == SessionStatus.REVOKED) {
        return;
      }
      if (!record.tenant().equals(tenant)) {
        // SL055 (CWE-613): another tenant's session of the same subject id is not ours to end
        reportForeignTenant("left untouched by an unregister for tenant", sessionId, record,
            tenant);
        return;
      }
      store.save(revoked(record, clock.instant()));
    });
  }

  @Override
  public Collection<String> sessionsOf(SubjectId subjectId) {
    return sessionsOf(tenant, subjectId);
  }

  /**
   * The ids of the active records of {@code subjectId} of {@code tenant} (SL055).
   *
   * @param tenant    the tenant of the subject; non-null
   * @param subjectId the subject; non-null
   * @return snapshot of active session ids, possibly empty
   * @since 00.87.00
   */
  @Override
  @ExperimentalJCustosApi
  public Collection<String> sessionsOf(TenantId tenant, SubjectId subjectId) {
    requireNonNull(tenant, "tenant must not be null");
    requireNonNull(subjectId, "subjectId must not be null");
    List<SessionRecord> records = store.findBySubject(tenant, subjectId);
    List<String> ids = new ArrayList<>(records.size());
    for (SessionRecord record : records) {
      if (record.status().isActive()) {
        ids.add(record.sessionId().value());
      }
    }
    reportBoundTenant(tenant, subjectId, ids.size());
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
  public Collection<String> clearAll(SubjectId subjectId) {
    return clearAll(tenant, subjectId);
  }

  /**
   * Ends every session of {@code subjectId} of {@code tenant} by status, as
   * {@link #clearAll(SubjectId)} does for the bound tenant (SL055). Records of the same
   * subject id in any other tenant are left untouched.
   *
   * @param tenant    the tenant of the subject; non-null
   * @param subjectId the subject; non-null
   * @return the ids of the records this call revoked
   * @since 00.87.00
   */
  @Override
  @ExperimentalJCustosApi
  public synchronized Collection<String> clearAll(TenantId tenant, SubjectId subjectId) {
    requireNonNull(tenant, "tenant must not be null");
    requireNonNull(subjectId, "subjectId must not be null");
    List<SessionRecord> records = store.findBySubject(tenant, subjectId);
    List<String> revoked = new ArrayList<>(records.size());
    Instant now = clock.instant();
    for (SessionRecord record : records) {
      // findBySubject is tenant-scoped; the comparison guards a store that is not
      if (record.status() == SessionStatus.REVOKED || !record.tenant().equals(tenant)) {
        continue;
      }
      store.save(revoked(record, now));
      revoked.add(record.sessionId().value());
    }
    reportBoundTenant(tenant, subjectId, revoked.size());
    return List.copyOf(revoked);
  }

  /** SL055: a tenant-scoped call that meets active records under the bound tenant says so. */
  private void reportBoundTenant(TenantId requested, SubjectId subjectId, int found) {
    if (tenant.equals(requested)) {
      return;
    }
    int left = 0;
    for (SessionRecord record : store.findBySubject(tenant, subjectId)) {
      if (record.status().isActive()) {
        left++;
      }
    }
    if (left > 0) {
      boundTenantWarning.report(this, requested, tenant, found, left);
    }
  }

  /** Test support: the occurrences of the bound-tenant warning. */
  long boundTenantWarnings() {
    return boundTenantWarning.occurrences();
  }

  /**
   * The record with the status {@code REVOKED}; its {@code lastActivityAt} moves to
   * {@code now} when that lies later, the anchor of the retention of terminal records.
   */
  private static SessionRecord revoked(SessionRecord record, Instant now) {
    return record.revokedAt(now);
  }

  private static SessionId sessionIdFrom(String sessionId) {
    if (sessionId == null || sessionId.isBlank()) {
      throw new IllegalArgumentException("sessionId must not be blank");
    }
    return new SessionId(sessionId);
  }
}
