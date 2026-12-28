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
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.SessionExpired;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

/**
 * Lifetime-aware {@link SessionStore} decorator (V00.81) — closes the gap
 * that session records never left {@link SessionStatus#ACTIVE}: expiry was
 * only evaluated lazily on the session's own activity, so a session whose
 * browser simply went away stayed {@code ACTIVE} in the store forever, and
 * the retention promise of the {@link SessionStore} JavaDoc had no
 * implementation.
 *
 * <p>Every read path sweeps the records it returns, without a background
 * thread:
 *
 * <ul>
 *   <li>an {@link SessionStatus#ACTIVE} record whose
 *       {@link SessionPolicy#evaluate(SessionMetadata)} decision is
 *       {@link SessionPolicyDecision.AbsoluteLifetimeExceeded} is persisted
 *       as {@link SessionStatus#EXPIRED} and a single
 *       {@link SessionExpired} audit event is emitted (never-throwing,
 *       mirroring {@code TimeoutSessionPolicy});</li>
 *   <li>a terminal record ({@code EXPIRED} / {@code REVOKED}) whose
 *       {@link SessionRecord#lastActivityAt()} lies further back than the
 *       retention window is deleted and dropped from the result — the
 *       {@code lastActivityAt} of a terminal record no longer advances, so
 *       it anchors the retention clock. A revocation sets it to the instant of
 *       the revocation ({@link SessionRecord#revokedAt(Instant)}), and
 *       {@link #save(SessionRecord)} does the same for a record that turns
 *       terminal now (SL059).</li>
 * </ul>
 *
 * <p><strong>A {@code REVOKED} mark outlives the session (SC080, CWE-613, since 00.87.00).</strong>
 * A revocation by status is only as good as the mark: a node that never saw the session finds no
 * record once it is gone and serves the token again, unless
 * {@code RestSessionRevocation.requireRecord(true)} is set. A {@code REVOKED} record is therefore
 * deleted only when the retention counted from the revocation has passed <em>and</em> the
 * session's absolute lifetime is over - the policy answers
 * {@link SessionPolicyDecision.AbsoluteLifetimeExceeded} for its {@code createdAt}. The mark is
 * kept at least until {@code max(revocation + retention, login + absolute lifetime)}; a token must
 * not live longer than the absolute lifetime of the policy. Until 00.86.00 a retention shorter
 * than the lifetime removed the mark while the token was still valid. A policy that does not
 * judge lifetimes - one that inherits the default {@code evaluate} (SB28) or a
 * {@link NoopSessionPolicy} - keeps the retention alone, so the store cannot grow without bound.
 * {@code EXPIRED} records are no revocation and keep the retention alone as well.
 *
 * <p><strong>Writes sweep too (SL053, CWE-770, since 00.87.00).</strong> Until 00.87.00 only
 * the read paths swept, and a record nobody read again - the session of a browser that went
 * away, in a wiring whose administration views read another reference of the store - stayed
 * for good. Now {@link #save(SessionRecord)} also sweeps every record of the store, at most
 * once per {@link #SAVE_SWEEP_INTERVAL} by the clock of the store, and {@link #sweepAll()}
 * offers the same sweep as a maintenance hook for a scheduler of the application. A failing
 * sweep on a write is logged as the warning {@value #SAVE_SWEEP_FAILED} and does not fail the
 * write.
 *
 * <p><strong>The idle timeout is not swept by default (SB71, CWE-684).</strong>
 * The sweep judges a record only by what the record can prove. Its
 * {@link SessionRecord#createdAt()} never changes, so the absolute lifetime
 * is decided reliably. Its {@link SessionRecord#lastActivityAt()} is written
 * at the login and on a revocation, but no jCustos adapter advances it while
 * the session is in use; the adapters enforce the idle timeout themselves,
 * against the live session. Until 00.85.00 the sweep judged the idle timeout
 * from that stale instant, so every record of a session in continuous use was
 * persisted as {@code EXPIRED} one idle timeout after the login, and a false
 * {@code SessionExpired(IdleTimeout)} reached every audit sink. The sweep
 * therefore asks the policy with the read instant as the last activity, which
 * no policy can call idle, whatever order it checks its limits in; should a
 * policy still answer {@link SessionPolicyDecision.IdleTimeout}, the record
 * is returned unchanged, nothing is saved and nothing is audited. An
 * application that itself saves {@code lastActivityAt} on activity may opt
 * back into the idle sweep with
 * {@link #withRecordIdleExpiry(SessionStore, SessionPolicy, Duration, Clock, JCustosAuditService)}.
 *
 * <p>Wrap the concrete store once at wiring time:
 * {@code new SweepingSessionStore(new InMemorySessionStore(), policy)} —
 * admin views calling {@link #findAll()} (e.g. {@code SessionManagementView})
 * then see records past their absolute lifetime as {@code EXPIRED} and
 * revoked records as {@code REVOKED}. An {@code ACTIVE} record does not prove
 * that the session behind it is still within its idle timeout; that check
 * belongs to the adapters.
 *
 * <p>Concurrency: the EXPIRED transition is an idempotent upsert, but two
 * threads sweeping the same stale record for the first time simultaneously
 * may each emit the {@link SessionExpired} audit event — a deliberate trade:
 * duplicate audit noise in a rare race beats a compare-and-set contract every
 * {@link SessionStore} implementation would have to carry.
 *
 * @since 00.81.00
 */
@ExperimentalJCustosApi
public final class SweepingSessionStore implements SessionStore {

  /** Default retention for terminal records: 30 days. */
  public static final Duration DEFAULT_TERMINAL_RETENTION = Duration.ofDays(30);

  /**
   * Key of the warning logged when the store is built with a terminal retention shorter than
   * the absolute lifetime of its {@link TimeoutSessionPolicy} (SL059, CWE-613).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String RETENTION_BELOW_LIFETIME = "sessions/terminal-retention-below-lifetime";

  /**
   * The shortest interval between two sweeps of the whole store on a write (SL053).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final Duration SAVE_SWEEP_INTERVAL = Duration.ofMinutes(1);

  /**
   * Key of the warning logged when the sweep on a write fails (SL053).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String SAVE_SWEEP_FAILED = "sessions/save-sweep-failed";

  /** SL053: the instant from which the next write sweeps the store; {@code null} before the first. */
  private final AtomicReference<Instant> nextSaveSweep = new AtomicReference<>();
  private final SessionStore delegate;
  private final SessionPolicy<?> policy;
  private final Duration terminalRetention;
  private final Clock clock;
  private final JCustosAuditService auditService;
  /** ER33 (CWE-778): a failing sink is reported, not dropped without a trace. */
  private final SafeAuditPublisher audit = new SafeAuditPublisher(SweepingSessionStore.class);
  private final boolean recordIdleExpiry;
  /** SC080: whether the policy judges the absolute lifetime that bounds a REVOKED mark. */
  private final boolean lifetimeBoundsRevocation;

  /**
   * Decorates {@code delegate} with the {@link #DEFAULT_TERMINAL_RETENTION},
   * the system UTC clock and resolver-provided audit. Since 00.85.00 it
   * expires {@code ACTIVE} records by the absolute lifetime only (SB71).
   *
   * @param delegate the concrete store; must not be {@code null}
   * @param policy   the lifetime policy consulted per record; must not be {@code null}
   */
  public SweepingSessionStore(SessionStore delegate, SessionPolicy<?> policy) {
    this(delegate, policy, DEFAULT_TERMINAL_RETENTION, Clock.systemUTC(), null);
  }

  /**
   * Decorates {@code delegate}. Since 00.85.00 it expires {@code ACTIVE}
   * records by the absolute lifetime only (SB71); see
   * {@link #withRecordIdleExpiry(SessionStore, SessionPolicy, Duration, Clock, JCustosAuditService)}
   * for the idle sweep.
   *
   * @param delegate          the concrete store; must not be {@code null}
   * @param policy            the lifetime policy consulted per record; must not be {@code null}
   * @param terminalRetention how long a terminal (EXPIRED/REVOKED) record is
   *                          kept for audit queries before the sweep deletes
   *                          it; must be positive. A value beyond the time line,
   *                          such as {@code ChronoUnit.FOREVER.getDuration()},
   *                          keeps terminal records for good (SL058; until
   *                          00.87.00 every read of such a record threw). A value
   *                          shorter than the absolute lifetime of a
   *                          {@link TimeoutSessionPolicy} is logged as
   *                          {@value #RETENTION_BELOW_LIFETIME} (SL059); since 00.87.00
   *                          (SC080) a {@code REVOKED} record is never removed before the
   *                          absolute lifetime of its session is over, whatever the retention
   * @param clock             time source — fixed clocks make testing deterministic
   * @param auditService      audit sink, or {@code null} to resolve from
   *                          {@link JCustosServiceResolver} on each event
   */
  public SweepingSessionStore(SessionStore delegate, SessionPolicy<?> policy,
                              Duration terminalRetention, Clock clock,
                              JCustosAuditService auditService) {
    this(delegate, policy, terminalRetention, clock, auditService, false);
  }

  private SweepingSessionStore(SessionStore delegate, SessionPolicy<?> policy,
                               Duration terminalRetention, Clock clock,
                               JCustosAuditService auditService, boolean recordIdleExpiry) {
    this.delegate = Objects.requireNonNull(delegate, "delegate");
    this.policy = Objects.requireNonNull(policy, "policy");
    boolean inheritsDefaultEvaluate = SessionPolicies.inheritsDefaultEvaluate(policy);
    this.lifetimeBoundsRevocation = !inheritsDefaultEvaluate
        && !(policy instanceof NoopSessionPolicy<?>);
    if (inheritsDefaultEvaluate) {
      // SB28 (CWE-613): the sweep asks only evaluate(SessionMetadata); a policy that inherits
      // the default never expires a record, so say so once, when the store is built.
      HasLogger.staticLogger().warn(
          SessionPolicies.inheritedEvaluateMessage(policy, "SweepingSessionStore"));
    }
    Objects.requireNonNull(terminalRetention, "terminalRetention");
    if (terminalRetention.isNegative() || terminalRetention.isZero()) {
      throw new IllegalArgumentException("terminalRetention must be positive");
    }
    this.terminalRetention = terminalRetention;
    warnIfRetentionBelowLifetime(policy, terminalRetention);
    this.clock = Objects.requireNonNull(clock, "clock");
    this.auditService = auditService;
    this.recordIdleExpiry = recordIdleExpiry;
  }

  /**
   * Builds a sweeping store that also expires {@code ACTIVE} records by the
   * idle timeout, judged from the record's own
   * {@link SessionRecord#lastActivityAt()} — the behaviour of the
   * constructors until 00.85.00.
   *
   * <p><strong>Use it only when the application saves
   * {@code lastActivityAt} on activity</strong> (e.g. through
   * {@code save(record.withLastActivityAt(now))}, throttled as it sees fit).
   * No jCustos adapter does: the Vaadin and REST adapters enforce the idle
   * timeout against the live session and never write the record on the
   * request path. Without such writes every session in continuous use is
   * persisted as {@code EXPIRED} and audited as
   * {@code SessionExpired(IdleTimeout)} one idle timeout after the login
   * (SB71, CWE-684).
   *
   * @param delegate          the concrete store; must not be {@code null}
   * @param policy            the lifetime policy consulted per record; must not be {@code null}
   * @param terminalRetention how long a terminal (EXPIRED/REVOKED) record is
   *                          kept for audit queries before the sweep deletes
   *                          it; must be positive
   * @param clock             time source — fixed clocks make testing deterministic
   * @param auditService      audit sink, or {@code null} to resolve from
   *                          {@link JCustosServiceResolver} on each event
   * @return a store that sweeps both the absolute lifetime and the idle timeout
   * @since 00.85.00
   */
  public static SweepingSessionStore withRecordIdleExpiry(SessionStore delegate,
                                                          SessionPolicy<?> policy,
                                                          Duration terminalRetention,
                                                          Clock clock,
                                                          JCustosAuditService auditService) {
    return new SweepingSessionStore(delegate, policy, terminalRetention, clock, auditService, true);
  }

  /**
   * Saves the record; a terminal one is anchored first (SL059, CWE-613).
   *
   * <p>The retention of a terminal record runs from its {@link SessionRecord#lastActivityAt()}.
   * When a record reaches the store as {@link SessionStatus#REVOKED} or
   * {@link SessionStatus#EXPIRED} and the stored record does not have that status yet - a
   * revocation, or an expiry, happening now - its {@code lastActivityAt} is moved to the
   * current instant of the clock if that lies later, as {@link SessionRecord#revokedAt(Instant)}
   * does. Until 00.87.00 the record was passed on unchanged: a revocation written with
   * {@code withStatus(REVOKED)} kept the login instant, and a retention shorter than the age
   * of the session deleted the {@code REVOKED} mark on the next read, so a node that never saw
   * the session served it again. A terminal record saved again with the status it already has
   * is passed on unchanged and does not extend its retention.
   *
   * @param session the record to save; must not be {@code null}
   */
  @Override
  public void save(SessionRecord session) {
    delegate.save(anchored(Objects.requireNonNull(session, "session")));
    sweepOnSave();
  }

  /**
   * Sweeps every record of the store, as the read paths sweep the records they return: an
   * {@code ACTIVE} record past its absolute lifetime is persisted as {@code EXPIRED} and
   * audited, a terminal record past the retention is deleted (SL053). A maintenance hook for an
   * application scheduler; {@link #save(SessionRecord)} calls it itself at most once per
   * {@link #SAVE_SWEEP_INTERVAL}.
   *
   * @return the number of records this sweep expired or deleted
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public int sweepAll() {
    int changed = 0;
    for (SessionRecord record : delegate.findAll()) {
      Optional<SessionRecord> swept = sweep(record);
      if (swept.isEmpty() || swept.get().status() != record.status()) {
        changed++;
      }
    }
    return changed;
  }

  /** SL053: at most once per interval by the store clock; never fails the write. */
  private void sweepOnSave() {
    Instant now = Instant.now(clock);
    Instant due = nextSaveSweep.get();
    if (due != null && now.isBefore(due)) {
      return;
    }
    // SL058: no overflow for a clock at the end of the time line
    Instant next = now.isAfter(Instant.MAX.minus(SAVE_SWEEP_INTERVAL))
        ? Instant.MAX
        : now.plus(SAVE_SWEEP_INTERVAL);
    if (!nextSaveSweep.compareAndSet(due, next)) {
      return;
    }
    try {
      sweepAll();
    } catch (RuntimeException sweepFailure) {
      HasLogger.staticLogger().warn("{}: the sweep of the session store on a write failed; the"
              + " write itself succeeded, the next write sweeps again after {}: {}",
          SAVE_SWEEP_FAILED, SAVE_SWEEP_INTERVAL, sweepFailure.getClass().getName());
    }
  }

  private SessionRecord anchored(SessionRecord record) {
    if (record.status() == SessionStatus.ACTIVE) {
      return record;
    }
    Instant now = Instant.now(clock);
    if (!now.isAfter(record.lastActivityAt())) {
      return record;
    }
    boolean alreadyTerminal = delegate.findById(record.sessionId())
        .map(stored -> stored.status() == record.status())
        .orElse(false);
    return alreadyTerminal ? record : record.withLastActivityAt(now);
  }

  /**
   * SL059 (CWE-613): a retention shorter than the absolute lifetime. Since 00.87.00 (SC080) the
   * store keeps a {@code REVOKED} record until the absolute lifetime of its session is over, so
   * the mark no longer ends before the session; the retention of {@code EXPIRED} records and the
   * size of the store follow the shorter value. Logged once, when the store is built.
   */
  private static void warnIfRetentionBelowLifetime(SessionPolicy<?> policy, Duration retention) {
    if (policy instanceof TimeoutSessionPolicy<?> timeout
        && retention.compareTo(timeout.config().absoluteLifetime()) < 0) {
      HasLogger.staticLogger().warn("{}: SweepingSessionStore keeps terminal records for {} only,"
              + " but sessions live up to {}; REVOKED records are kept until the absolute"
              + " lifetime of their session is over (SC080), so the store holds them up to {}."
              + " Keep the retention at least as long as the absolute lifetime",
          RETENTION_BELOW_LIFETIME, retention, timeout.config().absoluteLifetime(),
          timeout.config().absoluteLifetime());
    }
  }

  @Override
  public Optional<SessionRecord> findById(SessionId sessionId) {
    return delegate.findById(sessionId).flatMap(this::sweep);
  }

  @Override
  public List<SessionRecord> findBySubject(TenantId tenant, SubjectId subjectId) {
    return sweepEach(delegate.findBySubject(tenant, subjectId));
  }

  @Override
  public boolean delete(SessionId sessionId) {
    return delegate.delete(sessionId);
  }

  @Override
  public List<SessionRecord> findAll() {
    return sweepEach(delegate.findAll());
  }

  @Override
  public List<SessionRecord> findByTenant(TenantId tenant) {
    return sweepEach(delegate.findByTenant(tenant));
  }

  private List<SessionRecord> sweepEach(List<SessionRecord> records) {
    List<SessionRecord> live = new ArrayList<>(records.size());
    for (SessionRecord record : records) {
      sweep(record).ifPresent(live::add);
    }
    return List.copyOf(live);
  }

  /**
   * Sweeps one record: expires an ACTIVE record past its absolute lifetime
   * (or, with the idle opt-in, past its idle timeout) - persisted + audited -
   * and purges a terminal record past retention (empty result).
   */
  private Optional<SessionRecord> sweep(SessionRecord record) {
    Instant now = Instant.now(clock);
    if (record.status() == SessionStatus.ACTIVE) {
      SessionPolicyDecision decision = policy.evaluate(new SessionMetadata(
          record.subjectId().value(), record.createdAt(), lastActivityFor(record, now)));
      if (decision instanceof SessionPolicyDecision.Active) {
        return Optional.of(record);
      }
      if (!recordIdleExpiry && decision instanceof SessionPolicyDecision.IdleTimeout) {
        // SB71 (CWE-684): the record cannot prove idleness - no adapter advances its
        // lastActivityAt. A policy that calls an activity at the read instant idle is not
        // trusted with the record: leave it as it is, save nothing, audit nothing.
        return Optional.of(record);
      }
      SessionRecord expired = record.withStatus(SessionStatus.EXPIRED);
      delegate.save(expired);
      // JS-SEC-117 (CWE-532): the event carries the reference of the record's key, never the
      // key itself - an application that keys records by the raw session id would otherwise
      // write a live credential into every audit sink.
      String subjectId = record.subjectId().value();
      String sessionRef = SessionRef.of(record.sessionId().value());
      String reason = reasonFor(decision);
      publish(() -> new SessionExpired(now, subjectId, sessionRef, reason));
      return Optional.of(expired);
    }
    // terminal record — purge once the retention window has passed; the
    // lastActivityAt of a terminal record no longer advances.
    // SL058 (CWE-190, CWE-636): no Instant.plus - a retention beyond the time line, such as
    // ChronoUnit.FOREVER, keeps the record instead of failing every read of it.
    if (SessionDurations.elapsedBeyond(record.lastActivityAt(), now, terminalRetention)
        && !revocationOutlivesTheSession(record, now)) {
      delegate.delete(record.sessionId());
      return Optional.empty();
    }
    return Optional.of(record);
  }

  /**
   * SC080 (CWE-613): a {@code REVOKED} mark stays while the session's absolute lifetime is not
   * over - a node that never saw the session would serve its token again without the mark. The
   * policy is asked about the record's {@code createdAt} with the read instant as last activity,
   * so only the absolute lifetime can end it.
   */
  private boolean revocationOutlivesTheSession(SessionRecord record, Instant now) {
    if (record.status() != SessionStatus.REVOKED || !lifetimeBoundsRevocation) {
      return false;
    }
    Instant lastActivity = now.isBefore(record.createdAt()) ? record.createdAt() : now;
    SessionPolicyDecision decision = policy.evaluate(new SessionMetadata(
        record.subjectId().value(), record.createdAt(), lastActivity));
    return !(decision instanceof SessionPolicyDecision.AbsoluteLifetimeExceeded);
  }

  /**
   * The last activity the policy is asked about: the record's own instant
   * with the idle opt-in, otherwise the read instant (never before the
   * record's creation, which a clock behind another node's could produce),
   * so only the absolute lifetime can end the record.
   */
  private Instant lastActivityFor(SessionRecord record, Instant now) {
    if (recordIdleExpiry) {
      return record.lastActivityAt();
    }
    return now.isBefore(record.createdAt()) ? record.createdAt() : now;
  }

  private static String reasonFor(SessionPolicyDecision decision) {
    return decision instanceof SessionPolicyDecision.AbsoluteLifetimeExceeded
        ? SessionExpired.REASON_ABSOLUTE_LIFETIME
        : SessionExpired.REASON_IDLE_TIMEOUT;
  }

  private void publish(Supplier<? extends AuditEvent> event) {
    // never let a sweep fail because the audit sink failed - but report it (ER33); the event is
    // built inside the guard, so a constructor that rejects a field cannot fail the sweep
    // either. A null audit service resolves the registered one on every call.
    audit.publish(auditService, event);
  }
}
