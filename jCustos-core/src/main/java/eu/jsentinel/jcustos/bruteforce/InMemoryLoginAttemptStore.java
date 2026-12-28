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
package eu.jsentinel.jcustos.bruteforce;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RefusalAuditThrottle;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.util.BoundedAttemptTable;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

import static java.util.Objects.requireNonNull;

/**
 * In-memory {@link LoginAttemptStore}. Suitable for tests, demos, and
 * single-process applications.
 *
 * <p>JS-SEC-122 (CWE-307, CWE-770) and JS-SEC-123 (CWE-367): the store
 * implements the atomic attempt operations of the SPI. Every operation runs
 * under one monitor, so "is the key locked, are there too many attempts in
 * flight, then reserve" is one step, and the entries live in a
 * {@link BoundedAttemptTable}:
 *
 * <ul>
 *   <li>the number of tracked keys never exceeds the configured bound;</li>
 *   <li>a key that is locked, or that has an attempt in flight, is never
 *       evicted — a spray of new keys cannot push a victim's lockout out;</li>
 *   <li>entries whose counter has outlived the window and whose lockout
 *       has ended are dropped on the next access, through an expiry index;</li>
 *   <li>when the store is full of entries it must keep, a new key is
 *       refused: {@link #tryBeginAttempt} answers "blocked" until the first
 *       lockout ends, instead of growing the map.</li>
 * </ul>
 *
 * <p>SL012 (CWE-307, CWE-770): among the entries that may be evicted, a counter one failure short
 * of its threshold ({@code failures >= failureThreshold - 1}) goes only when no plain entry is
 * left; until 00.87.00 a flood of throwaway names - with {@link StoreBackedLoginAttemptPolicy}
 * half as many, because every attempt writes a tuple and an account key into this one table -
 * pushed it out and reset the victim's counter. Under enough pressure such a counter can still be
 * evicted; every eviction of a counter that held failures is counted, logged as
 * {@code bruteforce/counter-evicted} at most once a minute and audited with the scope
 * {@link LoginAttemptPolicy#AUDIT_SCOPE_COUNTER_EVICTED}. One client address may create at most a
 * quarter of {@code maxEntries} new {@code (tenant, user, address)} keys per window, and at least
 * 16 (an IPv6 address counted on its /64 prefix); a further new key is refused until the window
 * of the address ends with {@link AttemptStatus#blockedAndAudited}, audited here with the scope
 * {@link LoginAttemptPolicy#AUDIT_SCOPE_NEW_KEY_BUDGET}. Account and address keys are not charged:
 * the policy reserves them only after the tuple key was admitted.
 *
 * <p>A lockout is not stored as a field of its own. It follows from the
 * counter, the last failure and the limits the entry was last written
 * with: locked while {@code failures >= failureThreshold} and
 * {@code now < lastFailureAt + lockout}. The same derivation is what the
 * SPI's default methods compute, so a persistent store that keeps only
 * counter and timestamp recovers its lockouts after a restart.
 *
 * <p>The window is the inactivity window of {@link AttemptLimits} (ER55): a
 * counter is forgotten once its last failure lies a full {@code window} back
 * and no lockout is in force - at {@code lastFailureAt + window}, on the next
 * operation on the key or, through the expiry index, on any other. The count
 * does not restart at a lockout; a lockout that ends within the window leaves
 * the counter at the threshold, and one further failure locks again. Since
 * 00.87.00 {@link LegacyLoginAttemptStore} forgets a counter by the same rule.
 *
 * <p>A failure reported after its reservation lapsed finds no entry for its
 * key, and when the store is full of entries it must keep there is no room
 * for one either. Such a failure is not counted against the key - the bound
 * holds and no lockout is evicted for it - but it is counted and logged as
 * {@code bruteforce/failure-not-recorded}, at most once a minute (JS-SEC-122,
 * CWE-770); until 00.84.00 it was lost without a trace. Since 00.87.00 (SL018, CWE-778) it is
 * also audited as {@link eu.jsentinel.jcustos.audit.RateLimitExceeded} with the scope
 * {@link LoginAttemptPolicy#AUDIT_SCOPE_FAILURE_NOT_RECORDED}, at most one event a second with
 * the number of such failures. The status
 * {@link #completeFailure} returns is the one the failure would have caused.
 *
 * <p>The older {@link #recordFailure}/{@link #failureCount}/
 * {@link #lastFailureAt}/{@link #reset} keep working. An entry written only
 * through them carries no limits; the store then applies the limits it saw
 * first in an atomic operation, and treats the entry as unprotected until
 * it has seen any. Account keys and {@linkplain LoginAttemptKey#addressScoped()
 * address keys} (JS-SEC-062) are counted with different limits, so the store
 * remembers the first limits of each kind separately: an address lockout
 * restored after a restart is not cut short by the shorter window of the
 * account limits that happen to arrive first.
 *
 * <p>SB06 (CWE-770): the bound counts keys, and {@link LoginAttemptKey} bounds
 * their size - a {@code userId} of at most
 * {@link LoginAttemptKey#MAX_USER_ID_LENGTH} (265) and an {@code ip} of at most
 * {@link LoginAttemptKey#MAX_IP_LENGTH} (80) code units. The key text the store
 * keeps is therefore at most {@code maxEntries} times 345 code units, roughly
 * 66 MiB of UTF-16 text at the default bound of
 * {@link CapacityBound#DEFAULT_MAX_ENTRIES} keys.
 */
@ExperimentalJCustosApi
public final class InMemoryLoginAttemptStore implements LoginAttemptStore, HasLogger {

  /** At most one {@code bruteforce/failure-not-recorded} line per this interval. */
  private static final Duration UNRECORDED_WARNING_INTERVAL = Duration.ofMinutes(1);

  private final Object monitor = new Object();
  /** Failures that found no room (JS-SEC-122); guarded by {@link #monitor}. */
  private long unrecordedFailures;
  /** When the last {@code bruteforce/failure-not-recorded} line was logged; guarded by the monitor. */
  private Instant lastUnrecordedWarning;
  private final BoundedAttemptTable<LoginAttemptKey, Ledger> table;
  private final int maxEntries;
  /** SL018 (CWE-778): the bundled audit of the failures that found no room. */
  private final LoginRefusalAudit refusalAudit;
  /** The limits of the first atomic operation on an account key; applied to entries that carry none. */
  private AttemptLimits knownLimits;
  /** The same for address keys (JS-SEC-062), which a policy counts with limits of their own. */
  private AttemptLimits knownAddressLimits;
  /** SL012 (CWE-307, CWE-770): new tuple keys per client address and window; guarded by the monitor. */
  private final NewKeyBudget newKeyBudget;
  /** SL012: evictions of counters that still held failures. */
  private final CounterEvictionSignal evictionSignal;

  /** Creates an empty store bounded at {@link CapacityBound#DEFAULT_MAX_ENTRIES}. */
  public InMemoryLoginAttemptStore() {
    this(CapacityBound.DEFAULT_MAX_ENTRIES);
  }

  /**
   * JS-SEC-048 (CWE-770): the store is keyed on an attacker-controlled login key, so a spray of
   * distinct keys would grow the heap without limit. JS-SEC-122 (CWE-307): the bound is hard and
   * never costs a live lockout — see the type description.
   *
   * @param maxEntries key cap (shared default {@link CapacityBound#DEFAULT_MAX_ENTRIES})
   */
  public InMemoryLoginAttemptStore(int maxEntries) {
    this(maxEntries, null);
  }

  /**
   * For adapters that keep this store as their working state and mirror it elsewhere, such as
   * the Eclipse-Store adapter: {@code removalListener} is told about every key that leaves the
   * store — reset, expired or evicted — while the store's monitor is held. It must not call back
   * into the store.
   *
   * @param maxEntries      key cap
   * @param removalListener receives every removed key; may be {@code null}
   * @since 00.84.00
   */
  public InMemoryLoginAttemptStore(int maxEntries, Consumer<LoginAttemptKey> removalListener) {
    this(maxEntries, removalListener, null);
  }

  /**
   * As {@link #InMemoryLoginAttemptStore(int, Consumer)}, with the audit service the failures
   * that find no room are audited through (SL018, scope
   * {@link LoginAttemptPolicy#AUDIT_SCOPE_FAILURE_NOT_RECORDED}).
   *
   * @param maxEntries      key cap
   * @param removalListener receives every removed key; may be {@code null}
   * @param auditService    audit sink, or {@code null} to resolve the registered one on each event
   * @since 00.87.00
   */
  public InMemoryLoginAttemptStore(int maxEntries, Consumer<LoginAttemptKey> removalListener,
                                   JCustosAuditService auditService) {
    this.refusalAudit = new LoginRefusalAudit(auditService, CapacityBound.requirePositiveCapacity(
        maxEntries), RefusalAuditThrottle.INTERVAL);
    this.evictionSignal = new CounterEvictionSignal(maxEntries, refusalAudit);
    this.table = new BoundedAttemptTable<>(maxEntries, removalListener, (key, ledger) -> {
      if (ledger.count > 0) {
        evictionSignal.evicted();
      }
    });
    this.maxEntries = maxEntries;
    this.newKeyBudget = new NewKeyBudget(maxEntries, LoginAttemptLimits.DEFAULT_IPV6_PREFIX_LENGTH);
  }

  /**
   * Publishes every audit count this store still holds back - the bundled
   * {@link LoginAttemptPolicy#AUDIT_SCOPE_FAILURE_NOT_RECORDED},
   * {@link LoginAttemptPolicy#AUDIT_SCOPE_NEW_KEY_BUDGET} and
   * {@link LoginAttemptPolicy#AUDIT_SCOPE_COUNTER_EVICTED} events -, due or not; call it when the
   * store is shut down, since the counts live in memory. They are otherwise published by the next
   * event of their key or by the sweep of a later operation.
   *
   * @param now the instant the events are published at; non-null
   * @return the number of audit events published
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public int flushRefusalAudit(Instant now) {
    return refusalAudit.flushAll(requireNonNull(now, "now must not be null"));
  }

  /**
   * Package-visible for tests: evictions of counters that still held failures (SL012).
   */
  long counterEvictionCount() {
    return evictionSignal.count();
  }

  /** Package-visible for tests: number of tracked ledger keys (JS-SEC-048 / JS-SEC-122 bound). */
  int trackedKeyCount() {
    synchronized (monitor) {
      return table.size();
    }
  }

  /** Package-visible for tests: failures that found no room in the store (JS-SEC-122). */
  long unrecordedFailureCount() {
    synchronized (monitor) {
      return unrecordedFailures;
    }
  }

  /**
   * Puts a counter back that an adapter has read from its persistent copy. The entry behaves like
   * one written through {@link #recordFailure}: its lockout is derived as soon as the store knows
   * limits. When the store is full of entries it must keep, the counter is dropped and the
   * removal listener is told.
   *
   * @param key           failure dimension; must not be {@code null}
   * @param failures      failures held against the key; at least 1
   * @param lastFailureAt instant of the most recent failure; must not be {@code null}
   * @since 00.84.00
   */
  public void restore(LoginAttemptKey key, int failures, Instant lastFailureAt) {
    requireNonNull(key, "key must not be null");
    requireNonNull(lastFailureAt, "lastFailureAt must not be null");
    if (failures < 1) {
      throw new IllegalArgumentException("failures must be >= 1");
    }
    synchronized (monitor) {
      Ledger ledger = new Ledger();
      ledger.count = failures;
      ledger.lastFailureAt = lastFailureAt;
      store(key, ledger, lastFailureAt);
    }
    evictionSignal.report(lastFailureAt);
  }

  /**
   * Always {@code true}: the counters live on the heap and end with the process (exit review
   * RF02, CWE-307). A {@link StoreBackedLoginAttemptPolicy} over this store is therefore reported
   * by the bootstrap like an {@code InMemoryLoginAttemptPolicy}. An adapter that keeps this store
   * as its working state and mirrors it elsewhere, such as the Eclipse-Store adapter, is a
   * {@link LoginAttemptStore} of its own and answers for itself.
   *
   * @return {@code true}
   * @since 00.85.00
   */
  @Override
  public boolean isProcessScoped() {
    return true;
  }

  // ── atomic attempt operations (JS-SEC-122, JS-SEC-123) ─────────────

  @Override
  public AttemptStatus tryBeginAttempt(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    requireNonNull(key, "key must not be null");
    requireNonNull(now, "now must not be null");
    requireNonNull(limits, "limits must not be null");
    AttemptStatus status;
    String budgetRefusal = null;
    synchronized (monitor) {
      status = tryBegin(key, now, limits);
      if (status == null) {
        budgetRefusal = budgetBucketOf(key);
        status = AttemptStatus.blockedAndAudited(0,
            newKeyBudget.refusedUntil(budgetRefusal, now).orElse(now));
      }
    }
    if (budgetRefusal != null) {
      // SL012 (decision 0c72eccf): audited here, once; the policy sees refusalAudited()
      refusalAudit.refused(new LoginRefusalAudit.Key(LoginAttemptPolicy.AUDIT_SCOPE_NEW_KEY_BUDGET,
          "", budgetRefusal, newKeyBudget.budget(), limits.window()), now);
    }
    evictionSignal.report(now);
    if (budgetRefusal != null) {
      refusalAudit.sweepIfDue(now);
    }
    return status;
  }

  /**
   * Caller holds the monitor. The body of {@link #tryBeginAttempt}.
   *
   * @return the status, or {@code null} when the key is new and the budget of its client address
   *         is used up (SL012)
   */
  private AttemptStatus tryBegin(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    adopt(key, limits, now);
    Ledger ledger = table.get(key, now);
    boolean newKey = ledger == null;
    String budgetBucket = newKey ? budgetBucketOf(key) : null;
    if (ledger != null) {
      Instant lockedUntil = lockedUntil(ledger, limits);
      if (lockedUntil != null && now.isBefore(lockedUntil)) {
        return AttemptStatus.blocked(ledger.count, lockedUntil);
      }
      forgetOutdatedCounter(ledger, limits, now);
      ledger.pruneReservations(now);
    } else {
      if (newKeyBudget.refusedUntil(budgetBucket, now).isPresent()) {
        return null;
      }
      ledger = new Ledger();
    }
    // After a lockout has run out the counter still stands while the window lasts. One attempt
    // at a time is admitted then, and a single further failure locks the key again.
    int held = Math.min(ledger.count, limits.failureThreshold() - 1);
    if (held + ledger.inFlight() >= limits.failureThreshold()) {
      return AttemptStatus.blocked(ledger.count, ledger.earliestReservationEnd());
    }
    Instant reservedUntil = plus(now, limits.reservationTtl());
    ledger.reserve(reservedUntil);
    ledger.limits = limits;
    if (!store(key, ledger, now)) {
      // JS-SEC-122 (CWE-770): full of live lockouts and attempts in flight - refuse the new
      // key instead of growing or evicting one of them.
      return AttemptStatus.blocked(0, table.earliestProtectionEnd().orElse(reservedUntil));
    }
    if (newKey) {
      newKeyBudget.charge(budgetBucket, now, limits.window());
    }
    return AttemptStatus.open(ledger.count);
  }

  /**
   * SL012: the address bucket a new {@code key} is charged to - the client address of a
   * {@code (tenant, user, address)} tuple key -, or {@code null} for account and address keys and
   * for a tuple without a known address. The account key of an attempt is reserved only after its
   * tuple key was admitted, so the budget of the tuple keys bounds both.
   */
  private String budgetBucketOf(LoginAttemptKey key) {
    if (key.addressScoped() || key.accountScoped()
        || StoreBackedLoginAttemptPolicy.NO_VALUE.equals(key.ip())
        || LoginAttemptKey.ANY_ADDRESS.equals(key.ip())) {
      return null;
    }
    return newKeyBudget.bucketOf(key.ip());
  }

  @Override
  public AttemptStatus completeFailure(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    requireNonNull(key, "key must not be null");
    requireNonNull(now, "now must not be null");
    requireNonNull(limits, "limits must not be null");
    boolean unrecorded;
    AttemptStatus status;
    synchronized (monitor) {
      adopt(key, limits, now);
      Ledger ledger = table.get(key, now);
      if (ledger == null) {
        ledger = new Ledger();
      } else {
        Instant lockedUntil = lockedUntil(ledger, limits);
        if (lockedUntil == null || !now.isBefore(lockedUntil)) {
          forgetOutdatedCounter(ledger, limits, now);
        }
      }
      ledger.release(now);
      ledger.count++;
      ledger.lastFailureAt = now;
      ledger.limits = limits;
      unrecorded = !store(key, ledger, now);
      if (unrecorded) {
        failureNotRecorded(now);
      }
      Instant lockedUntil = lockedUntil(ledger, limits);
      status = lockedUntil == null
          ? AttemptStatus.open(ledger.count)
          : AttemptStatus.blocked(ledger.count, lockedUntil);
    }
    if (unrecorded) {
      auditUnrecorded(now);
    }
    evictionSignal.report(now);
    return status;
  }

  @Override
  public AttemptStatus completeSuccess(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    requireNonNull(key, "key must not be null");
    requireNonNull(now, "now must not be null");
    requireNonNull(limits, "limits must not be null");
    synchronized (monitor) {
      adopt(key, limits, now);
      Ledger ledger = table.get(key, now);
      if (ledger == null) {
        return AttemptStatus.open(0);
      }
      ledger.release(now);
      Instant lockedUntil = lockedUntil(ledger, limits);
      if (lockedUntil != null && now.isBefore(lockedUntil)) {
        // JS-SEC-123 (CWE-307): a success that arrives after the key was locked neither lifts
        // the lockout nor passes it.
        store(key, ledger, now);
        return AttemptStatus.blocked(ledger.count, lockedUntil);
      }
      ledger.count = 0;
      ledger.lastFailureAt = null;
      store(key, ledger, now);
      return AttemptStatus.open(0);
    }
  }

  @Override
  public void abandonAttempt(LoginAttemptKey key, Instant now) {
    requireNonNull(key, "key must not be null");
    requireNonNull(now, "now must not be null");
    synchronized (monitor) {
      Ledger ledger = table.get(key, now);
      if (ledger == null) {
        return;
      }
      ledger.release(now);
      store(key, ledger, now);
    }
  }

  // ── counter primitives ─────────────────────────────────────────────

  @Override
  public void recordFailure(LoginAttemptKey key, Instant at) {
    requireNonNull(key, "key must not be null");
    requireNonNull(at, "at must not be null");
    boolean unrecorded;
    synchronized (monitor) {
      Ledger ledger = table.get(key, at);
      if (ledger == null) {
        ledger = new Ledger();
      }
      ledger.count++;
      ledger.lastFailureAt = at;
      unrecorded = !store(key, ledger, at);
      if (unrecorded) {
        failureNotRecorded(at);
      }
    }
    if (unrecorded) {
      auditUnrecorded(at);
    }
    evictionSignal.report(at);
  }

  @Override
  public int failureCount(LoginAttemptKey key) {
    requireNonNull(key, "key must not be null");
    synchronized (monitor) {
      Ledger ledger = table.peek(key);
      return ledger == null ? 0 : ledger.count;
    }
  }

  @Override
  public Optional<Instant> lastFailureAt(LoginAttemptKey key) {
    requireNonNull(key, "key must not be null");
    synchronized (monitor) {
      Ledger ledger = table.peek(key);
      return ledger == null ? Optional.empty() : Optional.ofNullable(ledger.lastFailureAt);
    }
  }

  @Override
  public void reset(LoginAttemptKey key) {
    requireNonNull(key, "key must not be null");
    synchronized (monitor) {
      table.remove(key);
    }
  }

  // ── operator access (SB07, CWE-645) ────────────────────────────────

  /**
   * {@inheritDoc}
   *
   * <p>Walks the table once - at most the configured bound - under the monitor. Every matching
   * entry loses counter and last failure; an entry that has an attempt in flight keeps the
   * reservation and stays until it is reported, every other one is removed.
   *
   * @since 00.84.30
   */
  @Override
  public int resetAccount(TenantId tenant, String canonicalUserName, Instant now) {
    requireNonNull(now, "now must not be null");
    LoginAttemptKey account = LoginAttemptKey.forAccount(tenant, canonicalUserName);
    String tupleUserId = LoginAttemptKey.accountUserId(canonicalUserName);
    synchronized (monitor) {
      List<LoginAttemptKey> matching = new ArrayList<>();
      table.forEach((key, ledger) -> {
        if (key.equals(account)
            || (key.tenant().equals(account.tenant()) && key.userId().equals(tupleUserId))) {
          matching.add(key);
        }
      });
      int cleared = 0;
      for (LoginAttemptKey key : matching) {
        Ledger ledger = table.peek(key);
        if (ledger == null) {
          continue;
        }
        if (ledger.count > 0) {
          cleared++;
        }
        ledger.count = 0;
        ledger.lastFailureAt = null;
        ledger.pruneReservations(now);
        store(key, ledger, now);
      }
      return cleared;
    }
  }

  /**
   * {@inheritDoc}
   *
   * <p>Visits only the entries the table protects - live lockouts and attempts in flight -, not
   * every key. Before the walk, the store adopts {@code accountLimits} and {@code addressLimits}
   * as the limits of the first operation, as the first atomic operation would: entries written
   * through the counter primitives only - the counters the Eclipse-Store adapter loads after a
   * restart - then carry deadlines and are found. Limits the store already knows stay.
   *
   * @since 00.84.30
   */
  @Override
  public List<LockedKey> lockedKeys(Instant now, int limit, AttemptLimits accountLimits,
                                    AttemptLimits addressLimits) {
    return collectLockedKeys(now, limit, accountLimits, addressLimits, null);
  }

  /**
   * {@inheritDoc}
   *
   * <p>Filters during the one walk over the protected entries, so the limit counts the keys of
   * {@code tenant} alone (SC013).
   *
   * @since 00.87.00
   */
  @Override
  public List<LockedKey> lockedKeys(Instant now, int limit, AttemptLimits accountLimits,
                                    AttemptLimits addressLimits, TenantId tenant) {
    return collectLockedKeys(now, limit, accountLimits, addressLimits,
        tenant == null ? TenantId.DEFAULT : tenant);
  }

  /** The locked keys, of {@code tenant} only unless it is {@code null}. */
  private List<LockedKey> collectLockedKeys(Instant now, int limit, AttemptLimits accountLimits,
                                            AttemptLimits addressLimits, TenantId tenant) {
    requireNonNull(now, "now must not be null");
    requireNonNull(accountLimits, "accountLimits must not be null");
    if (limit < 1) {
      throw new IllegalArgumentException("limit must be >= 1: " + limit);
    }
    List<LockedKey> locked = new ArrayList<>();
    synchronized (monitor) {
      adopt(false, accountLimits, now);
      if (addressLimits != null) {
        adopt(true, addressLimits, now);
      }
      table.forEachProtected((key, ledger) -> {
        if (tenant != null && !key.tenant().equals(tenant)) {
          return true;
        }
        AttemptLimits effective = ledger.limits != null ? ledger.limits : knownLimitsFor(key);
        Instant lockedUntil = effective == null ? null : lockedUntil(ledger, effective);
        if (lockedUntil != null && now.isBefore(lockedUntil)) {
          locked.add(new LockedKey(key, ledger.count, lockedUntil));
        }
        return locked.size() < limit;
      });
    }
    locked.sort(Comparator.comparing(LockedKey::lockedUntil));
    return List.copyOf(locked);
  }

  // ── internals ──────────────────────────────────────────────────────

  /**
   * Writes {@code ledger} back with the deadlines that follow from its content; an entry that
   * holds nothing any more is removed.
   *
   * @return {@code false} when the key is new and the table refused it
   */
  private boolean store(LoginAttemptKey key, Ledger ledger, Instant now) {
    AttemptLimits effective = ledger.limits != null ? ledger.limits : knownLimitsFor(key);
    Instant reservedUntil = ledger.latestReservationEnd();
    Instant lockedUntil = effective == null ? null : lockedUntil(ledger, effective);
    Instant counterEnds = ledger.lastFailureAt == null
        ? null
        : effective == null ? Instant.MAX : plus(ledger.lastFailureAt, effective.window());
    Instant expiresAt = latest(latest(lockedUntil, counterEnds), reservedUntil);
    if (expiresAt == null) {
      table.remove(key);
      return true;
    }
    // SL012 (CWE-307): a counter one failure short of its lockout - or one whose limits are not
    // known yet - goes only after the plain entries
    boolean retainLonger = ledger.count > 0
        && (effective == null || ledger.count >= Math.max(1, effective.failureThreshold() - 1));
    return table.put(key, ledger, expiresAt, latest(lockedUntil, reservedUntil), retainLonger,
        now);
  }

  /**
   * Caller holds the monitor. JS-SEC-122 (CWE-770): a failure that found no room is counted and
   * reported - the table is full of lockouts and attempts in flight, and this key is not among
   * them.
   */
  private void failureNotRecorded(Instant now) {
    unrecordedFailures++;
    if (lastUnrecordedWarning != null
        && now.isBefore(plus(lastUnrecordedWarning, UNRECORDED_WARNING_INTERVAL))
        && !now.isBefore(lastUnrecordedWarning)) {
      return;
    }
    lastUnrecordedWarning = now;
    logger().warn("bruteforce/failure-not-recorded: a failed login arrived for a key the store no"
        + " longer tracked while all its entries were locked or in flight; the failure was not"
        + " counted ({} so far).", unrecordedFailures);
  }

  /**
   * SL018 (CWE-778): a failure that found no room reaches the audit trail as well, as
   * {@link eu.jsentinel.jcustos.audit.RateLimitExceeded} with the scope
   * {@link LoginAttemptPolicy#AUDIT_SCOPE_FAILURE_NOT_RECORDED}, bundled once a second. Called
   * after the monitor is left, so the audit sink never runs while the store is locked.
   */
  private void auditUnrecorded(Instant now) {
    refusalAudit.refused(new LoginRefusalAudit.Key(
        LoginAttemptPolicy.AUDIT_SCOPE_FAILURE_NOT_RECORDED, "", "", maxEntries,
        RefusalAuditThrottle.INTERVAL), now);
    refusalAudit.sweepIfDue(now);
  }

  /**
   * Remembers the first limits seen for the kind of {@code operationKey} - account or address -
   * and derives the deadlines of the entries of that kind that carry none.
   */
  private void adopt(LoginAttemptKey operationKey, AttemptLimits limits, Instant now) {
    adopt(operationKey.addressScoped(), limits, now);
  }

  /** Caller holds the monitor. {@link #adopt(LoginAttemptKey, AttemptLimits, Instant)} by kind. */
  private void adopt(boolean address, AttemptLimits limits, Instant now) {
    if ((address ? knownAddressLimits : knownLimits) != null) {
      return;
    }
    if (address) {
      knownAddressLimits = limits;
    } else {
      knownLimits = limits;
    }
    List<LoginAttemptKey> withoutLimits = new ArrayList<>();
    table.forEach((key, ledger) -> {
      if (ledger.limits == null && key.addressScoped() == address) {
        withoutLimits.add(key);
      }
    });
    for (LoginAttemptKey key : withoutLimits) {
      Ledger ledger = table.peek(key);
      if (ledger != null) {
        store(key, ledger, now);
      }
    }
  }

  private AttemptLimits knownLimitsFor(LoginAttemptKey key) {
    return key.addressScoped() ? knownAddressLimits : knownLimits;
  }

  private static Instant lockedUntil(Ledger ledger, AttemptLimits limits) {
    if (ledger.lastFailureAt == null || ledger.count < limits.failureThreshold()) {
      return null;
    }
    return plus(ledger.lastFailureAt, limits.lockout());
  }

  /** Drops a counter whose last failure lies a full window back. */
  private static void forgetOutdatedCounter(Ledger ledger, AttemptLimits limits, Instant now) {
    if (ledger.lastFailureAt != null && !now.isBefore(plus(ledger.lastFailureAt, limits.window()))) {
      ledger.count = 0;
      ledger.lastFailureAt = null;
    }
  }

  private static Instant latest(Instant a, Instant b) {
    if (a == null) {
      return b;
    }
    if (b == null) {
      return a;
    }
    return a.isAfter(b) ? a : b;
  }

  private static Instant plus(Instant instant, Duration duration) {
    try {
      return instant.plus(duration);
    } catch (DateTimeException | ArithmeticException overflow) {
      return Instant.MAX;
    }
  }

  /** Mutable per-key state; only touched under the monitor. */
  private static final class Ledger {
    private int count;
    private Instant lastFailureAt;
    private AttemptLimits limits;
    /** End of each attempt in flight, oldest first; {@code null} while there is none. */
    private ArrayDeque<Instant> reservations;

    private int inFlight() {
      return reservations == null ? 0 : reservations.size();
    }

    private void reserve(Instant until) {
      if (reservations == null) {
        reservations = new ArrayDeque<>(2);
      }
      reservations.addLast(until);
    }

    /** Drops lapsed reservations, then the oldest one that is still running. */
    private void release(Instant now) {
      pruneReservations(now);
      if (reservations != null) {
        reservations.pollFirst();
        if (reservations.isEmpty()) {
          reservations = null;
        }
      }
    }

    private void pruneReservations(Instant now) {
      if (reservations == null) {
        return;
      }
      while (!reservations.isEmpty() && !reservations.peekFirst().isAfter(now)) {
        reservations.pollFirst();
      }
      if (reservations.isEmpty()) {
        reservations = null;
      }
    }

    private Instant earliestReservationEnd() {
      return reservations == null ? null : reservations.peekFirst();
    }

    private Instant latestReservationEnd() {
      return reservations == null ? null : reservations.peekLast();
    }
  }
}
