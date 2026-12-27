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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptStore;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptKey;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosRoot.LoginAttemptLedger;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;

import static java.util.Objects.requireNonNull;

/**
 * Eclipse-Store-backed {@link LoginAttemptStore}.
 *
 * <p>JS-SEC-122 (CWE-307, CWE-770) and JS-SEC-123 (CWE-367): the adapter
 * implements the atomic attempt operations. The decisions are taken by an
 * {@link InMemoryLoginAttemptStore} that the storage root holds as its
 * working state ({@link WorkingState}); what Eclipse Store persists is, as
 * before, counter and last-failure instant per key. Every operation runs
 * under the storage's write lock, asks the working state, and then copies
 * the outcome for the key — and every key the working state dropped on the
 * way — into the persistent table, which writes those entries and nothing
 * else (JS-SEC-125).</p>
 *
 * <ul>
 *   <li><strong>Lockouts</strong> follow from counter, last failure and the
 *       limits of the calling policy, so they survive a restart without a
 *       field of their own — the persisted record is unchanged.</li>
 *   <li><strong>Attempts in flight</strong> are working state only; a
 *       restart forgets them, which is correct, as no request survives it
 *       either.</li>
 *   <li><strong>Bound</strong>: at most
 *       {@link CapacityBound#DEFAULT_MAX_ENTRIES} keys. Expired counters are
 *       removed from the persistent table as well; a live lockout is never
 *       evicted; a store full of live lockouts refuses new keys.</li>
 *   <li><strong>Address keys</strong> (JS-SEC-062): the counter of a client
 *       address is persisted under {@link LoginAttemptKey#forAddress}, a key
 *       of the existing shape, so the format is unchanged; for IPv6 its
 *       {@code ip} is the prefix bucket, such as {@code 2001:db8:1:2::/64}.
 *       The policy takes no reservation on it (exit review RF03): it reads
 *       counter and last failure, which the adapter answers from the
 *       persistent table, and reports failures. After a restart the working
 *       state derives an address lockout from the limits of the first address
 *       failure, not from the shorter limits of the accounts; until then the
 *       policy derives the lockout from the restored counter with its own
 *       address limits.</li>
 *   <li><strong>Account keys</strong> (JS-SEC-166): the counter of an account
 *       across all addresses is persisted under {@link LoginAttemptKey#forAccount},
 *       a key of the existing shape as well.</li>
 * </ul>
 *
 * <p>The storage is embedded in one process: it carries lockouts across a restart
 * of one node, but several nodes cannot share it (JS-SEC-166).</p>
 *
 * <p>SB07 (CWE-645): because a lockout survives a restart here, a restart is
 * no way out of a lockout an attacker keeps on an account. {@link #resetAccount}
 * and {@link #lockedKeys(Instant, int, AttemptLimits, AttemptLimits) lockedKeys}
 * let an operator see and lift it through the policy's
 * {@code LoginAttemptAdministration}; the unlock is written through and survives a
 * restart as well, and the overview lists the surviving lockouts right after a
 * restart, before any attempt has run.</p>
 *
 * <p>SL196 (CWE-460), decision SL196-D1: when the transaction of an operation fails, an
 * operation that cannot lift a lockout keeps its effect in the working state and is stored with
 * the next successful write - an attempt begun, a failure counted, a success (which never lifts
 * a live lockout), an abandoned attempt, the operator overview. {@link #reset} and
 * {@link #resetAccount}, which can lift a lockout, are taken back: the counters of the keys they
 * touched are put back into the working state from the restored table; the working state of
 * every other key, its attempts in flight included, stays as it is.</p>
 */
final class EclipseStoreLoginAttemptStore implements LoginAttemptStore {

  /**
   * {@link #mutate} of an operation that cannot lift a lockout (decision SL196-D1): it counts
   * against a key, releases the attempt in flight of a request that has ended, or clears a
   * counter below the threshold after a correct password. Kept when the transaction fails.
   */
  private static final boolean RESTRICTION = true;
  /** {@link #mutate} of an operation that can lift a lockout; taken back when the transaction fails. */
  private static final boolean RELIEF = false;
  /** Identity under which the working state is preserved for a failed write (SL196). */
  private static final Object RUNTIME_PRESERVATION = new Object();

  private final EclipseStoreJCustosStorage storage;
  private final int maxEntries;

  EclipseStoreLoginAttemptStore(EclipseStoreJCustosStorage storage) {
    this(storage, CapacityBound.DEFAULT_MAX_ENTRIES);
  }

  /**
   * Test seam for the bound. The working state is shared by every adapter instance of one
   * storage, so the bound that counts is the one of the instance that touches the storage first.
   */
  EclipseStoreLoginAttemptStore(EclipseStoreJCustosStorage storage, int maxEntries) {
    this.storage = storage;
    this.maxEntries = CapacityBound.requirePositiveCapacity(maxEntries);
  }

  /**
   * The working state of the login-attempt store: the deciding in-memory store and the keys it
   * has dropped since the adapter last looked. Not persisted - the root keeps it in a
   * {@code transient} field and it is rebuilt from the persistent table after a restart.
   */
  static final class WorkingState {
    private final Set<LoginAttemptKey> dropped = new LinkedHashSet<>();
    private final InMemoryLoginAttemptStore live;

    WorkingState(int maxEntries) {
      this.live = new InMemoryLoginAttemptStore(maxEntries, dropped::add);
    }
  }

  // ── atomic attempt operations (JS-SEC-122, JS-SEC-123) ─────────────

  @Override
  public AttemptStatus tryBeginAttempt(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    requireNonNull(key, "key must not be null");
    requireNonNull(now, "now must not be null");
    requireNonNull(limits, "limits must not be null");
    return mutate(key, RESTRICTION, live -> live.tryBeginAttempt(key, now, limits));
  }

  @Override
  public AttemptStatus completeFailure(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    requireNonNull(key, "key must not be null");
    requireNonNull(now, "now must not be null");
    requireNonNull(limits, "limits must not be null");
    return mutate(key, RESTRICTION, live -> live.completeFailure(key, now, limits));
  }

  @Override
  public AttemptStatus completeSuccess(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    requireNonNull(key, "key must not be null");
    requireNonNull(now, "now must not be null");
    requireNonNull(limits, "limits must not be null");
    // SL196: a success never lifts a live lockout (JS-SEC-123); it clears a counter below the
    // threshold after the password was proven, which may stay in force when the storage fails
    return mutate(key, RESTRICTION, live -> live.completeSuccess(key, now, limits));
  }

  @Override
  public void abandonAttempt(LoginAttemptKey key, Instant now) {
    requireNonNull(key, "key must not be null");
    requireNonNull(now, "now must not be null");
    // SL196: releases the reservation of a request that has ended; it lifts no counter
    mutate(key, RESTRICTION, live -> {
      live.abandonAttempt(key, now);
      return null;
    });
  }

  // ── counter primitives ─────────────────────────────────────────────

  @Override
  public void recordFailure(LoginAttemptKey key, Instant at) {
    requireNonNull(key, "key must not be null");
    requireNonNull(at, "at must not be null");
    mutate(key, RESTRICTION, live -> {
      live.recordFailure(key, at);
      return null;
    });
  }

  @Override
  public int failureCount(LoginAttemptKey key) {
    requireNonNull(key, "key must not be null");
    return storage.read(() -> {
      LoginAttemptLedger ledger = storage.tables().loginAttempts.get(key);
      return ledger == null ? 0 : ledger.count();
    });
  }

  @Override
  public Optional<Instant> lastFailureAt(LoginAttemptKey key) {
    requireNonNull(key, "key must not be null");
    return storage.read(() -> {
      LoginAttemptLedger ledger = storage.tables().loginAttempts.get(key);
      return ledger == null ? Optional.<Instant>empty() : Optional.of(ledger.lastFailureAt());
    });
  }

  @Override
  public void reset(LoginAttemptKey key) {
    requireNonNull(key, "key must not be null");
    mutate(key, RELIEF, live -> {
      live.reset(key);
      return null;
    });
  }

  // ── operator access (SB07, CWE-645) ────────────────────────────────

  /**
   * Clears the account key and the tuple keys of the account in the working state, then removes
   * every persisted counter of that account - under the write lock, so the unlock survives a
   * restart. Attempts in flight stay in the working state, which is not persisted anyway.
   *
   * @since 00.84.30
   */
  @Override
  public int resetAccount(TenantId tenant, String canonicalUserName, Instant now) {
    requireNonNull(now, "now must not be null");
    LoginAttemptKey account = LoginAttemptKey.forAccount(tenant, canonicalUserName);
    String tupleUserId = LoginAttemptKey.accountUserId(canonicalUserName);
    Predicate<LoginAttemptKey> ofAccount = key -> key.equals(account)
        || (key.tenant().equals(account.tenant()) && key.userId().equals(tupleUserId));
    // SL196: an operator unlock lifts lockouts - taken back with the storage, for this account
    return storage.write(() -> {
      WorkingState runtime = preservedRuntime(live -> restoreCounters(live, ofAccount));
      int cleared = runtime.live.resetAccount(tenant, canonicalUserName, now);
      StoredTable<LoginAttemptKey, LoginAttemptLedger> persistent = storage.tables().loginAttempts;
      removeDropped(runtime, persistent);
      // the working state holds no counter for these keys any more; neither does the storage
      persistent.removeIf((key, ledger) -> ofAccount.test(key));
      return cleared;
    });
  }

  /**
   * Answers from the working state, which derives each lockout from counter, last failure and
   * the limits of the calling policy. After a restart the loaded counters carry no limits; the
   * working state adopts the policy's limits first, so the overview lists the lockouts that
   * survived the restart before any attempt has run.
   *
   * @since 00.84.30
   */
  @Override
  public List<LockedKey> lockedKeys(Instant now, int limit, AttemptLimits accountLimits,
                                    AttemptLimits addressLimits) {
    requireNonNull(now, "now must not be null");
    requireNonNull(accountLimits, "accountLimits must not be null");
    if (limit < 1) {
      throw new IllegalArgumentException("limit must be >= 1: " + limit);
    }
    // the write lock: the first call after a restart builds the working state, and adopting the
    // limits may let it drop counters that have run out, which the persistent copy follows.
    // SL196: that drops only what has expired and lifts no lockout - kept when the storage fails
    return storage.writeRestriction(() -> {
      WorkingState runtime = runtime();
      List<LockedKey> locked = runtime.live.lockedKeys(now, limit, accountLimits, addressLimits);
      removeDropped(runtime, storage.tables().loginAttempts);
      return locked;
    });
  }

  /**
   * {@inheritDoc}
   *
   * <p>Filters during the walk of the working state, so the limit counts the keys of
   * {@code tenant} alone (SC013).
   *
   * @since 00.87.00
   */
  @Override
  public List<LockedKey> lockedKeys(Instant now, int limit, AttemptLimits accountLimits,
                                    AttemptLimits addressLimits, TenantId tenant) {
    requireNonNull(now, "now must not be null");
    requireNonNull(accountLimits, "accountLimits must not be null");
    if (limit < 1) {
      throw new IllegalArgumentException("limit must be >= 1: " + limit);
    }
    return storage.writeRestriction(() -> { // SL196: as above
      WorkingState runtime = runtime();
      List<LockedKey> locked =
          runtime.live.lockedKeys(now, limit, accountLimits, addressLimits, tenant);
      removeDropped(runtime, storage.tables().loginAttempts);
      return locked;
    });
  }

  // ── working state and its persistent copy ──────────────────────────

  /**
   * Runs one operation on the working state under the write lock and brings the persistent
   * table up to date: the key the operation was about, and every key the working state dropped
   * because it expired or had to make room. Only those entries are written (JS-SEC-125) - until
   * 00.84.00 every failed login rewrote the map of all tracked keys.
   */
  private <R> R mutate(LoginAttemptKey key, boolean restriction,
                       Function<InMemoryLoginAttemptStore, R> operation) {
    Supplier<R> write = () -> {
      WorkingState runtime = restriction
          ? runtime()
          : preservedRuntime(live -> restoreCounter(live, key));
      R result = operation.apply(runtime.live);
      StoredTable<LoginAttemptKey, LoginAttemptLedger> persistent = storage.tables().loginAttempts;
      removeDropped(runtime, persistent);

      int failures = runtime.live.failureCount(key);
      Optional<Instant> lastFailureAt = runtime.live.lastFailureAt(key);
      if (failures > 0 && lastFailureAt.isPresent()) {
        LoginAttemptLedger current = new LoginAttemptLedger(failures, lastFailureAt.get());
        if (!current.equals(persistent.get(key))) {
          persistent.put(key, current);
        }
      } else {
        // a key that only has an attempt in flight holds nothing worth persisting
        persistent.remove(key);
      }
      return result;
    };
    // SL196, decision SL196-D1: what cannot lift a lockout keeps its effect when the storage
    // cannot write; what can lift one is taken back with the storage
    return restriction ? storage.writeRestriction(write) : storage.write(write);
  }

  /**
   * SL196: the working state, preserved for a failed write of an operation that can lift a
   * lockout. Should the transaction fail, {@code resync} puts the counters of the keys the
   * operation touched back into the working state from the restored table - after the table,
   * as it is preserved before the table changes. Every other key keeps its working state,
   * including its attempts in flight: a failed unlock of one account does not open the gate of
   * the attempts in flight of any other key. A touched key whose counter is put back loses its
   * own attempts in flight, as after a restart.
   *
   * @param resync puts the touched counters back; runs on the working state, if there is one
   */
  private WorkingState preservedRuntime(Consumer<InMemoryLoginAttemptStore> resync) {
    EclipseStoreJCustosRoot root = storage.root();
    storage.preserve(RUNTIME_PRESERVATION, () -> () -> {
      WorkingState runtime = root.loginAttemptRuntime;
      if (runtime != null) {
        resync.accept(runtime.live);
      }
    });
    return runtime();
  }

  /** Puts the persisted counter of {@code key}, if there is one, back into {@code live}. */
  private void restoreCounter(InMemoryLoginAttemptStore live, LoginAttemptKey key) {
    LoginAttemptLedger ledger = storage.tables().loginAttempts.get(key);
    if (ledger != null) {
      live.restore(key, ledger.count(), ledger.lastFailureAt());
    }
  }

  /** Puts the persisted counters of the keys matching {@code touched} back into {@code live}. */
  private void restoreCounters(InMemoryLoginAttemptStore live,
                               Predicate<LoginAttemptKey> touched) {
    StoredTable<LoginAttemptKey, LoginAttemptLedger> persistent = storage.tables().loginAttempts;
    for (LoginAttemptKey key : persistent.keys()) {
      if (touched.test(key)) {
        LoginAttemptLedger ledger = persistent.get(key);
        live.restore(key, ledger.count(), ledger.lastFailureAt());
      }
    }
  }

  /** Returns the working state, building it from the persistent table on first use. */
  private WorkingState runtime() {
    EclipseStoreJCustosRoot root = storage.root();
    WorkingState runtime = root.loginAttemptRuntime;
    if (runtime == null) {
      runtime = new WorkingState(maxEntries);
      StoredTable<LoginAttemptKey, LoginAttemptLedger> persistent = storage.tables().loginAttempts;
      for (LoginAttemptKey key : persistent.keys()) {
        LoginAttemptLedger ledger = persistent.get(key);
        runtime.live.restore(key, ledger.count(), ledger.lastFailureAt());
      }
      // a storage written before the bound existed can hold more keys than the bound allows
      removeDropped(runtime, persistent);
      root.loginAttemptRuntime = runtime;
    }
    return runtime;
  }

  private static void removeDropped(WorkingState runtime,
                                    StoredTable<LoginAttemptKey, LoginAttemptLedger> persistent) {
    for (LoginAttemptKey dropped : runtime.dropped) {
      persistent.remove(dropped);
    }
    runtime.dropped.clear();
  }
}
