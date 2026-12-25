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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Persistent counter store for the {@link LoginAttemptPolicy} family.
 * <p>
 * The existing default {@code InMemoryLoginAttemptPolicy} keeps its
 * counters in process memory — fine for a single-instance demo, but
 * unsuited for clustered deployments or for tracking lockouts across
 * restarts. {@link StoreBackedLoginAttemptPolicy} delegates counter
 * mutation and lookup to a {@code LoginAttemptStore}, so the lockout state
 * survives the process and - with a store that all nodes reach - is shared
 * across nodes.
 *
 * <p>The API is behaviour-flavoured rather than pure CRUD because
 * the data shape is so narrow (counter + timestamp): callers either
 * record an additional failure, ask how many failures the key has
 * accumulated, or reset it on a successful login.
 *
 * <p>Implementations must be thread-safe; concurrent
 * {@code recordFailure} calls happen on every failed login.
 *
 * <h2>Atomic attempt operations (since 00.84.00)</h2>
 *
 * <p>{@link #tryBeginAttempt}, {@link #completeFailure},
 * {@link #completeSuccess} and {@link #abandonAttempt} are what
 * {@link StoreBackedLoginAttemptPolicy} calls. They exist because the four
 * methods above cannot express two things a throttle needs (JS-SEC-122,
 * JS-SEC-123):
 *
 * <ul>
 *   <li><strong>whether a key is locked right now</strong> — a store that
 *       only sees a counter and a timestamp cannot tell a live lockout
 *       from a stale counter, so a bounded store evicted lockouts under a
 *       spray of new keys;</li>
 *   <li><strong>check and count as one step</strong> — with a read in
 *       {@code beforeAttempt} and a write after the credential check, any
 *       number of parallel requests passed the read before the first
 *       failure was counted.</li>
 * </ul>
 *
 * <p>The four operations have {@code default} implementations built on the
 * older methods, so an existing store keeps compiling and keeps its former
 * behaviour: no reservation, no protection of lockouts against the store's
 * own eviction. Since 00.87.00 the defaults apply the window of
 * {@link AttemptLimits} as the atomic stores do (ER55, CWE-684): a counter
 * whose last failure lies a full window back and that holds no live lockout
 * is forgotten before the next failure is counted. A store that wants the full guarantees overrides all four
 * and performs each as one atomic step per key —
 * {@link InMemoryLoginAttemptStore} and the Eclipse-Store adapter do. The
 * shared contract in {@code jCustos-persistence-testkit} states what an
 * atomic implementation has to satisfy. Since 00.85.00 (SB89) that includes
 * the bound: a binding of {@code AtomicLoginAttemptStoreContract} declares it
 * through {@code newBoundedStore(int)}, and the contract checks that a live
 * lockout survives a spray of new keys, that every new key of the spray is
 * still admitted because unlocked counters make room, and that a store full
 * of lockouts refuses a new key - see {@link #tryBeginAttempt}.
 *
 * <h2>Address keys (since 00.84.00)</h2>
 *
 * <p>With an address limit, {@link StoreBackedLoginAttemptPolicy} also counts
 * the failures of every attempt on {@link LoginAttemptKey#forAddress}
 * (JS-SEC-062, CWE-307) - an ordinary key with the reserved user id
 * {@link LoginAttemptKey#ADDRESS_USER_ID}, passed with limits of its own. Its
 * {@code ip} is the address's bucket: the exact IPv4 address, or an IPv6
 * prefix in CIDR notation such as {@code 2001:db8:1:2::/64}; a store keeps it
 * verbatim, like any other key. A store that derives the deadlines of restored
 * entries from limits it has seen should keep the limits of address keys apart
 * from those of account keys, as {@link InMemoryLoginAttemptStore} does.
 *
 * <p>The address key takes <strong>no reservation</strong> (exit review RF03):
 * the policy never calls {@link #tryBeginAttempt} or {@link #abandonAttempt}
 * on it. Before an attempt it reads {@link #failureCount} and
 * {@link #lastFailureAt} and derives the lockout from them; after a failed one
 * it calls {@link #completeFailure} for a key that has no attempt in flight.
 * A store therefore has to count such a failure without releasing anything -
 * an implementation that decrements a counter of attempts in flight must not
 * let it fall below zero - and its two read methods must see the failures the
 * atomic operations have recorded.
 *
 * <h2>Account keys (since 00.84.00)</h2>
 *
 * <p>{@link StoreBackedLoginAttemptPolicy} also counts every attempt on
 * {@link LoginAttemptKey#forAccount} (JS-SEC-166, CWE-307) - an ordinary key
 * whose user id starts with {@link LoginAttemptKey#ACCOUNT_USER_ID_PREFIX} and
 * whose address is {@link LoginAttemptKey#ANY_ADDRESS}, passed with the account
 * limits. A store keeps it like any other key and stores it verbatim. A store
 * that several nodes share has to perform each attempt operation atomically in
 * its backend, not behind a lock inside one JVM; see
 * {@code docs/security/deployment/cluster.md}.
 *
 * <h2>Precision of instants (since 00.84.00)</h2>
 *
 * <p>A store may keep instants coarser than {@link Instant} does - milliseconds
 * or whole seconds, as a JDBC {@code TIMESTAMP(3)} or {@code DATETIME} column
 * keeps them - and derive {@link AttemptStatus#blockedUntil()} from the stored
 * value. {@link StoreBackedLoginAttemptPolicy} still recognises the lockout a
 * failure caused, within
 * {@link StoreBackedLoginAttemptPolicy#STORE_INSTANT_TOLERANCE}, and publishes
 * {@code BruteForceLimitReached} for it; a coarser store does not get its
 * lockouts audited. The contract in {@code jCustos-persistence-testkit} runs
 * with sub-millisecond instants.
 *
 * <h2>Operator access (since 00.84.30)</h2>
 *
 * <p>{@link StoreBackedLoginAttemptPolicy} implements
 * {@link LoginAttemptAdministration} on top of {@link #reset},
 * {@link #resetAccount} and {@link #lockedKeys} (SB07, CWE-645): an operator
 * can see the lockouts and lift the one an attacker keeps on an account. The
 * two new methods have defaults, so an existing store keeps compiling; with
 * the defaults an unlock clears the account key only and the overview is
 * empty.
 *
 * <h2>Process-scoped stores (since 00.85.00)</h2>
 *
 * <p>{@link #isProcessScoped()} tells the bootstrap diagnostics whether the
 * counters end with the process (exit review RF02, CWE-307). A
 * {@link StoreBackedLoginAttemptPolicy} over such a store throttles no better
 * than an {@code InMemoryLoginAttemptPolicy}: a CLI started once per guess
 * never reaches the threshold, and every node of a cluster counts on its own.
 * The default answers {@code false}; {@link InMemoryLoginAttemptStore}
 * answers {@code true}.
 */
@ExperimentalJCustosApi
public interface LoginAttemptStore {

  /**
   * Whether this store keeps its counters in the memory of the running process only, so that
   * they end with the process and are not shared with other nodes (exit review RF02, CWE-307).
   * The bootstrap diagnostics {@code bruteforce/in-memory-standalone} and
   * {@code bruteforce/in-memory-with-shared-sessions} treat a
   * {@link StoreBackedLoginAttemptPolicy} over such a store like an
   * {@code InMemoryLoginAttemptPolicy}.
   *
   * <p>The default answers {@code false}, so an existing store is not reported. A store that
   * keeps its state on the heap and nowhere else - or a decorator around one - answers
   * {@code true}; {@link InMemoryLoginAttemptStore} does. The answer is advisory and changes no
   * throttling behaviour.
   *
   * @return {@code true} when the counters do not outlive the process
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  default boolean isProcessScoped() {
    return false;
  }

  /**
   * Increments the failure counter for {@code key} by one and updates
   * its last-failure instant to {@code at}.
   *
   * @param key failure dimension; must not be {@code null}
   * @param at  instant the failure occurred; must not be {@code null}
   */
  void recordFailure(LoginAttemptKey key, Instant at);

  /**
   * Returns the number of failures currently held against {@code key}.
   * Zero when the key has never failed or has been {@link #reset(LoginAttemptKey)}.
   *
   * @param key failure dimension; must not be {@code null}
   * @return non-negative failure count
   */
  int failureCount(LoginAttemptKey key);

  /**
   * Returns the timestamp of the most recent failure on {@code key},
   * if any.
   *
   * @param key failure dimension; must not be {@code null}
   * @return last failure instant, or empty when never failed
   */
  Optional<Instant> lastFailureAt(LoginAttemptKey key);

  /**
   * Clears any state associated with {@code key} — used after a
   * successful login to start the counter from zero again, and, since
   * 00.84.30, to lift a lockout on an operator's request (SB07): a policy's
   * {@link LoginAttemptAdministration#unlockAddress} resets the address key
   * with it, and the default {@link #resetAccount} the account key. A store
   * that wants operators to lift lockouts has nothing more to provide than
   * this method; {@link #resetAccount} and {@link #lockedKeys} add the
   * (account, address) keys and the overview.
   *
   * @param key failure dimension; must not be {@code null}
   */
  void reset(LoginAttemptKey key);

  /**
   * A key that is locked, as {@link #lockedKeys} reports it.
   *
   * @param key         the locked key; non-null
   * @param failures    failures held against the key; not negative
   * @param lockedUntil end of the lockout; non-null
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  record LockedKey(LoginAttemptKey key, int failures, Instant lockedUntil) {

    /** Validates the components. */
    public LockedKey {
      Objects.requireNonNull(key, "key");
      if (failures < 0) {
        throw new IllegalArgumentException("failures must be >= 0");
      }
      Objects.requireNonNull(lockedUntil, "lockedUntil");
    }
  }

  /**
   * Lifts the lockout of an account on an operator's request (SB07, CWE-645): clears the
   * account key {@link LoginAttemptKey#forAccount(TenantId, String) forAccount(tenant,
   * canonicalUserName)} and every tuple key of {@code tenant} whose {@code userId} is
   * {@link LoginAttemptKey#accountUserId(String) accountUserId(canonicalUserName)}, whatever its
   * address. Address keys and the keys of other accounts stay. A store that keeps attempts in
   * flight keeps them as well, so the reports that follow still release them.
   *
   * <p>The default resets the account key only - what the rightful user needs, because the
   * account key is what refuses them from every address - and reports {@code 1} when that key
   * held failures. A store that can find the tuple keys of an account overrides it;
   * {@link InMemoryLoginAttemptStore} and the Eclipse-Store adapter do.
   *
   * @param tenant            tenant of the account; {@code null} becomes {@link TenantId#DEFAULT}
   * @param canonicalUserName the user name after canonicalisation; non-blank
   * @param now               current instant; must not be {@code null}
   * @return the number of keys that held failures and were cleared
   * @since 00.84.30
   */
  default int resetAccount(TenantId tenant, String canonicalUserName, Instant now) {
    Objects.requireNonNull(now, "now must not be null");
    LoginAttemptKey account = LoginAttemptKey.forAccount(tenant, canonicalUserName);
    int held = failureCount(account) > 0 ? 1 : 0;
    reset(account);
    return held;
  }

  /**
   * The keys that are locked at {@code now}, for an operator's overview (SB07). A store derives
   * a lockout as the atomic operations do - from counter, last failure and the limits it last
   * saw for the key.
   *
   * <p>The calling policy hands over the limits it counts with. A store that learns its limits
   * from the atomic operations - {@link InMemoryLoginAttemptStore}, and the Eclipse-Store adapter
   * after a restart, whose loaded counters carry none - takes them as the limits of the first
   * operation, exactly as the first attempt would. Without them, an overview asked for right
   * after a restart would list nothing until some attempt had run, while the accounts stayed
   * locked.
   *
   * <p>The default reports nothing: a store that keeps only counter and timestamp cannot tell
   * the lockout duration of a key it is not asked about. {@link InMemoryLoginAttemptStore} and
   * the Eclipse-Store adapter override it.
   *
   * @param now           current instant; must not be {@code null}
   * @param limit         the most keys to report; at least 1
   * @param accountLimits the limits the policy counts account and (account, address) keys with;
   *                      must not be {@code null}
   * @param addressLimits the limits of the address keys (JS-SEC-062); {@code null} when the
   *                      policy keeps no address counter
   * @return at most {@code limit} locked keys, soonest-ending first where the store can tell;
   *         never {@code null}
   * @throws IllegalArgumentException when {@code limit} is below 1
   * @since 00.84.30
   */
  default List<LockedKey> lockedKeys(Instant now, int limit, AttemptLimits accountLimits,
                                     AttemptLimits addressLimits) {
    Objects.requireNonNull(now, "now must not be null");
    Objects.requireNonNull(accountLimits, "accountLimits must not be null");
    if (limit < 1) {
      throw new IllegalArgumentException("limit must be >= 1: " + limit);
    }
    return List.of();
  }

  /**
   * The keys of one tenant that are locked at {@code now} (SC013, CWE-639, CWE-668): as
   * {@link #lockedKeys(Instant, int, AttemptLimits, AttemptLimits)}, but only keys whose
   * {@link LoginAttemptKey#tenant()} is {@code tenant}, and the limit counts those keys alone -
   * the lockouts of other tenants sharing the store never crowd them out of the list.
   *
   * <p>The default asks {@link #lockedKeys(Instant, int, AttemptLimits, AttemptLimits)} for
   * {@code limit} keys, filters them and asks again for twice as many while the answer was full
   * and fewer than {@code limit} keys of the tenant were found. {@link InMemoryLoginAttemptStore}
   * and the Eclipse-Store adapter override it and filter during their one walk.
   *
   * @param now           current instant; must not be {@code null}
   * @param limit         the most keys of {@code tenant} to report; at least 1
   * @param accountLimits the limits the policy counts account and (account, address) keys with;
   *                      must not be {@code null}
   * @param addressLimits the limits of the address keys; {@code null} when the policy keeps no
   *                      address counter
   * @param tenant        the tenant whose keys are reported; {@code null} means
   *                      {@link TenantId#DEFAULT}
   * @return at most {@code limit} locked keys of {@code tenant}; never {@code null}
   * @throws IllegalArgumentException when {@code limit} is below 1
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default List<LockedKey> lockedKeys(Instant now, int limit, AttemptLimits accountLimits,
                                     AttemptLimits addressLimits, TenantId tenant) {
    Objects.requireNonNull(now, "now must not be null");
    Objects.requireNonNull(accountLimits, "accountLimits must not be null");
    if (limit < 1) {
      throw new IllegalArgumentException("limit must be >= 1: " + limit);
    }
    TenantId wanted = tenant == null ? TenantId.DEFAULT : tenant;
    int asked = limit;
    while (true) {
      List<LockedKey> all = lockedKeys(now, asked, accountLimits, addressLimits);
      List<LockedKey> own = all.stream()
          .filter(locked -> locked.key().tenant().equals(wanted))
          .limit(limit)
          .toList();
      if (own.size() >= limit || all.size() < asked || asked == Integer.MAX_VALUE) {
        return own;
      }
      asked = asked > Integer.MAX_VALUE / 2 ? Integer.MAX_VALUE : asked * 2;
    }
  }

  /**
   * The thresholds a policy hands to the atomic attempt operations.
   *
   * <p><strong>The window (ER55).</strong> On the store path the window is an
   * <em>inactivity</em> window, anchored at the last failure: a counter is
   * forgotten once no failure has been recorded for a full {@code window} and
   * the key holds no live lockout. Failures closer together than that add up
   * however long the chain grows. A lockout does not restart the count: when it
   * ends within the window, the counter still stands at the threshold, one
   * attempt at a time is admitted, and a single further failure locks the key
   * again - the flat lockout's answer to the progressive backoff of
   * {@code InMemoryLoginAttemptPolicy}, which instead counts in a fixed window
   * from the first failure and restarts the count at every lockout. Every
   * store applies the window: an atomic store in its own operations, a store
   * that keeps the SPI defaults through the default {@link #completeFailure}
   * (since 00.87.00).
   *
   * @param failureThreshold failures that lock a key; at least 1
   * @param window           a counter is forgotten once no failure has been
   *                         recorded for this long and no lockout is in
   *                         force; positive
   * @param lockout          how long a key stays locked after the failure
   *                         that reached the threshold; positive
   * @param reservationTtl   how long an admitted attempt is counted as in
   *                         flight when its outcome is never reported;
   *                         positive
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  record AttemptLimits(int failureThreshold, Duration window, Duration lockout,
                       Duration reservationTtl) {

    /** Validates the components. */
    public AttemptLimits {
      if (failureThreshold < 1) {
        throw new IllegalArgumentException("failureThreshold must be >= 1");
      }
      requirePositive(window, "window");
      requirePositive(lockout, "lockout");
      requirePositive(reservationTtl, "reservationTtl");
    }

    private static void requirePositive(Duration value, String name) {
      Objects.requireNonNull(value, name);
      if (value.isNegative() || value.isZero()) {
        throw new IllegalArgumentException(name + " must be positive");
      }
    }
  }

  /**
   * What a key looks like after an atomic attempt operation.
   *
   * @param failures     failures currently held against the key
   * @param blockedUntil present when the key refuses attempts: the end of
   *                     its lockout, the moment an attempt in flight frees
   *                     a slot, or — for a store that is full of live
   *                     lockouts — the moment the first of them ends
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  record AttemptStatus(int failures, Optional<Instant> blockedUntil) {

    /** Validates the components. */
    public AttemptStatus {
      if (failures < 0) {
        throw new IllegalArgumentException("failures must be >= 0");
      }
      Objects.requireNonNull(blockedUntil, "blockedUntil");
    }

    /**
     * @return {@code true} when the key refuses attempts
     */
    public boolean blocked() {
      return blockedUntil.isPresent();
    }

    /**
     * @param failures failures currently held against the key
     * @return a status that admits attempts
     */
    public static AttemptStatus open(int failures) {
      return new AttemptStatus(failures, Optional.empty());
    }

    /**
     * @param failures     failures currently held against the key
     * @param blockedUntil when the key admits attempts again
     * @return a status that refuses attempts
     */
    public static AttemptStatus blocked(int failures, Instant blockedUntil) {
      return new AttemptStatus(failures, Optional.of(blockedUntil));
    }
  }

  /**
   * Asks whether an attempt on {@code key} may proceed and, if so, counts
   * it as in flight — one step (JS-SEC-123, CWE-367).
   * <p>
   * An atomic implementation refuses when the key is locked, when the
   * failures held against it plus the attempts in flight have reached the
   * threshold, or when the key is new and the store is full of entries it
   * must not evict (JS-SEC-122, CWE-770). Otherwise it records the
   * reservation and admits. The default only evaluates the lockout from
   * {@link #failureCount} and {@link #lastFailureAt}; it reserves nothing.
   *
   * @param key    failure dimension; must not be {@code null}
   * @param now    current instant; must not be {@code null}
   * @param limits the caller's thresholds; must not be {@code null}
   * @return the key's status; {@link AttemptStatus#blocked()} means the
   *         attempt must not be evaluated
   * @since 00.84.00
   */
  default AttemptStatus tryBeginAttempt(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    Objects.requireNonNull(now, "now must not be null");
    Objects.requireNonNull(limits, "limits must not be null");
    return legacyLockStatus(key, now, limits);
  }

  /**
   * Reports that an admitted attempt failed: releases its reservation,
   * counts the failure and locks the key once the threshold is reached —
   * one step.
   *
   * <p>The counter follows the {@linkplain AttemptLimits#window() window} of
   * {@code limits}: a counter whose last failure lies a full window back and
   * that holds no live lockout is forgotten before the failure is counted, so
   * the failure starts a new count at one.
   *
   * <p>The default does this with the older methods: when {@link #lastFailureAt}
   * lies at least {@code window} before {@code now} and the key is not locked,
   * it calls {@link #reset} before {@link #recordFailure}. Until 00.87.00 it
   * never forgot a counter (ER55, CWE-684): failures added up over months, and
   * once a store had locked a key, every further single failure locked it
   * again. The three calls are not one atomic step; two failures that arrive
   * together after a quiet window may count as one, which is no worse than
   * the race between read and write the defaults have always had. A store
   * that implements this method atomically does the same in one step.
   *
   * @param key    failure dimension; must not be {@code null}
   * @param now    current instant; must not be {@code null}
   * @param limits the caller's thresholds; must not be {@code null}
   * @return the key's status after the failure
   * @since 00.84.00
   */
  default AttemptStatus completeFailure(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    Objects.requireNonNull(now, "now must not be null");
    Objects.requireNonNull(limits, "limits must not be null");
    forgetOutdatedCounter(key, now, limits);
    recordFailure(key, now);
    return legacyLockStatus(key, now, limits);
  }

  /**
   * Reports that an admitted attempt succeeded: releases its reservation
   * and clears the counter — unless the key is locked. A live lockout is
   * kept and reported (JS-SEC-123, CWE-307); the caller then denies the
   * login.
   *
   * @param key    failure dimension; must not be {@code null}
   * @param now    current instant; must not be {@code null}
   * @param limits the caller's thresholds; must not be {@code null}
   * @return the key's status; {@link AttemptStatus#blocked()} means the
   *         lockout stands and the login must be denied
   * @since 00.84.00
   */
  default AttemptStatus completeSuccess(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    Objects.requireNonNull(now, "now must not be null");
    Objects.requireNonNull(limits, "limits must not be null");
    AttemptStatus status = legacyLockStatus(key, now, limits);
    if (status.blocked()) {
      return status;
    }
    reset(key);
    return AttemptStatus.open(0);
  }

  /**
   * Gives back an admitted attempt that ended without an outcome — the
   * credential check was shed or threw (JS-SEC-126, CWE-703). The
   * reservation is released; the counter is not touched. The default does
   * nothing because the default {@link #tryBeginAttempt} reserves nothing.
   *
   * @param key failure dimension; must not be {@code null}
   * @param now current instant; must not be {@code null}
   * @since 00.84.00
   */
  default void abandonAttempt(LoginAttemptKey key, Instant now) {
    Objects.requireNonNull(key, "key must not be null");
    Objects.requireNonNull(now, "now must not be null");
  }

  /**
   * ER55 (CWE-684): resets a counter whose last failure lies a full window back, unless the key
   * is still locked - a lockout longer than the window is never cut short. The boundary is the
   * one of {@link InMemoryLoginAttemptStore}: at {@code lastFailureAt + window} the counter is
   * forgotten.
   */
  private void forgetOutdatedCounter(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    Optional<Instant> last = lastFailureAt(key);
    if (last.isEmpty() || now.isBefore(saturatingPlus(last.get(), limits.window()))) {
      return;
    }
    if (legacyLockStatus(key, now, limits).blocked()) {
      return;
    }
    reset(key);
  }

  private static Instant saturatingPlus(Instant instant, Duration duration) {
    try {
      return instant.plus(duration);
    } catch (DateTimeException | ArithmeticException overflow) {
      return Instant.MAX;
    }
  }

  private AttemptStatus legacyLockStatus(LoginAttemptKey key, Instant now, AttemptLimits limits) {
    int failures = failureCount(key);
    if (failures >= limits.failureThreshold()) {
      Optional<Instant> last = lastFailureAt(key);
      if (last.isPresent()) {
        Instant unlocksAt = last.get().plus(limits.lockout());
        if (now.isBefore(unlocksAt)) {
          return AttemptStatus.blocked(failures, unlocksAt);
        }
      }
    }
    return AttemptStatus.open(failures);
  }
}
