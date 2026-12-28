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
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.BruteForceLimitReached;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.RefusalAuditThrottle;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.net.AddressBucket;
import eu.jsentinel.jcustos.util.BoundedAttemptTable;
import eu.jsentinel.jcustos.util.CapacityBound;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;

import java.time.Clock;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiFunction;
import java.util.function.Predicate;

/**
 * In-memory {@link LoginAttemptPolicy} suitable for single-node demos
 * and small deployments.
 * <p>
 * Counts failures per (username, clientAddress) pair plus an additional
 * username-only counter so an attacker cannot cycle clients to evade the
 * combined counter. The username passes through the configured
 * {@link SubjectKeyCanonicalizer} (default: NFKC, lower-case, trimmed), the
 * client address is trimmed and lower-cased, before either is used as a key.
 * <p>
 * After {@link LoginAttemptConfiguration#failureThreshold()} failures
 * inside {@link LoginAttemptConfiguration#window()} the key is locked
 * for {@link LoginAttemptConfiguration#initialLockout()}. Repeated
 * breaches double the lockout up to
 * {@link LoginAttemptConfiguration#maxLockout()} (progressive backoff).
 * A successful login resets both counters - unless a lockout is in force,
 * which a success never lifts (see {@link #confirmSuccess}).
 *
 * <h2>Password spraying: the address counter (JS-SEC-062, CWE-307)</h2>
 *
 * <p>The two counters above are per account. One address that tries a
 * password or two against each of many accounts stays below all of them.
 * With {@link LoginAttemptLimits#perAddress()} set, a third counter on the
 * client address alone catches that: its own threshold, window and
 * progressive lockout, the same capacity bound and the same promise never to
 * evict a live lockout. The counter is used only for an attempt that carries
 * a client address. It counts <strong>failures only</strong>: it takes no
 * reservation and refuses an attempt only while the address is locked (exit
 * review RF03), so concurrent logins of different accounts behind one NAT
 * address do not throttle each other. Attempts from one address that were
 * admitted before its threshold was reached are still checked; the overshoot
 * is bounded by the {@linkplain #credentialCheckGate() credential-check gate},
 * see {@link LoginAttemptLimits.AddressLimit}. An IPv6 address is counted per
 * prefix of {@link LoginAttemptLimits.AddressLimit#ipv6PrefixLength()} bits,
 * an IPv4 address exactly ({@link LoginAttemptLimits.AddressLimit#bucketOf}).
 * A successful login does not reset the counter - an attacker with one
 * account of their own could otherwise reset the counter of the address they
 * spray from. A lockout of the address is audited as
 * {@link BruteForceLimitReached} with an empty user name and the address
 * bucket as client address. Without {@code perAddress} - the default - the
 * counter does not exist.
 *
 * <h2>Concurrent credential checks (JS-SEC-063, CWE-770)</h2>
 *
 * <p>{@link #credentialCheckGate()} returns the gate of the policy's
 * {@link LoginAttemptLimits}: unbounded by default, a fixed number of permits
 * with {@link LoginAttemptLimits#maxConcurrentCredentialChecks()}.
 *
 * <h2>Attempts in flight (JS-SEC-123, CWE-367)</h2>
 *
 * <p>{@link #beforeAttempt} does not merely read. Under the policy's monitor
 * it checks the lockouts, counts the attempt as in flight on both account
 * counters - the (user, address) pair and the user name, not on the address
 * counter - and allows it only while {@code failures + inFlight} stays below
 * the threshold. The report that follows - {@link #recordFailure},
 * {@link #confirmSuccess}/{@link #recordSuccess} or {@link #abandonAttempt} -
 * releases the reservation. Fifty requests that arrive together therefore
 * get at most {@code failureThreshold} evaluations; the others receive
 * {@link LoginAttemptDecision.LockedOut} with the time until a slot frees up.
 * A reservation whose report never comes lapses after
 * {@link #ATTEMPT_RESERVATION_TTL}.
 *
 * <h2>Attempts without a user name (SL010, CWE-645)</h2>
 *
 * <p>An attempt whose user name is missing, blank or canonically empty - a token, API-key or
 * device sign-in that passes no name - has no user-name counter: it is checked, reserved and
 * counted on the (empty name, address) pair and, with {@link LoginAttemptLimits#perAddress()}, on
 * the address counter only. Nameless attempts from different addresses therefore no longer share
 * one counter, one lockout and one budget of {@code failureThreshold} attempts in flight; until
 * 00.87.00 five failures from anywhere locked every nameless sign-in. An attempt with neither a
 * user name nor a client address still has its pair - the one pair all such attempts share -, so
 * it stays throttled, and a lockout of that pair refuses all of them; the first such attempt is
 * logged as {@code bruteforce/unattributable-attempt}. A caller with an identifier of its own (a
 * device id, a key id) passes it as the user name to be throttled per identifier.
 *
 * <h2>Capacity (JS-SEC-122, CWE-307, CWE-770)</h2>
 *
 * <p>Each of the maps (account and user name, and the address map when the
 * address counter is on) holds at most {@code maxEntries} keys - a hard
 * bound. A key that is locked or has an attempt in flight is never evicted;
 * an address has no attempts in flight, so its entry is protected while it is
 * locked.
 * State that has expired (failures older than the window, a lockout that
 * ended more than {@code maxLockout} ago) is dropped on the next call via an
 * expiry index. When room is still needed the unprotected entry written
 * longest ago goes; when every entry is protected, an attempt on a new key
 * is denied with {@link LoginAttemptDecision.LockedOut} until the first
 * lockout ends, and {@code bruteforce/capacity-exhausted} is logged.
 *
 * <p>SL012 (CWE-307, CWE-770): the unprotected entries are not evicted by age alone. A counter
 * one failure short of its threshold ({@code failures >= failureThreshold - 1}) and the lockout
 * level a key keeps for one {@code maxLockout} after its lockout ended - what lets a repeat
 * offender escalate - are evicted only when no other unprotected entry is left; until 00.87.00 a
 * flood of {@code maxEntries} throwaway names pushed them out, reset the victim's counter and
 * kept the progressive lockout on its first level. Under enough pressure such entries can still
 * be evicted, the one written longest ago first; each eviction of an entry that held failures or
 * a lockout level is counted, logged as {@code bruteforce/counter-evicted} at most once a minute
 * and audited with the scope {@link LoginAttemptPolicy#AUDIT_SCOPE_COUNTER_EVICTED}.
 *
 * <p>SL012: one client address may create at most a quarter of {@code maxEntries} new
 * (user, address) keys per failure window, and at least 16 - an IPv6 address counted on its
 * prefix, the one of {@link LoginAttemptLimits#perAddress()} or 64 bits. An attempt that would
 * create a further key is refused with {@link LoginAttemptDecision.LockedOut} until the window of
 * the address ends, and audited with the scope
 * {@link LoginAttemptPolicy#AUDIT_SCOPE_NEW_KEY_BUDGET}; attempts on keys that exist, and attempts
 * from other addresses, are not affected. An attempt without a client address is not charged. The
 * budget applies whether or not the address counter is on; it is charged in
 * {@link #beforeAttempt} only.
 *
 * <p>SB06 (CWE-770, CWE-400): the size of every key is bounded as well. The
 * user name is the canonicaliser's output passed through
 * {@link SubjectKeyCanonicalizer#boundedKey(String)} - at most
 * {@link SubjectKeyCanonicalizer#MAX_KEY_LENGTH} (256) code units, whatever
 * canonicaliser the policy was built with - and the address text at most
 * {@link AddressBucket#MAX_TEXT_LENGTH} (80). The key text of a table is
 * therefore at most {@code maxEntries} times 336 code units for the
 * (user, address) map, {@code maxEntries} times 256 for the user-name map and
 * {@code maxEntries} times 80 for the address map - with the default bound of
 * 100 000 keys roughly 64 MiB, 49 MiB and 15 MiB of UTF-16 text in the worst
 * case (Latin-1 names take half).
 *
 * <h2>Audit</h2>
 *
 * <p>The policy emits audit events through the
 * {@link JCustosServiceResolver#securityAuditService() resolved}
 * {@link JCustosAuditService}:
 *
 * <ul>
 *   <li>{@link LoginFailed} on every
 *       {@link #recordFailure(LoginAttemptContext) recordFailure} - the one
 *       event of a rejected login, see {@link LoginAttemptPolicy#recordFailure}</li>
 *   <li>{@link BruteForceLimitReached} the first time a key crosses the
 *       failure threshold - with an empty user name when the key is an
 *       address</li>
 *   <li>{@link eu.jsentinel.jcustos.audit.RateLimitExceeded} when the
 *       {@link #credentialCheckGate() gate} defers attempts - at most one a
 *       second, with the number of deferrals in {@code eventsInWindow}
 *       (exit review RF11)</li>
 *   <li>since 00.87.00 (SL018, CWE-778), {@link eu.jsentinel.jcustos.audit.RateLimitExceeded}
 *       for the attempts {@link #beforeAttempt} refuses - with the scope
 *       {@link LoginAttemptPolicy#AUDIT_SCOPE_LOCKOUT} for a lockout or a threshold used up by
 *       attempts in flight (subject: the canonical user name, the address bucket of an address
 *       lockout, or the client address of an attempt without a user name), with
 *       {@link LoginAttemptPolicy#AUDIT_SCOPE_CAPACITY} for a new key refused because the tables
 *       are full - and, with {@link LoginAttemptPolicy#AUDIT_SCOPE_FAILURE_NOT_RECORDED}, for a
 *       failure that found no room. At most one event per key and second, with the number of
 *       refusals in {@code eventsInWindow}; held-back counts are published by the key's next
 *       refusal, by the sweep of a later {@link #beforeAttempt} at most once a second, and by
 *       {@link #flushRefusalAudit()}. Until 00.87.00 a refused attempt left no audit event, so
 *       an attack that went on during a lockout, and a throttle that refused every new account
 *       because it was full, were invisible to audit consumers.</li>
 * </ul>
 *
 * <p>Audit-sink failures never break the security flow that emitted them.
 * They are counted and logged as {@code bruteforce/audit-sink-failed}, at most
 * once a minute; until 00.84.00 they were swallowed without a trace.
 *
 * <h2>A failure that cannot be stored (JS-SEC-122, CWE-770)</h2>
 *
 * <p>A failure reported after its reservation lapsed finds no entry for its
 * key; when the table is full of lockouts and attempts in flight at that
 * moment, there is no room for one either. Such a failure is not counted
 * against the key - the table neither grows nor gives up a lockout - but it
 * is no longer lost silently: it is counted, logged as
 * {@code bruteforce/failure-not-recorded} at most once a minute, and the key
 * is not reported as locked by it. Attempts on that key are refused anyway
 * while the table stays full.</p>
 *
 * <h2>Seeing and lifting lockouts (SB07, CWE-645)</h2>
 *
 * <p>The policy implements {@link LoginAttemptAdministration}. Whoever knows a user name can
 * lock that account through the user-name counter, and the progressive backoff lets them keep it
 * locked with five requests every four hours; until 00.84.30 only a restart of the JVM - which
 * forgets every counter - lifted it. {@link #unlock} resets the user-name counter and every
 * (user, address) counter of the canonical user name - failures, lockout and lockout level -
 * under the monitor, and keeps the attempts in flight. Finding the (user, address) counters
 * walks the map once, at most {@code maxEntries} keys, while logins wait on the monitor; it is
 * an operator's action, not a per-request one. {@link #lockouts} visits only the entries the
 * table protects - live lockouts and attempts in flight.</p>
 *
 * <h2>Tenants (SC008, CWE-307, CWE-639)</h2>
 *
 * <p>Since 00.87.00 the user-name counter and the (user, address) counter are keyed on
 * {@link LoginAttemptContext#tenant()} as well - records, not joined text, so that no tenant and
 * user name pair can collide with another. The tenant text is bounded at
 * {@link #MAX_TENANT_KEY_LENGTH} like the user name (SB06/RF06, CWE-770). The address counter
 * stays shared by all tenants: an address belongs to no tenant, and a spray across the tenants
 * locks it as a spray across the accounts of one does. Every {@link LockoutInfo} reports the
 * tenant of its key; {@link #lockoutOf} and {@link #unlock} look up and lift only the counters of
 * the tenant they are given, {@link #lockouts(int)} lists the lockouts of all tenants and
 * {@link #lockouts(TenantId, int)} those of one (SC013). The address lockouts are listed under,
 * and lifted only for, {@link TenantId#DEFAULT}. Until 00.87.00
 * the policy kept one set of counters for all tenants and reported {@link TenantId#DEFAULT}.</p>
 */
public final class InMemoryLoginAttemptPolicy
    implements LoginAttemptPolicy, LoginAttemptAdministration, HasLogger {

  /**
   * How long an allowed attempt counts as in flight when no report follows. Long enough for a
   * memory-hard KDF behind a saturated limiter or a remote identity provider, short enough that
   * a caller which loses a report does not hold the slot for the length of a lockout.
   *
   * @since 00.84.00
   */
  public static final Duration ATTEMPT_RESERVATION_TTL = Duration.ofSeconds(30);

  /**
   * The longest tenant text a key holds (SC008, SB06/RF06, CWE-770): a longer tenant is keyed on
   * its digest key, see {@link SubjectKeyCanonicalizer#boundedKey(String, int)}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MAX_TENANT_KEY_LENGTH = SubjectKeyCanonicalizer.MAX_KEY_LENGTH;

  /** The tenant the address lockouts are reported under: they belong to no tenant (SC008). */
  private static final String DEFAULT_TENANT_KEY = TenantId.DEFAULT.value();

  /** At most one {@code bruteforce/capacity-exhausted} line per this interval. */
  private static final Duration CAPACITY_WARNING_INTERVAL = Duration.ofMinutes(1);

  private final LoginAttemptLimits limits;
  private final LoginAttemptConfiguration config;
  /** Thresholds of the address counter; {@code null} while it is off (JS-SEC-062). */
  private final LoginAttemptConfiguration addressConfig;
  /** The address limit itself, for the bucket of an address; {@code null} while it is off. */
  private final LoginAttemptLimits.AddressLimit addressLimit;
  private final CredentialCheckGate gate;
  private final Clock clock;
  private final JCustosAuditService auditService;
  private final SubjectKeyCanonicalizer canonicalizer;
  private final int maxEntries;
  private final Object monitor = new Object();
  private final BoundedAttemptTable<CombinedKey, State> byCombinedKey;
  private final BoundedAttemptTable<AccountKey, State> byUsername;
  /** {@code null} while the address counter is off. */
  private final BoundedAttemptTable<String, State> byAddress;
  private Instant lastCapacityWarning;
  private Instant lastUnrecordedWarning;
  /** Failures that found no room in a table (JS-SEC-122); guarded by {@link #monitor}. */
  private long unrecordedFailures;
  /** Whether {@code bruteforce/unattributable-attempt} was logged (SL010). */
  private final AtomicBoolean unattributableWarned = new AtomicBoolean();
  /** SL018 (CWE-778): the bundled audit of refused attempts and of failures not counted. */
  private final LoginRefusalAudit refusalAudit;
  /** Whether the last {@link #reserve} refused for capacity; guarded by {@link #monitor}. */
  private boolean lastRefusalWasCapacity;
  /** SL012: the address bucket the last refusal of {@link #reserve} was charged to, or null. */
  private String lastBudgetRefusal;
  /** SL012 (CWE-307, CWE-770): new keys per client address and window; guarded by the monitor. */
  private final NewKeyBudget newKeyBudget;
  /** SL012: evictions of counters that still held failures or a lockout level. */
  private final CounterEvictionSignal evictionSignal;

  /**
   * The sign-in path {@link SignInPathPolicies} bound this policy to (00.86.00, WebAuthn-6), or
   * {@code null} while it is unbound - an unbound policy counts {@link SignInPath#PASSWORD}, see
   * {@link #signInPath()}. Its lockouts, unlock outcomes and unlock audit roles name the path.
   * Written at most once, by {@link #bindSignInPath}; unbound and bound to the password path are
   * different states, so that a policy bound to the password path cannot be rebound to another.
   */
  private volatile SignInPath boundPath;

  /**
   * A policy with the limits of the environment - suitable for single-node deployments and for a
   * {@code META-INF/services} registration. Reads {@code security.login.attempts.*} /
   * {@code SECURITY_LOGIN_ATTEMPTS_*} through
   * {@link LoginAttemptConfigurationLoader#loadLimits()} (SB68, since 00.85.00); without any of
   * these keys the limits are {@code LoginAttemptLimits.of(LoginAttemptConfiguration.defaults())}
   * as before. Audit events are resolved from {@link JCustosServiceResolver} on each event.
   *
   * @throws IllegalArgumentException when a key carries an invalid value; the message names the
   *                                  key
   */
  public InMemoryLoginAttemptPolicy() {
    this(new LoginAttemptConfigurationLoader().loadLimits(), Clock.systemUTC(), null);
  }

  /**
   * @param config       throttling thresholds
   * @param clock        time source — fixed clocks make testing deterministic
   * @param auditService audit sink, or {@code null} to resolve from
   *                     {@link JCustosServiceResolver} on each event
   */
  public InMemoryLoginAttemptPolicy(LoginAttemptConfiguration config,
                                    Clock clock,
                                    JCustosAuditService auditService) {
    this(config, clock, auditService, CapacityBound.DEFAULT_MAX_ENTRIES);
  }

  /**
   * JS-SEC-048 (CWE-770): additionally bound the per-key maps. Both maps are keyed on
   * attacker-controlled username / client address, so a spray of distinct throwaway usernames would
   * otherwise grow the heap without limit. JS-SEC-122 (CWE-307, CWE-770): the bound is hard, and an
   * in-force lockout is never evicted (the RF01 invariant) - see the type description for what
   * happens when only lockouts remain.
   *
   * @param maxEntries per-map key cap (shared default {@link CapacityBound#DEFAULT_MAX_ENTRIES})
   */
  public InMemoryLoginAttemptPolicy(LoginAttemptConfiguration config,
                                    Clock clock,
                                    JCustosAuditService auditService,
                                    int maxEntries) {
    this(config, clock, auditService, maxEntries, SubjectKeyCanonicalizer.defaults());
  }

  /**
   * JS-SEC-123 (CWE-178): the canonicaliser decides which spellings of a user name are the same
   * account. Hand the same instance to the credential store, otherwise two accounts share one
   * counter or one account gets several.
   *
   * @param canonicalizer maps a user name onto its throttle key; non-null
   * @since 00.84.00
   */
  public InMemoryLoginAttemptPolicy(LoginAttemptConfiguration config,
                                    Clock clock,
                                    JCustosAuditService auditService,
                                    int maxEntries,
                                    SubjectKeyCanonicalizer canonicalizer) {
    this(LoginAttemptLimits.of(Objects.requireNonNull(config, "config")), clock, auditService,
        maxEntries, canonicalizer);
  }

  /**
   * JS-SEC-062 / JS-SEC-063: a policy with the address counter and the bound on concurrent
   * credential checks of {@code limits}, the default capacity and the default canonicaliser.
   *
   * @param limits       thresholds; non-null
   * @param clock        time source
   * @param auditService audit sink, or {@code null} to resolve from
   *                     {@link JCustosServiceResolver} on each event
   * @since 00.84.00
   */
  public InMemoryLoginAttemptPolicy(LoginAttemptLimits limits,
                                    Clock clock,
                                    JCustosAuditService auditService) {
    this(limits, clock, auditService, CapacityBound.DEFAULT_MAX_ENTRIES,
        SubjectKeyCanonicalizer.defaults());
  }

  /**
   * Full constructor (JS-SEC-062, JS-SEC-063).
   *
   * @param limits        thresholds, address counter and bound on concurrent credential checks;
   *                      non-null
   * @param clock         time source
   * @param auditService  audit sink, or {@code null} to resolve from
   *                      {@link JCustosServiceResolver} on each event
   * @param maxEntries    per-map key cap
   * @param canonicalizer maps a user name onto its throttle key; non-null
   * @since 00.84.00
   */
  public InMemoryLoginAttemptPolicy(LoginAttemptLimits limits,
                                    Clock clock,
                                    JCustosAuditService auditService,
                                    int maxEntries,
                                    SubjectKeyCanonicalizer canonicalizer) {
    this.limits = Objects.requireNonNull(limits, "limits");
    this.config = limits.perAccount();
    this.addressLimit = limits.perAddress().orElse(null);
    this.addressConfig = addressLimit == null ? null : addressLimit.asConfiguration();
    this.clock = Objects.requireNonNull(clock, "clock");
    this.auditService = auditService;
    this.canonicalizer = Objects.requireNonNull(canonicalizer, "canonicalizer");
    this.maxEntries = CapacityBound.requirePositiveCapacity(maxEntries);
    this.refusalAudit = new LoginRefusalAudit(auditService, config.failureThreshold(),
        config.window());
    this.evictionSignal = new CounterEvictionSignal(maxEntries, refusalAudit);
    this.byCombinedKey = new BoundedAttemptTable<>(maxEntries, null, this::onEviction);
    this.byUsername = new BoundedAttemptTable<>(maxEntries, null, this::onEviction);
    this.byAddress = addressConfig == null
        ? null
        : new BoundedAttemptTable<>(maxEntries, null, this::onEviction);
    this.newKeyBudget = new NewKeyBudget(maxEntries, addressLimit == null
        ? LoginAttemptLimits.DEFAULT_IPV6_PREFIX_LENGTH
        : addressLimit.ipv6PrefixLength());
    this.gate = CredentialCheckGate.of(limits, clock, auditService);
  }

  /**
   * @return the limits this policy counts with
   * @since 00.84.00
   */
  public LoginAttemptLimits limits() {
    return limits;
  }

  /**
   * The gate of this policy's {@link LoginAttemptLimits}; the same instance on every call.
   *
   * @return the gate
   * @since 00.84.00
   */
  @Override
  public CredentialCheckGate credentialCheckGate() {
    return gate;
  }

  /** Package-visible for tests: number of tracked combined-key entries (JS-SEC-048 bound). */
  int trackedCombinedKeyCount() {
    synchronized (monitor) {
      return byCombinedKey.size();
    }
  }

  /**
   * Package-visible for tests: the longest key text any table holds, in UTF-16 code units - the
   * user name, the address of a (user, address) key, or an address bucket (SB06 bound).
   */
  int longestTrackedKeyLength() {
    synchronized (monitor) {
      int[] longest = {0};
      byCombinedKey.forEach((key, state) -> longest[0] = Math.max(longest[0],
          Math.max(Math.max(key.username().length(), key.clientAddress().length()),
              key.tenant().length())));
      byUsername.forEach((key, state) -> longest[0] = Math.max(longest[0],
          Math.max(key.username().length(), key.tenant().length())));
      if (byAddress != null) {
        byAddress.forEach((key, state) -> longest[0] = Math.max(longest[0], key.length()));
      }
      return longest[0];
    }
  }

  /** Package-visible for tests: number of tracked username entries (JS-SEC-122 bound). */
  int trackedUsernameCount() {
    synchronized (monitor) {
      return byUsername.size();
    }
  }

  /** Package-visible for tests: number of tracked address entries (JS-SEC-062). */
  int trackedAddressCount() {
    synchronized (monitor) {
      return byAddress == null ? 0 : byAddress.size();
    }
  }

  /** Package-visible for tests: failures that found no room in a table (JS-SEC-122). */
  long unrecordedFailureCount() {
    synchronized (monitor) {
      return unrecordedFailures;
    }
  }

  @Override
  public LoginAttemptDecision beforeAttempt(LoginAttemptContext context) {
    Objects.requireNonNull(context, "context");
    Instant now = Instant.now(clock);
    CombinedKey combinedKey = combinedKey(context);
    // SL010 (CWE-645): an attempt without a user name has no user-name counter
    AccountKey usernameKey = accountKeyOf(combinedKey);
    String addressKey = addressKey(context);
    warnIfUnattributable(combinedKey);

    boolean capacityExhausted = false;
    LoginAttemptDecision decision;
    // SL018 (CWE-778): what the refusal is audited under; published after the monitor is left
    LoginRefusalAudit.Key refusal = null;
    synchronized (monitor) {
      State combined = byCombinedKey.get(combinedKey, now);
      State user = usernameKey == null ? null : byUsername.get(usernameKey, now);
      State address = addressKey == null ? null : byAddress.get(addressKey, now);

      // JS-SEC-062 (CWE-307): a spray across many accounts locks the address. The address counts
      // failures only (exit review RF03) - it refuses here while it is locked and takes no
      // reservation below, so concurrent logins behind one NAT address do not throttle each other.
      Optional<LoginAttemptDecision> locked = firstLockout(now, combined, user, address);
      if (locked.isPresent()) {
        decision = locked.get();
        refusal = lockedState(now, combined, user) != null
            ? accountRefusal(combinedKey)
            : addressRefusal(addressKey);
      } else {
        decision = reserve(combinedKey, usernameKey, addressKey,
            newKeyBudget.bucketOf(context.clientAddress()), combined, user, address, now);
        if (decision instanceof LoginAttemptDecision.LockedOut) {
          capacityExhausted = lastRefusalWasCapacity;
          if (lastBudgetRefusal != null) {
            refusal = budgetRefusalKey(lastBudgetRefusal);
          } else {
            refusal = capacityExhausted ? capacityRefusalKey() : accountRefusal(combinedKey);
          }
        }
      }
      if (capacityExhausted) {
        capacityExhausted = capacityWarningDue(now);
      }
    }
    if (capacityExhausted) {
      // JS-SEC-122 (CWE-770): never silent - the throttle is refusing accounts it does not track.
      logger().warn("bruteforce/capacity-exhausted: all {} tracked login keys are locked or have an "
          + "attempt in flight; attempts on further keys are denied until the first lockout ends.",
          maxEntries);
    }
    if (refusal != null) {
      refusalAudit.refused(refusal, now);
    }
    evictionSignal.report(now);
    refusalAudit.sweepIfDue(now);
    return decision;
  }

  /**
   * Caller holds the monitor. The saturation check and the reservation of an attempt that no
   * lockout refused; sets {@link #lastRefusalWasCapacity} when the answer is a capacity refusal
   * and {@link #lastBudgetRefusal} when it is a refusal of the new-key budget (SL012).
   *
   * @param budgetBucket the address bucket a new key is charged to, or {@code null} for an
   *                     attempt without a client address
   */
  private LoginAttemptDecision reserve(CombinedKey combinedKey, AccountKey usernameKey,
                                       String addressKey, String budgetBucket, State combined,
                                       State user, State address, Instant now) {
    lastRefusalWasCapacity = false;
    lastBudgetRefusal = null;
    // SL012 (CWE-307, CWE-770): an attempt that creates a (user, address) key is charged to the
    // budget of its address; a key that exists costs nothing
    boolean newKey = combined == null;
    // JS-SEC-123 (CWE-367): the check and the reservation are one step. Requests that arrive
    // together see each other's attempts in flight instead of all reading "below threshold".
    combined = prepare(combined, now, config);
    user = usernameKey == null ? null : prepare(user, now, config);
    Optional<LoginAttemptDecision> saturated = saturation(combined, now, config);
    if (saturated.isEmpty() && user != null) {
      saturated = saturation(user, now, config);
    }
    if (saturated.isPresent()) {
      return saturated.get();
    }

    if (newKey) {
      Optional<Instant> budgetEnds = newKeyBudget.refusedUntil(budgetBucket, now);
      if (budgetEnds.isPresent()) {
        lastBudgetRefusal = budgetBucket;
        return LoginAttemptDecision.lockedOut(nonNegative(now, budgetEnds.get()), 0);
      }
    }
    Instant reservedUntil = plus(now, ATTEMPT_RESERVATION_TTL);
    if (address == null && addressKey != null && !byAddress.hasRoomFor(addressKey, now)) {
      // JS-SEC-122 (CWE-770): the address map is full of live address lockouts; a new address
      // is refused, as a new account is, instead of evicting one of them or going uncounted.
      lastRefusalWasCapacity = true;
      return capacityRefusal(byAddress, now);
    }
    combined.reserve(reservedUntil);
    if (!store(byCombinedKey, combinedKey, combined, now, config)) {
      lastRefusalWasCapacity = true;
      return capacityRefusal(byCombinedKey, now);
    }
    if (newKey) {
      newKeyBudget.charge(budgetBucket, now, config.window());
    }
    if (user == null) {
      return LoginAttemptDecision.allowed();
    }
    user.reserve(reservedUntil);
    if (!store(byUsername, usernameKey, user, now, config)) {
      combined.release(now);
      store(byCombinedKey, combinedKey, combined, now, config);
      lastRefusalWasCapacity = true;
      return capacityRefusal(byUsername, now);
    }
    return LoginAttemptDecision.allowed();
  }

  /** @return the first of the account states that is locked, or {@code null} */
  private static State lockedState(Instant now, State combined, State user) {
    if (combined != null && combined.isLocked(now)) {
      return combined;
    }
    return user != null && user.isLocked(now) ? user : null;
  }

  /**
   * SL018: the key a refusal of the account counters is audited under - the canonical user name,
   * or, for an attempt without one (SL010), the client address of the (empty name, address) pair.
   */
  private LoginRefusalAudit.Key accountRefusal(CombinedKey combinedKey) {
    String subject = combinedKey.username().isEmpty()
        ? combinedKey.clientAddress()
        : combinedKey.username();
    return new LoginRefusalAudit.Key(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT,
        combinedKey.tenant(), subject, config.failureThreshold(), config.window());
  }

  /** SL018: the key a refusal of the address counter is audited under - the address bucket. */
  private LoginRefusalAudit.Key addressRefusal(String addressKey) {
    return new LoginRefusalAudit.Key(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT, DEFAULT_TENANT_KEY,
        addressKey, addressConfig.failureThreshold(), addressConfig.window());
  }

  /**
   * SL012: the key a refusal of the new-key budget is audited under - the address bucket, with
   * the budget as limit and the failure window as window.
   */
  private LoginRefusalAudit.Key budgetRefusalKey(String bucket) {
    return new LoginRefusalAudit.Key(LoginAttemptPolicy.AUDIT_SCOPE_NEW_KEY_BUDGET, "", bucket,
        newKeyBudget.budget(), config.window());
  }

  /**
   * SL012: told by the tables about every entry their bound evicts, under the monitor; counts the
   * ones that still held failures or a lockout level.
   */
  private void onEviction(Object key, State state) {
    if (state.failures > 0 || state.lockoutLevel > 0) {
      evictionSignal.evicted();
    }
  }

  /**
   * Package-visible for tests: evictions of counters that still held failures or a lockout level
   * (SL012).
   */
  long counterEvictionCount() {
    return evictionSignal.count();
  }

  /** SL018: the one key the capacity refusals of this policy are audited under. */
  private LoginRefusalAudit.Key capacityRefusalKey() {
    return new LoginRefusalAudit.Key(LoginAttemptPolicy.AUDIT_SCOPE_CAPACITY, "", "", maxEntries,
        RefusalAuditThrottle.INTERVAL);
  }

  /** SL018: the one key the failures this policy could not count are audited under. */
  private LoginRefusalAudit.Key unrecordedFailureKey() {
    return new LoginRefusalAudit.Key(LoginAttemptPolicy.AUDIT_SCOPE_FAILURE_NOT_RECORDED, "", "",
        maxEntries, RefusalAuditThrottle.INTERVAL);
  }

  /**
   * Publishes every refusal count still held back (SL018), due or not - call it when the policy
   * is shut down, since the counts live in memory. Held-back counts are otherwise published by
   * the next refusal of their key or by the sweep of a later {@link #beforeAttempt} call.
   *
   * @return the number of audit events published
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public int flushRefusalAudit() {
    return refusalAudit.flushAll(Instant.now(clock));
  }

  /** Package-visible for tests: refusals counted but not yet published (SL018). */
  long pendingRefusalAudit() {
    return refusalAudit.pendingRefusals();
  }

  @Override
  public LoginAttemptDecision peek(LoginAttemptContext context) {
    Objects.requireNonNull(context, "context");
    Instant now = Instant.now(clock);
    CombinedKey combinedKey = combinedKey(context);
    AccountKey usernameKey = accountKeyOf(combinedKey);
    String addressKey = addressKey(context);
    synchronized (monitor) {
      return firstLockout(now,
          byCombinedKey.get(combinedKey, now),
          usernameKey == null ? null : byUsername.get(usernameKey, now),
          addressKey == null ? null : byAddress.get(addressKey, now))
          .orElseGet(LoginAttemptDecision::allowed);
    }
  }

  @Override
  public void recordSuccess(LoginAttemptContext context) {
    confirmSuccess(context);
  }

  @Override
  public LoginAttemptDecision confirmSuccess(LoginAttemptContext context) {
    Objects.requireNonNull(context, "context");
    Instant now = Instant.now(clock);
    CombinedKey combinedKey = combinedKey(context);
    AccountKey usernameKey = accountKeyOf(combinedKey);
    String addressKey = addressKey(context);

    synchronized (monitor) {
      State combined = byCombinedKey.get(combinedKey, now);
      State user = usernameKey == null ? null : byUsername.get(usernameKey, now);
      State address = addressKey == null ? null : byAddress.get(addressKey, now);
      if (combined != null) {
        combined.release(now);
      }
      if (user != null) {
        user.release(now);
      }
      // JS-SEC-062: the address holds no reservation to give back (exit review RF03)
      Optional<LoginAttemptDecision> locked = firstLockout(now, combined, user, address);
      if (locked.isPresent()) {
        // JS-SEC-123 (CWE-307): the key was locked while this attempt was being checked. The
        // lockout stays, and the caller is told to deny the login.
        restore(byCombinedKey, combinedKey, combined, now, config);
        restore(byUsername, usernameKey, user, now, config);
        return locked.get();
      }
      if (combined != null) {
        combined.clear();
        store(byCombinedKey, combinedKey, combined, now, config);
      }
      if (user != null) {
        user.clear();
        store(byUsername, usernameKey, user, now, config);
      }
      // JS-SEC-062: the address counter keeps its failures - one account of the attacker's own
      // must not reset the counter of the address they spray from.
      return LoginAttemptDecision.allowed();
    }
  }

  @Override
  public void abandonAttempt(LoginAttemptContext context) {
    Objects.requireNonNull(context, "context");
    Instant now = Instant.now(clock);
    CombinedKey combinedKey = combinedKey(context);
    AccountKey usernameKey = accountKeyOf(combinedKey);

    // JS-SEC-126 (CWE-703): the check produced no verdict - release the slot, count nothing.
    synchronized (monitor) {
      State combined = byCombinedKey.get(combinedKey, now);
      if (combined != null) {
        combined.release(now);
        store(byCombinedKey, combinedKey, combined, now, config);
      }
      State user = usernameKey == null ? null : byUsername.get(usernameKey, now);
      if (user != null) {
        user.release(now);
        store(byUsername, usernameKey, user, now, config);
      }
      // JS-SEC-062: the address took no reservation (exit review RF03); nothing to give back
    }
  }

  @Override
  public void recordFailure(LoginAttemptContext context) {
    recordFailure(context, REASON_CREDENTIALS_REJECTED);
  }

  @Override
  public void recordFailure(LoginAttemptContext context, String reason) {
    Objects.requireNonNull(context, "context");
    Instant now = Instant.now(clock);
    CombinedKey combinedKey = combinedKey(context);
    AccountKey usernameKey = accountKeyOf(combinedKey);
    String addressKey = addressKey(context);

    State justLocked;
    Instant lockedUntil;
    int totalFailures;
    Instant addressLockedUntil = null;
    int addressFailures = 0;
    boolean unrecordedWarningDue = false;
    boolean unrecorded = false;
    long unrecordedSoFar = 0;
    synchronized (monitor) {
      State combined = recordOn(byCombinedKey, combinedKey, now, config);
      // SL010 (CWE-645): without a user name only the (empty name, address) pair and the address
      // count - a user-name counter of "" would be one lock for every nameless attempt
      State user = usernameKey == null ? null : recordOn(byUsername, usernameKey, now, config);
      // JS-SEC-062: recordOn releases no reservation on the address - it never took one
      State address = addressKey == null
          ? null
          : recordOn(byAddress, addressKey, now, addressConfig);
      justLocked = combined.justLocked ? combined : user != null && user.justLocked ? user : null;
      lockedUntil = justLocked == null ? null : justLocked.lockedUntil;
      totalFailures = justLocked == null ? 0 : justLocked.totalFailuresObserved;
      if (address != null && address.justLocked) {
        addressLockedUntil = address.lockedUntil;
        addressFailures = address.totalFailuresObserved;
      }
      if (combined.unrecorded || (user != null && user.unrecorded)
          || (address != null && address.unrecorded)) {
        unrecorded = true;
        unrecordedFailures++;
        unrecordedSoFar = unrecordedFailures;
        unrecordedWarningDue = unrecordedWarningDue(now);
      }
    }
    if (unrecordedWarningDue) {
      // JS-SEC-122 (CWE-770): never silent - a failure that does not count is a gap in the throttle.
      logger().warn("bruteforce/failure-not-recorded: a failed login arrived after its reservation"
          + " had lapsed and the {} tracked login keys were all locked or in flight; the failure"
          + " was not counted ({} so far).", maxEntries, unrecordedSoFar);
    }
    if (unrecorded) {
      // SL018 (CWE-778): the audit trail learns of it too, bundled once a second
      refusalAudit.refused(unrecordedFailureKey(), now);
    }
    evictionSignal.report(now);

    LoginFailureAudit.publish(auditService, Instant.now(clock), context, reason);
    if (justLocked != null) {
      auditBruteForceLimitReached(context, lockedUntil, totalFailures, now);
    }
    if (addressLockedUntil != null) {
      // JS-SEC-062: the lockout belongs to the address bucket, not to the account tried last
      auditBruteForceLimitReached(new LoginAttemptContext("", addressKey,
          context.sessionId(), context.timestamp()), addressLockedUntil, addressFailures, now);
    }
  }

  // ── LoginAttemptAdministration (SB07, CWE-645) ────────────────

  /**
   * Binds this policy to the sign-in path it counts (00.86.00, WebAuthn-6); called by
   * {@link SignInPathPolicies} while it is built. A policy is bound once: binding it to the path
   * it is already bound to changes nothing, binding it to any other path - also from or to
   * {@link SignInPath#PASSWORD} - is refused.
   *
   * @param path the path; non-null
   * @throws IllegalStateException when the policy is already bound to another path - one
   *                               instance never counts two paths
   */
  void bindSignInPath(SignInPath path) {
    Objects.requireNonNull(path, "path");
    synchronized (this) {
      if (!canBindSignInPath(path)) {
        throw new IllegalStateException("this policy already counts the sign-in path "
            + boundPath.code() + "; give every path its own policy instance");
      }
      boundPath = path;
    }
  }

  /**
   * @param path the path; non-null
   * @return whether {@link #bindSignInPath} would accept {@code path}: the policy is unbound or
   *         already bound to {@code path}
   */
  synchronized boolean canBindSignInPath(SignInPath path) {
    SignInPath bound = boundPath;
    return bound == null || bound == path;
  }

  /** @return the path this policy counts: the bound path, {@link SignInPath#PASSWORD} unbound */
  private SignInPath signInPath() {
    SignInPath bound = boundPath;
    return bound == null ? SignInPath.PASSWORD : bound;
  }

  /**
   * {@inheritDoc}
   *
   * <p>The path {@link SignInPathPolicies} bound this policy to; {@link SignInPath#PASSWORD}
   * otherwise.
   *
   * @since 00.86.00
   */
  @Override
  public Set<SignInPath> signInPaths() {
    return Set.of(signInPath());
  }

  /**
   * {@inheritDoc}
   *
   * <p>Looks up the counter of {@code userName} in {@code tenant} only ({@code null} means
   * {@link TenantId#DEFAULT}; SC008, since 00.87.00).
   *
   * @since 00.84.30
   */
  @Override
  public Optional<LockoutInfo> lockoutOf(TenantId tenant, String userName) {
    if (userName == null || userName.isBlank()) {
      return Optional.empty();
    }
    Instant now = Instant.now(clock);
    AccountKey usernameKey = new AccountKey(
        tenantKey(LockoutAdministrationSupport.tenantOrDefault(tenant)), canonicalUsername(userName));
    synchronized (monitor) {
      State user = byUsername.get(usernameKey, now);
      return user == null || !user.isLocked(now)
          ? Optional.empty()
          : Optional.of(lockoutInfo(LockoutInfo.Scope.ACCOUNT, usernameKey.tenant(),
              usernameKey.username(), "", user));
    }
  }

  /**
   * {@inheritDoc}
   *
   * @since 00.84.30
   */
  @Override
  public List<LockoutInfo> lockouts(int limit) {
    return collectLockouts(limit, null);
  }

  /**
   * {@inheritDoc}
   *
   * <p>Filters on the tenant of each key during the walk, so the limit counts the lockouts of
   * {@code tenant} alone (SC013). The address lockouts are listed for {@link TenantId#DEFAULT}
   * only: the address counter is shared by all tenants (SC008).
   *
   * @since 00.87.00
   */
  @Override
  public List<LockoutInfo> lockouts(TenantId tenant, int limit) {
    return collectLockouts(limit,
        tenantKey(LockoutAdministrationSupport.tenantOrDefault(tenant)));
  }

  /**
   * {@inheritDoc}
   *
   * <p>{@code true} since 00.87.00 (SC008): the account and tuple counters are kept per tenant,
   * and the shared address counter is reported under, and lifted only for,
   * {@link TenantId#DEFAULT}.
   *
   * @since 00.87.00
   */
  @Override
  public boolean separatesTenants() {
    return true;
  }

  /** The lockouts of every tenant, or of the tenant with key {@code tenantKey} only. */
  private List<LockoutInfo> collectLockouts(int limit, String tenantKey) {
    LockoutAdministrationSupport.requirePositiveLimit(limit);
    Instant now = Instant.now(clock);
    List<LockoutInfo> found = new ArrayList<>();
    synchronized (monitor) {
      // every table contributes at most limit entries, the soonest-ending first
      collectLockouts(byUsername, now, limit, found,
          key -> tenantKey == null || key.tenant().equals(tenantKey),
          (key, state) -> lockoutInfo(LockoutInfo.Scope.ACCOUNT, key.tenant(), key.username(),
              "", state));
      collectLockouts(byCombinedKey, now, limit, found,
          key -> tenantKey == null || key.tenant().equals(tenantKey),
          (key, state) -> lockoutInfo(LockoutInfo.Scope.ACCOUNT_AT_ADDRESS, key.tenant(),
              key.username(), key.clientAddress(), state));
      if (byAddress != null && (tenantKey == null || DEFAULT_TENANT_KEY.equals(tenantKey))) {
        // the address counter belongs to no tenant (SC008); it is reported under the default
        collectLockouts(byAddress, now, limit, found, key -> true,
            (key, state) -> lockoutInfo(LockoutInfo.Scope.ADDRESS, DEFAULT_TENANT_KEY, "", key,
                state));
      }
    }
    found.sort(Comparator.comparing(LockoutInfo::lockedUntil));
    return List.copyOf(found.size() > limit ? found.subList(0, limit) : found);
  }

  /**
   * {@inheritDoc}
   *
   * <p>Resets the user-name counter and every (user, address) counter of the canonical name in
   * {@code tenant} ({@code null} means {@link TenantId#DEFAULT}); the counters of the same name in
   * other tenants stay (SC008, since 00.87.00).
   *
   * @since 00.84.30
   */
  @Override
  public Result<UnlockOutcome, UnlockError> unlock(TenantId tenant, String userName, String actor) {
    Optional<UnlockError> invalid =
        LockoutAdministrationSupport.invalidArguments(userName, actor, "user name");
    if (invalid.isPresent()) {
      return Result.failure(invalid.get());
    }
    Instant now = Instant.now(clock);
    AccountKey usernameKey = new AccountKey(
        tenantKey(LockoutAdministrationSupport.tenantOrDefault(tenant)), canonicalUsername(userName));
    if (usernameKey.username().isEmpty()) {
      // SL010: no counter carries an empty name - that pair is the nameless attempts' one
      return Result.failure(new UnlockError.InvalidTarget(
          "the user name to unlock is empty once canonicalised"));
    }
    int reset = 0;
    synchronized (monitor) {
      List<CombinedKey> combinedKeys = new ArrayList<>();
      byCombinedKey.forEach((key, state) -> {
        if (key.account().equals(usernameKey)) {
          combinedKeys.add(key);
        }
      });
      for (CombinedKey key : combinedKeys) {
        reset += lift(byCombinedKey, key, now, config) ? 1 : 0;
      }
      reset += lift(byUsername, usernameKey, now, config) ? 1 : 0;
    }
    return LockoutAdministrationSupport.lifted(auditService, Instant.now(clock),
        UnlockOutcome.onPath(LockoutAdministrationSupport.tenantOrDefault(tenant),
            usernameKey.username(), "", reset, signInPath()),
        signInPath().accountLockoutAuditRole(), actor);
  }

  /**
   * {@inheritDoc}
   *
   * <p>The address counter is shared by all tenants (SC008) and belongs to
   * {@link TenantId#DEFAULT}, the tenant it is listed under: an unlock for another tenant is
   * refused with {@link UnlockError.ForeignTenant}, so that an administrator limited to one tenant
   * cannot lift the counter that protects every tenant (SC013, CWE-639). Until 00.87.00 any
   * tenant was accepted and reported back as given.
   *
   * <p>Since 00.87.00 (SL010) it also lifts the counter of the attempts without a user name from
   * {@code address} - the pair the lockout list shows with an empty user name and that
   * {@link #unlock} cannot name - in {@link TenantId#DEFAULT}; give the address as that list shows
   * it. Such pairs of other tenants expire with their lockout.
   *
   * @since 00.84.30
   */
  @Override
  public Result<UnlockOutcome, UnlockError> unlockAddress(TenantId tenant, String address,
                                                         String actor) {
    Optional<UnlockError> invalid =
        LockoutAdministrationSupport.invalidArguments(address, actor, "address");
    if (invalid.isPresent()) {
      return Result.failure(invalid.get());
    }
    if (!TenantId.DEFAULT.equals(LockoutAdministrationSupport.tenantOrDefault(tenant))) {
      return Result.failure(new UnlockError.ForeignTenant(
          "the address counter is shared by all tenants and belongs to the default tenant"));
    }
    Instant now = Instant.now(clock);
    String bucket = LockoutAdministrationSupport.addressBucket(addressLimit, address);
    // SL010: the (empty name, address) pair of the nameless attempts from this address - no
    // user name reaches it through unlock(...)
    CombinedKey nameless = new CombinedKey(tenantKey(TenantId.DEFAULT), "", normaliseAddress(address));
    int reset = 0;
    synchronized (monitor) {
      if (byAddress != null) {
        reset += lift(byAddress, bucket, now, addressConfig) ? 1 : 0;
      }
      reset += lift(byCombinedKey, nameless, now, config) ? 1 : 0;
    }
    return LockoutAdministrationSupport.lifted(auditService, Instant.now(clock),
        UnlockOutcome.onPath(TenantId.DEFAULT, "", bucket, reset, signInPath()),
        signInPath().addressLockoutAuditRole(), actor);
  }

  /**
   * Caller holds the monitor. Forgets failures, lockout and lockout level of {@code key} like a
   * successful login, keeps its attempts in flight (JS-SEC-122, JS-SEC-123), and writes the
   * entry back - or drops it when nothing is left.
   *
   * @return whether the entry held failures or a lockout
   */
  private static <K extends Comparable<? super K>> boolean lift(
      BoundedAttemptTable<K, State> table, K key, Instant now,
      LoginAttemptConfiguration thresholds) {
    State state = table.get(key, now);
    if (state == null) {
      return false;
    }
    boolean held = state.failures > 0 || state.lockedUntil != null || state.lockoutLevel > 0;
    state.clear();
    state.pruneReservations(now);
    store(table, key, state, now, thresholds);
    return held;
  }

  /**
   * Caller holds the monitor. Adds the live lockouts of {@code table} whose key {@code include}
   * accepts, at most {@code limit}.
   */
  private static <K extends Comparable<? super K>> void collectLockouts(
      BoundedAttemptTable<K, State> table, Instant now, int limit, List<LockoutInfo> found,
      Predicate<K> include, BiFunction<K, State, LockoutInfo> info) {
    int[] taken = {0};
    table.forEachProtected((key, state) -> {
      if (include.test(key) && state.isLocked(now)) {
        found.add(info.apply(key, state));
        taken[0]++;
      }
      return taken[0] < limit;
    });
  }

  private LockoutInfo lockoutInfo(LockoutInfo.Scope scope, String tenant, String userName,
                                  String address, State state) {
    return new LockoutInfo(scope, new TenantId(tenant), userName, address,
        state.totalFailuresObserved, state.lockedUntil, state.lockoutLevel, signInPath());
  }

  private <K extends Comparable<? super K>> State recordOn(
      BoundedAttemptTable<K, State> table, K key, Instant now,
      LoginAttemptConfiguration thresholds) {
    State state = prepare(table.get(key, now), now, thresholds);
    state.release(now);
    state.addFailure(now, thresholds);
    state.unrecorded = !store(table, key, state, now, thresholds);
    if (state.unrecorded) {
      // JS-SEC-122: nothing was stored, so there is no lockout to announce either
      state.justLocked = false;
    }
    return state;
  }

  /** Returns a state ready for this call: outdated failures dropped, lapsed reservations gone. */
  private static State prepare(State state, Instant now, LoginAttemptConfiguration thresholds) {
    if (state == null) {
      return new State();
    }
    state.justLocked = false;
    state.unrecorded = false;
    if (state.firstFailureAt != null
        && now.isAfter(plus(state.firstFailureAt, thresholds.window()))) {
      state.failures = 0;
      state.firstFailureAt = null;
    }
    state.pruneReservations(now);
    return state;
  }

  /**
   * The first lockout in force among {@code states}; {@code null} entries are skipped.
   *
   * @return the lockout, or empty when none of the states is locked
   */
  private static Optional<LoginAttemptDecision> firstLockout(Instant now, State... states) {
    for (State state : states) {
      Optional<LoginAttemptDecision> decision = lockoutDecision(state, now);
      if (decision.isPresent()) {
        return decision;
      }
    }
    return Optional.empty();
  }

  /** @return the lockout of {@code state}, or empty when it is absent or not locked */
  private static Optional<LoginAttemptDecision> lockoutDecision(State state, Instant now) {
    if (state == null || !state.isLocked(now)) {
      return Optional.empty();
    }
    return Optional.of(LoginAttemptDecision.lockedOut(nonNegative(now, state.lockedUntil),
        state.totalFailuresObserved));
  }

  /**
   * Denies when the failures counted plus the attempts in flight have used up the threshold.
   *
   * @return the denial, or empty while the threshold has room
   */
  private static Optional<LoginAttemptDecision> saturation(State state, Instant now,
                                                           LoginAttemptConfiguration thresholds) {
    if (state.failures + state.inFlight() < thresholds.failureThreshold()) {
      return Optional.empty();
    }
    return Optional.of(LoginAttemptDecision.lockedOut(
        nonNegative(now, state.earliestReservationEnd()), state.totalFailuresObserved));
  }

  /**
   * JS-SEC-122 (CWE-770): the map is full of lockouts and attempts in flight. The new key is
   * denied until the first of them ends - the map neither grows nor gives up a lockout.
   */
  private static LoginAttemptDecision capacityRefusal(BoundedAttemptTable<?, State> table,
                                                      Instant now) {
    Instant retryAt = table.earliestProtectionEnd().orElse(now);
    return LoginAttemptDecision.lockedOut(nonNegative(now, retryAt), 0);
  }

  private boolean unrecordedWarningDue(Instant now) {
    if (lastUnrecordedWarning != null
        && now.isBefore(plus(lastUnrecordedWarning, CAPACITY_WARNING_INTERVAL))
        && !now.isBefore(lastUnrecordedWarning)) {
      return false;
    }
    lastUnrecordedWarning = now;
    return true;
  }

  private boolean capacityWarningDue(Instant now) {
    if (lastCapacityWarning != null
        && now.isBefore(plus(lastCapacityWarning, CAPACITY_WARNING_INTERVAL))
        && !now.isBefore(lastCapacityWarning)) {
      return false;
    }
    lastCapacityWarning = now;
    return true;
  }

  /**
   * Writes {@code state} back with the deadlines that follow from its content and
   * {@code thresholds}; a state that holds nothing any more is removed.
   *
   * @return {@code false} when the key is new and the table refused it
   */
  private static <K extends Comparable<? super K>> boolean store(
      BoundedAttemptTable<K, State> table, K key, State state, Instant now,
      LoginAttemptConfiguration thresholds) {
    Instant reservedUntil = state.latestReservationEnd();
    Instant lockEnds = state.isLocked(now) ? state.lockedUntil : null;
    // failures count up to and including the instant the window ends, see prepare(...)
    Instant failuresEnd = state.firstFailureAt == null
        ? null
        : plus(plus(state.firstFailureAt, thresholds.window()), Duration.ofNanos(1));
    // the lockout level is remembered for one maxLockout after the lockout ended, so that a
    // repeat offender still escalates while the map does not keep every key for ever
    Instant levelEnds = state.lockedUntil == null
        ? null
        : plus(state.lockedUntil, thresholds.maxLockout());
    Instant expiresAt = latest(latest(failuresEnd, levelEnds), reservedUntil);
    if (expiresAt == null || !expiresAt.isAfter(now)) {
      table.remove(key);
      return true;
    }
    // SL012 (CWE-307): a counter one failure short of its lockout and a remembered lockout level
    // are what a flood of throwaway keys would wipe out - they go only after the plain entries
    boolean retainLonger = state.failures >= Math.max(1, thresholds.failureThreshold() - 1)
        || (levelEnds != null && levelEnds.isAfter(now));
    return table.put(key, state, expiresAt, latest(lockEnds, reservedUntil), retainLonger, now);
  }

  private static <K extends Comparable<? super K>> void restore(
      BoundedAttemptTable<K, State> table, K key, State state, Instant now,
      LoginAttemptConfiguration thresholds) {
    if (state != null) {
      store(table, key, state, now, thresholds);
    }
  }

  private CombinedKey combinedKey(LoginAttemptContext context) {
    return new CombinedKey(tenantKey(context.tenant()), canonicalUsername(context.username()),
        normaliseAddress(context.clientAddress()));
  }

  /**
   * SL010 (CWE-645): the user-name key of {@code combinedKey}, or {@code null} when the attempt
   * carries no user name - a missing, blank or canonically empty one. Such an attempt is counted on
   * the (empty name, address) pair and the address counter only, so nameless attempts from many
   * addresses do not share one counter, one lockout and one budget of attempts in flight.
   */
  private static AccountKey accountKeyOf(CombinedKey combinedKey) {
    return combinedKey.username().isEmpty() ? null : combinedKey.account();
  }

  /**
   * SL010: an attempt with neither a user name nor a client address can only be counted on the one
   * pair (empty name, no address) that every such attempt shares - a lockout of it refuses all of
   * them. Logged once per policy as {@code bruteforce/unattributable-attempt}.
   */
  private void warnIfUnattributable(CombinedKey combinedKey) {
    if (combinedKey.username().isEmpty() && combinedKey.clientAddress().isEmpty()
        && unattributableWarned.compareAndSet(false, true)) {
      logger().warn(LoginAttemptWarnings.UNATTRIBUTABLE_ATTEMPT_MESSAGE);
    }
  }

  /**
   * SC008 (CWE-307, CWE-639): the tenant as a key - its text, or the digest key of a text longer
   * than {@link #MAX_TENANT_KEY_LENGTH} (SB06/RF06, CWE-770): {@link TenantId} rejects only blank
   * values, and an application may take the tenant from a request.
   */
  private static String tenantKey(TenantId tenant) {
    String value = tenant == null ? TenantId.DEFAULT.value() : tenant.value();
    return SubjectKeyCanonicalizer.boundedKey(value, MAX_TENANT_KEY_LENGTH);
  }

  /**
   * JS-SEC-062: the key of the address counter - the address's bucket, an IPv6 prefix or the
   * exact IPv4 address - or {@code null} when the counter is off or the attempt carries no client
   * address: an address that is not known is not counted.
   */
  private String addressKey(LoginAttemptContext context) {
    String address = context.clientAddress();
    return addressLimit == null || address == null || address.isBlank()
        ? null
        : addressLimit.bucketOf(address);
  }

  /**
   * SB06 (CWE-770): the canonical user name, bounded at
   * {@link SubjectKeyCanonicalizer#MAX_KEY_LENGTH} whatever the canonicaliser returns - or
   * {@code ""}, no name, for a missing or blank value and for a blank canonical form (SL010), the
   * rule of {@link StoreBackedLoginAttemptPolicy}. A canonicaliser that does not trim, such as
   * {@link SubjectKeyCanonicalizer#exact()}, would otherwise keep {@code " "} as a user name, and
   * blank-name attempts from every address would share one user-name counter and one lockout.
   */
  private String canonicalUsername(String value) {
    if (value == null || value.isBlank()) {
      return "";
    }
    String canonical = SubjectKeyCanonicalizer.boundedKey(canonicalizer.canonicalize(value));
    return canonical.isBlank() ? "" : canonical;
  }

  /** SB06 (CWE-770): the address text, bounded at {@link AddressBucket#MAX_TEXT_LENGTH}. */
  private static String normaliseAddress(String value) {
    return value == null ? "" : AddressBucket.boundedText(value);
  }

  private static Duration nonNegative(Instant from, Instant to) {
    if (to == null || !to.isAfter(from)) {
      return Duration.ZERO;
    }
    return Duration.between(from, to);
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

  private void auditBruteForceLimitReached(
      LoginAttemptContext context, Instant lockedUntil, int totalFailures, Instant now) {
    // a failing sink is counted and reported by LoginFailureAudit (JS-SEC-123, CWE-778)
    LoginFailureAudit.publishLimitReached(auditService, Instant.now(clock), context,
        totalFailures, nonNegative(now, lockedUntil));
  }

  // ── State ─────────────────────────────────────────────────────

  /**
   * The (tenant, user, client) key. A record instead of a joined string, so a separator inside a
   * tenant or a user name cannot make two different triples collide.
   *
   * <p>SL016 (CWE-407): comparable - tenant, user, client, consistent with {@code equals} - so that
   * the hash table of {@link BoundedAttemptTable} keeps a bucket of keys with one hash, which an
   * attacker produces at will from user names such as {@code "az"} and {@code "b["}, as a balanced
   * tree instead of walking it under the policy's monitor on every login.
   */
  private record CombinedKey(String tenant, String username, String clientAddress)
      implements Comparable<CombinedKey> {

    private static final Comparator<CombinedKey> ORDER =
        Comparator.comparing(CombinedKey::tenant)
            .thenComparing(CombinedKey::username)
            .thenComparing(CombinedKey::clientAddress);

    /** @return the key of the user-name counter of the same tenant and user */
    AccountKey account() {
      return new AccountKey(tenant, username);
    }

    @Override
    public int compareTo(CombinedKey other) {
      return ORDER.compare(this, other);
    }
  }

  /**
   * SC008: the (tenant, user) key of the user-name counter; a record for the same reason as
   * {@link CombinedKey}, and comparable for the same reason (SL016).
   */
  private record AccountKey(String tenant, String username) implements Comparable<AccountKey> {

    private static final Comparator<AccountKey> ORDER =
        Comparator.comparing(AccountKey::tenant).thenComparing(AccountKey::username);

    @Override
    public int compareTo(AccountKey other) {
      return ORDER.compare(this, other);
    }
  }

  /**
   * Package-visible for tests (SL016): whether the keys of the account and (account, address)
   * tables order consistently with {@code equals}.
   *
   * @return {@code compareTo} of two keys built from the given components, first against second
   */
  static int compareCombinedKeys(String tenantA, String userA, String addressA,
                                 String tenantB, String userB, String addressB) {
    return new CombinedKey(tenantA, userA, addressA)
        .compareTo(new CombinedKey(tenantB, userB, addressB));
  }

  /** Package-visible for tests (SL016): {@code compareTo} of two user-name keys. */
  static int compareAccountKeys(String tenantA, String userA, String tenantB, String userB) {
    return new AccountKey(tenantA, userA).compareTo(new AccountKey(tenantB, userB));
  }

  /**
   * Per-key throttling state; only touched under the policy's monitor.
   * {@link #totalFailuresObserved} is the failure count since the key was last cleared - what the
   * {@link LoginAttemptDecision.LockedOut#failedAttempts()} field reports.
   */
  private static final class State {
    private int failures;
    private Instant firstFailureAt;
    private Instant lockedUntil;
    private int lockoutLevel;
    private boolean justLocked;
    /** The last {@code recordOn} found no room for this state (JS-SEC-122). */
    private boolean unrecorded;
    private int totalFailuresObserved;
    /** End of each attempt in flight, oldest first; {@code null} while there is none. */
    private ArrayDeque<Instant> reservations;

    private boolean isLocked(Instant now) {
      return lockedUntil != null && now.isBefore(lockedUntil);
    }

    private void addFailure(Instant now, LoginAttemptConfiguration config) {
      failures++;
      totalFailuresObserved++;
      if (firstFailureAt == null) {
        firstFailureAt = now;
      }
      if (failures >= config.failureThreshold()) {
        lockoutLevel++;
        lockedUntil = plus(now, lockoutDuration(lockoutLevel, config));
        failures = 0;
        firstFailureAt = null;
        justLocked = true;
      }
    }

    /**
     * A successful login, or an operator's unlock (SB07): everything but the attempts still in
     * flight is forgotten.
     */
    private void clear() {
      failures = 0;
      firstFailureAt = null;
      lockedUntil = null;
      lockoutLevel = 0;
      justLocked = false;
      totalFailuresObserved = 0;
    }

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

    private static Duration lockoutDuration(int level, LoginAttemptConfiguration config) {
      Duration initial = config.initialLockout();
      Duration max = config.maxLockout();

      // 1 -> initial, 2 -> 2x, 3 -> 4x ... capped at max
      long shift = Math.max(0, level - 1);
      Duration scaled;
      try {
        scaled = initial.multipliedBy(1L << Math.min(shift, 30));
      } catch (ArithmeticException overflow) {
        scaled = max;
      }
      return scaled.compareTo(max) > 0 ? max : scaled;
    }
  }
}
