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
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore.AttemptLimits;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore.AttemptStatus;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore.LockedKey;
import eu.jsentinel.jcustos.net.AddressBucket;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import static java.util.Objects.requireNonNull;

/**
 * {@link LoginAttemptPolicy} that stores its failure counters in a
 * {@link LoginAttemptStore}.
 * <p>
 * Counter and last-failure timestamp survive a process restart — a
 * lockout earned on Monday is still in effect on Tuesday. Unlike the
 * {@link InMemoryLoginAttemptPolicy} default, this implementation
 * runs a <em>flat</em> lockout: once
 * {@link LoginAttemptConfiguration#failureThreshold()} failures have
 * accumulated, the key locks for
 * {@link LoginAttemptConfiguration#initialLockout()} starting at the
 * last failure. The progressive backoff that the in-memory policy
 * offers requires per-key history (lockout level, "just locked"
 * flag) that the narrower {@link LoginAttemptStore} contract does
 * not carry — applications that need progressive backoff stay on
 * the in-memory policy or wrap this one with a richer key store.
 *
 * <p><strong>Atomic attempts (JS-SEC-122, JS-SEC-123).</strong> The policy
 * talks to the store only through its atomic attempt operations:
 * {@link #beforeAttempt} is {@link LoginAttemptStore#tryBeginAttempt} — the
 * lockout check and the reservation in one step —, the reports are
 * {@link LoginAttemptStore#completeFailure},
 * {@link LoginAttemptStore#completeSuccess} and
 * {@link LoginAttemptStore#abandonAttempt}. With a store that implements
 * them atomically (the in-memory store, the Eclipse-Store adapter)
 * parallel requests cannot exceed the threshold, a late success does not
 * lift a lockout, a full store refuses new keys instead of evicting a
 * lockout, and a counter is forgotten once no failure has been recorded
 * for a full {@link LoginAttemptConfiguration#window()}. Since 00.87.00
 * (SL014) every store implements the four operations; a store that extends
 * {@link LegacyLoginAttemptStore} - the SPI defaults of earlier releases -
 * behaves as before 00.84.00, apart from the late success and the window, and
 * the policy logs {@code bruteforce/store-not-atomic} for it once, see
 * {@link #isStoreAtomic()}.
 *
 * <p><strong>The window (ER55, CWE-684).</strong> Every store applies
 * {@link LoginAttemptConfiguration#window()} as an inactivity window anchored at
 * the last failure: a counter is forgotten once no failure has been recorded for
 * a full window and the key holds no live lockout; failures closer together add
 * up. The count does not restart at a lockout. When a lockout ends within the
 * window, one attempt at a time is admitted and a single further failure locks
 * the key again for {@code initialLockout} - what this flat lockout has in place
 * of the progressive backoff. {@link InMemoryLoginAttemptPolicy} counts in a fixed
 * window from the first failure instead and restarts the count at every lockout;
 * see {@link LoginAttemptConfiguration}. With the {@link LoginAttemptConfiguration#defaults()
 * defaults} - window and lockout both 15 minutes - both policies admit a key with
 * a fresh count once its lockout has ended. Before 00.87.00 a store that relied on the
 * SPI defaults of those releases never forgot a counter: failures added up over months,
 * and after the first lockout every single failure locked the key again.
 *
 * <p><strong>Scope (JS-SEC-012, JS-SEC-166, CWE-307).</strong> Every attempt is
 * counted on two keys with the thresholds of
 * {@link LoginAttemptLimits#perAccount()}, as {@link InMemoryLoginAttemptPolicy}
 * counts it on its combined and its user-name counter:
 *
 * <ul>
 *   <li>the {@code (tenant, username, ip)} tuple - one user name from one source
 *       address;</li>
 *   <li>the account key {@link LoginAttemptKey#forAccount(TenantId, String)} -
 *       the account from every address, so distributed credential stuffing (one
 *       account, many addresses) locks the account once the threshold is reached
 *       in total.</li>
 * </ul>
 *
 * <p>Until 00.84.00 the policy counted the tuple only, and an attacker who
 * changed address after every few guesses was never locked out (JS-SEC-012);
 * whoever moved from the in-memory policy to this one to run several nodes lost
 * that protection. The account key is always on, as the user-name counter of the
 * in-memory policy is. <strong>Consequence:</strong> anybody who knows a user
 * name can lock that account for {@code initialLockout} by failing
 * {@code failureThreshold} times from any addresses - the same targeted lockout
 * the in-memory policy has always allowed. A success never lifts a lockout in
 * force; the next one is possible after it ends. The tuple, the account and the
 * address key are separate store operations, not one atomic step: a lockout of
 * one of them that sets in between them is caught by the next attempt.
 *
 * <p><strong>Attempts without a user name (SL010, CWE-645, since 00.87.00).</strong>
 * An attempt whose user name is missing, blank or canonically empty has no account
 * key: it is checked, reserved and counted on its tuple key - with the reserved user
 * id {@link LoginAttemptKey#ANONYMOUS_USER_ID} and the client address - and on the
 * address key only. Nameless attempts from different addresses therefore do not share
 * one counter, one lockout and one budget of attempts in flight. Until 00.87.00 every
 * such attempt was counted on the account key of the user name {@code "-"}: five
 * failures from anywhere locked every nameless sign-in, and the real account
 * {@code "-"} shared that counter. An attempt with neither a user name nor a client
 * address keeps the one tuple key all such attempts share, so it stays throttled; the
 * first one is logged as {@code bruteforce/unattributable-attempt}. Counters an older
 * release left under the account key of {@code "-"} are not read any more and expire
 * with the window.
 *
 * <p><strong>Password spraying (JS-SEC-062, CWE-307).</strong> With
 * {@link LoginAttemptLimits#perAddress()} set, the failures of every attempt
 * that carries a client address are also counted on the address key
 * {@link LoginAttemptKey#forAddress(TenantId, String)}, with the address
 * thresholds and the flat lockout of this policy ({@code initialLockout};
 * {@code maxLockout} is not used here). The key's address is the bucket of
 * {@link LoginAttemptLimits.AddressLimit#bucketOf(String)}: the IPv6 prefix of
 * {@link LoginAttemptLimits.AddressLimit#ipv6PrefixLength()} bits, or the exact
 * IPv4 address. The address counts <strong>failures only</strong> (exit review
 * RF03): {@link #beforeAttempt} reads its counter with
 * {@link LoginAttemptStore#failureCount} and
 * {@link LoginAttemptStore#lastFailureAt} and refuses while it is locked, but
 * reserves nothing on it, so concurrent logins of different accounts behind
 * one NAT address do not throttle each other; {@link #recordFailure} counts the
 * failure with {@link LoginAttemptStore#completeFailure}. Attempts from one
 * address that were admitted before its threshold was reached are still
 * checked; the overshoot is bounded by the credential-check gate, see
 * {@link LoginAttemptLimits.AddressLimit}. The account keys are asked first;
 * when the address then refuses, their reservations are given back. A
 * successful login does not touch the address's counter. User names pass
 * through {@link LoginAttemptKey#accountUserId(String)}, so no account can
 * share the counter of an address or of an account key.
 *
 * <p><strong>Several nodes (JS-SEC-166).</strong> Policies on several nodes that
 * share one store act as one throttle: a lockout earned through one node refuses
 * the attempt on every other node, and the reservations of all nodes together
 * stay within the threshold of the tuple and the account key - provided the store
 * performs each attempt operation atomically for every caller, not only within
 * one process. Every node passes its
 * own clock's instant to the store, so a skew between the node clocks lengthens or
 * shortens a lockout by up to that skew. The in-memory store and the Eclipse-Store
 * adapter live in one process and cannot be shared between nodes; the deployment
 * guide {@code docs/security/deployment/cluster.md} names what a shared store has
 * to provide. A shared store often keeps instants in milliseconds or whole seconds;
 * the policy still recognises the lockout a failure caused and audits it, within
 * {@link #STORE_INSTANT_TOLERANCE}.
 *
 * <p><strong>Audit of refusals (SL018, CWE-778, since 00.87.00).</strong> An attempt that
 * {@link #beforeAttempt} refuses because a key is locked or its threshold is used up by attempts
 * in flight is audited as {@link eu.jsentinel.jcustos.audit.RateLimitExceeded} with the scope
 * {@link LoginAttemptPolicy#AUDIT_SCOPE_LOCKOUT}: subject the canonical user name - the address
 * bucket for the address counter, the client address for an attempt without a user name -, at
 * most one event per key and second with the number of refusals in {@code eventsInWindow}.
 * Held-back counts are published by the key's next refusal, by the sweep of a later
 * {@link #beforeAttempt} at most once a second, and by {@link #flushRefusalAudit()}. Until
 * 00.87.00 such refusals left no audit event: an attack that went on during a lockout was
 * invisible to audit consumers. A store that cannot count a failure audits that itself
 * ({@link InMemoryLoginAttemptStore}, scope {@link LoginAttemptPolicy#AUDIT_SCOPE_FAILURE_NOT_RECORDED}).
 *
 * <p><strong>Concurrent credential checks (JS-SEC-063, CWE-770).</strong>
 * {@link #credentialCheckGate()} returns the gate of the policy's
 * {@link LoginAttemptLimits}: unbounded by default.
 *
 * <p><strong>Key size (SB06, CWE-770, CWE-400).</strong> The canonicaliser's
 * output passes through {@link SubjectKeyCanonicalizer#boundedKey(String)}, so
 * a user name is at most {@link SubjectKeyCanonicalizer#MAX_KEY_LENGTH} (256)
 * code units whatever canonicaliser the policy was built with, and the address
 * text is bounded at {@link AddressBucket#MAX_TEXT_LENGTH} (80). The policy
 * hands the store one tuple key (at most 257 + 80 code units), one account key
 * (at most 265 + 4) and, with the address counter, one address key (at most
 * 8 + 80) per attempt; every key fits the limits of {@link LoginAttemptKey}.
 * A store bounded at {@code maxEntries} keys thus keeps at most
 * {@code maxEntries} times 345 code units of key text - roughly 66 MiB of
 * UTF-16 text with {@link InMemoryLoginAttemptStore}'s default bound of
 * 100 000 keys.
 *
 * <p><strong>Seeing and lifting lockouts (SB07, CWE-645).</strong> The policy
 * implements {@link LoginAttemptAdministration}. {@link #unlock} clears the
 * account key and the tuple keys of the canonical user name through
 * {@link LoginAttemptStore#resetAccount}; {@link #unlockAddress} clears the
 * address key through {@link LoginAttemptStore#reset}; {@link #lockouts}
 * reports {@link LoginAttemptStore#lockedKeys} of this policy's tenant. Until
 * 00.84.30 the only way out was {@code store.reset(LoginAttemptKey.forAccount(...))}
 * in code of one's own - undocumented and unaudited -, and with the Eclipse-Store
 * adapter a lockout survives a restart, so a restart was no way out at all.
 *
 * <p><strong>Tenants (SC008, CWE-307, CWE-639, since 00.87.00).</strong> The
 * account and tuple keys carry the tenant of the attempt,
 * {@link LoginAttemptContext#tenant()}, so that accounts of the same name in
 * two tenants count apart; the address key stays on the tenant of the
 * constructor and is shared by all tenants - an address belongs to no tenant.
 * A context in {@link TenantId#DEFAULT} is counted in the tenant of the
 * constructor, as before 00.87.00. A tenant text longer than
 * {@link InMemoryLoginAttemptPolicy#MAX_TENANT_KEY_LENGTH} is keyed on its
 * digest key (CWE-770).
 * <ul>
 *   <li>A policy built for {@link TenantId#DEFAULT} (or {@code null}) serves
 *       every tenant: its administration looks up, lists and lifts the
 *       lockouts of the tenant it is asked for.</li>
 *   <li>A policy built for another tenant serves that tenant only: an attempt
 *       whose context is in a third tenant other than the default is refused
 *       with an {@link IllegalArgumentException} before any key is written - a
 *       misconfiguration, which the services above answer with
 *       {@code Unavailable} (fail closed) - and its administration finds
 *       nothing for another tenant and refuses an unlock for it with
 *       {@link UnlockError.ForeignTenant}.</li>
 * </ul>
 * {@link LoginAttemptKey} is unchanged; persisted keys stay valid.
 * {@link #lockouts(TenantId, int)} lists the lockouts of one tenant, the limit counting that
 * tenant's alone, and {@link #unlockAddress} lifts the address key only for the tenant of the
 * constructor, which the address lockouts are listed under; any other tenant is refused with
 * {@link UnlockError.ForeignTenant} (SC013, CWE-639, since 00.87.00).
 */
@ExperimentalJCustosApi
public final class StoreBackedLoginAttemptPolicy
    implements LoginAttemptPolicy, LoginAttemptAdministration, HasLogger {

  /**
   * Stands for a missing or blank client address in a key; package-visible since 00.87.00 so that
   * {@link InMemoryLoginAttemptStore} charges no new-key budget for it (SL012).
   */
  static final String NO_VALUE = "-";

  /**
   * How much earlier than {@code now + lockout} the lockout a store reports for a failure may
   * end and still count as started by that failure: {@code 1 s}. It covers a store that keeps
   * instants in milliseconds or whole seconds - a JDBC {@code TIMESTAMP(3)} or {@code DATETIME}
   * column - instead of the nanoseconds of {@link Instant}; a coarser store does not get its
   * lockouts audited as {@code BruteForceLimitReached}.
   *
   * @since 00.84.00
   */
  public static final Duration STORE_INSTANT_TOLERANCE = Duration.ofSeconds(1);

  /**
   * Code of the WARN this policy logs once for a store that extends
   * {@link LegacyLoginAttemptStore} (SL014, CWE-367), and of the bootstrap finding of the same
   * name: {@value}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String STORE_NOT_ATOMIC_CODE = "bruteforce/store-not-atomic";

  private final LoginAttemptStore store;
  private final LoginAttemptLimits loginLimits;
  private final AttemptLimits limits;
  /** Limits of the address key; {@code null} while the address counter is off (JS-SEC-062). */
  private final AttemptLimits addressLimits;
  /** The address limit itself, for the bucket of an address; {@code null} while it is off. */
  private final LoginAttemptLimits.AddressLimit addressLimit;
  private final CredentialCheckGate gate;
  private final TenantId tenant;
  private final Clock clock;
  private final SubjectKeyCanonicalizer canonicalizer;
  private final JCustosAuditService auditService;
  /** SL018 (CWE-778): the bundled audit of refused attempts. */
  private final LoginRefusalAudit refusalAudit;
  /** Whether {@code bruteforce/unattributable-attempt} was logged (SL010). */
  private final AtomicBoolean unattributableWarned = new AtomicBoolean();

  /**
   * The sign-in path {@link SignInPathPolicies} bound this policy to (00.86.00, WebAuthn-6), or
   * {@code null} while it is unbound - an unbound policy counts {@link SignInPath#PASSWORD}, see
   * {@link #signInPath()}. Its lockouts, unlock outcomes and unlock audit roles name the path.
   * Written at most once, by {@link #bindSignInPath}; unbound and bound to the password path are
   * different states, so that a policy bound to the password path cannot be rebound to another.
   */
  private volatile SignInPath boundPath;

  /**
   * Builds a policy with the limits of the environment and {@link TenantId#DEFAULT}. Reads
   * {@code security.login.attempts.*} / {@code SECURITY_LOGIN_ATTEMPTS_*} through
   * {@link LoginAttemptConfigurationLoader#loadLimits()} (SB68, since 00.85.00); without any of
   * these keys the limits are {@code LoginAttemptLimits.of(LoginAttemptConfiguration.defaults())}
   * as before.
   *
   * @param store backing store; non-null
   * @throws IllegalArgumentException when a key carries an invalid value; the message names the
   *                                  key
   */
  public StoreBackedLoginAttemptPolicy(LoginAttemptStore store) {
    this(store, new LoginAttemptConfigurationLoader().loadLimits(), TenantId.DEFAULT,
        Clock.systemUTC(), SubjectKeyCanonicalizer.defaults(), null);
  }

  /**
   * Full constructor with the default {@link SubjectKeyCanonicalizer}.
   *
   * @param store  backing store; non-null
   * @param config thresholds; non-null
   * @param tenant tenant scope; {@code null} becomes
   *               {@link TenantId#DEFAULT}
   * @param clock  time source; non-null. Pass a fixed clock to make
   *               tests deterministic.
   */
  public StoreBackedLoginAttemptPolicy(LoginAttemptStore store,
                                       LoginAttemptConfiguration config,
                                       TenantId tenant,
                                       Clock clock) {
    this(store, config, tenant, clock, SubjectKeyCanonicalizer.defaults());
  }

  /**
   * JS-SEC-123 (CWE-178): the canonicaliser decides which spellings of a
   * user name are the same account. Hand the same instance to the
   * credential store.
   *
   * @param store         backing store; non-null
   * @param config        thresholds; non-null
   * @param tenant        tenant scope; {@code null} becomes
   *                      {@link TenantId#DEFAULT}
   * @param clock         time source; non-null
   * @param canonicalizer maps a user name onto its throttle key; non-null
   * @since 00.84.00
   */
  public StoreBackedLoginAttemptPolicy(LoginAttemptStore store,
                                       LoginAttemptConfiguration config,
                                       TenantId tenant,
                                       Clock clock,
                                       SubjectKeyCanonicalizer canonicalizer) {
    this(store, config, tenant, clock, canonicalizer, null);
  }

  /**
   * Full constructor with an explicit audit service for the {@code LoginFailed} event of
   * {@link #recordFailure(LoginAttemptContext)}.
   *
   * @param store         backing store; non-null
   * @param config        thresholds; non-null
   * @param tenant        tenant scope; {@code null} becomes
   *                      {@link TenantId#DEFAULT}
   * @param clock         time source; non-null
   * @param canonicalizer maps a user name onto its throttle key; non-null
   * @param auditService  audit sink, or {@code null} to resolve from
   *                      {@link eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver}
   *                      on each event
   * @since 00.84.00
   */
  public StoreBackedLoginAttemptPolicy(LoginAttemptStore store,
                                       LoginAttemptConfiguration config,
                                       TenantId tenant,
                                       Clock clock,
                                       SubjectKeyCanonicalizer canonicalizer,
                                       JCustosAuditService auditService) {
    this(store, LoginAttemptLimits.of(requireNonNull(config, "config must not be null")), tenant,
        clock, canonicalizer, auditService);
  }

  /**
   * Full constructor with the address counter and the bound on concurrent credential checks of
   * {@code limits} (JS-SEC-062, JS-SEC-063).
   *
   * @param store         backing store; non-null
   * @param limits        thresholds; non-null
   * @param tenant        tenant scope; {@code null} becomes
   *                      {@link TenantId#DEFAULT}
   * @param clock         time source; non-null
   * @param canonicalizer maps a user name onto its throttle key; non-null
   * @param auditService  audit sink, or {@code null} to resolve from
   *                      {@link eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver}
   *                      on each event
   * @since 00.84.00
   */
  public StoreBackedLoginAttemptPolicy(LoginAttemptStore store,
                                       LoginAttemptLimits limits,
                                       TenantId tenant,
                                       Clock clock,
                                       SubjectKeyCanonicalizer canonicalizer,
                                       JCustosAuditService auditService) {
    this.auditService = auditService;
    this.store = requireNonNull(store, "store must not be null");
    this.loginLimits = requireNonNull(limits, "limits must not be null");
    LoginAttemptConfiguration config = limits.perAccount();
    this.tenant = tenant == null ? TenantId.DEFAULT : tenant;
    this.clock = requireNonNull(clock, "clock must not be null");
    this.canonicalizer = requireNonNull(canonicalizer, "canonicalizer must not be null");
    this.limits = new AttemptLimits(config.failureThreshold(), config.window(),
        config.initialLockout(), InMemoryLoginAttemptPolicy.ATTEMPT_RESERVATION_TTL);
    this.addressLimit = limits.perAddress().orElse(null);
    this.addressLimits = addressLimit == null
        ? null
        : new AttemptLimits(addressLimit.failureThreshold(), addressLimit.window(),
            addressLimit.initialLockout(), InMemoryLoginAttemptPolicy.ATTEMPT_RESERVATION_TTL);
    this.gate = CredentialCheckGate.of(limits, clock, auditService);
    this.refusalAudit = new LoginRefusalAudit(auditService, config.failureThreshold(),
        config.window());
    if (!isStoreAtomic()) {
      // SL014 (CWE-367): the inherited operations reserve nothing - say so once, at construction
      logger().warn(STORE_NOT_ATOMIC_CODE + ": the LoginAttemptStore {} extends "
          + "LegacyLoginAttemptStore - attempts are not reserved, concurrent guesses are not "
          + "bounded by the threshold, and a late success can lift a lockout set meanwhile. "
          + "Implement the four attempt operations atomically and run "
          + "AtomicLoginAttemptStoreContract.", store.getClass().getName());
    }
  }

  /**
   * @return the limits this policy counts with
   * @since 00.84.00
   */
  public LoginAttemptLimits limits() {
    return loginLimits;
  }

  /**
   * Whether the store of this policy keeps its counters in the memory of the running process
   * only - {@link LoginAttemptStore#isProcessScoped()} of the store it was built with (exit review
   * RF02, CWE-307). The bootstrap diagnostics treat such a policy like an
   * {@code InMemoryLoginAttemptPolicy}: its lockouts end with the process and are not shared
   * between nodes.
   *
   * @return {@code true} when the store's counters do not outlive the process
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public boolean isStoreProcessScoped() {
    return store.isProcessScoped();
  }

  /**
   * Whether the store of this policy implements the four attempt operations itself (SL014,
   * CWE-367). {@code false} for a store that extends {@link LegacyLoginAttemptStore}: it reserves
   * no attempt, so concurrent guesses are not bounded by the threshold and a late success can lift
   * a lockout set meanwhile. Such a policy logs {@code bruteforce/store-not-atomic} once when it
   * is built, and the bootstrap reports the finding of the same name. {@code true} does not prove
   * atomicity - only {@code AtomicLoginAttemptStoreContract} from
   * {@code jCustos-persistence-testkit} does - it says that the store did not choose the
   * non-atomic implementation.
   *
   * @return {@code false} when the store extends {@link LegacyLoginAttemptStore}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean isStoreAtomic() {
    return !(store instanceof LegacyLoginAttemptStore);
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

  @Override
  public LoginAttemptDecision beforeAttempt(LoginAttemptContext context) {
    requireNonNull(context, "context must not be null");
    Instant now = clock.instant();
    Keys keys = keys(context);
    warnIfUnattributable(keys);
    // JS-SEC-123 (CWE-367): one store operation per key checks the lockout and reserves the
    // attempt. JS-SEC-166 / JS-SEC-062 (CWE-307): the tuple first, then the account, then the
    // address; a refusal gives back what the keys before it reserved.
    List<LoginAttemptKey> reserved = new ArrayList<>(2);
    for (LoginAttemptKey key : keys.reserving()) {
      AttemptStatus status;
      try {
        status = store.tryBeginAttempt(key, now, limits);
      } catch (RuntimeException storeFailure) {
        giveBack(reserved, now, storeFailure);
        throw storeFailure;
      }
      if (status.blocked()) {
        giveBack(reserved, now, null);
        if (status.refusalAudited()) {
          // SL012 (decision 0c72eccf): the store has audited the refusal itself - a new key the
          // budget of the client address did not admit - and it is no lockout of the account
          refusalAudit.sweepIfDue(now);
        } else {
          // SL018 (CWE-778): a refusal during a lockout is audited, bundled once a second
          auditRefusal(accountRefusal(context, keys), now);
        }
        return decision(status, now);
      }
      reserved.add(key);
    }
    if (keys.address() != null) {
      // Exit review RF03: the address counts failures only. It is read, not reserved - a
      // reservation would let threshold-many logins in flight behind one NAT address lock out
      // every further account from it without a single failure.
      LoginAttemptDecision addressLock;
      try {
        addressLock = derivedLockout(keys.address(), addressLimits, now);
      } catch (RuntimeException storeFailure) {
        giveBack(reserved, now, storeFailure);
        throw storeFailure;
      }
      if (addressLock instanceof LoginAttemptDecision.LockedOut) {
        giveBack(reserved, now, null);
        auditRefusal(new LoginRefusalAudit.Key(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT, "",
            keys.address().ip(), addressLimits.failureThreshold(), addressLimits.window()), now);
        return addressLock;
      }
    }
    refusalAudit.sweepIfDue(now);
    return LoginAttemptDecision.allowed();
  }

  /** SL018: counts the refusal, publishes what is due, then sweeps the held-back counts. */
  private void auditRefusal(LoginRefusalAudit.Key refusal, Instant now) {
    refusalAudit.refused(refusal, now);
    refusalAudit.sweepIfDue(now);
  }

  /**
   * SL018: the key a refusal of the tuple or account key is audited under - the canonical user
   * name, or, for an attempt without one (SL010), the client address of the tuple.
   */
  private LoginRefusalAudit.Key accountRefusal(LoginAttemptContext context, Keys keys) {
    String subject;
    if (keys.account() == null) {
      String address = keys.tuple().ip();
      subject = NO_VALUE.equals(address) ? "" : address;
    } else {
      subject = canonicalUsername(context.username());
    }
    return new LoginRefusalAudit.Key(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT,
        keys.tuple().tenant().value(), subject, limits.failureThreshold(), limits.window());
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
    return refusalAudit.flushAll(clock.instant());
  }

  /** Package-visible for tests: refusals counted but not yet published (SL018). */
  long pendingRefusalAudit() {
    return refusalAudit.pendingRefusals();
  }

  /**
   * Releases the reservations of {@code reserved}. A store failure while doing so is attached to
   * {@code cause} when there is one, so it does not hide the failure that is being reported.
   */
  private void giveBack(List<LoginAttemptKey> reserved, Instant now, RuntimeException cause) {
    for (LoginAttemptKey key : reserved) {
      try {
        store.abandonAttempt(key, now);
      } catch (RuntimeException releaseFailure) {
        if (cause == null) {
          throw releaseFailure;
        }
        cause.addSuppressed(releaseFailure);
      }
    }
  }

  @Override
  public LoginAttemptDecision peek(LoginAttemptContext context) {
    requireNonNull(context, "context must not be null");
    Instant now = clock.instant();
    Keys keys = keys(context);
    for (LoginAttemptKey key : keys.reserving()) {
      LoginAttemptDecision lockout = derivedLockout(key, limits, now);
      if (lockout instanceof LoginAttemptDecision.LockedOut) {
        return lockout;
      }
    }
    return keys.address() == null
        ? LoginAttemptDecision.allowed()
        : derivedLockout(keys.address(), addressLimits, now);
  }

  /**
   * The lockout {@code key} is under, derived from counter and last failure the way the store
   * derives it - without reserving anything.
   */
  private LoginAttemptDecision derivedLockout(LoginAttemptKey key, AttemptLimits keyLimits,
                                              Instant now) {
    int failures = store.failureCount(key);
    if (failures < keyLimits.failureThreshold()) {
      return LoginAttemptDecision.allowed();
    }
    return store.lastFailureAt(key)
        .map(last -> plusLockout(last, keyLimits))
        .filter(now::isBefore)
        .<LoginAttemptDecision>map(until ->
            LoginAttemptDecision.lockedOut(Duration.between(now, until), failures))
        .orElseGet(LoginAttemptDecision::allowed);
  }

  @Override
  public void recordSuccess(LoginAttemptContext context) {
    confirmSuccess(context);
  }

  @Override
  public LoginAttemptDecision confirmSuccess(LoginAttemptContext context) {
    requireNonNull(context, "context must not be null");
    Instant now = clock.instant();
    Keys keys = keys(context);
    if (keys.address() != null) {
      // JS-SEC-062: the address keeps its failures and holds no reservation (exit review RF03).
      // A lockout of the address that set in while this attempt was checked denies the login,
      // as a lockout of the account does (JS-SEC-123), and leaves the account counters alone.
      LoginAttemptDecision addressLock = derivedLockout(keys.address(), addressLimits, now);
      if (addressLock instanceof LoginAttemptDecision.LockedOut) {
        if (keys.account() != null) {
          store.abandonAttempt(keys.account(), now);
        }
        store.abandonAttempt(keys.tuple(), now);
        return addressLock;
      }
    }
    // JS-SEC-166 (CWE-307): the account before the tuple. A lockout earned from other addresses
    // while this attempt was checked denies the login and leaves the tuple's counter alone.
    if (keys.account() != null) {
      AttemptStatus account = store.completeSuccess(keys.account(), now, limits);
      if (account.blocked()) {
        store.abandonAttempt(keys.tuple(), now);
        return decision(account, now);
      }
    }
    // JS-SEC-123 (CWE-307): the store keeps a live lockout and reports it; the login is denied.
    return decision(store.completeSuccess(keys.tuple(), now, limits), now);
  }

  @Override
  public void recordFailure(LoginAttemptContext context) {
    recordFailure(context, REASON_CREDENTIALS_REJECTED);
  }

  /**
   * Counts the failure and publishes the one {@code LoginFailed} event of the rejected login
   * (see {@link LoginAttemptPolicy#recordFailure(LoginAttemptContext)}). Until 00.84.00 this
   * policy published nothing, and an adapter that left the event to the policy - the Vaadin
   * {@code LoginView}, the REST handlers - audited no failed login behind it.
   *
   * <p>When the failure locks the key, {@code BruteForceLimitReached} follows, as with
   * {@link InMemoryLoginAttemptPolicy}. Until 00.84.00 this policy ignored the status the store
   * reported, and a lockout earned against the persistent store never reached the audit trail
   * (JS-SEC-123, CWE-778). The tuple and the account key lock at the same threshold; when one
   * failure locks both, one event is published (JS-SEC-166).</p>
   */
  @Override
  public void recordFailure(LoginAttemptContext context, String reason) {
    requireNonNull(context, "context must not be null");
    Instant now = clock.instant();
    Keys keys = keys(context);
    AttemptStatus status = store.completeFailure(keys.tuple(), now, limits);
    // SL010 (CWE-645): an attempt without a user name has no account key
    AttemptStatus accountStatus = keys.account() == null
        ? null
        : store.completeFailure(keys.account(), now, limits);
    AttemptStatus addressStatus = keys.address() == null
        ? null
        : store.completeFailure(keys.address(), now, addressLimits);
    LoginFailureAudit.publish(auditService, now, context, reason);
    if (lockedByThisFailure(status, now, limits)) {
      publishLimitReached(context, status, now);
    } else if (accountStatus != null && lockedByThisFailure(accountStatus, now, limits)) {
      // JS-SEC-166: the account reached the threshold across several addresses
      publishLimitReached(context, accountStatus, now);
    }
    if (addressStatus != null && lockedByThisFailure(addressStatus, now, addressLimits)) {
      // JS-SEC-062: the lockout belongs to the address bucket, not to the account tried last
      publishLimitReached(new LoginAttemptContext("", keys.address().ip(),
          context.sessionId(), context.timestamp()), addressStatus, now);
    }
  }

  private void publishLimitReached(LoginAttemptContext context, AttemptStatus status,
                                   Instant now) {
    Instant until = status.blockedUntil().get();
    LoginFailureAudit.publishLimitReached(auditService, now, context, status.failures(),
        until.isAfter(now) ? Duration.between(now, until) : Duration.ZERO);
  }

  /**
   * The store derives a lockout from counter and last failure: a key is locked from the failure
   * that reaches the threshold, and every further failure - the single attempt admitted after a
   * lockout ran out - locks it again from that failure on. Either way the lockout starts with
   * the failure just recorded.
   *
   * <p>The store may keep instants coarser than the clock - a JDBC {@code TIMESTAMP(3)} keeps
   * milliseconds, a {@code DATETIME} whole seconds -, so the lockout it reports can start up to
   * {@link #STORE_INSTANT_TOLERANCE} before {@code now}, or a little after it when the store
   * rounds. Until 00.84.00 the test was exact equality, and a store with millisecond instants
   * never published {@code BruteForceLimitReached} (CWE-778). A lockout that an earlier failure
   * started and this one did not move ends at least that tolerance earlier; a store that moves the
   * lockout with every failure, as the SPI derivation does, reports it with every failure anyway.
   */
  private static boolean lockedByThisFailure(AttemptStatus status, Instant now,
                                             AttemptLimits keyLimits) {
    return status.blocked()
        && status.failures() >= keyLimits.failureThreshold()
        && !status.blockedUntil().get().isBefore(
            minusTolerance(plusLockout(now, keyLimits)));
  }

  private static Instant minusTolerance(Instant lockoutEnd) {
    try {
      return lockoutEnd.minus(STORE_INSTANT_TOLERANCE);
    } catch (java.time.DateTimeException | ArithmeticException overflow) {
      return Instant.MIN;
    }
  }

  private static Instant plusLockout(Instant from, AttemptLimits keyLimits) {
    try {
      return from.plus(keyLimits.lockout());
    } catch (java.time.DateTimeException | ArithmeticException overflow) {
      return Instant.MAX;
    }
  }

  @Override
  public void abandonAttempt(LoginAttemptContext context) {
    requireNonNull(context, "context must not be null");
    Instant now = clock.instant();
    // JS-SEC-126 (CWE-703): no verdict - release the reservations, count nothing. The address
    // took none (exit review RF03).
    for (LoginAttemptKey key : keys(context).reserving()) {
      store.abandonAttempt(key, now);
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
    requireNonNull(path, "path");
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

  /** @return the store this policy counts in - for {@link SignInPathPolicies}, which refuses a
   *          store shared by two paths */
  LoginAttemptStore store() {
    return store;
  }

  /**
   * {@inheritDoc}
   *
   * @since 00.84.30
   */
  @Override
  public Optional<LockoutInfo> lockoutOf(TenantId tenant, String userName) {
    if (!servesTenant(tenant) || userName == null || userName.isBlank()) {
      return Optional.empty();
    }
    Instant now = clock.instant();
    String canonical = canonicalUsername(userName);
    if (canonical == null) {
      return Optional.empty();
    }
    TenantId keyTenant = accountTenant(tenant);
    LoginAttemptKey account = LoginAttemptKey.forAccount(keyTenant, canonical);
    int failures = store.failureCount(account);
    if (failures < limits.failureThreshold()) {
      return Optional.empty();
    }
    return store.lastFailureAt(account)
        .map(last -> plusLockout(last, limits))
        .filter(now::isBefore)
        .map(until -> new LockoutInfo(LockoutInfo.Scope.ACCOUNT, keyTenant, canonical, "",
            failures, until, 0, signInPath()));
  }

  /**
   * {@inheritDoc}
   *
   * <p>Reports what {@link LoginAttemptStore#lockedKeys} reports for this policy's tenant - for
   * every tenant when the policy was built for {@link TenantId#DEFAULT} (SC008); a
   * store that keeps the SPI default reports nothing. A policy bound to a tenant asks the store
   * for the keys of that tenant ({@link LoginAttemptStore#lockedKeys(Instant, int,
   * LoginAttemptStore.AttemptLimits, LoginAttemptStore.AttemptLimits, TenantId)}), so lockouts of
   * other tenants sharing the store no longer crowd its own out of the list (SC013).
   *
   * @since 00.84.30
   */
  @Override
  public List<LockoutInfo> lockouts(int limit) {
    LockoutAdministrationSupport.requirePositiveLimit(limit);
    List<LockedKey> locked = TenantId.DEFAULT.equals(tenant)
        ? store.lockedKeys(clock.instant(), limit, limits, addressLimits)
        : store.lockedKeys(clock.instant(), limit, limits, addressLimits, tenant);
    return locked.stream().map(this::lockoutInfo).toList();
  }

  /**
   * {@inheritDoc}
   *
   * <p>A policy built for {@link TenantId#DEFAULT} serves every tenant and lists the keys of
   * {@code tenant} - its address lockouts only for {@link TenantId#DEFAULT}, the tenant the
   * address key is written in; a policy bound to a tenant lists its own lockouts for that tenant
   * and nothing for any other. The limit counts the lockouts of {@code tenant} alone (SC013).
   *
   * @since 00.87.00
   */
  @Override
  public List<LockoutInfo> lockouts(TenantId tenant, int limit) {
    LockoutAdministrationSupport.requirePositiveLimit(limit);
    if (!servesTenant(tenant)) {
      return List.of();
    }
    return store.lockedKeys(clock.instant(), limit, limits, addressLimits, accountTenant(tenant))
        .stream()
        .map(this::lockoutInfo)
        .toList();
  }

  /**
   * {@inheritDoc}
   *
   * <p>{@code true} since 00.87.00 (SC008): the account and tuple keys carry the tenant of the
   * attempt, and the address key belongs to the tenant of the constructor.
   *
   * @since 00.87.00
   */
  @Override
  public boolean separatesTenants() {
    return true;
  }

  /**
   * {@inheritDoc}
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
    if (!servesTenant(tenant)) {
      return Result.failure(foreignTenant());
    }
    String canonical = canonicalUsername(userName);
    if (canonical == null) {
      return Result.failure(new UnlockError.InvalidTarget(
          "the user name to unlock is empty once canonicalised"));
    }
    TenantId keyTenant = accountTenant(tenant);
    int reset;
    try {
      reset = store.resetAccount(keyTenant, canonical, clock.instant());
    } catch (RuntimeException storeFailure) {
      return LockoutAdministrationSupport.storeFailed(storeFailure);
    }
    return LockoutAdministrationSupport.lifted(auditService, clock.instant(),
        UnlockOutcome.onPath(keyTenant, canonical, "", reset, signInPath()),
        signInPath().accountLockoutAuditRole(), actor);
  }

  /**
   * {@inheritDoc}
   *
   * <p>Since 00.87.00 (SL010) it also resets the tuple key of the attempts without a user name
   * from {@code address} ({@link LoginAttemptKey#ANONYMOUS_USER_ID}) in the tenant of the
   * constructor - the lockout the list shows with an empty user name and that {@link #unlock}
   * cannot name; give the address as that list shows it. It does so with the address counter off
   * as well. Such tuples of other tenants expire with their lockout.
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
    if (!LockoutAdministrationSupport.tenantOrDefault(tenant).equals(this.tenant)) {
      // SC013 (CWE-639): the address key belongs to the tenant of the constructor - for a policy
      // that serves every tenant it is shared by all of them, and no other tenant may lift it
      return Result.failure(foreignTenant());
    }
    String bucket = LockoutAdministrationSupport.addressBucket(addressLimit, address);
    // SL010: the tuple of the nameless attempts from this address - unlock(...) cannot name it
    LoginAttemptKey nameless =
        new LoginAttemptKey(this.tenant, LoginAttemptKey.ANONYMOUS_USER_ID, address(address));
    int reset = 0;
    try {
      if (addressLimit != null) {
        LoginAttemptKey key = LoginAttemptKey.forAddress(this.tenant, bucket);
        reset += store.failureCount(key) > 0 ? 1 : 0;
        store.reset(key);
      }
      reset += store.failureCount(nameless) > 0 ? 1 : 0;
      store.reset(nameless);
    } catch (RuntimeException storeFailure) {
      return LockoutAdministrationSupport.storeFailed(storeFailure);
    }
    return LockoutAdministrationSupport.lifted(auditService, clock.instant(),
        UnlockOutcome.onPath(this.tenant, "", bucket, reset, signInPath()),
        signInPath().addressLockoutAuditRole(), actor);
  }

  private boolean servesTenant(TenantId requested) {
    return TenantId.DEFAULT.equals(tenant)
        || LockoutAdministrationSupport.tenantOrDefault(requested).equals(tenant);
  }

  /**
   * SC008: the tenant the account keys of {@code requested} live in - the requested one (bounded)
   * for a policy that serves every tenant, the tenant of the constructor otherwise.
   */
  private TenantId accountTenant(TenantId requested) {
    TenantId effective = LockoutAdministrationSupport.tenantOrDefault(requested);
    if (TenantId.DEFAULT.equals(effective) || !TenantId.DEFAULT.equals(tenant)) {
      return tenant;
    }
    return boundedTenant(effective);
  }

  /**
   * SC008 (CWE-307, CWE-639): the tenant the account and tuple keys of {@code context} carry. A
   * context in the default tenant is counted in the tenant of the constructor; a context in a
   * tenant that a policy bound to another tenant does not serve is refused.
   */
  private TenantId attemptTenant(LoginAttemptContext context) {
    TenantId requested = context.tenant();
    if (TenantId.DEFAULT.equals(requested) || requested.equals(tenant)) {
      return tenant;
    }
    if (!TenantId.DEFAULT.equals(tenant)) {
      throw new IllegalArgumentException("this login-attempt policy counts the attempts of another "
          + "tenant; build one policy for the default tenant to serve several tenants");
    }
    return boundedTenant(requested);
  }

  /** SB06/RF06 (CWE-770): the tenant, or the digest key of a tenant text that is too long. */
  private static TenantId boundedTenant(TenantId requested) {
    String bounded = SubjectKeyCanonicalizer.boundedKey(requested.value(),
        InMemoryLoginAttemptPolicy.MAX_TENANT_KEY_LENGTH);
    return bounded.equals(requested.value()) ? requested : new TenantId(bounded);
  }

  private static UnlockError foreignTenant() {
    return new UnlockError.ForeignTenant("this policy counts the login attempts of another tenant");
  }

  /** Maps a key the store reports onto the operator's view of it. */
  private LockoutInfo lockoutInfo(LockedKey locked) {
    LoginAttemptKey key = locked.key();
    if (key.addressScoped()) {
      return new LockoutInfo(LockoutInfo.Scope.ADDRESS, key.tenant(), "", key.ip(),
          locked.failures(), locked.lockedUntil(), 0, signInPath());
    }
    if (key.accountScoped()) {
      return new LockoutInfo(LockoutInfo.Scope.ACCOUNT, key.tenant(),
          key.userId().substring(LoginAttemptKey.ACCOUNT_USER_ID_PREFIX.length()), "",
          locked.failures(), locked.lockedUntil(), 0, signInPath());
    }
    // the tuple key carries the canonical name escaped by accountUserId: undo the one prefix;
    // the tuple of an attempt without a user name reports an empty one (SL010)
    String userId = key.userId();
    String userName = LoginAttemptKey.ANONYMOUS_USER_ID.equals(userId)
        ? ""
        : userId.startsWith(LoginAttemptKey.RESERVED_PREFIX)
            ? userId.substring(LoginAttemptKey.RESERVED_PREFIX.length())
            : userId;
    return new LockoutInfo(LockoutInfo.Scope.ACCOUNT_AT_ADDRESS, key.tenant(), userName,
        key.ip(), locked.failures(), locked.lockedUntil(), 0, signInPath());
  }

  private static LoginAttemptDecision decision(AttemptStatus status, Instant now) {
    if (!status.blocked()) {
      return LoginAttemptDecision.allowed();
    }
    Instant until = status.blockedUntil().get();
    Duration remaining = until.isAfter(now) ? Duration.between(now, until) : Duration.ZERO;
    return LoginAttemptDecision.lockedOut(remaining, status.failures());
  }

  /**
   * The keys of one attempt. The user name is canonicalised once: the tuple key carries it
   * escaped ({@link LoginAttemptKey#accountUserId(String)}), the account key unchanged behind
   * its reserved prefix (JS-SEC-166). An attempt without a user name (SL010, CWE-645) has a tuple
   * key with the reserved {@link LoginAttemptKey#ANONYMOUS_USER_ID}, which no account can own,
   * and no account key.
   */
  private Keys keys(LoginAttemptContext context) {
    TenantId keyTenant = attemptTenant(context);
    String canonical = canonicalUsername(context.username());
    String address = address(context.clientAddress());
    if (canonical == null) {
      return new Keys(
          new LoginAttemptKey(keyTenant, LoginAttemptKey.ANONYMOUS_USER_ID, address),
          null,
          addressKey(context));
    }
    return new Keys(
        new LoginAttemptKey(keyTenant, LoginAttemptKey.accountUserId(canonical), address),
        LoginAttemptKey.forAccount(keyTenant, canonical),
        addressKey(context));
  }

  /**
   * SL010: an attempt with neither a user name nor a client address can only be counted on the one
   * tuple key every such attempt shares - a lockout of it refuses all of them. Logged once per
   * policy as {@code bruteforce/unattributable-attempt}.
   */
  private void warnIfUnattributable(Keys keys) {
    if (keys.account() == null && NO_VALUE.equals(keys.tuple().ip())
        && unattributableWarned.compareAndSet(false, true)) {
      logger().warn(LoginAttemptWarnings.UNATTRIBUTABLE_ATTEMPT_MESSAGE);
    }
  }

  /**
   * JS-SEC-062: the address key on the address's bucket - an IPv6 prefix or the exact IPv4
   * address -, or {@code null} when the address counter is off or the attempt carries no client
   * address: an address that is not known is not counted.
   */
  private LoginAttemptKey addressKey(LoginAttemptContext context) {
    String address = context.clientAddress();
    if (addressLimit == null || address == null || address.isBlank()) {
      return null;
    }
    return LoginAttemptKey.forAddress(tenant, addressLimit.bucketOf(address));
  }

  /**
   * The canonical user name, or {@code null} for a missing or blank one and for one the
   * canonicaliser empties (SL010). Until 00.87.00 such a name became {@code "-"}, the name a real
   * account may carry.
   */
  private String canonicalUsername(String value) {
    if (value == null || value.isBlank()) {
      return null;
    }
    // SB06 (CWE-770): bounded whatever the canonicaliser returns
    String canonical = SubjectKeyCanonicalizer.boundedKey(canonicalizer.canonicalize(value));
    return canonical.isBlank() ? null : canonical;
  }

  /** SB06 (CWE-770): the address text, bounded at {@link AddressBucket#MAX_TEXT_LENGTH}. */
  private static String address(String value) {
    return value == null || value.isBlank() ? NO_VALUE : AddressBucket.boundedText(value);
  }

  /**
   * The keys one attempt is counted on (JS-SEC-166).
   *
   * @param tuple   the {@code (tenant, username, ip)} key
   * @param account the account key across all addresses; {@code null} for an attempt without a
   *                user name (SL010)
   * @param address the address key; {@code null} when the address counter does not apply
   */
  private record Keys(LoginAttemptKey tuple, LoginAttemptKey account, LoginAttemptKey address) {

    /**
     * The keys that reserve an attempt, in the order they are asked: the tuple, then the
     * account, both with the account limits. The address reserves nothing (exit review RF03).
     */
    List<LoginAttemptKey> reserving() {
      return account == null ? List.of(tuple) : List.of(tuple, account);
    }
  }
}
