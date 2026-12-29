/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.abuse;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.AuditCorrelation;
import eu.jsentinel.jcustos.audit.RateLimitExceeded;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RefusalAuditThrottle;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.net.AddressBucket;
import eu.jsentinel.jcustos.util.BoundedAttemptTable;
import eu.jsentinel.jcustos.util.CapacityBound;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;

import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;

/**
 * In-memory reference implementation of
 * {@link AbuseDetectionService}.
 *
 * <p>Each {@code (AbuseAttemptType, AbuseDimension, dimensionKey)}
 * tuple has its own sliding-window deque of event timestamps. What
 * counts as an event depends on the pair
 * {@code (AbuseAttemptType, AbuseDimension)}:</p>
 * <ul>
 *   <li><em>Volume counters</em> record every attempt regardless of
 *       its outcome and are never reset by a success:
 *       {@link AbuseDimension#CLIENT_ADDRESS},
 *       {@link AbuseDimension#TENANT} and {@link AbuseDimension#GLOBAL}
 *       for every attempt type, and — since 00.84.00 —
 *       {@link AbuseDimension#USERNAME} for
 *       {@link AbuseAttemptType#RESET_REQUEST} (JS-SEC-121, CWE-799: an
 *       accepted reset request is a {@code SUCCESS}, so a failure
 *       counter never saw it and a mailbox could be flooded
 *       unthrottled).</li>
 *   <li><em>Failure counters</em> record failures only and are cleared
 *       by a success: {@link AbuseDimension#USERNAME} for every other
 *       attempt type ({@code LOGIN}, {@code PASSWORD_CHANGE},
 *       {@code RESET_CONSUME}).</li>
 * </ul>
 *
 * <p>Atomic admission (since 00.84.30, SB02, CWE-367, CWE-362):
 * {@link #admit} decides and takes the attempt into account in one step - under
 * the lock of the counter table it purges the expired entries of each counter,
 * decides on the count and, unless that counter blocks, adds the attempt. A volume counter counts the attempt right there; a failure
 * counter holds it as an in-flight reservation until {@link #complete} turns it
 * into a failure or releases it on a success, or {@link #abandon} releases it
 * without a count. Decisions are made on the failures plus the reservations in
 * flight, so a concurrent burst passes no more attempts than the thresholds
 * allow. A reservation that is never reported back lapses after
 * {@link #ATTEMPT_RESERVATION_TTL}. When one counter blocks, the attempt takes
 * no place in any counter: what this call already added to the others is taken
 * back. A success does not clear a failure counter that reached its block
 * threshold while the attempt was in flight. Until 00.84.30 the only way in was
 * {@link #evaluate}, which reads the counters without counting, and
 * {@link #recordOutcome} counted after the operation - every request of a burst
 * evaluated before the first outcome arrived saw the same count, so a burst of
 * 50 reset requests for one account passed some 24 to 33 instead of 6.
 * {@link #evaluate} and {@link #recordOutcome} keep their behaviour for callers
 * of the old flow; they see the reservations of admitted attempts as well.</p>
 *
 * <p>Capacity (JS-SEC-030, since 00.84.30 SB03, CWE-770, CWE-307): the keys of
 * the counters are user names and client addresses an attacker chooses, so the
 * service tracks at most {@code maxEntries} counters - a hard bound - in a
 * {@link BoundedAttemptTable}; every access is serialised by one lock and costs
 * O(log n). Only the dimensions the policy has a limit for are counted. A
 * counter expires once its latest event has left the window and its latest
 * reservation has lapsed, and is dropped then through an expiry index, whether
 * its key is evaluated again or not. A counter is protected from eviction while
 * it blocks - until its block ends, see "Length of a block" below: the count has
 * fallen below {@code blockAt} and, since 00.87.00 (SL026), at least
 * {@code blockLen} has passed since the threshold was reached - and while an
 * attempt is in flight; protection ends by the clock. When room is needed the
 * unprotected counter written longest ago is evicted - since 00.87.00 (SL012)
 * first among the counters that are more than one event short of their block
 * threshold, and a counter one event short of it only when none of those is
 * left. The service has no new-key budget per address and no eviction signal
 * of the login throttles; its {@code CLIENT_ADDRESS} dimension counts a flood
 * from one address on one counter. When every counter is
 * protected, a key the table does not track is blocked
 * ({@link AbuseDecision.Block} with the block length of its dimension) instead
 * of going uncounted, until the first protection ends - at most the longer of
 * one window and the longest {@code blockLen} of the limits in use later.
 * With a {@code blockLen} longer than its window a table full of blocked keys
 * therefore refuses new keys for up to that {@code blockLen}:
 * {@code RESET_CONSUME} per client address in {@link AbuseLimitsPolicy#defaults()}
 * blocks for 30 minutes against a window of 15. Until 00.87.00 a capacity phase
 * lasted at most one window. The start of each such phase is
 * published once as a {@link RateLimitExceeded} with the scope
 * {@link #CAPACITY_EXCEEDED_CODE} and logged. Until 00.84.30 a counter counted as
 * protected as long as it held {@code blockAt} timestamps, expired or not, and
 * only a counter that was evaluated again was ever purged: once the map was full
 * of such stale blocks, every new key evicted the fresh counters of the others,
 * no new key got past a count of one, and the throttle allowed every request
 * until the process restarted - while each new key cost a scan of the whole
 * map.</p>
 *
 * <p>Length of a block (since 00.87.00, SL026, decision SL026-D1, CWE-684, CWE-307): a counter
 * blocks while its count - events plus reservations in flight - reaches {@code blockAt}, and in
 * any case for {@link AbuseLimitsPolicy.Limit#blockLen()} from the instant its counted events
 * reached {@code blockAt}. {@link AbuseDecision.Block#retryAfter()} is the time until the later
 * of the two - exact for the events counted at the decision; an attempt in flight that is reported
 * back as a failure can lengthen the block, one that succeeds or is abandoned can shorten it. A
 * success reported through {@link #complete} clears the failures of a failure counter but does not
 * end a block that has started (SB02), while one reported through {@link #recordOutcome} ends it,
 * as clearing the count did before (R014); an admission that is given back - refused by another
 * dimension, or abandoned - lifts the block it started. Across dimensions the strongest kind of
 * decision wins and, between two of a kind, the longer wait; a block its counter decided beats a
 * block for want of room (SL026-D2). Callers take the instant of an attempt before the lock of
 * this service, so two concurrent attempts can arrive in swapped order; each counter keeps its
 * instants sorted on insert, so that the work of a decision stays linear (CWE-407). Until
 * 00.87.00 {@code retryAfter} was {@code blockLen} whatever the counter held, and every block
 * ended as soon as the count fell below {@code blockAt}: a {@code blockLen} longer than the window
 * was announced but never enforced, and the defaults announced 30 minutes where the count lifted
 * the block after 15 ({@code RESET_CONSUME}) or up to 60 ({@code LOGIN} per client address).</p>
 *
 * <p>One key per account (JS-SEC-123, CWE-178): the key of the
 * {@link AbuseDimension#USERNAME} dimension is the username after the
 * {@link SubjectKeyCanonicalizer} - by default NFKC, lower-case, trimmed -
 * so {@code alice} and {@code ALICE} draw on one budget, as they share one
 * counter in the login throttle and are one record in
 * {@code InMemoryCredentialStore}. Until 00.84.00 the raw spelling was the
 * key: every spelling of a name had a reset-request budget of its own, and
 * the per-username limit was whatever the number of spellings made of it. A
 * deployment whose user names are case-sensitive passes
 * {@link SubjectKeyCanonicalizer#exact()} here, to its credential store and
 * to its login policy alike.</p>
 *
 * <p>One key per account <em>within its tenant</em> (since 00.84.30, SB04, CWE-653, CWE-307,
 * CWE-645): the key of the {@link AbuseDimension#USERNAME} dimension is the
 * {@link AbuseAttemptContext#tenant()} together with the canonical user name - the tenant
 * length-prefixed, since it is free text - as the login throttle keys an account with
 * {@code LoginAttemptKey.forAccount(tenant, userId)}. {@code alice} in tenant {@code acme} and
 * {@code alice} in tenant {@code evil} are two accounts with two budgets. Until 00.84.30 the
 * tenant was ignored there: failures against {@code admin} in one tenant locked {@code admin} out
 * of every other tenant, and a success of {@code alice} in a tenant the attacker owned cleared the
 * failures counted against {@code alice} in any other one. A deployment whose user names are
 * global yet passes different tenants for one account gets one budget per tenant; it passes a
 * fixed tenant here or limits the {@link AbuseDimension#TENANT} or
 * {@link AbuseDimension#CLIENT_ADDRESS} dimension as well. With {@link TenantId#DEFAULT}
 * everywhere nothing changes. The {@link AbuseDimension#CLIENT_ADDRESS} counters stay
 * deliberately across tenants: an address belongs to no tenant, and one volume counter per
 * address is the limit on an attacker who spreads guesses over many tenants.
 * {@link RateLimitExceeded#subjectId()} of a {@link AbuseDimension#USERNAME} event remains the
 * canonical user name, without the tenant.</p>
 *
 * <p>Size of a key (since 00.85.00, RF06 of the exit review of 00.84.30, the follow-up of SB06,
 * CWE-770, CWE-400): the table bounds the <em>number</em> of counters, and since 00.85.00 the
 * size of each key as well, whatever canonicaliser the service was built with and whatever text
 * an application passes as client address or tenant. The user name is the canonicaliser's output
 * passed through {@link SubjectKeyCanonicalizer#boundedKey(String)} - at most
 * {@link SubjectKeyCanonicalizer#MAX_KEY_LENGTH} (256) code units -, the client address is
 * its {@link AddressBucket#of(String, int) bucket} - for text that is no IP literal
 * {@link AddressBucket#boundedText(String)} of the text, trimmed, lower-cased and at most
 * {@link AddressBucket#MAX_TEXT_LENGTH} (80) code units (see below for IP literals) -, and the
 * tenant, in the key of the
 * {@link AbuseDimension#TENANT} dimension and in the account key, is bounded at 256 code units in
 * the same way. A text over its bound is replaced by its digest key
 * ({@link SubjectKeyCanonicalizer#OVERLONG_KEY_PREFIX} and a SHA-256): two different over-long
 * texts keep two different counters, and a text of normal length keeps its key. The key of a
 * counter is therefore at most 547 code units - 517 for the length-prefixed tenant and the user
 * name, 30 for the attempt type and the dimension in front of them; with the default bound of
 * {@link #DEFAULT_MAX_ENTRIES} counters the key text of the table is at most some 55 million code
 * units - roughly 104 MiB of UTF-16 text in the worst case, half that for Latin-1 text - and
 * the keys of the audit throttles, at most {@link RefusalAuditThrottle#MAX_TRACKED_KEYS} per
 * attempt type, dimension and kind of decision, are bounded alike. Until 00.85.00 these texts
 * were kept as they came: with a canonicaliser of its own that does not bound its result, or
 * with a client address or tenant taken from request headers, every attempt with a 64-KiB name
 * held a key of that size, and the table could take several GiB. The canonicalisers that ship -
 * {@link SubjectKeyCanonicalizer#defaults()} and {@link SubjectKeyCanonicalizer#exact()} -
 * bound their result since 00.84.30 (SB06), and the client-address resolvers that ship return
 * parsed IP literals, so the default wiring was not affected. Since 00.85.00 an address that
 * differs from another only in case or in surrounding whitespace shares its counter, and the
 * {@link RateLimitExceeded#subjectId()} of a {@link AbuseDimension#CLIENT_ADDRESS} event is the
 * address as counted.</p>
 *
 * <p>One counter per IPv6 prefix (since 00.87.00, SL033, the sibling of F22 / JS-SEC-062,
 * CWE-799, CWE-307): the key of the {@link AbuseDimension#CLIENT_ADDRESS} dimension is
 * {@link AddressBucket#of(String, int)} of the address, as in the address counters of the login
 * policies. An IPv6 address counts for its network prefix of {@code ipv6PrefixLength} bits -
 * {@link LoginAttemptLimits#DEFAULT_IPV6_PREFIX_LENGTH} (64) unless the full constructor is given
 * another length - written in the canonical form of RFC 5952, so {@code 2001:db8:0:1::1},
 * {@code 2001:0db8:0000:0001:0:0:0:1} and {@code [2001:db8:0:1::7]:4711} all count as
 * {@code 2001:db8:0:1::/64}. An IPv4 address, an IPv4-mapped one included, stays exact; text that
 * is no IP literal is the {@link AddressBucket#boundedText(String) bounded text} as before. An
 * IPv6 host is usually given a whole /64 and can pick a new source address from it for every
 * request; until 00.87.00 each of these addresses had a budget of its own, and the per-address
 * limits of {@link AbuseLimitsPolicy#defaults()} - the only default limits on how many accounts
 * one client may touch - never held back such a client. Hosts that share a prefix share its
 * budget; a deployment that needs exact counting passes {@code 128}. The
 * {@link RateLimitExceeded#subjectId()} of a {@link AbuseDimension#CLIENT_ADDRESS} event is the
 * bucket, {@code 2001:db8:0:1::/64} for instance.</p>
 *
 * <p>Auditing is best-effort: block / step-up / delay decisions are
 * published as {@link RateLimitExceeded} events with the attempt type and the
 * dimension of the decision in the {@code scope} field
 * ({@code ATTEMPTTYPE/DIMENSION}). A failing sink never changes a decision; since 00.87.00 it is
 * no longer swallowed without a trace but counted and logged as WARN {@code audit/sink-failure}
 * through a {@link SafeAuditPublisher} (ER33, CWE-778).</p>
 *
 * <p>Audited at most once a second per counter and kind of decision (since 00.84.20,
 * RF11 follow-up, CWE-779): until then every evaluation with such a decision published
 * an event, so under a flood the audit sink - and with it an audit chain or an event
 * store - grew at the pace of the requests. A counter is the key of the dimension that
 * decided - the user name, the client address, the tenant, or the one global counter -
 * per attempt type. The first decision of a kind - delay, step-up or block - of a counter
 * publishes at once; the decisions of that kind within the following second are counted,
 * not published; the first one a second or more after the last event of that kind
 * publishes the next one. A decision that is stronger than the counter's latest event -
 * the first block after delays, say - is not held back: it publishes at once, with the
 * decisions of its kind counted before it (exit review RF09, CWE-778). Each such escalation
 * needs a younger event of a weaker kind, itself throttled, so a counter publishes a small,
 * fixed number of events per second - a few more only while concurrent evaluations of one
 * counter escalate at the same instant, at most one per thread. A counter beyond the bound
 * below is never published at once: its decisions go to the aggregate, which keeps to one
 * event a second. In these events
 * {@link RateLimitExceeded#eventsInWindow()} is the number of decisions the event stands
 * for - those of the counter and kind since its previous event, the one that publishes it
 * included, so {@code 1} for a single decision. Until 00.84.20 it was the number of events
 * in the counter's window.</p>
 *
 * <p>{@link RateLimitExceeded#limit()} names the kind of the decisions (since 00.84.20,
 * exit review RF09): it is the threshold of that kind in the dimension's limit -
 * {@link AbuseLimitsPolicy.Limit#delayAt()} for {@link AbuseDecision.Delay},
 * {@link AbuseLimitsPolicy.Limit#stepUpAt()} for {@link AbuseDecision.RequireAdditionalCheck}
 * and {@link AbuseLimitsPolicy.Limit#blockAt()} for {@link AbuseDecision.Block}. Since the
 * strongest reached threshold decides, the three are told apart by {@code limit} within a
 * scope; an event with {@code limit == blockAt} reports blocks. Until 00.84.20 it was the
 * block threshold (the delay threshold when no block is configured) for every decision, and
 * {@code eventsInWindow >= limit} marked a block; a dimension with a step-up threshold only
 * published no event at all. {@link RateLimitExceeded#window()} is the window of the
 * dimension, as before.
 * {@link RateLimitExceeded#subjectId()} names the counter, because an event stands for
 * every decision of its counter since the previous one - and those of a client-address,
 * tenant or global counter come from many users: the user name as counted (canonical)
 * for {@link AbuseDimension#USERNAME}, the client address for
 * {@link AbuseDimension#CLIENT_ADDRESS}, and empty for {@link AbuseDimension#TENANT}
 * and {@link AbuseDimension#GLOBAL}, whose counters belong to no subject. Until
 * 00.84.20 it was the user name of the attempt, else its client address, else
 * {@code anonymous} - for a client-address counter the user of one attempt, credited
 * with a decision that a flood from that address had caused.</p>
 *
 * <p>Decisions counted after the last event of a counter are published by the next
 * decision of that counter, by the first evaluation - of any attempt - a second or
 * more after the previous such sweep, which publishes the counts whose second is
 * over, or by {@link #publishDueAudit(Instant)} (since 00.84.20, exit review RF10). The
 * sweep runs on the thread of the evaluation that triggers it, before its decision
 * returns, so it publishes at most {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP}
 * events across all audit throttles - the counters with the oldest event first, starting
 * each sweep at the next throttle - and leaves the rest to the following sweeps, at most one
 * a second (since 00.84.20, exit review RF12); {@link #publishDueAudit(Instant)} has no such
 * bound and belongs on a thread of its own, never on a request's. A service that receives
 * no further evaluation publishes nothing more by itself: the
 * decisions held back at its last event stay counted until the next evaluation, so
 * schedule {@link #publishDueAudit(Instant)} - for instance once a minute - where a quiet
 * system must not hold back a count. The counts live in memory only: decisions still
 * counted when the process ends are lost unless {@link #flushAudit(Instant)} publishes
 * them first, whether their second is over or not - call it when the product shuts
 * down. Per
 * attempt type, dimension and kind of decision the counts of at most {@code maxEntries}
 * counters are kept - the bound of the counters themselves (JS-SEC-030) - and never more
 * than {@link RefusalAuditThrottle#MAX_TRACKED_KEYS}; beyond that the
 * decisions are counted under the scope of the attempt type and dimension with an
 * empty subject and the threshold of their kind, again at most once a second - see
 * {@link RefusalAuditThrottle}. No
 * decision is dropped while the service lives: each one is counted in exactly one event,
 * but the event of a trailing burst is published only once a later evaluation or one of
 * the two flushes comes, and lost at shutdown without {@link #flushAudit(Instant)}.</p>
 *
 * <p>Correlation id (exit review RF11 of 00.84.20): only the event a decision publishes for
 * its own counter carries the correlation id of the evaluated request
 * ({@link AuditCorrelation#current()}). Every other event - one the sweep,
 * {@link #publishDueAudit(Instant)} or {@link #flushAudit(Instant)} publishes, and one of the
 * aggregate - stands for decisions of other requests and carries no correlation id, even when a
 * request thread publishes it ({@link AuditCorrelation#withoutCorrelation}). Until then such an
 * event carried the id of whichever request happened to publish it.</p>
 */
public final class InMemoryAbuseDetectionService implements AbuseDetectionService, HasLogger {

  /** Dimensions that count every attempt, not just failures, for every attempt type. */
  private static final Set<AbuseDimension> VOLUME_DIMENSIONS = EnumSet.of(
      AbuseDimension.CLIENT_ADDRESS,
      AbuseDimension.TENANT,
      AbuseDimension.GLOBAL);

  /**
   * Counting semantics of one {@code (attemptType, dimension)} pair.
   *
   * <p>JS-SEC-121 (CWE-799, CWE-307): the per-username counter of
   * {@link AbuseAttemptType#RESET_REQUEST} is a volume counter. A reset request
   * that was accepted for an existing user is reported as
   * {@link AttemptOutcome#SUCCESS}; as a failure counter the dimension never
   * counted it and every such request cleared the window, so the documented
   * per-username limit only ever applied to unknown usernames.</p>
   *
   * <p>SB17: the same holds for {@link AbuseAttemptType#VERIFICATION_REQUEST}
   * since 00.84.30, and since 00.86.00 for
   * {@link AbuseAttemptType#WEBAUTHN_CEREMONY_START} and
   * {@link AbuseAttemptType#WEBAUTHN_REGISTRATION}, since 00.87.00 for
   * {@link AbuseAttemptType#WEBAUTHN_PASSWORDLESS_START} and
   * {@link AbuseAttemptType#RECOVERY_CODE_GENERATION} (SC109): every ceremony start stores a
   * challenge, every registration a key and every generation its codes, accepted ones
   * included.</p>
   *
   * @return {@code true} when every attempt is counted and a success does not
   *     reset the window; {@code false} for a failure counter that a success clears
   */
  static boolean countsEveryAttempt(AbuseAttemptType attemptType, AbuseDimension dimension) {
    return VOLUME_DIMENSIONS.contains(dimension)
        || attemptType == AbuseAttemptType.RESET_REQUEST
        || attemptType == AbuseAttemptType.VERIFICATION_REQUEST
        || attemptType == AbuseAttemptType.WEBAUTHN_CEREMONY_START
        || attemptType == AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START
        || attemptType == AbuseAttemptType.WEBAUTHN_REGISTRATION
        || attemptType == AbuseAttemptType.RECOVERY_CODE_GENERATION;
  }

  /** JS-SEC-030 (CWE-770): default upper bound on tracked counter keys. */
  public static final int DEFAULT_MAX_ENTRIES = 100_000;

  /**
   * RF06 (SB06 follow-up, CWE-770): the longest tenant text a key holds, in UTF-16 code units -
   * the bound of a canonical user name, {@link SubjectKeyCanonicalizer#MAX_KEY_LENGTH}.
   */
  static final int MAX_TENANT_KEY_LENGTH = SubjectKeyCanonicalizer.MAX_KEY_LENGTH;

  /**
   * RF06 (SB06 follow-up, CWE-770): the longest key of a dimension, in UTF-16 code units - the
   * account key of {@link #accountKey(TenantId, String)}, the length prefix of a bounded tenant,
   * {@code ':'}, the tenant, {@code '/'} and the bounded user name: 517. The key of the client
   * address is at most {@link AddressBucket#MAX_TEXT_LENGTH}, that of the tenant at most
   * {@link #MAX_TENANT_KEY_LENGTH}.
   */
  static final int MAX_DIMENSION_KEY_LENGTH =
      String.valueOf(MAX_TENANT_KEY_LENGTH).length() + 1 + MAX_TENANT_KEY_LENGTH + 1
          + SubjectKeyCanonicalizer.MAX_KEY_LENGTH;

  /**
   * How long an attempt admitted by {@link #admit} holds its place in a failure counter when
   * neither {@link #complete} nor {@link #abandon} reports it back (SB02). Long enough for a
   * memory-hard KDF behind a saturated limiter or a remote identity provider, short enough that a
   * caller which loses a report does not hold the place for the length of a block - the same span
   * as {@code InMemoryLoginAttemptPolicy.ATTEMPT_RESERVATION_TTL}.
   *
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public static final Duration ATTEMPT_RESERVATION_TTL = Duration.ofSeconds(30);

  /** The shortest wait of a block, should its end not lie after the evaluated instant (SL026). */
  private static final Duration MIN_RETRY_AFTER = Duration.ofNanos(1);

  /**
   * The {@link RateLimitExceeded#scope()} of the event that marks the start of a phase in which the
   * counter table is full of live blocks and attempts in flight, and keys it cannot take in are
   * blocked (SB03): {@code abuse/counters-capacity-exceeded}. The event carries {@code maxEntries}
   * as {@link RateLimitExceeded#limit()}, the number of tracked counters as
   * {@link RateLimitExceeded#eventsInWindow()}, the window of the refused dimension and an empty
   * subject; it is published once per phase.
   *
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public static final String CAPACITY_EXCEEDED_CODE =
      CapacityBound.capacityExceededCode("abuse/counters");

  private final AbuseLimitsPolicy policy;
  private final JCustosAuditService auditService;
  /** ER33 (CWE-778): a failing sink is reported, not dropped without a trace. */
  private final SafeAuditPublisher audit = new SafeAuditPublisher(InMemoryAbuseDetectionService.class);
  private final int maxEntries;
  private final SubjectKeyCanonicalizer canonicalizer;
  /** SL033 (CWE-799): bits of an IPv6 address that identify its {@code CLIENT_ADDRESS} counter. */
  private final int ipv6PrefixLength;
  /** Serialises every access to {@link #counters} (SB03); held for O(log n) work only. */
  private final ReentrantLock lock = new ReentrantLock();
  /**
   * The counters, at most {@code maxEntries} of them (JS-SEC-030, SB03); guarded by
   * {@link #lock}.
   */
  private final BoundedAttemptTable<String, Counter> counters;
  /**
   * Whether the table is in a phase of refusing new keys because every counter in it is a live
   * block or has an attempt in flight (SB03); guarded by {@link #lock}.
   */
  private boolean capacityExhausted;
  /**
   * 3b182100 (RF11 follow-up, CWE-779): audit throttle per attempt type, dimension and kind of
   * decision (RF09, CWE-778), keyed by the counter key of the dimension. Built once, never
   * changed.
   */
  private final Map<AbuseAttemptType,
      Map<AbuseDimension, Map<DecisionKind, RefusalAuditThrottle<String>>>> decisionAudit;
  /** The throttles of {@link #decisionAudit} in a fixed order, for the sweep (RF12). */
  private final List<AuditThrottle> auditThrottles;
  /** Index of {@link #auditThrottles} the next sweep starts at, modulo its size (RF12). */
  private final AtomicInteger nextSweepStart = new AtomicInteger();
  /** Instant of the last sweep of the audit throttles; {@code null} before the first. */
  private final AtomicReference<Instant> lastAuditSweep = new AtomicReference<>();

  public InMemoryAbuseDetectionService(
      AbuseLimitsPolicy policy, JCustosAuditService auditService) {
    this(policy, auditService, DEFAULT_MAX_ENTRIES);
  }

  public InMemoryAbuseDetectionService(
      AbuseLimitsPolicy policy, JCustosAuditService auditService, int maxEntries) {
    this(policy, auditService, maxEntries, SubjectKeyCanonicalizer.defaults());
  }

  /**
   * Constructor with the default IPv6 prefix of
   * {@link LoginAttemptLimits#DEFAULT_IPV6_PREFIX_LENGTH} bits for the
   * {@link AbuseDimension#CLIENT_ADDRESS} dimension.
   *
   * @param policy        limits per attempt type and dimension; non-null
   * @param auditService  audit sink; non-null
   * @param maxEntries    upper bound on tracked counter keys; at least 1
   * @param canonicalizer maps a user name onto the key of the
   *                      {@link AbuseDimension#USERNAME} dimension (JS-SEC-123);
   *                      use the instance the credential store and the login
   *                      policy use; non-null
   * @since 00.84.00
   */
  public InMemoryAbuseDetectionService(
      AbuseLimitsPolicy policy, JCustosAuditService auditService, int maxEntries,
      SubjectKeyCanonicalizer canonicalizer) {
    this(policy, auditService, maxEntries, canonicalizer,
        LoginAttemptLimits.DEFAULT_IPV6_PREFIX_LENGTH);
  }

  /**
   * Full constructor.
   *
   * @param policy           limits per attempt type and dimension; non-null
   * @param auditService     audit sink; non-null
   * @param maxEntries       upper bound on tracked counter keys; at least 1
   * @param canonicalizer    maps a user name onto the key of the
   *                         {@link AbuseDimension#USERNAME} dimension (JS-SEC-123);
   *                         use the instance the credential store and the login
   *                         policy use; non-null
   * @param ipv6PrefixLength bits of an IPv6 address that identify the
   *                         {@link AbuseDimension#CLIENT_ADDRESS} counter it is counted in
   *                         (SL033), from {@link LoginAttemptLimits#MIN_IPV6_PREFIX_LENGTH} to
   *                         {@link LoginAttemptLimits#MAX_IPV6_PREFIX_LENGTH}; use the length
   *                         of the login policy's {@code AddressLimit}; {@code 128} counts every
   *                         IPv6 address exactly
   * @throws IllegalArgumentException when {@code ipv6PrefixLength} is outside its range
   * @since 00.87.00
   */
  public InMemoryAbuseDetectionService(
      AbuseLimitsPolicy policy, JCustosAuditService auditService, int maxEntries,
      SubjectKeyCanonicalizer canonicalizer, int ipv6PrefixLength) {
    if (ipv6PrefixLength < LoginAttemptLimits.MIN_IPV6_PREFIX_LENGTH
        || ipv6PrefixLength > LoginAttemptLimits.MAX_IPV6_PREFIX_LENGTH) {
      throw new IllegalArgumentException("ipv6PrefixLength must be between "
          + LoginAttemptLimits.MIN_IPV6_PREFIX_LENGTH + " and "
          + LoginAttemptLimits.MAX_IPV6_PREFIX_LENGTH + ": " + ipv6PrefixLength);
    }
    this.ipv6PrefixLength = ipv6PrefixLength;
    this.policy = Objects.requireNonNull(policy, "policy");
    this.auditService = Objects.requireNonNull(auditService, "auditService");
    if (maxEntries < 1) {
      throw new IllegalArgumentException("maxEntries must be >= 1");
    }
    this.maxEntries = maxEntries;
    this.counters = new BoundedAttemptTable<>(maxEntries, null);
    this.canonicalizer = Objects.requireNonNull(canonicalizer, "canonicalizer");
    this.decisionAudit = newDecisionAudit(maxEntries);
    this.auditThrottles = listAuditThrottles(decisionAudit);
  }

  /** Package-visible for tests: number of tracked counter keys (JS-SEC-030 bound). */
  int trackedCounterCount() {
    lock.lock();
    try {
      return counters.size();
    } finally {
      lock.unlock();
    }
  }

  /**
   * Package-visible for tests: the longest key of a dimension any counter of the table holds, in
   * UTF-16 code units - the counter key without the attempt type and the dimension in front of it
   * (RF06, SB06 follow-up); {@code 0} when no counter is tracked.
   */
  int longestTrackedKeyLength() {
    lock.lock();
    try {
      int[] longest = {0};
      counters.forEach((composite, counter) -> longest[0] = Math.max(longest[0],
          dimensionKeyOf(composite).length()));
      return longest[0];
    } finally {
      lock.unlock();
    }
  }

  /** @return the key of the dimension in a key of {@link #composite}: what follows the second '/' */
  private static String dimensionKeyOf(String composite) {
    return composite.substring(composite.indexOf('/', composite.indexOf('/') + 1) + 1);
  }

  /**
   * Package-visible for tests: the count a decision on the counter of {@code dimension} for
   * {@code context} is made on at {@link AbuseAttemptContext#at()} - events plus reservations in
   * flight; {@code 0} when the counter is not tracked.
   */
  int countOf(AbuseAttemptContext context, AbuseDimension dimension) {
    Optional<AbuseLimitsPolicy.Limit> limit = policy.limit(context.attemptType(), dimension);
    Optional<String> key = keyFor(context, dimension);
    if (limit.isEmpty() || key.isEmpty()) {
      return 0;
    }
    lock.lock();
    try {
      Counter counter = counters.get(
          composite(context.attemptType(), dimension, key.get()), context.at());
      if (counter == null) {
        return 0;
      }
      counter.purge(context.at().minus(limit.get().window()),
          context.at().minus(ATTEMPT_RESERVATION_TTL));
      return counter.size();
    } finally {
      lock.unlock();
    }
  }

  /**
   * Package-visible for tests (SL026, CWE-407): whether the events and the reservations of every
   * tracked counter are sorted, oldest first, whatever order the attempts arrived in.
   */
  boolean countersSorted() {
    lock.lock();
    try {
      boolean[] sorted = {true};
      counters.forEach((composite, counter) -> sorted[0] &= counter.sorted());
      return sorted[0];
    } finally {
      lock.unlock();
    }
  }

  /**
   * {@inheritDoc}
   *
   * <p>A read-only peek: the count it decides on includes the attempts {@link #admit} admitted
   * and that are still in flight, but this attempt is not added to it. A key the full counter
   * table could not take in is blocked (SB03), as {@link #admit} would block it.</p>
   */
  @Override
  public AbuseDecision evaluate(AbuseAttemptContext context) {
    Objects.requireNonNull(context, "context");
    Instant at = context.at();
    Verdict verdict = new Verdict();
    CapacityPhase capacityPhase = null;
    lock.lock();
    try {
      for (AbuseDimension dimension : AbuseDimension.values()) {
        Optional<AbuseLimitsPolicy.Limit> maybeLimit =
            policy.limit(context.attemptType(), dimension);
        if (maybeLimit.isEmpty()) {
          continue;
        }
        AbuseLimitsPolicy.Limit limit = maybeLimit.get();
        Optional<String> key = keyFor(context, dimension);
        if (key.isEmpty()) {
          continue;
        }
        String composite = composite(context.attemptType(), dimension, key.get());
        Counter counter = counters.get(composite, at);
        if (counter == null && !counters.hasRoomFor(composite, at)) {
          if (verdict.blocks()) {
            // SL026-D2: the attempt is refused already - an untracked key is no refusal for want
            // of room, and its dimension has nothing to add to the wait
            continue;
          }
          // SB03 (CWE-770, CWE-307): the table is full of live blocks and attempts in flight -
          // a key it cannot track is blocked instead of going uncounted.
          capacityPhase = latest(capacityPhase, capacityRefusal(limit, at));
          verdict.offer(capacityBlock(limit, dimension), true);
        } else {
          verdict.offer(mapToDecision(limit, refresh(composite, counter, limit, at), at,
              dimension), false);
        }
      }
    } finally {
      lock.unlock();
    }
    reportCapacity(capacityPhase);
    if (verdict.audited()) {
      publish(context, verdict.decision());
    }
    sweepAuditIfDue(at);
    return verdict.decision();
  }

  /**
   * {@inheritDoc}
   *
   * <p>Since 00.84.30 (SB03) only the dimensions the policy has a limit for are counted - a
   * counter no decision reads is not kept - and a counter the full table cannot take in is not
   * stored: the table then is in a phase of refusing new keys, which {@link #evaluate} and
   * {@link #admit} report as {@link AbuseDecision.Block}.</p>
   */
  @Override
  public void recordOutcome(
      AbuseAttemptContext context, AttemptOutcome outcome) {
    Objects.requireNonNull(context, "context");
    Objects.requireNonNull(outcome, "outcome");
    Instant at = context.at();
    CapacityPhase capacityPhase = null;
    lock.lock();
    try {
      for (AbuseDimension dimension : AbuseDimension.values()) {
        Optional<AbuseLimitsPolicy.Limit> maybeLimit =
            policy.limit(context.attemptType(), dimension);
        Optional<String> key = keyFor(context, dimension);
        if (maybeLimit.isEmpty() || key.isEmpty()) {
          continue; // SB03: a dimension without a limit is not counted
        }
        AbuseLimitsPolicy.Limit limit = maybeLimit.get();
        String composite = composite(context.attemptType(), dimension, key.get());
        Counter counter = counters.get(composite, at);
        if (countsEveryAttempt(context.attemptType(), dimension)
            || outcome == AttemptOutcome.FAILURE) {
          // Volume counters tick on every attempt and are not reset by a success; failure
          // counters tick on failures.
          if (counter == null) {
            counter = new Counter();
          }
          counter.purge(at.minus(limit.window()), at.minus(ATTEMPT_RESERVATION_TTL));
          counter.addEvent(at, limit);
          if (!store(composite, counter, limit, at)) {
            capacityPhase = latest(capacityPhase, capacityRefusal(limit, at));
          }
        } else if (counter != null) {
          // R014: a success resets the window by clearing the failures IN PLACE. It must NOT
          // drop the counter: the reservations of attempts in flight live in it as well (SB02).
          // It ends a block as the cleared count always did (SL026: the minimum block too).
          counter.clearEventsAndBlock();
          store(composite, counter, limit, at);
        }
      }
    } finally {
      lock.unlock();
    }
    reportCapacity(capacityPhase);
  }

  /**
   * {@inheritDoc}
   *
   * <p>Atomic per attempt (SB02, CWE-367): under the lock of the counter table, for every
   * dimension with a limit, in the order of {@link AbuseDimension#values()}, the expired entries
   * of the counter are purged, the decision is made on the failures or events plus the
   * reservations in flight and - unless that dimension blocks - this attempt is added: as an event
   * to a volume counter, as a reservation to a failure counter. When a dimension blocks, what this
   * call added to the dimensions before it is taken back, so a refused attempt counts nowhere; the
   * dimensions after it are only read - nothing is added to them - so that the decision carries
   * the longest wait of every dimension that blocks (since 00.87.00, SL026; until then the first
   * dimension that blocked ended the evaluation and its wait was returned, even when another
   * dimension blocked for longer). A key the full counter table cannot take in blocks its
   * dimension (SB03), unless the attempt is refused already. Decisions other than
   * {@link AbuseDecision.Allow} are audited as {@link #evaluate} audits them.</p>
   *
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  @Override
  public AbuseDecision admit(AbuseAttemptContext context) {
    Objects.requireNonNull(context, "context");
    Instant at = context.at();
    Verdict verdict = new Verdict();
    CapacityPhase capacityPhase = null;
    List<Admission> admitted = new ArrayList<>();
    lock.lock();
    try {
      for (AbuseDimension dimension : AbuseDimension.values()) {
        Optional<AbuseLimitsPolicy.Limit> maybeLimit =
            policy.limit(context.attemptType(), dimension);
        if (maybeLimit.isEmpty()) {
          continue;
        }
        AbuseLimitsPolicy.Limit limit = maybeLimit.get();
        Optional<String> key = keyFor(context, dimension);
        if (key.isEmpty()) {
          continue;
        }
        String composite = composite(context.attemptType(), dimension, key.get());
        boolean volume = countsEveryAttempt(context.attemptType(), dimension);
        Counter counter = counters.get(composite, at);
        if (verdict.blocks()) {
          // SL026 (CWE-684): the attempt is refused already. The remaining dimensions are only
          // read, for the longest wait; nothing is reserved, and an untracked key - which has
          // nothing to wait for - is no refusal for want of room (SL026-D2).
          if (counter != null) {
            verdict.offer(mapToDecision(limit, refresh(composite, counter, limit, at), at,
                dimension), false);
          }
          continue;
        }
        AbuseDecision dimensionDecision;
        boolean noRoom = counter == null && !counters.hasRoomFor(composite, at);
        if (noRoom) {
          dimensionDecision = capacityBlock(limit, dimension);
        } else {
          if (counter == null) {
            counter = new Counter();
          }
          counter.purge(at.minus(limit.window()), at.minus(ATTEMPT_RESERVATION_TTL));
          dimensionDecision = mapToDecision(limit, counter, at, dimension);
          if (!(dimensionDecision instanceof AbuseDecision.Block)) {
            if (volume) {
              counter.addEvent(at, limit);
            } else {
              counter.reserve(at);
            }
          }
          if (!store(composite, counter, limit, at)) {
            // hasRoomFor said yes under the same lock; fail closed all the same
            noRoom = true;
            dimensionDecision = capacityBlock(limit, dimension);
          }
        }
        if (noRoom) {
          // SB03 (CWE-770, CWE-307): a key the full table cannot track is blocked.
          capacityPhase = latest(capacityPhase, capacityRefusal(limit, at));
        }
        if (dimensionDecision instanceof AbuseDecision.Block) {
          // A refused attempt takes no place anywhere: give back what this call took.
          admitted.forEach(admission ->
              release(admission.composite(), admission.volume(), admission.limit(), at));
          admitted.clear();
          verdict.offer(dimensionDecision, noRoom);
          continue;
        }
        admitted.add(new Admission(composite, volume, limit));
        verdict.offer(dimensionDecision, false);
      }
    } finally {
      lock.unlock();
    }
    reportCapacity(capacityPhase);
    if (verdict.audited()) {
      publish(context, verdict.decision());
    }
    sweepAuditIfDue(at);
    return verdict.decision();
  }

  /**
   * {@inheritDoc}
   *
   * <p>For every failure counter with a limit: the reservation of the attempt is released; a
   * {@link AttemptOutcome#FAILURE} is counted - also when the reservation has lapsed meanwhile -
   * and a {@link AttemptOutcome#SUCCESS} clears the failures unless they have reached the block
   * threshold (SB02, the counterpart of SA23 for the login throttle: a block that started while
   * the attempt was in flight stays). Volume counters counted the attempt in {@link #admit}. A
   * failure whose counter has lapsed and that the full table cannot take in again is not counted;
   * the table then is in a phase of refusing new keys (SB03).</p>
   *
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  @Override
  public void complete(AbuseAttemptContext context, AttemptOutcome outcome) {
    Objects.requireNonNull(context, "context");
    Objects.requireNonNull(outcome, "outcome");
    Instant at = context.at();
    CapacityPhase capacityPhase = null;
    lock.lock();
    try {
      for (AbuseDimension dimension : AbuseDimension.values()) {
        if (countsEveryAttempt(context.attemptType(), dimension)) {
          continue; // counted when the attempt was admitted
        }
        Optional<AbuseLimitsPolicy.Limit> maybeLimit =
            policy.limit(context.attemptType(), dimension);
        Optional<String> key = keyFor(context, dimension);
        if (maybeLimit.isEmpty() || key.isEmpty()) {
          continue;
        }
        AbuseLimitsPolicy.Limit limit = maybeLimit.get();
        String composite = composite(context.attemptType(), dimension, key.get());
        Counter counter = counters.get(composite, at);
        if (counter == null) {
          if (outcome != AttemptOutcome.FAILURE) {
            continue; // nothing to release, nothing to clear
          }
          counter = new Counter();
        }
        counter.inFlight.removeFirstOccurrence(at);
        counter.purge(at.minus(limit.window()), at.minus(ATTEMPT_RESERVATION_TTL));
        if (outcome == AttemptOutcome.FAILURE) {
          counter.addEvent(at, limit);
        } else if (limit.blockAt() <= 0 || counter.events.size() < limit.blockAt()) {
          counter.clearEvents();
        }
        if (!store(composite, counter, limit, at)) {
          capacityPhase = latest(capacityPhase, capacityRefusal(limit, at));
        }
      }
    } finally {
      lock.unlock();
    }
    reportCapacity(capacityPhase);
  }

  /**
   * {@inheritDoc}
   *
   * <p>The window of the limit the policy of this service configures for the key.</p>
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  @Override
  public Optional<Duration> limitWindow(AbuseAttemptType attemptType, AbuseDimension dimension) {
    Objects.requireNonNull(attemptType, "attemptType");
    Objects.requireNonNull(dimension, "dimension");
    return policy.limit(attemptType, dimension).map(AbuseLimitsPolicy.Limit::window);
  }

  /**
   * {@inheritDoc}
   *
   * <p>Takes the attempt out of every counter with a limit: its reservation in a failure counter
   * and the event {@link #admit} added to a volume counter (the latest one at
   * {@link AbuseAttemptContext#at()}).</p>
   *
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  @Override
  public void abandon(AbuseAttemptContext context) {
    Objects.requireNonNull(context, "context");
    lock.lock();
    try {
      for (AbuseDimension dimension : AbuseDimension.values()) {
        Optional<AbuseLimitsPolicy.Limit> limit = policy.limit(context.attemptType(), dimension);
        Optional<String> key = keyFor(context, dimension);
        if (limit.isEmpty() || key.isEmpty()) {
          continue;
        }
        release(composite(context.attemptType(), dimension, key.get()),
            countsEveryAttempt(context.attemptType(), dimension), limit.get(), context.at());
      }
    } finally {
      lock.unlock();
    }
  }

  /**
   * Takes one admission at {@code at} out of the counter {@code composite}: the latest event at
   * that instant of a volume counter, a reservation at that instant of a failure counter. Called
   * under {@link #lock}.
   */
  private void release(String composite, boolean volume, AbuseLimitsPolicy.Limit limit,
                       Instant at) {
    Counter counter = counters.get(composite, at);
    if (counter == null) {
      return;
    }
    if (volume) {
      counter.removeEvent(at, limit);
    } else {
      counter.inFlight.removeFirstOccurrence(at);
    }
    store(composite, counter, limit, at);
  }

  /** A counter {@link #admit} added the attempt to, how, and the limit of its dimension. */
  private record Admission(String composite, boolean volume, AbuseLimitsPolicy.Limit limit) {
  }

  /**
   * Writes {@code counter} back under {@code composite} with the deadlines that follow from its
   * content (SB03): it expires once its latest event has left the window, its latest reservation
   * has lapsed and its minimum block (SL026) has run out, and it is protected from eviction while
   * it blocks - until its count falls below the block threshold and its minimum block has run
   * out - and while an attempt is in flight. Since 00.87.00 (SL012) a counter one event short of
   * its block threshold is marked to be evicted only after the counters that hold less. A counter
   * that holds nothing any more is removed. Called under {@link #lock}.
   *
   * @return {@code false} when {@code composite} is new and the full table refused it
   */
  private boolean store(String composite, Counter counter, AbuseLimitsPolicy.Limit limit,
                        Instant at) {
    Instant expiresAt = counter.expiresAt(limit.window());
    if (expiresAt == null || !expiresAt.isAfter(at)) {
      counters.remove(composite);
      return true;
    }
    boolean added = counters.peek(composite) == null;
    // SL012 (CWE-307, CWE-770): a counter one event short of its block goes only after the
    // counters that hold less, so a flood of throwaway keys does not reset it first
    boolean retainLonger = counter.size() >= Math.max(1, limit.blockAt() - 1);
    if (!counters.put(composite, counter, expiresAt, counter.protectedUntil(limit, at),
        retainLonger, at)) {
      return false;
    }
    if (added) {
      capacityExhausted = false; // a new key found room: the phase of refusals is over
    }
    return true;
  }

  /**
   * Notes that a key found no room in the counter table (SB03). Called under {@link #lock}.
   *
   * @return the report of a new phase of refusals - once per phase - or {@code null} when the
   *     phase has been reported already
   */
  private CapacityPhase capacityRefusal(AbuseLimitsPolicy.Limit limit, Instant at) {
    if (capacityExhausted) {
      return null;
    }
    capacityExhausted = true;
    return new CapacityPhase(
        new RateLimitExceeded(at, CAPACITY_EXCEEDED_CODE, "", maxEntries, limit.window(),
            counters.size()),
        counters.earliestProtectionEnd().orElse(at));
  }

  private static CapacityPhase latest(CapacityPhase reported, CapacityPhase next) {
    return next != null ? next : reported;
  }

  /**
   * Publishes and logs the start of a phase of refusals for want of room (SB03), outside
   * {@link #lock}; best-effort like every audit event of this service (CWE-778).
   */
  private void reportCapacity(CapacityPhase phase) {
    if (phase == null) {
      return;
    }
    // Audit failure must not block the decision; SafeAuditPublisher reports it (CWE-778, ER33).
    audit.publish(auditService, phase::event);
    logger().warn("{}: all {} tracked abuse counters are live blocks or attempts in flight; "
            + "attempts on further keys are blocked until {} at the latest.",
        CAPACITY_EXCEEDED_CODE, maxEntries, phase.firstRoomAt());
  }

  /** The audit event of a new phase of refusals, and when the table first has room again. */
  private record CapacityPhase(RateLimitExceeded event, Instant firstRoomAt) {
  }

  /**
   * State of one counter key (SB02): the counted events of the sliding window and the
   * reservations of admitted failure-counter attempts still in flight, each kept sorted, oldest
   * first, and the minimum block that started when the events reached the block threshold
   * (SL026). Touched only under {@link #lock} (R014, SB03).
   *
   * <p>Sorted on insert (SL026, CWE-407): callers take the instant of an attempt before they
   * enter the service, so two concurrent attempts can arrive in the other order - the later
   * instant first. Such an instant is put in its place among the entries at the tail - the few
   * that are later than it are taken off and put back behind it - so both sequences stay sorted
   * whatever order the calls come in. The purge then stops at the first entry still in the window,
   * and the end of a block is found by walking at most {@code min(size - blockAt + 1, blockAt)}
   * entries from one end. A sequence that is merely mostly sorted would need a copy and a sort of
   * all its entries on every decision on a blocked counter, under the one lock of the table.</p>
   */
  private static final class Counter {
    private final ArrayDeque<Instant> events = new ArrayDeque<>();
    private final ArrayDeque<Instant> inFlight = new ArrayDeque<>();
    /**
     * SL026 (CWE-684): the instant before which the block may not end - {@code blockLen} after the
     * events reached {@code blockAt}; {@code null} while no block has started.
     */
    private Instant blockedUntil;
    /** SL026: the instant the block of {@link #blockedUntil} started at; {@code null} with it. */
    private Instant blockStartedAt;

    /** @return the count decisions are made on: events plus reservations in flight */
    int size() {
      return events.size() + inFlight.size();
    }

    /**
     * Counts an event at {@code at}. SL026 (CWE-684): when this event lifts the counted events
     * from below {@code blockAt} to {@code blockAt} and no block is running, the minimum block
     * starts - {@code blockLen} from {@code at}. A block is started by the event that reaches the
     * threshold only, never by a decision on a counter that blocks already, so the end it
     * announces does not move while the block lasts. Reservations alone start none: an attempt
     * in flight may still succeed or be given back. Called after {@link #purge} at {@code at}.
     */
    void addEvent(Instant at, AbuseLimitsPolicy.Limit limit) {
      int blockAt = limit.blockAt();
      boolean below = events.size() < blockAt;
      insertSorted(events, at);
      if (blockAt > 0 && below && events.size() >= blockAt
          && (blockedUntil == null || !blockedUntil.isAfter(at))) {
        blockStartedAt = at;
        blockedUntil = plusSaturating(at, limit.blockLen());
      }
    }

    /** Adds the reservation of an attempt in flight at {@code at} (SB02). */
    void reserve(Instant at) {
      insertSorted(inFlight, at);
    }

    /**
     * Clears the events - a success reported through {@link #complete} resets a failure counter
     * below its block threshold (SB02). A block that has started is not lifted by it (SL026): it
     * started while the attempt was in flight, and its minimum length stays.
     */
    void clearEvents() {
      events.clear();
    }

    /**
     * Clears the events and the block - a success reported through {@link #recordOutcome} resets
     * a failure counter, a block included, as it did before 00.87.00 (R014).
     */
    void clearEventsAndBlock() {
      events.clear();
      blockedUntil = null;
      blockStartedAt = null;
    }

    /**
     * Takes the latest event at {@code at} back - an admission that was given back (SB02). When
     * the block started no later than that event and the remaining events no longer reach the
     * threshold, the block rested on the event and is lifted with it (SL026): a refused or
     * abandoned attempt leaves no block behind.
     */
    void removeEvent(Instant at, AbuseLimitsPolicy.Limit limit) {
      if (events.removeLastOccurrence(at) && blockStartedAt != null
          && !at.isAfter(blockStartedAt) && events.size() < limit.blockAt()) {
        blockedUntil = null;
        blockStartedAt = null;
      }
    }

    /**
     * Drops the events at or before {@code eventCutoff} - R039: the window is the half-open
     * interval (now-window, now] - and the reservations at or before {@code reservationCutoff}.
     * Both sequences are sorted, so each stops at its first entry that is still current.
     */
    void purge(Instant eventCutoff, Instant reservationCutoff) {
      while (!events.isEmpty() && !events.peekFirst().isAfter(eventCutoff)) {
        events.pollFirst();
      }
      while (!inFlight.isEmpty() && !inFlight.peekFirst().isAfter(reservationCutoff)) {
        inFlight.pollFirst();
      }
    }

    /**
     * @return the instant from which the counter carries no information any more - its latest
     *     event has left the window, its latest reservation has lapsed and its minimum block has
     *     run out; {@code null} when it holds nothing
     */
    Instant expiresAt(Duration window) {
      Instant end = events.isEmpty() ? null : plusSaturating(events.peekLast(), window);
      return later(later(end, latestReservationEnd()), blockedUntil);
    }

    /**
     * SL026 (CWE-684, CWE-307): the instant at which the block of {@code limit} ends, seen at
     * {@code now} - the later of the end of the minimum block and the instant at which the count
     * of events and reservations falls below {@code blockAt}; {@code null} when the counter does
     * not block. Called after {@link #purge} at {@code now}, so every remaining entry is still
     * current and the instant lies after {@code now}.
     */
    Instant blockEnd(AbuseLimitsPolicy.Limit limit, Instant now) {
      int blockAt = limit.blockAt();
      if (blockAt <= 0) {
        return null;
      }
      Instant end = blockedUntil != null && blockedUntil.isAfter(now) ? blockedUntil : null;
      if (size() >= blockAt) {
        end = later(end, runOut(limit.window(), blockAt));
      }
      return end;
    }

    /**
     * The instant at which the count falls below {@code blockAt}: the {@code (size - blockAt +
     * 1)}-th earliest expiry among the events (each {@code window} after its instant) and the
     * reservations (each {@link #ATTEMPT_RESERVATION_TTL} after its instant), which is the
     * {@code blockAt}-th latest. Both sequences are sorted, so a merge from the nearer end walks
     * at most {@code min(size - blockAt + 1, blockAt)} entries (CWE-407). Requires
     * {@code size() >= blockAt}.
     */
    private Instant runOut(Duration window, int blockAt) {
      int fromOldest = size() - blockAt + 1;
      if (fromOldest <= blockAt) {
        return nthExpiry(events.iterator(), window, inFlight.iterator(), fromOldest, true);
      }
      return nthExpiry(events.descendingIterator(), window, inFlight.descendingIterator(),
          blockAt, false);
    }

    /**
     * The {@code n}-th expiry of the merge of {@code events} (each expiring {@code window} after
     * its instant) and {@code reservations} (each expiring {@link #ATTEMPT_RESERVATION_TTL} after
     * its instant), both walked in the same direction - earliest first when {@code ascending},
     * latest first otherwise.
     */
    private static Instant nthExpiry(Iterator<Instant> events, Duration window,
                                     Iterator<Instant> reservations, int n, boolean ascending) {
      Instant nextEvent = events.hasNext() ? plusSaturating(events.next(), window) : null;
      Instant nextReservation = reservations.hasNext()
          ? plusSaturating(reservations.next(), ATTEMPT_RESERVATION_TTL)
          : null;
      Instant current = null;
      for (int i = 0; i < n; i++) {
        boolean takeEvent;
        if (nextReservation == null) {
          takeEvent = true;
        } else if (nextEvent == null) {
          takeEvent = false;
        } else {
          takeEvent = ascending ? !nextEvent.isAfter(nextReservation)
              : !nextEvent.isBefore(nextReservation);
        }
        if (takeEvent) {
          current = nextEvent;
          nextEvent = events.hasNext() ? plusSaturating(events.next(), window) : null;
        } else {
          current = nextReservation;
          nextReservation = reservations.hasNext()
              ? plusSaturating(reservations.next(), ATTEMPT_RESERVATION_TTL)
              : null;
        }
      }
      return current;
    }

    /**
     * SB03 (CWE-770, CWE-307): the instant until which the counter must not be evicted - while an
     * attempt is in flight, and while it blocks: until its count falls below {@code blockAt} and
     * its minimum block has run out (SL026). Until 00.84.30 a counter counted as protected as long
     * as it held {@code blockAt} timestamps, expired or not, so a block that was never evaluated
     * again stayed protected until the process ended.
     *
     * @return the instant, or {@code null} when the counter may be evicted at once
     */
    Instant protectedUntil(AbuseLimitsPolicy.Limit limit, Instant now) {
      return later(latestReservationEnd(), blockEnd(limit, now));
    }

    /** Package-visible for tests through the service: whether both sequences are sorted. */
    boolean sorted() {
      return isSorted(events) && isSorted(inFlight);
    }

    private Instant latestReservationEnd() {
      return inFlight.isEmpty() ? null
          : plusSaturating(inFlight.peekLast(), ATTEMPT_RESERVATION_TTL);
    }

    /**
     * Inserts {@code at} into the sorted {@code deque} behind every entry that is not later: the
     * entries later than it - few, at the tail, from a concurrent attempt that entered first - are
     * taken off and put back behind it.
     */
    private static void insertSorted(ArrayDeque<Instant> deque, Instant at) {
      if (deque.isEmpty() || !at.isBefore(deque.peekLast())) {
        deque.addLast(at);
        return;
      }
      ArrayDeque<Instant> later = new ArrayDeque<>();
      while (!deque.isEmpty() && deque.peekLast().isAfter(at)) {
        later.push(deque.pollLast());
      }
      deque.addLast(at);
      while (!later.isEmpty()) {
        deque.addLast(later.pop());
      }
    }

    private static boolean isSorted(ArrayDeque<Instant> deque) {
      Instant previous = null;
      for (Instant instant : deque) {
        if (previous != null && instant.isBefore(previous)) {
          return false;
        }
        previous = instant;
      }
      return true;
    }

    private static Instant later(Instant a, Instant b) {
      if (a == null) {
        return b;
      }
      return b == null || !b.isAfter(a) ? a : b;
    }
  }

  /**
   * The strongest decision across the dimensions of one attempt (SL026, SL026-D2): a stronger
   * kind wins; between two blocks a block its counter decided beats a block for want of room in
   * the table (SB03) - it names the dimension of the attacked key and is audited - and otherwise
   * the longer wait wins, as the longer delay does between two delays. Until 00.87.00 the first
   * dimension won a tie, whatever its wait.
   */
  private static final class Verdict {
    private AbuseDecision decision = AbuseDecision.Allow.INSTANCE;
    private int rank;
    private boolean capacity;

    void offer(AbuseDecision candidate, boolean capacityBlock) {
      int candidateRank = rank(candidate);
      if (candidateRank > rank || (candidateRank == rank && prefers(candidate, capacityBlock))) {
        decision = candidate;
        rank = candidateRank;
        capacity = capacityBlock;
      }
    }

    private boolean prefers(AbuseDecision candidate, boolean capacityBlock) {
      if (candidate instanceof AbuseDecision.Block block
          && decision instanceof AbuseDecision.Block current) {
        if (capacity != capacityBlock) {
          return capacity; // a counted block replaces a capacity block, never the other way round
        }
        return block.retryAfter().compareTo(current.retryAfter()) > 0;
      }
      if (candidate instanceof AbuseDecision.Delay delay
          && decision instanceof AbuseDecision.Delay current) {
        return delay.delay().compareTo(current.delay()) > 0;
      }
      return false;
    }

    boolean blocks() {
      return decision instanceof AbuseDecision.Block;
    }

    /** Whether the decision is audited: any but Allow, unless only capacity blocks decided. */
    boolean audited() {
      return rank > 0 && !capacity;
    }

    AbuseDecision decision() {
      return decision;
    }
  }

  private Optional<String> keyFor(
      AbuseAttemptContext context, AbuseDimension dimension) {
    return switch (dimension) {
      // JS-SEC-123 (CWE-178): one key per account, whatever the spelling;
      // SB04 (CWE-653): and per tenant, as in LoginAttemptKey.forAccount;
      // RF06 (SB06 follow-up, CWE-770): bounded whatever the canonicaliser returns.
      case USERNAME -> context.username()
          .map(canonicalizer::canonicalize)
          .map(SubjectKeyCanonicalizer::boundedKey)
          .map(name -> accountKey(context.tenant(), name));
      // SB04: deliberately across tenants - an address belongs to no tenant;
      // RF06 (CWE-770): bounded as the login throttles bound it;
      // SL033 (CWE-799): an IPv6 address counts for its prefix, as in F22.
      case CLIENT_ADDRESS -> context.clientAddress()
          .map(address -> AddressBucket.of(address, ipv6PrefixLength));
      case TENANT -> Optional.of(tenantKey(context.tenant()));
      case GLOBAL -> Optional.of("*");
    };
  }

  /**
   * The tenant as a key: its text, or the digest key of a text longer than
   * {@link #MAX_TENANT_KEY_LENGTH} (RF06, SB06 follow-up, CWE-770) - {@link TenantId} rejects only
   * blank values, and an application may take the tenant from a request.
   */
  private static String tenantKey(TenantId tenant) {
    String value = tenant == null ? TenantId.DEFAULT.value() : tenant.value();
    return SubjectKeyCanonicalizer.boundedKey(value, MAX_TENANT_KEY_LENGTH);
  }

  /**
   * SB04 (CWE-653): the key of an account's counter - the tenant together with the canonical user
   * name, so that equal names in different tenants never share a budget. The tenant is free text
   * and may contain {@code '/'} or {@code ':'}; it is prefixed with its length, so that
   * {@code ("a/b", "c")} and {@code ("a", "b/c")} can never produce the same key. RF06 (SB06
   * follow-up, CWE-770): a tenant longer than {@link #MAX_TENANT_KEY_LENGTH} is replaced by its
   * digest key; {@code canonicalName} comes bounded from {@link #keyFor}, so the key is at most
   * {@link #MAX_DIMENSION_KEY_LENGTH} code units long.
   */
  static String accountKey(TenantId tenant, String canonicalName) {
    String t = tenantKey(tenant);
    return t.length() + ":" + t + "/" + canonicalName;
  }

  /**
   * @return the canonical user name in an {@link #accountKey(TenantId, String)}: what follows the
   *     length-prefixed tenant and its separator
   */
  static String accountName(String accountKey) {
    int colon = accountKey.indexOf(':');
    int tenantLength = Integer.parseInt(accountKey, 0, colon, 10);
    return accountKey.substring(colon + 1 + tenantLength + 1);
  }

  private static String composite(
      AbuseAttemptType attemptType,
      AbuseDimension dimension,
      String key) {
    return attemptType.name() + "/" + dimension.name() + "/" + key;
  }

  /**
   * Purges the expired entries of {@code counter} and writes it back - a counter left empty is
   * dropped - and returns it for a decision. Called under {@link #lock}.
   *
   * @param counter the counter of {@code composite}, or {@code null} when it is not tracked
   * @return {@code counter}, purged at {@code now}, or {@code null}
   */
  private Counter refresh(String composite, Counter counter, AbuseLimitsPolicy.Limit limit,
                          Instant now) {
    if (counter == null) {
      return null;
    }
    // R039: the sliding window is the half-open interval (now-window, now] - an event exactly
    // `window` old has expired.
    counter.purge(now.minus(limit.window()), now.minus(ATTEMPT_RESERVATION_TTL));
    store(composite, counter, limit, now);
    return counter;
  }

  /**
   * SB03: the block of a key the full table cannot take in. Its wait is an estimate - the block
   * length of the dimension, or its window where the limit has no block threshold and so no
   * positive block length (SL026) - since the key has no counter to tell.
   */
  private static AbuseDecision.Block capacityBlock(AbuseLimitsPolicy.Limit limit,
                                                   AbuseDimension dimension) {
    Duration wait = limit.blockLen().isPositive() ? limit.blockLen() : limit.window();
    return new AbuseDecision.Block(wait, dimension);
  }

  /**
   * The decision of one dimension on its counter, purged at {@code now} (SB02: the reservations
   * of admitted attempts in flight count as well). A block lasts until its count falls below
   * {@code blockAt} and at least {@code blockLen} from the instant its events reached
   * {@code blockAt}; {@link AbuseDecision.Block#retryAfter()} is the time from {@code now} to the
   * later of the two (SL026, decision SL026-D1). Until 00.87.00 it was {@code blockLen}, whatever
   * the counter held, and the block ended with the window.
   *
   * @param counter the purged counter, or {@code null} when the key is not tracked
   */
  private static AbuseDecision mapToDecision(
      AbuseLimitsPolicy.Limit limit, Counter counter, Instant now, AbuseDimension dimension) {
    if (counter == null) {
      return AbuseDecision.Allow.INSTANCE;
    }
    Instant blockEnd = counter.blockEnd(limit, now);
    if (blockEnd != null) {
      Duration retryAfter = Duration.between(now, blockEnd);
      // the entries are current at `now`, so the end lies after it; fail closed all the same
      return new AbuseDecision.Block(retryAfter.isPositive() ? retryAfter : MIN_RETRY_AFTER,
          dimension);
    }
    int count = counter.size();
    if (limit.stepUpAt() > 0 && count >= limit.stepUpAt()) {
      return new AbuseDecision.RequireAdditionalCheck(dimension);
    }
    if (limit.delayAt() > 0 && count >= limit.delayAt()) {
      return new AbuseDecision.Delay(limit.delayLen(), dimension);
    }
    return AbuseDecision.Allow.INSTANCE;
  }

  /**
   * Numeric rank so a decision evaluated across dimensions picks the
   * strongest reaction.
   */
  private static int rank(AbuseDecision decision) {
    if (decision instanceof AbuseDecision.Allow) {
      return 0;
    }
    if (decision instanceof AbuseDecision.Delay) {
      return 1;
    }
    if (decision instanceof AbuseDecision.RequireAdditionalCheck) {
      return 2;
    }
    return 3; // Block
  }

  private void publish(AbuseAttemptContext context, AbuseDecision decision) {
    AbuseDimension dim = dimensionOf(decision);
    DecisionKind kind = DecisionKind.of(decision);
    if (dim == null || kind == null) {
      return;
    }
    Optional<String> counterKey = keyFor(context, dim);
    if (counterKey.isEmpty() || auditThreshold(context.attemptType(), dim, kind) <= 0) {
      return; // a decision of a dimension always has its key and its threshold
    }
    // 3b182100 (RF11 follow-up, CWE-779): at most one event per counter, kind and second;
    // RF09 (CWE-778): a decision stronger than the counter's latest event is never held back
    Map<DecisionKind, RefusalAuditThrottle<String>> byKind =
        decisionAudit.get(context.attemptType()).get(dim);
    boolean escalation = escalates(byKind, counterKey.get(), kind);
    List<RefusalAuditThrottle.Publication<String>> publications =
        byKind.get(kind).refused(counterKey.get(), context.at(), escalation);
    publishAll(context.at(), context.attemptType(), dim, kind, publications, counterKey.get());
  }

  /**
   * RF09 (CWE-778): whether a decision of {@code kind} is stronger than the latest event of the
   * counter {@code key} - an event of a weaker kind that is younger than the last event of
   * {@code kind}. The start of a block after delays is then published at once instead of being
   * held back behind the block event of an earlier episode. Each escalation needs a younger event
   * of a weaker kind, and those are throttled themselves, so the events per counter and second
   * stay bounded by a small constant. The two reads and the publication are not atomic: concurrent
   * evaluations of one counter may each see an escalation and publish, at most one event per
   * thread. A counter that the throttle of {@code kind} cannot track - every slot taken - also
   * reads as an escalation here; the throttle then counts the decision in the aggregate and
   * ignores the flag (CWE-779), so the aggregate keeps to one event per second.
   */
  private static boolean escalates(Map<DecisionKind, RefusalAuditThrottle<String>> byKind,
                                   String key, DecisionKind kind) {
    Optional<Instant> lastOfKind = byKind.get(kind).lastEventAt(key);
    for (DecisionKind weaker : DecisionKind.values()) {
      if (weaker.ordinal() >= kind.ordinal()) {
        break;
      }
      Optional<Instant> lastOfWeaker = byKind.get(weaker).lastEventAt(key);
      if (lastOfWeaker.isPresent()
          && (lastOfKind.isEmpty() || lastOfWeaker.get().isAfter(lastOfKind.get()))) {
        return true;
      }
    }
    return false;
  }

  /**
   * Publishes the counted decisions whose second is over, of every counter, at most once per
   * {@link RefusalAuditThrottle#INTERVAL} - or at once when {@code now} lies before the previous
   * sweep. One evaluation sweeps; concurrent ones skip. RF12 of 00.84.20: at most
   * {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} events across all throttles, so that the
   * evaluation that sweeps does not carry the audit work of every held-back counter; each sweep
   * starts at the throttle after the one the previous sweep started at, so that a backlog in one
   * throttle cannot starve the others.
   */
  private void sweepAuditIfDue(Instant now) {
    Instant last = lastAuditSweep.get();
    boolean due = last == null
        || !now.isBefore(plusSaturating(last, RefusalAuditThrottle.INTERVAL))
        || now.isBefore(last);
    if (!due || !lastAuditSweep.compareAndSet(last, now)) {
      return;
    }
    int start = Math.floorMod(nextSweepStart.getAndIncrement(), auditThrottles.size());
    flushAudit(now, false, start, RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP);
  }

  /**
   * Publishes the counted decisions whose second is over, of every counter, one
   * {@link RateLimitExceeded} per counter and kind of decision (exit review RF10). Evaluations
   * do this themselves at most once a second; a service that may see no further evaluation -
   * a quiet system after a burst - needs it scheduled, for instance once a minute, or the
   * trailing count of the burst waits for the next evaluation. It publishes every due count
   * before it returns, one event per held-back counter and kind of decision: call it on a
   * thread of its own, not on the thread of a request (exit review RF12 of 00.84.20).
   *
   * @param now the current instant, from the clock that sets {@link AbuseAttemptContext#at()};
   *            non-null
   * @return the number of events published
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public int publishDueAudit(Instant now) {
    return flushAudit(Objects.requireNonNull(now, "now"), false, 0, Integer.MAX_VALUE);
  }

  /**
   * Publishes every counted decision - whether its second is over or not - one
   * {@link RateLimitExceeded} per counter and kind of decision (exit review RF10). The counts
   * live in memory only: call it when the product shuts down, after the last evaluation, or the
   * decisions counted since the last event of their counter are lost with the process. Calling
   * it while evaluations still arrive is harmless but publishes more events than once a second
   * per counter.
   *
   * @param now the current instant, from the clock that sets {@link AbuseAttemptContext#at()};
   *            non-null
   * @return the number of events published
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public int flushAudit(Instant now) {
    return flushAudit(Objects.requireNonNull(now, "now"), true, 0, Integer.MAX_VALUE);
  }

  /**
   * Publishes what the audit throttles release - only what is due unless {@code all} - starting
   * at the throttle {@code start} of {@link #auditThrottles} and stopping once {@code maxEvents}
   * events are published (RF12); {@code all} ignores the bound.
   *
   * @return the number of events published
   */
  private int flushAudit(Instant now, boolean all, int start, int maxEvents) {
    int published = 0;
    int size = auditThrottles.size();
    for (int i = 0; i < size && (all || published < maxEvents); i++) {
      AuditThrottle audit = auditThrottles.get((start + i) % size);
      List<RefusalAuditThrottle.Publication<String>> publications = all
          ? audit.throttle().flushAll(now)
          : audit.throttle().flushDue(now, maxEvents - published);
      publishAll(now, audit.attemptType(), audit.dimension(), audit.kind(), publications, null);
      published += publications.size();
    }
    return published;
  }

  /**
   * One audit throttle together with the attempt type, dimension and kind of decision it counts.
   */
  private record AuditThrottle(AbuseAttemptType attemptType, AbuseDimension dimension,
                               DecisionKind kind, RefusalAuditThrottle<String> throttle) {
  }

  /** @return the audit throttles of {@code decisionAudit} in a fixed order */
  private static List<AuditThrottle> listAuditThrottles(Map<AbuseAttemptType,
      Map<AbuseDimension, Map<DecisionKind, RefusalAuditThrottle<String>>>> decisionAudit) {
    List<AuditThrottle> throttles = new ArrayList<>();
    decisionAudit.forEach((attemptType, byDimension) ->
        byDimension.forEach((dimension, byKind) ->
            byKind.forEach((kind, throttle) ->
                throttles.add(new AuditThrottle(attemptType, dimension, kind, throttle)))));
    return List.copyOf(throttles);
  }

  /**
   * Publishes what an audit throttle released, each event naming its counter - the same subject
   * whether a decision of the counter or a sweep publishes it. RF11 of 00.84.20: only the event
   * of {@code decidedKey} belongs to the evaluated request and carries its correlation id; every
   * other one - of the aggregate, or of a sweep or flush, which pass {@code null} - carries none.
   *
   * @param decidedKey the counter the evaluated request decided on; {@code null} for a sweep or a
   *                   flush
   */
  private void publishAll(Instant at, AbuseAttemptType attemptType, AbuseDimension dimension,
                          DecisionKind kind,
                          List<RefusalAuditThrottle.Publication<String>> publications,
                          String decidedKey) {
    for (RefusalAuditThrottle.Publication<String> publication : publications) {
      String subject = switch (publication) {
        case RefusalAuditThrottle.Publication.OfKey<String> ofKey ->
            subjectOfCounter(dimension, ofKey.key());
        case RefusalAuditThrottle.Publication.Aggregate<String> _ -> "";
      };
      boolean ofDecidedKey = publication instanceof RefusalAuditThrottle.Publication.OfKey<String>
          ofKey && ofKey.key().equals(decidedKey);
      if (ofDecidedKey) {
        publishExceeded(at, attemptType, dimension, kind, subject, publication.refusals());
      } else {
        AuditCorrelation.withoutCorrelation(() -> {
          publishExceeded(at, attemptType, dimension, kind, subject, publication.refusals());
          return null;
        });
      }
    }
  }

  /**
   * @return the subject of the events of the counter {@code key}: the canonical user name of the
   *     account key for the user-name dimension, the counter key for the client-address
   *     dimension, empty for the tenant and global ones
   */
  private static String subjectOfCounter(AbuseDimension dimension, String key) {
    return switch (dimension) {
      // SB04: the counter is per tenant, the subject stays the canonical user name (decision
      // d05ff649 is open on adding the tenant to the event, together with SBK138)
      case USERNAME -> accountName(key);
      case CLIENT_ADDRESS -> key;
      case TENANT, GLOBAL -> "";
    };
  }

  private void publishExceeded(Instant at, AbuseAttemptType attemptType,
                               AbuseDimension dimension, DecisionKind kind, String subjectId,
                               int decisions) {
    AbuseLimitsPolicy.Limit limit = policy.limit(attemptType, dimension).orElse(null);
    int threshold = auditThreshold(attemptType, dimension, kind);
    if (limit == null || threshold <= 0) {
      return;
    }
    // Audit failure must not block the decision; SafeAuditPublisher reports it (CWE-778, ER33).
    audit.publish(auditService, () -> new RateLimitExceeded(
        at,
        attemptType.name() + "/" + dimension.name(),
        subjectId,
        threshold,
        limit.window(),
        decisions));
  }

  /**
   * @return the {@link RateLimitExceeded#limit()} of the events of a kind of decision in a
   *     dimension (RF09): the threshold of that kind; {@code 0} when the dimension has no limit
   */
  private int auditThreshold(AbuseAttemptType attemptType, AbuseDimension dimension,
                             DecisionKind kind) {
    return policy.limit(attemptType, dimension)
        .map(limit -> Math.max(0, kind.threshold(limit)))
        .orElse(0);
  }

  /**
   * Package-visible for tests: the audit throttle of one attempt type, dimension and kind of
   * decision.
   */
  RefusalAuditThrottle<String> decisionAudit(AbuseAttemptType attemptType,
                                             AbuseDimension dimension, DecisionKind kind) {
    return decisionAudit.get(attemptType).get(dimension).get(kind);
  }

  /**
   * One audit throttle per attempt type, dimension and kind of decision, each keeping the counts
   * of at most {@code min(maxEntries, MAX_TRACKED_KEYS)} counters: no more than the counters
   * themselves may be tracked (JS-SEC-030, CWE-770).
   */
  private static Map<AbuseAttemptType,
      Map<AbuseDimension, Map<DecisionKind, RefusalAuditThrottle<String>>>>
      newDecisionAudit(int maxEntries) {
    int maxTrackedKeys = Math.min(maxEntries, RefusalAuditThrottle.MAX_TRACKED_KEYS);
    Map<AbuseAttemptType, Map<AbuseDimension, Map<DecisionKind, RefusalAuditThrottle<String>>>>
        byType = new EnumMap<>(AbuseAttemptType.class);
    for (AbuseAttemptType attemptType : AbuseAttemptType.values()) {
      Map<AbuseDimension, Map<DecisionKind, RefusalAuditThrottle<String>>> byDimension =
          new EnumMap<>(AbuseDimension.class);
      for (AbuseDimension dimension : AbuseDimension.values()) {
        Map<DecisionKind, RefusalAuditThrottle<String>> byKind =
            new EnumMap<>(DecisionKind.class);
        for (DecisionKind kind : DecisionKind.values()) {
          byKind.put(kind,
              new RefusalAuditThrottle<>(RefusalAuditThrottle.INTERVAL, maxTrackedKeys));
        }
        byDimension.put(dimension, Collections.unmodifiableMap(byKind));
      }
      byType.put(attemptType, Collections.unmodifiableMap(byDimension));
    }
    return Collections.unmodifiableMap(byType);
  }

  /**
   * RF09 (CWE-778): the kinds of decision that are audited, weakest first. Each has its own audit
   * throttle and its threshold as {@link RateLimitExceeded#limit()}, so that an event tells a
   * block from a delay.
   */
  enum DecisionKind {
    /** {@link AbuseDecision.Delay}; reported with {@link AbuseLimitsPolicy.Limit#delayAt()}. */
    DELAY,
    /**
     * {@link AbuseDecision.RequireAdditionalCheck}; reported with
     * {@link AbuseLimitsPolicy.Limit#stepUpAt()}.
     */
    STEP_UP,
    /** {@link AbuseDecision.Block}; reported with {@link AbuseLimitsPolicy.Limit#blockAt()}. */
    BLOCK;

    /** @return the threshold of this kind in {@code limit} */
    int threshold(AbuseLimitsPolicy.Limit limit) {
      return switch (this) {
        case DELAY -> limit.delayAt();
        case STEP_UP -> limit.stepUpAt();
        case BLOCK -> limit.blockAt();
      };
    }

    /** @return the kind of {@code decision}; {@code null} for {@link AbuseDecision.Allow} */
    static DecisionKind of(AbuseDecision decision) {
      return switch (decision) {
        case AbuseDecision.Delay _ -> DELAY;
        case AbuseDecision.RequireAdditionalCheck _ -> STEP_UP;
        case AbuseDecision.Block _ -> BLOCK;
        case AbuseDecision.Allow _ -> null;
      };
    }
  }

  private static Instant plusSaturating(Instant instant, Duration duration) {
    try {
      return instant.plus(duration);
    } catch (DateTimeException | ArithmeticException beyondTheTimeline) {
      return Instant.MAX;
    }
  }

  private static AbuseDimension dimensionOf(AbuseDecision decision) {
    if (decision instanceof AbuseDecision.Delay d) {
      return d.dimension();
    }
    if (decision instanceof AbuseDecision.RequireAdditionalCheck r) {
      return r.dimension();
    }
    if (decision instanceof AbuseDecision.Block b) {
      return b.dimension();
    }
    return null;
  }
}
