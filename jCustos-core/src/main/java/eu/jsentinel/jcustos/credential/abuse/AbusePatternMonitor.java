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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.net.AddressBucket;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Predicate;

/**
 * Higher-level abuse-pattern detector that sits next to the
 * {@link AbuseDetectionService}.
 *
 * <h2>Patterns</h2>
 * <ul>
 *   <li>{@link AbusePattern#PASSWORD_SPRAYING} — same client touches
 *       many distinct usernames inside a window.</li>
 *   <li>{@link AbusePattern#CREDENTIAL_STUFFING} — single username
 *       receives failures from many distinct clients.</li>
 *   <li>{@link AbusePattern#RESET_ABUSE} — a single username receives many
 *       reset requests ({@link AbusePatternSignal#distinctTargets()} {@code 1}),
 *       or a single client requests resets for many distinct usernames
 *       ({@code distinctTargets} the number of those usernames, since 00.87.00,
 *       SL049).</li>
 * </ul>
 *
 * <p>Each pattern keeps a privacy-minimised sliding-window record of
 * timestamps + the distinct-target set hashed to a string key. When
 * the configured threshold trips, the monitor emits an
 * {@link AbusePatternSignal} through the provided {@code signalSink}
 * — the signal carries aggregates only, never the usernames or
 * client addresses themselves (CWE-359).</p>
 *
 * <p>Bounded tables (JS-SEC-078, since 00.84.00; SL048, since 00.87.00, CWE-770, CWE-401): every
 * table is keyed by values an attacker chooses - client addresses, usernames - and holds at most
 * {@code maxTrackedKeys} keys; at the bound the key that has been tracked longest is evicted.
 * Each table keeps its keys and their order of arrival in one structure under one lock, so a key
 * that {@link #purgeIdle(Instant)} or the bound removes leaves no trace behind. Until 00.87.00 the
 * order of arrival lived in a separate queue that only the bound shortened: with the recommended
 * retention sweep the tables stayed below the bound, the queues kept every key ever seen for the
 * life of the process, and a stale queue entry could evict the key it named after that key had
 * been tracked anew - the detection in progress for it was forgotten.</p>
 *
 * <p>This is the in-memory reference implementation. Production
 * multi-node deployments must replace the backing maps with a
 * clustered store; see Konzept §13.</p>
 */
public final class AbusePatternMonitor {

  /**
   * Tunables for the pattern detectors.
   *
   * @param sprayingDistinctUsers            number of distinct usernames per
   *                                         client per window that triggers
   *                                         SPRAYING; 0 to disable
   * @param sprayingWindow                   sliding-window length for SPRAYING
   * @param stuffingDistinctClients          number of distinct clients per
   *                                         username per window that triggers
   *                                         STUFFING; 0 to disable
   * @param stuffingWindow                   sliding-window length for STUFFING
   * @param resetAbuseAttempts               number of RESET_REQUEST attempts
   *                                         per username per window that
   *                                         triggers RESET_ABUSE; 0 to disable
   * @param resetAbuseWindow                 sliding-window length for RESET_ABUSE
   *                                         per username
   * @param resetAbuseDistinctUsersPerClient number of distinct usernames one client
   *                                         requests resets for within
   *                                         {@code resetAbuseClientWindow} that triggers
   *                                         RESET_ABUSE; a request without a username
   *                                         counts as a username of its own; 0 to
   *                                         disable (since 00.87.00, SL049)
   * @param resetAbuseClientWindow           sliding-window length for RESET_ABUSE per
   *                                         client (since 00.87.00, SL049)
   */
  public record Config(
      int sprayingDistinctUsers,
      Duration sprayingWindow,
      int stuffingDistinctClients,
      Duration stuffingWindow,
      int resetAbuseAttempts,
      Duration resetAbuseWindow,
      int resetAbuseDistinctUsersPerClient,
      Duration resetAbuseClientWindow
  ) {

    /**
     * Default of {@link #resetAbuseDistinctUsersPerClient()}: {@value} distinct usernames per
     * client - the delay threshold per client address of
     * {@link AbuseLimitsPolicy#defaults()} for RESET_REQUEST.
     *
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public static final int DEFAULT_RESET_ABUSE_DISTINCT_USERS_PER_CLIENT = 10;

    /**
     * Default of {@link #resetAbuseClientWindow()}: one hour, the window of the per-address
     * reset limits of {@link AbuseLimitsPolicy#defaults()}.
     *
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public static final Duration DEFAULT_RESET_ABUSE_CLIENT_WINDOW = Duration.ofHours(1);

    public Config {
      Objects.requireNonNull(sprayingWindow, "sprayingWindow");
      Objects.requireNonNull(stuffingWindow, "stuffingWindow");
      Objects.requireNonNull(resetAbuseWindow, "resetAbuseWindow");
      Objects.requireNonNull(resetAbuseClientWindow, "resetAbuseClientWindow");
      if (sprayingDistinctUsers < 0
          || stuffingDistinctClients < 0
          || resetAbuseAttempts < 0
          || resetAbuseDistinctUsersPerClient < 0) {
        throw new IllegalArgumentException("thresholds must be >= 0");
      }
    }

    /**
     * The tunables up to 00.86.00; the per-client reset detector takes its defaults,
     * {@link #DEFAULT_RESET_ABUSE_DISTINCT_USERS_PER_CLIENT} distinct usernames per
     * {@link #DEFAULT_RESET_ABUSE_CLIENT_WINDOW} (since 00.87.00, SL049).
     *
     * @param sprayingDistinctUsers   see the record description
     * @param sprayingWindow          see the record description
     * @param stuffingDistinctClients see the record description
     * @param stuffingWindow          see the record description
     * @param resetAbuseAttempts      see the record description
     * @param resetAbuseWindow        see the record description
     */
    public Config(
        int sprayingDistinctUsers,
        Duration sprayingWindow,
        int stuffingDistinctClients,
        Duration stuffingWindow,
        int resetAbuseAttempts,
        Duration resetAbuseWindow) {
      this(sprayingDistinctUsers, sprayingWindow, stuffingDistinctClients, stuffingWindow,
          resetAbuseAttempts, resetAbuseWindow,
          DEFAULT_RESET_ABUSE_DISTINCT_USERS_PER_CLIENT, DEFAULT_RESET_ABUSE_CLIENT_WINDOW);
    }

    /**
     * Sensible default: 8 distinct usernames per client in 5 min →
     * SPRAYING; 5 distinct clients per username in 15 min → STUFFING;
     * 5 reset attempts per username in 1 h, or reset requests for 10 distinct
     * usernames from one client in 1 h (since 00.87.00) → RESET_ABUSE.
     */
    public static Config defaults() {
      return new Config(
          8, Duration.ofMinutes(5),
          5, Duration.ofMinutes(15),
          5, Duration.ofHours(1),
          DEFAULT_RESET_ABUSE_DISTINCT_USERS_PER_CLIENT, DEFAULT_RESET_ABUSE_CLIENT_WINDOW);
    }
  }

  private final Config config;
  private final Consumer<AbusePatternSignal> signalSink;

  /** client -> window of (timestamp, username) */
  private final PatternTable<TimedTarget> sprayingByClient;
  /** username -> window of (timestamp, client) */
  private final PatternTable<TimedTarget> stuffingByUser;
  /** username -> window of timestamps */
  private final PatternTable<Instant> resetByUser;
  /** client bucket -> window of (timestamp, username) (SL049) */
  private final PatternTable<TimedTarget> resetByClient;
  /** Prefix of the target of a reset request without a username (SL049). */
  private static final String ANONYMOUS_TARGET_PREFIX = "\u0000anonymous-";
  /** Distinguishes the reset requests without a username, which count as a target each (SL049). */
  private final AtomicLong anonymousResetSequence = new AtomicLong();

  /** Bounded to {@link CapacityBound#DEFAULT_MAX_ENTRIES} keys per pattern. */
  public AbusePatternMonitor(
      Config config, Consumer<AbusePatternSignal> signalSink) {
    this(config, signalSink, CapacityBound.DEFAULT_MAX_ENTRIES);
  }

  /**
   * @param config         thresholds and windows
   * @param signalSink     receiver of detected patterns
   * @param maxTrackedKeys upper bound on tracked keys per table - one table per pattern, two
   *                       for RESET_ABUSE (per username and per client); at the bound the key
   *                       tracked longest is evicted, and a key that {@link #purgeIdle(Instant)}
   *                       removed counts as new when it is seen again (SL048)
   * @since 00.84.00
   */
  public AbusePatternMonitor(
      Config config, Consumer<AbusePatternSignal> signalSink, int maxTrackedKeys) {
    this.config = Objects.requireNonNull(config, "config");
    this.signalSink = Objects.requireNonNull(signalSink, "signalSink");
    int bound = CapacityBound.requirePositiveCapacity(maxTrackedKeys);
    this.sprayingByClient = new PatternTable<>(bound);
    this.stuffingByUser = new PatternTable<>(bound);
    this.resetByUser = new PatternTable<>(bound);
    this.resetByClient = new PatternTable<>(bound);
  }

  /**
   * Feed one attempt + outcome into the monitor. Detectors are
   * evaluated independently; each may emit at most one signal per
   * call.
   */
  public List<AbusePatternSignal> observe(
      AbuseAttemptContext context, AttemptOutcome outcome) {
    Objects.requireNonNull(context, "context");
    Objects.requireNonNull(outcome, "outcome");
    List<AbusePatternSignal> emitted = new ArrayList<>();
    Consumer<AbusePatternSignal> emit = s -> {
      emitted.add(s);
      signalSink.accept(s);
    };

    if (context.attemptType() == AbuseAttemptType.LOGIN) {
      observeSpraying(context).ifPresent(emit);
      if (outcome == AttemptOutcome.FAILURE) {
        observeStuffing(context).ifPresent(emit);
      }
    } else if (context.attemptType() == AbuseAttemptType.RESET_REQUEST) {
      observeResetAbuse(context).ifPresent(emit);
      observeResetAbuseByClient(context).ifPresent(emit);
    }
    return emitted;
  }

  private Optional<AbusePatternSignal> observeSpraying(AbuseAttemptContext context) {
    if (config.sprayingDistinctUsers() <= 0) {
      return Optional.empty();
    }
    if (context.clientAddress().isEmpty() || context.username().isEmpty()) {
      return Optional.empty();
    }
    return observeDistinct(sprayingByClient, context.clientAddress().get(),
        new TimedTarget(context.at(), context.username().get()), config.sprayingWindow(),
        config.sprayingDistinctUsers(), AbusePattern.PASSWORD_SPRAYING);
  }

  private Optional<AbusePatternSignal> observeStuffing(AbuseAttemptContext context) {
    if (config.stuffingDistinctClients() <= 0) {
      return Optional.empty();
    }
    if (context.username().isEmpty() || context.clientAddress().isEmpty()) {
      return Optional.empty();
    }
    return observeDistinct(stuffingByUser, context.username().get(),
        new TimedTarget(context.at(), context.clientAddress().get()), config.stuffingWindow(),
        config.stuffingDistinctClients(), AbusePattern.CREDENTIAL_STUFFING);
  }

  private Optional<AbusePatternSignal> observeResetAbuse(AbuseAttemptContext context) {
    if (config.resetAbuseAttempts() <= 0) {
      return Optional.empty();
    }
    if (context.username().isEmpty()) {
      return Optional.empty();
    }
    String username = context.username().get();
    while (true) {
      Window<Instant> window = resetByUser.tracked(username);
      synchronized (window) {
        if (window.retired) {
          continue;
        }
        pruneInstantDeque(window.entries, context.at(), config.resetAbuseWindow());
        window.entries.addLast(context.at());
        int attempts = window.entries.size();
        if (attempts >= config.resetAbuseAttempts()) {
          return Optional.of(new AbusePatternSignal(
              AbusePattern.RESET_ABUSE,
              context.at(),
              config.resetAbuseWindow(),
              1,
              attempts));
        }
        return Optional.empty();
      }
    }
  }

  /**
   * SL049 (CWE-778): one client requesting resets for many distinct usernames. The client is
   * counted in its {@link AddressBucket address bucket} - an IPv6 address for its prefix of
   * {@link LoginAttemptLimits#DEFAULT_IPV6_PREFIX_LENGTH} bits, as the address counters of the
   * login policies and of {@link InMemoryAbuseDetectionService} count it - so a host cannot
   * escape the detector by picking a new source address from its prefix for every request. A
   * request without a username counts as a target of its own: nothing shows that two of them
   * aim at the same account.
   */
  private Optional<AbusePatternSignal> observeResetAbuseByClient(AbuseAttemptContext context) {
    if (config.resetAbuseDistinctUsersPerClient() <= 0) {
      return Optional.empty();
    }
    if (context.clientAddress().isEmpty()) {
      return Optional.empty();
    }
    String client = AddressBucket.of(context.clientAddress().get(),
        LoginAttemptLimits.DEFAULT_IPV6_PREFIX_LENGTH);
    String target = context.username().orElseGet(this::nextAnonymousTarget);
    return observeDistinct(resetByClient, client, new TimedTarget(context.at(), target),
        config.resetAbuseClientWindow(), config.resetAbuseDistinctUsersPerClient(),
        AbusePattern.RESET_ABUSE);
  }

  /**
   * A target of its own for a reset request without a username: the sequence makes every such
   * request a distinct target. The NUL in front keeps it apart from the usernames applications
   * pass; a username that imitates it only merges its own requests with one of them.
   */
  private String nextAnonymousTarget() {
    return ANONYMOUS_TARGET_PREFIX + anonymousResetSequence.getAndIncrement();
  }

  private Optional<AbusePatternSignal> observeDistinct(
      PatternTable<TimedTarget> table, String key, TimedTarget observation, Duration windowLength,
      int threshold, AbusePattern pattern) {
    while (true) {
      Window<TimedTarget> window = table.tracked(key);
      synchronized (window) {
        if (window.retired) {
          // purged or evicted between the lookup and the lock: track the key anew
          continue;
        }
        pruneByTime(window.entries, observation.when(), windowLength);
        window.entries.addLast(observation);
        int distinct = distinctTargets(window.entries);
        if (distinct >= threshold) {
          return Optional.of(new AbusePatternSignal(
              pattern,
              observation.when(),
              windowLength,
              distinct,
              window.entries.size()));
        }
        return Optional.empty();
      }
    }
  }

  /**
   * Drops every key whose observations all lie outside its pattern window at
   * {@code now} (JS-SEC-078, CWE-770). Call it from a retention sweep; the
   * per-pattern capacity bound protects the heap in between. A removed key leaves
   * nothing behind and counts as new when it is seen again (since 00.87.00, SL048).
   *
   * @param now reference instant
   * @return number of keys removed
   * @since 00.84.00
   */
  public int purgeIdle(Instant now) {
    Objects.requireNonNull(now, "now");
    int removed = 0;
    removed += sprayingByClient.purge(window -> {
      pruneByTime(window, now, config.sprayingWindow());
      return window.isEmpty();
    });
    removed += stuffingByUser.purge(window -> {
      pruneByTime(window, now, config.stuffingWindow());
      return window.isEmpty();
    });
    removed += resetByUser.purge(window -> {
      pruneInstantDeque(window, now, config.resetAbuseWindow());
      return window.isEmpty();
    });
    removed += resetByClient.purge(window -> {
      pruneByTime(window, now, config.resetAbuseClientWindow());
      return window.isEmpty();
    });
    return removed;
  }

  private static void pruneByTime(
      Deque<TimedTarget> deque, Instant now, Duration window) {
    Instant cutoff = now.minus(window);
    while (!deque.isEmpty() && deque.peekFirst().when.isBefore(cutoff)) {
      deque.pollFirst();
    }
  }

  private static void pruneInstantDeque(
      Deque<Instant> deque, Instant now, Duration window) {
    Instant cutoff = now.minus(window);
    while (!deque.isEmpty() && deque.peekFirst().isBefore(cutoff)) {
      deque.pollFirst();
    }
  }

  /**
   * Counts deduplicated targets in a sliding-window deque. Visible
   * for tests; in production the values inside {@link TimedTarget}
   * are never logged.
   */
  static int distinctTargets(Deque<TimedTarget> deque) {
    Set<String> seen = new HashSet<>();
    for (TimedTarget t : deque) {
      seen.add(t.target);
    }
    return seen.size();
  }

  /**
   * Package-private record so tests can introspect counter state if
   * they need to. Holds a timestamp and an aggregated target id.
   */
  record TimedTarget(Instant when, String target) {
  }

  /**
   * Snapshot of internal state for diagnostics. The returned map is a
   * copy; mutating it does not affect the monitor. The value of
   * {@link AbusePattern#RESET_ABUSE} counts the keys of its per-username table,
   * not those of its per-client table.
   */
  public Map<AbusePattern, Integer> snapshotCardinalities() {
    Map<AbusePattern, Integer> snapshot = new LinkedHashMap<>();
    snapshot.put(AbusePattern.PASSWORD_SPRAYING, sprayingByClient.size());
    snapshot.put(AbusePattern.CREDENTIAL_STUFFING, stuffingByUser.size());
    snapshot.put(AbusePattern.RESET_ABUSE, resetByUser.size());
    return snapshot;
  }

  /**
   * Package-visible for tests: the number of client buckets the per-client reset detector
   * tracks (SL049).
   */
  int trackedResetClients() {
    return resetByClient.size();
  }

  /**
   * Package-visible for tests (SL048): the entries of the structure that keeps the order of
   * arrival of each table - spraying, stuffing, reset per username, reset per client. Keys and
   * order are one structure, so each value equals the number of tracked keys of its table and
   * never exceeds {@code maxTrackedKeys}.
   */
  List<Integer> arrivalOrderSizes() {
    return List.of(sprayingByClient.arrivalOrderSize(), stuffingByUser.arrivalOrderSize(),
        resetByUser.arrivalOrderSize(), resetByClient.arrivalOrderSize());
  }

  /**
   * The observations of one key. Guarded by its own monitor; {@code retired} is set, under that
   * monitor, when the key leaves its table, so an observer that fetched the window just before
   * looks the key up again instead of recording into a window nobody reads (SL048).
   */
  private static final class Window<T> {
    final ArrayDeque<T> entries = new ArrayDeque<>();
    boolean retired;
  }

  /**
   * SL048 (CWE-770, CWE-401): the keys of one pattern and their order of arrival in one
   * insertion-ordered map under one lock, as SA18 (b) keeps them in
   * {@code InMemoryRateLimitStore}. Removing a key - by the bound or by a purge - removes its
   * place in the order with it. Lock order: the table lock before a window's monitor; an
   * observer never holds a window's monitor while it takes the table lock.
   */
  private static final class PatternTable<T> {
    private final ReentrantLock lock = new ReentrantLock();
    /** Insertion order: the first entry is the key tracked longest. Guarded by {@link #lock}. */
    private final LinkedHashMap<String, Window<T>> windows = new LinkedHashMap<>();
    private final int maxKeys;

    PatternTable(int maxKeys) {
      this.maxKeys = maxKeys;
    }

    /** The window of {@code key}; a new key at the bound evicts the key tracked longest. */
    Window<T> tracked(String key) {
      lock.lock();
      try {
        Window<T> window = windows.get(key);
        if (window != null) {
          return window;
        }
        if (windows.size() >= maxKeys) {
          Iterator<Window<T>> eldest = windows.values().iterator();
          Window<T> evicted = eldest.next();
          eldest.remove();
          synchronized (evicted) {
            evicted.retired = true;
          }
        }
        window = new Window<>();
        windows.put(key, window);
        return window;
      } finally {
        lock.unlock();
      }
    }

    /**
     * Removes every key whose window {@code idle} reports as idle; {@code idle} may prune the
     * window it is given and runs under the window's monitor.
     *
     * @return the number of keys removed
     */
    int purge(Predicate<Deque<T>> idle) {
      lock.lock();
      try {
        int removed = 0;
        Iterator<Window<T>> it = windows.values().iterator();
        while (it.hasNext()) {
          Window<T> window = it.next();
          synchronized (window) {
            if (idle.test(window.entries)) {
              window.retired = true;
              it.remove();
              removed++;
            }
          }
        }
        return removed;
      } finally {
        lock.unlock();
      }
    }

    int size() {
      lock.lock();
      try {
        return windows.size();
      } finally {
        lock.unlock();
      }
    }

    /**
     * The entries of the order of arrival: the map is the order, so this is its size. Kept as
     * a method of its own so the regression test of SL048 names what it checks.
     */
    int arrivalOrderSize() {
      return size();
    }
  }
}
