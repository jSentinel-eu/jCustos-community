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
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.net.AddressBucket;
import eu.jsentinel.jcustos.util.CapacityBound;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Predicate;

/**
 * Higher-level abuse-pattern detector that sits next to the
 * {@link AbuseDetectionService}.
 *
 * <h2>Wiring</h2>
 * <p>A building block the integrator wires (SC182, CWE-778, decision SC182-D1): no code of
 * jCustos builds a monitor, calls {@link #observe(AbuseAttemptContext, AttemptOutcome)} or
 * publishes its signals - neither the DX bootstraps nor the {@code withAbuseDetection(...)} seams
 * of the reset, verification and change services. The signals go only to the
 * {@code signalSink} handed to the constructor; {@link AbusePatternSignal} is no
 * {@link eu.jsentinel.jcustos.audit.AuditEvent}, so nothing reaches the audit trail unless that
 * sink writes it there. An integrator who uses the monitor builds it next to the throttle, feeds
 * it every attempt - the attempts the throttle refuses included, they are the burst - and gives it
 * a sink that records the signals; the cool-down (see below) already bundles them per key.</p>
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
 * <p>Privacy-minimised and bounded per key (since 00.87.00, SL029, CWE-359, CWE-770, CWE-407):
 * every client address and account the monitor keeps - as the key of a table and as a target
 * within it - is a 16-byte HMAC-SHA-256 tag under a key drawn at random when the instance is
 * built; neither user names nor addresses are held in clear, and an input of any length takes the
 * same room. Per key, a distinct-target detector keeps at most twice its threshold of targets,
 * each with the instant it was last seen, and the per-username reset detector at most its
 * threshold of instants; the attempts of a window are counted in 32 time buckets. An
 * observation therefore costs time and room bounded by the configuration, not by the
 * rate of the requests. Until 00.87.00 every observation of a window was kept, user names and
 * addresses in clear, and each one recounted all of them under the key's lock, so the cost of an
 * observation grew with the rate and that of a burst with its square - although this comment
 * promised hashed targets. Once a key holds as many targets as it may, the target seen least
 * recently makes room for a new one, so {@link AbusePatternSignal#distinctTargets()} is at most
 * twice the threshold; {@link AbusePatternSignal#attempts()} is counted per bucket and may include
 * attempts up to one bucket - a 31st of the window - older than the window.</p>
 *
 * <p>One key per client (since 00.87.00, SL049, RF05, CWE-307, CWE-778): every detector keyed by
 * or counting clients - {@link AbusePattern#PASSWORD_SPRAYING},
 * {@link AbusePattern#CREDENTIAL_STUFFING} and {@link AbusePattern#RESET_ABUSE} per client -
 * counts a client address in its {@link AddressBucket address bucket}: an IPv6 address for its
 * prefix of {@link Config#clientIpv6PrefixLength()} bits (default
 * {@link LoginAttemptLimits#DEFAULT_IPV6_PREFIX_LENGTH}, a /64), an IPv4 address exactly, as the
 * address counters of the login policies and of {@link InMemoryAbuseDetectionService} count it.
 * Set the prefix to the {@link LoginAttemptLimits.AddressLimit#ipv6PrefixLength()} of the address
 * throttle. Spellings of one address - {@code ::1} and {@code 0:0:0:0:0:0:0:1} - are one client.
 * Until RF05 spraying and stuffing used the address text as given: a host that picked a new source
 * address from its /64 for every attempt sprayed any number of user names without a signal, and
 * the clients of a stuffing run were counted per spelling.</p>
 *
 * <p>One key per account (since 00.87.00, SL028, CWE-178): user names pass the
 * {@link SubjectKeyCanonicalizer} the monitor is built with - by default
 * {@link SubjectKeyCanonicalizer#defaults()}, so {@code alice}, {@code ALICE} and the full-width
 * {@code ａｌｉｃｅ} are one account - and are kept together with the
 * {@link AbuseAttemptContext#tenant()}, as {@link InMemoryAbuseDetectionService} keys its
 * {@link AbuseDimension#USERNAME} counters. Pass the canonicaliser your credential store, login
 * policy and abuse detection use; {@link SubjectKeyCanonicalizer#exact()} where every spelling is
 * an account of its own. A name that canonicalises to the empty text counts as no name. Until
 * 00.87.00 the name was used as given: changing its spelling every four clients kept credential
 * stuffing and reset abuse against one account below the thresholds, and equal names in two
 * tenants shared a count.</p>
 *
 * <p>One signal per key and cool-down (since 00.87.00, SL027, CWE-779, decision SL027-D2): a
 * detector raises a signal for an observation at which the count of its key is at or above the
 * threshold, unless it raised one for that key less than {@link Config#signalCooldown()} (default
 * one minute) before. The cool-down runs from the latest signal of the key whatever the count does
 * in between: a key that falls below the threshold and reaches it again within the cool-down is
 * counted, not signalled, so an attacker who keeps the count swinging around the threshold does
 * not set the rate of the alarms either. The observations at or above the threshold within the
 * cool-down are counted, and the next signal of the key carries their number in
 * {@link AbusePatternSignal#suppressedSinceLast()}: the signals of a key plus their suppressed
 * counts add up to its observations at or above the threshold. A count still pending when the
 * count of its key stays below the threshold, or when the key leaves its table - purged or
 * evicted - is not reported; the key has raised its signal within the last cool-down already.
 * Until 00.87.00 every observation above a threshold raised a signal, so the attacker set the
 * rate of the alarms.</p>
 *
 * <p>A failing sink stops nothing (since 00.87.00, SL027, CWE-755): every detector runs first,
 * then each signal is handed to the sink on its own; a {@link RuntimeException} of the sink is
 * counted and reported as a WARN {@value #SINK_FAILURE_CODE} at most once a minute, naming the
 * exception class but no user name, address or exception message (CWE-359).
 * {@link #observe(AbuseAttemptContext, AttemptOutcome)} returns normally with the signals raised,
 * whether the sink took them or not. Until 00.87.00 the exception left {@code observe}: the
 * detectors after the failing signal did not run for that attempt, and the caller's sign-in or
 * reset received the exception.</p>
 *
 * <p>Successful sign-ins count for {@link AbusePattern#PASSWORD_SPRAYING} unless
 * {@link Config#sprayingFailuresOnly()} is set (decision SL027-D1): several active users behind
 * one NAT or proxy address raise the pattern - at most once per cool-down - and a deployment
 * behind such an address counts failures only.</p>
 *
 * <p>Bounded tables (JS-SEC-078, since 00.84.00; SL048, since 00.87.00, CWE-770, CWE-401): every
 * table is keyed by values an attacker chooses - client addresses, usernames - and holds at most
 * {@code maxTrackedKeys} keys; at the bound the key that has been tracked longest is evicted.
 * Each table keeps its keys and their order of arrival in one structure under one lock, so a key
 * that {@link #purgeIdle(Instant)} or the bound removes leaves no trace behind. Until 00.87.00 the
 * order of arrival lived in a separate queue that only the bound shortened: with the recommended
 * retention sweep the tables stayed below the bound, the queues kept every key ever seen for the
 * life of the process, and a stale queue entry could evict the key it named after that key had
 * been tracked anew - the detection in progress for it was forgotten. The cool-down state lives in
 * the entry of its key and shares its bound.</p>
 *
 * <p>This is the in-memory reference implementation. Production
 * multi-node deployments must replace the backing maps with a
 * clustered store; see Konzept §13.</p>
 */
public final class AbusePatternMonitor implements HasLogger {

  /**
   * Key of the WARN line that reports a failing signal sink (SL027): {@value}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String SINK_FAILURE_CODE = "abuse/pattern-sink-failure";

  /** At most one {@value #SINK_FAILURE_CODE} line per monitor and this interval (SL027). */
  private static final Duration SINK_WARNING_INTERVAL = Duration.ofMinutes(1);

  /** Time buckets the attempts of one window are counted in (SL029). */
  static final int ATTEMPT_BUCKETS = 32;

  /** Bytes of the HMAC-SHA-256 tag a key or target is kept as (SL029). */
  static final int TAG_BYTES = 16;

  private static final String MAC_ALGORITHM = "HmacSHA256";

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
   * @param signalCooldown                   shortest time between two signals of one detector
   *                                         and key; the observations above the threshold in
   *                                         between are counted into the next signal; zero
   *                                         signals every such observation, as before 00.87.00;
   *                                         not negative (since 00.87.00, SL027)
   * @param sprayingFailuresOnly             whether only failed sign-ins count for SPRAYING;
   *                                         {@code false} counts successful ones too (since
   *                                         00.87.00, SL027, decision SL027-D1)
   * @param clientIpv6PrefixLength           bits of an IPv6 client address that identify the
   *                                         client of every detector keyed by or counting
   *                                         clients - SPRAYING, STUFFING and RESET_ABUSE per
   *                                         client - from
   *                                         {@link LoginAttemptLimits#MIN_IPV6_PREFIX_LENGTH} to
   *                                         {@link LoginAttemptLimits#MAX_IPV6_PREFIX_LENGTH};
   *                                         {@link LoginAttemptLimits#DEFAULT_IPV6_PREFIX_LENGTH}
   *                                         unless set; use the prefix length of the
   *                                         {@link LoginAttemptLimits.AddressLimit} of the
   *                                         address throttle; IPv4 addresses are always
   *                                         exact (since 00.87.00, RF05)
   */
  public record Config(
      int sprayingDistinctUsers,
      Duration sprayingWindow,
      int stuffingDistinctClients,
      Duration stuffingWindow,
      int resetAbuseAttempts,
      Duration resetAbuseWindow,
      int resetAbuseDistinctUsersPerClient,
      Duration resetAbuseClientWindow,
      Duration signalCooldown,
      boolean sprayingFailuresOnly,
      int clientIpv6PrefixLength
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

    /**
     * Default of {@link #signalCooldown()}: one minute (SL027).
     *
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public static final Duration DEFAULT_SIGNAL_COOLDOWN = Duration.ofMinutes(1);

    public Config {
      Objects.requireNonNull(sprayingWindow, "sprayingWindow");
      Objects.requireNonNull(stuffingWindow, "stuffingWindow");
      Objects.requireNonNull(resetAbuseWindow, "resetAbuseWindow");
      Objects.requireNonNull(resetAbuseClientWindow, "resetAbuseClientWindow");
      Objects.requireNonNull(signalCooldown, "signalCooldown");
      if (sprayingDistinctUsers < 0
          || stuffingDistinctClients < 0
          || resetAbuseAttempts < 0
          || resetAbuseDistinctUsersPerClient < 0) {
        throw new IllegalArgumentException("thresholds must be >= 0");
      }
      if (signalCooldown.isNegative()) {
        throw new IllegalArgumentException("signalCooldown must not be negative");
      }
      if (clientIpv6PrefixLength < LoginAttemptLimits.MIN_IPV6_PREFIX_LENGTH
          || clientIpv6PrefixLength > LoginAttemptLimits.MAX_IPV6_PREFIX_LENGTH) {
        throw new IllegalArgumentException("clientIpv6PrefixLength must be between "
            + LoginAttemptLimits.MIN_IPV6_PREFIX_LENGTH + " and "
            + LoginAttemptLimits.MAX_IPV6_PREFIX_LENGTH + ": " + clientIpv6PrefixLength);
      }
    }

    /**
     * The tunables of 00.87.00 before RF05; clients are counted with an IPv6 prefix of
     * {@link LoginAttemptLimits#DEFAULT_IPV6_PREFIX_LENGTH} bits.
     *
     * @param sprayingDistinctUsers            see the record description
     * @param sprayingWindow                   see the record description
     * @param stuffingDistinctClients          see the record description
     * @param stuffingWindow                   see the record description
     * @param resetAbuseAttempts               see the record description
     * @param resetAbuseWindow                 see the record description
     * @param resetAbuseDistinctUsersPerClient see the record description
     * @param resetAbuseClientWindow           see the record description
     * @param signalCooldown                   see the record description
     * @param sprayingFailuresOnly             see the record description
     * @since 00.87.00
     */
    public Config(
        int sprayingDistinctUsers,
        Duration sprayingWindow,
        int stuffingDistinctClients,
        Duration stuffingWindow,
        int resetAbuseAttempts,
        Duration resetAbuseWindow,
        int resetAbuseDistinctUsersPerClient,
        Duration resetAbuseClientWindow,
        Duration signalCooldown,
        boolean sprayingFailuresOnly) {
      this(sprayingDistinctUsers, sprayingWindow, stuffingDistinctClients, stuffingWindow,
          resetAbuseAttempts, resetAbuseWindow, resetAbuseDistinctUsersPerClient,
          resetAbuseClientWindow, signalCooldown, sprayingFailuresOnly,
          LoginAttemptLimits.DEFAULT_IPV6_PREFIX_LENGTH);
    }

    /**
     * The tunables of 00.87.00 before SL027; the signals take the default cool-down,
     * {@link #DEFAULT_SIGNAL_COOLDOWN}, and successful sign-ins count for SPRAYING.
     *
     * @param sprayingDistinctUsers            see the record description
     * @param sprayingWindow                   see the record description
     * @param stuffingDistinctClients          see the record description
     * @param stuffingWindow                   see the record description
     * @param resetAbuseAttempts               see the record description
     * @param resetAbuseWindow                 see the record description
     * @param resetAbuseDistinctUsersPerClient see the record description
     * @param resetAbuseClientWindow           see the record description
     * @since 00.87.00
     */
    public Config(
        int sprayingDistinctUsers,
        Duration sprayingWindow,
        int stuffingDistinctClients,
        Duration stuffingWindow,
        int resetAbuseAttempts,
        Duration resetAbuseWindow,
        int resetAbuseDistinctUsersPerClient,
        Duration resetAbuseClientWindow) {
      this(sprayingDistinctUsers, sprayingWindow, stuffingDistinctClients, stuffingWindow,
          resetAbuseAttempts, resetAbuseWindow, resetAbuseDistinctUsersPerClient,
          resetAbuseClientWindow, DEFAULT_SIGNAL_COOLDOWN, false);
    }

    /**
     * The tunables up to 00.86.00; the per-client reset detector takes its defaults,
     * {@link #DEFAULT_RESET_ABUSE_DISTINCT_USERS_PER_CLIENT} distinct usernames per
     * {@link #DEFAULT_RESET_ABUSE_CLIENT_WINDOW} (since 00.87.00, SL049), and the signals the
     * default cool-down, {@link #DEFAULT_SIGNAL_COOLDOWN} (since 00.87.00, SL027).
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
     * usernames from one client in 1 h (since 00.87.00) → RESET_ABUSE; at most one signal per
     * detector and key a minute, and successful sign-ins count for SPRAYING (since 00.87.00);
     * an IPv6 client counted per /64 (since 00.87.00, RF05).
     */
    public static Config defaults() {
      return new Config(
          8, Duration.ofMinutes(5),
          5, Duration.ofMinutes(15),
          5, Duration.ofHours(1),
          DEFAULT_RESET_ABUSE_DISTINCT_USERS_PER_CLIENT, DEFAULT_RESET_ABUSE_CLIENT_WINDOW,
          DEFAULT_SIGNAL_COOLDOWN, false, LoginAttemptLimits.DEFAULT_IPV6_PREFIX_LENGTH);
    }

    /**
     * This configuration with another {@link #signalCooldown()}.
     *
     * @param cooldown the cool-down; non-null, not negative
     * @return the new configuration
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public Config withSignalCooldown(Duration cooldown) {
      return new Config(sprayingDistinctUsers, sprayingWindow, stuffingDistinctClients,
          stuffingWindow, resetAbuseAttempts, resetAbuseWindow, resetAbuseDistinctUsersPerClient,
          resetAbuseClientWindow, cooldown, sprayingFailuresOnly, clientIpv6PrefixLength);
    }

    /**
     * This configuration with another {@link #sprayingFailuresOnly()}.
     *
     * @param failuresOnly whether only failed sign-ins count for SPRAYING
     * @return the new configuration
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public Config withSprayingFailuresOnly(boolean failuresOnly) {
      return new Config(sprayingDistinctUsers, sprayingWindow, stuffingDistinctClients,
          stuffingWindow, resetAbuseAttempts, resetAbuseWindow, resetAbuseDistinctUsersPerClient,
          resetAbuseClientWindow, signalCooldown, failuresOnly, clientIpv6PrefixLength);
    }

    /**
     * This configuration with another {@link #clientIpv6PrefixLength()} (RF05).
     *
     * @param prefixLength bits of an IPv6 client address that identify the client, from
     *                     {@link LoginAttemptLimits#MIN_IPV6_PREFIX_LENGTH} to
     *                     {@link LoginAttemptLimits#MAX_IPV6_PREFIX_LENGTH}
     * @return the new configuration
     * @throws IllegalArgumentException when {@code prefixLength} is outside its range
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public Config withClientIpv6PrefixLength(int prefixLength) {
      return new Config(sprayingDistinctUsers, sprayingWindow, stuffingDistinctClients,
          stuffingWindow, resetAbuseAttempts, resetAbuseWindow, resetAbuseDistinctUsersPerClient,
          resetAbuseClientWindow, signalCooldown, sprayingFailuresOnly, prefixLength);
    }
  }

  private final Config config;
  private final Consumer<AbusePatternSignal> signalSink;
  private final SubjectKeyCanonicalizer canonicalizer;
  /** SL029 (CWE-359): keyed with a key of this instance; cloned per tag, never used directly. */
  private final Mac macPrototype;

  /** client -> targets (accounts) last seen, and attempts */
  private final PatternTable sprayingByClient;
  /** account -> targets (clients) last seen, and attempts */
  private final PatternTable stuffingByUser;
  /** account -> latest reset instants, and attempts */
  private final PatternTable resetByUser;
  /** client bucket -> targets (accounts) last seen, and attempts (SL049) */
  private final PatternTable resetByClient;
  /** Prefix of the target of a reset request without a username (SL049). */
  private static final String ANONYMOUS_TARGET_PREFIX = "\u0000anonymous-";
  /** Distinguishes the reset requests without a username, which count as a target each (SL049). */
  private final AtomicLong anonymousResetSequence = new AtomicLong();
  /** SL027 (CWE-755, CWE-779): failures of the sink, and the WARN about them once a minute. */
  private final RateLimitedWarning sinkFailures = new RateLimitedWarning(SINK_WARNING_INTERVAL);

  /** Bounded to {@link CapacityBound#DEFAULT_MAX_ENTRIES} keys per pattern. */
  public AbusePatternMonitor(
      Config config, Consumer<AbusePatternSignal> signalSink) {
    this(config, signalSink, CapacityBound.DEFAULT_MAX_ENTRIES);
  }

  /**
   * With {@link SubjectKeyCanonicalizer#defaults()}.
   *
   * @param config         thresholds and windows
   * @param signalSink     receiver of detected patterns
   * @param maxTrackedKeys upper bound on tracked keys per table - one table per pattern, two
   *                       for RESET_ABUSE (per username and per client); at the bound the key
   *                       tracked longest is evicted, and a key that {@link #purgeIdle(Instant)}
   *                       removed counts as new when it is seen again (SL048)
   * @since 00.84.00
   */
  public AbusePatternMonitor(
      Config config, Consumer<AbusePatternSignal> signalSink,
      int maxTrackedKeys) {
    this(config, signalSink, maxTrackedKeys, SubjectKeyCanonicalizer.defaults());
  }

  /**
   * Full constructor.
   *
   * @param config         thresholds and windows; non-null
   * @param signalSink     receiver of detected patterns; non-null - a sink that throws is
   *                       reported, not passed on (SL027)
   * @param maxTrackedKeys upper bound on tracked keys per table, see
   *                       {@link #AbusePatternMonitor(Config, Consumer, int)};
   *                       at least 1
   * @param canonicalizer  maps a user name onto the account it is counted for (SL028); pass the
   *                       instance the credential store, the login policy and the
   *                       {@link InMemoryAbuseDetectionService} use; non-null
   * @since 00.87.00
   */
  public AbusePatternMonitor(
      Config config, Consumer<AbusePatternSignal> signalSink,
      int maxTrackedKeys, SubjectKeyCanonicalizer canonicalizer) {
    this.config = Objects.requireNonNull(config, "config");
    this.signalSink = Objects.requireNonNull(signalSink, "signalSink");
    this.canonicalizer = Objects.requireNonNull(canonicalizer, "canonicalizer");
    int bound = CapacityBound.requirePositiveCapacity(maxTrackedKeys);
    this.macPrototype = newMac();
    this.sprayingByClient = new PatternTable(bound, config.sprayingWindow());
    this.stuffingByUser = new PatternTable(bound, config.stuffingWindow());
    this.resetByUser = new PatternTable(bound, config.resetAbuseWindow());
    this.resetByClient = new PatternTable(bound, config.resetAbuseClientWindow());
  }

  /**
   * Feed one attempt + outcome into the monitor. Every detector the attempt concerns runs first;
   * then each signal raised is handed to the sink on its own (SL027). A detector raises at most
   * one signal per call, and per key at most one per {@link Config#signalCooldown()}.
   *
   * @return the signals raised by this call, whether the sink accepted them or not; never
   *     throws because of the sink
   */
  public List<AbusePatternSignal> observe(
      AbuseAttemptContext context, AttemptOutcome outcome) {
    Objects.requireNonNull(context, "context");
    Objects.requireNonNull(outcome, "outcome");
    List<AbusePatternSignal> emitted = new ArrayList<>(2);
    Optional<String> account = accountOf(context);

    if (context.attemptType() == AbuseAttemptType.LOGIN) {
      if (!config.sprayingFailuresOnly() || outcome == AttemptOutcome.FAILURE) {
        observeSpraying(context, account).ifPresent(emitted::add);
      }
      if (outcome == AttemptOutcome.FAILURE) {
        observeStuffing(context, account).ifPresent(emitted::add);
      }
    } else if (context.attemptType() == AbuseAttemptType.RESET_REQUEST) {
      observeResetAbuse(context, account).ifPresent(emitted::add);
      observeResetAbuseByClient(context, account).ifPresent(emitted::add);
    }
    deliver(emitted);
    return emitted;
  }

  /**
   * SL027 (CWE-755): hands each signal to the sink on its own; a failure of one neither stops the
   * others nor reaches the caller. It is counted and reported at most once a minute, by the class
   * of the exception only - its message may echo what the sink was given (CWE-359).
   */
  private void deliver(List<AbusePatternSignal> signals) {
    for (AbusePatternSignal signal : signals) {
      try {
        signalSink.accept(signal);
      } catch (RuntimeException failure) {
        String type = failure.getClass().getName();
        sinkFailures.occurred(count -> logger().warn(
            "{}: the signal sink of the abuse-pattern monitor failed with {} "
                + "({} failures so far); the signal was not delivered.",
            SINK_FAILURE_CODE, type, count));
      }
    }
  }

  /** Package-visible for tests: how often the sink has failed (SL027). */
  long sinkFailures() {
    return sinkFailures.occurrences();
  }

  /**
   * SL028 (CWE-178): the account of the attempt - the tenant together with the canonical user
   * name, bounded as {@link InMemoryAbuseDetectionService} bounds it; empty without a name or when
   * the name canonicalises to the empty text.
   */
  private Optional<String> accountOf(AbuseAttemptContext context) {
    return context.username()
        .map(canonicalizer::canonicalize)
        .map(SubjectKeyCanonicalizer::boundedKey)
        .filter(name -> !name.isEmpty())
        .map(name -> InMemoryAbuseDetectionService.accountKey(context.tenant(), name));
  }

  private Optional<AbusePatternSignal> observeSpraying(AbuseAttemptContext context,
                                                       Optional<String> account) {
    if (config.sprayingDistinctUsers() <= 0) {
      return Optional.empty();
    }
    if (context.clientAddress().isEmpty() || account.isEmpty()) {
      return Optional.empty();
    }
    return observeDistinct(sprayingByClient, tag('c', clientOf(context.clientAddress().get())),
        tag('a', account.get()), context.at(), config.sprayingDistinctUsers(),
        AbusePattern.PASSWORD_SPRAYING);
  }

  private Optional<AbusePatternSignal> observeStuffing(AbuseAttemptContext context,
                                                       Optional<String> account) {
    if (config.stuffingDistinctClients() <= 0) {
      return Optional.empty();
    }
    if (account.isEmpty() || context.clientAddress().isEmpty()) {
      return Optional.empty();
    }
    return observeDistinct(stuffingByUser, tag('a', account.get()),
        tag('c', clientOf(context.clientAddress().get())), context.at(),
        config.stuffingDistinctClients(),
        AbusePattern.CREDENTIAL_STUFFING);
  }

  /**
   * Reset requests for one account. SL029 (CWE-770): the window keeps the latest
   * {@code resetAbuseAttempts} instants only, sorted - enough to decide whether that many lie in
   * the window - and counts the attempts in buckets.
   */
  private Optional<AbusePatternSignal> observeResetAbuse(AbuseAttemptContext context,
                                                         Optional<String> account) {
    int threshold = config.resetAbuseAttempts();
    if (threshold <= 0 || account.isEmpty()) {
      return Optional.empty();
    }
    TargetTag key = tag('a', account.get());
    Instant at = context.at();
    while (true) {
      Window window = resetByUser.tracked(key);
      synchronized (window) {
        if (window.retired) {
          continue;
        }
        window.observed(at, resetByUser);
        insertSorted(window.recent, at);
        if (window.recent.size() > threshold) {
          window.recent.pollFirst();
        }
        Instant cutoff = at.minus(config.resetAbuseWindow());
        while (!window.recent.isEmpty() && window.recent.peekFirst().isBefore(cutoff)) {
          window.recent.pollFirst();
        }
        int inWindow = window.recent.size();
        if (inWindow < threshold) {
          return Optional.empty();
        }
        int attempts = Math.max(inWindow, window.attempts.count(resetByUser.bucketId(cutoff)));
        return window.signal(AbusePattern.RESET_ABUSE, at, config.resetAbuseWindow(), 1,
            attempts, config.signalCooldown());
      }
    }
  }

  /**
   * SL049 (CWE-778): one client requesting resets for many distinct usernames. The client is
   * counted in its address bucket ({@link #clientOf(String)}). A request without a username
   * counts as a target of its own: nothing shows that two of them aim at the same account.
   */
  private Optional<AbusePatternSignal> observeResetAbuseByClient(AbuseAttemptContext context,
                                                                 Optional<String> account) {
    if (config.resetAbuseDistinctUsersPerClient() <= 0) {
      return Optional.empty();
    }
    if (context.clientAddress().isEmpty()) {
      return Optional.empty();
    }
    String client = clientOf(context.clientAddress().get());
    String target = account.orElseGet(this::nextAnonymousTarget);
    return observeDistinct(resetByClient, tag('c', client), tag('a', target), context.at(),
        config.resetAbuseDistinctUsersPerClient(), AbusePattern.RESET_ABUSE);
  }

  /**
   * SL049, RF05 (CWE-307, CWE-778): the client an address counts as in every detector - its
   * {@link AddressBucket address bucket}, an IPv6 address for its prefix of
   * {@link Config#clientIpv6PrefixLength()} bits (default
   * {@link LoginAttemptLimits#DEFAULT_IPV6_PREFIX_LENGTH}), as the address counters of the login
   * policies and of {@link InMemoryAbuseDetectionService} count it - so a host cannot escape a
   * detector by picking a new source address from its prefix for every request, and two
   * spellings of one address ({@code ::1}, {@code 0:0:0:0:0:0:0:1}) are one client.
   */
  private String clientOf(String address) {
    return AddressBucket.of(address, config.clientIpv6PrefixLength());
  }

  /**
   * A target of its own for a reset request without a username: the sequence makes every such
   * request a distinct target. The NUL in front keeps it apart from the accounts of named
   * requests, which start with the length of their tenant.
   */
  private String nextAnonymousTarget() {
    return ANONYMOUS_TARGET_PREFIX + anonymousResetSequence.getAndIncrement();
  }

  /**
   * One observation of a distinct-target detector. SL029 (CWE-770, CWE-407): the key keeps each
   * target with the instant it was last seen, at most {@link #targetCapacity(int) twice the
   * threshold} of them, and counts the attempts in buckets - the work per observation is bounded
   * by the threshold, not by the observations of the window.
   */
  private Optional<AbusePatternSignal> observeDistinct(
      PatternTable table, TargetTag key, TargetTag target, Instant at, int threshold,
      AbusePattern pattern) {
    Duration windowLength = table.windowLength;
    while (true) {
      Window window = table.tracked(key);
      synchronized (window) {
        if (window.retired) {
          // purged or evicted between the lookup and the lock: track the key anew
          continue;
        }
        Instant cutoff = at.minus(windowLength);
        window.observed(at, table);
        window.targets.values().removeIf(lastSeen -> lastSeen.isBefore(cutoff));
        Instant lastSeen = window.targets.get(target);
        if (lastSeen != null) {
          if (at.isAfter(lastSeen)) {
            window.targets.put(target, at);
          }
        } else {
          if (window.targets.size() >= targetCapacity(threshold)) {
            evictLeastRecentlySeen(window.targets);
          }
          window.targets.put(target, at);
        }
        int distinct = window.targets.size();
        if (distinct < threshold) {
          return Optional.empty();
        }
        int attempts = Math.max(distinct, window.attempts.count(table.bucketId(cutoff)));
        return window.signal(pattern, at, windowLength, distinct, attempts,
            config.signalCooldown());
      }
    }
  }

  /** SL029: the targets a key keeps - twice the threshold, so that it is reached and passed. */
  static int targetCapacity(int threshold) {
    return (int) Math.min(Integer.MAX_VALUE, 2L * threshold);
  }

  private static void evictLeastRecentlySeen(Map<TargetTag, Instant> targets) {
    TargetTag oldest = null;
    Instant oldestSeen = null;
    for (Map.Entry<TargetTag, Instant> entry : targets.entrySet()) {
      if (oldestSeen == null || entry.getValue().isBefore(oldestSeen)) {
        oldest = entry.getKey();
        oldestSeen = entry.getValue();
      }
    }
    targets.remove(oldest);
  }

  /**
   * Drops every key whose observations all lie outside its pattern window at
   * {@code now} (JS-SEC-078, CWE-770). Call it from a retention sweep; the
   * per-pattern capacity bound protects the heap in between. A removed key leaves
   * nothing behind - a count of suppressed observations included (SL027) - and counts as new
   * when it is seen again (since 00.87.00, SL048).
   *
   * @param now reference instant
   * @return number of keys removed
   * @since 00.84.00
   */
  public int purgeIdle(Instant now) {
    Objects.requireNonNull(now, "now");
    int removed = 0;
    removed += sprayingByClient.purge(now);
    removed += stuffingByUser.purge(now);
    removed += resetByUser.purge(now);
    removed += resetByClient.purge(now);
    return removed;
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
   * Package-visible for tests (SL029): the most entries one key holds in any table - targets of a
   * distinct-target detector, instants of the per-username reset detector.
   */
  int largestKeyState() {
    int largest = 0;
    for (PatternTable table : List.of(sprayingByClient, stuffingByUser, resetByUser,
        resetByClient)) {
      largest = Math.max(largest, table.largestKeyState());
    }
    return largest;
  }

  /**
   * Package-visible for tests (SL029, CWE-359): every key and target the tables hold, as
   * hexadecimal text - what a heap dump of the monitor would show of them.
   */
  List<String> storedTags() {
    List<String> tags = new ArrayList<>();
    for (PatternTable table : List.of(sprayingByClient, stuffingByUser, resetByUser,
        resetByClient)) {
      table.collectTags(tags);
    }
    return tags;
  }

  /**
   * SL029 (CWE-359, CWE-770): the tag a key or target is kept as - the first {@value #TAG_BYTES}
   * bytes of HMAC-SHA-256, under the key of this instance, of the kind and the text. The kind
   * keeps a client and an account with the same text apart.
   */
  private TargetTag tag(char kind, String text) {
    Mac mac = mac();
    mac.update((byte) kind);
    byte[] digest = mac.doFinal(text.getBytes(StandardCharsets.UTF_8));
    ByteBuffer bytes = ByteBuffer.wrap(digest, 0, TAG_BYTES);
    return new TargetTag(bytes.getLong(), bytes.getLong());
  }

  /** A fresh copy of the keyed prototype; a {@link Mac} is not thread-safe. */
  private Mac mac() {
    try {
      synchronized (macPrototype) {
        return (Mac) macPrototype.clone();
      }
    } catch (CloneNotSupportedException notCloneable) {
      throw new IllegalStateException(MAC_ALGORITHM + " of this provider cannot be cloned",
          notCloneable);
    }
  }

  private static Mac newMac() {
    byte[] key = new byte[32];
    new SecureRandom().nextBytes(key);
    try {
      Mac mac = Mac.getInstance(MAC_ALGORITHM);
      mac.init(new SecretKeySpec(key, MAC_ALGORITHM));
      mac.clone(); // fail at construction, not on the sign-in path, when it cannot be cloned
      return mac;
    } catch (GeneralSecurityException | CloneNotSupportedException unavailable) {
      throw new IllegalStateException(MAC_ALGORITHM + " is not available", unavailable);
    }
  }

  /**
   * Inserts {@code at} into the sorted {@code deque} behind every entry that is not later; the few
   * later entries at the tail - from a concurrent observer that came first - are taken off and
   * put back behind it.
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

  private static Instant plusSaturating(Instant instant, Duration duration) {
    try {
      return instant.plus(duration);
    } catch (DateTimeException | ArithmeticException beyondTheTimeline) {
      return Instant.MAX;
    }
  }

  /** SL029 (CWE-359): a key or target, kept as 16 bytes of its HMAC tag. */
  record TargetTag(long high, long low) {

    /** @return the tag as {@code 2 * TAG_BYTES} hexadecimal digits */
    String hex() {
      return HexFormat.of().toHexDigits(high) + HexFormat.of().toHexDigits(low);
    }
  }

  /**
   * SL029 (CWE-770): the attempts of one key, counted in {@value #ATTEMPT_BUCKETS} buckets of a
   * fixed width; the ring holds every bucket a window touches. A bucket older than what its slot
   * holds now is beyond any window and is not counted.
   */
  static final class AttemptBuckets {
    private final long[] ids = new long[ATTEMPT_BUCKETS];
    private final int[] counts = new int[ATTEMPT_BUCKETS];

    void add(long id) {
      int slot = Math.floorMod(id, ATTEMPT_BUCKETS);
      if (counts[slot] == 0 || ids[slot] < id) {
        ids[slot] = id;
        counts[slot] = 0;
      } else if (ids[slot] > id) {
        return;
      }
      if (counts[slot] < Integer.MAX_VALUE) {
        counts[slot]++;
      }
    }

    /** @return the attempts in the buckets from {@code lowestId} on */
    int count(long lowestId) {
      long sum = 0;
      for (int slot = 0; slot < ATTEMPT_BUCKETS; slot++) {
        if (counts[slot] > 0 && ids[slot] >= lowestId) {
          sum += counts[slot];
        }
      }
      return (int) Math.min(Integer.MAX_VALUE, sum);
    }
  }

  /**
   * The state of one key. Guarded by its own monitor; {@code retired} is set, under that
   * monitor, when the key leaves its table, so an observer that fetched the window just before
   * looks the key up again instead of recording into a window nobody reads (SL048).
   */
  private static final class Window {
    /** Distinct-target detectors: target -> the instant it was last seen (SL029). */
    final LinkedHashMap<TargetTag, Instant> targets = new LinkedHashMap<>();
    /** Per-username reset detector: the latest instants, sorted, at most the threshold. */
    final ArrayDeque<Instant> recent = new ArrayDeque<>();
    final AttemptBuckets attempts = new AttemptBuckets();
    /** The latest instant observed; {@code null} before the first. */
    Instant lastObservedAt;
    /** SL027: the instant of the latest signal of this key; {@code null} before the first. */
    Instant lastSignalAt;
    /** SL027: observations at or above the threshold since the latest signal, not signalled. */
    long suppressed;
    boolean retired;

    void observed(Instant at, PatternTable table) {
      attempts.add(table.bucketId(at));
      if (lastObservedAt == null || at.isAfter(lastObservedAt)) {
        lastObservedAt = at;
      }
    }

    /**
     * SL027 (CWE-779): a signal unless one was raised less than {@code cooldown} ago; then the
     * observation is counted into the next one. Called for observations at or above the threshold
     * only; the cool-down state is deliberately kept when the count falls below the threshold
     * (decision SL027-D2), so a new crossing within the cool-down is counted, not signalled.
     */
    Optional<AbusePatternSignal> signal(AbusePattern pattern, Instant at, Duration windowLength,
                                        int distinct, int attempts, Duration cooldown) {
      if (lastSignalAt != null && at.isBefore(plusSaturating(lastSignalAt, cooldown))) {
        if (suppressed < Long.MAX_VALUE) {
          suppressed++;
        }
        return Optional.empty();
      }
      long carried = suppressed;
      suppressed = 0;
      lastSignalAt = at;
      return Optional.of(new AbusePatternSignal(pattern, at, windowLength, distinct, attempts,
          carried));
    }

    int stateSize() {
      return targets.size() + recent.size();
    }
  }

  /**
   * SL048 (CWE-770, CWE-401): the keys of one pattern and their order of arrival in one
   * insertion-ordered map under one lock, as SA18 (b) keeps them in
   * {@code InMemoryRateLimitStore}. Removing a key - by the bound or by a purge - removes its
   * place in the order with it. Lock order: the table lock before a window's monitor; an
   * observer never holds a window's monitor while it takes the table lock.
   */
  private static final class PatternTable {
    private final ReentrantLock lock = new ReentrantLock();
    /** Insertion order: the first entry is the key tracked longest. Guarded by {@link #lock}. */
    private final LinkedHashMap<TargetTag, Window> windows = new LinkedHashMap<>();
    private final int maxKeys;
    private final Duration windowLength;
    /** SL029: the width of an attempt bucket, a 31st of the window, at least 1 ms. */
    private final long bucketMillis;

    PatternTable(int maxKeys, Duration windowLength) {
      this.maxKeys = maxKeys;
      this.windowLength = windowLength;
      long windowMillis;
      try {
        windowMillis = Math.max(0L, windowLength.toMillis());
      } catch (ArithmeticException tooLong) {
        windowMillis = Long.MAX_VALUE;
      }
      this.bucketMillis = Math.max(1L, Math.ceilDiv(windowMillis, ATTEMPT_BUCKETS - 1L));
    }

    long bucketId(Instant at) {
      long millis;
      try {
        millis = at.toEpochMilli();
      } catch (ArithmeticException beyondTheEpochMillis) {
        millis = at.isBefore(Instant.EPOCH) ? Long.MIN_VALUE : Long.MAX_VALUE;
      }
      return Math.floorDiv(millis, bucketMillis);
    }

    /** The window of {@code key}; a new key at the bound evicts the key tracked longest. */
    Window tracked(TargetTag key) {
      lock.lock();
      try {
        Window window = windows.get(key);
        if (window != null) {
          return window;
        }
        if (windows.size() >= maxKeys) {
          Iterator<Window> eldest = windows.values().iterator();
          Window evicted = eldest.next();
          eldest.remove();
          synchronized (evicted) {
            evicted.retired = true;
          }
        }
        window = new Window();
        windows.put(key, window);
        return window;
      } finally {
        lock.unlock();
      }
    }

    /**
     * Removes every key whose latest observation lies outside the window at {@code now}.
     *
     * @return the number of keys removed
     */
    int purge(Instant now) {
      Instant cutoff = now.minus(windowLength);
      return purge(window -> window.lastObservedAt == null
          || window.lastObservedAt.isBefore(cutoff));
    }

    private int purge(Predicate<Window> idle) {
      lock.lock();
      try {
        int removed = 0;
        Iterator<Window> it = windows.values().iterator();
        while (it.hasNext()) {
          Window window = it.next();
          synchronized (window) {
            if (idle.test(window)) {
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

    int largestKeyState() {
      lock.lock();
      try {
        int largest = 0;
        for (Window window : windows.values()) {
          synchronized (window) {
            largest = Math.max(largest, window.stateSize());
          }
        }
        return largest;
      } finally {
        lock.unlock();
      }
    }

    void collectTags(List<String> tags) {
      lock.lock();
      try {
        for (Map.Entry<TargetTag, Window> entry : windows.entrySet()) {
          tags.add(entry.getKey().hex());
          synchronized (entry.getValue()) {
            for (TargetTag target : entry.getValue().targets.keySet()) {
              tags.add(target.hex());
            }
          }
        }
      } finally {
        lock.unlock();
      }
    }
  }
}
