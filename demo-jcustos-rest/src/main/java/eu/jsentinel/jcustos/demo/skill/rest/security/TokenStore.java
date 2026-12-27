package eu.jsentinel.jcustos.demo.skill.rest.security;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionPolicyDecision;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Bearer-token store. Demo-grade — in-memory only.
 *
 * <p>A token is bound to a <em>user id</em>, never to a copy of the
 * user: the resolver loads the user from the {@code UserDirectory} on
 * every request, so a deleted user loses access at once and a role
 * change takes effect at once (JS-SEC-132). The entry also keeps the
 * security-version snapshot taken at login (when a
 * {@code JCustosVersionStore} is registered) for the drift filter, and
 * the creation and last-activity times for the session policy.
 *
 * <p>The raw token is not kept: entries are keyed by its SHA-256, and a
 * session is named everywhere else — audit, session records, the
 * admin endpoint — by {@link SessionRef#of(String)}, which cannot be
 * used as a credential (JS-SEC-117).
 *
 * <p>Idle and absolute lifetime are decided by the registered
 * {@code SessionPolicy} (the library default: 30 minutes idle, 12 hours
 * absolute), not by this store. The decision is made final in two places
 * (SB33, SB39, CWE-613):
 * <ul>
 *   <li>the subject resolver revokes a session the policy no longer rates
 *       {@code Active} on the first request it refuses, so presenting the
 *       token again finds nothing;</li>
 *   <li>the {@code Router} records activity ({@link #touch(String)}) only
 *       after the authorisation filter has accepted a request on a
 *       restricted route. A request refused with {@code 401} or
 *       {@code 403} leaves {@code lastActivityAt} where it was.</li>
 * </ul>
 *
 * <p>SL110 (CWE-770, CWE-459, since 00.87.00): the store no longer keeps a
 * token that is never presented again for the life of the JVM.
 * <ul>
 *   <li>{@link #issue(Long, JCustosVersion)} sweeps the store at most once
 *       per {@link #SWEEP_INTERVAL}, and {@link #all()} on every call: an
 *       entry past {@link #MAX_TOKEN_LIFETIME}, or one the registered
 *       {@code SessionPolicy} no longer rates {@code Active} (the idle
 *       timeout), is removed.</li>
 *   <li>An account holds at most {@link #MAX_SESSIONS_PER_USER} sessions; a
 *       further login ends the account's oldest session. The store as a
 *       whole holds at most {@link #MAX_SESSIONS}; a login beyond that, after
 *       a sweep, is refused with {@link #CAPACITY_EXCEEDED}.</li>
 *   <li>{@link #all()} - the admin view {@code GET /api/sessions} - lists only
 *       sessions {@link #resolve(String)} and the session policy would still
 *       accept.</li>
 *   <li>Every removal ends the session record the login saved in the
 *       {@code SessionStore}: an expiry marks it {@code EXPIRED}, a
 *       revocation ({@link #revoke}, {@link #revokeByReference},
 *       {@link #revokeAllOf}, and with it the deletion of an account)
 *       {@code REVOKED}. {@link #expireOrphanedRecords()} marks the
 *       {@code ACTIVE} records of sessions this store does not hold - those of
 *       an earlier run, whose tokens ended with its JVM - {@code EXPIRED};
 *       {@code RestServer} calls it at start-up.</li>
 * </ul>
 */
public final class TokenStore implements HasLogger {

  /**
   * Hard upper bound of a token's life, matching the absolute lifetime of
   * the library's default session policy. {@link #resolve(String)}
   * forgets a token past it. The idle timeout is not checked here: the
   * session policy rates every request on a restricted route, and the
   * subject resolver revokes a session it no longer rates {@code Active}.
   */
  public static final Duration MAX_TOKEN_LIFETIME = Duration.ofHours(12);

  /**
   * Most sessions one account holds at a time (SL110): {@value}. The login
   * that would exceed it ends the account's oldest session.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MAX_SESSIONS_PER_USER = 10;

  /**
   * Most sessions the store holds at a time (SL110, CWE-770): {@value}, the
   * library's {@link CapacityBound#DEFAULT_MAX_ENTRIES}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MAX_SESSIONS = CapacityBound.DEFAULT_MAX_ENTRIES;

  /**
   * Least time between two sweeps that {@link #issue(Long, JCustosVersion)}
   * runs (SL110): one minute.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final Duration SWEEP_INTERVAL = Duration.ofMinutes(1);

  /**
   * Message of the {@link IllegalStateException} {@link #issue(Long, JCustosVersion)}
   * throws when {@link #MAX_SESSIONS} live sessions are held (SL110): {@value}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String CAPACITY_EXCEEDED = "rest/token-store" + CapacityBound.CAPACITY_EXCEEDED_SUFFIX;

  /** Singleton — one map per JVM. */
  public static final TokenStore INSTANCE = new TokenStore();

  private static final int TOKEN_BYTES = 32;

  private final ConcurrentHashMap<String, Entry> byTokenHash = new ConcurrentHashMap<>();
  private final ConcurrentHashMap<String, String> tokenHashByReference = new ConcurrentHashMap<>();
  /** SL110: the token hashes of each account, so the per-account cap costs no full scan. */
  private final ConcurrentHashMap<Long, Set<String>> tokenHashesByUser = new ConcurrentHashMap<>();
  private final SecureRandom random = new SecureRandom();
  private volatile Clock clock = Clock.systemUTC();
  private volatile Instant lastSweep = Instant.MIN;

  private TokenStore() {
  }

  /**
   * Issues a token for {@code userId}. Sweeps the store first when the last
   * sweep lies {@link #SWEEP_INTERVAL} back, and ends the account's oldest
   * session when it holds {@link #MAX_SESSIONS_PER_USER} already (SL110).
   *
   * @param snapshot security version at login, or {@code null} without drift detection
   * @return the token — handed to the client once, never stored or logged
   * @throws IllegalStateException with the message {@link #CAPACITY_EXCEEDED}
   *         when the store holds {@link #MAX_SESSIONS} live sessions; nothing is issued
   */
  public synchronized String issue(Long userId, JCustosVersion snapshot) {
    Objects.requireNonNull(userId, "userId");
    Instant now = Instant.now(clock);
    if (!now.isBefore(lastSweep.plus(SWEEP_INTERVAL))) {
      sweep(now);
    }
    // a logout running meanwhile may have removed an entry the index still names
    List<Map.Entry<String, Entry>> own = keysOf(userId).stream()
        .flatMap(key -> Optional.ofNullable(byTokenHash.get(key))
            .map(entry -> Map.entry(key, entry))
            .stream())
        .sorted(Comparator.comparing(e -> e.getValue().createdAt))
        .toList();
    for (int i = 0; i <= own.size() - MAX_SESSIONS_PER_USER; i++) {
      remove(own.get(i).getKey(), SessionStatus.REVOKED);
    }
    if (byTokenHash.size() >= MAX_SESSIONS) {
      sweep(now);
      if (byTokenHash.size() >= MAX_SESSIONS) {
        throw new IllegalStateException(CAPACITY_EXCEEDED);
      }
    }
    byte[] bytes = new byte[TOKEN_BYTES];
    random.nextBytes(bytes);
    String token = HexFormat.of().formatHex(bytes);
    String reference = SessionRef.of(token);
    String key = hash(token);
    byTokenHash.put(key, new Entry(userId, reference, snapshot, now, now));
    tokenHashByReference.put(reference, key);
    // SL110: the add runs inside the map's atomic section. remove() is not synchronised and
    // drops the set of an account once it is empty; an add after computeIfAbsent returned
    // could land in a set no longer in the map, and revokeAllOf would miss the token.
    tokenHashesByUser.compute(userId, (id, keys) -> {
      Set<String> held = keys == null ? ConcurrentHashMap.newKeySet() : keys;
      held.add(key);
      return held;
    });
    return token;
  }

  /** The live session of {@code token}, or empty when unknown or past {@link #MAX_TOKEN_LIFETIME}. */
  public Optional<Session> resolve(String token) {
    if (token == null || token.isBlank()) return Optional.empty();
    String key = hash(token);
    Entry entry = byTokenHash.get(key);
    if (entry == null) return Optional.empty();
    if (Instant.now(clock).isAfter(entry.createdAt.plus(MAX_TOKEN_LIFETIME))) {
      remove(key, SessionStatus.EXPIRED);
      return Optional.empty();
    }
    return Optional.of(entry.view());
  }

  /**
   * Records that the session of {@code token} served a request now.
   *
   * <p>SB39 (CWE-613): call it only after the request was accepted - the
   * {@code Router} does so inside the handler callback of the
   * authorisation filter, never before the decision. Recording activity
   * for a request that is then refused with {@code 401} or {@code 403}
   * would let that request extend the session. As a second guard the
   * store asks the registered session policy about the stored view first
   * and leaves a session it no longer rates {@code Active} untouched
   * (SB33): touching an expired session would revive it for the next
   * request.
   *
   * @return {@code true} when the activity was recorded; {@code false}
   *         for an unknown token or a session the policy rates expired
   */
  public boolean touch(String token) {
    if (token == null || token.isBlank()) return false;
    Instant now = Instant.now(clock);
    boolean[] recorded = {false};
    byTokenHash.computeIfPresent(hash(token), (k, current) -> {
      SessionMetadata view = new SessionMetadata(
          String.valueOf(current.userId), current.createdAt, current.lastActivityAt);
      if (!(JCustosServiceResolver.sessionPolicy().evaluate(view)
          instanceof SessionPolicyDecision.Active)) {
        return current;
      }
      recorded[0] = true;
      return new Entry(current.userId, current.reference, current.snapshot, current.createdAt, now);
    });
    return recorded[0];
  }

  /** Ends the session of {@code token}; its session record turns {@code REVOKED} (SL110). */
  public void revoke(String token) {
    if (token != null && !token.isBlank()) remove(hash(token), SessionStatus.REVOKED);
  }

  /** Ends the session named by its {@link SessionRef}; its record turns {@code REVOKED}. */
  public boolean revokeByReference(String reference) {
    String key = reference == null ? null : tokenHashByReference.get(reference);
    return key != null && remove(key, SessionStatus.REVOKED);
  }

  /**
   * Ends every session of {@code userId}; their records turn {@code REVOKED} (SL110).
   * Synchronised with {@link #issue(Long, JCustosVersion)}: a login runs wholly before
   * (its token is ended here) or wholly after this call, never halfway indexed.
   */
  public synchronized void revokeAllOf(Long userId) {
    keysOf(userId).forEach(key -> remove(key, SessionStatus.REVOKED));
  }

  /**
   * Snapshot of the live sessions — references only, never tokens. Sweeps the
   * store first (SL110): a session past {@link #MAX_TOKEN_LIFETIME} or one the
   * session policy no longer rates {@code Active} is removed, not listed.
   */
  public List<Session> all() {
    sweep(Instant.now(clock));
    return byTokenHash.values().stream().map(Entry::view).toList();
  }

  /**
   * The live sessions of {@code userId}, as {@link #all()} lists them.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public List<Session> sessionsOf(Long userId) {
    Objects.requireNonNull(userId, "userId");
    sweep(Instant.now(clock));
    return keysOf(userId).stream()
        .map(byTokenHash::get)
        .filter(Objects::nonNull)
        .map(Entry::view)
        .toList();
  }

  /**
   * Marks every {@code ACTIVE} record of the session store whose session this
   * store does not hold {@code EXPIRED} (SL110, CWE-459) and returns how many.
   * The tokens of an earlier run ended with its JVM, so their records would
   * otherwise stay {@code ACTIVE} in a persistent store for good.
   * {@code RestServer} calls it at start-up. A session store that several
   * nodes share needs a node-aware clean-up instead.
   *
   * @return the number of records marked {@code EXPIRED}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public int expireOrphanedRecords() {
    SessionStore store = SessionStoreProvider.sessionStore();
    int expired = 0;
    for (SessionRecord record : store.findAll()) {
      if (record.status().isActive()
          && !tokenHashByReference.containsKey(record.sessionId().value())) {
        store.save(record.withStatus(SessionStatus.EXPIRED));
        expired++;
      }
    }
    return expired;
  }

  /** Test seam — the clock that stamps and ages tokens. */
  public void useClock(Clock replacement) {
    clock = Objects.requireNonNull(replacement, "replacement");
  }

  /** Test seam — forgets every session and restores the system clock; no record is touched. */
  public synchronized void clear() {
    byTokenHash.clear();
    tokenHashByReference.clear();
    tokenHashesByUser.clear();
    clock = Clock.systemUTC();
    lastSweep = Instant.MIN;
  }

  /**
   * SL110: removes every entry past {@link #MAX_TOKEN_LIFETIME} or not rated
   * {@code Active} by the registered session policy; their records turn
   * {@code EXPIRED}.
   */
  private void sweep(Instant now) {
    lastSweep = now;
    byTokenHash.entrySet().stream()
        .filter(e -> !isLive(e.getValue(), now))
        .map(Map.Entry::getKey)
        .toList()
        .forEach(key -> remove(key, SessionStatus.EXPIRED));
  }

  private static boolean isLive(Entry entry, Instant now) {
    if (now.isAfter(entry.createdAt.plus(MAX_TOKEN_LIFETIME))) {
      return false;
    }
    SessionMetadata view = new SessionMetadata(
        String.valueOf(entry.userId), entry.createdAt, entry.lastActivityAt);
    return JCustosServiceResolver.sessionPolicy().evaluate(view)
        instanceof SessionPolicyDecision.Active;
  }

  /**
   * The one way an entry leaves the store (SL110): the entry goes, and the
   * session record the login saved ends with {@code ending} unless it has
   * ended already. Not synchronised: the per-account index changes only in
   * atomic {@code compute} sections of its map, here and in
   * {@link #issue(Long, JCustosVersion)}, so an empty set dropped here never
   * swallows a token a login adds at the same moment.
   */
  private boolean remove(String key, SessionStatus ending) {
    Entry removed = byTokenHash.remove(key);
    if (removed == null) {
      return false;
    }
    tokenHashByReference.remove(removed.reference);
    tokenHashesByUser.computeIfPresent(removed.userId, (id, keys) -> {
      keys.remove(key);
      return keys.isEmpty() ? null : keys;
    });
    endRecord(removed.reference, ending);
    return true;
  }

  /** A copy of the token hashes {@code userId} holds. */
  private List<String> keysOf(Long userId) {
    Set<String> keys = tokenHashesByUser.get(userId);
    return keys == null ? List.of() : List.copyOf(keys);
  }

  /** The token is gone whatever happens here; a store that fails is logged, not rethrown. */
  private void endRecord(String reference, SessionStatus ending) {
    try {
      SessionStore store = SessionStoreProvider.sessionStore();
      store.findById(SessionId.of(reference))
          .filter(record -> record.status().isActive())
          .ifPresent(record -> store.save(ending == SessionStatus.REVOKED
              ? record.revokedAt(Instant.now(clock))
              : record.withStatus(ending)));
    } catch (RuntimeException failure) {
      logger().warn("Session record of {} could not be ended as {}: {}", reference, ending,
          failure.getClass().getName());
    }
  }

  private static String hash(String token) {
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256")
          .digest(token.getBytes(StandardCharsets.UTF_8));
      return HexFormat.of().formatHex(digest);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }

  /**
   * Public view of a session.
   *
   * @param reference {@link SessionRef} of the token — the session's name
   * @param snapshot  security version at login, or {@code null}
   */
  public record Session(Long userId, String reference, JCustosVersion snapshot,
                        Instant createdAt, Instant lastActivityAt) {
  }

  private record Entry(Long userId, String reference, JCustosVersion snapshot,
                       Instant createdAt, Instant lastActivityAt) {
    Session view() {
      return new Session(userId, reference, snapshot, createdAt, lastActivityAt);
    }
  }
}
