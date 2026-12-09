package eu.jsentinel.jcustos.demo.skill.rest.security;

import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionPolicyDecision;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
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
 */
public final class TokenStore {

  /**
   * Hard upper bound of a token's life, matching the absolute lifetime of
   * the library's default session policy. {@link #resolve(String)}
   * forgets a token past it. The idle timeout is not checked here: the
   * session policy rates every request on a restricted route, and the
   * subject resolver revokes a session it no longer rates {@code Active}.
   */
  public static final Duration MAX_TOKEN_LIFETIME = Duration.ofHours(12);

  /** Singleton — one map per JVM. */
  public static final TokenStore INSTANCE = new TokenStore();

  private static final int TOKEN_BYTES = 32;

  private final ConcurrentHashMap<String, Entry> byTokenHash = new ConcurrentHashMap<>();
  private final ConcurrentHashMap<String, String> tokenHashByReference = new ConcurrentHashMap<>();
  private final SecureRandom random = new SecureRandom();
  private volatile Clock clock = Clock.systemUTC();

  private TokenStore() {
  }

  /**
   * Issues a token for {@code userId}.
   *
   * @param snapshot security version at login, or {@code null} without drift detection
   * @return the token — handed to the client once, never stored or logged
   */
  public String issue(Long userId, JCustosVersion snapshot) {
    Objects.requireNonNull(userId, "userId");
    byte[] bytes = new byte[TOKEN_BYTES];
    random.nextBytes(bytes);
    String token = HexFormat.of().formatHex(bytes);
    Instant now = Instant.now(clock);
    String reference = SessionRef.of(token);
    String key = hash(token);
    byTokenHash.put(key, new Entry(userId, reference, snapshot, now, now));
    tokenHashByReference.put(reference, key);
    return token;
  }

  /** The live session of {@code token}, or empty when unknown or past {@link #MAX_TOKEN_LIFETIME}. */
  public Optional<Session> resolve(String token) {
    if (token == null || token.isBlank()) return Optional.empty();
    String key = hash(token);
    Entry entry = byTokenHash.get(key);
    if (entry == null) return Optional.empty();
    if (Instant.now(clock).isAfter(entry.createdAt.plus(MAX_TOKEN_LIFETIME))) {
      remove(key);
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

  public void revoke(String token) {
    if (token != null && !token.isBlank()) remove(hash(token));
  }

  /** Ends the session named by its {@link SessionRef}. */
  public boolean revokeByReference(String reference) {
    String key = reference == null ? null : tokenHashByReference.get(reference);
    return key != null && remove(key);
  }

  /** Ends every session of {@code userId}. */
  public void revokeAllOf(Long userId) {
    byTokenHash.entrySet().removeIf(e -> {
      boolean match = e.getValue().userId.equals(userId);
      if (match) tokenHashByReference.remove(e.getValue().reference);
      return match;
    });
  }

  /** Snapshot of the live sessions — references only, never tokens. */
  public List<Session> all() {
    return byTokenHash.values().stream().map(Entry::view).toList();
  }

  /** Test seam — the clock that stamps and ages tokens. */
  public void useClock(Clock replacement) {
    clock = Objects.requireNonNull(replacement, "replacement");
  }

  /** Test seam — forgets every session and restores the system clock. */
  public void clear() {
    byTokenHash.clear();
    tokenHashByReference.clear();
    clock = Clock.systemUTC();
  }

  private boolean remove(String key) {
    Entry removed = byTokenHash.remove(key);
    if (removed != null) {
      tokenHashByReference.remove(removed.reference);
    }
    return removed != null;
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
