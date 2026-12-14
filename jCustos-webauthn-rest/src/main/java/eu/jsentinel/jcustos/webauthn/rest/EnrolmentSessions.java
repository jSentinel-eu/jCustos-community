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
package eu.jsentinel.jcustos.webauthn.rest;

import eu.jsentinel.jcustos.credential.webauthn.enrolment.RedeemedEnrolment;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The enrolment sessions of the REST endpoints (00.86.00, S10b; Architecture-WebAuthn 5.8 step
 * 4): what a redeemed enrolment link leaves behind - an opaque token that admits registrations
 * of kind {@code ENROLMENT} for its account, and nothing else - kept in memory, per node.
 *
 * <ul>
 *   <li>Only the SHA-256 of a token is a key of the map; the token itself is handed out once
 *       and never kept (CWE-312).</li>
 *   <li>A session lasts {@code ttl} at most and never beyond the expiry of its link, whose
 *       redemption the ceremony service confirms on every registration anyway.</li>
 *   <li>The number of sessions is bounded ({@code capacity}); a full map refuses a new session
 *       instead of displacing one (CWE-770). A session is <em>reserved</em> before the link is
 *       redeemed, so that a full map never consumes a link it cannot serve.</li>
 * </ul>
 *
 * <p>Instances are thread-safe.</p>
 */
final class EnrolmentSessions {

  /** Random bytes of a token. */
  static final int TOKEN_BYTES = 32;

  /** The longest token read: {@value} characters. */
  static final int MAX_TOKEN_LENGTH = 128;

  /** How long a reservation waits for its redemption. */
  static final Duration RESERVATION_TTL = Duration.ofMinutes(1);

  private final ConcurrentHashMap<String, Entry> entries = new ConcurrentHashMap<>();
  private final SecureRandom random;
  private final Clock clock;
  private final Duration ttl;
  private final int capacity;

  /**
   * @param random   the source of the tokens; non-null
   * @param clock    the time source; non-null
   * @param ttl      the longest a session lasts; positive
   * @param capacity the most sessions held at once; positive
   */
  EnrolmentSessions(SecureRandom random, Clock clock, Duration ttl, int capacity) {
    this.random = Objects.requireNonNull(random, "random must not be null");
    this.clock = Objects.requireNonNull(clock, "clock must not be null");
    this.ttl = Objects.requireNonNull(ttl, "ttl must not be null");
    if (ttl.isZero() || ttl.isNegative() || capacity < 1) {
      throw new IllegalArgumentException("ttl and capacity must be positive");
    }
    this.capacity = capacity;
  }

  /**
   * An open session: the token for the client and when the session ends.
   *
   * @param token     the token, handed out once
   * @param expiresAt when the session ends
   */
  record Opened(String token, Instant expiresAt) {
    @Override
    public String toString() {
      return "Opened[token=***, expiresAt=" + expiresAt + "]";
    }
  }

  private record Entry(RedeemedEnrolment enrolment, Instant expiresAt) {
  }

  /**
   * Reserves a place for a session before the link is redeemed.
   *
   * @return the token of the reservation, or empty when the map is full
   */
  synchronized Optional<String> reserve() {
    Instant now = clock.instant();
    if (entries.size() >= capacity) {
      purgeExpired(now);
      if (entries.size() >= capacity) {
        return Optional.empty();
      }
    }
    byte[] bytes = new byte[TOKEN_BYTES];
    random.nextBytes(bytes);
    String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    entries.put(keyOf(token), new Entry(null, now.plus(RESERVATION_TTL)));
    return Optional.of(token);
  }

  /**
   * Turns a reservation into a session for a redeemed link.
   *
   * @param token     the reservation; non-null
   * @param enrolment the redeemed link; non-null
   * @return the session, or empty when the reservation is gone (expired meanwhile)
   */
  Optional<Opened> activate(String token, RedeemedEnrolment enrolment) {
    Objects.requireNonNull(enrolment, "enrolment must not be null");
    Instant now = clock.instant();
    Instant linkExpiry = enrolment.link().expiresAt();
    Instant expiresAt = now.plus(ttl).isBefore(linkExpiry) ? now.plus(ttl) : linkExpiry;
    boolean usable = now.isBefore(expiresAt);
    Entry activated = entries.computeIfPresent(keyOf(token), (key, reserved) ->
        usable && reserved.enrolment() == null && now.isBefore(reserved.expiresAt())
            ? new Entry(enrolment, expiresAt)
            : null);
    return activated == null ? Optional.empty() : Optional.of(new Opened(token, expiresAt));
  }

  /**
   * Gives a reservation up.
   *
   * @param token the reservation; non-null
   */
  void release(String token) {
    entries.computeIfPresent(keyOf(token), (key, entry) -> entry.enrolment() == null ? null : entry);
  }

  /**
   * The redeemed link of a session; an expired session is removed.
   *
   * @param token the token as presented; may be anything
   * @return the redeemed link, or empty for an unknown, reserved or expired token
   */
  Optional<RedeemedEnrolment> find(String token) {
    if (token == null || token.isEmpty() || token.length() > MAX_TOKEN_LENGTH) {
      return Optional.empty();
    }
    String key = keyOf(token);
    Entry entry = entries.get(key);
    if (entry == null || entry.enrolment() == null) {
      return Optional.empty();
    }
    if (!clock.instant().isBefore(entry.expiresAt())) {
      entries.remove(key, entry);
      return Optional.empty();
    }
    return Optional.of(entry.enrolment());
  }

  /**
   * Ends a session - its account holds the keys it needs, or its link was refused.
   *
   * @param token the token; non-null
   */
  void close(String token) {
    entries.remove(keyOf(token));
  }

  /** @return the sessions and reservations currently held */
  int size() {
    return entries.size();
  }

  private void purgeExpired(Instant now) {
    entries.entrySet().removeIf(entry -> !now.isBefore(entry.getValue().expiresAt()));
  }

  private static String keyOf(String token) {
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256")
          .digest(token.getBytes(StandardCharsets.UTF_8));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    } catch (NoSuchAlgorithmException noSha256) {
      throw new IllegalStateException("SHA-256 unavailable", noSha256);
    }
  }
}
