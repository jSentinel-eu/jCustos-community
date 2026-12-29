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
package eu.jsentinel.jcustos.session;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The order in which a bounded {@link SessionStore} makes room for a new session (XR01,
 * JS-SEC-131, SL053, CWE-613, CWE-770).
 *
 * <p>At the bound the records are not equally expendable. A {@link SessionStatus#REVOKED}
 * record is what tells every node that the session is over; dropping it would bring the
 * session back on every node that has not seen the record before. A new session therefore
 * makes room in this order:
 * <ol>
 *   <li>the oldest record that is
 *       {@linkplain #isRetired(SessionRecord, Instant, SessionPolicy) retired}:
 *       {@link SessionStatus#EXPIRED}, or {@code REVOKED} for longer than
 *       {@link #REVOKED_RETENTION}, or {@code REVOKED} for longer than {@link #REVOKED_GRACE}
 *       once the session's absolute lifetime is over (SC110, since 00.87.00);</li>
 *   <li>the oldest {@link SessionStatus#ACTIVE} record - the adapters treat a record that
 *       disappeared as a revocation, so the oldest session ends;</li>
 *   <li>none: a store full of revoked records within their retention refuses the new session
 *       with its capacity code instead of forgetting a revocation.</li>
 * </ol>
 * The Eclipse-Store session store and {@link InMemorySessionStore} share the rule.
 *
 * <p><strong>A revocation is kept while it protects something (SC110, CWE-770, CWE-613).</strong>
 * Until 00.87.00 a {@code REVOKED} record could not make room for 30 days, even when the session
 * behind it had long reached its absolute lifetime and could not come back anyway: the adapters
 * end a live session at the absolute lifetime, counted from a point no later than the record's
 * {@link SessionRecord#createdAt()}. An account that signed in often enough and then signed out
 * everywhere filled a bounded store with records that refused every new session for 30 days.
 * Since 00.87.00 a {@code REVOKED} record is also retired once the registered session policy
 * ({@link JCustosServiceResolver#sessionPolicy()}) answers
 * {@link SessionPolicyDecision.AbsoluteLifetimeExceeded} for its {@code createdAt} and
 * {@link #REVOKED_GRACE} has passed since the revocation. A policy that judges no absolute
 * lifetime - a {@link NoopSessionPolicy}, one that inherits the default {@code evaluate} - or a
 * policy that cannot be resolved or fails keeps the 30 days: the rule only ever retires a
 * record earlier when the lifetime proves that the session is over.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class SessionEvictionOrder {

  /**
   * How long a {@link SessionStatus#REVOKED} record is kept at the bound, counted from its
   * {@link SessionRecord#lastActivityAt()}: 30 days, the default terminal retention of
   * {@link SweepingSessionStore}. Within it the record is never evicted for a new session.
   */
  public static final Duration REVOKED_RETENTION = SweepingSessionStore.DEFAULT_TERMINAL_RETENTION;

  /**
   * How long a {@link SessionStatus#REVOKED} record is kept at the bound at least, counted from
   * its {@link SessionRecord#lastActivityAt()}, the instant of the revocation, even when the
   * session's absolute lifetime is over: five minutes, against clock skew between nodes and for
   * the time between the revocation and the end of the live session (SC110).
   *
   * @since 00.87.00
   */
  public static final Duration REVOKED_GRACE = Duration.ofMinutes(5);

  /**
   * One warning for the first unresolved policy of the process and for every further block of
   * this many: the bound asks for the policy on every save at the bound and on every eviction by
   * quota, so an ambiguous registration must not flood the log.
   */
  static final long UNRESOLVED_REPORTS_PER_LOG_LINE = 1_000;

  /** How often {@link #registeredPolicy()} found no policy in this process. */
  private static final AtomicLong UNRESOLVED = new AtomicLong();

  private SessionEvictionOrder() {
  }

  /**
   * The registered session policy the bound judges absolute lifetimes with: the policy of
   * {@link JCustosServiceResolver#sessionPolicy()}, or empty when it cannot be resolved
   * (more than one implementation registered, ER32) - then no record is retired early. The
   * warning {@code session-store/eviction-policy-unresolved} is written for the first such call
   * of the process and for every further {@value #UNRESOLVED_REPORTS_PER_LOG_LINE}th.
   *
   * @return the policy, or empty when it cannot be resolved
   * @since 00.87.00
   */
  public static Optional<SessionPolicy<?>> registeredPolicy() {
    try {
      return Optional.of(JCustosServiceResolver.sessionPolicy());
    } catch (RuntimeException unresolved) {
      long count = UNRESOLVED.incrementAndGet();
      if (reportDue(count)) {
        HasLogger.staticLogger().warn("session-store/eviction-policy-unresolved: no session policy"
            + " for the bound ({}, {} times in this process); revoked records keep their"
            + " retention of {}", unresolved.getClass().getName(), count, REVOKED_RETENTION);
      }
      return Optional.empty();
    }
  }

  /**
   * @param count how often the policy could not be resolved, this call included; at least 1
   * @return {@code true} for the first time and for every further
   *     {@value #UNRESOLVED_REPORTS_PER_LOG_LINE}th - the moments at which the bound warns
   */
  static boolean reportDue(long count) {
    return count == 1 || count % UNRESOLVED_REPORTS_PER_LOG_LINE == 0;
  }

  /**
   * Whether {@code record} may make room before any active record, judged with {@code policy}
   * (SC110, since 00.87.00): {@link #isRetired(SessionRecord, Instant)}, or a {@code REVOKED}
   * record revoked longer than {@link #REVOKED_GRACE} ago whose absolute lifetime
   * {@code policy} calls exceeded for its {@code createdAt}. The policy is asked with
   * {@code now} as the last activity, so only the absolute lifetime can end the record; a
   * policy that throws is taken as one that judges no lifetime.
   *
   * @param record the record; non-null
   * @param now    the current instant; non-null
   * @param policy the session policy, or {@code null} for none - then only the retention counts
   * @return {@code true} for a record that may make room before any active one
   * @since 00.87.00
   */
  public static boolean isRetired(SessionRecord record, Instant now, SessionPolicy<?> policy) {
    if (isRetired(record, now)) {
      return true;
    }
    if (policy == null || record.status() != SessionStatus.REVOKED
        || !SessionDurations.elapsedBeyond(record.lastActivityAt(), now, REVOKED_GRACE)) {
      return false;
    }
    Instant lastActivity = now.isBefore(record.createdAt()) ? record.createdAt() : now;
    try {
      return policy.evaluate(new SessionMetadata(record.subjectId().value(), record.createdAt(),
          lastActivity)) instanceof SessionPolicyDecision.AbsoluteLifetimeExceeded;
    } catch (RuntimeException policyFailure) {
      return false;
    }
  }

  /**
   * Whether {@code record} may make room before any active record.
   *
   * @param record the record; non-null
   * @param now    the current instant; non-null
   * @return {@code true} for a record that is {@code EXPIRED}, or {@code REVOKED} longer than
   *     {@link #REVOKED_RETENTION} ago
   */
  public static boolean isRetired(SessionRecord record, Instant now) {
    Objects.requireNonNull(record, "record");
    Objects.requireNonNull(now, "now");
    return switch (record.status()) {
      case EXPIRED -> true;
      // overflow-free form of !now.isBefore(lastActivityAt.plus(REVOKED_RETENTION))
      case REVOKED -> Duration.between(record.lastActivityAt(), now)
          .compareTo(REVOKED_RETENTION) >= 0;
      case ACTIVE -> false;
    };
  }

  /**
   * Whether {@code record} may make room for a new session at all: a retired record, or an
   * active one. A {@code REVOKED} record within its retention never may.
   *
   * @param record the record; non-null
   * @param now    the current instant; non-null
   * @return {@code true} when the record may be evicted
   */
  public static boolean isEvictable(SessionRecord record, Instant now) {
    return record.status() == SessionStatus.ACTIVE || isRetired(record, now);
  }
}
