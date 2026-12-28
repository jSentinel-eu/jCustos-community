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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * The order in which a bounded {@link SessionStore} makes room for a new session (XR01,
 * JS-SEC-131, SL053, CWE-613, CWE-770).
 *
 * <p>At the bound the records are not equally expendable. A {@link SessionStatus#REVOKED}
 * record is what tells every node that the session is over; dropping it would bring the
 * session back on every node that has not seen the record before. A new session therefore
 * makes room in this order:
 * <ol>
 *   <li>the oldest record that is {@linkplain #isRetired(SessionRecord, Instant) retired}:
 *       {@link SessionStatus#EXPIRED}, or {@code REVOKED} for longer than
 *       {@link #REVOKED_RETENTION};</li>
 *   <li>the oldest {@link SessionStatus#ACTIVE} record - the adapters treat a record that
 *       disappeared as a revocation, so the oldest session ends;</li>
 *   <li>none: a store full of revoked records within their retention refuses the new session
 *       with its capacity code instead of forgetting a revocation.</li>
 * </ol>
 * The Eclipse-Store session store and {@link InMemorySessionStore} share the rule.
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

  private SessionEvictionOrder() {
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
