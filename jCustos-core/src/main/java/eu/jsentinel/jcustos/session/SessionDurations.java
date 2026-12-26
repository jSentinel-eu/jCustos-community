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

import java.time.Duration;
import java.time.Instant;

/**
 * Overflow-free time comparisons for the session lifetime checks (SL058, CWE-190, CWE-636).
 *
 * <p>{@code now.isAfter(since.plus(limit))} throws for a {@code limit} near
 * {@link Long#MAX_VALUE} seconds - {@code ChronoUnit.FOREVER.getDuration()}, say - because the
 * sum lies beyond {@link Instant#MAX}. Until 00.87.00 that exception made
 * {@link SweepingSessionStore} fail on every read of a terminal record, which the adapters treat
 * as an unreachable store, so the revocation check was skipped for exactly the revoked sessions.
 * {@link Duration#between(java.time.temporal.Temporal, java.time.temporal.Temporal)} of two
 * instants never overflows, so the comparison below answers the same as the sum for every limit
 * that fits on the time line and "not yet" for one that does not.</p>
 */
final class SessionDurations {

  private SessionDurations() {
    throw new AssertionError("no instances");
  }

  /**
   * Whether more than {@code limit} has passed from {@code since} to {@code now}; the
   * overflow-free form of {@code now.isAfter(since.plus(limit))}.
   *
   * @param since start of the period; non-null
   * @param now   the instant to judge; non-null
   * @param limit the length of the period; non-null, not negative
   * @return {@code true} when {@code now} lies after the end of the period
   */
  static boolean elapsedBeyond(Instant since, Instant now, Duration limit) {
    return now.isAfter(since) && Duration.between(since, now).compareTo(limit) > 0;
  }
}
