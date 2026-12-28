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

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * Privacy-minimised signal emitted by an
 * {@link AbusePatternMonitor} detector when a pattern crosses its
 * threshold.
 *
 * <p>The signal carries <em>aggregates</em> only — counts of distinct
 * usernames / clients, never the usernames or addresses themselves
 * (CWE-359). Audit sinks may add their own metadata if the operator
 * decides that's acceptable for their deployment, but the signal
 * itself stays minimal.</p>
 *
 * @param pattern             which pattern fired
 * @param at                  when the signal was raised
 * @param windowSize          sliding-window length the count was measured across
 * @param distinctTargets     size of the distinct-target set (e.g. distinct accounts for
 *                            SPRAYING, distinct clients for STUFFING; for RESET_ABUSE {@code 1}
 *                            when one account received many requests, the number of distinct
 *                            accounts when one client requested resets for many - since
 *                            00.87.00); since 00.87.00 at most twice the threshold (SL029)
 * @param attempts            attempts in the window (≥ distinctTargets), counted in time buckets
 *                            since 00.87.00 - they may include attempts up to a 31st of the window
 *                            older than it (SL029)
 * @param suppressedSinceLast observations at or above the threshold of the same detector and key
 *                            since its previous signal that raised none, because they fell within
 *                            the cool-down of the monitor; {@code 0} for the first signal (since
 *                            00.87.00, SL027). This signal plus the suppressed ones are the
 *                            observations the pattern stands for.
 */
public record AbusePatternSignal(
    AbusePattern pattern,
    Instant at,
    Duration windowSize,
    int distinctTargets,
    int attempts,
    long suppressedSinceLast
) {

  public AbusePatternSignal {
    Objects.requireNonNull(pattern, "pattern");
    Objects.requireNonNull(at, "at");
    Objects.requireNonNull(windowSize, "windowSize");
    if (distinctTargets < 1) {
      throw new IllegalArgumentException("distinctTargets must be >= 1");
    }
    if (attempts < distinctTargets) {
      throw new IllegalArgumentException(
          "attempts must be >= distinctTargets");
    }
    if (suppressedSinceLast < 0) {
      throw new IllegalArgumentException("suppressedSinceLast must be >= 0");
    }
  }

  /**
   * A signal without suppressed observations - the canonical constructor up to 00.86.00.
   *
   * @param pattern         see the record description
   * @param at              see the record description
   * @param windowSize      see the record description
   * @param distinctTargets see the record description
   * @param attempts        see the record description
   */
  public AbusePatternSignal(AbusePattern pattern, Instant at, Duration windowSize,
                            int distinctTargets, int attempts) {
    this(pattern, at, windowSize, distinctTargets, attempts, 0L);
  }
}
