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
package eu.jsentinel.jcustos.credential.webauthn.emergency;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.abuse.AttemptOutcome;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * The attempt counter of the emergency access for one tenant and host (Architecture-WebAuthn
 * 8.2 of 00.86.00). The record is a value; {@link #admit} and {@link #after} compute the next
 * value, and every {@link EmergencyAccessStore} applies them atomically, so all stores count
 * alike.
 *
 * @param tenant              the tenant; non-null
 * @param host                the host the command ran on; see {@link #requireHost}
 * @param windowStart         start of the current window; non-null
 * @param attemptsInWindow    attempts counted in the current window; not negative
 * @param consecutiveFailures wrong PUKs since the last correct one; not negative
 * @param lockedUntil         end of the running lockout, empty when none runs; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EmergencyAttemptCounter(TenantId tenant, String host, Instant windowStart,
                                      int attemptsInWindow, int consecutiveFailures,
                                      Optional<Instant> lockedUntil) {

  /** Longest host name accepted: the limit of a DNS name. */
  public static final int MAX_HOST_LENGTH = 253;

  /** Validates the components. */
  public EmergencyAttemptCounter {
    Objects.requireNonNull(tenant, "tenant must not be null");
    host = requireHost(host);
    Objects.requireNonNull(windowStart, "windowStart must not be null");
    if (attemptsInWindow < 0 || consecutiveFailures < 0) {
      throw new IllegalArgumentException("counts must not be negative");
    }
    Objects.requireNonNull(lockedUntil, "lockedUntil must not be null");
  }

  /**
   * A counter without attempts.
   *
   * @param tenant the tenant; non-null
   * @param host   the host; see {@link #requireHost}
   * @param now    the start of its first window; non-null
   * @return the counter
   */
  public static EmergencyAttemptCounter fresh(TenantId tenant, String host, Instant now) {
    return new EmergencyAttemptCounter(tenant, host, now, 0, 0, Optional.empty());
  }

  /**
   * Checks a host name: non-blank, at most {@value #MAX_HOST_LENGTH} characters, no control
   * characters.
   *
   * @param host the host name; non-null
   * @return {@code host} unchanged
   * @throws IllegalArgumentException when the name does not pass
   */
  public static String requireHost(String host) {
    Objects.requireNonNull(host, "host must not be null");
    if (host.isBlank() || host.length() > MAX_HOST_LENGTH
        || host.chars().anyMatch(Character::isISOControl)) {
      throw new IllegalArgumentException("host must be a non-blank name of at most "
          + MAX_HOST_LENGTH + " characters without control characters");
    }
    return host;
  }

  /**
   * The verdict on one more attempt and the counter after it.
   *
   * @param decision the verdict
   * @param counter  the counter to store; equal to the old one when nothing changed
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public record Step(EmergencyAttemptDecision decision, EmergencyAttemptCounter counter) {

    /** Validates the components. */
    public Step {
      Objects.requireNonNull(decision, "decision must not be null");
      Objects.requireNonNull(counter, "counter must not be null");
    }
  }

  /**
   * Judges one more attempt at {@code now}.
   *
   * <ol>
   *   <li>A running lockout refuses with {@link EmergencyAttemptDecision.LockedOut}; an ended
   *       one is cleared together with the run of failures and the window.</li>
   *   <li>A window that has run out is restarted at {@code now}. A clock set back before the
   *       window start keeps the window (conservative).</li>
   *   <li>A full window refuses with {@link EmergencyAttemptDecision.RateLimited}; otherwise the
   *       attempt is counted and admitted.</li>
   * </ol>
   *
   * @param now   the instant of the attempt; non-null
   * @param limit the limit; non-null
   * @return the verdict and the next counter
   */
  public Step admit(Instant now, EmergencyAttemptLimit limit) {
    Objects.requireNonNull(now, "now must not be null");
    Objects.requireNonNull(limit, "limit must not be null");
    EmergencyAttemptCounter current = this;
    if (lockedUntil.isPresent()) {
      if (now.isBefore(lockedUntil.get())) {
        return new Step(new EmergencyAttemptDecision.LockedOut(lockedUntil.get()), this);
      }
      current = fresh(tenant, host, now);
    }
    if (!now.isBefore(current.windowStart.plus(limit.window()))) {
      current = new EmergencyAttemptCounter(tenant, host, now, 0, current.consecutiveFailures,
          Optional.empty());
    }
    if (current.attemptsInWindow >= limit.maxAttemptsPerWindow()) {
      return new Step(new EmergencyAttemptDecision.RateLimited(
          current.windowStart.plus(limit.window())), current);
    }
    int counted = current.attemptsInWindow + 1;
    return new Step(new EmergencyAttemptDecision.Admitted(limit.maxAttemptsPerWindow() - counted),
        new EmergencyAttemptCounter(tenant, host, current.windowStart, counted,
            current.consecutiveFailures, Optional.empty()));
  }

  /**
   * The counter after the outcome of an admitted attempt: a correct PUK resets the run of
   * failures, a wrong one extends it and starts the lockout when it reaches the limit.
   *
   * @param outcome the outcome; non-null
   * @param now     the instant of the outcome; non-null
   * @param limit   the limit; non-null
   * @return the next counter
   */
  public EmergencyAttemptCounter after(AttemptOutcome outcome, Instant now,
                                       EmergencyAttemptLimit limit) {
    Objects.requireNonNull(outcome, "outcome must not be null");
    Objects.requireNonNull(now, "now must not be null");
    Objects.requireNonNull(limit, "limit must not be null");
    if (outcome == AttemptOutcome.SUCCESS) {
      return new EmergencyAttemptCounter(tenant, host, windowStart, attemptsInWindow, 0,
          lockedUntil);
    }
    int failures = consecutiveFailures == Integer.MAX_VALUE ? consecutiveFailures
        : consecutiveFailures + 1;
    Optional<Instant> lock = failures >= limit.maxConsecutiveFailures()
        ? Optional.of(now.plus(limit.lockout()))
        : lockedUntil;
    return new EmergencyAttemptCounter(tenant, host, windowStart, attemptsInWindow, failures,
        lock);
  }
}
