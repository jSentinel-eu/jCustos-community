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
package eu.jsentinel.jcustos.credential.password;

import eu.jsentinel.jcustos.credential.InternalAuditEventType;

import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * Throttles the WARN line {@code credential/verification-system-failure} of the system-side
 * verification failures that hang on a stored hash rather than on a request (SC038, CWE-779,
 * CWE-400, since 00.87.00): an unknown pepper key after the key was removed, an unknown
 * provider or algorithm, an undecodable stored hash, a refused newer policy version and their
 * kin. Such a state lasts for every sign-in of every affected account until its hash is
 * replaced, so one line per verification would make the log follow the sign-in volume of the
 * whole population - in the very channel the incident playbooks tell the operator to watch.
 *
 * <p>The lines are throttled per {@link Key}: failure type, provider id, pepper key id and the
 * policy version of the stored hash. The first line of a key passes at once; after it at most
 * one line per {@link #PERSISTENT_STATE_INTERVAL}, which reports how many lines of that key
 * were suppressed since the previous one (decision SC038-D1, option b). A second, different
 * disturbance - another key id, another provider, another version - therefore shows at once
 * instead of drowning behind the first one. Counts per account come from the audit event
 * {@code CredentialVerificationFailed}, not from this line.</p>
 *
 * <p>The values of a key come from stored hashes, so the table is bounded: at most
 * {@value #MAX_KEYS} keys, and every further key shares one overflow throttle. Thread-safe.</p>
 */
final class SystemFailureLogThrottle {

  /** At most one line per minute and key, as RF03 does for {@code roles/tenant-unresolved}. */
  static final Duration PERSISTENT_STATE_INTERVAL = Duration.ofMinutes(1);

  /** The keys the table holds before further keys share the overflow throttle. */
  static final int MAX_KEYS = 64;

  /** What a throttled line is keyed by. Values are the scrubbed log fields, {@code -} if none. */
  record Key(InternalAuditEventType type, String providerId, String pepperKeyId,
             String policyVersion) {
    Key {
      Objects.requireNonNull(type, "type");
      Objects.requireNonNull(providerId, "providerId");
      Objects.requireNonNull(pepperKeyId, "pepperKeyId");
      Objects.requireNonNull(policyVersion, "policyVersion");
    }
  }

  private final LongSupplier nanoClock;
  private final Duration interval;
  private final ConcurrentHashMap<Key, ShedLogThrottle> throttles = new ConcurrentHashMap<>();
  private final ShedLogThrottle overflow;

  SystemFailureLogThrottle() {
    this(System::nanoTime, PERSISTENT_STATE_INTERVAL);
  }

  /**
   * @param nanoClock monotonic nanosecond clock, {@link System#nanoTime()} outside tests
   * @param interval  the shortest distance between two lines of one key
   */
  SystemFailureLogThrottle(LongSupplier nanoClock, Duration interval) {
    this.nanoClock = Objects.requireNonNull(nanoClock, "nanoClock");
    this.interval = Objects.requireNonNull(interval, "interval");
    this.overflow = new ShedLogThrottle(nanoClock, interval);
  }

  /**
   * Decides whether the current line of {@code key} is logged.
   *
   * @return {@link ShedLogThrottle#SUPPRESSED} when the line is suppressed; otherwise the
   *         number of lines of the key - or of the overflow, once the table is full - suppressed
   *         since the previous line (zero or more)
   */
  long tryAcquire(Key key) {
    Objects.requireNonNull(key, "key");
    ShedLogThrottle throttle = throttles.get(key);
    if (throttle == null) {
      throttle = admit(key);
    }
    return throttle.tryAcquire();
  }

  /** Package-visible for tests: the number of keys with a throttle of their own. */
  int size() {
    return throttles.size();
  }

  private synchronized ShedLogThrottle admit(Key key) {
    ShedLogThrottle known = throttles.get(key);
    if (known != null) {
      return known;
    }
    if (throttles.size() >= MAX_KEYS) {
      return overflow;
    }
    ShedLogThrottle created = new ShedLogThrottle(nanoClock, interval);
    throttles.put(key, created);
    return created;
  }
}
