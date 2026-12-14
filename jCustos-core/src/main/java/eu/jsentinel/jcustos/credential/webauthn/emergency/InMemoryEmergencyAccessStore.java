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
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * {@link EmergencyAccessStore} in memory, for tests and single-process demonstrations. A host
 * command runs in a process of its own, so a real installation keeps the emergency access in
 * its data store, for example in a {@link FileEmergencyAccessStore}.
 *
 * <p>One lock per store makes every operation atomic. The number of counters is bounded
 * ({@value #MAX_COUNTERS} unless a smaller bound is given); a new host beyond the bound is
 * refused with an {@link IllegalStateException}, and the host command fails closed
 * (CWE-770).</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class InMemoryEmergencyAccessStore implements EmergencyAccessStore {

  /** Most counters (tenant and host pairs) kept. */
  public static final int MAX_COUNTERS = 1_024;

  private final Object lock = new Object();
  private final Map<TenantId, EmergencyPukRecord> puks = new HashMap<>();
  private final Map<CounterKey, EmergencyAttemptCounter> counters = new HashMap<>();
  private final int maxCounters;

  /** A store that keeps at most {@value #MAX_COUNTERS} counters. */
  public InMemoryEmergencyAccessStore() {
    this(MAX_COUNTERS);
  }

  /**
   * A store that keeps at most {@code maxCounters} counters.
   *
   * @param maxCounters the bound, between 1 and {@value #MAX_COUNTERS}
   * @throws IllegalArgumentException for a bound out of range
   * @since 00.86.00
   */
  public InMemoryEmergencyAccessStore(int maxCounters) {
    if (maxCounters < 1 || maxCounters > MAX_COUNTERS) {
      throw new IllegalArgumentException("maxCounters must be between 1 and " + MAX_COUNTERS);
    }
    this.maxCounters = maxCounters;
  }

  private record CounterKey(TenantId tenant, String host) {
  }

  @Override
  public Optional<EmergencyPukRecord> findPuk(TenantId tenant) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    synchronized (lock) {
      return Optional.ofNullable(puks.get(tenant));
    }
  }

  @Override
  public boolean installPuk(EmergencyPukRecord fresh) {
    Objects.requireNonNull(fresh, "fresh must not be null");
    EmergencyAccessStore.requireFirst(fresh);
    synchronized (lock) {
      return puks.putIfAbsent(fresh.tenant(), fresh) == null;
    }
  }

  @Override
  public boolean replacePuk(EmergencyPukRecord expected, EmergencyPukRecord fresh) {
    Objects.requireNonNull(expected, "expected must not be null");
    Objects.requireNonNull(fresh, "fresh must not be null");
    EmergencyAccessStore.requireSuccessor(expected, fresh);
    synchronized (lock) {
      return puks.replace(expected.tenant(), expected, fresh);
    }
  }

  @Override
  public EmergencyAttemptDecision admitAttempt(TenantId tenant, String host, Instant now,
                                               EmergencyAttemptLimit limit) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    EmergencyAttemptCounter.requireHost(host);
    Objects.requireNonNull(now, "now must not be null");
    Objects.requireNonNull(limit, "limit must not be null");
    CounterKey key = new CounterKey(tenant, host);
    synchronized (lock) {
      EmergencyAttemptCounter current = counters.get(key);
      if (current == null) {
        if (counters.size() >= maxCounters) {
          throw new IllegalStateException("the emergency access store holds "
              + maxCounters + " counters already");
        }
        current = EmergencyAttemptCounter.fresh(tenant, host, now);
      }
      EmergencyAttemptCounter.Step step = current.admit(now, limit);
      counters.put(key, step.counter());
      return step.decision();
    }
  }

  @Override
  public void recordOutcome(TenantId tenant, String host, AttemptOutcome outcome, Instant now,
                            EmergencyAttemptLimit limit) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    EmergencyAttemptCounter.requireHost(host);
    Objects.requireNonNull(outcome, "outcome must not be null");
    Objects.requireNonNull(now, "now must not be null");
    Objects.requireNonNull(limit, "limit must not be null");
    CounterKey key = new CounterKey(tenant, host);
    synchronized (lock) {
      EmergencyAttemptCounter current = counters.get(key);
      if (current == null) {
        // an outcome without an admitted attempt: nothing to record against
        return;
      }
      counters.put(key, current.after(outcome, now, limit));
    }
  }

  @Override
  public Optional<EmergencyAttemptCounter> counter(TenantId tenant, String host) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(host, "host must not be null");
    synchronized (lock) {
      return Optional.ofNullable(counters.get(new CounterKey(tenant, host)));
    }
  }
}
