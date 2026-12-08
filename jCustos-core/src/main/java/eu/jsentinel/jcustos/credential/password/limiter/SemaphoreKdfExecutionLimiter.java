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
package eu.jsentinel.jcustos.credential.password.limiter;

import eu.jsentinel.jcustos.credential.password.provider.ResourceEstimate;

import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * {@link KdfExecutionLimiter} backed by two fair {@link Semaphore}s: one
 * slot per concurrent derivation ({@link KdfResourceBudget#maxConcurrent()})
 * and one permit per {@linkplain KdfResourceBudget#MEMORY_UNIT_BYTES memory
 * unit} of {@link KdfResourceBudget#maxMemoryBytes()} (SB21, CWE-400,
 * CWE-770).
 *
 * <p>{@link #acquire(ResourceEstimate)} first takes a slot, then the
 * {@linkplain KdfResourceBudget#memoryUnitsFor(ResourceEstimate) memory
 * units} of the estimate; both steps share the one deadline
 * {@link KdfResourceBudget#maxWait()}. When the units do not arrive in
 * time, the slot is returned at once. {@link #acquire()} weighs one unit,
 * like {@link ResourceEstimate#UNKNOWN}, so PBKDF2 and bcrypt behave as
 * before 00.84.30.</p>
 */
public final class SemaphoreKdfExecutionLimiter implements KdfExecutionLimiter {

  private final Semaphore slots;
  private final Semaphore memoryUnits;
  private final KdfResourceBudget budget;

  public SemaphoreKdfExecutionLimiter(KdfResourceBudget budget) {
    this.budget = Objects.requireNonNull(budget, "budget");
    this.slots = new Semaphore(budget.maxConcurrent(), true);
    this.memoryUnits = new Semaphore(budget.totalMemoryUnits(), true);
  }

  @Override
  public Optional<Lease> acquire() {
    return acquire(ResourceEstimate.UNKNOWN);
  }

  /**
   * {@inheritDoc}
   *
   * <p>Memory-aware: the permit weighs
   * {@link KdfResourceBudget#memoryUnitsFor(ResourceEstimate)} units.</p>
   *
   * @since 00.84.30
   */
  @Override
  public Optional<Lease> acquire(ResourceEstimate estimate) {
    Objects.requireNonNull(estimate, "estimate");
    int units = budget.memoryUnitsFor(estimate);
    long deadline = System.nanoTime() + budget.maxWait().toNanos();
    try {
      if (!slots.tryAcquire(budget.maxWait().toNanos(), TimeUnit.NANOSECONDS)) {
        return Optional.empty();
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return Optional.empty();
    }
    boolean unitsAcquired = false;
    try {
      long remaining = Math.max(0L, deadline - System.nanoTime());
      unitsAcquired = memoryUnits.tryAcquire(units, remaining, TimeUnit.NANOSECONDS);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    } finally {
      if (!unitsAcquired) {
        slots.release();
      }
    }
    return unitsAcquired
        ? Optional.of(new SemaphoreLease(slots, memoryUnits, units))
        : Optional.empty();
  }

  /**
   * Snapshot count of free slots. Exposed for tests; production
   * code must not branch on this value because it would create an
   * observable load signal.
   */
  int availablePermits() {
    return slots.availablePermits();
  }

  /**
   * Snapshot count of free memory units. Exposed for tests, with the same
   * caveat as {@link #availablePermits()}.
   */
  int availableMemoryUnits() {
    return memoryUnits.availablePermits();
  }

  /**
   * The budget this limiter enforces.
   *
   * @return the budget handed to the constructor
   * @since 00.84.30 (public; package-private before)
   */
  public KdfResourceBudget budget() {
    return budget;
  }

  private static final class SemaphoreLease implements Lease {

    private final Semaphore slots;
    private final Semaphore memoryUnits;
    private final int units;
    private boolean released;

    SemaphoreLease(Semaphore slots, Semaphore memoryUnits, int units) {
      this.slots = slots;
      this.memoryUnits = memoryUnits;
      this.units = units;
    }

    @Override
    public void close() {
      if (!released) {
        released = true;
        memoryUnits.release(units);
        slots.release();
      }
    }
  }
}
