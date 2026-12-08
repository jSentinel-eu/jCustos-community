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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.password.provider.ResourceEstimate;

import java.util.Objects;

/**
 * How a {@link KdfResourceBudget} fits the preferred derivation of a hashing
 * pipeline and the heap of the running JVM (SB21, CWE-400, CWE-770).
 *
 * <p>Produced by {@code DefaultPasswordHashingService.kdfBudgetReport()} for
 * a {@link SemaphoreKdfExecutionLimiter} and read by the DX bootstrap, which
 * reports {@code credentials/kdf-budget-exceeds-heap} when
 * {@link #exceedsBudgetOrHeap()} holds: either the memory budget admits fewer
 * concurrent derivations than {@code maxConcurrent} promises, so the node
 * sheds load earlier than its operator may expect, or the derivations the
 * budget admits need more than half of the heap, so the budget does not
 * protect the node.</p>
 *
 * @param budget            the budget the limiter enforces
 * @param preferredEstimate the estimate of one derivation of the preferred
 *                          algorithm under the policy's default parameters
 *                          (the cost of every dummy run)
 * @param heapMaxBytes      {@link Runtime#maxMemory()} of the JVM
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public record KdfBudgetReport(
    KdfResourceBudget budget, ResourceEstimate preferredEstimate, long heapMaxBytes) {

  public KdfBudgetReport {
    Objects.requireNonNull(budget, "budget");
    Objects.requireNonNull(preferredEstimate, "preferredEstimate");
    if (heapMaxBytes < 1L) {
      throw new IllegalArgumentException("heapMaxBytes must be >= 1");
    }
  }

  /**
   * Report against the heap of the running JVM.
   *
   * @param budget            the budget the limiter enforces
   * @param preferredEstimate the estimate of one preferred derivation
   * @return the report
   */
  public static KdfBudgetReport of(KdfResourceBudget budget, ResourceEstimate preferredEstimate) {
    return new KdfBudgetReport(budget, preferredEstimate, Runtime.getRuntime().maxMemory());
  }

  /**
   * Working memory one preferred derivation is assumed to hold: the
   * estimate plus a quarter, rounded up to whole MiB, at least one MiB.
   *
   * @return bytes per derivation
   */
  public long bytesPerRun() {
    long bytes = preferredEstimate.estimatedMemoryBytes();
    long withOverhead = bytes > Long.MAX_VALUE / 2L ? Long.MAX_VALUE : bytes + Math.ceilDiv(bytes, 4L);
    long units = Math.max(1L, Math.ceilDiv(withOverhead, KdfResourceBudget.MEMORY_UNIT_BYTES));
    return saturatingMultiply(units, KdfResourceBudget.MEMORY_UNIT_BYTES);
  }

  /**
   * How many preferred derivations the budget runs at the same time.
   *
   * @return concurrent derivations, between one and {@code maxConcurrent}
   */
  public int concurrentRuns() {
    return budget.concurrentRunsFor(preferredEstimate);
  }

  /**
   * Memory the {@code maxConcurrent} derivations would hold together.
   *
   * @return {@code maxConcurrent x bytesPerRun()}, saturating
   */
  public long requiredBytes() {
    return saturatingMultiply(budget.maxConcurrent(), bytesPerRun());
  }

  /**
   * Memory the derivations the budget admits hold together.
   *
   * @return {@code concurrentRuns() x bytesPerRun()}, saturating
   */
  public long admittedBytes() {
    return saturatingMultiply(concurrentRuns(), bytesPerRun());
  }

  /**
   * Whether the memory budget, not {@code maxConcurrent}, bounds the
   * preferred derivations.
   *
   * @return {@code true} when {@link #concurrentRuns()} is below
   *         {@code maxConcurrent}
   */
  public boolean memoryBound() {
    return concurrentRuns() < budget.maxConcurrent();
  }

  /**
   * Whether the derivations the budget admits need more than half of the
   * heap. Half of the heap is rounded up to whole MiB, the unit the limiter
   * counts in, so the {@linkplain KdfResourceBudget#defaultMemoryBudget()
   * default budget} never trips it.
   *
   * @return {@code true} when {@code admittedBytes()} exceeds half of
   *         {@code heapMaxBytes}
   */
  public boolean admitsMoreThanHalfHeap() {
    long unit = KdfResourceBudget.MEMORY_UNIT_BYTES;
    long halfHeapInUnits = Math.ceilDiv(heapMaxBytes / 2L, unit) * unit;
    return admittedBytes() > halfHeapInUnits;
  }

  /**
   * Whether the DX bootstrap should report the budget.
   *
   * @return {@link #memoryBound()} or {@link #admitsMoreThanHalfHeap()}
   */
  public boolean exceedsBudgetOrHeap() {
    return memoryBound() || admitsMoreThanHalfHeap();
  }

  private static long saturatingMultiply(long a, long b) {
    long high = Math.multiplyHigh(a, b);
    long low = a * b;
    return (high == 0L && low >= 0L) ? low : Long.MAX_VALUE;
  }
}
