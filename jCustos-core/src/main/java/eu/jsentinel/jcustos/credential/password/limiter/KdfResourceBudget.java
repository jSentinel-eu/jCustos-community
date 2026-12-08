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

import java.time.Duration;
import java.util.Objects;

/**
 * Resource budget for the {@link KdfExecutionLimiter}.
 *
 * <p>The budget bounds concurrent key derivations twice (SB21, CWE-400,
 * CWE-770):</p>
 * <ul>
 *   <li>{@code maxConcurrent} caps how many derivations run at the same
 *       time, whatever they cost;</li>
 *   <li>{@code maxMemoryBytes} caps the working memory they hold at the
 *       same time. Every derivation weighs what its provider's
 *       {@link ResourceEstimate} says, plus a quarter for the working
 *       structures of the implementation, in units of
 *       {@value #MEMORY_UNIT_BYTES} bytes (one MiB); an estimate without a
 *       memory figure weighs one unit. A single derivation larger than the
 *       whole budget is capped at the budget and runs alone instead of
 *       never.</li>
 * </ul>
 *
 * <p>Whichever bound is reached first makes a caller wait, for at most
 * {@code maxWait}; then the limiter refuses. Until 00.84.30 the record had
 * no memory component: sixteen concurrent Argon2id runs of 64&nbsp;MiB each
 * could take about 1.1&nbsp;GiB of heap before the limiter refused anything,
 * and a JVM with a smaller heap failed with an {@code OutOfMemoryError} -
 * reachable anonymously through the dummy path of unknown users.</p>
 *
 * <p>The memory budget defaults to {@linkplain #defaultMemoryBudget() half
 * of the maximum heap}. Size the heap after the rule of thumb
 * {@code heap >= baseline + concurrent derivations x 1.25 x memory per
 * derivation}; the modern profile's Argon2id derivation takes 64&nbsp;MiB.</p>
 *
 * @param maxConcurrent  cap on parallel KDF invocations
 * @param maxWait        how long a caller blocks waiting for a permit
 *                       before the limiter rejects
 * @param maxMemoryBytes cap on the estimated working memory of all KDF
 *                       invocations running at the same time
 *                       (since 00.84.30)
 */
public record KdfResourceBudget(int maxConcurrent, Duration maxWait, long maxMemoryBytes) {

  /**
   * Size of one memory unit the limiter counts in: one MiB.
   *
   * @since 00.84.30
   */
  public static final long MEMORY_UNIT_BYTES = 1024L * 1024L;

  /** Default cap on parallel KDF invocations. */
  private static final int DEFAULT_MAX_CONCURRENT = 16;

  /** Default wait for a permit before the limiter refuses. */
  private static final Duration DEFAULT_MAX_WAIT = Duration.ofMillis(250);

  public KdfResourceBudget {
    Objects.requireNonNull(maxWait, "maxWait");
    if (maxConcurrent < 1) {
      throw new IllegalArgumentException("maxConcurrent must be >= 1");
    }
    if (maxWait.isNegative()) {
      throw new IllegalArgumentException("maxWait must not be negative");
    }
    if (maxMemoryBytes < 1L) {
      throw new IllegalArgumentException("maxMemoryBytes must be >= 1");
    }
  }

  /**
   * Budget without an explicit memory cap: the memory budget is
   * {@link #defaultMemoryBudget()}, half of the maximum heap.
   *
   * @param maxConcurrent cap on parallel KDF invocations
   * @param maxWait       how long a caller blocks waiting for a permit
   */
  public KdfResourceBudget(int maxConcurrent, Duration maxWait) {
    this(maxConcurrent, maxWait, defaultMemoryBudget());
  }

  /**
   * Sensible default: 16 concurrent verifications, with up to 250&nbsp;ms
   * blocking on a permit before the limiter rejects, and at most
   * {@linkplain #defaultMemoryBudget() half of the heap} of KDF working
   * memory. On a 512&nbsp;MiB heap the modern profile therefore runs three
   * Argon2id derivations at a time instead of sixteen; on large heaps the
   * sixteen remain the binding bound.
   */
  public static KdfResourceBudget defaults() {
    return new KdfResourceBudget(DEFAULT_MAX_CONCURRENT, DEFAULT_MAX_WAIT, defaultMemoryBudget());
  }

  /**
   * Memory budget derived from the running JVM: half of
   * {@link Runtime#maxMemory()}, at least one {@linkplain #MEMORY_UNIT_BYTES
   * unit}. The other half stays for the rest of the application.
   *
   * @return the default memory budget in bytes
   * @since 00.84.30
   */
  public static long defaultMemoryBudget() {
    return Math.max(MEMORY_UNIT_BYTES, Runtime.getRuntime().maxMemory() / 2L);
  }

  /**
   * Number of {@linkplain #MEMORY_UNIT_BYTES memory units} the budget holds:
   * {@code ceil(maxMemoryBytes / 1 MiB)}, capped at {@link Integer#MAX_VALUE}.
   *
   * @return the units a limiter over this budget hands out
   * @since 00.84.30
   */
  public int totalMemoryUnits() {
    long units = Math.ceilDiv(maxMemoryBytes, MEMORY_UNIT_BYTES);
    return (int) Math.min(Integer.MAX_VALUE, units);
  }

  /**
   * Weight of one derivation with the given estimate:
   * {@code ceil(estimatedMemoryBytes x 1.25 / 1 MiB)}, at least one unit
   * and at most {@link #totalMemoryUnits()}.
   *
   * @param estimate the provider's estimate for the derivation
   * @return the memory units the derivation occupies
   * @since 00.84.30
   */
  public int memoryUnitsFor(ResourceEstimate estimate) {
    Objects.requireNonNull(estimate, "estimate");
    long bytes = estimate.estimatedMemoryBytes();
    // 1.25 x bytes, rounded up, saturating instead of overflowing
    long withOverhead = bytes > Long.MAX_VALUE / 2L
        ? Long.MAX_VALUE
        : bytes + Math.ceilDiv(bytes, 4L);
    long units = Math.ceilDiv(withOverhead, MEMORY_UNIT_BYTES);
    return (int) Math.clamp(units, 1L, totalMemoryUnits());
  }

  /**
   * How many derivations with the given estimate fit at the same time:
   * the smaller of {@code maxConcurrent} and the memory budget divided by
   * {@link #memoryUnitsFor(ResourceEstimate)}, at least one.
   *
   * @param estimate the provider's estimate for one derivation
   * @return the number of such derivations the budget runs concurrently
   * @since 00.84.30
   */
  public int concurrentRunsFor(ResourceEstimate estimate) {
    int byMemory = totalMemoryUnits() / memoryUnitsFor(estimate);
    return Math.max(1, Math.min(maxConcurrent, byMemory));
  }
}
