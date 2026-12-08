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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB21 (CWE-400, CWE-770): the limiter weighs every permit with the memory
 * of the derivation it covers, so concurrent memory-hard derivations cannot
 * take more than {@link KdfResourceBudget#maxMemoryBytes()}. Until 00.84.30
 * the semaphore counted calls: four 64&nbsp;MiB estimates against a
 * 256&nbsp;MiB budget all passed.
 */
class MemoryWeightedKdfLimiterTest {

  private static final long MIB = 1024L * 1024L;
  private static final ResourceEstimate ARGON2_64_MIB = new ResourceEstimate(0L, 64L * MIB);

  private static SemaphoreKdfExecutionLimiter limiter(long budgetBytes) {
    return new SemaphoreKdfExecutionLimiter(
        new KdfResourceBudget(16, Duration.ofMillis(100), budgetBytes));
  }

  @Test
  @DisplayName("SB21: three 64 MiB derivations fit a 256 MiB budget, the fourth is refused within maxWait")
  void memoryBudgetBoundsConcurrentDerivations() {
    SemaphoreKdfExecutionLimiter limiter = limiter(256L * MIB);
    assertEquals(256, limiter.availableMemoryUnits());
    assertEquals(80, limiter.budget().memoryUnitsFor(ARGON2_64_MIB),
        "64 MiB plus a quarter for the working structures");

    List<KdfExecutionLimiter.Lease> leases = new ArrayList<>();
    for (int i = 0; i < 3; i++) {
      leases.add(limiter.acquire(ARGON2_64_MIB).orElseThrow(
          () -> new AssertionError("the first three derivations fit the budget")));
    }
    assertEquals(256 - 3 * 80, limiter.availableMemoryUnits());
    assertEquals(13, limiter.availablePermits(), "three slots taken, thirteen free");

    long start = System.nanoTime();
    Optional<KdfExecutionLimiter.Lease> fourth = limiter.acquire(ARGON2_64_MIB);
    long elapsedMillis = (System.nanoTime() - start) / 1_000_000L;
    assertTrue(fourth.isEmpty(), "a fourth 64 MiB derivation exceeds the memory budget");
    assertTrue(elapsedMillis >= 80L, "the refusal waits for maxWait (got " + elapsedMillis + " ms)");
    assertTrue(elapsedMillis < 2_000L, "the refusal does not block forever (got " + elapsedMillis + " ms)");
    assertEquals(13, limiter.availablePermits(),
        "a refused memory request hands its slot back - no permit leak");
    assertEquals(256 - 3 * 80, limiter.availableMemoryUnits());

    leases.removeFirst().close();
    KdfExecutionLimiter.Lease afterRelease = limiter.acquire(ARGON2_64_MIB).orElseThrow(
        () -> new AssertionError("a released derivation frees its memory for the next"));
    afterRelease.close();
    leases.forEach(KdfExecutionLimiter.Lease::close);
    assertEquals(16, limiter.availablePermits());
    assertEquals(256, limiter.availableMemoryUnits());
  }

  @Test
  @DisplayName("SB21: an unknown estimate and acquire() weigh one unit; close is idempotent")
  void unknownEstimateWeighsOneUnit() {
    SemaphoreKdfExecutionLimiter limiter = limiter(256L * MIB);
    KdfExecutionLimiter.Lease unknown = limiter.acquire(ResourceEstimate.UNKNOWN).orElseThrow();
    assertEquals(255, limiter.availableMemoryUnits());
    KdfExecutionLimiter.Lease plain = limiter.acquire().orElseThrow();
    assertEquals(254, limiter.availableMemoryUnits());
    unknown.close();
    unknown.close();
    plain.close();
    assertEquals(256, limiter.availableMemoryUnits());
    assertEquals(16, limiter.availablePermits());
  }

  @Test
  @DisplayName("SB21: an estimate above the whole budget is capped and runs alone instead of never")
  void oversizedEstimateRunsAlone() throws InterruptedException {
    SemaphoreKdfExecutionLimiter limiter = limiter(256L * MIB);
    ResourceEstimate oneGib = new ResourceEstimate(0L, 1024L * MIB);
    assertEquals(256, limiter.budget().memoryUnitsFor(oneGib));

    KdfExecutionLimiter.Lease alone = limiter.acquire(oneGib).orElseThrow(
        () -> new AssertionError("an oversized derivation runs when nothing else does"));
    assertEquals(0, limiter.availableMemoryUnits());
    assertTrue(limiter.acquire(ResourceEstimate.UNKNOWN).isEmpty(),
        "while it runs, nothing else fits");
    assertEquals(15, limiter.availablePermits(),
        "only the running derivation holds a slot; the refused one handed its slot back");

    // a smaller derivation that waits gets through as soon as the large one ends
    CountDownLatch waiting = new CountDownLatch(1);
    AtomicReference<Optional<KdfExecutionLimiter.Lease>> later = new AtomicReference<>();
    SemaphoreKdfExecutionLimiter patient = new SemaphoreKdfExecutionLimiter(
        new KdfResourceBudget(16, Duration.ofSeconds(5), 256L * MIB));
    KdfExecutionLimiter.Lease big = patient.acquire(oneGib).orElseThrow();
    Thread waiter = new Thread(() -> {
      waiting.countDown();
      later.set(patient.acquire(ARGON2_64_MIB));
    });
    waiter.start();
    assertTrue(waiting.await(2, TimeUnit.SECONDS));
    big.close();
    waiter.join(5_000L);
    assertTrue(later.get().isPresent(), "the waiting derivation is admitted after the release");
    later.get().get().close();
    alone.close();
  }

  @Test
  @DisplayName("SB21: the slot bound still applies to cheap derivations")
  void slotBoundStillApplies() {
    SemaphoreKdfExecutionLimiter limiter = new SemaphoreKdfExecutionLimiter(
        new KdfResourceBudget(2, Duration.ofMillis(20), 256L * MIB));
    KdfExecutionLimiter.Lease a = limiter.acquire(ResourceEstimate.UNKNOWN).orElseThrow();
    KdfExecutionLimiter.Lease b = limiter.acquire(ResourceEstimate.UNKNOWN).orElseThrow();
    assertTrue(limiter.acquire(ResourceEstimate.UNKNOWN).isEmpty());
    assertEquals(254, limiter.availableMemoryUnits(), "a refused slot takes no memory");
    a.close();
    b.close();
  }

  @Test
  @DisplayName("SB21: the default memory budget is half of the heap, also through the compatibility constructor")
  void defaultMemoryBudgetIsHalfTheHeap() {
    long halfHeap = Runtime.getRuntime().maxMemory() / 2L;
    assertEquals(halfHeap, KdfResourceBudget.defaultMemoryBudget());
    assertEquals(halfHeap, KdfResourceBudget.defaults().maxMemoryBytes());
    assertEquals(16, KdfResourceBudget.defaults().maxConcurrent());
    assertEquals(Duration.ofMillis(250), KdfResourceBudget.defaults().maxWait());
    assertEquals(halfHeap, new KdfResourceBudget(4, Duration.ofMillis(10)).maxMemoryBytes());
  }

  @Test
  @DisplayName("SB21: the memory budget must be positive")
  void memoryBudgetInvariant() {
    assertThrows(IllegalArgumentException.class,
        () -> new KdfResourceBudget(1, Duration.ZERO, 0L));
    assertThrows(IllegalArgumentException.class,
        () -> new KdfResourceBudget(1, Duration.ZERO, -1L));
  }

  @Test
  @DisplayName("SB21: the budget report says when memory, not maxConcurrent, binds")
  void budgetReport() {
    long heap = 512L * MIB;
    KdfBudgetReport smallHeap = new KdfBudgetReport(
        new KdfResourceBudget(16, Duration.ofMillis(250), heap / 2L), ARGON2_64_MIB, heap);
    assertEquals(80L * MIB, smallHeap.bytesPerRun());
    assertEquals(3, smallHeap.concurrentRuns());
    assertEquals(16L * 80L * MIB, smallHeap.requiredBytes());
    assertTrue(smallHeap.memoryBound());
    assertFalse(smallHeap.admitsMoreThanHalfHeap(), "the default budget protects the heap");
    assertTrue(smallHeap.exceedsBudgetOrHeap());

    long bigHeap = 8L * 1024L * MIB;
    KdfBudgetReport roomy = new KdfBudgetReport(
        new KdfResourceBudget(16, Duration.ofMillis(250), bigHeap / 2L), ARGON2_64_MIB, bigHeap);
    assertEquals(16, roomy.concurrentRuns());
    assertFalse(roomy.exceedsBudgetOrHeap());

    KdfBudgetReport budgetAboveHeap = new KdfBudgetReport(
        new KdfResourceBudget(16, Duration.ofMillis(250), 4L * 1024L * MIB), ARGON2_64_MIB, heap);
    assertFalse(budgetAboveHeap.memoryBound());
    assertTrue(budgetAboveHeap.admitsMoreThanHalfHeap(),
        "an explicit budget above half of the heap does not protect it");
    assertTrue(budgetAboveHeap.exceedsBudgetOrHeap());
  }
}
