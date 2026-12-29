package eu.jsentinel.jcustos.events.testkit;

/*-
 * #%L
 * jCustos Events — Contract testkit
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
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

import eu.jsentinel.jcustos.events.store.DeadLetterId;
import eu.jsentinel.jcustos.events.store.InMemoryDeadLetterStore;
import eu.jsentinel.jcustos.events.store.JCustosEventDeadLetter;
import eu.jsentinel.jcustos.events.store.JCustosEventDeadLetterStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.opentest4j.TestAbortedException;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL157 (CWE-770): {@link DeadLetterStoreContract} catches a store without a
 * bound and a store whose {@code storeOrMerge} is not atomic. The faulty store
 * here is a real list-backed store, as a simple third-party table would be,
 * that inherits the non-atomic SPI default of {@code storeOrMerge}; no mocks.
 */
class DeadLetterStoreContractBoundTest {

  /**
   * An unbounded store over a list. Its {@code findOpen} lets the first two
   * callers wait for each other — the latency of a remote table, made
   * deterministic — so two concurrent default {@code storeOrMerge} calls both
   * see no open record. Each caller takes its snapshot before the rendezvous:
   * a later caller only passes the latch once both of the first two have read,
   * so no store can slip in between and hide the race (the snapshot used to be
   * taken after the rendezvous, which let the test pass by chance under load).
   */
  static final class ListDeadLetterStore implements JCustosEventDeadLetterStore {
    private final List<JCustosEventDeadLetter> records = new ArrayList<>();
    private final CountDownLatch firstReaders = new CountDownLatch(2);

    @Override
    public synchronized void store(JCustosEventDeadLetter deadLetter) {
      records.add(deadLetter);
    }

    @Override
    public List<JCustosEventDeadLetter> findOpen(int limit) {
      List<JCustosEventDeadLetter> snapshot;
      synchronized (this) {
        snapshot = List.copyOf(records.subList(0, Math.min(limit, records.size())));
      }
      firstReaders.countDown();
      try {
        firstReaders.await(5, TimeUnit.SECONDS);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
      }
      return snapshot;
    }

    @Override
    public synchronized void markResolved(DeadLetterId id) {
      records.removeIf(r -> r.id().equals(id));
    }
  }

  @Test
  @DisplayName("SL157: a binding that does not declare a bound fails the bound tests with a message naming the hook")
  void undeclaredBoundFails() {
    DeadLetterStoreContract contract = ListDeadLetterStore::new;

    AssertionError capacity = assertThrows(AssertionError.class,
        contract::capacityBoundsOpenRecords);
    assertTrue(capacity.getMessage().contains("newBoundedStore(int, long)"),
        capacity.getMessage());
    AssertionError bytes = assertThrows(AssertionError.class,
        contract::byteBudgetBoundsRetainedVolume);
    assertEquals(DeadLetterStoreBound.UNDECLARED, bytes.getMessage());

    // the store itself passes the tests that need no bound
    assertDoesNotThrow(contract::storeAndFindOpen);
    assertDoesNotThrow(contract::storeOrMergeKeepsDifferentRejectionsApart);
  }

  @Test
  @DisplayName("SL157: a binding that declares its store unbounded skips the bound tests with the named reason")
  void declaredUnboundedIsSkipped() {
    DeadLetterStoreContract contract = new DeadLetterStoreContract() {
      @Override
      public JCustosEventDeadLetterStore newDeadLetterStore() {
        return new ListDeadLetterStore();
      }

      @Override
      public Optional<JCustosEventDeadLetterStore> newBoundedStore(int maxOpenRecords,
          long maxRetainedBytes) {
        return Optional.empty();
      }
    };

    TestAbortedException skipped = assertThrows(TestAbortedException.class,
        contract::capacityBoundsOpenRecords);
    assertTrue(skipped.getMessage().contains(DeadLetterStoreBound.DECLARED_UNBOUNDED),
        skipped.getMessage());
    assertThrows(TestAbortedException.class, contract::byteBudgetBoundsRetainedVolume);
  }

  @Test
  @DisplayName("SL157: a hook that returns null fails instead of skipping")
  void nullFromTheHookFails() {
    DeadLetterStoreContract contract = new DeadLetterStoreContract() {
      @Override
      public JCustosEventDeadLetterStore newDeadLetterStore() {
        return new ListDeadLetterStore();
      }

      @Override
      public Optional<JCustosEventDeadLetterStore> newBoundedStore(int maxOpenRecords,
          long maxRetainedBytes) {
        return null;
      }
    };

    AssertionError failure = assertThrows(AssertionError.class,
        contract::capacityBoundsOpenRecords);
    assertTrue(failure.getMessage().contains("returned null"), failure.getMessage());
  }

  @Test
  @DisplayName("SL158: a store bounded only by the number of records fails the byte-budget test")
  void countOnlyBoundFailsTheByteBudget() {
    DeadLetterStoreContract contract = new DeadLetterStoreContract() {
      @Override
      public JCustosEventDeadLetterStore newDeadLetterStore() {
        return new InMemoryDeadLetterStore();
      }

      @Override
      public Optional<JCustosEventDeadLetterStore> newBoundedStore(int maxOpenRecords,
          long maxRetainedBytes) {
        // what the shipped store was before 00.87.00: the budget is ignored
        return Optional.of(new InMemoryDeadLetterStore(maxOpenRecords, Long.MAX_VALUE));
      }
    };

    assertDoesNotThrow(contract::capacityBoundsOpenRecords);
    AssertionError failure = assertThrows(AssertionError.class,
        contract::byteBudgetBoundsRetainedVolume);
    assertTrue(failure.getMessage().contains("byte budget"), failure.getMessage());
  }

  @Test
  @DisplayName("SL157: a store that inherits the non-atomic storeOrMerge default fails the contention test")
  void nonAtomicStoreOrMergeFailsTheContentionTest() {
    DeadLetterStoreContract contract = ListDeadLetterStore::new;

    AssertionError failure = assertThrows(AssertionError.class,
        contract::storeOrMergeIsAtomicUnderContention);
    assertTrue(failure.getMessage().contains("must look up and store in one atomic step"),
        failure.getMessage());
  }
}
