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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventEnvelopeId;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.replay.JCustosEventReplayStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Reusable contract for {@link JCustosEventReplayStore} implementations.
 * Implement {@link #newReplayStore()} to bind a concrete store under test.
 *
 * <p>The contract is the acceptance test for what the SPI requires (SL165,
 * CWE-362, since 00.87.00): {@code markSeen} is atomic — under contention
 * exactly one caller marks an id ({@link #markSeenIsAtomicUnderContention()});
 * {@code null} arguments are refused; {@code purgeExpired} drops an entry whose
 * expiry is exactly {@code now} and keeps one a millisecond later; and the same
 * envelope id under another tenant or producer is another entry (SL164). Up to
 * 00.86.00 it held only two sequential checks, so a store that checks and
 * then writes (a GET followed by a SET, a SELECT followed by an INSERT without
 * a unique key) passed it although two concurrent consumers would both accept
 * the same envelope.
 *
 * <p>A store that is shared by several nodes or survives a restart returns
 * the second node's view from {@link #secondNodeStore} and the reopened store
 * from {@link #reopen}; without them the tests for those properties are
 * skipped, and the report names them as skipped.
 *
 * <p><strong>Both paths (RF12, since 00.87.00).</strong> Since SL164 the
 * publish and consume pipelines call only the methods with tenant and
 * producer, and a store may override them with a composite key. The
 * contention, second-node, restart and {@code forget} checks therefore run
 * twice: once over the methods with a bare id, and once over the scoped
 * overloads with a fixed origin (the tests named {@code scoped...}). Until RF12 they ran
 * over the bare methods only, so a store whose scoped {@code markSeen}
 * checked and then wrote, or kept its scoped marks in a cache that a restart
 * drops, passed the contract although the path the pipelines use was neither
 * atomic nor durable.
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
@DisplayName("JCustosEventReplayStore — contract")
public interface ReplayStoreContract {

  JCustosEventReplayStore newReplayStore();

  /**
   * Whether the store under test takes marks back
   * ({@link JCustosEventReplayStore#forget}, SC028). The shipped stores do;
   * a store that keeps the {@code default} overrides this with {@code false},
   * and the contract then checks that {@code forget} changes nothing.
   *
   * @return {@code true} when {@code forget} removes a mark
   * @since 00.87.00
   */
  default boolean supportsForget() {
    return true;
  }

  /**
   * Base of the expiries in the {@code forget} checks: later than any wall clock the
   * contract runs under, because a store may drop marks that are expired by the wall
   * clock on its write path (SC027) — which would hide what {@code forget} did.
   */
  private static Instant futureOfTheWallClock() {
    return Instant.parse("2099-01-01T00:00:00Z");
  }

  /** Tenant of the scoped checks (RF12). */
  private static TenantId contractTenant() {
    return TenantId.of("acme");
  }

  /** Producer of the scoped checks (RF12). */
  private static EventProducerId contractProducer() {
    return EventProducerId.of("vaadin-client");
  }

  /**
   * The store of a second node over the same backing data as {@code store},
   * built as a second node would build it (SL165). The default answers
   * {@link Optional#empty()}: the store has no second node, and the two-node
   * tests are skipped.
   *
   * @param store the store of the first node, as {@link #newReplayStore()}
   *     returned it
   * @return the store of the second node, or empty
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default Optional<JCustosEventReplayStore> secondNodeStore(JCustosEventReplayStore store) {
    return Optional.empty();
  }

  /**
   * Simulates a restart (SL165): a store backed by durable storage closes
   * {@code store} and returns a new instance over the same storage. The
   * default answers {@link Optional#empty()}: the store lives as long as its
   * process, and the restart test is skipped.
   *
   * @param store the store the test wrote to
   * @return the store after the restart, or empty
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default Optional<JCustosEventReplayStore> reopen(JCustosEventReplayStore store) {
    return Optional.empty();
  }

  /**
   * Threads of the contention tests.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  int CONTENTION_THREADS = 32;

  /**
   * Rounds of the contention tests, each with a fresh id.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  int CONTENTION_ROUNDS = 8;

  /**
   * Lets {@code CONTENTION_THREADS} callers mark the same id at once, spread
   * over {@code stores}, and counts the callers that won. {@code mark} is the
   * call each caller makes on its store: the bare or the scoped
   * {@code markSeen} (RF12).
   */
  private static int concurrentWinners(List<JCustosEventReplayStore> stores,
      Predicate<JCustosEventReplayStore> mark) throws Exception {
    ExecutorService pool = Executors.newFixedThreadPool(CONTENTION_THREADS);
    try {
      CountDownLatch ready = new CountDownLatch(CONTENTION_THREADS);
      CountDownLatch start = new CountDownLatch(1);
      List<Future<Boolean>> outcomes = new ArrayList<>();
      for (int i = 0; i < CONTENTION_THREADS; i++) {
        JCustosEventReplayStore store = stores.get(i % stores.size());
        Callable<Boolean> caller = () -> {
          ready.countDown();
          start.await();
          return mark.test(store);
        };
        outcomes.add(pool.submit(caller));
      }
      assertTrue(ready.await(10, TimeUnit.SECONDS), "callers did not start");
      start.countDown();
      int winners = 0;
      for (Future<Boolean> outcome : outcomes) {
        if (outcome.get(30, TimeUnit.SECONDS)) {
          winners++;
        }
      }
      return winners;
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  @DisplayName("markSeen accepts an envelope once, then reports replay")
  default void firstSeenThenReplay() {
    JCustosEventReplayStore store = newReplayStore();
    EventEnvelopeId id = EventEnvelopeId.of("env-1");
    Instant expires = TestkitEnvelopes.AT.plusSeconds(300);
    assertTrue(store.markSeen(id, expires));
    assertFalse(store.markSeen(id, expires));
    assertTrue(store.hasSeen(id));
  }

  @Test
  @DisplayName("purgeExpired drops entries at or before now")
  default void purgeExpired() {
    JCustosEventReplayStore store = newReplayStore();
    store.markSeen(EventEnvelopeId.of("old"), TestkitEnvelopes.AT.plusSeconds(10));
    store.markSeen(EventEnvelopeId.of("new"), TestkitEnvelopes.AT.plusSeconds(1000));
    store.purgeExpired(TestkitEnvelopes.AT.plusSeconds(100));
    assertFalse(store.hasSeen(EventEnvelopeId.of("old")));
    assertTrue(store.hasSeen(EventEnvelopeId.of("new")));
  }

  @Test
  @DisplayName("SC028: forget takes a mark back, so the envelope is accepted again")
  default void forgetRemovesMark() {
    JCustosEventReplayStore store = newReplayStore();
    EventEnvelopeId id = EventEnvelopeId.of("env-forget");
    Instant expires = futureOfTheWallClock().plusSeconds(300);
    store.markSeen(id, expires);
    store.markSeen(EventEnvelopeId.of("env-other"), expires);

    if (!supportsForget()) {
      assertFalse(store.forget(id), "a store without forget must answer false");
      assertTrue(store.hasSeen(id), "and keep the mark");
      return;
    }
    assertTrue(store.forget(id));
    assertFalse(store.hasSeen(id));
    assertTrue(store.hasSeen(EventEnvelopeId.of("env-other")), "other marks stay");
    assertTrue(store.markSeen(id, expires), "the id can be marked again");
    assertFalse(store.markSeen(id, expires));
  }

  @Test
  @DisplayName("SC028: forget of an id that was never marked answers false and changes nothing")
  default void forgetUnknownIdReturnsFalse() {
    JCustosEventReplayStore store = newReplayStore();
    store.markSeen(EventEnvelopeId.of("env-kept"), futureOfTheWallClock().plusSeconds(300));

    assertFalse(store.forget(EventEnvelopeId.of("env-unknown")));
    assertTrue(store.hasSeen(EventEnvelopeId.of("env-kept")));
  }

  @Test
  @DisplayName("SC028: a forgotten mark is gone from the expiry bookkeeping as well")
  default void forgottenMarkIsNotPurgedLater() {
    JCustosEventReplayStore store = newReplayStore();
    EventEnvelopeId id = EventEnvelopeId.of("env-purge");
    store.markSeen(id, futureOfTheWallClock().plusSeconds(10));
    if (!supportsForget()) {
      return;
    }
    assertTrue(store.forget(id));
    // marked again with a later expiry: a purge between the two expiries must keep it
    assertTrue(store.markSeen(id, futureOfTheWallClock().plusSeconds(1000)));
    store.purgeExpired(futureOfTheWallClock().plusSeconds(100));
    assertTrue(store.hasSeen(id), "the purge must not act on the forgotten first mark");
  }

  @Test
  @DisplayName("SL165: under contention exactly one markSeen of an id succeeds, every round")
  default void markSeenIsAtomicUnderContention() throws Exception {
    JCustosEventReplayStore store = newReplayStore();
    Instant expires = futureOfTheWallClock().plusSeconds(300);
    for (int round = 0; round < CONTENTION_ROUNDS; round++) {
      EventEnvelopeId id = EventEnvelopeId.of("env-contended-" + round);
      int winners = concurrentWinners(List.of(store), s -> s.markSeen(id, expires));
      assertEquals(1, winners, "round " + round + ": exactly one markSeen of an envelope id"
          + " succeeds - markSeen must check and mark in one atomic step");
      assertTrue(store.hasSeen(id), "round " + round + ": the id is seen afterwards");
    }
  }

  @Test
  @DisplayName("SL165: null arguments are refused with NullPointerException")
  default void nullArgumentsAreRefused() {
    JCustosEventReplayStore store = newReplayStore();
    Instant expires = futureOfTheWallClock();
    assertThrows(NullPointerException.class, () -> store.markSeen(null, expires));
    assertThrows(NullPointerException.class,
        () -> store.markSeen(EventEnvelopeId.of("env-null"), null));
    assertThrows(NullPointerException.class, () -> store.hasSeen(null));
    assertThrows(NullPointerException.class, () -> store.purgeExpired(null));
    assertFalse(store.hasSeen(EventEnvelopeId.of("env-null")), "a refused call marks nothing");
  }

  @Test
  @DisplayName("SL165: purgeExpired drops an entry expiring exactly now and keeps one a millisecond later")
  default void purgeExpiredAtTheBoundary() {
    JCustosEventReplayStore store = newReplayStore();
    Instant now = futureOfTheWallClock();
    EventEnvelopeId atNow = EventEnvelopeId.of("env-at-now");
    EventEnvelopeId justLater = EventEnvelopeId.of("env-just-later");
    store.markSeen(atNow, now);
    // a millisecond: the finest step a store that keeps epoch milliseconds tells apart
    store.markSeen(justLater, now.plus(Duration.ofMillis(1)));
    store.purgeExpired(now);
    assertFalse(store.hasSeen(atNow), "an expiry at now is expired");
    assertTrue(store.hasSeen(justLater), "an expiry after now is kept");
  }

  @Test
  @DisplayName("SL164: the same envelope id of another tenant or producer is another entry")
  default void envelopeIdsAreScopedToTheirOrigin() {
    JCustosEventReplayStore store = newReplayStore();
    EventEnvelopeId id = EventEnvelopeId.of("env-shared-id");
    TenantId acme = TenantId.of("acme");
    TenantId globex = TenantId.of("globex");
    EventProducerId rest = EventProducerId.of("rest-service");
    EventProducerId ui = EventProducerId.of("vaadin-client");
    Instant expires = futureOfTheWallClock().plusSeconds(300);

    assertTrue(store.markSeen(acme, ui, id, expires));
    assertFalse(store.hasSeen(acme, rest, id), "another producer's envelope is not seen");
    assertFalse(store.hasSeen(globex, ui, id), "another tenant's envelope is not seen");
    assertTrue(store.markSeen(acme, rest, id, expires));
    assertTrue(store.markSeen(globex, ui, id, expires));
    assertFalse(store.markSeen(acme, ui, id, expires), "the same origin is a replay");
    assertTrue(store.hasSeen(acme, ui, id));
  }

  @Test
  @DisplayName("SL164: a mark of 00.86.00 (bare id) is still seen under every origin; a scoped mark is no bare one")
  default void legacyBareMarksAreSeenScopedMarksAreNot() {
    JCustosEventReplayStore store = newReplayStore();
    TenantId acme = TenantId.of("acme");
    EventProducerId ui = EventProducerId.of("vaadin-client");
    EventProducerId rest = EventProducerId.of("rest-service");
    Instant expires = futureOfTheWallClock().plusSeconds(300);

    // what a consumer of 00.86.00 left in a persistent store
    EventEnvelopeId legacy = EventEnvelopeId.of("env-consumed-by-00.86");
    assertTrue(store.markSeen(legacy, expires));
    assertTrue(store.hasSeen(acme, ui, legacy),
        "an envelope consumed before the upgrade must stay a replay after it");
    assertTrue(store.hasSeen(acme, rest, legacy));

    // the pipelines of 00.87.00 write scoped marks only, so no producer can
    // occupy a bare id that the fallback above would find for every origin
    EventEnvelopeId scoped = EventEnvelopeId.of("env-marked-by-00.87");
    assertTrue(store.markSeen(acme, ui, scoped, expires));
    assertFalse(store.hasSeen(scoped), "a scoped mark must not be a bare mark");
    assertFalse(store.hasSeen(acme, rest, scoped));
  }

  @Test
  @DisplayName("SL165: a mark set on one node is seen on the second, and only one node wins a race")
  default void secondNodeSeesTheMarkAndRacesAtomically() throws Exception {
    JCustosEventReplayStore store = newReplayStore();
    Optional<JCustosEventReplayStore> second = secondNodeStore(store);
    assumeTrue(second.isPresent(), "this store declares no second node (secondNodeStore)");
    JCustosEventReplayStore other = second.get();
    Instant expires = futureOfTheWallClock().plusSeconds(300);

    EventEnvelopeId id = EventEnvelopeId.of("env-two-nodes");
    assertTrue(store.markSeen(id, expires));
    assertTrue(other.hasSeen(id), "the second node sees the mark of the first");
    assertFalse(other.markSeen(id, expires), "the second node refuses the replay");
    for (int round = 0; round < CONTENTION_ROUNDS; round++) {
      EventEnvelopeId contended = EventEnvelopeId.of("env-two-nodes-contended-" + round);
      assertEquals(1, concurrentWinners(List.of(store, other),
              s -> s.markSeen(contended, expires)),
          "round " + round + ": exactly one markSeen over both nodes succeeds");
    }
  }

  @Test
  @DisplayName("SL165: a mark survives a restart of the store")
  default void markSurvivesReopen() {
    JCustosEventReplayStore store = newReplayStore();
    EventEnvelopeId id = EventEnvelopeId.of("env-durable");
    Instant expires = futureOfTheWallClock().plusSeconds(300);
    assertTrue(store.markSeen(id, expires));
    Optional<JCustosEventReplayStore> reopened = reopen(store);
    assumeTrue(reopened.isPresent(), "this store declares no restart (reopen)");
    JCustosEventReplayStore after = reopened.get();
    assertNotSame(store, after, "reopen must return a new instance over the same storage");
    assertTrue(after.hasSeen(id), "the mark is kept across the restart");
    assertFalse(after.markSeen(id, expires), "the envelope is still a replay after the restart");
  }

  @Test
  @DisplayName("RF12: under contention exactly one scoped markSeen of an origin and id succeeds, every round")
  default void scopedMarkSeenIsAtomicUnderContention() throws Exception {
    JCustosEventReplayStore store = newReplayStore();
    TenantId tenant = contractTenant();
    EventProducerId producer = contractProducer();
    Instant expires = futureOfTheWallClock().plusSeconds(300);
    for (int round = 0; round < CONTENTION_ROUNDS; round++) {
      EventEnvelopeId id = EventEnvelopeId.of("env-scoped-contended-" + round);
      int winners = concurrentWinners(List.of(store),
          s -> s.markSeen(tenant, producer, id, expires));
      assertEquals(1, winners, "round " + round + ": exactly one scoped markSeen of an envelope"
          + " id succeeds - markSeen with tenant and producer, which the pipelines call,"
          + " must check and mark in one atomic step");
      assertTrue(store.hasSeen(tenant, producer, id),
          "round " + round + ": the id is seen under its origin afterwards");
    }
  }

  @Test
  @DisplayName("RF12: scoped forget takes back the mark of one origin only, so it is accepted again")
  default void scopedForgetRemovesOnlyThatOrigin() {
    JCustosEventReplayStore store = newReplayStore();
    TenantId acme = contractTenant();
    TenantId globex = TenantId.of("globex");
    EventProducerId ui = contractProducer();
    EventProducerId rest = EventProducerId.of("rest-service");
    EventEnvelopeId id = EventEnvelopeId.of("env-scoped-forget");
    Instant expires = futureOfTheWallClock().plusSeconds(300);
    assertTrue(store.markSeen(acme, ui, id, expires));
    assertTrue(store.markSeen(acme, rest, id, expires));
    assertTrue(store.markSeen(globex, ui, id, expires));

    if (!supportsForget()) {
      assertFalse(store.forget(acme, ui, id), "a store without forget must answer false");
      assertTrue(store.hasSeen(acme, ui, id), "and keep the scoped mark");
      return;
    }
    assertTrue(store.forget(acme, ui, id));
    assertFalse(store.hasSeen(acme, ui, id), "the scoped mark is gone");
    assertTrue(store.hasSeen(acme, rest, id), "the mark of another producer stays");
    assertTrue(store.hasSeen(globex, ui, id), "the mark of another tenant stays");
    assertTrue(store.markSeen(acme, ui, id, expires),
        "the id can be marked again under its origin");
    assertFalse(store.markSeen(acme, ui, id, expires));
  }

  @Test
  @DisplayName("RF12: scoped forget of an origin and id that were never marked answers false and changes nothing")
  default void scopedForgetUnknownReturnsFalse() {
    JCustosEventReplayStore store = newReplayStore();
    TenantId tenant = contractTenant();
    EventProducerId producer = contractProducer();
    EventEnvelopeId kept = EventEnvelopeId.of("env-scoped-kept");
    assertTrue(store.markSeen(tenant, producer, kept, futureOfTheWallClock().plusSeconds(300)));

    assertFalse(store.forget(tenant, producer, EventEnvelopeId.of("env-scoped-unknown")));
    assertFalse(store.forget(tenant, EventProducerId.of("rest-service"), kept),
        "the id was never marked under another producer");
    assertTrue(store.hasSeen(tenant, producer, kept));
  }

  @Test
  @DisplayName("RF12: a forgotten scoped mark is gone from the expiry bookkeeping as well")
  default void scopedForgottenMarkIsNotPurgedLater() {
    JCustosEventReplayStore store = newReplayStore();
    TenantId tenant = contractTenant();
    EventProducerId producer = contractProducer();
    EventEnvelopeId id = EventEnvelopeId.of("env-scoped-purge");
    assertTrue(store.markSeen(tenant, producer, id, futureOfTheWallClock().plusSeconds(10)));
    if (!supportsForget()) {
      return;
    }
    assertTrue(store.forget(tenant, producer, id));
    // marked again with a later expiry: a purge between the two expiries must keep it
    assertTrue(store.markSeen(tenant, producer, id, futureOfTheWallClock().plusSeconds(1000)));
    store.purgeExpired(futureOfTheWallClock().plusSeconds(100));
    assertTrue(store.hasSeen(tenant, producer, id),
        "the purge must not act on the forgotten first scoped mark");
  }

  @Test
  @DisplayName("RF12: a scoped mark set on one node is seen on the second, and only one node wins a scoped race")
  default void scopedMarkIsSeenOnTheSecondNodeAndRacesAtomically() throws Exception {
    JCustosEventReplayStore store = newReplayStore();
    Optional<JCustosEventReplayStore> second = secondNodeStore(store);
    assumeTrue(second.isPresent(), "this store declares no second node (secondNodeStore)");
    JCustosEventReplayStore other = second.get();
    TenantId tenant = contractTenant();
    EventProducerId producer = contractProducer();
    Instant expires = futureOfTheWallClock().plusSeconds(300);

    EventEnvelopeId id = EventEnvelopeId.of("env-scoped-two-nodes");
    assertTrue(store.markSeen(tenant, producer, id, expires));
    assertTrue(other.hasSeen(tenant, producer, id),
        "the second node sees the scoped mark of the first");
    assertFalse(other.markSeen(tenant, producer, id, expires),
        "the second node refuses the scoped replay");
    for (int round = 0; round < CONTENTION_ROUNDS; round++) {
      EventEnvelopeId contended = EventEnvelopeId.of("env-scoped-two-nodes-contended-" + round);
      assertEquals(1, concurrentWinners(List.of(store, other),
              s -> s.markSeen(tenant, producer, contended, expires)),
          "round " + round + ": exactly one scoped markSeen over both nodes succeeds");
    }
  }

  @Test
  @DisplayName("RF12: a scoped mark survives a restart of the store")
  default void scopedMarkSurvivesReopen() {
    JCustosEventReplayStore store = newReplayStore();
    TenantId tenant = contractTenant();
    EventProducerId producer = contractProducer();
    EventEnvelopeId id = EventEnvelopeId.of("env-scoped-durable");
    Instant expires = futureOfTheWallClock().plusSeconds(300);
    assertTrue(store.markSeen(tenant, producer, id, expires));
    Optional<JCustosEventReplayStore> reopened = reopen(store);
    assumeTrue(reopened.isPresent(), "this store declares no restart (reopen)");
    JCustosEventReplayStore after = reopened.get();
    assertNotSame(store, after, "reopen must return a new instance over the same storage");
    assertTrue(after.hasSeen(tenant, producer, id),
        "the scoped mark is kept across the restart");
    assertFalse(after.markSeen(tenant, producer, id, expires),
        "the envelope is still a replay under its origin after the restart");
  }
}
