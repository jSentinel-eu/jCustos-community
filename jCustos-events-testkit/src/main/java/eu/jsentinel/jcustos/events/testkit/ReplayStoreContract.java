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
import eu.jsentinel.jcustos.events.api.EventEnvelopeId;
import eu.jsentinel.jcustos.events.replay.JCustosEventReplayStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Reusable contract for {@link JCustosEventReplayStore} implementations.
 * Implement {@link #newReplayStore()} to bind a concrete store under test.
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
}
