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
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.store.JCustosEventCursor;
import eu.jsentinel.jcustos.events.store.JCustosEventEnvelopeStore;
import eu.jsentinel.jcustos.events.store.StoredEnvelope;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Reusable contract for {@link JCustosEventEnvelopeStore} implementations,
 * including the stable cursor ordering the SSE resume relies on.
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
@DisplayName("JCustosEventEnvelopeStore — contract")
public interface EnvelopeStoreContract {

  /**
   * Envelopes the window cases append (SC147); a multiple of the smallest
   * window the shipped persistent store accepts.
   */
  int WINDOW_CASE_APPENDS = 1_000;

  /** Window the window cases ask for (SC147). */
  int WINDOW_CASE_SIZE = 256;

  /** Tenant of the first origin in the same-id cases (RF13). */
  TenantId TENANT_ONE = TenantId.of("tenant-one");

  /** Producer of the first origin in the same-id cases (RF13). */
  EventProducerId PRODUCER_ONE = EventProducerId.of("producer-one");

  /** Tenant of the second origin in the same-id cases (RF13). */
  TenantId TENANT_TWO = TenantId.of("tenant-two");

  /** Producer of the second origin in the same-id cases (RF13). */
  EventProducerId PRODUCER_TWO = EventProducerId.of("producer-two");

  JCustosEventEnvelopeStore newEnvelopeStore();

  /**
   * A store that keeps a window of at least {@code maxEnvelopes} envelopes
   * (SC147). The default, {@code Optional.empty()}, marks the implementation as
   * having no window; the window cases are then skipped.
   *
   * @param maxEnvelopes the window asked for
   * @return a new windowed store, or {@code Optional.empty()} when none is supported
   * @since 00.87.00
   */
  default Optional<JCustosEventEnvelopeStore> newWindowedEnvelopeStore(int maxEnvelopes) {
    return Optional.empty();
  }

  @Test
  @DisplayName("append assigns increasing positions and count tracks them")
  default void appendAssignsPositions() {
    JCustosEventEnvelopeStore store = newEnvelopeStore();
    assertEquals(1, store.append(TestkitEnvelopes.envelope("a")).position());
    assertEquals(2, store.append(TestkitEnvelopes.envelope("b")).position());
    assertEquals(2, store.count());
  }

  @Test
  @DisplayName("findAfter returns a stable-ordered page and supports resume")
  default void findAfterResumes() {
    JCustosEventEnvelopeStore store = newEnvelopeStore();
    for (char c = 'a'; c <= 'e'; c++) {
      store.append(TestkitEnvelopes.envelope(String.valueOf(c)));
    }
    List<StoredEnvelope> first = store.findAfter(JCustosEventCursor.start(), 2);
    assertEquals(2, first.size());
    assertEquals(EventEnvelopeId.of("a"), first.get(0).envelope().envelopeId());

    List<StoredEnvelope> rest = store.findAfter(first.get(1).cursor(), 10);
    assertEquals(3, rest.size());
    assertEquals(EventEnvelopeId.of("c"), rest.get(0).envelope().envelopeId());
    assertEquals(EventEnvelopeId.of("e"), rest.get(2).envelope().envelopeId());
  }

  @Test
  @DisplayName("findByEnvelopeId resolves a stored envelope or empty")
  default void findByEnvelopeId() {
    JCustosEventEnvelopeStore store = newEnvelopeStore();
    store.append(TestkitEnvelopes.envelope("x"));
    assertTrue(store.findByEnvelopeId(EventEnvelopeId.of("x")).isPresent());
    assertTrue(store.findByEnvelopeId(EventEnvelopeId.of("missing")).isEmpty());
  }

  @Test
  @DisplayName("RF13: an id two origins stored resolves to the oldest one, and each origin to its own")
  default void sameIdFromTwoOrigins() {
    JCustosEventEnvelopeStore store = newEnvelopeStore();
    SignedJCustosEventEnvelope first = TestkitEnvelopes.envelope("x", TENANT_ONE, PRODUCER_ONE);
    SignedJCustosEventEnvelope second = TestkitEnvelopes.envelope("x", TENANT_TWO, PRODUCER_TWO);
    store.append(first);
    store.append(TestkitEnvelopes.envelope("y"));
    store.append(second);
    EventEnvelopeId id = EventEnvelopeId.of("x");

    assertEquals(Optional.of(first), store.findByEnvelopeId(id));
    assertEquals(Optional.of(first), store.findByEnvelopeId(TENANT_ONE, PRODUCER_ONE, id));
    assertEquals(Optional.of(second), store.findByEnvelopeId(TENANT_TWO, PRODUCER_TWO, id));
    assertTrue(store.findByEnvelopeId(TENANT_ONE, PRODUCER_TWO, id).isEmpty(),
        "the origin is tenant and producer together");
    assertTrue(store.findByEnvelopeId(TENANT_ONE, PRODUCER_ONE, EventEnvelopeId.of("missing"))
        .isEmpty());
  }

  @Test
  @DisplayName("RF13: dropping the oldest envelope of an id leaves the later one findable")
  default void windowKeepsLaterEnvelopeOfSameId() {
    Optional<JCustosEventEnvelopeStore> windowed = newWindowedEnvelopeStore(WINDOW_CASE_SIZE);
    assumeTrue(windowed.isPresent(), "the implementation offers no window");
    JCustosEventEnvelopeStore store = windowed.orElseThrow();
    SignedJCustosEventEnvelope second = TestkitEnvelopes.envelope("x", TENANT_TWO, PRODUCER_TWO);
    // The second envelope goes in while the first is still held — a store that drops whole
    // chunks of up to WINDOW_CASE_SIZE envelopes drops the first one only with a later append —
    // and the appends stop as soon as the window has dropped the first one.
    int secondPosition = 2 * WINDOW_CASE_SIZE - 12;
    store.append(TestkitEnvelopes.envelope("x", TENANT_ONE, PRODUCER_ONE));
    for (int i = 2; i < secondPosition; i++) {
      store.append(TestkitEnvelopes.envelope("f" + i));
    }
    assertEquals(secondPosition, store.append(second).position());
    for (int i = secondPosition + 1;
         store.retainedFrom().position() < 1 && i <= WINDOW_CASE_APPENDS; i++) {
      store.append(TestkitEnvelopes.envelope("f" + i));
    }
    assertTrue(store.retainedFrom().position() >= 1, "the window dropped the first envelope");
    assertTrue(store.retainedFrom().position() < secondPosition,
        "the window holds the second envelope");
    EventEnvelopeId id = EventEnvelopeId.of("x");

    assertEquals(Optional.of(second), store.findByEnvelopeId(id),
        "the id still resolves while one of its envelopes is held");
    assertEquals(Optional.of(second), store.findByEnvelopeId(TENANT_TWO, PRODUCER_TWO, id));
    assertTrue(store.findByEnvelopeId(TENANT_ONE, PRODUCER_ONE, id).isEmpty(),
        "the dropped envelope is gone");
  }

  @Test
  @DisplayName("JS-SEC-058: findAfter with a Long.MAX_VALUE cursor returns an empty page, not an overflow throw")
  default void findAfterOutOfRangeCursorIsEmpty() {
    JCustosEventEnvelopeStore store = newEnvelopeStore();
    store.append(TestkitEnvelopes.envelope("a"));
    // an at/after-end (here far-out-of-range) cursor must yield "nothing after it" rather than
    // throwing from the position+1 overflow.
    assertTrue(store.findAfter(JCustosEventCursor.at(Long.MAX_VALUE), 10).isEmpty());
  }

  @Test
  @DisplayName("SC148: head is the start for an empty store and the last position after appends")
  default void headTracksLastPosition() {
    JCustosEventEnvelopeStore store = newEnvelopeStore();
    assertEquals(JCustosEventCursor.start(), store.head());
    for (int i = 0; i < 3; i++) {
      store.append(TestkitEnvelopes.envelope("h" + i));
    }
    assertEquals(JCustosEventCursor.at(3), store.head());
  }

  @Test
  @DisplayName("SC147: a store without drops retains from the start")
  default void unboundedStoreRetainsFromStart() {
    JCustosEventEnvelopeStore store = newEnvelopeStore();
    store.append(TestkitEnvelopes.envelope("r"));
    assertEquals(JCustosEventCursor.start(), store.retainedFrom());
  }

  @Test
  @DisplayName("SC147: a windowed store drops its oldest envelopes and keeps the positions")
  default void windowKeepsPositions() {
    Optional<JCustosEventEnvelopeStore> windowed = newWindowedEnvelopeStore(WINDOW_CASE_SIZE);
    assumeTrue(windowed.isPresent(), "the implementation offers no window");
    JCustosEventEnvelopeStore store = windowed.orElseThrow();
    for (int i = 1; i <= WINDOW_CASE_APPENDS; i++) {
      assertEquals(i, store.append(TestkitEnvelopes.envelope("w" + i)).position());
    }
    long retainedFrom = store.retainedFrom().position();
    assertTrue(retainedFrom > 0, "the window dropped envelopes");
    assertEquals(WINDOW_CASE_APPENDS - retainedFrom, store.count());
    assertTrue(store.count() >= WINDOW_CASE_SIZE, "at least the window is held");
    assertEquals(JCustosEventCursor.at(WINDOW_CASE_APPENDS), store.head());

    List<StoredEnvelope> oldest = store.findAfter(JCustosEventCursor.start(), 3);
    assertEquals(retainedFrom + 1, oldest.get(0).cursor().position());
    assertEquals(EventEnvelopeId.of("w" + (retainedFrom + 1)),
        oldest.get(0).envelope().envelopeId());

    List<StoredEnvelope> dropped = store.findAfter(JCustosEventCursor.at(10), 1);
    assertEquals(retainedFrom + 1, dropped.get(0).cursor().position(),
        "a cursor in the dropped range reads from the oldest envelope held");

    List<StoredEnvelope> tail = store.findAfter(
        JCustosEventCursor.at(WINDOW_CASE_APPENDS - 10), 100);
    assertEquals(10, tail.size());
    assertEquals(WINDOW_CASE_APPENDS - 9, tail.get(0).cursor().position());
    assertEquals(EventEnvelopeId.of("w" + WINDOW_CASE_APPENDS),
        tail.get(9).envelope().envelopeId());
    assertTrue(store.findByEnvelopeId(EventEnvelopeId.of("w1")).isEmpty(),
        "a dropped envelope is gone");
    assertTrue(store.findByEnvelopeId(EventEnvelopeId.of("w" + WINDOW_CASE_APPENDS)).isPresent());
  }
}
