package eu.jsentinel.jcustos.events.store;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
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

import eu.jsentinel.jcustos.events.api.EventEnvelopeId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("InMemoryEnvelopeStore")
class InMemoryEnvelopeStoreTest {

  @Test
  @DisplayName("append assigns increasing cursor positions")
  void appendAssignsPositions() {
    InMemoryEnvelopeStore store = new InMemoryEnvelopeStore();
    assertEquals(1, store.append(StoreFixtures.envelope("a")).position());
    assertEquals(2, store.append(StoreFixtures.envelope("b")).position());
    assertEquals(2, store.count());
  }

  @Test
  @DisplayName("findAfter returns a stable-ordered page and supports resume")
  void findAfterResumes() {
    InMemoryEnvelopeStore store = new InMemoryEnvelopeStore();
    for (char c = 'a'; c <= 'e'; c++) {
      store.append(StoreFixtures.envelope(String.valueOf(c)));
    }
    List<StoredEnvelope> firstPage = store.findAfter(JCustosEventCursor.start(), 2);
    assertEquals(2, firstPage.size());
    assertEquals(EventEnvelopeId.of("a"), firstPage.get(0).envelope().envelopeId());
    assertEquals(EventEnvelopeId.of("b"), firstPage.get(1).envelope().envelopeId());

    JCustosEventCursor resume = firstPage.get(1).cursor();
    List<StoredEnvelope> secondPage = store.findAfter(resume, 10);
    assertEquals(3, secondPage.size());
    assertEquals(EventEnvelopeId.of("c"), secondPage.get(0).envelope().envelopeId());
    assertEquals(EventEnvelopeId.of("e"), secondPage.get(2).envelope().envelopeId());
  }

  @Test
  @DisplayName("findByEnvelopeId resolves a stored envelope or empty")
  void findByEnvelopeId() {
    InMemoryEnvelopeStore store = new InMemoryEnvelopeStore();
    store.append(StoreFixtures.envelope("x"));
    assertTrue(store.findByEnvelopeId(EventEnvelopeId.of("x")).isPresent());
    assertTrue(store.findByEnvelopeId(EventEnvelopeId.of("missing")).isEmpty());
  }

  @Test
  @DisplayName("SC147: a window keeps the newest envelopes with their original positions")
  void windowKeepsNewestWithPositions() {
    InMemoryEnvelopeStore store = new InMemoryEnvelopeStore(100);
    for (int i = 1; i <= 250; i++) {
      assertEquals(i, store.append(StoreFixtures.envelope("e" + i)).position());
    }
    assertEquals(100, store.count());
    assertEquals(150, store.evictedCount());
    assertEquals(JCustosEventCursor.at(150), store.retainedFrom());
    assertEquals(JCustosEventCursor.at(250), store.head());

    List<StoredEnvelope> fromStart = store.findAfter(JCustosEventCursor.start(), 2);
    assertEquals(151, fromStart.get(0).cursor().position());
    assertEquals(EventEnvelopeId.of("e151"), fromStart.get(0).envelope().envelopeId());

    List<StoredEnvelope> evictedCursor = store.findAfter(JCustosEventCursor.at(10), 5);
    assertEquals(151, evictedCursor.get(0).cursor().position(),
        "a cursor before the window reads from the oldest envelope held, not position 11");

    List<StoredEnvelope> tail = store.findAfter(JCustosEventCursor.at(240), 100);
    assertEquals(10, tail.size());
    assertEquals(241, tail.get(0).cursor().position());
    assertEquals(EventEnvelopeId.of("e250"), tail.get(9).envelope().envelopeId());
    assertTrue(store.findByEnvelopeId(EventEnvelopeId.of("e1")).isEmpty());
  }

  @Test
  @DisplayName("SC147: the window must hold at least one envelope")
  void windowMustBePositive() {
    assertThrows(IllegalArgumentException.class, () -> new InMemoryEnvelopeStore(0));
  }

  @Test
  @DisplayName("SC148: head of an unbounded store is its last position")
  void headOfUnboundedStore() {
    InMemoryEnvelopeStore store = new InMemoryEnvelopeStore();
    assertEquals(JCustosEventCursor.start(), store.head());
    store.append(StoreFixtures.envelope("a"));
    store.append(StoreFixtures.envelope("b"));
    store.append(StoreFixtures.envelope("c"));
    assertEquals(JCustosEventCursor.at(3), store.head());
    assertEquals(JCustosEventCursor.start(), store.retainedFrom());
    assertEquals(0, store.evictedCount());
  }
}
