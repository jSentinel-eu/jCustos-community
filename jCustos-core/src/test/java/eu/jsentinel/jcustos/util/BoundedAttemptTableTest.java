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
package eu.jsentinel.jcustos.util;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** JS-SEC-122 (CWE-307, CWE-770): the bounded map behind the in-memory login throttles. */
@DisplayName("BoundedAttemptTable")
class BoundedAttemptTableTest {

  private static final Instant T0 = Instant.parse("2026-01-01T00:00:00Z");

  private final List<String> removed = new ArrayList<>();
  private final BoundedAttemptTable<String, String> table = new BoundedAttemptTable<>(3, removed::add);

  @Test
  @DisplayName("an expired entry is dropped by the next access, through the expiry index")
  void expiredEntriesAreDropped() {
    assertTrue(table.put("a", "A", T0.plusSeconds(10), null, T0));
    assertTrue(table.put("b", "B", T0.plusSeconds(20), null, T0));

    assertEquals("A", table.get("a", T0.plusSeconds(9)));
    assertNull(table.get("a", T0.plusSeconds(10)), "expiresAt is exclusive");
    assertEquals(1, table.size());
    assertEquals(List.of("a"), removed);

    assertNull(table.get("unrelated", T0.plusSeconds(20)), "any access sweeps");
    assertEquals(0, table.size());
  }

  @Test
  @DisplayName("at capacity the unprotected entry written longest ago makes room")
  void evictsLeastRecentlyWrittenUnprotectedEntry() {
    Instant far = T0.plusSeconds(3600);
    table.put("a", "A", far, null, T0);
    table.put("b", "B", far, null, T0);
    table.put("c", "C", far, null, T0);
    table.put("a", "A2", far, null, T0);   // rewritten: now the most recent

    assertTrue(table.put("d", "D", far, null, T0));

    assertEquals(3, table.size());
    assertNull(table.peek("b"), "b was written longest ago");
    assertEquals("A2", table.peek("a"));
    assertEquals(List.of("b"), removed);
  }

  @Test
  @DisplayName("a protected entry is never evicted; a table full of them refuses a new key")
  void protectedEntriesAreKeptAndNewKeysRefused() {
    Instant far = T0.plusSeconds(3600);
    table.put("a", "A", far, T0.plusSeconds(60), T0);
    table.put("b", "B", far, T0.plusSeconds(30), T0);
    table.put("c", "C", far, T0.plusSeconds(90), T0);

    assertFalse(table.put("d", "D", far, null, T0), "nothing may be evicted");
    assertEquals(3, table.size());
    assertNull(table.peek("d"));
    assertEquals(Optional.of(T0.plusSeconds(30)), table.earliestProtectionEnd());
    assertTrue(removed.isEmpty());

    assertTrue(table.put("a", "A2", far, T0.plusSeconds(60), T0), "a known key is always updated");

    // b's protection has run out: it is the one that makes room
    assertTrue(table.put("d", "D", far, null, T0.plusSeconds(30)));
    assertNull(table.peek("b"));
    assertEquals("A2", table.peek("a"));
    assertEquals("C", table.peek("c"));
    assertEquals(3, table.size());
  }

  @Test
  @DisplayName("hasRoomFor answers what put would do, without evicting anything")
  void hasRoomForMatchesPut() {
    Instant far = T0.plusSeconds(3600);
    assertTrue(table.hasRoomFor("x", T0), "an empty table has room");
    table.put("a", "A", far, T0.plusSeconds(60), T0);
    table.put("b", "B", far, T0.plusSeconds(30), T0);
    table.put("c", "C", far, null, T0);
    assertTrue(table.hasRoomFor("d", T0), "c is not protected and could make room");
    assertEquals(3, table.size(), "asking evicts nothing");
    assertTrue(removed.isEmpty());

    table.put("c", "C", far, T0.plusSeconds(90), T0);
    assertFalse(table.hasRoomFor("d", T0), "every entry is protected");
    assertFalse(table.put("d", "D", far, null, T0), "and put agrees");
    assertTrue(table.hasRoomFor("a", T0), "a known key always has room");
    assertTrue(table.hasRoomFor("d", T0.plusSeconds(30)), "b's protection has run out");
    assertEquals(3, table.size());
    assertTrue(table.put("d", "D", far, null, T0.plusSeconds(30)));
  }

  @Test
  @DisplayName("the size never exceeds the bound, whatever mix of entries arrives")
  void hardBound() {
    Instant far = T0.plusSeconds(3600);
    for (int i = 0; i < 200; i++) {
      Instant now = T0.plusSeconds(i);
      Instant protectedUntil = i % 3 == 0 ? now.plusSeconds(5) : null;
      table.put("k" + i, "v", i % 5 == 0 ? now.plusSeconds(2) : far, protectedUntil, now);
      assertTrue(table.size() <= 3, "size " + table.size() + " after " + i);
    }
  }

  @Test
  @DisplayName("remove tells the listener and forgets the key in every index")
  void removeForgetsTheKey() {
    Instant far = T0.plusSeconds(3600);
    table.put("a", "A", far, T0.plusSeconds(60), T0);
    table.remove("a");
    table.remove("never-there");

    assertEquals(0, table.size());
    assertEquals(List.of("a"), removed);
    assertTrue(table.earliestProtectionEnd().isEmpty());
  }

  @Test
  @DisplayName("SB07: forEachProtected visits only protected entries, soonest protection end first, and stops when asked")
  void forEachProtectedVisitsProtectedEntriesInOrder() {
    Instant far = T0.plusSeconds(3600);
    table.put("open", "O", far, null, T0);
    table.put("late", "L", far, T0.plusSeconds(90), T0);
    table.put("soon", "S", far, T0.plusSeconds(30), T0);

    List<String> visited = new ArrayList<>();
    table.forEachProtected((key, state) -> visited.add(key));
    assertEquals(List.of("soon", "late"), visited, "the unprotected entry is not visited");

    List<String> first = new ArrayList<>();
    table.forEachProtected((key, state) -> {
      first.add(key);
      return false;
    });
    assertEquals(List.of("soon"), first, "the visitor stops the walk");
  }

  @Test
  @DisplayName("SL012: entries marked retain-longer go only after every plain entry, the oldest plain one first")
  void retainedEntriesGoAfterPlainOnes() {
    Instant far = T0.plusSeconds(3600);
    List<String> evicted = new ArrayList<>();
    BoundedAttemptTable<String, String> marked = new BoundedAttemptTable<>(3, null,
        (key, state) -> evicted.add(key + "=" + state));
    marked.put("near", "N", far, null, true, T0);
    marked.put("plain-1", "P1", far, null, T0);
    marked.put("plain-2", "P2", far, null, T0);

    assertTrue(marked.put("plain-3", "P3", far, null, T0.plusSeconds(1)));
    assertTrue(marked.put("plain-4", "P4", far, null, T0.plusSeconds(2)));
    assertEquals(List.of("plain-1=P1", "plain-2=P2"), evicted, "the plain entries go, oldest first");
    assertEquals("N", marked.peek("near"), "the marked entry, although older, stays");
  }

  @Test
  @DisplayName("SL012: with only marked entries left the bound still holds - the oldest marked entry goes")
  void tableOfMarkedEntriesStillEvicts() {
    Instant far = T0.plusSeconds(3600);
    List<String> evicted = new ArrayList<>();
    BoundedAttemptTable<String, String> marked = new BoundedAttemptTable<>(2, null,
        (key, state) -> evicted.add(key));
    marked.put("a", "A", far, null, true, T0);
    marked.put("b", "B", far, null, true, T0);
    marked.put("a", "A2", far, null, true, T0.plusSeconds(1));

    assertTrue(marked.hasRoomFor("c", T0.plusSeconds(2)));
    assertTrue(marked.put("c", "C", far, null, T0.plusSeconds(2)));
    assertEquals(List.of("b"), evicted, "the marked entry written longest ago - a rewrite renews it");
    assertEquals(2, marked.size());
  }

  @Test
  @DisplayName("SL012: a protection that lapses returns the entry to its own class; expiry and removal are no evictions")
  void lapsedProtectionKeepsTheMarkAndExpiryIsNoEviction() {
    List<String> evicted = new ArrayList<>();
    BoundedAttemptTable<String, String> marked = new BoundedAttemptTable<>(2, null,
        (key, state) -> evicted.add(key));
    marked.put("locked", "L", T0.plusSeconds(3600), T0.plusSeconds(10), true, T0);
    marked.put("plain", "P", T0.plusSeconds(3600), null, T0.plusSeconds(1));

    assertTrue(marked.put("new", "X", T0.plusSeconds(3600), null, T0.plusSeconds(20)));
    assertEquals(List.of("plain"), evicted, "the lapsed lockout keeps its mark and stays");

    marked.remove("new");
    marked.put("short", "S", T0.plusSeconds(30), null, T0.plusSeconds(21));
    assertNull(marked.get("short", T0.plusSeconds(30)));
    assertEquals(List.of("plain"), evicted, "removal and expiry are not reported as evictions");
  }
}
