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
package eu.jsentinel.jcustos.persistence.testkit;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.oauth2.api.StateEntry;
import eu.jsentinel.jcustos.oauth2.api.StateStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Contract every {@link StateStore} implementation must satisfy (SL197, CWE-362, CWE-693).
 *
 * <p>The authorisation {@code state} is single-use: {@link StateStore#consume} removes the entry
 * atomically, so that a replayed callback is not processed twice. The suite checks that the
 * entry comes back unchanged and once, never after its lifetime, that a new bind replaces it,
 * that {@link StateStore#clear} removes every entry, and that of many concurrent callbacks with
 * one {@code state} exactly one obtains the entry. A binding implements {@link #newStore(Clock)};
 * the store must read the current time from the clock it is given.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
@DisplayName("StateStore - contract")
public interface StateStoreContract {

  /** Start of the suite's time. */
  Instant T0 = Instant.parse("2026-12-26T10:00:00Z");
  /** Lifetime of an entry in the suite. */
  Duration TTL = Duration.ofMinutes(10);
  /** Concurrent callers of the race test. */
  int RACE_THREADS = 16;
  /** Rounds of the race test. */
  int RACE_ROUNDS = 25;

  /**
   * @param clock the time source the store must use to decide whether an entry has expired
   * @return a fresh, empty store with room for at least a few hundred entries
   */
  StateStore newStore(Clock clock);

  /**
   * A synthetic entry.
   *
   * @param verifier the PKCE verifier that tells entries apart
   * @return the entry
   */
  default StateEntry entry(String verifier) {
    return new StateEntry(verifier, Optional.of("nonce-" + verifier),
        Optional.of(URI.create("https://app.example/after-login")),
        Map.of(StateEntry.EXTRA_EXPECTED_ISSUER, "https://idp.example"), T0);
  }

  @Test
  @DisplayName("SL197: consume returns the bound entry unchanged and once")
  default void consumeIsSingleUse() {
    StateStore store = newStore(new SharedTime(T0).node(Duration.ZERO));
    StateEntry entry = entry("verifier-1");
    store.bind("state-1", entry, TTL);

    StateEntry consumed = store.consume("state-1").orElseThrow();
    assertEquals(entry, consumed, "the entry comes back unchanged");
    assertEquals(entry.expectedIssuer(), consumed.expectedIssuer());
    assertEquals(Optional.empty(), store.consume("state-1"), "a state is consumed once");
  }

  @Test
  @DisplayName("SL197: an unknown state yields nothing, and states are independent")
  default void statesAreIndependent() {
    StateStore store = newStore(new SharedTime(T0).node(Duration.ZERO));
    store.bind("state-1", entry("verifier-1"), TTL);
    store.bind("state-2", entry("verifier-2"), TTL);

    assertEquals(Optional.empty(), store.consume("state-3"));
    assertEquals(Optional.of(entry("verifier-2")), store.consume("state-2"));
    assertEquals(Optional.of(entry("verifier-1")), store.consume("state-1"));
  }

  @Test
  @DisplayName("SL197: an entry is not returned after its lifetime")
  default void expiredEntryIsNotReturned() {
    SharedTime time = new SharedTime(T0);
    StateStore store = newStore(time.node(Duration.ZERO));
    store.bind("state-1", entry("verifier-1"), TTL);
    store.bind("state-2", entry("verifier-2"), TTL);

    time.set(T0.plus(TTL).minusSeconds(1));
    assertEquals(Optional.of(entry("verifier-2")), store.consume("state-2"));
    time.set(T0.plus(TTL).plusSeconds(1));
    assertEquals(Optional.empty(), store.consume("state-1"), "an expired state is not returned");
  }

  @Test
  @DisplayName("SL197: a new bind replaces the entry of the state")
  default void bindReplaces() {
    StateStore store = newStore(new SharedTime(T0).node(Duration.ZERO));
    store.bind("state-1", entry("verifier-old"), TTL);
    store.bind("state-1", entry("verifier-new"), TTL);

    assertEquals(Optional.of(entry("verifier-new")), store.consume("state-1"));
    assertEquals(Optional.empty(), store.consume("state-1"));
  }

  @Test
  @DisplayName("SL197: clear removes every entry")
  default void clearRemovesEverything() {
    StateStore store = newStore(new SharedTime(T0).node(Duration.ZERO));
    store.bind("state-1", entry("verifier-1"), TTL);
    store.bind("state-2", entry("verifier-2"), TTL);

    store.clear();

    assertEquals(Optional.empty(), store.consume("state-1"));
    assertEquals(Optional.empty(), store.consume("state-2"));
  }

  @Test
  @DisplayName("SL197 (CWE-362): of many concurrent callbacks with one state exactly one obtains the entry")
  default void concurrentConsumeObtainsOnce() throws Exception {
    for (int round = 0; round < RACE_ROUNDS; round++) {
      StateStore store = newStore(new SharedTime(T0).node(Duration.ZERO));
      String state = "race-" + round;
      store.bind(state, entry("verifier-" + round), TTL);
      List<Optional<StateEntry>> outcomes =
          ContractRace.run(RACE_THREADS, i -> () -> store.consume(state));
      long obtained = outcomes.stream().filter(Optional::isPresent).count();
      assertEquals(1, obtained, "round " + round
          + ": exactly one callback obtains the entry - it was handed out " + obtained + " times");
    }
  }
}
