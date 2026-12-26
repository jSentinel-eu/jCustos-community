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
import eu.jsentinel.jcustos.replay.api.NonceStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Contract every {@link NonceStore} implementation must satisfy (SL197, CWE-362, CWE-693).
 *
 * <p>{@link NonceStore#consume} is single-use and checks the lifetime: it returns the bound
 * nonce once, never after its lifetime, and of many concurrent consumers of one request key
 * exactly one obtains it. A shared store that reads and then deletes lets a nonce be used twice.
 * A binding implements {@link #newStore(Clock)}; the store must read the current time from the
 * clock it is given.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
@DisplayName("NonceStore - contract")
public interface NonceStoreContract {

  /** Start of the suite's time. */
  Instant T0 = Instant.parse("2026-12-26T10:00:00Z");
  /** Lifetime of a binding in the suite. */
  Duration TTL = Duration.ofMinutes(5);
  /** Concurrent callers of the race test. */
  int RACE_THREADS = 16;
  /** Rounds of the race test. */
  int RACE_ROUNDS = 25;

  /**
   * @param clock the time source the store must use to decide whether a binding has expired
   * @return a fresh, empty store with room for at least a few hundred bindings
   */
  NonceStore newStore(Clock clock);

  @Test
  @DisplayName("SL197: consume returns the bound nonce once")
  default void consumeIsSingleUse() {
    NonceStore store = newStore(new SharedTime(T0).node(Duration.ZERO));
    store.bind("request-1", "nonce-1", TTL);

    assertEquals(Optional.of("nonce-1"), store.consume("request-1"));
    assertEquals(Optional.empty(), store.consume("request-1"), "a nonce is consumed once");
  }

  @Test
  @DisplayName("SL197: an unknown request key yields nothing, and keys are independent")
  default void keysAreIndependent() {
    NonceStore store = newStore(new SharedTime(T0).node(Duration.ZERO));
    store.bind("request-1", "nonce-1", TTL);
    store.bind("request-2", "nonce-2", TTL);

    assertEquals(Optional.empty(), store.consume("request-3"));
    assertEquals(Optional.of("nonce-2"), store.consume("request-2"));
    assertEquals(Optional.of("nonce-1"), store.consume("request-1"));
  }

  @Test
  @DisplayName("SL197: a nonce is not returned after its lifetime")
  default void expiredNonceIsNotReturned() {
    SharedTime time = new SharedTime(T0);
    NonceStore store = newStore(time.node(Duration.ZERO));
    store.bind("request-1", "nonce-1", TTL);
    store.bind("request-2", "nonce-2", TTL);

    time.set(T0.plus(TTL).minusSeconds(1));
    assertEquals(Optional.of("nonce-2"), store.consume("request-2"), "still within its lifetime");
    time.set(T0.plus(TTL).plusSeconds(1));
    assertEquals(Optional.empty(), store.consume("request-1"), "an expired nonce is not returned");
  }

  @Test
  @DisplayName("SL197: a new bind replaces the nonce of the request key")
  default void bindReplaces() {
    NonceStore store = newStore(new SharedTime(T0).node(Duration.ZERO));
    store.bind("request-1", "nonce-old", TTL);
    store.bind("request-1", "nonce-new", TTL);

    assertEquals(Optional.of("nonce-new"), store.consume("request-1"));
    assertEquals(Optional.empty(), store.consume("request-1"), "the old nonce is gone as well");
  }

  @Test
  @DisplayName("SL197 (CWE-362): of many concurrent consumers of one nonce exactly one obtains it")
  default void concurrentConsumeObtainsOnce() throws Exception {
    for (int round = 0; round < RACE_ROUNDS; round++) {
      NonceStore store = newStore(new SharedTime(T0).node(Duration.ZERO));
      String key = "race-" + round;
      store.bind(key, "nonce-" + round, TTL);
      List<Optional<String>> outcomes =
          ContractRace.run(RACE_THREADS, i -> () -> store.consume(key));
      long obtained = outcomes.stream().filter(Optional::isPresent).count();
      assertEquals(1, obtained, "round " + round
          + ": exactly one consumer obtains the nonce - it was handed out " + obtained + " times");
    }
  }
}
