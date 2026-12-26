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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.replay.api.JtiStore;
import eu.jsentinel.jcustos.replay.api.ReplayError;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Contract every {@link JtiStore} implementation must satisfy (SL197, CWE-362, CWE-693).
 *
 * <p>A {@code JtiStore} carries the single-use decision for DPoP proofs (RFC 9449 §11.1) and
 * back-channel logout tokens. On several nodes it is a shared store (JDBC, Redis), and a store
 * that implements {@code record} as a read followed by a write accepts one proof sent to two
 * nodes at once twice. The suite checks the sequential rules, the expiry of an entry and the race:
 * of many concurrent records of one {@code jti} exactly one succeeds.</p>
 *
 * <p>A binding implements {@link #newStore(Clock)}; the store must read the current time from
 * the clock it is given, so that the suite can let an entry expire without waiting.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
@DisplayName("JtiStore - contract")
public interface JtiStoreContract {

  /** Start of the suite's time. */
  Instant T0 = Instant.parse("2026-12-26T10:00:00Z");
  /** Lifetime of an entry in the suite. */
  Duration LIFETIME = Duration.ofMinutes(5);
  /** Concurrent callers of the race test. */
  int RACE_THREADS = 16;
  /** Rounds of the race test. */
  int RACE_ROUNDS = 25;

  /**
   * @param clock the time source the store must use to decide whether an entry has expired
   * @return a fresh, empty store with room for at least a few hundred entries
   */
  JtiStore newStore(Clock clock);

  private static boolean recorded(Result<Boolean, ReplayError> result) {
    return result.isSuccess();
  }

  @Test
  @DisplayName("SL197: the first record of a jti succeeds, the second within its lifetime is a replay")
  default void secondRecordIsAReplay() {
    SharedTime time = new SharedTime(T0);
    JtiStore store = newStore(time.node(Duration.ZERO));

    assertTrue(recorded(store.record("jti-1", T0.plus(LIFETIME))), "a new jti is recorded");
    Result<Boolean, ReplayError> second = store.record("jti-1", T0.plus(LIFETIME));
    assertTrue(second.isFailure(), "a jti recorded once must be refused as a replay");
    time.set(T0.plus(LIFETIME).minusSeconds(1));
    assertTrue(store.record("jti-1", T0.plus(LIFETIME)).isFailure(),
        "the jti stays a replay until its lifetime ends");
  }

  @Test
  @DisplayName("SL197: different jtis are independent, also when one is the prefix of the other")
  default void jtisAreIndependent() {
    JtiStore store = newStore(new SharedTime(T0).node(Duration.ZERO));

    assertTrue(recorded(store.record("jti", T0.plus(LIFETIME))));
    assertTrue(recorded(store.record("jti-2", T0.plus(LIFETIME))));
    assertTrue(recorded(store.record("JTI", T0.plus(LIFETIME))), "jtis are case-sensitive");
  }

  @Test
  @DisplayName("SL197: after its lifetime a jti may be recorded again")
  default void expiredJtiMayBeRecordedAgain() {
    SharedTime time = new SharedTime(T0);
    JtiStore store = newStore(time.node(Duration.ZERO));
    assertTrue(recorded(store.record("jti-1", T0.plus(LIFETIME))));

    time.set(T0.plus(LIFETIME).plusSeconds(1));

    assertTrue(recorded(store.record("jti-1", time.now().plus(LIFETIME))),
        "an expired entry no longer blocks the jti");
    assertTrue(store.record("jti-1", time.now().plus(LIFETIME)).isFailure(),
        "the new entry blocks it again");
  }

  @Test
  @DisplayName("SL197 / JS-SEC-148: a jti of several kilobytes is recorded and recognised, and differs from one with another last character")
  default void longJtiIsRecorded() {
    JtiStore store = newStore(new SharedTime(T0).node(Duration.ZERO));
    String longJti = "j".repeat(8 * 1024);

    assertTrue(recorded(store.record(longJti, T0.plus(LIFETIME))));
    assertTrue(store.record(longJti, T0.plus(LIFETIME)).isFailure());
    assertTrue(recorded(store.record(longJti.substring(1) + "k", T0.plus(LIFETIME))),
        "the store must not truncate the jti");
  }

  @Test
  @DisplayName("SL197 (CWE-362): of many concurrent records of one jti exactly one succeeds")
  default void concurrentRecordsSucceedOnce() throws Exception {
    for (int round = 0; round < RACE_ROUNDS; round++) {
      JtiStore store = newStore(new SharedTime(T0).node(Duration.ZERO));
      String jti = "race-" + round;
      List<Boolean> outcomes = ContractRace.run(RACE_THREADS,
          i -> () -> recorded(store.record(jti, T0.plus(LIFETIME))));
      long successes = outcomes.stream().filter(Boolean::booleanValue).count();
      assertEquals(1, successes, "round " + round
          + ": exactly one record of a jti succeeds - the store accepted one proof "
          + successes + " times");
    }
  }
}
