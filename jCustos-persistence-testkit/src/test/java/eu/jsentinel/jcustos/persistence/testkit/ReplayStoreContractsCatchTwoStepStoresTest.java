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
import eu.jsentinel.jcustos.oauth2.api.StateEntry;
import eu.jsentinel.jcustos.oauth2.api.StateStore;
import eu.jsentinel.jcustos.replay.api.JtiStore;
import eu.jsentinel.jcustos.replay.api.NonceStore;
import eu.jsentinel.jcustos.replay.api.ReplayError;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Proves that the race tests of {@link JtiStoreContract}, {@link NonceStoreContract} and
 * {@link StateStoreContract} recognise a store that decides in two steps (SL197): the stores below
 * are real and correct one request at a time - they read, then write or delete - and a short pause
 * between the two steps widens the window as the round trip of a shared store would. Each passes
 * the sequential cases of its contract and must fail the race.
 */
class ReplayStoreContractsCatchTwoStepStoresTest {

  @Test
  @DisplayName("SL197: a JtiStore with get-then-put passes the sequential cases and fails the race")
  void racyJtiStoreFailsTheRace() {
    JtiStoreContract contract = RacyJtiStore::new;
    assertDoesNotThrow(contract::secondRecordIsAReplay);
    assertDoesNotThrow(contract::jtisAreIndependent);
    assertDoesNotThrow(contract::expiredJtiMayBeRecordedAgain);
    assertDoesNotThrow(contract::longJtiIsRecorded);

    AssertionError failure = assertThrows(AssertionError.class,
        contract::concurrentRecordsSucceedOnce);
    assertTrue(failure.getMessage().contains("exactly one record of a jti succeeds"),
        failure.getMessage());
  }

  @Test
  @DisplayName("SL197: a NonceStore with get-then-remove passes the sequential cases and fails the race")
  void racyNonceStoreFailsTheRace() {
    NonceStoreContract contract = RacyNonceStore::new;
    assertDoesNotThrow(contract::consumeIsSingleUse);
    assertDoesNotThrow(contract::keysAreIndependent);
    assertDoesNotThrow(contract::expiredNonceIsNotReturned);
    assertDoesNotThrow(contract::bindReplaces);

    AssertionError failure = assertThrows(AssertionError.class,
        contract::concurrentConsumeObtainsOnce);
    assertTrue(failure.getMessage().contains("exactly one consumer obtains the nonce"),
        failure.getMessage());
  }

  @Test
  @DisplayName("SL197: a StateStore with get-then-remove passes the sequential cases and fails the race")
  void racyStateStoreFailsTheRace() {
    StateStoreContract contract = RacyStateStore::new;
    assertDoesNotThrow(contract::consumeIsSingleUse);
    assertDoesNotThrow(contract::statesAreIndependent);
    assertDoesNotThrow(contract::expiredEntryIsNotReturned);
    assertDoesNotThrow(contract::bindReplaces);
    assertDoesNotThrow(contract::clearRemovesEverything);

    AssertionError failure = assertThrows(AssertionError.class,
        contract::concurrentConsumeObtainsOnce);
    assertTrue(failure.getMessage().contains("exactly one callback obtains the entry"),
        failure.getMessage());
  }

  /** Expiring value of the two-step stores. */
  private record Bound<V>(V value, Instant expiresAt) {
  }

  /** {@code record} as a read, a pause and a write - the GET-then-SET of a shared store. */
  private static final class RacyJtiStore implements JtiStore {
    private final Map<String, Instant> seen = new ConcurrentHashMap<>();
    private final Clock clock;

    private RacyJtiStore(Clock clock) {
      this.clock = clock;
    }

    @Override
    public Result<Boolean, ReplayError> record(String jti, Instant expiresAt) {
      Instant existing = seen.get(jti);
      if (existing != null && existing.isAfter(clock.instant())) {
        return Result.failure(ReplayError.replayDetected());
      }
      pause();
      seen.put(jti, expiresAt);
      return Result.success(Boolean.TRUE);
    }
  }

  /** {@code consume} as a read, a pause and a delete. */
  private static final class RacyNonceStore implements NonceStore {
    private final Map<String, Bound<String>> bindings = new ConcurrentHashMap<>();
    private final Clock clock;

    private RacyNonceStore(Clock clock) {
      this.clock = clock;
    }

    @Override
    public void bind(String requestKey, String nonce, Duration ttl) {
      bindings.put(requestKey, new Bound<>(nonce, clock.instant().plus(ttl)));
    }

    @Override
    public Optional<String> consume(String requestKey) {
      Bound<String> bound = bindings.get(requestKey);
      pause();
      bindings.remove(requestKey);
      return Optional.ofNullable(bound)
          .filter(b -> b.expiresAt().isAfter(clock.instant()))
          .map(Bound::value);
    }
  }

  /** {@code consume} as a read, a pause and a delete. */
  private static final class RacyStateStore implements StateStore {
    private final Map<String, Bound<StateEntry>> entries = new ConcurrentHashMap<>();
    private final Clock clock;

    private RacyStateStore(Clock clock) {
      this.clock = clock;
    }

    @Override
    public void bind(String stateKey, StateEntry entry, Duration ttl) {
      entries.put(stateKey, new Bound<>(entry, clock.instant().plus(ttl)));
    }

    @Override
    public Optional<StateEntry> consume(String stateKey) {
      Bound<StateEntry> bound = entries.get(stateKey);
      pause();
      entries.remove(stateKey);
      return Optional.ofNullable(bound)
          .filter(b -> b.expiresAt().isAfter(clock.instant()))
          .map(Bound::value);
    }

    @Override
    public void clear() {
      entries.clear();
    }
  }

  private static void pause() {
    try {
      Thread.sleep(2);
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
    }
  }
}
