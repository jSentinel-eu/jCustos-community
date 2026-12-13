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
import eu.jsentinel.jcustos.credential.reset.InMemoryResetTokenStore;
import eu.jsentinel.jcustos.credential.reset.ResetTokenCapacityExceeded;
import eu.jsentinel.jcustos.credential.reset.ResetTokenRecord;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStatus;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStore;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStores;
import eu.jsentinel.jcustos.credential.reset.ResetTokenUpdateResult;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Proves that the redemption cases of {@link ResetTokenStoreContract} recognise a store that
 * keeps the non-atomic default of {@link ResetTokenStore#consumeRetiringOpenTokens(String)}
 * (ER07-B): the store below forwards everything to {@link InMemoryResetTokenStore} - issuing
 * stays atomic - but not {@code consumeRetiringOpenTokens}, so the interface default claims the
 * link and retires the siblings in a second step. A short pause after the claim widens the
 * window a second redemption can fall into, as the slower round trip of a database would. The
 * store passes the sequential cases and must fail both races.
 */
class ResetTokenStoreContractCatchesTwoStepConsumeTest {

  private static ResetTokenStoreContract contract() {
    return maxEntries -> new TwoStepConsumeStore(
        new InMemoryResetTokenStore(maxEntries, Clock.systemUTC()));
  }

  @Test
  @DisplayName("the store keeps a default, and isAtomic says so")
  void isAtomicRecognisesTheDefault() {
    assertFalse(ResetTokenStores.isAtomic(contract().newStore(10)));
    assertTrue(ResetTokenStores.isAtomic(new InMemoryResetTokenStore()));
  }

  @Test
  @DisplayName("a store that claims and retires in two steps passes the sequential cases")
  void twoStepStorePassesTheSequentialCases() {
    ResetTokenStoreContract contract = contract();
    assertDoesNotThrow(contract::consumeRetiresTheAccountsOpenTokens);
    assertDoesNotThrow(contract::consumeRefusesALinkThatIsNotOpen);
  }

  @Test
  @DisplayName("a store that claims and retires in two steps fails the sibling race")
  void twoStepStoreFailsTheSiblingRace() {
    AssertionError failure = assertThrows(AssertionError.class,
        contract()::concurrentRedemptionsOfSiblingsConsumeOnce);
    assertTrue(failure.getMessage().contains("exactly one sibling is redeemed"),
        failure.getMessage());
  }

  @Test
  @DisplayName("a store that claims and retires in two steps fails the redemption-and-request race")
  void twoStepStoreFailsTheMixedRace() {
    AssertionError failure = assertThrows(AssertionError.class,
        contract()::concurrentRedemptionsAndRequestsConsumeAtMostOne);
    assertTrue(failure.getMessage().contains("at most one link is redeemed"),
        failure.getMessage());
  }

  /**
   * A real store over the in-memory store that keeps the interface default of
   * {@code consumeRetiringOpenTokens}.
   */
  private static final class TwoStepConsumeStore implements ResetTokenStore {

    private final InMemoryResetTokenStore inner;

    private TwoStepConsumeStore(InMemoryResetTokenStore inner) {
      this.inner = inner;
    }

    @Override
    public void save(ResetTokenRecord record) {
      inner.save(record);
    }

    @Override
    public Optional<ResetTokenRecord> findBySelector(String selector) {
      return inner.findBySelector(selector);
    }

    @Override
    public List<ResetTokenRecord> findByUsername(String username) {
      return inner.findByUsername(username);
    }

    @Override
    public ResetTokenUpdateResult markConsumedIfCurrent(String selector,
                                                        ResetTokenStatus expectedStatus) {
      ResetTokenUpdateResult result = inner.markConsumedIfCurrent(selector, expectedStatus);
      pause();
      return result;
    }

    @Override
    public ResetTokenUpdateResult markExpiredIfCurrent(String selector,
                                                       ResetTokenStatus expectedStatus) {
      return inner.markExpiredIfCurrent(selector, expectedStatus);
    }

    @Override
    public Result<Integer, ResetTokenCapacityExceeded> replaceOpenTokens(ResetTokenRecord record) {
      return inner.replaceOpenTokens(record);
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
