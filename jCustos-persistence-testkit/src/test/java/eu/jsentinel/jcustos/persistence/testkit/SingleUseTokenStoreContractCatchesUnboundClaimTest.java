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
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.ClaimOutcome;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenCapacityExceeded;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Proves that {@link SingleUseTokenStoreContract} recognises a store whose claim is keyed by the
 * lookup key only (RF08): the store below consumes whatever record holds the key of the
 * verified record at the time of the claim - the shape of the claim before 00.86.00 RF08. It
 * passes the sequential claim tests; the RF08 cases of the contract must fail for it.
 */
class SingleUseTokenStoreContractCatchesUnboundClaimTest {

  /** The contract bound to a fresh {@link KeyOnlyClaimStore} per test. */
  private static SingleUseTokenStoreContract<BasicSingleUseToken> contract() {
    return new SingleUseTokenStoreContract<>() {
      @Override
      public SingleUseTokenStore<BasicSingleUseToken> newStore() {
        return new KeyOnlyClaimStore(new InMemorySingleUseTokenStore<>());
      }

      @Override
      public BasicSingleUseToken newRecord(TokenPurpose purpose, TokenOwner owner,
                                           String lookupKey, Instant issuedAt,
                                           Instant expiresAt) {
        return new BasicSingleUseToken(purpose, owner, lookupKey, new byte[] {1}, issuedAt,
            expiresAt, SingleUseState.OPEN, 0L);
      }

      @Override
      public Optional<SingleUseTokenStore<BasicSingleUseToken>> newBoundedStore(int maxEntries) {
        return Optional.of(new KeyOnlyClaimStore(new InMemorySingleUseTokenStore<>(maxEntries)));
      }

      @Override
      public boolean processScoped() {
        return true;
      }
    };
  }

  @Test
  @DisplayName("a store that claims by lookup key only passes the sequential claim tests")
  void keyOnlyStorePassesTheSequentialTests() {
    SingleUseTokenStoreContract<BasicSingleUseToken> contract = contract();
    assertDoesNotThrow(contract::claimSucceedsOnce);
    assertDoesNotThrow(contract::claimRetiresSiblings);
    assertDoesNotThrow(contract::claimOfARecordReadEarlierSeesItsCurrentState);
  }

  @Test
  @DisplayName("a store that claims by lookup key only consumes a key issued again after a purge")
  void keyOnlyStoreFailsAfterExpiryPurge() {
    SingleUseTokenStoreContract<BasicSingleUseToken> contract = contract();
    AssertionError failure = assertThrows(AssertionError.class,
        contract::claimOfAPurgedRecordIsStaleAfterItsKeyWasIssuedAgain);
    assertTrue(failure.getMessage().contains("the claim must not consume the new record"),
        failure.getMessage());
  }

  @Test
  @DisplayName("a store that claims by lookup key only consumes a key a full store freed")
  void keyOnlyStoreFailsAfterFullStorePurge() {
    SingleUseTokenStoreContract<BasicSingleUseToken> contract = contract();
    AssertionError failure = assertThrows(AssertionError.class,
        contract::claimOfARecordPurgedByAFullStoreIsStale);
    assertTrue(failure.getMessage().contains("the claim must not consume the new record"),
        failure.getMessage());
  }

  /**
   * A real store over the in-memory store whose claim looks up the record that holds the key
   * now and claims that one, whatever the caller verified.
   */
  private static final class KeyOnlyClaimStore
      implements SingleUseTokenStore<BasicSingleUseToken> {

    private final InMemorySingleUseTokenStore<BasicSingleUseToken> inner;

    private KeyOnlyClaimStore(InMemorySingleUseTokenStore<BasicSingleUseToken> inner) {
      this.inner = inner;
    }

    @Override
    public Result<Integer, TokenCapacityExceeded> issueReplacingOpen(
        TokenOwner owner, List<BasicSingleUseToken> fresh, Instant now, SiblingRule siblings) {
      return inner.issueReplacingOpen(owner, fresh, now, siblings);
    }

    @Override
    public ClaimOutcome<BasicSingleUseToken> claim(BasicSingleUseToken verified, Instant now,
                                                   SiblingRule siblings) {
      return inner.find(verified.purpose(), verified.lookupKey())
          .map(current -> inner.claim(current, now, siblings))
          .orElseGet(ClaimOutcome.Unknown::new);
    }

    @Override
    public Optional<BasicSingleUseToken> find(TokenPurpose purpose, String lookupKey) {
      return inner.find(purpose, lookupKey);
    }

    @Override
    public List<BasicSingleUseToken> openFor(TokenOwner owner, TokenPurpose purpose,
                                             Instant now) {
      return inner.openFor(owner, purpose, now);
    }

    @Override
    public int retireOpen(TokenOwner owner, TokenPurpose purpose, Instant now) {
      return inner.retireOpen(owner, purpose, now);
    }

    @Override
    public int purgeExpired(Instant now) {
      return inner.purgeExpired(now);
    }
  }
}
