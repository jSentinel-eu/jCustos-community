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
import eu.jsentinel.jcustos.util.CapacityBound;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Proves that {@link SingleUseTokenStoreContract} recognises a store that splits its two atomic
 * operations into two steps each (ER07-B): the store below retires the siblings in one call and
 * stores the fresh record in another, and claims a record before it retires the siblings in a
 * second call - the shape of the pre-ER07-B default implementations. It passes every sequential
 * test; the race tests of the contract must fail for it. A second store checks its capacity and
 * stores in two steps; the concurrent capacity test of the contract must fail for it.
 */
class SingleUseTokenStoreContractCatchesNonAtomicStoreTest {

  /** The contract bound to a fresh {@link TwoStepStore} per test. */
  private static SingleUseTokenStoreContract<BasicSingleUseToken> contract() {
    return new SingleUseTokenStoreContract<>() {
      @Override
      public SingleUseTokenStore<BasicSingleUseToken> newStore() {
        return new TwoStepStore(new InMemorySingleUseTokenStore<>());
      }

      @Override
      public BasicSingleUseToken newRecord(TokenPurpose purpose, TokenOwner owner,
                                           String lookupKey, Instant issuedAt,
                                           Instant expiresAt) {
        return new BasicSingleUseToken(purpose, owner, lookupKey, new byte[] {1}, issuedAt,
            expiresAt, SingleUseState.OPEN, 0L);
      }

      @Override
      public boolean processScoped() {
        return true;
      }
    };
  }

  /** The contract bound to a {@link CheckThenActStore} for its bounded stores. */
  private static SingleUseTokenStoreContract<BasicSingleUseToken> capacityContract() {
    return new SingleUseTokenStoreContract<>() {
      @Override
      public SingleUseTokenStore<BasicSingleUseToken> newStore() {
        return new InMemorySingleUseTokenStore<>();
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
        return Optional.of(new CheckThenActStore(maxEntries));
      }

      @Override
      public boolean processScoped() {
        return true;
      }
    };
  }

  @Test
  @DisplayName("a store that checks its capacity and stores in two steps passes the sequential tests")
  void checkThenActStorePassesTheSequentialTests() {
    SingleUseTokenStoreContract<BasicSingleUseToken> contract = capacityContract();
    assertDoesNotThrow(contract::fullStoreRefusesAndChangesNothing);
    assertDoesNotThrow(contract::generationLargerThanTheRoomIsRefused);
  }

  @Test
  @DisplayName("a store that checks its capacity and stores in two steps fails the capacity race")
  void checkThenActStoreFailsTheCapacityRace() {
    SingleUseTokenStoreContract<BasicSingleUseToken> contract = capacityContract();
    AssertionError failure = assertThrows(AssertionError.class,
        contract::concurrentIssuesIntoTheLastSlotAdmitOne);
    assertTrue(failure.getMessage().contains("exactly one issue takes the last free slot"),
        failure.getMessage());
  }

  @Test
  @DisplayName("a store that retires and stores in two steps passes the sequential tests")
  void twoStepStorePassesTheSequentialTests() {
    SingleUseTokenStoreContract<BasicSingleUseToken> contract = contract();
    assertDoesNotThrow(contract::issueRetiresOpenSiblingsOnly);
    assertDoesNotThrow(contract::claimRetiresSiblings);
    assertDoesNotThrow(contract::displacedTokenIsRetired);
  }

  @Test
  @DisplayName("a store that retires and stores in two steps fails the concurrent issue test")
  void twoStepIssueFailsTheRace() {
    SingleUseTokenStoreContract<BasicSingleUseToken> contract = contract();
    AssertionError failure = assertThrows(AssertionError.class,
        contract::concurrentIssuesLeaveExactlyOneOpen);
    assertTrue(failure.getMessage().contains("exactly one record stays open")
        || failure.getMessage().contains("retired exactly once"), failure.getMessage());
  }

  @Test
  @DisplayName("a store that claims and retires in two steps fails the concurrent sibling test")
  void twoStepClaimFailsTheRace() {
    SingleUseTokenStoreContract<BasicSingleUseToken> contract = contract();
    AssertionError failure = assertThrows(AssertionError.class,
        contract::concurrentSiblingClaimsSucceedOnce);
    assertTrue(failure.getMessage().contains("exactly one sibling is redeemed"),
        failure.getMessage());
  }

  /**
   * A real store over the in-memory store whose issue and claim are two calls each, with a
   * pause between them that a second caller can fall into.
   */
  private static final class TwoStepStore implements SingleUseTokenStore<BasicSingleUseToken> {

    private final InMemorySingleUseTokenStore<BasicSingleUseToken> inner;

    private TwoStepStore(InMemorySingleUseTokenStore<BasicSingleUseToken> inner) {
      this.inner = inner;
    }

    @Override
    public Result<Integer, TokenCapacityExceeded> issueReplacingOpen(
        TokenOwner owner, List<BasicSingleUseToken> fresh, Instant now, SiblingRule siblings) {
      int retired = siblings.retiresOnIssue()
          ? inner.retireOpen(owner, fresh.getFirst().purpose(), now)
          : 0;
      pause();
      return inner.issueReplacingOpen(owner, fresh, now, SiblingRule.NONE).map(none -> retired);
    }

    @Override
    public ClaimOutcome<BasicSingleUseToken> claim(TokenPurpose purpose, String lookupKey,
                                                   Instant now, SiblingRule siblings) {
      ClaimOutcome<BasicSingleUseToken> outcome =
          inner.claim(purpose, lookupKey, now, SiblingRule.NONE);
      if (outcome instanceof ClaimOutcome.Claimed<BasicSingleUseToken> claimed
          && siblings.retiresOnClaim()) {
        pause();
        int retired = inner.retireOpen(claimed.record().owner(), purpose, now);
        return new ClaimOutcome.Claimed<>(claimed.record(), retired);
      }
      return outcome;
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

  /**
   * A real store over the unbounded in-memory store that checks its own bound in one step and
   * stores in another, with a pause between them that a second caller can fall into.
   */
  private static final class CheckThenActStore
      implements SingleUseTokenStore<BasicSingleUseToken> {

    private final InMemorySingleUseTokenStore<BasicSingleUseToken> inner =
        new InMemorySingleUseTokenStore<>();
    private final int maxEntries;

    private CheckThenActStore(int maxEntries) {
      this.maxEntries = maxEntries;
    }

    @Override
    public Result<Integer, TokenCapacityExceeded> issueReplacingOpen(
        TokenOwner owner, List<BasicSingleUseToken> fresh, Instant now, SiblingRule siblings) {
      if (inner.size() + fresh.size() > maxEntries) {
        return Result.failure(new TokenCapacityExceeded(
            CapacityBound.capacityExceededCode("check-then-act"),
            TokenCapacityExceeded.Scope.STORE));
      }
      pause();
      return inner.issueReplacingOpen(owner, fresh, now, siblings);
    }

    @Override
    public ClaimOutcome<BasicSingleUseToken> claim(TokenPurpose purpose, String lookupKey,
                                                   Instant now, SiblingRule siblings) {
      return inner.claim(purpose, lookupKey, now, siblings);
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

  private static void pause() {
    try {
      Thread.sleep(2);
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
    }
  }
}
