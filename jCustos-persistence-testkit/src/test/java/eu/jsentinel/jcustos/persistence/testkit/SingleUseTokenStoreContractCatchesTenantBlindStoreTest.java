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
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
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
import org.junit.jupiter.api.function.Executable;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Proves that {@link SingleUseTokenStoreContract} recognises a store that scopes the
 * owner-scoped operations by the owner's key alone (SC111): the store below issues and lists
 * per tenant, as its delegate does, but retires on {@code retireOpen} and on a claim under
 * {@link SiblingRule#RETIRE_ON_ISSUE_AND_CLAIM} the open records of the key in every tenant it
 * has seen, and its bound per owner counts the key over every tenant - a SQL store whose
 * {@code UPDATE} and {@code COUNT} forget the tenant column. Up to 00.86.00 it passed every test
 * of the contract.
 */
class SingleUseTokenStoreContractCatchesTenantBlindStoreTest {

  /** The contract bound to a fresh {@link TenantBlindStore} per test. */
  private static SingleUseTokenStoreContract<BasicSingleUseToken> contract() {
    return new SingleUseTokenStoreContract<>() {
      @Override
      public SingleUseTokenStore<BasicSingleUseToken> newStore() {
        return new TenantBlindStore(new InMemorySingleUseTokenStore<>(), 0);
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
        return Optional.of(new TenantBlindStore(new InMemorySingleUseTokenStore<>(maxEntries), 0));
      }

      @Override
      public Optional<SingleUseTokenStore<BasicSingleUseToken>> newOwnerBoundedStore(
          int maxOpenPerOwner) {
        return Optional.of(new TenantBlindStore(new InMemorySingleUseTokenStore<>(),
            maxOpenPerOwner));
      }

      @Override
      public boolean processScoped() {
        return true;
      }
    };
  }

  private static void failsOnAnotherTenant(Executable test) {
    AssertionError failure = assertThrows(AssertionError.class, test);
    assertTrue(String.valueOf(failure.getMessage()).contains("another tenant"),
        failure.getMessage());
  }

  @Test
  @DisplayName("SC111: a tenant-blind store passes the issue and openFor cases")
  void tenantBlindStorePassesTheIssueAndOpenForCases() {
    SingleUseTokenStoreContract<BasicSingleUseToken> contract = contract();
    assertDoesNotThrow(contract::issueRetiresOpenSiblingsOnly,
        "the issue case alone does not see a tenant-blind retirement on another code path");
    assertDoesNotThrow(contract::openForListsRedeemableRecords);
  }

  @Test
  @DisplayName("SC111: a retireOpen that ignores the tenant fails the contract")
  void tenantBlindRetireOpenFails() {
    failsOnAnotherTenant(contract()::retireOpenRetiresOpenRecords);
  }

  @Test
  @DisplayName("SC111: a claim that retires the siblings of the key in every tenant fails the contract")
  void tenantBlindClaimFails() {
    failsOnAnotherTenant(contract()::claimRetiresSiblings);
  }

  @Test
  @DisplayName("SC111: a bound per owner that counts the key over every tenant fails the contract")
  void tenantBlindOwnerBoundFails() {
    failsOnAnotherTenant(contract()::ownerBoundRefusesTheOwnerOnly);
  }

  @Test
  @DisplayName("SC111: the shipped in-memory store passes the extended tenant cases")
  void shippedStorePassesTheTenantCases() {
    SingleUseTokenStoreContract<BasicSingleUseToken> contract =
        new SingleUseTokenStoreContract<>() {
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
          public Optional<SingleUseTokenStore<BasicSingleUseToken>> newOwnerBoundedStore(
              int maxOpenPerOwner) {
            return Optional.of(new InMemorySingleUseTokenStore<>(10_000, maxOpenPerOwner));
          }
        };
    assertDoesNotThrow(contract::retireOpenRetiresOpenRecords);
    assertDoesNotThrow(contract::claimRetiresSiblings);
    assertDoesNotThrow(contract::ownerBoundRefusesTheOwnerOnly);
  }

  /**
   * A real store over the in-memory store that issues, finds and lists per tenant but retires
   * and - with {@code keyBound > 0} - counts the open records of an owner by its key in every
   * tenant it has seen.
   */
  private static final class TenantBlindStore
      implements SingleUseTokenStore<BasicSingleUseToken> {

    private final InMemorySingleUseTokenStore<BasicSingleUseToken> inner;
    private final int keyBound;
    private final Set<TenantId> tenants = ConcurrentHashMap.newKeySet();

    private TenantBlindStore(InMemorySingleUseTokenStore<BasicSingleUseToken> inner,
                             int keyBound) {
      this.inner = inner;
      this.keyBound = keyBound;
    }

    private List<TokenOwner> sameKeyElsewhere(TokenOwner owner) {
      return tenants.stream()
          .filter(tenant -> !tenant.equals(owner.tenant()))
          .map(tenant -> new TokenOwner(tenant, owner.key()))
          .toList();
    }

    @Override
    public Result<Integer, TokenCapacityExceeded> issueReplacingOpen(
        TokenOwner owner, List<BasicSingleUseToken> fresh, Instant now, SiblingRule siblings) {
      tenants.add(owner.tenant());
      if (keyBound > 0 && !fresh.isEmpty()) {
        TokenPurpose purpose = fresh.getFirst().purpose();
        int open = fresh.size()
            + (siblings.retiresOnIssue() ? 0 : inner.openFor(owner, purpose, now).size());
        for (TokenOwner other : sameKeyElsewhere(owner)) {
          open += inner.openFor(other, purpose, now).size();
        }
        if (open > keyBound) {
          return Result.failure(new TokenCapacityExceeded(
              "contract-test/owner" + CapacityBound.CAPACITY_EXCEEDED_SUFFIX,
              TokenCapacityExceeded.Scope.OWNER));
        }
      }
      return inner.issueReplacingOpen(owner, fresh, now, siblings);
    }

    @Override
    public ClaimOutcome<BasicSingleUseToken> claim(BasicSingleUseToken verified, Instant now,
                                                   SiblingRule siblings) {
      ClaimOutcome<BasicSingleUseToken> outcome = inner.claim(verified, now, siblings);
      if (outcome instanceof ClaimOutcome.Claimed<BasicSingleUseToken>
          && siblings == SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM) {
        for (TokenOwner other : sameKeyElsewhere(verified.owner())) {
          inner.retireOpen(other, verified.purpose(), now);
        }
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
      tenants.add(owner.tenant());
      int retired = inner.retireOpen(owner, purpose, now);
      for (TokenOwner other : sameKeyElsewhere(owner)) {
        retired += inner.retireOpen(other, purpose, now);
      }
      return retired;
    }

    @Override
    public int purgeExpired(Instant now) {
      return inner.purgeExpired(now);
    }
  }
}
