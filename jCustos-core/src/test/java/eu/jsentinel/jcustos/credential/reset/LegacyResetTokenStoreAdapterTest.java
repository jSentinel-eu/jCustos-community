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
package eu.jsentinel.jcustos.credential.reset;

import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.ClaimOutcome;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenCapacityExceeded;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER07-B.2: the mapping of {@link ResetTokenStores#asSingleUse} over the real
 * {@link InMemoryResetTokenStore}, from inside the package. The adapter knows one purpose, the
 * default tenant and one link per issue. The whole {@code SingleUseTokenStoreContract} runs
 * against the adapter in {@code jCustos-persistence-testkit}
 * ({@code ResetTokenStoreAdapterSingleUseContractTest}, acceptance 5), with the cases the old
 * interface cannot express overridden and their reasons stated there.
 */
@DisplayName("ER07-B.2 - ResetTokenStores.asSingleUse over the in-memory reset-token store")
class LegacyResetTokenStoreAdapterTest {

  private static final TokenPurpose PURPOSE = TokenPurpose.PASSWORD_RESET;
  private static final TokenOwner ALICE = TokenOwner.of("alice");
  private static final TokenOwner BOB = TokenOwner.of("bob");
  private static final Instant T0 = CredentialTestKit.T0;
  private static final Duration TTL = Duration.ofMinutes(15);
  private static final SiblingRule RULE = SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM;

  private final CredentialTestKit.MutableClock clock = new CredentialTestKit.MutableClock(T0);

  private static BasicSingleUseToken open(TokenOwner owner, String selector) {
    return new BasicSingleUseToken(PURPOSE, owner, selector, new byte[] {7, 8, 9}, T0,
        T0.plus(TTL), SingleUseState.OPEN, 0L);
  }

  private SingleUseTokenStore<BasicSingleUseToken> adapter(InMemoryResetTokenStore store) {
    return ResetTokenStores.asSingleUse(store, clock);
  }

  private static int issue(SingleUseTokenStore<BasicSingleUseToken> store, TokenOwner owner,
                           String selector) {
    return store.issueReplacingOpen(owner, List.of(open(owner, selector)), T0, RULE)
        .getOrThrow();
  }

  private static SingleUseState stateOf(SingleUseTokenStore<BasicSingleUseToken> store,
                                        String selector) {
    return store.find(PURPOSE, selector).map(BasicSingleUseToken::state).orElse(null);
  }

  @Test
  @DisplayName("issue stores OPEN and retires the owner's open link - and nothing of another owner")
  void issueRetiresOpenSiblingsOnly() {
    SingleUseTokenStore<BasicSingleUseToken> store = adapter(new InMemoryResetTokenStore());
    assertEquals(0, issue(store, ALICE, "a1"));
    assertEquals(0, issue(store, BOB, "b1"));
    assertEquals(1, issue(store, ALICE, "a2"));

    assertEquals(SingleUseState.RETIRED, stateOf(store, "a1"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "a2"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "b1"));
    assertEquals(List.of("a2"), store.openFor(ALICE, PURPOSE, T0).stream()
        .map(BasicSingleUseToken::lookupKey).toList());
    assertEquals(0L, store.find(PURPOSE, "a2").orElseThrow().version());
  }

  @Test
  @DisplayName("acceptance 1: a displaced link is claimed as Retired")
  void displacedLinkIsRetired() {
    SingleUseTokenStore<BasicSingleUseToken> store = adapter(new InMemoryResetTokenStore());
    issue(store, ALICE, "a1");
    issue(store, ALICE, "a2");
    assertInstanceOf(ClaimOutcome.Claimed.class, store.claim(stored(store, PURPOSE, "a2"), T0,
        RULE));
    assertInstanceOf(ClaimOutcome.Retired.class, store.claim(stored(store, PURPOSE, "a1"), T0,
        RULE));
  }

  @Test
  @DisplayName("a claim succeeds once, retires the siblings in the same step and counts them")
  void claimSucceedsOnceAndRetiresSiblings() {
    InMemoryResetTokenStore real = new InMemoryResetTokenStore();
    SingleUseTokenStore<BasicSingleUseToken> store = adapter(real);
    issue(store, ALICE, "a1");
    // A second open link of the same account, written past the issue.
    real.save(new ResetTokenRecord(new eu.jsentinel.jcustos.credential.token.TokenDigestRecord(
        "a0", new byte[] {1}), "alice", T0, T0.plus(TTL), ResetTokenStatus.ISSUED, 1L));

    ClaimOutcome.Claimed<?> claimed = assertInstanceOf(ClaimOutcome.Claimed.class,
        store.claim(stored(store, PURPOSE, "a1"), T0, RULE));
    assertEquals(1, claimed.retiredSiblings());
    assertEquals(SingleUseState.CONSUMED, stateOf(store, "a1"));
    assertEquals(1L, store.find(PURPOSE, "a1").orElseThrow().version());
    assertEquals(SingleUseState.RETIRED, stateOf(store, "a0"));
    assertInstanceOf(ClaimOutcome.AlreadyUsed.class, store.claim(stored(store, PURPOSE, "a1"), T0,
        RULE));
  }

  @Test
  @DisplayName("a claim at or after the expiry is Expired; an unknown key or purpose finds no"
      + " record")
  void expiryAndUnknown() {
    SingleUseTokenStore<BasicSingleUseToken> store = adapter(new InMemoryResetTokenStore());
    issue(store, ALICE, "a1");
    // RF08-D2: a claim names a record read with find; an unknown key or purpose yields none.
    assertTrue(store.find(PURPOSE, "nope").isEmpty());
    assertTrue(store.find(TokenPurpose.EMAIL_VERIFICATION, "a1").isEmpty());

    Instant expiry = T0.plus(TTL);
    clock.advance(TTL);
    assertInstanceOf(ClaimOutcome.Expired.class, store.claim(stored(store, PURPOSE, "a1"), expiry,
        RULE));
    assertEquals(SingleUseState.EXPIRED, stateOf(store, "a1"));
    assertInstanceOf(ClaimOutcome.Expired.class, store.claim(stored(store, PURPOSE, "a1"), expiry,
        RULE));
  }

  @Test
  @DisplayName("acceptance 2: 32 overlapping claims of one link succeed exactly once")
  void overlappingClaimsSucceedOnce() throws InterruptedException {
    SingleUseTokenStore<BasicSingleUseToken> store = adapter(new InMemoryResetTokenStore());
    issue(store, ALICE, "a1");
    int threads = 32;
    CountDownLatch go = new CountDownLatch(1);
    CountDownLatch done = new CountDownLatch(threads);
    List<ClaimOutcome<BasicSingleUseToken>> outcomes = new CopyOnWriteArrayList<>();
    for (int i = 0; i < threads; i++) {
      Thread.ofPlatform().start(() -> {
        try {
          go.await();
          outcomes.add(store.claim(stored(store, PURPOSE, "a1"), T0, RULE));
        } catch (InterruptedException interrupted) {
          Thread.currentThread().interrupt();
        } finally {
          done.countDown();
        }
      });
    }
    go.countDown();
    assertTrue(done.await(30, TimeUnit.SECONDS));
    assertEquals(threads, outcomes.size());
    assertEquals(1, outcomes.stream().filter(ClaimOutcome.Claimed.class::isInstance).count());
    assertEquals(threads - 1,
        outcomes.stream().filter(ClaimOutcome.AlreadyUsed.class::isInstance).count());
  }

  @Test
  @DisplayName("acceptance 3: a full store refuses and changes nothing; an owner may replace its link")
  void fullStoreRefuses() {
    InMemoryResetTokenStore real = new InMemoryResetTokenStore(2, clock);
    SingleUseTokenStore<BasicSingleUseToken> store = adapter(real);
    issue(store, BOB, "b1");
    issue(store, TokenOwner.of("carol"), "c1");

    TokenCapacityExceeded refused = store.issueReplacingOpen(ALICE,
        List.of(open(ALICE, "a1")), T0, RULE).fold(count -> null, error -> error);
    assertEquals(TokenCapacityExceeded.Scope.STORE, refused.scope());
    assertTrue(refused.code().endsWith("-capacity-exceeded"));
    assertEquals(null, stateOf(store, "a1"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "b1"));

    assertEquals(1, issue(store, BOB, "b2"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "b2"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "c1"));
  }

  @Test
  @DisplayName("NONE stores without retiring; retireOpen retires; the adapter refuses what it cannot keep")
  void ruleNoneRetireOpenAndLimits() {
    SingleUseTokenStore<BasicSingleUseToken> store = adapter(new InMemoryResetTokenStore());
    issue(store, ALICE, "a1");
    assertEquals(0, store.issueReplacingOpen(ALICE, List.of(open(ALICE, "a2")), T0,
        SiblingRule.NONE).getOrThrow());
    assertEquals(2, store.openFor(ALICE, PURPOSE, T0).size());
    assertEquals(2, store.retireOpen(ALICE, PURPOSE, T0));
    assertEquals(0, store.openFor(ALICE, PURPOSE, T0).size());
    assertEquals(0, store.purgeExpired(T0.plus(TTL)), "a reset-token store has no purge");

    assertThrows(IllegalStateException.class, () -> issue(store, ALICE, "a1"),
        "a stored lookup key is refused");
    TokenOwner elsewhere = new TokenOwner(new TenantId("acme"), "alice");
    assertThrows(IllegalArgumentException.class, () -> store.issueReplacingOpen(elsewhere,
        List.of(new BasicSingleUseToken(PURPOSE, elsewhere, "x1", new byte[] {1}, T0,
            T0.plus(TTL), SingleUseState.OPEN, 0L)), T0, RULE));
    assertThrows(IllegalArgumentException.class, () -> store.issueReplacingOpen(ALICE,
        List.of(open(ALICE, "g1"), open(ALICE, "g2")), T0, SiblingRule.RETIRE_ON_ISSUE));
  }

  /**
   * The record stored under {@code lookupKey} now, as a caller reads it before it claims it:
   * a claim always names a record read with {@code find} (RF08-D2).
   */
  private static <R extends SingleUseTokenRecord<R>> R stored(SingleUseTokenStore<R> store,
                                                             TokenPurpose purpose,
                                                             String lookupKey) {
    return store.find(purpose, lookupKey)
        .orElseThrow(() -> new AssertionError("no record stored under " + lookupKey));
  }
}
