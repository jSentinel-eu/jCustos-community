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
package eu.jsentinel.jcustos.accountlifecycle;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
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

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER07-B.2: the mapping of {@link AccountLifecycleTokenStores#asSingleUse} over the real
 * in-memory stores of the old interfaces, from inside the package - and the documented limits:
 * a displaced link is deleted (Unknown, not Retired) and a subject's links cannot be listed. The
 * whole {@code SingleUseTokenStoreContract} runs against both adapters in
 * {@code jCustos-persistence-testkit} ({@code LegacySubjectAdapterContract}, acceptance 5), with
 * the cases the old interfaces cannot express overridden and their reasons stated there.
 */
@SuppressWarnings("deprecation")
@DisplayName("ER07-B.2 - AccountLifecycleTokenStores.asSingleUse over the old in-memory stores")
class LegacySubjectTokenStoreAdapterTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final Duration TTL = Duration.ofMinutes(15);
  private static final TokenOwner ALICE = TokenOwner.of("alice");
  private static final TokenOwner BOB = TokenOwner.of("bob");
  private static final SiblingRule RULE = SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM;
  private static final TokenPurpose RESET = TokenPurpose.PASSWORD_RESET_SUBJECT;
  private static final Instant LATER = T0.plusSeconds(1);

  private static BasicSingleUseToken reset(TokenOwner owner, String hash) {
    return new BasicSingleUseToken(RESET, owner, hash, new byte[0], T0, T0.plus(TTL),
        SingleUseState.OPEN, 0L);
  }

  private static int issue(SingleUseTokenStore<BasicSingleUseToken> store, TokenOwner owner,
                           String hash) {
    return store.issueReplacingOpen(owner, List.of(reset(owner, hash)), T0, RULE).getOrThrow();
  }

  @Test
  @DisplayName("issue replaces the subject's link; a claim succeeds once; the displaced link is Unknown")
  void resetIssueAndClaim() {
    InMemoryPasswordResetTokenStore old = new InMemoryPasswordResetTokenStore();
    SingleUseTokenStore<BasicSingleUseToken> store = AccountLifecycleTokenStores.asSingleUse(old);
    assertEquals(0, issue(store, ALICE, "h1"));
    assertEquals(0, issue(store, BOB, "b1"));
    assertEquals(1, issue(store, ALICE, "h2"));
    assertEquals(SingleUseState.OPEN, store.find(RESET, "h2").orElseThrow().state());

    ClaimOutcome.Claimed<?> claimed =
        assertInstanceOf(ClaimOutcome.Claimed.class, store.claim(RESET, "h2", LATER, RULE));
    assertEquals(SingleUseState.CONSUMED, store.find(RESET, "h2").orElseThrow().state());
    assertEquals(0, claimed.retiredSiblings());
    assertInstanceOf(ClaimOutcome.AlreadyUsed.class, store.claim(RESET, "h2", LATER, RULE));
    // The old interface deletes the siblings: the displaced link is gone.
    assertInstanceOf(ClaimOutcome.Unknown.class, store.claim(RESET, "h1", LATER, RULE));
    assertInstanceOf(ClaimOutcome.Unknown.class,
        store.claim(TokenPurpose.EMAIL_VERIFICATION, "b1", LATER, RULE));
    assertEquals(SingleUseState.OPEN, store.find(RESET, "b1").orElseThrow().state());
  }

  @Test
  @DisplayName("acceptance 2: 32 overlapping claims of one link succeed exactly once")
  void overlappingClaimsSucceedOnce() throws InterruptedException {
    SingleUseTokenStore<BasicSingleUseToken> store =
        AccountLifecycleTokenStores.asSingleUse(new InMemoryPasswordResetTokenStore());
    issue(store, ALICE, "h1");
    int threads = 32;
    CountDownLatch go = new CountDownLatch(1);
    CountDownLatch done = new CountDownLatch(threads);
    List<ClaimOutcome<BasicSingleUseToken>> outcomes = new CopyOnWriteArrayList<>();
    for (int i = 0; i < threads; i++) {
      Thread.ofPlatform().start(() -> {
        try {
          go.await();
          outcomes.add(store.claim(RESET, "h1", LATER, RULE));
        } catch (InterruptedException interrupted) {
          Thread.currentThread().interrupt();
        } finally {
          done.countDown();
        }
      });
    }
    go.countDown();
    assertTrue(done.await(30, TimeUnit.SECONDS));
    assertEquals(1, outcomes.stream().filter(ClaimOutcome.Claimed.class::isInstance).count());
    assertEquals(threads - 1,
        outcomes.stream().filter(ClaimOutcome.AlreadyUsed.class::isInstance).count());
  }

  @Test
  @DisplayName("acceptance 3: a full store refuses with the old code and changes nothing")
  void fullStoreRefuses() {
    InMemoryPasswordResetTokenStore old =
        new InMemoryPasswordResetTokenStore(2, Clock.fixed(T0, ZoneOffset.UTC));
    SingleUseTokenStore<BasicSingleUseToken> store = AccountLifecycleTokenStores.asSingleUse(old);
    issue(store, BOB, "b1");
    issue(store, TokenOwner.of("carol"), "c1");

    TokenCapacityExceeded refused = store.issueReplacingOpen(ALICE,
        List.of(reset(ALICE, "a1")), T0, RULE).fold(count -> null, error -> error);
    assertEquals(InMemoryPasswordResetTokenStore.CAPACITY_NAMESPACE + "-capacity-exceeded",
        refused.code());
    assertTrue(store.find(RESET, "a1").isEmpty());
    assertEquals(1, issue(store, BOB, "b2"), "bob may replace his link in a full store");
  }

  @Test
  @DisplayName("an expired link is Expired; retireOpen deletes; purge; openFor is not supported")
  void expiryRetireAndLimits() {
    InMemoryPasswordResetTokenStore old = new InMemoryPasswordResetTokenStore();
    SingleUseTokenStore<BasicSingleUseToken> store = AccountLifecycleTokenStores.asSingleUse(old);
    issue(store, ALICE, "h1");
    assertInstanceOf(ClaimOutcome.Expired.class, store.claim(RESET, "h1", T0.plus(TTL), RULE));
    assertEquals(1, store.purgeExpired(T0.plus(TTL)));
    issue(store, ALICE, "h2");
    assertEquals(1, store.retireOpen(ALICE, RESET, T0));
    assertTrue(store.find(RESET, "h2").isEmpty());
    assertThrows(UnsupportedOperationException.class, () -> store.openFor(ALICE, RESET, T0));
    assertThrows(IllegalArgumentException.class, () -> store.issueReplacingOpen(ALICE,
        List.of(reset(ALICE, "g1"), reset(ALICE, "g2")), T0, SiblingRule.RETIRE_ON_ISSUE));
  }

  @Test
  @DisplayName("the e-mail adapter keeps the address and the tenant")
  void verificationKeepsAddressAndTenant() {
    InMemoryEmailVerificationTokenStore old = new InMemoryEmailVerificationTokenStore();
    SingleUseTokenStore<EmailVerificationToken> store =
        AccountLifecycleTokenStores.asSingleUse(old);
    TokenOwner acme = new TokenOwner(new TenantId("acme"), "alice");
    EmailVerificationToken token = new EmailVerificationToken(TokenPurpose.EMAIL_VERIFICATION,
        acme, "e1", "alice@example.org", T0, T0.plus(TTL), SingleUseState.OPEN, 0L);
    assertEquals(0, store.issueReplacingOpen(acme, List.of(token), T0, RULE).getOrThrow());

    EmailVerificationTokenRecord stored = old.findByHash("e1").orElseThrow();
    assertEquals(new TenantId("acme"), stored.tenant());
    assertEquals("alice@example.org", stored.email());
    ClaimOutcome.Claimed<?> claimed = assertInstanceOf(ClaimOutcome.Claimed.class,
        store.claim(TokenPurpose.EMAIL_VERIFICATION, "e1", LATER, RULE));
    EmailVerificationToken consumed = (EmailVerificationToken) claimed.record();
    assertEquals(acme, consumed.owner());
    assertEquals("alice@example.org", consumed.email());
    assertTrue(old.findByHash("e1").orElseThrow().isConsumed());
  }
}
