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

import eu.jsentinel.jcustos.credential.reset.InMemoryResetTokenStore;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStores;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.ClaimOutcome;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs {@link SingleUseTokenStoreContract} against the adapter of the {@code credential.reset}
 * token store, {@link ResetTokenStores#asSingleUse}, over {@link InMemoryResetTokenStore}
 * (ER07-B.2, acceptance criterion 5). The race tests run as written, so the atomic
 * {@code consumeRetiringOpenTokens} of the bundled store is checked through the adapter
 * ({@code concurrentSiblingClaimsSucceedOnce}).
 *
 * <p>The adapter keeps the purpose {@code password-reset} only; {@link PurposeMappedStore} maps
 * the contract's purpose onto it. The cases below are overridden where the old interface cannot
 * express what the contract asks, each with its reason:</p>
 * <ul>
 *   <li>one purpose and the default tenant only - a record of another purpose or tenant is
 *       refused on issue and unknown on lookup;</li>
 *   <li>one link per issue - a generation of several records is refused;</li>
 *   <li>the old status {@code EXPIRED} stands for both a retired and an expired link; the adapter
 *       tells them apart by the time of the call, so a claim with a clock set back before the
 *       expiry reports a lapsed link as retired;</li>
 *   <li>{@code replaceOpenTokens} counts every link it marks, so an issue reports a sibling that
 *       had already expired as retired as well (the states are right);</li>
 *   <li>no purge - the bundled store removes dead records itself when it is full; the RF08 case
 *       of a key issued again after the purge lets the full store remove the record.</li>
 * </ul>
 * The bound per owner does not exist; those cases are skipped.
 */
class ResetTokenStoreAdapterSingleUseContractTest
    implements SingleUseTokenStoreContract<BasicSingleUseToken> {

  private static SingleUseTokenStore<BasicSingleUseToken> adapterOver(int maxEntries) {
    PurposeMappedStore.TimeOfLastCall time = new PurposeMappedStore.TimeOfLastCall();
    return new PurposeMappedStore<>(
        ResetTokenStores.asSingleUse(new InMemoryResetTokenStore(maxEntries, time), time),
        TokenPurpose.PASSWORD_RESET, ResetTokenStoreAdapterSingleUseContractTest::repurpose, time);
  }

  static BasicSingleUseToken repurpose(BasicSingleUseToken record, TokenPurpose purpose) {
    return new BasicSingleUseToken(purpose, record.owner(), record.lookupKey(),
        record.verifierDigest(), record.issuedAt(), record.expiresAt(), record.state(),
        record.version());
  }

  @Override
  public SingleUseTokenStore<BasicSingleUseToken> newStore() {
    return adapterOver(10_000);
  }

  @Override
  public BasicSingleUseToken newRecord(TokenPurpose purpose, TokenOwner owner, String lookupKey,
                                       Instant issuedAt, Instant expiresAt) {
    return new BasicSingleUseToken(purpose, owner, lookupKey, new byte[] {1, 2, 3}, issuedAt,
        expiresAt, SingleUseState.OPEN, 0L);
  }

  @Override
  public Optional<SingleUseTokenStore<BasicSingleUseToken>> newBoundedStore(int maxEntries) {
    return Optional.of(adapterOver(maxEntries));
  }

  @Override
  public Optional<SingleUseTokenStore<BasicSingleUseToken>> newOwnerBoundedStore(
      int maxOpenPerOwner) {
    return Optional.empty();
  }

  @Override
  public boolean processScoped() {
    return true;
  }

  // ------------------------------------------------- one purpose, default tenant

  @Override
  @Test
  @DisplayName("issue retires the owner's open siblings and nothing else; other purposes and"
      + " tenants are refused (one purpose, default tenant)")
  public void issueRetiresOpenSiblingsOnly() {
    SingleUseTokenStore<BasicSingleUseToken> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    issue(store, ALICE, "a2", SiblingRule.NONE);
    issue(store, ALICE, "a3", SiblingRule.NONE);
    assertInstanceOf(ClaimOutcome.Claimed.class, store.claim(stored(store, PURPOSE, "a3"), T0,
        SiblingRule.NONE));
    issue(store, BOB, "b1", SiblingRule.NONE);
    assertThrows(IllegalArgumentException.class, () -> store.issueReplacingOpen(ALICE_ELSEWHERE,
        List.of(open(ALICE_ELSEWHERE, "x1")), T0, SiblingRule.NONE), "another tenant");
    assertThrows(IllegalArgumentException.class, () -> store.issueReplacingOpen(ALICE,
        List.of(newRecord(OTHER_PURPOSE, ALICE, "o1", T0, T0.plus(TTL))), T0, SiblingRule.NONE),
        "another purpose");

    assertEquals(2, issue(store, ALICE, "a4", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));

    assertEquals(SingleUseState.RETIRED, stateOf(store, "a1"));
    assertEquals(SingleUseState.RETIRED, stateOf(store, "a2"));
    assertEquals(SingleUseState.CONSUMED, stateOf(store, "a3"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "a4"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "b1"));
    assertTrue(store.find(PURPOSE, "x1").isEmpty());
    assertTrue(store.find(OTHER_PURPOSE, "o1").isEmpty());
  }

  @Override
  @Test
  @DisplayName("openFor lists the owner's open, unexpired records; other tenants and purposes"
      + " hold none (one purpose, default tenant)")
  public void openForListsRedeemableRecords() {
    SingleUseTokenStore<BasicSingleUseToken> store = newStore();
    store.issueReplacingOpen(ALICE, List.of(
        newRecord(PURPOSE, ALICE, "short", T0, T0.plusSeconds(10))), T0, SiblingRule.NONE)
        .getOrThrow();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    issue(store, ALICE, "a2", SiblingRule.NONE);
    store.claim(stored(store, PURPOSE, "a2"), T0, SiblingRule.NONE);

    assertEquals(List.of("a1", "short"), store.openFor(ALICE, PURPOSE, T0.plusSeconds(9))
        .stream().map(SingleUseTokenRecord::lookupKey).sorted().toList());
    assertEquals(List.of("a1"), store.openFor(ALICE, PURPOSE, T0.plusSeconds(10)).stream()
        .map(SingleUseTokenRecord::lookupKey).toList());
    assertTrue(store.openFor(ALICE_ELSEWHERE, PURPOSE, T0).isEmpty());
    assertTrue(store.openFor(ALICE, OTHER_PURPOSE, T0).isEmpty());
    assertTrue(store.openFor(CAROL, PURPOSE, T0).isEmpty());
  }

  @Override
  @Test
  @DisplayName("RETIRE_ON_ISSUE_AND_CLAIM: a claim retires the owner's other open records;"
      + " another tenant is refused (one purpose, default tenant)")
  public void claimRetiresSiblings() {
    SingleUseTokenStore<BasicSingleUseToken> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    issue(store, ALICE, "a2", SiblingRule.NONE);
    issue(store, ALICE, "a3", SiblingRule.NONE);
    issue(store, BOB, "b1", SiblingRule.NONE);
    assertThrows(IllegalArgumentException.class, () -> store.issueReplacingOpen(ALICE_ELSEWHERE,
        List.of(open(ALICE_ELSEWHERE, "x1")), T0, SiblingRule.NONE), "another tenant");

    ClaimOutcome.Claimed<BasicSingleUseToken> claimed = assertInstanceOf(
        ClaimOutcome.Claimed.class,
        store.claim(stored(store, PURPOSE, "a2"), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));

    assertEquals(2, claimed.retiredSiblings());
    assertEquals(SingleUseState.RETIRED, stateOf(store, "a1"));
    assertEquals(SingleUseState.CONSUMED, stateOf(store, "a2"));
    assertEquals(SingleUseState.RETIRED, stateOf(store, "a3"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "b1"));
    assertTrue(store.find(PURPOSE, "x1").isEmpty());
    assertInstanceOf(ClaimOutcome.Retired.class,
        store.claim(stored(store, PURPOSE, "a3"), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
  }

  @Override
  @Test
  @DisplayName("retireOpen retires the owner's open records; another tenant holds none and"
      + " retires nothing (one purpose, default tenant)")
  public void retireOpenRetiresOpenRecords() {
    SingleUseTokenStore<BasicSingleUseToken> store = newStore();
    store.issueReplacingOpen(ALICE, List.of(
        newRecord(PURPOSE, ALICE, "short", T0, T0.plusSeconds(10))), T0, SiblingRule.NONE)
        .getOrThrow();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    issue(store, ALICE, "a2", SiblingRule.NONE);
    store.claim(stored(store, PURPOSE, "a2"), T0, SiblingRule.NONE);
    issue(store, BOB, "b1", SiblingRule.NONE);
    assertThrows(IllegalArgumentException.class, () -> store.issueReplacingOpen(ALICE_ELSEWHERE,
        List.of(open(ALICE_ELSEWHERE, "x1")), T0, SiblingRule.NONE), "another tenant");

    assertEquals(0, store.retireOpen(ALICE_ELSEWHERE, PURPOSE, T0),
        "the same key in another tenant is another owner");
    assertEquals(SingleUseState.OPEN, stateOf(store, "a1"),
        "retireOpen in another tenant must leave the owner's records alone");

    assertEquals(1, store.retireOpen(ALICE, PURPOSE, T0.plusSeconds(10)));

    assertEquals(SingleUseState.EXPIRED, stateOf(store, "short"));
    assertEquals(SingleUseState.RETIRED, stateOf(store, "a1"));
    assertEquals(SingleUseState.CONSUMED, stateOf(store, "a2"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "b1"));
    assertEquals(0, store.retireOpen(ALICE, PURPOSE, T0), "nothing open is left");
  }

  // ------------------------------------------------- one link per issue

  @Override
  @Test
  @DisplayName("a generation of several records is refused (one link per issue)")
  public void generationReplacesTheLastGeneration() {
    SingleUseTokenStore<BasicSingleUseToken> store = newStore();
    assertThrows(IllegalArgumentException.class, () -> store.issueReplacingOpen(ALICE,
        List.of(open(ALICE, "g1-1"), open(ALICE, "g1-2")), T0, SiblingRule.RETIRE_ON_ISSUE));
    assertTrue(store.find(PURPOSE, "g1-1").isEmpty());
    assertTrue(store.find(PURPOSE, "g1-2").isEmpty());
  }

  @Override
  @Test
  @DisplayName("issue rejects malformed input and a stored lookup key, and changes nothing"
      + " (one link per issue)")
  public void issueRejectsMalformedInput() {
    SingleUseTokenStore<BasicSingleUseToken> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
    SiblingRule rule = SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM;

    assertThrows(NullPointerException.class,
        () -> store.issueReplacingOpen(null, List.of(open(ALICE, "n1")), T0, rule));
    assertThrows(NullPointerException.class,
        () -> store.issueReplacingOpen(ALICE, null, T0, rule));
    assertThrows(NullPointerException.class,
        () -> store.issueReplacingOpen(ALICE, List.of(open(ALICE, "n2")), null, rule));
    assertThrows(NullPointerException.class,
        () -> store.issueReplacingOpen(ALICE, List.of(open(ALICE, "n3")), T0, null));
    assertThrows(IllegalArgumentException.class,
        () -> store.issueReplacingOpen(ALICE, List.of(), T0, rule));
    assertThrows(IllegalArgumentException.class,
        () -> store.issueReplacingOpen(ALICE, List.of(open(BOB, "n4")), T0, rule));
    assertThrows(IllegalArgumentException.class,
        () -> store.issueReplacingOpen(ALICE, List.of(open(ALICE, "n8")), T0.plus(TTL), rule));
    assertThrows(IllegalArgumentException.class,
        () -> store.issueReplacingOpen(ALICE,
            List.of(open(ALICE, "n9").withState(SingleUseState.CONSUMED, 1)), T0, rule));
    assertThrows(IllegalArgumentException.class,
        () -> store.issueReplacingOpen(ALICE, List.of(open(ALICE, "n10"), open(ALICE, "n11")),
            T0, rule), "two links in one issue");
    assertThrows(IllegalStateException.class,
        () -> store.issueReplacingOpen(ALICE, List.of(open(ALICE, "a1")), T0, rule),
        "a lookup key that is already stored");

    assertEquals(SingleUseState.OPEN, stateOf(store, "a1"), "the stored record is kept open");
    for (String key : List.of("n1", "n2", "n3", "n4", "n8", "n9", "n10", "n11")) {
      assertTrue(store.find(PURPOSE, key).isEmpty(), key + " was not stored");
    }
  }

  @Override
  @Test
  @DisplayName("RETIRE_ON_ISSUE and NONE: a claim leaves the other open records open (records"
      + " issued one at a time)")
  public void claimLeavesTheGenerationOpen() {
    for (SiblingRule rule : List.of(SiblingRule.RETIRE_ON_ISSUE, SiblingRule.NONE)) {
      SingleUseTokenStore<BasicSingleUseToken> store = newStore();
      issue(store, ALICE, "c1", SiblingRule.NONE);
      issue(store, ALICE, "c2", SiblingRule.NONE);
      issue(store, ALICE, "c3", SiblingRule.NONE);

      ClaimOutcome.Claimed<?> claimed = assertInstanceOf(ClaimOutcome.Claimed.class,
          store.claim(stored(store, PURPOSE, "c2"), T0, rule), rule.name());

      assertEquals(0, claimed.retiredSiblings(), rule.name());
      assertEquals(SingleUseState.OPEN, stateOf(store, "c1"), rule.name());
      assertEquals(SingleUseState.OPEN, stateOf(store, "c3"), rule.name());
      assertInstanceOf(ClaimOutcome.Claimed.class, store.claim(stored(store, PURPOSE, "c3"), T0,
          rule),
          rule.name());
    }
  }

  @Override
  @Test
  @DisplayName("a full store makes room by purging consumed and expired records (one link per"
      + " issue)")
  public void fullStorePurgesDeadRecords() {
    SingleUseTokenStore<BasicSingleUseToken> store = StoreBound.requireBounded(newBoundedStore(2));
    issue(store, BOB, "b1", SiblingRule.NONE);
    store.claim(stored(store, PURPOSE, "b1"), T0, SiblingRule.NONE);
    store.issueReplacingOpen(CAROL, List.of(
        newRecord(PURPOSE, CAROL, "c1", T0, T0.plusSeconds(10))), T0, SiblingRule.NONE)
        .getOrThrow();

    assertTrue(store.issueReplacingOpen(ALICE,
        List.of(newRecord(PURPOSE, ALICE, "a1", T0.plusSeconds(10), T0.plus(TTL))),
        T0.plusSeconds(10), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM).isSuccess(),
        "the consumed and the expired record make room");
    assertEquals(SingleUseState.OPEN, stateOf(store, "a1"));
  }

  @Override
  @Test
  @DisplayName("a generation larger than the free room is refused (one link per issue)")
  public void generationLargerThanTheRoomIsRefused() {
    SingleUseTokenStore<BasicSingleUseToken> store = StoreBound.requireBounded(newBoundedStore(3));
    issue(store, BOB, "b1", SiblingRule.NONE);
    assertThrows(IllegalArgumentException.class, () -> store.issueReplacingOpen(ALICE,
        List.of(open(ALICE, "a1"), open(ALICE, "a2"), open(ALICE, "a3")), T0,
        SiblingRule.RETIRE_ON_ISSUE));
    for (String key : List.of("a1", "a2", "a3")) {
      assertTrue(store.find(PURPOSE, key).isEmpty(), key + " was not stored");
    }
  }

  // ------------------------------------------------- EXPIRED stands for retired and expired

  @Override
  @Test
  @DisplayName("a claim at or after the expiry is Expired and marks the record EXPIRED (the old"
      + " status cannot keep that for a clock set back)")
  public void claimAfterExpiryIsExpired() {
    SingleUseTokenStore<BasicSingleUseToken> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
    issue(store, BOB, "b1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

    ClaimOutcome.Expired<?> atExpiry = assertInstanceOf(ClaimOutcome.Expired.class,
        store.claim(stored(store, PURPOSE, "a1"), T0.plus(TTL),
            SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
    assertEquals(SingleUseState.EXPIRED, atExpiry.record().state());
    assertEquals(SingleUseState.EXPIRED, stateOf(store, "a1"));
    assertInstanceOf(ClaimOutcome.Expired.class,
        store.claim(stored(store, PURPOSE, "a1"), T0.plus(TTL).plusSeconds(1),
            SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM), "an expired record stays expired");
    assertInstanceOf(ClaimOutcome.Retired.class,
        store.claim(stored(store, PURPOSE, "a1"), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM),
        "before its expiry the old status EXPIRED reads as retired - refused all the same");

    assertInstanceOf(ClaimOutcome.Claimed.class, store.claim(stored(store, PURPOSE, "b1"),
        T0.plus(TTL).minusMillis(1), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM),
        "a millisecond before the expiry the record still works");
  }

  @Override
  @Test
  @DisplayName("issue marks expired open siblings EXPIRED (the old replaceOpenTokens counts them"
      + " as retired)")
  public void issueMarksExpiredSiblingsExpired() {
    SingleUseTokenStore<BasicSingleUseToken> store = newStore();
    store.issueReplacingOpen(ALICE, List.of(
        newRecord(PURPOSE, ALICE, "a1", T0, T0.plusSeconds(10))), T0, SiblingRule.NONE)
        .getOrThrow();
    issue(store, ALICE, "a2", SiblingRule.NONE);

    Instant later = T0.plusSeconds(10);
    int retired = store.issueReplacingOpen(ALICE, List.of(
        newRecord(PURPOSE, ALICE, "a3", later, later.plus(TTL))), later,
        SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM).getOrThrow();

    assertEquals(2, retired, "ResetTokenStore.replaceOpenTokens counts every link it marked");
    assertEquals(SingleUseState.EXPIRED, stateOf(store, "a1"),
        "a sibling that expired at the issue time is EXPIRED, not RETIRED");
    assertEquals(SingleUseState.RETIRED, stateOf(store, "a2"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "a3"));
    assertInstanceOf(ClaimOutcome.Expired.class,
        store.claim(stored(store, PURPOSE, "a1"), later, SiblingRule.NONE));
  }

  // ------------------------------------------------- no purge

  @Override
  @Test
  @DisplayName("purgeExpired removes nothing (the old interface has no purge)")
  public void purgeExpiredRemovesExpiredRecords() {
    SingleUseTokenStore<BasicSingleUseToken> store = newStore();
    store.issueReplacingOpen(ALICE, List.of(
        newRecord(PURPOSE, ALICE, "short-open", T0, T0.plusSeconds(10))), T0, SiblingRule.NONE)
        .getOrThrow();
    issue(store, ALICE, "long-open", SiblingRule.NONE);

    assertEquals(0, store.purgeExpired(T0.plusSeconds(10)));

    assertTrue(store.find(PURPOSE, "short-open").isPresent());
    assertEquals(SingleUseState.OPEN, stateOf(store, "long-open"));
    assertInstanceOf(ClaimOutcome.Expired.class,
        store.claim(stored(store, PURPOSE, "short-open"), T0.plusSeconds(10), SiblingRule.NONE),
        "a record that was not purged is refused as expired");
  }

  @Override
  @Test
  @DisplayName("RF08: the full store removes the expired record, the key is issued again - the"
      + " claim of the first record is Stale (no purge: the store removes it itself)")
  public void claimOfAPurgedRecordIsStaleAfterItsKeyWasIssuedAgain() {
    SingleUseTokenStore<BasicSingleUseToken> store = adapterOver(1);
    SiblingRule rule = SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM;
    Instant expiry = T0.plusSeconds(10);
    store.issueReplacingOpen(ALICE, List.of(newRecord(PURPOSE, ALICE, "k1", T0, expiry)), T0,
        rule).getOrThrow();
    BasicSingleUseToken verified = store.find(PURPOSE, "k1").orElseThrow();
    store.issueReplacingOpen(BOB, List.of(newRecord(PURPOSE, BOB, "b1", expiry,
        expiry.plus(TTL))), expiry, SiblingRule.NONE).getOrThrow();
    assertTrue(store.find(PURPOSE, "k1").isEmpty(), "the full store removed the expired record");
    store.claim(stored(store, PURPOSE, "b1"), expiry, SiblingRule.NONE);
    store.issueReplacingOpen(ALICE, List.of(newRecord(PURPOSE, ALICE, "k1", expiry,
        expiry.plus(TTL))), expiry, rule).getOrThrow();

    assertInstanceOf(ClaimOutcome.Stale.class,
        store.claim(verified, expiry.plusSeconds(1), rule),
        "the claim must not consume the new record");
    BasicSingleUseToken stored = store.find(PURPOSE, "k1").orElseThrow();
    assertEquals(SingleUseState.OPEN, stored.state(), "the new record is left unchanged");
    assertEquals(expiry, stored.issuedAt());
    assertInstanceOf(ClaimOutcome.Claimed.class,
        store.claim(stored, expiry.plusSeconds(1), rule));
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
