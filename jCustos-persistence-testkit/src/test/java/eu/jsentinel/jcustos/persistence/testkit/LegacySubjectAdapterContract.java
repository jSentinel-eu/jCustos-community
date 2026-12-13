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

import eu.jsentinel.jcustos.credential.token.single.ClaimOutcome;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link SingleUseTokenStoreContract} for the adapters of the account-lifecycle token stores
 * before 00.86.00, {@code AccountLifecycleTokenStores.asSingleUse(...)} (ER07-B.2, acceptance
 * criterion 5). The adapters keep the semantics of the old interfaces on purpose, and the cases
 * below say so where the contract asks for more:
 * <ul>
 *   <li><b>Deleted, not retired.</b> The old stores remove a displaced or retired link, so it is
 *       unknown afterwards ({@link ClaimOutcome.Unknown}), never {@link ClaimOutcome.Retired};
 *       {@code retireOpen} removes every record of the subject, consumed ones included.</li>
 *   <li><b>No expired state.</b> A claim after the expiry is {@link ClaimOutcome.Expired}, but
 *       the record is left as it is until the purge; the versions are 0 (open) and 1
 *       (consumed).</li>
 *   <li><b>No listing.</b> The old interfaces cannot list a subject's links: {@code openFor}
 *       throws {@link UnsupportedOperationException}; the cases look the records up one by
 *       one instead.</li>
 *   <li><b>One purpose, one link per issue.</b> A record of another purpose or a generation is
 *       refused.</li>
 *   <li><b>Claim and retire are two steps,</b> as up to 00.85.00: overlapping claims of
 *       siblings can each succeed. Only a {@code SingleUseTokenStore} (for example
 *       {@code InMemorySingleUseTokenStore}) redeems atomically.</li>
 * </ul>
 *
 * @param <R> the record type of the adapter
 */
interface LegacySubjectAdapterContract<R extends SingleUseTokenRecord<R>>
    extends SingleUseTokenStoreContract<R> {

  /** The reason of the cases the old interfaces cannot take part in. */
  String TWO_STEP_CLAIM = "the old interfaces claim and remove the siblings in two steps, as up"
      + " to 00.85.00; atomic redemption needs a SingleUseTokenStore";

  @Override
  default boolean processScoped() {
    return true;
  }

  @Override
  default java.util.Optional<SingleUseTokenStore<R>> newOwnerBoundedStore(int maxOpenPerOwner) {
    return java.util.Optional.empty();
  }

  // ------------------------------------------------- no listing

  @Override
  @Test
  @DisplayName("issue stores the record OPEN; openFor is not supported (no listing)")
  default void issueStoresTheRecordsOpen() {
    SingleUseTokenStore<R> store = newStore();
    assertEquals(0, issue(store, ALICE, "a1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
    R stored = store.find(PURPOSE, "a1").orElseThrow();
    assertEquals(SingleUseState.OPEN, stored.state());
    assertEquals(ALICE, stored.owner());
    assertTrue(store.find(OTHER_PURPOSE, "a1").isEmpty(), "a lookup key is scoped to its purpose");
    assertThrows(UnsupportedOperationException.class, () -> store.openFor(ALICE, PURPOSE, T0));
  }

  @Override
  @Test
  @DisplayName("openFor is not supported (no listing)")
  default void openForListsRedeemableRecords() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    assertThrows(UnsupportedOperationException.class, () -> store.openFor(ALICE, PURPOSE, T0));
  }

  @Override
  @Test
  @DisplayName("NONE leaves the owner's open siblings open")
  default void ruleNoneLeavesSiblingsOpen() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    assertEquals(0, issue(store, ALICE, "a2", SiblingRule.NONE));
    assertEquals(SingleUseState.OPEN, stateOf(store, "a1"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "a2"));
  }

  @Override
  @Test
  @DisplayName("a claim succeeds once; the second is AlreadyUsed")
  default void claimSucceedsOnce() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

    ClaimOutcome<R> first = store.claim(PURPOSE, "a1", T0.plusSeconds(1),
        SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
    ClaimOutcome<R> second = store.claim(PURPOSE, "a1", T0.plusSeconds(2),
        SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

    ClaimOutcome.Claimed<?> claimed = assertInstanceOf(ClaimOutcome.Claimed.class, first);
    assertEquals(SingleUseState.CONSUMED, claimed.record().state());
    assertEquals(0, claimed.retiredSiblings());
    assertInstanceOf(ClaimOutcome.AlreadyUsed.class, second);
    assertEquals(SingleUseState.CONSUMED, stateOf(store, "a1"));
  }

  @Override
  @Test
  @DisplayName("32 overlapping issues for one owner leave exactly one record (the others are"
      + " deleted)")
  default void concurrentIssuesLeaveExactlyOneOpen() throws Exception {
    for (int run = 0; run < 10; run++) {
      SingleUseTokenStore<R> store = newStore();
      String prefix = "r" + run + "-t";
      List<Integer> removed = ContractRace.run(RACE_THREADS, i -> () -> issue(store, ALICE,
          prefix + i, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
      int stored = 0;
      for (int i = 0; i < RACE_THREADS; i++) {
        if (store.find(PURPOSE, prefix + i).isPresent()) {
          stored++;
          assertEquals(SingleUseState.OPEN, stateOf(store, prefix + i));
        }
      }
      assertEquals(1, stored, "run " + run + ": exactly one record stays");
      assertEquals(RACE_THREADS - 1, removed.stream().mapToInt(Integer::intValue).sum(),
          "run " + run + ": every record but one was removed exactly once");
    }
  }

  // ------------------------------------------------- deleted, not retired

  @Override
  @Test
  @DisplayName("issue removes the owner's siblings of the purpose and nothing else (deleted, not"
      + " retired; one purpose)")
  default void issueRetiresOpenSiblingsOnly() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    issue(store, ALICE, "a2", SiblingRule.NONE);
    issue(store, ALICE, "a3", SiblingRule.NONE);
    assertInstanceOf(ClaimOutcome.Claimed.class, store.claim(PURPOSE, "a3", T0, SiblingRule.NONE));
    issue(store, BOB, "b1", SiblingRule.NONE);
    issue(store, ALICE_ELSEWHERE, "x1", SiblingRule.NONE);
    assertThrows(IllegalArgumentException.class, () -> store.issueReplacingOpen(ALICE,
        List.of(newRecord(OTHER_PURPOSE, ALICE, "o1", T0, T0.plus(TTL))), T0, SiblingRule.NONE),
        "another purpose");

    assertEquals(3, issue(store, ALICE, "a4", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM),
        "the consumed sibling is removed with the open ones");

    assertNull(stateOf(store, "a1"));
    assertNull(stateOf(store, "a2"));
    assertNull(stateOf(store, "a3"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "a4"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "b1"), "another owner's record stays open");
    assertEquals(SingleUseState.OPEN, stateOf(store, "x1"),
        "the same key in another tenant is another owner");
  }

  @Override
  @Test
  @DisplayName("RETIRE_ON_ISSUE removes on issue as well (deleted, not retired)")
  default void retireOnIssueRetiresOnIssue() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.RETIRE_ON_ISSUE);
    assertEquals(1, issue(store, ALICE, "a2", SiblingRule.RETIRE_ON_ISSUE));
    assertNull(stateOf(store, "a1"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "a2"));
  }

  @Override
  @Test
  @DisplayName("issue removes expired siblings as well (deleted, not retired; no expired state)")
  default void issueMarksExpiredSiblingsExpired() {
    SingleUseTokenStore<R> store = newStore();
    store.issueReplacingOpen(ALICE, List.of(
        newRecord(PURPOSE, ALICE, "a1", T0, T0.plusSeconds(10))), T0, SiblingRule.NONE)
        .getOrThrow();
    issue(store, ALICE, "a2", SiblingRule.NONE);

    Instant later = T0.plusSeconds(10);
    int removed = store.issueReplacingOpen(ALICE, List.of(
        newRecord(PURPOSE, ALICE, "a3", later, later.plus(TTL))), later,
        SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM).getOrThrow();

    assertEquals(2, removed);
    assertNull(stateOf(store, "a1"));
    assertNull(stateOf(store, "a2"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "a3"));
    assertInstanceOf(ClaimOutcome.Unknown.class,
        store.claim(PURPOSE, "a1", later, SiblingRule.NONE));
  }

  @Override
  @Test
  @DisplayName("after a second request the first token is unknown (deleted, not retired)")
  default void displacedTokenIsRetired() {
    SingleUseTokenStore<R> store = newStore();
    SiblingRule rule = SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM;
    issue(store, ALICE, "t1", rule);
    issue(store, ALICE, "t2", rule);

    assertInstanceOf(ClaimOutcome.Claimed.class, store.claim(PURPOSE, "t2", T0, rule));
    assertInstanceOf(ClaimOutcome.Unknown.class, store.claim(PURPOSE, "t1", T0, rule));
  }

  @Override
  @Test
  @DisplayName("RETIRE_ON_ISSUE_AND_CLAIM: a claim removes the owner's other records (deleted,"
      + " not retired)")
  default void claimRetiresSiblings() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    issue(store, ALICE, "a2", SiblingRule.NONE);
    issue(store, ALICE, "a3", SiblingRule.NONE);
    issue(store, BOB, "b1", SiblingRule.NONE);

    ClaimOutcome.Claimed<?> claimed = assertInstanceOf(ClaimOutcome.Claimed.class,
        store.claim(PURPOSE, "a2", T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));

    assertEquals(2, claimed.retiredSiblings());
    assertNull(stateOf(store, "a1"));
    assertEquals(SingleUseState.CONSUMED, stateOf(store, "a2"));
    assertNull(stateOf(store, "a3"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "b1"), "another owner's record stays open");
    assertInstanceOf(ClaimOutcome.Unknown.class,
        store.claim(PURPOSE, "a3", T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
  }

  @Override
  @Test
  @DisplayName("a claim increases the version of the claimed record; removed siblings are gone"
      + " (versions 0 and 1 only)")
  default void stateChangesIncreaseTheVersion() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    issue(store, ALICE, "a2", SiblingRule.NONE);
    long issued = store.find(PURPOSE, "a1").orElseThrow().version();

    store.claim(PURPOSE, "a1", T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

    assertEquals(issued + 1, store.find(PURPOSE, "a1").orElseThrow().version());
    assertTrue(store.find(PURPOSE, "a2").isEmpty());
  }

  @Override
  @Test
  @DisplayName("retireOpen removes every record of the owner, consumed ones included (deleted,"
      + " not retired)")
  default void retireOpenRetiresOpenRecords() {
    SingleUseTokenStore<R> store = newStore();
    store.issueReplacingOpen(ALICE, List.of(
        newRecord(PURPOSE, ALICE, "short", T0, T0.plusSeconds(10))), T0, SiblingRule.NONE)
        .getOrThrow();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    issue(store, ALICE, "a2", SiblingRule.NONE);
    store.claim(PURPOSE, "a2", T0, SiblingRule.NONE);
    issue(store, BOB, "b1", SiblingRule.NONE);

    assertEquals(3, store.retireOpen(ALICE, PURPOSE, T0.plusSeconds(10)));

    assertNull(stateOf(store, "short"));
    assertNull(stateOf(store, "a1"));
    assertNull(stateOf(store, "a2"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "b1"));
    assertEquals(0, store.retireOpen(ALICE, PURPOSE, T0), "nothing is left");
    assertEquals(0, store.retireOpen(BOB, OTHER_PURPOSE, T0), "another purpose holds nothing");
  }

  @Override
  @Test
  @DisplayName("a store with room keeps consumed records; a retired one is removed (deleted,"
      + " not retired)")
  default void storeWithRoomKeepsClosedRecords() {
    SingleUseTokenStore<R> store = StoreBound.requireBounded(newBoundedStore(3));
    issue(store, BOB, "b1", SiblingRule.NONE);
    store.claim(PURPOSE, "b1", T0, SiblingRule.NONE);
    issue(store, CAROL, "c1", SiblingRule.NONE);
    store.retireOpen(CAROL, PURPOSE, T0);

    issue(store, ALICE, "a1", SiblingRule.NONE);

    assertEquals(SingleUseState.CONSUMED, stateOf(store, "b1"), "a replay is still recognised");
    assertNull(stateOf(store, "c1"));
  }

  @Override
  @Test
  @DisplayName("open and consumed records survive a restart; a displaced one is gone (deleted,"
      + " not retired)")
  default void recordsSurviveARestart() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
    issue(store, ALICE, "a2", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
    issue(store, BOB, "b1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
    store.claim(PURPOSE, "b1", T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

    SingleUseTokenStore<R> restarted =
        StoreRestart.requireRestarted(store, reopen(store), processScoped());

    assertInstanceOf(ClaimOutcome.Unknown.class,
        restarted.claim(PURPOSE, "a1", T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
    assertInstanceOf(ClaimOutcome.AlreadyUsed.class,
        restarted.claim(PURPOSE, "b1", T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
    assertInstanceOf(ClaimOutcome.Claimed.class,
        restarted.claim(PURPOSE, "a2", T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
  }

  // ------------------------------------------------- no expired state

  @Override
  @Test
  @DisplayName("a claim at or after the expiry is Expired; the record is left until the purge"
      + " (no expired state)")
  default void claimAfterExpiryIsExpired() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
    issue(store, BOB, "b1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

    ClaimOutcome.Expired<?> atExpiry = assertInstanceOf(ClaimOutcome.Expired.class,
        store.claim(PURPOSE, "a1", T0.plus(TTL), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
    assertEquals(SingleUseState.EXPIRED, atExpiry.record().state());
    assertEquals(SingleUseState.OPEN, stateOf(store, "a1"), "the old record knows no expiry mark");

    assertInstanceOf(ClaimOutcome.Claimed.class, store.claim(PURPOSE, "b1",
        T0.plus(TTL).minusMillis(1), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM),
        "a millisecond before the expiry the record still works");
    assertEquals(2, store.purgeExpired(T0.plus(TTL)),
        "the purge removes both expired records, the consumed one included");
    assertNull(stateOf(store, "a1"));
    assertNull(stateOf(store, "b1"));
  }

  @Override
  @Test
  @DisplayName("purgeExpired removes the expired records and keeps the others")
  default void purgeExpiredRemovesExpiredRecords() {
    SingleUseTokenStore<R> store = newStore();
    store.issueReplacingOpen(ALICE, List.of(
        newRecord(PURPOSE, ALICE, "short-open", T0, T0.plusSeconds(10))), T0, SiblingRule.NONE)
        .getOrThrow();
    store.issueReplacingOpen(ALICE, List.of(
        newRecord(PURPOSE, ALICE, "short-used", T0, T0.plusSeconds(10))), T0, SiblingRule.NONE)
        .getOrThrow();
    store.claim(PURPOSE, "short-used", T0.plusSeconds(1), SiblingRule.NONE);
    issue(store, ALICE, "long-open", SiblingRule.NONE);
    issue(store, BOB, "long-used", SiblingRule.NONE);
    store.claim(PURPOSE, "long-used", T0.plusSeconds(1), SiblingRule.NONE);

    assertEquals(0, store.purgeExpired(T0.plusSeconds(9)));
    assertEquals(2, store.purgeExpired(T0.plusSeconds(10)));

    assertNull(stateOf(store, "short-open"));
    assertNull(stateOf(store, "short-used"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "long-open"));
    assertEquals(SingleUseState.CONSUMED, stateOf(store, "long-used"),
        "a consumed record is kept until it expires, so a replay is still recognised");
  }

  // ------------------------------------------------- one purpose, one link per issue

  @Override
  @Test
  @DisplayName("a generation of several records is refused (one link per issue)")
  default void generationReplacesTheLastGeneration() {
    SingleUseTokenStore<R> store = newStore();
    assertThrows(IllegalArgumentException.class, () -> store.issueReplacingOpen(ALICE,
        List.of(open(ALICE, "g1-1"), open(ALICE, "g1-2")), T0, SiblingRule.RETIRE_ON_ISSUE));
    assertTrue(store.find(PURPOSE, "g1-1").isEmpty());
  }

  @Override
  @Test
  @DisplayName("issue rejects malformed input and a stored lookup key, and changes nothing"
      + " (one link per issue)")
  default void issueRejectsMalformedInput() {
    SingleUseTokenStore<R> store = newStore();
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
  default void claimLeavesTheGenerationOpen() {
    for (SiblingRule rule : List.of(SiblingRule.RETIRE_ON_ISSUE, SiblingRule.NONE)) {
      SingleUseTokenStore<R> store = newStore();
      issue(store, ALICE, "c1", SiblingRule.NONE);
      issue(store, ALICE, "c2", SiblingRule.NONE);
      issue(store, ALICE, "c3", SiblingRule.NONE);

      ClaimOutcome.Claimed<?> claimed = assertInstanceOf(ClaimOutcome.Claimed.class,
          store.claim(PURPOSE, "c2", T0, rule), rule.name());

      assertEquals(0, claimed.retiredSiblings(), rule.name());
      assertEquals(SingleUseState.OPEN, stateOf(store, "c1"), rule.name());
      assertEquals(SingleUseState.OPEN, stateOf(store, "c3"), rule.name());
    }
  }

  @Override
  @Test
  @DisplayName("a full store makes room by purging consumed and expired records (one link per"
      + " issue)")
  default void fullStorePurgesDeadRecords() {
    SingleUseTokenStore<R> store = StoreBound.requireBounded(newBoundedStore(2));
    issue(store, BOB, "b1", SiblingRule.NONE);
    store.claim(PURPOSE, "b1", T0.plusSeconds(1), SiblingRule.NONE);
    issue(store, CAROL, "c1", SiblingRule.NONE);

    assertTrue(store.issueReplacingOpen(ALICE, List.of(open(ALICE, "a1")), T0,
        SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM).isSuccess(), "the consumed record makes room");
    assertEquals(SingleUseState.OPEN, stateOf(store, "a1"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "c1"), "an open record is never displaced");
  }

  @Override
  @Test
  @DisplayName("a generation larger than the free room is refused (one link per issue)")
  default void generationLargerThanTheRoomIsRefused() {
    SingleUseTokenStore<R> store = StoreBound.requireBounded(newBoundedStore(3));
    issue(store, BOB, "b1", SiblingRule.NONE);
    assertThrows(IllegalArgumentException.class, () -> store.issueReplacingOpen(ALICE,
        List.of(open(ALICE, "a1"), open(ALICE, "a2"), open(ALICE, "a3")), T0,
        SiblingRule.RETIRE_ON_ISSUE));
  }

  // ------------------------------------------------- two-step claim

  @Override
  @Test
  @Disabled(TWO_STEP_CLAIM)
  @DisplayName("overlapping claims of different siblings: one succeeds (two-step claim)")
  default void concurrentSiblingClaimsSucceedOnce() {
    // See TWO_STEP_CLAIM.
  }
}
