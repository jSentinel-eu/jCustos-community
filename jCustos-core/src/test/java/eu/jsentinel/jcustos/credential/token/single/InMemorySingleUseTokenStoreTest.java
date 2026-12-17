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
package eu.jsentinel.jcustos.credential.token.single;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.util.CapacityBound;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link InMemorySingleUseTokenStore} (ER07-B.1): the sibling and capacity branches at their
 * boundaries, so that the mutation run of the core module sees every one of them. The generic
 * contract runs against the same store in {@code jCustos-persistence-testkit}.
 */
@DisplayName("ER07-B.1 - InMemorySingleUseTokenStore")
class InMemorySingleUseTokenStoreTest {

  static final TokenPurpose PURPOSE = TokenPurpose.PASSWORD_RESET;
  static final TokenPurpose OTHER = TokenPurpose.EMAIL_VERIFICATION;
  static final TokenOwner ALICE = TokenOwner.of("alice");
  static final TokenOwner BOB = TokenOwner.of("bob");
  static final TokenOwner CAROL = TokenOwner.of("carol");
  static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  static final Duration TTL = Duration.ofMinutes(15);

  static BasicSingleUseToken record(TokenPurpose purpose, TokenOwner owner, String key,
                                    Instant issuedAt, Instant expiresAt) {
    return new BasicSingleUseToken(purpose, owner, key, new byte[0], issuedAt, expiresAt,
        SingleUseState.OPEN, 0L);
  }

  static BasicSingleUseToken open(TokenOwner owner, String key) {
    return record(PURPOSE, owner, key, T0, T0.plus(TTL));
  }

  static Result<Integer, TokenCapacityExceeded> issue(
      InMemorySingleUseTokenStore<BasicSingleUseToken> store, TokenOwner owner, SiblingRule rule,
      String... keys) {
    List<BasicSingleUseToken> fresh = new ArrayList<>();
    for (String key : keys) {
      fresh.add(open(owner, key));
    }
    return store.issueReplacingOpen(owner, fresh, T0, rule);
  }

  static SingleUseState state(InMemorySingleUseTokenStore<BasicSingleUseToken> store,
                              String key) {
    return store.find(PURPOSE, key).map(BasicSingleUseToken::state).orElse(null);
  }

  static TokenCapacityExceeded refusal(Result<Integer, TokenCapacityExceeded> result) {
    if (result instanceof Result.Failure<Integer, TokenCapacityExceeded> failure) {
      return failure.error();
    }
    throw new AssertionError("expected a refusal, was " + result);
  }

  @Nested
  @DisplayName("construction")
  class Construction {

    @Test
    @DisplayName("bounds must be positive")
    void boundsMustBePositive() {
      assertThrows(IllegalArgumentException.class, () -> new InMemorySingleUseTokenStore<>(0));
      assertThrows(IllegalArgumentException.class,
          () -> new InMemorySingleUseTokenStore<>(10, 0));
      assertEquals(0, new InMemorySingleUseTokenStore<BasicSingleUseToken>().size());
    }

    @Test
    @DisplayName("the default store is bounded to CapacityBound.DEFAULT_MAX_ENTRIES")
    void defaultStoreIsBounded() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      List<BasicSingleUseToken> fill = new ArrayList<>();
      for (int i = 0; i < CapacityBound.DEFAULT_MAX_ENTRIES; i++) {
        fill.add(open(ALICE, "k" + i));
      }
      store.issueReplacingOpen(ALICE, fill, T0, SiblingRule.NONE).getOrThrow();
      assertEquals(CapacityBound.DEFAULT_MAX_ENTRIES, store.size());
      assertEquals(TokenCapacityExceeded.Scope.STORE,
          refusal(issue(store, BOB, SiblingRule.NONE, "b1")).scope());
    }

    @Test
    @DisplayName("the default store has no bound per owner")
    void defaultStoreHasNoOwnerBound() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(50);
      for (int i = 0; i < 50; i++) {
        issue(store, ALICE, SiblingRule.NONE, "k" + i).getOrThrow();
      }
      assertEquals(50, store.openFor(ALICE, PURPOSE, T0).size());
    }
  }

  @Nested
  @DisplayName("capacity of the store")
  class StoreCapacity {

    @Test
    @DisplayName("exactly full after the issue is admitted without purging closed records")
    void exactlyFullIsAdmitted() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(3);
      issue(store, BOB, SiblingRule.NONE, "b1").getOrThrow();
      store.claim(stored(store, PURPOSE, "b1"), T0, SiblingRule.NONE);
      issue(store, CAROL, SiblingRule.NONE, "c1").getOrThrow();

      assertTrue(issue(store, ALICE, SiblingRule.NONE, "a1").isSuccess());

      assertEquals(3, store.size());
      assertEquals(SingleUseState.CONSUMED, state(store, "b1"), "no purge was needed");
    }

    @Test
    @DisplayName("one over the bound purges closed records and is admitted")
    void oneOverPurgesClosedRecords() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(2);
      issue(store, BOB, SiblingRule.NONE, "b1").getOrThrow();
      store.claim(stored(store, PURPOSE, "b1"), T0, SiblingRule.NONE);
      issue(store, CAROL, SiblingRule.NONE, "c1").getOrThrow();

      assertTrue(issue(store, ALICE, SiblingRule.NONE, "a1").isSuccess());

      assertEquals(2, store.size());
      assertEquals(null, state(store, "b1"), "the consumed record made room");
      assertEquals(SingleUseState.OPEN, state(store, "c1"));
    }

    @Test
    @DisplayName("one over the bound with only open records is refused and changes nothing")
    void oneOverWithOpenRecordsIsRefused() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(2);
      issue(store, BOB, SiblingRule.NONE, "b1").getOrThrow();
      issue(store, CAROL, SiblingRule.NONE, "c1").getOrThrow();

      TokenCapacityExceeded refused = refusal(
          issue(store, ALICE, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM, "a1"));

      assertEquals("credential/single-use-token-store-capacity-exceeded", refused.code());
      assertEquals(TokenCapacityExceeded.Scope.STORE, refused.scope());
      assertEquals(2, store.size());
      assertEquals(SingleUseState.OPEN, state(store, "b1"));
      assertEquals(SingleUseState.OPEN, state(store, "c1"));
    }

    @Test
    @DisplayName("the owner's retired siblings count as free; the store never grows past the bound")
    void retiredSiblingsCountAsFree() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(3);
      issue(store, ALICE, SiblingRule.NONE, "a1", "a2").getOrThrow();
      issue(store, BOB, SiblingRule.NONE, "b1").getOrThrow();

      assertEquals(2, issue(store, ALICE, SiblingRule.RETIRE_ON_ISSUE, "a3", "a4").getOrThrow());

      assertEquals(3, store.size(), "the retired siblings were purged to make room");
      assertEquals(null, state(store, "a1"));
      assertEquals(null, state(store, "a2"));
      assertEquals(SingleUseState.OPEN, state(store, "a3"));
      assertEquals(SingleUseState.OPEN, state(store, "a4"));
      assertEquals(SingleUseState.OPEN, state(store, "b1"));
    }

    @Test
    @DisplayName("retired siblings make room without a purge: closed records of others are kept")
    void retiredSiblingsMakeRoomWithoutAPurge() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(5);
      issue(store, ALICE, SiblingRule.NONE, "a1", "a2").getOrThrow();
      issue(store, BOB, SiblingRule.NONE, "b1").getOrThrow();
      store.claim(stored(store, PURPOSE, "b1"), T0, SiblingRule.NONE);

      // 3 records - 2 retired + 2 fresh = 3 <= 5, and 3 + 2 = 5 after the retirement: no purge.
      assertEquals(2, issue(store, ALICE, SiblingRule.RETIRE_ON_ISSUE, "a3", "a4").getOrThrow());

      assertEquals(5, store.size());
      assertEquals(SingleUseState.CONSUMED, state(store, "b1"), "a replay is still recognised");
      assertEquals(SingleUseState.RETIRED, state(store, "a1"));
    }

    @Test
    @DisplayName("after a purge the retired siblings still count as free")
    void retiredSiblingsCountAsFreeAfterAPurge() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(3);
      issue(store, ALICE, SiblingRule.NONE, "a1").getOrThrow();
      issue(store, BOB, SiblingRule.NONE, "b1").getOrThrow();
      store.claim(stored(store, PURPOSE, "b1"), T0, SiblingRule.NONE);
      issue(store, CAROL, SiblingRule.NONE, "c1").getOrThrow();

      // 3 - 1 + 2 = 4 > 3: purge b1; then 2 - 1 + 2 = 3 <= 3: admitted.
      assertEquals(1, issue(store, ALICE, SiblingRule.RETIRE_ON_ISSUE, "a2", "a3").getOrThrow());

      assertEquals(3, store.size());
      assertEquals(null, state(store, "b1"));
      assertEquals(null, state(store, "a1"), "the retired sibling was purged to make room");
      assertEquals(SingleUseState.OPEN, state(store, "c1"));
    }

    @Test
    @DisplayName("siblings count as free only under a rule that retires them")
    void siblingsCountAsFreeOnlyWhenRetired() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(2);
      issue(store, ALICE, SiblingRule.NONE, "a1").getOrThrow();
      issue(store, BOB, SiblingRule.NONE, "b1").getOrThrow();

      assertEquals(TokenCapacityExceeded.Scope.STORE,
          refusal(issue(store, ALICE, SiblingRule.NONE, "a2")).scope());
      assertEquals(SingleUseState.OPEN, state(store, "a1"));
      assertEquals(1, issue(store, ALICE, SiblingRule.RETIRE_ON_ISSUE, "a2").getOrThrow());
    }

    @Test
    @DisplayName("a record that expired while open is purged to make room")
    void expiredOpenRecordsArePurged() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(1);
      store.issueReplacingOpen(BOB, List.of(record(PURPOSE, BOB, "b1", T0, T0.plusSeconds(1))),
          T0, SiblingRule.NONE).getOrThrow();

      Instant later = T0.plusSeconds(1);
      assertTrue(store.issueReplacingOpen(ALICE,
          List.of(record(PURPOSE, ALICE, "a1", later, later.plus(TTL))), later,
          SiblingRule.NONE).isSuccess());
      assertEquals(1, store.size());
      assertTrue(store.find(PURPOSE, "b1").isEmpty());
    }

    @Test
    @DisplayName("the owner's expired open siblings are not counted twice after the purge")
    void expiredSiblingsAreRecountedAfterThePurge() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(2);
      store.issueReplacingOpen(ALICE, List.of(record(PURPOSE, ALICE, "a1", T0, T0.plusSeconds(1))),
          T0, SiblingRule.NONE).getOrThrow();
      issue(store, BOB, SiblingRule.NONE, "b1").getOrThrow();

      // Bound 2, full: a1 is alice's sibling but has expired. Counted as freed before the purge
      // and gone after it, so only the recount sees that two fresh records do not fit beside b1.
      Instant later = T0.plusSeconds(1);
      Result<Integer, TokenCapacityExceeded> result = store.issueReplacingOpen(ALICE,
          List.of(record(PURPOSE, ALICE, "a2", later, later.plus(TTL)),
              record(PURPOSE, ALICE, "a3", later, later.plus(TTL))),
          later, SiblingRule.RETIRE_ON_ISSUE);

      assertEquals(TokenCapacityExceeded.Scope.STORE, refusal(result).scope());
      assertEquals(1, store.size(), "only the expired a1 was purged");
      assertTrue(store.find(PURPOSE, "a2").isEmpty());
      assertEquals(SingleUseState.OPEN, state(store, "b1"));
    }
  }

  @Nested
  @DisplayName("purge gate (JS-SEC-074, CWE-400/CWE-770)")
  class PurgeGate {

    /** A store of {@code bound} records, full of open, unexpired records of other owners. */
    private InMemorySingleUseTokenStore<BasicSingleUseToken> fullOfOpenRecords(int bound) {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store =
          new InMemorySingleUseTokenStore<>(bound);
      for (int i = 0; i < bound; i++) {
        issue(store, TokenOwner.of("holder-" + i), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM,
            "h" + i).getOrThrow();
      }
      return store;
    }

    @Test
    @DisplayName("a store full of open, unexpired records refuses without scanning")
    void fullStoreOfLiveRecordsRefusesWithoutAScan() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = fullOfOpenRecords(3);

      for (int i = 0; i < 100; i++) {
        assertEquals(TokenCapacityExceeded.Scope.STORE, refusal(issue(store,
            TokenOwner.of("stranger-" + i), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM, "s" + i))
            .scope());
      }

      assertEquals(0, store.scanCount(), "nothing could be freed, so nothing was scanned");
      assertEquals(3, store.size());
    }

    @Test
    @DisplayName("a closed record opens the gate once; after the purge the gate is shut again")
    void closedRecordOpensTheGateOnce() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(2);
      issue(store, BOB, SiblingRule.NONE, "b1").getOrThrow();
      store.claim(stored(store, PURPOSE, "b1"), T0, SiblingRule.NONE);
      issue(store, CAROL, SiblingRule.NONE, "c1").getOrThrow();

      assertTrue(issue(store, ALICE, SiblingRule.NONE, "a1").isSuccess());
      assertEquals(1, store.scanCount(), "the consumed record made the scan worthwhile");

      refusal(issue(store, TokenOwner.of("dave"), SiblingRule.NONE, "d1"));
      assertEquals(1, store.scanCount(), "the purge left no closed record behind");
    }

    @Test
    @DisplayName("records retired on issue open the gate")
    void retiredOnIssueOpensTheGate() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(3);
      issue(store, ALICE, SiblingRule.NONE, "a1").getOrThrow();
      issue(store, BOB, SiblingRule.NONE, "b1").getOrThrow();
      issue(store, ALICE, SiblingRule.RETIRE_ON_ISSUE, "a2").getOrThrow();
      assertEquals(0, store.scanCount());

      assertTrue(issue(store, CAROL, SiblingRule.NONE, "c1").isSuccess());

      assertEquals(1, store.scanCount());
      assertEquals(null, state(store, "a1"), "the retired record made room");
    }

    @Test
    @DisplayName("records retired by retireOpen open the gate")
    void retireOpenOpensTheGate() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = fullOfOpenRecords(2);
      store.retireOpen(TokenOwner.of("holder-0"), PURPOSE, T0);

      assertTrue(issue(store, ALICE, SiblingRule.NONE, "a1").isSuccess());

      assertEquals(1, store.scanCount());
      assertEquals(null, state(store, "h0"));
    }

    @Test
    @DisplayName("an owner replacing its token in a full store drops only its siblings, no scan")
    void ownerReplacementDropsOnlyItsSiblings() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(2);
      issue(store, ALICE, SiblingRule.NONE, "a1").getOrThrow();
      issue(store, BOB, SiblingRule.NONE, "b1").getOrThrow();

      assertEquals(1, issue(store, ALICE, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM, "a2")
          .getOrThrow());
      assertEquals(0, store.scanCount());
      assertEquals(null, state(store, "a1"));

      refusal(issue(store, CAROL, SiblingRule.NONE, "c1"));
      assertEquals(0, store.scanCount(), "the dropped sibling left no closed record behind");
      assertEquals(store.size(), store.indexedKeys(), "the dropped sibling left the index too");
    }

    @Test
    @DisplayName("the scan keeps the earliest expiry of the records it keeps")
    void scanKeepsTheEarliestExpiry() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(3);
      issue(store, BOB, SiblingRule.NONE, "b1").getOrThrow();
      store.claim(stored(store, PURPOSE, "b1"), T0, SiblingRule.NONE);
      Instant soon = T0.plusSeconds(5);
      store.issueReplacingOpen(CAROL, List.of(record(PURPOSE, CAROL, "c1", T0, soon)), T0,
          SiblingRule.NONE).getOrThrow();
      issue(store, TokenOwner.of("dave"), SiblingRule.NONE, "d1").getOrThrow();
      issue(store, ALICE, SiblingRule.NONE, "a1").getOrThrow();
      assertEquals(1, store.scanCount(), "the consumed b1 was purged");

      assertTrue(store.issueReplacingOpen(TokenOwner.of("erin"),
          List.of(record(PURPOSE, TokenOwner.of("erin"), "e1", soon, soon.plus(TTL))), soon,
          SiblingRule.NONE).isSuccess(), "c1 expired at the earliest expiry the scan kept");
      assertEquals(2, store.scanCount());
      assertTrue(store.find(PURPOSE, "c1").isEmpty());
    }

    @Test
    @DisplayName("a claim of an expired record counts it as closed")
    void expiredClaimCountsAsClosed() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(2);
      Instant expiry = T0.plusSeconds(1);
      store.issueReplacingOpen(ALICE, List.of(record(PURPOSE, ALICE, "a1", T0, expiry)), T0,
          SiblingRule.NONE).getOrThrow();
      assertInstanceOf(ClaimOutcome.Expired.class,
          store.claim(stored(store, PURPOSE, "a1"), expiry, SiblingRule.NONE));
      store.issueReplacingOpen(BOB, List.of(record(PURPOSE, BOB, "b1", expiry, expiry.plus(TTL))),
          expiry, SiblingRule.NONE).getOrThrow();
      // Full: the expired a1 is purged and must leave the closed count at zero, not below.
      store.issueReplacingOpen(CAROL,
          List.of(record(PURPOSE, CAROL, "c1", expiry, expiry.plus(TTL))), expiry,
          SiblingRule.NONE).getOrThrow();
      store.claim(stored(store, PURPOSE, "b1"), expiry, SiblingRule.NONE);

      assertTrue(store.issueReplacingOpen(TokenOwner.of("dave"),
          List.of(record(PURPOSE, TokenOwner.of("dave"), "d1", expiry, expiry.plus(TTL))),
          expiry, SiblingRule.NONE).isSuccess(), "the consumed b1 opened the gate");
      assertTrue(store.find(PURPOSE, "b1").isEmpty());
      assertEquals(store.size(), store.indexedKeys());
    }

    @Test
    @DisplayName("the earliest expiry opens the gate at, not before, the expiry")
    void earliestExpiryOpensTheGateAtTheExpiry() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(1);
      Instant expiry = T0.plusSeconds(1);
      store.issueReplacingOpen(BOB, List.of(record(PURPOSE, BOB, "b1", T0, expiry)), T0,
          SiblingRule.NONE).getOrThrow();

      Instant before = expiry.minusNanos(1);
      refusal(store.issueReplacingOpen(ALICE,
          List.of(record(PURPOSE, ALICE, "a0", before, before.plus(TTL))), before,
          SiblingRule.NONE));
      assertEquals(0, store.scanCount(), "nothing had expired yet");

      assertTrue(store.issueReplacingOpen(ALICE,
          List.of(record(PURPOSE, ALICE, "a1", expiry, expiry.plus(TTL))), expiry,
          SiblingRule.NONE).isSuccess());
      assertEquals(1, store.scanCount());

      refusal(store.issueReplacingOpen(CAROL,
          List.of(record(PURPOSE, CAROL, "c1", expiry, expiry.plus(TTL))), expiry,
          SiblingRule.NONE));
      assertEquals(1, store.scanCount(), "the scan moved the earliest expiry to a1's");
    }

    @Test
    @DisplayName("purgeExpired keeps the gate's counts: a purged closed record no longer opens it")
    void purgeExpiredKeepsTheCounts() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(2);
      store.issueReplacingOpen(BOB, List.of(record(PURPOSE, BOB, "b1", T0, T0.plusSeconds(1))),
          T0, SiblingRule.NONE).getOrThrow();
      store.claim(stored(store, PURPOSE, "b1"), T0, SiblingRule.NONE);
      issue(store, CAROL, SiblingRule.NONE, "c1").getOrThrow();

      Instant later = T0.plusSeconds(1);
      assertEquals(1, store.purgeExpired(later));
      assertEquals(1, store.scanCount());
      assertTrue(store.issueReplacingOpen(ALICE,
          List.of(record(PURPOSE, ALICE, "a1", later, later.plus(TTL))), later,
          SiblingRule.NONE).isSuccess());

      refusal(store.issueReplacingOpen(TokenOwner.of("dave"),
          List.of(record(PURPOSE, TokenOwner.of("dave"), "d1", later, later.plus(TTL))), later,
          SiblingRule.NONE));
      assertEquals(1, store.scanCount(), "no closed or expired record is left to free");
    }

    @Test
    @DisplayName("a claim that consumes and retires siblings opens the gate")
    void claimOpensTheGate() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(3);
      issue(store, ALICE, SiblingRule.NONE, "a1").getOrThrow();
      issue(store, ALICE, SiblingRule.NONE, "a2").getOrThrow();
      issue(store, BOB, SiblingRule.NONE, "b1").getOrThrow();
      store.claim(stored(store, PURPOSE, "a1"), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

      assertTrue(store.issueReplacingOpen(CAROL, List.of(open(CAROL, "c1"), open(CAROL, "c2")),
          T0, SiblingRule.NONE).isSuccess(), "the consumed and the retired record made room");
      assertEquals(1, store.scanCount());
      assertEquals(SingleUseState.OPEN, state(store, "b1"));
    }

    @Test
    @DisplayName("mass requests against a full default store stay cheap (cf. JS-SEC-074, 144 s)")
    void massRequestsAgainstAFullStoreStayCheap() {
      int bound = CapacityBound.DEFAULT_MAX_ENTRIES;
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = fullOfOpenRecords(bound);

      int requests = 50_000;
      long start = System.nanoTime();
      for (int i = 0; i < requests; i++) {
        Result<Integer, TokenCapacityExceeded> result = issue(store,
            TokenOwner.of("anonymous-" + i), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM, "x" + i);
        assertTrue(result.isFailure());
      }
      Duration took = Duration.ofNanos(System.nanoTime() - start);

      assertEquals(bound, store.size());
      assertEquals(0, store.scanCount());
      // With a full scan per refusal this took about 2.5 ms per request (about 125 s).
      assertTrue(took.compareTo(Duration.ofSeconds(10)) < 0,
          "50 000 refused issues took " + took.toMillis() + " ms");
    }
  }

  @Nested
  @DisplayName("bound per owner")
  class OwnerCapacity {

    @Test
    @DisplayName("NONE: the owner's live open records count; at the bound the next is refused")
    void ruleNoneCountsLiveOpenRecords() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store =
          new InMemorySingleUseTokenStore<>(100, 2);
      issue(store, ALICE, SiblingRule.NONE, "a1").getOrThrow();
      issue(store, ALICE, SiblingRule.NONE, "a2").getOrThrow();

      TokenCapacityExceeded refused = refusal(issue(store, ALICE, SiblingRule.NONE, "a3"));

      assertEquals("credential/single-use-token-owner-capacity-exceeded", refused.code());
      assertEquals(TokenCapacityExceeded.Scope.OWNER, refused.scope());
      assertEquals(2, store.size());
    }

    @Test
    @DisplayName("NONE: records that expired while open do not count")
    void expiredRecordsDoNotCount() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store =
          new InMemorySingleUseTokenStore<>(100, 1);
      store.issueReplacingOpen(ALICE, List.of(record(PURPOSE, ALICE, "a1", T0, T0.plusSeconds(1))),
          T0, SiblingRule.NONE).getOrThrow();
      Instant later = T0.plusSeconds(1);
      assertTrue(store.issueReplacingOpen(ALICE,
          List.of(record(PURPOSE, ALICE, "a2", later, later.plus(TTL))), later,
          SiblingRule.NONE).isSuccess());
    }

    @Test
    @DisplayName("a retiring rule counts only the fresh records")
    void retiringRuleCountsOnlyFreshRecords() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store =
          new InMemorySingleUseTokenStore<>(100, 2);
      issue(store, ALICE, SiblingRule.NONE, "a1", "a2").getOrThrow();

      assertEquals(2, issue(store, ALICE, SiblingRule.RETIRE_ON_ISSUE, "a3", "a4").getOrThrow());
      assertEquals(TokenCapacityExceeded.Scope.OWNER,
          refusal(issue(store, ALICE, SiblingRule.RETIRE_ON_ISSUE, "a5", "a6", "a7")).scope());
      assertEquals(SingleUseState.OPEN, state(store, "a3"), "the refusal retired nothing");
    }
  }

  @Nested
  @DisplayName("siblings")
  class Siblings {

    @Test
    @DisplayName("issue: open siblings become RETIRED, expired open siblings EXPIRED and uncounted")
    void issueClosesSiblings() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      store.issueReplacingOpen(ALICE, List.of(record(PURPOSE, ALICE, "old", T0, T0.plusSeconds(1))),
          T0, SiblingRule.NONE).getOrThrow();
      issue(store, ALICE, SiblingRule.NONE, "a1").getOrThrow();
      Instant later = T0.plusSeconds(1);

      int retired = store.issueReplacingOpen(ALICE,
          List.of(record(PURPOSE, ALICE, "a2", later, later.plus(TTL))), later,
          SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM).getOrThrow();

      assertEquals(1, retired);
      assertEquals(SingleUseState.EXPIRED, state(store, "old"));
      assertEquals(SingleUseState.RETIRED, state(store, "a1"));
      assertEquals(1L, store.find(PURPOSE, "a1").orElseThrow().version());
    }

    @Test
    @DisplayName("claim: under RETIRE_ON_ISSUE_AND_CLAIM the siblings are retired in the same step")
    void claimRetiresSiblings() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      issue(store, ALICE, SiblingRule.NONE, "a1", "a2", "a3").getOrThrow();
      issue(store, BOB, SiblingRule.NONE, "b1").getOrThrow();

      ClaimOutcome.Claimed<?> claimed = assertInstanceOf(ClaimOutcome.Claimed.class,
          store.claim(stored(store, PURPOSE, "a1"), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));

      assertEquals(2, claimed.retiredSiblings());
      assertEquals(SingleUseState.CONSUMED, state(store, "a1"));
      assertEquals(SingleUseState.RETIRED, state(store, "a2"));
      assertEquals(SingleUseState.RETIRED, state(store, "a3"));
      assertEquals(SingleUseState.OPEN, state(store, "b1"));
    }

    @Test
    @DisplayName("claim: under RETIRE_ON_ISSUE and NONE the siblings stay open")
    void claimKeepsSiblings() {
      for (SiblingRule rule : List.of(SiblingRule.RETIRE_ON_ISSUE, SiblingRule.NONE)) {
        InMemorySingleUseTokenStore<BasicSingleUseToken> store =
            new InMemorySingleUseTokenStore<>();
        issue(store, ALICE, SiblingRule.NONE, "a1", "a2").getOrThrow();
        ClaimOutcome.Claimed<?> claimed = assertInstanceOf(ClaimOutcome.Claimed.class,
            store.claim(stored(store, PURPOSE, "a1"), T0, rule));
        assertEquals(0, claimed.retiredSiblings(), rule.name());
        assertEquals(SingleUseState.OPEN, state(store, "a2"), rule.name());
      }
    }

    @Test
    @DisplayName("claim: siblings that expired while open become EXPIRED and are not counted")
    void claimExpiresExpiredSiblings() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      store.issueReplacingOpen(ALICE, List.of(record(PURPOSE, ALICE, "old", T0, T0.plusSeconds(1))),
          T0, SiblingRule.NONE).getOrThrow();
      issue(store, ALICE, SiblingRule.NONE, "a1").getOrThrow();

      ClaimOutcome.Claimed<?> claimed = assertInstanceOf(ClaimOutcome.Claimed.class,
          store.claim(stored(store, PURPOSE, "a1"), T0.plusSeconds(1),
              SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));

      assertEquals(0, claimed.retiredSiblings());
      assertEquals(SingleUseState.EXPIRED, state(store, "old"));
    }

    @Test
    @DisplayName("claim reports the final state of a closed record and leaves it unchanged")
    void claimReportsFinalStates() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      issue(store, ALICE, SiblingRule.NONE, "used", "retired").getOrThrow();
      store.claim(stored(store, PURPOSE, "used"), T0, SiblingRule.NONE);
      store.retireOpen(ALICE, PURPOSE, T0);
      store.issueReplacingOpen(BOB, List.of(record(PURPOSE, BOB, "expired", T0, T0.plusSeconds(1))),
          T0, SiblingRule.NONE).getOrThrow();
      ClaimOutcome.Expired<?> expired = assertInstanceOf(ClaimOutcome.Expired.class,
          store.claim(stored(store, PURPOSE, "expired"), T0.plusSeconds(1), SiblingRule.NONE));
      assertEquals(SingleUseState.EXPIRED, expired.record().state());
      assertEquals(1L, expired.record().version());
      assertEquals(SingleUseState.EXPIRED, state(store, "expired"));

      BasicSingleUseToken usedBefore = store.find(PURPOSE, "used").orElseThrow();
      assertSame(usedBefore, assertInstanceOf(ClaimOutcome.AlreadyUsed.class,
          store.claim(stored(store, PURPOSE, "used"), T0, SiblingRule.NONE)).record());
      BasicSingleUseToken retiredBefore = store.find(PURPOSE, "retired").orElseThrow();
      assertSame(retiredBefore, assertInstanceOf(ClaimOutcome.Retired.class,
          store.claim(stored(store, PURPOSE, "retired"), T0, SiblingRule.NONE)).record());
      BasicSingleUseToken expiredBefore = store.find(PURPOSE, "expired").orElseThrow();
      assertSame(expiredBefore, assertInstanceOf(ClaimOutcome.Expired.class,
          store.claim(stored(store, PURPOSE, "expired"), T0, SiblingRule.NONE)).record());
    }
  }

  @Nested
  @DisplayName("retire, find, list, purge")
  class Housekeeping {

    @Test
    @DisplayName("retireOpen counts the retired records only")
    void retireOpenCounts() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      store.issueReplacingOpen(ALICE, List.of(record(PURPOSE, ALICE, "old", T0, T0.plusSeconds(1))),
          T0, SiblingRule.NONE).getOrThrow();
      issue(store, ALICE, SiblingRule.NONE, "a1", "a2").getOrThrow();

      assertEquals(2, store.retireOpen(ALICE, PURPOSE, T0.plusSeconds(1)));
      assertEquals(0, store.retireOpen(ALICE, PURPOSE, T0.plusSeconds(1)));
      assertEquals(0, store.retireOpen(BOB, PURPOSE, T0));
      assertEquals(SingleUseState.EXPIRED, state(store, "old"));
    }

    @Test
    @DisplayName("purgeExpired removes the expired records and their index entries")
    void purgeExpiredRemovesRecords() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      store.issueReplacingOpen(ALICE, List.of(record(PURPOSE, ALICE, "s1", T0, T0.plusSeconds(1)),
          record(PURPOSE, ALICE, "s2", T0, T0.plusSeconds(1))), T0, SiblingRule.NONE).getOrThrow();
      issue(store, ALICE, SiblingRule.NONE, "a1").getOrThrow();

      assertEquals(0, store.purgeExpired(T0));
      assertEquals(2, store.purgeExpired(T0.plusSeconds(1)));
      assertEquals(1, store.size());
      assertEquals(1, store.retireOpen(ALICE, PURPOSE, T0), "the index still finds a1");

      assertEquals(1, store.purgeExpired(T0.plus(TTL)));
      assertEquals(0, store.size());
      assertTrue(store.openFor(ALICE, PURPOSE, T0).isEmpty());
      // A fresh issue under the same owner after the index entry was dropped works.
      assertTrue(issue(store, ALICE, SiblingRule.RETIRE_ON_ISSUE, "a2").isSuccess());
      assertEquals(1, store.openFor(ALICE, PURPOSE, T0).size());
    }

    @Test
    @DisplayName("openFor lists in issue order and is not a live view")
    void openForIsASnapshotInIssueOrder() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      issue(store, ALICE, SiblingRule.NONE, "z").getOrThrow();
      issue(store, ALICE, SiblingRule.NONE, "a").getOrThrow();
      issue(store, ALICE, SiblingRule.NONE, "m").getOrThrow();

      List<BasicSingleUseToken> open = store.openFor(ALICE, PURPOSE, T0);
      assertEquals(List.of("z", "a", "m"), open.stream().map(BasicSingleUseToken::lookupKey).toList());
      assertThrows(UnsupportedOperationException.class, () -> open.add(open(ALICE, "x")));
      store.retireOpen(ALICE, PURPOSE, T0);
      assertEquals(3, open.size());
    }

    @Test
    @DisplayName("a purged record leaves the owner index, so a re-issued key is listed last")
    void purgeDropsTheIndexEntry() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      store.issueReplacingOpen(ALICE, List.of(record(PURPOSE, ALICE, "z", T0, T0.plusSeconds(1))),
          T0, SiblingRule.NONE).getOrThrow();
      issue(store, ALICE, SiblingRule.NONE, "a").getOrThrow();
      assertEquals(1, store.purgeExpired(T0.plusSeconds(1)));

      store.issueReplacingOpen(ALICE, List.of(record(PURPOSE, ALICE, "z", T0.plusSeconds(1),
          T0.plus(TTL))), T0.plusSeconds(1), SiblingRule.NONE).getOrThrow();

      assertEquals(List.of("a", "z"), store.openFor(ALICE, PURPOSE, T0.plusSeconds(1)).stream()
          .map(BasicSingleUseToken::lookupKey).toList());
    }

    @Test
    @DisplayName("the tenant is part of the owner")
    void tenantIsPartOfTheOwner() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      TokenOwner elsewhere = new TokenOwner(new TenantId("t2"), "alice");
      issue(store, ALICE, SiblingRule.NONE, "a1").getOrThrow();
      store.issueReplacingOpen(elsewhere, List.of(record(PURPOSE, elsewhere, "x1", T0,
          T0.plus(TTL))), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM).getOrThrow();

      assertEquals(SingleUseState.OPEN, state(store, "a1"));
      assertEquals(0, store.retireOpen(elsewhere, OTHER, T0));
      assertEquals(1, store.retireOpen(elsewhere, PURPOSE, T0));
      assertEquals(SingleUseState.OPEN, state(store, "a1"));
    }

    @Test
    @DisplayName("null arguments are refused")
    void nullArgumentsAreRefused() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      assertThrows(NullPointerException.class,
          () -> store.issueReplacingOpen(ALICE, List.of(open(ALICE, "a")), T0, null));
      assertThrows(NullPointerException.class, () -> store.find(null, "a"));
      assertThrows(NullPointerException.class, () -> store.find(PURPOSE, null));
      assertThrows(NullPointerException.class, () -> store.openFor(null, PURPOSE, T0));
      assertThrows(NullPointerException.class, () -> store.openFor(ALICE, null, T0));
      assertThrows(NullPointerException.class, () -> store.openFor(ALICE, PURPOSE, null));
      assertThrows(NullPointerException.class, () -> store.retireOpen(null, PURPOSE, T0));
      assertThrows(NullPointerException.class, () -> store.retireOpen(ALICE, null, T0));
      assertThrows(NullPointerException.class, () -> store.retireOpen(ALICE, PURPOSE, null));
      assertThrows(NullPointerException.class, () -> store.purgeExpired(null));
    }

    @Test
    @DisplayName("a stored lookup key is refused, also when only one of several records repeats it")
    void storedLookupKeyIsRefused() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      issue(store, ALICE, SiblingRule.NONE, "a1").getOrThrow();
      assertThrows(IllegalStateException.class,
          () -> issue(store, ALICE, SiblingRule.RETIRE_ON_ISSUE, "a2", "a1"));
      assertEquals(1, store.size());
      assertEquals(SingleUseState.OPEN, state(store, "a1"));
      assertTrue(store.issueReplacingOpen(ALICE,
          List.of(record(OTHER, ALICE, "a1", T0, T0.plus(TTL))), T0, SiblingRule.NONE).isSuccess(),
          "the same lookup key in another purpose is another record");
    }
  }

  @Nested
  @DisplayName("races (ER07-B acceptance 2)")
  class Races {

    private <T> List<T> race(int threads, java.util.function.IntFunction<Callable<T>> call)
        throws Exception {
      ExecutorService pool = Executors.newFixedThreadPool(threads);
      try {
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<T>> futures = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
          Callable<T> body = call.apply(i);
          futures.add(pool.submit(() -> {
            ready.countDown();
            start.await();
            return body.call();
          }));
        }
        assertTrue(ready.await(10, TimeUnit.SECONDS));
        start.countDown();
        List<T> results = new ArrayList<>();
        for (Future<T> future : futures) {
          results.add(future.get(30, TimeUnit.SECONDS));
        }
        return results;
      } finally {
        pool.shutdownNow();
      }
    }

    @Test
    @DisplayName("32 concurrent issues for one owner leave exactly one open record")
    void concurrentIssues() throws Exception {
      for (int run = 0; run < 20; run++) {
        InMemorySingleUseTokenStore<BasicSingleUseToken> store =
            new InMemorySingleUseTokenStore<>();
        String prefix = "r" + run + "-";
        List<Integer> retired = race(32, i -> () -> issue(store, ALICE,
            SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM, prefix + i).getOrThrow());
        assertEquals(1, store.openFor(ALICE, PURPOSE, T0).size());
        assertEquals(31, retired.stream().mapToInt(Integer::intValue).sum());
        assertEquals(32, store.size());
      }
    }

    @Test
    @DisplayName("32 concurrent claims of one token succeed exactly once")
    void concurrentClaims() throws Exception {
      for (int run = 0; run < 20; run++) {
        InMemorySingleUseTokenStore<BasicSingleUseToken> store =
            new InMemorySingleUseTokenStore<>();
        issue(store, ALICE, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM, "t").getOrThrow();
        List<ClaimOutcome<BasicSingleUseToken>> outcomes = race(32,
            i -> () -> store.claim(stored(store, PURPOSE, "t"), T0,
                SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
        assertEquals(1, outcomes.stream().filter(o -> o instanceof ClaimOutcome.Claimed).count());
        assertEquals(31,
            outcomes.stream().filter(o -> o instanceof ClaimOutcome.AlreadyUsed).count());
      }
    }

    @Test
    @DisplayName("RF08: 32 concurrent claims of one verified record succeed exactly once")
    void concurrentBoundClaims() throws Exception {
      for (int run = 0; run < 20; run++) {
        InMemorySingleUseTokenStore<BasicSingleUseToken> store =
            new InMemorySingleUseTokenStore<>();
        issue(store, ALICE, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM, "t").getOrThrow();
        BasicSingleUseToken verified = store.find(PURPOSE, "t").orElseThrow();
        List<ClaimOutcome<BasicSingleUseToken>> outcomes = race(32,
            i -> () -> store.claim(verified, T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
        assertEquals(1, outcomes.stream().filter(o -> o instanceof ClaimOutcome.Claimed).count());
        assertEquals(31,
            outcomes.stream().filter(o -> o instanceof ClaimOutcome.AlreadyUsed).count());
      }
    }

    @Test
    @DisplayName("a full store under 32 concurrent owners never exceeds its bound")
    void concurrentIssuesRespectTheBound() throws Exception {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(8);
      List<Result<Integer, TokenCapacityExceeded>> results = race(32, i -> () ->
          issue(store, TokenOwner.of("owner-" + i), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM,
              "k" + i));
      assertEquals(8, results.stream().filter(Result::isSuccess).count());
      assertEquals(8, store.size());
      assertFalse(results.stream().filter(Result::isFailure)
          .anyMatch(r -> refusal(r).scope() != TokenCapacityExceeded.Scope.STORE));
    }
  }
  @Nested
  @DisplayName("RF08 - the claim is bound to the verified record")
  class BoundClaim {

    @Test
    @DisplayName("a key purged and issued again is Stale for the first record; the new one stays")
    void keyIssuedAgainIsStale() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(2);
      issue(store, ALICE, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM, "k").getOrThrow();
      BasicSingleUseToken verified = store.find(PURPOSE, "k").orElseThrow();
      // The owner regenerates; a full store purges the retired record on the next issue.
      store.retireOpen(ALICE, PURPOSE, T0);
      issue(store, BOB, SiblingRule.NONE, "b1").getOrThrow();
      issue(store, BOB, SiblingRule.NONE, "b2").getOrThrow();
      assertTrue(store.find(PURPOSE, "k").isEmpty(), "the retired record was purged");
      store.claim(stored(store, PURPOSE, "b1"), T0, SiblingRule.NONE);
      Instant later = T0.plusSeconds(5);
      BasicSingleUseToken reissued = record(PURPOSE, ALICE, "k", later, later.plus(TTL));
      store.issueReplacingOpen(ALICE, List.of(reissued), later,
          SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM).getOrThrow();

      ClaimOutcome<BasicSingleUseToken> outcome =
          store.claim(verified, later, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

      assertInstanceOf(ClaimOutcome.Stale.class, outcome);
      assertSame(reissued, store.find(PURPOSE, "k").orElseThrow(), "nothing was changed");
      assertInstanceOf(ClaimOutcome.Claimed.class,
          store.claim(reissued, later, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
    }

    @Test
    @DisplayName("a record read in an earlier state is claimed in its current state")
    void earlierReadOfTheSameRecordIsClaimed() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      issue(store, ALICE, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM, "k").getOrThrow();
      BasicSingleUseToken verified = store.find(PURPOSE, "k").orElseThrow();
      assertInstanceOf(ClaimOutcome.Claimed.class,
          store.claim(verified, T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));

      assertInstanceOf(ClaimOutcome.AlreadyUsed.class,
          store.claim(verified, T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
      BasicSingleUseToken consumed = store.find(PURPOSE, "k").orElseThrow();
      assertInstanceOf(ClaimOutcome.AlreadyUsed.class,
          store.claim(consumed, T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
    }

    @Test
    @DisplayName("a record that is not stored, or stored under another purpose, is Unknown")
    void recordThatIsNotStoredIsUnknown() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      issue(store, ALICE, SiblingRule.NONE, "k").getOrThrow();
      assertInstanceOf(ClaimOutcome.Unknown.class,
          store.claim(open(ALICE, "nope"), T0, SiblingRule.NONE));
      assertInstanceOf(ClaimOutcome.Unknown.class,
          store.claim(record(OTHER, ALICE, "k", T0, T0.plus(TTL)), T0, SiblingRule.NONE));
      assertThrows(NullPointerException.class, () -> store.claim(null, T0, SiblingRule.NONE));
      BasicSingleUseToken stored = store.find(PURPOSE, "k").orElseThrow();
      assertThrows(NullPointerException.class, () -> store.claim(stored, null, SiblingRule.NONE));
      assertThrows(NullPointerException.class, () -> store.claim(stored, T0, null));
      assertEquals(SingleUseState.OPEN, state(store, "k"));
    }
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
