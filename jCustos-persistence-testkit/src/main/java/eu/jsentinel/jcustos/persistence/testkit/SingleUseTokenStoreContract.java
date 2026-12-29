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
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.single.ClaimOutcome;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenCapacityExceeded;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.util.CapacityBound;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Contract every {@link SingleUseTokenStore} must satisfy (ER07-B, CWE-362, CWE-640, CWE-770):
 * issuing retires open siblings as the {@link SiblingRule} says, a claim succeeds once and
 * retires siblings as the rule says, overlapping issues leave the records of exactly one call
 * open, overlapping claims of one token succeed exactly once, a full store refuses and changes
 * nothing while an owner may still replace its own open token, overlapping issues of different
 * owners never push a store past its bound, expiry, purge, restart and tenant separation, and a
 * claim consumes only the record the caller verified, never a record issued again under its
 * lookup key after that one was purged (RF08).
 *
 * <p>Tenant separation (ER07-B, SC111 since 00.87.00): an owner is a tenant and a key
 * ({@link TokenOwner}), so {@link #ALICE_ELSEWHERE}, the key of {@link #ALICE} in
 * {@link #OTHER_TENANT}, is another owner in every owner-scoped operation the contract checks:
 * the sibling retirement of an issue ({@code issueRetiresOpenSiblingsOnly}), the sibling
 * retirement of a claim ({@code claimRetiresSiblings}), {@link SingleUseTokenStore#retireOpen}
 * ({@code retireOpenRetiresOpenRecords}), {@link SingleUseTokenStore#openFor}
 * ({@code openForListsRedeemableRecords}) and the bound per owner
 * ({@code ownerBoundRefusesTheOwnerOnly}). A store that retires or counts by the key alone - an
 * {@code UPDATE} or {@code COUNT} that filters on the key and purpose columns only - fails
 * them.</p>
 *
 * <p>A full store may purge records that are no longer open to make room, of any owner
 * ({@link #newBoundedStore(int)}). A replayed or displaced token whose record was purged that
 * way is then reported as {@link ClaimOutcome.Unknown} rather than as
 * {@link ClaimOutcome.AlreadyUsed} or {@link ClaimOutcome.Retired} - the NB04-1 trade-off of
 * the reset-token stores; a store with room keeps those records
 * ({@code storeWithRoomKeepsClosedRecords}).</p>
 *
 * <p>A binding implements {@link #newStore()} and {@link #newRecord}, and declares its bounds and
 * its restart:</p>
 * <ul>
 *   <li>{@link #newBoundedStore(int)} and {@link #newOwnerBoundedStore(int)} return a store with
 *       the bound, or {@code Optional.empty()} for a store without one; the default fails the
 *       capacity tests (SB89), so a bounded store cannot skip them by accident.</li>
 *   <li>A durable store overrides {@link #reopen(SingleUseTokenStore)}; a store that lives as
 *       long as its process overrides {@link #processScoped()} (SB90).</li>
 *   <li>A store that bounds the closed records an owner keeps overrides
 *       {@link #newClosedBoundedStore(int)} (SC109); the default skips that case.</li>
 *   <li>A record type that admits a single purpose overrides {@link #purpose()} and
 *       {@link #recordsOfOtherPurposes()} (RF05).</li>
 * </ul>
 *
 * @param <R> the record type of the store
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@DisplayName("SingleUseTokenStore contract (ER07-B)")
public interface SingleUseTokenStoreContract<R extends SingleUseTokenRecord<R>> {

  /** Number of threads of the race tests (acceptance criterion 2 of ER07-B). */
  int RACE_THREADS = 32;

  /** The failure of an owner-bound test whose binding kept the default of the hook. */
  String OWNER_BOUND_UNDECLARED = "SB89: the binding does not say whether the store under test"
      + " bounds the open records per owner - override newOwnerBoundedStore(int): return a store"
      + " that lets one owner hold at most the given number of open records of a purpose, or"
      + " Optional.empty() for a store without that bound";

  /** Purpose of most tests unless the binding names another ({@link #purpose()}). */
  TokenPurpose PURPOSE = new TokenPurpose("contract-purpose");
  /** A second purpose that must never be touched by operations on {@link #purpose()}. */
  TokenPurpose OTHER_PURPOSE = new TokenPurpose("contract-other-purpose");
  /** Second tenant for the separation tests. */
  TenantId OTHER_TENANT = new TenantId("contract-other-tenant");
  /** Owner of most tests. */
  TokenOwner ALICE = TokenOwner.of("alice");
  /** Another owner in the same tenant. */
  TokenOwner BOB = TokenOwner.of("bob");
  /** Third owner in the same tenant. */
  TokenOwner CAROL = TokenOwner.of("carol");
  /** An owner with the key of {@link #ALICE} in {@link #OTHER_TENANT}. */
  TokenOwner ALICE_ELSEWHERE = new TokenOwner(OTHER_TENANT, "alice");
  /** The issue time of the records; tests move forward from it. */
  Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  /** Lifetime of the records. */
  Duration TTL = Duration.ofMinutes(15);

  /** @return a fresh, empty store without a bound the tests could reach */
  SingleUseTokenStore<R> newStore();

  /**
   * Builds an {@link SingleUseState#OPEN} record of the store's type.
   *
   * @param purpose   the purpose
   * @param owner     the owner
   * @param lookupKey the lookup key
   * @param issuedAt  the issue time
   * @param expiresAt the expiry
   * @return the record
   */
  R newRecord(TokenPurpose purpose, TokenOwner owner, String lookupKey, Instant issuedAt,
              Instant expiresAt);

  /**
   * A fresh store that holds at most {@code maxEntries} records and purges records that are no
   * longer open or have expired when it is full, or {@code Optional.empty()} for a store without
   * a bound. The default fails the capacity tests (SB89).
   *
   * @param maxEntries the bound
   * @return the store, or empty
   */
  default Optional<SingleUseTokenStore<R>> newBoundedStore(int maxEntries) {
    return StoreBound.undeclared();
  }

  /**
   * A fresh store that lets one owner hold at most {@code maxOpenPerOwner} open, unexpired
   * records of one purpose, or {@code Optional.empty()} for a store without that bound. The
   * default fails the owner-bound tests (SB89).
   *
   * @param maxOpenPerOwner the bound
   * @return the store, or empty
   */
  default Optional<SingleUseTokenStore<R>> newOwnerBoundedStore(int maxOpenPerOwner) {
    return fail(OWNER_BOUND_UNDECLARED);
  }

  /**
   * A fresh store that keeps at most {@code maxClosedPerOwner} records of an owner and purpose
   * that are no longer open, removing the owner's oldest closed records on an issue (SC109), or
   * {@code Optional.empty()} - the default - for a store without that bound, which skips
   * {@code retireOnIssueKeepsClosedRecordsOfAnOwnerBounded}. A store whose records live for
   * years and are issued in generations, such as the recovery codes, should have the bound.
   *
   * @param maxClosedPerOwner the bound
   * @return the store, or empty
   * @since 00.87.00
   */
  default Optional<SingleUseTokenStore<R>> newClosedBoundedStore(int maxClosedPerOwner) {
    return Optional.empty();
  }

  /**
   * The store after a restart: a durable store closes {@code store} and returns a new instance
   * over the same storage. The default returns {@code store} itself, which fails the restart
   * test unless {@link #processScoped()} says the store lives as long as its process (SB90).
   *
   * @param store the store the test wrote to
   * @return the restarted store
   */
  default SingleUseTokenStore<R> reopen(SingleUseTokenStore<R> store) {
    return store;
  }

  /** @return {@code true} for a store that lives as long as its process */
  default boolean processScoped() {
    return false;
  }

  /**
   * The purpose the tests issue, claim and look up. A binding whose record type admits a single
   * purpose - such as the recovery codes, which only ever carry
   * {@link TokenPurpose#RECOVERY_CODE} - returns that purpose and
   * {@code false} from {@link #recordsOfOtherPurposes()}.
   *
   * @return the purpose of most tests; {@link #PURPOSE} by default
   * @since 00.86.00
   */
  default TokenPurpose purpose() {
    return PURPOSE;
  }

  /**
   * Whether {@link #newRecord} can build a record of {@link #OTHER_PURPOSE}. A binding whose
   * record type admits only {@link #purpose()} returns {@code false}; the cases that store a
   * record of another purpose then leave that step out, while every lookup, claim and listing
   * in {@link #OTHER_PURPOSE} still has to find nothing.
   *
   * @return {@code true} unless the record type admits a single purpose
   * @since 00.86.00
   */
  default boolean recordsOfOtherPurposes() {
    return true;
  }

  // ---------------------------------------------------------------- helpers

  /**
   * An open record of {@link #purpose()} issued at {@link #T0}.
   *
   * @param owner     the owner
   * @param lookupKey the lookup key
   * @return the record
   */
  default R open(TokenOwner owner, String lookupKey) {
    return newRecord(purpose(), owner, lookupKey, T0, T0.plus(TTL));
  }

  /**
   * Issues one record of {@link #purpose()} and fails the test if the store refuses.
   *
   * @param store     the store
   * @param owner     the owner
   * @param lookupKey the lookup key
   * @param rule      the sibling rule
   * @return the number of retired siblings
   */
  default int issue(SingleUseTokenStore<R> store, TokenOwner owner, String lookupKey,
                    SiblingRule rule) {
    return store.issueReplacingOpen(owner, List.of(open(owner, lookupKey)), T0, rule)
        .getOrThrow();
  }

  /**
   * @param store     the store
   * @param lookupKey the lookup key in {@link #purpose()}
   * @return the stored state, or {@code null} when nothing is stored
   */
  default SingleUseState stateOf(SingleUseTokenStore<R> store, String lookupKey) {
    return store.find(purpose(), lookupKey).map(SingleUseTokenRecord::state).orElse(null);
  }

  /**
   * The record stored under {@code lookupKey} now, as a caller reads it before it claims it:
   * a claim always names a record read with {@link SingleUseTokenStore#find} (RF08-D2).
   *
   * @param store     the store
   * @param purpose   the purpose
   * @param lookupKey the lookup key
   * @param <R>       the record type
   * @return the stored record; a failed test when none is stored
   */
  private static <R extends SingleUseTokenRecord<R>> R stored(SingleUseTokenStore<R> store,
                                                             TokenPurpose purpose,
                                                             String lookupKey) {
    return store.find(purpose, lookupKey)
        .orElseThrow(() -> new AssertionError("no record stored under " + lookupKey));
  }

  /**
   * The capacity refusal of {@code result}, or a failed test.
   *
   * @param result the result of an issue
   * @return the refusal
   */
  default TokenCapacityExceeded refusal(Result<Integer, TokenCapacityExceeded> result) {
    if (result instanceof Result.Failure<Integer, TokenCapacityExceeded> failure) {
      assertTrue(failure.error().code().endsWith(CapacityBound.CAPACITY_EXCEEDED_SUFFIX),
          failure.error().code());
      return failure.error();
    }
    return fail("the store must refuse, was " + result);
  }

  // ---------------------------------------------------------------- issue

  @Test
  @DisplayName("issue stores the records OPEN and lists them as open")
  default void issueStoresTheRecordsOpen() {
    SingleUseTokenStore<R> store = newStore();
    assertEquals(0, issue(store, ALICE, "a1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
    R stored = store.find(purpose(), "a1").orElseThrow();
    assertEquals(SingleUseState.OPEN, stored.state());
    assertEquals(ALICE, stored.owner());
    assertEquals(List.of("a1"),
        store.openFor(ALICE, purpose(), T0).stream().map(SingleUseTokenRecord::lookupKey).toList());
    assertTrue(store.find(OTHER_PURPOSE, "a1").isEmpty(), "a lookup key is scoped to its purpose");
  }

  @Test
  @DisplayName("issue retires the owner's open siblings of the purpose and nothing else")
  default void issueRetiresOpenSiblingsOnly() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    issue(store, ALICE, "a2", SiblingRule.NONE);
    issue(store, ALICE, "a3", SiblingRule.NONE);
    assertInstanceOf(ClaimOutcome.Claimed.class,
        store.claim(stored(store, purpose(), "a3"), T0, SiblingRule.NONE));
    issue(store, BOB, "b1", SiblingRule.NONE);
    store.issueReplacingOpen(ALICE_ELSEWHERE, List.of(open(ALICE_ELSEWHERE, "x1")), T0,
        SiblingRule.NONE).getOrThrow();
    if (recordsOfOtherPurposes()) {
      store.issueReplacingOpen(ALICE,
          List.of(newRecord(OTHER_PURPOSE, ALICE, "o1", T0, T0.plus(TTL))), T0,
          SiblingRule.NONE).getOrThrow();
    }

    assertEquals(2, issue(store, ALICE, "a4", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));

    assertEquals(SingleUseState.RETIRED, stateOf(store, "a1"));
    assertEquals(SingleUseState.RETIRED, stateOf(store, "a2"));
    assertEquals(SingleUseState.CONSUMED, stateOf(store, "a3"), "a consumed record stays consumed");
    assertEquals(SingleUseState.OPEN, stateOf(store, "a4"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "b1"), "another owner's record stays open");
    assertEquals(SingleUseState.OPEN, stateOf(store, "x1"),
        "the same key in another tenant is another owner");
    if (recordsOfOtherPurposes()) {
      assertEquals(SingleUseState.OPEN, store.find(OTHER_PURPOSE, "o1").orElseThrow().state(),
          "a record of another purpose stays open");
    }
  }

  @Test
  @DisplayName("RETIRE_ON_ISSUE retires on issue as well")
  default void retireOnIssueRetiresOnIssue() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.RETIRE_ON_ISSUE);
    assertEquals(1, issue(store, ALICE, "a2", SiblingRule.RETIRE_ON_ISSUE));
    assertEquals(SingleUseState.RETIRED, stateOf(store, "a1"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "a2"));
  }

  @Test
  @DisplayName("issue marks expired open siblings EXPIRED and does not count them as retired")
  default void issueMarksExpiredSiblingsExpired() {
    SingleUseTokenStore<R> store = newStore();
    store.issueReplacingOpen(ALICE, List.of(
        newRecord(purpose(), ALICE, "a1", T0, T0.plusSeconds(10))), T0, SiblingRule.NONE)
        .getOrThrow();
    issue(store, ALICE, "a2", SiblingRule.NONE);

    Instant later = T0.plusSeconds(10);
    int retired = store.issueReplacingOpen(ALICE, List.of(
        newRecord(purpose(), ALICE, "a3", later, later.plus(TTL))), later,
        SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM).getOrThrow();

    assertEquals(1, retired, "only the unexpired sibling counts as retired");
    assertEquals(SingleUseState.EXPIRED, stateOf(store, "a1"),
        "a sibling that expired at the issue time is EXPIRED, not RETIRED");
    assertEquals(SingleUseState.RETIRED, stateOf(store, "a2"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "a3"));
    assertInstanceOf(ClaimOutcome.Expired.class,
        store.claim(stored(store, purpose(), "a1"), later, SiblingRule.NONE));
  }

  @Test
  @DisplayName("NONE leaves the owner's open siblings open")
  default void ruleNoneLeavesSiblingsOpen() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    assertEquals(0, issue(store, ALICE, "a2", SiblingRule.NONE));
    assertEquals(SingleUseState.OPEN, stateOf(store, "a1"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "a2"));
    assertEquals(2, store.openFor(ALICE, purpose(), T0).size());
  }

  @Test
  @DisplayName("a generation of several records is stored in one step and replaces the last one")
  default void generationReplacesTheLastGeneration() {
    SingleUseTokenStore<R> store = newStore();
    store.issueReplacingOpen(ALICE, List.of(open(ALICE, "g1-1"), open(ALICE, "g1-2"),
        open(ALICE, "g1-3")), T0, SiblingRule.RETIRE_ON_ISSUE).getOrThrow();
    assertEquals(3, store.openFor(ALICE, purpose(), T0).size());

    int retired = store.issueReplacingOpen(ALICE, List.of(open(ALICE, "g2-1"),
        open(ALICE, "g2-2")), T0, SiblingRule.RETIRE_ON_ISSUE).getOrThrow();

    assertEquals(3, retired);
    assertEquals(List.of("g2-1", "g2-2"), store.openFor(ALICE, purpose(), T0).stream()
        .map(SingleUseTokenRecord::lookupKey).sorted().toList());
  }

  @Test
  @DisplayName("issue rejects malformed input and a stored lookup key, and changes nothing")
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
        () -> store.issueReplacingOpen(ALICE, List.of(open(BOB, "n4")), T0, rule),
        "a record of another owner");
    if (recordsOfOtherPurposes()) {
      assertThrows(IllegalArgumentException.class,
          () -> store.issueReplacingOpen(ALICE, List.of(open(ALICE, "n5"),
              newRecord(OTHER_PURPOSE, ALICE, "n6", T0, T0.plus(TTL))), T0, rule),
          "records of two purposes");
    }
    assertThrows(IllegalArgumentException.class,
        () -> store.issueReplacingOpen(ALICE, List.of(open(ALICE, "n7"), open(ALICE, "n7")), T0,
            rule), "a lookup key twice");
    assertThrows(IllegalArgumentException.class,
        () -> store.issueReplacingOpen(ALICE, List.of(open(ALICE, "n8")), T0.plus(TTL), rule),
        "a record expired at issue");
    assertThrows(IllegalArgumentException.class,
        () -> store.issueReplacingOpen(ALICE,
            List.of(open(ALICE, "n9").withState(SingleUseState.CONSUMED, 1)), T0, rule),
        "a record that is not open");
    assertThrows(IllegalStateException.class,
        () -> store.issueReplacingOpen(ALICE, List.of(open(ALICE, "n10"), open(ALICE, "a1")), T0,
            rule), "a lookup key that is already stored");

    assertEquals(SingleUseState.OPEN, stateOf(store, "a1"), "the stored record is kept open");
    for (String key : List.of("n1", "n2", "n3", "n5", "n7", "n8", "n9", "n10")) {
      assertTrue(store.find(purpose(), key).isEmpty(), key + " was not stored");
    }
  }

  // ---------------------------------------------------------------- claim

  @Test
  @DisplayName("a claim succeeds once; the second is AlreadyUsed")
  default void claimSucceedsOnce() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

    ClaimOutcome<R> first = store.claim(stored(store, purpose(), "a1"), T0.plusSeconds(1),
        SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
    ClaimOutcome<R> second = store.claim(stored(store, purpose(), "a1"), T0.plusSeconds(2),
        SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

    ClaimOutcome.Claimed<R> claimed = assertInstanceOf(ClaimOutcome.Claimed.class, first);
    assertEquals(SingleUseState.CONSUMED, claimed.record().state());
    assertEquals("a1", claimed.record().lookupKey());
    assertEquals(0, claimed.retiredSiblings());
    ClaimOutcome.AlreadyUsed<R> used = assertInstanceOf(ClaimOutcome.AlreadyUsed.class, second);
    assertEquals(SingleUseState.CONSUMED, used.record().state());
    assertEquals(SingleUseState.CONSUMED, stateOf(store, "a1"));
    assertTrue(store.openFor(ALICE, purpose(), T0).isEmpty());
  }

  @Test
  @DisplayName("an unknown key, or the key in another purpose, finds no record to claim")
  default void anUnknownKeyFindsNoRecordToClaim() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    // RF08-D2: a claim names a record read with find; an unknown key yields none to claim.
    assertTrue(store.find(purpose(), "nope").isEmpty());
    assertTrue(store.find(OTHER_PURPOSE, "a1").isEmpty());
    assertEquals(SingleUseState.OPEN, stateOf(store, "a1"));
  }

  /**
   * RF08: a claim names the record the caller verified. When that record has expired and been
   * purged and its lookup key issued again, the claim with the first record must not consume the
   * new one - its holder never presented it.
   */
  @Test
  @DisplayName("RF08: find, purge, issue the key again - the claim of the first record is Stale")
  default void claimOfAPurgedRecordIsStaleAfterItsKeyWasIssuedAgain() {
    SingleUseTokenStore<R> store = newStore();
    SiblingRule rule = SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM;
    Instant expiry = T0.plusSeconds(10);
    store.issueReplacingOpen(ALICE, List.of(newRecord(purpose(), ALICE, "k1", T0, expiry)), T0,
        rule).getOrThrow();
    R verified = store.find(purpose(), "k1").orElseThrow();

    store.purgeExpired(expiry);
    assertTrue(store.find(purpose(), "k1").isEmpty(), "the expired record is purged");
    R reissued = newRecord(purpose(), ALICE, "k1", expiry, expiry.plus(TTL));
    store.issueReplacingOpen(ALICE, List.of(reissued), expiry, rule).getOrThrow();

    ClaimOutcome<R> outcome = store.claim(verified, expiry.plusSeconds(1), rule);

    assertInstanceOf(ClaimOutcome.Stale.class, outcome,
        "the claim must not consume the new record");
    R stored = store.find(purpose(), "k1").orElseThrow();
    assertEquals(SingleUseState.OPEN, stored.state(), "the new record is left unchanged");
    assertEquals(expiry, stored.issuedAt());
    assertInstanceOf(ClaimOutcome.Claimed.class, store.claim(stored, expiry.plusSeconds(1), rule),
        "the new record is still redeemed by its own holder");
  }

  /**
   * RF08 along the path of the finding: the owner regenerates, a full store purges the retired
   * record to make room, and a later issue reuses its lookup key.
   */
  @Test
  @DisplayName("RF08: a key freed by a full store and issued again is Stale for the first record")
  default void claimOfARecordPurgedByAFullStoreIsStale() {
    SingleUseTokenStore<R> store = StoreBound.requireBounded(newBoundedStore(2));
    SiblingRule rule = SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM;
    issue(store, ALICE, "k1", rule);
    R verified = store.find(purpose(), "k1").orElseThrow();
    store.retireOpen(ALICE, purpose(), T0);
    issue(store, BOB, "b1", SiblingRule.NONE);
    issue(store, BOB, "b2", SiblingRule.NONE);
    assertTrue(store.find(purpose(), "k1").isEmpty(), "the full store purged the retired record");
    store.claim(stored(store, purpose(), "b1"), T0, SiblingRule.NONE);
    Instant later = T0.plusSeconds(5);
    store.issueReplacingOpen(ALICE, List.of(newRecord(purpose(), ALICE, "k1", later,
        later.plus(TTL))), later, rule).getOrThrow();

    ClaimOutcome<R> outcome = store.claim(verified, later, rule);

    assertInstanceOf(ClaimOutcome.Stale.class, outcome,
        "the claim must not consume the new record");
    assertEquals(SingleUseState.OPEN, stateOf(store, "k1"), "the new record is left unchanged");
    assertEquals(SingleUseState.OPEN, stateOf(store, "b2"), "no sibling was touched");
  }

  /** A record read before a state change is claimed in the state the store holds now. */
  @Test
  @DisplayName("RF08: a claim of a record read earlier sees the record's current state")
  default void claimOfARecordReadEarlierSeesItsCurrentState() {
    SingleUseTokenStore<R> store = newStore();
    SiblingRule rule = SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM;
    issue(store, ALICE, "a1", rule);
    R read = store.find(purpose(), "a1").orElseThrow();

    assertInstanceOf(ClaimOutcome.Claimed.class, store.claim(read, T0, rule));
    assertInstanceOf(ClaimOutcome.AlreadyUsed.class, store.claim(read, T0, rule));
    assertInstanceOf(ClaimOutcome.AlreadyUsed.class,
        store.claim(store.find(purpose(), "a1").orElseThrow(), T0, rule));
    assertInstanceOf(ClaimOutcome.Unknown.class,
        store.claim(newRecord(purpose(), ALICE, "never-issued", T0, T0.plus(TTL)), T0, rule));
  }

  @Test
  @DisplayName("ER07-B acceptance 1: after a second request the first token is refused as retired")
  default void displacedTokenIsRetired() {
    SingleUseTokenStore<R> store = newStore();
    SiblingRule rule = SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM;
    issue(store, ALICE, "t1", rule);
    issue(store, ALICE, "t2", rule);

    assertInstanceOf(ClaimOutcome.Claimed.class, store.claim(stored(store, purpose(), "t2"), T0,
        rule));
    ClaimOutcome.Retired<R> retired =
        assertInstanceOf(ClaimOutcome.Retired.class, store.claim(stored(store, purpose(), "t1"),
            T0, rule));
    assertEquals(SingleUseState.RETIRED, retired.record().state());
  }

  @Test
  @DisplayName("RETIRE_ON_ISSUE_AND_CLAIM: a claim retires the owner's other open records")
  default void claimRetiresSiblings() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    issue(store, ALICE, "a2", SiblingRule.NONE);
    issue(store, ALICE, "a3", SiblingRule.NONE);
    issue(store, BOB, "b1", SiblingRule.NONE);
    // SC111: the key of ALICE in another tenant is another owner
    store.issueReplacingOpen(ALICE_ELSEWHERE, List.of(open(ALICE_ELSEWHERE, "x1")), T0,
        SiblingRule.NONE).getOrThrow();

    ClaimOutcome.Claimed<R> claimed = assertInstanceOf(ClaimOutcome.Claimed.class,
        store.claim(stored(store, purpose(), "a2"), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));

    assertEquals(2, claimed.retiredSiblings(),
        "only the siblings of the owner are counted, not the same key in another tenant");
    assertEquals(SingleUseState.RETIRED, stateOf(store, "a1"));
    assertEquals(SingleUseState.CONSUMED, stateOf(store, "a2"));
    assertEquals(SingleUseState.RETIRED, stateOf(store, "a3"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "b1"), "another owner's record stays open");
    assertEquals(SingleUseState.OPEN, stateOf(store, "x1"),
        "the same key in another tenant is another owner - a claim must not retire its records");
    assertInstanceOf(ClaimOutcome.Retired.class,
        store.claim(stored(store, purpose(), "a3"), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
    assertInstanceOf(ClaimOutcome.Claimed.class,
        store.claim(stored(store, purpose(), "x1"), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM),
        "the same key in another tenant keeps a redeemable record");
  }

  @Test
  @DisplayName("RETIRE_ON_ISSUE and NONE: a claim leaves the other records of the generation open")
  default void claimLeavesTheGenerationOpen() {
    for (SiblingRule rule : List.of(SiblingRule.RETIRE_ON_ISSUE, SiblingRule.NONE)) {
      SingleUseTokenStore<R> store = newStore();
      store.issueReplacingOpen(ALICE, List.of(open(ALICE, "c1"), open(ALICE, "c2"),
          open(ALICE, "c3")), T0, rule).getOrThrow();

      ClaimOutcome.Claimed<R> claimed = assertInstanceOf(ClaimOutcome.Claimed.class,
          store.claim(stored(store, purpose(), "c2"), T0, rule), rule.name());

      assertEquals(0, claimed.retiredSiblings(), rule.name());
      assertEquals(SingleUseState.OPEN, stateOf(store, "c1"), rule.name());
      assertEquals(SingleUseState.OPEN, stateOf(store, "c3"), rule.name());
      assertInstanceOf(ClaimOutcome.Claimed.class, store.claim(stored(store, purpose(), "c3"), T0,
          rule),
          rule.name());
    }
  }

  @Test
  @DisplayName("a claim at or after the expiry is Expired and marks the record EXPIRED")
  default void claimAfterExpiryIsExpired() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
    issue(store, BOB, "b1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

    ClaimOutcome.Expired<R> atExpiry = assertInstanceOf(ClaimOutcome.Expired.class,
        store.claim(stored(store, purpose(), "a1"), T0.plus(TTL),
            SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
    assertEquals(SingleUseState.EXPIRED, atExpiry.record().state());
    assertEquals(SingleUseState.EXPIRED, stateOf(store, "a1"));
    assertInstanceOf(ClaimOutcome.Expired.class,
        store.claim(stored(store, purpose(), "a1"), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM),
        "an expired record stays expired, whatever the clock says");

    assertInstanceOf(ClaimOutcome.Claimed.class, store.claim(stored(store, purpose(), "b1"),
        T0.plus(TTL).minusMillis(1), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM),
        "a millisecond before the expiry the record still works");
  }

  @Test
  @DisplayName("every state change increases the version by one")
  default void stateChangesIncreaseTheVersion() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    issue(store, ALICE, "a2", SiblingRule.NONE);
    long issued = store.find(purpose(), "a1").orElseThrow().version();

    store.claim(stored(store, purpose(), "a1"), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

    assertEquals(issued + 1, store.find(purpose(), "a1").orElseThrow().version());
    assertEquals(issued + 1, store.find(purpose(), "a2").orElseThrow().version());
  }

  // ---------------------------------------------------------------- retire, open, purge

  @Test
  @DisplayName("retireOpen retires the owner's open records; expired ones become EXPIRED")
  default void retireOpenRetiresOpenRecords() {
    SingleUseTokenStore<R> store = newStore();
    store.issueReplacingOpen(ALICE, List.of(
        newRecord(purpose(), ALICE, "short", T0, T0.plusSeconds(10))), T0, SiblingRule.NONE)
        .getOrThrow();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    issue(store, ALICE, "a2", SiblingRule.NONE);
    store.claim(stored(store, purpose(), "a2"), T0, SiblingRule.NONE);
    issue(store, BOB, "b1", SiblingRule.NONE);
    // SC111: the key of ALICE in another tenant is another owner
    store.issueReplacingOpen(ALICE_ELSEWHERE, List.of(open(ALICE_ELSEWHERE, "x1")), T0,
        SiblingRule.NONE).getOrThrow();

    assertEquals(1, store.retireOpen(ALICE, purpose(), T0.plusSeconds(10)),
        "only the owner's records are counted, not the same key in another tenant");

    assertEquals(SingleUseState.EXPIRED, stateOf(store, "short"));
    assertEquals(SingleUseState.RETIRED, stateOf(store, "a1"));
    assertEquals(SingleUseState.CONSUMED, stateOf(store, "a2"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "b1"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "x1"),
        "the same key in another tenant is another owner - retireOpen must not retire its records");
    assertEquals(0, store.retireOpen(ALICE, purpose(), T0), "nothing open is left");

    assertEquals(1, store.retireOpen(ALICE_ELSEWHERE, purpose(), T0),
        "the same key in another tenant retires its own record");
    assertEquals(SingleUseState.RETIRED, stateOf(store, "x1"));
    assertEquals(SingleUseState.CONSUMED, stateOf(store, "a2"),
        "retireOpen in another tenant leaves the owner's records alone");
    assertEquals(SingleUseState.OPEN, stateOf(store, "b1"));
  }

  @Test
  @DisplayName("openFor lists the owner's open, unexpired records of the purpose only")
  default void openForListsRedeemableRecords() {
    SingleUseTokenStore<R> store = newStore();
    store.issueReplacingOpen(ALICE, List.of(
        newRecord(purpose(), ALICE, "short", T0, T0.plusSeconds(10))), T0, SiblingRule.NONE)
        .getOrThrow();
    issue(store, ALICE, "a1", SiblingRule.NONE);
    issue(store, ALICE, "a2", SiblingRule.NONE);
    store.claim(stored(store, purpose(), "a2"), T0, SiblingRule.NONE);
    store.issueReplacingOpen(ALICE_ELSEWHERE, List.of(open(ALICE_ELSEWHERE, "x1")), T0,
        SiblingRule.NONE).getOrThrow();

    assertEquals(List.of("a1", "short"), store.openFor(ALICE, purpose(), T0.plusSeconds(9))
        .stream().map(SingleUseTokenRecord::lookupKey).sorted().toList());
    assertEquals(List.of("a1"), store.openFor(ALICE, purpose(), T0.plusSeconds(10)).stream()
        .map(SingleUseTokenRecord::lookupKey).toList());
    assertEquals(List.of("x1"), store.openFor(ALICE_ELSEWHERE, purpose(), T0).stream()
        .map(SingleUseTokenRecord::lookupKey).toList());
    assertTrue(store.openFor(ALICE, OTHER_PURPOSE, T0).isEmpty());
    assertTrue(store.openFor(CAROL, purpose(), T0).isEmpty());
  }

  @Test
  @DisplayName("purgeExpired removes the expired records of every state and keeps the others")
  default void purgeExpiredRemovesExpiredRecords() {
    SingleUseTokenStore<R> store = newStore();
    store.issueReplacingOpen(ALICE, List.of(
        newRecord(purpose(), ALICE, "short-open", T0, T0.plusSeconds(10))), T0, SiblingRule.NONE)
        .getOrThrow();
    store.issueReplacingOpen(ALICE, List.of(
        newRecord(purpose(), ALICE, "short-used", T0, T0.plusSeconds(10))), T0, SiblingRule.NONE)
        .getOrThrow();
    store.claim(stored(store, purpose(), "short-used"), T0, SiblingRule.NONE);
    if (recordsOfOtherPurposes()) {
      store.issueReplacingOpen(BOB, List.of(
          newRecord(OTHER_PURPOSE, BOB, "short-other", T0, T0.plusSeconds(10))), T0,
          SiblingRule.NONE).getOrThrow();
    }
    issue(store, ALICE, "long-open", SiblingRule.NONE);
    issue(store, BOB, "long-used", SiblingRule.NONE);
    store.claim(stored(store, purpose(), "long-used"), T0, SiblingRule.NONE);
    R shortOpen = stored(store, purpose(), "short-open");

    assertEquals(0, store.purgeExpired(T0.plusSeconds(9)));
    assertEquals(recordsOfOtherPurposes() ? 3 : 2, store.purgeExpired(T0.plusSeconds(10)));

    assertTrue(store.find(purpose(), "short-open").isEmpty());
    assertTrue(store.find(purpose(), "short-used").isEmpty());
    assertTrue(store.find(OTHER_PURPOSE, "short-other").isEmpty());
    assertEquals(SingleUseState.OPEN, stateOf(store, "long-open"));
    assertEquals(SingleUseState.CONSUMED, stateOf(store, "long-used"),
        "a consumed record is kept until it expires, so a replay is still recognised");
    assertInstanceOf(ClaimOutcome.Unknown.class, store.claim(shortOpen, T0, SiblingRule.NONE),
        "a record read before the purge is no longer there to claim");
  }

  // ---------------------------------------------------------------- races

  @Test
  @DisplayName("ER07-B acceptance 2: 32 overlapping issues for one owner leave exactly one open")
  default void concurrentIssuesLeaveExactlyOneOpen() throws Exception {
    for (int run = 0; run < 10; run++) {
      SingleUseTokenStore<R> store = newStore();
      String prefix = "r" + run + "-t";
      List<Integer> retired = ContractRace.run(RACE_THREADS, i -> () -> issue(store, ALICE,
          prefix + i, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
      assertEquals(1, store.openFor(ALICE, purpose(), T0).size(),
          "run " + run + ": exactly one record stays open");
      assertEquals(RACE_THREADS - 1, retired.stream().mapToInt(Integer::intValue).sum(),
          "run " + run + ": every record but one was retired exactly once");
      for (int i = 0; i < RACE_THREADS; i++) {
        assertTrue(store.find(purpose(), prefix + i).isPresent(), "every call stored its record");
      }
    }
  }

  @Test
  @DisplayName("ER07-B acceptance 2: 32 overlapping claims of one token succeed exactly once")
  default void concurrentClaimsSucceedOnce() throws Exception {
    for (int run = 0; run < 10; run++) {
      SingleUseTokenStore<R> store = newStore();
      String key = "r" + run;
      issue(store, ALICE, key, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
      List<ClaimOutcome<R>> outcomes = ContractRace.run(RACE_THREADS, i -> () ->
          store.claim(stored(store, purpose(), key), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
      long claimed = outcomes.stream().filter(o -> o instanceof ClaimOutcome.Claimed).count();
      long used = outcomes.stream().filter(o -> o instanceof ClaimOutcome.AlreadyUsed).count();
      assertEquals(1, claimed, "run " + run + ": exactly one claim succeeds");
      assertEquals(RACE_THREADS - 1, used, "run " + run + ": every other claim sees a replay");
    }
  }

  @Test
  @DisplayName("overlapping claims of different siblings: one succeeds, the others are retired")
  default void concurrentSiblingClaimsSucceedOnce() throws Exception {
    for (int run = 0; run < 10; run++) {
      SingleUseTokenStore<R> store = newStore();
      String prefix = "r" + run + "-s";
      for (int i = 0; i < RACE_THREADS; i++) {
        issue(store, ALICE, prefix + i, SiblingRule.NONE);
      }
      List<ClaimOutcome<R>> outcomes = ContractRace.run(RACE_THREADS, i -> () ->
          store.claim(stored(store, purpose(), prefix + i), T0,
              SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
      long claimed = outcomes.stream().filter(o -> o instanceof ClaimOutcome.Claimed).count();
      long retired = outcomes.stream().filter(o -> o instanceof ClaimOutcome.Retired).count();
      assertEquals(1, claimed, "run " + run + ": exactly one sibling is redeemed");
      assertEquals(RACE_THREADS - 1, retired, "run " + run + ": the others were retired by it");
      assertTrue(store.openFor(ALICE, purpose(), T0).isEmpty());
    }
  }

  @Test
  @DisplayName("overlapping issues of different owners into the last free slot: exactly one fits")
  default void concurrentIssuesIntoTheLastSlotAdmitOne() throws Exception {
    int bound = 4;
    for (int run = 0; run < 10; run++) {
      SingleUseTokenStore<R> store = StoreBound.requireBounded(newBoundedStore(bound));
      for (int i = 0; i < bound - 1; i++) {
        issue(store, TokenOwner.of("filler-" + i), "r" + run + "-f" + i,
            SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
      }
      String prefix = "r" + run + "-k";
      List<Result<Integer, TokenCapacityExceeded>> results = ContractRace.run(RACE_THREADS,
          i -> () -> {
            TokenOwner owner = TokenOwner.of("racer-" + i);
            return store.issueReplacingOpen(owner, List.of(open(owner, prefix + i)), T0,
                SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
          });
      long admitted = results.stream().filter(Result::isSuccess).count();
      assertEquals(1, admitted, "run " + run + ": exactly one issue takes the last free slot");
      for (Result<Integer, TokenCapacityExceeded> result : results) {
        if (result.isFailure()) {
          assertEquals(TokenCapacityExceeded.Scope.STORE, refusal(result).scope());
        }
      }
      long stored = 0;
      for (int i = 0; i < RACE_THREADS; i++) {
        if (store.find(purpose(), prefix + i).isPresent()) {
          stored++;
        }
      }
      assertEquals(1, stored, "run " + run + ": the store never grows past its bound");
      for (int i = 0; i < bound - 1; i++) {
        assertEquals(SingleUseState.OPEN, stateOf(store, "r" + run + "-f" + i),
            "run " + run + ": no foreign record was displaced");
      }
    }
  }

  // ---------------------------------------------------------------- capacity

  @Test
  @DisplayName("ER07-B acceptance 3: a full store refuses and changes nothing")
  default void fullStoreRefusesAndChangesNothing() {
    SingleUseTokenStore<R> store = StoreBound.requireBounded(newBoundedStore(2));
    issue(store, BOB, "b1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
    issue(store, CAROL, "c1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

    TokenCapacityExceeded refused = refusal(store.issueReplacingOpen(ALICE,
        List.of(open(ALICE, "a1")), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));

    assertEquals(TokenCapacityExceeded.Scope.STORE, refused.scope());
    assertTrue(store.find(purpose(), "a1").isEmpty(), "nothing was stored");
    assertEquals(SingleUseState.OPEN, stateOf(store, "b1"), "no foreign record was displaced");
    assertEquals(SingleUseState.OPEN, stateOf(store, "c1"), "no foreign record was displaced");
  }

  @Test
  @DisplayName("ER07-B acceptance 3: a full store lets an owner replace its open token")
  default void fullStoreLetsAnOwnerReplaceItsOpenToken() {
    SingleUseTokenStore<R> store = StoreBound.requireBounded(newBoundedStore(2));
    issue(store, ALICE, "a1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
    issue(store, BOB, "b1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

    assertEquals(1, issue(store, ALICE, "a2", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));

    assertEquals(SingleUseState.OPEN, stateOf(store, "a2"));
    assertNotEquals(SingleUseState.OPEN, stateOf(store, "a1"), "the older token is retired or purged");
    assertEquals(SingleUseState.OPEN, stateOf(store, "b1"), "another owner's token stays");
  }

  @Test
  @DisplayName("a full store with an owner's open token refuses a rule that does not retire it")
  default void fullStoreRefusesAnOwnerThatKeepsItsToken() {
    SingleUseTokenStore<R> store = StoreBound.requireBounded(newBoundedStore(2));
    issue(store, ALICE, "a1", SiblingRule.NONE);
    issue(store, BOB, "b1", SiblingRule.NONE);

    TokenCapacityExceeded refused = refusal(store.issueReplacingOpen(ALICE,
        List.of(open(ALICE, "a2")), T0, SiblingRule.NONE));

    assertEquals(TokenCapacityExceeded.Scope.STORE, refused.scope());
    assertEquals(SingleUseState.OPEN, stateOf(store, "a1"));
    assertTrue(store.find(purpose(), "a2").isEmpty());
  }

  @Test
  @DisplayName("a full store makes room by purging consumed, retired and expired records")
  default void fullStorePurgesDeadRecords() {
    SingleUseTokenStore<R> store = StoreBound.requireBounded(newBoundedStore(3));
    issue(store, BOB, "b1", SiblingRule.NONE);
    store.claim(stored(store, purpose(), "b1"), T0, SiblingRule.NONE);
    store.issueReplacingOpen(CAROL, List.of(
        newRecord(purpose(), CAROL, "c1", T0, T0.plusSeconds(10))), T0, SiblingRule.NONE)
        .getOrThrow();
    issue(store, CAROL, "c2", SiblingRule.NONE);
    store.retireOpen(CAROL, purpose(), T0);

    Result<Integer, TokenCapacityExceeded> generation = store.issueReplacingOpen(ALICE,
        List.of(newRecord(purpose(), ALICE, "a1", T0.plusSeconds(10), T0.plus(TTL)),
            newRecord(purpose(), ALICE, "a2", T0.plusSeconds(10), T0.plus(TTL)),
            newRecord(purpose(), ALICE, "a3", T0.plusSeconds(10), T0.plus(TTL))),
        T0.plusSeconds(10), SiblingRule.RETIRE_ON_ISSUE);

    assertTrue(generation.isSuccess(), () -> "dead records make room, was " + generation);
    assertEquals(3, store.openFor(ALICE, purpose(), T0.plusSeconds(10)).size());
  }

  @Test
  @DisplayName("a store with room keeps consumed and retired records")
  default void storeWithRoomKeepsClosedRecords() {
    SingleUseTokenStore<R> store = StoreBound.requireBounded(newBoundedStore(3));
    issue(store, BOB, "b1", SiblingRule.NONE);
    store.claim(stored(store, purpose(), "b1"), T0, SiblingRule.NONE);
    issue(store, CAROL, "c1", SiblingRule.NONE);
    store.retireOpen(CAROL, purpose(), T0);

    issue(store, ALICE, "a1", SiblingRule.NONE);

    assertEquals(SingleUseState.CONSUMED, stateOf(store, "b1"), "a replay is still recognised");
    assertEquals(SingleUseState.RETIRED, stateOf(store, "c1"), "a displaced link is still known");
  }

  @Test
  @DisplayName("a generation larger than the free room is refused as a whole")
  default void generationLargerThanTheRoomIsRefused() {
    SingleUseTokenStore<R> store = StoreBound.requireBounded(newBoundedStore(3));
    issue(store, BOB, "b1", SiblingRule.NONE);

    TokenCapacityExceeded refused = refusal(store.issueReplacingOpen(ALICE,
        List.of(open(ALICE, "a1"), open(ALICE, "a2"), open(ALICE, "a3")), T0,
        SiblingRule.RETIRE_ON_ISSUE));

    assertEquals(TokenCapacityExceeded.Scope.STORE, refused.scope());
    for (String key : List.of("a1", "a2", "a3")) {
      assertTrue(store.find(purpose(), key).isEmpty(), key + " was not stored");
    }
    assertTrue(store.issueReplacingOpen(ALICE, List.of(open(ALICE, "a4"), open(ALICE, "a5")),
        T0, SiblingRule.RETIRE_ON_ISSUE).isSuccess(), "a generation that fits is stored");
  }

  @Test
  @DisplayName("a bound per owner refuses the owner, not the others, and frees up on redemption")
  default void ownerBoundRefusesTheOwnerOnly() {
    SingleUseTokenStore<R> store = StoreBound.requireBounded(newOwnerBoundedStore(2));
    issue(store, ALICE, "a1", SiblingRule.NONE);
    issue(store, ALICE, "a2", SiblingRule.NONE);

    TokenCapacityExceeded refused = refusal(store.issueReplacingOpen(ALICE,
        List.of(open(ALICE, "a3")), T0, SiblingRule.NONE));

    assertEquals(TokenCapacityExceeded.Scope.OWNER, refused.scope());
    assertTrue(store.find(purpose(), "a3").isEmpty());
    assertEquals(SingleUseState.OPEN, stateOf(store, "a1"));
    assertEquals(SingleUseState.OPEN, stateOf(store, "a2"));
    assertEquals(0, issue(store, BOB, "b1", SiblingRule.NONE), "another owner is admitted");
    // SC111: the key of ALICE in another tenant is another owner with a bound of its own
    assertTrue(store.issueReplacingOpen(ALICE_ELSEWHERE, List.of(open(ALICE_ELSEWHERE, "x1")),
            T0, SiblingRule.NONE).isSuccess(),
        "the same key in another tenant has its own bound and must be admitted");
    assertEquals(SingleUseState.OPEN, stateOf(store, "x1"));
    if (recordsOfOtherPurposes()) {
      assertEquals(0, store.issueReplacingOpen(ALICE,
          List.of(newRecord(OTHER_PURPOSE, ALICE, "o1", T0, T0.plus(TTL))), T0, SiblingRule.NONE)
          .getOrThrow(), "the bound is per purpose");
    }

    store.claim(stored(store, purpose(), "a1"), T0, SiblingRule.NONE);
    assertEquals(0, issue(store, ALICE, "a3", SiblingRule.NONE), "a redeemed record frees a slot");
    assertEquals(2, issue(store, ALICE, "a4", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM),
        "replacing the open records is within the bound");
  }

  @Test
  @DisplayName("SC109: a bound on closed records per owner drops the owner's oldest closed records only")
  default void retireOnIssueKeepsClosedRecordsOfAnOwnerBounded() {
    Optional<SingleUseTokenStore<R>> bounded = newClosedBoundedStore(1);
    assumeTrue(bounded.isPresent(), "the store under test has no bound on closed records");
    SingleUseTokenStore<R> store = bounded.get();
    issue(store, ALICE, "g1", SiblingRule.RETIRE_ON_ISSUE);
    issue(store, BOB, "b1", SiblingRule.RETIRE_ON_ISSUE);
    issue(store, BOB, "b2", SiblingRule.RETIRE_ON_ISSUE);
    issue(store, ALICE, "g2", SiblingRule.RETIRE_ON_ISSUE);

    assertEquals(1, issue(store, ALICE, "g3", SiblingRule.RETIRE_ON_ISSUE));

    assertTrue(store.find(purpose(), "g1").isEmpty(),
        "the owner's oldest closed record beyond the bound must be removed");
    assertEquals(SingleUseState.RETIRED, stateOf(store, "g2"),
        "the last retired generation is kept");
    assertEquals(SingleUseState.OPEN, stateOf(store, "g3"));
    assertEquals(SingleUseState.RETIRED, stateOf(store, "b1"),
        "another owner's closed record stays");
    assertEquals(SingleUseState.OPEN, stateOf(store, "b2"));
    assertInstanceOf(ClaimOutcome.Retired.class,
        store.claim(stored(store, purpose(), "g2"), T0, SiblingRule.RETIRE_ON_ISSUE));

    assertInstanceOf(ClaimOutcome.Claimed.class,
        store.claim(stored(store, purpose(), "g3"), T0, SiblingRule.RETIRE_ON_ISSUE));
    assertEquals(0, issue(store, ALICE, "g4", SiblingRule.RETIRE_ON_ISSUE));
    assertTrue(store.find(purpose(), "g2").isEmpty(), "a consumed record is closed as well");
    assertInstanceOf(ClaimOutcome.AlreadyUsed.class,
        store.claim(stored(store, purpose(), "g3"), T0, SiblingRule.RETIRE_ON_ISSUE));
    assertEquals(SingleUseState.OPEN, stateOf(store, "g4"));
    assertEquals(SingleUseState.RETIRED, stateOf(store, "b1"));
  }

  // ---------------------------------------------------------------- restart

  @Test
  @DisplayName("open, consumed and retired records survive a restart")
  default void recordsSurviveARestart() {
    SingleUseTokenStore<R> store = newStore();
    issue(store, ALICE, "a1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
    issue(store, ALICE, "a2", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
    issue(store, BOB, "b1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
    store.claim(stored(store, purpose(), "b1"), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

    SingleUseTokenStore<R> restarted =
        StoreRestart.requireRestarted(store, reopen(store), processScoped());

    assertInstanceOf(ClaimOutcome.Retired.class,
        restarted.claim(stored(restarted, purpose(), "a1"), T0,
            SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
    assertInstanceOf(ClaimOutcome.AlreadyUsed.class,
        restarted.claim(stored(restarted, purpose(), "b1"), T0,
            SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
    assertInstanceOf(ClaimOutcome.Claimed.class,
        restarted.claim(stored(restarted, purpose(), "a2"), T0,
            SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
    assertInstanceOf(ClaimOutcome.AlreadyUsed.class,
        restarted.claim(stored(restarted, purpose(), "a2"), T0,
            SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
  }
}
