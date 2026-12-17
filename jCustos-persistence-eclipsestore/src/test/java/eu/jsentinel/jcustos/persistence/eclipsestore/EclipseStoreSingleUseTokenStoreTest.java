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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.accountlifecycle.EmailVerificationToken;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.ClaimOutcome;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenCapacityExceeded;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What {@link EclipseStoreSingleUseTokenStore} adds to the contract (ER07-B.3): one table per
 * purpose, created on first issue and never by a refusal; a bound per purpose, so one purpose
 * filling up never refuses another; the guard against views of another record type; records
 * with fields of their own across a restart; the rebuilt working state after a restart; and the
 * purge gate that lets a full purpose of open records refuse without a scan.
 */
@DisplayName("ER07-B.3 — Eclipse-Store single-use token store")
class EclipseStoreSingleUseTokenStoreTest extends EclipseStoreContractTestBase {

  private static final TokenPurpose RESET = TokenPurpose.PASSWORD_RESET_SUBJECT;
  private static final TokenPurpose CEREMONY = TokenPurpose.WEBAUTHN_CEREMONY;
  private static final TokenOwner ALICE = TokenOwner.of("alice");
  private static final TokenOwner BOB = TokenOwner.of("bob");
  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final Duration TTL = Duration.ofMinutes(15);

  private static BasicSingleUseToken token(TokenPurpose purpose, TokenOwner owner, String key) {
    return new BasicSingleUseToken(purpose, owner, key, new byte[0], T0, T0.plus(TTL),
        SingleUseState.OPEN, 0L);
  }

  private static EmailVerificationToken verification(TokenOwner owner, String key, String email) {
    return new EmailVerificationToken(TokenPurpose.EMAIL_VERIFICATION, owner, key, email, T0,
        T0.plus(TTL), SingleUseState.OPEN, 0L);
  }

  private static int issue(SingleUseTokenStore<BasicSingleUseToken> store, TokenPurpose purpose,
                           TokenOwner owner, String key, SiblingRule rule) {
    return store.issueReplacingOpen(owner, List.of(token(purpose, owner, key)), T0, rule)
        .getOrThrow();
  }

  private EclipseStoreJCustosStorage restart() {
    storage.close();
    storage = EclipseStoreJCustosStorage.openAt(tempDir);
    return storage;
  }

  @Test
  @DisplayName("a storage opened by this version has the tables; a purpose gets its table on"
      + " first issue")
  void onePurposeTablePerPurpose() {
    assertNotNull(storage.tables().singleUseTokens, "created when the storage was opened");
    assertNotNull(storage.tables().resetStatusBeforeReset);
    assertEquals(0, storage.tables().singleUseTokens.size());
    SingleUseTokenStore<BasicSingleUseToken> store =
        storage.singleUseTokenStore(BasicSingleUseToken.class);

    assertTrue(store.find(RESET, "a1").isEmpty());
    assertEquals(0, storage.tables().singleUseTokens.size(), "a read creates no table");
    issue(store, RESET, ALICE, "a1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
    issue(store, CEREMONY, ALICE, "c1", SiblingRule.NONE);

    assertEquals(List.of(RESET.name(), CEREMONY.name()), storage.tables().singleUseTokens.keys());
    for (SingleUsePurposeTable table : storage.tables().singleUseTokens.values()) {
      assertEquals(BasicSingleUseToken.class.getName(), table.recordType());
      assertEquals(1, table.size());
    }
  }

  @Test
  @DisplayName("a refused issue creates no table")
  void refusalCreatesNoTable() {
    SingleUseTokenStore<BasicSingleUseToken> store =
        storage.singleUseTokenStore(BasicSingleUseToken.class, 1);

    Result<Integer, TokenCapacityExceeded> refused = store.issueReplacingOpen(ALICE,
        List.of(token(CEREMONY, ALICE, "c1"), token(CEREMONY, ALICE, "c2")), T0, SiblingRule.NONE);

    assertTrue(refused.isFailure());
    assertNull(storage.tables().singleUseTokens.get(CEREMONY.name()));
  }

  @Test
  @DisplayName("the bound holds per purpose: a full purpose never refuses another")
  void boundIsPerPurpose() {
    SingleUseTokenStore<BasicSingleUseToken> store =
        boundedStorage(2).singleUseTokenStore(BasicSingleUseToken.class);
    issue(store, CEREMONY, ALICE, "c1", SiblingRule.NONE);
    issue(store, CEREMONY, BOB, "c2", SiblingRule.NONE);

    Result<Integer, TokenCapacityExceeded> full = store.issueReplacingOpen(TokenOwner.of("carol"),
        List.of(token(CEREMONY, TokenOwner.of("carol"), "c3")), T0, SiblingRule.NONE);
    assertTrue(full instanceof Result.Failure<Integer, TokenCapacityExceeded> refused
        && refused.error().scope() == TokenCapacityExceeded.Scope.STORE, () -> "was " + full);

    assertEquals(0, issue(store, RESET, ALICE, "a1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM),
        "another purpose still has room");
    assertEquals(0, issue(store, RESET, BOB, "b1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
  }

  @Test
  @DisplayName("a full purpose of open, unexpired records refuses without a scan; a dead record"
      + " lets the scan run once")
  void fullPurposeRefusesWithoutAScan() {
    EclipseStoreJCustosStorage small = boundedStorage(3);
    SingleUseTokenStore<BasicSingleUseToken> store =
        small.singleUseTokenStore(BasicSingleUseToken.class);
    issue(store, CEREMONY, ALICE, "c1", SiblingRule.NONE);
    issue(store, CEREMONY, BOB, "c2", SiblingRule.NONE);
    issue(store, CEREMONY, TokenOwner.of("carol"), "c3", SiblingRule.NONE);
    SingleUsePurposeTable table = small.tables().singleUseTokens.get(CEREMONY.name());

    for (int i = 0; i < 50; i++) {
      TokenOwner flood = TokenOwner.of("flood-" + i);
      assertTrue(store.issueReplacingOpen(flood, List.of(token(CEREMONY, flood, "f" + i)), T0,
          SiblingRule.NONE).isFailure());
    }
    assertEquals(0, table.scanCount(), "nothing could be freed, so nothing was scanned");

    assertInstanceOf(ClaimOutcome.Claimed.class,
        store.claim(stored(store, CEREMONY, "c1"), T0, SiblingRule.NONE));
    assertEquals(0, issue(store, CEREMONY, TokenOwner.of("dave"), "d1", SiblingRule.NONE),
        "the consumed record made room");
    assertEquals(1, table.scanCount());
    assertTrue(store.find(CEREMONY, "c1").isEmpty(), "the consumed record was purged");
  }

  @Test
  @DisplayName("a view of another record type refuses a purpose instead of handing out foreign"
      + " records")
  void viewOfAnotherTypeIsRefused() {
    storage.singleUseTokenStore(BasicSingleUseToken.class)
        .issueReplacingOpen(ALICE, List.of(token(TokenPurpose.EMAIL_VERIFICATION, ALICE, "e1")),
            T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM).getOrThrow();
    SingleUseTokenStore<EmailVerificationToken> verifications =
        storage.singleUseTokenStore(EmailVerificationToken.class);

    for (Runnable call : List.<Runnable>of(
        () -> verifications.find(TokenPurpose.EMAIL_VERIFICATION, "e1"),
        () -> verifications.claim(verification(ALICE, "e1", "a@x.test"), T0,
            SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM),
        () -> verifications.openFor(ALICE, TokenPurpose.EMAIL_VERIFICATION, T0),
        () -> verifications.retireOpen(ALICE, TokenPurpose.EMAIL_VERIFICATION, T0),
        () -> verifications.issueReplacingOpen(BOB, List.of(verification(BOB, "e2", "b@x.test")),
            T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM))) {
      IllegalStateException refused = assertThrows(IllegalStateException.class, call::run);
      assertTrue(refused.getMessage().startsWith(
          EclipseStoreSingleUseTokenStore.RECORD_TYPE_MISMATCH_CODE), refused.getMessage());
    }
    assertEquals(SingleUseState.OPEN, storage.singleUseTokenStore(BasicSingleUseToken.class)
        .find(TokenPurpose.EMAIL_VERIFICATION, "e1").orElseThrow().state(), "nothing changed");
    assertEquals(0, verifications.purgeExpired(T0.plus(TTL)),
        "a purge leaves the tables of other record types alone");
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  @DisplayName("a record type that is not final is refused")
  void nonFinalRecordTypeIsRefused() {
    Class raw = SingleUseTokenRecord.class;
    assertThrows(IllegalArgumentException.class, () -> storage.singleUseTokenStore(raw));
    assertThrows(IllegalArgumentException.class,
        () -> storage.singleUseTokenStore(BasicSingleUseToken.class, 0));
  }

  @Test
  @DisplayName("records with fields of their own survive a restart; the owner index is rebuilt")
  void recordsAndWorkingStateSurviveARestart() {
    SingleUseTokenStore<EmailVerificationToken> before =
        storage.singleUseTokenStore(EmailVerificationToken.class);
    before.issueReplacingOpen(ALICE, List.of(verification(ALICE, "e1", "alice@x.test")), T0,
        SiblingRule.NONE).getOrThrow();
    before.issueReplacingOpen(ALICE, List.of(verification(ALICE, "e2", "alice@y.test")), T0,
        SiblingRule.NONE).getOrThrow();
    before.issueReplacingOpen(BOB, List.of(verification(BOB, "e3", "bob@x.test")), T0,
        SiblingRule.NONE).getOrThrow();

    SingleUseTokenStore<EmailVerificationToken> after =
        restart().singleUseTokenStore(EmailVerificationToken.class);

    EmailVerificationToken e2 = after.find(TokenPurpose.EMAIL_VERIFICATION, "e2").orElseThrow();
    assertEquals("alice@y.test", e2.email());
    assertEquals(ALICE, e2.owner());
    assertEquals(List.of("e1", "e2"), after.openFor(ALICE, TokenPurpose.EMAIL_VERIFICATION, T0)
        .stream().map(EmailVerificationToken::lookupKey).toList(), "issue order is kept");

    ClaimOutcome<EmailVerificationToken> claimed = after.claim(stored(after,
        TokenPurpose.EMAIL_VERIFICATION, "e2"), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
    assertEquals(1, assertInstanceOf(ClaimOutcome.Claimed.class, claimed).retiredSiblings(),
        "the rebuilt owner index finds the sibling");
    assertEquals(SingleUseState.RETIRED,
        after.find(TokenPurpose.EMAIL_VERIFICATION, "e1").orElseThrow().state());
    assertEquals(SingleUseState.OPEN,
        after.find(TokenPurpose.EMAIL_VERIFICATION, "e3").orElseThrow().state(),
        "another owner's record stays open");

    SingleUseTokenStore<EmailVerificationToken> again =
        restart().singleUseTokenStore(EmailVerificationToken.class);
    assertInstanceOf(ClaimOutcome.AlreadyUsed.class, again.claim(stored(again,
        TokenPurpose.EMAIL_VERIFICATION, "e2"), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
    assertInstanceOf(ClaimOutcome.Retired.class, again.claim(stored(again,
        TokenPurpose.EMAIL_VERIFICATION, "e1"), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
    assertEquals(3, again.purgeExpired(T0.plus(TTL)), "expired records go, of every state");
    assertFalse(again.find(TokenPurpose.EMAIL_VERIFICATION, "e3").isPresent());
  }

  @Test
  @DisplayName("views share the tables: what one view issues, another claims")
  void viewsShareTheTables() {
    SingleUseTokenStore<BasicSingleUseToken> first =
        storage.singleUseTokenStore(BasicSingleUseToken.class);
    SingleUseTokenStore<BasicSingleUseToken> second =
        storage.singleUseTokenStore(BasicSingleUseToken.class);
    issue(first, RESET, ALICE, "a1", SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

    assertInstanceOf(ClaimOutcome.Claimed.class,
        second.claim(stored(second, RESET, "a1"), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
    assertInstanceOf(ClaimOutcome.AlreadyUsed.class,
        first.claim(stored(first, RESET, "a1"), T0, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM));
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
