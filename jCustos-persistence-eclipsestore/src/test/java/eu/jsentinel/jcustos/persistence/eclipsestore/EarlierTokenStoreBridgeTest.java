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

import eu.jsentinel.jcustos.accountlifecycle.EmailVerificationToken;
import eu.jsentinel.jcustos.accountlifecycle.EmailVerificationTokenRecord;
import eu.jsentinel.jcustos.accountlifecycle.EmailVerificationTokenStore;
import eu.jsentinel.jcustos.accountlifecycle.PasswordResetTokenRecord;
import eu.jsentinel.jcustos.accountlifecycle.PasswordResetTokenStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.ClaimOutcome;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER07-B.3, decision ER07-B-2 a as refined after the review: the open tokens of the earlier
 * account-lifecycle tables are moved, not copied, into the single-use tables - lazily, when a
 * single-use store first works on their purpose - and the stores of the earlier interfaces
 * write through, so that a link is never redeemable once through each store (CWE-613,
 * CWE-640). The storage runs on the system clock; the tokens are issued relative to it.
 */
@SuppressWarnings("deprecation")
@DisplayName("ER07-B.3 — earlier token stores and the single-use store never both honour a link")
class EarlierTokenStoreBridgeTest extends EclipseStoreContractTestBase {

  private static final TokenPurpose RESET = TokenPurpose.PASSWORD_RESET_SUBJECT;
  private static final TokenPurpose VERIFY = TokenPurpose.EMAIL_VERIFICATION;
  private static final SiblingRule RULE = SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM;
  private static final SubjectId ALICE = new SubjectId("alice");
  private static final TokenOwner ALICE_OWNER = TokenOwner.of("alice");

  private final Instant issuedAt = Instant.now().truncatedTo(ChronoUnit.MILLIS)
      .minus(Duration.ofMinutes(1));
  private final Instant expiresAt = issuedAt.plus(Duration.ofHours(2));

  private PasswordResetTokenRecord earlierReset(String hash, SubjectId subject) {
    return new PasswordResetTokenRecord(hash, TenantId.DEFAULT, subject, issuedAt, expiresAt,
        Optional.empty());
  }

  private SingleUseTokenStore<BasicSingleUseToken> resets() {
    return storage.singleUseTokenStore(BasicSingleUseToken.class);
  }

  private BasicSingleUseToken token(TokenOwner owner, String key) {
    return new BasicSingleUseToken(RESET, owner, key, new byte[0], issuedAt, expiresAt,
        SingleUseState.OPEN, 0L);
  }

  private Instant now() {
    return Instant.now();
  }

  @Test
  @DisplayName("opening moves nothing and creates no purpose table; the first use of the"
      + " purpose moves the open token, which leaves the earlier table")
  void openTokenIsMovedLazilyNotCopied() {
    storage.passwordResetTokenStore().save(earlierReset("h-alice", ALICE));
    storage.close();
    storage = EclipseStoreJCustosStorage.openAt(tempDir);
    assertEquals(0, storage.tables().singleUseTokens.size(),
        "opening alone stores no purpose table, so V00.85.00 can still open the storage");
    assertTrue(storage.passwordResetTokenStore().findByHash("h-alice").isPresent());

    BasicSingleUseToken moved = resets().find(RESET, "h-alice").orElseThrow();

    assertEquals(SingleUseState.OPEN, moved.state());
    assertEquals(ALICE_OWNER, moved.owner());
    assertTrue(storage.passwordResetTokenStore().findByHash("h-alice").isEmpty(),
        "moved, not copied: the earlier table no longer holds the open token");
    assertFalse(storage.passwordResetTokenStore().markConsumed("h-alice", now()),
        "the earlier store cannot redeem it any more");
    assertInstanceOf(ClaimOutcome.Claimed.class, resets().claim(RESET, "h-alice", now(), RULE));
    assertInstanceOf(ClaimOutcome.AlreadyUsed.class,
        resets().claim(RESET, "h-alice", now(), RULE));
  }

  @Test
  @DisplayName("a link consumed through the earlier store before the move is refused by the"
      + " single-use store")
  void consumedThroughEarlierStoreIsNeverMoved() {
    PasswordResetTokenStore earlier = storage.passwordResetTokenStore();
    earlier.save(earlierReset("h-alice", ALICE));
    assertTrue(earlier.markConsumed("h-alice", now()));

    assertInstanceOf(ClaimOutcome.Unknown.class, resets().claim(RESET, "h-alice", now(), RULE));
    assertNull(storage.tables().singleUseTokens.get(RESET.name()), "nothing open was moved");
  }

  @Test
  @DisplayName("a link displaced through the earlier store after the move is refused by the"
      + " single-use store, and the new link moves on the next use")
  void displacedThroughEarlierStoreIsRefused() {
    PasswordResetTokenStore earlier = storage.passwordResetTokenStore();
    earlier.save(earlierReset("h-alice-1", ALICE));
    assertTrue(resets().find(RESET, "h-alice-1").isPresent(), "moved");

    // the application rolls its wiring back to the earlier store and requests a new link
    assertTrue(earlier.replaceForSubject(earlierReset("h-alice-2", ALICE)).isSuccess());

    assertInstanceOf(ClaimOutcome.Retired.class, resets().claim(RESET, "h-alice-1", now(), RULE),
        "the displaced link is retired in the single-use table, too");
    assertInstanceOf(ClaimOutcome.Claimed.class, resets().claim(RESET, "h-alice-2", now(), RULE),
        "the link of the earlier store moved on the next use and is redeemed once");
    assertTrue(earlier.findByHash("h-alice-2").isEmpty());
  }

  @Test
  @DisplayName("deleting a subject's links through the earlier store retires them in the"
      + " single-use table")
  void deletedThroughEarlierStoreIsRefused() {
    SingleUseTokenStore<BasicSingleUseToken> resets = resets();
    resets.issueReplacingOpen(ALICE_OWNER, List.of(token(ALICE_OWNER, "k-alice")), now(), RULE)
        .getOrThrow();

    storage.passwordResetTokenStore().deleteBySubject(TenantId.DEFAULT, ALICE);

    assertEquals(SingleUseState.RETIRED, resets.find(RESET, "k-alice").orElseThrow().state());
    assertInstanceOf(ClaimOutcome.Retired.class, resets.claim(RESET, "k-alice", now(), RULE));
  }

  @Test
  @DisplayName("a lookup key consumed through the earlier store is closed in the single-use"
      + " table")
  void consumedThroughEarlierStoreClosesTheSameKey() {
    SingleUseTokenStore<BasicSingleUseToken> resets = resets();
    resets.issueReplacingOpen(ALICE_OWNER, List.of(token(ALICE_OWNER, "k-alice")), now(), RULE)
        .getOrThrow();
    // the same link reaches the earlier table, as a wiring that writes both would leave it
    PasswordResetTokenStore earlier = storage.passwordResetTokenStore();
    earlier.save(earlierReset("k-alice", ALICE));

    assertTrue(earlier.markConsumed("k-alice", now()));

    assertInstanceOf(ClaimOutcome.Retired.class, resets.claim(RESET, "k-alice", now(), RULE),
        "redeemed once through the earlier store, never again through the single-use store");
  }

  @Test
  @DisplayName("a link redeemed through the single-use store is refused by the earlier store")
  void consumedThroughSingleUseStoreIsRefusedByEarlierStore() {
    EmailVerificationTokenStore earlier = storage.emailVerificationTokenStore();
    earlier.save(new EmailVerificationTokenRecord("h-erin", TenantId.DEFAULT,
        new SubjectId("erin"), "erin@example.test", issuedAt, expiresAt, Optional.empty()));
    SingleUseTokenStore<EmailVerificationToken> verifications =
        storage.singleUseTokenStore(EmailVerificationToken.class);

    assertInstanceOf(ClaimOutcome.Claimed.class,
        verifications.claim(VERIFY, "h-erin", now(), RULE));

    assertTrue(earlier.findByHash("h-erin").isEmpty());
    assertFalse(earlier.markConsumed("h-erin", now()), "a wiring rolled back cannot redeem it");
  }

  @Test
  @DisplayName("a view of another record type does not move the earlier tokens")
  void viewOfAnotherTypeDoesNotMove() {
    storage.passwordResetTokenStore().save(earlierReset("h-alice", ALICE));
    SingleUseTokenStore<EmailVerificationToken> other =
        storage.singleUseTokenStore(EmailVerificationToken.class);

    assertTrue(other.find(RESET, "h-alice").isEmpty());

    assertTrue(storage.passwordResetTokenStore().findByHash("h-alice").isPresent(),
        "left with the store that can represent it");
    assertTrue(storage.earlierTokensPending(RESET));
    assertTrue(resets().find(RESET, "h-alice").isPresent(), "the right view moves it");
    assertFalse(storage.earlierTokensPending(RESET));
  }

  @Test
  @DisplayName("tokens without room are withdrawn, counted apart from those that cannot be"
      + " represented")
  void withdrawnTokensAreCountedByCause() {
    EclipseStoreJCustosStorage small = boundedStorage(1);
    small.singleUseTokenStore(BasicSingleUseToken.class).issueReplacingOpen(TokenOwner.of("bob"),
        List.of(token(TokenOwner.of("bob"), "k-bob")), now(), RULE).getOrThrow();
    small.passwordResetTokenStore().save(earlierReset("h-alice", ALICE));

    EclipseStoreJCustosStorage.SingleUseAdoption full = small.write(
        () -> small.moveEarlierTokens(RESET, BasicSingleUseToken.class));

    assertEquals(new EclipseStoreJCustosStorage.SingleUseAdoption(0, 1, 0), full);
    assertTrue(small.passwordResetTokenStore().findByHash("h-alice").isEmpty(),
        "withdrawn: open in neither table");
    assertTrue(small.singleUseTokenStore(BasicSingleUseToken.class)
        .find(RESET, "h-alice").isEmpty());

    small.passwordResetTokenStore().save(earlierReset("k-bob", new SubjectId("bob")));
    assertEquals(new EclipseStoreJCustosStorage.SingleUseAdoption(0, 0, 1),
        small.write(() -> small.moveEarlierTokens(RESET, BasicSingleUseToken.class)),
        "a key the single-use table holds already is not represented twice");
    assertEquals(EclipseStoreJCustosStorage.SingleUseAdoption.NONE,
        small.write(() -> small.moveEarlierTokens(RESET, BasicSingleUseToken.class)),
        "nothing pending");
  }
}
