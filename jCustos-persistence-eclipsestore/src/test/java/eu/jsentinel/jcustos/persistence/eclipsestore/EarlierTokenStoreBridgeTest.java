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
import eu.jsentinel.jcustos.accountlifecycle.PasswordResetTokenRecord;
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

import java.nio.file.Path;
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
 * account-lifecycle tables of a storage written before 00.86.00 are moved, not copied, into the
 * single-use tables - lazily, when a single-use store first works on their purpose - so that a
 * link is never open in both tables (CWE-613, CWE-640). Since RF08-D3 the earlier tables have
 * no store of their own; the tests write them the way an earlier release left them and open
 * the storage again. The storage runs on the system clock; the tokens are issued relative to
 * it.
 */
@DisplayName("ER07-B.3 — the open tokens of the earlier tables are moved once, never copied")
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

  /**
   * Writes {@code record} into the earlier password-reset table, as a release before 00.86.00
   * left it, and opens the storage again: only an opened storage notices pending tokens.
   */
  private EclipseStoreJCustosStorage withEarlierReset(EclipseStoreJCustosStorage target, Path dir,
                                                      int maxEntries,
                                                      PasswordResetTokenRecord record) {
    target.update(() -> target.tables().passwordResetTokens.put(record.tokenHash(), record));
    target.close();
    return EclipseStoreJCustosStorage.openAt(dir, maxEntries);
  }

  private void reopenWithEarlierReset(PasswordResetTokenRecord record) {
    storage.update(() -> storage.tables().passwordResetTokens.put(record.tokenHash(), record));
    storage.close();
    storage = EclipseStoreJCustosStorage.openAt(tempDir);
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
    reopenWithEarlierReset(earlierReset("h-alice", ALICE));
    assertEquals(0, storage.tables().singleUseTokens.size(),
        "opening alone stores no purpose table, so V00.85.00 can still open the storage");
    assertTrue(storage.tables().passwordResetTokens.containsKey("h-alice"));

    BasicSingleUseToken moved = resets().find(RESET, "h-alice").orElseThrow();

    assertEquals(SingleUseState.OPEN, moved.state());
    assertEquals(ALICE_OWNER, moved.owner());
    assertFalse(storage.tables().passwordResetTokens.containsKey("h-alice"),
        "moved, not copied: the earlier table no longer holds the open token");
    assertInstanceOf(ClaimOutcome.Claimed.class, resets().claim(moved, now(), RULE));
    assertInstanceOf(ClaimOutcome.AlreadyUsed.class,
        resets().claim(resets().find(RESET, "h-alice").orElseThrow(), now(), RULE));
  }

  @Test
  @DisplayName("a link consumed before the update is never moved and stays refused")
  void consumedEarlierTokenIsNeverMoved() {
    reopenWithEarlierReset(new PasswordResetTokenRecord("h-alice", TenantId.DEFAULT, ALICE,
        issuedAt, expiresAt, Optional.of(issuedAt.plusSeconds(1))));

    assertTrue(resets().find(RESET, "h-alice").isEmpty(), "nothing to claim");
    assertNull(storage.tables().singleUseTokens.get(RESET.name()), "nothing open was moved");
    assertTrue(storage.tables().passwordResetTokens.get("h-alice").isConsumed(),
        "the consumed record stays where it was");
  }

  @Test
  @DisplayName("a moved verification link is redeemed once and has left the earlier table")
  void movedVerificationIsRedeemedOnce() {
    EmailVerificationTokenRecord erin = new EmailVerificationTokenRecord("h-erin",
        TenantId.DEFAULT, new SubjectId("erin"), "erin@example.test", issuedAt, expiresAt,
        Optional.empty());
    storage.update(() -> storage.tables().emailVerificationTokens.put("h-erin", erin));
    storage.close();
    storage = EclipseStoreJCustosStorage.openAt(tempDir);
    SingleUseTokenStore<EmailVerificationToken> verifications =
        storage.singleUseTokenStore(EmailVerificationToken.class);

    EmailVerificationToken moved = verifications.find(VERIFY, "h-erin").orElseThrow();
    assertInstanceOf(ClaimOutcome.Claimed.class, verifications.claim(moved, now(), RULE));
    assertInstanceOf(ClaimOutcome.AlreadyUsed.class, verifications.claim(moved, now(), RULE));

    assertFalse(storage.tables().emailVerificationTokens.containsKey("h-erin"));
  }

  @Test
  @DisplayName("a view of another record type does not move the earlier tokens")
  void viewOfAnotherTypeDoesNotMove() {
    reopenWithEarlierReset(earlierReset("h-alice", ALICE));
    SingleUseTokenStore<EmailVerificationToken> other =
        storage.singleUseTokenStore(EmailVerificationToken.class);

    assertTrue(other.find(RESET, "h-alice").isEmpty());

    assertTrue(storage.tables().passwordResetTokens.containsKey("h-alice"),
        "left in the table that can represent it");
    assertTrue(storage.earlierTokensPending(RESET));
    assertTrue(resets().find(RESET, "h-alice").isPresent(), "the right view moves it");
    assertFalse(storage.earlierTokensPending(RESET));
  }

  @Test
  @DisplayName("tokens without room are withdrawn, counted apart from those that cannot be"
      + " represented")
  void withdrawnTokensAreCountedByCause() {
    Path dir = tempDir.resolve("small");
    EclipseStoreJCustosStorage small = EclipseStoreJCustosStorage.openAt(dir, 1);
    small.singleUseTokenStore(BasicSingleUseToken.class).issueReplacingOpen(TokenOwner.of("bob"),
        List.of(token(TokenOwner.of("bob"), "k-bob")), now(), RULE).getOrThrow();
    small = withEarlierReset(small, dir, 1, earlierReset("h-alice", ALICE));
    try {
      EclipseStoreJCustosStorage full = small;
      assertEquals(new EclipseStoreJCustosStorage.SingleUseAdoption(0, 1, 0),
          full.write(() -> full.moveEarlierTokens(RESET, BasicSingleUseToken.class)));
      assertFalse(full.tables().passwordResetTokens.containsKey("h-alice"),
          "withdrawn: open in neither table");
      assertTrue(full.singleUseTokenStore(BasicSingleUseToken.class)
          .find(RESET, "h-alice").isEmpty());

      small = withEarlierReset(full, dir, 1, earlierReset("k-bob", new SubjectId("bob")));
      EclipseStoreJCustosStorage taken = small;
      assertEquals(new EclipseStoreJCustosStorage.SingleUseAdoption(0, 0, 1),
          taken.write(() -> taken.moveEarlierTokens(RESET, BasicSingleUseToken.class)),
          "a key the single-use table holds already is not represented twice");
      assertEquals(EclipseStoreJCustosStorage.SingleUseAdoption.NONE,
          taken.write(() -> taken.moveEarlierTokens(RESET, BasicSingleUseToken.class)),
          "nothing pending");
    } finally {
      small.close();
    }
  }
}
