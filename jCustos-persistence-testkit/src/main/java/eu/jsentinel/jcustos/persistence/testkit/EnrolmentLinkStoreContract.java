package eu.jsentinel.jcustos.persistence.testkit;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import eu.jsentinel.jcustos.credential.token.single.IssueRefusal;
import eu.jsentinel.jcustos.credential.token.single.RedeemRefusal;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenService;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Contract of the enrolment links (00.86.00, S2b; Architecture 3.5, 5.8, 8; CWE-294, CWE-362,
 * CWE-640): {@link EnrolmentLinkStore} over the binding's
 * {@code SingleUseTokenStore<EnrolmentLinkRecord>}. The generic single-use semantics are the
 * subject of {@link SingleUseTokenStoreContract}; this contract checks the rules of the links on
 * top: a link is redeemed once, also under concurrent redemptions; a new link displaces the open
 * one; a link works only in its tenant and for its RP ID, also when it is only validated; only
 * the record a redemption returned confirms it, until its expiry; a tampered or expired link is
 * refused;
 * the record keeps reason, RP ID and issuer through its state changes; the token appears in no
 * record.
 *
 * <p>A binding implements {@link #newTokenStore()}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@DisplayName("Enrolment link store contract (S2b)")
public interface EnrolmentLinkStoreContract {

  /** Number of threads of the race tests. */
  int RACE_THREADS = 32;
  /** The RP ID. */
  String RP_ID = "login.example.org";
  /** A second tenant. */
  TenantId OTHER_TENANT = new TenantId("contract-other-tenant");
  /** The account the links are for. */
  SubjectId ALICE = SubjectId.of("alice");
  /** The administrator who issues them. */
  SubjectId ADMIN = SubjectId.of("admin");
  /** Start of the test time. */
  Instant T0 = Instant.parse("2026-12-13T10:00:00Z");

  /** @return a fresh, empty store of enrolment-link records */
  SingleUseTokenStore<EnrolmentLinkRecord> newTokenStore();

  // ---------------------------------------------------------------- helpers

  /**
   * The link store under test over a fresh token store.
   *
   * @param clock the test clock
   * @return the link store
   */
  default EnrolmentLinkStore links(Clock clock) {
    return new EnrolmentLinkStore(EnrolmentLinkStore.service(newTokenStore(),
        new TokenDigestService(), clock));
  }

  /**
   * Issues an administrative-reset link for {@link #ALICE} and fails the test on a refusal.
   *
   * @param links the link store
   * @return the issued token and record
   */
  default SingleUseTokenService.IssuedToken<EnrolmentLinkRecord> issued(EnrolmentLinkStore links) {
    Result<SingleUseTokenService.IssuedToken<EnrolmentLinkRecord>, IssueRefusal> result =
        links.issue(TenantId.DEFAULT, ALICE, RP_ID, EnrolmentLinkPurpose.ADMIN_RESET,
            Optional.of(ADMIN), EnrolmentLinkStore.DEFAULT_ADMIN_RESET_TTL);
    assertTrue(result.isSuccess(), () -> "issue must succeed: " + result);
    return result.getOrThrow();
  }

  /**
   * The refusal of a failed redemption, or a failed test.
   *
   * @param result the result
   * @param type   the expected refusal type
   * @param <T>    the refusal type
   * @return the refusal
   */
  @SuppressWarnings("rawtypes")
  default <T extends RedeemRefusal> T refusal(
      Result<EnrolmentLinkRecord, RedeemRefusal<EnrolmentLinkRecord>> result, Class<T> type) {
    if (result instanceof Result.Failure<EnrolmentLinkRecord, RedeemRefusal<EnrolmentLinkRecord>> f) {
      return assertInstanceOf(type, f.error());
    }
    return fail("expected " + type.getSimpleName() + ", got " + result);
  }

  // ---------------------------------------------------------------- tests

  /** A link is redeemed once and keeps what it was issued for. */
  @Test
  @DisplayName("a link is redeemed once and keeps reason, RP ID and issuer")
  default void redeemedOnce() {
    EnrolmentLinkStore links = links(new SharedTime(T0).node(Duration.ZERO));
    SingleUseTokenService.IssuedToken<EnrolmentLinkRecord> issued = issued(links);
    String token = new String(issued.token().asChars());
    EnrolmentLinkRecord redeemed = links.redeem(TenantId.DEFAULT, RP_ID,
        SecretValue.ofString(token)).getOrThrow();
    assertEquals(SingleUseState.CONSUMED, redeemed.state());
    assertEquals(TokenPurpose.ENROLMENT_LINK, redeemed.purpose());
    assertEquals(ALICE, redeemed.subject());
    assertEquals(EnrolmentLinkPurpose.ADMIN_RESET, redeemed.reason());
    assertEquals(RP_ID, redeemed.rpId());
    assertEquals(Optional.of(ADMIN), redeemed.issuedBy());
    assertEquals(T0.plus(EnrolmentLinkStore.DEFAULT_ADMIN_RESET_TTL), redeemed.expiresAt());
    assertFalse(redeemed.toString().contains(token), "the record never shows the token");
    refusal(links.redeem(TenantId.DEFAULT, RP_ID, SecretValue.ofString(token)),
        RedeemRefusal.AlreadyUsed.class);
  }

  /** A new link displaces the open one. */
  @Test
  @DisplayName("a new link retires the open one")
  default void newLinkRetiresTheOpenOne() {
    EnrolmentLinkStore links = links(new SharedTime(T0).node(Duration.ZERO));
    String first = new String(issued(links).token().asChars());
    String second = new String(issued(links).token().asChars());
    assertEquals(1, links.openFor(TenantId.DEFAULT, ALICE).size());
    refusal(links.redeem(TenantId.DEFAULT, RP_ID, SecretValue.ofString(first)),
        RedeemRefusal.Retired.class);
    assertTrue(links.redeem(TenantId.DEFAULT, RP_ID, SecretValue.ofString(second)).isSuccess());
    assertEquals(List.of(), links.openFor(TenantId.DEFAULT, ALICE));
  }

  /** A link works only in its tenant and for its RP ID. */
  @Test
  @DisplayName("another tenant or RP ID is refused; the link stays open for its own")
  default void tenantAndRpIdAreChecked() {
    EnrolmentLinkStore links = links(new SharedTime(T0).node(Duration.ZERO));
    String token = new String(issued(links).token().asChars());
    refusal(links.redeem(OTHER_TENANT, RP_ID, SecretValue.ofString(token)),
        RedeemRefusal.Unknown.class);
    refusal(links.redeem(TenantId.DEFAULT, "other.example.org", SecretValue.ofString(token)),
        RedeemRefusal.CheckFailed.class);
    refusal(links.validate(TenantId.DEFAULT, "other.example.org", SecretValue.ofString(token)),
        RedeemRefusal.CheckFailed.class);
    refusal(links.validate(OTHER_TENANT, RP_ID, SecretValue.ofString(token)),
        RedeemRefusal.Unknown.class);
    assertTrue(links.validate(TenantId.DEFAULT, RP_ID, SecretValue.ofString(token)).isSuccess());
    assertTrue(links.redeem(TenantId.DEFAULT, RP_ID, SecretValue.ofString(token)).isSuccess());
  }

  /**
   * Only the record a redemption returned confirms it, for its RP ID and until its expiry; an
   * open record, one moved to consumed by the caller, or a stale copy confirms nothing.
   */
  @Test
  @DisplayName("only the redeemed record confirms the redemption, for its RP ID, until expiry")
  default void onlyTheRedeemedRecordConfirmsTheRedemption() {
    SharedTime time = new SharedTime(T0);
    EnrolmentLinkStore links = links(time.node(Duration.ZERO));
    SingleUseTokenService.IssuedToken<EnrolmentLinkRecord> issued = issued(links);
    String token = new String(issued.token().asChars());
    EnrolmentLinkRecord open = links.validate(TenantId.DEFAULT, RP_ID,
        SecretValue.ofString(token)).getOrThrow();
    EnrolmentLinkRecord forged = open.withState(SingleUseState.CONSUMED, open.version() + 1);
    assertFalse(links.confirmsRedemption(open, RP_ID), "an open link confirms nothing");
    assertFalse(links.confirmsRedemption(forged, RP_ID),
        "a record the caller moved to consumed confirms nothing");
    EnrolmentLinkRecord redeemed = links.redeem(TenantId.DEFAULT, RP_ID,
        SecretValue.ofString(token)).getOrThrow();
    assertTrue(links.confirmsRedemption(redeemed, RP_ID));
    assertFalse(links.confirmsRedemption(redeemed, "other.example.org"));
    assertFalse(links.confirmsRedemption(
        redeemed.withState(SingleUseState.CONSUMED, redeemed.version() + 1), RP_ID),
        "a record that differs from the stored one confirms nothing");
    time.set(redeemed.expiresAt());
    assertFalse(links.confirmsRedemption(redeemed, RP_ID), "an expired link confirms nothing");
  }

  /** A tampered link is refused. */
  @Test
  @DisplayName("a tampered verifier or a malformed token is refused")
  default void tamperedLinkIsRefused() {
    EnrolmentLinkStore links = links(new SharedTime(T0).node(Duration.ZERO));
    String token = new String(issued(links).token().asChars());
    int dot = token.indexOf('.');
    assertTrue(dot > 0, "selector.verifier");
    // A character in the middle of the verifier carries six full bits of it.
    int middle = dot + 10;
    char original = token.charAt(middle);
    String tampered = token.substring(0, middle) + (original == 'A' ? 'B' : 'A')
        + token.substring(middle + 1);
    refusal(links.redeem(TenantId.DEFAULT, RP_ID, SecretValue.ofString(tampered)),
        RedeemRefusal.Mismatch.class);
    refusal(links.redeem(TenantId.DEFAULT, RP_ID, SecretValue.ofString("no-dot")),
        RedeemRefusal.Malformed.class);
    assertTrue(links.redeem(TenantId.DEFAULT, RP_ID, SecretValue.ofString(token)).isSuccess(),
        "the tampering attempts left the link open");
  }

  /** An expired link is refused; withdrawn links are retired. */
  @Test
  @DisplayName("an expired link is refused, a withdrawn one is retired")
  default void expiryAndWithdrawal() {
    SharedTime time = new SharedTime(T0);
    EnrolmentLinkStore links = links(time.node(Duration.ZERO));
    String expiring = new String(links.issue(TenantId.DEFAULT, ALICE, RP_ID,
        EnrolmentLinkPurpose.EMERGENCY, Optional.empty(), EnrolmentLinkStore.DEFAULT_EMERGENCY_TTL)
        .getOrThrow().token().asChars());
    time.set(T0.plus(EnrolmentLinkStore.DEFAULT_EMERGENCY_TTL));
    refusal(links.redeem(TenantId.DEFAULT, RP_ID, SecretValue.ofString(expiring)),
        RedeemRefusal.Expired.class);
    String withdrawn = new String(issued(links).token().asChars());
    assertEquals(1, links.withdraw(TenantId.DEFAULT, ALICE));
    refusal(links.redeem(TenantId.DEFAULT, RP_ID, SecretValue.ofString(withdrawn)),
        RedeemRefusal.Retired.class);
  }

  /** The issuer must fit the reason. */
  @Test
  @DisplayName("an administrative reset names its administrator, an emergency link none")
  default void issuerFitsTheReason() {
    EnrolmentLinkStore links = links(new SharedTime(T0).node(Duration.ZERO));
    assertThrows(IllegalArgumentException.class, () -> links.issue(TenantId.DEFAULT, ALICE,
        RP_ID, EnrolmentLinkPurpose.ADMIN_RESET, Optional.empty(), Duration.ofHours(1)));
    assertThrows(IllegalArgumentException.class, () -> links.issue(TenantId.DEFAULT, ALICE,
        RP_ID, EnrolmentLinkPurpose.EMERGENCY, Optional.of(ADMIN), Duration.ofHours(1)));
    assertEquals(List.of(), links.openFor(TenantId.DEFAULT, ALICE));
    assertThrows(IllegalArgumentException.class, () -> new EnrolmentLinkStore(
        new SingleUseTokenService<>(newTokenStore(), TokenPurpose.ENROLMENT_LINK,
            SiblingRule.RETIRE_ON_ISSUE, new eu.jsentinel.jcustos.credential.token.single
            .SelectorVerifierTokenFormat(new TokenDigestService()),
            new SharedTime(T0).node(Duration.ZERO))));
  }

  /** Of concurrent redemptions of one link exactly one succeeds. */
  @Test
  @DisplayName("concurrent redemptions of one link: exactly one succeeds")
  default void concurrentRedemptionsSucceedOnce() throws Exception {
    EnrolmentLinkStore links = links(new SharedTime(T0).node(Duration.ZERO));
    String token = new String(issued(links).token().asChars());
    List<Result<EnrolmentLinkRecord, RedeemRefusal<EnrolmentLinkRecord>>> results =
        ContractRace.run(RACE_THREADS,
            i -> () -> links.redeem(TenantId.DEFAULT, RP_ID, SecretValue.ofString(token)));
    assertEquals(1, results.stream().filter(Result::isSuccess).count(),
        "exactly one redemption consumes the link");
  }
}
