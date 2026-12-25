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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The value types of the single-use token core (ER07-B.1). */
@DisplayName("ER07-B.1 - single-use token value types")
class SingleUseValueTypesTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final Instant T1 = T0.plusSeconds(60);
  private static final TokenOwner ALICE = TokenOwner.of("alice");

  private static BasicSingleUseToken token(String key) {
    return new BasicSingleUseToken(TokenPurpose.PASSWORD_RESET, ALICE, key, new byte[] {1, 2},
        T0, T1, SingleUseState.OPEN, 0L);
  }

  @Test
  @DisplayName("TokenPurpose accepts lower-case names up to 64 characters only")
  void tokenPurposeNames() {
    assertEquals("a", new TokenPurpose("a").name());
    assertEquals("x".repeat(64), new TokenPurpose("x".repeat(64)).name());
    assertEquals("webauthn.v2-ceremony", new TokenPurpose("webauthn.v2-ceremony").name());
    for (String bad : List.of("", " ", "Reset", "1reset", "-reset", "re set", "re_set",
        "x".repeat(65))) {
      assertThrows(IllegalArgumentException.class, () -> new TokenPurpose(bad), bad);
    }
    assertThrows(NullPointerException.class, () -> new TokenPurpose(null));
    List<TokenPurpose> known = List.of(TokenPurpose.PASSWORD_RESET,
        TokenPurpose.PASSWORD_RESET_SUBJECT, TokenPurpose.EMAIL_VERIFICATION,
        TokenPurpose.WEBAUTHN_CEREMONY, TokenPurpose.ENROLMENT_LINK, TokenPurpose.RECOVERY_CODE,
        TokenPurpose.TOTP_ENROLMENT, TokenPurpose.WEBAUTHN_PASSWORDLESS_CEREMONY);
    assertEquals(known.size(), known.stream().distinct().count(), "the names are distinct");
  }

  @Test
  @DisplayName("TokenOwner needs a tenant and a non-blank key")
  void tokenOwner() {
    assertEquals(TenantId.DEFAULT, TokenOwner.of("alice").tenant());
    assertNotEquals(TokenOwner.of("alice"), new TokenOwner(new TenantId("t2"), "alice"));
    assertThrows(IllegalArgumentException.class, () -> TokenOwner.of(" "));
    assertThrows(NullPointerException.class, () -> TokenOwner.of(null));
    assertThrows(NullPointerException.class, () -> new TokenOwner(null, "alice"));
  }

  @Test
  @DisplayName("SiblingRule says when siblings are retired")
  void siblingRule() {
    assertTrue(SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM.retiresOnIssue());
    assertTrue(SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM.retiresOnClaim());
    assertTrue(SiblingRule.RETIRE_ON_ISSUE.retiresOnIssue());
    assertFalse(SiblingRule.RETIRE_ON_ISSUE.retiresOnClaim());
    assertFalse(SiblingRule.NONE.retiresOnIssue());
    assertFalse(SiblingRule.NONE.retiresOnClaim());
  }

  @Test
  @DisplayName("refusals and outcomes validate their components and name stable codes")
  void refusalsAndOutcomes() {
    assertThrows(IllegalArgumentException.class,
        () -> new TokenCapacityExceeded(" ", TokenCapacityExceeded.Scope.STORE));
    assertThrows(NullPointerException.class,
        () -> new TokenCapacityExceeded(null, TokenCapacityExceeded.Scope.STORE));
    assertThrows(NullPointerException.class, () -> new TokenCapacityExceeded("c", null));
    assertThrows(NullPointerException.class, () -> new IssueRefusal.CapacityExceeded(null));
    assertEquals("c", new IssueRefusal.CapacityExceeded(
        new TokenCapacityExceeded("c", TokenCapacityExceeded.Scope.OWNER)).code());

    BasicSingleUseToken record = token("k");
    assertThrows(IllegalArgumentException.class, () -> new ClaimOutcome.Claimed<>(record, -1));
    assertEquals(0, new ClaimOutcome.Claimed<>(record, 0).retiredSiblings());
    assertThrows(NullPointerException.class, () -> new ClaimOutcome.Claimed<>(null, 0));
    assertThrows(NullPointerException.class, () -> new ClaimOutcome.AlreadyUsed<>(null));
    assertThrows(NullPointerException.class, () -> new ClaimOutcome.Expired<>(null));
    assertThrows(NullPointerException.class, () -> new ClaimOutcome.Retired<>(null));

    List<RedeemRefusal<BasicSingleUseToken>> withRecord = List.of(
        new RedeemRefusal.CheckFailed<>(record), new RedeemRefusal.AlreadyUsed<>(record),
        new RedeemRefusal.Expired<>(record), new RedeemRefusal.Retired<>(record));
    List<RedeemRefusal<BasicSingleUseToken>> withoutRecord = List.of(
        new RedeemRefusal.Malformed<>(), new RedeemRefusal.Unknown<>(),
        new RedeemRefusal.Mismatch<>());
    List<String> codes = new ArrayList<>();
    for (RedeemRefusal<BasicSingleUseToken> refusal : withRecord) {
      assertSame(record, refusal.record().orElseThrow());
      codes.add(refusal.code());
    }
    for (RedeemRefusal<BasicSingleUseToken> refusal : withoutRecord) {
      assertTrue(refusal.record().isEmpty());
      codes.add(refusal.code());
    }
    assertEquals(List.of("check-failed", "already-used", "expired", "retired", "malformed",
        "unknown", "mismatch"), codes.stream()
        .map(code -> code.substring(RedeemRefusal.CODE_PREFIX.length())).toList());
    assertThrows(NullPointerException.class, () -> new RedeemRefusal.CheckFailed<>(null));
    assertThrows(NullPointerException.class, () -> new RedeemRefusal.AlreadyUsed<>(null));
    assertThrows(NullPointerException.class, () -> new RedeemRefusal.Expired<>(null));
    assertThrows(NullPointerException.class, () -> new RedeemRefusal.Retired<>(null));
  }

  @Test
  @DisplayName("BasicSingleUseToken validates, copies its digest and masks it")
  void basicSingleUseToken() {
    byte[] digest = {7, 8};
    BasicSingleUseToken record = new BasicSingleUseToken(TokenPurpose.PASSWORD_RESET, ALICE,
        "sel", digest, T0, T1, SingleUseState.OPEN, 0L);
    digest[0] = 0;
    assertArrayEquals(new byte[] {7, 8}, record.verifierDigest());
    record.verifierDigest()[0] = 0;
    assertArrayEquals(new byte[] {7, 8}, record.verifierDigest());
    assertFalse(record.toString().contains(Arrays.toString(new byte[] {7, 8})));
    assertTrue(record.toString().contains("<redacted>"));

    BasicSingleUseToken same = new BasicSingleUseToken(TokenPurpose.PASSWORD_RESET, ALICE,
        "sel", new byte[] {7, 8}, T0, T1, SingleUseState.OPEN, 0L);
    assertEquals(record, same);
    assertEquals(record.hashCode(), same.hashCode());
    assertNotEquals(record.hashCode(), record.withState(SingleUseState.CONSUMED, 1).hashCode());
    assertNotEquals(record, record.withState(SingleUseState.OPEN, 1));
    assertNotEquals(record, record.withState(SingleUseState.CONSUMED, 0));
    assertNotEquals(record, new BasicSingleUseToken(TokenPurpose.PASSWORD_RESET, ALICE, "sel",
        new byte[] {7}, T0, T1, SingleUseState.OPEN, 0L));
    assertNotEquals(record, new BasicSingleUseToken(TokenPurpose.EMAIL_VERIFICATION, ALICE,
        "sel", new byte[] {7, 8}, T0, T1, SingleUseState.OPEN, 0L));
    assertNotEquals(record, new BasicSingleUseToken(TokenPurpose.PASSWORD_RESET,
        TokenOwner.of("bob"), "sel", new byte[] {7, 8}, T0, T1, SingleUseState.OPEN, 0L));
    assertNotEquals(record, new BasicSingleUseToken(TokenPurpose.PASSWORD_RESET, ALICE, "x",
        new byte[] {7, 8}, T0, T1, SingleUseState.OPEN, 0L));
    assertNotEquals(record, new BasicSingleUseToken(TokenPurpose.PASSWORD_RESET, ALICE, "sel",
        new byte[] {7, 8}, T0.minusSeconds(1), T1, SingleUseState.OPEN, 0L));
    assertNotEquals(record, new BasicSingleUseToken(TokenPurpose.PASSWORD_RESET, ALICE, "sel",
        new byte[] {7, 8}, T0, T1.plusSeconds(1), SingleUseState.OPEN, 0L));
    assertNotEquals(record, "sel");

    assertThrows(IllegalArgumentException.class, () -> new BasicSingleUseToken(
        TokenPurpose.PASSWORD_RESET, ALICE, "sel", new byte[0], T0, T0, SingleUseState.OPEN, 0));
    assertThrows(IllegalArgumentException.class, () -> new BasicSingleUseToken(
        TokenPurpose.PASSWORD_RESET, ALICE, " ", new byte[0], T0, T1, SingleUseState.OPEN, 0));
    assertThrows(NullPointerException.class, () -> new BasicSingleUseToken(
        TokenPurpose.PASSWORD_RESET, ALICE, "sel", new byte[0], T0, T1, null, 0));

    TokenMaterial material = new TokenMaterial(TokenPurpose.EMAIL_VERIFICATION, ALICE, "m",
        new byte[] {5}, T0, T1);
    BasicSingleUseToken fromMaterial = BasicSingleUseToken.of(material);
    assertEquals(SingleUseState.OPEN, fromMaterial.state());
    assertEquals(0L, fromMaterial.version());
    assertArrayEquals(new byte[] {5}, fromMaterial.verifierDigest());
    assertEquals(TokenPurpose.EMAIL_VERIFICATION, fromMaterial.purpose());
  }

  @Test
  @DisplayName("TokenMaterial copies its digest, masks it and compares by value")
  void tokenMaterial() {
    byte[] digest = {3};
    TokenMaterial material = new TokenMaterial(TokenPurpose.PASSWORD_RESET, ALICE, "k", digest,
        T0, T1);
    digest[0] = 0;
    assertArrayEquals(new byte[] {3}, material.verifierDigest());
    material.verifierDigest()[0] = 0;
    assertArrayEquals(new byte[] {3}, material.verifierDigest());
    TokenMaterial same = new TokenMaterial(TokenPurpose.PASSWORD_RESET, ALICE, "k",
        new byte[] {3}, T0, T1);
    assertEquals(material, same);
    assertEquals(material.hashCode(), same.hashCode());
    assertNotEquals(material.hashCode(), new TokenMaterial(TokenPurpose.PASSWORD_RESET, ALICE,
        "other", new byte[] {3}, T0, T1).hashCode());
    assertNotEquals(material, new TokenMaterial(TokenPurpose.PASSWORD_RESET, ALICE, "k",
        new byte[] {4}, T0, T1));
    assertNotEquals(material, new TokenMaterial(TokenPurpose.PASSWORD_RESET, ALICE, "k",
        new byte[] {3}, T0, T1.plusSeconds(1)));
    assertTrue(material.toString().contains("<redacted>"));
    assertThrows(NullPointerException.class,
        () -> new TokenMaterial(TokenPurpose.PASSWORD_RESET, ALICE, "k", null, T0, T1));
  }

  @Test
  @DisplayName("the expiry is reached at expiresAt itself; only an OPEN unexpired record is redeemable")
  void expiryBoundary() {
    BasicSingleUseToken record = token("k");
    assertFalse(record.isExpiredAt(T1.minusNanos(1)));
    assertTrue(record.isExpiredAt(T1));
    assertTrue(record.isRedeemableAt(T1.minusNanos(1)));
    assertFalse(record.isRedeemableAt(T1));
    assertFalse(record.withState(SingleUseState.CONSUMED, 1).isRedeemableAt(T0));
    assertThrows(NullPointerException.class, () -> record.isExpiredAt(null));
  }

  /** A record type whose {@code withState} breaks one component, selected by {@code broken}. */
  private record Faulty(TokenPurpose purpose, TokenOwner owner, String lookupKey,
                        Instant issuedAt, Instant expiresAt, SingleUseState state, long version,
                        int broken) implements SingleUseTokenRecord<Faulty> {

    @Override
    public Faulty withState(SingleUseState next, long nextVersion) {
      return switch (broken) {
        case 1 -> null;
        case 2 -> new Faulty(purpose, owner, lookupKey, issuedAt, expiresAt, state, nextVersion,
            broken);
        case 3 -> new Faulty(purpose, owner, lookupKey, issuedAt, expiresAt, next, version,
            broken);
        case 4 -> new Faulty(TokenPurpose.RECOVERY_CODE, owner, lookupKey, issuedAt, expiresAt,
            next, nextVersion, broken);
        case 5 -> new Faulty(purpose, TokenOwner.of("mallory"), lookupKey, issuedAt, expiresAt,
            next, nextVersion, broken);
        case 6 -> new Faulty(purpose, owner, "other", issuedAt, expiresAt, next, nextVersion,
            broken);
        case 7 -> new Faulty(purpose, owner, lookupKey, issuedAt.minusSeconds(1), expiresAt, next,
            nextVersion, broken);
        case 8 -> new Faulty(purpose, owner, lookupKey, issuedAt, expiresAt.plusSeconds(1), next,
            nextVersion, broken);
        default -> new Faulty(purpose, owner, lookupKey, issuedAt, expiresAt, next, nextVersion,
            broken);
      };
    }
  }

  private static Faulty faulty(String key, int broken) {
    return new Faulty(TokenPurpose.PASSWORD_RESET, ALICE, key, T0, T1, SingleUseState.OPEN, 4L,
        broken);
  }

  @Test
  @DisplayName("a record type without a verifier digest reports an empty one")
  void defaultVerifierDigestIsEmpty() {
    assertEquals(0, faulty("k", 0).verifierDigest().length);
  }

  @Test
  @DisplayName("RF08: isSameRecord accepts later states of the record and nothing else")
  void isSameRecordComparesTheIssue() {
    BasicSingleUseToken verified = token("k");
    BasicSingleUseToken consumed =
        SingleUseTokenRecords.transition(verified, SingleUseState.CONSUMED);
    assertTrue(SingleUseTokenRecords.isSameRecord(verified, verified));
    assertTrue(SingleUseTokenRecords.isSameRecord(consumed, verified), "a later state");
    assertFalse(SingleUseTokenRecords.isSameRecord(verified, consumed), "an older version");

    List<BasicSingleUseToken> others = List.of(
        new BasicSingleUseToken(TokenPurpose.EMAIL_VERIFICATION, ALICE, "k", new byte[] {1, 2},
            T0, T1, SingleUseState.OPEN, 0L),
        new BasicSingleUseToken(TokenPurpose.PASSWORD_RESET, TokenOwner.of("bob"), "k",
            new byte[] {1, 2}, T0, T1, SingleUseState.OPEN, 0L),
        new BasicSingleUseToken(TokenPurpose.PASSWORD_RESET, ALICE, "k2", new byte[] {1, 2},
            T0, T1, SingleUseState.OPEN, 0L),
        new BasicSingleUseToken(TokenPurpose.PASSWORD_RESET, ALICE, "k", new byte[] {1, 2},
            T0.plusSeconds(1), T1, SingleUseState.OPEN, 0L),
        new BasicSingleUseToken(TokenPurpose.PASSWORD_RESET, ALICE, "k", new byte[] {1, 2},
            T0, T1.plusSeconds(1), SingleUseState.OPEN, 0L),
        new BasicSingleUseToken(TokenPurpose.PASSWORD_RESET, ALICE, "k", new byte[] {1, 3},
            T0, T1, SingleUseState.OPEN, 0L),
        new BasicSingleUseToken(TokenPurpose.PASSWORD_RESET, ALICE, "k", new byte[0],
            T0, T1, SingleUseState.OPEN, 0L));
    for (BasicSingleUseToken other : others) {
      assertFalse(SingleUseTokenRecords.isSameRecord(other, verified), other::toString);
    }
    assertThrows(NullPointerException.class,
        () -> SingleUseTokenRecords.isSameRecord(null, verified));
    assertThrows(NullPointerException.class,
        () -> SingleUseTokenRecords.isSameRecord(verified, null));
  }

  @Test
  @DisplayName("transition accepts a copy that changes state and version only")
  void transitionChecksTheCopy() {
    Faulty next = SingleUseTokenRecords.transition(faulty("k", 0), SingleUseState.RETIRED);
    assertEquals(SingleUseState.RETIRED, next.state());
    assertEquals(5L, next.version());
    for (int broken = 1; broken <= 8; broken++) {
      Faulty record = faulty("k", broken);
      assertThrows(IllegalStateException.class,
          () -> SingleUseTokenRecords.transition(record, SingleUseState.CONSUMED),
          "variant " + broken);
    }
    assertThrows(NullPointerException.class,
        () -> SingleUseTokenRecords.transition(null, SingleUseState.CONSUMED));
    assertThrows(NullPointerException.class,
        () -> SingleUseTokenRecords.transition(faulty("k", 0), null));
  }

  @Test
  @DisplayName("a store refuses a record type whose withState breaks the record, before changing it")
  void storeRefusesAFaultyRecordType() {
    InMemorySingleUseTokenStore<Faulty> store = new InMemorySingleUseTokenStore<>();
    store.issueReplacingOpen(ALICE, List.of(faulty("k", 6)), T0, SiblingRule.NONE).getOrThrow();
    assertThrows(IllegalStateException.class,
        () -> store.claim(stored(store, TokenPurpose.PASSWORD_RESET, "k"), T0, SiblingRule.NONE));
    assertEquals(SingleUseState.OPEN,
        store.find(TokenPurpose.PASSWORD_RESET, "k").orElseThrow().state());
  }

  @Test
  @DisplayName("requireIssuable returns the common purpose and rejects what cannot be issued")
  void requireIssuable() {
    assertEquals(TokenPurpose.PASSWORD_RESET,
        SingleUseTokenRecords.requireIssuable(ALICE, List.of(token("a"), token("b")), T0));
    assertTrue(token("a").isRedeemableAt(T1.minusNanos(1)));
    assertEquals(TokenPurpose.PASSWORD_RESET,
        SingleUseTokenRecords.requireIssuable(ALICE, List.of(token("a")), T1.minusNanos(1)),
        "a record one tick before its expiry can still be issued");
    assertThrows(IllegalArgumentException.class,
        () -> SingleUseTokenRecords.requireIssuable(ALICE, List.of(token("a")), T1));
    assertThrows(IllegalArgumentException.class,
        () -> SingleUseTokenRecords.requireIssuable(TokenOwner.of("bob"), List.of(token("a")),
            T0));
    List<BasicSingleUseToken> withNull = new ArrayList<>();
    withNull.add(token("a"));
    withNull.add(null);
    assertThrows(NullPointerException.class,
        () -> SingleUseTokenRecords.requireIssuable(ALICE, withNull, T0));
    List<BasicSingleUseToken> nullFirst = new ArrayList<>();
    nullFirst.add(null);
    assertThrows(NullPointerException.class,
        () -> SingleUseTokenRecords.requireIssuable(ALICE, nullFirst, T0));
  }

  @Test
  @DisplayName("the default audit mapper publishes nothing")
  void defaultAuditMapper() {
    SingleUseAuditMapper<BasicSingleUseToken> none = SingleUseAuditMapper.none();
    BasicSingleUseToken record = token("k");
    assertTrue(none.issued(record, 0, T0).isEmpty());
    assertTrue(none.issueRefused(ALICE, new IssueRefusal.Throttled(), T0).isEmpty());
    assertTrue(none.redeemed(record, 0, T0).isEmpty());
    assertTrue(none.redeemRefused(new RedeemRefusal.Unknown<>(), T0).isEmpty());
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
