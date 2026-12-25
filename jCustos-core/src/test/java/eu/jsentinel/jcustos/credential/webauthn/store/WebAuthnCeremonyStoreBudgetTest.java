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
package eu.jsentinel.jcustos.credential.webauthn.store;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyId;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * WA-CAP (decision S4b-D3): the passwordless ceremonies have a capacity budget of their own in
 * {@link WebAuthnCeremonyStore}, so that anonymous starts cannot refuse the ceremonies of a
 * known account. Real {@link InMemorySingleUseTokenStore}s; no mocks.
 */
@DisplayName("WA-CAP - WebAuthnCeremonyStore: two capacity budgets")
class WebAuthnCeremonyStoreBudgetTest {

  private static final String RP_ID = "login.example.org";
  private static final Instant T0 = Instant.parse("2026-12-25T10:00:00Z");
  private static final Duration TTL = Duration.ofMinutes(2);
  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final CeremonyBinding SESSION =
      CeremonyBinding.of("budget-session", "https://" + RP_ID);

  private final Clock clock = Clock.fixed(T0, ZoneOffset.UTC);

  private static CeremonySpec secondFactor() {
    byte[] handle = new byte[UserHandle.LENGTH];
    Arrays.fill(handle, (byte) 3);
    return CeremonySpec.signIn(CeremonyKind.SECOND_FACTOR, RP_ID, ALICE, new UserHandle(handle),
        UserVerification.PREFERRED, Set.of(new CredentialId(new byte[] {1, 2, 3})));
  }

  private static CeremonyBinding binding(int i) {
    return CeremonyBinding.of("budget-visitor-" + i, "https://" + RP_ID);
  }

  private WebAuthnCeremonyStore twoBudgets(int accounts, int passwordless) {
    return new WebAuthnCeremonyStore(new InMemorySingleUseTokenStore<>(accounts, 8),
        new InMemorySingleUseTokenStore<>(passwordless, 8), TTL, clock, new SecureRandom());
  }

  private static OpenedCeremony opened(Result<OpenedCeremony, CeremonyError> result) {
    if (result instanceof Result.Failure<OpenedCeremony, CeremonyError> failure) {
      return fail("expected an opened ceremony, got " + failure.error());
    }
    return result.getOrThrow();
  }

  private static CeremonyError refusal(Result<?, CeremonyError> result) {
    if (result instanceof Result.Failure<?, CeremonyError> failure) {
      return failure.error();
    }
    return fail("expected a refusal, got " + result);
  }

  @Test
  @DisplayName("the passwordless sign-in has a purpose of its own, every other kind the ceremony purpose")
  void purposeOfKind() {
    assertEquals(TokenPurpose.WEBAUTHN_PASSWORDLESS_CEREMONY,
        WebAuthnCeremonyStore.purposeOf(CeremonyKind.PASSWORDLESS));
    for (CeremonyKind kind : CeremonyKind.values()) {
      if (kind != CeremonyKind.PASSWORDLESS) {
        assertEquals(TokenPurpose.WEBAUTHN_CEREMONY, WebAuthnCeremonyStore.purposeOf(kind),
            kind.name());
      }
    }
    assertThrows(NullPointerException.class, () -> WebAuthnCeremonyStore.purposeOf(null));
  }

  @Test
  @DisplayName("the default passwordless budget is 40 percent of the total and leaves room for both")
  void defaultPasswordlessBudget() {
    assertEquals(4_000, WebAuthnCeremonyStore.defaultPasswordlessBudget(10_000));
    assertEquals(40_000, WebAuthnCeremonyStore.defaultPasswordlessBudget(100_000));
    assertEquals(6, WebAuthnCeremonyStore.defaultPasswordlessBudget(16));
    assertEquals(1, WebAuthnCeremonyStore.defaultPasswordlessBudget(3), "at least one");
    assertEquals(1, WebAuthnCeremonyStore.defaultPasswordlessBudget(2),
        "at least one less than the total");
    assertEquals(858_993_458, WebAuthnCeremonyStore.defaultPasswordlessBudget(Integer.MAX_VALUE),
        "no overflow");
    assertThrows(IllegalArgumentException.class,
        () -> WebAuthnCeremonyStore.defaultPasswordlessBudget(1));
  }

  @Test
  @DisplayName("a full passwordless budget refuses passwordless starts, not the second factor")
  void fullPasswordlessBudgetLeavesAccountsOpen() {
    WebAuthnCeremonyStore store = twoBudgets(2, 3);
    for (int i = 0; i < 3; i++) {
      opened(store.open(TenantId.DEFAULT, binding(i), CeremonySpec.passwordless(RP_ID)));
    }
    CeremonyError full = refusal(store.open(TenantId.DEFAULT, binding(3),
        CeremonySpec.passwordless(RP_ID)));
    assertEquals(new CeremonyError.Throttled(TTL), full, "retry after one lifetime");

    OpenedCeremony secondFactor = opened(store.open(TenantId.DEFAULT, SESSION, secondFactor()));
    opened(store.open(TenantId.DEFAULT, binding(9), secondFactor()));
    assertInstanceOf(CeremonyError.Throttled.class,
        refusal(store.open(TenantId.DEFAULT, binding(10), secondFactor())),
        "the budget of the known accounts is bounded as well");
    assertTrue(store.consume(TenantId.DEFAULT, secondFactor.id(), SESSION,
        CeremonyKind.SECOND_FACTOR).isSuccess());
  }

  @Test
  @DisplayName("a full budget of the known accounts does not refuse the passwordless start")
  void fullAccountBudgetLeavesPasswordlessOpen() {
    WebAuthnCeremonyStore store = twoBudgets(1, 1);
    opened(store.open(TenantId.DEFAULT, SESSION, secondFactor()));
    assertInstanceOf(CeremonyError.Throttled.class,
        refusal(store.open(TenantId.DEFAULT, binding(1), secondFactor())));
    opened(store.open(TenantId.DEFAULT, binding(2), CeremonySpec.passwordless(RP_ID)));
  }

  @Test
  @DisplayName("a passwordless ceremony is unknown as another kind and the reverse; both stay usable")
  void budgetsDoNotMix() {
    WebAuthnCeremonyStore store = twoBudgets(4, 4);
    OpenedCeremony passwordless =
        opened(store.open(TenantId.DEFAULT, SESSION, CeremonySpec.passwordless(RP_ID)));
    OpenedCeremony secondFactor = opened(store.open(TenantId.DEFAULT, SESSION, secondFactor()));
    assertEquals(TokenPurpose.WEBAUTHN_PASSWORDLESS_CEREMONY, passwordless.record().purpose());
    assertEquals(TokenPurpose.WEBAUTHN_CEREMONY, secondFactor.record().purpose());
    assertEquals(2, store.pending(TenantId.DEFAULT, SESSION), "both budgets are counted");

    for (CeremonyKind other : CeremonyKind.values()) {
      if (other != CeremonyKind.PASSWORDLESS) {
        assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class, refusal(store.consume(
            TenantId.DEFAULT, passwordless.id(), SESSION, other)), other.name());
      }
    }
    assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class, refusal(store.consume(
        TenantId.DEFAULT, secondFactor.id(), SESSION, CeremonyKind.PASSWORDLESS)));

    assertTrue(store.consume(TenantId.DEFAULT, passwordless.id(), SESSION,
        CeremonyKind.PASSWORDLESS).isSuccess());
    assertTrue(store.consume(TenantId.DEFAULT, secondFactor.id(), SESSION,
        CeremonyKind.SECOND_FACTOR).isSuccess());
    assertEquals(0, store.pending(TenantId.DEFAULT, SESSION));
  }

  @Test
  @DisplayName("a passwordless ceremony stored under the ceremony purpose before 00.87.00 is not accepted")
  void earlierPasswordlessRecordIsNotAccepted() {
    InMemorySingleUseTokenStore<CeremonyRecord> shared = new InMemorySingleUseTokenStore<>(16, 8);
    WebAuthnCeremonyStore store = new WebAuthnCeremonyStore(shared, TTL, clock, new SecureRandom());
    CeremonyId id = CeremonyId.random(new SecureRandom());
    CeremonyRecord earlier = new CeremonyRecord(TokenPurpose.WEBAUTHN_CEREMONY,
        WebAuthnCeremonyStore.ownerOf(TenantId.DEFAULT, SESSION),
        WebAuthnCeremonyStore.lookupKey(id), T0, T0.plus(TTL),
        SingleUseState.OPEN, 0L, CeremonyKind.PASSWORDLESS, RP_ID, new byte[32],
        Optional.empty(), Optional.empty(), UserVerification.REQUIRED, Optional.empty(),
        Set.of());
    assertTrue(shared.issueReplacingOpen(earlier.owner(), List.of(earlier), T0,
        SiblingRule.NONE).isSuccess());

    assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class, refusal(store.consume(
        TenantId.DEFAULT, id, SESSION, CeremonyKind.PASSWORDLESS)),
        "the finish looks in the passwordless budget");
    assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class, refusal(store.consume(
        TenantId.DEFAULT, id, SESSION, CeremonyKind.SECOND_FACTOR)),
        "and the kind check refuses it as another kind");
  }

  @Test
  @DisplayName("the in-memory default keeps the budgets apart")
  void inMemoryDefault() {
    WebAuthnCeremonyStore store = WebAuthnCeremonyStore.inMemory(clock);
    OpenedCeremony passwordless =
        opened(store.open(TenantId.DEFAULT, SESSION, CeremonySpec.passwordless(RP_ID)));
    assertEquals(TokenPurpose.WEBAUTHN_PASSWORDLESS_CEREMONY, passwordless.record().purpose());
    opened(store.open(TenantId.DEFAULT, SESSION, secondFactor()));
    assertEquals(2, store.pending(TenantId.DEFAULT, SESSION));
  }

  @Test
  @DisplayName("the clean-up removes the expired ceremonies of both budgets")
  void purgeCoversBothBudgets() {
    MovableClock time = new MovableClock(T0);
    WebAuthnCeremonyStore store = new WebAuthnCeremonyStore(
        new InMemorySingleUseTokenStore<>(4, 8), new InMemorySingleUseTokenStore<>(4, 8), TTL,
        time, new SecureRandom());
    opened(store.open(TenantId.DEFAULT, SESSION, CeremonySpec.passwordless(RP_ID)));
    opened(store.open(TenantId.DEFAULT, SESSION, secondFactor()));
    time.now = T0.plus(TTL).plusSeconds(1);
    assertEquals(2, store.purgeExpired());
  }

  /** A clock the test moves. */
  private static final class MovableClock extends Clock {

    private Instant now;

    private MovableClock(Instant now) {
      this.now = now;
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }
}
