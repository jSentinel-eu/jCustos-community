package eu.jsentinel.jcustos.persistence.testkit;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyId;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import eu.jsentinel.jcustos.credential.webauthn.store.CeremonyRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.CeremonySpec;
import eu.jsentinel.jcustos.credential.webauthn.store.OpenedCeremony;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCeremonyStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Contract of the WebAuthn challenge store (00.86.00, S2b; Architecture 3.5, 6.5; CWE-294,
 * CWE-352, CWE-362, CWE-770): {@link WebAuthnCeremonyStore} over the binding's
 * {@code SingleUseTokenStore<CeremonyRecord>}. The generic single-use semantics of that store
 * are the subject of {@link SingleUseTokenStoreContract}; this contract checks the rules of the
 * ceremonies on top: a ceremony is consumed exactly once, also under concurrent finishes, and
 * only in its tenant, binding and kind and before its expiry; a presentation in another tenant,
 * binding or kind leaves it usable; ceremonies of one binding do not touch each other; the
 * pending ceremonies of a binding are bounded, also under concurrent starts, and the overflow
 * is refused, not displaced;
 * challenges and ids are fresh; a failing store fails closed. Since 00.87.00 (WA-CAP) also: a
 * passwordless ceremony and one of a known account are kept under purposes of their own and
 * never accepted for each other, and with two bounded stores a full passwordless budget does not
 * refuse the ceremonies of a known account. Since 00.87.00 (SC052) the binding includes the
 * origin the adapter reported: the same binding key from another origin is another binding.
 *
 * <p>A binding implements {@link #newTokenStore(int)}: a fresh, empty store that lets one owner
 * (one binding) hold at most the given number of open ceremonies. A binding that can also bound
 * the records of a purpose overrides {@link #newBoundedTokenStore(int, int)}; the budget tests
 * are skipped otherwise.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@DisplayName("WebAuthn ceremony store contract (S2b)")
public interface WebAuthnCeremonyStoreContract {

  /** Number of threads of the race tests. */
  int RACE_THREADS = 32;
  /** The RP ID. */
  String RP_ID = "login.example.org";
  /** A second tenant. */
  TenantId OTHER_TENANT = new TenantId("contract-other-tenant");
  /** The account of the sign-in tests. */
  SubjectId ALICE = SubjectId.of("alice");
  /** The binding of most tests. */
  CeremonyBinding SESSION = CeremonyBinding.of("contract-session-1", "https://" + RP_ID);
  /** Another binding. */
  CeremonyBinding OTHER_SESSION = CeremonyBinding.of("contract-session-2", "https://" + RP_ID);
  /** Start of the test time. */
  Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  /** Lifetime of the ceremonies in the tests. */
  Duration TTL = Duration.ofMinutes(2);

  /**
   * A fresh, empty store of ceremony records that lets one owner hold at most
   * {@code maxPendingPerBinding} open records of a purpose, and that holds enough records in
   * total for the tests.
   *
   * @param maxPendingPerBinding the owner bound; at least 1
   * @return the store
   */
  SingleUseTokenStore<CeremonyRecord> newTokenStore(int maxPendingPerBinding);

  /**
   * A fresh, empty store of ceremony records that lets one owner hold at most
   * {@code maxPendingPerBinding} open records of a purpose and holds at most
   * {@code maxRecords} records of a purpose. Two calls may return views on the same storage.
   *
   * @param maxPendingPerBinding the owner bound; at least 1
   * @param maxRecords           the bound on the records of a purpose; at least 1
   * @return the store, or empty when the binding cannot bound the records of a purpose; the
   *         default
   * @since 00.87.00
   */
  default Optional<SingleUseTokenStore<CeremonyRecord>> newBoundedTokenStore(
      int maxPendingPerBinding, int maxRecords) {
    return Optional.empty();
  }

  // ---------------------------------------------------------------- helpers

  /**
   * The ceremony store under test over a fresh token store.
   *
   * @param clock                the test clock
   * @param maxPendingPerBinding the owner bound
   * @return the ceremony store
   */
  default WebAuthnCeremonyStore ceremonies(Clock clock, int maxPendingPerBinding) {
    return new WebAuthnCeremonyStore(newTokenStore(maxPendingPerBinding), TTL, clock,
        new SecureRandom());
  }

  /** @return a second-factor specification for {@link #ALICE} */
  default CeremonySpec secondFactor() {
    return CeremonySpec.signIn(CeremonyKind.SECOND_FACTOR, RP_ID, ALICE, handle(),
        UserVerification.PREFERRED, Set.of(new CredentialId(new byte[] {1, 2, 3})));
  }

  /** @return a fixed user handle */
  default UserHandle handle() {
    byte[] bytes = new byte[UserHandle.LENGTH];
    java.util.Arrays.fill(bytes, (byte) 7);
    return new UserHandle(bytes);
  }

  /**
   * Opens and fails the test on a refusal.
   *
   * @param store   the ceremony store
   * @param binding the binding
   * @param spec    the specification
   * @return the opened ceremony
   */
  default OpenedCeremony opened(WebAuthnCeremonyStore store, CeremonyBinding binding,
                                CeremonySpec spec) {
    Result<OpenedCeremony, CeremonyError> result = store.open(TenantId.DEFAULT, binding, spec);
    assertTrue(result.isSuccess(), () -> "open must succeed: " + result);
    return result.getOrThrow();
  }

  /**
   * The error of a failed result, or a failed test.
   *
   * @param result the result
   * @param type   the expected error type
   * @param <T>    the error type
   * @param <V>    the value type
   * @return the error
   */
  default <T extends CeremonyError, V> T error(Result<V, CeremonyError> result, Class<T> type) {
    if (result instanceof Result.Failure<V, CeremonyError> f) {
      return assertInstanceOf(type, f.error());
    }
    return fail("expected " + type.getSimpleName() + ", got " + result);
  }

  // ---------------------------------------------------------------- tests

  /** A ceremony is consumed exactly once and keeps what it was bound to. */
  @Test
  @DisplayName("a ceremony is consumed once and carries its binding facts")
  default void consumedOnce() {
    WebAuthnCeremonyStore store = ceremonies(Clock.fixed(T0, ZoneOffset.UTC), 8);
    OpenedCeremony opened = opened(store, SESSION, secondFactor());
    CeremonyRecord record = store.consume(TenantId.DEFAULT, opened.id(), SESSION,
        CeremonyKind.SECOND_FACTOR).getOrThrow();
    assertEquals(CeremonyKind.SECOND_FACTOR, record.kind());
    assertEquals(Optional.of(ALICE), record.subject());
    assertEquals(Optional.of(handle()), record.userHandle());
    assertEquals(RP_ID, record.rpId());
    assertEquals(WebAuthnCeremonyStore.CHALLENGE_LENGTH, record.challenge().length);
    assertArrayEquals(opened.record().challenge(), record.challenge());
    assertEquals(T0.plus(TTL), record.expiresAt());
    assertEquals(HexFormat.of().formatHex(SESSION.digest()), record.owner().key(),
        "the store keeps the digest of the binding, never the binding key");
    assertFalse(record.owner().key().contains(SESSION.bindingKey()));
    assertFalse(record.lookupKey().contains(opened.id().value()),
        "the store keeps the hash of the ceremony id");
    error(store.consume(TenantId.DEFAULT, opened.id(), SESSION, CeremonyKind.SECOND_FACTOR),
        CeremonyError.ChallengeUnknownOrUsed.class);
  }

  /** Another binding is refused without consuming the ceremony. */
  @Test
  @DisplayName("another binding, tenant or kind is refused and leaves the ceremony usable")
  default void foreignPresentationLeavesCeremonyUsable() {
    WebAuthnCeremonyStore store = ceremonies(Clock.fixed(T0, ZoneOffset.UTC), 8);
    OpenedCeremony opened = opened(store, SESSION, secondFactor());
    error(store.consume(TenantId.DEFAULT, opened.id(), OTHER_SESSION, CeremonyKind.SECOND_FACTOR),
        CeremonyError.BindingMismatch.class);
    error(store.consume(OTHER_TENANT, opened.id(), SESSION, CeremonyKind.SECOND_FACTOR),
        CeremonyError.ChallengeUnknownOrUsed.class);
    error(store.consume(TenantId.DEFAULT, opened.id(), SESSION, CeremonyKind.STEP_UP),
        CeremonyError.ChallengeUnknownOrUsed.class);
    assertTrue(store.consume(TenantId.DEFAULT, opened.id(), SESSION, CeremonyKind.SECOND_FACTOR)
        .isSuccess(), "the holder's own finish still works");
  }

  /**
   * The binding compares the binding key, the scope and the origin the adapter reported (since
   * 00.87.00, SC052, CWE-346): the same key from another origin is another binding and leaves
   * the ceremony usable for its own origin.
   */
  @Test
  @DisplayName("the same binding key from another reported origin is another binding (SC052)")
  default void bindingIsTheKey() {
    WebAuthnCeremonyStore store = ceremonies(Clock.fixed(T0, ZoneOffset.UTC), 8);
    OpenedCeremony opened = opened(store, SESSION, secondFactor());
    CeremonyBinding sameKey = CeremonyBinding.of(SESSION.bindingKey(), "https://elsewhere.example");
    error(store.consume(TenantId.DEFAULT, opened.id(), sameKey, CeremonyKind.SECOND_FACTOR),
        CeremonyError.BindingMismatch.class);
    assertTrue(store.consume(TenantId.DEFAULT, opened.id(), SESSION, CeremonyKind.SECOND_FACTOR)
        .isSuccess(), "the refused presentation did not consume the ceremony");
  }

  /** An unknown id is refused. */
  @Test
  @DisplayName("an unknown ceremony id is refused")
  default void unknownIdIsRefused() {
    WebAuthnCeremonyStore store = ceremonies(Clock.fixed(T0, ZoneOffset.UTC), 8);
    error(store.consume(TenantId.DEFAULT, CeremonyId.random(new SecureRandom()), SESSION,
        CeremonyKind.SECOND_FACTOR), CeremonyError.ChallengeUnknownOrUsed.class);
  }

  /** An expired ceremony is refused. */
  @Test
  @DisplayName("an expired ceremony is refused; the expiry instant counts as expired")
  default void expiredCeremonyIsRefused() {
    SharedTime time = new SharedTime(T0);
    WebAuthnCeremonyStore store = ceremonies(time.node(Duration.ZERO), 8);
    OpenedCeremony early = opened(store, SESSION, secondFactor());
    OpenedCeremony late = opened(store, SESSION, secondFactor());
    time.set(T0.plus(TTL).minusMillis(1));
    assertTrue(store.consume(TenantId.DEFAULT, early.id(), SESSION, CeremonyKind.SECOND_FACTOR)
        .isSuccess());
    time.set(T0.plus(TTL));
    error(store.consume(TenantId.DEFAULT, late.id(), SESSION, CeremonyKind.SECOND_FACTOR),
        CeremonyError.ChallengeExpired.class);
    error(store.consume(TenantId.DEFAULT, late.id(), SESSION, CeremonyKind.SECOND_FACTOR),
        CeremonyError.ChallengeExpired.class);
    time.set(T0.plus(TTL).plusSeconds(1));
    assertTrue(store.purgeExpired() >= 2, "both records have expired");
    error(store.consume(TenantId.DEFAULT, late.id(), SESSION, CeremonyKind.SECOND_FACTOR),
        CeremonyError.ChallengeUnknownOrUsed.class);
  }

  /** Ceremonies of one binding do not touch each other. */
  @Test
  @DisplayName("ceremonies of one binding are independent")
  default void ceremoniesAreIndependent() {
    WebAuthnCeremonyStore store = ceremonies(Clock.fixed(T0, ZoneOffset.UTC), 8);
    OpenedCeremony first = opened(store, SESSION, secondFactor());
    OpenedCeremony second = opened(store, SESSION, CeremonySpec.registration(
        CeremonyKind.REGISTRATION, RP_ID, ALICE, handle(), UserVerification.REQUIRED,
        new AcceptedKeyClass.DeviceBound(), Set.of()));
    assertEquals(2, store.pending(TenantId.DEFAULT, SESSION));
    assertTrue(store.consume(TenantId.DEFAULT, first.id(), SESSION, CeremonyKind.SECOND_FACTOR)
        .isSuccess());
    CeremonyRecord registration = store.consume(TenantId.DEFAULT, second.id(), SESSION,
        CeremonyKind.REGISTRATION).getOrThrow();
    assertEquals(Optional.of(new AcceptedKeyClass.DeviceBound()), registration.acceptedKeys());
    assertEquals(0, store.pending(TenantId.DEFAULT, SESSION));
  }

  /** A passwordless ceremony names no account and requires user verification. */
  @Test
  @DisplayName("a passwordless ceremony names no account and requires UV")
  default void passwordlessNamesNoAccount() {
    WebAuthnCeremonyStore store = ceremonies(Clock.fixed(T0, ZoneOffset.UTC), 8);
    OpenedCeremony opened = opened(store, SESSION, CeremonySpec.passwordless(RP_ID));
    CeremonyRecord record = store.consume(TenantId.DEFAULT, opened.id(), SESSION,
        CeremonyKind.PASSWORDLESS).getOrThrow();
    assertEquals(Optional.empty(), record.subject());
    assertEquals(UserVerification.REQUIRED, record.userVerification());
    assertEquals(Set.of(), record.credentialIds());
  }

  /** The pending ceremonies of a binding are bounded; the overflow is refused. */
  @Test
  @DisplayName("a binding at its bound is throttled, nothing is displaced")
  default void bindingBoundThrottles() {
    SharedTime time = new SharedTime(T0);
    WebAuthnCeremonyStore store = ceremonies(time.node(Duration.ZERO), 2);
    OpenedCeremony first = opened(store, SESSION, secondFactor());
    time.set(T0.plusSeconds(30));
    OpenedCeremony second = opened(store, SESSION, secondFactor());
    CeremonyError.Throttled throttled = error(
        store.open(TenantId.DEFAULT, SESSION, secondFactor()), CeremonyError.Throttled.class);
    assertEquals(TTL.minusSeconds(30), throttled.retryAfter(),
        "retry when the oldest pending ceremony of the binding expires");
    opened(store, OTHER_SESSION, secondFactor());
    assertTrue(store.consume(TenantId.DEFAULT, first.id(), SESSION, CeremonyKind.SECOND_FACTOR)
        .isSuccess(), "the overflow displaced nothing");
    assertTrue(store.consume(TenantId.DEFAULT, second.id(), SESSION, CeremonyKind.SECOND_FACTOR)
        .isSuccess());
    opened(store, SESSION, secondFactor());
  }

  /**
   * Concurrent starts in one binding never exceed the bound of the binding: the owner bound of
   * the token store is checked and applied in one atomic step (CWE-362, CWE-770).
   */
  @Test
  @DisplayName("concurrent starts in one binding: no more pending ceremonies than the bound")
  default void concurrentOpensKeepTheBindingBound() throws Exception {
    WebAuthnCeremonyStore store = ceremonies(Clock.fixed(T0, ZoneOffset.UTC), 2);
    List<Result<OpenedCeremony, CeremonyError>> results = ContractRace.run(RACE_THREADS,
        i -> () -> store.open(TenantId.DEFAULT, SESSION, secondFactor()));
    assertEquals(2, results.stream().filter(Result::isSuccess).count(),
        "exactly as many ceremonies open as the binding may hold");
    results.stream().filter(result -> !result.isSuccess())
        .forEach(result -> error(result, CeremonyError.Throttled.class));
    assertEquals(2, store.pending(TenantId.DEFAULT, SESSION));
  }

  /** Of concurrent finishes of one ceremony exactly one succeeds. */
  @Test
  @DisplayName("concurrent finishes of one ceremony: exactly one succeeds")
  default void concurrentConsumesSucceedOnce() throws Exception {
    WebAuthnCeremonyStore store = ceremonies(Clock.fixed(T0, ZoneOffset.UTC), 8);
    OpenedCeremony opened = opened(store, SESSION, secondFactor());
    List<Result<CeremonyRecord, CeremonyError>> results = ContractRace.run(RACE_THREADS,
        i -> () -> store.consume(TenantId.DEFAULT, opened.id(), SESSION,
            CeremonyKind.SECOND_FACTOR));
    assertEquals(1, results.stream().filter(Result::isSuccess).count(),
        "exactly one finish consumes the ceremony");
    results.stream().filter(result -> !result.isSuccess())
        .forEach(result -> error(result, CeremonyError.ChallengeUnknownOrUsed.class));
  }

  /** Challenges and ids are fresh for every ceremony. */
  @Test
  @DisplayName("every ceremony has a fresh id and a fresh challenge")
  default void challengesAreFresh() {
    WebAuthnCeremonyStore store = ceremonies(Clock.fixed(T0, ZoneOffset.UTC), 8);
    Set<String> ids = new HashSet<>();
    Set<String> challenges = new HashSet<>();
    for (int i = 0; i < 64; i++) {
      OpenedCeremony opened = opened(store,
          CeremonyBinding.of("contract-session-fresh-" + i, "https://" + RP_ID), secondFactor());
      ids.add(opened.id().value());
      challenges.add(HexFormat.of().formatHex(opened.record().challenge()));
    }
    assertEquals(64, ids.size());
    assertEquals(64, challenges.size());
  }

  /**
   * WA-CAP: the passwordless sign-in is kept under a purpose of its own, also in one store, and a
   * ceremony of one budget is never accepted as a kind of the other.
   */
  @Test
  @DisplayName("WA-CAP: passwordless and account ceremonies have purposes of their own and do not mix")
  default void passwordlessHasAPurposeOfItsOwn() {
    WebAuthnCeremonyStore store = ceremonies(Clock.fixed(T0, ZoneOffset.UTC), 8);
    OpenedCeremony passwordless = opened(store, SESSION, CeremonySpec.passwordless(RP_ID));
    OpenedCeremony secondFactor = opened(store, SESSION, secondFactor());
    assertEquals(TokenPurpose.WEBAUTHN_PASSWORDLESS_CEREMONY, passwordless.record().purpose());
    assertEquals(TokenPurpose.WEBAUTHN_CEREMONY, secondFactor.record().purpose());
    assertEquals(2, store.pending(TenantId.DEFAULT, SESSION));
    error(store.consume(TenantId.DEFAULT, passwordless.id(), SESSION, CeremonyKind.SECOND_FACTOR),
        CeremonyError.ChallengeUnknownOrUsed.class);
    error(store.consume(TenantId.DEFAULT, passwordless.id(), SESSION, CeremonyKind.STEP_UP),
        CeremonyError.ChallengeUnknownOrUsed.class);
    error(store.consume(TenantId.DEFAULT, secondFactor.id(), SESSION, CeremonyKind.PASSWORDLESS),
        CeremonyError.ChallengeUnknownOrUsed.class);
    assertTrue(store.consume(TenantId.DEFAULT, passwordless.id(), SESSION,
        CeremonyKind.PASSWORDLESS).isSuccess(), "the presentation as another kind used nothing");
    assertTrue(store.consume(TenantId.DEFAULT, secondFactor.id(), SESSION,
        CeremonyKind.SECOND_FACTOR).isSuccess());
  }

  /**
   * WA-CAP (decision S4b-D3): with a bounded store per budget, anonymous passwordless starts that
   * fill their budget leave the second factor and the step-up of a signed-in person open, and
   * the reverse.
   */
  @Test
  @DisplayName("WA-CAP: a full passwordless budget does not refuse the ceremonies of a known account")
  default void budgetsAreApart() {
    Optional<SingleUseTokenStore<CeremonyRecord>> accounts = newBoundedTokenStore(8, 2);
    Optional<SingleUseTokenStore<CeremonyRecord>> anonymous = newBoundedTokenStore(8, 2);
    Assumptions.assumeTrue(accounts.isPresent() && anonymous.isPresent(),
        "the binding cannot bound the records of a purpose");
    WebAuthnCeremonyStore store = new WebAuthnCeremonyStore(accounts.get(), anonymous.get(), TTL,
        Clock.fixed(T0, ZoneOffset.UTC), new SecureRandom());
    for (int i = 0; i < 2; i++) {
      opened(store, CeremonyBinding.of("contract-visitor-" + i, "https://" + RP_ID),
          CeremonySpec.passwordless(RP_ID));
    }
    CeremonyError.Throttled full = error(store.open(TenantId.DEFAULT,
        CeremonyBinding.of("contract-visitor-2", "https://" + RP_ID),
        CeremonySpec.passwordless(RP_ID)), CeremonyError.Throttled.class);
    assertEquals(TTL, full.retryAfter(), "a full budget is retried after one lifetime");

    OpenedCeremony secondFactor = opened(store, SESSION, secondFactor());
    OpenedCeremony stepUp = opened(store, OTHER_SESSION, CeremonySpec.signIn(
        CeremonyKind.STEP_UP, RP_ID, ALICE, handle(), UserVerification.REQUIRED,
        Set.of(new CredentialId(new byte[] {1, 2, 3}))));
    error(store.open(TenantId.DEFAULT, CeremonyBinding.of("contract-session-3",
        "https://" + RP_ID), secondFactor()), CeremonyError.Throttled.class);
    assertTrue(store.consume(TenantId.DEFAULT, secondFactor.id(), SESSION,
        CeremonyKind.SECOND_FACTOR).isSuccess());
    assertTrue(store.consume(TenantId.DEFAULT, stepUp.id(), OTHER_SESSION,
        CeremonyKind.STEP_UP).isSuccess());
  }

  /** A store that throws fails the ceremony closed. */
  @Test
  @DisplayName("a failing store fails the ceremony closed")
  default void failingStoreFailsClosed() {
    @SuppressWarnings("unchecked")
    SingleUseTokenStore<CeremonyRecord> broken = (SingleUseTokenStore<CeremonyRecord>)
        Proxy.newProxyInstance(SingleUseTokenStore.class.getClassLoader(),
            new Class<?>[] {SingleUseTokenStore.class}, (proxy, method, args) -> {
              if (method.getDeclaringClass() == Object.class) {
                return method.getName().equals("toString") ? "broken store"
                    : method.getName().equals("hashCode") ? 0 : proxy == args[0];
              }
              throw new IllegalStateException("storage down");
            });
    WebAuthnCeremonyStore store = new WebAuthnCeremonyStore(broken, TTL,
        new SharedTime(T0).node(Duration.ZERO), new SecureRandom());
    error(store.open(TenantId.DEFAULT, SESSION, secondFactor()), CeremonyError.Unavailable.class);
    error(store.consume(TenantId.DEFAULT, CeremonyId.random(new SecureRandom()), SESSION,
        CeremonyKind.SECOND_FACTOR), CeremonyError.Unavailable.class);
  }
}
