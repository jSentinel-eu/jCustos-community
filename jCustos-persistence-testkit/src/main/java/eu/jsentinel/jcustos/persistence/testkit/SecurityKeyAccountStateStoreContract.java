package eu.jsentinel.jcustos.persistence.testkit;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyMode;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyStoreRefusal;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.util.CapacityBound;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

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
 * Contract every {@link SecurityKeyAccountStateStore} must satisfy (00.86.00, S2b; Architecture
 * 2.6, 3.3; CWE-362, CWE-770): one fixed user handle per account, also under concurrent first
 * registrations; one account per user handle and RP ID across tenants; lookup by user handle
 * within the tenant; compare-and-set with exactly one winner per version and the successor rules
 * of {@link SecurityKeyAccountState#requireSuccessor}; removal; a bound that refuses and changes
 * nothing; restart.
 *
 * <p>A binding implements {@link #newStore()}, declares its bound ({@link #newBoundedStore(int)},
 * SB89) and its restart ({@link #reopen} or {@link #processScoped()}, SB90).</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@DisplayName("SecurityKeyAccountStateStore contract (S2b)")
public interface SecurityKeyAccountStateStoreContract {

  /** Number of threads of the race tests. */
  int RACE_THREADS = 32;
  /** RP ID of most tests. */
  String RP_ID = "login.example.org";
  /** A second RP ID. */
  String OTHER_RP_ID = "other.example.org";
  /** A second tenant. */
  TenantId OTHER_TENANT = new TenantId("contract-other-tenant");
  /** Account of most tests. */
  SubjectId ALICE = SubjectId.of("alice");
  /** Another account. */
  SubjectId BOB = SubjectId.of("bob");
  /** Time of the requirement tests. */
  Instant T0 = Instant.parse("2026-12-13T10:00:00Z");

  /** @return a fresh, empty store without a bound the tests could reach */
  SecurityKeyAccountStateStore newStore();

  /**
   * A fresh store holding at most {@code maxEntries} states, or empty for a store without a
   * bound. The default fails the capacity test (SB89).
   *
   * @param maxEntries the bound
   * @return the store, or empty
   */
  default Optional<SecurityKeyAccountStateStore> newBoundedStore(int maxEntries) {
    return StoreBound.undeclared();
  }

  /**
   * The store after a restart; see {@link StoreRestart}.
   *
   * @param store the store the test wrote to
   * @return the restarted store
   */
  default SecurityKeyAccountStateStore reopen(SecurityKeyAccountStateStore store) {
    return store;
  }

  /** @return {@code true} for a store that lives as long as its process */
  default boolean processScoped() {
    return false;
  }

  // ---------------------------------------------------------------- helpers

  /**
   * A user handle whose 32 bytes are all {@code seed}.
   *
   * @param seed the byte value
   * @return the handle
   */
  default UserHandle handle(int seed) {
    byte[] bytes = new byte[UserHandle.LENGTH];
    java.util.Arrays.fill(bytes, (byte) seed);
    return new UserHandle(bytes);
  }

  /**
   * The initial state of an account.
   *
   * @param tenant  the tenant
   * @param subject the account
   * @param rpId    the RP ID
   * @param seed    the user-handle seed
   * @return the state
   */
  default SecurityKeyAccountState initial(TenantId tenant, SubjectId subject, String rpId,
                                          int seed) {
    return SecurityKeyAccountState.initial(tenant, subject, rpId, handle(seed));
  }

  /**
   * Creates and fails the test if the store refuses.
   *
   * @param store the store
   * @param state the initial state
   * @return the state the account has now
   */
  default SecurityKeyAccountState created(SecurityKeyAccountStateStore store,
                                          SecurityKeyAccountState state) {
    Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> result = store.createIfAbsent(state);
    assertTrue(result.isSuccess(), () -> "createIfAbsent must succeed: " + result);
    return result.getOrThrow();
  }

  /**
   * The refusal of a failed result, or a failed test.
   *
   * @param result the result
   * @param type   the expected refusal type
   * @param <T>    the refusal type
   * @return the refusal
   */
  default <T extends SecurityKeyStoreRefusal> T refusal(
      Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> result, Class<T> type) {
    if (result instanceof Result.Failure<SecurityKeyAccountState, SecurityKeyStoreRefusal> f) {
      return assertInstanceOf(type, f.error());
    }
    return fail("expected a refusal " + type.getSimpleName() + ", got " + result);
  }

  // ---------------------------------------------------------------- tests

  /** The first state is stored; a second create returns it unchanged. */
  @Test
  @DisplayName("createIfAbsent stores once and then returns the stored state")
  default void createIfAbsentKeepsTheFirstState() {
    SecurityKeyAccountStateStore store = newStore();
    SecurityKeyAccountState first = created(store, initial(TenantId.DEFAULT, ALICE, RP_ID, 1));
    assertEquals(first, created(store, initial(TenantId.DEFAULT, ALICE, RP_ID, 2)),
        "a second create returns the stored state with its user handle");
    assertEquals(Optional.of(first), store.find(TenantId.DEFAULT, ALICE, RP_ID));
    assertEquals(Optional.empty(), store.find(TenantId.DEFAULT, ALICE, OTHER_RP_ID));
    assertEquals(Optional.empty(),
        store.findByUserHandle(TenantId.DEFAULT, RP_ID, handle(2)),
        "the refused second handle is not stored");
    assertThrows(IllegalArgumentException.class,
        () -> store.createIfAbsent(initial(TenantId.DEFAULT, BOB, RP_ID, 3)
            .withPasswordSignInDisabled(true)));
  }

  /** Concurrent first registrations of one account all receive the same state. */
  @Test
  @DisplayName("concurrent creates of one account: one user handle for all")
  default void concurrentCreatesAgreeOnOneHandle() throws Exception {
    SecurityKeyAccountStateStore store = newStore();
    List<Result<SecurityKeyAccountState, SecurityKeyStoreRefusal>> results =
        ContractRace.run(RACE_THREADS,
            i -> () -> store.createIfAbsent(initial(TenantId.DEFAULT, ALICE, RP_ID, i + 1)));
    SecurityKeyAccountState stored = store.find(TenantId.DEFAULT, ALICE, RP_ID).orElseThrow();
    for (Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> result : results) {
      assertTrue(result.isSuccess(), () -> "every create succeeds: " + result);
      assertEquals(stored, result.getOrThrow(), "every caller receives the stored state");
    }
  }

  /** A user handle belongs to one account per RP ID, across tenants. */
  @Test
  @DisplayName("a user handle is taken once per RP ID, in any tenant")
  default void userHandleIsUnique() {
    SecurityKeyAccountStateStore store = newStore();
    created(store, initial(TenantId.DEFAULT, ALICE, RP_ID, 1));
    refusal(store.createIfAbsent(initial(TenantId.DEFAULT, BOB, RP_ID, 1)),
        SecurityKeyStoreRefusal.Duplicate.class);
    refusal(store.createIfAbsent(initial(OTHER_TENANT, BOB, RP_ID, 1)),
        SecurityKeyStoreRefusal.Duplicate.class);
    assertEquals(Optional.empty(), store.find(TenantId.DEFAULT, BOB, RP_ID));
    created(store, initial(TenantId.DEFAULT, BOB, OTHER_RP_ID, 1));
  }

  /** The lookup by user handle stays within the tenant and the RP ID. */
  @Test
  @DisplayName("findByUserHandle finds the account within its tenant and RP ID only")
  default void findByUserHandleIsScoped() {
    SecurityKeyAccountStateStore store = newStore();
    SecurityKeyAccountState alice = created(store, initial(TenantId.DEFAULT, ALICE, RP_ID, 1));
    assertEquals(Optional.of(alice), store.findByUserHandle(TenantId.DEFAULT, RP_ID, handle(1)));
    assertEquals(Optional.empty(), store.findByUserHandle(OTHER_TENANT, RP_ID, handle(1)));
    assertEquals(Optional.empty(), store.findByUserHandle(TenantId.DEFAULT, OTHER_RP_ID, handle(1)));
    assertEquals(Optional.empty(), store.findByUserHandle(TenantId.DEFAULT, RP_ID, handle(9)));
    assertEquals(Optional.empty(), store.find(OTHER_TENANT, ALICE, RP_ID));
  }

  /** An update succeeds against the stored version only. */
  @Test
  @DisplayName("update is compare-and-set on the version")
  default void updateIsCompareAndSet() {
    SecurityKeyAccountStateStore store = newStore();
    SecurityKeyAccountState v0 = created(store, initial(TenantId.DEFAULT, ALICE, RP_ID, 1));
    SecurityKeyAccountState v1 = v0.withRequirement(T0, T0.plusSeconds(7 * 86_400));
    assertEquals(v1, store.update(v0, v1).getOrThrow());
    refusal(store.update(v0, v0.withPasswordSignInDisabled(true)),
        SecurityKeyStoreRefusal.Stale.class);
    SecurityKeyAccountState v2 = v1.withPreferredMode(Optional.of(SecurityKeyMode.PASSWORDLESS));
    assertEquals(v2, store.update(v1, v2).getOrThrow());
    refusal(store.update(v1, v1.withoutRequirement()), SecurityKeyStoreRefusal.Stale.class);
    SecurityKeyAccountState stored = store.find(TenantId.DEFAULT, ALICE, RP_ID).orElseThrow();
    assertEquals(v2, stored);
    assertFalse(stored.passwordSignInDisabled());
    assertEquals(Optional.of(T0), stored.requirementSince());
  }

  /**
   * A double step (two {@code with…} calls) is no successor; it shows up as an
   * {@link IllegalArgumentException} from {@link SecurityKeyAccountState#requireSuccessor}
   * before the store compares versions.
   */
  @Test
  @DisplayName("update refuses another account, version jumps and a lower recovery generation")
  default void updateRefusesNonSuccessors() {
    SecurityKeyAccountStateStore store = newStore();
    SecurityKeyAccountState v0 = created(store, initial(TenantId.DEFAULT, ALICE, RP_ID, 1));
    SecurityKeyAccountState v1 = store.update(v0, v0.withNextRecoveryGeneration()).getOrThrow();
    assertThrows(IllegalArgumentException.class, () -> store.update(v1,
        initial(TenantId.DEFAULT, BOB, RP_ID, 2).withNextRecoveryGeneration()));
    assertThrows(IllegalArgumentException.class, () -> store.update(v1,
        initial(TenantId.DEFAULT, ALICE, RP_ID, 2).withNextRecoveryGeneration()
            .withNextRecoveryGeneration()),
        "another user handle for the same account");
    assertThrows(IllegalArgumentException.class, () -> store.update(v1,
        v1.withPasswordSignInDisabled(true).withPasswordSignInDisabled(false)));
    SecurityKeyAccountState lower = new SecurityKeyAccountState(v1.tenant(), v1.subject(),
        v1.rpId(), v1.userHandle(), v1.preferredMode(), v1.passwordSignInDisabled(),
        v1.requirementSince(), v1.enrolmentDeadline(), 0L, v1.version() + 1);
    assertThrows(IllegalArgumentException.class, () -> store.update(v1, lower));
    assertEquals(Optional.of(v1), store.find(TenantId.DEFAULT, ALICE, RP_ID));
  }

  /** Of concurrent updates of one version exactly one succeeds. */
  @Test
  @DisplayName("concurrent updates of one version: exactly one succeeds")
  default void concurrentUpdatesSucceedOnce() throws Exception {
    SecurityKeyAccountStateStore store = newStore();
    SecurityKeyAccountState v0 = created(store, initial(TenantId.DEFAULT, ALICE, RP_ID, 1));
    List<Result<SecurityKeyAccountState, SecurityKeyStoreRefusal>> results =
        ContractRace.run(RACE_THREADS, i -> () -> store.update(v0, v0.withNextRecoveryGeneration()));
    assertEquals(1, results.stream().filter(Result::isSuccess).count(),
        "exactly one update of version 0 wins");
    results.stream().filter(result -> !result.isSuccess())
        .forEach(result -> refusal(result, SecurityKeyStoreRefusal.Stale.class));
    assertEquals(1, store.find(TenantId.DEFAULT, ALICE, RP_ID).orElseThrow().recoveryGeneration(),
        "the generation moved on exactly once");
  }

  /** Removal frees the account and its user handle. */
  @Test
  @DisplayName("remove deletes the state and frees the user handle")
  default void removeFreesTheHandle() {
    SecurityKeyAccountStateStore store = newStore();
    SecurityKeyAccountState v0 = created(store, initial(TenantId.DEFAULT, ALICE, RP_ID, 1));
    assertFalse(store.remove(OTHER_TENANT, ALICE, RP_ID));
    assertTrue(store.remove(TenantId.DEFAULT, ALICE, RP_ID));
    assertFalse(store.remove(TenantId.DEFAULT, ALICE, RP_ID));
    assertEquals(Optional.empty(), store.find(TenantId.DEFAULT, ALICE, RP_ID));
    assertEquals(Optional.empty(), store.findByUserHandle(TenantId.DEFAULT, RP_ID, handle(1)));
    refusal(store.update(v0, v0.withNextRecoveryGeneration()),
        SecurityKeyStoreRefusal.NotFound.class);
    created(store, initial(TenantId.DEFAULT, BOB, RP_ID, 1));
  }

  /** A full store refuses a new account and changes nothing. */
  @Test
  @DisplayName("a full store refuses a new account and displaces nothing")
  default void fullStoreRefuses() {
    SecurityKeyAccountStateStore store = StoreBound.requireBounded(newBoundedStore(1));
    SecurityKeyAccountState alice = created(store, initial(TenantId.DEFAULT, ALICE, RP_ID, 1));
    SecurityKeyStoreRefusal.CapacityExceeded full = refusal(
        store.createIfAbsent(initial(TenantId.DEFAULT, BOB, RP_ID, 2)),
        SecurityKeyStoreRefusal.CapacityExceeded.class);
    assertTrue(full.code().endsWith(CapacityBound.CAPACITY_EXCEEDED_SUFFIX), full.code());
    assertEquals(alice, created(store, initial(TenantId.DEFAULT, ALICE, RP_ID, 3)),
        "an existing account is still answered when the store is full");
    assertEquals(Optional.empty(), store.find(TenantId.DEFAULT, BOB, RP_ID));
  }

  /** States survive a restart. */
  @Test
  @DisplayName("states and their latest version survive a restart")
  default void statesSurviveRestart() {
    SecurityKeyAccountStateStore store = newStore();
    SecurityKeyAccountState v0 = created(store, initial(TenantId.DEFAULT, ALICE, RP_ID, 1));
    SecurityKeyAccountState v1 = store.update(v0, v0.withRequirement(T0, T0.plusSeconds(60)))
        .getOrThrow();
    SecurityKeyAccountStateStore restarted =
        StoreRestart.requireRestarted(store, reopen(store), processScoped());
    assertEquals(Optional.of(v1), restarted.find(TenantId.DEFAULT, ALICE, RP_ID));
    assertEquals(Optional.of(v1), restarted.findByUserHandle(TenantId.DEFAULT, RP_ID, handle(1)));
    refusal(restarted.createIfAbsent(initial(TenantId.DEFAULT, BOB, RP_ID, 1)),
        SecurityKeyStoreRefusal.Duplicate.class);
  }
}
