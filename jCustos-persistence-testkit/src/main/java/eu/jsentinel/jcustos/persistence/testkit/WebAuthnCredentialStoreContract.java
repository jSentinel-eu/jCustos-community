package eu.jsentinel.jcustos.persistence.testkit;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyStoreRefusal;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.util.CapacityBound;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Contract every {@link WebAuthnCredentialStore} must satisfy (00.86.00, S2b; Architecture 2.6,
 * 3.1; CWE-362, CWE-770): one credential id per RP ID across tenants, also under concurrent
 * registration; tenant separation; compare-and-set with exactly one winner per version and the
 * successor rules of {@link WebAuthnCredentialRecord#requireSuccessor}; atomic removal that never
 * undercuts the active keys the caller requires, also under concurrent removal; bounds per
 * account and in total that refuse and change nothing, also under concurrent registration;
 * the removal epoch of {@code removeAllFor} and the conditional insert (SC048, since 00.87.00);
 * restart.
 *
 * <p>A binding implements {@link #newStore()} and declares its bounds
 * ({@link #newBoundedStore(int)}, {@link #newAccountBoundedStore(int)}; the defaults fail the
 * capacity tests, SB89) and its restart ({@link #reopen} for a durable store,
 * {@link #processScoped()} for one that lives as long as its process, SB90).</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@DisplayName("WebAuthnCredentialStore contract (S2b)")
public interface WebAuthnCredentialStoreContract {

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
  /** Registration time of the keys. */
  Instant T0 = Instant.parse("2026-12-13T10:00:00Z");

  /** The failure of an account-bound test whose binding kept the default of the hook. */
  String ACCOUNT_BOUND_UNDECLARED = "SB89: the binding does not say whether the store under test"
      + " bounds the keys per account - override newAccountBoundedStore(int): return a store that"
      + " lets one account hold at most the given number of keys at an RP ID, or Optional.empty()"
      + " for a store without that bound";

  /** @return a fresh, empty store without a bound the tests could reach */
  WebAuthnCredentialStore newStore();

  /**
   * A fresh store holding at most {@code maxEntries} keys, or empty for a store without that
   * bound. The default fails the capacity tests (SB89).
   *
   * @param maxEntries the bound
   * @return the store, or empty
   */
  default Optional<WebAuthnCredentialStore> newBoundedStore(int maxEntries) {
    return StoreBound.undeclared();
  }

  /**
   * A fresh store that lets one account hold at most {@code maxKeysPerAccount} keys at an RP
   * ID, or empty for a store without that bound. The default fails the capacity tests (SB89).
   *
   * @param maxKeysPerAccount the bound
   * @return the store, or empty
   */
  default Optional<WebAuthnCredentialStore> newAccountBoundedStore(int maxKeysPerAccount) {
    return fail(ACCOUNT_BOUND_UNDECLARED);
  }

  /**
   * The store after a restart; see {@link StoreRestart}.
   *
   * @param store the store the test wrote to
   * @return the restarted store
   */
  default WebAuthnCredentialStore reopen(WebAuthnCredentialStore store) {
    return store;
  }

  /** @return {@code true} for a store that lives as long as its process */
  default boolean processScoped() {
    return false;
  }

  // ---------------------------------------------------------------- helpers

  /**
   * A fresh, active key, version 0.
   *
   * @param tenant  the tenant
   * @param subject the account
   * @param rpId    the RP ID
   * @param id      the first byte of the credential id; distinct per key
   * @return the record
   */
  default WebAuthnCredentialRecord key(TenantId tenant, SubjectId subject, String rpId, int id) {
    return new WebAuthnCredentialRecord(tenant, subject, rpId,
        new CredentialId(new byte[] {(byte) id, 7, 7, 7}), handleOf(subject),
        new byte[] {(byte) 0xA5, 1, 2, 3}, 0L,
        Optional.of(UUID.fromString("2fc0579f-8113-47ea-b116-bb5a8db9202a")),
        Set.of(KeyTransport.USB), "packed", AttestationTrust.TRUSTED_ANCHOR, Optional.of(true),
        true, false, false, "key " + id, KeyStatus.ACTIVE, T0, Optional.empty(), 0L);
  }

  /**
   * A key of {@link #ALICE} at {@link #RP_ID} in the default tenant.
   *
   * @param id the first byte of the credential id
   * @return the record
   */
  default WebAuthnCredentialRecord aliceKey(int id) {
    return key(TenantId.DEFAULT, ALICE, RP_ID, id);
  }

  /**
   * A stable user handle per subject.
   *
   * @param subject the subject
   * @return 32 bytes derived from the subject's name
   */
  default UserHandle handleOf(SubjectId subject) {
    byte[] bytes = new byte[UserHandle.LENGTH];
    byte[] name = subject.value().getBytes(java.nio.charset.StandardCharsets.UTF_8);
    for (int i = 0; i < bytes.length; i++) {
      bytes[i] = name[i % name.length];
    }
    return new UserHandle(bytes);
  }

  /**
   * Adds and fails the test if the store refuses.
   *
   * @param store  the store
   * @param record the key
   * @return the stored record
   */
  default WebAuthnCredentialRecord added(WebAuthnCredentialStore store,
                                         WebAuthnCredentialRecord record) {
    Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> result = store.add(record);
    assertTrue(result.isSuccess(), () -> "add must succeed: " + result);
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
      Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> result, Class<T> type) {
    if (result instanceof Result.Failure<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> f) {
      return assertInstanceOf(type, f.error());
    }
    return fail("expected a refusal " + type.getSimpleName() + ", got " + result);
  }

  // ---------------------------------------------------------------- basics

  /** Added keys are found and listed in registration order. */
  @Test
  @DisplayName("added keys are found and listed oldest first")
  default void addFindAndList() {
    WebAuthnCredentialStore store = newStore();
    WebAuthnCredentialRecord first = added(store, aliceKey(1));
    WebAuthnCredentialRecord second = added(store, aliceKey(2));
    added(store, key(TenantId.DEFAULT, BOB, RP_ID, 3));
    assertEquals(Optional.of(first), store.find(TenantId.DEFAULT, RP_ID, first.credentialId()));
    assertEquals(List.of(first, second), store.listFor(TenantId.DEFAULT, ALICE, RP_ID));
    assertEquals(List.of(), store.listFor(TenantId.DEFAULT, ALICE, OTHER_RP_ID));
    assertEquals(Optional.empty(), store.find(TenantId.DEFAULT, RP_ID,
        new CredentialId(new byte[] {99})));
  }

  /** A key of one tenant is invisible from another. */
  @Test
  @DisplayName("tenants are separated on every read")
  default void tenantsAreSeparated() {
    WebAuthnCredentialStore store = newStore();
    WebAuthnCredentialRecord key = added(store, aliceKey(1));
    assertEquals(Optional.empty(), store.find(OTHER_TENANT, RP_ID, key.credentialId()));
    assertEquals(List.of(), store.listFor(OTHER_TENANT, ALICE, RP_ID));
    refusal(store.remove(OTHER_TENANT, ALICE, RP_ID, key.credentialId(), 0),
        SecurityKeyStoreRefusal.NotFound.class);
    assertEquals(0, store.removeAllFor(OTHER_TENANT, ALICE, RP_ID));
    assertEquals(Optional.of(key), store.find(TenantId.DEFAULT, RP_ID, key.credentialId()));
  }

  /** A credential id is unique per RP ID across tenants and accounts. */
  @Test
  @DisplayName("a credential id is taken once per RP ID, in any tenant")
  default void duplicateCredentialIdIsRefused() {
    WebAuthnCredentialStore store = newStore();
    WebAuthnCredentialRecord key = added(store, aliceKey(1));
    refusal(store.add(key(TenantId.DEFAULT, BOB, RP_ID, 1)),
        SecurityKeyStoreRefusal.Duplicate.class);
    refusal(store.add(key(OTHER_TENANT, ALICE, RP_ID, 1)),
        SecurityKeyStoreRefusal.Duplicate.class);
    assertEquals(List.of(), store.listFor(TenantId.DEFAULT, BOB, RP_ID));
    assertEquals(List.of(key), store.listFor(TenantId.DEFAULT, ALICE, RP_ID));
    added(store, key(TenantId.DEFAULT, ALICE, OTHER_RP_ID, 1));
  }

  /** Only fresh records are added. */
  @Test
  @DisplayName("add accepts an active key with version 0 only")
  default void addAcceptsFreshKeysOnly() {
    WebAuthnCredentialStore store = newStore();
    WebAuthnCredentialRecord fresh = aliceKey(1);
    assertThrows(IllegalArgumentException.class, () -> store.add(fresh.withLabel("moved on")));
    assertThrows(IllegalArgumentException.class,
        () -> store.add(new WebAuthnCredentialRecord(fresh.tenant(), fresh.subject(),
            fresh.rpId(), fresh.credentialId(), fresh.userHandle(), fresh.cosePublicKey(), 0L,
            fresh.aaguid(), fresh.transports(), fresh.attestationFormat(),
            fresh.attestationTrust(), fresh.discoverable(), true, false, false, "revoked",
            KeyStatus.REVOKED, T0, Optional.empty(), 0L)));
    assertEquals(List.of(), store.listFor(TenantId.DEFAULT, ALICE, RP_ID));
  }

  /** Of concurrent registrations of one credential id exactly one succeeds. */
  @Test
  @DisplayName("concurrent registrations of one credential id: exactly one succeeds")
  default void concurrentAddOfOneIdSucceedsOnce() throws Exception {
    WebAuthnCredentialStore store = newStore();
    List<Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal>> results =
        ContractRace.run(RACE_THREADS,
            i -> () -> store.add(key(TenantId.DEFAULT, SubjectId.of("account-" + i), RP_ID, 1)));
    long successes = results.stream().filter(Result::isSuccess).count();
    assertEquals(1, successes, "exactly one registration of the credential id succeeds");
    results.stream().filter(result -> !result.isSuccess())
        .forEach(result -> refusal(result, SecurityKeyStoreRefusal.Duplicate.class));
    WebAuthnCredentialRecord winner = results.stream().filter(Result::isSuccess).findFirst()
        .orElseThrow().getOrThrow();
    assertEquals(Optional.of(winner),
        store.find(TenantId.DEFAULT, RP_ID, winner.credentialId()));
  }

  // ---------------------------------------------------------------- compare-and-set

  /** An update succeeds against the stored version only. */
  @Test
  @DisplayName("update is compare-and-set on the version")
  default void updateIsCompareAndSet() {
    WebAuthnCredentialStore store = newStore();
    WebAuthnCredentialRecord v0 = added(store, aliceKey(1));
    WebAuthnCredentialRecord v1 = v0.afterAssertion(5, false, T0.plusSeconds(60));
    assertEquals(v1, store.update(v0, v1).getOrThrow());
    refusal(store.update(v0, v0.withLabel("lost update")), SecurityKeyStoreRefusal.Stale.class);
    assertEquals(Optional.of(v1), store.find(TenantId.DEFAULT, RP_ID, v0.credentialId()));
    WebAuthnCredentialRecord v2 = v1.withLabel("Nitrokey 3 - key ring");
    assertEquals(v2, store.update(v1, v2).getOrThrow());
    assertEquals("Nitrokey 3 - key ring",
        store.find(TenantId.DEFAULT, RP_ID, v0.credentialId()).orElseThrow().label());
  }

  /** Of concurrent updates of one version exactly one succeeds (Architecture 6.3). */
  @Test
  @DisplayName("concurrent counter updates of one version: exactly one succeeds")
  default void concurrentUpdatesSucceedOnce() throws Exception {
    WebAuthnCredentialStore store = newStore();
    WebAuthnCredentialRecord v0 = added(store, aliceKey(1));
    List<Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal>> results =
        ContractRace.run(RACE_THREADS,
            i -> () -> store.update(v0, v0.afterAssertion(i + 1, false, T0.plusSeconds(i))));
    assertEquals(1, results.stream().filter(Result::isSuccess).count(),
        "exactly one update of version 0 wins");
    results.stream().filter(result -> !result.isSuccess())
        .forEach(result -> refusal(result, SecurityKeyStoreRefusal.Stale.class));
    WebAuthnCredentialRecord stored =
        store.find(TenantId.DEFAULT, RP_ID, v0.credentialId()).orElseThrow();
    assertEquals(1, stored.version());
    assertEquals(results.stream().filter(Result::isSuccess).findFirst().orElseThrow()
        .getOrThrow(), stored);
  }

  /** An update that is no successor is refused and changes nothing. */
  @Test
  @DisplayName("update refuses changed identity, version jumps, counter regressions and un-revoking")
  default void updateRefusesNonSuccessors() {
    WebAuthnCredentialStore store = newStore();
    WebAuthnCredentialRecord v0 = added(store, aliceKey(1));
    WebAuthnCredentialRecord v1 = v0.afterAssertion(10, false, T0.plusSeconds(1));
    store.update(v0, v1).getOrThrow();
    WebAuthnCredentialRecord foreign = key(TenantId.DEFAULT, BOB, RP_ID, 1).withLabel("x");
    assertThrows(IllegalArgumentException.class, () -> store.update(v1, foreign));
    assertThrows(IllegalArgumentException.class,
        () -> store.update(v1, v1.withLabel("a").withLabel("b")));
    WebAuthnCredentialRecord lower = new WebAuthnCredentialRecord(v1.tenant(), v1.subject(),
        v1.rpId(), v1.credentialId(), v1.userHandle(), v1.cosePublicKey(), 9L, v1.aaguid(),
        v1.transports(), v1.attestationFormat(), v1.attestationTrust(), v1.discoverable(),
        v1.userVerifiedAtRegistration(), v1.backupEligible(), v1.backupState(), v1.label(),
        v1.status(), v1.createdAt(), v1.lastUsedAt(), v1.version() + 1);
    assertThrows(IllegalArgumentException.class, () -> store.update(v1, lower));
    WebAuthnCredentialRecord revoked = v1.withStatus(KeyStatus.REVOKED);
    store.update(v1, revoked).getOrThrow();
    WebAuthnCredentialRecord reactivated = new WebAuthnCredentialRecord(revoked.tenant(),
        revoked.subject(), revoked.rpId(), revoked.credentialId(), revoked.userHandle(),
        revoked.cosePublicKey(), revoked.signCount(), revoked.aaguid(), revoked.transports(),
        revoked.attestationFormat(), revoked.attestationTrust(), revoked.discoverable(),
        revoked.userVerifiedAtRegistration(), revoked.backupEligible(), revoked.backupState(),
        revoked.label(), KeyStatus.ACTIVE, revoked.createdAt(), revoked.lastUsedAt(),
        revoked.version() + 1);
    assertThrows(IllegalArgumentException.class, () -> store.update(revoked, reactivated));
    assertEquals(Optional.of(revoked), store.find(TenantId.DEFAULT, RP_ID, v0.credentialId()));
  }

  /** An update of a removed key is not found. */
  @Test
  @DisplayName("update of a removed key is NotFound")
  default void updateOfRemovedKeyIsNotFound() {
    WebAuthnCredentialStore store = newStore();
    WebAuthnCredentialRecord v0 = added(store, aliceKey(1));
    store.remove(TenantId.DEFAULT, ALICE, RP_ID, v0.credentialId(), 0).getOrThrow();
    refusal(store.update(v0, v0.withLabel("gone")), SecurityKeyStoreRefusal.NotFound.class);
    assertEquals(Optional.empty(), store.find(TenantId.DEFAULT, RP_ID, v0.credentialId()));
  }

  // ---------------------------------------------------------------- removal

  /** Removal honours the number of active keys the caller requires. */
  @Test
  @DisplayName("remove keeps the required number of active keys")
  default void removeKeepsTheMinimum() {
    WebAuthnCredentialStore store = newStore();
    WebAuthnCredentialRecord first = added(store, aliceKey(1));
    WebAuthnCredentialRecord second = added(store, aliceKey(2));
    WebAuthnCredentialRecord third = added(store, aliceKey(3));
    WebAuthnCredentialRecord suspended = third.withStatus(KeyStatus.SUSPENDED_COUNTER_REGRESSION);
    store.update(third, suspended).getOrThrow();
    assertEquals(first, store.remove(TenantId.DEFAULT, ALICE, RP_ID, first.credentialId(), 1)
        .getOrThrow());
    SecurityKeyStoreRefusal.BelowMinimum below = refusal(
        store.remove(TenantId.DEFAULT, ALICE, RP_ID, second.credentialId(), 1),
        SecurityKeyStoreRefusal.BelowMinimum.class);
    assertEquals(1, below.active());
    assertEquals(1, below.keepActive());
    assertEquals(suspended, store.remove(TenantId.DEFAULT, ALICE, RP_ID,
        suspended.credentialId(), 1).getOrThrow(), "a key that is not active can always go");
    assertEquals(List.of(second), store.listFor(TenantId.DEFAULT, ALICE, RP_ID));
    assertEquals(second, store.remove(TenantId.DEFAULT, ALICE, RP_ID, second.credentialId(), 0)
        .getOrThrow());
    assertThrows(IllegalArgumentException.class,
        () -> store.remove(TenantId.DEFAULT, ALICE, RP_ID, second.credentialId(), -1));
  }

  /** A key of another account is not removed. */
  @Test
  @DisplayName("remove refuses a key of another account")
  default void removeRefusesAnotherAccountsKey() {
    WebAuthnCredentialStore store = newStore();
    WebAuthnCredentialRecord bobs = added(store, key(TenantId.DEFAULT, BOB, RP_ID, 1));
    refusal(store.remove(TenantId.DEFAULT, ALICE, RP_ID, bobs.credentialId(), 0),
        SecurityKeyStoreRefusal.NotFound.class);
    refusal(store.remove(TenantId.DEFAULT, BOB, OTHER_RP_ID, bobs.credentialId(), 0),
        SecurityKeyStoreRefusal.NotFound.class);
    assertEquals(Optional.of(bobs), store.find(TenantId.DEFAULT, RP_ID, bobs.credentialId()));
  }

  /** Concurrent removals cannot together undercut the minimum. */
  @Test
  @DisplayName("concurrent removals never leave fewer active keys than required")
  default void concurrentRemovalsKeepTheMinimum() throws Exception {
    WebAuthnCredentialStore store = newStore();
    List<WebAuthnCredentialRecord> keys = List.of(added(store, aliceKey(1)),
        added(store, aliceKey(2)));
    List<Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal>> results =
        ContractRace.run(RACE_THREADS, i -> () -> store.remove(TenantId.DEFAULT, ALICE, RP_ID,
            keys.get(i % 2).credentialId(), 1));
    assertEquals(1, results.stream().filter(Result::isSuccess).count(),
        "exactly one of the two keys is removed");
    assertEquals(1, store.listFor(TenantId.DEFAULT, ALICE, RP_ID).size(),
        "one active key remains");
  }

  /** The administrative reset removes one account's keys at one RP ID. */
  @Test
  @DisplayName("removeAllFor removes one account's keys at one RP ID only")
  default void removeAllForIsScoped() {
    WebAuthnCredentialStore store = newStore();
    added(store, aliceKey(1));
    added(store, aliceKey(2));
    WebAuthnCredentialRecord elsewhere = added(store, key(TenantId.DEFAULT, ALICE, OTHER_RP_ID, 3));
    WebAuthnCredentialRecord bobs = added(store, key(TenantId.DEFAULT, BOB, RP_ID, 4));
    WebAuthnCredentialRecord foreign = added(store, key(OTHER_TENANT, ALICE, RP_ID, 5));
    assertEquals(2, store.removeAllFor(TenantId.DEFAULT, ALICE, RP_ID));
    assertEquals(0, store.removeAllFor(TenantId.DEFAULT, ALICE, RP_ID));
    assertEquals(List.of(), store.listFor(TenantId.DEFAULT, ALICE, RP_ID));
    assertEquals(List.of(elsewhere), store.listFor(TenantId.DEFAULT, ALICE, OTHER_RP_ID));
    assertEquals(List.of(bobs), store.listFor(TenantId.DEFAULT, BOB, RP_ID));
    assertEquals(List.of(foreign), store.listFor(OTHER_TENANT, ALICE, RP_ID));
    added(store, aliceKey(1));
  }

  // ---------------------------------------------------------------- removal epoch (SC048)

  /** Every removeAllFor raises the epoch, also without a key and for another account. */
  @Test
  @DisplayName("SC048: removeAllFor raises the removal epoch in every case")
  default void removeAllForRaisesTheEpoch() {
    WebAuthnCredentialStore store = newStore();
    long start = store.removalEpoch();
    store.removeAllFor(TenantId.DEFAULT, ALICE, RP_ID);
    long afterEmpty = store.removalEpoch();
    assertTrue(afterEmpty != start, "a removal without a key raises the epoch");
    added(store, key(TenantId.DEFAULT, BOB, RP_ID, 1));
    store.removeAllFor(TenantId.DEFAULT, BOB, RP_ID);
    assertTrue(store.removalEpoch() != afterEmpty, "the removal of another account raises it");
  }

  /** Adding and removing a single key leave the epoch alone (decision SC048-D1, option a). */
  @Test
  @DisplayName("SC048: add, update and the removal of one key leave the removal epoch alone")
  default void singleChangesKeepTheEpoch() {
    WebAuthnCredentialStore store = newStore();
    long epoch = store.removalEpoch();
    added(store, aliceKey(1));
    WebAuthnCredentialRecord second = added(store, aliceKey(2));
    assertTrue(store.remove(TenantId.DEFAULT, ALICE, RP_ID, second.credentialId(), 0)
        .isSuccess());
    assertEquals(epoch, store.removalEpoch());
  }

  /** A conditional add with a stale epoch is refused and stores nothing. */
  @Test
  @DisplayName("SC048: addIfNotRemovedSince refuses a stale epoch and stores nothing")
  default void conditionalAddRefusesAStaleEpoch() {
    WebAuthnCredentialStore store = newStore();
    long epoch = store.removalEpoch();
    store.removeAllFor(TenantId.DEFAULT, BOB, RP_ID);
    refusal(store.addIfNotRemovedSince(aliceKey(1), epoch), SecurityKeyStoreRefusal.Stale.class);
    assertEquals(List.of(), store.listFor(TenantId.DEFAULT, ALICE, RP_ID));
    assertEquals(Optional.empty(),
        store.find(TenantId.DEFAULT, RP_ID, aliceKey(1).credentialId()));
  }

  /** With the current epoch the conditional add behaves as add. */
  @Test
  @DisplayName("SC048: addIfNotRemovedSince with the current epoch behaves as add")
  default void conditionalAddWithTheCurrentEpochAdds() {
    WebAuthnCredentialStore store = newStore();
    WebAuthnCredentialRecord first = aliceKey(1);
    Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> added =
        store.addIfNotRemovedSince(first, store.removalEpoch());
    assertEquals(first, added.getOrThrow());
    assertEquals(List.of(first), store.listFor(TenantId.DEFAULT, ALICE, RP_ID));
    refusal(store.addIfNotRemovedSince(first, store.removalEpoch()),
        SecurityKeyStoreRefusal.Duplicate.class);
    assertThrows(IllegalArgumentException.class, () -> store.addIfNotRemovedSince(
        aliceKey(2).withLabel("moved on"), store.removalEpoch()));
  }

  /** Of a conditional add and a concurrent removeAllFor, the key never survives both. */
  @Test
  @DisplayName("SC048: a key added with an epoch never survives a concurrent removeAllFor")
  default void conditionalAddNeverSurvivesAConcurrentRemoval() throws Exception {
    for (int round = 0; round < RACE_THREADS; round++) {
      WebAuthnCredentialStore store = newStore();
      long epoch = store.removalEpoch();
      WebAuthnCredentialRecord key = aliceKey(1);
      List<Object> results = ContractRace.<Object>run(2, i -> i == 0
          ? (java.util.concurrent.Callable<Object>) () -> store.addIfNotRemovedSince(key, epoch)
          : () -> store.removeAllFor(TenantId.DEFAULT, ALICE, RP_ID));
      assertEquals(List.of(), store.listFor(TenantId.DEFAULT, ALICE, RP_ID),
          () -> "the key survived the removal: " + results);
    }
  }

  // ---------------------------------------------------------------- bounds

  /** A full store refuses and changes nothing. */
  @Test
  @DisplayName("a full store refuses and displaces nothing")
  default void fullStoreRefuses() {
    WebAuthnCredentialStore store = StoreBound.requireBounded(newBoundedStore(2));
    WebAuthnCredentialRecord first = added(store, aliceKey(1));
    WebAuthnCredentialRecord second = added(store, key(TenantId.DEFAULT, BOB, RP_ID, 2));
    SecurityKeyStoreRefusal.CapacityExceeded full = refusal(
        store.add(key(TenantId.DEFAULT, SubjectId.of("carol"), RP_ID, 3)),
        SecurityKeyStoreRefusal.CapacityExceeded.class);
    assertEquals(SecurityKeyStoreRefusal.CapacityExceeded.Scope.STORE, full.scope());
    assertTrue(full.code().endsWith(CapacityBound.CAPACITY_EXCEEDED_SUFFIX), full.code());
    assertEquals(Optional.of(first), store.find(TenantId.DEFAULT, RP_ID, first.credentialId()));
    assertEquals(Optional.of(second), store.find(TenantId.DEFAULT, RP_ID, second.credentialId()));
    store.remove(TenantId.DEFAULT, ALICE, RP_ID, first.credentialId(), 0).getOrThrow();
    added(store, key(TenantId.DEFAULT, SubjectId.of("carol"), RP_ID, 3));
  }

  /** An account at its bound is refused; other accounts are not. */
  @Test
  @DisplayName("an account at its key bound is refused, others are not")
  default void accountBoundRefuses() {
    Optional<WebAuthnCredentialStore> bounded = newAccountBoundedStore(2);
    org.junit.jupiter.api.Assumptions.assumeTrue(bounded.isPresent(),
        StoreBound.DECLARED_UNBOUNDED);
    WebAuthnCredentialStore store = bounded.get();
    added(store, aliceKey(1));
    added(store, aliceKey(2));
    SecurityKeyStoreRefusal.CapacityExceeded full = refusal(store.add(aliceKey(3)),
        SecurityKeyStoreRefusal.CapacityExceeded.class);
    assertEquals(SecurityKeyStoreRefusal.CapacityExceeded.Scope.ACCOUNT, full.scope());
    assertEquals(2, store.listFor(TenantId.DEFAULT, ALICE, RP_ID).size());
    added(store, key(TenantId.DEFAULT, BOB, RP_ID, 3));
    added(store, key(TenantId.DEFAULT, ALICE, OTHER_RP_ID, 4));
  }

  /**
   * Concurrent registrations for one account never exceed its bound: the count and the insert
   * are one atomic step (CWE-362, CWE-770).
   */
  @Test
  @DisplayName("concurrent registrations for one account: no more keys than its bound")
  default void concurrentAddsKeepTheAccountBound() throws Exception {
    Optional<WebAuthnCredentialStore> bounded = newAccountBoundedStore(2);
    org.junit.jupiter.api.Assumptions.assumeTrue(bounded.isPresent(),
        StoreBound.DECLARED_UNBOUNDED);
    WebAuthnCredentialStore store = bounded.get();
    List<Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal>> results =
        ContractRace.run(RACE_THREADS, i -> () -> store.add(aliceKey(i + 1)));
    assertEquals(2, results.stream().filter(Result::isSuccess).count(),
        "exactly as many keys are added as the account may hold");
    results.stream().filter(result -> !result.isSuccess())
        .forEach(result -> assertEquals(SecurityKeyStoreRefusal.CapacityExceeded.Scope.ACCOUNT,
            refusal(result, SecurityKeyStoreRefusal.CapacityExceeded.class).scope()));
    assertEquals(2, store.listFor(TenantId.DEFAULT, ALICE, RP_ID).size());
  }

  /** Concurrent registrations never fill the store beyond its bound. */
  @Test
  @DisplayName("concurrent registrations: no more keys in the store than its bound")
  default void concurrentAddsKeepTheStoreBound() throws Exception {
    WebAuthnCredentialStore store = StoreBound.requireBounded(newBoundedStore(2));
    List<Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal>> results =
        ContractRace.run(RACE_THREADS,
            i -> () -> store.add(key(TenantId.DEFAULT, SubjectId.of("account-" + i), RP_ID,
                i + 1)));
    assertEquals(2, results.stream().filter(Result::isSuccess).count(),
        "exactly as many keys are added as the store may hold");
    results.stream().filter(result -> !result.isSuccess())
        .forEach(result -> assertEquals(SecurityKeyStoreRefusal.CapacityExceeded.Scope.STORE,
            refusal(result, SecurityKeyStoreRefusal.CapacityExceeded.class).scope()));
  }

  // ---------------------------------------------------------------- restart

  /** Keys and their latest version survive a restart. */
  @Test
  @DisplayName("keys and their latest version survive a restart")
  default void keysSurviveRestart() {
    WebAuthnCredentialStore store = newStore();
    WebAuthnCredentialRecord v0 = added(store, aliceKey(1));
    WebAuthnCredentialRecord v1 = store.update(v0, v0.afterAssertion(3, false, T0.plusSeconds(9)))
        .getOrThrow();
    WebAuthnCredentialRecord other = added(store, aliceKey(2));
    WebAuthnCredentialStore restarted =
        StoreRestart.requireRestarted(store, reopen(store), processScoped());
    assertEquals(List.of(v1, other), restarted.listFor(TenantId.DEFAULT, ALICE, RP_ID));
    refusal(restarted.add(aliceKey(1)), SecurityKeyStoreRefusal.Duplicate.class);
    refusal(restarted.update(v0, v0.withLabel("stale")), SecurityKeyStoreRefusal.Stale.class);
  }
}
