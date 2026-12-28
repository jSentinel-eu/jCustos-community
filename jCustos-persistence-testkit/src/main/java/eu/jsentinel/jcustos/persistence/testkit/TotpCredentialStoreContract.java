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
import eu.jsentinel.jcustos.authentication.totp.AesGcmTotpSecretCipher;
import eu.jsentinel.jcustos.authentication.totp.EncryptedSecret;
import eu.jsentinel.jcustos.authentication.totp.TotpAlgorithm;
import eu.jsentinel.jcustos.authentication.totp.TotpCipherFailure;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialId;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authentication.totp.TotpSecretCipher;
import eu.jsentinel.jcustos.authentication.totp.TotpSecrets;
import eu.jsentinel.jcustos.authentication.totp.TotpStoreRefusal;
import eu.jsentinel.jcustos.authentication.totp.TotpVerifier;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.util.CapacityBound;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Contract every {@link TotpCredentialStore} must satisfy (00.86.00, T2; TOTP concept A.3;
 * CWE-294, CWE-362, CWE-770, CWE-532): one credential per account, replaced atomically on a new
 * enrolment and never re-activated; compare-and-set on enrolment and version with exactly one
 * winner among concurrent checks of the same code; a step that never goes back; tenant
 * separation; a removal epoch that every removal raises and that a conditional activation checks
 * in the same atomic step (RF09); the sealed secret kept byte for byte, so that it opens for its
 * own account only; a bound that refuses and changes nothing; restart; no secret in
 * {@code toString}; and, since 00.87.00 (SC056, CWE-345), a {@code find} that returns only a
 * record of the account asked for.
 *
 * <p>A binding implements {@link #newStore()}, declares its bound ({@link #newBoundedStore(int)},
 * SB89) and its restart ({@link #reopen} or {@link #processScoped()}, SB90). A binding whose
 * store can hold a value under a key that the value does not name - a table, a map or a row keyed
 * apart from the record - implements {@link #plantForeignValue}, so that the contract checks
 * that such damage is not returned.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@DisplayName("TotpCredentialStore contract (T2)")
public interface TotpCredentialStoreContract {

  /** Number of threads of the race tests. */
  int RACE_THREADS = 32;
  /** A second tenant. */
  TenantId OTHER_TENANT = new TenantId("contract-other-tenant");
  /** Account of most tests. */
  SubjectId ALICE = SubjectId.of("alice");
  /** Another account. */
  SubjectId BOB = SubjectId.of("bob");
  /** Activation time of the tests. */
  Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  /** A time step around {@link #T0}. */
  long STEP = T0.getEpochSecond() / 30;

  /** @return a fresh, empty store without a bound the tests could reach */
  TotpCredentialStore newStore();

  /**
   * A fresh store holding at most {@code maxEntries} accounts, or empty for a store without a
   * bound. The default fails the capacity test (SB89).
   *
   * @param maxEntries the bound
   * @return the store, or empty
   */
  default Optional<TotpCredentialStore> newBoundedStore(int maxEntries) {
    return StoreBound.undeclared();
  }

  /**
   * The store after a restart; see {@link StoreRestart}.
   *
   * @param store the store the test wrote to
   * @return the restarted store
   */
  default TotpCredentialStore reopen(TotpCredentialStore store) {
    return store;
  }

  /** @return {@code true} for a store that lives as long as its process */
  default boolean processScoped() {
    return false;
  }

  /**
   * Places the stored value of {@code from} unchanged under the key of {@code to} as well, the way
   * someone with write access to the backend but without the cipher key would (SC056, CWE-345).
   * The default answers {@code false}: the binding cannot do it, and the test that needs it is
   * skipped. A store that derives its key from the record it stores cannot hold such a value and
   * keeps the default; a store over a table, a map or rows keyed apart from the value should
   * implement it.
   *
   * @param store  a store of {@link #newStore()} holding a credential of both accounts
   * @param tenant the tenant of both accounts
   * @param from   the account whose value is copied
   * @param to     the account whose slot receives the copy
   * @return {@code true} when the value was placed
   * @since 00.87.00
   */
  default boolean plantForeignValue(TotpCredentialStore store, TenantId tenant, SubjectId from,
                                    SubjectId to) {
    return false;
  }

  // ---------------------------------------------------------------- helpers

  /**
   * A cipher with a fresh random key, as the TOTP service seals with.
   *
   * @return the cipher
   */
  default TotpSecretCipher newCipher() {
    byte[] key = new byte[AesGcmTotpSecretCipher.KEY_BYTES];
    new SecureRandom().nextBytes(key);
    try {
      return AesGcmTotpSecretCipher.builder().activeKey("contract-key", key).build();
    } finally {
      Arrays.fill(key, (byte) 0);
    }
  }

  /**
   * A record of a freshly activated enrolment whose sealed secret is a fixed stand-in.
   *
   * @param tenant     the tenant
   * @param subject    the account
   * @param enrolment  the enrolment id
   * @return the record, version 0, no accepted step
   */
  default TotpCredentialRecord activated(TenantId tenant, SubjectId subject, String enrolment) {
    byte[] nonce = new byte[AesGcmTotpSecretCipher.NONCE_BYTES];
    Arrays.fill(nonce, (byte) enrolment.length());
    byte[] ciphertext = new byte[36];
    Arrays.fill(ciphertext, (byte) 0x3c);
    return TotpCredentialRecord.activated(tenant, subject, new TotpCredentialId(enrolment),
        TotpParameters.DEFAULT, new EncryptedSecret("contract-key", nonce, ciphertext),
        TotpVerifier.NO_ACCEPTED_STEP, T0);
  }

  /**
   * Activates and fails the test if the store refuses.
   *
   * @param store  the store
   * @param record the record
   * @return the stored record
   */
  default TotpCredentialRecord stored(TotpCredentialStore store, TotpCredentialRecord record) {
    Result<TotpCredentialRecord, TotpStoreRefusal> result = store.activate(record);
    assertTrue(result.isSuccess(), () -> "activate must succeed: " + result);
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
  default <T extends TotpStoreRefusal> T refusal(
      Result<TotpCredentialRecord, TotpStoreRefusal> result, Class<T> type) {
    if (result instanceof Result.Failure<TotpCredentialRecord, TotpStoreRefusal> f) {
      return assertInstanceOf(type, f.error());
    }
    return fail("expected a refusal " + type.getSimpleName() + ", got " + result);
  }

  // ---------------------------------------------------------------- tests

  /** An activated credential is found as it was stored. */
  @Test
  @DisplayName("activate stores the credential; find returns it unchanged")
  default void activateAndFind() {
    TotpCredentialStore store = newStore();
    assertEquals(Optional.empty(), store.find(TenantId.DEFAULT, ALICE));
    TotpCredentialRecord alice = stored(store, activated(TenantId.DEFAULT, ALICE, "e1"));
    assertEquals(Optional.of(alice), store.find(TenantId.DEFAULT, ALICE));
    assertNamesTheAccount(store, TenantId.DEFAULT, ALICE);
    assertEquals(alice.sealed(), store.find(TenantId.DEFAULT, ALICE).orElseThrow().sealed(),
        "the sealed secret is kept byte for byte");
    assertEquals(Optional.empty(), store.find(TenantId.DEFAULT, BOB));
    assertThrows(IllegalArgumentException.class,
        () -> store.activate(activated(TenantId.DEFAULT, BOB, "e2").withAcceptedStep(1, T0)),
        "only version 0 is activated");
  }

  /** Reads and writes stay within the tenant. */
  @Test
  @DisplayName("tenants are separate: find, advance and remove see their own tenant only")
  default void tenantSeparation() {
    TotpCredentialStore store = newStore();
    TotpCredentialRecord alice = stored(store, activated(TenantId.DEFAULT, ALICE, "e1"));
    assertEquals(Optional.empty(), store.find(OTHER_TENANT, ALICE));
    assertFalse(store.remove(OTHER_TENANT, ALICE));
    refusal(store.advanceLastStep(activated(OTHER_TENANT, ALICE, "e1"), STEP, T0),
        TotpStoreRefusal.NotFound.class);
    TotpCredentialRecord other = stored(store, activated(OTHER_TENANT, ALICE, "e1"));
    assertEquals(Optional.of(alice), store.find(TenantId.DEFAULT, ALICE));
    assertEquals(Optional.of(other), store.find(OTHER_TENANT, ALICE));
    assertNamesTheAccount(store, TenantId.DEFAULT, ALICE);
    assertNamesTheAccount(store, OTHER_TENANT, ALICE);
    assertTrue(store.advanceLastStep(other, STEP, T0).isSuccess());
    assertEquals(TotpVerifier.NO_ACCEPTED_STEP,
        store.find(TenantId.DEFAULT, ALICE).orElseThrow().lastAcceptedStep(),
        "the step of the other tenant's account is its own");
  }

  /** A new enrolment replaces the older one; checks against the older one lose. */
  @Test
  @DisplayName("activate replaces an older enrolment; a check against the older one is stale")
  default void activateReplacesOlderEnrolment() {
    TotpCredentialStore store = newStore();
    TotpCredentialRecord first = stored(store, activated(TenantId.DEFAULT, ALICE, "e1"));
    TotpCredentialRecord advanced = store.advanceLastStep(first, STEP, T0).getOrThrow();
    TotpCredentialRecord second = stored(store, activated(TenantId.DEFAULT, ALICE, "e2"));
    assertEquals(Optional.of(second), store.find(TenantId.DEFAULT, ALICE));
    assertEquals(0L, second.version());
    refusal(store.advanceLastStep(advanced, STEP + 1, T0), TotpStoreRefusal.Stale.class);
    // the same version of another enrolment is not the stored record
    refusal(store.advanceLastStep(first, STEP + 1, T0), TotpStoreRefusal.Stale.class);
    assertEquals(Optional.of(second), store.find(TenantId.DEFAULT, ALICE));
  }

  /** The active enrolment is not activated a second time. */
  @Test
  @DisplayName("activating the active enrolment again is refused and resets nothing")
  default void activateSameEnrolmentIsRefused() {
    TotpCredentialStore store = newStore();
    TotpCredentialRecord v0 = stored(store, activated(TenantId.DEFAULT, ALICE, "e1"));
    TotpCredentialRecord v1 = store.advanceLastStep(v0, STEP, T0).getOrThrow();
    refusal(store.activate(v0), TotpStoreRefusal.Duplicate.class);
    assertEquals(Optional.of(v1), store.find(TenantId.DEFAULT, ALICE),
        "a replayed confirmation does not set the step or the version back");
  }

  /** The step is stored against the expected record only and only forwards. */
  @Test
  @DisplayName("advanceLastStep is compare-and-set and moves the step forward only")
  default void advanceIsCompareAndSet() {
    TotpCredentialStore store = newStore();
    refusal(store.advanceLastStep(activated(TenantId.DEFAULT, ALICE, "e1"), STEP, T0),
        TotpStoreRefusal.NotFound.class);
    TotpCredentialRecord v0 = stored(store, activated(TenantId.DEFAULT, ALICE, "e1"));
    TotpCredentialRecord v1 = store.advanceLastStep(v0, STEP, T0.plusSeconds(1)).getOrThrow();
    assertEquals(STEP, v1.lastAcceptedStep());
    assertEquals(1L, v1.version());
    assertEquals(Optional.of(T0.plusSeconds(1)), v1.lastUsedAt());
    assertEquals(Optional.of(v1), store.find(TenantId.DEFAULT, ALICE));

    refusal(store.advanceLastStep(v0, STEP + 1, T0), TotpStoreRefusal.Stale.class);
    refusal(store.advanceLastStep(v1, STEP, T0), TotpStoreRefusal.StepNotAdvanced.class);
    refusal(store.advanceLastStep(v1, STEP - 1, T0), TotpStoreRefusal.StepNotAdvanced.class);
    assertEquals(Optional.of(v1), store.find(TenantId.DEFAULT, ALICE), "a refusal changes nothing");

    TotpCredentialRecord v2 = store.advanceLastStep(v1, STEP + 1, T0.plusSeconds(31))
        .getOrThrow();
    assertEquals(STEP + 1, v2.lastAcceptedStep());
    assertEquals(2L, v2.version());
    assertEquals(v0.sealed(), v2.sealed());
    assertEquals(v0.createdAt(), v2.createdAt());
  }

  /** Of concurrent checks of the same code exactly one stores its step. */
  @Test
  @DisplayName("concurrent checks of the same code: exactly one stores its step")
  default void concurrentChecksOfTheSameCodeSucceedOnce() throws Exception {
    TotpCredentialStore store = newStore();
    TotpCredentialRecord v0 = stored(store, activated(TenantId.DEFAULT, ALICE, "e1"));
    List<Result<TotpCredentialRecord, TotpStoreRefusal>> results = ContractRace.run(RACE_THREADS,
        i -> () -> store.advanceLastStep(v0, STEP, T0));
    assertEquals(1, results.stream().filter(Result::isSuccess).count(),
        "exactly one check of the code wins");
    results.stream().filter(Result::isFailure)
        .forEach(result -> refusal(result, TotpStoreRefusal.Stale.class));
    TotpCredentialRecord stored = store.find(TenantId.DEFAULT, ALICE).orElseThrow();
    assertEquals(STEP, stored.lastAcceptedStep());
    assertEquals(1L, stored.version(), "the version moved on exactly once");
  }

  /** Of concurrent checks of different codes of one version exactly one wins. */
  @Test
  @DisplayName("concurrent checks of different steps against one version: exactly one wins")
  default void concurrentChecksOfDifferentStepsSucceedOnce() throws Exception {
    TotpCredentialStore store = newStore();
    TotpCredentialRecord v0 = stored(store, activated(TenantId.DEFAULT, ALICE, "e1"));
    List<Result<TotpCredentialRecord, TotpStoreRefusal>> results = ContractRace.run(RACE_THREADS,
        i -> () -> store.advanceLastStep(v0, STEP + i, T0));
    List<TotpCredentialRecord> winners = results.stream().filter(Result::isSuccess)
        .map(Result::getOrThrow).toList();
    assertEquals(1, winners.size(), "exactly one step is stored");
    assertEquals(Optional.of(winners.getFirst()), store.find(TenantId.DEFAULT, ALICE));
  }

  /** A re-seal after a key rotation is compare-and-set as well. */
  @Test
  @DisplayName("reseal replaces the sealed secret by compare-and-set and keeps the step")
  default void resealIsCompareAndSet() {
    TotpCredentialStore store = newStore();
    refusal(store.reseal(activated(TenantId.DEFAULT, ALICE, "e1"),
        activated(TenantId.DEFAULT, ALICE, "e1").sealed()), TotpStoreRefusal.NotFound.class);
    TotpCredentialRecord v0 = stored(store, activated(TenantId.DEFAULT, ALICE, "e1"));
    TotpCredentialRecord v1 = store.advanceLastStep(v0, STEP, T0).getOrThrow();
    EncryptedSecret resealed = new EncryptedSecret("contract-key-2",
        new byte[AesGcmTotpSecretCipher.NONCE_BYTES], new byte[36]);
    refusal(store.reseal(v0, resealed), TotpStoreRefusal.Stale.class);
    TotpCredentialRecord v2 = store.reseal(v1, resealed).getOrThrow();
    assertEquals(resealed, v2.sealed());
    assertEquals(STEP, v2.lastAcceptedStep());
    assertEquals(2L, v2.version());
    assertEquals(Optional.of(v2), store.find(TenantId.DEFAULT, ALICE));
    refusal(store.reseal(activated(TenantId.DEFAULT, ALICE, "e9").withAcceptedStep(1, T0)
        .withAcceptedStep(2, T0), resealed), TotpStoreRefusal.Stale.class);
  }

  /** Removal deletes the credential; afterwards nothing advances it. */
  @Test
  @DisplayName("remove deletes the credential")
  default void removeDeletes() {
    TotpCredentialStore store = newStore();
    TotpCredentialRecord v0 = stored(store, activated(TenantId.DEFAULT, ALICE, "e1"));
    stored(store, activated(TenantId.DEFAULT, BOB, "e1"));
    assertTrue(store.remove(TenantId.DEFAULT, ALICE));
    assertFalse(store.remove(TenantId.DEFAULT, ALICE));
    assertEquals(Optional.empty(), store.find(TenantId.DEFAULT, ALICE));
    refusal(store.advanceLastStep(v0, STEP, T0), TotpStoreRefusal.NotFound.class);
    assertTrue(store.find(TenantId.DEFAULT, BOB).isPresent(), "another account is untouched");
    stored(store, activated(TenantId.DEFAULT, ALICE, "e1"));
  }

  /**
   * Every removal raises the removal epoch, also one that finds nothing, and a conditional
   * activation is refused once the epoch moved on (RF09).
   */
  @Test
  @DisplayName("a removal since the epoch was read refuses a conditional activation (RF09)")
  default void removalRefusesConditionalActivation() {
    TotpCredentialStore store = newStore();
    long first = store.removalEpoch();
    TotpCredentialRecord alice = store.activateIfNotRemovedSince(
        activated(TenantId.DEFAULT, ALICE, "e1"), first).getOrThrow();
    assertEquals(first, store.removalEpoch(), "an activation does not raise the epoch");
    assertEquals(Optional.of(alice), store.find(TenantId.DEFAULT, ALICE));

    long beforeReset = store.removalEpoch();
    assertTrue(store.remove(TenantId.DEFAULT, ALICE));
    assertNotEquals(beforeReset, store.removalEpoch(), "a removal raises the epoch");
    refusal(store.activateIfNotRemovedSince(activated(TenantId.DEFAULT, ALICE, "e2"),
        beforeReset), TotpStoreRefusal.Stale.class);
    assertEquals(Optional.empty(), store.find(TenantId.DEFAULT, ALICE),
        "the refused activation stored nothing");

    long beforeMiss = store.removalEpoch();
    assertFalse(store.remove(TenantId.DEFAULT, BOB));
    refusal(store.activateIfNotRemovedSince(activated(TenantId.DEFAULT, BOB, "e1"), beforeMiss),
        TotpStoreRefusal.Stale.class);
    assertEquals(Optional.empty(), store.find(TenantId.DEFAULT, BOB),
        "a removal that found nothing raises the epoch as well");

    TotpCredentialRecord again = store.activateIfNotRemovedSince(
        activated(TenantId.DEFAULT, ALICE, "e2"), store.removalEpoch()).getOrThrow();
    assertEquals(Optional.of(again), store.find(TenantId.DEFAULT, ALICE),
        "an epoch read after the removal activates");
    refusal(store.activateIfNotRemovedSince(activated(TenantId.DEFAULT, ALICE, "e2"),
        store.removalEpoch()), TotpStoreRefusal.Duplicate.class);
    assertThrows(IllegalArgumentException.class, () -> store.activateIfNotRemovedSince(
            activated(TenantId.DEFAULT, BOB, "e2").withAcceptedStep(1, T0), store.removalEpoch()),
        "only version 0 is activated");
  }

  /**
   * A conditional activation racing removals of the account never outlives them: the check of
   * the epoch and the write are one atomic step (RF09).
   *
   * @throws Exception when a racing call failed
   */
  @Test
  @DisplayName("a conditional activation racing a removal never leaves a credential (RF09)")
  default void conditionalActivationRacingRemovalLeavesNothing() throws Exception {
    TotpCredentialStore store = newStore();
    for (int round = 0; round < 8; round++) {
      SubjectId account = SubjectId.of("race-" + round);
      TotpCredentialRecord record = activated(TenantId.DEFAULT, account, "e" + round);
      long epoch = store.removalEpoch();
      ContractRace.<Object>run(8, i -> i == 0
          ? () -> store.activateIfNotRemovedSince(record, epoch)
          : () -> store.remove(TenantId.DEFAULT, account));
      assertEquals(Optional.empty(), store.find(TenantId.DEFAULT, account),
          "round " + round + ": the credential outlived a removal that ran after the epoch read");
    }
  }

  /** A full store refuses a new account and changes nothing. */
  @Test
  @DisplayName("a full store refuses a new account and displaces nothing; a re-enrolment still works")
  default void fullStoreRefuses() {
    TotpCredentialStore store = StoreBound.requireBounded(newBoundedStore(1));
    TotpCredentialRecord alice = stored(store, activated(TenantId.DEFAULT, ALICE, "e1"));
    TotpStoreRefusal.CapacityExceeded full = refusal(
        store.activate(activated(TenantId.DEFAULT, BOB, "e1")),
        TotpStoreRefusal.CapacityExceeded.class);
    assertTrue(full.code().endsWith(CapacityBound.CAPACITY_EXCEEDED_SUFFIX), full.code());
    assertEquals(Optional.of(alice), store.find(TenantId.DEFAULT, ALICE));
    assertEquals(Optional.empty(), store.find(TenantId.DEFAULT, BOB));
    TotpCredentialRecord replaced = stored(store, activated(TenantId.DEFAULT, ALICE, "e2"));
    assertEquals(Optional.of(replaced), store.find(TenantId.DEFAULT, ALICE));
  }

  /** Credentials and their replay barrier survive a restart. */
  @Test
  @DisplayName("credentials, the last accepted step and the version survive a restart")
  default void credentialsSurviveRestart() {
    TotpCredentialStore store = newStore();
    TotpCredentialRecord v0 = stored(store, activated(TenantId.DEFAULT, ALICE, "e1"));
    TotpCredentialRecord v1 = store.advanceLastStep(v0, STEP, T0.plusSeconds(3)).getOrThrow();
    TotpCredentialRecord bob = stored(store, activated(OTHER_TENANT, BOB, "e7"));
    TotpCredentialStore restarted =
        StoreRestart.requireRestarted(store, reopen(store), processScoped());
    assertEquals(Optional.of(v1), restarted.find(TenantId.DEFAULT, ALICE));
    assertEquals(Optional.of(bob), restarted.find(OTHER_TENANT, BOB));
    refusal(restarted.advanceLastStep(v1, STEP, T0), TotpStoreRefusal.StepNotAdvanced.class);
    refusal(restarted.advanceLastStep(v0, STEP + 1, T0), TotpStoreRefusal.Stale.class);
    refusal(restarted.activate(v0), TotpStoreRefusal.Duplicate.class);
    TotpCredentialRecord v2 = restarted.advanceLastStep(v1, STEP + 1, T0).getOrThrow();
    assertEquals(Optional.of(v2), restarted.find(TenantId.DEFAULT, ALICE));
  }

  /**
   * The store keeps the sealed secret exactly; a sealed secret copied into the record of another
   * account is stored, but does not open there - before and after a restart.
   */
  @Test
  @DisplayName("a sealed secret opens for its own account only, also after a restart")
  default void foreignAccountDoesNotDecrypt() {
    TotpSecretCipher cipher = newCipher();
    byte[] secret = TotpSecrets.generate(TotpAlgorithm.SHA1, new SecureRandom());
    TotpCredentialId enrolment = new TotpCredentialId("e1");
    EncryptedSecret sealed = cipher.seal(secret,
        TotpCredentialRecord.associatedData(TenantId.DEFAULT, ALICE, enrolment)).getOrThrow();
    TotpCredentialStore store = newStore();
    stored(store, TotpCredentialRecord.activated(TenantId.DEFAULT, ALICE, enrolment,
        TotpParameters.DEFAULT, sealed, TotpVerifier.NO_ACCEPTED_STEP, T0));
    stored(store, TotpCredentialRecord.activated(TenantId.DEFAULT, BOB, enrolment,
        TotpParameters.DEFAULT, sealed, TotpVerifier.NO_ACCEPTED_STEP, T0));
    stored(store, TotpCredentialRecord.activated(OTHER_TENANT, ALICE, enrolment,
        TotpParameters.DEFAULT, sealed, TotpVerifier.NO_ACCEPTED_STEP, T0));

    assertOpensForItsOwnAccountOnly(store, cipher, secret);
    assertOpensForItsOwnAccountOnly(
        StoreRestart.requireRestarted(store, reopen(store), processScoped()), cipher, secret);
  }

  /**
   * Checks that the secret of alice in the default tenant opens with her record and that the
   * copies in the records of bob and of alice in {@link #OTHER_TENANT} do not.
   *
   * @param store  the store holding the three records
   * @param cipher the cipher that sealed the secret
   * @param secret the plaintext secret
   */
  default void assertOpensForItsOwnAccountOnly(TotpCredentialStore store, TotpSecretCipher cipher,
                                               byte[] secret) {
    TotpCredentialRecord alice = store.find(TenantId.DEFAULT, ALICE).orElseThrow();
    assertArrayEquals(secret, cipher.open(alice.sealed(), alice.associatedData()).getOrThrow());
    TotpCredentialRecord bob = store.find(TenantId.DEFAULT, BOB).orElseThrow();
    assertEquals(TotpCipherFailure.UNAUTHENTIC, cipher.open(bob.sealed(), bob.associatedData())
        .fold(opened -> null, failure -> failure), "another account");
    TotpCredentialRecord otherTenant = store.find(OTHER_TENANT, ALICE).orElseThrow();
    assertEquals(TotpCipherFailure.UNAUTHENTIC, cipher.open(otherTenant.sealed(),
        otherTenant.associatedData()).fold(opened -> null, failure -> failure),
        "the same account name in another tenant");
  }

  /**
   * Fails unless the record {@code find} returns for the account names exactly that tenant and
   * account (SC056).
   *
   * @param store   the store
   * @param tenant  the tenant asked for
   * @param subject the account asked for
   */
  default void assertNamesTheAccount(TotpCredentialStore store, TenantId tenant,
                                     SubjectId subject) {
    TotpCredentialRecord found = store.find(tenant, subject).orElseThrow();
    assertEquals(tenant, found.tenant(), "find returned a record of another tenant");
    assertEquals(subject, found.subject(), "find returned a record of another account");
  }

  /**
   * A value of another account placed under the key of an account is damage (SC056, CWE-345): a
   * whole record of alice under bob's key would open with alice's own associated data and accept
   * the codes of alice's app as bob's second factor. {@code find} must not return it - neither as
   * alice's record nor as empty, which would let bob enrol anew over the damage - but fail with an
   * {@link IllegalStateException}, and alice's own slot keeps working. Runs where the binding
   * implements {@link #plantForeignValue}.
   */
  @Test
  @DisplayName("a value of another account under an account's key is not returned (SC056)")
  default void foreignValueUnderAnotherKeyIsNotReturned() {
    TotpCredentialStore store = newStore();
    TotpCredentialRecord alice = stored(store, activated(TenantId.DEFAULT, ALICE, "e1"));
    stored(store, activated(TenantId.DEFAULT, BOB, "e2"));
    assumeTrue(plantForeignValue(store, TenantId.DEFAULT, ALICE, BOB),
        "the binding cannot place a value under a foreign key");
    assertThrows(IllegalStateException.class, () -> store.find(TenantId.DEFAULT, BOB),
        "a record of alice under bob's key must not be returned");
    assertEquals(Optional.of(alice), store.find(TenantId.DEFAULT, ALICE),
        "alice's own slot is unaffected");
    TotpCredentialRecord advanced = store.advanceLastStep(alice, STEP, T0).getOrThrow();
    assertEquals(Optional.of(advanced), store.find(TenantId.DEFAULT, ALICE));
    assertThrows(IllegalStateException.class, () -> store.find(TenantId.DEFAULT, BOB),
        "the copy under bob's key stays refused");
  }

  /** Neither the secret nor the sealed bytes appear in {@code toString}. */
  @Test
  @DisplayName("toString of the store and of its records carries no secret")
  default void toStringCarriesNoSecret() {
    TotpSecretCipher cipher = newCipher();
    byte[] secret = TotpSecrets.generate(TotpAlgorithm.SHA1, new SecureRandom());
    TotpCredentialId enrolment = new TotpCredentialId("e1");
    EncryptedSecret sealed = cipher.seal(secret,
        TotpCredentialRecord.associatedData(TenantId.DEFAULT, ALICE, enrolment)).getOrThrow();
    TotpCredentialStore store = newStore();
    stored(store, TotpCredentialRecord.activated(TenantId.DEFAULT, ALICE, enrolment,
        TotpParameters.DEFAULT, sealed, TotpVerifier.NO_ACCEPTED_STEP, T0));
    TotpCredentialRecord found = store.find(TenantId.DEFAULT, ALICE).orElseThrow();
    List<String> forbidden = List.of(
        new String(TotpSecrets.toBase32(secret)),
        Base64.getEncoder().encodeToString(secret),
        HexFormat.of().formatHex(secret),
        Arrays.toString(secret),
        Base64.getEncoder().encodeToString(sealed.ciphertext()),
        Base64.getUrlEncoder().withoutPadding().encodeToString(sealed.ciphertext()),
        HexFormat.of().formatHex(sealed.ciphertext()),
        Arrays.toString(sealed.ciphertext()));
    for (String text : List.of(found.toString(), found.sealed().toString(), store.toString(),
        String.valueOf(store.find(TenantId.DEFAULT, ALICE)))) {
      for (String secretForm : forbidden) {
        assertFalse(text.toLowerCase(Locale.ROOT).contains(secretForm.toLowerCase(Locale.ROOT)),
            () -> "toString leaks the secret: " + text);
      }
    }
  }
}
