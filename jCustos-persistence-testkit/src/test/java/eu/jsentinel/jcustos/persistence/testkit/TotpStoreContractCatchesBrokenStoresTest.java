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
import eu.jsentinel.jcustos.authentication.totp.EncryptedSecret;
import eu.jsentinel.jcustos.authentication.totp.InMemoryTotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.TotpStoreRefusal;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Proves that {@link TotpCredentialStoreContract} recognises broken stores (T2): a store that
 * reads, compares and writes in separate steps, a store that ignores the enrolment in its
 * compare-and-set, a store that lets the step go back, a store that re-activates the active
 * enrolment, a store whose {@code toString} prints its records with their sealed bytes, and two
 * stores whose removal epoch does not hold (RF09): one raises it only when a removal found a
 * credential, one checks it and writes in two steps; and a store that returns the record of
 * another account placed under an account's key (SC056). Each
 * passes the tests that do not concern its defect; the test aimed at the defect must fail.
 */
@DisplayName("T2 - the TotpCredentialStore contract catches broken stores")
class TotpStoreContractCatchesBrokenStoresTest {

  /** Long enough that every racing caller passes the comparison before the first one writes. */
  private static final long GAP_MILLIS = 50;

  @Test
  @DisplayName("a store that compares and writes in two steps fails the race of one code")
  void twoStepCompareAndSetFailsTheRace() {
    TotpCredentialStoreContract contract = () -> new LooseStore(Defect.SLOW_COMPARE_AND_SET);
    assertThrows(AssertionError.class, contract::concurrentChecksOfTheSameCodeSucceedOnce);
    assertThrows(AssertionError.class, contract::concurrentChecksOfDifferentStepsSucceedOnce);
  }

  @Test
  @DisplayName("a store that ignores the enrolment in its compare-and-set fails the replacement test")
  void enrolmentBlindCompareAndSetFails() {
    TotpCredentialStoreContract contract = () -> new LooseStore(Defect.IGNORE_ENROLMENT);
    assertThrows(AssertionError.class, contract::activateReplacesOlderEnrolment);
  }

  @Test
  @DisplayName("a store that lets the step go back fails the compare-and-set test")
  void backwardStepFails() {
    TotpCredentialStoreContract contract = () -> new LooseStore(Defect.STEP_BACKWARDS);
    assertThrows(Throwable.class, contract::advanceIsCompareAndSet);
  }

  @Test
  @DisplayName("a store that activates the active enrolment again fails the duplicate test")
  void reactivationFails() {
    TotpCredentialStoreContract contract = () -> new LooseStore(Defect.REACTIVATE);
    assertThrows(AssertionError.class, contract::activateSameEnrolmentIsRefused);
  }

  @Test
  @DisplayName("a store whose toString prints its records with their sealed bytes fails")
  void leakingToStringFails() {
    TotpCredentialStoreContract contract = () -> new LooseStore(Defect.LEAKING_TO_STRING);
    assertThrows(AssertionError.class, contract::toStringCarriesNoSecret);
  }

  @Test
  @DisplayName("a store whose removal raises the epoch only on a hit fails (RF09)")
  void epochOnlyOnHitFails() {
    TotpCredentialStoreContract contract = () -> new LooseStore(Defect.EPOCH_ONLY_ON_HIT);
    assertThrows(AssertionError.class, contract::removalRefusesConditionalActivation);
  }

  @Test
  @DisplayName("a store that checks the epoch, then writes, fails the removal race (RF09)")
  void twoStepEpochCheckFails() {
    TotpCredentialStoreContract contract = () -> new LooseStore(Defect.EPOCH_CHECK_THEN_WRITE);
    contract.removalRefusesConditionalActivation();
    assertThrows(AssertionError.class, contract::conditionalActivationRacingRemovalLeavesNothing);
  }

  @Test
  @DisplayName("a store that returns a value of another account under an account's key fails (SC056)")
  void foreignValueUnderAnotherKeyFails() {
    TotpCredentialStoreContract contract = new TotpCredentialStoreContract() {
      @Override
      public TotpCredentialStore newStore() {
        return new LooseStore(Defect.NONE);
      }

      @Override
      public boolean plantForeignValue(TotpCredentialStore store, TenantId tenant,
                                       SubjectId from, SubjectId to) {
        LooseStore loose = (LooseStore) store;
        loose.records.put(LooseStore.key(tenant, to),
            loose.records.get(LooseStore.key(tenant, from)));
        return true;
      }
    };
    assertThrows(AssertionError.class, contract::foreignValueUnderAnotherKeyIsNotReturned);
  }

  @Test
  @DisplayName("a correct store passes the tests the broken ones fail")
  void correctStorePasses() throws Exception {
    TotpCredentialStoreContract contract = InMemoryTotpCredentialStore::new;
    contract.concurrentChecksOfTheSameCodeSucceedOnce();
    contract.activateReplacesOlderEnrolment();
    contract.advanceIsCompareAndSet();
    contract.activateSameEnrolmentIsRefused();
    contract.toStringCarriesNoSecret();
    contract.removalRefusesConditionalActivation();
    contract.conditionalActivationRacingRemovalLeavesNothing();
  }

  private enum Defect {
    SLOW_COMPARE_AND_SET, IGNORE_ENROLMENT, STEP_BACKWARDS, REACTIVATE, LEAKING_TO_STRING,
    EPOCH_ONLY_ON_HIT, EPOCH_CHECK_THEN_WRITE,
    /** No defect of its own; it does not compare the key with the value it returns (SC056). */
    NONE
  }

  /** A store with one defect; otherwise it follows the contract sequentially. */
  private static final class LooseStore implements TotpCredentialStore {

    private final Map<String, TotpCredentialRecord> records = new ConcurrentHashMap<>();
    private final AtomicLong removalEpoch = new AtomicLong();
    private final Defect defect;

    LooseStore(Defect defect) {
      this.defect = defect;
    }

    private static String key(TenantId tenant, SubjectId subject) {
      return tenant.value() + "\u0000" + subject.value();
    }

    @Override
    public Optional<TotpCredentialRecord> find(TenantId tenant, SubjectId subject) {
      return Optional.ofNullable(records.get(key(tenant, subject)));
    }

    @Override
    public Result<TotpCredentialRecord, TotpStoreRefusal> activate(TotpCredentialRecord record) {
      if (record.version() != 0) {
        throw new IllegalArgumentException("version 0 only");
      }
      TotpCredentialRecord current = records.get(key(record.tenant(), record.subject()));
      if (defect != Defect.REACTIVATE && current != null && current.sameCredential(record)) {
        return Result.failure(new TotpStoreRefusal.Duplicate());
      }
      records.put(key(record.tenant(), record.subject()), record);
      return Result.success(record);
    }

    @Override
    public long removalEpoch() {
      return removalEpoch.get();
    }

    @Override
    public Result<TotpCredentialRecord, TotpStoreRefusal> activateIfNotRemovedSince(
        TotpCredentialRecord record, long expectedEpoch) {
      if (record.version() != 0) {
        throw new IllegalArgumentException("version 0 only");
      }
      if (removalEpoch.get() != expectedEpoch) {
        return Result.failure(new TotpStoreRefusal.Stale());
      }
      if (defect == Defect.EPOCH_CHECK_THEN_WRITE) {
        pause();
      }
      return activate(record);
    }

    @Override
    public Result<TotpCredentialRecord, TotpStoreRefusal> advanceLastStep(
        TotpCredentialRecord expected, long step, Instant usedAt) {
      String key = key(expected.tenant(), expected.subject());
      TotpCredentialRecord current = records.get(key);
      if (current == null) {
        return Result.failure(new TotpStoreRefusal.NotFound());
      }
      boolean sameEnrolment = defect == Defect.IGNORE_ENROLMENT || current.sameCredential(expected);
      if (!sameEnrolment || current.version() != expected.version()) {
        return Result.failure(new TotpStoreRefusal.Stale());
      }
      if (defect == Defect.SLOW_COMPARE_AND_SET) {
        pause();
      }
      TotpCredentialRecord next;
      if (step <= current.lastAcceptedStep()) {
        if (defect != Defect.STEP_BACKWARDS) {
          return Result.failure(new TotpStoreRefusal.StepNotAdvanced());
        }
        next = new TotpCredentialRecord(current.tenant(), current.subject(),
            current.credentialId(), current.algorithm(), current.digits(), current.period(),
            current.sealed(), step, current.createdAt(), Optional.of(usedAt),
            current.version() + 1);
      } else {
        next = current.withAcceptedStep(step, usedAt);
      }
      records.put(key, next);
      return Result.success(next);
    }

    @Override
    public Result<TotpCredentialRecord, TotpStoreRefusal> reseal(TotpCredentialRecord expected,
                                                                 EncryptedSecret resealed) {
      String key = key(expected.tenant(), expected.subject());
      TotpCredentialRecord current = records.get(key);
      if (current == null) {
        return Result.failure(new TotpStoreRefusal.NotFound());
      }
      if (!current.sameCredential(expected) || current.version() != expected.version()) {
        return Result.failure(new TotpStoreRefusal.Stale());
      }
      TotpCredentialRecord next = current.withSealed(resealed);
      records.put(key, next);
      return Result.success(next);
    }

    @Override
    public boolean remove(TenantId tenant, SubjectId subject) {
      boolean removed = records.remove(key(tenant, subject)) != null;
      if (removed || defect != Defect.EPOCH_ONLY_ON_HIT) {
        removalEpoch.incrementAndGet();
      }
      return removed;
    }

    @Override
    public String toString() {
      if (defect == Defect.LEAKING_TO_STRING) {
        StringBuilder text = new StringBuilder("LooseStore");
        records.values().forEach(record -> text.append(' ')
            .append(java.util.Arrays.toString(record.sealed().ciphertext())));
        return text.toString();
      }
      return "LooseStore[" + records.size() + "]";
    }

    private static void pause() {
      try {
        Thread.sleep(GAP_MILLIS);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
      }
    }
  }
}
