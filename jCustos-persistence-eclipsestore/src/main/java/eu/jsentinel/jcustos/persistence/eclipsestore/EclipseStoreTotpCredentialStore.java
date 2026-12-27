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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.totp.EncryptedSecret;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.TotpStoreRefusal;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosRoot.TotpAccountKey;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.time.Instant;
import java.util.Optional;
import java.util.function.Function;

import static java.util.Objects.requireNonNull;

/**
 * Eclipse-Store-backed {@link TotpCredentialStore} (00.86.00, T2) over
 * {@code Tables.totpCredentials}: one slot per account, written as a whole by every change, so a
 * check writes a constant amount. Every write runs under the storage's write lock and is stored
 * in one transaction before the lock is released; the compare-and-set therefore holds across
 * concurrent callers and survives a restart. The removal epoch lives in the storage as working
 * state, read and raised under the same lock, so that every store obtained from one storage shares
 * it; it starts again at 0 after a restart, which is enough to order a removal against a
 * confirmation of the running process. Bounded by the storage's bound of entries per store.
 */
final class EclipseStoreTotpCredentialStore implements TotpCredentialStore {

  /** Diagnostic namespace of the capacity code. */
  static final String CAPACITY_NAMESPACE = "persistence/totp-credential-store";

  private final EclipseStoreJCustosStorage storage;

  EclipseStoreTotpCredentialStore(EclipseStoreJCustosStorage storage) {
    this.storage = storage;
  }

  private static TotpAccountKey key(TenantId tenant, SubjectId subject) {
    return new TotpAccountKey(requireNonNull(tenant, "tenant").value(),
        requireNonNull(subject, "subject").value());
  }

  private StoredTable<TotpAccountKey, StoredTotpCredential> table() {
    return storage.tables().totpCredentials;
  }

  @Override
  public Optional<TotpCredentialRecord> find(TenantId tenant, SubjectId subject) {
    TotpAccountKey key = key(tenant, subject);
    return storage.read(() -> Optional.ofNullable(table().get(key))
        .map(StoredTotpCredential::toRecord));
  }

  @Override
  public Result<TotpCredentialRecord, TotpStoreRefusal> activate(TotpCredentialRecord record) {
    return activate(record, false, 0L);
  }

  @Override
  public long removalEpoch() {
    return storage.read(storage::totpRemovalEpoch);
  }

  @Override
  public Result<TotpCredentialRecord, TotpStoreRefusal> activateIfNotRemovedSince(
      TotpCredentialRecord record, long removalEpoch) {
    return activate(record, true, removalEpoch);
  }

  private Result<TotpCredentialRecord, TotpStoreRefusal> activate(TotpCredentialRecord record,
                                                                  boolean conditional,
                                                                  long expectedEpoch) {
    requireNonNull(record, "record");
    if (record.version() != 0) {
      throw new IllegalArgumentException("an activated credential has version 0");
    }
    TotpAccountKey key = key(record.tenant(), record.subject());
    StoredTotpCredential stored = StoredTotpCredential.of(record);
    return storage.write(() -> {
      if (conditional && storage.totpRemovalEpoch() != expectedEpoch) {
        return Result.failure(new TotpStoreRefusal.Stale());
      }
      StoredTotpCredential current = table().get(key);
      if (current != null && current.toRecord().sameCredential(record)) {
        return Result.failure(new TotpStoreRefusal.Duplicate());
      }
      if (current == null && table().size() >= storage.maxEntries()) {
        return Result.failure(new TotpStoreRefusal.CapacityExceeded(
            CapacityBound.capacityExceededCode(CAPACITY_NAMESPACE)));
      }
      table().put(key, stored);
      return Result.success(record);
    });
  }

  @Override
  public Result<TotpCredentialRecord, TotpStoreRefusal> advanceLastStep(
      TotpCredentialRecord expected, long step, Instant usedAt) {
    requireNonNull(expected, "expected");
    requireNonNull(usedAt, "usedAt");
    return compareAndSet(expected, current -> {
      if (step <= current.lastAcceptedStep()) {
        return Result.failure(new TotpStoreRefusal.StepNotAdvanced());
      }
      return Result.success(current.withAcceptedStep(step, usedAt));
    });
  }

  @Override
  public Result<TotpCredentialRecord, TotpStoreRefusal> reseal(TotpCredentialRecord expected,
                                                               EncryptedSecret resealed) {
    requireNonNull(expected, "expected");
    requireNonNull(resealed, "resealed");
    return compareAndSet(expected, current -> Result.success(current.withSealed(resealed)));
  }

  @Override
  public boolean remove(TenantId tenant, SubjectId subject) {
    TotpAccountKey key = key(tenant, subject);
    return storage.writeRestriction(() -> {
      storage.raiseTotpRemovalEpoch();
      return table().remove(key) != null;
    });
  }

  @Override
  public String toString() {
    return "EclipseStoreTotpCredentialStore[size=" + storage.read(() -> table().size()) + "]";
  }

  private Result<TotpCredentialRecord, TotpStoreRefusal> compareAndSet(
      TotpCredentialRecord expected,
      Function<TotpCredentialRecord, Result<TotpCredentialRecord, TotpStoreRefusal>> successor) {
    TotpAccountKey key = key(expected.tenant(), expected.subject());
    return storage.write(() -> {
      StoredTotpCredential stored = table().get(key);
      if (stored == null) {
        return Result.failure(new TotpStoreRefusal.NotFound());
      }
      TotpCredentialRecord current = stored.toRecord();
      if (!current.sameCredential(expected) || current.version() != expected.version()) {
        return Result.failure(new TotpStoreRefusal.Stale());
      }
      return successor.apply(current)
          .peek(updated -> table().put(key, StoredTotpCredential.of(updated)));
    });
  }
}
