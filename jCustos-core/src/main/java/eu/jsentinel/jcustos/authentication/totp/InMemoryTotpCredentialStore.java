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
package eu.jsentinel.jcustos.authentication.totp;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

/**
 * In-memory {@link TotpCredentialStore} (00.86.00, T2): one lock per store, bounded to a number
 * of accounts (CWE-770). Every operation runs under the lock, so the replacement of
 * {@link #activate}, the removal-epoch check of {@link #activateIfNotRemovedSince} and the
 * compare-and-set of {@link #advanceLastStep} and {@link #reseal} are atomic. The removal epoch is
 * one counter for the store, held in memory. The records live as long as the process; an
 * application that restarts needs a persistent store, or every account has to enrol again.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class InMemoryTotpCredentialStore implements TotpCredentialStore {

  /** Diagnostic namespace of the capacity code. */
  public static final String CAPACITY_NAMESPACE = "totp/credential-store";

  private final Map<AccountKey, TotpCredentialRecord> records = new HashMap<>();
  private final int maxEntries;
  private long removalEpoch;

  /** Bounded to {@link CapacityBound#DEFAULT_MAX_ENTRIES} accounts. */
  public InMemoryTotpCredentialStore() {
    this(CapacityBound.DEFAULT_MAX_ENTRIES);
  }

  /**
   * @param maxEntries upper bound on the stored accounts; at least 1
   */
  public InMemoryTotpCredentialStore(int maxEntries) {
    this.maxEntries = CapacityBound.requirePositiveCapacity(maxEntries);
  }

  /**
   * {@inheritDoc}
   *
   * <p>The key is built from the record when it is stored, so a record of another account cannot
   * get here; the check is kept as the pattern for stores of one's own (SC056).</p>
   */
  @Override
  public synchronized Optional<TotpCredentialRecord> find(TenantId tenant, SubjectId subject) {
    TotpCredentialRecord found = records.get(new AccountKey(tenant, subject));
    if (found != null && (!found.tenant().equals(tenant) || !found.subject().equals(subject))) {
      throw new IllegalStateException(IDENTITY_MISMATCH_CODE
          + ": a stored TOTP credential names another account");
    }
    return Optional.ofNullable(found);
  }

  @Override
  public synchronized Result<TotpCredentialRecord, TotpStoreRefusal> activate(
      TotpCredentialRecord record) {
    return activateIfNotRemovedSince(record, removalEpoch);
  }

  @Override
  public synchronized long removalEpoch() {
    return removalEpoch;
  }

  @Override
  public synchronized Result<TotpCredentialRecord, TotpStoreRefusal> activateIfNotRemovedSince(
      TotpCredentialRecord record, long expectedEpoch) {
    Objects.requireNonNull(record, "record");
    if (record.version() != 0) {
      throw new IllegalArgumentException("an activated credential has version 0");
    }
    if (expectedEpoch != removalEpoch) {
      return Result.failure(new TotpStoreRefusal.Stale());
    }
    AccountKey account = new AccountKey(record.tenant(), record.subject());
    TotpCredentialRecord current = records.get(account);
    if (current != null && current.sameCredential(record)) {
      return Result.failure(new TotpStoreRefusal.Duplicate());
    }
    if (current == null && records.size() >= maxEntries) {
      return Result.failure(new TotpStoreRefusal.CapacityExceeded(
          CapacityBound.capacityExceededCode(CAPACITY_NAMESPACE)));
    }
    records.put(account, record);
    return Result.success(record);
  }

  @Override
  public synchronized Result<TotpCredentialRecord, TotpStoreRefusal> advanceLastStep(
      TotpCredentialRecord expected, long step, Instant usedAt) {
    Objects.requireNonNull(expected, "expected");
    Objects.requireNonNull(usedAt, "usedAt");
    return compareAndSet(expected, current -> {
      if (step <= current.lastAcceptedStep()) {
        return Result.failure(new TotpStoreRefusal.StepNotAdvanced());
      }
      return Result.success(current.withAcceptedStep(step, usedAt));
    });
  }

  @Override
  public synchronized Result<TotpCredentialRecord, TotpStoreRefusal> reseal(
      TotpCredentialRecord expected, EncryptedSecret resealed) {
    Objects.requireNonNull(expected, "expected");
    Objects.requireNonNull(resealed, "resealed");
    return compareAndSet(expected, current -> Result.success(current.withSealed(resealed)));
  }

  @Override
  public synchronized boolean remove(TenantId tenant, SubjectId subject) {
    AccountKey account = new AccountKey(tenant, subject);
    removalEpoch++;
    return records.remove(account) != null;
  }

  /**
   * Number of stored credentials.
   *
   * @return the number of accounts with a credential
   */
  public synchronized int size() {
    return records.size();
  }

  @Override
  public synchronized String toString() {
    return "InMemoryTotpCredentialStore[size=" + records.size() + ", maxEntries=" + maxEntries
        + "]";
  }

  /** Caller holds the lock. */
  private Result<TotpCredentialRecord, TotpStoreRefusal> compareAndSet(
      TotpCredentialRecord expected,
      Function<TotpCredentialRecord, Result<TotpCredentialRecord, TotpStoreRefusal>> successor) {
    AccountKey account = new AccountKey(expected.tenant(), expected.subject());
    TotpCredentialRecord current = records.get(account);
    if (current == null) {
      return Result.failure(new TotpStoreRefusal.NotFound());
    }
    if (!current.sameCredential(expected) || current.version() != expected.version()) {
      return Result.failure(new TotpStoreRefusal.Stale());
    }
    Result<TotpCredentialRecord, TotpStoreRefusal> next = successor.apply(current);
    return next.peek(updated -> records.put(account, updated));
  }

  private record AccountKey(TenantId tenant, SubjectId subject) {
    AccountKey {
      Objects.requireNonNull(tenant, "tenant");
      Objects.requireNonNull(subject, "subject");
    }
  }
}
