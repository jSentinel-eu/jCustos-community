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
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * In-memory {@link WebAuthnCredentialStore} (00.86.00, S2b): one lock per store, a bound on the
 * keys in total and per account (CWE-770).
 *
 * <p>Every operation runs under the store's lock, so the duplicate check and the insert of
 * {@link #add}, the compare-and-set of {@link #update} and the count and removal of
 * {@link #remove} are each one atomic step, as are the epoch check and the insert of
 * {@link #addIfNotRemovedSince} (SC048).</p>
 *
 * <p>The keys live as long as the process: a restart loses every registration. That is fit for
 * tests, demos and as the reference of the contract, not for production; the DX bootstrap
 * reports it as {@code webauthn/in-memory-store} (Architecture 2.4).</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class InMemoryWebAuthnCredentialStore implements WebAuthnCredentialStore {

  /** Default bound on the keys of one account at one RP ID. */
  public static final int DEFAULT_MAX_KEYS_PER_ACCOUNT = 32;
  /** Diagnostic namespace of the store-wide capacity code. */
  public static final String CAPACITY_NAMESPACE = "webauthn/credential-store";
  /** Diagnostic namespace of the per-account capacity code. */
  public static final String ACCOUNT_CAPACITY_NAMESPACE = "webauthn/credential-store-account";

  private final Map<KeyId, WebAuthnCredentialRecord> records = new HashMap<>();
  /** Account to its credential ids, in registration order. */
  private final Map<AccountKey, Set<CredentialId>> byAccount = new HashMap<>();
  private final int maxEntries;
  private final int maxKeysPerAccount;
  /** SC048: raised by every {@link #removeAllFor}; starts at a random value. */
  private long removalEpoch = new SecureRandom().nextLong();

  /**
   * Bounded to {@link CapacityBound#DEFAULT_MAX_ENTRIES} keys and
   * {@value #DEFAULT_MAX_KEYS_PER_ACCOUNT} per account.
   */
  public InMemoryWebAuthnCredentialStore() {
    this(CapacityBound.DEFAULT_MAX_ENTRIES, DEFAULT_MAX_KEYS_PER_ACCOUNT);
  }

  /**
   * @param maxEntries        upper bound on the stored keys; at least 1
   * @param maxKeysPerAccount upper bound on the keys of one account at one RP ID; at least 1
   */
  public InMemoryWebAuthnCredentialStore(int maxEntries, int maxKeysPerAccount) {
    this.maxEntries = CapacityBound.requirePositiveCapacity(maxEntries);
    this.maxKeysPerAccount = CapacityBound.requirePositiveCapacity(maxKeysPerAccount);
  }

  @Override
  public synchronized long removalEpoch() {
    return removalEpoch;
  }

  @Override
  public synchronized Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal>
      addIfNotRemovedSince(WebAuthnCredentialRecord record, long expectedEpoch) {
    Objects.requireNonNull(record, "record must not be null");
    if (record.status() != KeyStatus.ACTIVE || record.version() != 0) {
      throw new IllegalArgumentException("a new key is ACTIVE with version 0");
    }
    if (expectedEpoch != removalEpoch) {
      return Result.failure(new SecurityKeyStoreRefusal.Stale());
    }
    return add(record);
  }

  @Override
  public synchronized Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> add(
      WebAuthnCredentialRecord record) {
    Objects.requireNonNull(record, "record must not be null");
    if (record.status() != KeyStatus.ACTIVE || record.version() != 0) {
      throw new IllegalArgumentException("a new key is ACTIVE with version 0");
    }
    KeyId id = new KeyId(record.rpId(), record.credentialId());
    if (records.containsKey(id)) {
      return Result.failure(new SecurityKeyStoreRefusal.Duplicate());
    }
    AccountKey account = AccountKey.of(record);
    Set<CredentialId> keys = byAccount.get(account);
    if (keys != null && keys.size() >= maxKeysPerAccount) {
      return Result.failure(new SecurityKeyStoreRefusal.CapacityExceeded(
          CapacityBound.capacityExceededCode(ACCOUNT_CAPACITY_NAMESPACE),
          SecurityKeyStoreRefusal.CapacityExceeded.Scope.ACCOUNT));
    }
    if (records.size() >= maxEntries) {
      return Result.failure(new SecurityKeyStoreRefusal.CapacityExceeded(
          CapacityBound.capacityExceededCode(CAPACITY_NAMESPACE),
          SecurityKeyStoreRefusal.CapacityExceeded.Scope.STORE));
    }
    records.put(id, record);
    byAccount.computeIfAbsent(account, k -> new LinkedHashSet<>()).add(record.credentialId());
    return Result.success(record);
  }

  @Override
  public synchronized Optional<WebAuthnCredentialRecord> find(TenantId tenant, String rpId,
                                                              CredentialId credentialId) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(rpId, "rpId must not be null");
    Objects.requireNonNull(credentialId, "credentialId must not be null");
    WebAuthnCredentialRecord record = records.get(new KeyId(rpId, credentialId));
    return record != null && record.tenant().equals(tenant) ? Optional.of(record) : Optional.empty();
  }

  @Override
  public synchronized List<WebAuthnCredentialRecord> listFor(TenantId tenant, SubjectId subject,
                                                             String rpId) {
    AccountKey account = new AccountKey(Objects.requireNonNull(tenant, "tenant must not be null"),
        Objects.requireNonNull(subject, "subject must not be null"),
        Objects.requireNonNull(rpId, "rpId must not be null"));
    Set<CredentialId> keys = byAccount.get(account);
    if (keys == null) {
      return List.of();
    }
    List<WebAuthnCredentialRecord> result = new ArrayList<>(keys.size());
    for (CredentialId key : keys) {
      result.add(records.get(new KeyId(rpId, key)));
    }
    return List.copyOf(result);
  }

  @Override
  public synchronized Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> update(
      WebAuthnCredentialRecord expected, WebAuthnCredentialRecord updated) {
    WebAuthnCredentialRecord.requireSuccessor(expected, updated);
    KeyId id = new KeyId(expected.rpId(), expected.credentialId());
    WebAuthnCredentialRecord current = records.get(id);
    if (current == null || !current.sameIdentity(expected)) {
      return Result.failure(new SecurityKeyStoreRefusal.NotFound());
    }
    if (current.version() != expected.version()) {
      return Result.failure(new SecurityKeyStoreRefusal.Stale());
    }
    records.put(id, updated);
    return Result.success(updated);
  }

  @Override
  public synchronized Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> remove(
      TenantId tenant, SubjectId subject, String rpId, CredentialId credentialId, int keepActive) {
    Objects.requireNonNull(credentialId, "credentialId must not be null");
    if (keepActive < 0) {
      throw new IllegalArgumentException("keepActive must be >= 0");
    }
    AccountKey account = new AccountKey(Objects.requireNonNull(tenant, "tenant must not be null"),
        Objects.requireNonNull(subject, "subject must not be null"),
        Objects.requireNonNull(rpId, "rpId must not be null"));
    Set<CredentialId> keys = byAccount.get(account);
    if (keys == null || !keys.contains(credentialId)) {
      return Result.failure(new SecurityKeyStoreRefusal.NotFound());
    }
    KeyId id = new KeyId(rpId, credentialId);
    WebAuthnCredentialRecord record = records.get(id);
    if (record.usable() && keepActive > 0) {
      int active = 0;
      for (CredentialId key : keys) {
        if (records.get(new KeyId(rpId, key)).usable()) {
          active++;
        }
      }
      if (active - 1 < keepActive) {
        return Result.failure(new SecurityKeyStoreRefusal.BelowMinimum(active, keepActive));
      }
    }
    records.remove(id);
    keys.remove(credentialId);
    if (keys.isEmpty()) {
      byAccount.remove(account);
    }
    return Result.success(record);
  }

  @Override
  public synchronized int removeAllFor(TenantId tenant, SubjectId subject, String rpId) {
    AccountKey account = new AccountKey(Objects.requireNonNull(tenant, "tenant must not be null"),
        Objects.requireNonNull(subject, "subject must not be null"),
        Objects.requireNonNull(rpId, "rpId must not be null"));
    removalEpoch++;
    Set<CredentialId> keys = byAccount.remove(account);
    if (keys == null) {
      return 0;
    }
    for (CredentialId key : keys) {
      records.remove(new KeyId(rpId, key));
    }
    return keys.size();
  }

  /**
   * Number of stored keys.
   *
   * @return the number of keys
   */
  public synchronized int size() {
    return records.size();
  }

  private record KeyId(String rpId, CredentialId credentialId) {
  }

  private record AccountKey(TenantId tenant, SubjectId subject, String rpId) {
    static AccountKey of(WebAuthnCredentialRecord record) {
      return new AccountKey(record.tenant(), record.subject(), record.rpId());
    }
  }
}
