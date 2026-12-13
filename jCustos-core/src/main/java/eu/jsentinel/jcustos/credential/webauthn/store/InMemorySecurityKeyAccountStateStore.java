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
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * In-memory {@link SecurityKeyAccountStateStore} (00.86.00, S2b): one lock per store, bounded
 * to a number of accounts (CWE-770). Every operation runs under the lock, so the
 * check-and-insert of {@link #createIfAbsent} and the compare-and-set of {@link #update} are
 * atomic. The states live as long as the process.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class InMemorySecurityKeyAccountStateStore implements SecurityKeyAccountStateStore {

  /** Diagnostic namespace of the capacity code. */
  public static final String CAPACITY_NAMESPACE = "webauthn/account-state-store";

  private final Map<AccountKey, SecurityKeyAccountState> states = new HashMap<>();
  private final Map<HandleKey, AccountKey> byHandle = new HashMap<>();
  private final int maxEntries;

  /** Bounded to {@link CapacityBound#DEFAULT_MAX_ENTRIES} accounts. */
  public InMemorySecurityKeyAccountStateStore() {
    this(CapacityBound.DEFAULT_MAX_ENTRIES);
  }

  /**
   * @param maxEntries upper bound on the stored states; at least 1
   */
  public InMemorySecurityKeyAccountStateStore(int maxEntries) {
    this.maxEntries = CapacityBound.requirePositiveCapacity(maxEntries);
  }

  @Override
  public synchronized Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> createIfAbsent(
      SecurityKeyAccountState initial) {
    Objects.requireNonNull(initial, "initial must not be null");
    if (initial.version() != 0) {
      throw new IllegalArgumentException("a new state has version 0");
    }
    AccountKey account = AccountKey.of(initial);
    SecurityKeyAccountState existing = states.get(account);
    if (existing != null) {
      return Result.success(existing);
    }
    HandleKey handle = new HandleKey(initial.rpId(), initial.userHandle());
    if (byHandle.containsKey(handle)) {
      return Result.failure(new SecurityKeyStoreRefusal.Duplicate());
    }
    if (states.size() >= maxEntries) {
      return Result.failure(new SecurityKeyStoreRefusal.CapacityExceeded(
          CapacityBound.capacityExceededCode(CAPACITY_NAMESPACE),
          SecurityKeyStoreRefusal.CapacityExceeded.Scope.STORE));
    }
    states.put(account, initial);
    byHandle.put(handle, account);
    return Result.success(initial);
  }

  @Override
  public synchronized Optional<SecurityKeyAccountState> find(TenantId tenant, SubjectId subject,
                                                             String rpId) {
    return Optional.ofNullable(states.get(new AccountKey(
        Objects.requireNonNull(tenant, "tenant must not be null"),
        Objects.requireNonNull(subject, "subject must not be null"),
        Objects.requireNonNull(rpId, "rpId must not be null"))));
  }

  @Override
  public synchronized Optional<SecurityKeyAccountState> findByUserHandle(TenantId tenant,
                                                                         String rpId,
                                                                         UserHandle userHandle) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    AccountKey account = byHandle.get(new HandleKey(
        Objects.requireNonNull(rpId, "rpId must not be null"),
        Objects.requireNonNull(userHandle, "userHandle must not be null")));
    if (account == null || !account.tenant().equals(tenant)) {
      return Optional.empty();
    }
    return Optional.ofNullable(states.get(account));
  }

  @Override
  public synchronized Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> update(
      SecurityKeyAccountState expected, SecurityKeyAccountState updated) {
    SecurityKeyAccountState.requireSuccessor(expected, updated);
    AccountKey account = AccountKey.of(expected);
    SecurityKeyAccountState current = states.get(account);
    if (current == null || !current.sameAccount(expected)) {
      return Result.failure(new SecurityKeyStoreRefusal.NotFound());
    }
    if (current.version() != expected.version()) {
      return Result.failure(new SecurityKeyStoreRefusal.Stale());
    }
    states.put(account, updated);
    return Result.success(updated);
  }

  @Override
  public synchronized boolean remove(TenantId tenant, SubjectId subject, String rpId) {
    AccountKey account = new AccountKey(Objects.requireNonNull(tenant, "tenant must not be null"),
        Objects.requireNonNull(subject, "subject must not be null"),
        Objects.requireNonNull(rpId, "rpId must not be null"));
    SecurityKeyAccountState removed = states.remove(account);
    if (removed == null) {
      return false;
    }
    byHandle.remove(new HandleKey(removed.rpId(), removed.userHandle()));
    return true;
  }

  /**
   * Number of stored states.
   *
   * @return the number of states
   */
  public synchronized int size() {
    return states.size();
  }

  private record AccountKey(TenantId tenant, SubjectId subject, String rpId) {
    static AccountKey of(SecurityKeyAccountState state) {
      return new AccountKey(state.tenant(), state.subject(), state.rpId());
    }
  }

  private record HandleKey(String rpId, UserHandle userHandle) {
  }
}
