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
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenCapacityExceeded;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.store.CeremonyRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyStoreRefusal;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Proves that the S2b contracts recognise broken stores (00.86.00): stores that check and act in
 * two steps - a duplicate check before the insert, a count of active keys before the removal, a
 * count against the account bound or the binding bound before the insert, a first-registration
 * check, a read before the write of a proof - and a store that overwrites without comparing the
 * version. Each passes the
 * sequential tests that do not concern its defect; the contract test aimed at the defect must
 * fail for it. Without this, a contract that never fails would look the same as one that holds.
 */
@DisplayName("S2b contracts catch broken stores")
class WebAuthnStoreContractsCatchBrokenStoresTest {

  /** Long enough that every racing caller passes the check before the first one acts. */
  private static final long GAP_MILLIS = 50;

  @Test
  @DisplayName("a credential store that checks for duplicates and inserts in two steps fails the race")
  void twoStepAddFailsTheRace() {
    WebAuthnCredentialStoreContract contract = () -> new LooseCredentialStore(Defect.SLOW_ADD);
    assertThrows(AssertionError.class, contract::concurrentAddOfOneIdSucceedsOnce);
  }

  @Test
  @DisplayName("a credential store that overwrites without comparing the version fails compare-and-set")
  void blindUpdateFailsCompareAndSet() {
    WebAuthnCredentialStoreContract contract =
        () -> new LooseCredentialStore(Defect.BLIND_UPDATE);
    assertThrows(AssertionError.class, contract::updateIsCompareAndSet);
  }

  @Test
  @DisplayName("SC048: a credential store that ignores the removal epoch keeps a key the reset should have refused")
  void ignoredEpochKeepsAStaleKey() {
    WebAuthnCredentialStoreContract contract =
        () -> new LooseCredentialStore(Defect.IGNORES_EPOCH);
    assertThrows(AssertionError.class, contract::conditionalAddRefusesAStaleEpoch);
  }

  @Test
  @DisplayName("SC048: a credential store that never raises the removal epoch fails the contract")
  void frozenEpochFailsTheContract() {
    WebAuthnCredentialStoreContract contract =
        () -> new LooseCredentialStore(Defect.FROZEN_EPOCH);
    assertThrows(AssertionError.class, contract::removeAllForRaisesTheEpoch);
  }

  @Test
  @DisplayName("a credential store that counts active keys and removes in two steps loses the last key")
  void twoStepRemoveUndercutsTheMinimum() {
    WebAuthnCredentialStoreContract contract =
        () -> new LooseCredentialStore(Defect.SLOW_REMOVE);
    assertThrows(AssertionError.class, contract::concurrentRemovalsKeepTheMinimum);
  }

  @Test
  @DisplayName("a credential store that counts an account's keys and adds in two steps overruns the bound")
  void twoStepAccountBoundIsOverrun() {
    WebAuthnCredentialStoreContract contract = new WebAuthnCredentialStoreContract() {
      @Override
      public WebAuthnCredentialStore newStore() {
        return new LooseCredentialStore(Defect.SLOW_ACCOUNT_BOUND);
      }

      @Override
      public Optional<WebAuthnCredentialStore> newAccountBoundedStore(int maxKeysPerAccount) {
        return Optional.of(new LooseCredentialStore(Defect.SLOW_ACCOUNT_BOUND,
            maxKeysPerAccount));
      }
    };
    assertThrows(AssertionError.class, contract::concurrentAddsKeepTheAccountBound);
  }

  @Test
  @DisplayName("a ceremony token store that counts a binding's ceremonies and issues in two steps overruns the bound")
  void twoStepOwnerBoundIsOverrun() {
    WebAuthnCeremonyStoreContract contract =
        WebAuthnStoreContractsCatchBrokenStoresTest::looseOwnerBoundStore;
    assertThrows(AssertionError.class, contract::concurrentOpensKeepTheBindingBound);
  }

  @Test
  @DisplayName("an account-state store that checks and inserts in two steps gives two user handles")
  void twoStepCreateFailsTheRace() {
    SecurityKeyAccountStateStoreContract contract = LooseAccountStateStore::new;
    assertThrows(AssertionError.class, contract::concurrentCreatesAgreeOnOneHandle);
  }

  @Test
  @DisplayName("an assurance store that reads and writes in two steps loses proofs")
  void twoStepRecordLosesProofs() {
    AuthenticationAssuranceStoreContract contract = LooseAssuranceStore::new;
    assertThrows(AssertionError.class, contract::concurrentProofsAreAllKept);
  }

  private static void gap() {
    try {
      Thread.sleep(GAP_MILLIS);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }

  /**
   * A token store of ceremonies whose owner bound is checked and applied in two steps: it counts
   * the owner's open records, waits, then issues into a store without an owner bound. A JDK
   * dynamic proxy over the real in-memory store; every other method is delegated.
   *
   * @param maxPendingPerBinding the owner bound the loose check applies
   * @return the store
   */
  @SuppressWarnings("unchecked")
  private static SingleUseTokenStore<CeremonyRecord> looseOwnerBoundStore(
      int maxPendingPerBinding) {
    InMemorySingleUseTokenStore<CeremonyRecord> inner =
        new InMemorySingleUseTokenStore<>(10_000, 10_000);
    return (SingleUseTokenStore<CeremonyRecord>) Proxy.newProxyInstance(
        SingleUseTokenStore.class.getClassLoader(), new Class<?>[] {SingleUseTokenStore.class},
        (proxy, method, args) -> {
          if (method.getName().equals("issueReplacingOpen")) {
            TokenOwner owner = (TokenOwner) args[0];
            List<CeremonyRecord> fresh = (List<CeremonyRecord>) args[1];
            Instant now = (Instant) args[2];
            int open = inner.openFor(owner, fresh.getFirst().purpose(), now).size();
            if (open + fresh.size() > maxPendingPerBinding) {
              return Result.failure(new TokenCapacityExceeded("loose-owner-bound",
                  TokenCapacityExceeded.Scope.OWNER));
            }
            gap();
          }
          try {
            return method.invoke(inner, args);
          } catch (InvocationTargetException e) {
            throw e.getCause();
          }
        });
  }

  /** The defect a {@link LooseCredentialStore} has. */
  private enum Defect {
    /** Checks for a duplicate id and inserts in two steps. */
    SLOW_ADD,
    /** Overwrites without comparing the version. */
    BLIND_UPDATE,
    /** Counts the active keys and removes in two steps. */
    SLOW_REMOVE,
    /** Counts the account's keys and inserts in two steps. */
    SLOW_ACCOUNT_BOUND,
    /** Adds under any removal epoch (SC048). */
    IGNORES_EPOCH,
    /** Never raises the removal epoch (SC048). */
    FROZEN_EPOCH
  }

  /** Credential store with one check-then-act or blind-write defect. */
  private static final class LooseCredentialStore implements WebAuthnCredentialStore {
    private final Map<String, WebAuthnCredentialRecord> records = new ConcurrentHashMap<>();
    private final Defect defect;
    private final int maxKeysPerAccount;
    private final AtomicLong epoch = new AtomicLong();

    LooseCredentialStore(Defect defect) {
      this(defect, Integer.MAX_VALUE);
    }

    LooseCredentialStore(Defect defect, int maxKeysPerAccount) {
      this.defect = defect;
      this.maxKeysPerAccount = maxKeysPerAccount;
    }

    private static String key(String rpId, CredentialId id) {
      return rpId + "/" + id.toBase64Url();
    }

    @Override
    public Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> add(
        WebAuthnCredentialRecord record) {
      String key = key(record.rpId(), record.credentialId());
      if (records.containsKey(key)) {
        return Result.failure(new SecurityKeyStoreRefusal.Duplicate());
      }
      if (listFor(record.tenant(), record.subject(), record.rpId()).size()
          >= maxKeysPerAccount) {
        return Result.failure(new SecurityKeyStoreRefusal.CapacityExceeded(
            "loose-account-capacity-exceeded",
            SecurityKeyStoreRefusal.CapacityExceeded.Scope.ACCOUNT));
      }
      if (defect == Defect.SLOW_ADD || defect == Defect.SLOW_ACCOUNT_BOUND) {
        gap();
      }
      records.put(key, record);
      return Result.success(record);
    }

    @Override
    public long removalEpoch() {
      return epoch.get();
    }

    @Override
    public Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> addIfNotRemovedSince(
        WebAuthnCredentialRecord record, long removalEpoch) {
      if (record.status() != KeyStatus.ACTIVE || record.version() != 0) {
        throw new IllegalArgumentException("a new key is ACTIVE with version 0");
      }
      if (defect != Defect.IGNORES_EPOCH && removalEpoch != epoch.get()) {
        return Result.failure(new SecurityKeyStoreRefusal.Stale());
      }
      return add(record);
    }

    @Override
    public Optional<WebAuthnCredentialRecord> find(TenantId tenant, String rpId,
                                                   CredentialId credentialId) {
      return Optional.ofNullable(records.get(key(rpId, credentialId)))
          .filter(record -> record.tenant().equals(tenant));
    }

    @Override
    public List<WebAuthnCredentialRecord> listFor(TenantId tenant, SubjectId subject,
                                                  String rpId) {
      return records.values().stream().filter(r -> r.tenant().equals(tenant)
          && r.subject().equals(subject) && r.rpId().equals(rpId)).toList();
    }

    @Override
    public Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> update(
        WebAuthnCredentialRecord expected, WebAuthnCredentialRecord updated) {
      String key = key(expected.rpId(), expected.credentialId());
      WebAuthnCredentialRecord current = records.get(key);
      if (current == null) {
        return Result.failure(new SecurityKeyStoreRefusal.NotFound());
      }
      if (defect != Defect.BLIND_UPDATE && current.version() != expected.version()) {
        return Result.failure(new SecurityKeyStoreRefusal.Stale());
      }
      records.put(key, updated);
      return Result.success(updated);
    }

    @Override
    public Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> remove(
        TenantId tenant, SubjectId subject, String rpId, CredentialId credentialId,
        int keepActive) {
      String key = key(rpId, credentialId);
      WebAuthnCredentialRecord current = records.get(key);
      if (current == null || !current.tenant().equals(tenant)
          || !current.subject().equals(subject)) {
        return Result.failure(new SecurityKeyStoreRefusal.NotFound());
      }
      long active = listFor(tenant, subject, rpId).stream()
          .filter(record -> record.status() == KeyStatus.ACTIVE).count();
      if (current.status() == KeyStatus.ACTIVE && active - 1 < keepActive) {
        return Result.failure(new SecurityKeyStoreRefusal.BelowMinimum((int) active,
            keepActive));
      }
      if (defect == Defect.SLOW_REMOVE) {
        gap();
      }
      WebAuthnCredentialRecord removed = records.remove(key);
      return removed == null
          ? Result.failure(new SecurityKeyStoreRefusal.NotFound())
          : Result.success(removed);
    }

    @Override
    public int removeAllFor(TenantId tenant, SubjectId subject, String rpId) {
      if (defect != Defect.FROZEN_EPOCH) {
        epoch.incrementAndGet();
      }
      List<WebAuthnCredentialRecord> held = listFor(tenant, subject, rpId);
      held.forEach(record -> records.remove(key(rpId, record.credentialId())));
      return held.size();
    }
  }

  /** Account-state store whose create checks and inserts in two steps. */
  private static final class LooseAccountStateStore implements SecurityKeyAccountStateStore {
    private final Map<String, SecurityKeyAccountState> states = new ConcurrentHashMap<>();

    private static String key(TenantId tenant, SubjectId subject, String rpId) {
      return tenant.value() + "/" + subject.value() + "/" + rpId;
    }

    @Override
    public Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> createIfAbsent(
        SecurityKeyAccountState initial) {
      String key = key(initial.tenant(), initial.subject(), initial.rpId());
      SecurityKeyAccountState existing = states.get(key);
      if (existing != null) {
        return Result.success(existing);
      }
      gap();
      states.put(key, initial);
      return Result.success(initial);
    }

    @Override
    public Optional<SecurityKeyAccountState> find(TenantId tenant, SubjectId subject,
                                                  String rpId) {
      return Optional.ofNullable(states.get(key(tenant, subject, rpId)));
    }

    @Override
    public Optional<SecurityKeyAccountState> findByUserHandle(TenantId tenant, String rpId,
                                                              UserHandle userHandle) {
      throw new UnsupportedOperationException();
    }

    @Override
    public Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> update(
        SecurityKeyAccountState expected, SecurityKeyAccountState updated) {
      throw new UnsupportedOperationException();
    }

    @Override
    public boolean remove(TenantId tenant, SubjectId subject, String rpId) {
      throw new UnsupportedOperationException();
    }
  }

  /** Assurance store whose record reads and writes in two steps. */
  private static final class LooseAssuranceStore implements AuthenticationAssuranceStore {
    private final Map<SessionId, AuthenticationAssurance> assurances = new ConcurrentHashMap<>();

    @Override
    public Optional<AuthenticationAssurance> find(SessionId sessionId) {
      return Optional.ofNullable(assurances.get(sessionId));
    }

    @Override
    public Result<AuthenticationAssurance, AssuranceStoreRefusal> recordProof(
        SessionId sessionId, TenantId tenant, SubjectId subject, AuthenticationProof proof,
        Instant now) {
      AuthenticationAssurance current = assurances.get(sessionId);
      AuthenticationAssurance next = current == null
          ? AuthenticationAssurance.first(sessionId, tenant, subject, proof, now)
          : current.withProof(proof, now);
      gap();
      assurances.put(sessionId, next);
      return Result.success(next);
    }

    @Override
    public Result<AuthenticationAssurance, AssuranceStoreRefusal> withholdRoles(
        SessionId sessionId, Set<RoleName> roles, Instant now) {
      throw new UnsupportedOperationException();
    }

    @Override
    public Result<AuthenticationAssurance, AssuranceStoreRefusal> rekey(SessionId from,
                                                                        SessionId to) {
      throw new UnsupportedOperationException();
    }

    @Override
    public boolean remove(SessionId sessionId) {
      throw new UnsupportedOperationException();
    }

    @Override
    public int removeAllFor(TenantId tenant, SubjectId subject) {
      throw new UnsupportedOperationException();
    }

    @Override
    public int purgeUpdatedBefore(Instant cutoff) {
      throw new UnsupportedOperationException();
    }
  }
}
