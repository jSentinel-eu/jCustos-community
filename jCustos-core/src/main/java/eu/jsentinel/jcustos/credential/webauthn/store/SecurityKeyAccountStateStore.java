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

import java.util.Optional;

/**
 * Storage of the {@link SecurityKeyAccountState} of each account and RP ID (Architecture 2.2,
 * 3.3 of 00.86.00). Implementable by applications; {@code SecurityKeyAccountStateStoreContract}
 * in {@code jCustos-persistence-testkit} is the measure. The rules:
 * <ul>
 *   <li><strong>One user handle per account, fixed.</strong> {@link #createIfAbsent} returns the
 *       stored state when the account has one; of concurrent first registrations all receive
 *       the same state, so an account never gets two user handles (CWE-362).</li>
 *   <li><strong>One account per user handle.</strong> A user handle is unique per RP ID across
 *       tenants; {@link #createIfAbsent} refuses one that another account holds with
 *       {@link SecurityKeyStoreRefusal.Duplicate}. A passwordless sign-in finds the account by
 *       the handle the authenticator returns ({@link #findByUserHandle}).</li>
 *   <li><strong>Compare-and-set</strong> as in {@link WebAuthnCredentialStore#update}.</li>
 *   <li><strong>Tenant separation</strong> on every read.</li>
 * </ul>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface SecurityKeyAccountStateStore {

  /**
   * Stores {@code initial} unless the account already has a state at the RP ID, in which case
   * the stored state is returned unchanged - one atomic step.
   *
   * @param initial the first state, version 0; non-null
   * @return the state the account has now; {@link SecurityKeyStoreRefusal.Duplicate} when
   *         another account holds the user handle at the RP ID;
   *         {@link SecurityKeyStoreRefusal.CapacityExceeded} when the store is full
   * @throws IllegalArgumentException when the version of {@code initial} is not 0
   */
  Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> createIfAbsent(
      SecurityKeyAccountState initial);

  /**
   * The state of an account at an RP ID.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @param rpId    the RP ID; non-null
   * @return the state, or empty
   */
  Optional<SecurityKeyAccountState> find(TenantId tenant, SubjectId subject, String rpId);

  /**
   * The state that holds {@code userHandle} at {@code rpId}, if it belongs to {@code tenant}.
   *
   * @param tenant     the tenant of the sign-in; non-null
   * @param rpId       the RP ID; non-null
   * @param userHandle the handle the authenticator returned; non-null
   * @return the state, or empty
   */
  Optional<SecurityKeyAccountState> findByUserHandle(TenantId tenant, String rpId,
                                                     UserHandle userHandle);

  /**
   * Replaces {@code expected} with {@code updated} if the stored state still has the version of
   * {@code expected} (compare-and-set).
   *
   * @param expected the state as the caller read it; non-null
   * @param updated  its successor, from one of the state's {@code with…} methods; non-null
   * @return the stored successor; {@link SecurityKeyStoreRefusal.Stale} when the version moved
   *         on; {@link SecurityKeyStoreRefusal.NotFound} when the state is gone
   * @throws IllegalArgumentException when {@code updated} is no successor of {@code expected}
   *                                  ({@link SecurityKeyAccountState#requireSuccessor})
   */
  Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> update(SecurityKeyAccountState expected,
                                                                  SecurityKeyAccountState updated);

  /**
   * Removes the state of an account at an RP ID, for example when the account is deleted. Its
   * user handle is free afterwards.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @param rpId    the RP ID; non-null
   * @return {@code true} when a state was removed
   */
  boolean remove(TenantId tenant, SubjectId subject, String rpId);
}
