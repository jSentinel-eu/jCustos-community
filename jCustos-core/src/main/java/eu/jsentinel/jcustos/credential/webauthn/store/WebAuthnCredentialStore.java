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
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.List;
import java.util.Optional;

/**
 * Storage of registered security keys and passkeys (Architecture 2.2, 3.1 of 00.86.00).
 *
 * <p>Applications that keep their accounts themselves implement this interface against their
 * own storage; {@code WebAuthnCredentialStoreContract} in {@code jCustos-persistence-testkit}
 * is the measure of a correct implementation. The rules:</p>
 * <ul>
 *   <li><strong>One credential id per RP ID, across tenants.</strong> {@link #add} refuses a
 *       credential id that is already registered at the RP ID, in any tenant, with
 *       {@link SecurityKeyStoreRefusal.Duplicate}; check and insert are one atomic step, so of
 *       two concurrent registrations of one id exactly one succeeds (CWE-362).</li>
 *   <li><strong>Tenant separation.</strong> Every read names the tenant; a key of another tenant
 *       is not found.</li>
 *   <li><strong>Compare-and-set.</strong> {@link #update} stores a change only if the stored
 *       version is the expected one and {@link WebAuthnCredentialRecord#requireSuccessor}
 *       accepts the change; of concurrent updates of one version exactly one succeeds. Two
 *       parallel sign-ins can therefore neither hide nor fake a counter regression
 *       (Architecture 6.3).</li>
 *   <li><strong>Bounded.</strong> A store may bound the keys per account and in total; a full
 *       store refuses with {@link SecurityKeyStoreRefusal.CapacityExceeded} and displaces
 *       nothing (CWE-770).</li>
 *   <li><strong>The last key.</strong> {@link #remove} counts the account's active keys and
 *       removes in the same atomic step, so two concurrent removals cannot together undercut
 *       the minimum the caller requires.</li>
 *   <li><strong>Removal epoch</strong> (SC048, since 00.87.00). Every {@link #removeAllFor}
 *       raises the {@link #removalEpoch()}, whether or not it found a key and for whichever
 *       account; {@link #add} and the removal of a single key ({@link #remove}) leave it alone.
 *       {@link #addIfNotRemovedSince} refuses a key once the epoch moved on - in the same atomic
 *       step as the insert. The ceremony service reads the epoch when a registration starts and
 *       stores with it when the registration finishes, so a registration that overlaps an
 *       administrative reset or an emergency revocation never leaves a key behind (CWE-362,
 *       CWE-367). The epoch need not survive a restart, but it must not start at a fixed value:
 *       a stored ceremony can outlive a restart, and an epoch that falls back to the same start
 *       value would let it match again. Start it at a random value.</li>
 * </ul>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface WebAuthnCredentialStore {

  /**
   * Stores a newly registered key. A registration from a ceremony stores with
   * {@link #addIfNotRemovedSince} instead (SC048).
   *
   * @param record the key; {@link eu.jsentinel.jcustos.credential.webauthn.KeyStatus#ACTIVE}
   *               with version {@code 0}; non-null
   * @return the stored record, or why nothing was stored
   * @throws IllegalArgumentException when the record is not active or its version is not 0
   */
  Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> add(WebAuthnCredentialRecord record);

  /**
   * The current removal epoch: a number that every call of {@link #removeAllFor} raises,
   * whether or not it removed a key (SC048). A caller reads it before it commits to a
   * registration - the ceremony service when the registration starts - and passes it to
   * {@link #addIfNotRemovedSince}. One epoch for the whole store is enough: a registration that
   * overlaps the reset of another account is refused as well and is repeated, which fails
   * closed (decision SC048-D1). The epoch need not survive a restart; it starts at a random
   * value.
   *
   * @return the epoch
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  long removalEpoch();

  /**
   * {@link #add} under a condition: only if no {@link #removeAllFor} has run since
   * {@link #removalEpoch()} returned {@code removalEpoch} (SC048). The check and the insert are
   * one atomic step, so a removal either happens before it - and the key is refused - or after
   * it, and removes the new key.
   *
   * @param record       the key; {@link eu.jsentinel.jcustos.credential.webauthn.KeyStatus#ACTIVE}
   *                     with version {@code 0}; non-null
   * @param removalEpoch the epoch read before the caller committed to the registration
   * @return the stored record; {@link SecurityKeyStoreRefusal.Stale} when a removal ran since;
   *         otherwise as {@link #add}
   * @throws IllegalArgumentException when the record is not active or its version is not 0
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> addIfNotRemovedSince(
      WebAuthnCredentialRecord record, long removalEpoch);

  /**
   * The key with {@code credentialId} at {@code rpId}, if it belongs to {@code tenant}.
   *
   * @param tenant       the tenant of the sign-in; non-null
   * @param rpId         the RP ID; non-null
   * @param credentialId the credential id the authenticator presented; non-null
   * @return the key, in whatever status, or empty
   */
  Optional<WebAuthnCredentialRecord> find(TenantId tenant, String rpId, CredentialId credentialId);

  /**
   * The keys of one account at one RP ID, in every status, oldest registration first.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @param rpId    the RP ID; non-null
   * @return the keys, never {@code null}
   */
  List<WebAuthnCredentialRecord> listFor(TenantId tenant, SubjectId subject, String rpId);

  /**
   * Replaces {@code expected} with {@code updated} if the stored record still has the version
   * of {@code expected} (compare-and-set).
   *
   * @param expected the record as the caller read it; non-null
   * @param updated  its successor, from one of the record's {@code with…} methods; non-null
   * @return the stored successor; {@link SecurityKeyStoreRefusal.Stale} when the version moved
   *         on; {@link SecurityKeyStoreRefusal.NotFound} when the key is gone
   * @throws IllegalArgumentException when {@code updated} is no successor of {@code expected}
   *                                  ({@link WebAuthnCredentialRecord#requireSuccessor})
   */
  Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> update(WebAuthnCredentialRecord expected,
                                                                   WebAuthnCredentialRecord updated);

  /**
   * Removes a key of an account, if the account keeps at least {@code keepActive} active keys
   * afterwards - counted and removed in one atomic step.
   *
   * <p>{@code keepActive} of {@code 0} removes unconditionally. A key that is not active can
   * always be removed, because removing it does not change the number of active keys.</p>
   *
   * @param tenant       the tenant; non-null
   * @param subject      the account the key must belong to; non-null
   * @param rpId         the RP ID; non-null
   * @param credentialId the key; non-null
   * @param keepActive   the minimum number of active keys that must remain; at least 0
   * @return the removed record; {@link SecurityKeyStoreRefusal.NotFound} when the account has no
   *         such key; {@link SecurityKeyStoreRefusal.BelowMinimum} when the removal would leave
   *         too few active keys
   * @throws IllegalArgumentException when {@code keepActive} is negative
   */
  Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> remove(TenantId tenant,
                                                                   SubjectId subject,
                                                                   String rpId,
                                                                   CredentialId credentialId,
                                                                   int keepActive);

  /**
   * Removes every key of an account at an RP ID - the administrative reset (Architecture 5.8)
   * and the emergency revocation. Raises the {@link #removalEpoch()} in every case (SC048).
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @param rpId    the RP ID; non-null
   * @return the number of keys removed
   */
  int removeAllFor(TenantId tenant, SubjectId subject, String rpId);
}
