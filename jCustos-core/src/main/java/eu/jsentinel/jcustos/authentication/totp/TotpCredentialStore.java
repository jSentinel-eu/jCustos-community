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

import java.time.Instant;
import java.util.Optional;

/**
 * Storage of the active {@link TotpCredentialRecord} of each account (00.86.00, T2; TOTP concept
 * A.3). Implementable by applications; {@code TotpCredentialStoreContract} in
 * {@code jCustos-persistence-testkit} is the measure. Delivered: {@link InMemoryTotpCredentialStore}
 * and the Eclipse Store implementation ({@code EclipseStoreJCustosStorage.totpCredentialStore()}).
 * The rules:
 * <ul>
 *   <li><strong>One credential per account.</strong> {@link #activate} replaces an older
 *       enrolment of the account in one atomic step; activating the same enrolment again is
 *       refused ({@link TotpStoreRefusal.Duplicate}), so a replayed confirmation cannot set the
 *       replay barrier back.</li>
 *   <li><strong>Compare-and-set.</strong> {@link #advanceLastStep} and {@link #reseal} succeed
 *       only against the stored version of the same enrolment. Of concurrent checks of the same
 *       code exactly one stores its step; the others receive {@link TotpStoreRefusal.Stale}
 *       (CWE-362, CWE-294).</li>
 *   <li><strong>Monotonic step.</strong> The last accepted step never goes back.</li>
 *   <li><strong>Removal epoch.</strong> Every {@link #remove} raises the {@link #removalEpoch()},
 *       whether or not it found a credential, and {@link #activateIfNotRemovedSince} refuses an
 *       activation once the epoch moved on - in the same atomic step as the replacement. So an
 *       administrator's reset or a removal by the holder that overlaps a confirmation is never
 *       overtaken by the credential that confirmation activates (RF09 of 00.86.00).</li>
 *   <li><strong>Tenant separation</strong> on every read and write.</li>
 *   <li><strong>Identity of the record</strong> (SC056, CWE-345, since 00.87.00).
 *       {@link #find find(tenant, subject)} returns only a record whose
 *       {@link TotpCredentialRecord#tenant()} and {@link TotpCredentialRecord#subject()} equal
 *       the arguments. A stored value that names another account is damage - a swapped backup, a
 *       wrong join or cache key - and must not be returned: the store reports it as
 *       {@value #IDENTITY_MISMATCH_CODE} and fails, it does not answer empty, because an empty
 *       answer would let the account enrol anew over the damage. The verification service checks
 *       the identity again and opens the secret with the associated data of the account it
 *       checks, never with those the record names.</li>
 *   <li><strong>Only sealed secrets.</strong> The store keeps the {@link EncryptedSecret} as it
 *       receives it and never sees the plaintext.</li>
 *   <li><strong>Bounded</strong> where the store is held in memory or keyed by request data
 *       (CWE-770): a full store refuses a new account and displaces nothing.</li>
 * </ul>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface TotpCredentialStore {

  /**
   * Diagnostic code of a stored record that names another account than the one it is stored
   * under (SC056, CWE-345): logged by the stores of jCustos and by {@code TotpVerificationService}
   * without any account or enrolment id. Such a record is damage to be treated as an incident; the
   * check that met it is refused as unavailable.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  String IDENTITY_MISMATCH_CODE = "totp/credential-identity-mismatch";

  /**
   * The active credential of an account. A returned record names exactly this tenant and account
   * (SC056); a stored value that names another account is not returned - the store fails with
   * {@value #IDENTITY_MISMATCH_CODE} instead.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @return the record, or empty when the account has no credential
   * @throws IllegalStateException when the stored value names another account
   */
  Optional<TotpCredentialRecord> find(TenantId tenant, SubjectId subject);

  /**
   * Stores a newly activated enrolment and replaces an older one of the account.
   *
   * @param record the record, version 0; non-null
   * @return the stored record; {@link TotpStoreRefusal.Duplicate} when this enrolment is active
   *         already; {@link TotpStoreRefusal.CapacityExceeded} when the store is full and the
   *         account has no credential
   * @throws IllegalArgumentException when the version of {@code record} is not 0
   */
  Result<TotpCredentialRecord, TotpStoreRefusal> activate(TotpCredentialRecord record);

  /**
   * The current removal epoch: a number that every call of {@link #remove} raises, whether or not
   * it removed a credential. A caller reads it before it commits to an activation and passes it to
   * {@link #activateIfNotRemovedSince}. The epoch only has to be comparable within the lifetime of
   * the store; it need not survive a restart, and one epoch for the whole store is enough - an
   * activation that overlaps the removal of another account is then refused as well, which fails
   * closed.
   *
   * @return the epoch
   * @since 00.86.00
   */
  long removalEpoch();

  /**
   * {@link #activate} under a condition: only if no {@link #remove} has run since
   * {@link #removalEpoch()} returned {@code removalEpoch}. The check and the replacement are one
   * atomic step, so a removal either happens before it - and the activation is refused - or
   * after it, and removes the new credential.
   *
   * @param record       the record, version 0; non-null
   * @param removalEpoch the epoch read before the caller committed to the activation
   * @return the stored record; {@link TotpStoreRefusal.Stale} when a removal ran since; otherwise
   *         as {@link #activate}
   * @throws IllegalArgumentException when the version of {@code record} is not 0
   * @since 00.86.00
   */
  Result<TotpCredentialRecord, TotpStoreRefusal> activateIfNotRemovedSince(
      TotpCredentialRecord record, long removalEpoch);

  /**
   * Stores the step of an accepted code if the stored record is still {@code expected}
   * (compare-and-set on enrolment and version). Only when this succeeds is the code accepted.
   *
   * @param expected the record the code was checked against; non-null
   * @param step     the step of the code ({@link TotpMatch#step()})
   * @param usedAt   when the code was accepted; non-null
   * @return the stored successor ({@link TotpCredentialRecord#withAcceptedStep});
   *         {@link TotpStoreRefusal.NotFound} when the account has no credential;
   *         {@link TotpStoreRefusal.Stale} when the stored record is another enrolment or
   *         another version; {@link TotpStoreRefusal.StepNotAdvanced} when {@code step} is not
   *         greater than the stored step
   */
  Result<TotpCredentialRecord, TotpStoreRefusal> advanceLastStep(TotpCredentialRecord expected,
                                                                 long step, Instant usedAt);

  /**
   * Replaces the sealed secret of {@code expected} with {@code resealed} if the stored record is
   * still {@code expected} - after a key rotation, when
   * {@link TotpSecretCipher#needsReseal(EncryptedSecret)} reported the secret.
   *
   * @param expected the record as the caller read it; non-null
   * @param resealed the secret sealed again with {@link TotpCredentialRecord#associatedData()};
   *                 non-null
   * @return the stored successor ({@link TotpCredentialRecord#withSealed});
   *         {@link TotpStoreRefusal.NotFound} or {@link TotpStoreRefusal.Stale} as for
   *         {@link #advanceLastStep}
   */
  Result<TotpCredentialRecord, TotpStoreRefusal> reseal(TotpCredentialRecord expected,
                                                        EncryptedSecret resealed);

  /**
   * Removes the credential of an account - when its holder removes TOTP, an administrator
   * resets it, or the account is deleted. Raises the {@link #removalEpoch()} in every case.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @return {@code true} when a credential was removed
   */
  boolean remove(TenantId tenant, SubjectId subject);
}
