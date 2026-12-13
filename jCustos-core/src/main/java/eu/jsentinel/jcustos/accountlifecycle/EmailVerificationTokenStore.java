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
package eu.jsentinel.jcustos.accountlifecycle;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Persistent store for {@link EmailVerificationTokenRecord}s —
 * backs the planned email-verification workflow (V00.70 Phase 7).
 * <p>
 * Same lifecycle as
 * {@link PasswordResetTokenStore}: hash-only, single-use, consumed
 * records remain visible to {@link #findByHash(String)} so callers
 * can distinguish "already consumed" from "never existed".
 *
 * <p>Implementations must be thread-safe.
 *
 * @deprecated since 00.86.00 (ER07-B): the account-lifecycle services keep their links on the
 *     single-use token core, which retires displaced links instead of deleting them and redeems
 *     a link and retires its siblings in one atomic step. Use
 *     an {@link eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore} of
 *     {@link EmailVerificationToken} with {@link EmailVerificationService}.
 *     Existing implementations keep working through
 *     {@link AccountLifecycleTokenStores}; no removal is scheduled.
 */
@ExperimentalJCustosApi
@Deprecated(since = "00.86.00")
public interface EmailVerificationTokenStore {

  /**
   * Looks up a token record by its hash.
   *
   * @param tokenHash token hash; must not be {@code null} or blank
   * @return the record, if present (consumed or otherwise)
   */
  Optional<EmailVerificationTokenRecord> findByHash(String tokenHash);

  /**
   * Persists or replaces the supplied token record (keyed on
   * {@link EmailVerificationTokenRecord#tokenHash()}).
   *
   * @param record record to persist; must not be {@code null}
   */
  void save(EmailVerificationTokenRecord record);

  /**
   * Marks the record for {@code tokenHash} consumed. No-op when
   * already consumed.
   *
   * @param tokenHash token hash; must not be {@code null} or blank
   * @param at        consumption instant; must not be {@code null}
   * @return {@code true} if a pending record was just marked
   *         consumed; {@code false} otherwise
   */
  boolean markConsumed(String tokenHash, Instant at);

  /**
   * Drops every token issued to {@code subjectId} within
   * {@code tenant}.
   *
   * @param tenant    tenant scope; must not be {@code null}
   * @param subjectId subject; must not be {@code null}
   * @return number of records removed
   */
  int deleteBySubject(TenantId tenant, SubjectId subjectId);

  /**
   * Stores {@code record} as the only token of its subject: the subject's other records
   * (consumed or pending) in the record's tenant are dropped, the record itself stays (SB17,
   * JS-SEC-074 / CWE-640: only the newest link works).
   *
   * <p>A refusal leaves the store as it was - above all, the link the subject already holds
   * stays valid. Implementations make the replacement atomic: the capacity is checked with
   * the places the subject's older records give up counted as free, the new record is stored,
   * and only then are the older records removed. The bundled in-memory and Eclipse-Store
   * stores do so. The default implementation is the pre-00.84.30 sequence
   * {@link #deleteBySubject} followed by {@link #save}; it is not atomic, so a store that
   * relies on it can lose the subject's open link when {@code save} fails or a concurrent
   * request takes the place the deletion freed. It recognises a full store by an
   * {@link IllegalStateException} whose message starts with
   * {@code InMemoryEmailVerificationTokenStore.CAPACITY_NAMESPACE + "-capacity-exceeded"}.</p>
   *
   * @param record record to store; must not be {@code null}
   * @return the number of older records of the subject that were removed, or
   *     {@link TokenRequestRefusal.CapacityExceeded} when the store is full of other open
   *     links
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  default Result<Integer, TokenRequestRefusal.CapacityExceeded> replaceForSubject(
      EmailVerificationTokenRecord record) {
    Objects.requireNonNull(record, "record must not be null");
    String capacityCode = CapacityBound.capacityExceededCode(InMemoryEmailVerificationTokenStore.CAPACITY_NAMESPACE);
    int retired = deleteBySubject(record.tenant(), record.subjectId());
    try {
      save(record);
    } catch (IllegalStateException failure) {
      String message = failure.getMessage();
      if (message != null && message.startsWith(capacityCode)) {
        return Result.failure(new TokenRequestRefusal.CapacityExceeded(capacityCode));
      }
      throw failure;
    }
    return Result.success(retired);
  }

  /**
   * Drops every record whose {@code expiresAt} is at or before
   * {@code now}.
   *
   * @param now retention boundary; must not be {@code null}
   * @return number of records purged
   */
  int purgeExpired(Instant now);
}
