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
 * Persistent store for {@link PasswordResetTokenRecord}s — backs the
 * planned password-reset workflow (V00.70 Phase 7).
 * <p>
 * Tokens are looked up by their <strong>hash</strong>. Single-use:
 * after {@link #markConsumed(String, Instant)} the same hash must
 * never be honoured for a reset again. Implementations must keep
 * consumed records visible to {@link #findByHash(String)} so callers
 * can distinguish "already consumed" from "never existed".
 *
 * <p>Implementations must be thread-safe.
 *
 * @deprecated since 00.86.00 (ER07-B): the account-lifecycle services keep their links on the
 *     single-use token core, which retires displaced links instead of deleting them and redeems
 *     a link and retires its siblings in one atomic step. Use
 *     an {@link eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore} of
 *     {@link eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken} with
 *     {@link PasswordResetService}, or the reset of the credential store.
 *     Existing implementations keep working through
 *     {@link AccountLifecycleTokenStores}; no removal is scheduled.
 */
@ExperimentalJCustosApi
@Deprecated(since = "00.86.00")
public interface PasswordResetTokenStore {

  /**
   * Looks up a token record by its hash.
   *
   * @param tokenHash token hash; must not be {@code null} or blank
   * @return the record, if present (consumed or otherwise)
   */
  Optional<PasswordResetTokenRecord> findByHash(String tokenHash);

  /**
   * Persists or replaces the supplied token record (keyed on
   * {@link PasswordResetTokenRecord#tokenHash()}).
   *
   * @param record record to persist; must not be {@code null}
   */
  void save(PasswordResetTokenRecord record);

  /**
   * Marks the record for {@code tokenHash} consumed. No-op when the
   * record is already consumed.
   *
   * @param tokenHash token hash; must not be {@code null} or blank
   * @param at        instant of consumption; must not be {@code null}
   * @return {@code true} if a not-yet-consumed record was marked,
   *         {@code false} when no such record existed or when it was
   *         already consumed
   */
  boolean markConsumed(String tokenHash, Instant at);

  /**
   * Drops every token (consumed or pending) issued to
   * {@code subjectId} within {@code tenant}.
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
   * {@code InMemoryPasswordResetTokenStore.CAPACITY_NAMESPACE + "-capacity-exceeded"}.</p>
   *
   * @param record record to store; must not be {@code null}
   * @return the number of older records of the subject that were removed, or
   *     {@link TokenRequestRefusal.CapacityExceeded} when the store is full of other open
   *     links
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  default Result<Integer, TokenRequestRefusal.CapacityExceeded> replaceForSubject(
      PasswordResetTokenRecord record) {
    Objects.requireNonNull(record, "record must not be null");
    String capacityCode = CapacityBound.capacityExceededCode(InMemoryPasswordResetTokenStore.CAPACITY_NAMESPACE);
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
