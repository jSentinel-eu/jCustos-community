/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.reset;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Persistence-neutral storage of password-reset tokens.
 *
 * <p>The store never logs verifier values or digests (CWE-209). It
 * supports CAS transitions on the {@link ResetTokenStatus} field so
 * tokens are guaranteed to be single-use even under concurrent
 * consume attempts (CWE-362, CWE-640).</p>
 *
 * <p>Since 00.86.00 (ER07-B) the reset service keeps its links through the single-use token
 * core ({@link eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore}); a
 * {@code ResetTokenStore} is put onto that core by {@link ResetTokenStores#asSingleUse}. Issuing
 * runs through {@link #replaceOpenTokens(ResetTokenRecord)}, redeeming through
 * {@link #consumeRetiringOpenTokens(String)}. A store that keeps the default of either method is
 * not atomic in that step; the adapter reports this once with the diagnostic
 * {@code credential/legacy-reset-store-not-atomic}. New stores implement both methods
 * atomically.</p>
 *
 * <h2>Tenancy (SC181)</h2>
 * <p>Links are kept per user name; no operation takes a
 * {@link eu.jsentinel.jcustos.authorization.api.tenant.TenantId}, and the adapter onto the
 * single-use core keeps the default tenant only ({@code LegacyResetTokenStoreAdapter} refuses
 * any other). One store serves one tenant per instance: two tenants that share it share the
 * open links, the retirement of siblings and the status remembered before a reset of every user
 * name they both use. A multi-tenant application keeps a store per tenant - with Eclipse Store a
 * separate storage, because every {@code resetTokenStore()} of one storage works on the same
 * table - or qualifies the user name with the tenant (see
 * {@link eu.jsentinel.jcustos.credential.store.CredentialStore}).</p>
 */
public interface ResetTokenStore {

  /**
   * Inserts a freshly issued token. Implementations may throw when a
   * record with the same selector already exists; in practice the
   * selector entropy makes that impossible to hit by accident.
   */
  void save(ResetTokenRecord record);

  /**
   * Looks up a token by selector. Verifier digests are never compared
   * here; that is the reset service's job.
   */
  Optional<ResetTokenRecord> findBySelector(String selector);

  /**
   * Lists every token issued for {@code username}, regardless of status.
   * The reset service uses it to retire open siblings when a new token is
   * issued and when one is consumed (JS-SEC-074, CWE-640): an intercepted
   * older link must not reset the password a second time.
   *
   * @param username the credential's username; non-blank
   * @return the records in no particular order, empty when none exist
   * @since 00.84.00
   */
  List<ResetTokenRecord> findByUsername(String username);

  /**
   * Atomically marks the token CONSUMED if its current status still
   * matches {@code expectedStatus}.
   */
  ResetTokenUpdateResult markConsumedIfCurrent(
      String selector, ResetTokenStatus expectedStatus);

  /**
   * Atomically marks the token EXPIRED if its current status still
   * matches {@code expectedStatus}. Called lazily when verification
   * notices the expiry, so audit timelines stay accurate.
   */
  ResetTokenUpdateResult markExpiredIfCurrent(
      String selector, ResetTokenStatus expectedStatus);

  /**
   * Marks every still-{@link ResetTokenStatus#ISSUED} token of
   * {@code username} {@link ResetTokenStatus#EXPIRED}. Used when the
   * credential changed by another route — a password change with the
   * current password — so that a link issued earlier cannot replace the
   * new password afterwards (JS-SEC-128, CWE-613, CWE-640).
   *
   * <p>The default walks {@link #findByUsername(String)} and retires each
   * record through {@link #markExpiredIfCurrent}; a token that a
   * concurrent consume claims first is left alone. Stores may override it
   * with a single bulk statement.</p>
   *
   * @param username the credential's username; non-blank
   * @return number of tokens retired
   * @since 00.84.00
   */
  default int retireOpenTokens(String username) {
    int retired = 0;
    for (ResetTokenRecord record : findByUsername(username)) {
      if (record.status() != ResetTokenStatus.ISSUED) {
        continue;
      }
      if (markExpiredIfCurrent(record.selector(), ResetTokenStatus.ISSUED)
          instanceof ResetTokenUpdateResult.Updated) {
        retired++;
      }
    }
    return retired;
  }

  /**
   * Stores the freshly issued {@code record} as the only open token of its account: every
   * other still-{@link ResetTokenStatus#ISSUED} token of {@link ResetTokenRecord#username()}
   * is marked {@link ResetTokenStatus#EXPIRED} (JS-SEC-074, CWE-640: only the newest link
   * works). The reset service issues every link through this method.
   *
   * <p>Implementations make the replacement atomic with respect to concurrent calls for the
   * same account (NB04, CWE-362): two requests that overlap must not both leave their link
   * open. The capacity is checked in the same step, with the account's open tokens that the
   * new one replaces counted as free, so a full store refuses an account without an open link
   * and still lets an account with one replace it. A refusal changes nothing - the link the
   * account already holds stays valid. The bundled {@link InMemoryResetTokenStore} does all of
   * this under its lock.</p>
   *
   * <p>The default implementation is not atomic. It stores the record with {@link #save} first
   * and only then retires the account's other open tokens through
   * {@link #markExpiredIfCurrent}. That order keeps the guarantee that matters for security:
   * of two overlapping calls the later sweep sees the other's record, so at most one link stays
   * open - under an unlucky interleaving none does, and the owner has to ask again. A
   * {@code save} that fails leaves the open links as they were. The default recognises a full
   * store by an {@link IllegalStateException} whose message starts with
   * {@code InMemoryResetTokenStore.CAPACITY_NAMESPACE + "-capacity-exceeded"} and rethrows
   * every other failure.</p>
   *
   * @param record the freshly issued token; non-null, status {@link ResetTokenStatus#ISSUED}
   * @return the number of open tokens retired, or {@link ResetTokenCapacityExceeded} when the
   *     store is full of other open links
   * @throws IllegalStateException when a record with the same selector already exists
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  default Result<Integer, ResetTokenCapacityExceeded> replaceOpenTokens(ResetTokenRecord record) {
    Objects.requireNonNull(record, "record");
    String capacityCode = CapacityBound.capacityExceededCode(InMemoryResetTokenStore.CAPACITY_NAMESPACE);
    try {
      save(record);
    } catch (IllegalStateException failure) {
      String message = failure.getMessage();
      if (message != null && message.startsWith(capacityCode)) {
        return Result.failure(new ResetTokenCapacityExceeded(capacityCode));
      }
      throw failure;
    }
    int retired = 0;
    for (ResetTokenRecord sibling : findByUsername(record.username())) {
      if (sibling.status() != ResetTokenStatus.ISSUED
          || sibling.selector().equals(record.selector())) {
        continue;
      }
      if (markExpiredIfCurrent(sibling.selector(), ResetTokenStatus.ISSUED)
          instanceof ResetTokenUpdateResult.Updated) {
        retired++;
      }
    }
    return Result.success(retired);
  }

  /**
   * Redeems the link with {@code selector}: marks it {@link ResetTokenStatus#CONSUMED} if it is
   * still {@link ResetTokenStatus#ISSUED} and, in the same step, marks every other
   * still-{@code ISSUED} link of its account {@link ResetTokenStatus#EXPIRED} (ER07-B,
   * JS-SEC-074, CWE-640: once one link was used, no other link of the account may reset the
   * password a second time). The reset service redeems every link through this method.
   *
   * <p>Implementations make the step atomic with respect to concurrent redemptions and to
   * {@link #replaceOpenTokens} (CWE-362): of two open links of one account redeemed at the same
   * time exactly one is consumed, and the other is found retired. The bundled
   * {@link InMemoryResetTokenStore} does this under its lock; the
   * {@code ResetTokenStoreContract} of {@code jCustos-persistence-testkit} checks it with
   * concurrent redemptions. The expiry is not checked here; the caller checks it first.</p>
   *
   * <p>The default implementation is not atomic: it claims the link with
   * {@link #markConsumedIfCurrent} and only then retires the siblings through
   * {@link #markExpiredIfCurrent}, as the reset service did up to 00.85.00. Two links of one
   * account redeemed at the same time can then both be claimed. The reset service still lets
   * only one of them write a password - the compare-and-swap on the stored hash refuses the
   * other with {@code UPDATE_CONFLICT} - but both links are spent.
   * {@code ResetTokenStores.isAtomic(ResetTokenStore)} reports whether a store relies on a
   * default.</p>
   *
   * @param selector the selector of the link; non-null
   * @return the consumed record and the number of retired siblings, or empty when no link with
   *     the selector is {@code ISSUED} - unknown, or claimed, retired or expired meanwhile
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  default Optional<ResetTokenClaim> consumeRetiringOpenTokens(String selector) {
    Objects.requireNonNull(selector, "selector");
    if (!(markConsumedIfCurrent(selector, ResetTokenStatus.ISSUED)
        instanceof ResetTokenUpdateResult.Updated claimed)) {
      return Optional.empty();
    }
    ResetTokenRecord consumed = claimed.newRecord();
    int retired = 0;
    for (ResetTokenRecord sibling : findByUsername(consumed.username())) {
      if (sibling.status() != ResetTokenStatus.ISSUED || sibling.selector().equals(selector)) {
        continue;
      }
      if (markExpiredIfCurrent(sibling.selector(), ResetTokenStatus.ISSUED)
          instanceof ResetTokenUpdateResult.Updated) {
        retired++;
      }
    }
    return Optional.of(new ResetTokenClaim(consumed, retired));
  }

  /**
   * Remembers the status a credential had before a reset moved it to
   * {@link CredentialStatus#RESET_PENDING}, so that the reset service can
   * return it to that status when the last open token lapses unused
   * (JS-SEC-121, CWE-645). The reset service only records this for the
   * path out of {@link CredentialStatus#COMPROMISED}; a usable credential
   * keeps its status while a reset is open.
   *
   * <p>The default does nothing. A store that keeps the default never
   * reports an origin, and the reset service then leaves such a credential
   * in {@code RESET_PENDING} until a new link is consumed — the behaviour
   * before 00.84.00. Persistent stores should keep the value next to the
   * tokens so that it survives a restart.</p>
   *
   * @param username the credential's username; non-blank
   * @param status   the status to return to; non-null
   * @since 00.84.00
   */
  default void rememberStatusBeforeReset(String username, CredentialStatus status) {
    // optional capability — see the method comment
  }

  /**
   * @param username the credential's username; non-blank
   * @return the status recorded by {@link #rememberStatusBeforeReset}, or
   *     empty when none is recorded or the store does not keep it
   * @since 00.84.00
   */
  default Optional<CredentialStatus> statusBeforeReset(String username) {
    return Optional.empty();
  }

  /**
   * Drops the status recorded by {@link #rememberStatusBeforeReset} — the
   * reset was consumed, or the credential was returned to that status.
   *
   * @param username the credential's username; non-blank
   * @since 00.84.00
   */
  default void forgetStatusBeforeReset(String username) {
    // optional capability — see rememberStatusBeforeReset
  }
}
