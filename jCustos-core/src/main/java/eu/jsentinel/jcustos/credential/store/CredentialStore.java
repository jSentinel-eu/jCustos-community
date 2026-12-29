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
package eu.jsentinel.jcustos.credential.store;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Persistence-neutral credential store.
 *
 * <p>The store is the only place that knows how credentials are
 * persisted — file, RDBMS, key-value store. The security-core uses it
 * exclusively through this interface so the core never gains a
 * production database dependency.</p>
 *
 * <p>Updates are <em>compare-and-swap</em>: the caller supplies a
 * witness (the encoded hash or status it just read) and the store only
 * applies the change if the witness still matches the persisted value
 * (CWE-362 / CWE-367 / CWE-667). Blind overwrites are not supported —
 * callers must re-read, decide and retry.</p>
 *
 * <h2>Each operation writes only its own columns (SB88, CWE-362)</h2>
 * <p>An operation changes only its own components of the stored record and
 * leaves every other component as it is stored <em>at the moment of the
 * write</em>, not as it was when the operation read the row. The hash
 * operations own {@code encodedHash}, {@code version} and {@code updatedAt};
 * {@link #replaceSecretIfCurrent} also owns {@code secretChangedAt} and
 * {@code compromisedSince}. The status operations own {@code status},
 * {@code version}, {@code updatedAt} and {@code compromisedSince}. A status
 * change and a hash write that overlap on the same row therefore either both
 * take effect - the row holds the new status and the new hash - or one of them
 * reports {@link CredentialUpdateResult.Stale} and leaves no trace.</p>
 *
 * <p>A write that sends back a whole row computed from an earlier read - a
 * hand-written {@code UPDATE credentials SET <all columns> WHERE username = ?
 * AND encoded_hash = ?}, an ORM {@code merge} - keeps this promise only when
 * it is guarded by the version column ({@code WHERE version = ?}) or the
 * ORM's optimistic locking ({@code @Version}). Without the guard, a password
 * change that read the row before an administrator set it to
 * {@link CredentialStatus#COMPROMISED} writes the old status back, together
 * with an empty compromise marker, and the account is active again with the
 * new password.</p>
 *
 * <h2>Rotation proof (JS-SEC-161, CWE-284, CWE-620)</h2>
 * <p>{@link CredentialRecord} carries {@code secretChangedAt} and
 * {@code compromisedSince} since 00.84.00, and
 * {@code CredentialLifecycleService} refuses to return a credential to
 * {@link CredentialStatus#ACTIVE} while its stored secret is the one that was
 * declared compromised. That needs a store which persists both components,
 * writes a new secret through {@link #replaceSecretIfCurrent}, compares the
 * whole record in {@link #updateStatusIfUnchanged} and
 * {@link #replaceSecretIfUnchanged} and says so in
 * {@link #recordsSecretRotation()}. These operations are default methods
 * so that an existing store still compiles; the defaults record nothing,
 * and the lifecycle service then keeps a compromised credential on the way
 * through a reset - see {@link #recordsSecretRotation()}.</p>
 *
 * <h2>One record per canonical name (SC113, JS-SEC-123, CWE-178)</h2>
 * <p>The login throttle counts failures per canonical user name - by default
 * {@code SubjectKeyCanonicalizer.defaults()}: NFKC, lower case in
 * {@link java.util.Locale#ROOT}, trimmed. A store has to agree with it on
 * which spellings are one account: {@link #findByUsername} finds the record
 * of {@code alice} under {@code ALICE} as well, and the application never
 * creates a second record whose name has the same canonical form as an
 * existing one. A store that compares names exactly and admits both
 * {@code alice} and {@code Alice} lets the owner of {@code Alice} share the
 * failure counter of {@code alice} and reset it with every sign-in of their
 * own, so a guesser never reaches the lockout. A throttle configured with a
 * canonicaliser of its own needs a store that uses the same one. The record
 * keeps the spelling it was created with in {@link CredentialRecord#username()};
 * the reset and password-change services address the account with that
 * name.</p>
 *
 * <h2>Tenancy (SC181)</h2>
 * <p>The key is the canonical user name; no operation takes a
 * {@link eu.jsentinel.jcustos.authorization.api.tenant.TenantId}. One store serves
 * one tenant per instance: two tenants that share a store share the record of every user name
 * they both use - its hash, its status and its compromise marker. A multi-tenant application
 * keeps a separate store per tenant or qualifies the user name with the tenant before it
 * reaches the store; the same holds for {@link
 * eu.jsentinel.jcustos.credential.history.PasswordHistoryStore}, {@link
 * eu.jsentinel.jcustos.credential.reset.ResetTokenStore} and the services over them.</p>
 *
 * <p>The testkit's {@code CredentialStoreContract} checks a store against
 * this: the compare-and-swap of every operation, sequentially and with 16
 * concurrent callers over one witness, the rotation proof, and - since
 * 00.85.00 (SB88) - a status change racing a rehash and a new secret on the
 * same row. A race shows a fault only when the writes overlap; the contract
 * repeats it in many rounds, but cannot prove a store correct.</p>
 */
public interface CredentialStore {

  /**
   * Looks up the credential row for {@code username}. Returns
   * {@link Optional#empty()} when the username is unknown. Every spelling
   * with the same canonical form finds the same row - see "One record per
   * canonical name" above (SC113).
   */
  Optional<CredentialRecord> findByUsername(String username);

  /**
   * Atomically replaces the stored hash if it still matches
   * {@code expectedEncodedHash}. Writes {@code encodedHash}, {@code version}
   * and {@code updatedAt} only; the status, {@code secretChangedAt} and
   * {@code compromisedSince} stay as they are stored at the moment of the
   * write (SB88).
   *
   * @param username             credential identifier
   * @param expectedEncodedHash  witness; usually the {@code encodedHash}
   *                             that {@code findByUsername} just returned
   * @param newEncodedHash       new envelope to persist
   * @param when                 timestamp for {@code updatedAt}; the
   *                             store does not call {@link Instant#now}
   *                             itself so callers can inject a clock
   */
  CredentialUpdateResult updateHashIfCurrent(
      String username,
      String expectedEncodedHash,
      String newEncodedHash,
      Instant when);

  /**
   * Atomically replaces the stored status if it still matches
   * {@code expectedStatus}. Writes {@code status}, {@code version},
   * {@code updatedAt} and {@code compromisedSince} only, as
   * {@link CredentialRecord#withStatus} does; the hash and
   * {@code secretChangedAt} stay as they are stored at the moment of the
   * write (SB88).
   */
  CredentialUpdateResult updateStatusIfCurrent(
      String username,
      CredentialStatus expectedStatus,
      CredentialStatus newStatus,
      Instant when);

  /**
   * Atomically replaces the stored hash with the hash of a <em>new</em>
   * secret if the stored hash still matches {@code expectedEncodedHash} - a
   * password change or a consumed reset, not a rehash (JS-SEC-161). In the
   * same step the record's {@link CredentialRecord#secretChangedAt()} becomes
   * {@code when} and its compromise marker is cleared, as
   * {@link CredentialRecord#withNewSecret} does. The status stays as it is
   * stored at the moment of the write; a concurrent status change is not
   * undone (SB88).
   *
   * <p>The caller guarantees that {@code newEncodedHash} encodes a different
   * secret than the witness (SB22, CWE-620). The store cannot check it: a fresh
   * salt changes every hash, so the hash of the stored password looks new.
   * {@code PasswordChangeService} compares the new password with the verified
   * current one, and {@code PasswordResetService} verifies it against the
   * stored hash, before they call this method.</p>
   *
   * <p>The default calls {@link #updateHashIfCurrent}: the hash is replaced,
   * the change is not recorded, and a compromise marker the store keeps stays
   * set - the credential then cannot return to {@code ACTIVE} until the store
   * implements this method.</p>
   *
   * <p><strong>Not for callers that judged the record before the write</strong>
   * (SL044, CWE-367): the hash is the only witness, and a status change does
   * not change the hash. A caller that read the record, decided on its status
   * or compromise marker and then writes a new secret uses
   * {@link #replaceSecretIfUnchanged} instead; otherwise an administrator's
   * {@code ACTIVE -> COMPROMISED -> DISABLED} in between is overwritten and the
   * marker cleared.</p>
   *
   * @param username            credential identifier
   * @param expectedEncodedHash witness; the {@code encodedHash} just read
   * @param newEncodedHash      envelope of the new secret
   * @param when                instant of the change
   * @return the outcome of the compare-and-swap
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  default CredentialUpdateResult replaceSecretIfCurrent(
      String username,
      String expectedEncodedHash,
      String newEncodedHash,
      Instant when) {
    return updateHashIfCurrent(username, expectedEncodedHash, newEncodedHash, when);
  }

  /**
   * Atomically replaces the stored hash with the hash of a <em>new</em>
   * secret if the stored record is still {@code witness} - compared as a
   * whole, version included, not only by its hash (SL044, CWE-367). This is
   * the write for a caller that judged the record before the change: the
   * status, the compromise marker, a secret rotation still outstanding. A
   * status change in between - {@code ACTIVE -> COMPROMISED -> DISABLED}
   * while a password change computes its hashes - does not change the hash,
   * but it changes the record, and the update is refused as
   * {@link CredentialUpdateResult.Stale}; the compromise marker stays set.
   * Writes the same components as {@link #replaceSecretIfCurrent}, and the
   * caller gives the same guarantee that the new hash encodes a different
   * secret (SB22).
   *
   * <p>The default compares the hash only, through
   * {@link #replaceSecretIfCurrent}; with it, such an interleaving is not
   * noticed. That is sufficient for a store with
   * {@link #recordsSecretRotation()} {@code == false}, whose lifecycle refuses
   * {@code COMPROMISED -> DISABLED} and {@code COMPROMISED -> MUST_CHANGE}
   * anyway. A store that keeps the rotation proof must override this method
   * and compare the whole record, as {@link #updateStatusIfUnchanged} does.</p>
   *
   * @param witness        the record the caller read and judged; non-null
   * @param newEncodedHash envelope of the new secret; non-null
   * @param when           instant of the change; non-null
   * @return the outcome of the compare-and-swap
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default CredentialUpdateResult replaceSecretIfUnchanged(
      CredentialRecord witness,
      String newEncodedHash,
      Instant when) {
    Objects.requireNonNull(witness, "witness");
    return replaceSecretIfCurrent(witness.username(), witness.encodedHash(), newEncodedHash, when);
  }

  /**
   * Atomically replaces the stored status if the stored record is still
   * {@code witness} - compared as a whole, version included, not only by its
   * status (JS-SEC-161). A caller that judged the record before it asks for
   * the change - is a rotation still outstanding? - is sure that the record it
   * judged is the one it changes; a status that went away and came back in
   * between ({@code DISABLED -> COMPROMISED -> DISABLED}) refuses the update
   * as {@link CredentialUpdateResult.Stale}. Writes the same components as
   * {@link #updateStatusIfCurrent}.
   *
   * <p>The default compares the status only, through
   * {@link #updateStatusIfCurrent}; with it, such an interleaving is not
   * noticed.</p>
   *
   * @param witness   the record the caller read and judged; non-null
   * @param newStatus status to write; non-null
   * @param when      timestamp for {@code updatedAt}; non-null
   * @return the outcome of the compare-and-swap
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  default CredentialUpdateResult updateStatusIfUnchanged(
      CredentialRecord witness,
      CredentialStatus newStatus,
      Instant when) {
    Objects.requireNonNull(witness, "witness");
    return updateStatusIfCurrent(witness.username(), witness.status(), newStatus, when);
  }

  /**
   * Whether this store keeps the rotation proof of JS-SEC-161: it persists
   * {@link CredentialRecord#secretChangedAt()} and
   * {@link CredentialRecord#compromisedSince()}, moves statuses through
   * {@link CredentialRecord#withStatus} (or equivalent code) and implements
   * {@link #replaceSecretIfCurrent}, {@link #replaceSecretIfUnchanged} (since
   * 00.87.00, SL044) and {@link #updateStatusIfUnchanged}.
   *
   * <p>The default is {@code false}. For such a store the lifecycle service
   * cannot carry the knowledge that a credential was compromised past the
   * status {@code COMPROMISED}, and therefore refuses the transitions that
   * would keep the compromised secret in place - {@code COMPROMISED -> DISABLED}
   * and {@code COMPROMISED -> MUST_CHANGE}; the way out is the reset
   * ({@code COMPROMISED -> RESET_PENDING}), which writes a new secret.</p>
   *
   * @return {@code true} when the store keeps the rotation proof
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  default boolean recordsSecretRotation() {
    return false;
  }
}
