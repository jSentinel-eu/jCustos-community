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
package eu.jsentinel.jcustos.credential.token.single;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Storage of tokens that are redeemed at most once (ER07-B, CWE-362, CWE-640, CWE-770).
 *
 * <p>Two operations carry the security of every single-use flow, and each is one atomic step of
 * the store:</p>
 * <ul>
 *   <li>{@link #issueReplacingOpen} stores fresh records and, when the {@link SiblingRule} says
 *       so, retires the open siblings of the same owner and purpose. Overlapping calls for one
 *       owner therefore leave exactly the records of one call open.</li>
 *   <li>{@link #claim(SingleUseTokenRecord, Instant, SiblingRule)} consumes an open, unexpired
 *       record and, when the rule says so, retires the siblings in the same step - but only the
 *       record the caller verified: if its lookup key names another record by then, nothing is
 *       consumed ({@link ClaimOutcome.Stale}, RF08). Of any number of concurrent claims of one
 *       record exactly one succeeds.</li>
 * </ul>
 *
 * <p>Neither operation has a default implementation: "save, then retire" in two calls is exactly
 * the race this abstraction removes (NB04), and "find, then claim the key" is the race of RF08.
 * Implementations hold a lock or run a write transaction around each of them.
 * {@code SingleUseTokenStoreContract} in {@code jCustos-persistence-testkit} checks the
 * semantics with real threads.</p>
 *
 * <p>Records are never deleted when they leave {@link SingleUseState#OPEN}; only
 * {@link #purgeExpired(Instant)} removes them once they have expired, and a full store may purge
 * records that are no longer open or have expired to make room. A store never displaces an open,
 * unexpired record to make room: it refuses with {@link TokenCapacityExceeded} instead.</p>
 *
 * @param <R> the record type
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface SingleUseTokenStore<R extends SingleUseTokenRecord<R>> {

  /**
   * Stores {@code fresh} and, if {@code siblings} {@linkplain SiblingRule#retiresOnIssue()
   * retires on issue}, retires every open record of the same owner and purpose - atomically.
   *
   * <p>Capacity (NB04-1): the owner's open siblings that this call retires count as free. A full
   * store first purges records that are no longer open or have expired; if there is still no
   * room for {@code fresh}, it refuses with {@link TokenCapacityExceeded.Scope#STORE} and changes
   * nothing. An owner that replaces as many open records as it issues is therefore never refused
   * for the store's capacity. A store with a bound per owner refuses with
   * {@link TokenCapacityExceeded.Scope#OWNER} when the owner would hold more open records of the
   * purpose than that bound.</p>
   *
   * <p>Siblings that have already expired are marked {@link SingleUseState#EXPIRED} rather than
   * retired and are not counted.</p>
   *
   * @param owner    the owner of every fresh record; non-null
   * @param fresh    the records to store; non-empty, all {@link SingleUseState#OPEN}, of one
   *                 purpose, owned by {@code owner}, unexpired at {@code now}, with distinct
   *                 lookup keys
   * @param now      the issue time
   * @param siblings what happens to the owner's open records of the purpose
   * @return the number of open siblings retired, or why nothing was stored
   * @throws NullPointerException     for a {@code null} argument
   * @throws IllegalArgumentException for records that cannot be issued
   * @throws IllegalStateException    when a lookup key is already stored for the purpose; nothing
   *                                  is changed
   */
  Result<Integer, TokenCapacityExceeded> issueReplacingOpen(TokenOwner owner, List<R> fresh,
                                                           Instant now, SiblingRule siblings);

  /**
   * Consumes {@code verified} if the store still holds it under its lookup key, open and
   * unexpired, and, if {@code siblings} {@linkplain SiblingRule#retiresOnClaim() retires on
   * claim}, retires the owner's other open records of the purpose in the same atomic step.
   *
   * <p>The claim is bound to the record the caller verified (RF08). The store reads the record
   * stored under {@code verified.lookupKey()} in {@code verified.purpose()} and compares it with
   * {@code verified} through {@link SingleUseTokenRecords#isSameRecord}, inside the same atomic
   * step as the transition. When the key names another record - {@code verified} was purged
   * after it was closed or had expired, and the key was issued again in the meantime - the claim
   * changes nothing and reports {@link ClaimOutcome.Stale}. A store that consumed whatever
   * record held the key would let a token whose secret matched a retired record redeem a fresh
   * record its holder never saw.</p>
   *
   * <p>When the stored record is {@code verified}: an open record that has expired at
   * {@code now} becomes {@link SingleUseState#EXPIRED} and is reported as
   * {@link ClaimOutcome.Expired}; a record in any other final state is reported with that state
   * and left unchanged - whatever state {@code verified} was read in.</p>
   *
   * <p>The store does not check the presented secret; the caller looks the record up with
   * {@link #find}, verifies the secret against it and then claims exactly that record.</p>
   *
   * @param verified the record the caller looked up with {@link #find} and verified; non-null
   * @param now      the time of the redemption; non-null
   * @param siblings what happens to the owner's other open records; non-null
   * @return what the claim did
   * @since 00.86.00
   */
  ClaimOutcome<R> claim(R verified, Instant now, SiblingRule siblings);

  /**
   * Consumes whatever record of {@code purpose} is stored under {@code lookupKey} now: looks it
   * up with {@link #find} and claims exactly that record with
   * {@link #claim(SingleUseTokenRecord, Instant, SiblingRule)}. For callers that hold no
   * verified record - closing a token that is used up, for instance. A caller that verified a
   * secret against a record claims that record instead; this method would claim a record issued
   * under the same key after that one was purged (RF08).
   *
   * <p>A key issued again between the lookup and the claim yields {@link ClaimOutcome.Stale}
   * rather than the consumption of the newer record.</p>
   *
   * @param purpose   the purpose; non-null
   * @param lookupKey the lookup key; non-null
   * @param now       the time of the redemption; non-null
   * @param siblings  what happens to the owner's other open records; non-null
   * @return what the claim did; {@link ClaimOutcome.Unknown} when no record has the key
   */
  default ClaimOutcome<R> claim(TokenPurpose purpose, String lookupKey, Instant now,
                                SiblingRule siblings) {
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(lookupKey, "lookupKey");
    Objects.requireNonNull(now, "now");
    Objects.requireNonNull(siblings, "siblings");
    Optional<R> found = find(purpose, lookupKey);
    if (found.isEmpty()) {
      return new ClaimOutcome.Unknown<>();
    }
    return claim(found.get(), now, siblings);
  }

  /**
   * The record of {@code purpose} with {@code lookupKey}, in whatever state it is.
   *
   * @param purpose   the purpose; non-null
   * @param lookupKey the lookup key; non-null
   * @return the record, or empty when none is stored
   */
  Optional<R> find(TokenPurpose purpose, String lookupKey);

  /**
   * The owner's records of {@code purpose} that are open and unexpired at {@code now}.
   *
   * @param owner   the owner; non-null
   * @param purpose the purpose; non-null
   * @param now     the time to judge the expiry by; non-null
   * @return the redeemable records, never {@code null}
   */
  List<R> openFor(TokenOwner owner, TokenPurpose purpose, Instant now);

  /**
   * Retires every open record of the owner and purpose - when the account is locked, its
   * password changed or an administrator withdraws the token. Records that have expired at
   * {@code now} are marked {@link SingleUseState#EXPIRED} instead and not counted.
   *
   * @param owner   the owner; non-null
   * @param purpose the purpose; non-null
   * @param now     the time of the retirement; non-null
   * @return the number of records retired
   */
  int retireOpen(TokenOwner owner, TokenPurpose purpose, Instant now);

  /**
   * Removes every record, of any purpose and state, that has expired at {@code now}.
   *
   * @param now the time to judge the expiry by; non-null
   * @return the number of records removed
   */
  int purgeExpired(Instant now);
}
