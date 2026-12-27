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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.reset.InMemoryResetTokenStore;
import eu.jsentinel.jcustos.credential.reset.ResetTokenCapacityExceeded;
import eu.jsentinel.jcustos.credential.reset.ResetTokenClaim;
import eu.jsentinel.jcustos.credential.reset.ResetTokenRecord;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStatus;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStore;
import eu.jsentinel.jcustos.credential.reset.ResetTokenUpdateResult;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Eclipse-Store-backed {@link ResetTokenStore} of the "forgot password" flow of the credential
 * store (family A, {@code credential.reset}; ER07-B.3, gap G16). Until 00.86.00 that flow had
 * no persistent store: its links were lost with every restart.
 *
 * <p>The links are kept in the single-use table of the purpose
 * {@link TokenPurpose#PASSWORD_RESET} as {@link ResetLink} records; the status a credential had
 * before the reset (JS-SEC-121) in a table of its own next to it. Every operation runs under
 * the storage's lock, and every write operation stores what it changed in one transaction, so
 * {@link #replaceOpenTokens} and {@link #consumeRetiringOpenTokens} are atomic as the
 * interface asks (NB04, ER07-B, CWE-362): {@code ResetTokenStores.isAtomic(store)} is
 * {@code true}, and the reset service redeems a link and retires its siblings in one step.</p>
 *
 * <p>Bounded like {@link InMemoryResetTokenStore} (JS-SEC-074, CWE-770): at most
 * {@link EclipseStoreJCustosStorage#maxEntries()} links. A full store first drops links that
 * are no longer issued or have expired - gated, so a store full of open links refuses without
 * a scan - and then refuses: {@link #save} with an {@link IllegalStateException} whose message
 * starts with {@code credential/reset-token-store-capacity-exceeded}, {@link #replaceOpenTokens}
 * with {@link ResetTokenCapacityExceeded}. An account that replaces its open link is never
 * refused, and an open link of another account is never displaced.</p>
 */
final class EclipseStoreResetTokenStore implements ResetTokenStore {

  private static final TokenPurpose PURPOSE = TokenPurpose.PASSWORD_RESET;

  private final EclipseStoreJCustosStorage storage;

  EclipseStoreResetTokenStore(EclipseStoreJCustosStorage storage) {
    this.storage = Objects.requireNonNull(storage, "storage");
  }

  /**
   * {@inheritDoc}
   *
   * <p>Serialised with {@link #replaceOpenTokens} under the write lock, so two concurrent inserts
   * cannot both pass the capacity check.</p>
   *
   * @throws IllegalStateException {@code credential/reset-token-store-capacity-exceeded} when the
   *                               store is full of open links, or when the selector is already
   *                               stored
   */
  @Override
  public void save(ResetTokenRecord record) {
    Objects.requireNonNull(record, "record");
    storage.update(() -> {
      SingleUsePurposeTable table = table();
      Instant now = storage.now();
      if (table.size() >= storage.maxEntries() && !table.contains(record.selector())) {
        if (table.purgeCanFree(now)) {
          table.purge(now, true);
        }
        if (table.size() >= storage.maxEntries()) {
          throw new IllegalStateException(capacityCode() + ": " + storage.maxEntries());
        }
      }
      insert(table, ResetLink.of(record, now));
    });
  }

  /**
   * {@inheritDoc}
   *
   * <p>Atomic: under the write lock the capacity is checked with the account's open links
   * counted as free, those links are marked {@link ResetTokenStatus#EXPIRED} and the new record
   * is stored, in one transaction. A refusal changes nothing.</p>
   */
  @Override
  public Result<Integer, ResetTokenCapacityExceeded> replaceOpenTokens(ResetTokenRecord record) {
    Objects.requireNonNull(record, "record");
    return storage.write(() -> {
      SingleUsePurposeTable table = table();
      if (table.contains(record.selector())) {
        throw new IllegalStateException("reset token already exists for selector");
      }
      Instant now = storage.now();
      TokenOwner owner = TokenOwner.of(record.username());
      List<ResetLink> open = openOf(table, owner);
      if (table.size() >= storage.maxEntries()) {
        if (table.purgeCanFree(now)) {
          table.purge(now, true);
          open = openOf(table, owner);
        }
        if (table.size() - open.size() >= storage.maxEntries()) {
          return Result.failure(new ResetTokenCapacityExceeded(capacityCode()));
        }
      }
      int retired = retire(table, open, now);
      if (table.size() >= storage.maxEntries()) {
        // The links just retired are dead now and make the room the check above promised.
        table.removeAll(open);
      }
      insert(table, ResetLink.of(record, now));
      return Result.success(retired);
    });
  }

  /**
   * {@inheritDoc}
   *
   * <p>Atomic: under the write lock - the lock of {@link #replaceOpenTokens} - the link is
   * claimed and the account's other open links are marked {@link ResetTokenStatus#EXPIRED}, in
   * one transaction.</p>
   *
   * <p>SL196, decision SL196-D1: the claim only closes links; the new password is set by the
   * caller after it has returned. Should the transaction fail, the closure is kept in this
   * process and stored with the next successful write, as a claim of the single-use store is:
   * the caller sees the failure, and the link stays used.</p>
   */
  @Override
  public Optional<ResetTokenClaim> consumeRetiringOpenTokens(String selector) {
    Objects.requireNonNull(selector, "selector");
    return storage.writeRestriction(() -> {
      SingleUsePurposeTable table = table();
      Instant now = storage.now();
      if (!(transition(table, selector, ResetTokenStatus.ISSUED, ResetTokenStatus.CONSUMED, now)
          instanceof ResetTokenUpdateResult.Updated claimed)) {
        return Optional.<ResetTokenClaim>empty();
      }
      ResetTokenRecord consumed = claimed.newRecord();
      int retired = retire(table, openOf(table, TokenOwner.of(consumed.username())), now);
      return Optional.of(new ResetTokenClaim(consumed, retired));
    });
  }

  /**
   * {@inheritDoc}
   *
   * <p>One write operation: every open link of the account is marked
   * {@link ResetTokenStatus#EXPIRED} in one transaction.</p>
   */
  @Override
  public int retireOpenTokens(String username) {
    Objects.requireNonNull(username, "username");
    return storage.writeRestriction(() -> {
      SingleUsePurposeTable table = table();
      return retire(table, openOf(table, TokenOwner.of(username)), storage.now());
    });
  }

  @Override
  public Optional<ResetTokenRecord> findBySelector(String selector) {
    Objects.requireNonNull(selector, "selector");
    return storage.read(() -> {
      SingleUsePurposeTable table = existingTable();
      return table == null
          ? Optional.<ResetTokenRecord>empty()
          : Optional.ofNullable(link(table.get(selector))).map(ResetLink::toRecord);
    });
  }

  @Override
  public List<ResetTokenRecord> findByUsername(String username) {
    Objects.requireNonNull(username, "username");
    return storage.read(() -> {
      SingleUsePurposeTable table = existingTable();
      if (table == null) {
        return List.<ResetTokenRecord>of();
      }
      List<ResetTokenRecord> found = new ArrayList<>();
      for (SingleUseTokenRecord<?> record : table.allOf(TokenOwner.of(username))) {
        found.add(link(record).toRecord());
      }
      return List.copyOf(found);
    });
  }

  @Override
  public ResetTokenUpdateResult markConsumedIfCurrent(String selector,
                                                      ResetTokenStatus expectedStatus) {
    return transitionInWrite(selector, expectedStatus, ResetTokenStatus.CONSUMED);
  }

  @Override
  public ResetTokenUpdateResult markExpiredIfCurrent(String selector,
                                                     ResetTokenStatus expectedStatus) {
    return transitionInWrite(selector, expectedStatus, ResetTokenStatus.EXPIRED);
  }

  /**
   * {@inheritDoc}
   *
   * <p>Kept next to the links, so it survives a restart.</p>
   */
  @Override
  public void rememberStatusBeforeReset(String username, CredentialStatus status) {
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(status, "status");
    storage.update(() -> storage.tables().resetStatusBeforeReset.put(username, status));
  }

  @Override
  public Optional<CredentialStatus> statusBeforeReset(String username) {
    Objects.requireNonNull(username, "username");
    return storage.read(() ->
        Optional.ofNullable(storage.tables().resetStatusBeforeReset.get(username)));
  }

  @Override
  public void forgetStatusBeforeReset(String username) {
    Objects.requireNonNull(username, "username");
    storage.update(() -> storage.tables().resetStatusBeforeReset.remove(username));
  }

  // ── helpers; the caller holds a lock ────────────────────────────────

  private static String capacityCode() {
    return CapacityBound.capacityExceededCode(InMemoryResetTokenStore.CAPACITY_NAMESPACE);
  }

  private ResetTokenUpdateResult transitionInWrite(String selector, ResetTokenStatus expected,
                                                   ResetTokenStatus target) {
    Objects.requireNonNull(selector, "selector");
    Objects.requireNonNull(expected, "expected");
    return storage.write(() -> {
      SingleUsePurposeTable table = existingTable();
      return table == null
          ? ResetTokenUpdateResult.NotFound.INSTANCE
          : transition(table, selector, expected, target, storage.now());
    });
  }

  /** Compare-and-set of the status, as the in-memory store does it. Caller holds the write lock. */
  private static ResetTokenUpdateResult transition(SingleUsePurposeTable table, String selector,
                                                   ResetTokenStatus expected,
                                                   ResetTokenStatus target, Instant now) {
    ResetLink current = link(table.get(selector));
    if (current == null) {
      return ResetTokenUpdateResult.NotFound.INSTANCE;
    }
    if (current.status() != expected) {
      return ResetTokenUpdateResult.Stale.INSTANCE;
    }
    ResetLink next = current.withStatus(target, now);
    table.replace(current, next);
    return new ResetTokenUpdateResult.Updated(next.toRecord());
  }

  /**
   * Marks the open links {@link ResetTokenStatus#EXPIRED}.
   *
   * @return the number of links marked, as {@link InMemoryResetTokenStore} counts them
   */
  private static int retire(SingleUsePurposeTable table, List<ResetLink> open, Instant now) {
    for (ResetLink sibling : open) {
      table.replace(sibling, sibling.withStatus(ResetTokenStatus.EXPIRED, now));
    }
    return open.size();
  }

  /** Still-ISSUED links of the owner, in issue order. */
  private static List<ResetLink> openOf(SingleUsePurposeTable table, TokenOwner owner) {
    List<ResetLink> open = new ArrayList<>();
    for (SingleUseTokenRecord<?> record : table.openOf(owner)) {
      open.add(link(record));
    }
    return open;
  }

  private static void insert(SingleUsePurposeTable table, ResetLink link) {
    if (table.contains(link.lookupKey())) {
      throw new IllegalStateException("reset token already exists for selector");
    }
    table.insert(link);
  }

  private static ResetLink link(SingleUseTokenRecord<?> record) {
    return (ResetLink) record;
  }

  /** The table of the purpose, or {@code null} while none was created. */
  private SingleUsePurposeTable existingTable() {
    SingleUsePurposeTable table = storage.tables().singleUseTokens.get(PURPOSE.name());
    requireLinks(table);
    return table;
  }

  /** The table of the purpose, created on first use. Caller holds the write lock. */
  private SingleUsePurposeTable table() {
    SingleUsePurposeTable table = existingTable();
    if (table == null) {
      table = new SingleUsePurposeTable(ResetLink.class.getName());
      table.attach(storage.journal());
      storage.tables().singleUseTokens.put(PURPOSE.name(), table);
    }
    return table;
  }

  private static void requireLinks(SingleUsePurposeTable table) {
    if (table != null && !table.recordType().equals(ResetLink.class.getName())) {
      throw new IllegalStateException(EclipseStoreSingleUseTokenStore.RECORD_TYPE_MISMATCH_CODE
          + ": the purpose " + PURPOSE.name() + " holds records of type " + table.recordType()
          + ", not the links of the reset-token store");
    }
  }
}
