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
import eu.jsentinel.jcustos.accountlifecycle.EmailVerificationTokenRecord;
import eu.jsentinel.jcustos.accountlifecycle.EmailVerificationTokenStore;
import eu.jsentinel.jcustos.accountlifecycle.TokenRequestRefusal;
import eu.jsentinel.jcustos.accountlifecycle.InMemoryEmailVerificationTokenStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * Eclipse-Store-backed {@link EmailVerificationTokenStore}.
 *
 * <p>JS-SEC-125 (CWE-770): a verification is requested for an address the caller chooses, so the store is bounded like its in-memory
 * counterpart (JS-SEC-074) — at most
 * {@link EclipseStoreJCustosStorage#maxEntries()} records. At the bound
 * consumed and expired records are dropped; when every record is still open,
 * a further {@link #save} fails with
 * {@code accountlifecycle/email-verification-token-store-capacity-exceeded}. Open tokens are never
 * pushed out by new ones: that would let a flood of requests cancel a link
 * somebody is about to use.</p>
 *
 * <p>SB17 (CWE-640, CWE-770): {@link #replaceForSubject} runs in one write transaction - the
 * capacity is checked with the subject's older records counted as free, the new record is
 * stored and only then are the older records removed. A full store refuses a subject without
 * an open link and lets a subject with one replace it; a refusal changes nothing.</p>
 *
 * <p>ER07-B.3 (CWE-613, CWE-640): the single-use store of
 * {@link EclipseStoreJCustosStorage#singleUseTokenStore(Class)} keeps the purpose
 * {@code EMAIL_VERIFICATION} in a table of its own and moves the open tokens of this table into it when it
 * first works on that purpose. So that a link is never redeemable once through each store,
 * this store writes through, in the same transaction: {@link #replaceForSubject} and
 * {@link #deleteBySubject} close the subject's other open records there, {@link #markConsumed}
 * closes the record with the same hash, and a stored open token is flagged for the next move.
 * Nothing is written there while the single-use table of the purpose does not exist.</p>
 */
final class EclipseStoreEmailVerificationTokenStore implements EmailVerificationTokenStore {

  /** The purpose of the single-use table this store writes through to (ER07-B.3). */
  private static final TokenPurpose PURPOSE = TokenPurpose.EMAIL_VERIFICATION;

  private final EclipseStoreJCustosStorage storage;

  EclipseStoreEmailVerificationTokenStore(EclipseStoreJCustosStorage storage) {
    this.storage = storage;
  }

  @Override
  public Optional<EmailVerificationTokenRecord> findByHash(String tokenHash) {
    requireNonBlank(tokenHash);
    return storage.read(() -> Optional.ofNullable(storage.tables().emailVerificationTokens.get(tokenHash)));
  }

  @Override
  public void save(EmailVerificationTokenRecord record) {
    requireNonNull(record, "record must not be null");
    storage.update(() -> {
      StoredTable<String, EmailVerificationTokenRecord> tokens = storage.tables().emailVerificationTokens;
      if (tokens.size() >= storage.maxEntries() && !tokens.containsKey(record.tokenHash())) {
        tokens.dropDead(storage.now()); // consumed and expired records
        if (tokens.size() >= storage.maxEntries()) {
          throw new IllegalStateException(CapacityBound.capacityExceededCode(
              InMemoryEmailVerificationTokenStore.CAPACITY_NAMESPACE) + ": " + storage.maxEntries());
        }
      }
      tokens.put(record.tokenHash(), record);
      if (!record.isConsumed()) {
        storage.noteEarlierTokenStored(PURPOSE);
      }
    });
  }

  @Override
  public Result<Integer, TokenRequestRefusal.CapacityExceeded> replaceForSubject(EmailVerificationTokenRecord record) {
    requireNonNull(record, "record must not be null");
    return storage.write(() -> {
      StoredTable<String, EmailVerificationTokenRecord> tokens = storage.tables().emailVerificationTokens;
      List<String> older = olderOf(tokens, record);
      if (!hasRoom(tokens, record, older.size())) {
        tokens.dropDead(storage.now()); // consumed and expired records
        older = olderOf(tokens, record);
        if (!hasRoom(tokens, record, older.size())) {
          return Result.failure(new TokenRequestRefusal.CapacityExceeded(
              CapacityBound.capacityExceededCode(InMemoryEmailVerificationTokenStore.CAPACITY_NAMESPACE)));
        }
      }
      tokens.put(record.tokenHash(), record);
      for (String hash : older) {
        tokens.remove(hash);
      }
      // ER07-B.3: what this link supersedes is superseded in the single-use table, too
      storage.closeSingleUseOpen(PURPOSE, ownerOf(record.tenant(), record.subjectId()),
          record.tokenHash());
      if (!record.isConsumed()) {
        storage.noteEarlierTokenStored(PURPOSE);
      }
      return Result.success(older.size());
    });
  }

  /** Hashes of the records of {@code record}'s subject other than {@code record} itself. */
  private static List<String> olderOf(StoredTable<String, EmailVerificationTokenRecord> tokens,
                                      EmailVerificationTokenRecord record) {
    List<String> older = new ArrayList<>();
    for (EmailVerificationTokenRecord stored : tokens.values()) {
      if (stored.tenant().equals(record.tenant())
          && stored.subjectId().equals(record.subjectId())
          && !stored.tokenHash().equals(record.tokenHash())) {
        older.add(stored.tokenHash());
      }
    }
    return older;
  }

  private boolean hasRoom(StoredTable<String, EmailVerificationTokenRecord> tokens,
                          EmailVerificationTokenRecord record, int freed) {
    return tokens.size() - freed < storage.maxEntries() || tokens.containsKey(record.tokenHash());
  }

  @Override
  public boolean markConsumed(String tokenHash, Instant at) {
    requireNonBlank(tokenHash);
    requireNonNull(at, "at must not be null");
    return storage.write(() -> {
      EmailVerificationTokenRecord prev = storage.tables().emailVerificationTokens.get(tokenHash);
      if (prev == null || prev.isConsumed()) {
        return false;
      }
      storage.tables().emailVerificationTokens.put(tokenHash, prev.withConsumedAt(at));
      storage.closeSingleUseKey(PURPOSE, tokenHash); // ER07-B.3: never redeemable twice
      return true;
    });
  }

  @Override
  public int deleteBySubject(TenantId tenant, SubjectId subjectId) {
    requireNonNull(tenant, "tenant must not be null");
    requireNonNull(subjectId, "subjectId must not be null");
    return storage.write(() -> {
      // ER07-B.3: the subject's links are withdrawn in the single-use table, too
      storage.closeSingleUseOpen(PURPOSE, ownerOf(tenant, subjectId), null);
      return storage.tables().emailVerificationTokens.removeIf((hash, record) ->
          record.tenant().equals(tenant) && record.subjectId().equals(subjectId));
    });
  }

  @Override
  public int purgeExpired(Instant now) {
    requireNonNull(now, "now must not be null");
    return storage.write(() ->
        storage.tables().emailVerificationTokens.removeIf((hash, record) -> record.isExpired(now)));
  }

  /** The owner of a subject's links in the single-use table, as the ER07-B.2 adapter maps it. */
  private static TokenOwner ownerOf(TenantId tenant, SubjectId subjectId) {
    return new TokenOwner(tenant, subjectId.value());
  }

  private static void requireNonBlank(String value) {
    if (value == null || value.isBlank()) {
      throw new IllegalArgumentException("tokenHash must not be blank");
    }
  }
}
