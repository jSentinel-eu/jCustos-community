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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.ClaimOutcome;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecords;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenCapacityExceeded;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.util.CapacityBound;

import java.lang.reflect.Method;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * {@link SingleUseTokenStore} view of the token stores of the account lifecycle that 00.86.00
 * replaces (ER07-B); see {@link AccountLifecycleTokenStores}. Holds no state of its own.
 *
 * <p>What the old interfaces cannot express, the view cannot either: they delete the siblings
 * of a link instead of retiring them, so a displaced link is reported as
 * {@link ClaimOutcome.Unknown} rather than {@link ClaimOutcome.Retired}; they know no state for
 * an expired link, so an expired link stays stored until the purge; they cannot list a subject's
 * links, so {@link #openFor} is not supported; and the redemption is the old two steps - claim,
 * then remove the siblings - so it is atomic only in the claim itself.</p>
 *
 * @param <L> the record type of the old store
 * @param <R> the single-use record type
 */
abstract class LegacySubjectTokenStoreAdapter<L, R extends SingleUseTokenRecord<R>>
    implements SingleUseTokenStore<R>, HasLogger {

  /** Diagnostic code of an old store that keeps the non-atomic default of replaceForSubject. */
  static final String NOT_ATOMIC_CODE = "accountlifecycle/legacy-token-store-not-atomic";

  /** Bound on the re-reads after a lost claim; a consumed record never becomes open again. */
  private static final int MAX_SETTLE_ATTEMPTS = 8;

  private final TokenPurpose purpose;

  LegacySubjectTokenStoreAdapter(TokenPurpose purpose, Object store, Class<L> recordType) {
    this.purpose = Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(store, "store");
    if (!overridesReplaceForSubject(store, recordType)) {
      logger().warn("{}: the token store {} keeps the default of replaceForSubject; issuing a"
              + " link is not atomic over it. Move to a SingleUseTokenStore.", NOT_ATOMIC_CODE,
          store.getClass().getName());
    }
  }

  /** Whether {@code store} implements {@code replaceForSubject} itself. */
  static boolean overridesReplaceForSubject(Object store, Class<?> recordType) {
    try {
      Method method = store.getClass().getMethod("replaceForSubject", recordType);
      return !method.isDefault();
    } catch (NoSuchMethodException unexpected) {
      return false;
    }
  }

  abstract Optional<L> findByHash(String tokenHash);

  abstract void save(L record);

  abstract boolean markConsumed(String tokenHash, Instant at);

  abstract int deleteBySubject(TokenOwner owner);

  abstract Result<Integer, TokenRequestRefusal.CapacityExceeded> replaceForSubject(L record);

  abstract int purgeLegacy(Instant now);

  /** The old record of an open single-use record. */
  abstract L toLegacy(R record);

  /** The old record, consumed at {@code at}. */
  abstract L consumedAt(L record, Instant at);

  abstract boolean isConsumed(L record);

  /** When the old record was created. */
  abstract Instant createdAt(L record);

  /** When the old record was consumed, empty while it is open. */
  abstract Optional<Instant> consumedAtOf(L record);

  /**
   * When the record with {@code lookupKey} was consumed, as the old store keeps it: the services
   * report the redemption with this time, so the stored and the returned record agree.
   *
   * @param store     the store of the service
   * @param lookupKey the lookup key of the redeemed record
   * @return the stored consumption time; empty when {@code store} is no adapter of an old store,
   *     or the record is gone or still open
   */
  static Optional<Instant> storedConsumedAt(SingleUseTokenStore<?> store, String lookupKey) {
    if (store instanceof LegacySubjectTokenStoreAdapter<?, ?> adapter) {
      return adapter.storedConsumedAt(lookupKey);
    }
    return Optional.empty();
  }

  private Optional<Instant> storedConsumedAt(String lookupKey) {
    return findByHash(lookupKey).flatMap(this::consumedAtOf);
  }

  abstract boolean isExpired(L record, Instant now);

  /** The single-use record of an old record in {@code state} with {@code version}. */
  abstract R toRecord(L record, SingleUseState state, long version);

  /** The capacity namespace whose code the old store throws when it is full. */
  abstract String capacityNamespace();

  @Override
  public Result<Integer, TokenCapacityExceeded> issueReplacingOpen(TokenOwner owner, List<R> fresh,
                                                                   Instant now,
                                                                   SiblingRule siblings) {
    Objects.requireNonNull(siblings, "siblings");
    TokenPurpose issued = SingleUseTokenRecords.requireIssuable(owner, fresh, now);
    if (!purpose.equals(issued)) {
      throw new IllegalArgumentException(
          "this token store keeps the purpose " + purpose.name() + " only");
    }
    if (fresh.size() != 1) {
      throw new IllegalArgumentException("this token store issues one link at a time");
    }
    R record = fresh.getFirst();
    if (findByHash(record.lookupKey()).isPresent()) {
      throw new IllegalStateException("lookup key already stored for purpose " + purpose.name());
    }
    L legacy = toLegacy(record);
    if (siblings.retiresOnIssue()) {
      Result<Integer, TokenRequestRefusal.CapacityExceeded> stored = replaceForSubject(legacy);
      if (stored instanceof Result.Failure<Integer, TokenRequestRefusal.CapacityExceeded> full) {
        return Result.failure(new TokenCapacityExceeded(full.error().code(),
            TokenCapacityExceeded.Scope.STORE));
      }
      return Result.success(stored.getOrThrow());
    }
    String capacityCode = CapacityBound.capacityExceededCode(capacityNamespace());
    try {
      save(legacy);
    } catch (IllegalStateException failure) {
      String message = failure.getMessage();
      if (message != null && message.startsWith(capacityCode)) {
        return Result.failure(
            new TokenCapacityExceeded(capacityCode, TokenCapacityExceeded.Scope.STORE));
      }
      throw failure;
    }
    return Result.success(0);
  }

  /**
   * {@inheritDoc}
   *
   * <p>The comparison with {@code verified} runs on every read of the link. The old interfaces
   * consume a link by its hash only, so a link purged and issued again under the same hash
   * between that read and the old store's consumption is not caught there; the hash is the
   * digest of the whole token, so that needs the same token to be issued twice.</p>
   */
  @Override
  public ClaimOutcome<R> claim(R verified, Instant now, SiblingRule siblings) {
    Objects.requireNonNull(verified, "verified");
    Objects.requireNonNull(now, "now");
    Objects.requireNonNull(siblings, "siblings");
    if (!purpose.equals(verified.purpose())) {
      return new ClaimOutcome.Unknown<>();
    }
    String lookupKey = verified.lookupKey();
    for (int attempt = 0; attempt < MAX_SETTLE_ATTEMPTS; attempt++) {
      Optional<L> found = findByHash(lookupKey);
      if (found.isEmpty()) {
        return new ClaimOutcome.Unknown<>();
      }
      L current = found.get();
      if (!SingleUseTokenRecords.isSameRecord(view(current), verified)) {
        return new ClaimOutcome.Stale<>();
      }
      if (isConsumed(current)) {
        return new ClaimOutcome.AlreadyUsed<>(toRecord(current, SingleUseState.CONSUMED, 1L));
      }
      if (isExpired(current, now)) {
        // The old stores know no expired state; the record stays until the purge.
        return new ClaimOutcome.Expired<>(toRecord(current, SingleUseState.EXPIRED, 1L));
      }
      // The old records want the consumption strictly after the creation; a clock that did not
      // move since the issue gets one nanosecond, as the services report it.
      Instant at = now.isAfter(createdAt(current)) ? now : createdAt(current).plusNanos(1);
      if (markConsumed(lookupKey, at)) {
        L consumed = consumedAt(current, at);
        int retired = 0;
        if (siblings.retiresOnClaim()) {
          // The old second step: the consumed record stays as the single-use marker.
          retired = replaceForSubject(consumed).fold(count -> count, refusal -> {
            logger().warn("accountlifecycle/retire-siblings-refused: {}", refusal.code());
            return 0;
          });
        }
        return new ClaimOutcome.Claimed<>(toRecord(consumed, SingleUseState.CONSUMED, 1L),
            retired);
      }
      // A concurrent claim won: read the state it left behind.
    }
    throw new IllegalStateException("the token store did not settle the link");
  }

  @Override
  public Optional<R> find(TokenPurpose found, String lookupKey) {
    Objects.requireNonNull(found, "purpose");
    Objects.requireNonNull(lookupKey, "lookupKey");
    if (!purpose.equals(found)) {
      return Optional.empty();
    }
    return findByHash(lookupKey).map(this::view);
  }

  /** The single-use record of an old record as {@link #find} reports it. */
  private R view(L record) {
    return isConsumed(record)
        ? toRecord(record, SingleUseState.CONSUMED, 1L)
        : toRecord(record, SingleUseState.OPEN, 0L);
  }

  /**
   * Not supported: the old interfaces cannot list the links of a subject.
   *
   * @throws UnsupportedOperationException always
   */
  @Override
  public List<R> openFor(TokenOwner owner, TokenPurpose listed, Instant now) {
    throw new UnsupportedOperationException(
        "the token stores of the account lifecycle before 00.86.00 cannot list a subject's links");
  }

  /**
   * {@inheritDoc}
   *
   * <p>The old stores delete instead of retiring: every record of the subject in the owner's
   * tenant is removed, consumed ones included, and their number is returned.</p>
   */
  @Override
  public int retireOpen(TokenOwner owner, TokenPurpose retired, Instant now) {
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(retired, "purpose");
    Objects.requireNonNull(now, "now");
    return purpose.equals(retired) ? deleteBySubject(owner) : 0;
  }

  @Override
  public int purgeExpired(Instant now) {
    Objects.requireNonNull(now, "now");
    return purgeLegacy(now);
  }

  /** The subject of an owner. */
  static SubjectId subjectOf(TokenOwner owner) {
    return new SubjectId(owner.key());
  }

  /** Over a {@link PasswordResetTokenStore}. */
  @SuppressWarnings("deprecation")
  static final class PasswordReset
      extends LegacySubjectTokenStoreAdapter<PasswordResetTokenRecord, BasicSingleUseToken> {

    private final PasswordResetTokenStore store;

    PasswordReset(PasswordResetTokenStore store) {
      super(TokenPurpose.PASSWORD_RESET_SUBJECT, store, PasswordResetTokenRecord.class);
      this.store = store;
    }

    @Override
    Optional<PasswordResetTokenRecord> findByHash(String tokenHash) {
      return store.findByHash(tokenHash);
    }

    @Override
    void save(PasswordResetTokenRecord record) {
      store.save(record);
    }

    @Override
    boolean markConsumed(String tokenHash, Instant at) {
      return store.markConsumed(tokenHash, at);
    }

    @Override
    int deleteBySubject(TokenOwner owner) {
      return store.deleteBySubject(owner.tenant(), subjectOf(owner));
    }

    @Override
    Result<Integer, TokenRequestRefusal.CapacityExceeded> replaceForSubject(
        PasswordResetTokenRecord record) {
      return store.replaceForSubject(record);
    }

    @Override
    int purgeLegacy(Instant now) {
      return store.purgeExpired(now);
    }

    @Override
    PasswordResetTokenRecord toLegacy(BasicSingleUseToken record) {
      return new PasswordResetTokenRecord(record.lookupKey(), record.owner().tenant(),
          subjectOf(record.owner()), record.issuedAt(), record.expiresAt(), Optional.empty());
    }

    @Override
    PasswordResetTokenRecord consumedAt(PasswordResetTokenRecord record, Instant at) {
      return record.withConsumedAt(at);
    }

    @Override
    boolean isConsumed(PasswordResetTokenRecord record) {
      return record.isConsumed();
    }

    @Override
    Instant createdAt(PasswordResetTokenRecord record) {
      return record.createdAt();
    }

    @Override
    Optional<Instant> consumedAtOf(PasswordResetTokenRecord record) {
      return record.consumedAt();
    }

    @Override
    boolean isExpired(PasswordResetTokenRecord record, Instant now) {
      return record.isExpired(now);
    }

    @Override
    BasicSingleUseToken toRecord(PasswordResetTokenRecord record, SingleUseState state,
                                 long version) {
      return new BasicSingleUseToken(TokenPurpose.PASSWORD_RESET_SUBJECT,
          new TokenOwner(record.tenant(), record.subjectId().value()), record.tokenHash(),
          new byte[0], record.createdAt(), record.expiresAt(), state, version);
    }

    @Override
    String capacityNamespace() {
      return InMemoryPasswordResetTokenStore.CAPACITY_NAMESPACE;
    }
  }

  /** Over an {@link EmailVerificationTokenStore}. */
  @SuppressWarnings("deprecation")
  static final class EmailVerification
      extends LegacySubjectTokenStoreAdapter<EmailVerificationTokenRecord, EmailVerificationToken> {

    private final EmailVerificationTokenStore store;

    EmailVerification(EmailVerificationTokenStore store) {
      super(TokenPurpose.EMAIL_VERIFICATION, store, EmailVerificationTokenRecord.class);
      this.store = store;
    }

    @Override
    Optional<EmailVerificationTokenRecord> findByHash(String tokenHash) {
      return store.findByHash(tokenHash);
    }

    @Override
    void save(EmailVerificationTokenRecord record) {
      store.save(record);
    }

    @Override
    boolean markConsumed(String tokenHash, Instant at) {
      return store.markConsumed(tokenHash, at);
    }

    @Override
    int deleteBySubject(TokenOwner owner) {
      return store.deleteBySubject(owner.tenant(), subjectOf(owner));
    }

    @Override
    Result<Integer, TokenRequestRefusal.CapacityExceeded> replaceForSubject(
        EmailVerificationTokenRecord record) {
      return store.replaceForSubject(record);
    }

    @Override
    int purgeLegacy(Instant now) {
      return store.purgeExpired(now);
    }

    @Override
    EmailVerificationTokenRecord toLegacy(EmailVerificationToken record) {
      return new EmailVerificationTokenRecord(record.lookupKey(), record.owner().tenant(),
          subjectOf(record.owner()), record.email(), record.issuedAt(), record.expiresAt(),
          Optional.empty());
    }

    @Override
    EmailVerificationTokenRecord consumedAt(EmailVerificationTokenRecord record, Instant at) {
      return record.withConsumedAt(at);
    }

    @Override
    boolean isConsumed(EmailVerificationTokenRecord record) {
      return record.isConsumed();
    }

    @Override
    Instant createdAt(EmailVerificationTokenRecord record) {
      return record.createdAt();
    }

    @Override
    Optional<Instant> consumedAtOf(EmailVerificationTokenRecord record) {
      return record.consumedAt();
    }

    @Override
    boolean isExpired(EmailVerificationTokenRecord record, Instant now) {
      return record.isExpired(now);
    }

    @Override
    EmailVerificationToken toRecord(EmailVerificationTokenRecord record, SingleUseState state,
                                    long version) {
      return new EmailVerificationToken(TokenPurpose.EMAIL_VERIFICATION,
          new TokenOwner(record.tenant(), record.subjectId().value()), record.tokenHash(),
          record.email(), record.createdAt(), record.expiresAt(), state, version);
    }

    @Override
    String capacityNamespace() {
      return InMemoryEmailVerificationTokenStore.CAPACITY_NAMESPACE;
    }
  }
}
