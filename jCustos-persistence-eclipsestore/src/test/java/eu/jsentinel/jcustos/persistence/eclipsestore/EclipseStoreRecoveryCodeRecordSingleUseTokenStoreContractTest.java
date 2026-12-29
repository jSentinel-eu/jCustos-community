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

import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeRecord;
import eu.jsentinel.jcustos.persistence.testkit.SingleUseTokenStoreContract;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

/**
 * Runs {@link SingleUseTokenStoreContract} with {@link RecoveryCodeRecord} against the view of
 * {@link EclipseStoreJCustosStorage#recoveryCodeStore(int)} (RF05; Architecture 2.6: the
 * recovery-code store is checked by the generic contract), with the race cases on 32 real
 * threads and the restart case over a real restart.
 *
 * <p>The view has a bound of its own on the records of its purpose - the storage's bound times
 * the codes of a generation - and lets one account hold at most
 * {@value SecurityKeyPolicy#MAX_RECOVERY_CODE_COUNT} open codes. The capacity cases therefore
 * open the storage with the bound under test and one code per generation, so that the view holds
 * exactly that many records; the owner-bound cases build the view with the package-private
 * constructor and the bound under test. A recovery code carries
 * {@link TokenPurpose#RECOVERY_CODE} and no other purpose, so the binding names that purpose
 * and declares that no record of another purpose can be built.</p>
 */
class EclipseStoreRecoveryCodeRecordSingleUseTokenStoreContractTest
    implements SingleUseTokenStoreContract<RecoveryCodeRecord> {

  /** The storage bound of the owner-bound cases: far above anything those cases issue. */
  private static final int OWNER_CASE_STORAGE_BOUND = 10_000;

  @TempDir
  Path tempDir;

  private final List<EclipseStoreJCustosStorage> opened = new ArrayList<>();
  /** store view → the directory, bound and view it was opened with, for {@link #reopen}. */
  private final Map<SingleUseTokenStore<RecoveryCodeRecord>, Opened> byStore =
      new IdentityHashMap<>();

  private record Opened(Path directory, int maxEntries,
                        Function<EclipseStoreJCustosStorage,
                            SingleUseTokenStore<RecoveryCodeRecord>> view,
                        EclipseStoreJCustosStorage storage) {
  }

  @AfterEach
  void closeStorages() {
    opened.forEach(EclipseStoreJCustosStorage::close);
    opened.clear();
    byStore.clear();
  }

  private SingleUseTokenStore<RecoveryCodeRecord> open(
      Path directory, int maxEntries,
      Function<EclipseStoreJCustosStorage, SingleUseTokenStore<RecoveryCodeRecord>> view) {
    EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(directory, maxEntries);
    opened.add(storage);
    SingleUseTokenStore<RecoveryCodeRecord> store = view.apply(storage);
    byStore.put(store, new Opened(directory, maxEntries, view, storage));
    return store;
  }

  private SingleUseTokenStore<RecoveryCodeRecord> openFresh(
      int maxEntries,
      Function<EclipseStoreJCustosStorage, SingleUseTokenStore<RecoveryCodeRecord>> view) {
    return open(tempDir.resolve("storage-" + opened.size()), maxEntries, view);
  }

  /**
   * The view with the largest generation a service can issue. Since 00.87.00 (SC109) a view
   * keeps one generation of closed codes per account; with the default of ten codes the race
   * cases of the contract, which issue 32 records for one owner, would see the oldest retired
   * ones removed. The wiring with the default generation and its bound on closed records is
   * checked by {@link #newClosedBoundedStore(int)} and {@code EclipseStoreRecoveryCodeStoreTest}.
   */
  @Override
  public SingleUseTokenStore<RecoveryCodeRecord> newStore() {
    return openFresh(EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE,
        storage -> storage.recoveryCodeStore(SecurityKeyPolicy.MAX_RECOVERY_CODE_COUNT));
  }

  @Override
  public TokenPurpose purpose() {
    return TokenPurpose.RECOVERY_CODE;
  }

  @Override
  public boolean recordsOfOtherPurposes() {
    return false;
  }

  /**
   * An open code of a later generation with a hash derived from the lookup key, so that the
   * restart case reads back a record whose every component was written to disk.
   */
  @Override
  public RecoveryCodeRecord newRecord(TokenPurpose purpose, TokenOwner owner, String lookupKey,
                                      Instant issuedAt, Instant expiresAt) {
    return new RecoveryCodeRecord(purpose, owner, lookupKey,
        ("kdf-envelope-of-" + lookupKey).getBytes(StandardCharsets.UTF_8), issuedAt, expiresAt,
        SingleUseState.OPEN, 0L, 3L);
  }

  /**
   * The storage opened with {@code maxEntries} and the view with one code per generation: the
   * purpose then holds exactly {@code maxEntries} records.
   */
  @Override
  public Optional<SingleUseTokenStore<RecoveryCodeRecord>> newBoundedStore(int maxEntries) {
    return Optional.of(openFresh(maxEntries, storage -> storage.recoveryCodeStore(1)));
  }

  /** The view of {@code recoveryCodeStore(int)} with the given bound per account. */
  @Override
  public Optional<SingleUseTokenStore<RecoveryCodeRecord>> newOwnerBoundedStore(
      int maxOpenPerOwner) {
    return Optional.of(openFresh(OWNER_CASE_STORAGE_BOUND,
        storage -> new EclipseStoreSingleUseTokenStore<>(storage, RecoveryCodeRecord.class,
            maxOpenPerOwner, EclipseStoreJCustosStorage.recoveryCodeBound(storage.maxEntries(),
                SecurityKeyPolicy.DEFAULT_RECOVERY_CODE_COUNT))));
  }

  /**
   * The view of {@code recoveryCodeStore(int)} with {@code maxClosedPerOwner} codes per
   * generation: it keeps that many closed codes per account (SC109).
   */
  @Override
  public Optional<SingleUseTokenStore<RecoveryCodeRecord>> newClosedBoundedStore(
      int maxClosedPerOwner) {
    return Optional.of(openFresh(OWNER_CASE_STORAGE_BOUND,
        storage -> storage.recoveryCodeStore(maxClosedPerOwner)));
  }

  /** Closes the storage and opens it again at the same directory: a real restart. */
  @Override
  public SingleUseTokenStore<RecoveryCodeRecord> reopen(
      SingleUseTokenStore<RecoveryCodeRecord> store) {
    Opened before = byStore.remove(store);
    if (before == null) {
      throw new IllegalStateException("not a store of this test: " + store);
    }
    before.storage().close();
    return open(before.directory(), before.maxEntries(), before.view());
  }
}
