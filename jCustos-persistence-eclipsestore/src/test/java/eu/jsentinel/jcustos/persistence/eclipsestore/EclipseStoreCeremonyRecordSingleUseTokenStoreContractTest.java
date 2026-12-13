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
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.store.CeremonyRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.testkit.SingleUseTokenStoreContract;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Runs {@link SingleUseTokenStoreContract} with {@link CeremonyRecord} against
 * {@link EclipseStoreSingleUseTokenStore} (S7; Architecture 2.6: the challenge store is checked
 * by the generic contract): the record type that {@code EclipseStoreJCustosStorage
 * .webAuthnCeremonyStore(Clock)} stores, with the race cases on 32 real threads and the restart
 * case over a real restart.
 */
class EclipseStoreCeremonyRecordSingleUseTokenStoreContractTest
    implements SingleUseTokenStoreContract<CeremonyRecord> {

  @TempDir
  Path tempDir;

  private final List<EclipseStoreJCustosStorage> opened = new ArrayList<>();
  /** store view → the directory and storage it works on, for {@link #reopen}. */
  private final Map<SingleUseTokenStore<CeremonyRecord>, Opened> byStore =
      new IdentityHashMap<>();

  private record Opened(Path directory, int maxEntries, int maxOpenPerOwner,
                        EclipseStoreJCustosStorage storage) {
  }

  @AfterEach
  void closeStorages() {
    opened.forEach(EclipseStoreJCustosStorage::close);
    opened.clear();
    byStore.clear();
  }

  private SingleUseTokenStore<CeremonyRecord> open(Path directory, int maxEntries,
                                                        int maxOpenPerOwner) {
    EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(directory, maxEntries);
    opened.add(storage);
    SingleUseTokenStore<CeremonyRecord> store =
        storage.singleUseTokenStore(CeremonyRecord.class, maxOpenPerOwner);
    byStore.put(store, new Opened(directory, maxEntries, maxOpenPerOwner, storage));
    return store;
  }

  private SingleUseTokenStore<CeremonyRecord> openFresh(int maxEntries, int maxOpenPerOwner) {
    return open(tempDir.resolve("storage-" + opened.size()), maxEntries, maxOpenPerOwner);
  }

  @Override
  public SingleUseTokenStore<CeremonyRecord> newStore() {
    return openFresh(EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE, Integer.MAX_VALUE);
  }

  /**
   * A second-factor ceremony: every optional component present and two allowed keys, so the
   * contract's restart case reads back optional values and a set of ids from disk.
   */
  @Override
  public CeremonyRecord newRecord(TokenPurpose purpose, TokenOwner owner, String lookupKey,
                                  Instant issuedAt, Instant expiresAt) {
    byte[] challenge = new byte[32];
    challenge[0] = (byte) lookupKey.hashCode();
    byte[] handle = new byte[UserHandle.LENGTH];
    handle[0] = 7;
    return new CeremonyRecord(purpose, owner, lookupKey, issuedAt, expiresAt,
        SingleUseState.OPEN, 0L, CeremonyKind.SECOND_FACTOR, "login.example.org", challenge,
        Optional.of(SubjectId.of("alice")), Optional.of(new UserHandle(handle)),
        UserVerification.PREFERRED, Optional.empty(),
        Set.of(new CredentialId(new byte[] {1, 2}), new CredentialId(new byte[] {3, 4})));
  }

  @Override
  public Optional<SingleUseTokenStore<CeremonyRecord>> newBoundedStore(int maxEntries) {
    return Optional.of(openFresh(maxEntries, Integer.MAX_VALUE));
  }

  @Override
  public Optional<SingleUseTokenStore<CeremonyRecord>> newOwnerBoundedStore(
      int maxOpenPerOwner) {
    return Optional.of(openFresh(10_000, maxOpenPerOwner));
  }

  /** Closes the storage and opens it again at the same directory: a real restart. */
  @Override
  public SingleUseTokenStore<CeremonyRecord> reopen(
      SingleUseTokenStore<CeremonyRecord> store) {
    Opened before = byStore.remove(store);
    if (before == null) {
      throw new IllegalStateException("not a store of this test: " + store);
    }
    before.storage().close();
    return open(before.directory(), before.maxEntries(), before.maxOpenPerOwner());
  }
}
