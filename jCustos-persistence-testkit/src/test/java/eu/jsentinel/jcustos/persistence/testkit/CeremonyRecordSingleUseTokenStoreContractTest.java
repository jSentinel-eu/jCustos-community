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
package eu.jsentinel.jcustos.persistence.testkit;

import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.store.CeremonyRecord;

import java.time.Instant;
import java.util.Optional;
import java.util.Set;

/**
 * Runs the generic {@link SingleUseTokenStoreContract} with {@link CeremonyRecord} as record type
 * (S2b; Architecture 2.6: the challenge store is checked by the generic contract), so that the
 * record's {@code withState} keeps every component through the store's transitions.
 */
class CeremonyRecordSingleUseTokenStoreContractTest
    implements SingleUseTokenStoreContract<CeremonyRecord> {

  @Override
  public SingleUseTokenStore<CeremonyRecord> newStore() {
    return new InMemorySingleUseTokenStore<>();
  }

  @Override
  public CeremonyRecord newRecord(TokenPurpose purpose, TokenOwner owner, String lookupKey,
                                  Instant issuedAt, Instant expiresAt) {
    byte[] challenge = new byte[32];
    challenge[0] = (byte) lookupKey.hashCode();
    return new CeremonyRecord(purpose, owner, lookupKey, issuedAt, expiresAt,
        SingleUseState.OPEN, 0L, CeremonyKind.PASSWORDLESS, "login.example.org", challenge,
        Optional.empty(), Optional.empty(), UserVerification.REQUIRED, Optional.empty(), Set.of());
  }

  @Override
  public Optional<SingleUseTokenStore<CeremonyRecord>> newBoundedStore(int maxEntries) {
    return Optional.of(new InMemorySingleUseTokenStore<>(maxEntries));
  }

  @Override
  public Optional<SingleUseTokenStore<CeremonyRecord>> newOwnerBoundedStore(int maxOpenPerOwner) {
    return Optional.of(new InMemorySingleUseTokenStore<>(10_000, maxOpenPerOwner));
  }

  @Override
  public boolean processScoped() {
    return true;
  }
}
