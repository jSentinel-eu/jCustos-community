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
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Instant;
import java.util.Optional;

/**
 * Runs the generic {@link SingleUseTokenStoreContract} with {@link EnrolmentLinkRecord} as record
 * type (S2b; Architecture 2.6), so that the record's {@code withState} keeps every component
 * through the store's transitions.
 */
class EnrolmentLinkRecordSingleUseTokenStoreContractTest
    implements SingleUseTokenStoreContract<EnrolmentLinkRecord> {

  @Override
  public SingleUseTokenStore<EnrolmentLinkRecord> newStore() {
    return new InMemorySingleUseTokenStore<>();
  }

  @Override
  public EnrolmentLinkRecord newRecord(TokenPurpose purpose, TokenOwner owner, String lookupKey,
                                       Instant issuedAt, Instant expiresAt) {
    return new EnrolmentLinkRecord(purpose, owner, lookupKey, new byte[] {1, 2, 3}, issuedAt,
        expiresAt, SingleUseState.OPEN, 0L, EnrolmentLinkPurpose.ADMIN_RESET,
        "login.example.org", Optional.of(SubjectId.of("admin")));
  }

  @Override
  public Optional<SingleUseTokenStore<EnrolmentLinkRecord>> newBoundedStore(int maxEntries) {
    return Optional.of(new InMemorySingleUseTokenStore<>(maxEntries));
  }

  @Override
  public Optional<SingleUseTokenStore<EnrolmentLinkRecord>> newOwnerBoundedStore(
      int maxOpenPerOwner) {
    return Optional.of(new InMemorySingleUseTokenStore<>(10_000, maxOpenPerOwner));
  }

  @Override
  public boolean processScoped() {
    return true;
  }
}
