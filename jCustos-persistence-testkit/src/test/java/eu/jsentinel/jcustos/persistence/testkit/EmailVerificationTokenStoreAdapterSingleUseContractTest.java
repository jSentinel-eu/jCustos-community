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

import eu.jsentinel.jcustos.accountlifecycle.AccountLifecycleTokenStores;
import eu.jsentinel.jcustos.accountlifecycle.EmailVerificationToken;
import eu.jsentinel.jcustos.accountlifecycle.InMemoryEmailVerificationTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;

/**
 * Runs {@link SingleUseTokenStoreContract} against the adapter of the deprecated
 * {@code EmailVerificationTokenStore}, {@link AccountLifecycleTokenStores#asSingleUse}, over
 * {@link InMemoryEmailVerificationTokenStore} (ER07-B.2, acceptance criterion 5). The deviations
 * of the old interface are listed in {@link LegacySubjectAdapterContract}.
 */
@SuppressWarnings("deprecation")
class EmailVerificationTokenStoreAdapterSingleUseContractTest
    implements LegacySubjectAdapterContract<EmailVerificationToken> {

  private static final String EMAIL = "contract@example.org";

  private static SingleUseTokenStore<EmailVerificationToken> adapterOver(int maxEntries) {
    return new PurposeMappedStore<>(AccountLifecycleTokenStores.asSingleUse(
        new InMemoryEmailVerificationTokenStore(maxEntries, Clock.fixed(T0, ZoneOffset.UTC))),
        TokenPurpose.EMAIL_VERIFICATION,
        (record, purpose) -> new EmailVerificationToken(purpose, record.owner(),
            record.lookupKey(), record.email(), record.issuedAt(), record.expiresAt(),
            record.state(), record.version()),
        new PurposeMappedStore.TimeOfLastCall());
  }

  @Override
  public SingleUseTokenStore<EmailVerificationToken> newStore() {
    return adapterOver(10_000);
  }

  @Override
  public EmailVerificationToken newRecord(TokenPurpose purpose, TokenOwner owner,
                                          String lookupKey, Instant issuedAt,
                                          Instant expiresAt) {
    return new EmailVerificationToken(purpose, owner, lookupKey, EMAIL, issuedAt, expiresAt,
        SingleUseState.OPEN, 0L);
  }

  @Override
  public Optional<SingleUseTokenStore<EmailVerificationToken>> newBoundedStore(int maxEntries) {
    return Optional.of(adapterOver(maxEntries));
  }
}
