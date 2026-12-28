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

import eu.jsentinel.jcustos.authentication.InMemoryRefreshTokenStore;
import eu.jsentinel.jcustos.authentication.InMemoryRememberMeTokenStore;
import eu.jsentinel.jcustos.authentication.LegacyRefreshTokenStore;
import eu.jsentinel.jcustos.authentication.LegacyRememberMeTokenStore;
import eu.jsentinel.jcustos.authentication.RefreshTokenRecord;
import eu.jsentinel.jcustos.authentication.RememberMeTokenRecord;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SC055: {@code sc055StoreDoesNotKeepTheLegacyOperations} of {@link RefreshTokenStoreContract}
 * and {@link RememberMeTokenStoreContract} fails for a store that extends the legacy adapter but
 * does not opt out - a store that keeps the non-atomic, trail-less implementations without
 * saying so in its tests - and passes for the shipped stores.
 */
@DisplayName("SC055 - the token-store contracts catch a store on the legacy adapter")
class TokenStoreContractsCatchLegacyAdapterTest {

  @Test
  @DisplayName("a refresh-token store on LegacyRefreshTokenStore without the opt-out fails")
  void refreshStoreOnLegacyAdapterFails() {
    RefreshTokenStoreContract contract = LegacyRefresh::new;
    assertThrows(AssertionError.class, contract::sc055StoreDoesNotKeepTheLegacyOperations);
    RefreshTokenStoreContract shipped = InMemoryRefreshTokenStore::new;
    shipped.sc055StoreDoesNotKeepTheLegacyOperations();
  }

  @Test
  @DisplayName("a remember-me store on LegacyRememberMeTokenStore without the opt-outs fails")
  void rememberMeStoreOnLegacyAdapterFails() {
    RememberMeTokenStoreContract contract = LegacyRememberMe::new;
    assertThrows(AssertionError.class, contract::sc055StoreDoesNotKeepTheLegacyOperations);
    RememberMeTokenStoreContract shipped = InMemoryRememberMeTokenStore::new;
    shipped.sc055StoreDoesNotKeepTheLegacyOperations();
  }

  /** The older refresh operations of a real store; the rest from the adapter. */
  private static final class LegacyRefresh extends LegacyRefreshTokenStore {
    private final InMemoryRefreshTokenStore real = new InMemoryRefreshTokenStore();

    @Override
    public Optional<RefreshTokenRecord> findByHash(String tokenHash) {
      return real.findByHash(tokenHash);
    }

    @Override
    public void save(RefreshTokenRecord record) {
      real.save(record);
    }

    @Override
    public boolean markReplaced(String oldHash, String newHash, Instant at) {
      return real.markReplaced(oldHash, newHash, at);
    }

    @Override
    public boolean markRevoked(String tokenHash, Instant at) {
      return real.markRevoked(tokenHash, at);
    }

    @Override
    public int deleteBySubject(TenantId tenant, SubjectId subjectId) {
      return real.deleteBySubject(tenant, subjectId);
    }

    @Override
    public int purgeExpired(Instant now) {
      return real.purgeExpired(now);
    }
  }

  /** The older remember-me operations of a real store; the rest from the adapter. */
  private static final class LegacyRememberMe extends LegacyRememberMeTokenStore {
    private final InMemoryRememberMeTokenStore real = new InMemoryRememberMeTokenStore();

    @Override
    public Optional<RememberMeTokenRecord> findByHash(String tokenHash) {
      return real.findByHash(tokenHash);
    }

    @Override
    public void save(RememberMeTokenRecord record) {
      real.save(record);
    }

    @Override
    public boolean deleteByHash(String tokenHash) {
      return real.deleteByHash(tokenHash);
    }

    @Override
    public int deleteBySubject(TenantId tenant, SubjectId subjectId) {
      return real.deleteBySubject(tenant, subjectId);
    }

    @Override
    public int purgeExpired(Instant now) {
      return real.purgeExpired(now);
    }
  }
}
