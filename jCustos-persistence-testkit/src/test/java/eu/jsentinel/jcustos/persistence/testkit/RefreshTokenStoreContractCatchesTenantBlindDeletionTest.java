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
import eu.jsentinel.jcustos.authentication.RefreshTokenRecord;
import eu.jsentinel.jcustos.authentication.RefreshTokenStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Proves that {@link RefreshTokenStoreContract} recognises the store of SL204: a real,
 * deliberately faulty {@link RefreshTokenStore} that ignores the tenant in
 * {@code deleteBySubject}, as a {@code DELETE} filtering on the subject column alone would, is
 * run through the contract tests that check the tenant scope, which must fail for it. Up to
 * 00.86.00 it passed every test of the contract.
 */
class RefreshTokenStoreContractCatchesTenantBlindDeletionTest {

  @Test
  @DisplayName("SL204: a deleteBySubject that ignores the tenant fails the tenant-scoped contract tests")
  void tenantBlindStoreFailsTheTenantScopedTests() {
    RefreshTokenStoreContract contract = TenantBlindRefreshTokenStore::new;

    assertDoesNotThrow(contract::deleteBySubject,
        "with one tenant only, the faulty store is indistinguishable from a correct one");
    AssertionError plain = assertThrows(AssertionError.class,
        contract::deleteBySubjectTenantScoped);
    assertTrue(plain.getMessage().contains("in the default tenant are counted")
        || plain.getMessage().contains("in another tenant must survive"), plain.getMessage());
    AssertionError marked = assertThrows(AssertionError.class,
        contract::invalidBeforeMarkRefusesOlderRecords);
    assertTrue(marked.getMessage().contains("default tenant is counted")
        || marked.getMessage().contains("in another tenant must survive"), marked.getMessage());
  }

  @Test
  @DisplayName("SL204: the correct in-memory store passes the tenant-scoped contract tests")
  void tenantScopedStorePassesTheTenantScopedTests() {
    RefreshTokenStoreContract contract = InMemoryRefreshTokenStore::new;

    assertDoesNotThrow(contract::deleteBySubjectTenantScoped);
    assertDoesNotThrow(contract::invalidBeforeMarkRefusesOlderRecords);
  }

  /**
   * A real {@link InMemoryRefreshTokenStore} whose {@code deleteBySubject} runs for the subject
   * in every tenant it has seen, not only in the one it is given. Everything else is the
   * delegate's own behaviour.
   */
  private static final class TenantBlindRefreshTokenStore implements RefreshTokenStore {

    private final InMemoryRefreshTokenStore delegate = new InMemoryRefreshTokenStore();
    private final Set<TenantId> tenants = ConcurrentHashMap.newKeySet();

    @Override
    public Optional<RefreshTokenRecord> findByHash(String tokenHash) {
      return delegate.findByHash(tokenHash);
    }

    @Override
    public void save(RefreshTokenRecord record) {
      tenants.add(record.tenant());
      delegate.save(record);
    }

    @Override
    public boolean markReplaced(String oldHash, String newHash, Instant at) {
      return delegate.markReplaced(oldHash, newHash, at);
    }

    @Override
    public boolean rotate(String oldHash, RefreshTokenRecord successor, Instant now) {
      tenants.add(successor.tenant());
      return delegate.rotate(oldHash, successor, now);
    }

    @Override
    public boolean saveUnlessInvalidated(RefreshTokenRecord record) {
      tenants.add(record.tenant());
      return delegate.saveUnlessInvalidated(record);
    }

    @Override
    public boolean markRevoked(String tokenHash, Instant at) {
      return delegate.markRevoked(tokenHash, at);
    }

    @Override
    public int deleteBySubject(TenantId tenant, SubjectId subjectId) {
      tenants.add(tenant);
      int deleted = 0;
      for (TenantId any : tenants) {
        deleted += delegate.deleteBySubject(any, subjectId);
      }
      return deleted;
    }

    @Override
    public int deleteBySubject(TenantId tenant, SubjectId subjectId, Instant invalidBefore) {
      tenants.add(tenant);
      int deleted = delegate.deleteBySubject(tenant, subjectId, invalidBefore);
      for (TenantId any : tenants) {
        if (!any.equals(tenant)) {
          deleted += delegate.deleteBySubject(any, subjectId);
        }
      }
      return deleted;
    }

    @Override
    public int purgeExpired(Instant now) {
      return delegate.purgeExpired(now);
    }
  }
}
