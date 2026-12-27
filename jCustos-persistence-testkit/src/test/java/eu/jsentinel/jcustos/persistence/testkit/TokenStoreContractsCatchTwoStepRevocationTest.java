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
import eu.jsentinel.jcustos.authentication.RefreshTokenRecord;
import eu.jsentinel.jcustos.authentication.RefreshTokenStore;
import eu.jsentinel.jcustos.authentication.RememberMeTokenRecord;
import eu.jsentinel.jcustos.authentication.RememberMeTokenStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Proves that the SL198 races of {@link RefreshTokenStoreContract} and
 * {@link RememberMeTokenStoreContract} recognise a store whose atomic operations
 * check and write in two steps: two real, deliberately faulty stores pass the
 * sequential tests of those operations and fail the races.
 *
 * <ul>
 *   <li>{@link TwoStepRefreshTokenStore} checks the old record and the mark in
 *       {@code rotate} and {@code saveUnlessInvalidated}, pauses (the round trip
 *       to a database) and then writes, without the lock the marking
 *       {@code deleteBySubject} holds.</li>
 *   <li>{@link TwoStepRememberMeTokenStore} does the same in
 *       {@code saveUnlessInvalidated}.</li>
 * </ul>
 *
 * <p>Without the SL198 tests both stores pass every test of their contract
 * that ran before 00.87.00 except the existing rotation races.</p>
 */
class TokenStoreContractsCatchTwoStepRevocationTest {

  @Test
  @DisplayName("SL198: a refresh-token store that checks and writes in two steps fails both races")
  void twoStepRefreshTokenStoreFailsTheRaces() {
    RefreshTokenStoreContract contract = TwoStepRefreshTokenStore::new;

    assertDoesNotThrow(contract::rotateClaimsAndStores);
    assertDoesNotThrow(contract::rotateRefusesInactiveRecord);
    assertDoesNotThrow(contract::invalidBeforeMarkRefusesOlderRecords);
    assertDoesNotThrow(contract::rotateChecksTheMark);
    assertDoesNotThrow(contract::markOnlyMovesForward);

    AssertionError rotation = assertThrows(AssertionError.class,
        contract::revocationAndRotationDoNotInterleave);
    assertTrue(rotation.getMessage().contains("must not survive the revocation"),
        rotation.getMessage());
    AssertionError guardedSave = assertThrows(AssertionError.class,
        contract::revocationAndGuardedSaveDoNotInterleave);
    assertTrue(guardedSave.getMessage().contains("outlived it"), guardedSave.getMessage());
  }

  @Test
  @DisplayName("SL198: a remember-me store whose guarded save checks and writes in two steps fails the race")
  void twoStepRememberMeTokenStoreFailsTheRace() {
    RememberMeTokenStoreContract contract = TwoStepRememberMeTokenStore::new;

    assertDoesNotThrow(contract::invalidBeforeMarkRefusesOlderRecords);
    assertDoesNotThrow(contract::markOnlyMovesForward);
    assertDoesNotThrow(contract::revocationAndRotationDoNotInterleave,
        "its rotation is the atomic one of the in-memory store");

    AssertionError guardedSave = assertThrows(AssertionError.class,
        contract::revocationAndGuardedSaveDoNotInterleave);
    assertTrue(guardedSave.getMessage().contains("outlived it"), guardedSave.getMessage());
  }

  /** The pause between check and write, long enough to let a revocation in. */
  private static void roundTrip() {
    try {
      Thread.sleep(2);
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
    }
  }

  private static String scope(TenantId tenant, SubjectId subject) {
    return tenant.value() + '\u0000' + subject.value();
  }

  /** Marks of the subjects, kept beside the delegate so that a check can read them. */
  private static final class Marks {
    private final Map<String, Instant> invalidBefore = new ConcurrentHashMap<>();

    void raise(TenantId tenant, SubjectId subject, Instant at) {
      invalidBefore.merge(scope(tenant, subject), at,
          (earlier, later) -> later.isAfter(earlier) ? later : earlier);
    }

    boolean refuses(TenantId tenant, SubjectId subject, Instant createdAt) {
      Instant mark = invalidBefore.get(scope(tenant, subject));
      return mark != null && createdAt.isBefore(mark);
    }
  }

  /** In-memory refresh-token store whose atomic operations are two steps. */
  private static final class TwoStepRefreshTokenStore implements RefreshTokenStore {

    private final InMemoryRefreshTokenStore delegate = new InMemoryRefreshTokenStore();
    private final Marks marks = new Marks();

    @Override
    public Optional<RefreshTokenRecord> findByHash(String tokenHash) {
      return delegate.findByHash(tokenHash);
    }

    @Override
    public void save(RefreshTokenRecord record) {
      delegate.save(record);
    }

    @Override
    public boolean markReplaced(String oldHash, String newHash, Instant at) {
      return delegate.markReplaced(oldHash, newHash, at);
    }

    @Override
    public boolean rotate(String oldHash, RefreshTokenRecord successor, Instant now) {
      requireNonNull(successor, "successor must not be null");
      requireNonNull(now, "now must not be null");
      if (oldHash == null || oldHash.isBlank() || oldHash.equals(successor.tokenHash())) {
        throw new IllegalArgumentException("oldHash must be a different, non-blank hash");
      }
      Optional<RefreshTokenRecord> current = delegate.findByHash(oldHash);
      if (current.isEmpty() || !current.get().isActive(now)
          || marks.refuses(successor.tenant(), successor.subjectId(), successor.createdAt())) {
        return false;
      }
      roundTrip();
      delegate.save(successor);
      delegate.markReplaced(oldHash, successor.tokenHash(), now);
      return true;
    }

    @Override
    public boolean saveUnlessInvalidated(RefreshTokenRecord record) {
      requireNonNull(record, "record must not be null");
      if (marks.refuses(record.tenant(), record.subjectId(), record.createdAt())) {
        return false;
      }
      roundTrip();
      delegate.save(record);
      return true;
    }

    @Override
    public boolean markRevoked(String tokenHash, Instant at) {
      return delegate.markRevoked(tokenHash, at);
    }

    @Override
    public int deleteBySubject(TenantId tenant, SubjectId subjectId) {
      return delegate.deleteBySubject(tenant, subjectId);
    }

    @Override
    public int deleteBySubject(TenantId tenant, SubjectId subjectId, Instant invalidBefore) {
      requireNonNull(invalidBefore, "invalidBefore must not be null");
      marks.raise(tenant, subjectId, invalidBefore);
      return delegate.deleteBySubject(tenant, subjectId, invalidBefore);
    }

    @Override
    public int purgeExpired(Instant now) {
      return delegate.purgeExpired(now);
    }
  }

  /** In-memory remember-me store whose guarded save is two steps. */
  private static final class TwoStepRememberMeTokenStore implements RememberMeTokenStore {

    private final InMemoryRememberMeTokenStore delegate = new InMemoryRememberMeTokenStore();
    private final Marks marks = new Marks();

    @Override
    public Optional<RememberMeTokenRecord> findByHash(String tokenHash) {
      return delegate.findByHash(tokenHash);
    }

    @Override
    public void save(RememberMeTokenRecord record) {
      delegate.save(record);
    }

    @Override
    public boolean deleteByHash(String tokenHash) {
      return delegate.deleteByHash(tokenHash);
    }

    @Override
    public boolean markRotated(String tokenHash, Instant at) {
      return delegate.markRotated(tokenHash, at);
    }

    @Override
    public Optional<RotatedToken> findRotated(String tokenHash) {
      return delegate.findRotated(tokenHash);
    }

    @Override
    public boolean rotate(String oldHash, RememberMeTokenRecord successor, Instant now) {
      return delegate.rotate(oldHash, successor, now);
    }

    @Override
    public boolean saveUnlessInvalidated(RememberMeTokenRecord record) {
      requireNonNull(record, "record must not be null");
      if (marks.refuses(record.tenant(), record.subjectId(), record.createdAt())) {
        return false;
      }
      roundTrip();
      delegate.save(record);
      return true;
    }

    @Override
    public int deleteBySubject(TenantId tenant, SubjectId subjectId, Instant invalidBefore) {
      requireNonNull(invalidBefore, "invalidBefore must not be null");
      marks.raise(tenant, subjectId, invalidBefore);
      return delegate.deleteBySubject(tenant, subjectId, invalidBefore);
    }

    @Override
    public int deleteBySubject(TenantId tenant, SubjectId subjectId) {
      return delegate.deleteBySubject(tenant, subjectId);
    }

    @Override
    public int purgeExpired(Instant now) {
      return delegate.purgeExpired(now);
    }
  }
}
