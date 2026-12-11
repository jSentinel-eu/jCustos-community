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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptStore;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptKey;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.ratelimiting.InMemoryRateLimitStore;
import eu.jsentinel.jcustos.ratelimiting.RateLimitStore;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.opentest4j.TestAbortedException;

import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;

import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB89 (CWE-307, CWE-613, CWE-770): the capacity tests of the contract suites catch a
 * bounded store that evicts whatever it has held longest. Until 00.84.x a login-attempt store
 * that pushed out live lockouts passed every test of {@link AtomicLoginAttemptStoreContract},
 * and a session store that pushed out revocations passed every test of
 * {@link SessionStoreContract}. Both faulty stores here are real stores in front of the shipped
 * in-memory ones, as a third-party cache or table with a size limit would be; no mocks. A third
 * login-attempt store fails the other way: it never evicts, and once full it refuses every new
 * key although it only holds unlocked counters (CWE-770).
 */
class BoundedStoreContractsCatchEvictionTest {

  @Test
  @DisplayName("SB89: a login-attempt store with first-in-first-out eviction passes the attempt tests but fails both capacity tests")
  void fifoLoginAttemptStoreFailsTheCapacityTests() {
    AtomicLoginAttemptStoreContract contract = new AtomicLoginAttemptStoreContract() {
      @Override
      public LoginAttemptStore newStore() {
        return new EvictingLoginAttemptStore(512, false);
      }

      @Override
      public Optional<LoginAttemptStore> newBoundedStore(int maxKeys) {
        return Optional.of(new EvictingLoginAttemptStore(maxKeys, false));
      }
    };

    // the store is atomic per key: the tests without capacity pressure do not see the fault
    Executable[] unchanged = {
        contract::admittedAttemptsAreReservations,
        contract::reportsReleaseReservations,
        contract::failureWithoutReservationReleasesNothing,
        contract::forgottenReservationsLapse,
        contract::counterIsForgottenAfterTheWindow,
        contract::lapsedLockoutWithinTheWindow,
        contract::completeFailureLocksAtThreshold,
        contract::lockoutOnOneNodeAppliesOnTheOther,
    };
    for (Executable test : unchanged) {
      assertDoesNotThrow(test);
    }

    AssertionError spray = assertThrows(AssertionError.class, contract::liveLockoutSurvivesAKeySpray);
    assertTrue(spray.getMessage().contains("pushed out after"), spray.getMessage());
    AssertionError full = assertThrows(AssertionError.class,
        contract::storeFullOfLockoutsRefusesANewKey);
    assertTrue(full.getMessage().contains("must refuse a new key, not evict one"),
        full.getMessage());
  }

  @Test
  @DisplayName("SB89: a login-attempt store with LRU eviction that renews a key on every read fails both capacity tests - the spray test reads the victim's keys too rarely to keep them alive")
  void lruLoginAttemptStoreFailsTheCapacityTests() {
    AtomicLoginAttemptStoreContract contract = new AtomicLoginAttemptStoreContract() {
      @Override
      public LoginAttemptStore newStore() {
        return new EvictingLoginAttemptStore(512, true);
      }

      @Override
      public Optional<LoginAttemptStore> newBoundedStore(int maxKeys) {
        return Optional.of(new EvictingLoginAttemptStore(maxKeys, true));
      }
    };

    AssertionError spray = assertThrows(AssertionError.class, contract::liveLockoutSurvivesAKeySpray);
    assertTrue(spray.getMessage().contains("pushed out after"), spray.getMessage());
    AssertionError full = assertThrows(AssertionError.class,
        contract::storeFullOfLockoutsRefusesANewKey);
    assertTrue(full.getMessage().contains("must refuse a new key, not evict one"),
        full.getMessage());
  }

  @Test
  @DisplayName("SB89: a login-attempt store that refuses every new key once it is full passes the full-of-lockouts test but fails the spray test - unlocked counters must make room")
  void refusingWhenFullLoginAttemptStoreFailsTheSprayTest() {
    AtomicLoginAttemptStoreContract contract = new AtomicLoginAttemptStoreContract() {
      @Override
      public LoginAttemptStore newStore() {
        return new RefusingWhenFullLoginAttemptStore(512);
      }

      @Override
      public Optional<LoginAttemptStore> newBoundedStore(int maxKeys) {
        return Optional.of(new RefusingWhenFullLoginAttemptStore(maxKeys));
      }
    };

    // it never evicts, so a store full of lockouts behaves as the SPI asks
    assertDoesNotThrow(contract::storeFullOfLockoutsRefusesANewKey);
    assertDoesNotThrow(contract::admittedAttemptsAreReservations);
    assertDoesNotThrow(contract::counterIsForgottenAfterTheWindow);

    // but a table full of unlocked counters refuses the next new user name as well
    AssertionError spray = assertThrows(AssertionError.class, contract::liveLockoutSurvivesAKeySpray);
    assertTrue(spray.getMessage().contains(StoreBound.UNLOCKED_KEYS_MAKE_ROOM), spray.getMessage());
  }

  @Test
  @DisplayName("SB89: the shipped in-memory login-attempt store passes both capacity tests")
  void inMemoryLoginAttemptStorePassesTheCapacityTests() {
    AtomicLoginAttemptStoreContract contract = new AtomicLoginAttemptStoreContract() {
      @Override
      public LoginAttemptStore newStore() {
        return new InMemoryLoginAttemptStore();
      }

      @Override
      public Optional<LoginAttemptStore> newBoundedStore(int maxKeys) {
        return Optional.of(new InMemoryLoginAttemptStore(maxKeys));
      }
    };
    assertDoesNotThrow(contract::liveLockoutSurvivesAKeySpray);
    assertDoesNotThrow(contract::storeFullOfLockoutsRefusesANewKey);
  }

  @Test
  @DisplayName("SB89: a session store that evicts its oldest record whatever its status passes the other tests but fails all three capacity tests")
  void fifoSessionStoreFailsTheCapacityTests() {
    SessionStoreContract contract = new SessionStoreContract() {
      @Override
      public SessionStore newStore() {
        return new FifoBoundedSessionStore(512);
      }

      @Override
      public Optional<SessionStore> newBoundedStore(int maxRecords) {
        return Optional.of(new FifoBoundedSessionStore(maxRecords));
      }
    };

    Executable[] unchanged = {
        contract::saveAndFind,
        contract::rekeyMovesRecord,
        contract::saveUpserts,
        contract::findBySubjectInsertionOrder,
        contract::findBySubjectIncludesAllStatuses,
        contract::deleteLifecycle,
    };
    for (Executable test : unchanged) {
      assertDoesNotThrow(test);
    }

    AssertionError revoked = assertThrows(AssertionError.class,
        contract::revokedRecordSurvivesTheBound);
    assertTrue(revoked.getMessage().contains("revocation was evicted"), revoked.getMessage());
    AssertionError expired = assertThrows(AssertionError.class,
        contract::expiredRecordMakesRoomFirst);
    assertTrue(expired.getMessage().contains("the expired record made room"),
        expired.getMessage());
    AssertionError full = assertThrows(AssertionError.class,
        contract::storeFullOfRevokedRecordsRefuses);
    assertTrue(full.getMessage().contains("must refuse a new session, not evict a revocation"),
        full.getMessage());
  }

  @Test
  @DisplayName("SB89: a binding that keeps the default of newBoundedStore fails each capacity test with a message that names the hook")
  void undeclaredBoundFailsByName() {
    AtomicLoginAttemptStoreContract login = InMemoryLoginAttemptStore::new;
    SessionStoreContract sessions = InMemorySessionStore::new;
    RateLimitStoreContract rateLimits = InMemoryRateLimitStore::new;

    List<Executable> capacityTests = List.of(
        login::liveLockoutSurvivesAKeySpray,
        login::storeFullOfLockoutsRefusesANewKey,
        sessions::revokedRecordSurvivesTheBound,
        sessions::expiredRecordMakesRoomFirst,
        sessions::storeFullOfRevokedRecordsRefuses,
        rateLimits::lastingBlockSurvivesCapacityPressure);
    for (Executable test : capacityTests) {
      AssertionError undeclared = assertThrows(AssertionError.class, test);
      assertEquals(StoreBound.UNDECLARED, undeclared.getMessage());
      assertTrue(undeclared.getMessage().contains("override newBoundedStore(int)"));
    }
  }

  @Test
  @DisplayName("SB89: a binding that returns Optional.empty() has declared its store unbounded - the capacity tests are skipped with that reason")
  void declaredUnboundedSkipsByName() {
    AtomicLoginAttemptStoreContract login = new AtomicLoginAttemptStoreContract() {
      @Override
      public LoginAttemptStore newStore() {
        return new InMemoryLoginAttemptStore();
      }

      @Override
      public Optional<LoginAttemptStore> newBoundedStore(int maxKeys) {
        return Optional.empty();
      }
    };
    SessionStoreContract sessions = new SessionStoreContract() {
      @Override
      public SessionStore newStore() {
        return new InMemorySessionStore();
      }

      @Override
      public Optional<SessionStore> newBoundedStore(int maxRecords) {
        return Optional.empty();
      }
    };
    RateLimitStoreContract rateLimits = new RateLimitStoreContract() {
      @Override
      public RateLimitStore newStore() {
        return new InMemoryRateLimitStore();
      }

      @Override
      public Optional<RateLimitStore> newBoundedStore(int maxKeys) {
        return Optional.empty();
      }
    };

    List<Executable> capacityTests = List.of(
        login::liveLockoutSurvivesAKeySpray,
        sessions::revokedRecordSurvivesTheBound,
        rateLimits::lastingBlockSurvivesCapacityPressure);
    for (Executable test : capacityTests) {
      TestAbortedException skipped = assertThrows(TestAbortedException.class, test);
      assertTrue(skipped.getMessage().contains(StoreBound.DECLARED_UNBOUNDED),
          skipped.getMessage());
    }
  }

  /**
   * Atomic per key, because it delegates to the shipped store, and bounded with eviction that
   * ignores lockouts: at the bound it drops the key at the head of its order, locked or not.
   * Without {@code renewOnRead} the order is first-in-first-out - a table with a size limit that
   * deletes its oldest row; with it every operation on a key, a read included, moves the key to
   * the tail - a cache with LRU eviction such as Redis {@code allkeys-lru}.
   */
  private static final class EvictingLoginAttemptStore implements LoginAttemptStore {

    private final InMemoryLoginAttemptStore delegate = new InMemoryLoginAttemptStore(1_000_000);
    private final LinkedHashSet<LoginAttemptKey> tracked = new LinkedHashSet<>();
    private final int capacity;
    private final boolean renewOnRead;

    EvictingLoginAttemptStore(int capacity, boolean renewOnRead) {
      this.capacity = capacity;
      this.renewOnRead = renewOnRead;
    }

    private void renew(LoginAttemptKey key) {
      requireNonNull(key, "key must not be null");
      if (!renewOnRead) {
        return;
      }
      synchronized (tracked) {
        if (tracked.remove(key)) {
          tracked.add(key);
        }
      }
    }

    private void track(LoginAttemptKey key) {
      requireNonNull(key, "key must not be null");
      synchronized (tracked) {
        if (tracked.contains(key)) {
          renew(key);
          return;
        }
        if (tracked.size() >= capacity) {
          Iterator<LoginAttemptKey> eldest = tracked.iterator();
          LoginAttemptKey evicted = eldest.next();
          eldest.remove();
          delegate.reset(evicted);
        }
        tracked.add(key);
      }
    }

    @Override
    public void recordFailure(LoginAttemptKey key, Instant at) {
      requireNonNull(at, "at must not be null");
      track(key);
      delegate.recordFailure(key, at);
    }

    @Override
    public int failureCount(LoginAttemptKey key) {
      renew(key);
      return delegate.failureCount(key);
    }

    @Override
    public Optional<Instant> lastFailureAt(LoginAttemptKey key) {
      renew(key);
      return delegate.lastFailureAt(key);
    }

    @Override
    public void reset(LoginAttemptKey key) {
      delegate.reset(key);
      synchronized (tracked) {
        tracked.remove(key);
      }
    }

    @Override
    public AttemptStatus tryBeginAttempt(LoginAttemptKey key, Instant now, AttemptLimits limits) {
      requireNonNull(now, "now must not be null");
      requireNonNull(limits, "limits must not be null");
      track(key);
      return delegate.tryBeginAttempt(key, now, limits);
    }

    @Override
    public AttemptStatus completeFailure(LoginAttemptKey key, Instant now, AttemptLimits limits) {
      requireNonNull(now, "now must not be null");
      requireNonNull(limits, "limits must not be null");
      track(key);
      return delegate.completeFailure(key, now, limits);
    }

    @Override
    public AttemptStatus completeSuccess(LoginAttemptKey key, Instant now, AttemptLimits limits) {
      requireNonNull(now, "now must not be null");
      requireNonNull(limits, "limits must not be null");
      track(key);
      return delegate.completeSuccess(key, now, limits);
    }

    @Override
    public void abandonAttempt(LoginAttemptKey key, Instant now) {
      requireNonNull(key, "key must not be null");
      delegate.abandonAttempt(key, now);
    }

    @Override
    public int resetAccount(TenantId tenant, String canonicalUserName, Instant now) {
      return delegate.resetAccount(tenant, canonicalUserName, now);
    }

    @Override
    public List<LockedKey> lockedKeys(Instant now, int limit, AttemptLimits accountLimits,
                                      AttemptLimits addressLimits) {
      return delegate.lockedKeys(now, limit, accountLimits, addressLimits);
    }
  }

  /**
   * Atomic per key, because it delegates to the shipped store, and bounded without eviction:
   * once it holds {@code capacity} keys it refuses every new key until a held counter has been
   * forgotten after its window, unlocked or not. It never pushes out a lockout, but one failed
   * login per fresh user name fills it and locks every further new user out for a window
   * (CWE-770) - the SPI allows a refusal only when the store is full of entries it must not
   * evict.
   */
  private static final class RefusingWhenFullLoginAttemptStore implements LoginAttemptStore {

    private final InMemoryLoginAttemptStore delegate = new InMemoryLoginAttemptStore(1_000_000);
    private final LinkedHashSet<LoginAttemptKey> tracked = new LinkedHashSet<>();
    private final int capacity;

    RefusingWhenFullLoginAttemptStore(int capacity) {
      this.capacity = capacity;
    }

    /** Whether {@code key} is held or fits; forgets the keys whose window has passed. */
    private boolean admit(LoginAttemptKey key, Instant now, Duration window) {
      requireNonNull(key, "key must not be null");
      requireNonNull(now, "now must not be null");
      synchronized (tracked) {
        if (tracked.contains(key)) {
          return true;
        }
        tracked.removeIf(held -> delegate.lastFailureAt(held)
            .map(last -> !now.isBefore(last.plus(window)))
            .orElse(true));
        if (tracked.size() >= capacity) {
          return false;
        }
        tracked.add(key);
        return true;
      }
    }

    /** The refusal for a new key: until the first held lockout ends. */
    private AttemptStatus refusal(Instant now, AttemptLimits limits) {
      synchronized (tracked) {
        Instant until = tracked.stream()
            .map(delegate::lastFailureAt)
            .flatMap(Optional::stream)
            .map(last -> last.plus(limits.lockout()))
            .min(Comparator.naturalOrder())
            .orElse(now.plus(limits.reservationTtl()));
        return AttemptStatus.blocked(0, until);
      }
    }

    @Override
    public void recordFailure(LoginAttemptKey key, Instant at) {
      requireNonNull(key, "key must not be null");
      requireNonNull(at, "at must not be null");
      synchronized (tracked) {
        if (!tracked.contains(key) && tracked.size() >= capacity) {
          return;
        }
        tracked.add(key);
      }
      delegate.recordFailure(key, at);
    }

    @Override
    public int failureCount(LoginAttemptKey key) {
      return delegate.failureCount(key);
    }

    @Override
    public Optional<Instant> lastFailureAt(LoginAttemptKey key) {
      return delegate.lastFailureAt(key);
    }

    @Override
    public void reset(LoginAttemptKey key) {
      delegate.reset(key);
      synchronized (tracked) {
        tracked.remove(key);
      }
    }

    @Override
    public AttemptStatus tryBeginAttempt(LoginAttemptKey key, Instant now, AttemptLimits limits) {
      requireNonNull(limits, "limits must not be null");
      return admit(key, now, limits.window())
          ? delegate.tryBeginAttempt(key, now, limits)
          : refusal(now, limits);
    }

    @Override
    public AttemptStatus completeFailure(LoginAttemptKey key, Instant now, AttemptLimits limits) {
      requireNonNull(limits, "limits must not be null");
      return admit(key, now, limits.window())
          ? delegate.completeFailure(key, now, limits)
          : refusal(now, limits);
    }

    @Override
    public AttemptStatus completeSuccess(LoginAttemptKey key, Instant now, AttemptLimits limits) {
      requireNonNull(limits, "limits must not be null");
      return admit(key, now, limits.window())
          ? delegate.completeSuccess(key, now, limits)
          : refusal(now, limits);
    }

    @Override
    public void abandonAttempt(LoginAttemptKey key, Instant now) {
      requireNonNull(key, "key must not be null");
      delegate.abandonAttempt(key, now);
    }

    @Override
    public int resetAccount(TenantId tenant, String canonicalUserName, Instant now) {
      return delegate.resetAccount(tenant, canonicalUserName, now);
    }

    @Override
    public List<LockedKey> lockedKeys(Instant now, int limit, AttemptLimits accountLimits,
                                      AttemptLimits addressLimits) {
      return delegate.lockedKeys(now, limit, accountLimits, addressLimits);
    }
  }

  /**
   * A session store with a size limit that deletes its oldest record to make room, whatever
   * its status - the XR01 fault (JS-SEC-131) of the Eclipse-Store adapter before 00.84.00.
   */
  private static final class FifoBoundedSessionStore implements SessionStore {

    private final InMemorySessionStore delegate = new InMemorySessionStore();
    private final LinkedHashSet<SessionId> order = new LinkedHashSet<>();
    private final int capacity;

    FifoBoundedSessionStore(int capacity) {
      this.capacity = capacity;
    }

    @Override
    public synchronized void save(SessionRecord session) {
      requireNonNull(session, "session must not be null");
      SessionId id = session.sessionId();
      if (!order.contains(id) && order.size() >= capacity) {
        Iterator<SessionId> eldest = order.iterator();
        SessionId evicted = eldest.next();
        eldest.remove();
        delegate.delete(evicted);
      }
      order.add(id);
      delegate.save(session);
    }

    @Override
    public synchronized Optional<SessionRecord> findById(SessionId sessionId) {
      return delegate.findById(sessionId);
    }

    @Override
    public synchronized List<SessionRecord> findBySubject(TenantId tenant, SubjectId subjectId) {
      return delegate.findBySubject(tenant, subjectId);
    }

    @Override
    public synchronized boolean delete(SessionId sessionId) {
      order.remove(sessionId);
      return delegate.delete(sessionId);
    }

    @Override
    public synchronized List<SessionRecord> findAll() {
      return delegate.findAll();
    }
  }
}
