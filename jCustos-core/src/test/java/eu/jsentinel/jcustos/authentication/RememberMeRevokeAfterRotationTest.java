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
package eu.jsentinel.jcustos.authentication;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit.MutableClock;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL020 (CWE-613): {@code StoreBackedRememberMeService.revoke(plainToken)} with the cookie a
 * client held before a rotation revokes the successor - the remember-me counterpart of
 * JS-SEC-129 in {@code TokenService.revoke}. Until 00.87.00 the revoke returned {@code false} and
 * the successor stayed valid. Real service, real in-memory store, real threads; synthetic data.
 */
@DisplayName("SL020 - revoke with the cookie from before a rotation ends the remembered sign-in")
class RememberMeRevokeAfterRotationTest {

  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final SubjectId BOB = SubjectId.of("bob");
  private static final TenantId ACME = new TenantId("acme");
  private static final Instant T0 = Instant.parse("2026-12-26T10:00:00Z");
  private static final Duration TTL = Duration.ofDays(14);

  private final MutableClock clock = new MutableClock(T0);
  private final AtomicLong counter = new AtomicLong();

  private StoreBackedRememberMeService service(RememberMeTokenStore store, TenantId tenant) {
    return new StoreBackedRememberMeService(store, new Sha256TokenHasher(), tenant, clock,
        () -> "remember-me-" + counter.incrementAndGet());
  }

  @Test
  @DisplayName("issue, rotate, revoke(old cookie): true, and the successor is no longer valid")
  void revokeAfterOneRotation() {
    StoreBackedRememberMeService service = service(new InMemoryRememberMeTokenStore(),
        TenantId.DEFAULT);
    String old = service.issue(ALICE, TTL).plainToken();
    String successor = service.rotate(old).orElseThrow().plainToken();

    assertTrue(service.revoke(old));
    assertTrue(service.validate(successor).isEmpty());
  }

  @Test
  @DisplayName("after two rotations, revoke with the oldest cookie removes the head of the chain")
  void revokeAfterTwoRotations() {
    StoreBackedRememberMeService service = service(new InMemoryRememberMeTokenStore(),
        TenantId.DEFAULT);
    String bobs = service.issue(BOB, TTL).plainToken();
    String oldest = service.issue(ALICE, TTL).plainToken();
    String middle = service.rotate(oldest).orElseThrow().plainToken();
    String head = service.rotate(middle).orElseThrow().plainToken();

    assertTrue(service.revoke(oldest));
    assertTrue(service.validate(head).isEmpty());
    assertTrue(service.validate(bobs).isPresent(), "another subject's token stays valid");
    assertFalse(service.revoke(oldest), "nothing is left to revoke the second time");
  }

  @Test
  @DisplayName("a rotation racing the sign-out never leaves a valid successor behind")
  void concurrentRotationAndRevoke() throws Exception {
    ExecutorService pool = Executors.newFixedThreadPool(2);
    try {
      for (int round = 0; round < 200; round++) {
        StoreBackedRememberMeService service = service(new InMemoryRememberMeTokenStore(),
            TenantId.DEFAULT);
        String cookie = service.issue(ALICE, TTL).plainToken();
        CountDownLatch start = new CountDownLatch(1);
        Future<Optional<StoreBackedRememberMeService.IssuedToken>> rotation = pool.submit(() -> {
          start.await();
          return service.rotate(cookie);
        });
        Future<Boolean> signOut = pool.submit(() -> {
          start.await();
          return service.revoke(cookie);
        });
        start.countDown();
        Optional<StoreBackedRememberMeService.IssuedToken> rotated =
            rotation.get(10, TimeUnit.SECONDS);
        assertTrue(signOut.get(10, TimeUnit.SECONDS), "round " + round + ": the sign-out revoked");
        rotated.ifPresent(successor -> assertTrue(
            service.validate(successor.plainToken()).isEmpty(),
            "the successor outlived the sign-out"));
      }
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  @DisplayName("the revoke after the rotation is ordered by a latch: the successor is revoked every time")
  void latchedRotationThenRevoke() throws Exception {
    ExecutorService pool = Executors.newFixedThreadPool(2);
    try {
      for (int round = 0; round < 50; round++) {
        StoreBackedRememberMeService service = service(new InMemoryRememberMeTokenStore(),
            TenantId.DEFAULT);
        String cookie = service.issue(ALICE, TTL).plainToken();
        CountDownLatch rotated = new CountDownLatch(1);
        Future<String> rotation = pool.submit(() -> {
          try {
            return service.rotate(cookie).orElseThrow().plainToken();
          } finally {
            rotated.countDown();
          }
        });
        Future<Boolean> signOut = pool.submit(() -> {
          rotated.await();
          return service.revoke(cookie);
        });
        String successor = rotation.get(10, TimeUnit.SECONDS);
        assertTrue(signOut.get(10, TimeUnit.SECONDS));
        assertTrue(service.validate(successor).isEmpty(), "round " + round);
      }
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  @DisplayName("a trail without a successor: revoke ends every token of the subject in the tenant, nobody else's")
  void trailWithoutSuccessorFallsBackToTheSubject() {
    TrailWithoutSuccessorStore store = new TrailWithoutSuccessorStore();
    StoreBackedRememberMeService service = service(store, TenantId.DEFAULT);
    StoreBackedRememberMeService acme = service(store, ACME);
    String old = service.issue(ALICE, TTL).plainToken();
    String successor = service.rotate(old).orElseThrow().plainToken();
    String otherDevice = service.issue(ALICE, TTL).plainToken();
    String bobs = service.issue(BOB, TTL).plainToken();
    String alicesInAcme = acme.issue(ALICE, TTL).plainToken();
    assertTrue(store.findRotated(new Sha256TokenHasher().hash(old.toCharArray()))
        .orElseThrow().successor().isEmpty(), "the store leaves no successor in the trail");

    assertTrue(service.revoke(old));

    assertTrue(service.validate(successor).isEmpty());
    assertTrue(service.validate(otherDevice).isEmpty(), "fail closed: the whole subject");
    assertTrue(service.validate(bobs).isPresent(), "another subject is untouched");
    assertTrue(acme.validate(alicesInAcme).isPresent(), "another tenant is untouched");
  }

  @Test
  @DisplayName("a token of another tenant's chain is not followed")
  void foreignTenantTrailIsIgnored() {
    InMemoryRememberMeTokenStore store = new InMemoryRememberMeTokenStore();
    StoreBackedRememberMeService acme = service(store, ACME);
    StoreBackedRememberMeService service = service(store, TenantId.DEFAULT);
    String old = acme.issue(ALICE, TTL).plainToken();
    String successor = acme.rotate(old).orElseThrow().plainToken();

    assertFalse(service.revoke(old));
    assertTrue(acme.validate(successor).isPresent());
  }

  /**
   * A real store that rotates through the former SPI defaults of LegacyRememberMeTokenStore
   * (SC055) - {@code markRotated}, then {@code saveUnlessInvalidated} - and so leaves a trail
   * without the successor, as a store written before 00.87.00 or a trail read back from older
   * storage does.
   */
  private static final class TrailWithoutSuccessorStore extends LegacyRememberMeTokenStore {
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
    public boolean saveUnlessInvalidated(RememberMeTokenRecord record) {
      return real.saveUnlessInvalidated(record);
    }

    @Override
    public boolean deleteByHash(String tokenHash) {
      return real.deleteByHash(tokenHash);
    }

    @Override
    public boolean markRotated(String tokenHash, Instant at) {
      return real.markRotated(tokenHash, at);
    }

    @Override
    public Optional<RotatedToken> findRotated(String tokenHash) {
      return real.findRotated(tokenHash);
    }

    @Override
    public int deleteBySubject(TenantId tenant, SubjectId subjectId, Instant invalidBefore) {
      return real.deleteBySubject(tenant, subjectId, invalidBefore);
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
