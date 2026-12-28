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

import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC055 (CWE-367, CWE-613, CWE-294): a refresh-token or remember-me store that keeps the former
 * non-atomic, trail-less implementations is a visible choice. The operations of the two SPIs
 * are abstract, the former defaults live in {@link LegacyRefreshTokenStore} and
 * {@link LegacyRememberMeTokenStore}, and the services report such a store once per store class
 * and answer {@code storeIsAtomic()} / {@code storeKeepsRotationTrail()}. Before the fix a store
 * written for 00.83 compiled unchanged, and constructing a service over it logged nothing.
 *
 * <p>Real stores (the in-memory ones as the counterpart, map-backed legacy stores built on
 * them), the log read from {@code System.err} where SLF4J-Simple writes it. The report is
 * deduplicated per store class, so every case uses a store class of its own. No mocks.</p>
 */
@DisplayName("SC055 - legacy refresh-token and remember-me stores are reported")
class LegacyTokenStoreDiagnosticTest {

  private static final Instant T0 = Instant.parse("2026-12-28T10:00:00Z");

  private final Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
  private final AtomicInteger counter = new AtomicInteger();
  private PrintStream originalErr;
  private ByteArrayOutputStream stderr;

  @BeforeEach
  void captureStderr() {
    originalErr = System.err;
    stderr = new ByteArrayOutputStream();
    System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
  }

  @AfterEach
  void restoreStderr() {
    System.setErr(originalErr);
  }

  private List<String> lines(String code) {
    return stderr.toString(StandardCharsets.UTF_8).lines()
        .filter(line -> line.contains(code)).toList();
  }

  private TokenService tokenService(RefreshTokenStore store) {
    return new TokenService(store, new Sha256TokenHasher(), NoopJCustosAuditService.INSTANCE,
        TenantId.DEFAULT, clock, () -> "refresh-" + counter.incrementAndGet(),
        Duration.ofMinutes(15), Duration.ofDays(30));
  }

  private StoreBackedRememberMeService rememberMe(RememberMeTokenStore store) {
    return new StoreBackedRememberMeService(store, new Sha256TokenHasher(), TenantId.DEFAULT,
        clock, () -> "remember-me-" + counter.incrementAndGet());
  }

  // ------------------------------------------------------------------ the SPIs

  @Test
  @DisplayName("the atomic and trail operations of both SPIs have no default any more")
  void operationsAreAbstract() throws Exception {
    for (Method method : List.of(
        RefreshTokenStore.class.getMethod("rotate", String.class, RefreshTokenRecord.class,
            Instant.class),
        RefreshTokenStore.class.getMethod("saveUnlessInvalidated", RefreshTokenRecord.class),
        RefreshTokenStore.class.getMethod("deleteBySubject", TenantId.class, SubjectId.class,
            Instant.class),
        RememberMeTokenStore.class.getMethod("rotate", String.class,
            RememberMeTokenRecord.class, Instant.class),
        RememberMeTokenStore.class.getMethod("saveUnlessInvalidated",
            RememberMeTokenRecord.class),
        RememberMeTokenStore.class.getMethod("deleteBySubject", TenantId.class,
            SubjectId.class, Instant.class),
        RememberMeTokenStore.class.getMethod("markRotated", String.class, Instant.class),
        RememberMeTokenStore.class.getMethod("findRotated", String.class))) {
      assertFalse(method.isDefault(), method + " must not have a default");
      assertTrue(Modifier.isAbstract(method.getModifiers()), method + " must be abstract");
    }
  }

  @Test
  @DisplayName("isAtomic and keepsRotationTrail tell the legacy stores from the shipped ones")
  void probes() {
    assertFalse(LegacyRefreshTokenStore.isAtomic(new LegacyRefreshA()));
    assertTrue(LegacyRefreshTokenStore.isAtomic(new InMemoryRefreshTokenStore()));
    assertTrue(LegacyRefreshTokenStore.isAtomic(new AtomicOverLegacyRefresh()),
        "a subclass that implements all three operations itself counts as atomic");
    assertFalse(LegacyRefreshTokenStore.isAtomic(new PartlyOverLegacyRefresh()),
        "a subclass that keeps one legacy operation does not");

    assertFalse(LegacyRememberMeTokenStore.isAtomic(new LegacyRememberMeA()));
    assertFalse(LegacyRememberMeTokenStore.keepsRotationTrail(new LegacyRememberMeA()));
    assertTrue(LegacyRememberMeTokenStore.isAtomic(new InMemoryRememberMeTokenStore()));
    assertTrue(LegacyRememberMeTokenStore.keepsRotationTrail(new InMemoryRememberMeTokenStore()));
    TrailOverLegacyRememberMe trailOnly = new TrailOverLegacyRememberMe();
    assertTrue(LegacyRememberMeTokenStore.keepsRotationTrail(trailOnly),
        "a subclass with its own trail keeps one");
    assertFalse(LegacyRememberMeTokenStore.isAtomic(trailOnly),
        "but stays non-atomic while it keeps the legacy rotate");
  }

  // ------------------------------------------------------------------ TokenService

  @Test
  @DisplayName("TokenService reports a legacy store once per class, also across copies")
  void tokenServiceReportsOncePerClass() {
    TokenService first = tokenService(new LegacyRefreshB());
    TokenService second = tokenService(new LegacyRefreshB());
    first.withSignInGate(SubjectSignInGate.allowAll());

    List<String> reported = lines(LegacyRefreshTokenStore.NOT_ATOMIC_CODE);
    assertEquals(1, reported.size(), "exactly one line: " + reported);
    assertTrue(reported.getFirst().contains(LegacyRefreshB.class.getName()), reported.getFirst());
    assertTrue(reported.getFirst().contains("WARN"), reported.getFirst());
    assertFalse(first.storeIsAtomic());
    assertFalse(second.storeIsAtomic());
  }

  @Test
  @DisplayName("TokenService over the shipped store reports nothing")
  void tokenServiceOverShippedStoreIsQuiet() {
    TokenService service = tokenService(new InMemoryRefreshTokenStore());
    assertTrue(service.storeIsAtomic());
    assertTrue(lines(LegacyRefreshTokenStore.NOT_ATOMIC_CODE).isEmpty());
    assertTrue(tokenService(new AtomicOverLegacyRefresh()).storeIsAtomic());
    assertTrue(lines(LegacyRefreshTokenStore.NOT_ATOMIC_CODE).isEmpty());
  }

  @Test
  @DisplayName("the legacy store still issues and rotates - the choice is visible, not refused")
  void legacyStoreStillWorks() {
    TokenService service = tokenService(new LegacyRefreshC());
    TokenService.TokenPair pair = service.issue(SubjectId.of("alice"));
    assertTrue(service.rotate(pair.refreshToken()).isPresent());
  }

  // ------------------------------------------------------------------ remember-me

  @Test
  @DisplayName("the remember-me service reports a legacy store once per class for each code")
  void rememberMeReportsBothCodes() {
    StoreBackedRememberMeService first = rememberMe(new LegacyRememberMeB());
    rememberMe(new LegacyRememberMeB()).withSignInGate(SubjectSignInGate.allowAll());

    List<String> notAtomic = lines(LegacyRememberMeTokenStore.NOT_ATOMIC_CODE);
    List<String> noTrail = lines(LegacyRememberMeTokenStore.NO_TRAIL_CODE);
    assertEquals(1, notAtomic.size(), "exactly one line: " + notAtomic);
    assertEquals(1, noTrail.size(), "exactly one line: " + noTrail);
    assertTrue(notAtomic.getFirst().contains(LegacyRememberMeB.class.getName()));
    assertTrue(noTrail.getFirst().contains(LegacyRememberMeB.class.getName()));
    assertFalse(first.storeIsAtomic());
    assertFalse(first.storeKeepsRotationTrail());
  }

  @Test
  @DisplayName("a legacy subclass with its own trail is reported as not atomic only")
  void trailOnlySubclassReportsNotAtomicOnly() {
    StoreBackedRememberMeService service = rememberMe(new TrailOverLegacyRememberMe());
    assertEquals(1, lines(LegacyRememberMeTokenStore.NOT_ATOMIC_CODE).size());
    assertTrue(lines(LegacyRememberMeTokenStore.NO_TRAIL_CODE).isEmpty());
    assertFalse(service.storeIsAtomic());
    assertTrue(service.storeKeepsRotationTrail());
  }

  @Test
  @DisplayName("the remember-me service over the shipped store reports nothing")
  void rememberMeOverShippedStoreIsQuiet() {
    StoreBackedRememberMeService service = rememberMe(new InMemoryRememberMeTokenStore());
    assertTrue(service.storeIsAtomic());
    assertTrue(service.storeKeepsRotationTrail());
    assertTrue(lines(LegacyRememberMeTokenStore.NOT_ATOMIC_CODE).isEmpty());
    assertTrue(lines(LegacyRememberMeTokenStore.NO_TRAIL_CODE).isEmpty());
  }

  // ------------------------------------------------------------------ stores

  /** The older refresh operations over a real in-memory store; the new ones from the adapter. */
  private abstract static class LegacyRefreshBase extends LegacyRefreshTokenStore {
    final InMemoryRefreshTokenStore real = new InMemoryRefreshTokenStore();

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

  private static final class LegacyRefreshA extends LegacyRefreshBase {
  }

  private static final class LegacyRefreshB extends LegacyRefreshBase {
  }

  private static final class LegacyRefreshC extends LegacyRefreshBase {
  }

  /** Keeps only the legacy {@code saveUnlessInvalidated}. */
  private static class PartlyOverLegacyRefresh extends LegacyRefreshBase {
    @Override
    public boolean rotate(String oldHash, RefreshTokenRecord successor, Instant now) {
      return real.rotate(oldHash, successor, now);
    }

    @Override
    public int deleteBySubject(TenantId tenant, SubjectId subjectId, Instant invalidBefore) {
      return real.deleteBySubject(tenant, subjectId, invalidBefore);
    }
  }

  /** Implements all three atomic operations itself, through an intermediate class. */
  private static final class AtomicOverLegacyRefresh extends PartlyOverLegacyRefresh {
    @Override
    public boolean saveUnlessInvalidated(RefreshTokenRecord record) {
      return real.saveUnlessInvalidated(record);
    }
  }

  /** The older remember-me operations over a real in-memory store; the new ones from the adapter. */
  private abstract static class LegacyRememberMeBase extends LegacyRememberMeTokenStore {
    final InMemoryRememberMeTokenStore real = new InMemoryRememberMeTokenStore();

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

  private static final class LegacyRememberMeA extends LegacyRememberMeBase {
  }

  private static final class LegacyRememberMeB extends LegacyRememberMeBase {
  }

  /** Keeps a trail of its own, but the legacy rotate, save and delete. */
  private static final class TrailOverLegacyRememberMe extends LegacyRememberMeBase {
    @Override
    public boolean markRotated(String tokenHash, Instant at) {
      return real.markRotated(tokenHash, at);
    }

    @Override
    public Optional<RotatedToken> findRotated(String tokenHash) {
      return real.findRotated(tokenHash);
    }
  }
}
