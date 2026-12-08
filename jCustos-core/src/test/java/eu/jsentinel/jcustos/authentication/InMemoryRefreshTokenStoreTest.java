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
import eu.jsentinel.jcustos.audit.RecordingSlf4jLogger;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.util.CapacityBound;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.slf4j.event.Level;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("InMemoryRefreshTokenStore + RefreshTokenRecord")
class InMemoryRefreshTokenStoreTest {

  private static final SubjectId ALICE = new SubjectId("alice");
  private static final SubjectId BOB = new SubjectId("bob");
  private static final Instant T0 = Instant.parse("2026-01-01T00:00:00Z");
  private static final Instant EXPIRY = T0.plusSeconds(3600);

  private final InMemoryRefreshTokenStore store = new InMemoryRefreshTokenStore();

  private static RefreshTokenRecord token(String hash, SubjectId subject) {
    return new RefreshTokenRecord(
        hash, TenantId.DEFAULT, subject, T0, EXPIRY,
        Optional.empty(), Optional.empty());
  }

  // ── Record invariants ───────────────────────────────────────────

  @Nested
  @DisplayName("RefreshTokenRecord invariants")
  class RecordInvariants {

    @Test
    @DisplayName("blank tokenHash rejected")
    void blankTokenHash() {
      assertThrows(IllegalArgumentException.class,
          () -> new RefreshTokenRecord("", TenantId.DEFAULT, ALICE, T0, EXPIRY,
              Optional.empty(), Optional.empty()));
    }

    @Test
    @DisplayName("blank replacedByHash rejected when present")
    void blankReplacedByRejected() {
      assertThrows(IllegalArgumentException.class,
          () -> new RefreshTokenRecord("h", TenantId.DEFAULT, ALICE, T0, EXPIRY,
              Optional.of("  "), Optional.empty()));
    }

    @Test
    @DisplayName("revokedAt before createdAt rejected")
    void revokedBeforeCreated() {
      assertThrows(IllegalArgumentException.class,
          () -> new RefreshTokenRecord("h", TenantId.DEFAULT, ALICE, T0, EXPIRY,
              Optional.empty(), Optional.of(T0.minusSeconds(1))));
    }

    @Test
    @DisplayName("withReplacedBy / withRevokedAt are copies (receiver unchanged)")
    void withHelpersAreCopies() {
      RefreshTokenRecord fresh = token("h", ALICE);
      RefreshTokenRecord replaced = fresh.withReplacedBy("h-new");
      assertTrue(fresh.replacedByHash().isEmpty());
      assertEquals(Optional.of("h-new"), replaced.replacedByHash());

      RefreshTokenRecord revoked = fresh.withRevokedAt(T0.plusSeconds(60));
      assertTrue(fresh.revokedAt().isEmpty());
      assertEquals(Optional.of(T0.plusSeconds(60)), revoked.revokedAt());
    }

    @Test
    @DisplayName("isActive: true for fresh, false after revoke / replace / expiry")
    void isActiveLifecycle() {
      RefreshTokenRecord fresh = token("h", ALICE);
      assertTrue(fresh.isActive(T0.plusSeconds(60)));

      assertFalse(fresh.withReplacedBy("h-new").isActive(T0.plusSeconds(60)));
      assertFalse(fresh.withRevokedAt(T0.plusSeconds(60)).isActive(T0.plusSeconds(120)));
      assertFalse(fresh.isActive(EXPIRY));
    }

    @Test
    @DisplayName("withReplacedBy rejects blank successor; withRevokedAt rejects null instant")
    void withHelperRejections() {
      RefreshTokenRecord fresh = token("h", ALICE);
      assertThrows(IllegalArgumentException.class, () -> fresh.withReplacedBy(""));
      assertThrows(NullPointerException.class, () -> fresh.withRevokedAt(null));
    }
  }

  // ── Store operations ────────────────────────────────────────────

  @Test
  @DisplayName("save + findByHash round-trip")
  void saveAndFind() {
    RefreshTokenRecord r = token("h1", ALICE);
    store.save(r);
    assertEquals(Optional.of(r), store.findByHash("h1"));
  }

  @Test
  @DisplayName("markReplaced links the predecessor and returns true")
  void markReplacedSucceeds() {
    store.save(token("h1", ALICE));
    assertTrue(store.markReplaced("h1", "h2", T0.plusSeconds(60)));
    assertEquals(Optional.of("h2"),
        store.findByHash("h1").orElseThrow().replacedByHash());
  }

  @Test
  @DisplayName("markReplaced on an already-replaced record returns false")
  void markReplacedIdempotent() {
    store.save(token("h1", ALICE));
    store.markReplaced("h1", "h2", T0.plusSeconds(60));
    assertFalse(store.markReplaced("h1", "h3", T0.plusSeconds(120)),
        "subsequent rotation requests on the same predecessor are detected via the existing link");
  }

  @Test
  @DisplayName("markReplaced on an unknown hash returns false")
  void markReplacedUnknown() {
    assertFalse(store.markReplaced("ghost", "h-new", T0.plusSeconds(60)));
  }

  @Test
  @DisplayName("markRevoked flips a record and returns true")
  void markRevokedSucceeds() {
    store.save(token("h1", ALICE));
    assertTrue(store.markRevoked("h1", T0.plusSeconds(60)));
    assertTrue(store.findByHash("h1").orElseThrow().isRevoked());
  }

  @Test
  @DisplayName("markRevoked on an already-revoked record returns false")
  void markRevokedIdempotent() {
    store.save(token("h1", ALICE));
    store.markRevoked("h1", T0.plusSeconds(60));
    assertFalse(store.markRevoked("h1", T0.plusSeconds(120)));
  }

  @Test
  @DisplayName("deleteBySubject drops every record (active/replaced/revoked) for the subject")
  void deleteBySubject() {
    store.save(token("h1", ALICE));
    store.save(token("h2", ALICE));
    store.markReplaced("h2", "h3", T0.plusSeconds(60));
    store.save(token("h4", BOB));

    int removed = store.deleteBySubject(TenantId.DEFAULT, ALICE);

    assertEquals(2, removed);
    assertTrue(store.findByHash("h4").isPresent());
  }

  @Test
  @DisplayName("purgeExpired drops every record at or before now")
  void purgeExpired() {
    RefreshTokenRecord shortLived = new RefreshTokenRecord(
        "h-short", TenantId.DEFAULT, ALICE, T0, T0.plusSeconds(60),
        Optional.empty(), Optional.empty());
    store.save(shortLived);
    store.save(token("h-long", ALICE));

    assertEquals(1, store.purgeExpired(T0.plusSeconds(60)));
    assertTrue(store.findByHash("h-short").isEmpty());
    assertTrue(store.findByHash("h-long").isPresent());
  }

  @Test
  @DisplayName("all store methods reject blank / null arguments")
  void invalidArgumentsRejected() {
    assertThrows(IllegalArgumentException.class, () -> store.findByHash(""));
    assertThrows(NullPointerException.class, () -> store.save(null));
    assertThrows(IllegalArgumentException.class,
        () -> store.markReplaced("", "h2", T0.plusSeconds(60)));
    assertThrows(IllegalArgumentException.class,
        () -> store.markReplaced("h1", "", T0.plusSeconds(60)));
    assertThrows(NullPointerException.class,
        () -> store.markReplaced("h1", "h2", null));
    assertThrows(IllegalArgumentException.class,
        () -> store.markRevoked("", T0.plusSeconds(60)));
    assertThrows(NullPointerException.class,
        () -> store.markRevoked("h1", null));
    assertThrows(NullPointerException.class,
        () -> store.deleteBySubject(null, ALICE));
    assertThrows(NullPointerException.class,
        () -> store.deleteBySubject(TenantId.DEFAULT, null));
    assertThrows(NullPointerException.class,
        () -> store.purgeExpired(null));
  }

  // ── Bounds (SB05, CWE-770) ──────────────────────────────────────

  @Nested
  @DisplayName("SB05 — the store is bounded, sheds expired records and reports lost replay anchors")
  class Bounds {

    private static RefreshTokenRecord record(String hash, Instant created, Instant expires) {
      return new RefreshTokenRecord(hash, TenantId.DEFAULT, ALICE, created, expires,
          Optional.empty(), Optional.empty());
    }

    /** A clock the test moves by hand. */
    private static final class MovableClock extends Clock {
      private Instant now;

      MovableClock(Instant start) {
        this.now = start;
      }

      void advance(Duration step) {
        now = now.plus(step);
      }

      @Override
      public ZoneId getZone() {
        return ZoneOffset.UTC;
      }

      @Override
      public Clock withZone(ZoneId zone) {
        return this;
      }

      @Override
      public Instant instant() {
        return now;
      }
    }

    private static TokenService service(RefreshTokenStore store, Clock clock, Duration refreshTtl) {
      AtomicLong counter = new AtomicLong();
      return new TokenService(store, new Sha256TokenHasher(), NoopJCustosAuditService.INSTANCE,
          TenantId.DEFAULT, clock, () -> "tok-" + counter.incrementAndGet(),
          Duration.ofMinutes(15), refreshTtl);
    }

    @Test
    @DisplayName("one token rotated 150 000 times never holds more than the bound, and the newest still rotates")
    void boundedUnderRotation() {
      InMemoryRefreshTokenStore bounded = new InMemoryRefreshTokenStore(1_000);
      MovableClock clock = new MovableClock(T0);
      TokenService tokens = service(bounded, clock, Duration.ofDays(30));

      String head = tokens.issue(ALICE).refreshToken();
      int maxSeen = 0;
      for (int i = 0; i < 150_000; i++) {
        head = tokens.rotate(head).orElseThrow().refreshToken();
        maxSeen = Math.max(maxSeen, bounded.size());
      }

      assertEquals(1_000, maxSeen, "the store fills up to its bound and no further");
      assertTrue(tokens.rotate(head).isPresent(), "the newest token still rotates");
      assertTrue(bounded.purgeExpired(Instant.MAX) <= 1_000);
    }

    @Test
    @DisplayName("at the bound an expired record is evicted before a valid one")
    void expiredRecordsGoFirst() {
      InMemoryRefreshTokenStore bounded = new InMemoryRefreshTokenStore(3);
      Instant later = T0.plusSeconds(600);
      bounded.save(record("valid", T0, T0.plusSeconds(3600)));
      bounded.save(record("expired-1", T0, T0.plusSeconds(60)));
      bounded.save(record("expired-2", T0, T0.plusSeconds(120)));

      bounded.save(record("new", later, later.plusSeconds(3600)));

      assertTrue(bounded.findByHash("valid").isPresent(), "the valid record stored first stays");
      assertTrue(bounded.findByHash("new").isPresent());
      assertTrue(bounded.findByHash("expired-1").isEmpty());
      assertTrue(bounded.findByHash("expired-2").isEmpty());
      assertTrue(bounded.size() <= 3);
    }

    @Test
    @DisplayName("without expired records the record stored first goes; an overwrite keeps its place")
    void oldestGoesAndOverwritesKeepTheirPlace() {
      InMemoryRefreshTokenStore bounded = new InMemoryRefreshTokenStore(3);
      bounded.save(record("a", T0, EXPIRY));
      bounded.save(record("b", T0, EXPIRY));
      bounded.save(record("c", T0, EXPIRY));
      // overwrites of "a" - neither may move it to the tail nor evict anything
      assertTrue(bounded.markRevoked("a", T0.plusSeconds(1)));
      assertTrue(bounded.markReplaced("a", "x", T0.plusSeconds(2)));
      assertEquals(3, bounded.size());

      bounded.save(record("d", T0.plusSeconds(3), EXPIRY));

      assertTrue(bounded.findByHash("a").isEmpty(), "the record stored first is evicted");
      assertTrue(bounded.findByHash("b").isPresent());
      assertTrue(bounded.findByHash("c").isPresent());
      assertTrue(bounded.findByHash("d").isPresent());

      bounded.save(record("e", T0.plusSeconds(4), EXPIRY));
      assertTrue(bounded.findByHash("b").isEmpty(), "then the next in insertion order");
      assertEquals(3, bounded.size());
    }

    @Test
    @DisplayName("evicting a rotated, unexpired record is counted and logged as a lost replay anchor")
    void evictedReplayAnchorIsReported() {
      RecordingSlf4jLogger log = new RecordingSlf4jLogger();
      InMemoryRefreshTokenStore bounded = new InMemoryRefreshTokenStore(2, log);
      MovableClock clock = new MovableClock(T0);
      TokenService tokens = service(bounded, clock, Duration.ofDays(30));

      String stolen = tokens.issue(ALICE).refreshToken();
      clock.advance(Duration.ofSeconds(1));
      String head = tokens.rotate(stolen).orElseThrow().refreshToken(); // stolen is now an anchor
      assertEquals(0, bounded.replayAnchorsEvicted());
      clock.advance(Duration.ofSeconds(1));
      tokens.rotate(head).orElseThrow(); // at the bound: the anchor of "stolen" goes

      assertEquals(1, bounded.replayAnchorsEvicted());
      assertTrue(log.messages.stream()
              .anyMatch(m -> m.startsWith("authentication/refresh-token-replay-anchor-evicted")),
          () -> "anchor warning expected, got " + log.messages);
      assertTrue(log.messages.stream()
              .anyMatch(m -> m.startsWith("authentication/refresh-token-store-capacity")),
          () -> "capacity warning expected, got " + log.messages);
      assertTrue(log.levels.stream().allMatch(Level.WARN::equals));
      assertTrue(tokens.rotate(stolen).isEmpty(),
          "the replay is refused - as unknown, because its anchor is gone");
    }

    @Test
    @DisplayName("the warnings are throttled: first eviction, then once per 1 000")
    void warningsAreThrottled() {
      RecordingSlf4jLogger log = new RecordingSlf4jLogger();
      InMemoryRefreshTokenStore bounded = new InMemoryRefreshTokenStore(10, log);
      MovableClock clock = new MovableClock(T0);
      TokenService tokens = service(bounded, clock, Duration.ofDays(30));

      String head = tokens.issue(ALICE).refreshToken();
      for (int i = 0; i < 2_500; i++) {
        head = tokens.rotate(head).orElseThrow().refreshToken();
      }

      long capacityLines = log.messages.stream()
          .filter(m -> m.startsWith("authentication/refresh-token-store-capacity")).count();
      long anchorLines = log.messages.stream()
          .filter(m -> m.startsWith("authentication/refresh-token-replay-anchor-evicted")).count();
      assertEquals(3, capacityLines, () -> "evictions 1, 1 000 and 2 000 are logged: " + log.messages.size());
      assertEquals(3, anchorLines);
      assertTrue(bounded.replayAnchorsEvicted() > 2_000);
    }

    @Test
    @DisplayName("the no-argument constructor is bounded at CapacityBound.DEFAULT_MAX_ENTRIES")
    void defaultBound() {
      assertEquals(CapacityBound.DEFAULT_MAX_ENTRIES, new InMemoryRefreshTokenStore().maxEntries());
      assertThrows(IllegalArgumentException.class, () -> new InMemoryRefreshTokenStore(0));
      assertThrows(IllegalArgumentException.class, () -> new InMemoryRefreshTokenStore(-1));
    }

    @Test
    @DisplayName("expired records disappear through continued use, without purgeExpired")
    void expiredRecordsAreShedWithoutPurge() {
      InMemoryRefreshTokenStore large = new InMemoryRefreshTokenStore();
      MovableClock clock = new MovableClock(T0);
      TokenService tokens = service(large, clock, Duration.ofHours(1));

      String head = tokens.issue(ALICE).refreshToken();
      for (int i = 0; i < 500; i++) {
        clock.advance(Duration.ofSeconds(1));
        head = tokens.rotate(head).orElseThrow().refreshToken();
      }
      assertEquals(501, large.size(), "nothing has expired yet");

      clock.advance(Duration.ofHours(2)); // every record so far has expired
      String fresh = tokens.issue(BOB).refreshToken();
      for (int i = 0; i < 100; i++) {
        clock.advance(Duration.ofSeconds(1));
        fresh = tokens.rotate(fresh).orElseThrow().refreshToken();
      }

      assertEquals(101, large.size(),
          "eight expired records go per new record, so the 501 expired ones are gone");
    }
  }
}
