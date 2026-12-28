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
package eu.jsentinel.jcustos.accountlifecycle;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.PasswordResetCompleted;
import eu.jsentinel.jcustos.audit.PasswordResetRejected;
import eu.jsentinel.jcustos.audit.PasswordResetRequested;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.credential.token.TokenHasher;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("PasswordResetService")
class PasswordResetServiceTest {

  private static final SubjectId ALICE = new SubjectId("alice");
  private static final SubjectId BOB = new SubjectId("bob");
  private static final Instant T0 = Instant.parse("2026-01-01T00:00:00Z");

  /** Deterministic hasher mirroring StoreBackedRememberMeServiceTest. */
  private static final class FakeHasher implements TokenHasher {
    @Override public String hash(char[] raw) {
      return "h:" + HexFormat.of().formatHex(new String(raw).getBytes());
    }
  }

  /** Deterministic construction, salted output — the dangerous shape the guard rejects. */
  private static final class SaltedTokenHasher implements TokenHasher {
    private final java.security.SecureRandom rng = new java.security.SecureRandom();
    @Override public String hash(char[] raw) {
      byte[] salt = new byte[8];
      rng.nextBytes(salt);
      return HexFormat.of().formatHex(salt) + ":" + new String(raw);
    }
  }

  @Test
  @DisplayName("a non-deterministic TokenHasher makes validate() silently fail — why the guard exists (H2)")
  void nonDeterministicHasherBreaksValidate() {
    PasswordResetService service = new PasswordResetService(
        newStore(), new SaltedTokenHasher(),
        new CollectingAuditService(), new RecordingNotificationSender(), TenantId.DEFAULT,
        Clock.systemUTC());
    PasswordResetService.IssuedToken issued = service.request(ALICE, Duration.ofMinutes(5));
    assertTrue(service.validate(issued.plainToken()).isEmpty(),
        "a fresh salt per hash() means the stored hash can never be looked up");
  }

  private static InMemorySingleUseTokenStore<BasicSingleUseToken> newStore() {
    return new InMemorySingleUseTokenStore<>();
  }

  private static Optional<BasicSingleUseToken> stored(
      InMemorySingleUseTokenStore<BasicSingleUseToken> store, String hash) {
    return store.find(TokenPurpose.PASSWORD_RESET_SUBJECT, hash);
  }

  private static Clock fixed(Instant at) { return Clock.fixed(at, ZoneOffset.UTC); }

  /**
   * Clock that advances by {@code step} on every {@code instant()} call —
   * lets consume() see a later instant than request() under a deterministic
   * test setup, satisfying the record's "consumedAt > createdAt" invariant.
   */
  private static Clock steppingClock(Instant start, Duration step) {
    return new Clock() {
      private Instant cursor = start.minus(step);
      @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
      @Override public Clock withZone(java.time.ZoneId zone) { return this; }
      @Override public synchronized Instant instant() {
        cursor = cursor.plus(step);
        return cursor;
      }
    };
  }

  @Test
  @DisplayName("request issues a token, stores only the hash, emits audit + notification")
  void requestStoresHashAndNotifies() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = newStore();
    CollectingAuditService audit = new CollectingAuditService();
    RecordingNotificationSender sender = new RecordingNotificationSender();
    TokenHasher hasher = new FakeHasher();

    PasswordResetService service = new PasswordResetService(
        store, hasher, audit, sender, TenantId.DEFAULT, fixed(T0));

    PasswordResetService.IssuedToken issued = service.request(ALICE, Duration.ofMinutes(15));
    String plain = issued.plainToken();
    assertEquals(hasher.hash(plain.toCharArray()), issued.record().tokenHash());

    // hash is stored, plain is not
    assertTrue(stored(store, plain).isEmpty());
    assertTrue(stored(store, hasher.hash(plain.toCharArray())).isPresent());

    // audit
    assertEquals(1, audit.published.size());
    PasswordResetRequested event = (PasswordResetRequested) audit.published.get(0);
    assertEquals("alice", event.subjectId());
    assertEquals(T0, event.timestamp());

    // notification with plain token
    assertEquals(1, sender.received.size());
    JCustosNotification n = sender.received.get(0);
    assertEquals(JCustosNotification.Kind.PASSWORD_RESET_REQUESTED, n.kind());
    assertEquals(plain, n.attributes().get("tokenPlain"));
    assertEquals(issued.record().expiresAt().toString(), n.attributes().get("expiresAt"));
  }

  @Test
  @DisplayName("JS-SEC-074: a second request retires the first token; only the newest link works")
  void requestRetiresPredecessors() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = newStore();
    FakeHasher hasher = new FakeHasher();
    PasswordResetService service = new PasswordResetService(
        store, hasher, new CollectingAuditService(), new RecordingNotificationSender(),
        TenantId.DEFAULT, steppingClock(T0, Duration.ofSeconds(1)));
    PasswordResetService.IssuedToken first = service.request(ALICE, Duration.ofMinutes(15));
    PasswordResetService.IssuedToken second = service.request(ALICE, Duration.ofMinutes(15));

    assertTrue(service.validate(first.plainToken()).isEmpty(), "the older link must be dead");
    assertTrue(service.validate(second.plainToken()).isPresent());
    assertTrue(service.consume(second.plainToken()).isPresent());
    assertEquals(SingleUseState.RETIRED,
        stored(store, first.record().tokenHash()).orElseThrow().state(),
        "the displaced link stays stored as retired");
    assertEquals(SingleUseState.CONSUMED,
        stored(store, second.record().tokenHash()).orElseThrow().state());
  }

  @Test
  @DisplayName("JS-SEC-074: consume retires every other token of the subject but keeps the consumed marker")
  void consumeRetiresSiblingsKeepsConsumed() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = newStore();
    FakeHasher hasher = new FakeHasher();
    PasswordResetService service = new PasswordResetService(
        store, hasher, new CollectingAuditService(), new RecordingNotificationSender(),
        TenantId.DEFAULT, steppingClock(T0, Duration.ofSeconds(1)));
    PasswordResetService.IssuedToken issued = service.request(ALICE, Duration.ofMinutes(15));
    // a sibling that bypassed request(), e.g. written by another node
    String strayHash = hasher.hash("stray".toCharArray());
    TokenOwner alice = new TokenOwner(TenantId.DEFAULT, ALICE.value());
    store.issueReplacingOpen(alice, List.of(new BasicSingleUseToken(
            TokenPurpose.PASSWORD_RESET_SUBJECT, alice, strayHash, new byte[0], T0.plusSeconds(1),
            T0.plus(Duration.ofMinutes(15)), SingleUseState.OPEN, 0L)),
        T0.plusSeconds(1), SiblingRule.NONE).getOrThrow();
    // an unrelated subject's token must survive
    PasswordResetService.IssuedToken bobs = service.request(BOB, Duration.ofMinutes(15));

    assertTrue(service.consume(issued.plainToken()).isPresent());

    assertEquals(SingleUseState.RETIRED, stored(store, strayHash).orElseThrow().state(),
        "siblings are retired");
    assertEquals(SingleUseState.CONSUMED,
        stored(store, hasher.hash(issued.plainToken().toCharArray())).orElseThrow().state(),
        "the consumed record stays as the single-use marker");
    assertTrue(service.consume(issued.plainToken()).isEmpty(), "still single-use");
    assertTrue(service.validate(bobs.plainToken()).isPresent(), "other subjects are untouched");
  }

  @Test
  @DisplayName("JS-SEC-074: 150 000 requests keep the in-memory store under its bound (CWE-770)")
  void storeStaysBoundedUnderMassRequests() {
    // the store judges expiry with the same frozen clock the service issues against
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(
        eu.jsentinel.jcustos.util.CapacityBound.DEFAULT_MAX_ENTRIES);
    PasswordResetService service = new PasswordResetService(
        store, new FakeHasher(), new CollectingAuditService(), new RecordingNotificationSender(),
        TenantId.DEFAULT, steppingClock(T0, Duration.ofMillis(1)));
    long started = System.nanoTime();
    int refused = 0;
    for (int i = 0; i < 150_000; i++) {
      try {
        service.request(new SubjectId("user-" + i), Duration.ofHours(1));
      } catch (IllegalStateException full) {
        refused++;
        assertTrue(full.getMessage().startsWith(
            InMemorySingleUseTokenStore.CAPACITY_NAMESPACE + "-capacity-exceeded"),
            full.getMessage());
      }
    }
    assertTrue(store.size() <= eu.jsentinel.jcustos.util.CapacityBound.DEFAULT_MAX_ENTRIES,
        "store size " + store.size() + " must stay within the bound");
    assertEquals(150_000 - eu.jsentinel.jcustos.util.CapacityBound.DEFAULT_MAX_ENTRIES, refused,
        "every request beyond the bound is refused, none is silently dropped");
    long elapsedSeconds = (System.nanoTime() - started) / 1_000_000_000L;
    assertTrue(elapsedSeconds < 30, "sibling retirement must stay indexed, not a full scan; took " + elapsedSeconds + " s");
  }

  @Test
  @DisplayName("validate accepts a live token and rejects unknown / wrong-tenant / consumed / expired")
  void validateNegativeCases() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = newStore();
    TokenHasher hasher = new FakeHasher();
    PasswordResetService defaultSvc = new PasswordResetService(
        store, hasher, new CollectingAuditService(), new RecordingNotificationSender(),
        TenantId.DEFAULT, fixed(T0));
    PasswordResetService acmeSvc = new PasswordResetService(
        store, hasher, new CollectingAuditService(), new RecordingNotificationSender(),
        new TenantId("acme"), fixed(T0));

    String good = defaultSvc.request(ALICE, Duration.ofMinutes(15)).plainToken();
    assertTrue(defaultSvc.validate(good).isPresent());

    // unknown / blank
    assertTrue(defaultSvc.validate(null).isEmpty());
    assertTrue(defaultSvc.validate("").isEmpty());
    assertTrue(defaultSvc.validate("ghost").isEmpty());

    // wrong tenant
    String acmePlain = acmeSvc.request(ALICE, Duration.ofMinutes(15)).plainToken();
    assertTrue(defaultSvc.validate(acmePlain).isEmpty(),
        "validate must be tenant-scoped");

    // expired: advance the clock past expiry
    PasswordResetService shortLived = new PasswordResetService(
        store, hasher, new CollectingAuditService(), new RecordingNotificationSender(),
        TenantId.DEFAULT, fixed(T0));
    String shortPlain = shortLived.request(ALICE, Duration.ofMinutes(1)).plainToken();
    PasswordResetService future = new PasswordResetService(
        store, hasher, new CollectingAuditService(), new RecordingNotificationSender(),
        TenantId.DEFAULT, fixed(T0.plus(Duration.ofMinutes(2))));
    assertTrue(future.validate(shortPlain).isEmpty());
  }

  @Test
  @DisplayName("consume marks the record consumed exactly once and emits PasswordResetCompleted")
  void consumeIsSingleUse() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = newStore();
    TokenHasher hasher = new FakeHasher();
    CollectingAuditService audit = new CollectingAuditService();
    RecordingNotificationSender sender = new RecordingNotificationSender();
    PasswordResetService service = new PasswordResetService(
        store, hasher, audit, sender, TenantId.DEFAULT,
        steppingClock(T0, Duration.ofSeconds(1)));

    String plain = service.request(ALICE, Duration.ofMinutes(15)).plainToken();

    Optional<PasswordResetTokenRecord> first = service.consume(plain);
    assertTrue(first.isPresent());
    assertTrue(first.get().isConsumed());

    Optional<PasswordResetTokenRecord> second = service.consume(plain);
    assertTrue(second.isEmpty(), "second consume must yield empty (single-use)");

    // 1 Requested + 1 Completed + (ER07-B, CWE-778, since 00.86.00) 1 Rejected for the replay
    assertEquals(3, audit.published.size());
    assertTrue(audit.published.get(1) instanceof PasswordResetCompleted);
    PasswordResetRejected replay = (PasswordResetRejected) audit.published.get(2);
    assertEquals(PasswordResetRejected.Reason.NOT_ISSUED, replay.reason());
    assertEquals("alice", replay.subjectId());
    PasswordResetCompleted completed = (PasswordResetCompleted) audit.published.get(1);
    assertEquals("alice", completed.subjectId());

    // request notification + completion notification
    assertEquals(2, sender.received.size());
    assertEquals(JCustosNotification.Kind.PASSWORD_RESET_COMPLETED,
        sender.received.get(1).kind());
  }

  @Test
  @DisplayName("revokeAll removes only the subject's tokens within the tenant")
  void revokeAllScoped() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = newStore();
    TokenHasher hasher = new FakeHasher();
    PasswordResetService service = new PasswordResetService(
        store, hasher, new CollectingAuditService(), new RecordingNotificationSender(),
        TenantId.DEFAULT, fixed(T0));

    String a1 = service.request(ALICE, Duration.ofMinutes(15)).plainToken();
    String a2 = service.request(ALICE, Duration.ofMinutes(15)).plainToken();
    String b1 = service.request(BOB, Duration.ofMinutes(15)).plainToken();
    assertNotEquals(a1, a2);

    // JS-SEC-074: the second request already retired a1, so one record remains
    int removed = service.revokeAll(ALICE);
    assertEquals(1, removed);
    assertTrue(service.validate(a1).isEmpty());
    assertTrue(service.validate(a2).isEmpty());
    assertTrue(service.validate(b1).isPresent());
  }

  @Test
  @DisplayName("purgeExpired removes expired records")
  void purgeExpired() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = newStore();
    TokenHasher hasher = new FakeHasher();
    PasswordResetService shortLived = new PasswordResetService(
        store, hasher, new CollectingAuditService(), new RecordingNotificationSender(),
        TenantId.DEFAULT, fixed(T0));
    shortLived.request(ALICE, Duration.ofMinutes(1));

    PasswordResetService future = new PasswordResetService(
        store, hasher, new CollectingAuditService(), new RecordingNotificationSender(),
        TenantId.DEFAULT, fixed(T0.plus(Duration.ofMinutes(2))));
    String live = future.request(BOB, Duration.ofDays(1)).plainToken();

    int purged = future.purgeExpired();
    assertEquals(1, purged);
    assertTrue(future.validate(live).isPresent());
  }

  @Test
  @DisplayName("audit + notification failures do not block the lifecycle flow")
  void sinkFailuresSwallowed() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = newStore();
    JCustosAuditService throwingAudit = new JCustosAuditService() {
      @Override public void publish(AuditEvent event) { throw new RuntimeException("boom"); }
      @Override public List<AuditEvent> query(AuditQuery query) { return List.of(); }
    };
    JCustosNotificationSender throwingSender = n -> { throw new RuntimeException("boom"); };
    PasswordResetService service = new PasswordResetService(
        store, new FakeHasher(), throwingAudit, throwingSender,
        TenantId.DEFAULT, steppingClock(T0, Duration.ofSeconds(1)));

    PasswordResetService.IssuedToken issued = service.request(ALICE, Duration.ofMinutes(15));
    Optional<PasswordResetTokenRecord> consumed = service.consume(issued.plainToken());
    assertTrue(consumed.isPresent(), "consume must complete even when audit/notify throw");
  }

  @Test
  @DisplayName("null arguments / non-positive TTL are rejected")
  void rejectNulls() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = newStore();
    TokenHasher hasher = new FakeHasher();
    CollectingAuditService audit = new CollectingAuditService();
    RecordingNotificationSender sender = new RecordingNotificationSender();

    Clock clock = fixed(T0);
    assertThrows(NullPointerException.class,
        () -> new PasswordResetService(null, hasher, audit, sender, TenantId.DEFAULT, clock));
    assertThrows(NullPointerException.class,
        () -> new PasswordResetService(store, null, audit, sender, TenantId.DEFAULT, clock));
    assertThrows(NullPointerException.class,
        () -> new PasswordResetService(store, hasher, null, sender, TenantId.DEFAULT, clock));
    assertThrows(NullPointerException.class,
        () -> new PasswordResetService(store, hasher, audit, null, TenantId.DEFAULT, clock));
    assertThrows(NullPointerException.class,
        () -> new PasswordResetService(store, hasher, audit, sender, TenantId.DEFAULT, null));

    PasswordResetService service = new PasswordResetService(
        store, hasher, audit, sender, TenantId.DEFAULT, fixed(T0));
    assertThrows(NullPointerException.class,
        () -> service.request(null, Duration.ofMinutes(1)));
    assertThrows(NullPointerException.class,
        () -> service.request(ALICE, null));
    assertThrows(IllegalArgumentException.class,
        () -> service.request(ALICE, Duration.ZERO));
    assertThrows(IllegalArgumentException.class,
        () -> service.request(ALICE, Duration.ofSeconds(-1)));
    assertThrows(NullPointerException.class, () -> service.revokeAll(null));
  }

  @Test
  @DisplayName("a null tenant becomes TenantId.DEFAULT; tokens come from a 256-bit source")
  void defaultConstructorSmoke() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = newStore();
    PasswordResetService service = new PasswordResetService(
        store, new FakeHasher(), new CollectingAuditService(),
        new RecordingNotificationSender(), null, Clock.systemUTC());

    PasswordResetService.IssuedToken issued = service.request(ALICE, Duration.ofMinutes(5));
    assertEquals(TenantId.DEFAULT, issued.record().tenant());
    // 32 bytes → base64-url unpadded → 43 chars
    assertEquals(43, issued.plainToken().length());
    assertNotEquals(issued.plainToken(),
        service.request(ALICE, Duration.ofMinutes(5)).plainToken());
    assertFalse(issued.record().isConsumed());
  }

  private static final class CollectingAuditService implements JCustosAuditService {
    final List<AuditEvent> published = new ArrayList<>();
    @Override public void publish(AuditEvent event) { published.add(event); }
    @Override public List<AuditEvent> query(AuditQuery query) { return List.copyOf(published); }
  }

  private static final class RecordingNotificationSender implements JCustosNotificationSender {
    final List<JCustosNotification> received = new ArrayList<>();
    @Override public void send(JCustosNotification n) { received.add(n); }
  }

  // ── V00.74.10 / L2 — audit-sink WARN log discipline ─────────────────

  @Test
  @DisplayName("SC065 (CWE-532, CWE-779): audit and notification failures are WARN lines with"
      + " the exception class only - no message, no plain token, no stack trace - throttled")
  void sinkFailures_logWarning() {
    PrintStream originalErr = System.err;
    ByteArrayOutputStream capture = new ByteArrayOutputStream();
    System.setErr(new PrintStream(capture, true, StandardCharsets.UTF_8));
    try {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = newStore();
      List<String> sentTokens = new ArrayList<>();
      JCustosAuditService throwingAudit = new JCustosAuditService() {
        @Override public void publish(AuditEvent event) {
          throw new IllegalStateException("audit-boom 'alice\n[main] INFO FORGED' secret=s3cr3t");
        }
        @Override public List<AuditEvent> query(AuditQuery query) { return List.of(); }
      };
      // a host sender that renders the plain token into its exception message
      JCustosNotificationSender throwingSender = n -> {
        String plain = n.attributes().get("tokenPlain");
        if (plain != null) sentTokens.add(plain);
        throw new IllegalStateException("sender-boom: could not deliver link ?token=" + plain);
      };
      PasswordResetService service = new PasswordResetService(
          store, new FakeHasher(), throwingAudit, throwingSender,
          TenantId.DEFAULT, steppingClock(T0, Duration.ofSeconds(1)));

      var issued = service.request(ALICE, Duration.ofMinutes(15));
      assertTrue(service.consume(issued.plainToken()).isPresent(),
          "consume should still succeed despite sink failures (existing contract)");
      for (int i = 0; i < 50; i++) {
        assertNotNull(service.request(ALICE, Duration.ofMinutes(15)));
      }

      String stderr = capture.toString(StandardCharsets.UTF_8);
      assertEquals(1, countLines(stderr, "audit/sink-failure"),
          "one throttled audit-sink WARN line. Captured:\n" + stderr);
      assertEquals(1, countLines(stderr, "accountlifecycle/notification-failed"),
          "one throttled notification WARN line. Captured:\n" + stderr);
      assertTrue(stderr.contains("java.lang.IllegalStateException"), stderr);
      assertFalse(stderr.contains("audit-boom") || stderr.contains("s3cr3t")
          || stderr.contains("FORGED"), "no audit exception message. Captured:\n" + stderr);
      assertFalse(stderr.contains("sender-boom"), "no sender exception message:\n" + stderr);
      assertFalse(stderr.contains("\tat "), "no stack trace. Captured:\n" + stderr);
      assertFalse(sentTokens.isEmpty(), "the sender saw the plain tokens");
      for (String plain : sentTokens) {
        assertFalse(stderr.contains(plain), "plain token in the log. Captured:\n" + stderr);
      }
    } finally {
      System.setErr(originalErr);
    }
  }

  private static long countLines(String text, String code) {
    return text.lines().filter(line -> line.contains(code)).count();
  }
}
