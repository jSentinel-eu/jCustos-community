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
import eu.jsentinel.jcustos.audit.EmailVerificationRejected;
import eu.jsentinel.jcustos.audit.EmailVerificationRequested;
import eu.jsentinel.jcustos.audit.EmailVerified;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.credential.token.TokenHasher;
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
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("EmailVerificationService")
class EmailVerificationServiceTest {

  private static final SubjectId ALICE = new SubjectId("alice");
  private static final SubjectId BOB = new SubjectId("bob");
  private static final String ALICE_EMAIL = "alice@example.com";
  private static final String BOB_EMAIL = "bob@example.com";
  private static final Instant T0 = Instant.parse("2026-01-01T00:00:00Z");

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
    EmailVerificationService service = new EmailVerificationService(
        newStore(), new SaltedTokenHasher(),
        new CollectingAuditService(), new RecordingNotificationSender(), TenantId.DEFAULT,
        Clock.systemUTC());
    EmailVerificationService.IssuedToken issued =
        service.request(ALICE, ALICE_EMAIL, Duration.ofMinutes(5));
    assertTrue(service.validate(issued.plainToken()).isEmpty(),
        "a fresh salt per hash() means the stored hash can never be looked up");
  }

  private static InMemorySingleUseTokenStore<EmailVerificationToken> newStore() {
    return new InMemorySingleUseTokenStore<>();
  }

  private static Optional<EmailVerificationToken> stored(
      InMemorySingleUseTokenStore<EmailVerificationToken> store, String hash) {
    return store.find(TokenPurpose.EMAIL_VERIFICATION, hash);
  }

  private static Clock fixed(Instant at) { return Clock.fixed(at, ZoneOffset.UTC); }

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
  @DisplayName("request stores only the hash, emits audit + notification with email + tokenPlain")
  void requestHashesAndNotifies() {
    InMemorySingleUseTokenStore<EmailVerificationToken> store = newStore();
    CollectingAuditService audit = new CollectingAuditService();
    RecordingNotificationSender sender = new RecordingNotificationSender();
    TokenHasher hasher = new FakeHasher();

    EmailVerificationService service = new EmailVerificationService(
        store, hasher, audit, sender, TenantId.DEFAULT, fixed(T0));

    EmailVerificationService.IssuedToken issued =
        service.request(ALICE, ALICE_EMAIL, Duration.ofHours(24));

    String plain = issued.plainToken();
    assertEquals(ALICE_EMAIL, issued.record().email());
    assertEquals(hasher.hash(plain.toCharArray()), issued.record().tokenHash());
    assertTrue(stored(store, plain).isEmpty());
    assertTrue(stored(store, hasher.hash(plain.toCharArray())).isPresent());

    EmailVerificationRequested event = (EmailVerificationRequested) audit.published.get(0);
    assertEquals("alice", event.subjectId());
    assertEquals(ALICE_EMAIL, event.email());

    JCustosNotification n = sender.received.get(0);
    assertEquals(JCustosNotification.Kind.EMAIL_VERIFICATION_REQUESTED, n.kind());
    assertEquals(plain, n.attributes().get("tokenPlain"));
    assertEquals(ALICE_EMAIL, n.attributes().get("email"));
  }

  @Test
  @DisplayName("JS-SEC-074: a second request retires the first token; only the newest link works")
  void requestRetiresPredecessors() {
    InMemorySingleUseTokenStore<EmailVerificationToken> store = newStore();
    EmailVerificationService service = new EmailVerificationService(
        store, new FakeHasher(), new CollectingAuditService(), new RecordingNotificationSender(),
        TenantId.DEFAULT, steppingClock(T0, Duration.ofSeconds(1)));
    EmailVerificationService.IssuedToken first = service.request(ALICE, ALICE_EMAIL, Duration.ofHours(24));
    EmailVerificationService.IssuedToken second = service.request(ALICE, ALICE_EMAIL, Duration.ofHours(24));

    assertTrue(service.validate(first.plainToken()).isEmpty(), "the older link must be dead");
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
    InMemorySingleUseTokenStore<EmailVerificationToken> store = newStore();
    FakeHasher hasher = new FakeHasher();
    EmailVerificationService service = new EmailVerificationService(
        store, hasher, new CollectingAuditService(), new RecordingNotificationSender(),
        TenantId.DEFAULT, steppingClock(T0, Duration.ofSeconds(1)));
    EmailVerificationService.IssuedToken issued = service.request(ALICE, ALICE_EMAIL, Duration.ofHours(24));
    String strayHash = hasher.hash("stray".toCharArray());
    TokenOwner alice = new TokenOwner(TenantId.DEFAULT, ALICE.value());
    store.issueReplacingOpen(alice, List.of(new EmailVerificationToken(
            TokenPurpose.EMAIL_VERIFICATION, alice, strayHash, ALICE_EMAIL, T0.plusSeconds(1),
            T0.plus(Duration.ofHours(24)), SingleUseState.OPEN, 0L)),
        T0.plusSeconds(1), SiblingRule.NONE).getOrThrow();

    assertTrue(service.consume(issued.plainToken()).isPresent());

    assertEquals(SingleUseState.RETIRED, stored(store, strayHash).orElseThrow().state(),
        "siblings are retired");
    assertEquals(SingleUseState.CONSUMED,
        stored(store, hasher.hash(issued.plainToken().toCharArray())).orElseThrow().state(),
        "the consumed record stays as the single-use marker");
    assertTrue(service.consume(issued.plainToken()).isEmpty(), "still single-use");
  }

  @Test
  @DisplayName("validate rejects unknown / wrong tenant / expired tokens")
  void validateNegativeCases() {
    InMemorySingleUseTokenStore<EmailVerificationToken> store = newStore();
    TokenHasher hasher = new FakeHasher();
    EmailVerificationService defaultSvc = new EmailVerificationService(
        store, hasher, new CollectingAuditService(), new RecordingNotificationSender(),
        TenantId.DEFAULT, fixed(T0));
    EmailVerificationService acmeSvc = new EmailVerificationService(
        store, hasher, new CollectingAuditService(), new RecordingNotificationSender(),
        new TenantId("acme"), fixed(T0));

    String good = defaultSvc.request(ALICE, ALICE_EMAIL, Duration.ofMinutes(15)).plainToken();
    assertTrue(defaultSvc.validate(good).isPresent());

    assertTrue(defaultSvc.validate(null).isEmpty());
    assertTrue(defaultSvc.validate("").isEmpty());
    assertTrue(defaultSvc.validate("ghost").isEmpty());

    String acmePlain = acmeSvc.request(ALICE, ALICE_EMAIL, Duration.ofMinutes(15)).plainToken();
    assertTrue(defaultSvc.validate(acmePlain).isEmpty());

    EmailVerificationService shortLived = new EmailVerificationService(
        store, hasher, new CollectingAuditService(), new RecordingNotificationSender(),
        TenantId.DEFAULT, fixed(T0));
    String shortPlain = shortLived.request(ALICE, ALICE_EMAIL, Duration.ofMinutes(1)).plainToken();
    EmailVerificationService future = new EmailVerificationService(
        store, hasher, new CollectingAuditService(), new RecordingNotificationSender(),
        TenantId.DEFAULT, fixed(T0.plus(Duration.ofMinutes(2))));
    assertTrue(future.validate(shortPlain).isEmpty());
  }

  @Test
  @DisplayName("consume is single-use and emits EmailVerified")
  void consumeIsSingleUse() {
    InMemorySingleUseTokenStore<EmailVerificationToken> store = newStore();
    TokenHasher hasher = new FakeHasher();
    CollectingAuditService audit = new CollectingAuditService();
    RecordingNotificationSender sender = new RecordingNotificationSender();
    EmailVerificationService service = new EmailVerificationService(
        store, hasher, audit, sender, TenantId.DEFAULT,
        steppingClock(T0, Duration.ofSeconds(1)));

    String plain = service.request(ALICE, ALICE_EMAIL, Duration.ofMinutes(15)).plainToken();

    Optional<EmailVerificationTokenRecord> first = service.consume(plain);
    assertTrue(first.isPresent());
    assertTrue(first.get().isConsumed());

    Optional<EmailVerificationTokenRecord> second = service.consume(plain);
    assertTrue(second.isEmpty(), "second consume must yield empty");

    // ER07-B (CWE-778): since 00.86.00 the refused second consume is audited as well.
    assertEquals(3, audit.published.size());
    EmailVerified verified = (EmailVerified) audit.published.get(1);
    EmailVerificationRejected replay = (EmailVerificationRejected) audit.published.get(2);
    assertEquals(EmailVerificationRejected.Reason.ALREADY_USED, replay.reason());
    assertEquals("alice", replay.subjectId());
    assertEquals("alice", verified.subjectId());
    assertEquals(ALICE_EMAIL, verified.email());

    assertEquals(2, sender.received.size());
    assertEquals(JCustosNotification.Kind.EMAIL_VERIFIED, sender.received.get(1).kind());
    assertEquals(ALICE_EMAIL, sender.received.get(1).attributes().get("email"));
  }

  @Test
  @DisplayName("revokeAll removes only the subject's tokens within the tenant")
  void revokeAllScoped() {
    InMemorySingleUseTokenStore<EmailVerificationToken> store = newStore();
    TokenHasher hasher = new FakeHasher();
    EmailVerificationService service = new EmailVerificationService(
        store, hasher, new CollectingAuditService(), new RecordingNotificationSender(),
        TenantId.DEFAULT, fixed(T0));

    String a1 = service.request(ALICE, ALICE_EMAIL, Duration.ofMinutes(15)).plainToken();
    String a2 = service.request(ALICE, ALICE_EMAIL, Duration.ofMinutes(15)).plainToken();
    String b1 = service.request(BOB, BOB_EMAIL, Duration.ofMinutes(15)).plainToken();
    assertNotEquals(a1, a2);

    // JS-SEC-074: the second request already retired a1, so one record remains
    assertEquals(1, service.revokeAll(ALICE));
    assertTrue(service.validate(a1).isEmpty());
    assertTrue(service.validate(a2).isEmpty());
    assertTrue(service.validate(b1).isPresent());
  }

  @Test
  @DisplayName("audit + notification failures do not block the lifecycle flow")
  void sinkFailuresSwallowed() {
    InMemorySingleUseTokenStore<EmailVerificationToken> store = newStore();
    JCustosAuditService throwingAudit = new JCustosAuditService() {
      @Override public void publish(AuditEvent event) { throw new RuntimeException("boom"); }
      @Override public List<AuditEvent> query(AuditQuery query) { return List.of(); }
    };
    JCustosNotificationSender throwingSender = n -> { throw new RuntimeException("boom"); };
    EmailVerificationService service = new EmailVerificationService(
        store, new FakeHasher(), throwingAudit, throwingSender,
        TenantId.DEFAULT, steppingClock(T0, Duration.ofSeconds(1)));

    var issued = service.request(ALICE, ALICE_EMAIL, Duration.ofMinutes(15));
    Optional<EmailVerificationTokenRecord> consumed = service.consume(issued.plainToken());
    assertTrue(consumed.isPresent());
  }

  @Test
  @DisplayName("null / blank arguments + non-positive TTL are rejected")
  void rejectNulls() {
    InMemorySingleUseTokenStore<EmailVerificationToken> store = newStore();
    TokenHasher hasher = new FakeHasher();
    CollectingAuditService audit = new CollectingAuditService();
    RecordingNotificationSender sender = new RecordingNotificationSender();

    Clock clock = fixed(T0);
    assertThrows(NullPointerException.class,
        () -> new EmailVerificationService(null, hasher, audit, sender, TenantId.DEFAULT, clock));
    assertThrows(NullPointerException.class,
        () -> new EmailVerificationService(store, null, audit, sender, TenantId.DEFAULT, clock));
    assertThrows(NullPointerException.class,
        () -> new EmailVerificationService(store, hasher, audit, sender, TenantId.DEFAULT, null));

    EmailVerificationService service = new EmailVerificationService(
        store, hasher, audit, sender, TenantId.DEFAULT, fixed(T0));

    assertThrows(NullPointerException.class,
        () -> service.request(null, ALICE_EMAIL, Duration.ofMinutes(1)));
    assertThrows(IllegalArgumentException.class,
        () -> service.request(ALICE, "", Duration.ofMinutes(1)));
    assertThrows(IllegalArgumentException.class,
        () -> service.request(ALICE, null, Duration.ofMinutes(1)));
    assertThrows(NullPointerException.class,
        () -> service.request(ALICE, ALICE_EMAIL, null));
    assertThrows(IllegalArgumentException.class,
        () -> service.request(ALICE, ALICE_EMAIL, Duration.ZERO));
    assertThrows(NullPointerException.class, () -> service.revokeAll(null));
  }

  @Test
  @DisplayName("a null tenant becomes TenantId.DEFAULT; tokens come from a 256-bit source")
  void defaultConstructorSmoke() {
    InMemorySingleUseTokenStore<EmailVerificationToken> store = newStore();
    EmailVerificationService service = new EmailVerificationService(
        store, new FakeHasher(), new CollectingAuditService(),
        new RecordingNotificationSender(), null, Clock.systemUTC());
    var issued = service.request(ALICE, ALICE_EMAIL, Duration.ofMinutes(5));
    assertEquals(TenantId.DEFAULT, issued.record().tenant());
    assertEquals(43, issued.plainToken().length());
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
      InMemorySingleUseTokenStore<EmailVerificationToken> store = newStore();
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
      EmailVerificationService service = new EmailVerificationService(
          store, new FakeHasher(), throwingAudit, throwingSender,
          TenantId.DEFAULT, steppingClock(T0, Duration.ofSeconds(1)));

      var issued = service.request(ALICE, ALICE_EMAIL, Duration.ofMinutes(15));
      assertTrue(service.consume(issued.plainToken()).isPresent(),
          "consume should still succeed despite sink failures (existing contract)");
      for (int i = 0; i < 50; i++) {
        assertNotNull(service.request(ALICE, ALICE_EMAIL, Duration.ofMinutes(15)));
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
