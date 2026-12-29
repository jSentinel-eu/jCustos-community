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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.PasswordResetRequested;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB17 (CWE-799, CWE-640, CWE-770): an unauthenticated request for a reset or verification link
 * must not take the open link away from its owner - neither through repetition (throttle seam)
 * nor through a store full of invented subjects (typed capacity refusal, atomic replacement).
 * Real stores, the real {@link InMemoryAbuseDetectionService} with
 * {@link AbuseLimitsPolicy#defaults()}, the real {@link Sha256TokenHasher}, a fixed clock.
 */
@DisplayName("accountlifecycle - token requests are throttled and replace atomically (SB17)")
class TokenRequestThrottleTest {

  private static final Instant T0 = Instant.parse("2026-12-09T10:00:00Z");
  private static final Duration TTL = Duration.ofMinutes(15);
  private static final SubjectId VICTIM = new SubjectId("victim");
  private static final String CLIENT = "203.0.113.7";

  private final Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
  private final CollectingAuditService audit = new CollectingAuditService();
  private final RecordingNotificationSender sender = new RecordingNotificationSender();

  /** The capacity code of a full {@link InMemorySingleUseTokenStore}. */
  private static final String STORE_FULL =
      InMemorySingleUseTokenStore.CAPACITY_NAMESPACE + "-capacity-exceeded";

  private InMemoryAbuseDetectionService throttle() {
    return new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), audit);
  }

  private PasswordResetService resetService(SingleUseTokenStore<BasicSingleUseToken> store) {
    return new PasswordResetService(store, new Sha256TokenHasher(), audit, sender,
        TenantId.DEFAULT, clock);
  }

  private EmailVerificationService verificationService(
      SingleUseTokenStore<EmailVerificationToken> store) {
    return new EmailVerificationService(store, new Sha256TokenHasher(), audit, sender,
        TenantId.DEFAULT, clock);
  }

  private static int openLinks(SingleUseTokenStore<?> store, TokenPurpose purpose,
                               SubjectId subject) {
    return store.openFor(new TokenOwner(TenantId.DEFAULT, subject.value()), purpose, T0).size();
  }

  private static <T> T issued(Result<T, TokenRequestRefusal> result) {
    assertTrue(result.isSuccess(), () -> "expected an issued token, got "
        + result.fold(value -> "?", TokenRequestRefusal::code));
    return result.getOrThrow();
  }

  private static <T> TokenRequestRefusal refusal(Result<T, TokenRequestRefusal> result) {
    assertTrue(result.isFailure(), "expected a refusal, got an issued token");
    return result.fold(value -> null, refused -> refused);
  }

  // ── 1. the throttle protects the open link ─────────────────────────

  @Test
  @DisplayName("reset: once the per-subject budget is spent, a request is Throttled and the delivered link stays valid")
  void resetThrottleKeepsTheOpenLink() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
    PasswordResetService service = resetService(store).withAbuseDetection(throttle());

    PasswordResetService.IssuedToken last = null;
    Result<PasswordResetService.IssuedToken, TokenRequestRefusal> result =
        service.request(VICTIM, TTL, CLIENT);
    int accepted = 0;
    while (result.isSuccess() && accepted < 50) {
      last = result.getOrThrow();
      accepted++;
      result = service.request(VICTIM, TTL, CLIENT);
    }
    assertEquals(3, accepted,
        "the default policy delays the fourth request per subject and hour, and the service"
            + " refuses a delayed request (SC183)");
    assertInstanceOf(TokenRequestRefusal.Throttled.class, refusal(result));
    int notifications = sender.received.size();
    long requested = requestedEvents();
    int size = store.size();

    for (int i = 0; i < 20; i++) {
      assertInstanceOf(TokenRequestRefusal.Throttled.class,
          refusal(service.request(VICTIM, TTL, CLIENT)));
    }
    assertTrue(service.validate(last.plainToken()).isPresent(),
        "a throttled request must not retire the link the owner holds");
    assertEquals(notifications, sender.received.size(), "a throttled request sends nothing");
    assertEquals(requested, requestedEvents(), "a throttled request is not audited as issued");
    assertEquals(size, store.size(), "a throttled request stores nothing");
    assertEquals(1, openLinks(store, TokenPurpose.PASSWORD_RESET_SUBJECT, VICTIM),
        "only the newest link is open");
  }

  @Test
  @DisplayName("reset: the throttle is asked per client address as well")
  void resetThrottleCountsTheClientAddress() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
    PasswordResetService service = resetService(store).withAbuseDetection(throttle());
    int accepted = 0;
    for (int i = 0; i < 40; i++) {
      if (service.request(new SubjectId("subject-" + i), TTL, CLIENT).isSuccess()) {
        accepted++;
      }
    }
    assertEquals(10, accepted,
        "the default policy delays the 11th request per address and hour, and the service"
            + " refuses a delayed request (SC183)");
    assertTrue(service.request(new SubjectId("subject-x"), TTL, "198.51.100.1").isSuccess(),
        "another address has its own budget");
  }

  @Test
  @DisplayName("the old overload applies the configured throttle too and throws on a refusal")
  void legacyOverloadIsThrottledAsWell() {
    PasswordResetService service = resetService(new InMemorySingleUseTokenStore<>())
        .withAbuseDetection(throttle());
    for (int i = 0; i < 3; i++) {
      service.request(VICTIM, TTL);
    }
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> service.request(VICTIM, TTL));
    assertTrue(refused.getMessage().startsWith(TokenRequestRefusal.THROTTLED_CODE),
        refused.getMessage());
  }

  // ── 2. the same for the verification, with a budget of its own ────

  @Test
  @DisplayName("verification: VERIFICATION_REQUEST throttles on its own budget; a spent one does not block reset requests")
  void verificationThrottleHasItsOwnBudget() {
    InMemoryAbuseDetectionService throttle = throttle();
    InMemorySingleUseTokenStore<EmailVerificationToken> verificationStore =
        new InMemorySingleUseTokenStore<>();
    EmailVerificationService verification = verificationService(verificationStore)
        .withAbuseDetection(throttle);
    PasswordResetService reset = resetService(new InMemorySingleUseTokenStore<>())
        .withAbuseDetection(throttle);

    EmailVerificationService.IssuedToken last = null;
    int accepted = 0;
    Result<EmailVerificationService.IssuedToken, TokenRequestRefusal> result =
        verification.request(VICTIM, "victim@example.org", TTL, CLIENT);
    while (result.isSuccess() && accepted < 50) {
      last = result.getOrThrow();
      accepted++;
      result = verification.request(VICTIM, "victim@example.org", TTL, CLIENT);
    }
    assertEquals(3, accepted, "the delay refuses from the fourth request (SC183)");
    assertInstanceOf(TokenRequestRefusal.Throttled.class, refusal(result));
    int notifications = sender.received.size();
    int size = verificationStore.size();
    assertInstanceOf(TokenRequestRefusal.Throttled.class,
        refusal(verification.request(VICTIM, "victim@example.org", TTL, CLIENT)));
    assertTrue(verification.validate(last.plainToken()).isPresent());
    assertEquals(notifications, sender.received.size());
    assertEquals(size, verificationStore.size());

    assertTrue(reset.request(VICTIM, TTL, CLIENT).isSuccess(),
        "the spent verification budget must not block a reset request of the same subject");
  }

  // ── 3. full store, subject without a link ─────────────────────────

  @Test
  @DisplayName("reset: a store full of other subjects' links answers CapacityExceeded, throws nothing and sends nothing")
  void resetFullStoreRefusesNewSubject() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(3);
    PasswordResetService service = resetService(store);
    for (String other : List.of("a", "b", "c")) {
      issued(service.request(new SubjectId(other), TTL, CLIENT));
    }
    int notifications = sender.received.size();

    TokenRequestRefusal refused = refusal(service.request(new SubjectId("d"), TTL, CLIENT));
    TokenRequestRefusal.CapacityExceeded capacity =
        assertInstanceOf(TokenRequestRefusal.CapacityExceeded.class, refused);
    assertEquals(STORE_FULL, capacity.code());
    assertEquals(notifications, sender.received.size());
    assertEquals(3, store.size());

    IllegalStateException legacy = assertThrows(IllegalStateException.class,
        () -> service.request(new SubjectId("d"), TTL));
    assertTrue(legacy.getMessage().startsWith(capacity.code()), legacy.getMessage());
  }

  @Test
  @DisplayName("verification: a store full of other subjects' links answers CapacityExceeded")
  void verificationFullStoreRefusesNewSubject() {
    InMemorySingleUseTokenStore<EmailVerificationToken> store =
        new InMemorySingleUseTokenStore<>(3);
    EmailVerificationService service = verificationService(store);
    for (String other : List.of("a", "b", "c")) {
      issued(service.request(new SubjectId(other), other + "@example.org", TTL, CLIENT));
    }
    int notifications = sender.received.size();
    TokenRequestRefusal refused =
        refusal(service.request(new SubjectId("d"), "d@example.org", TTL, CLIENT));
    assertEquals(STORE_FULL,
        assertInstanceOf(TokenRequestRefusal.CapacityExceeded.class, refused).code());
    assertEquals(notifications, sender.received.size());
    assertEquals(3, store.size());
  }

  // ── 4. full store, subject with a link ────────────────────────────

  @Test
  @DisplayName("reset: in a full store a subject with a link replaces it; the old link dies, the new one works")
  void resetFullStoreReplacesTheSubjectsLink() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(3);
    PasswordResetService service = resetService(store);
    PasswordResetService.IssuedToken first = issued(service.request(VICTIM, TTL, CLIENT));
    issued(service.request(new SubjectId("b"), TTL, CLIENT));
    issued(service.request(new SubjectId("c"), TTL, CLIENT));

    PasswordResetService.IssuedToken second = issued(service.request(VICTIM, TTL, CLIENT));
    assertTrue(service.validate(first.plainToken()).isEmpty(), "only the newest link works");
    assertTrue(service.validate(second.plainToken()).isPresent());
    assertEquals(3, store.size());
  }

  @Test
  @DisplayName("verification: in a full store a subject with a link replaces it")
  void verificationFullStoreReplacesTheSubjectsLink() {
    InMemorySingleUseTokenStore<EmailVerificationToken> store =
        new InMemorySingleUseTokenStore<>(3);
    EmailVerificationService service = verificationService(store);
    EmailVerificationService.IssuedToken first =
        issued(service.request(VICTIM, "victim@example.org", TTL, CLIENT));
    issued(service.request(new SubjectId("b"), "b@example.org", TTL, CLIENT));
    issued(service.request(new SubjectId("c"), "c@example.org", TTL, CLIENT));

    EmailVerificationService.IssuedToken second =
        issued(service.request(VICTIM, "victim@example.org", TTL, CLIENT));
    assertTrue(service.validate(first.plainToken()).isEmpty());
    assertTrue(service.validate(second.plainToken()).isPresent());
    assertEquals(3, store.size());
  }

  // ── 5. atomic replacement under concurrency ───────────────────────

  @Test
  @DisplayName("reset: concurrent requests for A and a new subject B in a full store never leave A without a link")
  void concurrentReplacementKeepsExactlyOneLink() throws InterruptedException {
    for (int round = 0; round < 300; round++) {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(3);
      PasswordResetService service = resetService(store);
      issued(service.request(VICTIM, TTL, CLIENT));
      issued(service.request(new SubjectId("x"), TTL, CLIENT));
      issued(service.request(new SubjectId("y"), TTL, CLIENT));

      List<Object> outcomes = Collections.synchronizedList(new ArrayList<>());
      CountDownLatch start = new CountDownLatch(1);
      Thread forVictim = Thread.ofPlatform().start(() -> {
        awaitQuietly(start);
        outcomes.add(service.request(VICTIM, TTL, CLIENT));
      });
      Thread forNewcomer = Thread.ofPlatform().start(() -> {
        awaitQuietly(start);
        outcomes.add(service.request(new SubjectId("newcomer"), TTL, CLIENT));
      });
      start.countDown();
      forVictim.join();
      forNewcomer.join();

      assertEquals(3, store.size(), "round " + round);
      long victimLinks = sender.received.stream()
          .filter(n -> n.subjectId().equals(VICTIM))
          .map(n -> n.attributes().get("tokenPlain"))
          .filter(plain -> plain != null && service.validate(plain).isPresent())
          .count();
      assertEquals(1, victimLinks, "round " + round + ": A keeps exactly one valid link");
      sender.received.clear();
    }
  }

  private long requestedEvents() {
    synchronized (audit.published) {
      return audit.published.stream().filter(PasswordResetRequested.class::isInstance).count();
    }
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await();
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
    }
  }

  // ── helpers ────────────────────────────────────────────────────────

  private static final class CollectingAuditService implements JCustosAuditService {
    final List<AuditEvent> published = Collections.synchronizedList(new ArrayList<>());
    @Override public void publish(AuditEvent event) { published.add(event); }
    @Override public List<AuditEvent> query(AuditQuery query) { return List.copyOf(published); }
  }

  private static final class RecordingNotificationSender implements JCustosNotificationSender {
    final List<JCustosNotification> received = Collections.synchronizedList(new ArrayList<>());
    @Override public void send(JCustosNotification n) { received.add(n); }
  }
}
