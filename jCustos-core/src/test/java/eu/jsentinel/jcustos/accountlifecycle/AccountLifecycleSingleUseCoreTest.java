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
import eu.jsentinel.jcustos.audit.EmailVerificationRejected;
import eu.jsentinel.jcustos.audit.EmailVerificationRequested;
import eu.jsentinel.jcustos.audit.EmailVerified;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.PasswordResetCompleted;
import eu.jsentinel.jcustos.audit.PasswordResetRejected;
import eu.jsentinel.jcustos.audit.PasswordResetRequested;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.IntFunction;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER07-B.2: the password reset and the e-mail verification of the account lifecycle on the
 * single-use token core - acceptance criteria 1, 2, 3 and 6 of the ER07-B concept for families
 * B1 and B2, over the real {@link InMemorySingleUseTokenStore} and, for the constructors that
 * still take the old stores, over the real in-memory stores of the old interfaces. Real threads,
 * the real {@link Sha256TokenHasher}, a fixed clock.
 */
@SuppressWarnings("deprecation")
@DisplayName("ER07-B.2 - account lifecycle on the single-use token core")
class AccountLifecycleSingleUseCoreTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final Duration TTL = Duration.ofMinutes(15);
  private static final SubjectId ALICE = new SubjectId("alice");
  private static final SubjectId BOB = new SubjectId("bob");
  private static final SubjectId CAROL = new SubjectId("carol");
  private static final int THREADS = 32;

  private final Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
  private final CollectingAuditService audit = new CollectingAuditService();
  private final RecordingNotificationSender sender = new RecordingNotificationSender();

  private <T extends AuditEvent> List<T> events(Class<T> type) {
    return audit.published.stream().filter(type::isInstance).map(type::cast).toList();
  }

  @Nested
  @DisplayName("B1 - PasswordResetService")
  class Reset {

    private final InMemorySingleUseTokenStore<BasicSingleUseToken> store =
        new InMemorySingleUseTokenStore<>();

    private PasswordResetService service(InMemorySingleUseTokenStore<BasicSingleUseToken> tokens) {
      return new PasswordResetService(tokens, new Sha256TokenHasher(), audit, sender,
          TenantId.DEFAULT, clock);
    }

    @Test
    @DisplayName("acceptance 1: the first link is refused as RETIRED once a second was requested")
    void displacedLinkIsRetired() {
      PasswordResetService service = service(store);
      String first = service.request(ALICE, TTL).plainToken();
      String second = service.request(ALICE, TTL).plainToken();

      assertTrue(service.validate(first).isEmpty(), "the older link is dead at once");
      assertTrue(service.consume(second).isPresent());
      assertTrue(service.consume(first).isEmpty());

      PasswordResetRejected rejected = events(PasswordResetRejected.class).getLast();
      assertEquals(PasswordResetRejected.Reason.RETIRED, rejected.reason());
      assertEquals("alice", rejected.subjectId());
      assertEquals(new Sha256TokenHasher().hash(first.toCharArray()), rejected.selector());
      assertEquals(2, store.size(), "the displaced link stays stored as retired");
    }

    @Test
    @DisplayName("acceptance 2: 32 concurrent requests for one subject leave exactly one open link")
    void concurrentRequestsLeaveOneOpenLink() throws InterruptedException {
      PasswordResetService service = service(store);
      List<PasswordResetService.IssuedToken> issued = race(i -> service.request(ALICE, TTL));

      assertEquals(THREADS, issued.size());
      List<BasicSingleUseToken> open = store.openFor(
          new TokenOwner(TenantId.DEFAULT, "alice"), TokenPurpose.PASSWORD_RESET_SUBJECT, T0);
      assertEquals(1, open.size());
      assertEquals(1, issued.stream().filter(token -> service.validate(token.plainToken())
          .isPresent()).count(), "exactly one of the delivered links works");
    }

    @Test
    @DisplayName("acceptance 2: 32 concurrent consumes of one link succeed exactly once")
    void concurrentConsumesSucceedOnce() throws InterruptedException {
      PasswordResetService service = service(store);
      String plain = service.request(ALICE, TTL).plainToken();

      List<Optional<PasswordResetTokenRecord>> results = race(i -> service.consume(plain));

      assertEquals(1, results.stream().filter(Optional::isPresent).count());
      assertEquals(1, events(PasswordResetCompleted.class).size());
      assertEquals(1, sender.received.stream()
          .filter(n -> n.kind() == JCustosNotification.Kind.PASSWORD_RESET_COMPLETED).count());
    }

    @Test
    @DisplayName("acceptance 3: a full store refuses, changes nothing and lets a subject replace its link")
    void fullStoreRefusesWithoutChanges() {
      PasswordResetService service = service(new InMemorySingleUseTokenStore<>(2));
      String bobs = service.request(BOB, TTL).plainToken();
      String carols = service.request(CAROL, TTL).plainToken();

      TokenRequestRefusal refusal = refusal(service.request(ALICE, TTL, null));
      assertInstanceOf(TokenRequestRefusal.CapacityExceeded.class, refusal);
      assertTrue(refusal.code().endsWith("-capacity-exceeded"), refusal.code());
      assertTrue(service.validate(bobs).isPresent());
      assertTrue(service.validate(carols).isPresent());
      assertEquals(PasswordResetRejected.Reason.CAPACITY_EXCEEDED,
          events(PasswordResetRejected.class).getLast().reason());

      String bobsNext = service.request(BOB, TTL).plainToken();
      assertTrue(service.validate(bobsNext).isPresent(), "bob replaces his own link");
      assertTrue(service.validate(bobs).isEmpty());
      assertTrue(service.validate(carols).isPresent());
    }

    @Test
    @DisplayName("acceptance 6: request, completion and rejection are each audited")
    void requestCompletionAndRejectionAreAudited() {
      PasswordResetService service = service(store);
      String plain = service.request(ALICE, TTL).plainToken();
      service.consume(plain);
      service.consume(plain);
      service.consume("never-issued");
      service.consume(" ");

      assertEquals(List.of(PasswordResetRequested.class, PasswordResetCompleted.class,
              PasswordResetRejected.class, PasswordResetRejected.class,
              PasswordResetRejected.class),
          audit.published.stream().<Class<?>>map(AuditEvent::getClass).toList());
      assertEquals(List.of(PasswordResetRejected.Reason.NOT_ISSUED,
              PasswordResetRejected.Reason.UNKNOWN_SELECTOR,
              PasswordResetRejected.Reason.MALFORMED_TOKEN),
          events(PasswordResetRejected.class).stream().map(PasswordResetRejected::reason)
              .toList());
      assertEquals("", events(PasswordResetRejected.class).get(1).subjectId(),
          "a token that names no record is recorded without a subject");
    }

    @Test
    @DisplayName("refusals are throttled to one event per key and second; the flush publishes the rest")
    void refusalsAreThrottled() {
      PasswordResetService service = service(store);
      String plain = service.request(ALICE, TTL).plainToken();
      service.consume(plain);
      for (int i = 0; i < 5; i++) {
        service.consume(plain);
      }
      List<PasswordResetRejected> rejected = events(PasswordResetRejected.class);
      assertEquals(1, rejected.size());
      assertEquals(1, rejected.getFirst().refusals());

      assertEquals(1, service.flushRefusalAudit());
      assertEquals(4, events(PasswordResetRejected.class).getLast().refusals());
    }

    @Test
    @DisplayName("a throttled request is audited as THROTTLED and keeps the open link")
    void throttledRequestIsAudited() {
      PasswordResetService service = service(store).withAbuseDetection(
          new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), audit));
      String last = null;
      Result<PasswordResetService.IssuedToken, TokenRequestRefusal> result =
          service.request(ALICE, TTL, "203.0.113.7");
      for (int i = 0; result.isSuccess() && i < 50; i++) {
        last = result.getOrThrow().plainToken();
        result = service.request(ALICE, TTL, "203.0.113.7");
      }
      assertInstanceOf(TokenRequestRefusal.Throttled.class, refusal(result));
      assertEquals(PasswordResetRejected.Reason.THROTTLED,
          events(PasswordResetRejected.class).getLast().reason());
      assertTrue(service.validate(last).isPresent(), "the delivered link stays valid");
    }

    @Test
    @DisplayName("a consume at the same instant as the request returns a record whose consumedAt follows createdAt")
    void consumeAtTheIssueInstant() {
      PasswordResetService service = service(store);
      PasswordResetService.IssuedToken issued = service.request(ALICE, TTL);
      PasswordResetTokenRecord consumed = service.consume(issued.plainToken()).orElseThrow();
      assertTrue(consumed.consumedAt().orElseThrow().isAfter(consumed.createdAt()));
      assertEquals(issued.record().tokenHash(), consumed.tokenHash());
    }

    @Test
    @DisplayName("revokeAll retires the subject's open link; the link is then refused as RETIRED")
    void revokeAllRetires() {
      PasswordResetService service = service(store);
      String plain = service.request(ALICE, TTL).plainToken();
      assertEquals(1, service.revokeAll(ALICE));
      assertTrue(service.consume(plain).isEmpty());
      assertEquals(SingleUseState.RETIRED, store.find(TokenPurpose.PASSWORD_RESET_SUBJECT,
          new Sha256TokenHasher().hash(plain.toCharArray())).orElseThrow().state());
      assertEquals(PasswordResetRejected.Reason.RETIRED,
          events(PasswordResetRejected.class).getLast().reason());
    }

    @Test
    @DisplayName("over the old store: a displaced link is deleted and audited as UNKNOWN_SELECTOR")
    void oldStoreKeepsItsBehaviour() throws InterruptedException {
      InMemoryPasswordResetTokenStore old = new InMemoryPasswordResetTokenStore();
      assertTrue(AccountLifecycleTokenStores.isAtomic(old));
      PasswordResetService issuing = new PasswordResetService(old, new Sha256TokenHasher(),
          audit, sender, TenantId.DEFAULT, clock, SuppliedTokenFormat.secureSource());
      String first = issuing.request(ALICE, TTL).plainToken();
      String second = issuing.request(ALICE, TTL).plainToken();
      // The old record wants consumedAt strictly after createdAt.
      PasswordResetService service = new PasswordResetService(old, new Sha256TokenHasher(),
          audit, sender, TenantId.DEFAULT, Clock.fixed(T0.plusSeconds(1), ZoneOffset.UTC),
          SuppliedTokenFormat.secureSource());

      List<Optional<PasswordResetTokenRecord>> results = race(i -> service.consume(second));
      assertEquals(1, results.stream().filter(Optional::isPresent).count());
      assertTrue(service.consume(first).isEmpty());
      assertTrue(events(PasswordResetRejected.class).stream().anyMatch(
          event -> event.reason() == PasswordResetRejected.Reason.UNKNOWN_SELECTOR));
      assertEquals(1, old.size(), "only the consumed record remains");
    }

    @Test
    @DisplayName("over the old store the returned consumedAt is the stored one, also at the issue instant")
    void oldStoreReturnsTheStoredConsumedAt() {
      InMemoryPasswordResetTokenStore old = new InMemoryPasswordResetTokenStore();
      PasswordResetService service = new PasswordResetService(old, new Sha256TokenHasher(),
          audit, sender, TenantId.DEFAULT, steppingClock(), SuppliedTokenFormat.secureSource());
      PasswordResetService.IssuedToken issued = service.request(ALICE, TTL);
      PasswordResetTokenRecord consumed = service.consume(issued.plainToken()).orElseThrow();
      assertEquals(old.findByHash(consumed.tokenHash()).orElseThrow().consumedAt(),
          consumed.consumedAt(), "the answer carries the time the store recorded");

      PasswordResetService frozen = new PasswordResetService(old, new Sha256TokenHasher(),
          audit, sender, TenantId.DEFAULT, clock, SuppliedTokenFormat.secureSource());
      PasswordResetTokenRecord atIssue =
          frozen.consume(frozen.request(BOB, TTL).plainToken()).orElseThrow();
      assertEquals(atIssue.createdAt().plusNanos(1), atIssue.consumedAt().orElseThrow(),
          "a clock that did not move gives the old record one nanosecond");
      assertEquals(old.findByHash(atIssue.tokenHash()).orElseThrow().consumedAt(),
          atIssue.consumedAt());
    }
  }

  @Nested
  @DisplayName("B2 - EmailVerificationService")
  class Verification {

    private final InMemorySingleUseTokenStore<EmailVerificationToken> store =
        new InMemorySingleUseTokenStore<>();

    private EmailVerificationService service(
        InMemorySingleUseTokenStore<EmailVerificationToken> tokens) {
      return new EmailVerificationService(tokens, new Sha256TokenHasher(), audit, sender,
          TenantId.DEFAULT, clock);
    }

    @Test
    @DisplayName("acceptance 1: the first link is refused as RETIRED once a second was requested")
    void displacedLinkIsRetired() {
      EmailVerificationService service = service(store);
      String first = service.request(ALICE, "alice@example.org", TTL).plainToken();
      String second = service.request(ALICE, "alice@example.net", TTL).plainToken();

      assertTrue(service.validate(first).isEmpty());
      EmailVerificationTokenRecord verified = service.consume(second).orElseThrow();
      assertEquals("alice@example.net", verified.email());
      assertTrue(service.consume(first).isEmpty());

      EmailVerificationRejected rejected = events(EmailVerificationRejected.class).getLast();
      assertEquals(EmailVerificationRejected.Reason.RETIRED, rejected.reason());
      assertEquals("alice", rejected.subjectId());
      assertEquals(new Sha256TokenHasher().hash(first.toCharArray()), rejected.tokenHash());
    }

    @Test
    @DisplayName("acceptance 2: 32 concurrent requests leave one open link, 32 concurrent consumes succeed once")
    void concurrentRequestsAndConsumes() throws InterruptedException {
      EmailVerificationService service = service(store);
      List<EmailVerificationService.IssuedToken> issued =
          race(i -> service.request(ALICE, "alice@example.org", TTL));
      List<EmailVerificationService.IssuedToken> open = issued.stream()
          .filter(token -> service.validate(token.plainToken()).isPresent()).toList();
      assertEquals(1, open.size());

      String plain = open.getFirst().plainToken();
      List<Optional<EmailVerificationTokenRecord>> results = race(i -> service.consume(plain));
      assertEquals(1, results.stream().filter(Optional::isPresent).count());
      assertEquals(1, events(EmailVerified.class).size());
    }

    @Test
    @DisplayName("acceptance 3: a full store refuses, changes nothing and lets a subject replace its link")
    void fullStoreRefusesWithoutChanges() {
      EmailVerificationService service = service(new InMemorySingleUseTokenStore<>(2));
      String bobs = service.request(BOB, "bob@example.org", TTL).plainToken();
      service.request(CAROL, "carol@example.org", TTL);

      assertInstanceOf(TokenRequestRefusal.CapacityExceeded.class,
          refusal(service.request(ALICE, "alice@example.org", TTL, null)));
      assertTrue(service.validate(bobs).isPresent());
      assertEquals(EmailVerificationRejected.Reason.CAPACITY_EXCEEDED,
          events(EmailVerificationRejected.class).getLast().reason());
      assertTrue(service.request(BOB, "bob@example.net", TTL, null).isSuccess());
    }

    @Test
    @DisplayName("acceptance 6: request, completion and rejection are each audited")
    void requestCompletionAndRejectionAreAudited() {
      EmailVerificationService service = service(store);
      String plain = service.request(ALICE, "alice@example.org", TTL).plainToken();
      service.consume(plain);
      service.consume(plain);

      assertEquals(List.of(EmailVerificationRequested.class, EmailVerified.class,
              EmailVerificationRejected.class),
          audit.published.stream().<Class<?>>map(AuditEvent::getClass).toList());
      assertEquals(EmailVerificationRejected.Reason.ALREADY_USED,
          events(EmailVerificationRejected.class).getLast().reason());
    }

    @Test
    @DisplayName("an expired link is refused and audited as EXPIRED")
    void expiredLinkIsAudited() {
      String plain = service(store).request(ALICE, "alice@example.org", TTL).plainToken();
      EmailVerificationService later = new EmailVerificationService(store,
          new Sha256TokenHasher(), audit, sender, TenantId.DEFAULT,
          Clock.fixed(T0.plus(TTL), ZoneOffset.UTC));
      assertTrue(later.consume(plain).isEmpty());
      assertEquals(EmailVerificationRejected.Reason.EXPIRED,
          events(EmailVerificationRejected.class).getLast().reason());
    }

    @Test
    @DisplayName("a link of another tenant is unknown here")
    void otherTenantIsUnknown() {
      String plain = service(store).request(ALICE, "alice@example.org", TTL).plainToken();
      EmailVerificationService acme = new EmailVerificationService(store,
          new Sha256TokenHasher(), audit, sender, new TenantId("acme"), clock);
      assertTrue(acme.validate(plain).isEmpty());
      assertTrue(acme.consume(plain).isEmpty());
      assertEquals(EmailVerificationRejected.Reason.UNKNOWN_TOKEN,
          events(EmailVerificationRejected.class).getLast().reason());
      assertTrue(service(store).consume(plain).isPresent(), "the link still works at home");
    }

    @Test
    @DisplayName("over the old store: isAtomic, and a store that keeps the default is reported")
    void oldStoreAtomicity() {
      assertTrue(AccountLifecycleTokenStores.isAtomic(new InMemoryEmailVerificationTokenStore()));
      assertFalse(AccountLifecycleTokenStores.isAtomic(
          new ForwardingVerificationStore(new InMemoryEmailVerificationTokenStore())));
      ForwardingVerificationStore old =
          new ForwardingVerificationStore(new InMemoryEmailVerificationTokenStore());
      String plain = new EmailVerificationService(old, new Sha256TokenHasher(), audit, sender,
          TenantId.DEFAULT, clock, SuppliedTokenFormat.secureSource())
          .request(ALICE, "alice@example.org", TTL).plainToken();
      EmailVerificationService service = new EmailVerificationService(old,
          new Sha256TokenHasher(), audit, sender, TenantId.DEFAULT,
          Clock.fixed(T0.plusSeconds(1), ZoneOffset.UTC), SuppliedTokenFormat.secureSource());
      assertTrue(service.consume(plain).isPresent(), "a store with the default still works");
    }

    @Test
    @DisplayName("over the old store the returned consumedAt is the stored one")
    void oldStoreReturnsTheStoredConsumedAt() {
      InMemoryEmailVerificationTokenStore old = new InMemoryEmailVerificationTokenStore();
      EmailVerificationService service = new EmailVerificationService(old,
          new Sha256TokenHasher(), audit, sender, TenantId.DEFAULT, steppingClock(),
          SuppliedTokenFormat.secureSource());
      String plain = service.request(ALICE, "alice@example.org", TTL).plainToken();
      EmailVerificationTokenRecord consumed = service.consume(plain).orElseThrow();
      assertEquals(old.findByHash(consumed.tokenHash()).orElseThrow().consumedAt(),
          consumed.consumedAt(), "the answer carries the time the store recorded");
    }
  }

  /** A clock that moves one millisecond with every reading, as a busy server's would. */
  private static Clock steppingClock() {
    return new Clock() {
      private final AtomicLong ticks = new AtomicLong();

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
        return T0.plusMillis(ticks.getAndIncrement());
      }
    };
  }

  private static <T> TokenRequestRefusal refusal(Result<T, TokenRequestRefusal> result) {
    assertTrue(result.isFailure(), "expected a refusal");
    return result.fold(value -> null, refused -> refused);
  }

  /** Runs {@link #THREADS} calls started together and returns their results. */
  private static <T> List<T> race(IntFunction<T> call) throws InterruptedException {
    CountDownLatch ready = new CountDownLatch(THREADS);
    CountDownLatch go = new CountDownLatch(1);
    CountDownLatch done = new CountDownLatch(THREADS);
    List<T> results = new CopyOnWriteArrayList<>();
    List<Throwable> failures = new CopyOnWriteArrayList<>();
    for (int i = 0; i < THREADS; i++) {
      int index = i;
      Thread.ofPlatform().start(() -> {
        try {
          ready.countDown();
          go.await();
          results.add(call.apply(index));
        } catch (Throwable failure) {
          failures.add(failure);
        } finally {
          done.countDown();
        }
      });
    }
    assertTrue(ready.await(10, TimeUnit.SECONDS));
    go.countDown();
    assertTrue(done.await(60, TimeUnit.SECONDS));
    assertTrue(failures.isEmpty(), () -> "no call failed: " + failures);
    return List.copyOf(results);
  }

  /** Collects every published event. */
  private static final class CollectingAuditService implements JCustosAuditService {
    final List<AuditEvent> published = Collections.synchronizedList(new ArrayList<>());

    @Override
    public void publish(AuditEvent event) {
      published.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(published);
    }
  }

  /** Records every notification. */
  private static final class RecordingNotificationSender implements JCustosNotificationSender {
    final List<JCustosNotification> received = new CopyOnWriteArrayList<>();

    @Override
    public void send(JCustosNotification notification) {
      received.add(notification);
    }
  }

  /**
   * A real store that implements only the abstract methods of the old interface - by
   * forwarding them to the real in-memory store - and keeps the default of
   * {@code replaceForSubject}, like a store written before 00.84.30.
   */
  private static final class ForwardingVerificationStore implements EmailVerificationTokenStore {

    private final InMemoryEmailVerificationTokenStore real;

    private ForwardingVerificationStore(InMemoryEmailVerificationTokenStore real) {
      this.real = real;
    }

    @Override
    public Optional<EmailVerificationTokenRecord> findByHash(String tokenHash) {
      return real.findByHash(tokenHash);
    }

    @Override
    public void save(EmailVerificationTokenRecord record) {
      real.save(record);
    }

    @Override
    public boolean markConsumed(String tokenHash, Instant at) {
      return real.markConsumed(tokenHash, at);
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
