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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.accountlifecycle.EmailVerificationService;
import eu.jsentinel.jcustos.accountlifecycle.EmailVerificationToken;
import eu.jsentinel.jcustos.accountlifecycle.JCustosNotification;
import eu.jsentinel.jcustos.accountlifecycle.JCustosNotificationSender;
import eu.jsentinel.jcustos.accountlifecycle.PasswordResetService;
import eu.jsentinel.jcustos.accountlifecycle.TokenRequestRefusal;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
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
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB17 (CWE-640, CWE-770): the Eclipse-Store single-use token store replaces a subject's link
 * in one write transaction. A store full of other subjects' links refuses a newcomer with a typed
 * {@link TokenRequestRefusal.CapacityExceeded}, a subject with a link replaces it, and two
 * concurrent requests never leave a subject without its link. Real storages on a temp directory,
 * the real services and hasher, a fixed clock.
 */
@DisplayName("Eclipse-Store token stores - a subject's link is replaced atomically (SB17)")
class EclipseStoreTokenReplacementTest {

  private static final Instant T0 = Instant.parse("2026-12-09T10:00:00Z");
  private static final Duration TTL = Duration.ofMinutes(15);
  private static final SubjectId VICTIM = new SubjectId("victim");
  private static final TokenPurpose RESET = TokenPurpose.PASSWORD_RESET_SUBJECT;
  private static final TokenPurpose VERIFY = TokenPurpose.EMAIL_VERIFICATION;

  @TempDir
  Path tempDir;

  private final Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
  private final RecordingNotificationSender sender = new RecordingNotificationSender();

  private EclipseStoreJCustosStorage open(Path directory, int bound) {
    return EclipseStoreJCustosStorage.openAt(directory, bound, clock);
  }

  private PasswordResetService resetService(EclipseStoreJCustosStorage storage) {
    return new PasswordResetService(storage.singleUseTokenStore(BasicSingleUseToken.class),
        new Sha256TokenHasher(), new NoAuditService(), sender, TenantId.DEFAULT, clock);
  }

  private EmailVerificationService verificationService(EclipseStoreJCustosStorage storage) {
    return new EmailVerificationService(storage.singleUseTokenStore(EmailVerificationToken.class),
        new Sha256TokenHasher(), new NoAuditService(), sender, TenantId.DEFAULT, clock);
  }

  /** The open links of {@code subject} for {@code purpose}. */
  private static <R extends SingleUseTokenRecord<R>> int openLinks(
      EclipseStoreJCustosStorage storage, Class<R> type, TokenPurpose purpose,
      SubjectId subject) {
    return storage.singleUseTokenStore(type)
        .openFor(new TokenOwner(TenantId.DEFAULT, subject.value()), purpose, T0).size();
  }

  private static <T> T issued(Result<T, TokenRequestRefusal> result) {
    assertTrue(result.isSuccess(), "expected an issued token");
    return result.getOrThrow();
  }

  private static <T> TokenRequestRefusal refusal(Result<T, TokenRequestRefusal> result) {
    assertTrue(result.isFailure(), "expected a refusal");
    return result.fold(value -> null, refused -> refused);
  }

  @Test
  @DisplayName("password reset: a full store refuses a newcomer with CapacityExceeded; a subject with a link replaces it")
  void passwordResetReplacement() {
    String secondPlain;
    try (EclipseStoreJCustosStorage storage = open(tempDir, 3)) {
      PasswordResetService service = resetService(storage);
      PasswordResetService.IssuedToken first = issued(service.request(VICTIM, TTL, null));
      issued(service.request(new SubjectId("b"), TTL, null));
      issued(service.request(new SubjectId("c"), TTL, null));
      int notifications = sender.received.size();

      TokenRequestRefusal refused = refusal(service.request(new SubjectId("d"), TTL, null));
      assertEquals("credential/single-use-token-store-capacity-exceeded",
          assertInstanceOf(TokenRequestRefusal.CapacityExceeded.class, refused).code());
      assertEquals(notifications, sender.received.size(), "a refusal sends nothing");
      assertTrue(service.validate(first.plainToken()).isPresent());

      PasswordResetService.IssuedToken second = issued(service.request(VICTIM, TTL, null));
      assertTrue(service.validate(first.plainToken()).isEmpty(), "only the newest link works");
      assertTrue(service.validate(second.plainToken()).isPresent());
      assertEquals(1, openLinks(storage, BasicSingleUseToken.class, RESET, VICTIM));
      secondPlain = second.plainToken();
    }
    // what the transaction stored survives a restart
    try (EclipseStoreJCustosStorage reopened = open(tempDir, 3)) {
      assertTrue(resetService(reopened).validate(secondPlain).isPresent());
      assertEquals(1, openLinks(reopened, BasicSingleUseToken.class, RESET, VICTIM));
    }
  }

  @Test
  @DisplayName("email verification: the same rule, with its own code")
  void emailVerificationReplacement() {
    try (EclipseStoreJCustosStorage storage = open(tempDir, 3)) {
      EmailVerificationService service = verificationService(storage);
      EmailVerificationService.IssuedToken first =
          issued(service.request(VICTIM, "victim@example.org", TTL, null));
      issued(service.request(new SubjectId("b"), "b@example.org", TTL, null));
      issued(service.request(new SubjectId("c"), "c@example.org", TTL, null));

      TokenRequestRefusal refused =
          refusal(service.request(new SubjectId("d"), "d@example.org", TTL, null));
      assertEquals("credential/single-use-token-store-capacity-exceeded",
          assertInstanceOf(TokenRequestRefusal.CapacityExceeded.class, refused).code());
      assertTrue(service.validate(first.plainToken()).isPresent());

      EmailVerificationService.IssuedToken second =
          issued(service.request(VICTIM, "victim@example.org", TTL, null));
      assertTrue(service.validate(first.plainToken()).isEmpty());
      assertTrue(service.validate(second.plainToken()).isPresent());
      assertEquals(1, openLinks(storage, EmailVerificationToken.class, VERIFY, VICTIM));
    }
  }

  @Test
  @DisplayName("concurrent requests for A and a newcomer B in a full store never leave A without a link")
  void concurrentReplacementKeepsExactlyOneLink() throws InterruptedException {
    for (int round = 0; round < 40; round++) {
      try (EclipseStoreJCustosStorage storage = open(tempDir.resolve("round-" + round), 3)) {
        PasswordResetService service = resetService(storage);
        issued(service.request(VICTIM, TTL, null));
        issued(service.request(new SubjectId("x"), TTL, null));
        issued(service.request(new SubjectId("y"), TTL, null));

        CountDownLatch start = new CountDownLatch(1);
        Thread forVictim = Thread.ofPlatform().start(() -> {
          awaitQuietly(start);
          service.request(VICTIM, TTL, null);
        });
        Thread forNewcomer = Thread.ofPlatform().start(() -> {
          awaitQuietly(start);
          service.request(new SubjectId("newcomer"), TTL, null);
        });
        start.countDown();
        forVictim.join();
        forNewcomer.join();

        assertTrue(storage.tables().singleUseTokens.get(RESET.name()).size() <= 3,
            "round " + round + ": the store keeps its bound");
        assertEquals(1, openLinks(storage, BasicSingleUseToken.class, RESET, VICTIM),
            "round " + round);
        long victimLinks;
        synchronized (sender.received) {
          victimLinks = sender.received.stream()
              .filter(n -> n.subjectId().equals(VICTIM))
              .map(n -> n.attributes().get("tokenPlain"))
              .filter(plain -> plain != null && service.validate(plain).isPresent())
              .count();
        }
        assertEquals(1, victimLinks, "round " + round + ": A keeps exactly one valid link");
        sender.received.clear();
      }
    }
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await();
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
    }
  }

  private static final class NoAuditService implements JCustosAuditService {
    @Override public void publish(AuditEvent event) { }
    @Override public List<AuditEvent> query(AuditQuery query) { return List.of(); }
  }

  private static final class RecordingNotificationSender implements JCustosNotificationSender {
    final List<JCustosNotification> received = Collections.synchronizedList(new ArrayList<>());
    @Override public void send(JCustosNotification n) { received.add(n); }
  }
}
