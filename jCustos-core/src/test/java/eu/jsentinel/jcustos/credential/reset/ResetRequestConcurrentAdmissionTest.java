/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.reset;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptContext;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDecision;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB02 (CWE-367, CWE-799): {@link PasswordResetService#issue(String, Duration, String)} admits a
 * request through the atomic {@code admit} of the throttle, so a concurrent burst of reset
 * requests for one account passes no more than the per-account limit of six an hour. Real
 * service, real in-memory credential and token stores, real
 * {@link InMemoryAbuseDetectionService}; the slow audit sink is a real sink that takes a
 * millisecond per event. Until 00.84.30 such a burst of 50 issued some 24 to 33 links.
 */
@DisplayName("SB02 - a concurrent burst of reset requests stays within the per-account limit")
class ResetRequestConcurrentAdmissionTest {

  private static final Duration TTL = Duration.ofMinutes(15);
  private static final String ADDRESS = "203.0.113.9";
  private static final int THREADS = 50;

  /** A real audit sink that takes a millisecond per event, like a remote or persistent one. */
  private static final class SlowAudit implements JCustosAuditService {
    private final List<AuditEvent> events = new CopyOnWriteArrayList<>();

    @Override
    public void publish(AuditEvent event) {
      try {
        Thread.sleep(1);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
      }
      events.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }
  }

  @Test
  @DisplayName("50 concurrent requests, in-memory audit: at most 6 links issued - 5 runs")
  void burstWithInMemoryAudit() throws InterruptedException {
    for (int run = 0; run < 5; run++) {
      CredentialTestKit kit = new CredentialTestKit();
      assertAtMostSixCreated(kit, kit.audit);
    }
  }

  @Test
  @DisplayName("50 concurrent requests, audit sink with 1 ms per event: at most 6 links issued")
  void burstWithSlowAudit() throws InterruptedException {
    CredentialTestKit kit = new CredentialTestKit();
    assertAtMostSixCreated(kit, new SlowAudit());
  }

  @Test
  @DisplayName("a request that fails with an exception counts against the budget")
  void exceptionCountsAsAttempt() {
    CredentialTestKit kit = new CredentialTestKit();
    kit.register("victim", "correct horse battery", CredentialStatus.ACTIVE);
    InMemoryAbuseDetectionService throttle =
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), kit.audit);
    PasswordResetService failing = new PasswordResetService(kit.credentials,
        failingSaveStore(), kit.digests, kit.hashing, kit.validator, kit.inputPolicy,
        kit.lifecycle(), kit.clock, kit.audit).withAbuseDetection(throttle);
    for (int i = 0; i < 6; i++) {
      try {
        failing.issue("victim", TTL, ADDRESS);
      } catch (IllegalStateException expected) {
        // the store is down
      }
    }
    assertInstanceOf(AbuseDecision.Block.class, throttle.evaluate(new AbuseAttemptContext(
            AbuseAttemptType.RESET_REQUEST, Optional.of("victim"), Optional.of(ADDRESS),
            TenantId.DEFAULT, kit.clock.instant())),
        "six requests that threw are six requests");
  }

  private static void assertAtMostSixCreated(CredentialTestKit kit, JCustosAuditService audit)
      throws InterruptedException {
    kit.register("victim", "correct horse battery", CredentialStatus.ACTIVE);
    PasswordResetService reset = new PasswordResetService(kit.credentials, kit.resetTokens,
        kit.digests, kit.hashing, kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock,
        audit).withAbuseDetection(
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), audit));

    CountDownLatch ready = new CountDownLatch(THREADS);
    CountDownLatch go = new CountDownLatch(1);
    CountDownLatch done = new CountDownLatch(THREADS);
    List<ResetTokenCreationResult> results = new CopyOnWriteArrayList<>();
    List<Throwable> failures = new CopyOnWriteArrayList<>();
    for (int i = 0; i < THREADS; i++) {
      Thread.ofPlatform().start(() -> {
        try {
          ready.countDown();
          go.await();
          results.add(reset.issue("victim", TTL, ADDRESS));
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
    assertTrue(failures.isEmpty(), () -> "no request failed: " + failures);

    long created = results.stream()
        .filter(ResetTokenCreationResult.Created.class::isInstance).count();
    long blocked = results.stream()
        .filter(ResetTokenCreationResult.Blocked.class::isInstance).count();
    assertTrue(created <= 6, "block at 6 requests per account and hour, issued " + created);
    assertEquals(THREADS, created + blocked, "every other request is refused");
    // NB04 (JS-SEC-074 under concurrency): the up to six admitted requests retire their
    // siblings and store their link in one store operation, so exactly one link stays open.
    assertEquals(1, kit.resetTokens.findByUsername("victim").stream()
        .filter(token -> token.status() == ResetTokenStatus.ISSUED).count(),
        "only the newest link works");
  }

  /**
   * A real in-memory token store whose writes fail, like a store that is down: a JDK dynamic
   * proxy that hands every call but {@code save} and {@code replaceOpenTokens} to the real store.
   */
  private static ResetTokenStore failingSaveStore() {
    InMemoryResetTokenStore real = new InMemoryResetTokenStore();
    return (ResetTokenStore) Proxy.newProxyInstance(ResetTokenStore.class.getClassLoader(),
        new Class<?>[] {ResetTokenStore.class}, (proxy, method, args) -> {
          if (method.getName().equals("save") || method.getName().equals("replaceOpenTokens")) {
            throw new IllegalStateException("reset token store unavailable");
          }
          try {
            return method.invoke(real, args);
          } catch (InvocationTargetException thrown) {
            throw thrown.getCause();
          }
        });
  }
}
