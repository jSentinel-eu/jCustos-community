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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.PasswordResetRejected;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.token.TokenDigestRecord;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * NB04 (CWE-362, CWE-640, JS-SEC-074): {@link PasswordResetService#issue(String, Duration)}
 * retires the open links of the account and stores the new one in a single store operation,
 * {@link ResetTokenStore#replaceOpenTokens(ResetTokenRecord)}. Until 00.85.00 the service
 * retired the siblings it saw and stored its link afterwards, two steps without a common lock,
 * so overlapping requests for one account left several links open - an intercepted older link
 * stayed redeemable although a newer one existed.
 *
 * <p>Real service, real in-memory credential and token stores, real threads started together
 * through a {@link CountDownLatch}. The store that keeps the interface's default
 * implementation is a JDK dynamic proxy over the real in-memory store that runs the default
 * method of the interface.</p>
 */
@DisplayName("NB04 - concurrent reset requests for one account leave exactly one open link")
class ResetIssueConcurrentSiblingsTest {

  private static final Duration TTL = Duration.ofMinutes(15);
  private static final int THREADS = 16;
  private static final int RUNS = 50;

  private static PasswordResetService service(CredentialTestKit kit, ResetTokenStore store) {
    return new PasswordResetService(kit.credentials, store, kit.digests, kit.hashing,
        kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock, kit.audit);
  }

  private static long openLinks(ResetTokenStore store, String username) {
    return store.findByUsername(username).stream()
        .filter(token -> token.status() == ResetTokenStatus.ISSUED).count();
  }

  /** Runs {@link #THREADS} concurrent issue calls for {@code username} and returns their results. */
  private static List<ResetTokenCreationResult> burst(PasswordResetService reset, String username)
      throws InterruptedException {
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
          results.add(reset.issue(username, TTL));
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
    return List.copyOf(results);
  }

  @Test
  @DisplayName("16 concurrent admitted requests: every one issues a link, exactly one stays open - 50 runs")
  void concurrentRequestsLeaveExactlyOneOpenLink() throws InterruptedException {
    for (int run = 0; run < RUNS; run++) {
      CredentialTestKit kit = new CredentialTestKit();
      kit.register("alice", "correct horse battery", CredentialStatus.ACTIVE);
      PasswordResetService reset = service(kit, kit.resetTokens);

      List<ResetTokenCreationResult> results = burst(reset, "alice");

      assertEquals(THREADS, results.stream()
          .filter(ResetTokenCreationResult.Created.class::isInstance).count(),
          "every request was admitted and issued a link");
      assertEquals(THREADS, kit.resetTokens.findByUsername("alice").size());
      assertEquals(1, openLinks(kit.resetTokens, "alice"),
          "run " + run + ": only the newest link works (JS-SEC-074)");
    }
  }

  @Test
  @DisplayName("with the throttle: the admitted requests of a burst leave exactly one open link")
  void throttledBurstLeavesExactlyOneOpenLink() throws InterruptedException {
    for (int run = 0; run < 10; run++) {
      CredentialTestKit kit = new CredentialTestKit();
      kit.register("alice", "correct horse battery", CredentialStatus.ACTIVE);
      PasswordResetService reset = service(kit, kit.resetTokens).withAbuseDetection(
          new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), kit.audit));

      List<ResetTokenCreationResult> results = burst(reset, "alice");

      long created = results.stream()
          .filter(ResetTokenCreationResult.Created.class::isInstance).count();
      assertTrue(created >= 1 && created <= 6, "admitted " + created);
      assertEquals(1, openLinks(kit.resetTokens, "alice"), "run " + run);
    }
  }

  @Test
  @DisplayName("a store with the default replaceOpenTokens never leaves more than one link open")
  void defaultImplementationNeverLeavesTwoOpenLinks() throws InterruptedException {
    for (int run = 0; run < RUNS; run++) {
      CredentialTestKit kit = new CredentialTestKit();
      kit.register("alice", "correct horse battery", CredentialStatus.ACTIVE);
      ResetTokenStore store = withDefaultReplace(new InMemoryResetTokenStore());

      burst(service(kit, store), "alice");

      assertTrue(openLinks(store, "alice") <= 1,
          "run " + run + ": at most one open link, was " + openLinks(store, "alice"));
    }
  }

  @Test
  @DisplayName("a full store answers Blocked (NB04-1) and keeps the links of the other accounts")
  void fullStoreRefusesWithoutRetiringAnything() {
    CredentialTestKit kit = new CredentialTestKit();
    kit.register("alice", "correct horse battery", CredentialStatus.ACTIVE);
    kit.register("bob", "correct horse battery", CredentialStatus.ACTIVE);
    kit.register("carol", "correct horse battery", CredentialStatus.ACTIVE);
    InMemoryResetTokenStore store = new InMemoryResetTokenStore(2, kit.clock);
    PasswordResetService reset = service(kit, store);
    assertInstanceOf(ResetTokenCreationResult.Created.class, reset.issue("bob", TTL));
    assertInstanceOf(ResetTokenCreationResult.Created.class, reset.issue("carol", TTL));

    // NB04-1 (CWE-203): Blocked like every other refusal, no IllegalStateException.
    assertSame(ResetTokenCreationResult.Blocked.INSTANCE, reset.issue("alice", TTL));
    assertTrue(kit.audit.events.stream()
        .filter(PasswordResetRejected.class::isInstance).map(PasswordResetRejected.class::cast)
        .anyMatch(event -> event.reason() == PasswordResetRejected.Reason.CAPACITY_EXCEEDED
            && event.subjectId().equals("alice")), "the refusal is audited");
    assertEquals(1, openLinks(store, "bob"));
    assertEquals(1, openLinks(store, "carol"));
    assertTrue(store.findByUsername("alice").isEmpty());

    // An account that holds an open link may replace it in a full store.
    assertInstanceOf(ResetTokenCreationResult.Created.class, reset.issue("bob", TTL));
    assertEquals(1, openLinks(store, "bob"));
    assertEquals(1, openLinks(store, "carol"));
  }

  @Test
  @DisplayName("the default replaceOpenTokens: a full store refuses before anything is retired")
  void defaultImplementationRefusesWithoutRetiring() {
    CredentialTestKit kit = new CredentialTestKit();
    ResetTokenStore store = withDefaultReplace(new InMemoryResetTokenStore(2, kit.clock));
    store.save(record("a1", "alice", kit));
    store.save(record("b1", "bob", kit));

    Result<Integer, ResetTokenCapacityExceeded> refused =
        store.replaceOpenTokens(record("a2", "alice", kit));

    assertTrue(refused.isFailure());
    assertEquals(ResetTokenStatus.ISSUED,
        store.findBySelector("a1").orElseThrow().status(), "the link alice holds stays valid");
    assertTrue(store.findBySelector("a2").isEmpty());
  }

  private static ResetTokenRecord record(String selector, String username, CredentialTestKit kit) {
    return new ResetTokenRecord(new TokenDigestRecord(selector, new byte[] {1, 2, 3}), username,
        kit.clock.instant(), kit.clock.instant().plus(TTL), ResetTokenStatus.ISSUED, 1L);
  }

  /**
   * A real in-memory store that keeps the interface's default {@code replaceOpenTokens}, like a
   * third-party store that does not override it: a JDK dynamic proxy that runs the default
   * method and hands every other call to the real store.
   */
  private static ResetTokenStore withDefaultReplace(InMemoryResetTokenStore real) {
    return (ResetTokenStore) Proxy.newProxyInstance(ResetTokenStore.class.getClassLoader(),
        new Class<?>[] {ResetTokenStore.class}, (proxy, method, args) -> {
          if (method.getName().equals("replaceOpenTokens")) {
            return InvocationHandler.invokeDefault(proxy, method, args);
          }
          try {
            return method.invoke(real, args);
          } catch (InvocationTargetException thrown) {
            throw thrown.getCause();
          }
        });
  }
}
