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
package eu.jsentinel.jcustos.credential.reset;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.PasswordResetCompleted;
import eu.jsentinel.jcustos.audit.PasswordResetRejected;
import eu.jsentinel.jcustos.audit.PasswordResetRequested;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.token.SelectorVerifierToken;
import eu.jsentinel.jcustos.credential.token.TokenDigestRecord;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.IntFunction;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER07-B.2: the reset of the credential store on the single-use token core - acceptance
 * criteria 1, 2 and 6 of the ER07-B concept for family A. Real service, real in-memory credential
 * and token stores, real threads; the store that keeps the interface's defaults is a real class
 * that forwards the abstract methods to the real in-memory store.
 */
@DisplayName("ER07-B.2 - credential.reset.PasswordResetService on the single-use token core")
class ResetSingleUseCoreTest {

  private static final Duration TTL = Duration.ofMinutes(15);
  private static final String NEW = "Brand-New-Passphrase-4711";
  private static final int THREADS = 32;

  private static PasswordResetService service(CredentialTestKit kit, ResetTokenStore store) {
    return new PasswordResetService(kit.credentials, store, kit.digests, kit.hashing,
        kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock, kit.audit);
  }

  private static SelectorVerifierToken issued(ResetTokenCreationResult result) {
    return assertInstanceOf(ResetTokenCreationResult.Created.class, result).token();
  }

  private static SecretValue password(String plain) {
    return SecretValue.ofString(plain);
  }

  private static List<PasswordResetRejected> rejections(CredentialTestKit kit) {
    return kit.audit.events.stream().filter(PasswordResetRejected.class::isInstance)
        .map(PasswordResetRejected.class::cast).toList();
  }

  private static long openLinks(ResetTokenStore store, String username) {
    return store.findByUsername(username).stream()
        .filter(token -> token.status() == ResetTokenStatus.ISSUED).count();
  }

  @Test
  @DisplayName("acceptance 1: after a second request the first link is refused and audited as RETIRED")
  void displacedLinkIsAuditedAsRetired() {
    CredentialTestKit kit = new CredentialTestKit();
    kit.register("alice", "correct horse battery", CredentialStatus.ACTIVE);
    PasswordResetService reset = service(kit, kit.resetTokens);

    SelectorVerifierToken first = issued(reset.issue("alice", TTL));
    SelectorVerifierToken second = issued(reset.issue("alice", TTL));

    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        reset.consume(second.encode(), password(NEW)));
    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        reset.consume(first.encode(), password("Another-Passphrase-0815")));

    PasswordResetRejected rejected = rejections(kit).getLast();
    assertEquals(PasswordResetRejected.Reason.RETIRED, rejected.reason());
    assertEquals("alice", rejected.subjectId());
    assertEquals(first.selector(), rejected.selector());
    assertTrue(kit.passwordIs("alice", NEW), "the displaced link changed nothing");
  }

  @Test
  @DisplayName("acceptance 1: a link displaced before the newer one is used is refused as RETIRED too")
  void displacedLinkIsRefusedBeforeTheNewerOneIsUsed() {
    CredentialTestKit kit = new CredentialTestKit();
    kit.register("alice", "correct horse battery", CredentialStatus.ACTIVE);
    PasswordResetService reset = service(kit, kit.resetTokens);

    SelectorVerifierToken first = issued(reset.issue("alice", TTL));
    SelectorVerifierToken second = issued(reset.issue("alice", TTL));

    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        reset.consume(first.encode(), password(NEW)));
    assertEquals(PasswordResetRejected.Reason.RETIRED, rejections(kit).getLast().reason());
    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        reset.consume(second.encode(), password(NEW)), "the newest link still works");
  }

  @Test
  @DisplayName("the redemption retires a sibling that bypassed the issue in the same step")
  void redemptionRetiresSiblingsInOneStep() {
    CredentialTestKit kit = new CredentialTestKit();
    kit.register("alice", "correct horse battery", CredentialStatus.ACTIVE);
    PasswordResetService reset = service(kit, kit.resetTokens);
    SelectorVerifierToken link = issued(reset.issue("alice", TTL));
    // A sibling written straight into the store, e.g. by another node.
    kit.resetTokens.save(new ResetTokenRecord(new TokenDigestRecord("stray", new byte[] {1, 2}),
        "alice", kit.clock.instant(), kit.clock.instant().plus(TTL), ResetTokenStatus.ISSUED,
        1L));

    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        reset.consume(link.encode(), password(NEW)));

    assertEquals(ResetTokenStatus.EXPIRED,
        kit.resetTokens.findBySelector("stray").orElseThrow().status());
    assertEquals(0, openLinks(kit.resetTokens, "alice"));
  }

  @Test
  @DisplayName("acceptance 2: 32 concurrent consumes of one link succeed exactly once - 20 runs")
  void concurrentConsumesOfOneLinkSucceedOnce() throws InterruptedException {
    for (int run = 0; run < 20; run++) {
      CredentialTestKit kit = new CredentialTestKit();
      kit.register("alice", "correct horse battery", CredentialStatus.ACTIVE);
      PasswordResetService reset = service(kit, kit.resetTokens);
      String wire = issued(reset.issue("alice", TTL)).encode();

      List<PasswordResetConsumeResult> results =
          race(i -> reset.consume(wire, password(NEW + "-" + i)));

      assertEquals(1, results.stream()
          .filter(PasswordResetConsumeResult.Succeeded.class::isInstance).count(), "run " + run);
      assertEquals(1, kit.audit.events.stream()
          .filter(PasswordResetCompleted.class::isInstance).count(), "run " + run);
    }
  }

  @Test
  @DisplayName("acceptance 2: 32 concurrent consumes of two sibling links - at most one succeeds")
  void concurrentConsumesOfSiblingsSucceedOnce() throws InterruptedException {
    for (int run = 0; run < 20; run++) {
      CredentialTestKit kit = new CredentialTestKit();
      kit.register("alice", "correct horse battery", CredentialStatus.ACTIVE);
      PasswordResetService reset = service(kit, kit.resetTokens);
      SelectorVerifierToken first = issued(reset.issue("alice", TTL));
      // Re-open the first link as if a non-atomic store had left two siblings open.
      ResetTokenRecord stored = kit.resetTokens.findBySelector(first.selector()).orElseThrow();
      SelectorVerifierToken second = issued(reset.issue("alice", TTL));
      ResetTokenStore twoOpen = new InMemoryResetTokenStore();
      twoOpen.save(stored);
      twoOpen.save(kit.resetTokens.findBySelector(second.selector()).orElseThrow());
      PasswordResetService raced = service(kit, twoOpen);

      List<PasswordResetConsumeResult> results = race(i -> raced.consume(
          (i % 2 == 0 ? first : second).encode(), password(NEW + "-" + i)));

      assertEquals(1, results.stream()
          .filter(PasswordResetConsumeResult.Succeeded.class::isInstance).count(),
          "run " + run + ": the claim retires the sibling in the same step");
    }
  }

  @Test
  @DisplayName("acceptance 6: request, completion and rejection are each audited")
  void requestCompletionAndRejectionAreAudited() {
    CredentialTestKit kit = new CredentialTestKit();
    kit.register("alice", "correct horse battery", CredentialStatus.ACTIVE);
    PasswordResetService reset = service(kit, kit.resetTokens);

    SelectorVerifierToken link = issued(reset.issue("alice", TTL));
    reset.consume(link.encode(), password(NEW));
    reset.consume(link.encode(), password(NEW));

    List<Class<?>> types = kit.audit.events.stream()
        .filter(event -> event instanceof PasswordResetRequested
            || event instanceof PasswordResetCompleted
            || event instanceof PasswordResetRejected)
        .<Class<?>>map(AuditEvent::getClass).toList();
    assertEquals(List.of(PasswordResetRequested.class, PasswordResetCompleted.class,
        PasswordResetRejected.class), types);
    assertEquals(PasswordResetRejected.Reason.NOT_ISSUED, rejections(kit).getLast().reason());
  }

  @Test
  @DisplayName("isAtomic: the bundled store is atomic, a store that keeps the defaults is not")
  void isAtomicTellsTheDefaultsApart() {
    assertTrue(ResetTokenStores.isAtomic(new InMemoryResetTokenStore()));
    assertFalse(ResetTokenStores.isAtomic(new ForwardingStore(new InMemoryResetTokenStore())));
  }

  @Test
  @DisplayName("a store that keeps the defaults still works through the adapter")
  void storeWithDefaultsStillWorks() {
    CredentialTestKit kit = new CredentialTestKit();
    kit.register("alice", "correct horse battery", CredentialStatus.ACTIVE);
    InMemoryResetTokenStore real = new InMemoryResetTokenStore();
    PasswordResetService reset = service(kit, new ForwardingStore(real));

    SelectorVerifierToken first = issued(reset.issue("alice", TTL));
    SelectorVerifierToken second = issued(reset.issue("alice", TTL));
    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        reset.consume(second.encode(), password(NEW)));

    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        reset.consume(first.encode(), password(NEW)));
    assertEquals(PasswordResetRejected.Reason.RETIRED, rejections(kit).getLast().reason());
    assertEquals(0, openLinks(real, "alice"));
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
    assertTrue(done.await(120, TimeUnit.SECONDS));
    assertTrue(failures.isEmpty(), () -> "no call failed: " + failures);
    return List.copyOf(results);
  }

  /**
   * A real store that implements only the abstract methods of {@link ResetTokenStore} - by
   * forwarding them to a real in-memory store - and keeps every default, like a third-party
   * store written before 00.86.00.
   */
  private static final class ForwardingStore implements ResetTokenStore {

    private final InMemoryResetTokenStore real;

    private ForwardingStore(InMemoryResetTokenStore real) {
      this.real = real;
    }

    @Override
    public void save(ResetTokenRecord record) {
      real.save(record);
    }

    @Override
    public Optional<ResetTokenRecord> findBySelector(String selector) {
      return real.findBySelector(selector);
    }

    @Override
    public List<ResetTokenRecord> findByUsername(String username) {
      return real.findByUsername(username);
    }

    @Override
    public ResetTokenUpdateResult markConsumedIfCurrent(String selector,
                                                        ResetTokenStatus expectedStatus) {
      return real.markConsumedIfCurrent(selector, expectedStatus);
    }

    @Override
    public ResetTokenUpdateResult markExpiredIfCurrent(String selector,
                                                       ResetTokenStatus expectedStatus) {
      return real.markExpiredIfCurrent(selector, expectedStatus);
    }
  }
}
