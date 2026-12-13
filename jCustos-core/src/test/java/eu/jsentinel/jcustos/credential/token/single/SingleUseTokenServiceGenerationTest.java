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
package eu.jsentinel.jcustos.credential.token.single;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.PasswordResetRequested;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDimension;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link SingleUseTokenService#issueGeneration} (decision ER07-B.1-D1, delivered with S8 of
 * 00.86.00) and {@link SingleUseTokenService#redeemFor}, over the real in-memory store, the real
 * selector/verifier format and a deterministic format whose lookup keys collide on purpose. No
 * mocks.
 */
@DisplayName("S8 / ER07-B.1-D1 - SingleUseTokenService generations")
class SingleUseTokenServiceGenerationTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final Duration TTL = Duration.ofDays(30);
  private static final TokenOwner ALICE = TokenOwner.of("alice");
  private static final TokenOwner BOB = TokenOwner.of("bob");

  private final CredentialTestKit.MutableClock clock = new CredentialTestKit.MutableClock(T0);
  private final CredentialTestKit.RecordingAudit audit = new CredentialTestKit.RecordingAudit();

  /** Counts the generation hook; publishes one event per generation. */
  private static final class GenerationMapper
      implements SingleUseAuditMapper<BasicSingleUseToken> {
    final AtomicInteger generations = new AtomicInteger();
    final AtomicInteger singles = new AtomicInteger();

    @Override
    public Optional<AuditEvent> issued(BasicSingleUseToken record, int retiredSiblings,
                                       Instant at) {
      singles.incrementAndGet();
      return Optional.empty();
    }

    @Override
    public Optional<AuditEvent> generationIssued(List<BasicSingleUseToken> records,
                                                 int retiredSiblings, Instant at) {
      generations.incrementAndGet();
      return Optional.of(new PasswordResetRequested(at, records.getFirst().owner().key(),
          "generation:" + records.size() + ":" + retiredSiblings));
    }
  }

  /**
   * A real, deterministic format: hands out the queued lookup keys in order, the token being
   * the lookup key plus a fixed secret part. Lets the tests force collisions.
   */
  private static final class QueuedFormat implements TokenFormat {
    final Deque<String> keys = new ArrayDeque<>();
    final AtomicInteger absorbed = new AtomicInteger();
    final AtomicInteger mintedFor = new AtomicInteger();
    /** Every plain token this format handed out, to check that failures destroy them. */
    final List<SecretValue> minted = new java.util.ArrayList<>();

    QueuedFormat(String... keys) {
      this.keys.addAll(List.of(keys));
    }

    @Override
    public MintedToken mint() {
      String key = keys.isEmpty() ? "exhausted" : keys.removeFirst();
      SecretValue token = SecretValue.ofString(key + ".secret");
      minted.add(token);
      return new MintedToken(token, key, new byte[]{1});
    }

    @Override
    public MintedToken mint(TokenOwner owner) {
      mintedFor.incrementAndGet();
      return TokenFormat.super.mint(owner);
    }

    @Override
    public Optional<PresentedToken> read(SecretValue presented) {
      String raw = new String(presented.asChars());
      int dot = raw.indexOf('.');
      return dot <= 0 ? Optional.empty()
          : Optional.of(new PresentedToken(raw.substring(0, dot),
              SecretValue.ofString(raw.substring(dot + 1))));
    }

    @Override
    public boolean matches(PresentedToken presented, byte[] verifierDigest) {
      return "secret".equals(new String(presented.secret().asChars()));
    }

    @Override
    public void absorbUnknown(PresentedToken presented) {
      absorbed.incrementAndGet();
    }
  }

  private SingleUseTokenService<BasicSingleUseToken> service(
      SingleUseTokenStore<BasicSingleUseToken> store, TokenFormat format,
      GenerationMapper mapper) {
    return new SingleUseTokenService<>(store, TokenPurpose.RECOVERY_CODE,
        SiblingRule.RETIRE_ON_ISSUE, format, clock).withAudit(audit, mapper);
  }

  private static SingleUseTokenService.IssuedGeneration<BasicSingleUseToken> generation(
      SingleUseTokenService<BasicSingleUseToken> service, TokenOwner owner, int count) {
    return service.issueGeneration(owner, count, TTL, "198.51.100.7", BasicSingleUseToken::of)
        .getOrThrow();
  }

  @Test
  @DisplayName("a generation stores all its tokens in one call, distinct and open; the mapper is asked once")
  void issuesAWholeGeneration() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
    GenerationMapper mapper = new GenerationMapper();
    SingleUseTokenService<BasicSingleUseToken> service =
        service(store, TokenFormat.selectorVerifier(), mapper);

    SingleUseTokenService.IssuedGeneration<BasicSingleUseToken> issued =
        generation(service, ALICE, 10);

    assertEquals(10, issued.tokens().size());
    assertEquals(10, issued.records().size());
    assertEquals(0, issued.retiredSiblings());
    Set<String> keys = new HashSet<>();
    issued.records().forEach(record -> keys.add(record.lookupKey()));
    assertEquals(10, keys.size(), "distinct lookup keys");
    assertEquals(10, service.openFor(ALICE).size());
    assertEquals(1, mapper.generations.get());
    assertEquals(0, mapper.singles.get(), "issued() is not asked for the records of a generation");
    PasswordResetRequested event = assertInstanceOf(PasswordResetRequested.class,
        audit.events.getFirst());
    assertEquals("generation:10:0", event.tokenHash());
    assertTrue(issued.toString().contains("10x***"));
    for (int i = 0; i < issued.tokens().size(); i++) {
      assertTrue(service.redeem(TenantId.DEFAULT, issued.tokens().get(i)).isSuccess(),
          "every token of the generation is redeemable on its own");
      assertEquals(9 - i, service.openFor(ALICE).size(),
          "RETIRE_ON_ISSUE: a redemption leaves the siblings open");
    }
  }

  @Test
  @DisplayName("a new generation retires the old one - all of it, atomically - and only the owner's")
  void newGenerationRetiresTheOld() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
    SingleUseTokenService<BasicSingleUseToken> service =
        service(store, TokenFormat.selectorVerifier(), new GenerationMapper());
    SingleUseTokenService.IssuedGeneration<BasicSingleUseToken> first =
        generation(service, ALICE, 5);
    SingleUseTokenService.IssuedGeneration<BasicSingleUseToken> bobs = generation(service, BOB, 3);

    SingleUseTokenService.IssuedGeneration<BasicSingleUseToken> second =
        generation(service, ALICE, 5);

    assertEquals(5, second.retiredSiblings());
    for (BasicSingleUseToken old : first.records()) {
      assertEquals(SingleUseState.RETIRED,
          store.find(TokenPurpose.RECOVERY_CODE, old.lookupKey()).orElseThrow().state());
    }
    for (SecretValue old : first.tokens()) {
      assertInstanceOf(RedeemRefusal.Retired.class,
          refusal(service.redeem(TenantId.DEFAULT, old)));
    }
    assertEquals(5, service.openFor(ALICE).size());
    assertEquals(3, service.openFor(BOB).size(), "another owner's generation is untouched");
    assertTrue(service.redeem(TenantId.DEFAULT, bobs.tokens().getFirst()).isSuccess());
  }

  @Test
  @DisplayName("a lookup key that collides within the generation or with a stored record is minted again")
  void collidingLookupKeysAreMintedAgain() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
    SingleUseTokenService<BasicSingleUseToken> service =
        service(store, new QueuedFormat("taken"), new GenerationMapper());
    generation(service, BOB, 1);
    QueuedFormat format = new QueuedFormat("a", "a", "taken", "b");
    SingleUseTokenService<BasicSingleUseToken> colliding =
        service(store, format, new GenerationMapper());

    SingleUseTokenService.IssuedGeneration<BasicSingleUseToken> issued =
        generation(colliding, ALICE, 2);

    assertEquals(List.of("a", "b"),
        issued.records().stream().map(BasicSingleUseToken::lookupKey).toList());
    assertEquals(4, format.mintedFor.get(), "every mint goes through mint(owner)");
    assertTrue(issued.tokens().stream().noneMatch(SecretValue::isDestroyed));
  }

  @Test
  @DisplayName("no free lookup key after the bounded number of attempts: an exception, nothing stored")
  void exhaustedLookupKeysFailClosed() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
    String[] same = new String[SingleUseTokenService.MAX_MINT_ATTEMPTS + 1];
    java.util.Arrays.fill(same, "same");
    QueuedFormat format = new QueuedFormat(same);
    SingleUseTokenService<BasicSingleUseToken> service =
        service(store, format, new GenerationMapper());

    assertThrows(IllegalStateException.class,
        () -> service.issueGeneration(ALICE, 2, TTL, null, BasicSingleUseToken::of));
    assertEquals(List.of(), service.openFor(ALICE));
    assertEquals(SingleUseTokenService.MAX_MINT_ATTEMPTS + 1, format.minted.size());
    assertTrue(format.minted.stream().allMatch(SecretValue::isDestroyed),
        "the token minted before the failure and every colliding one are destroyed (CWE-226)");
  }

  @Test
  @DisplayName("concurrent generations for one owner leave exactly one whole generation open (ER07-B acceptance 2)")
  void concurrentGenerationsLeaveOne() throws Exception {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
    SingleUseTokenService<BasicSingleUseToken> service =
        service(store, TokenFormat.selectorVerifier(), new GenerationMapper());
    generation(service, ALICE, 5);
    int threads = 16;
    java.util.concurrent.ExecutorService pool =
        java.util.concurrent.Executors.newFixedThreadPool(threads);
    java.util.concurrent.CountDownLatch start = new java.util.concurrent.CountDownLatch(1);
    List<SingleUseTokenService.IssuedGeneration<BasicSingleUseToken>> issued =
        new java.util.ArrayList<>();
    try {
      List<java.util.concurrent.Future<SingleUseTokenService.IssuedGeneration<BasicSingleUseToken>>>
          outcomes = new java.util.ArrayList<>();
      for (int i = 0; i < threads; i++) {
        outcomes.add(pool.submit(() -> {
          start.await();
          return generation(service, ALICE, 5);
        }));
      }
      start.countDown();
      for (var outcome : outcomes) {
        issued.add(outcome.get(30, java.util.concurrent.TimeUnit.SECONDS));
      }
    } finally {
      pool.shutdownNow();
    }

    List<BasicSingleUseToken> open = service.openFor(ALICE);
    assertEquals(5, open.size(), "exactly one generation is open");
    Set<String> openKeys = new HashSet<>();
    open.forEach(record -> openKeys.add(record.lookupKey()));
    List<SingleUseTokenService.IssuedGeneration<BasicSingleUseToken>> survivors = issued.stream()
        .filter(generation -> generation.records().stream()
            .map(BasicSingleUseToken::lookupKey).collect(java.util.stream.Collectors.toSet())
            .equals(openKeys))
        .toList();
    assertEquals(1, survivors.size(), "the open tokens are one whole generation, not a mix");
    assertEquals(threads * 5, issued.stream().mapToInt(
        SingleUseTokenService.IssuedGeneration::retiredSiblings).sum(),
        "every generation but the survivor was retired exactly once, the first one included");
    for (var generation : issued) {
      if (generation != survivors.getFirst()) {
        for (BasicSingleUseToken record : generation.records()) {
          assertEquals(SingleUseState.RETIRED,
              store.find(TokenPurpose.RECOVERY_CODE, record.lookupKey()).orElseThrow().state());
        }
      }
    }
  }

  @Test
  @DisplayName("a full store refuses the whole generation and keeps the old one open")
  void capacityRefusesTheWholeGeneration() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(4);
    SingleUseTokenService<BasicSingleUseToken> service =
        service(store, TokenFormat.selectorVerifier(), new GenerationMapper());
    SingleUseTokenService.IssuedGeneration<BasicSingleUseToken> first =
        generation(service, ALICE, 2);
    generation(service, BOB, 2);

    Result<SingleUseTokenService.IssuedGeneration<BasicSingleUseToken>, IssueRefusal> refused =
        service.issueGeneration(ALICE, 3, TTL, null, BasicSingleUseToken::of);

    assertTrue(refused.isFailure(), "2 freed + 0 free < 3");
    assertEquals(2, service.openFor(ALICE).size());
    assertTrue(service.redeem(TenantId.DEFAULT, first.tokens().getFirst()).isSuccess(),
        "the old generation is still valid");
    assertTrue(service.issueGeneration(ALICE, 1, TTL, null, BasicSingleUseToken::of)
        .isSuccess(), "replacing as many as issued always fits");
  }

  @Test
  @DisplayName("the throttle is asked before a generation is minted")
  void throttleRefusesAGeneration() {
    QueuedFormat format = new QueuedFormat("a", "b", "c", "d", "e", "f");
    InMemoryAbuseDetectionService throttle = new InMemoryAbuseDetectionService(
        AbuseLimitsPolicy.builder()
            .with(AbuseAttemptType.RESET_REQUEST, AbuseDimension.USERNAME,
                new AbuseLimitsPolicy.Limit(Duration.ofHours(1), 0, 0, 2,
                    Duration.ofSeconds(1), Duration.ofHours(1)))
            .build(), audit);
    SingleUseTokenService<BasicSingleUseToken> service =
        service(new InMemorySingleUseTokenStore<>(), format, new GenerationMapper())
            .withAbuseDetection(throttle, AbuseAttemptType.RESET_REQUEST);
    generation(service, ALICE, 2);
    generation(service, ALICE, 2);

    Result<SingleUseTokenService.IssuedGeneration<BasicSingleUseToken>, IssueRefusal> refused =
        service.issueGeneration(ALICE, 2, TTL, null, BasicSingleUseToken::of);

    assertInstanceOf(IssueRefusal.Throttled.class, refused.fold(ok -> null, error -> error));
    assertEquals(4, format.mintedFor.get(), "nothing was minted for the refused request");
    assertEquals(2, service.openFor(ALICE).size());
  }

  @Test
  @DisplayName("the size of a generation is bounded")
  void generationSizeIsBounded() {
    SingleUseTokenService<BasicSingleUseToken> service = service(
        new InMemorySingleUseTokenStore<>(), TokenFormat.selectorVerifier(),
        new GenerationMapper());
    assertThrows(IllegalArgumentException.class,
        () -> service.issueGeneration(ALICE, 0, TTL, null, BasicSingleUseToken::of));
    assertThrows(IllegalArgumentException.class,
        () -> service.issueGeneration(ALICE, SingleUseTokenService.MAX_GENERATION_SIZE + 1, TTL,
            null, BasicSingleUseToken::of));
    assertThrows(IllegalArgumentException.class,
        () -> service.issueGeneration(ALICE, 1, Duration.ZERO, null, BasicSingleUseToken::of));
    assertEquals(SingleUseTokenService.MAX_GENERATION_SIZE, generation(service, ALICE,
        SingleUseTokenService.MAX_GENERATION_SIZE).tokens().size());
  }

  @Test
  @DisplayName("a factory that changes the material fails the generation; nothing is stored")
  void factoryMustKeepTheMaterial() {
    SingleUseTokenService<BasicSingleUseToken> service = service(
        new InMemorySingleUseTokenStore<>(), TokenFormat.selectorVerifier(),
        new GenerationMapper());

    assertThrows(IllegalStateException.class, () -> service.issueGeneration(ALICE, 3, TTL, null,
        material -> BasicSingleUseToken.of(material).withState(SingleUseState.CONSUMED, 1)));
    assertEquals(List.of(), service.openFor(ALICE));
  }

  @Test
  @DisplayName("redeemFor: a token of another owner counts as unknown and costs as much as one")
  void redeemForRefusesOtherOwners() {
    QueuedFormat format = new QueuedFormat("alice-key", "bob-key");
    SingleUseTokenService<BasicSingleUseToken> service =
        service(new InMemorySingleUseTokenStore<>(), format, new GenerationMapper());
    SecretValue alices = generation(service, ALICE, 1).tokens().getFirst();
    generation(service, BOB, 1);

    assertInstanceOf(RedeemRefusal.Unknown.class, refusal(service.redeemFor(BOB, alices)));
    assertEquals(1, format.absorbed.get(), "the foreign token is absorbed like an unknown one");
    assertInstanceOf(RedeemRefusal.Unknown.class,
        refusal(service.redeemFor(new TokenOwner(new TenantId("other"), "alice"), alices)),
        "same key, other tenant: another owner");
    assertEquals(1, service.openFor(ALICE).size(), "the token is still open");

    BasicSingleUseToken redeemed = service.redeemFor(ALICE, alices).getOrThrow();
    assertEquals(SingleUseState.CONSUMED, redeemed.state());
    assertInstanceOf(RedeemRefusal.AlreadyUsed.class, refusal(service.redeemFor(ALICE, alices)));
    assertInstanceOf(RedeemRefusal.Malformed.class,
        refusal(service.redeemFor(ALICE, SecretValue.ofString("no-dot"))));
  }

  @Test
  @DisplayName("the owner-aware defaults of TokenFormat delegate to the plain methods")
  void ownerAwareDefaultsDelegate() {
    TokenFormat format = TokenFormat.selectorVerifier();
    TokenFormat.MintedToken minted = format.mint(ALICE);
    TokenFormat.PresentedToken read = format.read(BOB, minted.token()).orElseThrow();
    assertEquals(minted.lookupKey(), read.lookupKey());
    assertTrue(format.matches(read, minted.verifierDigest()));
    assertThrows(NullPointerException.class, () -> format.mint(null));
    assertThrows(NullPointerException.class, () -> format.read(null, minted.token()));
  }

  private static RedeemRefusal<BasicSingleUseToken> refusal(
      Result<BasicSingleUseToken, RedeemRefusal<BasicSingleUseToken>> result) {
    if (result instanceof Result.Failure<BasicSingleUseToken,
        RedeemRefusal<BasicSingleUseToken>> failure) {
      return failure.error();
    }
    throw new AssertionError("expected a refusal, was " + result);
  }
}
