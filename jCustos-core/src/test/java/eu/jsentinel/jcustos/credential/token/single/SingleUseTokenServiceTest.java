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
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.PasswordResetCompleted;
import eu.jsentinel.jcustos.audit.PasswordResetRejected;
import eu.jsentinel.jcustos.audit.PasswordResetRequested;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptContext;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDecision;
import eu.jsentinel.jcustos.credential.abuse.AbuseDetectionService;
import eu.jsentinel.jcustos.credential.abuse.AbuseDimension;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.AttemptOutcome;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.function.IntFunction;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link SingleUseTokenService} (ER07-B.1) over the real in-memory store, the real token
 * formats, the real {@link InMemoryAbuseDetectionService} and a recording audit sink.
 */
@DisplayName("ER07-B.1 - SingleUseTokenService")
class SingleUseTokenServiceTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final Duration TTL = Duration.ofMinutes(15);
  private static final TokenOwner ALICE = TokenOwner.of("alice");
  private static final TokenOwner BOB = TokenOwner.of("bob");
  private static final Function<TokenMaterial, BasicSingleUseToken> FACTORY =
      BasicSingleUseToken::of;

  private final CredentialTestKit.MutableClock clock = new CredentialTestKit.MutableClock(T0);
  private final CredentialTestKit.RecordingAudit audit = new CredentialTestKit.RecordingAudit();

  /** Maps every outcome onto an event, so the tests can see which hook ran. */
  private static final class ResetMapper implements SingleUseAuditMapper<BasicSingleUseToken> {
    @Override
    public Optional<AuditEvent> issued(BasicSingleUseToken record, int retiredSiblings,
                                       Instant at) {
      return Optional.of(new PasswordResetRequested(at, record.owner().key(),
          "issued:" + retiredSiblings));
    }

    @Override
    public Optional<AuditEvent> issueRefused(TokenOwner owner, IssueRefusal refusal, Instant at) {
      return Optional.of(new PasswordResetRejected(at, owner.key(), refusal.code(),
          PasswordResetRejected.Reason.THROTTLED, 1));
    }

    @Override
    public Optional<AuditEvent> redeemed(BasicSingleUseToken record, int retiredSiblings,
                                         Instant at) {
      return Optional.of(new PasswordResetCompleted(at, record.owner().key(),
          "redeemed:" + retiredSiblings));
    }

    @Override
    public Optional<AuditEvent> redeemRefused(RedeemRefusal<BasicSingleUseToken> refusal,
                                              Instant at) {
      return Optional.of(new PasswordResetRejected(at, "-", refusal.code(),
          PasswordResetRejected.Reason.NOT_ISSUED, 1));
    }
  }

  private SingleUseTokenService<BasicSingleUseToken> service(
      SingleUseTokenStore<BasicSingleUseToken> store, TokenFormat format, SiblingRule rule) {
    return new SingleUseTokenService<>(store, TokenPurpose.PASSWORD_RESET, rule, format, clock)
        .withAudit(audit, new ResetMapper());
  }

  private SingleUseTokenService<BasicSingleUseToken> reset() {
    return service(new InMemorySingleUseTokenStore<>(), TokenFormat.selectorVerifier(),
        SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
  }

  private static SecretValue issue(SingleUseTokenService<BasicSingleUseToken> service,
                                   TokenOwner owner) {
    return service.issue(owner, TTL, "198.51.100.7", FACTORY).getOrThrow().token();
  }

  private static RedeemRefusal<BasicSingleUseToken> refusal(
      Result<BasicSingleUseToken, RedeemRefusal<BasicSingleUseToken>> result) {
    if (result instanceof Result.Failure<BasicSingleUseToken,
        RedeemRefusal<BasicSingleUseToken>> failure) {
      return failure.error();
    }
    throw new AssertionError("expected a refusal, was " + result);
  }

  private static IssueRefusal issueRefusal(
      Result<SingleUseTokenService.IssuedToken<BasicSingleUseToken>, IssueRefusal> result) {
    if (result instanceof Result.Failure<SingleUseTokenService.IssuedToken<BasicSingleUseToken>,
        IssueRefusal> failure) {
      return failure.error();
    }
    throw new AssertionError("expected a refusal, was " + result);
  }

  private List<String> auditTrail() {
    List<String> trail = new ArrayList<>();
    for (AuditEvent event : audit.events) {
      switch (event) {
        case PasswordResetRequested requested -> trail.add(requested.tokenHash());
        case PasswordResetCompleted completed -> trail.add(completed.tokenHash());
        case PasswordResetRejected rejected -> trail.add("refused:" + rejected.selector());
        default -> trail.add(event.toString());
      }
    }
    return trail;
  }

  @Nested
  @DisplayName("issue")
  class Issue {

    @Test
    @DisplayName("a selector/verifier token is stored by its selector with the verifier's digest")
    void selectorVerifierTokenIsStored() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      SingleUseTokenService<BasicSingleUseToken> service =
          service(store, TokenFormat.selectorVerifier(), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

      SingleUseTokenService.IssuedToken<BasicSingleUseToken> issued =
          service.issue(ALICE, TTL, null, FACTORY).getOrThrow();

      String wire = new String(issued.token().asChars());
      BasicSingleUseToken record = issued.record();
      assertTrue(wire.startsWith(record.lookupKey() + "."), "the selector is the lookup key");
      assertFalse(wire.contains(new String(record.verifierDigest())));
      assertEquals(32, record.verifierDigest().length);
      assertEquals(TokenPurpose.PASSWORD_RESET, record.purpose());
      assertEquals(ALICE, record.owner());
      assertEquals(T0, record.issuedAt());
      assertEquals(T0.plus(TTL), record.expiresAt());
      assertEquals(SingleUseState.OPEN, record.state());
      assertEquals(0, issued.retiredSiblings());
      assertEquals(record, store.find(TokenPurpose.PASSWORD_RESET, record.lookupKey())
          .orElseThrow());
      assertFalse(issued.toString().contains(wire), "the token is masked");
      assertEquals(List.of("issued:0"), auditTrail());
    }

    @Test
    @DisplayName("an opaque token is stored by its hash and carries no digest")
    void opaqueTokenIsStoredByItsHash() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      SingleUseTokenService<BasicSingleUseToken> service = service(store,
          TokenFormat.opaqueHash(new Sha256TokenHasher()), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

      SingleUseTokenService.IssuedToken<BasicSingleUseToken> issued =
          service.issue(ALICE, TTL, null, FACTORY).getOrThrow();

      assertEquals(new Sha256TokenHasher().hash(issued.token().asChars()),
          issued.record().lookupKey());
      assertEquals(0, issued.record().verifierDigest().length);
    }

    @Test
    @DisplayName("a second issue retires the first token and reports it")
    void secondIssueRetiresTheFirst() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      SingleUseTokenService<BasicSingleUseToken> service =
          service(store, TokenFormat.selectorVerifier(), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
      BasicSingleUseToken first = service.issue(ALICE, TTL, null, FACTORY).getOrThrow().record();

      SingleUseTokenService.IssuedToken<BasicSingleUseToken> second =
          service.issue(ALICE, TTL, null, FACTORY).getOrThrow();

      assertEquals(1, second.retiredSiblings());
      assertEquals(SingleUseState.RETIRED,
          store.find(TokenPurpose.PASSWORD_RESET, first.lookupKey()).orElseThrow().state());
      assertEquals(List.of(second.record()), service.openFor(ALICE));
      assertEquals(List.of("issued:0", "issued:1"), auditTrail());
    }

    @Test
    @DisplayName("the lifetime must be positive and the arguments non-null")
    void argumentsAreChecked() {
      SingleUseTokenService<BasicSingleUseToken> service = reset();
      assertThrows(IllegalArgumentException.class,
          () -> service.issue(ALICE, Duration.ZERO, null, FACTORY));
      assertThrows(IllegalArgumentException.class,
          () -> service.issue(ALICE, Duration.ofSeconds(-1), null, FACTORY));
      assertThrows(NullPointerException.class, () -> service.issue(null, TTL, null, FACTORY));
      assertThrows(NullPointerException.class, () -> service.issue(ALICE, null, null, FACTORY));
      assertThrows(NullPointerException.class, () -> service.issue(ALICE, TTL, null, null));
      assertTrue(service.issue(ALICE, Duration.ofNanos(1), null, FACTORY).isSuccess());
    }

    @Test
    @DisplayName("a factory that does not build the record from the material is refused")
    void factoryMustKeepTheMaterial() {
      List<Function<TokenMaterial, BasicSingleUseToken>> broken = List.of(
          m -> null,
          m -> BasicSingleUseToken.of(m).withState(SingleUseState.RETIRED, 0),
          m -> new BasicSingleUseToken(TokenPurpose.EMAIL_VERIFICATION, m.owner(), m.lookupKey(),
              m.verifierDigest(), m.issuedAt(), m.expiresAt(), SingleUseState.OPEN, 0),
          m -> new BasicSingleUseToken(m.purpose(), BOB, m.lookupKey(), m.verifierDigest(),
              m.issuedAt(), m.expiresAt(), SingleUseState.OPEN, 0),
          m -> new BasicSingleUseToken(m.purpose(), m.owner(), "other", m.verifierDigest(),
              m.issuedAt(), m.expiresAt(), SingleUseState.OPEN, 0),
          m -> new BasicSingleUseToken(m.purpose(), m.owner(), m.lookupKey(), m.verifierDigest(),
              m.issuedAt().minusSeconds(1), m.expiresAt(), SingleUseState.OPEN, 0),
          m -> new BasicSingleUseToken(m.purpose(), m.owner(), m.lookupKey(), m.verifierDigest(),
              m.issuedAt(), m.expiresAt().plusSeconds(1), SingleUseState.OPEN, 0),
          m -> new BasicSingleUseToken(m.purpose(), m.owner(), m.lookupKey(), new byte[] {9},
              m.issuedAt(), m.expiresAt(), SingleUseState.OPEN, 0),
          m -> new BasicSingleUseToken(m.purpose(), m.owner(), m.lookupKey(), m.verifierDigest(),
              m.issuedAt(), m.expiresAt(), SingleUseState.OPEN, 1));
      for (Function<TokenMaterial, BasicSingleUseToken> factory : broken) {
        InMemorySingleUseTokenStore<BasicSingleUseToken> store =
            new InMemorySingleUseTokenStore<>();
        SingleUseTokenService<BasicSingleUseToken> service =
            service(store, TokenFormat.selectorVerifier(), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
        assertThrows(IllegalStateException.class,
            () -> service.issue(ALICE, TTL, null, factory));
        assertEquals(0, store.size(), "nothing was stored");
      }
    }

    @Test
    @DisplayName("a full store refuses; the owner's open token of another owner stays, audit says why")
    void fullStoreRefuses() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(1);
      SingleUseTokenService<BasicSingleUseToken> service =
          service(store, TokenFormat.selectorVerifier(), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
      SecretValue bobs = issue(service, BOB);

      IssueRefusal refused = issueRefusal(service.issue(ALICE, TTL, null, FACTORY));

      IssueRefusal.CapacityExceeded capacity =
          assertInstanceOf(IssueRefusal.CapacityExceeded.class, refused);
      assertEquals(TokenCapacityExceeded.Scope.STORE, capacity.cause().scope());
      assertEquals("credential/single-use-token-store-capacity-exceeded", refused.code());
      assertEquals(1, store.size());
      assertTrue(service.redeem(TenantId.DEFAULT, bobs).isSuccess(), "bob's token still works");
      assertEquals(List.of("issued:0",
          "refused:credential/single-use-token-store-capacity-exceeded", "redeemed:0"),
          auditTrail());
    }

    @Test
    @DisplayName("ER07-B acceptance 2: 32 concurrent issues leave exactly one open token")
    void concurrentIssues() throws Exception {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      SingleUseTokenService<BasicSingleUseToken> service =
          service(store, TokenFormat.selectorVerifier(), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
      List<SecretValue> tokens = race(32, i -> () -> issue(service, ALICE));
      assertEquals(1, service.openFor(ALICE).size());
      long redeemable = tokens.stream()
          .filter(token -> service.validate(TenantId.DEFAULT, token).isSuccess()).count();
      assertEquals(1, redeemable, "exactly one delivered link works");
    }
  }

  @Nested
  @DisplayName("throttle")
  class Throttle {

    private AbuseLimitsPolicy policy(int delayAt, int stepUpAt, int blockAt) {
      return AbuseLimitsPolicy.builder()
          .with(AbuseAttemptType.RESET_REQUEST, AbuseDimension.USERNAME,
              new AbuseLimitsPolicy.Limit(Duration.ofHours(1), delayAt, stepUpAt, blockAt,
                  Duration.ofSeconds(1), Duration.ofHours(1)))
          .build();
    }

    private AbuseAttemptContext attempt(TokenOwner owner) {
      return new AbuseAttemptContext(AbuseAttemptType.RESET_REQUEST, Optional.of(owner.key()),
          Optional.of("198.51.100.7"), owner.tenant(), clock.instant());
    }

    @Test
    @DisplayName("a blocked request issues nothing and keeps the open token")
    void blockedRequestChangesNothing() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      InMemoryAbuseDetectionService throttle =
          new InMemoryAbuseDetectionService(policy(0, 0, 2), audit);
      SingleUseTokenService<BasicSingleUseToken> service =
          service(store, TokenFormat.selectorVerifier(), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM)
              .withAbuseDetection(throttle, AbuseAttemptType.RESET_REQUEST);
      issue(service, ALICE);
      SecretValue second = issue(service, ALICE);
      audit.events.clear();

      IssueRefusal refused = issueRefusal(service.issue(ALICE, TTL, "198.51.100.7", FACTORY));

      assertInstanceOf(IssueRefusal.Throttled.class, refused);
      assertEquals(IssueRefusal.THROTTLED_CODE, refused.code());
      assertEquals(2, store.size());
      assertTrue(service.validate(TenantId.DEFAULT, second).isSuccess(),
          "the open link stays valid");
      assertTrue(auditTrail().contains("refused:" + IssueRefusal.THROTTLED_CODE));
      assertTrue(service.issue(BOB, TTL, "198.51.100.7", FACTORY).isSuccess(),
          "the throttle counts per owner");
    }

    @Test
    @DisplayName("a step-up is refused and its admission given back")
    void stepUpIsRefusedAndAbandoned() {
      InMemoryAbuseDetectionService throttle =
          new InMemoryAbuseDetectionService(policy(0, 1, 3), audit);
      SingleUseTokenService<BasicSingleUseToken> service = reset()
          .withAbuseDetection(throttle, AbuseAttemptType.RESET_REQUEST);
      issue(service, ALICE);

      assertInstanceOf(IssueRefusal.Throttled.class,
          issueRefusal(service.issue(ALICE, TTL, "198.51.100.7", FACTORY)));
      assertInstanceOf(IssueRefusal.Throttled.class,
          issueRefusal(service.issue(ALICE, TTL, "198.51.100.7", FACTORY)));

      // Without the abandon the two refused admissions would still count and block.
      assertInstanceOf(AbuseDecision.RequireAdditionalCheck.class,
          throttle.evaluate(attempt(ALICE)));
    }

    @Test
    @DisplayName("SC183: a delayed request is refused like a blocked one, keeps the open link and counts as a failure")
    void delayedRequestIsRefusedAndCounted() {
      InMemoryAbuseDetectionService throttle =
          new InMemoryAbuseDetectionService(policy(1, 0, 3), audit);
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      SingleUseTokenService<BasicSingleUseToken> service =
          service(store, TokenFormat.selectorVerifier(), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM)
              .withAbuseDetection(throttle, AbuseAttemptType.RESET_REQUEST);
      SecretValue open = issue(service, ALICE);
      assertInstanceOf(AbuseDecision.Delay.class, throttle.evaluate(attempt(ALICE)));
      audit.events.clear();

      for (int i = 0; i < 2; i++) {
        assertInstanceOf(IssueRefusal.Throttled.class,
            issueRefusal(service.issue(ALICE, TTL, "198.51.100.7", FACTORY)), "request " + i);
      }

      assertEquals(1, store.size(), "no token was minted for a delayed request");
      assertTrue(service.validate(TenantId.DEFAULT, open).isSuccess(),
          "the open link stays valid");
      assertTrue(auditTrail().contains("refused:" + IssueRefusal.THROTTLED_CODE));
      // counted, not given back: the two refusals pushed the owner from the delay to the block
      assertInstanceOf(AbuseDecision.Block.class, throttle.evaluate(attempt(ALICE)));
    }

    @Test
    @DisplayName("SC183: a delay is reported back once, as a failure")
    void delayIsReportedAsFailure() {
      List<AttemptOutcome> outcomes = new CopyOnWriteArrayList<>();
      AbuseDetectionService delaying = new AbuseDetectionService() {
        @Override
        public AbuseDecision evaluate(AbuseAttemptContext context) {
          return new AbuseDecision.Delay(Duration.ofSeconds(1), AbuseDimension.USERNAME);
        }

        @Override
        public void recordOutcome(AbuseAttemptContext context, AttemptOutcome outcome) {
          outcomes.add(outcome);
        }
      };
      SingleUseTokenService<BasicSingleUseToken> service = reset()
          .withAbuseDetection(delaying, AbuseAttemptType.RESET_REQUEST);

      assertInstanceOf(IssueRefusal.Throttled.class,
          issueRefusal(service.issue(ALICE, TTL, null, FACTORY)));
      assertEquals(List.of(AttemptOutcome.FAILURE), outcomes);
    }

    @Test
    @DisplayName("every admitted request is reported with its outcome")
    void admittedRequestsAreReported() {
      List<AttemptOutcome> outcomes = new CopyOnWriteArrayList<>();
      AbuseDetectionService recording = new AbuseDetectionService() {
        @Override
        public AbuseDecision evaluate(AbuseAttemptContext context) {
          return AbuseDecision.Allow.INSTANCE;
        }

        @Override
        public void recordOutcome(AbuseAttemptContext context, AttemptOutcome outcome) {
          outcomes.add(outcome);
        }
      };
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>(1);
      SingleUseTokenService<BasicSingleUseToken> service =
          service(store, TokenFormat.selectorVerifier(), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM)
              .withAbuseDetection(recording, AbuseAttemptType.RESET_REQUEST);
      issue(service, BOB);
      assertTrue(service.issue(ALICE, TTL, null, FACTORY).isFailure());
      assertEquals(List.of(AttemptOutcome.SUCCESS, AttemptOutcome.FAILURE), outcomes);
    }

    @Test
    @DisplayName("a failing throttle report does not turn an issued token into an error")
    void failingReportIsLogged() {
      AbuseDetectionService failing = new AbuseDetectionService() {
        @Override
        public AbuseDecision evaluate(AbuseAttemptContext context) {
          return context.username().orElseThrow().equals("bob")
              ? new AbuseDecision.RequireAdditionalCheck(AbuseDimension.USERNAME)
              : AbuseDecision.Allow.INSTANCE;
        }

        @Override
        public void recordOutcome(AbuseAttemptContext context, AttemptOutcome outcome) {
          throw new IllegalStateException("counter store down");
        }

        @Override
        public void abandon(AbuseAttemptContext context) {
          throw new IllegalStateException("counter store down");
        }
      };
      SingleUseTokenService<BasicSingleUseToken> service = reset()
          .withAbuseDetection(failing, AbuseAttemptType.RESET_REQUEST);
      assertTrue(service.issue(ALICE, TTL, null, FACTORY).isSuccess());
      assertInstanceOf(IssueRefusal.Throttled.class,
          issueRefusal(service.issue(BOB, TTL, null, FACTORY)));
    }

    @Test
    @DisplayName("withAbuseDetection and withAudit refuse null and leave the original unchanged")
    void withMethodsAreChecked() {
      SingleUseTokenService<BasicSingleUseToken> plain = new SingleUseTokenService<BasicSingleUseToken>(
          new InMemorySingleUseTokenStore<>(), TokenPurpose.PASSWORD_RESET,
          SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM, TokenFormat.selectorVerifier(), clock);
      InMemoryAbuseDetectionService throttle =
          new InMemoryAbuseDetectionService(policy(0, 0, 1), audit);
      assertThrows(NullPointerException.class,
          () -> plain.withAbuseDetection(null, AbuseAttemptType.RESET_REQUEST));
      assertThrows(NullPointerException.class, () -> plain.withAbuseDetection(throttle, null));
      assertThrows(NullPointerException.class, () -> plain.withAudit(null, new ResetMapper()));
      assertThrows(NullPointerException.class, () -> plain.withAudit(audit, null));

      SingleUseTokenService<BasicSingleUseToken> throttled =
          plain.withAbuseDetection(throttle, AbuseAttemptType.RESET_REQUEST);
      issue(throttled, ALICE);
      assertTrue(throttled.issue(ALICE, TTL, null, FACTORY).isFailure());
      assertTrue(plain.issue(ALICE, TTL, null, FACTORY).isSuccess(), "the original has no throttle");
      assertTrue(audit.events.stream().noneMatch(e -> e instanceof PasswordResetRequested),
          "the service without audit published nothing");
      assertEquals(TokenPurpose.PASSWORD_RESET, throttled.purpose());
      assertEquals(SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM, throttled.siblingRule());
    }
  }

  @Nested
  @DisplayName("redeem")
  class Redeem {

    @Test
    @DisplayName("a token is redeemed once; the second attempt is AlreadyUsed")
    void redeemOnce() {
      SingleUseTokenService<BasicSingleUseToken> service = reset();
      SecretValue token = issue(service, ALICE);

      BasicSingleUseToken redeemed = service.redeem(TenantId.DEFAULT, token).getOrThrow();
      RedeemRefusal<BasicSingleUseToken> again = refusal(service.redeem(TenantId.DEFAULT, token));

      assertEquals(SingleUseState.CONSUMED, redeemed.state());
      assertInstanceOf(RedeemRefusal.AlreadyUsed.class, again);
      assertEquals(SingleUseState.CONSUMED, again.record().orElseThrow().state());
      assertFalse(token.isDestroyed(), "the caller's value is the caller's to destroy");
      assertEquals(List.of("issued:0", "redeemed:0",
          "refused:credential/single-use-token-already-used"), auditTrail());
    }

    @Test
    @DisplayName("ER07-B acceptance 1: two requests, the first token is refused as retired")
    void displacedTokenIsRetired() {
      for (TokenFormat format : List.of(TokenFormat.selectorVerifier(),
          TokenFormat.opaqueHash(new Sha256TokenHasher()))) {
        SingleUseTokenService<BasicSingleUseToken> service = service(
            new InMemorySingleUseTokenStore<>(), format, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
        SecretValue first = issue(service, ALICE);
        SecretValue second = issue(service, ALICE);

        assertTrue(service.redeem(TenantId.DEFAULT, second).isSuccess());
        RedeemRefusal<BasicSingleUseToken> refused =
            refusal(service.redeem(TenantId.DEFAULT, first));
        assertInstanceOf(RedeemRefusal.Retired.class, refused);
        assertEquals("credential/single-use-token-retired", refused.code());
      }
    }

    @Test
    @DisplayName("redeeming retires the siblings under RETIRE_ON_ISSUE_AND_CLAIM only")
    void redeemRetiresSiblingsByRule() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      SingleUseTokenService<BasicSingleUseToken> challenges =
          service(store, TokenFormat.selectorVerifier(), SiblingRule.NONE);
      SecretValue first = issue(challenges, ALICE);
      SecretValue second = issue(challenges, ALICE);
      assertTrue(challenges.redeem(TenantId.DEFAULT, first).isSuccess());
      assertTrue(challenges.validate(TenantId.DEFAULT, second).isSuccess(), "NONE keeps it open");

      SingleUseTokenService<BasicSingleUseToken> resets =
          service(store, TokenFormat.selectorVerifier(), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
      SecretValue third = issue(challenges, ALICE);
      audit.events.clear();
      assertTrue(resets.redeem(TenantId.DEFAULT, third).isSuccess());
      assertEquals(List.of("redeemed:1"), auditTrail());
      assertInstanceOf(RedeemRefusal.Retired.class,
          refusal(resets.redeem(TenantId.DEFAULT, second)));
    }

    @Test
    @DisplayName("malformed, unknown and foreign-tenant tokens are refused without touching a record")
    void malformedUnknownAndForeign() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      SingleUseTokenService<BasicSingleUseToken> service =
          service(store, TokenFormat.selectorVerifier(), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
      SecretValue token = issue(service, ALICE);

      assertInstanceOf(RedeemRefusal.Malformed.class,
          refusal(service.redeem(TenantId.DEFAULT, SecretValue.ofString("no-dot"))));
      assertInstanceOf(RedeemRefusal.Unknown.class,
          refusal(service.redeem(TenantId.DEFAULT, SecretValue.ofString("abc.def"))));
      RedeemRefusal<BasicSingleUseToken> foreign =
          refusal(service.redeem(new TenantId("other"), token));
      assertInstanceOf(RedeemRefusal.Unknown.class, foreign);
      assertTrue(foreign.record().isEmpty());

      assertTrue(service.redeem(TenantId.DEFAULT, token).isSuccess(), "the token is untouched");
      assertThrows(NullPointerException.class, () -> service.redeem(null, token));
      assertThrows(NullPointerException.class, () -> service.redeem(TenantId.DEFAULT, null));
      assertThrows(NullPointerException.class,
          () -> service.redeem(TenantId.DEFAULT, token, null));
    }

    @Test
    @DisplayName("a wrong verifier is a mismatch and leaves the token open")
    void wrongVerifierIsAMismatch() {
      SingleUseTokenService<BasicSingleUseToken> service = reset();
      SecretValue token = issue(service, ALICE);
      String wire = new String(token.asChars());
      String selector = wire.substring(0, wire.indexOf('.'));

      RedeemRefusal<BasicSingleUseToken> refused = refusal(service.redeem(TenantId.DEFAULT,
          SecretValue.ofString(selector + ".AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")));

      assertInstanceOf(RedeemRefusal.Mismatch.class, refused);
      assertTrue(refused.record().isEmpty(), "nothing about the record leaks");
      assertTrue(service.redeem(TenantId.DEFAULT, token).isSuccess());
    }

    @Test
    @DisplayName("a failed check leaves the token open; a closed token is refused before the check")
    void checkGuardsTheClaim() {
      SingleUseTokenService<BasicSingleUseToken> service = reset();
      SecretValue token = issue(service, ALICE);

      RedeemRefusal<BasicSingleUseToken> refused =
          refusal(service.redeem(TenantId.DEFAULT, token, record -> false));

      assertInstanceOf(RedeemRefusal.CheckFailed.class, refused);
      assertEquals("credential/single-use-token-check-failed", refused.code());
      assertEquals(SingleUseState.OPEN, refused.record().orElseThrow().state());
      AtomicInteger checks = new AtomicInteger();
      assertTrue(service.redeem(TenantId.DEFAULT, token, record -> {
        checks.incrementAndGet();
        return record.owner().equals(ALICE);
      }).isSuccess());
      assertInstanceOf(RedeemRefusal.AlreadyUsed.class,
          refusal(service.redeem(TenantId.DEFAULT, token, record -> {
            throw new AssertionError("the check does not run for a consumed token");
          })));
      assertEquals(1, checks.get());
    }

    @Test
    @DisplayName("an expired token is refused and marked EXPIRED; one millisecond before it works")
    void expiredTokenIsRefused() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      SingleUseTokenService<BasicSingleUseToken> service =
          service(store, TokenFormat.selectorVerifier(), SiblingRule.NONE);
      SecretValue late = issue(service, ALICE);
      SecretValue onTime = issue(service, ALICE);

      clock.advance(TTL.minusMillis(1));
      assertTrue(service.redeem(TenantId.DEFAULT, onTime).isSuccess());
      clock.advance(Duration.ofMillis(1));
      RedeemRefusal<BasicSingleUseToken> refused = refusal(service.redeem(TenantId.DEFAULT, late));

      assertInstanceOf(RedeemRefusal.Expired.class, refused);
      assertEquals(SingleUseState.EXPIRED, refused.record().orElseThrow().state());
      assertEquals("credential/single-use-token-expired", refused.code());
    }

    @Test
    @DisplayName("a record purged between lookup and claim is refused as unknown")
    void purgedBetweenLookupAndClaim() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> inner = new InMemorySingleUseTokenStore<>();
      SingleUseTokenStore<BasicSingleUseToken> purging = new PurgeBeforeClaimStore(inner);
      SingleUseTokenService<BasicSingleUseToken> service =
          service(purging, TokenFormat.selectorVerifier(), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
      SecretValue token = issue(service, ALICE);

      RedeemRefusal<BasicSingleUseToken> refused =
          refusal(service.redeem(TenantId.DEFAULT, token));

      assertInstanceOf(RedeemRefusal.Unknown.class, refused);
      assertEquals("credential/single-use-token-unknown", refused.code());
    }

    /**
     * RF08: the record whose secret was verified expires and is purged while the secret is
     * checked, and the owner is issued a new token under the same lookup key. The claim must not
     * consume that new record: the presented token belonged to the purged one.
     */
    @Test
    @DisplayName("RF08: a key issued again during the verification is not consumed by the claim")
    void keyIssuedAgainDuringVerificationIsNotClaimed() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      InterleavingFormat format = new InterleavingFormat("reused-key");
      SingleUseTokenService<BasicSingleUseToken> service =
          service(store, format, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
      SecretValue first = service.issue(ALICE, Duration.ofMinutes(1), null, FACTORY)
          .getOrThrow().token();
      AtomicReference<SecretValue> second = new AtomicReference<>();
      format.duringNextVerification(() -> {
        clock.advance(Duration.ofMinutes(2));
        assertEquals(1, service.purgeExpired(), "the first record has expired and is purged");
        second.set(issue(service, ALICE));
      });
      audit.events.clear();

      RedeemRefusal<BasicSingleUseToken> refused =
          refusal(service.redeem(TenantId.DEFAULT, first));

      assertInstanceOf(RedeemRefusal.Unknown.class, refused);
      BasicSingleUseToken fresh = store.find(TokenPurpose.PASSWORD_RESET, "reused-key")
          .orElseThrow();
      assertEquals(SingleUseState.OPEN, fresh.state(), "the record nobody presented stays open");
      assertEquals(T0.plus(Duration.ofMinutes(2)), fresh.issuedAt());
      assertTrue(audit.events.stream().noneMatch(e -> e instanceof PasswordResetCompleted),
          "no redemption is audited");
      assertInstanceOf(PasswordResetRejected.class, audit.events.getLast());
      assertTrue(service.redeem(TenantId.DEFAULT, second.get()).isSuccess(),
          "the holder of the new token still redeems it");
    }

    @Test
    @DisplayName("RF08: redeemFor does not consume a record issued again under the verified key")
    void keyIssuedAgainDuringVerificationIsNotClaimedForTheOwner() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      InterleavingFormat format = new InterleavingFormat("reused-key");
      SingleUseTokenService<BasicSingleUseToken> service =
          service(store, format, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
      SecretValue first = service.issue(ALICE, Duration.ofMinutes(1), null, FACTORY)
          .getOrThrow().token();
      format.duringNextVerification(() -> {
        clock.advance(Duration.ofMinutes(2));
        service.purgeExpired();
        issue(service, ALICE);
      });

      RedeemRefusal<BasicSingleUseToken> refused = refusal(service.redeemFor(ALICE, first));

      assertInstanceOf(RedeemRefusal.Unknown.class, refused);
      assertEquals(SingleUseState.OPEN, store.find(TokenPurpose.PASSWORD_RESET, "reused-key")
          .orElseThrow().state());
    }

    @Test
    @DisplayName("a failing audit sink or mapper does not fail the flow")
    void failingAuditIsLogged() {
      JCustosAuditService failingSink = new JCustosAuditService() {
        @Override
        public void publish(AuditEvent event) {
          throw new IllegalStateException("sink down");
        }

        @Override
        public List<AuditEvent> query(AuditQuery query) {
          return List.of();
        }
      };
      SingleUseAuditMapper<BasicSingleUseToken> failingMapper = new SingleUseAuditMapper<>() {
        @Override
        public Optional<AuditEvent> redeemed(BasicSingleUseToken record, int retiredSiblings,
                                             Instant at) {
          throw new IllegalStateException("mapper broken");
        }
      };
      SingleUseTokenService<BasicSingleUseToken> sinkDown = new SingleUseTokenService<BasicSingleUseToken>(
          new InMemorySingleUseTokenStore<>(), TokenPurpose.PASSWORD_RESET,
          SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM, TokenFormat.selectorVerifier(), clock)
          .withAudit(failingSink, new ResetMapper());
      SecretValue token = issue(sinkDown, ALICE);
      assertTrue(sinkDown.redeem(TenantId.DEFAULT, token).isSuccess());

      SingleUseTokenService<BasicSingleUseToken> mapperBroken = sinkDown.withAudit(audit,
          failingMapper);
      SecretValue other = issue(mapperBroken, BOB);
      assertTrue(mapperBroken.redeem(TenantId.DEFAULT, other).isSuccess());
      assertTrue(audit.events.isEmpty(), "the default hooks of the mapper publish nothing");
    }

    @Test
    @DisplayName("ER07-B acceptance 2: 32 concurrent redemptions of one token succeed exactly once")
    void concurrentRedemptions() throws Exception {
      SingleUseTokenService<BasicSingleUseToken> service = reset();
      SecretValue token = issue(service, ALICE);
      List<Boolean> results = race(32,
          i -> () -> service.redeem(TenantId.DEFAULT, token).isSuccess());
      assertEquals(1, results.stream().filter(Boolean::booleanValue).count());
    }
  }

  @Nested
  @DisplayName("validate and housekeeping")
  class ValidateAndHousekeeping {

    @Test
    @DisplayName("validate reports the state without claiming and without auditing")
    void validateDoesNotClaim() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      SingleUseTokenService<BasicSingleUseToken> service =
          service(store, TokenFormat.selectorVerifier(), SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
      SecretValue retired = issue(service, ALICE);
      SecretValue open = issue(service, ALICE);
      SecretValue lapsing = issue(service, BOB);
      audit.events.clear();

      BasicSingleUseToken valid = service.validate(TenantId.DEFAULT, open).getOrThrow();
      assertEquals(SingleUseState.OPEN, valid.state());
      assertInstanceOf(RedeemRefusal.Retired.class,
          refusal(service.validate(TenantId.DEFAULT, retired)));
      assertInstanceOf(RedeemRefusal.Malformed.class,
          refusal(service.validate(TenantId.DEFAULT, SecretValue.ofString(""))));
      assertTrue(audit.events.isEmpty(), "validate does not audit");

      service.redeem(TenantId.DEFAULT, open).getOrThrow();
      assertInstanceOf(RedeemRefusal.AlreadyUsed.class,
          refusal(service.validate(TenantId.DEFAULT, open)));

      clock.advance(TTL);
      assertInstanceOf(RedeemRefusal.Expired.class,
          refusal(service.validate(TenantId.DEFAULT, lapsing)));
      BasicSingleUseToken lapsed =
          store.find(TokenPurpose.PASSWORD_RESET, lookupKeyOf(lapsing)).orElseThrow();
      assertEquals(SingleUseState.OPEN, lapsed.state(), "validate does not change the state");
      service.redeem(TenantId.DEFAULT, lapsing);
      assertInstanceOf(RedeemRefusal.Expired.class,
          refusal(service.validate(TenantId.DEFAULT, lapsing)), "EXPIRED stays expired");
    }

    private String lookupKeyOf(SecretValue token) {
      String wire = new String(token.asChars());
      return wire.substring(0, wire.indexOf('.'));
    }

    @Test
    @DisplayName("retireOpen, openFor and purgeExpired act on the service's purpose and clock")
    void housekeeping() {
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      SingleUseTokenService<BasicSingleUseToken> service =
          service(store, TokenFormat.selectorVerifier(), SiblingRule.NONE);
      SecretValue first = issue(service, ALICE);
      issue(service, ALICE);
      issue(service, BOB);

      assertEquals(2, service.openFor(ALICE).size());
      assertEquals(2, service.retireOpen(ALICE));
      assertTrue(service.openFor(ALICE).isEmpty());
      assertInstanceOf(RedeemRefusal.Retired.class,
          refusal(service.redeem(TenantId.DEFAULT, first)));
      assertEquals(0, service.purgeExpired());
      clock.advance(TTL);
      assertEquals(3, service.purgeExpired());
      assertEquals(0, store.size());
      assertSame(SiblingRule.NONE, service.siblingRule());
    }
  }

  /**
   * A real selector/verifier format that keeps what it hands out, so the tests can see what the
   * service does with minted and presented secrets.
   */
  private static final class RecordingFormat implements TokenFormat {
    private final TokenFormat delegate = TokenFormat.selectorVerifier();
    /** Lookup key every minted token gets instead of its own; {@code null} keeps the minted one. */
    private final String fixedLookupKey;
    final List<MintedToken> minted = new CopyOnWriteArrayList<>();
    final List<PresentedToken> presented = new CopyOnWriteArrayList<>();
    final AtomicInteger absorbed = new AtomicInteger();

    RecordingFormat() {
      this(null);
    }

    RecordingFormat(String fixedLookupKey) {
      this.fixedLookupKey = fixedLookupKey;
    }

    @Override
    public MintedToken mint() {
      MintedToken token = delegate.mint();
      if (fixedLookupKey != null) {
        token = new MintedToken(token.token(), fixedLookupKey, token.verifierDigest());
      }
      minted.add(token);
      return token;
    }

    @Override
    public Optional<PresentedToken> read(SecretValue value) {
      Optional<PresentedToken> read = delegate.read(value);
      read.ifPresent(presented::add);
      return read;
    }

    @Override
    public boolean matches(PresentedToken token, byte[] verifierDigest) {
      return delegate.matches(token, verifierDigest);
    }

    @Override
    public void absorbUnknown(PresentedToken token) {
      absorbed.incrementAndGet();
    }
  }

  @Nested
  @DisplayName("secret hygiene")
  class SecretHygiene {

    @Test
    @DisplayName("the verifier read from a presented token is destroyed after the check")
    void presentedVerifierIsDestroyed() {
      RecordingFormat format = new RecordingFormat();
      SingleUseTokenService<BasicSingleUseToken> service = service(
          new InMemorySingleUseTokenStore<>(), format, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
      SecretValue token = issue(service, ALICE);

      assertTrue(service.redeem(TenantId.DEFAULT, token).isSuccess());

      assertEquals(1, format.presented.size());
      assertTrue(format.presented.getFirst().secret().isDestroyed());
      assertFalse(token.isDestroyed());
    }

    @Test
    @DisplayName("an opaque token presented by the caller is not destroyed by the service")
    void opaqueTokenIsNotDestroyed() {
      SingleUseTokenService<BasicSingleUseToken> service = service(
          new InMemorySingleUseTokenStore<>(), TokenFormat.opaqueHash(new Sha256TokenHasher()),
          SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
      SecretValue token = issue(service, ALICE);
      assertTrue(service.validate(TenantId.DEFAULT, token).isSuccess());
      assertTrue(service.redeem(TenantId.DEFAULT, token).isSuccess());
      assertFalse(token.isDestroyed());
    }

    @Test
    @DisplayName("a token the store refused is destroyed; an issued one is handed out alive")
    void refusedTokenIsDestroyed() {
      RecordingFormat format = new RecordingFormat();
      SingleUseTokenService<BasicSingleUseToken> service = service(
          new InMemorySingleUseTokenStore<>(1), format, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
      SecretValue issued = issue(service, BOB);
      assertTrue(service.issue(ALICE, TTL, null, FACTORY).isFailure());

      assertEquals(2, format.minted.size());
      assertFalse(issued.isDestroyed());
      assertTrue(format.minted.get(1).token().isDestroyed());
    }

    @Test
    @DisplayName("a token is destroyed when the factory throws or builds a record off the material")
    void tokenIsDestroyedWhenTheFactoryFails() {
      RecordingFormat format = new RecordingFormat();
      SingleUseTokenService<BasicSingleUseToken> service = service(
          new InMemorySingleUseTokenStore<>(), format, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);

      IllegalArgumentException thrown = assertThrows(IllegalArgumentException.class,
          () -> service.issue(ALICE, TTL, null, m -> {
            throw new IllegalArgumentException("factory broken");
          }));
      assertEquals("factory broken", thrown.getMessage(), "the failure is passed on unchanged");
      assertThrows(IllegalStateException.class, () -> service.issue(ALICE, TTL, null,
          m -> BasicSingleUseToken.of(m).withState(SingleUseState.OPEN, 1)));

      assertEquals(2, format.minted.size());
      assertTrue(format.minted.get(0).token().isDestroyed());
      assertTrue(format.minted.get(1).token().isDestroyed());
    }

    @Test
    @DisplayName("a token is destroyed when the store throws for a lookup key it already holds")
    void tokenIsDestroyedWhenTheStoreThrows() {
      RecordingFormat format = new RecordingFormat("fixed-selector");
      InMemorySingleUseTokenStore<BasicSingleUseToken> store = new InMemorySingleUseTokenStore<>();
      SingleUseTokenService<BasicSingleUseToken> service =
          service(store, format, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
      SecretValue first = issue(service, ALICE);

      assertThrows(IllegalStateException.class, () -> service.issue(BOB, TTL, null, FACTORY));

      assertEquals(2, format.minted.size());
      assertFalse(first.isDestroyed(), "the token handed out earlier is the caller's");
      assertTrue(format.minted.get(1).token().isDestroyed());
      assertEquals(1, store.size(), "nothing was stored");
    }

    @Test
    @DisplayName("unknown and foreign-tenant tokens go through absorbUnknown; a mismatch does not")
    void unknownTokensAreAbsorbed() {
      RecordingFormat format = new RecordingFormat();
      SingleUseTokenService<BasicSingleUseToken> service = service(
          new InMemorySingleUseTokenStore<>(), format, SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM);
      SecretValue token = issue(service, ALICE);
      String wire = new String(token.asChars());

      service.redeem(TenantId.DEFAULT, SecretValue.ofString("abc.def"));
      service.redeem(new TenantId("other"), token);
      assertEquals(2, format.absorbed.get());
      service.redeem(TenantId.DEFAULT,
          SecretValue.ofString(wire.substring(0, wire.indexOf('.')) + ".wrong"));
      assertEquals(2, format.absorbed.get());
    }

    @Test
    @DisplayName("the issued token's description masks the token and names the record")
    void issuedTokenDescription() {
      SingleUseTokenService.IssuedToken<BasicSingleUseToken> issued =
          reset().issue(ALICE, TTL, null, FACTORY).getOrThrow();
      String description = issued.toString();
      assertTrue(description.contains("token=***"));
      assertTrue(description.contains("retiredSiblings=0"));
      assertTrue(description.contains(issued.record().lookupKey()));
      assertThrows(NullPointerException.class,
          () -> new SingleUseTokenService.IssuedToken<>(null, issued.record(), 0));
      assertThrows(NullPointerException.class,
          () -> new SingleUseTokenService.IssuedToken<BasicSingleUseToken>(issued.token(), null,
              0));
    }
  }

  private static <T> List<T> race(int threads, IntFunction<Callable<T>> call) throws Exception {
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    try {
      CountDownLatch ready = new CountDownLatch(threads);
      CountDownLatch start = new CountDownLatch(1);
      List<Future<T>> futures = new ArrayList<>();
      for (int i = 0; i < threads; i++) {
        Callable<T> body = call.apply(i);
        futures.add(pool.submit(() -> {
          ready.countDown();
          start.await();
          return body.call();
        }));
      }
      assertTrue(ready.await(10, TimeUnit.SECONDS));
      start.countDown();
      List<T> results = new ArrayList<>();
      for (Future<T> future : futures) {
        results.add(future.get(30, TimeUnit.SECONDS));
      }
      return results;
    } finally {
      pool.shutdownNow();
    }
  }

  /**
   * A real store over the in-memory store that purges every record right before a claim, as a
   * concurrent purge in another thread could.
   */
  /**
   * The selector/verifier format with one lookup key for every token, which runs a step of the
   * test once while it verifies the next presented secret - the window of a slow verification
   * in which another request changes the store (RF08).
   */
  private static final class InterleavingFormat implements TokenFormat {
    private final TokenFormat delegate = TokenFormat.selectorVerifier();
    private final String lookupKey;
    private final AtomicReference<Runnable> interleaved = new AtomicReference<>();

    InterleavingFormat(String lookupKey) {
      this.lookupKey = lookupKey;
    }

    void duringNextVerification(Runnable step) {
      interleaved.set(step);
    }

    @Override
    public MintedToken mint() {
      MintedToken token = delegate.mint();
      return new MintedToken(token.token(), lookupKey, token.verifierDigest());
    }

    @Override
    public Optional<PresentedToken> read(SecretValue value) {
      return delegate.read(value)
          .map(token -> new PresentedToken(lookupKey, token.secret()));
    }

    @Override
    public boolean matches(PresentedToken token, byte[] verifierDigest) {
      Runnable step = interleaved.getAndSet(null);
      if (step != null) {
        step.run();
      }
      return delegate.matches(token, verifierDigest);
    }
  }

  private static final class PurgeBeforeClaimStore
      implements SingleUseTokenStore<BasicSingleUseToken> {

    private final InMemorySingleUseTokenStore<BasicSingleUseToken> inner;

    private PurgeBeforeClaimStore(InMemorySingleUseTokenStore<BasicSingleUseToken> inner) {
      this.inner = inner;
    }

    @Override
    public Result<Integer, TokenCapacityExceeded> issueReplacingOpen(
        TokenOwner owner, List<BasicSingleUseToken> fresh, Instant now, SiblingRule siblings) {
      return inner.issueReplacingOpen(owner, fresh, now, siblings);
    }

    @Override
    public ClaimOutcome<BasicSingleUseToken> claim(BasicSingleUseToken verified, Instant now,
                                                   SiblingRule siblings) {
      inner.purgeExpired(Instant.MAX);
      return inner.claim(verified, now, siblings);
    }

    @Override
    public Optional<BasicSingleUseToken> find(TokenPurpose purpose, String lookupKey) {
      return inner.find(purpose, lookupKey);
    }

    @Override
    public List<BasicSingleUseToken> openFor(TokenOwner owner, TokenPurpose purpose,
                                             Instant now) {
      return inner.openFor(owner, purpose, now);
    }

    @Override
    public int retireOpen(TokenOwner owner, TokenPurpose purpose, Instant now) {
      return inner.retireOpen(owner, purpose, now);
    }

    @Override
    public int purgeExpired(Instant now) {
      return inner.purgeExpired(now);
    }
  }
}
