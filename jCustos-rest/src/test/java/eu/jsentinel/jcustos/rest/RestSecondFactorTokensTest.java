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
package eu.jsentinel.jcustos.rest;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.SecondFactorFailedAfterPassword;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import eu.jsentinel.jcustos.util.json.BoundedJson;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S10a: the interim token of the two-factor sign-in over REST (Architecture-WebAuthn 7.2) -
 * short-lived, single use, bounded failures, tenant-scoped, and the {@code 401} challenge that
 * hands it out. Real single-use store, real audit sink; the failing store is a JDK proxy.
 */
@DisplayName("S10a - RestSecondFactorTokens: the interim token of the 2FA login")
class RestSecondFactorTokensTest {

  private static final Instant T0 = Instant.parse("2026-12-14T10:00:00Z");
  private static final SubjectId ALICE = SubjectId.of("alice");

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemorySingleUseTokenStore<BasicSingleUseToken> store =
      new InMemorySingleUseTokenStore<>();
  private final MovingClock clock = new MovingClock(T0);

  private RestSecondFactorTokens tokens(TenantId tenant) {
    return RestSecondFactorTokens.builder().tenant(tenant).store(store).clock(clock).audit(audit)
        .build();
  }

  private static String plain(RestSecondFactorTokens.Issued issued) {
    return new String(issued.token().asChars());
  }

  private static <T> T success(Result<T, String> result) {
    return result.fold(value -> value, error -> {
      throw new AssertionError("expected success, got " + error);
    });
  }

  private static String failure(Result<?, String> result) {
    return result.fold(value -> {
      throw new AssertionError("expected a failure, got " + value);
    }, error -> error);
  }

  @Test
  @DisplayName("issue and peek: the pending sign-in names account, tenant, password time and expiry")
  void issueAndPeek() {
    RestSecondFactorTokens tokens = tokens(TenantId.DEFAULT);
    RestSecondFactorTokens.Issued issued = success(tokens.issue(ALICE, "203.0.113.7"));
    assertEquals(T0.plus(RestSecondFactorTokens.DEFAULT_TTL), issued.expiresAt());
    assertFalse(issued.toString().contains(plain(issued)), "toString hides the token");

    clock.advance(Duration.ofSeconds(30));
    RestSecondFactorTokens.Pending pending = success(tokens.peek(plain(issued)));
    assertEquals(ALICE, pending.subject());
    assertEquals(TenantId.DEFAULT, pending.tenant());
    assertEquals(T0, pending.passwordVerifiedAt());
    assertEquals(issued.expiresAt(), pending.expiresAt());
    assertEquals(SessionRef.of(plain(issued)), pending.reference());
    assertFalse(pending.toString().contains(plain(issued)));
    assertTrue(tokens.peek(plain(issued)).isSuccess(), "peeking does not use the token up");
  }

  @Test
  @DisplayName("redeem once: a second redemption and every later peek are refused")
  void redeem_isSingleUse() {
    RestSecondFactorTokens tokens = tokens(TenantId.DEFAULT);
    String token = plain(success(tokens.issue(ALICE, null)));
    assertEquals(ALICE, success(tokens.redeem(token)).subject());
    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(tokens.redeem(token)));
    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(tokens.peek(token)));
  }

  @Test
  @DisplayName("of concurrent redemptions of one token exactly one succeeds")
  void concurrentRedemption_exactlyOne() throws Exception {
    RestSecondFactorTokens tokens = tokens(TenantId.DEFAULT);
    String token = plain(success(tokens.issue(ALICE, null)));
    int threads = 16;
    CountDownLatch start = new CountDownLatch(1);
    List<Future<Boolean>> results = new ArrayList<>();
    try (ExecutorService pool = Executors.newFixedThreadPool(threads)) {
      for (int i = 0; i < threads; i++) {
        results.add(pool.submit(() -> {
          start.await();
          return tokens.redeem(token).isSuccess();
        }));
      }
      start.countDown();
      int successes = 0;
      for (Future<Boolean> result : results) {
        successes += result.get() ? 1 : 0;
      }
      assertEquals(1, successes);
    }
  }

  @Test
  @DisplayName("an expired, unknown, blank or foreign-tenant token is refused alike")
  void invalidTokens_refusedAlike() {
    RestSecondFactorTokens tokens = tokens(TenantId.DEFAULT);
    String token = plain(success(tokens.issue(ALICE, null)));
    RestSecondFactorTokens foreign = tokens(TenantId.of("other"));
    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(foreign.peek(token)));
    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(foreign.redeem(token)));
    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(tokens.peek("not-a-token")));
    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(tokens.peek(" ")));
    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(tokens.peek(null)));
    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(tokens.redeem(null)));

    clock.advance(RestSecondFactorTokens.DEFAULT_TTL);
    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(tokens.peek(token)));
    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(tokens.redeem(token)));
  }

  @Test
  @DisplayName("the fifth failed second factor uses the token up; every failure is audited without the token")
  void failures_areBoundedAndAudited() {
    RestSecondFactorTokens tokens = tokens(TenantId.DEFAULT);
    String token = plain(success(tokens.issue(ALICE, null)));
    RestSecondFactorTokens.Pending pending = success(tokens.peek(token));
    for (int i = 1; i < RestSecondFactorTokens.MAX_FAILURES; i++) {
      assertFalse(tokens.recordFailure(pending, ProofMethod.SECURITY_KEY,
          "webauthn/signature-invalid", "203.0.113.7"), "failure " + i);
      assertTrue(tokens.peek(token).isSuccess(), "still open after failure " + i);
    }
    assertTrue(tokens.recordFailure(pending, ProofMethod.SECURITY_KEY,
        "webauthn/signature-invalid", "203.0.113.7"));
    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(tokens.peek(token)));
    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(tokens.redeem(token)));

    List<SecondFactorFailedAfterPassword> events = audit.all(SecondFactorFailedAfterPassword.class);
    assertEquals(RestSecondFactorTokens.MAX_FAILURES, events.size());
    SecondFactorFailedAfterPassword event = events.getFirst();
    assertEquals("alice", event.subjectId());
    assertEquals(ProofMethod.SECURITY_KEY, event.factor());
    assertEquals("webauthn/signature-invalid", event.failureCode());
    assertEquals("203.0.113.7", event.clientAddress());
    assertEquals(SessionRef.of(token), event.sessionRef());
    assertFalse(event.toString().contains(token));
  }

  @Test
  @DisplayName("SC022: a failed second factor is audited in the scope of the token's tenant")
  void failure_isAuditedInTheTenantOfTheToken() {
    TenantId tenantB = TenantId.of("tenant-b");
    RestSecondFactorTokens tokens = tokens(tenantB);
    RestSecondFactorTokens.Pending pending = success(tokens.peek(
        plain(success(tokens.issue(ALICE, null)))));
    TenantId hostTenant = TenantId.of("tenant-a");

    try (AuditTenant.Scope host = AuditTenant.open(hostTenant)) {
      tokens.recordFailure(pending, ProofMethod.TOTP, "totp/rejected", null);
      assertEquals(Optional.of(hostTenant), AuditTenant.current(), "the host scope is restored");
    }

    SecondFactorFailedAfterPassword event = audit.single(SecondFactorFailedAfterPassword.class);
    assertEquals(Optional.of(tenantB), audit.tenantOf(event),
        "the tenant of the account, not the one of a surrounding scope");
    assertEquals(Optional.empty(), AuditTenant.current());
  }

  @Test
  @DisplayName("the counts of two tokens are separate, and a redeemed token forgets its count")
  void failures_perToken() {
    RestSecondFactorTokens tokens = tokens(TenantId.DEFAULT);
    String first = plain(success(tokens.issue(ALICE, null)));
    String second = plain(success(tokens.issue(ALICE, null)));
    RestSecondFactorTokens.Pending pendingFirst = success(tokens.peek(first));
    for (int i = 0; i < RestSecondFactorTokens.MAX_FAILURES; i++) {
      tokens.recordFailure(pendingFirst, ProofMethod.TOTP, "totp/rejected", null);
    }
    assertTrue(tokens.peek(first).isFailure());
    assertTrue(tokens.peek(second).isSuccess(), "the other token of the account is untouched");
  }

  @Test
  @DisplayName("RF07: two nodes over one shared store share the failure budget of a token")
  void failures_areCountedInTheSharedStore() {
    RestSecondFactorTokens nodeA = tokens(TenantId.DEFAULT);
    RestSecondFactorTokens nodeB = tokens(TenantId.DEFAULT);
    String token = plain(success(nodeA.issue(ALICE, null)));
    for (int i = 1; i < RestSecondFactorTokens.MAX_FAILURES; i++) {
      RestSecondFactorTokens node = i % 2 == 1 ? nodeA : nodeB;
      RestSecondFactorTokens.Pending pending = success(node.peek(token));
      assertFalse(node.recordFailure(pending, ProofMethod.SECURITY_KEY,
          "webauthn/signature-invalid", null), "failure " + i);
      assertTrue(nodeA.peek(token).isSuccess(), "still open on node A after failure " + i);
      assertTrue(nodeB.peek(token).isSuccess(), "still open on node B after failure " + i);
    }
    RestSecondFactorTokens.Pending pending = success(nodeB.peek(token));
    assertTrue(nodeB.recordFailure(pending, ProofMethod.SECURITY_KEY,
        "webauthn/signature-invalid", null), "the fifth failure in total uses the token up");
    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(nodeA.peek(token)));
    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(nodeB.redeem(token)));

    // a node started afterwards, say after a restart, sees the same count
    RestSecondFactorTokens restarted = tokens(TenantId.DEFAULT);
    assertTrue(restarted.recordFailure(pending, ProofMethod.SECURITY_KEY,
        "webauthn/signature-invalid", null), "no fresh budget on another instance");
    for (int attempt = 1; attempt <= RestSecondFactorTokens.MAX_FAILURES; attempt++) {
      assertTrue(store.find(RestSecondFactorTokens.FAILURE_PURPOSE,
          RestSecondFactorTokens.failureKey(pending.lookupKey(), attempt)).isPresent(),
          "failure " + attempt + " is stored with the token");
    }
    assertTrue(store.find(RestSecondFactorTokens.FAILURE_PURPOSE, RestSecondFactorTokens
        .failureKey(pending.lookupKey(), RestSecondFactorTokens.MAX_FAILURES + 1)).isEmpty());
  }

  /**
   * RF08-D2: a used-up token is closed by claiming the record the pending sign-in was read
   * from, never by its lookup key. Here the token expires, is purged and its lookup key is
   * issued again before the failure that uses it up is reported: a claim by key would consume
   * the newer record, which nobody presented.
   */
  @Test
  @DisplayName("RF08: using up a token claims the record it was read from; a record issued"
      + " again under its key stays open")
  void burn_claimsTheVerifiedRecordNotTheKey() {
    RestSecondFactorTokens tokens = tokens(TenantId.DEFAULT);
    String token = plain(success(tokens.issue(ALICE, null)));
    RestSecondFactorTokens.Pending pending = success(tokens.peek(token));
    String key = pending.lookupKey();

    clock.advance(RestSecondFactorTokens.DEFAULT_TTL.plusSeconds(1));
    Instant now = clock.instant();
    assertEquals(1, store.purgeExpired(now), "the expired token was purged");
    TokenOwner owner = new TokenOwner(TenantId.DEFAULT, ALICE.value());
    BasicSingleUseToken reissued = new BasicSingleUseToken(RestSecondFactorTokens.PURPOSE, owner,
        key, new byte[] {1, 2, 3}, now, now.plus(RestSecondFactorTokens.DEFAULT_TTL),
        SingleUseState.OPEN, 0L);
    store.issueReplacingOpen(owner, List.of(reissued), now, SiblingRule.NONE).getOrThrow();

    assertTrue(tokens.recordFailure(pending, ProofMethod.TOTP, "totp/rejected", null),
        "an expired pending sign-in is used up");

    assertEquals(SingleUseState.OPEN,
        store.find(RestSecondFactorTokens.PURPOSE, key).orElseThrow().state(),
        "the record issued again under the key was not consumed");
  }

  @Test
  @DisplayName("RF07: concurrent failures on two nodes take one attempt number each")
  void concurrentFailures_onTwoNodes_areAllCounted() throws Exception {
    RestSecondFactorTokens nodeA = tokens(TenantId.DEFAULT);
    RestSecondFactorTokens nodeB = tokens(TenantId.DEFAULT);
    String token = plain(success(nodeA.issue(ALICE, null)));
    RestSecondFactorTokens.Pending pending = success(nodeA.peek(token));
    int threads = RestSecondFactorTokens.MAX_FAILURES - 1;
    CountDownLatch start = new CountDownLatch(1);
    List<Future<Boolean>> results = new ArrayList<>();
    try (ExecutorService pool = Executors.newFixedThreadPool(threads)) {
      for (int i = 0; i < threads; i++) {
        RestSecondFactorTokens node = i % 2 == 0 ? nodeA : nodeB;
        results.add(pool.submit(() -> {
          start.await();
          return node.recordFailure(pending, ProofMethod.TOTP, "totp/rejected", null);
        }));
      }
      start.countDown();
      for (Future<Boolean> result : results) {
        assertFalse(result.get(), "below the bound the token stays open");
      }
    }
    for (int attempt = 1; attempt < RestSecondFactorTokens.MAX_FAILURES; attempt++) {
      assertTrue(store.find(RestSecondFactorTokens.FAILURE_PURPOSE,
          RestSecondFactorTokens.failureKey(pending.lookupKey(), attempt)).isPresent(),
          "every concurrent failure took a number of its own: " + attempt);
    }
    assertTrue(nodeB.peek(token).isSuccess());
    assertTrue(nodeB.recordFailure(pending, ProofMethod.TOTP, "totp/rejected", null),
        "the next failure is the fifth in total");
    assertTrue(nodeA.peek(token).isFailure());
  }

  @Test
  @DisplayName("RF07: a failure that finds no room in the store uses the token up (fail closed)")
  void failure_withoutRoom_usesTheTokenUp() {
    InMemorySingleUseTokenStore<BasicSingleUseToken> full = new InMemorySingleUseTokenStore<>(1);
    RestSecondFactorTokens small = RestSecondFactorTokens.builder().store(full).clock(clock)
        .audit(audit).build();
    String token = plain(success(small.issue(ALICE, null)));
    RestSecondFactorTokens.Pending pending = success(small.peek(token));
    assertTrue(small.recordFailure(pending, ProofMethod.SECURITY_KEY,
        "webauthn/signature-invalid", null));
    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(small.peek(token)));
    assertEquals(1, audit.all(SecondFactorFailedAfterPassword.class).size(),
        "the failure is audited although it could not be counted");
  }

  @Test
  @DisplayName("RF07: the failure counts expire with the token and are purged with it")
  void failureCounts_arePurgedWithTheToken() {
    RestSecondFactorTokens tokens = tokens(TenantId.DEFAULT);
    String token = plain(success(tokens.issue(ALICE, null)));
    RestSecondFactorTokens.Pending pending = success(tokens.peek(token));
    tokens.recordFailure(pending, ProofMethod.TOTP, "totp/rejected", null);
    assertEquals(2, store.size());
    clock.advance(RestSecondFactorTokens.DEFAULT_TTL);
    assertEquals(2, tokens.purgeExpired());
    assertEquals(0, store.size());
    assertTrue(tokens.recordFailure(pending, ProofMethod.TOTP, "totp/rejected", null),
        "a failure on an expired token counts nothing and leaves it used up");
    assertEquals(0, store.size());
  }

  @Test
  @DisplayName("the challenge: 401, StepUp MFA, no-store, JSON with code, token, expiry and factors")
  void writeChallenge() {
    RestSecondFactorTokens tokens = tokens(TenantId.DEFAULT);
    RestSecondFactorTokens.Issued issued = success(tokens.issue(ALICE, null));
    RestPolicyIntegrationTest.RecordingResponse response =
        new RestPolicyIntegrationTest.RecordingResponse();

    tokens.writeChallenge(response, issued, EnumSet.of(SignInPath.TOTP, SignInPath.SECURITY_KEY));

    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.status);
    assertEquals("StepUp method=\"MFA\"", response.headers.get(RestHeaders.WWW_AUTHENTICATE));
    assertEquals("no-store", response.headers.get("Cache-Control"));
    assertEquals(MediaType.APPLICATION_JSON.withCharsetUtf8(),
        response.headers.get("Content-Type"));
    Map<String, Object> body = BoundedJson.parseObject(response.body).getOrThrow();
    assertEquals(RestSecondFactorTokens.CODE_SECOND_FACTOR_REQUIRED, body.get("code"));
    assertEquals(plain(issued), body.get(RestSecondFactorTokens.FIELD_INTERIM_TOKEN));
    assertEquals(issued.expiresAt().toString(), body.get(RestSecondFactorTokens.FIELD_EXPIRES_AT));
    assertEquals(List.of("security-key", "totp"), body.get(RestSecondFactorTokens.FIELD_FACTORS));
    assertTrue(tokens.peek(plain(issued)).isSuccess(), "the challenge does not use the token");
  }

  @Test
  @DisplayName("a full or failing store refuses with interim-token-unavailable")
  void unavailableStore() {
    RestSecondFactorTokens small = RestSecondFactorTokens.builder()
        .store(new InMemorySingleUseTokenStore<>(1)).clock(clock).audit(audit).build();
    assertTrue(small.issue(ALICE, null).isSuccess());
    assertEquals(RestSecondFactorTokens.CODE_UNAVAILABLE,
        failure(small.issue(SubjectId.of("bob"), null)));

    @SuppressWarnings("unchecked")
    SingleUseTokenStore<BasicSingleUseToken> broken =
        (SingleUseTokenStore<BasicSingleUseToken>) Proxy.newProxyInstance(
            getClass().getClassLoader(), new Class<?>[]{SingleUseTokenStore.class},
            (proxy, method, args) -> {
              throw new IllegalStateException("store down");
            });
    RestSecondFactorTokens failing = RestSecondFactorTokens.builder().store(broken).clock(clock)
        .audit(audit).build();
    assertEquals(RestSecondFactorTokens.CODE_UNAVAILABLE, failure(failing.issue(ALICE, null)));
    assertEquals(RestSecondFactorTokens.CODE_UNAVAILABLE, failure(failing.peek("some-token")));
    assertEquals(RestSecondFactorTokens.CODE_UNAVAILABLE, failure(failing.redeem("some-token")));
  }

  @Test
  @DisplayName("SC016: retireOpen ends only the account's open tokens in the tenant")
  void retireOpen_endsOnlyTheAccountsTokensInTheTenant() {
    TenantId acme = TenantId.of("acme");
    RestSecondFactorTokens tokens = tokens(TenantId.DEFAULT);
    RestSecondFactorTokens acmeTokens = tokens(acme);
    String alice = plain(success(tokens.issue(ALICE, null)));
    String aliceAgain = plain(success(tokens.issue(ALICE, null)));
    String bob = plain(success(tokens.issue(SubjectId.of("bob"), null)));
    String aliceInAcme = plain(success(acmeTokens.issue(ALICE, null)));
    RestSecondFactorTokens.Pending failed = success(tokens.peek(alice));
    tokens.recordFailure(failed, ProofMethod.TOTP, "totp/rejected", null);

    assertEquals(Integer.valueOf(2), success(tokens.retireOpen(ALICE)));

    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(tokens.peek(alice)));
    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(tokens.redeem(aliceAgain)));
    assertEquals(SubjectId.of("bob"), success(tokens.peek(bob)).subject());
    assertEquals(ALICE, success(acmeTokens.peek(aliceInAcme)).subject());
    assertTrue(store.openFor(new TokenOwner(TenantId.DEFAULT, ALICE.value()),
            RestSecondFactorTokens.FAILURE_PURPOSE, clock.instant()).isEmpty(),
        "the failure count of the retired token goes with it");
  }

  @Test
  @DisplayName("SC016: retireOpen with a tenant retires in that tenant through a shared store")
  void retireOpen_withTenant() {
    TenantId acme = TenantId.of("acme");
    RestSecondFactorTokens tokens = tokens(TenantId.DEFAULT);
    RestSecondFactorTokens acmeTokens = tokens(acme);
    String aliceInAcme = plain(success(acmeTokens.issue(ALICE, null)));
    String alice = plain(success(tokens.issue(ALICE, null)));

    assertEquals(Integer.valueOf(1), success(tokens.retireOpen(acme, ALICE)));

    assertEquals(RestSecondFactorTokens.CODE_REJECTED, failure(acmeTokens.peek(aliceInAcme)));
    assertEquals(ALICE, success(tokens.peek(alice)).subject());
  }

  @Test
  @DisplayName("SC016: a failing store makes retireOpen answer interim-token-unavailable")
  void retireOpen_failingStore() {
    @SuppressWarnings("unchecked")
    SingleUseTokenStore<BasicSingleUseToken> broken =
        (SingleUseTokenStore<BasicSingleUseToken>) Proxy.newProxyInstance(
            getClass().getClassLoader(), new Class<?>[]{SingleUseTokenStore.class},
            (proxy, method, args) -> {
              throw new IllegalStateException("store down");
            });
    RestSecondFactorTokens failing = RestSecondFactorTokens.builder().store(broken).clock(clock)
        .audit(audit).build();

    assertEquals(RestSecondFactorTokens.CODE_UNAVAILABLE, failure(failing.retireOpen(ALICE)));
  }

  @Test
  @DisplayName("the lifetime is positive and at most ten minutes")
  void ttlBounds() {
    RestSecondFactorTokens.Builder builder = RestSecondFactorTokens.builder();
    assertThrows(IllegalArgumentException.class, () -> builder.ttl(Duration.ZERO));
    assertThrows(IllegalArgumentException.class,
        () -> builder.ttl(RestSecondFactorTokens.MAX_TTL.plusSeconds(1)));
    assertEquals(RestSecondFactorTokens.MAX_TTL,
        builder.ttl(RestSecondFactorTokens.MAX_TTL).build().ttl());
  }

  /** A clock the test moves forward. */
  static final class MovingClock extends Clock {
    private Instant now;

    MovingClock(Instant start) {
      this.now = start;
    }

    void advance(Duration duration) {
      now = now.plus(duration);
    }

    @Override
    public java.time.ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(java.time.ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }
}
