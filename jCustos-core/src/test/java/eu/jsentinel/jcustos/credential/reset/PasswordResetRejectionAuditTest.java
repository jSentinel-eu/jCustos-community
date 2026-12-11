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
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.PasswordResetRejected;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.input.PasswordInputPolicy;
import eu.jsentinel.jcustos.credential.input.PasswordInputValidator;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import eu.jsentinel.jcustos.credential.token.SelectorVerifierToken;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB23 (CWE-778, CWE-223, CWE-779): every refused reset request and every
 * failed consume of a reset link publishes {@link PasswordResetRejected} with
 * the structural reason, bundled per reason, account and selector to at most
 * one event a second. Up to 00.84.20 only the two successful steps were
 * published. Real services throughout: in-memory credential and reset-token
 * stores, PBKDF2 hashing, a store-backed audit service over an
 * {@link InMemoryAuditEventStore}, the real {@link InMemoryAbuseDetectionService}
 * and a clock the test moves.
 */
class PasswordResetRejectionAuditTest {

  private static final Instant T0 = Instant.parse("2026-06-01T12:00:00Z");
  private static final Duration TTL = Duration.ofMinutes(15);
  private static final String CURRENT = "Old-Password-123";
  private static final String NEW = "Brand-New-Password-456";

  /** Clock the test moves. */
  private static final class MutableClock extends Clock {
    private final AtomicReference<Instant> now = new AtomicReference<>(T0);

    @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
    @Override public Clock withZone(ZoneId zone) { return this; }
    @Override public Instant instant() { return now.get(); }

    void advance(Duration duration) { now.updateAndGet(i -> i.plus(duration)); }
  }

  private static PasswordHashPolicy fastTestPolicy() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>(defaults);
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, "2000");
    max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max)
        .build();
  }

  private static final class Fixture {
    final InMemoryCredentialStore credentials = new InMemoryCredentialStore();
    final InMemoryResetTokenStore tokens = new InMemoryResetTokenStore();
    final PasswordHashingService hashingService = PasswordHashingServices.defaults(
        fastTestPolicy(), NoLimitKdfExecutionLimiter.INSTANCE);
    final JCustosAuditService audit =
        new StoreBackedJCustosAuditService(new InMemoryAuditEventStore());
    final MutableClock clock = new MutableClock();
    final CredentialLifecycleService lifecycle =
        new CredentialLifecycleService(credentials, audit, clock);

    PasswordResetService service(JCustosAuditService sink) {
      return new PasswordResetService(credentials, tokens, new TokenDigestService(),
          hashingService, new PasswordInputValidator(), PasswordInputPolicy.defaults(),
          lifecycle, clock, sink);
    }

    void register(String username, CredentialStatus status) {
      credentials.register(new CredentialRecord(username,
          hashingService.hash(CURRENT.toCharArray()).encodedHash(), status, 1L, T0, T0));
    }

    List<PasswordResetRejected> rejections() {
      return audit.query(AuditQuery.all()).stream()
          .filter(PasswordResetRejected.class::isInstance)
          .map(PasswordResetRejected.class::cast)
          .toList();
    }

    PasswordResetRejected onlyRejection() {
      List<PasswordResetRejected> rejections = rejections();
      assertEquals(1, rejections.size(), "exactly one rejection: " + rejections);
      return rejections.get(0);
    }
  }

  private static SelectorVerifierToken issued(ResetTokenCreationResult result) {
    return assertInstanceOf(ResetTokenCreationResult.Created.class, result).token();
  }

  private static SecretValue password(String value) {
    return SecretValue.ofString(value);
  }

  @Test
  @DisplayName("SB23: issue() for an unknown user publishes UNKNOWN_USER with the scrubbed, bounded name")
  void issueUnknownUser() {
    Fixture f = new Fixture();
    PasswordResetService service = f.service(f.audit);
    String hostile = "mallory\r\nuser=admin " + "y".repeat(400);

    assertSame(ResetTokenCreationResult.UnknownUser.INSTANCE, service.issue(hostile, TTL));

    PasswordResetRejected rejected = f.onlyRejection();
    assertEquals(PasswordResetRejected.Reason.UNKNOWN_USER, rejected.reason());
    assertEquals(LogFieldScrubber.MAX_BOUNDED_LENGTH, rejected.subjectId().length());
    assertTrue(rejected.subjectId().startsWith("mallory??user=admin?"), rejected.subjectId());
    assertEquals("", rejected.selector());
    assertEquals(1, rejected.refusals());
  }

  @Test
  @DisplayName("SB23: issue() for a DISABLED account publishes ACCOUNT_DISABLED with the record's name")
  void issueDisabledAccount() {
    Fixture f = new Fixture();
    f.register("alice", CredentialStatus.DISABLED);

    assertSame(ResetTokenCreationResult.Blocked.INSTANCE, f.service(f.audit).issue("ALICE", TTL));

    PasswordResetRejected rejected = f.onlyRejection();
    assertEquals(PasswordResetRejected.Reason.ACCOUNT_DISABLED, rejected.reason());
    assertEquals("alice", rejected.subjectId());
  }

  @Test
  @DisplayName("SB23: issue() refused by the real throttle publishes THROTTLED")
  void issueThrottled() {
    Fixture f = new Fixture();
    f.register("alice", CredentialStatus.ACTIVE);
    PasswordResetService service = f.service(f.audit).withAbuseDetection(
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), f.audit));

    ResetTokenCreationResult last = null;
    for (int i = 0; i < 7 && !(last instanceof ResetTokenCreationResult.Blocked); i++) {
      last = service.issue("alice", TTL, "203.0.113.7");
    }

    assertSame(ResetTokenCreationResult.Blocked.INSTANCE, last, "the default limits block");
    PasswordResetRejected rejected = f.onlyRejection();
    assertEquals(PasswordResetRejected.Reason.THROTTLED, rejected.reason());
    assertEquals("alice", rejected.subjectId());
  }

  @Test
  @DisplayName("NB04-1: a full reset-token store answers Blocked, publishes CAPACITY_EXCEEDED and throws nothing")
  void issueFullStoreIsBlockedAndAudited() {
    Fixture f = new Fixture();
    f.register("alice", CredentialStatus.ACTIVE);
    f.register("bob", CredentialStatus.ACTIVE);
    f.register("carol", CredentialStatus.ACTIVE);
    InMemoryResetTokenStore full = new InMemoryResetTokenStore(2, f.clock);
    PasswordResetService service = new PasswordResetService(f.credentials, full,
        new TokenDigestService(), f.hashingService, new PasswordInputValidator(),
        PasswordInputPolicy.defaults(), f.lifecycle, f.clock, f.audit);
    SelectorVerifierToken bobsLink = issued(service.issue("bob", TTL));
    issued(service.issue("carol", TTL));

    // Until 00.85.00 this threw IllegalStateException("credential/reset-token-store-capacity-exceeded").
    ResetTokenCreationResult refused = service.issue("ALICE", TTL, "203.0.113.7");

    assertSame(ResetTokenCreationResult.Blocked.INSTANCE, refused,
        "the same answer as a throttled or disabled request (CWE-203)");
    PasswordResetRejected rejected = f.onlyRejection();
    assertEquals(PasswordResetRejected.Reason.CAPACITY_EXCEEDED, rejected.reason());
    assertEquals("alice", rejected.subjectId(), "the account as the store names it");
    assertEquals("", rejected.selector());
    assertEquals(1, rejected.refusals());
    assertTrue(full.findByUsername("alice").isEmpty(), "no link was stored for alice");
    assertEquals(ResetTokenStatus.ISSUED,
        full.findBySelector(bobsLink.selector()).orElseThrow().status(),
        "the links of the other accounts stay valid");
  }

  @Test
  @DisplayName("NB04-1: with the throttle, a full store is Blocked and counts as a failed attempt")
  void issueFullStoreWithThrottleCountsAsFailure() {
    Fixture f = new Fixture();
    f.register("alice", CredentialStatus.ACTIVE);
    f.register("bob", CredentialStatus.ACTIVE);
    InMemoryResetTokenStore full = new InMemoryResetTokenStore(1, f.clock);
    InMemoryAbuseDetectionService throttle =
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), f.audit);
    PasswordResetService service = new PasswordResetService(f.credentials, full,
        new TokenDigestService(), f.hashingService, new PasswordInputValidator(),
        PasswordInputPolicy.defaults(), f.lifecycle, f.clock, f.audit)
        .withAbuseDetection(throttle);
    issued(service.issue("bob", TTL, "198.51.100.1"));

    List<ResetTokenCreationResult> results = new ArrayList<>();
    for (int i = 0; i < 8; i++) {
      results.add(service.issue("alice", TTL, "203.0.113.7"));
    }

    assertTrue(results.stream().allMatch(ResetTokenCreationResult.Blocked.INSTANCE::equals),
        "every answer is Blocked, whether full or throttled: " + results);
    List<PasswordResetRejected.Reason> reasons = f.rejections().stream()
        .map(PasswordResetRejected::reason).distinct().toList();
    assertTrue(reasons.contains(PasswordResetRejected.Reason.CAPACITY_EXCEEDED), reasons::toString);
    assertTrue(reasons.contains(PasswordResetRejected.Reason.THROTTLED),
        "the refused requests counted against the throttle: " + reasons);
  }

  @Test
  @DisplayName("SB23: consume() with a wrong verifier, an expired link and a spent link publishes VERIFIER_MISMATCH, EXPIRED, NOT_ISSUED")
  void consumeFailures() {
    Fixture f = new Fixture();
    f.register("alice", CredentialStatus.ACTIVE);
    f.register("bob", CredentialStatus.ACTIVE);
    f.register("carol", CredentialStatus.ACTIVE);
    PasswordResetService service = f.service(f.audit);

    SelectorVerifierToken alice = issued(service.issue("alice", TTL));
    assertInstanceOf(PasswordResetConsumeResult.Failed.class,
        service.consume(alice.selector() + ".not-the-verifier", password(NEW)));

    SelectorVerifierToken carol = issued(service.issue("carol", TTL));
    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        service.consume(carol.encode(), password(NEW)));
    assertInstanceOf(PasswordResetConsumeResult.Failed.class,
        service.consume(carol.encode(), password("Another-Password-789")));

    SelectorVerifierToken bob = issued(service.issue("bob", TTL));
    f.clock.advance(TTL.plusSeconds(1));
    assertInstanceOf(PasswordResetConsumeResult.Failed.class,
        service.consume(bob.encode(), password(NEW)));

    List<PasswordResetRejected> rejections = f.rejections();
    assertEquals(List.of(PasswordResetRejected.Reason.VERIFIER_MISMATCH,
            PasswordResetRejected.Reason.NOT_ISSUED, PasswordResetRejected.Reason.EXPIRED),
        rejections.stream().map(PasswordResetRejected::reason).toList());
    assertEquals(List.of("alice", "carol", "bob"),
        rejections.stream().map(PasswordResetRejected::subjectId).toList());
    assertEquals(List.of(alice.selector(), carol.selector(), bob.selector()),
        rejections.stream().map(PasswordResetRejected::selector).toList());
  }

  @Test
  @DisplayName("SB23: a malformed token and an unknown selector are recorded without an account")
  void consumeWithoutAccount() {
    Fixture f = new Fixture();
    PasswordResetService service = f.service(f.audit);

    service.consume("no-dot-in-here", password(NEW));
    service.consume("forged-selector.forged-verifier", password(NEW));

    List<PasswordResetRejected> rejections = f.rejections();
    assertEquals(2, rejections.size(), rejections.toString());
    assertEquals(PasswordResetRejected.Reason.MALFORMED_TOKEN, rejections.get(0).reason());
    assertEquals("", rejections.get(0).subjectId());
    assertEquals("", rejections.get(0).selector(), "nothing of an unparsable token is kept");
    assertEquals(PasswordResetRejected.Reason.UNKNOWN_SELECTOR, rejections.get(1).reason());
    assertEquals("", rejections.get(1).subjectId());
    assertEquals("forged-selector", rejections.get(1).selector());
  }

  @Test
  @DisplayName("SB23: no event carries a password, the verifier or the wire token")
  void noSecretInAnyEvent() {
    Fixture f = new Fixture();
    f.register("alice", CredentialStatus.ACTIVE);
    PasswordResetService service = f.service(f.audit);
    SelectorVerifierToken token = issued(service.issue("alice", TTL));
    String verifier = token.encode().substring(token.selector().length() + 1);
    service.consume(token.selector() + ".wrong-verifier", password(NEW));
    service.consume(token.encode(), password("short"));
    service.consume(token.encode(), password(CURRENT));
    service.consume(token.encode(), password(NEW));
    service.consume(token.encode(), password(NEW));
    service.issue("nobody", TTL);

    List<AuditEvent> events = f.audit.query(AuditQuery.all());
    assertTrue(f.rejections().size() >= 4, "the failures are audited: " + events);
    for (AuditEvent event : events) {
      String text = event.toString();
      for (String secret : List.of(CURRENT, NEW, "short", verifier, token.encode(),
          "wrong-verifier")) {
        assertFalse(text.contains(secret), "event leaks a secret: " + text);
      }
    }
  }

  @Test
  @DisplayName("SB23 (CWE-779): 1 000 requests for one unknown name within a second publish one event, the rest once the second is over")
  void floodIsBundled() {
    Fixture f = new Fixture();
    PasswordResetService service = f.service(f.audit);

    for (int i = 0; i < 1_000; i++) {
      service.issue("ghost", TTL);
    }

    PasswordResetRejected first = f.onlyRejection();
    assertEquals(PasswordResetRejected.Reason.UNKNOWN_USER, first.reason());
    assertEquals(1, first.refusals());

    f.clock.advance(Duration.ofSeconds(1));
    assertEquals(1, service.publishDueRefusalAudit());
    List<PasswordResetRejected> rejections = f.rejections();
    assertEquals(2, rejections.size(), rejections.toString());
    assertEquals(999, rejections.get(1).refusals());
    assertEquals(1_000, rejections.stream().mapToInt(PasswordResetRejected::refusals).sum(),
        "no refusal is lost");
  }

  @Test
  @DisplayName("SB23: flushRefusalAudit() publishes held-back counts before their second is over")
  void flushPublishesEverything() {
    Fixture f = new Fixture();
    PasswordResetService service = f.service(f.audit);
    service.consume("forged.one", password(NEW));
    service.consume("forged.one", password(NEW));
    service.consume("forged.one", password(NEW));

    assertEquals(1, f.rejections().size());
    assertEquals(0, service.publishDueRefusalAudit(), "the second is not over yet");
    assertEquals(1, service.flushRefusalAudit());
    assertEquals(3, f.rejections().stream().mapToInt(PasswordResetRejected::refusals).sum());
  }

  @Test
  @DisplayName("SB23: the next call a second later sweeps the held-back counts of other keys")
  void nextCallSweeps() {
    Fixture f = new Fixture();
    PasswordResetService service = f.service(f.audit);
    service.issue("ghost", TTL);
    service.issue("ghost", TTL);

    f.clock.advance(Duration.ofSeconds(2));
    service.issue("someone-else", TTL);

    List<PasswordResetRejected> rejections = f.rejections();
    assertEquals(3, rejections.size(), rejections.toString());
    assertEquals(3, rejections.stream().mapToInt(PasswordResetRejected::refusals).sum());
  }

  @Test
  @DisplayName("SB23: an audit service that throws does not break consume() and leaves a WARN line")
  void throwingAuditServiceIsLogged() {
    Fixture f = new Fixture();
    f.register("alice", CredentialStatus.ACTIVE);
    JCustosAuditService failing = (JCustosAuditService) Proxy.newProxyInstance(
        JCustosAuditService.class.getClassLoader(), new Class<?>[]{JCustosAuditService.class},
        (proxy, method, args) -> {
          if (method.getName().equals("publish")) {
            throw new IllegalStateException("audit store is down");
          }
          return method.getName().equals("query") ? List.of() : null;
        });
    PasswordResetService service = f.service(failing);

    List<Object> results = new ArrayList<>();
    String stderr = captureStdErr(() -> {
      SelectorVerifierToken token = issued(service.issue("alice", TTL));
      results.add(service.consume(token.selector() + ".wrong", password(NEW)));
      results.add(service.consume(token.encode(), password(NEW)));
    });

    assertInstanceOf(PasswordResetConsumeResult.Failed.class, results.get(0));
    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class, results.get(1));
    assertTrue(stderr.contains("credential/reset-audit-failed"), stderr);
    assertTrue(stderr.contains("PasswordResetRejected"), stderr);
    assertTrue(stderr.contains("PasswordResetCompleted"), stderr);
    assertFalse(stderr.contains(NEW), "the WARN line must not carry the password");
  }

  private static String captureStdErr(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    System.setErr(new PrintStream(buffer, true, StandardCharsets.UTF_8));
    try {
      action.run();
      return buffer.toString(StandardCharsets.UTF_8);
    } finally {
      System.setErr(original);
    }
  }
}
