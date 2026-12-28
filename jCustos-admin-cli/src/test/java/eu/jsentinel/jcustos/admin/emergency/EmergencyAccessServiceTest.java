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
package eu.jsentinel.jcustos.admin.emergency;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.EmergencyAccessIssued;
import eu.jsentinel.jcustos.audit.EmergencyAccessRejected;
import eu.jsentinel.jcustos.audit.MultiFactorAuditEvent;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.VerificationCostFloor;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAccessStore;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAttemptLimit;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukFormat;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukHasher;
import eu.jsentinel.jcustos.credential.webauthn.emergency.NonAtomicFileStores;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.types.EmergencyAccessRejectedEvent;
import eu.jsentinel.jcustos.events.integration.MultiFactorEvents;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;

import static eu.jsentinel.jcustos.admin.emergency.EmergencyTestBackend.EDITOR;
import static eu.jsentinel.jcustos.admin.emergency.EmergencyTestBackend.HOST;
import static eu.jsentinel.jcustos.admin.emergency.EmergencyTestBackend.OFFICE;
import static eu.jsentinel.jcustos.admin.emergency.EmergencyTestBackend.T0;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S12 (00.86.00; Architecture-WebAuthn 8.2): the emergency access issues a 30-minute,
 * single-use link only for an administrator with a hardware requirement, only with the right
 * PUK, under a per-host counter, and audits every issue and refusal at level Alarm. Real file
 * store, real link store, real policy, real KDF. No mocks.
 */
@DisplayName("S12 - EmergencyAccessService")
class EmergencyAccessServiceTest {

  static final TenantId TENANT = TenantId.DEFAULT;

  @TempDir
  Path data;

  EmergencyTestBackend backend;
  EmergencyAccessService service;

  EmergencyAccessServiceTest() {
  }

  @org.junit.jupiter.api.BeforeEach
  void setUp() {
    backend = new EmergencyTestBackend(data).administrator("root")
        .account("editor", Set.of(EDITOR), Set.of(EmergencyTestBackend.ADMINISTRATION))
        .account("office-clerk", Set.of(OFFICE), Set.of(new PermissionName("documents:read")));
    service = backend.service();
  }

  static <T> T success(Result<T, EmergencyAccessError> result) {
    if (result instanceof Result.Failure<T, EmergencyAccessError> failure) {
      throw new AssertionError("expected success, got " + failure.error());
    }
    return result.getOrThrow();
  }

  static <T> EmergencyAccessError failure(Result<T, EmergencyAccessError> result) {
    if (result instanceof Result.Failure<T, EmergencyAccessError> failure) {
      return failure.error();
    }
    throw new AssertionError("expected a failure, got " + result.getOrThrow());
  }

  String setUpPuk() {
    return new String(success(service.setUpPuk(TENANT)).puk().asChars());
  }

  Result<EmergencyGrant, EmergencyAccessError> issue(String account, String puk) {
    return service.issueEmergencyLink(TENANT, HOST, account, SecretValue.ofString(puk));
  }

  static String wrongPuk() {
    return new String(EmergencyPukFormat.generate(new java.security.SecureRandom()).asChars());
  }

  /** The service over other stores, policy or hashing, wired like {@link #service}. */
  EmergencyAccessService service(EmergencyAccessStore store, EnrolmentLinkStore links,
                                 SecurityKeyPolicyEvaluator policy,
                                 eu.jsentinel.jcustos.credential.password.PasswordHashingService
                                     hashing) {
    return new EmergencyAccessService(store, links, new EmergencyPukHasher(hashing),
        backend.accounts(), policy, EmergencyTestBackend.RP_ID)
        .withClock(backend.clock)
        .withAudit(backend.audit)
        .withAlarm(backend.alarm());
  }

  /** The last refusal is an UNAVAILABLE Alarm for {@code subject}, and the alarm was raised. */
  void assertUnavailableAlarm(String subject) {
    assertRefusalAlarm(EmergencyAccessRejected.Reason.UNAVAILABLE, subject);
  }

  void assertRefusalAlarm(EmergencyAccessRejected.Reason reason, String subject) {
    EmergencyAccessRejected refusal = backend.audit.of(EmergencyAccessRejected.class).getLast();
    assertEquals(reason, refusal.reason());
    assertEquals(subject, refusal.subjectId());
    assertEquals(HOST, refusal.host(), "SC066: the refusal names the host of the command");
    assertNotNull(refusal.requestedAccount(), "SC066: the refusal names the requested account");
    assertEquals(refusal, backend.alarms.getLast(), "the alarm was raised");
    assertEquals(JCustosEventSeverity.CRITICAL, MultiFactorEvents.severityOf(refusal));
    assertEquals(Optional.of(TENANT), backend.audit.tenantOf(refusal),
        "SC022: the alarm is published in the audit tenant scope of the command's tenant");
    assertTrue(backend.audit.of(EmergencyAccessIssued.class).isEmpty(), "nothing was issued");
  }

  /** The emergency store, with {@code replacePuk} and {@code findPuk} failing as told. */
  EmergencyAccessStore rotationFaults(boolean writeBeforeFailing, AtomicBoolean readBackFails) {
    AtomicBoolean replaced = new AtomicBoolean();
    return FaultInjection.intercept(EmergencyAccessStore.class, backend.store,
        (method, args, proceed) -> switch (method.getName()) {
          case "replacePuk" -> {
            if (writeBeforeFailing) {
              proceed.call();
            }
            replaced.set(true);
            throw new IllegalStateException("store failed while writing");
          }
          case "findPuk" -> {
            if (replaced.get() && readBackFails.get()) {
              throw new IllegalStateException("store failed while reading");
            }
            yield proceed.call();
          }
          default -> proceed.call();
        });
  }

  /** An enrolment-link store whose storage is down. */
  @SuppressWarnings("unchecked")
  EnrolmentLinkStore linksDown() {
    SingleUseTokenStore<EnrolmentLinkRecord> down = FaultInjection.intercept(
        SingleUseTokenStore.class, new InMemorySingleUseTokenStore<EnrolmentLinkRecord>(),
        (method, args, proceed) -> {
          if (method.getName().equals("issueReplacingOpen")) {
            throw new IllegalStateException("link store down");
          }
          return proceed.call();
        });
    return new EnrolmentLinkStore(EnrolmentLinkStore.service(down, new TokenDigestService(),
        backend.clock));
  }

  @Nested
  @DisplayName("set-up")
  class SetUp {

    @Test
    @DisplayName("the first PUK is generated once; a second set-up is refused")
    void once() {
      IssuedPuk first = success(service.setUpPuk(TENANT));
      assertEquals(1, first.generation());
      assertEquals(T0, first.issuedAt());
      assertTrue(first.toString().contains("puk=***"));
      assertFalse(first.toString().contains(new String(first.puk().asChars())));
      assertInstanceOf(EmergencyAccessError.PukAlreadySet.class,
          failure(service.setUpPuk(TENANT)));
      assertEquals(1, backend.store.findPuk(TENANT).orElseThrow().generation());
    }

    @Test
    @DisplayName("RF13: the directory cannot be forced after the first PUK was written: the PUK is handed out and works")
    void directorySyncFailsAfterInstall() {
      EmergencyAccessStore nonDurable = NonAtomicFileStores.failingDirectorySync(
          backend.store.file(), content -> true);

      IssuedPuk first = success(service(nonDurable, backend.links, backend.policy,
          backend.pukHashing()).setUpPuk(TENANT));

      assertEquals(1, first.generation());
      assertEquals(1, backend.store.findPuk(TENANT).orElseThrow().generation());
      assertInstanceOf(EmergencyAccessError.PukAlreadySet.class,
          failure(service.setUpPuk(TENANT)));
      assertTrue(issue("root", new String(first.puk().asChars())).isSuccess(),
          "the PUK handed out is the one in effect");
    }

    @Test
    @DisplayName("RF13: a file system without atomic moves: UNAVAILABLE, no PUK stored, a later set-up works")
    void installWithoutAtomicMove() {
      EmergencyAccessStore nonAtomic = NonAtomicFileStores.refusingAtomicMoves(
          backend.store.file(), content -> true);

      assertInstanceOf(EmergencyAccessError.Unavailable.class, failure(
          service(nonAtomic, backend.links, backend.policy, backend.pukHashing())
              .setUpPuk(TENANT)));

      assertTrue(backend.store.findPuk(TENANT).isEmpty(), "no PUK nobody knows");
      assertTrue(issue("root", setUpPuk()).isSuccess());
    }
  }

  @Nested
  @DisplayName("issue")
  class Issue {

    @Test
    @DisplayName("the right PUK gives a 30-minute EMERGENCY link and the next PUK")
    void grant() {
      String puk = setUpPuk();

      EmergencyGrant grant = success(issue("root", puk));

      assertEquals(SubjectId.of("root"), grant.subject());
      assertEquals(T0.plus(Duration.ofMinutes(30)), grant.expiresAt());
      assertEquals(Duration.ofMinutes(30), EmergencyAccessService.MAX_LINK_TTL);
      EnrolmentLinkRecord link = backend.links.openFor(TENANT, SubjectId.of("root")).getFirst();
      assertEquals(EnrolmentLinkPurpose.EMERGENCY, link.reason());
      assertTrue(link.issuedBy().isEmpty(), "issued on the host, by no account");
      assertEquals(grant.selector(), link.lookupKey());
      assertEquals(2, grant.nextPuk().generation());
      assertFalse(grant.toString().contains(new String(grant.linkToken().asChars())));
      assertFalse(grant.toString().contains(new String(grant.nextPuk().puk().asChars())));

      EmergencyAccessIssued issued = backend.audit.of(EmergencyAccessIssued.class).getFirst();
      assertEquals("root", issued.subjectId());
      assertEquals(grant.selector(), issued.selector());
      assertEquals(grant.expiresAt(), issued.expiresAt());
      assertEquals(HOST, issued.host());
      assertEquals(Optional.of(TENANT), backend.audit.tenantOf(issued),
          "SC022: published in the audit tenant scope of the command's tenant");
      assertEquals(List.of(issued), List.copyOf(backend.alarms));
    }

    @Test
    @DisplayName("the PUK is single use: the old one is refused, its successor works")
    void rotation() {
      String puk = setUpPuk();
      EmergencyGrant grant = success(issue("root", puk));
      String next = new String(grant.nextPuk().puk().asChars());

      assertInstanceOf(EmergencyAccessError.PukRejected.class, failure(issue("root", puk)));
      assertEquals(EmergencyAccessRejected.Reason.PUK_INVALID,
          backend.audit.of(EmergencyAccessRejected.class).getLast().reason());
      assertEquals(3, success(issue("root", next)).nextPuk().generation());
    }

    @Test
    @DisplayName("a link longer than 30 minutes cannot be configured")
    void linkTtlBounded() {
      assertThrows(IllegalArgumentException.class,
          () -> service.withLinkTtl(Duration.ofMinutes(31)));
      assertThrows(IllegalArgumentException.class, () -> service.withLinkTtl(Duration.ZERO));
      assertEquals(Duration.ofMinutes(10), service.withLinkTtl(Duration.ofMinutes(10)).linkTtl());
    }

    @Test
    @DisplayName("of 16 concurrent commands with the same PUK exactly one obtains a link")
    void concurrentUse() throws Exception {
      String puk = setUpPuk();
      EmergencyAccessService generous = service.withAttemptLimit(
          new EmergencyAttemptLimit(100, Duration.ofHours(1), 100, Duration.ofHours(1)));
      int threads = 16;
      ExecutorService pool = Executors.newFixedThreadPool(threads);
      CountDownLatch start = new CountDownLatch(1);
      List<Future<Result<EmergencyGrant, EmergencyAccessError>>> futures = new ArrayList<>();
      try {
        for (int i = 0; i < threads; i++) {
          futures.add(pool.submit(() -> {
            start.await();
            return generous.issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk));
          }));
        }
        start.countDown();
        int granted = 0;
        for (Future<Result<EmergencyGrant, EmergencyAccessError>> future : futures) {
          Result<EmergencyGrant, EmergencyAccessError> result = future.get();
          if (result.isSuccess()) {
            granted++;
          } else {
            assertInstanceOf(EmergencyAccessError.PukRejected.class, failure(result));
          }
        }
        assertEquals(1, granted);
      } finally {
        pool.shutdownNow();
      }
      assertEquals(1, backend.links.openFor(TENANT, SubjectId.of("root")).size(),
          "the link of the winner stays open");
      assertEquals(2, backend.store.findPuk(TENANT).orElseThrow().generation());
      assertEquals(1, backend.audit.of(EmergencyAccessIssued.class).size());
    }
  }

  @Nested
  @DisplayName("only an administrator with a hardware requirement")
  class Eligibility {

    @Test
    @DisplayName("an administrator without a hardware requirement, an account without the "
        + "permission and an unknown account are refused; the PUK stays valid")
    void notEligible() {
      String puk = setUpPuk();
      for (String account : List.of("editor", "office-clerk", "nobody")) {
        assertInstanceOf(EmergencyAccessError.NotEligible.class, failure(issue(account, puk)),
            account);
        // three attempts per hour: move on so that the counter does not decide
        backend.clock.advance(Duration.ofMinutes(21));
      }
      List<EmergencyAccessRejected> refusals = backend.audit.of(EmergencyAccessRejected.class);
      assertEquals(List.of(EmergencyAccessRejected.Reason.NOT_ELIGIBLE,
          EmergencyAccessRejected.Reason.NOT_ELIGIBLE, EmergencyAccessRejected.Reason.NOT_ELIGIBLE),
          refusals.stream().map(EmergencyAccessRejected::reason).toList());
      assertEquals("editor", refusals.get(0).subjectId());
      assertNull(refusals.get(2).subjectId(), "an unknown account has no subject");
      assertTrue(backend.links.openFor(TENANT, SubjectId.of("editor")).isEmpty());
      assertEquals(1, backend.store.findPuk(TENANT).orElseThrow().generation(),
          "the PUK was not used up");
      backend.clock.advance(Duration.ofHours(1));
      assertTrue(issue("root", puk).isSuccess());
    }

    @Test
    @DisplayName("another administration permission can be configured")
    void otherPermission() {
      String puk = setUpPuk();
      EmergencyAccessService strict = service.withAdminPermission(new PermissionName("admin:all"));
      assertInstanceOf(EmergencyAccessError.NotEligible.class, failure(
          strict.issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk))));
    }

    @Test
    @DisplayName("a user store that cannot answer fails closed, audited as an Alarm")
    void lookupFailure() {
      String puk = setUpPuk();
      EmergencyAccessService broken = new EmergencyAccessService(backend.store, backend.links,
          new EmergencyPukHasher(backend.pukHashing()),
          (tenant, name) -> Result.failure("user store offline"), backend.policy,
          EmergencyTestBackend.RP_ID).withClock(backend.clock).withAudit(backend.audit)
          .withAlarm(backend.alarm());
      assertInstanceOf(EmergencyAccessError.Unavailable.class, failure(
          broken.issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk))));
      assertTrue(backend.links.openFor(TENANT, SubjectId.of("root")).isEmpty());
      assertUnavailableAlarm(null);
      assertEquals(1, backend.store.findPuk(TENANT).orElseThrow().generation(),
          "the PUK stays valid");
    }

    @Test
    @DisplayName("a security-key policy that throws fails closed, audited as an Alarm")
    void policyFailure() {
      String puk = setUpPuk();
      SecurityKeyPolicyEvaluator throwing = FaultInjection.intercept(
          SecurityKeyPolicyEvaluator.class, backend.policy, (method, args, proceed) -> {
            throw new IllegalStateException("policy store offline");
          });
      EmergencyAccessService broken = service(backend.store, backend.links, throwing,
          backend.pukHashing());
      assertInstanceOf(EmergencyAccessError.Unavailable.class, failure(
          broken.issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk))));
      assertUnavailableAlarm("root");
    }
  }

  @Nested
  @DisplayName("SC066 - every refusal of the host command names the host and the requested account")
  class RefusalAttribution {

    /** The last refusal, its alarm and its bus event name host and requested account. */
    EmergencyAccessRejected assertAttributed(EmergencyAccessRejected.Reason reason,
                                             String requested, String subject) {
      EmergencyAccessRejected refusal = backend.audit.of(EmergencyAccessRejected.class).getLast();
      assertEquals(reason, refusal.reason());
      assertEquals(HOST, refusal.host());
      assertEquals(requested, refusal.requestedAccount());
      assertEquals(subject, refusal.subjectId(), "subjectId names a resolved account only");
      assertEquals(HOST, refusal.auditFields().get("host"));
      assertEquals(requested, refusal.auditFields().get("requestedAccount"));
      assertEquals(refusal, backend.alarms.getLast(), "the alarm carries the same record");
      EmergencyAccessRejectedEvent event = assertInstanceOf(EmergencyAccessRejectedEvent.class,
          MultiFactorEvents.from(refusal, TENANT));
      assertEquals(HOST, event.host());
      assertEquals(requested, event.requestedAccount());
      assertEquals(subject == null ? "unknown" : subject, event.metadata().subjectId().value(),
          "the requested name never becomes the subject of the event");
      return refusal;
    }

    @Test
    @DisplayName("a misread PUK, a wrong PUK and the throttled fourth attempt")
    void beforeTheAccountIsResolved() {
      setUpPuk();
      assertInstanceOf(EmergencyAccessError.Malformed.class, failure(issue("alice", "nonsense")));
      assertAttributed(EmergencyAccessRejected.Reason.MALFORMED, "alice", null);
      for (int i = 0; i < 3; i++) {
        assertInstanceOf(EmergencyAccessError.PukRejected.class,
            failure(issue("alice", wrongPuk())));
        assertAttributed(EmergencyAccessRejected.Reason.PUK_INVALID, "alice", null);
      }
      assertInstanceOf(EmergencyAccessError.Throttled.class,
          failure(issue("alice", wrongPuk())));
      assertAttributed(EmergencyAccessRejected.Reason.THROTTLED, "alice", null);
    }

    @Test
    @DisplayName("the right PUK for an account nobody has: NOT_ELIGIBLE, the name only as a claim")
    void unknownAccount() {
      String puk = setUpPuk();
      assertInstanceOf(EmergencyAccessError.NotEligible.class, failure(issue("nobody", puk)));
      assertAttributed(EmergencyAccessRejected.Reason.NOT_ELIGIBLE, "nobody", null);
    }

    @Test
    @DisplayName("a user store that throws: UNAVAILABLE with host and requested account")
    void lookupThrows() {
      String puk = setUpPuk();
      EmergencyAccountLookup throwing = FaultInjection.intercept(EmergencyAccountLookup.class,
          backend.accounts(), (method, args, proceed) -> {
            throw new IllegalStateException("user store offline");
          });
      EmergencyAccessService broken = new EmergencyAccessService(backend.store, backend.links,
          new EmergencyPukHasher(backend.pukHashing()), throwing, backend.policy,
          EmergencyTestBackend.RP_ID).withClock(backend.clock).withAudit(backend.audit)
          .withAlarm(backend.alarm());
      assertInstanceOf(EmergencyAccessError.Unavailable.class, failure(
          broken.issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk))));
      assertAttributed(EmergencyAccessRejected.Reason.UNAVAILABLE, "root", null);
    }

    @Test
    @DisplayName("a refusal after the resolution names the resolved account as well")
    void afterTheAccountIsResolved() {
      String puk = setUpPuk();
      assertInstanceOf(EmergencyAccessError.NotEligible.class,
          failure(issue("office-clerk", puk)));
      assertAttributed(EmergencyAccessRejected.Reason.NOT_ELIGIBLE, "office-clerk",
          "office-clerk");
    }

    @Test
    @DisplayName("a PUK typed into --account is recorded as <puk-shaped>, with or without a typo,"
        + " and reaches neither audit, event nor log")
    void pukShapedAccountName() {
      String puk = setUpPuk();
      String canonical = puk.replace("-", "");
      String prefix = canonical.substring(0, canonical.length() - 1);
      String typo = prefix + (canonical.endsWith("A") ? "B" : "A");
      PrintStream original = System.err;
      ByteArrayOutputStream log = new ByteArrayOutputStream();
      try {
        // simplelogger.properties of the tests looks System.err up at each write
        System.setErr(new PrintStream(log, true, StandardCharsets.UTF_8));
        for (String typed : List.of(puk, canonical, typo)) {
          backend.clock.advance(Duration.ofMinutes(21));
          assertInstanceOf(EmergencyAccessError.NotEligible.class, failure(issue(typed, puk)),
              typed);
          EmergencyAccessRejected refusal = assertAttributed(
              EmergencyAccessRejected.Reason.NOT_ELIGIBLE,
              EmergencyAccessService.PUK_SHAPED_ACCOUNT, null);
          String rendered = refusal + " " + refusal.auditFields() + " "
              + MultiFactorEvents.from(refusal, TENANT);
          assertFalse(rendered.contains(puk) || rendered.contains(canonical)
              || rendered.contains(prefix), rendered);
        }
      } finally {
        System.setErr(original);
      }
      String logged = log.toString(StandardCharsets.UTF_8);
      assertTrue(logged.contains("emergency/not-eligible: no account '"
          + EmergencyAccessService.PUK_SHAPED_ACCOUNT + "'"), logged);
      assertTrue(logged.contains("emergency/access-rejected"), logged);
      // the NOT_ELIGIBLE refusal leaves the PUK valid: none of its spellings may reach the log
      for (String secret : List.of(puk, canonical, typo, prefix)) {
        assertFalse(logged.contains(secret), "a spelling of the PUK reached the log");
      }
    }

    @Test
    @DisplayName("control characters and length of the requested account are bounded")
    void requestedAccountIsScrubbed() {
      setUpPuk();
      String name = "alice\u202e" + "x".repeat(250);
      assertInstanceOf(EmergencyAccessError.PukRejected.class, failure(issue(name, wrongPuk())));
      EmergencyAccessRejected refusal =
          backend.audit.of(EmergencyAccessRejected.class).getLast();
      assertEquals(128, refusal.requestedAccount().length());
      assertFalse(refusal.requestedAccount().contains("\u202e"), refusal.requestedAccount());
    }
  }

  @Nested
  @DisplayName("counter")
  class Counter {

    @Test
    @DisplayName("three attempts per hour and host; the fourth is refused even with the right PUK")
    void window() {
      String puk = setUpPuk();
      for (int i = 0; i < 3; i++) {
        assertInstanceOf(EmergencyAccessError.PukRejected.class,
            failure(issue("root", wrongPuk())));
      }
      EmergencyAccessError.Throttled throttled = assertInstanceOf(
          EmergencyAccessError.Throttled.class, failure(issue("root", puk)));
      assertFalse(throttled.lockedOut());
      assertEquals(T0.plus(Duration.ofHours(1)), throttled.retryAt());
      assertEquals(EmergencyAccessRejected.Reason.THROTTLED,
          backend.audit.of(EmergencyAccessRejected.class).getLast().reason());
      assertTrue(success(service.issueEmergencyLink(TENANT, "host-b", "root",
          SecretValue.ofString(puk))).nextPuk().generation() > 1, "another host counts apart");
    }

    @Test
    @DisplayName("five wrong PUKs in a row lock the host out for 24 hours")
    void lockout() {
      String puk = setUpPuk();
      for (int i = 0; i < 5; i++) {
        assertInstanceOf(EmergencyAccessError.PukRejected.class,
            failure(issue("root", wrongPuk())));
        backend.clock.advance(Duration.ofMinutes(30));
      }
      EmergencyAccessError.Throttled locked = assertInstanceOf(
          EmergencyAccessError.Throttled.class, failure(issue("root", puk)));
      assertTrue(locked.lockedOut());
      backend.clock.advance(Duration.ofHours(24));
      assertTrue(issue("root", puk).isSuccess());
    }

    @Test
    @DisplayName("a misread PUK is refused before it is counted or checked")
    void malformedNotCounted() {
      setUpPuk();
      int kdfRuns = backend.kdf.leases.get();
      String misread = wrongPuk().replace('-', ' ') + "X";
      EmergencyAccessError.Malformed malformed = assertInstanceOf(
          EmergencyAccessError.Malformed.class, failure(issue("root", misread)));
      assertEquals(EmergencyPukFormat.Malformation.WRONG_LENGTH, malformed.malformation());
      assertTrue(backend.store.counter(TENANT, HOST).isEmpty());
      assertEquals(kdfRuns, backend.kdf.leases.get());
      assertEquals(EmergencyAccessRejected.Reason.MALFORMED,
          backend.audit.of(EmergencyAccessRejected.class).getLast().reason());
    }

    @Test
    @DisplayName("without a PUK set up an attempt is counted and costs one dummy KDF run")
    void noPuk() {
      int kdfRuns = backend.kdf.leases.get();
      assertInstanceOf(EmergencyAccessError.NoPuk.class, failure(issue("root", wrongPuk())));
      assertEquals(kdfRuns + 1, backend.kdf.leases.get());
      assertEquals(1, backend.store.counter(TENANT, HOST).orElseThrow().attemptsInWindow());
    }
  }

  @Nested
  @DisplayName("alarm audit")
  class AlarmAudit {

    @Test
    @DisplayName("issue and refusals become CRITICAL events and raise the alarm; none carries a secret")
    void critical() {
      String puk = setUpPuk();
      issue("root", wrongPuk());
      EmergencyGrant grant = success(issue("root", puk));
      String token = new String(grant.linkToken().asChars());
      String next = new String(grant.nextPuk().puk().asChars());

      List<MultiFactorAuditEvent> alarmed = List.copyOf(backend.alarms);
      assertEquals(2, alarmed.size());
      for (MultiFactorAuditEvent event : alarmed) {
        assertEquals(JCustosEventSeverity.CRITICAL, MultiFactorEvents.severityOf(event));
        assertEquals(JCustosEventSeverity.CRITICAL,
            MultiFactorEvents.from(event, TENANT).metadata().severity());
        String fields = event.auditFields().toString() + event;
        for (String secret : List.of(puk, puk.replace("-", ""), token, next)) {
          assertFalse(fields.contains(secret), "no secret in " + event.getClass().getSimpleName());
        }
      }
    }

    @Test
    @DisplayName("a failing alarm or audit sink does not change the outcome")
    void failingAlarm() {
      String puk = setUpPuk();
      EmergencyAccessService noisy = service
          .withAlarm((tenant, record) -> {
            throw new IllegalStateException("pager down");
          })
          .withAudit(new EmergencyTestBackend.RecordingAudit() {
            @Override
            public void publish(eu.jsentinel.jcustos.audit.AuditEvent event) {
              throw new IllegalStateException("sink down");
            }
          });
      assertTrue(noisy.issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk))
          .isSuccess());
    }
  }

  @Nested
  @DisplayName("outcomes after the PUK matched: audited as Alarm, no PUK lost")
  class AfterThePuk {

    @Test
    @DisplayName("a link store that fails after the rotation: LINK_FAILED Alarm, the new PUK works")
    void linkFailed() {
      String puk = setUpPuk();
      EmergencyAccessService broken = service(backend.store, linksDown(), backend.policy,
          backend.pukHashing());

      EmergencyAccessError.LinkFailed failed = assertInstanceOf(
          EmergencyAccessError.LinkFailed.class, failure(
              broken.issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk))));

      assertEquals(2, failed.nextPuk().generation());
      assertEquals(2, backend.store.findPuk(TENANT).orElseThrow().generation());
      assertRefusalAlarm(EmergencyAccessRejected.Reason.LINK_FAILED, "root");
      assertFalse(failed.toString().contains(new String(failed.nextPuk().puk().asChars())));
      assertInstanceOf(EmergencyAccessError.PukRejected.class, failure(issue("root", puk)));
      assertTrue(issue("root", new String(failed.nextPuk().puk().asChars())).isSuccess());
    }

    @Test
    @DisplayName("a rotation of unknown outcome that was written: the candidate PUK is shown and works")
    void uncertainWritten() {
      String puk = setUpPuk();
      EmergencyAccessService broken = service(rotationFaults(true, new AtomicBoolean(true)),
          backend.links, backend.policy, backend.pukHashing());

      EmergencyAccessError.PukUncertain uncertain = assertInstanceOf(
          EmergencyAccessError.PukUncertain.class, failure(
              broken.issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk))));

      assertEquals("emergency/puk-uncertain", uncertain.code());
      assertEquals(2, uncertain.candidatePuk().generation());
      assertRefusalAlarm(EmergencyAccessRejected.Reason.PUK_UNCERTAIN, "root");
      assertTrue(backend.links.openFor(TENANT, SubjectId.of("root")).isEmpty(), "no link");
      String candidate = new String(uncertain.candidatePuk().puk().asChars());
      assertFalse(uncertain.toString().contains(candidate));
      assertInstanceOf(EmergencyAccessError.PukRejected.class, failure(issue("root", puk)));
      assertTrue(issue("root", candidate).isSuccess(), "the candidate was in effect");
    }

    @Test
    @DisplayName("a rotation of unknown outcome that was not written: the old PUK still works")
    void uncertainNotWritten() {
      String puk = setUpPuk();
      EmergencyAccessService broken = service(rotationFaults(false, new AtomicBoolean(true)),
          backend.links, backend.policy, backend.pukHashing());

      EmergencyAccessError.PukUncertain uncertain = assertInstanceOf(
          EmergencyAccessError.PukUncertain.class, failure(
              broken.issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk))));

      String candidate = new String(uncertain.candidatePuk().puk().asChars());
      assertInstanceOf(EmergencyAccessError.PukRejected.class, failure(issue("root", candidate)));
      backend.clock.advance(Duration.ofHours(1));
      assertTrue(issue("root", puk).isSuccess(), "exactly one of the two is in effect");
    }

    @Test
    @DisplayName("a rotation that failed for certain: UNAVAILABLE Alarm, the old PUK still works")
    void rotationFailed() {
      String puk = setUpPuk();
      EmergencyAccessService broken = service(rotationFaults(false, new AtomicBoolean(false)),
          backend.links, backend.policy, backend.pukHashing());

      assertInstanceOf(EmergencyAccessError.Unavailable.class, failure(
          broken.issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk))));

      assertUnavailableAlarm("root");
      assertEquals(1, backend.store.findPuk(TENANT).orElseThrow().generation());
      assertTrue(issue("root", puk).isSuccess());
    }

    @Test
    @DisplayName("RF13: a store that throws after writing the rotation reads it back, but issues no link on it: PUK_UNCERTAIN")
    void rotationWrittenAndReadBack() {
      String puk = setUpPuk();
      EmergencyAccessService flaky = service(rotationFaults(true, new AtomicBoolean(false)),
          backend.links, backend.policy, backend.pukHashing());

      EmergencyAccessError.PukUncertain uncertain = assertInstanceOf(
          EmergencyAccessError.PukUncertain.class, failure(
              flaky.issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk))));

      assertEquals(2, uncertain.candidatePuk().generation());
      assertTrue(uncertain.detail().contains("not known to be durable"), uncertain.detail());
      assertRefusalAlarm(EmergencyAccessRejected.Reason.PUK_UNCERTAIN, "root");
      assertTrue(backend.links.openFor(TENANT, SubjectId.of("root")).isEmpty(), "no link");
      assertEquals(2, backend.store.findPuk(TENANT).orElseThrow().generation());
      assertTrue(issue("root", new String(uncertain.candidatePuk().puk().asChars())).isSuccess(),
          "the candidate reads back and is in effect");
    }

    @Test
    @DisplayName("RF13: the directory cannot be forced after the rotation: PUK_UNCERTAIN Alarm, no link, the candidate is shown")
    void rotationDirectorySyncFails() {
      String puk = setUpPuk();
      EmergencyAccessStore nonDurable = NonAtomicFileStores.failingDirectorySync(
          backend.store.file(), content -> content.contains(".generation=2"));

      EmergencyAccessError.PukUncertain uncertain = assertInstanceOf(
          EmergencyAccessError.PukUncertain.class, failure(
              service(nonDurable, backend.links, backend.policy, backend.pukHashing())
                  .issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk))));

      assertEquals(2, uncertain.candidatePuk().generation());
      assertRefusalAlarm(EmergencyAccessRejected.Reason.PUK_UNCERTAIN, "root");
      assertTrue(backend.links.openFor(TENANT, SubjectId.of("root")).isEmpty(),
          "no link on a rotation a crash could undo");
      assertEquals(2, backend.store.findPuk(TENANT).orElseThrow().generation(),
          "the file was replaced before the directory sync failed");
      assertInstanceOf(EmergencyAccessError.PukRejected.class, failure(issue("root", puk)));
      assertTrue(issue("root", new String(uncertain.candidatePuk().puk().asChars())).isSuccess(),
          "the candidate is in effect while the replaced file stands");
    }

    @Test
    @DisplayName("RF13: a file system that refuses the atomic move of the rotation: UNAVAILABLE Alarm, no link, the old PUK still works")
    void rotationRefusedWithoutAtomicMove() {
      String puk = setUpPuk();
      EmergencyAccessStore nonAtomic = NonAtomicFileStores.refusingAtomicMoves(
          backend.store.file(), content -> content.contains(".generation=2"));

      assertInstanceOf(EmergencyAccessError.Unavailable.class, failure(
          service(nonAtomic, backend.links, backend.policy, backend.pukHashing())
              .issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk))));

      assertUnavailableAlarm("root");
      assertTrue(backend.links.openFor(TENANT, SubjectId.of("root")).isEmpty(), "no link");
      assertEquals(1, backend.store.findPuk(TENANT).orElseThrow().generation(),
          "the rotation was not written non-atomically");
      assertTrue(issue("root", puk).isSuccess(), "the old PUK is still in effect");
    }

    @Test
    @DisplayName("RF13: a file system without atomic moves at all: UNAVAILABLE Alarm before the PUK is checked")
    void storeWithoutAtomicMove() {
      String puk = setUpPuk();
      int kdfRuns = backend.kdf.leases.get();
      EmergencyAccessStore nonAtomic = NonAtomicFileStores.refusingAtomicMoves(
          backend.store.file(), content -> true);

      assertInstanceOf(EmergencyAccessError.Unavailable.class, failure(
          service(nonAtomic, backend.links, backend.policy, backend.pukHashing())
              .issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk))));

      assertUnavailableAlarm(null);
      assertEquals(kdfRuns, backend.kdf.leases.get(), "the PUK was not checked");
      assertTrue(backend.links.openFor(TENANT, SubjectId.of("root")).isEmpty(), "no link");
      assertEquals(1, backend.store.findPuk(TENANT).orElseThrow().generation());
    }

    @Test
    @DisplayName("a counter store that fails: UNAVAILABLE Alarm before the PUK is checked")
    void counterFailure() {
      String puk = setUpPuk();
      int kdfRuns = backend.kdf.leases.get();
      EmergencyAccessStore broken = FaultInjection.intercept(EmergencyAccessStore.class,
          backend.store, (method, args, proceed) -> {
            if (method.getName().equals("admitAttempt")) {
              throw new IllegalStateException("counter store down");
            }
            return proceed.call();
          });

      assertInstanceOf(EmergencyAccessError.Unavailable.class, failure(
          service(broken, backend.links, backend.policy, backend.pukHashing())
              .issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk))));

      assertUnavailableAlarm(null);
      assertEquals(kdfRuns, backend.kdf.leases.get(), "the PUK was not checked");
    }

    @Test
    @DisplayName("a KDF run shed by the limiter: UNAVAILABLE Alarm, the PUK stays valid")
    void kdfShed() {
      String puk = setUpPuk();
      AtomicBoolean shedding = new AtomicBoolean(true);
      KdfExecutionLimiter limiter = () -> shedding.get() ? Optional.empty()
          : Optional.of(() -> { });
      var hashing = PasswordHashingServices.defaults(EmergencyTestBackend.fastPolicy(), limiter,
          NoOpPepperService.INSTANCE, VerificationCostFloor.of(Duration.ofMillis(1)));

      assertInstanceOf(EmergencyAccessError.Unavailable.class, failure(
          service(backend.store, backend.links, backend.policy, hashing)
              .issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk))));

      assertUnavailableAlarm(null);
      assertTrue(issue("root", puk).isSuccess());
    }

    @Test
    @DisplayName("an account lookup answering null fails closed, audited as an Alarm")
    void lookupAnswersNull() {
      String puk = setUpPuk();
      EmergencyAccessService broken = new EmergencyAccessService(backend.store, backend.links,
          new EmergencyPukHasher(backend.pukHashing()), (tenant, name) -> null, backend.policy,
          EmergencyTestBackend.RP_ID).withClock(backend.clock).withAudit(backend.audit)
          .withAlarm(backend.alarm());
      assertInstanceOf(EmergencyAccessError.Unavailable.class, failure(
          broken.issueEmergencyLink(TENANT, HOST, "root", SecretValue.ofString(puk))));
      assertUnavailableAlarm(null);
    }
  }
}
