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
package eu.jsentinel.jcustos.credential.abuse;

import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S3 (Architecture 6.6 of 00.86.00, TOTP concept A.5): the attempt types of the WebAuthn and
 * second-factor paths - their counting semantics, their default limits and their independence
 * from the login counters. Real {@link InMemoryAbuseDetectionService}; no mocks.
 */
@DisplayName("S3 - AbuseAttemptType: WebAuthn ceremonies, recovery codes and TOTP")
class AbuseAttemptTypeSecondFactorTest {

  private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");
  private static final String ADDRESS = "203.0.113.9";

  private static AbuseAttemptContext attempt(AbuseAttemptType type, String username,
                                             String address) {
    return new AbuseAttemptContext(type, Optional.ofNullable(username),
        Optional.ofNullable(address), TenantId.DEFAULT, T0);
  }

  private static InMemoryAbuseDetectionService service() {
    return new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(),
        NoopJCustosAuditService.INSTANCE);
  }

  @Test
  @DisplayName("ceremony starts and registrations are volume counters, the others failure counters")
  void countingSemantics() {
    assertTrue(InMemoryAbuseDetectionService.countsEveryAttempt(
        AbuseAttemptType.WEBAUTHN_CEREMONY_START, AbuseDimension.USERNAME));
    assertTrue(InMemoryAbuseDetectionService.countsEveryAttempt(
        AbuseAttemptType.WEBAUTHN_REGISTRATION, AbuseDimension.USERNAME));
    assertTrue(InMemoryAbuseDetectionService.countsEveryAttempt(
        AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START, AbuseDimension.USERNAME),
        "WA-CAP: the passwordless start is a volume counter on every dimension");
    for (AbuseAttemptType failureCounted : List.of(AbuseAttemptType.WEBAUTHN_ASSERTION,
        AbuseAttemptType.RECOVERY_CODE, AbuseAttemptType.TOTP_VERIFICATION,
        AbuseAttemptType.LOGIN)) {
      assertFalse(InMemoryAbuseDetectionService.countsEveryAttempt(failureCounted,
          AbuseDimension.USERNAME), failureCounted.name());
      assertTrue(InMemoryAbuseDetectionService.countsEveryAttempt(failureCounted,
          AbuseDimension.CLIENT_ADDRESS), failureCounted.name());
    }
  }

  @Test
  @DisplayName("RF11: limitWindow names the window of the configured limit; the interface default knows none")
  void limitWindow() {
    InMemoryAbuseDetectionService service = service();
    assertEquals(Optional.of(Duration.ofMinutes(15)), service.limitWindow(
        AbuseAttemptType.WEBAUTHN_ASSERTION, AbuseDimension.USERNAME));
    assertEquals(Optional.of(Duration.ofHours(1)), service.limitWindow(
        AbuseAttemptType.WEBAUTHN_REGISTRATION, AbuseDimension.CLIENT_ADDRESS));
    assertEquals(Optional.empty(), service.limitWindow(
        AbuseAttemptType.WEBAUTHN_REGISTRATION, AbuseDimension.GLOBAL), "no limit, no window");

    AbuseDetectionService older = new AbuseDetectionService() {
      @Override
      public AbuseDecision evaluate(AbuseAttemptContext context) {
        return service.evaluate(context);
      }

      @Override
      public void recordOutcome(AbuseAttemptContext context, AttemptOutcome outcome) {
        service.recordOutcome(context, outcome);
      }
    };
    assertEquals(Optional.empty(), older.limitWindow(
        AbuseAttemptType.WEBAUTHN_ASSERTION, AbuseDimension.USERNAME));
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(value = AbuseAttemptType.class, names = {"WEBAUTHN_CEREMONY_START",
      "WEBAUTHN_PASSWORDLESS_START", "WEBAUTHN_ASSERTION", "WEBAUTHN_REGISTRATION", "RECOVERY_CODE", "TOTP_VERIFICATION"})
  @DisplayName("every new attempt type has a default limit per client address")
  void defaultsLimitEveryNewTypePerAddress(AbuseAttemptType type) {
    AbuseLimitsPolicy.Limit address = AbuseLimitsPolicy.defaults()
        .limit(type, AbuseDimension.CLIENT_ADDRESS).orElseThrow();
    assertEquals(Duration.ofHours(1), address.window());
    assertEquals(30, address.delayAt());
    assertEquals(120, address.blockAt());
  }

  @Test
  @DisplayName("default limits: second factors like LOGIN per user, ceremony starts globally")
  void defaultLimits() {
    AbuseLimitsPolicy defaults = AbuseLimitsPolicy.defaults();
    AbuseLimitsPolicy.Limit login = defaults.limit(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME)
        .orElseThrow();
    for (AbuseAttemptType type : List.of(AbuseAttemptType.WEBAUTHN_ASSERTION,
        AbuseAttemptType.RECOVERY_CODE, AbuseAttemptType.TOTP_VERIFICATION)) {
      assertEquals(login, defaults.limit(type, AbuseDimension.USERNAME).orElseThrow(), type.name());
    }
    AbuseLimitsPolicy.Limit global = defaults.limit(AbuseAttemptType.WEBAUTHN_CEREMONY_START,
        AbuseDimension.GLOBAL).orElseThrow();
    assertEquals(Duration.ofMinutes(1), global.window());
    assertEquals(750, global.delayAt(), "WA-CAP-D1: sized to the budget of known accounts");
    assertEquals(3_000, global.blockAt());
    assertEquals(Duration.ofMinutes(1), global.blockLen());
    AbuseLimitsPolicy.Limit passwordless = defaults.limit(
        AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START, AbuseDimension.GLOBAL).orElseThrow();
    assertEquals(Duration.ofMinutes(1), passwordless.window());
    assertEquals(500, passwordless.delayAt(), "WA-CAP: sized to the passwordless budget");
    assertEquals(2_000, passwordless.blockAt());
    assertEquals(Duration.ofMinutes(1), passwordless.blockLen());
    assertTrue(defaults.limit(AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START,
        AbuseDimension.USERNAME).isEmpty(), "a passwordless start names no account");
    AbuseLimitsPolicy.Limit registration = defaults.limit(
        AbuseAttemptType.WEBAUTHN_REGISTRATION, AbuseDimension.USERNAME).orElseThrow();
    assertEquals(10, registration.delayAt());
    assertEquals(20, registration.blockAt());
    assertTrue(defaults.limit(AbuseAttemptType.WEBAUTHN_CEREMONY_START, AbuseDimension.USERNAME)
        .isEmpty(), "a passwordless start names no account");
  }

  @Test
  @DisplayName("the defaults of the older attempt types are unchanged")
  void olderDefaultsUnchanged() {
    AbuseLimitsPolicy defaults = AbuseLimitsPolicy.defaults();
    AbuseLimitsPolicy.Limit login = defaults.limit(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME)
        .orElseThrow();
    assertEquals(List.of(Duration.ofMinutes(15), 5, 10, 15),
        List.of(login.window(), login.delayAt(), login.stepUpAt(), login.blockAt()));
    assertTrue(defaults.limit(AbuseAttemptType.LOGIN, AbuseDimension.GLOBAL).isEmpty());
    assertTrue(defaults.limit(AbuseAttemptType.RESET_CONSUME, AbuseDimension.USERNAME).isEmpty());
  }

  @Test
  @DisplayName("blocked logins do not block TOTP, and blocked TOTP does not block logins")
  void countersAreSeparate() {
    InMemoryAbuseDetectionService service = service();
    for (int i = 0; i < 15; i++) {
      AbuseAttemptContext guess = attempt(AbuseAttemptType.LOGIN, "victim", null);
      assertFalse(service.admit(guess) instanceof AbuseDecision.Block, "guess " + i);
      service.complete(guess, AttemptOutcome.FAILURE);
    }
    assertInstanceOf(AbuseDecision.Block.class,
        service.admit(attempt(AbuseAttemptType.LOGIN, "victim", null)));

    AbuseAttemptContext totp = attempt(AbuseAttemptType.TOTP_VERIFICATION, "victim", null);
    assertSame(AbuseDecision.Allow.INSTANCE, service.admit(totp));
    service.complete(totp, AttemptOutcome.SUCCESS);
    AbuseAttemptContext key = attempt(AbuseAttemptType.WEBAUTHN_ASSERTION, "victim", null);
    assertSame(AbuseDecision.Allow.INSTANCE, service.admit(key));
    service.complete(key, AttemptOutcome.SUCCESS);
  }

  @Test
  @DisplayName("WA-CAP: passwordless starts that reach the global block leave the starts of known accounts open")
  void passwordlessStartsAreCountedApart() {
    InMemoryAbuseDetectionService service = service();
    int admitted = 0;
    for (int i = 0; i < AbuseLimitsPolicy.PASSWORDLESS_START_GLOBAL_BLOCK + 10; i++) {
      // a fresh address per start, so only the global counter can block
      AbuseAttemptContext anonymous = attempt(AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START, null,
          "198.18." + (i / 200) + "." + (i % 200));
      AbuseDecision decision = service.admit(anonymous);
      if (decision instanceof AbuseDecision.Block) {
        continue;
      }
      service.complete(anonymous, AttemptOutcome.SUCCESS);
      admitted++;
    }
    assertEquals(AbuseLimitsPolicy.PASSWORDLESS_START_GLOBAL_BLOCK, admitted,
        "the global block of the passwordless start");
    assertInstanceOf(AbuseDecision.Block.class, service.admit(
        attempt(AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START, null, "198.19.0.1")));

    AbuseAttemptContext secondFactor =
        attempt(AbuseAttemptType.WEBAUTHN_CEREMONY_START, "alice", "198.19.0.1");
    assertSame(AbuseDecision.Allow.INSTANCE, service.admit(secondFactor),
        "the starts of a known account have a global counter of their own");
    service.complete(secondFactor, AttemptOutcome.SUCCESS);
  }

  @Test
  @DisplayName("a burst of ceremony starts from one address: exactly 120 admitted")
  void ceremonyStartBurst() throws InterruptedException {
    InMemoryAbuseDetectionService service = service();
    int threads = 200;
    CountDownLatch ready = new CountDownLatch(threads);
    CountDownLatch go = new CountDownLatch(1);
    CountDownLatch done = new CountDownLatch(threads);
    List<AbuseDecision> decisions = new CopyOnWriteArrayList<>();
    List<Throwable> failures = new ArrayList<>();
    for (int i = 0; i < threads; i++) {
      Thread.ofPlatform().daemon().start(() -> {
        try {
          ready.countDown();
          go.await();
          AbuseAttemptContext start =
              attempt(AbuseAttemptType.WEBAUTHN_CEREMONY_START, null, ADDRESS);
          AbuseDecision decision = service.admit(start);
          if (!(decision instanceof AbuseDecision.Block)) {
            service.complete(start, AttemptOutcome.SUCCESS);
          }
          decisions.add(decision);
        } catch (Throwable failure) {
          synchronized (failures) {
            failures.add(failure);
          }
        } finally {
          done.countDown();
        }
      });
    }
    assertTrue(ready.await(10, TimeUnit.SECONDS));
    go.countDown();
    assertTrue(done.await(30, TimeUnit.SECONDS));
    assertTrue(failures.isEmpty(), String.valueOf(failures));

    long admitted = decisions.stream().filter(d -> !(d instanceof AbuseDecision.Block)).count();
    assertEquals(120, admitted, "the volume counter blocks at 120 starts per address and hour");
    assertInstanceOf(AbuseDecision.Block.class, service.admit(
        attempt(AbuseAttemptType.WEBAUTHN_CEREMONY_START, null, ADDRESS)));
    assertSame(AbuseDecision.Allow.INSTANCE, service.evaluate(
        attempt(AbuseAttemptType.WEBAUTHN_CEREMONY_START, null, "203.0.113.10")),
        "another address is not blocked");
  }
}
