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
package eu.jsentinel.jcustos.credential.webauthn.enrolment;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRedeemed;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRejected;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDimension;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S6, core (00.86.00; Architecture-WebAuthn 5.8 step 4, open point 10): an enrolment link is
 * redeemed once, with the account's password when it has a usable one and alone otherwise, on
 * its own sign-in path, and every outcome is audited. Real link store, real counters, real
 * password hashing. No mocks.
 */
@DisplayName("S6 - EnrolmentLinkRedemption")
class EnrolmentLinkRedemptionTest {

  static final String RP_ID = "login.example.com";
  static final Instant T0 = Instant.parse("2026-12-14T09:00:00Z");
  static final TenantId TENANT = TenantId.DEFAULT;
  static final SubjectId ADMIN = SubjectId.of("admin");
  static final SubjectId ALICE = SubjectId.of("alice");
  static final SubjectId BOB = SubjectId.of("bob");
  static final String PASSWORD = "correct horse battery staple";
  static final String ADDRESS = "203.0.113.7";
  static final String SESSION = "http-session-1";

  final CredentialTestKit kit = new CredentialTestKit();
  final CredentialTestKit.MutableClock clock = new CredentialTestKit.MutableClock(T0);
  final CredentialTestKit.RecordingAudit audit = new CredentialTestKit.RecordingAudit();
  final Set<SubjectId> locked = ConcurrentHashMap.newKeySet();
  final SignInPathPolicies paths = SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy())
      .signInGate((tenant, subject) -> !locked.contains(subject))
      .clock(clock)
      .auditService(audit)
      .build();
  final InMemorySecurityKeyAccountStateStore accountStates =
      new InMemorySecurityKeyAccountStateStore();
  final EnrolmentLinkStore links = new EnrolmentLinkStore(EnrolmentLinkStore.service(
      new InMemorySingleUseTokenStore<>(), new TokenDigestService(), clock));
  final List<String> changes = new ArrayList<>();
  final EnrolmentLinkRedemption redemption = new EnrolmentLinkRedemption(links, paths,
      accountStates, EnrolmentPasswordCheck.over(kit.credentials, kit.hashing, SubjectId::value),
      RP_ID)
      .withClock(clock)
      .withAudit(audit)
      .withChangeListener((username, cause, at) -> changes.add(username + ":" + cause));

  // ---------------------------------------------------------------------------------------
  // fixture

  SecretValue issue(SubjectId subject) {
    return issue(subject, RP_ID);
  }

  SecretValue issue(SubjectId subject, String rpId) {
    return links.issue(TENANT, subject, rpId, EnrolmentLinkPurpose.ADMIN_RESET,
        Optional.of(ADMIN), Duration.ofHours(24)).getOrThrow().token();
  }

  Result<RedeemedEnrolment, EnrolmentRedemptionError> redeem(SecretValue link, String password) {
    return redemption.redeem(TENANT, link,
        Optional.ofNullable(password).map(SecretValue::ofString), ADDRESS, SESSION);
  }

  void switchOffPassword(SubjectId subject) {
    SecurityKeyAccountState state = accountStates.createIfAbsent(SecurityKeyAccountState.initial(
        TENANT, subject, RP_ID, UserHandle.random(new SecureRandom()))).getOrThrow();
    accountStates.update(state, state.withPasswordSignInDisabled(true)).getOrThrow();
  }

  <E extends AuditEvent> List<E> audited(Class<E> type) {
    return audit.events.stream().filter(type::isInstance).map(type::cast).toList();
  }

  static <T> T success(Result<T, EnrolmentRedemptionError> result) {
    if (result instanceof Result.Failure<T, EnrolmentRedemptionError> failure) {
      throw new AssertionError("expected success, got " + failure.error());
    }
    return result.getOrThrow();
  }

  static <T> EnrolmentRedemptionError failure(Result<T, EnrolmentRedemptionError> result) {
    if (result instanceof Result.Failure<T, EnrolmentRedemptionError> failure) {
      return failure.error();
    }
    throw new AssertionError("expected a failure, got " + result.getOrThrow());
  }

  // ---------------------------------------------------------------------------------------

  @Nested
  @DisplayName("single use")
  class SingleUse {

    @Test
    @DisplayName("a passwordless account redeems the link alone, once; the second try is a replay")
    void linkAlone_once() {
      SecretValue link = issue(ALICE);

      RedeemedEnrolment redeemed = success(redeem(link, null));

      assertEquals(ALICE, redeemed.subject());
      assertEquals(TENANT, redeemed.tenant());
      assertEquals(SingleUseState.CONSUMED, redeemed.link().state());
      assertEquals(ProofMethod.ENROLMENT_LINK, redeemed.proof().method());
      assertTrue(links.confirmsRedemption(redeemed.link(), RP_ID),
          "the store confirms the redemption the ceremony service checks");
      EnrolmentLinkRedeemed audited = audited(EnrolmentLinkRedeemed.class).getFirst();
      assertEquals("alice", audited.subjectId());
      assertEquals(EnrolmentLinkPurpose.ADMIN_RESET, audited.purpose());
      assertEquals(redeemed.link().lookupKey(), audited.selector());
      assertEquals(SessionRef.of(SESSION), audited.sessionRef());
      assertEquals(List.of("alice:" + CredentialChangeListener.Cause.SECURITY_KEYS_RESET),
          changes, "the redemption revokes sessions and tokens (open point 10)");

      assertInstanceOf(EnrolmentRedemptionError.Rejected.class, failure(redeem(link, null)));
      EnrolmentLinkRejected replay = audited(EnrolmentLinkRejected.class).getFirst();
      assertEquals(EnrolmentLinkRejected.Reason.ALREADY_USED, replay.reason());
      assertEquals("alice", replay.subjectId());
      assertEquals(1, audited(EnrolmentLinkRedeemed.class).size());
      assertEquals(1, changes.size());
    }

    @Test
    @DisplayName("of sixteen concurrent redemptions exactly one succeeds")
    void concurrentRedemptions_exactlyOne() throws Exception {
      String token = new String(issue(ALICE).asChars());
      int threads = 16;
      ExecutorService pool = Executors.newFixedThreadPool(threads);
      CountDownLatch start = new CountDownLatch(1);
      List<Future<Boolean>> outcomes = new ArrayList<>();
      try {
        for (int i = 0; i < threads; i++) {
          outcomes.add(pool.submit(() -> {
            start.await();
            return redeem(SecretValue.ofString(token), null).isSuccess();
          }));
        }
        start.countDown();
        int successes = 0;
        for (Future<Boolean> outcome : outcomes) {
          successes += outcome.get() ? 1 : 0;
        }
        assertEquals(1, successes);
        assertEquals(1, audited(EnrolmentLinkRedeemed.class).size());
      } finally {
        pool.shutdownNow();
      }
    }
  }

  @Nested
  @DisplayName("password with the link (open point 10)")
  class Password {

    @Test
    @DisplayName("an account with a password: without it nothing is counted, the link stays open")
    void withoutPassword_isAsked() {
      kit.register("alice", PASSWORD, CredentialStatus.ACTIVE);
      SecretValue link = issue(ALICE);

      assertTrue(success(redemption.inspect(TENANT, link, SESSION)).passwordRequired());
      assertInstanceOf(EnrolmentRedemptionError.PasswordRequired.class,
          failure(redeem(link, null)));
      assertInstanceOf(EnrolmentRedemptionError.PasswordRequired.class,
          failure(redeem(link, "")));

      assertEquals(1, links.openFor(TENANT, ALICE).size(), "the link stays open");
      success(redeem(link, PASSWORD));
    }

    @Test
    @DisplayName("a wrong password is refused, counted and audited; the link stays open")
    void wrongPassword_isRefused() {
      kit.register("alice", PASSWORD, CredentialStatus.ACTIVE);
      SecretValue link = issue(ALICE);

      assertInstanceOf(EnrolmentRedemptionError.Rejected.class, failure(redeem(link, "wrong")));

      EnrolmentLinkRejected rejected = audited(EnrolmentLinkRejected.class).getFirst();
      assertEquals(EnrolmentLinkRejected.Reason.PASSWORD_MISMATCH, rejected.reason());
      assertEquals("alice", rejected.subjectId());
      assertEquals(1, links.openFor(TENANT, ALICE).size());
      assertTrue(changes.isEmpty());
      success(redeem(link, PASSWORD));
    }

    @Test
    @DisplayName("five wrong passwords lock the enrolment-link path of the account")
    void wrongPasswords_lockThePath() {
      kit.register("alice", PASSWORD, CredentialStatus.ACTIVE);
      SecretValue link = issue(ALICE);
      int threshold = LoginAttemptConfiguration.defaults().failureThreshold();
      for (int i = 0; i < threshold; i++) {
        assertInstanceOf(EnrolmentRedemptionError.Rejected.class,
            failure(redeem(link, "wrong-" + i)));
      }

      EnrolmentRedemptionError.Throttled throttled = assertInstanceOf(
          EnrolmentRedemptionError.Throttled.class, failure(redeem(link, PASSWORD)));

      assertTrue(throttled.retryAfter().isPositive());
      assertEquals(EnrolmentLinkRejected.Reason.THROTTLED,
          audited(EnrolmentLinkRejected.class).getLast().reason());
      assertEquals(1, links.openFor(TENANT, ALICE).size(), "the link is not consumed");
    }

    @Test
    @DisplayName("an account whose password sign-in is off redeems the link alone")
    void passwordSwitchedOff_linkAlone() {
      kit.register("alice", PASSWORD, CredentialStatus.ACTIVE);
      switchOffPassword(ALICE);
      SecretValue link = issue(ALICE);

      assertFalse(success(redemption.inspect(TENANT, link, SESSION)).passwordRequired());
      success(redeem(link, null));
    }

    @Test
    @DisplayName("noPasswords() never asks for a password and verifies none")
    void noPasswords() {
      EnrolmentPasswordCheck none = EnrolmentPasswordCheck.noPasswords();
      assertEquals(Boolean.FALSE, none.hasPassword(TENANT, ALICE).getOrThrow());
      assertInstanceOf(CredentialVerificationResult.Failed.class,
          none.verify(TENANT, ALICE, SecretValue.ofString("x")));
    }
  }

  @Nested
  @DisplayName("refused links")
  class Refused {

    @Test
    @DisplayName("an expired link is refused and audited as EXPIRED")
    void expired() {
      SecretValue link = issue(ALICE);
      clock.advance(Duration.ofHours(25));

      assertInstanceOf(EnrolmentRedemptionError.Rejected.class, failure(redeem(link, null)));
      assertEquals(EnrolmentLinkRejected.Reason.EXPIRED,
          audited(EnrolmentLinkRejected.class).getFirst().reason());
    }

    @Test
    @DisplayName("a link displaced by a newer one is refused as RETIRED")
    void retired() {
      SecretValue first = issue(ALICE);
      SecretValue second = issue(ALICE);

      assertInstanceOf(EnrolmentRedemptionError.Rejected.class, failure(redeem(first, null)));
      assertEquals(EnrolmentLinkRejected.Reason.RETIRED,
          audited(EnrolmentLinkRejected.class).getFirst().reason());
      success(redeem(second, null));
    }

    @Test
    @DisplayName("an unknown or malformed link names no account")
    void unknownOrMalformed() {
      issue(ALICE);

      assertInstanceOf(EnrolmentRedemptionError.Rejected.class,
          failure(redeem(SecretValue.ofString("not-a-link"), null)));
      EnrolmentLinkRejected rejected = audited(EnrolmentLinkRejected.class).getFirst();
      assertNull(rejected.subjectId());
      assertTrue(rejected.reason() == EnrolmentLinkRejected.Reason.MALFORMED
          || rejected.reason() == EnrolmentLinkRejected.Reason.UNKNOWN, rejected.reason().name());
    }

    @Test
    @DisplayName("a link for another RP ID is refused and stays open there")
    void otherRpId() {
      SecretValue link = issue(ALICE, "other.example.com");

      assertInstanceOf(EnrolmentRedemptionError.Rejected.class, failure(redeem(link, null)));
      assertEquals(1, links.openFor(TENANT, ALICE).size());
    }

    @Test
    @DisplayName("a locked account redeems no link; the link stays open")
    void lockedAccount() {
      SecretValue link = issue(BOB);
      locked.add(BOB);

      assertInstanceOf(EnrolmentRedemptionError.Rejected.class, failure(redeem(link, null)));
      assertEquals(EnrolmentLinkRejected.Reason.ACCOUNT_REFUSED,
          audited(EnrolmentLinkRejected.class).getFirst().reason());
      assertEquals(1, links.openFor(TENANT, BOB).size());
      assertTrue(changes.isEmpty());

      locked.remove(BOB);
      success(redeem(link, null));
    }
  }

  @Nested
  @DisplayName("inspect")
  class Inspect {

    @Test
    @DisplayName("names the account, purpose and expiry without consuming the link")
    void preview() {
      SecretValue link = issue(ALICE);

      EnrolmentLinkPreview preview = success(redemption.inspect(TENANT, link, SESSION));

      assertEquals(ALICE, preview.subject());
      assertEquals(EnrolmentLinkPurpose.ADMIN_RESET, preview.purpose());
      assertEquals(T0.plus(Duration.ofHours(24)), preview.expiresAt());
      assertFalse(preview.passwordRequired());
      assertEquals(1, links.openFor(TENANT, ALICE).size());
      assertTrue(audited(EnrolmentLinkRedeemed.class).isEmpty());
    }

    @Test
    @DisplayName("a used link is refused on inspection as well")
    void usedLink() {
      SecretValue link = issue(ALICE);
      success(redeem(link, null));

      assertInstanceOf(EnrolmentRedemptionError.Rejected.class,
          failure(redemption.inspect(TENANT, link, SESSION)));
    }
  }

  @Nested
  @DisplayName("volume of presented links")
  class Volume {

    @Test
    @DisplayName("with a throttle, a flood from one address is blocked before the store and the audit trail")
    void flood_isBlockedBeforeTheAuditTrail() {
      AbuseLimitsPolicy policy = AbuseLimitsPolicy.builder()
          .with(AbuseAttemptType.RESET_CONSUME, AbuseDimension.CLIENT_ADDRESS,
              new AbuseLimitsPolicy.Limit(Duration.ofMinutes(15), 0, 0, 3,
                  Duration.ofSeconds(1), Duration.ofMinutes(30)))
          .build();
      EnrolmentLinkRedemption throttled = redemption.withAbuseDetection(
          new InMemoryAbuseDetectionService(policy, audit), AbuseAttemptType.RESET_CONSUME);
      SecretValue link = issue(ALICE);

      for (int i = 0; i < 3; i++) {
        assertInstanceOf(EnrolmentRedemptionError.Rejected.class, failure(throttled.inspect(
            TENANT, SecretValue.ofString("forged-link-" + i), ADDRESS, SESSION)));
      }
      assertEquals(3, audited(EnrolmentLinkRejected.class).size());

      assertInstanceOf(EnrolmentRedemptionError.Throttled.class, failure(throttled.inspect(
          TENANT, SecretValue.ofString("forged-link-x"), ADDRESS, SESSION)));
      assertInstanceOf(EnrolmentRedemptionError.Throttled.class, failure(throttled.redeem(
          TENANT, link, Optional.empty(), ADDRESS, SESSION)));

      assertEquals(3, audited(EnrolmentLinkRejected.class).size(),
          "a blocked attempt writes no audit record");
      assertEquals(1, links.openFor(TENANT, ALICE).size(), "the link was not consumed");
      success(throttled.redeem(TENANT, link, Optional.empty(), "198.51.100.9", SESSION));
    }

    @Test
    @DisplayName("SC183: with the shipped limit the eleventh link of one address within 15 minutes is delayed, and a delay refuses with its pause as the time to wait")
    void delay_refusesLikeABlock() {
      InMemoryAbuseDetectionService throttle =
          new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), audit);
      EnrolmentLinkRedemption throttled =
          redemption.withAbuseDetection(throttle, AbuseAttemptType.RESET_CONSUME);
      SecretValue link = issue(ALICE);
      int delayAt = AbuseLimitsPolicy.defaults()
          .limit(AbuseAttemptType.RESET_CONSUME, AbuseDimension.CLIENT_ADDRESS).orElseThrow()
          .delayAt();

      for (int i = 0; i < delayAt; i++) {
        assertInstanceOf(EnrolmentRedemptionError.Rejected.class, failure(throttled.inspect(
            TENANT, SecretValue.ofString("forged-link-" + i), ADDRESS, SESSION)));
      }
      int rejected = audited(EnrolmentLinkRejected.class).size();

      EnrolmentRedemptionError.Throttled refused = assertInstanceOf(
          EnrolmentRedemptionError.Throttled.class,
          failure(throttled.redeem(TENANT, link, Optional.empty(), ADDRESS, SESSION)));

      assertEquals(Duration.ofSeconds(1), refused.retryAfter(), "the delay of the policy");
      assertEquals(rejected, audited(EnrolmentLinkRejected.class).size(),
          "a delayed attempt is not checked and writes no audit record");
      assertEquals(1, links.openFor(TENANT, ALICE).size(), "the link was not consumed");
      success(throttled.redeem(TENANT, link, Optional.empty(), "198.51.100.9", SESSION));
    }

    @Test
    @DisplayName("without a throttle every presented link is checked, as before")
    void withoutThrottle_everyLinkIsChecked() {
      for (int i = 0; i < 5; i++) {
        assertInstanceOf(EnrolmentRedemptionError.Rejected.class, failure(redemption.inspect(
            TENANT, SecretValue.ofString("forged-link-" + i), ADDRESS, SESSION)));
      }
      assertEquals(5, audited(EnrolmentLinkRejected.class).size());
    }
  }

  @Test
  @DisplayName("the records the redemption hands out admit only consumed links")
  void redeemedEnrolment_needsConsumedLink() {
    SecretValue token = issue(ALICE);
    EnrolmentLinkRecord open = links.openFor(TENANT, ALICE).getFirst();
    assertThrows(IllegalArgumentException.class,
        () -> new RedeemedEnrolment(open, AuthenticationProof.enrolmentLink(T0)));
    token.destroy();
  }

  @Test
  @DisplayName("SC002: the redemption of a beta link tells the listener the tenant beta")
  void linkOfAnotherTenant_tellsTheTenant() {
    TenantId beta = TenantId.of("beta");
    List<String> told = new ArrayList<>();
    EnrolmentLinkRedemption shared = redemption
        .withUsernameResolver((TenantId tenant, SubjectId subject) -> subject.value())
        .withChangeListener(new CredentialChangeListener() {
          @Override
          public void credentialChanged(String username, Cause cause, Instant at) {
            told.add("-:" + username);
          }

          @Override
          public void credentialChanged(TenantId tenant, String username, Cause cause,
                                        Instant at) {
            told.add(tenant.value() + ":" + username + ":" + cause);
          }
        });
    SecretValue link = links.issue(beta, BOB, RP_ID, EnrolmentLinkPurpose.ADMIN_RESET,
        Optional.of(ADMIN), Duration.ofHours(24)).getOrThrow().token();

    success(shared.redeem(beta, link, Optional.empty(), ADDRESS, SESSION));

    assertEquals(List.of("beta:bob:" + CredentialChangeListener.Cause.SECURITY_KEYS_RESET), told);
  }
}
