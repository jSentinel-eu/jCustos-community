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
package eu.jsentinel.jcustos.credential.lifecycle;

import eu.jsentinel.jcustos.audit.CredentialVerificationFailed;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.authentication.InMemoryRefreshTokenStore;
import eu.jsentinel.jcustos.authentication.InMemoryRememberMeTokenStore;
import eu.jsentinel.jcustos.authentication.StoreBackedRememberMeService;
import eu.jsentinel.jcustos.authentication.SubjectSignInGate;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.emergency.EmergencyPolicyOverride;
import eu.jsentinel.jcustos.credential.emergency.MassCredentialStatusChange;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB08 (CWE-613, CWE-285): an account that is disabled, locked or marked
 * compromised no longer renews its refresh and remember-me tokens - neither
 * through the sign-in gate of the token services nor after the status change
 * revoked them. Real stores, real services, a recording audit sink; no test
 * doubles of framework classes.
 */
@DisplayName("SB08 — account shutdown ends token renewal")
class AccountShutdownEndsRenewalTest {

  private static final String ALICE = "alice";
  private static final SubjectId ALICE_ID = SubjectId.of(ALICE);
  private static final SubjectId BOB_ID = SubjectId.of("bob");
  private static final Duration TTL = Duration.ofDays(30);

  /** The token services of one test, on real in-memory stores. */
  private static final class Renewal {
    final InMemoryRefreshTokenStore refreshStore = new InMemoryRefreshTokenStore();
    final InMemoryRememberMeTokenStore rememberMeStore = new InMemoryRememberMeTokenStore();
    final TokenService tokens;
    final StoreBackedRememberMeService rememberMe;

    Renewal(CredentialTestKit kit, Clock clock, SubjectSignInGate gate) {
      Supplier<String> source = tokenSource();
      tokens = new TokenService(refreshStore, new Sha256TokenHasher(), kit.audit,
          TenantId.DEFAULT, clock, source, Duration.ofMinutes(15), TTL)
          .withSignInGate(gate);
      rememberMe = new StoreBackedRememberMeService(rememberMeStore, new Sha256TokenHasher(),
          TenantId.DEFAULT, clock, source, kit.audit)
          .withSignInGate(gate);
    }

    /** Removes and counts what the stores still hold for {@code subject}. */
    int refreshRecordsOf(SubjectId subject) {
      return refreshStore.deleteBySubject(TenantId.DEFAULT, subject);
    }

    int rememberMeRecordsOf(SubjectId subject) {
      return rememberMeStore.deleteBySubject(TenantId.DEFAULT, subject);
    }
  }

  private static Supplier<String> tokenSource() {
    SecureRandom random = new SecureRandom();
    return () -> {
      byte[] bytes = new byte[32];
      random.nextBytes(bytes);
      return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    };
  }

  private static CredentialTestKit kitWithAlice() {
    CredentialTestKit kit = new CredentialTestKit();
    kit.register(ALICE, "alices password", CredentialStatus.ACTIVE);
    return kit;
  }

  private static long refusals(CredentialTestKit kit, InternalAuditEventType type) {
    return kit.audit.events.stream()
        .filter(CredentialVerificationFailed.class::isInstance)
        .map(CredentialVerificationFailed.class::cast)
        .filter(e -> e.internalAuditEventType() == type && ALICE.equals(e.username()))
        .count();
  }

  private static long invalidations(CredentialTestKit kit, String reason) {
    return kit.audit.events.stream()
        .filter(SessionInvalidated.class::isInstance)
        .map(SessionInvalidated.class::cast)
        .filter(e -> reason.equals(e.reason()) && ALICE.equals(e.subjectId()))
        .count();
  }

  @Nested
  @DisplayName("RF04 — a gate that cannot decide refuses without revoking")
  class Undecidable {

    @Test
    @DisplayName("a store outage refuses the refresh rotation; the same token rotates afterwards")
    void refreshTokenSurvivesOutage() {
      CredentialTestKit kit = kitWithAlice();
      OutageSwitch outage = new OutageSwitch();
      Renewal renewal = new Renewal(kit, kit.clock,
          new CredentialStatusSignInGate(outage.wrap(kit.credentials), kit.lifecycle()));
      String refresh = renewal.tokens.issue(ALICE_ID).refreshToken();

      outage.failNextRead();
      assertTrue(renewal.tokens.rotate(refresh).isEmpty(), "undecidable: no pair");
      assertEquals(1, outage.failures(), "the store failed once");

      assertTrue(renewal.tokens.rotate(refresh).isPresent(),
          "with the store back, the same refresh token rotates");
      assertEquals(0, refusals(kit, InternalAuditEventType.REFRESH_TOKEN_ACCOUNT_INACTIVE),
          "an outage is no inactive account");
    }

    @Test
    @DisplayName("a store outage refuses the cookie; the same cookie validates and rotates afterwards")
    void rememberMeSurvivesOutage() {
      CredentialTestKit kit = kitWithAlice();
      OutageSwitch outage = new OutageSwitch();
      Renewal renewal = new Renewal(kit, kit.clock,
          new CredentialStatusSignInGate(outage.wrap(kit.credentials), kit.lifecycle()));
      String cookie = renewal.rememberMe.issue(ALICE_ID, TTL).plainToken();
      String other = renewal.rememberMe.issue(ALICE_ID, TTL).plainToken();

      outage.failNextRead();
      assertTrue(renewal.rememberMe.validate(cookie).isEmpty(), "undecidable: no record");
      outage.failNextRead();
      assertTrue(renewal.rememberMe.rotate(other).isEmpty(), "undecidable: no successor");
      assertEquals(2, outage.failures());

      assertTrue(renewal.rememberMe.validate(cookie).isPresent(),
          "with the store back, the same cookie validates");
      assertTrue(renewal.rememberMe.rotate(other).isPresent(),
          "and the other cookie still rotates");
      assertEquals(0, invalidations(kit, StoreBackedRememberMeService.REASON_ACCOUNT_INACTIVE),
          "an outage is no inactive account");
    }

    @Test
    @DisplayName("issue during an outage throws the unavailable code, not account-inactive")
    void issueDuringOutage() {
      CredentialTestKit kit = kitWithAlice();
      OutageSwitch outage = new OutageSwitch();
      Renewal renewal = new Renewal(kit, kit.clock,
          new CredentialStatusSignInGate(outage.wrap(kit.credentials), kit.lifecycle()));

      outage.failNextRead();
      IllegalStateException refresh = assertThrows(IllegalStateException.class,
          () -> renewal.tokens.issue(ALICE_ID));
      assertTrue(refresh.getMessage().startsWith(TokenService.SIGN_IN_GATE_UNAVAILABLE_CODE),
          refresh.getMessage());
      outage.failNextRead();
      IllegalStateException rememberMe = assertThrows(IllegalStateException.class,
          () -> renewal.rememberMe.issue(ALICE_ID, TTL));
      assertTrue(rememberMe.getMessage()
          .startsWith(StoreBackedRememberMeService.SIGN_IN_GATE_UNAVAILABLE_CODE));
      assertEquals(0, renewal.refreshRecordsOf(ALICE_ID), "nothing was stored");
      assertEquals(0, renewal.rememberMeRecordsOf(ALICE_ID));
    }

    @Test
    @DisplayName("a custom gate whose maySignIn throws is undecidable as well")
    void throwingCustomGate() {
      CredentialTestKit kit = kitWithAlice();
      AtomicReference<RuntimeException> failure = new AtomicReference<>();
      SubjectSignInGate gate = (tenant, subject) -> {
        RuntimeException next = failure.getAndSet(null);
        if (next != null) {
          throw next;
        }
        return true;
      };
      Renewal renewal = new Renewal(kit, kit.clock, gate);
      String refresh = renewal.tokens.issue(ALICE_ID).refreshToken();
      String cookie = renewal.rememberMe.issue(ALICE_ID, TTL).plainToken();

      failure.set(new IllegalStateException("directory timeout"));
      assertTrue(renewal.tokens.rotate(refresh).isEmpty());
      failure.set(new IllegalStateException("directory timeout"));
      assertTrue(renewal.rememberMe.validate(cookie).isEmpty());

      assertTrue(renewal.tokens.rotate(refresh).isPresent());
      assertTrue(renewal.rememberMe.validate(cookie).isPresent());
      assertEquals(0, refusals(kit, InternalAuditEventType.REFRESH_TOKEN_ACCOUNT_INACTIVE));
      assertEquals(0, invalidations(kit, StoreBackedRememberMeService.REASON_ACCOUNT_INACTIVE));
    }

    @Test
    @DisplayName("judge tells admitted, refused and undecidable apart; maySignIn stays fail closed")
    void judgeIsThreeValued() {
      CredentialTestKit kit = kitWithAlice();
      OutageSwitch outage = new OutageSwitch();
      CredentialStatusSignInGate gate = new CredentialStatusSignInGate(
          outage.wrap(kit.credentials), kit.lifecycle());

      assertEquals(Boolean.TRUE, gate.judge(TenantId.DEFAULT, ALICE_ID).getOrThrow());
      assertEquals(Boolean.FALSE, gate.judge(TenantId.DEFAULT, BOB_ID).getOrThrow(),
          "an unknown account is a refusal");
      outage.failNextRead();
      assertTrue(gate.judge(TenantId.DEFAULT, ALICE_ID).isFailure(),
          "a store failure is undecidable");
      outage.failNextRead();
      assertFalse(gate.maySignIn(TenantId.DEFAULT, ALICE_ID),
          "the boolean form folds undecidable into a refusal");
      assertTrue(gate.withSubjectResolver(subject -> {
        throw new IllegalStateException("resolver down");
      }).judge(TenantId.DEFAULT, ALICE_ID).isFailure(), "a throwing resolver is undecidable");
      assertTrue(SubjectSignInGate.allowAll().judge(TenantId.DEFAULT, ALICE_ID).getOrThrow());
    }
  }

  /**
   * Wraps a real {@link CredentialStore} in a JDK dynamic proxy whose
   * {@code findByUsername} throws once per {@link #failNextRead()} - a short
   * outage of a database-backed store. Every other call reaches the store.
   */
  private static final class OutageSwitch {
    private final AtomicBoolean failNext = new AtomicBoolean();
    private final AtomicInteger failures = new AtomicInteger();

    CredentialStore wrap(CredentialStore delegate) {
      return (CredentialStore) Proxy.newProxyInstance(
          CredentialStore.class.getClassLoader(), new Class<?>[]{CredentialStore.class},
          (proxy, method, args) -> {
            if ("findByUsername".equals(method.getName()) && failNext.getAndSet(false)) {
              failures.incrementAndGet();
              throw new IllegalStateException("credential store timeout");
            }
            try {
              return method.invoke(delegate, args);
            } catch (InvocationTargetException invocationFailure) {
              throw invocationFailure.getCause();
            }
          });
    }

    void failNextRead() {
      failNext.set(true);
    }

    int failures() {
      return failures.get();
    }
  }

  @Nested
  @DisplayName("1. the sign-in gate refuses renewal")
  class Gate {

    @ParameterizedTest(name = "ACTIVE -> {0}")
    @EnumSource(value = CredentialStatus.class,
        names = {"DISABLED", "LOCKED", "COMPROMISED", "MUST_CHANGE", "RESET_PENDING"})
    @DisplayName("after the transition rotate is empty, audited and issue throws")
    void gateRefusesAfterTransition(CredentialStatus target) {
      CredentialTestKit kit = kitWithAlice();
      CredentialLifecycleService lifecycle = kit.lifecycle();
      Renewal renewal = new Renewal(kit, kit.clock,
          new CredentialStatusSignInGate(kit.credentials, lifecycle));

      String refresh = renewal.tokens.issue(ALICE_ID).refreshToken();
      String cookie = renewal.rememberMe.issue(ALICE_ID, TTL).plainToken();
      refresh = renewal.tokens.rotate(refresh).orElseThrow().refreshToken();
      cookie = renewal.rememberMe.rotate(cookie).orElseThrow().plainToken();

      assertInstanceOf(CredentialUpdateResult.Updated.class,
          lifecycle.transition(ALICE, CredentialStatus.ACTIVE, target, "sb08"));
      kit.clock.advance(Duration.ofSeconds(10));

      assertTrue(renewal.tokens.rotate(refresh).isEmpty(), "refresh token must not rotate");
      assertTrue(renewal.rememberMe.rotate(cookie).isEmpty(), "cookie must not rotate");
      assertEquals(1, refusals(kit, InternalAuditEventType.REFRESH_TOKEN_ACCOUNT_INACTIVE));
      assertEquals(1, invalidations(kit, StoreBackedRememberMeService.REASON_ACCOUNT_INACTIVE));
      assertEquals(0, renewal.refreshRecordsOf(ALICE_ID), "the refusal revokes every token");
      assertEquals(0, renewal.rememberMeRecordsOf(ALICE_ID));

      IllegalStateException refreshRefusal = assertThrows(IllegalStateException.class,
          () -> renewal.tokens.issue(ALICE_ID));
      assertTrue(refreshRefusal.getMessage().startsWith(TokenService.ACCOUNT_INACTIVE_CODE));
      IllegalStateException rememberMeRefusal = assertThrows(IllegalStateException.class,
          () -> renewal.rememberMe.issue(ALICE_ID, TTL));
      assertTrue(rememberMeRefusal.getMessage()
          .startsWith(StoreBackedRememberMeService.ACCOUNT_INACTIVE_CODE));
    }

    @Test
    @DisplayName("validate refuses a cookie of a disabled account and revokes the rest")
    void validateRefuses() {
      CredentialTestKit kit = kitWithAlice();
      CredentialLifecycleService lifecycle = kit.lifecycle();
      Renewal renewal = new Renewal(kit, kit.clock,
          new CredentialStatusSignInGate(kit.credentials, lifecycle));
      String first = renewal.rememberMe.issue(ALICE_ID, TTL).plainToken();
      String second = renewal.rememberMe.issue(ALICE_ID, TTL).plainToken();
      assertTrue(renewal.rememberMe.validate(first).isPresent());

      lifecycle.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.DISABLED, "sb08");

      assertTrue(renewal.rememberMe.validate(first).isEmpty());
      assertEquals(1, invalidations(kit, StoreBackedRememberMeService.REASON_ACCOUNT_INACTIVE));
      assertTrue(renewal.rememberMe.validate(second).isEmpty(),
          "the refusal revoked the other cookie as well");
      assertEquals(0, renewal.rememberMeRecordsOf(ALICE_ID));
    }

    @Test
    @DisplayName("a deleted account is refused (fail closed)")
    void deletedAccountRefused() {
      CredentialTestKit kit = kitWithAlice();
      RemovableCredentialStore store = new RemovableCredentialStore(kit.credentials);
      Renewal renewal = new Renewal(kit, kit.clock, new CredentialStatusSignInGate(store));
      String refresh = renewal.tokens.issue(ALICE_ID).refreshToken();
      String cookie = renewal.rememberMe.issue(ALICE_ID, TTL).plainToken();

      store.remove(ALICE);

      assertTrue(renewal.tokens.rotate(refresh).isEmpty());
      assertTrue(renewal.rememberMe.rotate(cookie).isEmpty());
      assertEquals(1, refusals(kit, InternalAuditEventType.REFRESH_TOKEN_ACCOUNT_INACTIVE));
      assertThrows(IllegalStateException.class, () -> renewal.tokens.issue(ALICE_ID));
    }

    @Test
    @DisplayName("a store that throws refuses the token (fail closed) but revokes nothing")
    void failingStoreRefuses() {
      CredentialTestKit kit = kitWithAlice();
      RemovableCredentialStore store = new RemovableCredentialStore(kit.credentials);
      Renewal renewal = new Renewal(kit, kit.clock, new CredentialStatusSignInGate(store));
      String refresh = renewal.tokens.issue(ALICE_ID).refreshToken();

      store.failReads();

      assertTrue(renewal.tokens.rotate(refresh).isEmpty());
      assertEquals(0, refusals(kit, InternalAuditEventType.REFRESH_TOKEN_ACCOUNT_INACTIVE));
      assertEquals(1, renewal.refreshRecordsOf(ALICE_ID), "RF04: the token survives");
    }

    @Test
    @DisplayName("the subject resolver maps token subjects to user names")
    void subjectResolver() {
      CredentialTestKit kit = kitWithAlice();
      CredentialStatusSignInGate gate = new CredentialStatusSignInGate(kit.credentials)
          .withSubjectResolver(subject -> subject.value().replace("user-", ""));
      assertTrue(gate.maySignIn(TenantId.DEFAULT, SubjectId.of("user-alice")));
      assertFalse(new CredentialStatusSignInGate(kit.credentials)
          .maySignIn(TenantId.DEFAULT, SubjectId.of("user-alice")));
      assertFalse(new CredentialStatusSignInGate(kit.credentials)
          .withSubjectResolver(subject -> null)
          .maySignIn(TenantId.DEFAULT, ALICE_ID));
    }

    @Test
    @DisplayName("2. re-enabling the account does not revive the old tokens; new ones work")
    void noResurrection() {
      CredentialTestKit kit = kitWithAlice();
      CredentialLifecycleService lifecycle = kit.lifecycle();
      Renewal renewal = new Renewal(kit, kit.clock,
          new CredentialStatusSignInGate(kit.credentials, lifecycle));
      String refresh = renewal.tokens.issue(ALICE_ID).refreshToken();
      String cookie = renewal.rememberMe.issue(ALICE_ID, TTL).plainToken();

      lifecycle.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.DISABLED, "leave");
      assertTrue(renewal.tokens.rotate(refresh).isEmpty());
      assertTrue(renewal.rememberMe.rotate(cookie).isEmpty());
      lifecycle.transition(ALICE, CredentialStatus.DISABLED, CredentialStatus.ACTIVE, "back");

      assertTrue(renewal.tokens.rotate(refresh).isEmpty(), "the old refresh token stays dead");
      assertTrue(renewal.rememberMe.rotate(cookie).isEmpty(), "the old cookie stays dead");
      String fresh = renewal.tokens.issue(ALICE_ID).refreshToken();
      assertTrue(renewal.tokens.rotate(fresh).isPresent(), "a new pair works");
      String freshCookie = renewal.rememberMe.issue(ALICE_ID, TTL).plainToken();
      assertTrue(renewal.rememberMe.rotate(freshCookie).isPresent(), "a new cookie works");
    }

    @Test
    @DisplayName("6. without a gate the services renew as before")
    void withoutGateUnchanged() {
      CredentialTestKit kit = kitWithAlice();
      CredentialLifecycleService lifecycle = kit.lifecycle();
      Renewal renewal = new Renewal(kit, kit.clock, SubjectSignInGate.allowAll());
      String refresh = renewal.tokens.issue(ALICE_ID).refreshToken();

      lifecycle.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.DISABLED, "leave");

      assertTrue(renewal.tokens.rotate(refresh).isPresent());
      assertFalse(renewal.tokens.checksAccountState());
      assertFalse(renewal.rememberMe.checksAccountState());
      assertTrue(new TokenService(new InMemoryRefreshTokenStore(), new Sha256TokenHasher(),
          kit.audit).withSignInGate(new CredentialStatusSignInGate(kit.credentials))
          .checksAccountState());
    }
  }

  @Nested
  @DisplayName("3. the status change revokes the tokens")
  class Revocation {

    @ParameterizedTest(name = "ACTIVE -> {0}")
    @EnumSource(value = CredentialStatus.class, names = {"DISABLED", "LOCKED", "COMPROMISED"})
    @DisplayName("transition with RevokingCredentialChangeListener, services without gate")
    void transitionRevokes(CredentialStatus target) {
      CredentialTestKit kit = kitWithAlice();
      Renewal renewal = new Renewal(kit, kit.clock, SubjectSignInGate.allowAll());
      InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
      JCustosVersionKey key = new JCustosVersionKey(TenantId.DEFAULT, ALICE_ID);
      JCustosVersion before = versions.current(key);
      CredentialLifecycleService lifecycle = kit.lifecycle().withCredentialChangeListener(
          RevokingCredentialChangeListener.builder().versionStore(versions)
              .rememberMe(renewal.rememberMe).refreshTokens(renewal.tokens).build());
      String refresh = renewal.tokens.issue(ALICE_ID).refreshToken();
      String cookie = renewal.rememberMe.issue(ALICE_ID, TTL).plainToken();

      assertInstanceOf(CredentialUpdateResult.Updated.class,
          lifecycle.transition(ALICE, CredentialStatus.ACTIVE, target, "sb08"));

      assertTrue(renewal.tokens.rotate(refresh).isEmpty());
      assertTrue(renewal.rememberMe.rotate(cookie).isEmpty());
      assertTrue(versions.current(key).value() > before.value(),
          "the security version must be raised");
      assertEquals(0, renewal.refreshRecordsOf(ALICE_ID));
      assertEquals(0, renewal.rememberMeRecordsOf(ALICE_ID));
    }

    @Test
    @DisplayName("statuses that do not shut the account leave the tokens to the gate")
    void mustChangeDoesNotNotify() {
      CredentialTestKit kit = kitWithAlice();
      List<CredentialChangeListener.Cause> causes = new CopyOnWriteArrayList<>();
      CredentialLifecycleService lifecycle = kit.lifecycle()
          .withCredentialChangeListener((user, cause, at) -> causes.add(cause));

      lifecycle.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.MUST_CHANGE, "x");
      lifecycle.transition(ALICE, CredentialStatus.MUST_CHANGE, CredentialStatus.LOCKED, "x");
      lifecycle.transition(ALICE, CredentialStatus.LOCKED, CredentialStatus.ACTIVE, "x");

      assertEquals(List.of(CredentialChangeListener.Cause.ACCOUNT_LOCKED), causes);
    }

    @Test
    @DisplayName("a failing listener is logged; the transition stays Updated")
    void failingListenerDoesNotFailTransition() {
      CredentialTestKit kit = kitWithAlice();
      CredentialLifecycleService lifecycle = kit.lifecycle()
          .withCredentialChangeListener((user, cause, at) -> {
            throw new IllegalStateException("listener down");
          });

      assertInstanceOf(CredentialUpdateResult.Updated.class,
          lifecycle.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.DISABLED, "x"));
      assertEquals(CredentialStatus.DISABLED, kit.status(ALICE));
    }

    @Test
    @DisplayName("MassCredentialStatusChange revokes both accounts' tokens")
    void massChangeRevokes() {
      CredentialTestKit kit = kitWithAlice();
      kit.register("bob", "bobs password", CredentialStatus.ACTIVE);
      Renewal renewal = new Renewal(kit, kit.clock, SubjectSignInGate.allowAll());
      RevokingCredentialChangeListener listener = RevokingCredentialChangeListener.builder()
          .rememberMe(renewal.rememberMe).refreshTokens(renewal.tokens).build();
      MassCredentialStatusChange mass = new MassCredentialStatusChange(
          kit.credentials, kit.audit, kit.clock).withCredentialChangeListener(listener);
      String aliceRefresh = renewal.tokens.issue(ALICE_ID).refreshToken();
      String bobRefresh = renewal.tokens.issue(BOB_ID).refreshToken();
      String bobCookie = renewal.rememberMe.issue(BOB_ID, TTL).plainToken();

      MassCredentialStatusChange.Report report = mass.forceAllToStatus(
          List.of(ALICE, "bob"), CredentialStatus.COMPROMISED, override());

      assertEquals(2, report.changed());
      assertEquals(0, report.revocationFailures());
      assertTrue(renewal.tokens.rotate(aliceRefresh).isEmpty());
      assertTrue(renewal.tokens.rotate(bobRefresh).isEmpty());
      assertTrue(renewal.rememberMe.rotate(bobCookie).isEmpty());
      assertEquals(0, renewal.refreshRecordsOf(ALICE_ID));
      assertEquals(0, renewal.refreshRecordsOf(BOB_ID));
      assertEquals(0, renewal.rememberMeRecordsOf(BOB_ID));
    }

    @Test
    @DisplayName("MassCredentialStatusChange counts a failing listener and goes on")
    void massChangeCountsListenerFailures() {
      CredentialTestKit kit = kitWithAlice();
      kit.register("bob", "bobs password", CredentialStatus.ACTIVE);
      Set<String> notified = ConcurrentHashMap.newKeySet();
      MassCredentialStatusChange mass = new MassCredentialStatusChange(
          kit.credentials, kit.audit, kit.clock).withCredentialChangeListener(
              (user, cause, at) -> {
                if (ALICE.equals(user)) {
                  throw new IllegalStateException("token store down");
                }
                notified.add(user);
              });

      MassCredentialStatusChange.Report report = mass.forceAllToStatus(
          List.of(ALICE, "bob"), CredentialStatus.DISABLED, override());

      assertEquals(2, report.changed());
      assertEquals(1, report.revocationFailures());
      assertEquals(Set.of("bob"), notified);
      assertEquals(2, report.total());
    }

    @Test
    @DisplayName("MassCredentialStatusChange to MUST_CHANGE does not call the listener")
    void massChangeMustChangeDoesNotNotify() {
      CredentialTestKit kit = kitWithAlice();
      Set<String> notified = ConcurrentHashMap.newKeySet();
      MassCredentialStatusChange mass = new MassCredentialStatusChange(
          kit.credentials, kit.audit, kit.clock)
          .withCredentialChangeListener((user, cause, at) -> notified.add(user));

      assertEquals(1, mass.forceAllToStatus(
          List.of(ALICE), CredentialStatus.MUST_CHANGE, override()).changed());
      assertTrue(notified.isEmpty());
    }

    private EmergencyPolicyOverride override() {
      return new EmergencyPolicyOverride(
          "INC-SB08",
          EmergencyPolicyOverride.Reason.OTHER,
          CredentialTestKit.T0.minusSeconds(60),
          CredentialTestKit.T0.plusSeconds(3600),
          "operator");
    }
  }

  @Nested
  @DisplayName("4. a rotation racing the status change")
  class Concurrency {

    @RepeatedTest(25)
    @DisplayName("no refresh record of alice survives a concurrent DISABLED")
    void rotationRacingDisable() throws InterruptedException {
      CredentialTestKit kit = kitWithAlice();
      TickingClock clock = new TickingClock(CredentialTestKit.T0);
      CredentialLifecycleService plain =
          new CredentialLifecycleService(kit.credentials, kit.audit, clock);
      Renewal renewal = new Renewal(kit, clock,
          new CredentialStatusSignInGate(kit.credentials, plain));
      CredentialLifecycleService lifecycle = plain.withCredentialChangeListener(
          RevokingCredentialChangeListener.builder().refreshTokens(renewal.tokens).build());
      AtomicReference<String> current =
          new AtomicReference<>(renewal.tokens.issue(ALICE_ID).refreshToken());
      CountDownLatch start = new CountDownLatch(1);

      Thread rotator = Thread.ofPlatform().start(() -> {
        await(start);
        for (int i = 0; i < 10_000; i++) {
          Optional<TokenService.TokenPair> next = renewal.tokens.rotate(current.get());
          if (next.isEmpty()) {
            return;
          }
          current.set(next.get().refreshToken());
        }
      });
      Thread operator = Thread.ofPlatform().start(() -> {
        await(start);
        lifecycle.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.DISABLED, "race");
      });
      start.countDown();
      rotator.join();
      operator.join();

      assertEquals(CredentialStatus.DISABLED, kit.status(ALICE));
      assertTrue(renewal.tokens.rotate(current.get()).isEmpty(),
          "the last token the rotator held must be dead");
      assertEquals(0, renewal.refreshRecordsOf(ALICE_ID),
          "no refresh record of alice may outlive the status change");
    }

    private static void await(CountDownLatch latch) {
      try {
        latch.await();
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
      }
    }
  }

  /**
   * A real clock that advances by one microsecond on every reading, so that two
   * readings never return the same instant and the "same tick" allowance of the
   * stores plays no part in the race.
   */
  private static final class TickingClock extends Clock {
    private final AtomicReference<Instant> now;

    TickingClock(Instant start) {
      this.now = new AtomicReference<>(start);
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now.updateAndGet(i -> i.plusNanos(1_000));
    }
  }

  /**
   * A credential store over a real {@link CredentialStore} that can lose an
   * account - the deleted-account case - or fail every read.
   */
  private static final class RemovableCredentialStore implements CredentialStore {
    private final CredentialStore delegate;
    private final Set<String> removed = ConcurrentHashMap.newKeySet();
    private volatile boolean failing;

    RemovableCredentialStore(CredentialStore delegate) {
      this.delegate = delegate;
    }

    void remove(String username) {
      removed.add(username);
    }

    void failReads() {
      failing = true;
    }

    @Override
    public Optional<CredentialRecord> findByUsername(String username) {
      if (failing) {
        throw new IllegalStateException("credential store unavailable");
      }
      return removed.contains(username) ? Optional.empty() : delegate.findByUsername(username);
    }

    @Override
    public CredentialUpdateResult updateHashIfCurrent(String username, String expected,
                                                      String next, Instant when) {
      return delegate.updateHashIfCurrent(username, expected, next, when);
    }

    @Override
    public CredentialUpdateResult updateStatusIfCurrent(String username,
                                                        CredentialStatus expected,
                                                        CredentialStatus next, Instant when) {
      return delegate.updateStatusIfCurrent(username, expected, next, when);
    }
  }
}
