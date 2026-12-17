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
package eu.jsentinel.jcustos.authentication.totp.service;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.TotpEnrolled;
import eu.jsentinel.jcustos.audit.TotpEnrolmentRejected;
import eu.jsentinel.jcustos.audit.TotpReset;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.credential.token.single.ClaimOutcome;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;

import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.ADMIN;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.ALICE;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.ISSUER;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.TENANT;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.attempt;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.error;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.secret;
import static eu.jsentinel.jcustos.authentication.totp.service.TotpFixture.session;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * RF09 of 00.86.00: an administrator's reset or a removal by the holder that runs while a
 * confirmation is between the claim of its enrolment token and the activation of the credential
 * must not be overtaken by that activation. The enrolment-token store is wrapped in a JDK proxy
 * that, right after a successful claim, runs the reset or the removal on another thread and waits
 * for it - so the interleaving the finding describes happens on every run. Everything else is the
 * real implementation ({@link TotpFixture}); no mocks.
 */
@DisplayName("RF09 - a reset or removal during a confirmation leaves no credential behind")
class TotpResetRacingConfirmationTest {

  private final TotpFixture f = new TotpFixture();
  private final TotpEnrolmentService plain = f.enrolment();
  /** Runs once, right after the next successful claim of an enrolment token. */
  private final AtomicReference<Runnable> afterClaim = new AtomicReference<>();
  private final TotpEnrolmentService racing = enrolmentOver(f.credentials, pausingAfterClaim());
  private final TotpAdministration administration = f.administration();

  private TotpEnrolmentService enrolmentOver(TotpCredentialStore credentials,
                                             SingleUseTokenStore<TotpEnrolmentRecord> tokens) {
    return new TotpEnrolmentService(credentials, tokens, f.cipher, f.eligibility, f.stepUp,
        f.paths, ISSUER).withClock(f.kit.clock).withAudit(f.kit.audit)
        .withOtherSecondFactors(f.otherFactors);
  }

  /** The real enrolment store; after a successful claim it runs {@link #afterClaim} once. */
  @SuppressWarnings("unchecked")
  private SingleUseTokenStore<TotpEnrolmentRecord> pausingAfterClaim() {
    InvocationHandler handler = (proxy, method, args) -> {
      Object result = invoke(f.enrolments, method, args);
      if (method.getName().equals("claim") && result instanceof ClaimOutcome.Claimed<?>) {
        Runnable hook = afterClaim.getAndSet(null);
        if (hook != null) {
          runConcurrently(hook);
        }
      }
      return result;
    };
    return (SingleUseTokenStore<TotpEnrolmentRecord>) Proxy.newProxyInstance(
        SingleUseTokenStore.class.getClassLoader(), new Class<?>[] {SingleUseTokenStore.class},
        handler);
  }

  private static Object invoke(Object target, Method method, Object[] args)
      throws Throwable {
    try {
      return method.invoke(target, args);
    } catch (InvocationTargetException failure) {
      throw failure.getCause();
    }
  }

  /** Runs {@code hook} on a thread of its own and waits for it: the "concurrent" request. */
  private static void runConcurrently(Runnable hook) {
    Thread other = Thread.ofPlatform().name("rf09-concurrent-request").start(hook);
    try {
      assertTrue(other.join(Duration.ofSeconds(10)), "the concurrent request did not finish");
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
      fail("interrupted while waiting for the concurrent request");
    }
  }

  /** Enrols the subject with a fresh password and the current code over the plain service. */
  private void enrol(SubjectId subject) {
    f.freshPassword(subject);
    TotpEnrolment started = start(plain, subject);
    plain.confirm(TENANT, subject, attempt(subject), started.enrolmentToken(),
        secret(new TotpFixture.App(started).codeAt(f.kit.clock.instant()))).getOrThrow();
  }

  private static TotpEnrolment start(TotpEnrolmentService service, SubjectId subject) {
    return service.start(TENANT, subject, session(subject), subject.value() + "@example.org")
        .getOrThrow();
  }

  private Result<TotpActivation, TotpEnrolmentError> confirm(TotpEnrolmentService service,
                                                             TotpEnrolment started) {
    return service.confirm(TENANT, ALICE, attempt(ALICE), started.enrolmentToken(),
        secret(new TotpFixture.App(started).codeAt(f.kit.clock.instant())));
  }

  private static TotpAdminAction action() {
    return new TotpAdminAction(TENANT, ADMIN, "secret may have leaked, ticket 4712",
        session(ADMIN));
  }

  /** The outcome of the concurrent request, which must have run after the claim. */
  private <T> T ranOnce(AtomicReference<T> outcome) {
    assertNull(afterClaim.get(), "the concurrent request ran after the claim");
    T value = outcome.get();
    assertNotNull(value, "the concurrent request produced an outcome");
    return value;
  }

  private void assertConfirmationRefused(Result<TotpActivation, TotpEnrolmentError> confirmed) {
    assertInstanceOf(TotpEnrolmentError.EnrolmentInvalid.class, error(confirmed),
        "the confirmation must not activate a credential after the reset");
    assertTrue(f.credentials.find(TENANT, ALICE).isEmpty(),
        "after both requests the account holds no TOTP credential");
    assertEquals(TotpEnrolmentRejected.Reason.REMOVED_DURING_CONFIRMATION,
        f.events(TotpEnrolmentRejected.class).getLast().reason());
  }

  @Test
  @DisplayName("an administrator's reset after the claim refuses the activation of the new secret")
  void adminResetBetweenClaimAndActivation() {
    enrol(ALICE);
    f.advance(Duration.ofMinutes(1));
    f.freshTotpProof(ALICE);
    TotpEnrolment replacement = start(racing, ALICE);
    f.prove(ADMIN, AuthenticationProof.totp(f.kit.clock.instant()));
    AtomicReference<Result<TotpResetOutcome, TotpAdministrationError>> reset =
        new AtomicReference<>();
    afterClaim.set(() -> reset.set(administration.reset(TENANT, ALICE, action())));

    Result<TotpActivation, TotpEnrolmentError> confirmed = confirm(racing, replacement);

    TotpResetOutcome outcome = ranOnce(reset).getOrThrow();
    assertTrue(outcome.credentialRemoved(), "the reset removed the old credential");
    assertEquals(0, outcome.enrolmentsRetired(), "the claimed enrolment was no longer open");
    assertConfirmationRefused(confirmed);
    assertEquals(1, f.events(TotpEnrolled.class).size(), "only the first enrolment was activated");
    assertEquals("admin", f.events(TotpReset.class).getLast().actor());
  }

  @Test
  @DisplayName("a removal by the holder after the claim refuses the activation as well")
  void holderRemovalBetweenClaimAndActivation() {
    enrol(ALICE);
    f.advance(Duration.ofMinutes(1));
    f.freshTotpProof(ALICE);
    TotpEnrolment replacement = start(racing, ALICE);
    AtomicReference<Result<Boolean, TotpEnrolmentError>> removal = new AtomicReference<>();
    afterClaim.set(() -> removal.set(plain.remove(TENANT, ALICE, session(ALICE))));

    Result<TotpActivation, TotpEnrolmentError> confirmed = confirm(racing, replacement);

    assertTrue(ranOnce(removal).getOrThrow(), "the holder removed the old credential");
    assertConfirmationRefused(confirmed);
    assertEquals(TotpEnrolmentService.HOLDER_REMOVAL_REASON,
        f.events(TotpReset.class).getLast().reason());
  }

  @Test
  @DisplayName("a reset that only retired a newer enrolment refuses the activation too")
  void resetWithoutCredentialBetweenClaimAndActivation() {
    f.freshPassword(ALICE);
    TotpEnrolment first = start(racing, ALICE);
    f.prove(ADMIN, AuthenticationProof.totp(f.kit.clock.instant()));
    AtomicReference<Result<TotpResetOutcome, TotpAdministrationError>> reset =
        new AtomicReference<>();
    afterClaim.set(() -> {
      // a second start while the first confirmation is under way, then the reset
      start(plain, ALICE).destroy();
      reset.set(administration.reset(TENANT, ALICE, action()));
    });

    Result<TotpActivation, TotpEnrolmentError> confirmed = confirm(racing, first);

    TotpResetOutcome outcome = ranOnce(reset).getOrThrow();
    assertFalse(outcome.credentialRemoved());
    assertEquals(1, outcome.enrolmentsRetired(), "the reset reported success");
    assertConfirmationRefused(confirmed);
    assertTrue(f.events(TotpEnrolled.class).isEmpty());
  }

  @Test
  @DisplayName("after the refused confirmation the holder enrols again from the start")
  void enrolsAgainAfterwards() {
    adminResetBetweenClaimAndActivation();
    f.nextStep();
    f.freshPassword(ALICE);
    TotpEnrolment fresh = start(plain, ALICE);
    assertTrue(confirm(plain, fresh).isSuccess(), "a confirmation after the reset activates");
    assertTrue(f.credentials.find(TENANT, ALICE).isPresent());
  }

  @Test
  @DisplayName("a removal epoch that cannot be read fails closed and consumes nothing")
  void unreadableEpochFailsClosed() {
    TotpCredentialStore broken = (TotpCredentialStore) Proxy.newProxyInstance(
        TotpCredentialStore.class.getClassLoader(), new Class<?>[] {TotpCredentialStore.class},
        (proxy, method, args) -> {
          if (method.getName().equals("removalEpoch")) {
            throw new IllegalStateException("store down");
          }
          return invoke(f.credentials, method, args);
        });
    f.freshPassword(ALICE);
    TotpEnrolment started = start(plain, ALICE);

    assertInstanceOf(TotpEnrolmentError.Unavailable.class,
        error(confirm(enrolmentOver(broken, f.enrolments), started)));
    assertTrue(f.credentials.find(TENANT, ALICE).isEmpty());
    assertTrue(confirm(plain, started).isSuccess(), "the enrolment stayed pending");
  }
}
