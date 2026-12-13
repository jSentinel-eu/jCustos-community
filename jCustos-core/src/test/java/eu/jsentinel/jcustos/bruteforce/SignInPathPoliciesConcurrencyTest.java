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
package eu.jsentinel.jcustos.bruteforce;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialStatusSignInGate;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static eu.jsentinel.jcustos.bruteforce.SignInPathPoliciesTest.ALICE;
import static eu.jsentinel.jcustos.bruteforce.SignInPathPoliciesTest.ALICE_ID;
import static eu.jsentinel.jcustos.bruteforce.SignInPathPoliciesTest.THRESHOLD;
import static eu.jsentinel.jcustos.bruteforce.SignInPathPoliciesTest.attempt;
import static eu.jsentinel.jcustos.bruteforce.SignInPathPoliciesTest.signIn;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S3 (WebAuthn-6): the separation of the sign-in paths and the administrative lock under
 * concurrency. Real policies, a real credential store and gate, real threads released together.
 */
@DisplayName("S3 - SignInPathPolicies under concurrency")
class SignInPathPoliciesConcurrencyTest {

  private static final int THREADS = 32;

  private final CredentialTestKit kit = new CredentialTestKit();

  private SignInPathPolicies policies() {
    kit.register(ALICE, "correct horse battery", CredentialStatus.ACTIVE);
    return SignInPathPolicies.builder(
            new InMemoryLoginAttemptPolicy(LoginAttemptConfiguration.defaults(), kit.clock,
                kit.audit))
        .clock(kit.clock)
        .auditService(kit.audit)
        .signInGate(new CredentialStatusSignInGate(kit.credentials, kit.lifecycle()))
        .build();
  }

  /** Runs every task on its own thread, released at once; returns the first failure, if any. */
  private static Throwable race(List<Runnable> tasks) throws InterruptedException {
    CountDownLatch ready = new CountDownLatch(tasks.size());
    CountDownLatch go = new CountDownLatch(1);
    CountDownLatch done = new CountDownLatch(tasks.size());
    AtomicReference<Throwable> failure = new AtomicReference<>();
    for (Runnable task : tasks) {
      Thread thread = new Thread(() -> {
        ready.countDown();
        try {
          go.await();
          task.run();
        } catch (Throwable t) {
          failure.compareAndSet(null, t);
        } finally {
          done.countDown();
        }
      });
      thread.setDaemon(true);
      thread.start();
    }
    assertTrue(ready.await(10, TimeUnit.SECONDS));
    go.countDown();
    assertTrue(done.await(30, TimeUnit.SECONDS), "every task must finish");
    return failure.get();
  }

  @RepeatedTest(5)
  @DisplayName("password guesses racing security-key and TOTP sign-ins lock the password path only")
  void passwordGuessesDoNotLockTheOtherPaths() throws InterruptedException {
    SignInPathPolicies policies = policies();
    AtomicInteger passwordAdmitted = new AtomicInteger();
    AtomicInteger secondFactorRefused = new AtomicInteger();
    List<Runnable> tasks = new ArrayList<>();
    for (int i = 0; i < THREADS; i++) {
      String address = "198.51.100." + (i + 1);
      tasks.add(() -> {
        LoginAttemptContext guess = attempt(address);
        if (policies.admit(SignInPath.PASSWORD, guess, TenantId.DEFAULT, null).admitted()) {
          passwordAdmitted.incrementAndGet();
          policies.recordFailure(SignInPath.PASSWORD, guess);
        }
      });
    }
    // fewer rightful sign-ins in flight per path than its threshold: an attempt in flight is a
    // reservation, and more of them than the threshold are refused whatever the password does
    for (int i = 0; i < 2 * (THRESHOLD - 1); i++) {
      SignInPath path = i % 2 == 0 ? SignInPath.SECURITY_KEY : SignInPath.TOTP;
      tasks.add(() -> {
        for (int round = 0; round < 10; round++) {
          if (!signIn(policies, path).admitted()) {
            secondFactorRefused.incrementAndGet();
          }
        }
      });
    }

    assertNull(race(tasks));

    assertTrue(passwordAdmitted.get() <= THRESHOLD,
        passwordAdmitted.get() + " password guesses were checked at a threshold of " + THRESHOLD);
    assertEquals(0, secondFactorRefused.get(),
        "no security-key or TOTP sign-in may be refused by password failures");
    assertInstanceOf(SignInPathDecision.LockedOut.class, signIn(policies, SignInPath.PASSWORD));
    assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(policies, SignInPath.SECURITY_KEY));
    assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(policies, SignInPath.TOTP));
  }

  @RepeatedTest(5)
  @DisplayName("parallel TOTP guesses: at most the threshold is checked, the other paths stay open")
  void parallelTotpGuessesRespectTheThreshold() throws InterruptedException {
    SignInPathPolicies policies = policies();
    AtomicInteger admitted = new AtomicInteger();
    AtomicInteger lockedOut = new AtomicInteger();
    CountDownLatch allDecided = new CountDownLatch(THREADS);
    List<Runnable> tasks = new ArrayList<>();
    for (int i = 0; i < THREADS; i++) {
      String address = "203.0.113." + (i + 1);
      tasks.add(() -> {
        LoginAttemptContext guess = attempt(address);
        SignInPathDecision decision =
            policies.admit(SignInPath.TOTP, guess, TenantId.DEFAULT, ALICE_ID);
        allDecided.countDown();
        if (decision.admitted()) {
          admitted.incrementAndGet();
          try {
            // every guess is checked while all others are already decided
            allDecided.await(10, TimeUnit.SECONDS);
          } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
          }
          policies.recordFailure(SignInPath.TOTP, guess);
        } else {
          assertInstanceOf(SignInPathDecision.LockedOut.class, decision);
          lockedOut.incrementAndGet();
        }
      });
    }

    assertNull(race(tasks));

    assertEquals(THRESHOLD, admitted.get(), "the reservations bound the parallel guesses");
    assertEquals(THREADS - THRESHOLD, lockedOut.get());
    assertInstanceOf(SignInPathDecision.LockedOut.class, signIn(policies, SignInPath.TOTP));
    for (SignInPath other : List.of(SignInPath.PASSWORD, SignInPath.SECURITY_KEY,
        SignInPath.RECOVERY_CODE, SignInPath.ENROLMENT_LINK)) {
      assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(policies, other), other.name());
    }
  }

  @RepeatedTest(5)
  @DisplayName("an administrative lock racing sign-ins: once it is set, every path refuses")
  void administrativeLockRacingSignIns() throws InterruptedException {
    SignInPathPolicies policies = policies();
    CountDownLatch locked = new CountDownLatch(1);
    AtomicInteger admittedAfterLock = new AtomicInteger();
    List<Runnable> tasks = new ArrayList<>();
    tasks.add(() -> {
      kit.lifecycle().transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.LOCKED,
          "admin");
      locked.countDown();
    });
    for (int i = 0; i < THREADS; i++) {
      SignInPath path = SignInPath.values()[1 + i % (SignInPath.values().length - 1)];
      tasks.add(() -> {
        // races the lock ...
        signIn(policies, path);
        // ... and after it, nothing gets through
        try {
          assertTrue(locked.await(10, TimeUnit.SECONDS));
        } catch (InterruptedException interrupted) {
          Thread.currentThread().interrupt();
          return;
        }
        if (signIn(policies, path).admitted()) {
          admittedAfterLock.incrementAndGet();
        }
      });
    }

    assertNull(race(tasks));

    assertEquals(0, admittedAfterLock.get());
    for (SignInPath path : List.of(SignInPath.SECURITY_KEY, SignInPath.TOTP,
        SignInPath.RECOVERY_CODE, SignInPath.ENROLMENT_LINK)) {
      assertEquals(new SignInPathDecision.AccountRefused(path), signIn(policies, path));
    }
  }

  @Test
  @DisplayName("unlocking one path while its failures and other paths' failures race")
  void unlockRacingFailures() throws InterruptedException {
    SignInPathPolicies policies = policies();
    SignInPathPoliciesTest.lock(policies, SignInPath.PASSWORD);
    SignInPathPoliciesTest.lock(policies, SignInPath.TOTP);
    LoginAttemptAdministration administration = policies.administration();
    List<Runnable> tasks = new ArrayList<>();
    tasks.add(() -> administration.unlock(SignInPath.TOTP, TenantId.DEFAULT, ALICE, "operator")
        .getOrThrow());
    for (int i = 0; i < THREADS; i++) {
      String address = "192.0.2." + (i + 1);
      tasks.add(() -> {
        LoginAttemptContext guess = attempt(address);
        if (policies.admit(SignInPath.PASSWORD, guess, TenantId.DEFAULT, null).admitted()) {
          policies.recordFailure(SignInPath.PASSWORD, guess);
        }
      });
    }

    assertNull(race(tasks));

    assertInstanceOf(SignInPathDecision.LockedOut.class, signIn(policies, SignInPath.PASSWORD),
        "the TOTP unlock does not lift the password path");
    assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(policies, SignInPath.TOTP));
    assertTrue(administration.lockoutOf(SignInPath.TOTP, TenantId.DEFAULT, ALICE).isEmpty());
  }
}
