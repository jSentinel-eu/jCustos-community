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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LockoutInfo;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptKey;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore;
import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.UnlockOutcome;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB07 (CWE-645) for the Eclipse-Store adapter. Here a lockout survives a restart, so a restart
 * is no way out of a lockout an attacker keeps on an account; the operator's unlock is. It must
 * survive the restart as well, and it must not lift anything else. Real storage in a temporary
 * directory, closed and opened again.
 */
@DisplayName("EclipseStoreLoginAttemptStore - an operator's unlock survives a restart (SB07)")
class EclipseStoreLockoutUnlockRestartTest {

  private static final Instant T0 = Instant.parse("2026-12-08T09:00:00Z");
  /** 5 failures within 30 min lock the account for 15 min. */
  private static final LoginAttemptConfiguration ACCOUNT = new LoginAttemptConfiguration(
      5, Duration.ofMinutes(30), Duration.ofMinutes(15), Duration.ofMinutes(15));
  private static final String HOME = "192.0.2.10";

  @TempDir
  Path tempDir;

  private static StoreBackedLoginAttemptPolicy policy(LoginAttemptStore store, Instant now) {
    return new StoreBackedLoginAttemptPolicy(store, LoginAttemptLimits.of(ACCOUNT),
        TenantId.DEFAULT, Clock.fixed(now, ZoneOffset.UTC), SubjectKeyCanonicalizer.defaults(),
        NoopJCustosAuditService.INSTANCE);
  }

  private static LoginAttemptContext ctx(String user, String address, Instant at) {
    return new LoginAttemptContext(user, address, null, at);
  }

  private static void lock(LoginAttemptStore store, String user) {
    StoreBackedLoginAttemptPolicy policy = policy(store, T0);
    for (int i = 0; i < ACCOUNT.failureThreshold(); i++) {
      LoginAttemptContext guess = ctx(user, "198.51.100." + (i + 1), T0);
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(guess), user + " " + i);
      policy.recordFailure(guess);
    }
  }

  @Test
  @DisplayName("lock admin and bob, list, unlock admin, restart: admin stays unlocked, bob stays locked")
  void unlockSurvivesRestartAndLiftsNothingElse() {
    LoginAttemptKey adminAccount = LoginAttemptKey.forAccount(TenantId.DEFAULT, "admin");
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      LoginAttemptStore store = storage.loginAttemptStore();
      lock(store, "admin");
      lock(store, "bob");
      StoreBackedLoginAttemptPolicy policy = policy(store, T0);

      List<LockoutInfo> lockouts = policy.lockouts(20);
      assertTrue(lockouts.stream().anyMatch(info -> info.scope() == LockoutInfo.Scope.ACCOUNT
          && info.userName().equals("admin")
          && info.lockedUntil().equals(T0.plus(ACCOUNT.initialLockout()))), lockouts.toString());

      UnlockOutcome outcome = policy.unlock(TenantId.DEFAULT, "Admin", "operator-1").getOrThrow();
      assertEquals(1 + ACCOUNT.failureThreshold(), outcome.keysReset(),
          "the account key and the five tuple keys of admin");
      assertFalse(storage.tables().loginAttempts.containsKey(adminAccount),
          "the persistent copy no longer holds the account key");
      assertTrue(storage.tables().loginAttempts.keys().stream()
              .noneMatch(key -> key.userId().equals("admin")),
          "nor any tuple key of admin");
      assertTrue(storage.tables().loginAttempts.containsKey(
          LoginAttemptKey.forAccount(TenantId.DEFAULT, "bob")), "bob's counter is kept");
    }

    Instant afterRestart = T0.plus(Duration.ofMinutes(2));
    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(tempDir)) {
      LoginAttemptStore store = reopened.loginAttemptStore();
      StoreBackedLoginAttemptPolicy policy = policy(store, afterRestart);
      // the operator opens the overview first, before any attempt has run since the restart
      List<LockoutInfo> afterReopen = policy.lockouts(20);
      assertTrue(afterReopen.stream().anyMatch(info -> info.scope() == LockoutInfo.Scope.ACCOUNT
              && info.userName().equals("bob")
              && info.lockedUntil().equals(T0.plus(ACCOUNT.initialLockout()))),
          "the surviving lockout is listed straight after the restart: " + afterReopen);
      assertTrue(afterReopen.stream().noneMatch(info -> info.userName().equals("admin")),
          "the lifted lockout is not: " + afterReopen);
      LoginAttemptContext owner = ctx("admin", HOME, afterRestart);
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(owner),
          "the unlock survived the restart");
      assertEquals(LoginAttemptDecision.allowed(), policy.confirmSuccess(owner));
      assertInstanceOf(LoginAttemptDecision.LockedOut.class,
          policy.beforeAttempt(ctx("bob", HOME, afterRestart)),
          "without an unlock, bob's lockout survives the restart");
      assertTrue(policy.lockoutOf(TenantId.DEFAULT, "bob").isPresent());
      assertTrue(policy.lockouts(20).stream()
          .anyMatch(info -> info.userName().equals("bob")), "still listed after the attempts");
    }
  }
}
