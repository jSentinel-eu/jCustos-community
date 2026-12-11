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
package eu.jsentinel.jcustos.credential.lifecycle;

import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.change.PasswordChangeCommand;
import eu.jsentinel.jcustos.credential.change.PasswordChangeResult;
import eu.jsentinel.jcustos.credential.change.PasswordChangeService;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB88 (CWE-362): an administrator declares a credential compromised while the
 * holder of the leaked password changes it. With the shipped
 * {@code InMemoryCredentialStore} the compromise is never undone: whenever the
 * status change reports {@code Updated}, the account ends up {@code COMPROMISED}
 * and needs a rotation, whichever write came first. Real services, real store,
 * real threads.
 */
@DisplayName("SB88 — a status change racing a password change is never undone")
class StatusChangeRacesPasswordChangeTest {

  private static final String LEAKED = "leaked password 1";
  private static final String CHOSEN = "attacker chosen password 2";
  private static final int ROUNDS = 50;

  @Test
  @DisplayName("COMPROMISED written concurrently with a password change stays COMPROMISED, in 50 rounds")
  void compromiseSurvivesAConcurrentPasswordChange() throws Exception {
    int compromised = 0;
    ExecutorService pool = Executors.newFixedThreadPool(2);
    try {
      for (int round = 0; round < ROUNDS; round++) {
        CredentialTestKit kit = new CredentialTestKit();
        kit.register("alice", LEAKED, CredentialStatus.ACTIVE);
        kit.clock.advance(Duration.ofMinutes(1));
        CredentialLifecycleService lifecycle = kit.lifecycle();
        PasswordChangeService change = new PasswordChangeService(kit.credentials, kit.hashing,
            kit.validator, kit.inputPolicy, lifecycle, kit.clock);

        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);
        Future<CredentialUpdateResult> statusChange = pool.submit(() -> {
          ready.countDown();
          start.await();
          return lifecycle.transition("alice", CredentialStatus.ACTIVE,
              CredentialStatus.COMPROMISED, "breach");
        });
        Future<PasswordChangeResult> passwordChange = pool.submit(() -> {
          ready.countDown();
          start.await();
          return change.change(new PasswordChangeCommand("alice",
              SecretValue.ofString(LEAKED), SecretValue.ofString(CHOSEN)));
        });
        assertTrue(ready.await(10, TimeUnit.SECONDS), "callers did not start");
        start.countDown();
        CredentialUpdateResult status = statusChange.get(30, TimeUnit.SECONDS);
        PasswordChangeResult changed = passwordChange.get(30, TimeUnit.SECONDS);

        CredentialRecord stored = kit.credentials.findByUsername("alice").orElseThrow();
        int r = round;
        if (status instanceof CredentialUpdateResult.Updated) {
          compromised++;
          assertEquals(CredentialStatus.COMPROMISED, stored.status(),
              () -> "the password change undid the compromise (round " + r + ", change "
                  + changed + ")");
          assertTrue(stored.secretRotationRequired(),
              () -> "the compromise marker was lost (round " + r + ")");
        } else {
          // the password change won the compare-and-swap; the administrator sees Stale
          assertInstanceOf(CredentialUpdateResult.Stale.class, status);
          assertInstanceOf(PasswordChangeResult.Succeeded.class, changed);
          assertTrue(kit.passwordIs("alice", CHOSEN));
        }
      }
    } finally {
      pool.shutdownNow();
    }
    assertTrue(compromised > 0, "no round let the status change through");
  }
}
