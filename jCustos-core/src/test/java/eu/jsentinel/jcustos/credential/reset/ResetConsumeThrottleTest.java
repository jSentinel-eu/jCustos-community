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

import eu.jsentinel.jcustos.audit.PasswordResetRejected;
import eu.jsentinel.jcustos.credential.CountingHashing;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.token.SelectorVerifierToken;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL046 (CWE-799, decision SL046-D2): with a throttle, the consume of reset links is limited per
 * client address by the shipped {@code RESET_CONSUME} limit - a delay after 10 and a block after
 * 30 consumes within 15 minutes; since SC183 the service refuses the delayed ones as well (see
 * {@link ResetRequestDelayHandlingTest}). A refused consume reads nothing and runs no KDF; without
 * a client address nothing is counted.
 *
 * <p>Real stores, the real throttle over {@link AbuseLimitsPolicy#defaults()}, the real hashing
 * pipeline behind a counting JDK proxy.</p>
 */
@DisplayName("SL046 - consuming reset links is throttled per client address")
class ResetConsumeThrottleTest {

  private static final String CLIENT = "198.51.100.7";
  private static final String OTHER_CLIENT = "198.51.100.8";
  private static final int BLOCK_AT = 30;
  private static final String NEW_PASSWORD = "a brand new password";

  private final CredentialTestKit kit = new CredentialTestKit();
  private final CountingHashing counting = new CountingHashing(kit.hashing);
  private final InMemoryAbuseDetectionService throttle =
      new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), kit.audit);

  private PasswordResetService service() {
    return new PasswordResetService(kit.credentials, kit.resetTokens, kit.digests,
        counting.service, kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock, kit.audit)
        .withAbuseDetection(throttle);
  }

  @Test
  @DisplayName("thirty guessed links from one address, then even a valid link from it is refused without a KDF run; another address still redeems")
  void guessedLinksExhaustTheBudgetOfTheAddress() {
    kit.register("alice", "the current password", CredentialStatus.ACTIVE);
    PasswordResetService reset = service();
    SelectorVerifierToken link = assertInstanceOf(ResetTokenCreationResult.Created.class,
        reset.issue("alice", Duration.ofMinutes(15))).token();

    for (int i = 0; i < BLOCK_AT; i++) {
      assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
          reset.consume("garbage-" + i, SecretValue.ofString(NEW_PASSWORD), CLIENT));
    }
    counting.reset();

    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        reset.consume(link.encode(), SecretValue.ofString(NEW_PASSWORD), CLIENT));
    assertEquals(0, counting.verifications.get() + counting.hashes.get(),
        "a refused consume runs no KDF");
    assertEquals(ResetTokenStatus.ISSUED,
        kit.resetTokens.findBySelector(link.selector()).orElseThrow().status());
    reset.flushRefusalAudit();
    assertTrue(kit.audit.events.stream()
            .filter(PasswordResetRejected.class::isInstance)
            .map(PasswordResetRejected.class::cast)
            .anyMatch(event -> event.reason() == PasswordResetRejected.Reason.THROTTLED),
        "the refusal is audited as THROTTLED");

    assertEquals(new PasswordResetConsumeResult.Succeeded("alice"),
        reset.consume(link.encode(), SecretValue.ofString(NEW_PASSWORD), OTHER_CLIENT));
  }

  @Test
  @DisplayName("without a client address the consume is not limited, as before")
  void withoutAnAddressNothingIsCounted() {
    kit.register("alice", "the current password", CredentialStatus.ACTIVE);
    PasswordResetService reset = service();
    SelectorVerifierToken link = assertInstanceOf(ResetTokenCreationResult.Created.class,
        reset.issue("alice", Duration.ofMinutes(15))).token();

    for (int i = 0; i < 2 * BLOCK_AT; i++) {
      reset.consume("garbage-" + i, SecretValue.ofString(NEW_PASSWORD));
    }

    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        reset.consume(link.encode(), SecretValue.ofString(NEW_PASSWORD)));
  }
}
