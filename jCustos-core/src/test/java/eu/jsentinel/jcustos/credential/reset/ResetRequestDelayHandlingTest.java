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
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.abuse.AbuseDecision;
import eu.jsentinel.jcustos.credential.abuse.AbuseDetectionService;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.token.SelectorVerifierToken;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;

/**
 * SC183 (CWE-799, decision SC183-D1): {@link PasswordResetService#withAbuseDetection} refuses an
 * {@link AbuseDecision.Delay} like a block. The service cannot pause, and
 * {@link ResetTokenCreationResult} cannot tell the adapter about a pause, so until 00.86.00 the
 * delay threshold of {@link AbuseLimitsPolicy#defaults()} was a dead step and six links per
 * account and hour went out.
 *
 * <p>The throttle is the real {@link InMemoryAbuseDetectionService} over the defaults, wrapped in
 * a JDK dynamic proxy that records every decision of {@code admit}, so the test checks the mapping
 * decision to result explicitly.</p>
 */
@DisplayName("SC183 - the reset service refuses a delay of the throttle")
class ResetRequestDelayHandlingTest {

  private static final String CLIENT = "203.0.113.7";
  private static final Duration TTL = Duration.ofMinutes(15);
  private static final String NEW_PASSWORD = "a brand new password";

  private final CredentialTestKit kit = new CredentialTestKit();
  private final List<AbuseDecision> decisions = new CopyOnWriteArrayList<>();
  private final AbuseDetectionService throttle = recording(
      new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), kit.audit), decisions);

  private PasswordResetService service() {
    return new PasswordResetService(kit.credentials, kit.resetTokens, kit.digests, kit.hashing,
        kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock, kit.audit)
        .withAbuseDetection(throttle);
  }

  @Test
  @DisplayName("seven requests: Created for 1 to 3, Blocked for 4 (delay) to 7 (block); every refusal is audited as THROTTLED and the third link stays valid")
  void delayRefusesFromTheFourthRequest() {
    kit.register("alice", "the current password", CredentialStatus.ACTIVE);
    PasswordResetService reset = service();

    List<ResetTokenCreationResult> results = new ArrayList<>();
    for (int i = 0; i < 7; i++) {
      results.add(reset.issue("alice", TTL, CLIENT));
      kit.clock.advance(Duration.ofSeconds(1));
    }

    for (int i = 0; i < 3; i++) {
      assertInstanceOf(AbuseDecision.Allow.class, decisions.get(i), "decision " + (i + 1));
      assertInstanceOf(ResetTokenCreationResult.Created.class, results.get(i),
          "request " + (i + 1));
    }
    for (int i = 3; i < 6; i++) {
      assertInstanceOf(AbuseDecision.Delay.class, decisions.get(i), "decision " + (i + 1));
      assertSame(ResetTokenCreationResult.Blocked.INSTANCE, results.get(i),
          "request " + (i + 1) + ": a delay refuses");
    }
    assertInstanceOf(AbuseDecision.Block.class, decisions.get(6), "decision 7");
    assertSame(ResetTokenCreationResult.Blocked.INSTANCE, results.get(6), "request 7");

    reset.flushRefusalAudit();
    int throttled = kit.audit.events.stream()
        .filter(PasswordResetRejected.class::isInstance)
        .map(PasswordResetRejected.class::cast)
        .filter(event -> event.reason() == PasswordResetRejected.Reason.THROTTLED)
        .mapToInt(PasswordResetRejected::refusals)
        .sum();
    assertEquals(4, throttled, "requests 4 to 7 are audited as THROTTLED");

    String third = ((ResetTokenCreationResult.Created) results.get(2)).token().encode();
    assertEquals(new PasswordResetConsumeResult.Succeeded("alice"),
        reset.consume(third, SecretValue.ofString(NEW_PASSWORD)),
        "a refused request retires no link: the third one still works");
  }

  @Test
  @DisplayName("an unknown user name gets the same answer from the fourth request on")
  void unknownUserIsRefusedAlike() {
    PasswordResetService reset = service();
    for (int i = 0; i < 3; i++) {
      assertSame(ResetTokenCreationResult.UnknownUser.INSTANCE,
          reset.issue("mallory", TTL, "203.0.113.8"));
      kit.clock.advance(Duration.ofSeconds(1));
    }
    assertSame(ResetTokenCreationResult.Blocked.INSTANCE,
        reset.issue("mallory", TTL, "203.0.113.8"));
    assertInstanceOf(AbuseDecision.Delay.class, decisions.getLast());
  }

  @Test
  @DisplayName("consume: from the eleventh link of one address within 15 minutes the delay refuses, even a valid link")
  void consumeDelayRefuses() {
    kit.register("alice", "the current password", CredentialStatus.ACTIVE);
    PasswordResetService reset = service();
    SelectorVerifierToken token = assertInstanceOf(ResetTokenCreationResult.Created.class,
        reset.issue("alice", TTL)).token();
    String link = token.encode();
    decisions.clear();

    for (int i = 0; i < 10; i++) {
      assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
          reset.consume("garbage-" + i, SecretValue.ofString(NEW_PASSWORD), CLIENT));
    }
    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        reset.consume(link, SecretValue.ofString(NEW_PASSWORD), CLIENT));

    assertInstanceOf(AbuseDecision.Delay.class, decisions.getLast(), "the eleventh is delayed");
    assertEquals(ResetTokenStatus.ISSUED,
        kit.resetTokens.findBySelector(token.selector()).orElseThrow().status(),
        "a refused consume does not claim the link");
    assertEquals(new PasswordResetConsumeResult.Succeeded("alice"),
        reset.consume(link, SecretValue.ofString(NEW_PASSWORD), "203.0.113.9"),
        "another address redeems it");
  }

  /** A JDK proxy over {@code delegate} that records every decision of {@code admit}. */
  private static AbuseDetectionService recording(AbuseDetectionService delegate,
                                                 List<AbuseDecision> decisions) {
    return (AbuseDetectionService) Proxy.newProxyInstance(
        AbuseDetectionService.class.getClassLoader(),
        new Class<?>[] {AbuseDetectionService.class},
        (proxy, method, args) -> {
          Object result;
          try {
            result = method.invoke(delegate, args);
          } catch (InvocationTargetException failure) {
            throw failure.getCause();
          }
          if (method.getName().equals("admit")) {
            decisions.add((AbuseDecision) result);
          }
          return result;
        });
  }
}
