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
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.history.InMemoryPasswordHistoryStore;
import eu.jsentinel.jcustos.credential.history.PasswordHistoryEntry;
import eu.jsentinel.jcustos.credential.history.PasswordHistoryPolicy;
import eu.jsentinel.jcustos.credential.history.PasswordHistoryService;
import eu.jsentinel.jcustos.credential.input.ContextAwarePasswordValidator;
import eu.jsentinel.jcustos.credential.input.PasswordContext;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.token.SelectorVerifierToken;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL043 (CWE-521): a reset no longer bypasses the password history and the context-aware
 * rules. Both are checked on the open link before it is claimed, so a refused password leaves
 * the link usable; the new envelope is recorded in the history after the write, and
 * {@link PasswordResetConsumeResult.Succeeded} names the account.
 *
 * <p>Real stores, the real hashing pipeline and the real token core; no test double.</p>
 */
@DisplayName("SL043 - the reset applies the password history and the context-aware rules")
class PasswordResetHistoryTest {

  private static final String P1 = "first earlier password";
  private static final String CURRENT = "the current password";
  private static final String P4 = "a brand new password";
  private static final PasswordHistoryPolicy RETAIN_3 = PasswordHistoryPolicy.retain(3);

  private final CredentialTestKit kit = new CredentialTestKit();
  private final InMemoryPasswordHistoryStore historyStore = new InMemoryPasswordHistoryStore();
  private final PasswordHistoryService history =
      new PasswordHistoryService(historyStore, kit.hashing);

  private PasswordResetService service() {
    return new PasswordResetService(kit.credentials, kit.resetTokens, kit.digests, kit.hashing,
        kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock, kit.audit)
        .withPasswordHistory(history, RETAIN_3)
        .withContextAwareValidation(new ContextAwarePasswordValidator(),
            record -> PasswordContext.fromEmail(record.username(),
                record.username() + "@example.org", TenantId.DEFAULT, Set.of()));
  }

  private void aliceWithHistory() {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);
    history.recordNew("alice", kit.hashing.hash(P1.toCharArray()).encodedHash(),
        CredentialTestKit.T0, RETAIN_3);
  }

  private static SelectorVerifierToken issue(PasswordResetService reset, String user) {
    return assertInstanceOf(ResetTokenCreationResult.Created.class,
        reset.issue(user, Duration.ofMinutes(15))).token();
  }

  private List<PasswordResetRejected.Reason> rejectionReasons() {
    return kit.audit.events.stream()
        .filter(PasswordResetRejected.class::isInstance)
        .map(event -> ((PasswordResetRejected) event).reason())
        .toList();
  }

  @Test
  @DisplayName("an earlier password: Failed (REUSED_PASSWORD), the link stays ISSUED; another password then succeeds with the account's name and joins the history")
  void earlierPasswordIsRefusedAndTheLinkSurvives() {
    aliceWithHistory();
    PasswordResetService reset = service();
    SelectorVerifierToken link = issue(reset, "alice");

    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        reset.consume(link.encode(), SecretValue.ofString(P1)));
    reset.flushRefusalAudit();
    assertEquals(List.of(PasswordResetRejected.Reason.REUSED_PASSWORD), rejectionReasons());
    assertTrue(kit.passwordIs("alice", CURRENT), "nothing written for a reused password");
    assertEquals(ResetTokenStatus.ISSUED,
        kit.resetTokens.findBySelector(link.selector()).orElseThrow().status());

    PasswordResetConsumeResult.Succeeded succeeded = assertInstanceOf(
        PasswordResetConsumeResult.Succeeded.class,
        reset.consume(link.encode(), SecretValue.ofString(P4)));

    assertEquals("alice", succeeded.username());
    assertTrue(kit.passwordIs("alice", P4));
    PasswordHistoryEntry newest = historyStore.recent("alice", 1).getFirst();
    assertEquals(kit.credentials.findByUsername("alice").orElseThrow().encodedHash(),
        newest.encodedHash());
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        kit.hashing.verify(P4.toCharArray(), newest.encodedHash()));
  }

  @Test
  @DisplayName("a link requested as ALICE: the history and the result use the record's name")
  void recordsNameIsUsed() {
    aliceWithHistory();
    PasswordResetService reset = service();
    SelectorVerifierToken link = issue(reset, "ALICE");

    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        reset.consume(link.encode(), SecretValue.ofString(P1)));
    PasswordResetConsumeResult.Succeeded succeeded = assertInstanceOf(
        PasswordResetConsumeResult.Succeeded.class,
        reset.consume(link.encode(), SecretValue.ofString(P4)));

    assertEquals("alice", succeeded.username());
    assertEquals(2, historyStore.size("alice"));
    assertEquals(0, historyStore.size("ALICE"));
  }

  @Test
  @DisplayName("a new password with the user name: Failed with NEW_PASSWORD_REJECTED in the audit, the link stays usable")
  void contextRuleIsApplied() {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);
    PasswordResetService reset = service();
    SelectorVerifierToken link = issue(reset, "alice");

    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        reset.consume(link.encode(), SecretValue.ofString("alice2026!secret")));
    reset.flushRefusalAudit();

    assertEquals(List.of(PasswordResetRejected.Reason.NEW_PASSWORD_REJECTED), rejectionReasons());
    assertTrue(kit.passwordIs("alice", CURRENT));
    assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        reset.consume(link.encode(), SecretValue.ofString(P4)));
  }

  @Test
  @DisplayName("refusals for reuse count towards the bound of the link: after five, the link is retired")
  void reuseRefusalsRetireTheLink() {
    aliceWithHistory();
    PasswordResetService reset = service();
    SelectorVerifierToken link = issue(reset, "alice");

    for (int i = 0; i < PasswordResetService.MAX_SAME_SECRET_REFUSALS; i++) {
      assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
          reset.consume(link.encode(), SecretValue.ofString(P1)));
    }

    assertEquals(ResetTokenStatus.EXPIRED,
        kit.resetTokens.findBySelector(link.selector()).orElseThrow().status(),
        "an open link must not answer unlimited guesses of earlier passwords");
    assertSame(PasswordResetConsumeResult.Failed.INSTANCE,
        reset.consume(link.encode(), SecretValue.ofString(P4)));
    assertTrue(kit.passwordIs("alice", CURRENT));
  }

  @Test
  @DisplayName("without the seams an earlier password is accepted as before")
  void withoutTheSeamsNothingChanges() {
    aliceWithHistory();
    PasswordResetService plain = new PasswordResetService(kit.credentials, kit.resetTokens,
        kit.digests, kit.hashing, kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock,
        kit.audit);
    SelectorVerifierToken link = issue(plain, "alice");

    assertEquals(new PasswordResetConsumeResult.Succeeded("alice"),
        plain.consume(link.encode(), SecretValue.ofString(P1)));
    assertEquals(1, historyStore.size("alice"), "nothing recorded without the seam");
  }
}
