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
package eu.jsentinel.jcustos.credential.change;

import eu.jsentinel.jcustos.audit.PasswordChangeRejected;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CountingHashing;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.history.InMemoryPasswordHistoryStore;
import eu.jsentinel.jcustos.credential.history.PasswordHistoryEntry;
import eu.jsentinel.jcustos.credential.history.PasswordHistoryPolicy;
import eu.jsentinel.jcustos.credential.history.PasswordHistoryService;
import eu.jsentinel.jcustos.credential.input.ContextAwarePasswordValidator;
import eu.jsentinel.jcustos.credential.input.PasswordContext;
import eu.jsentinel.jcustos.credential.input.PasswordInputViolation;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL043 (CWE-521, CWE-203): the password history and the context-aware rules are built into
 * {@link PasswordChangeService}. The history is consulted only after the current password has
 * verified, so it is no oracle for earlier passwords; the context-aware rules are free and run
 * with the structural check.
 *
 * <p>Real stores and the real hashing pipeline; the KDF runs are counted by a JDK proxy over
 * the real pipeline ({@link CountingHashing}).</p>
 */
@DisplayName("SL043 - password history and context-aware rules in the password change")
class PasswordChangeHistoryTest {

  private static final String P1 = "first earlier password";
  private static final String P2 = "second earlier password";
  private static final String CURRENT = "the current password";
  private static final String P4 = "a brand new password";
  private static final PasswordHistoryPolicy RETAIN_3 = PasswordHistoryPolicy.retain(3);

  private final CredentialTestKit kit = new CredentialTestKit();
  private final CountingHashing counting = new CountingHashing(kit.hashing);
  private final InMemoryPasswordHistoryStore historyStore = new InMemoryPasswordHistoryStore();
  private final PasswordHistoryService history =
      new PasswordHistoryService(historyStore, counting.service);

  /** alice with P1, P2 and the current password in her history. */
  private void aliceWithHistory() {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);
    history.recordNew("alice", kit.hashing.hash(P1.toCharArray()).encodedHash(),
        CredentialTestKit.T0, RETAIN_3);
    history.recordNew("alice", kit.hashing.hash(P2.toCharArray()).encodedHash(),
        CredentialTestKit.T0.plusSeconds(1), RETAIN_3);
    history.recordNew("alice",
        kit.credentials.findByUsername("alice").orElseThrow().encodedHash(),
        CredentialTestKit.T0.plusSeconds(2), RETAIN_3);
  }

  private PasswordChangeService service() {
    return new PasswordChangeService(kit.credentials, counting.service, kit.validator,
        kit.inputPolicy, kit.lifecycle(), kit.clock)
        .withAuditService(kit.audit)
        .withPasswordHistory(history, RETAIN_3);
  }

  private static PasswordChangeCommand command(String user, String current, String next) {
    return new PasswordChangeCommand(user, SecretValue.ofString(current),
        SecretValue.ofString(next));
  }

  @Test
  @DisplayName("a wrong current password with an earlier password as the new one: CurrentPasswordRejected after exactly one verification - the history is not asked")
  void historyIsNotAskedBeforeTheVerification() {
    aliceWithHistory();
    counting.reset();

    PasswordChangeResult result = service().change(command("alice", "wrong guess", P1));

    assertSame(PasswordChangeResult.CurrentPasswordRejected.INSTANCE, result,
        "'reused' before the verification would tell a session thief which passwords alice used");
    assertEquals(1, counting.verifications.get(),
        "only the current password may be verified before it is proven");
  }

  @Test
  @DisplayName("the right current password with an earlier password: NewPasswordRejected(REUSED), the stored hash unchanged and audited as NEW_PASSWORD_REJECTED/REUSED")
  void earlierPasswordIsRefusedAfterTheVerification() {
    aliceWithHistory();
    String before = kit.credentials.findByUsername("alice").orElseThrow().encodedHash();

    PasswordChangeResult result = service().change(command("alice", CURRENT, P1));

    PasswordChangeResult.NewPasswordRejected rejected =
        assertInstanceOf(PasswordChangeResult.NewPasswordRejected.class, result);
    assertEquals(PasswordInputViolation.REUSED, rejected.violation());
    assertEquals(before, kit.credentials.findByUsername("alice").orElseThrow().encodedHash());
    PasswordChangeRejected event = assertInstanceOf(PasswordChangeRejected.class,
        kit.audit.events.getLast());
    assertEquals(PasswordChangeRejected.Reason.NEW_PASSWORD_REJECTED, event.reason());
    assertEquals(PasswordInputViolation.REUSED, event.violation());
  }

  @Test
  @DisplayName("a new password outside the history: Succeeded, and the history holds its envelope under the record's name - also when the command spells the name differently")
  void newPasswordIsRecordedUnderTheRecordsName() {
    aliceWithHistory();

    PasswordChangeResult result = service().change(command("ALICE", CURRENT, P4));

    assertInstanceOf(PasswordChangeResult.Succeeded.class, result);
    assertTrue(kit.passwordIs("alice", P4));
    PasswordHistoryEntry newest = historyStore.recent("alice", 1).getFirst();
    assertEquals(kit.credentials.findByUsername("alice").orElseThrow().encodedHash(),
        newest.encodedHash(), "the stored envelope is the one recorded");
    assertInstanceOf(CredentialVerificationResult.Verified.class,
        kit.hashing.verify(P4.toCharArray(), newest.encodedHash()));
    assertEquals(0, historyStore.size("ALICE"),
        "the spelling of the command must not open a second history");
    // ... and the password just replaced is refused as an earlier one by the next change
    PasswordChangeResult again = service().change(command("alice", P4, CURRENT));
    assertEquals(PasswordInputViolation.REUSED,
        assertInstanceOf(PasswordChangeResult.NewPasswordRejected.class, again).violation());
  }

  @Test
  @DisplayName("a history entry whose provider is no longer registered: VerificationUnavailable, nothing written")
  void unverifiableHistoryIsNotPassed() {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);
    String orphaned = kit.hashing.hash(P1.toCharArray()).encodedHash().replace(
        "$prov=" + Pbkdf2ParameterNames.PROVIDER_ID + "$", "$prov=retired-provider$");
    historyStore.appendAndTrim("alice", new PasswordHistoryEntry(orphaned, CredentialTestKit.T0), 3);
    String before = kit.credentials.findByUsername("alice").orElseThrow().encodedHash();

    PasswordChangeResult result = service().change(command("alice", CURRENT, P4));

    assertSame(PasswordChangeResult.VerificationUnavailable.INSTANCE, result);
    assertEquals(before, kit.credentials.findByUsername("alice").orElseThrow().encodedHash());
    assertEquals(1, historyStore.size("alice"), "nothing recorded either");
  }

  @Test
  @DisplayName("a new password with the user name: NewPasswordRejected(CONTAINS_USERNAME) without a KDF run, whatever the current password")
  void contextRuleRunsBeforeTheKdf() {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);
    PasswordChangeService service = new PasswordChangeService(kit.credentials, counting.service,
        kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock)
        .withContextAwareValidation(new ContextAwarePasswordValidator(),
            record -> PasswordContext.fromEmail(record.username(), "alice@example.org",
                TenantId.DEFAULT, Set.of("jcustos")));
    counting.reset();

    PasswordChangeResult withName = service.change(command("alice", "wrong guess", "Alice2026!xyz"));
    PasswordChangeResult withTerm = service.change(command("alice", CURRENT, "my jCustos secret"));

    assertEquals(PasswordInputViolation.CONTAINS_USERNAME,
        assertInstanceOf(PasswordChangeResult.NewPasswordRejected.class, withName).violation());
    assertEquals(PasswordInputViolation.CONTAINS_FORBIDDEN_TERM,
        assertInstanceOf(PasswordChangeResult.NewPasswordRejected.class, withTerm).violation());
    assertEquals(0, counting.verifications.get(), "the context rules are free");
    assertTrue(kit.passwordIs("alice", CURRENT));
    assertInstanceOf(PasswordChangeResult.Succeeded.class,
        service.change(command("alice", CURRENT, P4)));
  }

  @Test
  @DisplayName("a context that cannot be built fails closed with VerificationUnavailable")
  void unavailableContextFailsClosed() {
    kit.register("alice", CURRENT, CredentialStatus.ACTIVE);
    PasswordChangeService throwing = new PasswordChangeService(kit.credentials, counting.service,
        kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock)
        .withContextAwareValidation(new ContextAwarePasswordValidator(), record -> {
          throw new IllegalStateException("directory down");
        });
    PasswordChangeService empty = new PasswordChangeService(kit.credentials, counting.service,
        kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock)
        .withContextAwareValidation(new ContextAwarePasswordValidator(), record -> null);

    assertSame(PasswordChangeResult.VerificationUnavailable.INSTANCE,
        throwing.change(command("alice", CURRENT, P4)));
    assertSame(PasswordChangeResult.VerificationUnavailable.INSTANCE,
        empty.change(command("alice", CURRENT, P4)));
    assertTrue(kit.passwordIs("alice", CURRENT));
  }

  @Test
  @DisplayName("without the new seams an earlier password is accepted as before")
  void withoutTheSeamsNothingChanges() {
    aliceWithHistory();
    PasswordChangeService plain = new PasswordChangeService(kit.credentials, kit.hashing,
        kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock);

    assertInstanceOf(PasswordChangeResult.Succeeded.class,
        plain.change(command("alice", CURRENT, P1)));
    assertEquals(3, historyStore.size("alice"), "nothing is recorded without the seam");
  }
}
