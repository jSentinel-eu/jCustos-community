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
package eu.jsentinel.jcustos.credential;

import eu.jsentinel.jcustos.util.SubjectNamePolicy;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CredentialStatusChanged;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.change.PasswordChangeCommand;
import eu.jsentinel.jcustos.credential.change.PasswordChangeResult;
import eu.jsentinel.jcustos.credential.change.PasswordChangeService;
import eu.jsentinel.jcustos.credential.emergency.EmergencyPolicyOverride;
import eu.jsentinel.jcustos.credential.emergency.MassCredentialStatusChange;
import eu.jsentinel.jcustos.credential.reset.PasswordResetConsumeResult;
import eu.jsentinel.jcustos.credential.reset.PasswordResetService;
import eu.jsentinel.jcustos.credential.reset.ResetTokenCreationResult;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStore;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL052 (CWE-117): the WARN lines of the password change, the password reset and the emergency
 * status change scrub the user name. A user name with a line break - the core does not restrict
 * the characters of a name - can no longer forge a second log line. Since 00.87.00 (SL210,
 * CWE-532) the lines report the <em>class</em> of the caught exception only: the message of a
 * foreign listener, store or audit sink may repeat the account or a secret it was given, and
 * until then it reached the log, scrubbed but complete.
 *
 * <p>Real stores and services; the failing collaborators are a listener lambda, a JDK proxy over
 * the real {@code InMemoryResetTokenStore} and an audit sink that throws. The slf4j-simple output
 * on {@code System.err} is captured.</p>
 */
@DisplayName("SL052, SL210 - credential WARN lines carry neither a raw user name nor the exception text")
class CredentialLogInjectionTest {

  private static final String NAME = "x\r\nFORGED LINE";
  private static final String SCRUBBED_NAME = "x??FORGED?LINE";
  private static final String MESSAGE = "boom\nFORGED AGAIN";
  private static final String CURRENT = "the current password";
  private static final String NEXT = "a brand new password";

  // SC060: the default name policy refuses the line break; this test needs it in the store
  private final CredentialTestKit kit = new CredentialTestKit(SubjectNamePolicy.permissive());

  private static final CredentialChangeListener FAILING_LISTENER = (username, cause, at) -> {
    throw new IllegalStateException(MESSAGE);
  };

  @Test
  @DisplayName("password change, failing listener: one line credential/change-listener-failed")
  void changeListenerFailure() {
    kit.register(NAME, CURRENT, CredentialStatus.ACTIVE);
    PasswordChangeService service = changeService().withCredentialChangeListener(FAILING_LISTENER);

    String log = captureStdErr(() -> assertInstanceOf(PasswordChangeResult.Succeeded.class,
        service.change(command())));

    assertOneScrubbedLine(log, "credential/change-listener-failed");
  }

  @Test
  @DisplayName("password change, reset links not retired: one line credential/change-reset-links-not-retired")
  void resetLinksNotRetired() {
    kit.register(NAME, CURRENT, CredentialStatus.ACTIVE);
    ResetTokenStore failing = (ResetTokenStore) Proxy.newProxyInstance(
        ResetTokenStore.class.getClassLoader(), new Class<?>[] {ResetTokenStore.class},
        (proxy, method, args) -> {
          if (method.getName().equals("retireOpenTokens")) {
            throw new IllegalStateException(MESSAGE);
          }
          try {
            return method.invoke(kit.resetTokens, args);
          } catch (InvocationTargetException thrown) {
            throw thrown.getCause();
          }
        });
    PasswordChangeService service = changeService().withResetTokenStore(failing);

    String log = captureStdErr(() -> assertInstanceOf(PasswordChangeResult.Succeeded.class,
        service.change(command())));

    assertOneScrubbedLine(log, "credential/change-reset-links-not-retired");
  }

  @Test
  @DisplayName("password reset, failing listener: one line credential/reset-listener-failed")
  void resetListenerFailure() {
    kit.register(NAME, CURRENT, CredentialStatus.ACTIVE);
    PasswordResetService reset = new PasswordResetService(kit.credentials, kit.resetTokens,
        kit.digests, kit.hashing, kit.validator, kit.inputPolicy, kit.lifecycle(), kit.clock,
        kit.audit).withCredentialChangeListener(FAILING_LISTENER);
    String link = assertInstanceOf(ResetTokenCreationResult.Created.class,
        reset.issue(NAME, Duration.ofMinutes(15))).token().encode();

    String log = captureStdErr(() -> assertInstanceOf(PasswordResetConsumeResult.Succeeded.class,
        reset.consume(link, SecretValue.ofString(NEXT))));

    assertOneScrubbedLine(log, "credential/reset-listener-failed");
  }

  @Test
  @DisplayName("emergency status change, failing audit sink: one line 'audit sink failed during emergency status change'")
  void massChangeAuditFailure() {
    kit.register(NAME, CURRENT, CredentialStatus.ACTIVE);
    JCustosAuditService failingSink = new JCustosAuditService() {
      @Override
      public void publish(AuditEvent event) {
        if (event instanceof CredentialStatusChanged) {
          throw new IllegalStateException(MESSAGE);
        }
      }

      @Override
      public List<AuditEvent> query(AuditQuery query) {
        return List.of();
      }
    };
    MassCredentialStatusChange mass =
        new MassCredentialStatusChange(kit.credentials, failingSink, kit.clock);

    String log = captureStdErr(() -> assertEquals(1, mass.forceAllToStatus(List.of(NAME),
        CredentialStatus.MUST_CHANGE, new EmergencyPolicyOverride("INC-SL052",
            EmergencyPolicyOverride.Reason.PEPPER_COMPROMISE, CredentialTestKit.T0.minusSeconds(60),
            CredentialTestKit.T0.plusSeconds(3600), "operator")).auditFailures()));

    assertOneScrubbedLine(log, "audit sink failed during emergency status change");
  }

  private PasswordChangeService changeService() {
    return new PasswordChangeService(kit.credentials, kit.hashing, kit.validator,
        kit.inputPolicy, kit.lifecycle(), kit.clock).withAuditService(kit.audit);
  }

  private static PasswordChangeCommand command() {
    return new PasswordChangeCommand(NAME, SecretValue.ofString(CURRENT),
        SecretValue.ofString(NEXT));
  }

  private static void assertOneScrubbedLine(String log, String eventKey) {
    List<String> lines = log.lines().toList();
    List<String> matching = lines.stream().filter(line -> line.contains(eventKey)).toList();
    assertEquals(1, matching.size(), () -> "exactly one line for " + eventKey + " in:\n" + log);
    String line = matching.getFirst();
    assertTrue(line.contains(SCRUBBED_NAME), () -> "the name is scrubbed: " + line);
    assertTrue(line.contains(IllegalStateException.class.getName()),
        () -> "the exception class is reported: " + line);
    assertFalse(log.contains("boom"),
        () -> "SL210: the exception text, scrubbed or not, must not reach the log:\n" + log);
    assertFalse(log.contains("\r"), "no carriage return may reach the log");
    assertFalse(log.contains(" "), "no line separator may reach the log");
    assertTrue(lines.stream().noneMatch(text -> text.startsWith("FORGED")
            || text.startsWith("AGAIN") || text.startsWith(" LINE")),
        () -> "no forged line may appear:\n" + log);
  }

  private static String captureStdErr(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    System.setErr(new PrintStream(buffer, true, StandardCharsets.UTF_8));
    try {
      action.run();
      return buffer.toString(StandardCharsets.UTF_8);
    } finally {
      System.setErr(original);
    }
  }
}
