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
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.compromised.CheckFailurePolicy;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordResult;
import eu.jsentinel.jcustos.credential.input.PasswordInputViolation;
import eu.jsentinel.jcustos.credential.password.RehashReason;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.logout.LogoutScope;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER34 (CWE-1041): {@link AuditEventFields} is the single projection behind the
 * {@link LoggingAuditSink} line and {@link AuditQuery#forSubject(String)}. The fixture holds one
 * instance of every permitted {@link AuditEvent} record - the classic records and the
 * {@link MultiFactorAuditEvent} group - with {@code alice} as the account concerned wherever the
 * record has one; completeness is checked against the sealed hierarchy itself.
 */
@DisplayName("AuditEventFields - one projection for line and query (ER34)")
class AuditEventFieldsTest {

  private static final Instant T0 = Instant.parse("2026-12-24T10:00:00Z");
  private static final String ALICE = "alice";

  /** Principal keys the line used before 00.87.00 for the same account. */
  private static final List<String> LEGACY_PRINCIPAL_KEYS = List.of("user", "username");

  /** Records without a principal. */
  private static final Set<Class<?>> WITHOUT_PRINCIPAL =
      Set.of(BootstrapTokenRejected.class, BootstrapStateReset.class,
          BootstrapSetupRejected.class, BootstrapTokenDiscarded.class,
          CredentialMassStatusChanged.class);

  static List<AuditEvent> classicEvents() {
    return List.of(
        new LoginSucceeded(T0, ALICE, "127.0.0.1", "sid-1"),
        new LoginFailed(T0, ALICE, "127.0.0.1", "bad-credentials"),
        new LogoutPerformed(T0, ALICE, "sid-1", LogoutScope.CurrentSession),
        new LogoutIncomplete(T0, ALICE, "sid-1", LogoutScope.AllSessionsOfSubject, 2),
        new AccessGranted(T0, ALICE, "/admin"),
        new AccessDenied(T0, ALICE, "/admin", "no-role"),
        new ActionDenied(T0, ALICE, "delete-account"),
        new BruteForceLimitReached(T0, ALICE, "127.0.0.1", 5, Duration.ofMinutes(15)),
        new SessionCreated(T0, ALICE, "sid-1"),
        new SessionExpired(T0, ALICE, "sid-1", "IdleTimeout"),
        new SessionInvalidated(T0, ALICE, "sid-1", "Rotation"),
        new SessionStale(T0, ALICE, "sid-1", "/admin", 0L, 2L),
        new RoleAssigned(T0, ALICE, "ADMIN", "root"),
        new RoleRevoked(T0, ALICE, "ADMIN", "root"),
        new UserCreated(T0, ALICE, "USER", "root"),
        new UserDeleted(T0, ALICE, "root"),
        new BootstrapAdminCreated(T0, ALICE, "127.0.0.1"),
        new BootstrapTokenRejected(T0, "Expired", "127.0.0.1"),
        new BootstrapStateReset(T0, "acme", true),
        new BootstrapSetupRejected(T0, BootstrapSetupRejected.REASON_PASSWORD_POLICY_VIOLATION,
            "203.0.113.9"),
        new BootstrapTokenDiscarded(T0, BootstrapTokenDiscarded.REASON_STALE_AFTER_SETUP),
        new PolicyEvaluated(T0, ALICE, "doc.owner", "GRANTED", "is-owner"),
        new StepUpChallenged(T0, ALICE, "/admin", "MFA", "sensitive"),
        new PasswordResetRequested(T0, ALICE, "h:abc"),
        new PasswordResetCompleted(T0, ALICE, "h:abc"),
        new PasswordResetRejected(T0, ALICE, "sel-1",
            PasswordResetRejected.Reason.VERIFIER_MISMATCH, 3),
        new PasswordChanged(T0, ALICE),
        new PasswordChangeRejected(T0, ALICE,
            PasswordChangeRejected.Reason.NEW_PASSWORD_REJECTED, PasswordInputViolation.TOO_SHORT),
        new CompromisedPasswordCheckFailed(T0, ALICE,
            CompromisedPasswordResult.FailureReason.NETWORK, CheckFailurePolicy.ALLOW,
            "HaveIBeenPwnedCompromisedPasswordChecker", true),
        new EmailVerificationRequested(T0, ALICE, "alice@example.com", "h:abc"),
        new EmailVerified(T0, ALICE, "alice@example.com", "h:abc"),
        new EmailVerificationRejected(T0, ALICE, "h:abc",
            EmailVerificationRejected.Reason.RETIRED, 4),
        new ApiKeyUsed(T0, ALICE, "my-key", "h:abc"),
        new ApiKeyDenied(T0, ALICE, "h:abc", "Revoked"),
        new ApiKeyIssued(T0, "default", ALICE, "root", "a1b2c3d4", "my-key",
            "document:read", T0.plus(Duration.ofDays(30))),
        new ApiKeyRevoked(T0, "default", ALICE, "root", "a1b2c3d4", "my-key",
            ApiKeyRevoked.Reason.MANUAL),
        new TokenRotated(T0, ALICE, "h:old", "h:new"),
        new RateLimitExceeded(T0, "subject:alice", ALICE, 5, Duration.ofMinutes(1), 5),
        new CredentialVerificationSucceeded(T0, ALICE, "127.0.0.1",
            "PBKDF2WithHmacSHA256", "pbkdf2-jdk", 1, true, false),
        new CredentialVerificationFailed(T0, ALICE, "127.0.0.1",
            InternalAuditEventType.VERIFICATION_FAILED_MISMATCH),
        new CredentialRehashed(T0, ALICE, "PBKDF2WithHmacSHA256", "Argon2id",
            RehashReason.ALGORITHM_DEPRECATED, 2),
        new CredentialStatusChanged(T0, ALICE, CredentialStatus.ACTIVE,
            CredentialStatus.MUST_CHANGE, "INC-1"),
        new CredentialMassStatusChanged(T0, "INC-1", "OTHER", "root", T0,
            T0.plus(Duration.ofHours(1)), CredentialStatus.DISABLED, 3, 1, 0, 0, 0, 0, 0));
  }

  static List<AuditEvent> allEvents() {
    List<AuditEvent> all = new ArrayList<>(classicEvents());
    all.addAll(MultiFactorAuditSamples.all());
    return all;
  }

  /** Every record class reachable from {@link AuditEvent} through sealed interfaces. */
  private static Set<Class<?>> permittedRecords() {
    Set<Class<?>> records = new HashSet<>();
    Deque<Class<?>> open = new ArrayDeque<>(List.of(AuditEvent.class));
    while (!open.isEmpty()) {
      Class<?> type = open.pop();
      if (type.isSealed()) {
        open.addAll(Arrays.asList(type.getPermittedSubclasses()));
      } else {
        records.add(type);
      }
    }
    return records;
  }

  @Test
  @DisplayName("the fixture holds exactly one instance of every permitted record")
  void fixtureIsComplete() {
    Set<Class<?>> permitted = permittedRecords();
    List<Class<?>> sampled = allEvents().stream().<Class<?>>map(Object::getClass).toList();
    assertEquals(permitted, new HashSet<>(sampled),
        "add a fixture for every new AuditEvent record");
    assertEquals(sampled.size(), new HashSet<>(sampled).size(), "no record twice");
    assertEquals(AuditEvent.class.getPermittedSubclasses().length - 1, classicEvents().size(),
        "every classic record, MultiFactorAuditEvent aside");
    assertTrue(permitted.stream().allMatch(Class::isRecord), permitted.toString());
  }

  @TestFactory
  @DisplayName("forSubject(p).matches(e) == of(e).principal().equals(Optional.of(p))")
  Stream<DynamicTest> queryFollowsTheProjection() {
    return allEvents().stream().map(event -> DynamicTest.dynamicTest(name(event), () -> {
      Optional<String> principal = AuditEventFields.of(event).principal();
      for (String candidate : List.of(ALICE, "bob", "root", "")) {
        assertEquals(principal.equals(Optional.of(candidate)),
            AuditQuery.forSubject(candidate).matches(event), candidate);
      }
      Optional<String> expected = WITHOUT_PRINCIPAL.contains(event.getClass())
          ? Optional.empty() : Optional.of(ALICE);
      assertEquals(expected, principal, "the account the event is about");
      if (event instanceof MultiFactorAuditEvent mfa) {
        assertEquals(Optional.ofNullable(mfa.subjectId()), principal);
        assertEquals(mfa.auditFields(), AuditEventFields.of(event).fields());
      }
    }));
  }

  @TestFactory
  @DisplayName("the principal is the first field and is named subject")
  Stream<DynamicTest> principalComesFirstAsSubject() {
    return allEvents().stream().map(event -> DynamicTest.dynamicTest(name(event), () -> {
      AuditEventFields.Projection projection = AuditEventFields.of(event);
      assertEquals(projection.principal().orElse(null),
          projection.fields().get(AuditEventFields.SUBJECT));
      projection.principal().ifPresent(p ->
          assertEquals(AuditEventFields.SUBJECT, projection.fields().firstEntry().getKey()));
      LEGACY_PRINCIPAL_KEYS.forEach(key -> assertFalse(projection.fields().containsKey(key), key));
      assertFalse(projection.fields().containsValue("sid-1"), "no raw session id");
    }));
  }

  @TestFactory
  @DisplayName("every line carries at most one principal key, and it is subject=")
  Stream<DynamicTest> lineHasOnePrincipalKey() {
    return allEvents().stream().map(event -> DynamicTest.dynamicTest(name(event), () -> {
      String line = log(event);
      List<String> keys = Arrays.stream(line.split(" "))
          .filter(token -> token.contains("="))
          .map(token -> token.substring(0, token.indexOf('=')))
          .toList();
      List<String> principalKeys = keys.stream()
          .filter(key -> key.equals(AuditEventFields.SUBJECT) || LEGACY_PRINCIPAL_KEYS.contains(key))
          .toList();
      boolean hasPrincipal = !WITHOUT_PRINCIPAL.contains(event.getClass());
      assertEquals(hasPrincipal ? List.of(AuditEventFields.SUBJECT) : List.of(), principalKeys,
          line);
      if (hasPrincipal) {
        assertTrue(line.startsWith("AUDIT type=" + event.getClass().getSimpleName()
            + " subject=" + ALICE), line);
      }
      assertEquals(keys.size(), Set.copyOf(keys).size(), "no key twice: " + line);
    }));
  }

  @Test
  @DisplayName("the line is the projection, in order, scrubbed")
  void lineIsTheProjection() {
    for (AuditEvent event : allEvents()) {
      String expected = "AUDIT type=" + event.getClass().getSimpleName()
          + AuditEventFields.of(event).fields().entrySet().stream()
          .map(field -> " " + field.getKey() + "=" + LogFieldScrubber.scrub(field.getValue()))
          .collect(Collectors.joining())
          // SL006: the sink appends the event time after the projection
          + " ts=" + event.timestamp();
      assertEquals(expected, log(event));
    }
  }

  @Test
  @DisplayName("records that used user= or username= now write subject=, other fields unchanged")
  void formerUserKeysBecomeSubject() {
    // SL006: every line ends with the event time
    String ts = " ts=" + T0;
    assertEquals("AUDIT type=LoginSucceeded subject=alice client=127.0.0.1 sessionRef="
        + SessionRef.of("sid-1") + ts, log(new LoginSucceeded(T0, ALICE, "127.0.0.1", "sid-1")));
    assertEquals("AUDIT type=UserCreated subject=alice role=USER by=root" + ts,
        log(new UserCreated(T0, ALICE, "USER", "root")));
    assertEquals("AUDIT type=BruteForceLimitReached subject=alice client=127.0.0.1 "
            + "failedAttempts=5 lockoutSeconds=900" + ts,
        log(new BruteForceLimitReached(T0, ALICE, "127.0.0.1", 5, Duration.ofMinutes(15))));
    assertEquals("AUDIT type=CredentialStatusChanged subject=alice from=ACTIVE to=MUST_CHANGE "
            + "reason=INC-1" + ts,
        log(new CredentialStatusChanged(T0, ALICE, CredentialStatus.ACTIVE,
            CredentialStatus.MUST_CHANGE, "INC-1")));
    assertEquals("AUDIT type=RateLimitExceeded subject=alice scope=subject:alice limit=5 "
            + "windowSeconds=60 eventsInWindow=5" + ts,
        log(new RateLimitExceeded(T0, "subject:alice", ALICE, 5, Duration.ofMinutes(1), 5)));
    assertEquals("AUDIT type=BootstrapTokenRejected reason=Expired client=127.0.0.1" + ts,
        log(new BootstrapTokenRejected(T0, "Expired", "127.0.0.1")));
  }

  @Test
  @DisplayName("absent values are left out; a missing principal gives an empty projection")
  void absentValuesAreLeftOut() {
    AccessDenied anonymous = new AccessDenied(T0, null, "/admin", "anonymous");
    AuditEventFields.Projection projection = AuditEventFields.of(anonymous);
    assertEquals(Optional.empty(), projection.principal());
    assertEquals(List.of("route", "reason"), List.copyOf(projection.fields().keySet()));
    assertFalse(AuditQuery.forSubject(ALICE).matches(anonymous));
    assertEquals("AUDIT type=AccessDenied route=/admin reason=anonymous ts=" + T0,
        log(anonymous));
    assertFalse(AuditEventFields.of(new PasswordChangeRejected(T0, ALICE,
        PasswordChangeRejected.Reason.CURRENT_PASSWORD_REJECTED)).fields().containsKey("violation"));
  }

  private static String name(AuditEvent event) {
    return event.getClass().getSimpleName();
  }

  private static String log(AuditEvent event) {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    new LoggingAuditSink(logger).accept(event);
    return logger.firstMessage();
  }
}
