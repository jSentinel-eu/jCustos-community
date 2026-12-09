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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.PasswordChangeRejected;
import eu.jsentinel.jcustos.audit.PasswordChanged;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.credential.input.PasswordInputPolicy;
import eu.jsentinel.jcustos.credential.input.PasswordInputValidator;
import eu.jsentinel.jcustos.credential.input.PasswordInputViolation;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB23 (CWE-778, CWE-223): every call of {@link PasswordChangeService#change}
 * leaves exactly one audit event - {@link PasswordChanged} or
 * {@link PasswordChangeRejected} with the structural reason. Up to 00.84.20
 * the service published nothing. Real services throughout: an in-memory
 * credential store, PBKDF2 hashing, a store-backed audit service over an
 * {@link InMemoryAuditEventStore} and a fixed clock.
 */
class PasswordChangeAuditTest {

  private static final Instant T0 = Instant.parse("2026-06-01T12:00:00Z");
  private static final Clock FIXED = Clock.fixed(T0, ZoneOffset.UTC);
  private static final String CURRENT = "old-password-123";
  private static final String NEW = "brand-new-password-456";

  private static PasswordHashPolicy fastTestPolicy() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>(defaults);
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, "2000");
    max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max)
        .build();
  }

  private static final class Fixture {
    final InMemoryCredentialStore store = new InMemoryCredentialStore();
    final PasswordHashingService hashingService = PasswordHashingServices.defaults(
        fastTestPolicy(), NoLimitKdfExecutionLimiter.INSTANCE);
    final JCustosAuditService audit =
        new StoreBackedJCustosAuditService(new InMemoryAuditEventStore());
    final CredentialLifecycleService lifecycle =
        new CredentialLifecycleService(store, audit, FIXED);
    final PasswordChangeService service = new PasswordChangeService(
        store, hashingService, new PasswordInputValidator(), PasswordInputPolicy.defaults(),
        lifecycle, FIXED).withAuditService(audit);

    void register(String username, CredentialStatus status) {
      store.register(new CredentialRecord(username,
          hashingService.hash(CURRENT.toCharArray()).encodedHash(), status, 1L, T0, T0));
    }

    PasswordChangeResult change(String username, String current, String proposed) {
      return service.change(new PasswordChangeCommand(username,
          SecretValue.ofString(current), SecretValue.ofString(proposed)));
    }

    /** The change events only; the lifecycle service publishes status changes besides. */
    List<AuditEvent> changeEvents() {
      return audit.query(AuditQuery.all()).stream()
          .filter(e -> e instanceof PasswordChanged || e instanceof PasswordChangeRejected)
          .toList();
    }

    PasswordChangeRejected onlyRejection() {
      List<AuditEvent> events = changeEvents();
      assertEquals(1, events.size(), "exactly one change event: " + events);
      return assertInstanceOf(PasswordChangeRejected.class, events.get(0));
    }
  }

  @Test
  @DisplayName("SB23: a successful change of an ACTIVE account publishes one PasswordChanged with the record's name")
  void successPublishesPasswordChanged() {
    Fixture f = new Fixture();
    f.register("alice", CredentialStatus.ACTIVE);

    PasswordChangeResult result = f.change("ALICE", CURRENT, NEW);

    assertInstanceOf(PasswordChangeResult.Succeeded.class, result);
    List<AuditEvent> events = f.changeEvents();
    assertEquals(1, events.size(), "exactly one change event: " + events);
    PasswordChanged changed = assertInstanceOf(PasswordChanged.class, events.get(0));
    assertEquals("alice", changed.subjectId(), "JS-SEC-123: the record's name, not the request's");
    assertEquals(T0, changed.timestamp());
  }

  @Test
  @DisplayName("SB23: a wrong current password publishes PasswordChangeRejected(CURRENT_PASSWORD_REJECTED)")
  void wrongCurrentPassword() {
    Fixture f = new Fixture();
    f.register("alice", CredentialStatus.ACTIVE);

    assertSame(PasswordChangeResult.CurrentPasswordRejected.INSTANCE,
        f.change("alice", "a-wrong-guess-1", NEW));

    PasswordChangeRejected rejected = f.onlyRejection();
    assertEquals(PasswordChangeRejected.Reason.CURRENT_PASSWORD_REJECTED, rejected.reason());
    assertEquals("alice", rejected.subjectId());
    assertNull(rejected.violation());
  }

  @Test
  @DisplayName("SB23: a locked account publishes BLOCKED")
  void blocked() {
    Fixture f = new Fixture();
    f.register("alice", CredentialStatus.LOCKED);

    assertInstanceOf(PasswordChangeResult.Blocked.class, f.change("alice", CURRENT, NEW));
    assertEquals(PasswordChangeRejected.Reason.BLOCKED, f.onlyRejection().reason());
  }

  @Test
  @DisplayName("SB23: an account that must rotate a compromised secret publishes RESET_REQUIRED")
  void resetRequired() {
    Fixture f = new Fixture();
    f.register("alice", CredentialStatus.COMPROMISED);
    f.lifecycle.transition("alice", CredentialStatus.COMPROMISED, CredentialStatus.MUST_CHANGE,
        "force-change");

    assertSame(PasswordChangeResult.ResetRequired.INSTANCE, f.change("alice", CURRENT, NEW));
    assertEquals(PasswordChangeRejected.Reason.RESET_REQUIRED, f.onlyRejection().reason());
  }

  @Test
  @DisplayName("SB23: a too short new password publishes NEW_PASSWORD_REJECTED with the violation")
  void newPasswordRejected() {
    Fixture f = new Fixture();
    f.register("alice", CredentialStatus.ACTIVE);

    PasswordChangeResult result = f.change("alice", CURRENT, "short");

    assertInstanceOf(PasswordChangeResult.NewPasswordRejected.class, result);
    PasswordChangeRejected rejected = f.onlyRejection();
    assertEquals(PasswordChangeRejected.Reason.NEW_PASSWORD_REJECTED, rejected.reason());
    assertEquals(PasswordInputViolation.TOO_SHORT, rejected.violation());
  }

  @Test
  @DisplayName("SB23: an unknown user publishes NOT_FOUND with the request's name, scrubbed and bounded")
  void notFound() {
    Fixture f = new Fixture();
    String hostile = "mallory\nuser=admin " + "x".repeat(500);

    assertSame(PasswordChangeResult.NotFound.INSTANCE, f.change(hostile, CURRENT, NEW));

    PasswordChangeRejected rejected = f.onlyRejection();
    assertEquals(PasswordChangeRejected.Reason.NOT_FOUND, rejected.reason());
    assertEquals(LogFieldScrubber.MAX_BOUNDED_LENGTH, rejected.subjectId().length());
    assertTrue(rejected.subjectId().startsWith("mallory?user=admin?"), rejected.subjectId());
  }

  @Test
  @DisplayName("SB23: no change event carries a password, in any field or in toString()")
  void noPasswordInAnyEvent() {
    Fixture f = new Fixture();
    f.register("alice", CredentialStatus.ACTIVE);
    f.change("alice", "a-wrong-guess-1", NEW);
    f.change("alice", CURRENT, "short");
    f.change("alice", CURRENT, NEW);

    List<AuditEvent> events = f.audit.query(AuditQuery.all());
    assertFalse(events.isEmpty());
    for (AuditEvent event : events) {
      String text = event.toString();
      for (String secret : List.of(CURRENT, NEW, "a-wrong-guess-1", "short")) {
        assertFalse(text.contains(secret), "event leaks a password: " + text);
      }
    }
  }

  @Test
  @DisplayName("SB23: an audit service that throws does not break the change and leaves a WARN line")
  void throwingAuditServiceIsLogged() {
    Fixture f = new Fixture();
    f.register("alice", CredentialStatus.ACTIVE);
    JCustosAuditService failing = (JCustosAuditService) Proxy.newProxyInstance(
        JCustosAuditService.class.getClassLoader(), new Class<?>[]{JCustosAuditService.class},
        (proxy, method, args) -> {
          if (method.getName().equals("publish")) {
            throw new IllegalStateException("audit store is down");
          }
          return method.getName().equals("query") ? List.of() : null;
        });
    PasswordChangeService service = f.service.withAuditService(failing);

    String stderr = captureStdErr(() -> {
      PasswordChangeResult result = service.change(new PasswordChangeCommand("alice",
          SecretValue.ofString(CURRENT), SecretValue.ofString(NEW)));
      assertInstanceOf(PasswordChangeResult.Succeeded.class, result);
      return null;
    });

    assertTrue(stderr.contains("credential/change-audit-failed"), stderr);
    assertTrue(stderr.contains("PasswordChanged"), stderr);
    assertFalse(stderr.contains(NEW), "the WARN line must not carry the password");
  }

  private static String captureStdErr(Supplier<Void> action) {
    PrintStream original = System.err;
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    System.setErr(new PrintStream(buffer, true, StandardCharsets.UTF_8));
    try {
      action.get();
      return buffer.toString(StandardCharsets.UTF_8);
    } finally {
      System.setErr(original);
    }
  }
}
