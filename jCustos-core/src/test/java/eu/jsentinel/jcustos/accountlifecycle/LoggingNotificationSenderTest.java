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
package eu.jsentinel.jcustos.accountlifecycle;

import eu.jsentinel.jcustos.audit.RecordingSlf4jLogger;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("LoggingNotificationSender + JCustosNotification")
class LoggingNotificationSenderTest {

  @Test
  @DisplayName("notification is written as a single NOTIFY line with stable key=value pairs")
  void writesStableLine() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();

    LoggingNotificationSender sender = new LoggingNotificationSender(logger);
    sender.send(new JCustosNotification(
        JCustosNotification.Kind.PASSWORD_RESET_REQUESTED,
        new SubjectId("alice"),
        TenantId.DEFAULT,
        Instant.parse("2026-01-01T00:00:00Z"),
        Map.of("tokenPlain", "abc", "expiresAt", "2026-01-02T00:00:00Z")));

    assertEquals(1, logger.messages.size());
    String line = logger.messages.get(0);
    assertTrue(line.startsWith("NOTIFY "));
    assertTrue(line.contains("type=PASSWORD_RESET_REQUESTED"));
    assertTrue(line.contains("subject=alice"));
    assertTrue(line.contains("tenant=default"));
    // R020: the plaintext token is redacted, never written verbatim (CWE-532).
    assertTrue(line.contains("tokenPlain=***"));
    assertFalse(line.contains("abc"), "the plaintext token must not appear in the log line");
    assertTrue(line.contains("expiresAt=2026-01-02T00:00:00Z")); // non-secret attr unchanged
  }

  @Test
  @DisplayName("JS-SEC-045: CR/LF + spaces in a field cannot forge a second NOTIFY line or key=value token")
  void scrubsFieldForging() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    new LoggingNotificationSender(logger).send(new JCustosNotification(
        JCustosNotification.Kind.PASSWORD_RESET_REQUESTED,
        new SubjectId("alice"),
        TenantId.DEFAULT,
        Instant.parse("2026-01-01T00:00:00Z"),
        Map.of("email", "x@evil.com\r\nNOTIFY type=PASSWORD_RESET_COMPLETED subject=admin")));

    assertEquals(1, logger.messages.size());
    String line = logger.messages.get(0);
    assertFalse(line.contains("\n"), line);
    assertFalse(line.contains("\r"), line);
    // the injected " subject=admin" cannot appear as a standalone token — every space became '?'.
    assertFalse(line.contains(" subject=admin"), line);
    assertTrue(line.contains("x@evil.com??NOTIFY?type=PASSWORD_RESET_COMPLETED?subject=admin"), line);
  }

  private static final String RESET_URL = "https://app.example/reset?t=SYNTHETIC-PLAIN-VALUE";
  private static final String OTP = "493817";
  private static final String TOKEN = "SYNTHETIC-TOKEN";
  private static final String EXPIRES_AT = "2026-12-22T10:00:00Z";

  private static JCustosNotification applicationKeys() {
    return new JCustosNotification(
        JCustosNotification.Kind.PASSWORD_RESET_REQUESTED,
        new SubjectId("alice"),
        TenantId.DEFAULT,
        Instant.parse("2026-12-22T09:45:00Z"),
        Map.of("resetUrl", RESET_URL, "otp", OTP,
            JCustosNotification.ATTRIBUTE_TOKEN_PLAIN, TOKEN,
            JCustosNotification.ATTRIBUTE_EXPIRES_AT, EXPIRES_AT));
  }

  @Test
  @DisplayName("SL040: toString masks a reset link and a one-time code under application keys")
  void toStringMasksApplicationKeys() {
    String text = applicationKeys().toString();

    for (String secret : new String[] {RESET_URL, "SYNTHETIC-PLAIN-VALUE", OTP, TOKEN}) {
      assertFalse(text.contains(secret), text);
    }
    assertTrue(text.contains("resetUrl=***"), text);
    assertTrue(text.contains("otp=***"), text);
    assertTrue(text.contains("expiresAt=" + EXPIRES_AT), text);
  }

  @Test
  @DisplayName("SL040: the NOTIFY line masks a reset link and a one-time code under application keys")
  void notifyLineMasksApplicationKeys() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();

    new LoggingNotificationSender(logger).send(applicationKeys());

    assertEquals(1, logger.messages.size());
    String line = logger.messages.getFirst();
    for (String secret : new String[] {RESET_URL, "SYNTHETIC-PLAIN-VALUE", OTP, TOKEN}) {
      assertFalse(line.contains(secret), line);
    }
    assertTrue(line.contains(" resetUrl=***"), line);
    assertTrue(line.contains(" otp=***"), line);
    assertTrue(line.contains(" tokenPlain=***"), line);
    assertTrue(line.contains(" expiresAt=" + EXPIRES_AT), line);
  }

  @Test
  @DisplayName("SL040 / R020: a reset issued by PasswordResetService never logs its plain token")
  void passwordResetEndToEnd() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    PasswordResetService service = new PasswordResetService(
        new InMemorySingleUseTokenStore<>(), new Sha256TokenHasher(),
        new CredentialTestKit.RecordingAudit(), new LoggingNotificationSender(logger),
        TenantId.DEFAULT, Clock.systemUTC());

    PasswordResetService.IssuedToken issued =
        service.request(new SubjectId("alice"), Duration.ofMinutes(15));

    assertEquals(1, logger.messages.size());
    String line = logger.messages.getFirst();
    assertFalse(line.contains(issued.plainToken()), line);
    assertTrue(line.contains(" tokenPlain=***"), line);
    assertTrue(line.contains(" expiresAt=" + issued.record().expiresAt()), line);
  }

  @Test
  @DisplayName("null notification is silently ignored")
  void nullNotificationIgnored() {
    new LoggingNotificationSender().send(null);
  }

  @Test
  @DisplayName("logger throwing does not propagate")
  void loggerExceptionIsSwallowed() {
    RecordingSlf4jLogger throwing = new RecordingSlf4jLogger() {
      @Override public void info(String msg) { throw new RuntimeException("boom"); }
    };

    new LoggingNotificationSender(throwing).send(new JCustosNotification(
        JCustosNotification.Kind.EMAIL_VERIFIED,
        new SubjectId("alice"), null, Instant.now(), Map.of()));
  }

  @Test
  @DisplayName("JCustosNotification rejects null components (except attributes which become empty)")
  void notificationInvariants() {
    Instant now = Instant.now();
    assertThrows(NullPointerException.class,
        () -> new JCustosNotification(null, new SubjectId("a"), TenantId.DEFAULT, now, Map.of()));
    assertThrows(NullPointerException.class,
        () -> new JCustosNotification(JCustosNotification.Kind.EMAIL_VERIFIED,
            null, TenantId.DEFAULT, now, Map.of()));
    assertThrows(NullPointerException.class,
        () -> new JCustosNotification(JCustosNotification.Kind.EMAIL_VERIFIED,
            new SubjectId("a"), TenantId.DEFAULT, null, Map.of()));

    JCustosNotification n = new JCustosNotification(
        JCustosNotification.Kind.EMAIL_VERIFIED,
        new SubjectId("a"), null /* → DEFAULT */, now, null /* → empty map */);
    assertEquals(TenantId.DEFAULT, n.tenant());
    assertTrue(n.attributes().isEmpty());
  }

  @Test
  @DisplayName("constructor rejects null logger")
  void rejectsNullLogger() {
    assertThrows(NullPointerException.class, () -> new LoggingNotificationSender(null));
  }
}
