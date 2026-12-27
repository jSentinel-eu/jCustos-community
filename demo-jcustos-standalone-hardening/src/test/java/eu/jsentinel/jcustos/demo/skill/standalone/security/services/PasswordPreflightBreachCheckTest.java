package eu.jsentinel.jcustos.demo.skill.standalone.security.services;

import com.sun.net.httpserver.HttpServer;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy.PasswordPolicyResult;
import eu.jsentinel.jcustos.credential.compromised.NoOpCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.hibp.HaveIBeenPwnedCompromisedPasswordChecker;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.OptionalInt;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import static com.svenruppert.dependencies.core.net.HttpStatus.SERVICE_UNAVAILABLE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL095 (CWE-636, CWE-778, CWE-521): the preflight of the standalone hardening layer no longer lets a
 * failed breach check pass silently. The HIBP range API is a JDK {@code HttpServer} on loopback
 * that answers every query with {@code 503}; the checker in front of it is the real
 * {@link HaveIBeenPwnedCompromisedPasswordChecker}, installed through
 * {@link PasswordPreflight#useOnlineChecker}.
 *
 * <p>Before SL095 the composite used {@code ALLOW}: the password counted as clean and only the
 * first failure of a minute was logged, and the first administrator was created on the length
 * rule alone. The inline list held no entry of twelve and more characters, so it never matched
 * a password the length rule let through.
 */
class PasswordPreflightBreachCheckTest {

  private static final String STRONG = "Glacier-Lantern-Orbit-42";
  private static final String FAILED_CHECK = "credential/compromised-check-failed:";
  private static final String DEV_PROPERTY = "jcustos.dev";

  /** The length rule below the preflight, as the account rule of the demo. */
  private static final PasswordPolicy LENGTH_RULE = new PasswordPolicy() {
    @Override
    public PasswordPolicyResult validate(char[] password) {
      return password != null && password.length >= 12
          ? PasswordPolicyResult.ok()
          : PasswordPolicyResult.violation("too short");
    }

    @Override
    public OptionalInt minLength() {
      return OptionalInt.of(12);
    }
  };

  private HttpServer hibp;
  private final AtomicInteger queries = new AtomicInteger();

  @AfterEach
  void tearDown() {
    PasswordPreflight.useOnlineChecker(NoOpCompromisedPasswordChecker.INSTANCE);
    PasswordPreflight.useOnlineChecker(null);
    if (hibp != null) {
      hibp.stop(0);
    }
  }

  @Test
  @DisplayName("SL095: account path - a failed check counts as not listed and every failure is a WARN line")
  void accountPathWarnsOnEveryFailure() throws IOException {
    useUnavailableHibp();

    String log = capturingStandardError(() -> {
      assertTrue(PasswordPreflight.isAcceptable(STRONG));
      assertTrue(PasswordPreflight.isAcceptable(STRONG + "-b"));
      assertTrue(PasswordPreflight.policy(LENGTH_RULE).validate(STRONG.toCharArray()).valid());
    });

    assertEquals(3, queries.get(), "every check asked the range API");
    // ALLOW logged the first failure and then at most one a minute
    assertEquals(3, count(log, FAILED_CHECK), log);
    assertTrue(log.lines().filter(line -> line.contains(FAILED_CHECK))
        .allMatch(line -> line.contains("WARN")), log);
  }

  @Test
  @DisplayName("SL095: first administrator - a failed check refuses with 'try again later'")
  void firstAdministratorIsRefusedWhileTheCheckIsUnavailable() throws IOException {
    useUnavailableHibp();
    PasswordPolicy policy = PasswordPreflight.firstAdministratorPolicy(LENGTH_RULE);

    PasswordPolicyResult result = policy.validate(STRONG.toCharArray());

    PasswordPolicyResult.Violation violation =
        assertInstanceOf(PasswordPolicyResult.Violation.class, result);
    assertEquals(PasswordPreflight.RETRY_LATER_REASON, violation.reason());
    assertEquals(1, queries.get());
    assertEquals(OptionalInt.of(12), policy.minLength());
  }

  @Test
  @DisplayName("SL095: first administrator - a listed password is refused, a clean one passes")
  void firstAdministratorVerdicts() {
    PasswordPreflight.useOnlineChecker(NoOpCompromisedPasswordChecker.INSTANCE);
    PasswordPolicy policy = PasswordPreflight.firstAdministratorPolicy(LENGTH_RULE);

    assertEquals(PasswordPreflight.REJECTION_REASON,
        assertInstanceOf(PasswordPolicyResult.Violation.class,
            policy.validate("password1234".toCharArray())).reason());
    assertEquals("too short", assertInstanceOf(PasswordPolicyResult.Violation.class,
        policy.validate("short".toCharArray())).reason());
    assertTrue(policy.validate(STRONG.toCharArray()).valid());
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"password1234", "qwertyqwerty", "123456789012", "passwordpassword",
      "Administrator123", "letmeinletmein"})
  @DisplayName("SL095: the inline list matches weak passwords that pass the length rule")
  void inlineListCoversLongWeakPasswords(String weak) {
    PasswordPreflight.useOnlineChecker(NoOpCompromisedPasswordChecker.INSTANCE);

    assertTrue(LENGTH_RULE.validate(weak.toCharArray()).valid(), "passes the length rule");
    assertFalse(PasswordPreflight.isAcceptable(weak));
    assertFalse(PasswordPreflight.policy(LENGTH_RULE).validate(weak.toCharArray()).valid());
  }

  // ── helpers ────────────────────────────────────────────────────

  /** A range API on loopback that answers 503; the real HIBP checker in front of it. */
  private void useUnavailableHibp() throws IOException {
    hibp = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    hibp.createContext("/range/", exchange -> {
      queries.incrementAndGet();
      exchange.sendResponseHeaders(SERVICE_UNAVAILABLE.code(), -1);
      exchange.close();
    });
    hibp.start();
    URI endpoint = URI.create("http://127.0.0.1:" + hibp.getAddress().getPort() + "/range/");
    PasswordPreflight.useOnlineChecker(withDevFlag(() ->
        HaveIBeenPwnedCompromisedPasswordChecker.usingJdkHttpClient(endpoint,
            Duration.ofSeconds(5))));
  }

  /** Loopback http is accepted only with {@code -Djcustos.dev=true}, read at construction. */
  private static <T> T withDevFlag(Supplier<T> construction) {
    String previous = System.getProperty(DEV_PROPERTY);
    System.setProperty(DEV_PROPERTY, "true");
    try {
      return construction.get();
    } finally {
      if (previous == null) {
        System.clearProperty(DEV_PROPERTY);
      } else {
        System.setProperty(DEV_PROPERTY, previous);
      }
    }
  }

  private static int count(String text, String needle) {
    int count = 0;
    for (int at = text.indexOf(needle); at >= 0; at = text.indexOf(needle, at + 1)) {
      count++;
    }
    return count;
  }

  private static String capturingStandardError(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }
}
