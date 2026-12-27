package eu.jsentinel.jcustos.demo.skill.vaadin.security.services;

import com.sun.net.httpserver.HttpServer;
import eu.jsentinel.jcustos.bootstrap.PasswordPolicy.PasswordPolicyResult;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordResult;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;

import static com.svenruppert.dependencies.core.net.HttpStatus.SERVICE_UNAVAILABLE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL095 (CWE-636, CWE-778, CWE-521): the preflight of the Vaadin hardening layer no longer lets
 * a failed breach check pass silently. The HIBP range API is a JDK {@code HttpServer} on loopback
 * that answers every query with {@code 503}; the demo's real checker is pointed at it through
 * {@link PasswordPreflight#HIBP_ENDPOINT_PROPERTY} (loopback http is allowed by the module's
 * {@code -Djcustos.dev=true}).
 *
 * <p>Before SL095 both paths used {@code ALLOW}: the password counted as clean, only the first
 * failure of a minute was logged, and the first administrator was created on the length rule
 * alone.
 */
class PasswordPreflightBreachCheckTest {

  private static final String STRONG = "Glacier-Lantern-Orbit-42";
  private static final String FAILED_CHECK = "credential/compromised-check-failed:";

  private HttpServer hibp;
  private final AtomicInteger queries = new AtomicInteger();

  @BeforeEach
  void startUnavailableHibp() throws IOException {
    hibp = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    hibp.createContext("/range/", exchange -> {
      queries.incrementAndGet();
      exchange.sendResponseHeaders(SERVICE_UNAVAILABLE.code(), -1);
      exchange.close();
    });
    hibp.start();
    System.setProperty(PasswordPreflight.HIBP_ENDPOINT_PROPERTY,
        "http://127.0.0.1:" + hibp.getAddress().getPort() + "/range/");
  }

  @AfterEach
  void tearDown() {
    System.clearProperty(PasswordPreflight.HIBP_ENDPOINT_PROPERTY);
    hibp.stop(0);
  }

  @Test
  @DisplayName("SL095: account path - a failed check counts as not listed and every failure is a WARN line")
  void accountPathWarnsOnEveryFailure() {
    String log = capturingStandardError(() -> {
      assertTrue(PasswordPreflight.isAcceptable(STRONG));
      assertTrue(PasswordPreflight.isAcceptable(STRONG + "-b"));
    });

    assertEquals(2, queries.get(), "every check asked the range API");
    // ALLOW logged the first failure and then at most one a minute
    assertEquals(2, count(log, FAILED_CHECK), log);
    assertTrue(log.lines().filter(line -> line.contains(FAILED_CHECK))
        .allMatch(line -> line.contains("WARN")), log);
  }

  @Test
  @DisplayName("SL095: first administrator - a failed check refuses with 'try again later'")
  void firstAdministratorIsRefusedWhileTheCheckIsUnavailable() {
    assertInstanceOf(CompromisedPasswordResult.CheckFailed.class,
        PasswordPreflight.screenFirstAdministrator(STRONG.toCharArray()));

    PasswordPolicyResult result = new PreflightPasswordPolicy().validate(STRONG.toCharArray());

    assertEquals(PreflightPasswordPolicy.RETRY_LATER,
        assertInstanceOf(PasswordPolicyResult.Violation.class, result).reason());
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"password1234", "qwertyqwerty", "123456789012", "passwordpassword",
      "Administrator123", "letmeinletmein"})
  @DisplayName("SL095: the inline list matches weak passwords of twelve and more characters")
  void inlineListCoversLongWeakPasswords(String weak) {
    assertFalse(PasswordPreflight.isAcceptable(weak));
    assertEquals(PreflightPasswordPolicy.REJECTED,
        assertInstanceOf(PasswordPolicyResult.Violation.class,
            new PreflightPasswordPolicy().validate(weak.toCharArray())).reason());
    assertEquals(0, queries.get(), "a listed password never reaches the network");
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
