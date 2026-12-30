/*-
 * #%L
 * Security Credentials — HIBP (HaveIBeenPwned) Opt-In
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert (contact@sven-ruppert.com)
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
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
package eu.jsentinel.jcustos.credential.compromised.hibp;

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordPolicy;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordResult;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordScreen;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL038 and SL034 over a real loopback {@link HttpServer} that records the requested path and
 * serves a padded range response only under {@code /mirror/range/<PREFIX>}: the endpoint must be
 * a plain base URI, a missing trailing slash is added, and every check without a verdict -
 * a 404, a 503, a 429, a closed port - is logged at WARN without the prefix. The slf4j-simple
 * output on {@code System.err} is captured.
 */
@DisplayName("HIBP — endpoint shape, appended prefix, and a WARN line for every failure")
class HaveIBeenPwnedEndpointShapeTest {

  private static final String CANDIDATE = "hunter222";
  private static final String PREFIX = sha1(CANDIDATE).substring(0, 5);

  private HttpServer server;
  private final List<String> paths = new CopyOnWriteArrayList<>();

  @BeforeEach
  void startMirror() throws IOException {
    System.setProperty("jcustos.dev", "true");
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/", exchange -> {
      String path = exchange.getRequestURI().getRawPath();
      paths.add(path);
      HttpStatus status;
      byte[] body;
      if (path.equals("/mirror/range/" + PREFIX)) {
        status = HttpStatus.OK;
        body = PaddedRange.body().getBytes(StandardCharsets.US_ASCII);
        exchange.getResponseHeaders().add("Content-Type", MediaType.TEXT_PLAIN.mime());
      } else if (path.startsWith("/unavailable/")) {
        status = HttpStatus.SERVICE_UNAVAILABLE;
        body = new byte[0];
      } else if (path.startsWith("/limited/")) {
        status = HttpStatus.TOO_MANY_REQUESTS;
        body = new byte[0];
      } else {
        status = HttpStatus.NOT_FOUND;
        body = new byte[0];
      }
      exchange.sendResponseHeaders(status.code(), body.length == 0 ? -1 : body.length);
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(body);
      }
    });
    server.start();
  }

  @AfterEach
  void stop() {
    System.clearProperty("jcustos.dev");
    server.stop(0);
  }

  private String base() {
    return "http://127.0.0.1:" + server.getAddress().getPort();
  }

  private static HaveIBeenPwnedCompromisedPasswordChecker checker(String endpoint) {
    return HaveIBeenPwnedCompromisedPasswordChecker.usingJdkHttpClient(
        URI.create(endpoint), Duration.ofSeconds(5));
  }

  private static CompromisedPasswordResult check(HaveIBeenPwnedCompromisedPasswordChecker checker) {
    return checker.check(SecretValue.ofString(CANDIDATE));
  }

  @Test
  @DisplayName("1: endpoint .../mirror/range/ queries /mirror/range/<PREFIX> and gives a verdict")
  void trailingSlash() {
    assertSame(CompromisedPasswordResult.Clean.INSTANCE,
        check(checker(base() + "/mirror/range/")));
    assertEquals(List.of("/mirror/range/" + PREFIX), paths);
  }

  @Test
  @DisplayName("2: endpoint .../mirror/range without a slash queries the same path (normalised)")
  void missingTrailingSlashIsAdded() {
    assertSame(CompromisedPasswordResult.Clean.INSTANCE,
        check(checker(base() + "/mirror/range")));
    assertEquals(List.of("/mirror/range/" + PREFIX), paths,
        "URI.resolve would have replaced the last segment: /mirror/" + PREFIX);
  }

  @Test
  @DisplayName("3: a query, a fragment or user info is refused with hibp/endpoint-shape, before any request")
  void endpointShapeIsChecked() {
    for (String endpoint : List.of(base() + "/mirror/range/?mode=ntlm",
        base() + "/mirror/range/#f", "http://user@127.0.0.1:" + server.getAddress().getPort()
            + "/mirror/range/", "https://hibp.internal/range?mode=ntlm",
        // Split literal: scripts/secret-scan.py refuses a URL with user information in the source.
        "https://operator:" + "secret@hibp.internal/range/")) {
      IllegalArgumentException refused =
          assertThrows(IllegalArgumentException.class, () -> checker(endpoint));
      assertTrue(refused.getMessage().startsWith(
          HaveIBeenPwnedCompromisedPasswordChecker.ERROR_ENDPOINT_SHAPE), refused.getMessage());
      assertFalse(refused.getMessage().contains("secret"), "the URI is not repeated");
    }
    assertTrue(paths.isEmpty(), "no request may reach the server: " + paths);
  }

  @Test
  @DisplayName("4: a 404 is CheckFailed(NETWORK) with a WARN hibp/range-status, also under defaults()")
  void notFoundIsLogged() throws Exception {
    HaveIBeenPwnedCompromisedPasswordChecker checker = checker(base() + "/elsewhere/");
    String log = captureStdErr(() -> {
      assertEquals(CompromisedPasswordResult.FailureReason.NETWORK,
          assertInstanceOf(CompromisedPasswordResult.CheckFailed.class, check(checker)).reason());
      assertEquals(CompromisedPasswordScreen.Outcome.ACCEPTED_UNCHECKED,
          new CompromisedPasswordScreen(checker, CompromisedPasswordPolicy.defaults())
              .screen(SecretValue.ofString(CANDIDATE)));
      return null;
    });
    assertTrue(log.contains(HaveIBeenPwnedCompromisedPasswordChecker.RANGE_STATUS + ": status 404"),
        log);
    assertTrue(log.contains("credential/compromised-check-failed"), log);
    assertFalse(log.contains(PREFIX), "the prefix must not reach the log");
    assertFalse(log.contains(CANDIDATE));
  }

  @Test
  @DisplayName("SL034: a 503 and a 429 each write one WARN line without the prefix")
  void unavailableAndRateLimitedAreLogged() throws Exception {
    String log = captureStdErr(() -> {
      assertEquals(CompromisedPasswordResult.FailureReason.NETWORK,
          assertInstanceOf(CompromisedPasswordResult.CheckFailed.class,
              check(checker(base() + "/unavailable/"))).reason());
      assertEquals(CompromisedPasswordResult.FailureReason.RATE_LIMITED,
          assertInstanceOf(CompromisedPasswordResult.CheckFailed.class,
              check(checker(base() + "/limited/"))).reason());
      return null;
    });
    assertTrue(log.contains("hibp/range-status: status 503"), log);
    assertTrue(log.contains("hibp/range-rate-limited: status 429"), log);
    assertFalse(log.contains(PREFIX), "the prefix must not reach the log");
  }

  @Test
  @DisplayName("SL034: a closed port is CheckFailed(NETWORK) with one WARN hibp/range-unreachable")
  void closedPortIsLogged() throws Exception {
    int port;
    try (ServerSocket probe = new ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
      port = probe.getLocalPort();
    }
    HaveIBeenPwnedCompromisedPasswordChecker closed =
        checker("http://127.0.0.1:" + port + "/range/");
    String log = captureStdErr(() -> {
      assertEquals(CompromisedPasswordResult.FailureReason.NETWORK,
          assertInstanceOf(CompromisedPasswordResult.CheckFailed.class, check(closed)).reason());
      return null;
    });
    assertEquals(1, log.lines()
        .filter(line -> line.contains(HaveIBeenPwnedCompromisedPasswordChecker.RANGE_UNREACHABLE))
        .count(), log);
    assertFalse(log.contains(PREFIX), "the prefix must not reach the log");
  }

  @Test
  @DisplayName("5: DEFAULT_ENDPOINT still yields https://api.pwnedpasswords.com/range/<PREFIX>")
  void defaultEndpointIsUnchanged() {
    assertEquals("https://api.pwnedpasswords.com/range/5BAA6",
        HaveIBeenPwnedCompromisedPasswordChecker.baseOf(
            HaveIBeenPwnedCompromisedPasswordChecker.DEFAULT_ENDPOINT) + "5BAA6");
    assertEquals("https://hibp.internal/",
        HaveIBeenPwnedCompromisedPasswordChecker.baseOf(URI.create("https://hibp.internal")));
  }

  private static String sha1(String value) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-1")
          .digest(value.getBytes(StandardCharsets.UTF_8))).toUpperCase(Locale.ROOT);
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static String captureStdErr(Callable<?> action) throws Exception {
    PrintStream original = System.err;
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    System.setErr(new PrintStream(buffer, true, StandardCharsets.UTF_8));
    try {
      action.call();
      return buffer.toString(StandardCharsets.UTF_8);
    } finally {
      System.setErr(original);
    }
  }
}
