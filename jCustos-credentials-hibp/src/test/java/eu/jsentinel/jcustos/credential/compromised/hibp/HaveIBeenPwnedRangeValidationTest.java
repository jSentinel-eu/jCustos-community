/*-
 * #%L
 * Security Credentials — HIBP (HaveIBeenPwned) Opt-In
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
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
import eu.jsentinel.jcustos.net.EndpointSecurity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SB70 (CWE-636, CWE-754, CWE-20): only a well-formed range response is a verdict. A real
 * {@link HaveIBeenPwnedCompromisedPasswordChecker} built by {@code usingJdkHttpClient} asks a
 * JDK {@link HttpServer} on loopback, and a real {@link CompromisedPasswordScreen} with
 * {@link CompromisedPasswordPolicy#failClosed()} judges the result. Before 00.85.00 an HTML block
 * page, a JSON error document or a {@code 203} answered every password with {@code Clean}, and
 * the fail-closed screen accepted it.
 */
@DisplayName("HaveIBeenPwned - only a well-formed range response is a verdict (SB70)")
class HaveIBeenPwnedRangeValidationTest {

  private static final String CANDIDATE = "password";
  private static final String SUFFIX = PaddedRange.suffixOf(CANDIDATE);

  private HttpServer server;
  private volatile int status;
  private volatile String contentType;
  private volatile String body;

  @BeforeEach
  void start() throws IOException {
    System.setProperty(EndpointSecurity.DEV_MODE_PROPERTY, "true");
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/range/", exchange -> {
      byte[] bytes = body.getBytes(StandardCharsets.US_ASCII);
      if (contentType != null) {
        exchange.getResponseHeaders().set("Content-Type", contentType);
      }
      if (status == HttpStatus.NO_CONTENT.code()) {
        exchange.sendResponseHeaders(status, -1);
        exchange.close();
        return;
      }
      exchange.sendResponseHeaders(status, bytes.length);
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(bytes);
      }
    });
    server.start();
  }

  @AfterEach
  void stop() {
    System.clearProperty(EndpointSecurity.DEV_MODE_PROPERTY);
    server.stop(0);
  }

  @Test
  @DisplayName("1: a 200 HTML block page is MALFORMED_RESPONSE, and the fail-closed screen refuses")
  void htmlBlockPage() {
    answer(HttpStatus.OK, MediaType.TEXT_HTML.withCharsetUtf8(),
        "<html><body>blocked</body></html>");
    assertMalformed(checker().check(candidate()));
    assertEquals(CompromisedPasswordScreen.Outcome.UNAVAILABLE, failClosedScreen());
  }

  @Test
  @DisplayName("1b: an HTML page sent without a Content-Type fails on its lines")
  void htmlWithoutContentType() {
    answer(HttpStatus.OK, null, "<html><body>blocked</body></html>");
    assertMalformed(checker().check(candidate()));
    assertEquals(CompromisedPasswordScreen.Outcome.UNAVAILABLE, failClosedScreen());
  }

  @Test
  @DisplayName("2: a 200 JSON error document is MALFORMED_RESPONSE")
  void jsonErrorDocument() {
    answer(HttpStatus.OK, MediaType.APPLICATION_JSON.mime(), "{\"error\":\"not found\"}");
    assertMalformed(checker().check(candidate()));
  }

  @Test
  @DisplayName("2b: a padded body labelled as HTML is MALFORMED_RESPONSE as well")
  void paddedBodyWithWrongType() {
    answer(HttpStatus.OK, MediaType.TEXT_HTML.mime(), PaddedRange.body());
    assertMalformed(checker().check(candidate()));
  }

  @Test
  @DisplayName("3: a 203 and a 204 are MALFORMED_RESPONSE, not a verdict")
  void otherSuccessStatuses() {
    answer(HttpStatus.NON_AUTHORITATIVE_INFORMATION, MediaType.TEXT_PLAIN.mime(), "x");
    assertMalformed(checker().check(candidate()));
    answer(HttpStatus.NON_AUTHORITATIVE_INFORMATION, MediaType.TEXT_PLAIN.mime(),
        PaddedRange.body());
    assertMalformed(checker().check(candidate()));
    answer(HttpStatus.NO_CONTENT, null, "");
    assertMalformed(checker().check(candidate()));
  }

  @Test
  @DisplayName("4: a single valid line is below the minimum number of entries")
  void tooFewEntries() {
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(), PaddedRange.paddingSuffix(1) + ":0\r\n");
    assertMalformed(checker().check(candidate()));
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(), PaddedRange.body(
        HaveIBeenPwnedCompromisedPasswordChecker.DEFAULT_MIN_RANGE_ENTRIES - 2, "\r\n",
        SUFFIX + ":5"));
    assertMalformed(checker().check(candidate()));
  }

  @Test
  @DisplayName("4b: exactly the minimum number of entries is a verdict")
  void minimumIsEnough() {
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(), PaddedRange.body(
        HaveIBeenPwnedCompromisedPasswordChecker.DEFAULT_MIN_RANGE_ENTRIES - 1, "\r\n",
        SUFFIX + ":5"));
    assertEquals(5L, assertInstanceOf(CompromisedPasswordResult.Pwned.class,
        checker().check(candidate())).occurrences());
  }

  @Test
  @DisplayName("5: one foreign line in a padded body is MALFORMED_RESPONSE, even next to the match")
  void foreignLineInPaddedBody() {
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(), PaddedRange.body("<!-- proxy -->"));
    assertMalformed(checker().check(candidate()));
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(),
        PaddedRange.body(SUFFIX + ":5", "<!-- proxy -->"));
    assertMalformed(checker().check(candidate()));
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(), PaddedRange.body(SUFFIX + ":5 "));
    assertMalformed(checker().check(candidate()));
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(), PaddedRange.body(SUFFIX + "0:5"));
    assertMalformed(checker().check(candidate()));
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(),
        PaddedRange.body(SUFFIX.substring(0, 34) + "G:5"));
    assertMalformed(checker().check(candidate()));
  }

  @Test
  @DisplayName("6: the suffix with a count of 5 in a padded body is Pwned(5); the screen lists it")
  void listedCandidate() {
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.withCharsetUtf8(), PaddedRange.body(SUFFIX + ":5"));
    assertEquals(5L, assertInstanceOf(CompromisedPasswordResult.Pwned.class,
        checker().check(candidate())).occurrences());
    assertEquals(CompromisedPasswordScreen.Outcome.LISTED, failClosedScreen());
  }

  @Test
  @DisplayName("7: the suffix with a count of 0 is padding, so Clean (R022)")
  void paddingMatchIsClean() {
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(), PaddedRange.body(SUFFIX + ":0"));
    assertSame(CompromisedPasswordResult.Clean.INSTANCE, checker().check(candidate()));
  }

  @Test
  @DisplayName("8: a padded body without the suffix is Clean; the screen accepts")
  void unlistedCandidate() {
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(), PaddedRange.body());
    assertSame(CompromisedPasswordResult.Clean.INSTANCE, checker().check(candidate()));
    assertEquals(CompromisedPasswordScreen.Outcome.ACCEPTED, failClosedScreen());
  }

  @Test
  @DisplayName("9: a non-numeric or overflowing count at the match is MALFORMED_RESPONSE")
  void badCounts() {
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(), PaddedRange.body(SUFFIX + ":abc"));
    assertMalformed(checker().check(candidate()));
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(),
        PaddedRange.body(SUFFIX + ":99999999999999999999"));
    assertMalformed(checker().check(candidate()));
    // 19 digits beyond Long.MAX_VALUE overflow as well; Long.MAX_VALUE itself is a count
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(),
        PaddedRange.body(SUFFIX + ":9223372036854775808"));
    assertMalformed(checker().check(candidate()));
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(),
        PaddedRange.body(SUFFIX + ":" + Long.MAX_VALUE));
    assertEquals(Long.MAX_VALUE, assertInstanceOf(CompromisedPasswordResult.Pwned.class,
        checker().check(candidate())).occurrences());
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(), PaddedRange.body(SUFFIX + ":"));
    assertMalformed(checker().check(candidate()));
  }

  @Test
  @DisplayName("10: \\r\\n and \\n line endings, upper- and lower-case suffixes are all accepted")
  void lineEndingsAndCase() {
    for (String lineEnd : new String[]{"\r\n", "\n"}) {
      for (String suffix : new String[]{SUFFIX, SUFFIX.toLowerCase(Locale.ROOT)}) {
        answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(),
            PaddedRange.body(PaddedRange.PADDING_ENTRIES, lineEnd, suffix + ":7"));
        assertEquals(7L, assertInstanceOf(CompromisedPasswordResult.Pwned.class,
            checker().check(candidate()), lineEnd + suffix).occurrences());
      }
    }
    // without a line end after the last entry
    String trimmed = PaddedRange.body(SUFFIX + ":7").stripTrailing();
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(), trimmed);
    assertEquals(7L, assertInstanceOf(CompromisedPasswordResult.Pwned.class,
        checker().check(candidate())).occurrences());
  }

  @Test
  @DisplayName("11: an empty body stays MALFORMED_RESPONSE (JS-SEC-046)")
  void emptyBody() {
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(), "");
    assertMalformed(checker().check(candidate()));
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(), "\r\n\r\n");
    assertMalformed(checker().check(candidate()));
  }

  @Test
  @DisplayName("12: a mirror without padding is wired with minEntries = 1")
  void unpaddedMirror() {
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(), SUFFIX + ":3\r\n");
    HaveIBeenPwnedCompromisedPasswordChecker unpadded =
        HaveIBeenPwnedCompromisedPasswordChecker.usingJdkHttpClient(endpoint(),
            Duration.ofSeconds(5), 1);
    assertEquals(3L, assertInstanceOf(CompromisedPasswordResult.Pwned.class,
        unpadded.check(candidate())).occurrences());
    answer(HttpStatus.OK, MediaType.TEXT_PLAIN.mime(), PaddedRange.paddingSuffix(1) + ":0\n");
    assertSame(CompromisedPasswordResult.Clean.INSTANCE, unpadded.check(candidate()));
    // the other rules stay: an HTML page is no verdict for this checker either
    answer(HttpStatus.OK, null, "<html><body>blocked</body></html>");
    assertMalformed(unpadded.check(candidate()));
  }

  @Test
  @DisplayName("12b: minEntries below 1 is refused")
  void minEntriesBelowOne() {
    assertThrows(IllegalArgumentException.class, () ->
        HaveIBeenPwnedCompromisedPasswordChecker.usingJdkHttpClient(endpoint(),
            Duration.ofSeconds(5), 0));
  }

  private void answer(HttpStatus status, String contentType, String body) {
    this.status = status.code();
    this.contentType = contentType;
    this.body = body;
  }

  private static SecretValue candidate() {
    return SecretValue.ofString(CANDIDATE);
  }

  private URI endpoint() {
    return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/range/");
  }

  private HaveIBeenPwnedCompromisedPasswordChecker checker() {
    return HaveIBeenPwnedCompromisedPasswordChecker.usingJdkHttpClient(endpoint(),
        Duration.ofSeconds(5));
  }

  private CompromisedPasswordScreen.Outcome failClosedScreen() {
    return new CompromisedPasswordScreen(checker(), CompromisedPasswordPolicy.failClosed())
        .screen(candidate());
  }

  private static void assertMalformed(CompromisedPasswordResult result) {
    assertEquals(CompromisedPasswordResult.FailureReason.MALFORMED_RESPONSE,
        assertInstanceOf(CompromisedPasswordResult.CheckFailed.class, result).reason());
  }
}
