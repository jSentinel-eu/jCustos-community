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
package eu.jsentinel.jcustos.demo.rest.server;

import eu.jsentinel.jcustos.accountlifecycle.JCustosNotification;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.demo.rest.cli.CliOperationClient;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static com.svenruppert.dependencies.core.net.HttpStatus.BAD_REQUEST;
import static com.svenruppert.dependencies.core.net.HttpStatus.CONTENT_TOO_LARGE;
import static com.svenruppert.dependencies.core.net.HttpStatus.FORBIDDEN;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.TOO_MANY_REQUESTS;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB73, NB03 (CWE-306, CWE-640, CWE-770, CWE-203): the public routes of demo-rest no longer
 * hand out credentials to an anonymous caller and are bounded.
 * <ul>
 *   <li>{@code POST /api/auth/token/issue} requires a sign-in and issues for the signed-in
 *       subject only.</li>
 *   <li>{@code POST /api/password-reset/request} answers known and unknown accounts alike and
 *       never with the token; the token reaches the notification outbox.</li>
 *   <li>The reset and token routes count per client address and answer {@code 429} with
 *       {@code Retry-After}; a link issued before stays redeemable.</li>
 *   <li>Bodies over 64 KiB get {@code 413}, over-long subject ids {@code 400}.</li>
 *   <li>Every route constant is documented in {@code FEATURES.md} and the module guide.</li>
 * </ul>
 * Real {@link DemoRestServer} on the loopback interface, port 0, JDK {@code HttpClient}, no
 * mocks.
 */
@DisplayName("SB73, NB03 — the public routes of demo-rest hand out no credentials and are bounded")
class DemoPublicEndpointHardeningTest {

  private DemoRestServer server;
  private CliOperationClient client;

  @BeforeEach
  void start() throws IOException {
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    client = new CliOperationClient("http://127.0.0.1:" + server.port());
  }

  @AfterEach
  void stop() {
    server.stop();
    assertTrue(server.housekeepingStopped(), "stop() ends the purge thread");
  }

  @Test
  @DisplayName("token/issue: 401 without a sign-in, 403 for another subject, a pair for the caller")
  void tokenIssueIsBoundToTheSignedInSubject() throws IOException, InterruptedException {
    HttpResponse<String> anonymous = post(DemoEndpoints.AUTH_TOKEN_ISSUE, null,
        "{\"subjectId\":\"admin\"}");
    assertEquals(UNAUTHORIZED.code(), anonymous.statusCode());
    assertFalse(anonymous.body().contains("refreshToken"));

    String viewer = login("viewer");
    HttpResponse<String> foreign = post(DemoEndpoints.AUTH_TOKEN_ISSUE, viewer,
        "{\"subjectId\":\"admin\"}");
    assertEquals(FORBIDDEN.code(), foreign.statusCode());
    assertFalse(foreign.body().contains("refreshToken"));

    HttpResponse<String> own = post(DemoEndpoints.AUTH_TOKEN_ISSUE, viewer, "");
    assertEquals(OK.code(), own.statusCode(), own.body());
    assertEquals("viewer", DemoJson.decodeObject(own.body()).get("subjectId"));
    assertEquals(0, server.tokenService().revokeAll(SubjectId.of("admin")),
        "no refresh token was ever issued for admin");
  }

  @Test
  @DisplayName("1000 anonymous token/issue calls: all refused, the refresh store gains nothing")
  void anonymousIssueCallsLeaveTheStoreAlone() throws IOException, InterruptedException {
    for (int call = 0; call < 1000; call++) {
      HttpResponse<String> response = post(DemoEndpoints.AUTH_TOKEN_ISSUE, null,
          "{\"subjectId\":\"admin\"}");
      assertEquals(UNAUTHORIZED.code(), response.statusCode(), "call " + call);
    }
    assertEquals(0, server.tokenService().revokeAll(SubjectId.of("admin")),
        "no refresh-token record was stored for the anonymous calls");
  }

  @Test
  @DisplayName("reset request: the same generic answer for known and unknown accounts, the token only in the outbox")
  void resetRequestNeverReturnsTheToken() throws IOException, InterruptedException {
    HttpResponse<String> known = post(DemoEndpoints.PASSWORD_RESET_REQUEST, null,
        "{\"subjectId\":\"viewer\"}");
    HttpResponse<String> unknown = post(DemoEndpoints.PASSWORD_RESET_REQUEST, null,
        "{\"subjectId\":\"nobody\"}");
    assertEquals(OK.code(), known.statusCode());
    assertEquals(OK.code(), unknown.statusCode());
    assertEquals(genericAnswer("viewer"), known.body(), "no token, no expiresAt");
    assertEquals(genericAnswer("nobody"), unknown.body(),
        "an unknown account is answered byte for byte like a known one");

    List<String> delivered = outbox("viewer");
    assertEquals(1, delivered.size(), "the link went to the account's notification channel");
    assertFalse(known.body().contains(delivered.getFirst()));
    HttpResponse<String> consumed = post(DemoEndpoints.PASSWORD_RESET_CONSUME, null,
        "{\"token\":\"" + delivered.getFirst() + "\"}");
    assertEquals(OK.code(), consumed.statusCode(), "the outbox token is the live link");
    assertFalse(DemoRestServer.insecureResetTokenEchoRequested(),
        "the development switch is off unless set");
  }

  @Test
  @DisplayName("reset requests past the per-address limit: 429 + Retry-After, the link issued before still works")
  void resetRequestsArePerAddressLimited() throws IOException, InterruptedException {
    assertEquals(OK.code(), post(DemoEndpoints.PASSWORD_RESET_REQUEST, null,
        "{\"subjectId\":\"viewer\"}").statusCode());
    String viewerLink = outbox("viewer").getFirst();
    for (int request = 1; request < DemoRestServer.PUBLIC_ENDPOINT_REQUESTS_PER_MINUTE; request++) {
      assertEquals(OK.code(), post(DemoEndpoints.PASSWORD_RESET_REQUEST, null,
          "{\"subjectId\":\"ghost-" + request + "\"}").statusCode(), "request " + request);
    }
    HttpResponse<String> refused = post(DemoEndpoints.PASSWORD_RESET_REQUEST, null,
        "{\"subjectId\":\"viewer\"}");
    assertEquals(TOO_MANY_REQUESTS.code(), refused.statusCode());
    assertTrue(refused.headers().firstValue("Retry-After").isPresent(), "Retry-After is set");
    assertEquals(List.of(viewerLink), outbox("viewer"), "the refused request issued nothing");

    HttpResponse<String> consumed = post(DemoEndpoints.PASSWORD_RESET_CONSUME, null,
        "{\"token\":\"" + viewerLink + "\"}");
    assertEquals(OK.code(), consumed.statusCode(),
        "the refused request did not retire the link the owner holds");
  }

  @Test
  @DisplayName("refresh-token routes past the per-address limit: 429 + Retry-After")
  void tokenRoutesArePerAddressLimited() throws IOException, InterruptedException {
    for (int request = 0; request < DemoRestServer.PUBLIC_ENDPOINT_REQUESTS_PER_MINUTE; request++) {
      assertEquals(UNAUTHORIZED.code(), post(DemoEndpoints.AUTH_TOKEN_REFRESH, null,
          "{\"refreshToken\":\"guess-" + request + "\"}").statusCode(), "request " + request);
    }
    HttpResponse<String> refused = post(DemoEndpoints.AUTH_TOKEN_REVOKE, null,
        "{\"refreshToken\":\"guess\"}");
    assertEquals(TOO_MANY_REQUESTS.code(), refused.statusCode(),
        "refresh and revoke share the limit of the token routes");
    assertTrue(refused.headers().firstValue("Retry-After").isPresent());
  }

  @Test
  @DisplayName("a body over 64 KiB gets 413, a subject id over 256 characters or with a control character 400")
  void oversizedInputIsRefused() throws IOException, InterruptedException {
    String padding = "x".repeat(DemoHttpRouter.MAX_REQUEST_BODY_BYTES);
    HttpResponse<String> tooLarge = post(DemoEndpoints.PASSWORD_RESET_REQUEST, null,
        "{\"subjectId\":\"" + padding + "\"}");
    assertEquals(CONTENT_TOO_LARGE.code(), tooLarge.statusCode());

    String longest = "v".repeat(DemoHandlers.MAX_SUBJECT_ID_LENGTH);
    assertEquals(OK.code(), post(DemoEndpoints.PASSWORD_RESET_REQUEST, null,
        "{\"subjectId\":\"" + longest + "\"}").statusCode(), "the limit itself is accepted");
    assertEquals(BAD_REQUEST.code(), post(DemoEndpoints.PASSWORD_RESET_REQUEST, null,
        "{\"subjectId\":\"" + longest + "v\"}").statusCode());
    assertEquals(BAD_REQUEST.code(), post(DemoEndpoints.PASSWORD_RESET_REQUEST, null,
        "{\"subjectId\":\"viewer\\u0000\"}").statusCode());
    assertEquals(BAD_REQUEST.code(), post(DemoEndpoints.AUTH_TOKEN_ISSUE, login("viewer"),
        "{\"subjectId\":\"" + longest + "v\"}").statusCode());
  }

  @Test
  @DisplayName("the purge of expired records runs and the outbox keeps a bounded number of notifications")
  void storesAreKeptSmall() throws IOException, InterruptedException {
    assertTrue(server.purgeExpired() >= 0);
    for (int request = 0; request < DemoNotificationOutbox.CAPACITY + 10; request++) {
      server.notificationOutbox().send(new JCustosNotification(
          JCustosNotification.Kind.PASSWORD_RESET_REQUESTED, SubjectId.of("filler"), null,
          java.time.Instant.now(), Map.of(DemoNotificationOutbox.PLAIN_TOKEN_ATTRIBUTE,
          "t" + request)));
    }
    List<String> retained = outbox("filler");
    assertEquals(DemoNotificationOutbox.CAPACITY, retained.size());
    assertEquals("t" + (DemoNotificationOutbox.CAPACITY + 9), retained.getLast(),
        "the oldest entries are dropped first");
  }

  @Test
  @DisplayName("every route of DemoEndpoints is listed in FEATURES.md and in the module guide")
  void everyRouteIsDocumented() throws IOException, IllegalAccessException {
    Path repository = repositoryRoot();
    String features = Files.readString(repository.resolve("FEATURES.md"));
    int start = features.indexOf("### `demo-rest` (JDK HttpServer + CLI)");
    assertTrue(start >= 0, "demo-rest section of FEATURES.md");
    String section = features.substring(start, features.indexOf("\n### ", start + 1));
    String guide = Files.readString(
        repository.resolve("docs").resolve("v00.50.00").resolve("demo-rest.md"));
    List<String> missing = new ArrayList<>();
    for (Field field : DemoEndpoints.class.getDeclaredFields()) {
      if (!Modifier.isStatic(field.getModifiers()) || field.getType() != String.class
          || DemoEndpoints.API_PREFIX.equals(field.get(null))) {
        continue;
      }
      String route = "`" + field.get(null);
      if (!section.contains(route)) {
        missing.add("FEATURES.md: " + field.getName());
      }
      if (!guide.contains(route)) {
        missing.add("demo-rest.md: " + field.getName());
      }
    }
    assertEquals(List.of(), missing);
    assertTrue(section.contains(DemoRestServer.INSECURE_RESET_TOKEN_ECHO_PROPERTY));
    assertTrue(guide.contains(DemoRestServer.INSECURE_RESET_TOKEN_ECHO_PROPERTY));
  }

  @Test
  @DisplayName("SC107: a login whose name spells admin with a non-RFC unicode escape is 400, no sign-in")
  void nonRfcUnicodeEscapeInTheNameIsRefused() throws IOException, InterruptedException {
    for (String escape : List.of("\\u+061", "\\u\uFF10\uFF10\uFF16\uFF11")) {
      HttpResponse<String> response = post(DemoEndpoints.LOGIN, null,
          "{\"username\":\"" + escape + "dmin\",\"password\":\"admin\"}");
      assertEquals(BAD_REQUEST.code(), response.statusCode(),
          "up to 00.86.00 this signed in as admin under a name a conforming reader did not see");
      assertFalse(response.body().contains("token"), response.body());
    }
    assertEquals(OK.code(), client.login("admin", "admin").statusCode(),
        "the genuine name signs in");
  }

  private static String genericAnswer(String subjectId) {
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("subjectId", subjectId);
    answer.put("status", "accepted");
    return DemoJson.encode(answer);
  }

  private List<String> outbox(String subjectId) {
    return server.notificationOutbox()
        .plainTokens(JCustosNotification.Kind.PASSWORD_RESET_REQUESTED, subjectId);
  }

  private HttpResponse<String> post(String path, String bearer, String body)
      throws IOException, InterruptedException {
    return client.call("POST", path, bearer, body);
  }

  /** The seeded demo accounts use their name as password. */
  private String login(String username) throws IOException, InterruptedException {
    HttpResponse<String> response = client.login(username, username);
    assertEquals(OK.code(), response.statusCode());
    return String.valueOf(DemoJson.decodeObject(response.body()).get("token"));
  }

  private static Path repositoryRoot() {
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      if (Files.isRegularFile(dir.resolve("FEATURES.md"))
          && Files.isDirectory(dir.resolve("docs").resolve("v00.50.00"))) {
        return dir;
      }
    }
    throw new IllegalStateException("repository root with FEATURES.md not found");
  }
}
