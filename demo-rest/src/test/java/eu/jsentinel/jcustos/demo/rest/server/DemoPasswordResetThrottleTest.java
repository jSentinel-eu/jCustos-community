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
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB17 (CWE-799, CWE-640, CWE-203): the unauthenticated password-reset request of demo-rest
 * goes through the throttled {@code accountlifecycle.PasswordResetService}. Once the
 * per-subject budget of the default policy is spent, further requests get the same generic
 * answer and the link issued before stays redeemable; an unknown subject gets the same answer
 * and no link. Since 00.85.00 (SB73, NB03) every answer is the generic one; the issued links
 * are read from the demo's notification outbox. Drives the live server on the loopback
 * interface, port 0, without mocks.
 */
@DisplayName("Demo REST server - the password-reset request is throttled (SB17)")
class DemoPasswordResetThrottleTest {

  private DemoRestServer server;
  private CliOperationClient client;

  @BeforeEach
  void start() throws IOException {
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    client = new CliOperationClient("http://localhost:" + server.port());
  }

  @AfterEach
  void stop() {
    server.stop();
  }

  private Map<String, Object> requestReset(String subjectId)
      throws IOException, InterruptedException {
    HttpResponse<String> response = client.call(
        "POST", DemoEndpoints.PASSWORD_RESET_REQUEST, null,
        "{\"subjectId\":\"" + subjectId + "\"}");
    assertEquals(OK.code(), response.statusCode(), response.body());
    return DemoJson.decodeObject(response.body());
  }

  @Test
  @DisplayName("past the policy limit the answer is generic and the link issued before stays redeemable")
  void throttledRequestsKeepTheIssuedLink() throws IOException, InterruptedException {
    Map<String, Object> generic = Map.of("subjectId", "viewer", "status", "accepted");
    for (int request = 0; request < 10; request++) {
      assertEquals(generic, requestReset("viewer"), "every answer is the generic one");
    }
    List<String> issued = delivered("viewer");
    assertEquals(3, issued.size(), "the default policy delays the fourth request per subject and"
        + " hour, and the service refuses a delay like a block (SC183)");
    String lastToken = issued.getLast();

    HttpResponse<String> consumed = client.call(
        "POST", DemoEndpoints.PASSWORD_RESET_CONSUME, null,
        "{\"token\":\"" + lastToken + "\"}");
    assertEquals(OK.code(), consumed.statusCode(),
        "the throttled requests must not have retired the link issued before");
    assertEquals("viewer", DemoJson.decodeObject(consumed.body()).get("subjectId"));
  }

  @Test
  @DisplayName("an unknown subject gets the same generic answer, no link and no PasswordResetRequested event")
  void unknownSubjectGetsNoLink() throws IOException, InterruptedException {
    String ghost = "ghost-" + System.nanoTime();
    Map<String, Object> payload = requestReset(ghost);
    assertEquals(Map.of("subjectId", ghost, "status", "accepted"), payload);

    HttpResponse<String> login = client.login("admin", "admin");
    assertEquals(OK.code(), login.statusCode());
    String adminToken = String.valueOf(DemoJson.decodeObject(login.body()).get("token"));
    HttpResponse<String> audit = client.call(
        "GET", "/api/audit?type=PasswordResetRequested&subject=" + ghost, adminToken, null);
    assertEquals(OK.code(), audit.statusCode());
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> events =
        (List<Map<String, Object>>) DemoJson.decodeObject(audit.body()).get("events");
    assertTrue(events.isEmpty(), "no link was issued, so nothing was stored or audited: " + events);

    assertTrue(delivered(ghost).isEmpty(), "no link for a subject without an account");
    assertEquals(Map.of("subjectId", "editor", "status", "accepted"), requestReset("editor"));
    assertEquals(1, delivered("editor").size(), "a known subject still gets its link");
  }

  private List<String> delivered(String subjectId) {
    return server.notificationOutbox()
        .plainTokens(JCustosNotification.Kind.PASSWORD_RESET_REQUESTED, subjectId);
  }
}
