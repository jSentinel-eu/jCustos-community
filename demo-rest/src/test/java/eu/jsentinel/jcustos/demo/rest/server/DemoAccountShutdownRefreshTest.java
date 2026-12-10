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

import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;
import eu.jsentinel.jcustos.demo.rest.cli.CliOperationClient;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;

import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * SB08 (CWE-613, CWE-285), end to end over HTTP: once the account is disabled through the
 * lifecycle service, the refresh endpoint refuses its refresh token with 401 and
 * {@code WWW-Authenticate: TokenRotated}, and hands out no new pair. Real demo server on
 * the loopback interface, real {@link HttpClient}.
 */
@DisplayName("SB08 — demo-rest refuses the refresh token of a disabled account")
class DemoAccountShutdownRefreshTest {

  private DemoRestServer server;
  private CliOperationClient client;
  private final HttpClient http = HttpClient.newHttpClient();

  @BeforeEach
  void start() throws IOException {
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    client = new CliOperationClient("http://127.0.0.1:" + server.port());
  }

  @AfterEach
  void stop() {
    server.stop();
  }

  @Test
  @DisplayName("ACTIVE -> DISABLED: refresh 401 + TokenRotated, no pair; login and issue refused")
  void disabledAccountCannotRefresh() throws IOException, InterruptedException {
    HttpResponse<String> login = client.login("editor", "editor");
    assertEquals(OK.code(), login.statusCode());
    String bearer = String.valueOf(DemoJson.decodeObject(login.body()).get("token"));
    String refresh = issueRefreshToken(bearer);
    HttpResponse<String> beforeShutdown = refresh(refresh);
    assertEquals(OK.code(), beforeShutdown.statusCode(), "rotation works while ACTIVE");
    refresh = String.valueOf(DemoJson.decodeObject(beforeShutdown.body()).get("refreshToken"));

    assertInstanceOf(CredentialUpdateResult.Updated.class, server.accountLifecycle()
        .transition("editor", CredentialStatus.ACTIVE, CredentialStatus.DISABLED, "offboarding"));

    HttpResponse<String> afterShutdown = refresh(refresh);
    assertEquals(UNAUTHORIZED.code(), afterShutdown.statusCode());
    assertEquals("TokenRotated",
        afterShutdown.headers().firstValue("WWW-Authenticate").orElse(null));
    assertFalse(afterShutdown.body().contains("refreshToken"), "no new pair in the body");
    assertFalse(afterShutdown.body().contains("accessToken"), "no new pair in the body");

    assertEquals(UNAUTHORIZED.code(), client.login("editor", "editor").statusCode(),
        "the password sign-in refuses the disabled account as well");
    assertEquals(UNAUTHORIZED.code(), client.call("POST", DemoEndpoints.AUTH_TOKEN_ISSUE, bearer,
        "{}").statusCode(), "no new pair is issued, not even with the session still at hand");
    HttpResponse<String> viewer = client.login("viewer", "viewer");
    assertEquals(OK.code(), viewer.statusCode());
    assertEquals(OK.code(), refresh(issueRefreshToken(
            String.valueOf(DemoJson.decodeObject(viewer.body()).get("token")))).statusCode(),
        "other accounts are not affected");
  }

  /** SB73: the pair is issued for the account the bearer token signed in. */
  private String issueRefreshToken(String bearer) throws IOException, InterruptedException {
    HttpResponse<String> issued = client.call("POST", DemoEndpoints.AUTH_TOKEN_ISSUE, bearer,
        "{}");
    assertEquals(OK.code(), issued.statusCode());
    Map<String, Object> pair = DemoJson.decodeObject(issued.body());
    return String.valueOf(pair.get("refreshToken"));
  }

  private HttpResponse<String> refresh(String refreshToken)
      throws IOException, InterruptedException {
    HttpRequest request = HttpRequest.newBuilder(
            URI.create("http://127.0.0.1:" + server.port() + DemoEndpoints.AUTH_TOKEN_REFRESH))
        .header("Content-Type", MediaType.APPLICATION_JSON.mime())
        .POST(HttpRequest.BodyPublishers.ofString(
            DemoJson.encode(Map.of("refreshToken", refreshToken))))
        .build();
    return http.send(request, HttpResponse.BodyHandlers.ofString());
  }
}
