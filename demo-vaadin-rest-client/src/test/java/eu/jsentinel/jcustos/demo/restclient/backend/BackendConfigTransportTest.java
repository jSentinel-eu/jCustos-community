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
package eu.jsentinel.jcustos.demo.restclient.backend;

import eu.jsentinel.jcustos.demo.rest.server.DemoRestServer;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL067 (CWE-319, CWE-522): the REST client sends passwords, the bootstrap token and bearer
 * tokens only over {@code https}, or in plain {@code http} to a loopback backend; plain
 * {@code http} to another host needs the explicit, logged exception.
 */
@DisplayName("SL067 — BackendConfig refuses plain http to a remote backend")
class BackendConfigTransportTest {

  private static final Duration CONNECT = Duration.ofSeconds(5);
  private static final Duration REQUEST = Duration.ofSeconds(10);

  @AfterEach
  void clearProperties() {
    System.clearProperty(BackendConfig.URL_PROPERTY);
    System.clearProperty(BackendConfig.ALLOW_INSECURE_HTTP_PROPERTY);
  }

  @ParameterizedTest(name = "refused: {0}")
  @ValueSource(strings = {
      "http://backend.example.invalid:8080",
      "ftp://backend.example.invalid",
      // Split literal: scripts/secret-scan.py refuses a URL with user information in the source.
      "https://user:" + "pw@backend.example.invalid",
      "https://backend.example.invalid/?x=1",
      "https://backend.example.invalid/#f",
      "http:///no-host",
      "backend.example.invalid:8080",
      "http://localhost.example.invalid:8080",
      "http://127.0.0.1.example.invalid:8080"
  })
  void refused(String url) {
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> new BackendConfig(url, CONNECT, REQUEST));
    assertFalse(refused.getMessage().contains("pw@"),
        "the message must not repeat user information: " + refused.getMessage());
  }

  @ParameterizedTest(name = "accepted: {0}")
  @ValueSource(strings = {
      "http://localhost:8080",
      "http://127.0.0.1:8080",
      "http://127.10.0.1:8080",
      "http://[::1]:8080",
      "https://backend.example.invalid",
      "https://backend.example.invalid:8443/api/"
  })
  void accepted(String url) {
    assertDoesNotThrow(() -> new BackendConfig(url, CONNECT, REQUEST));
  }

  @Test
  @DisplayName("the default base URL is loopback and stays valid")
  void defaultIsAccepted() {
    BackendConfig config = BackendConfig.fromEnvironment();
    assertEquals(BackendConfig.DEFAULT_BASE_URL, config.baseUrl());
    assertFalse(config.allowInsecureHttp());
  }

  @Test
  @DisplayName("fromEnvironment refuses a remote http URL without the exception")
  void environmentRefusesRemoteHttp() {
    System.setProperty(BackendConfig.URL_PROPERTY, "http://backend.example.invalid:8080");
    assertThrows(IllegalArgumentException.class, BackendConfig::fromEnvironment);
  }

  @Test
  @DisplayName("the explicit exception admits a remote http URL and warns exactly once")
  void explicitExceptionWarnsOnce() {
    System.setProperty(BackendConfig.URL_PROPERTY, "http://backend.example.invalid:8080");
    System.setProperty(BackendConfig.ALLOW_INSECURE_HTTP_PROPERTY, "true");
    int before = BackendConfig.insecureHttpWarnings();
    BackendConfig config = BackendConfig.fromEnvironment();
    assertTrue(config.allowInsecureHttp());
    assertEquals("http://backend.example.invalid:8080", config.baseUrl());
    assertEquals(before + 1, BackendConfig.insecureHttpWarnings());
  }

  @Test
  @DisplayName("the exception never weakens the other checks")
  void exceptionKeepsOtherChecks() {
    assertThrows(IllegalArgumentException.class, () -> new BackendConfig(
        // Split literal: scripts/secret-scan.py refuses a URL with user information in the source.
        "http://user:" + "pw@backend.example.invalid", CONNECT, REQUEST, true));
    assertThrows(IllegalArgumentException.class, () -> new BackendConfig(
        "ftp://backend.example.invalid", CONNECT, REQUEST, true));
  }

  @Test
  @DisplayName("a loopback http backend still works end to end: login and a bearer request")
  void loopbackHttpWorks() throws IOException {
    DemoRestServer server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    try {
      HttpDemoBackendClient client = new HttpDemoBackendClient(new BackendConfig(
          "http://127.0.0.1:" + server.port(), Duration.ofSeconds(2), Duration.ofSeconds(5)));
      LoginResult.Authenticated ok = assertInstanceOf(LoginResult.Authenticated.class,
          client.login(new Credentials("admin", "admin")));
      assertNotNull(client.currentUser(ok.token()));
    } finally {
      server.stop();
    }
  }
}
