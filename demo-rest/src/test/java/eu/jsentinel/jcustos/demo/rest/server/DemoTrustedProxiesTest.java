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
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import eu.jsentinel.jcustos.net.TrustedProxyClientAddressResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB34 (CWE-645, CWE-307): {@code -Djcustos.demo.rest.trusted-proxies} decides whose
 * {@code X-Forwarded-For} the demo server honours. Without it no header counts (fail closed);
 * with it exactly the listed peers may name the client address; an invalid entry refuses the
 * start; a resolver registered already is never replaced.
 */
@DisplayName("SB34 — demo-rest trusts X-Forwarded-For only from the configured peers")
class DemoTrustedProxiesTest {

  private ClientAddressResolver previousResolver;
  private String previousProperty;

  @BeforeEach
  void saveGlobalState() {
    previousResolver = JCustosServiceResolver.findClientAddressResolver().orElse(null);
    previousProperty = System.getProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY);
    JCustosServiceResolver.setClientAddressResolver(null);
  }

  @AfterEach
  void restoreGlobalState() {
    if (previousProperty == null) {
      System.clearProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY);
    } else {
      System.setProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY, previousProperty);
    }
    JCustosServiceResolver.setClientAddressResolver(previousResolver);
  }

  @Test
  @DisplayName("no peers, or only blanks: nothing is registered, the connection peer counts")
  void noPeersRegisterNothing() {
    DemoRestServer.configureClientAddress(null);
    assertTrue(JCustosServiceResolver.findClientAddressResolver().isEmpty());
    DemoRestServer.configureClientAddress(" , ");
    assertTrue(JCustosServiceResolver.findClientAddressResolver().isEmpty());
  }

  @Test
  @DisplayName("listed peers register a trusted-proxy resolver")
  void peersRegisterTrustedProxies() {
    DemoRestServer.configureClientAddress(" 127.0.0.1 , ::1 ");
    assertInstanceOf(TrustedProxyClientAddressResolver.class,
        JCustosServiceResolver.findClientAddressResolver().orElseThrow());
  }

  @Test
  @DisplayName("an entry that is neither an IP literal nor a CIDR range refuses the start")
  void invalidPeerRefusesTheStart() {
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> DemoRestServer.configureClientAddress("127.0.0.1,proxy.example.org"));
    assertTrue(refused.getMessage().contains(DemoRestServer.TRUSTED_PROXIES_PROPERTY));
    assertTrue(JCustosServiceResolver.findClientAddressResolver().isEmpty());
  }

  @Test
  @DisplayName("a resolver registered already is kept")
  void registeredResolverIsKept() {
    ClientAddressResolver registered = ClientAddressResolver.trustedProxies("10.0.0.1");
    JCustosServiceResolver.setClientAddressResolver(registered);
    DemoRestServer.configureClientAddress("127.0.0.1");
    assertSame(registered, JCustosServiceResolver.findClientAddressResolver().orElseThrow());
  }

  @Test
  @DisplayName("over HTTP: a trusted loopback peer names the address the login is counted under")
  void forwardedAddressReachesTheAudit() throws IOException, InterruptedException {
    String user = "forwarded-" + UUID.randomUUID().toString().substring(0, 8);
    System.setProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY, "127.0.0.1,::1");
    DemoRestServer server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    try {
      HttpResponse<String> response = HttpClient.newHttpClient().send(
          HttpRequest.newBuilder(URI.create(
                  "http://127.0.0.1:" + server.port() + DemoEndpoints.LOGIN))
              .header(TrustedProxyClientAddressResolver.X_FORWARDED_FOR, "203.0.113.7")
              // SL077: a body without application/json is refused with 415
              .header("Content-Type", MediaType.APPLICATION_JSON.mime())
              .POST(HttpRequest.BodyPublishers.ofString(DemoJson.encode(
                  Map.of("username", user, "password", "wrong-password"))))
              .build(),
          HttpResponse.BodyHandlers.ofString());
      assertEquals(UNAUTHORIZED.code(), response.statusCode());
    } finally {
      server.stop();
    }

    List<String> addresses = JCustosServiceResolver.securityAuditService()
        .query(new AuditQuery(Set.of(LoginFailed.class), null, null, null, 0)).stream()
        .map(LoginFailed.class::cast)
        .filter(e -> user.equals(e.username()))
        .map(LoginFailed::clientAddress)
        .toList();
    assertEquals(List.of("203.0.113.7"), addresses);
  }
}
