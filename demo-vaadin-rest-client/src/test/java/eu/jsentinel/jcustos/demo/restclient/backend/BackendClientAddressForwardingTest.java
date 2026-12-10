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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.demo.rest.server.DemoRestServer;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB34 (CWE-645, CWE-307, CWE-778): the Vaadin tier hands the browser's address to
 * {@code demo-rest}, and {@code demo-rest} started with
 * {@code -Djcustos.demo.rest.trusted-proxies} counts and audits every sign-in under that
 * address. Before the fix every sign-in through the Vaadin tier counted against the tier's own
 * address: 120 failed attempts of one anonymous visitor blocked every user for 30 minutes.
 * Real {@link DemoRestServer} and real {@link HttpDemoBackendClient} over loopback.
 */
@DisplayName("SB34 — the backend counts sign-ins per forwarded browser address")
class BackendClientAddressForwardingTest {

  private static final String SPRAYER = "203.0.113.7";
  private static final String LEGITIMATE = "198.51.100.9";
  /** {@code AbuseLimitsPolicy.defaults()}: LOGIN / CLIENT_ADDRESS blocks after 120 attempts an hour. */
  private static final int BACKEND_ADDRESS_BLOCK = 120;

  private ClientAddressResolver previousResolver;
  private String previousProperty;
  private DemoRestServer server;

  @BeforeEach
  void saveGlobalState() {
    previousResolver = JCustosServiceResolver.findClientAddressResolver().orElse(null);
    previousProperty = System.getProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY);
    // the server registers the trusted proxies only when no resolver is registered yet
    JCustosServiceResolver.setClientAddressResolver(null);
  }

  @AfterEach
  void restoreGlobalState() {
    if (server != null) server.stop();
    if (previousProperty == null) {
      System.clearProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY);
    } else {
      System.setProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY, previousProperty);
    }
    JCustosServiceResolver.setClientAddressResolver(previousResolver);
  }

  @Test
  @DisplayName("120 failures of one browser block that browser only; another one still signs in")
  void sprayingBlocksOnlyTheSprayer() throws IOException {
    HttpDemoBackendClient client = startBackendTrusting("127.0.0.1,::1");
    String run = UUID.randomUUID().toString().substring(0, 8);

    for (int i = 0; i < BACKEND_ADDRESS_BLOCK; i++) {
      LoginResult result = client.login(
          new Credentials("sprayed-" + run + "-" + i, "wrong-password"), SPRAYER);
      assertInstanceOf(LoginResult.InvalidCredentials.class, result,
          "attempt " + (i + 1) + " is answered with a verdict");
    }

    // before the fix this was refused with 429: the 120 failures had blocked the one address
    LoginResult legitimate = client.login(new Credentials("editor", "editor"), LEGITIMATE);
    assertInstanceOf(LoginResult.Authenticated.class, legitimate,
        "a sign-in from another browser is not blocked by the sprayer");

    // the block stays exact to the address: the sprayer is refused, the other browser is not
    // SB75: the block is no verdict about the password - reported as unavailable, not as wrong
    LoginResult.Unavailable refused = assertInstanceOf(LoginResult.Unavailable.class,
        client.login(new Credentials("sprayed-" + run + "-last", "wrong-password"), SPRAYER));
    assertEquals("backend_status_429", refused.reason());
    assertInstanceOf(LoginResult.Authenticated.class,
        client.login(new Credentials("viewer", "viewer"), LEGITIMATE));

    // the backend's audit names the browser, not the Vaadin tier
    List<LoginFailed> failures = loginFailuresOf("sprayed-" + run + "-");
    assertEquals(BACKEND_ADDRESS_BLOCK, failures.size());
    failures.forEach(failure -> assertEquals(SPRAYER, failure.clientAddress()));
    assertTrue(events(LoginSucceeded.class).stream()
            .map(LoginSucceeded.class::cast)
            .anyMatch(e -> "editor".equals(e.username()) && LEGITIMATE.equals(e.clientAddress())),
        "LoginSucceeded carries the forwarded address");
  }

  @Test
  @DisplayName("X-Forwarded-For from a peer that is not trusted is ignored")
  void untrustedPeerIsNotBelieved() throws IOException {
    HttpDemoBackendClient client = startBackendTrusting("192.0.2.1");
    String user = "untrusted-" + UUID.randomUUID().toString().substring(0, 8);

    client.login(new Credentials(user, "wrong-password"), SPRAYER);

    List<LoginFailed> failures = loginFailuresOf(user);
    assertEquals(1, failures.size());
    assertEquals("127.0.0.1", failures.getFirst().clientAddress(),
        "the connection peer counts when it is not a trusted proxy");
  }

  @Test
  @DisplayName("without the property no header is trusted (fail closed)")
  void withoutPropertyNoHeaderIsTrusted() throws IOException {
    HttpDemoBackendClient client = startBackendTrusting(null);
    String user = "noproxy-" + UUID.randomUUID().toString().substring(0, 8);

    client.login(new Credentials(user, "wrong-password"), SPRAYER);

    assertEquals("127.0.0.1", loginFailuresOf(user).getFirst().clientAddress());
  }

  private HttpDemoBackendClient startBackendTrusting(String trustedProxies) throws IOException {
    if (trustedProxies == null) {
      System.clearProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY);
    } else {
      System.setProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY, trustedProxies);
    }
    // fixed-password accounts editor/viewer exist only behind the explicit switch (JS-SEC-137)
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    return new HttpDemoBackendClient(new BackendConfig(
        "http://127.0.0.1:" + server.port(), Duration.ofSeconds(2), Duration.ofSeconds(10)));
  }

  private static List<LoginFailed> loginFailuresOf(String usernamePrefix) {
    return events(LoginFailed.class).stream()
        .map(LoginFailed.class::cast)
        .filter(e -> e.username() != null && e.username().startsWith(usernamePrefix))
        .toList();
  }

  private static List<AuditEvent> events(Class<? extends AuditEvent> type) {
    return JCustosServiceResolver.securityAuditService()
        .query(new AuditQuery(Set.of(type), null, null, null, 0));
  }
}
