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
package eu.jsentinel.jcustos.vaadin.it;

import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.net.vaadin.SecurityHeaders;
import eu.jsentinel.jcustos.vaadin.it.Sb65Application.AccountView;
import eu.jsentinel.jcustos.vaadin.it.Sb65Application.Sb65LoginView;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL080 (CWE-1021, CWE-693) end to end: a Vaadin application on a real Jetty on the loopback
 * interface, with jCustos-vaadin's {@code SecurityHeadersInitializer} as a deployed application
 * finds it, sends {@code Content-Security-Policy: frame-ancestors 'none'},
 * {@code X-Frame-Options: DENY}, {@code X-Content-Type-Options: nosniff} and
 * {@code Referrer-Policy: no-referrer} on the bootstrap page, on a protected route, on a UIDL
 * request, on a static resource request and on a response for an unknown path. Requests over
 * {@link HttpClient}; no mocks.
 */
@DisplayName("SL080 - every response of a Vaadin application carries the security headers")
class SecurityHeadersEndToEndTest {

  private static final Duration TIMEOUT = WireBrowser.TIMEOUT;
  private static final String CONTENT_TYPE_HEADER = "Content-Type";

  private static EmbeddedVaadinServer server;
  private static HttpClient http;

  @BeforeAll
  static void startServer() throws Exception {
    server = EmbeddedVaadinServer.start(Sb65Application::bootstrap, Sb65Application.Shell.class,
        Sb65LoginView.class, AccountView.class);
    http = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();
    assertNotNull(Sb65Application.RUNTIME.get(), "the security bootstrap must have run");
  }

  @AfterAll
  static void stopServer() throws Exception {
    if (http != null) {
      http.close();
    }
    if (server != null) {
      server.close();
    }
  }

  @ParameterizedTest(name = "GET {0}")
  @ValueSource(strings = {"", Sb65Application.LOGIN_ROUTE, Sb65Application.ACCOUNT_ROUTE,
      "VAADIN/static/no-such-resource.js", "no/such/path"})
  @DisplayName("GET responses carry every security header")
  void getResponses(String path) throws Exception {
    assertSecurityHeaders(http.send(HttpRequest.newBuilder(server.base().resolve(path))
        .timeout(TIMEOUT).GET().build(), HttpResponse.BodyHandlers.discarding()));
  }

  @Test
  @DisplayName("the started application applied the defaults, and its runtime report says so")
  void runtimeReportShowsNoSwitchOff() {
    assertEquals(SecurityHeaders.defaults().headers(),
        SecurityHeaders.applied().orElseThrow().headers());
    assertTrue(Sb65Application.RUNTIME.get().warnings().stream()
            .noneMatch(w -> "vaadin/security-headers-disabled".equals(w.code())),
        Sb65Application.RUNTIME.get().log());
  }

  @ParameterizedTest(name = "POST {0}")
  @ValueSource(strings = {"?v-r=uidl&v-uiId=0", "?v-r=heartbeat&v-uiId=0"})
  @DisplayName("UIDL and heartbeat responses carry every security header")
  void postResponses(String query) throws Exception {
    URI target = URI.create(server.base() + query);
    assertSecurityHeaders(http.send(HttpRequest.newBuilder(target).timeout(TIMEOUT)
        .header(CONTENT_TYPE_HEADER, MediaType.APPLICATION_JSON.mime())
        .POST(HttpRequest.BodyPublishers.ofString("{}")).build(),
        HttpResponse.BodyHandlers.discarding()));
  }

  private static void assertSecurityHeaders(HttpResponse<?> response) {
    String where = response.request().method() + " " + response.request().uri() + " -> "
        + response.statusCode();
    assertEquals("frame-ancestors 'none'",
        response.headers().firstValue("Content-Security-Policy").orElse(null), where);
    assertEquals("DENY", response.headers().firstValue("X-Frame-Options").orElse(null), where);
    assertEquals("nosniff",
        response.headers().firstValue("X-Content-Type-Options").orElse(null), where);
    assertEquals("no-referrer",
        response.headers().firstValue("Referrer-Policy").orElse(null), where);
    assertEquals(1, response.headers().allValues("X-Frame-Options").size(), where);
  }
}
