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
package eu.jsentinel.jcustos.demo.restclient.security;

import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.server.VaadinRequest;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.demo.restclient.RecordingBackend;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendClientProvider;
import eu.jsentinel.jcustos.demo.restclient.backend.Credentials;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import eu.jsentinel.jcustos.net.TrustedProxyClientAddressResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;
import java.util.Map;

import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * SB34 (CWE-645, CWE-307, CWE-778) at its source: {@link RestBackedAuthenticationService}
 * resolves the browser's address through the registered {@code ClientAddressResolver}
 * <em>before</em> the backend call and hands it to {@code login(credentials, clientAddress)}.
 * Before the fix it called {@code login(credentials)} and the backend saw only the Vaadin
 * server's own address. No mocks: the real service, the real {@code HttpDemoBackendClient}
 * set through {@link BackendClientProvider}, and a recording JDK {@code HttpServer}.
 */
@DisplayName("SB34 — RestBackedAuthenticationService forwards the resolved browser address")
class RestBackedAuthenticationForwardingTest {

  private static final String BROWSER = "203.0.113.7";

  private RecordingBackend backend;
  private ClientAddressResolver previousResolver;
  // CurrentInstance holds the bound request weakly; this field keeps it reachable.
  private VaadinRequest browserRequest;

  @BeforeEach
  void start() throws IOException {
    backend = RecordingBackend.start(UNAUTHORIZED);
    BackendClientProvider.setClient(backend.client());
    previousResolver = JCustosServiceResolver.findClientAddressResolver().orElse(null);
    JCustosServiceResolver.setClientAddressResolver(ClientAddressResolver.remoteAddress());
  }

  @AfterEach
  void stop() {
    CurrentInstance.clearAll();
    browserRequest = null;
    JCustosServiceResolver.setClientAddressResolver(previousResolver);
    BackendClientProvider.reset();
    backend.close();
  }

  @Test
  @DisplayName("checkCredentials sends the browser's address as the only X-Forwarded-For value")
  void checkCredentialsForwardsTheBrowserAddress() {
    // the browser's own X-Forwarded-For must not travel on: the resolver trusts no proxy here
    browserRequest = RecordingBackend.bindBrowserRequest(BROWSER, Map.of(
        TrustedProxyClientAddressResolver.X_FORWARDED_FOR, List.of("198.51.100.66, 192.0.2.1")));

    assertFalse(new RestBackedAuthenticationService()
        .checkCredentials(new Credentials("alice", "wrong")));

    assertEquals(List.of(List.of(BROWSER)), backend.forwardedPerRequest());
  }

  @Test
  @DisplayName("the address is the one the registered ClientAddressResolver resolves")
  void checkCredentialsUsesTheRegisteredResolver() {
    JCustosServiceResolver.setClientAddressResolver(
        ClientAddressResolver.trustedProxies(List.of("127.0.0.1")));
    browserRequest = RecordingBackend.bindBrowserRequest("127.0.0.1", Map.of(
        TrustedProxyClientAddressResolver.X_FORWARDED_FOR, List.of(BROWSER)));

    new RestBackedAuthenticationService().checkCredentials(new Credentials("alice", "wrong"));

    assertEquals(List.of(List.of(BROWSER)), backend.forwardedPerRequest());
  }

  @Test
  @DisplayName("without a bound request no X-Forwarded-For is sent")
  void noRequestNoHeader() {
    new RestBackedAuthenticationService().checkCredentials(new Credentials("alice", "wrong"));

    assertEquals(List.of(List.of()), backend.forwardedPerRequest());
  }
}
