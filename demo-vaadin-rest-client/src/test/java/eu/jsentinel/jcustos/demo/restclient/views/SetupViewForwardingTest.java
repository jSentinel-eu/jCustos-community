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
package eu.jsentinel.jcustos.demo.restclient.views;

import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.server.VaadinRequest;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.restclient.RecordingBackend;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendClientProvider;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import eu.jsentinel.jcustos.net.TrustedProxyClientAddressResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static com.svenruppert.dependencies.core.net.HttpStatus.FORBIDDEN;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SB34 (CWE-645, CWE-307): the {@code /setup} form hands the browser's address to
 * {@code createInitialAdmin(request, clientAddress)}, so the backend's bootstrap throttle and
 * audit see the browser instead of the Vaadin server. The real view is filled in and its
 * button clicked; the real {@code HttpDemoBackendClient} talks to a recording JDK
 * {@code HttpServer} that rejects the token (403).
 */
@DisplayName("SB34 — SetupView forwards the browser address to the bootstrap call")
class SetupViewForwardingTest {

  private static final String BROWSER = "198.51.100.9";

  private RecordingBackend backend;
  private ClientAddressResolver previousResolver;
  // CurrentInstance holds the current UI and request only weakly. Without these fields a
  // garbage collection during the backend round trip clears UI.getCurrent(), and the
  // notification the view then opens fails with "No currently active UI found".
  private UI ui;
  private VaadinRequest browserRequest;

  @BeforeEach
  void start() throws IOException {
    backend = RecordingBackend.start(FORBIDDEN);
    BackendClientProvider.setClient(backend.client());
    previousResolver = JCustosServiceResolver.findClientAddressResolver().orElse(null);
    JCustosServiceResolver.setClientAddressResolver(ClientAddressResolver.remoteAddress());
  }

  @AfterEach
  void stop() {
    CurrentInstance.clearAll();
    ui = null;
    browserRequest = null;
    JCustosServiceResolver.setClientAddressResolver(previousResolver);
    BackendClientProvider.reset();
    backend.close();
  }

  @Test
  @DisplayName("submitting the form sends the browser's address as the only X-Forwarded-For value")
  void submitForwardsTheBrowserAddress() {
    ui = new UI();
    UI.setCurrent(ui);
    browserRequest = RecordingBackend.bindBrowserRequest(BROWSER, Map.of(
        TrustedProxyClientAddressResolver.X_FORWARDED_FOR, List.of("203.0.113.66")));
    SetupView view = new SetupView();
    ui.add(view);

    passwordField(view, "Bootstrap token").setValue("not-the-token");
    passwordField(view, "New password").setValue("verystrong-1");
    passwordField(view, "Repeat password").setValue("verystrong-1");
    descendants(view).filter(Button.class::isInstance).map(Button.class::cast)
        .findFirst().orElseThrow().click();

    assertEquals(List.of(DemoEndpoints.BOOTSTRAP_ADMIN), backend.paths());
    assertEquals(List.of(List.of(BROWSER)), backend.forwardedPerRequest());
  }

  private static PasswordField passwordField(Component root, String label) {
    return descendants(root).filter(PasswordField.class::isInstance)
        .map(PasswordField.class::cast)
        .filter(field -> label.equals(field.getLabel()))
        .findFirst().orElseThrow(() -> new AssertionError("no field " + label));
  }

  private static Stream<Component> descendants(Component root) {
    return root.getChildren().flatMap(child -> Stream.concat(Stream.of(child), descendants(child)));
  }
}
