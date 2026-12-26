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
package eu.jsentinel.jcustos.demo.skill.vaadin;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.browserless.mocks.MockRequest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.HasLabel;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinServletRequest;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.BootstrapAdminCreated;
import eu.jsentinel.jcustos.audit.BootstrapSetupRejected;
import eu.jsentinel.jcustos.audit.BootstrapTokenRejected;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.SetupView;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import eu.jsentinel.jcustos.net.TrustedProxyClientAddressResolver;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletRequestWrapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL001 (CWE-778, CWE-223): the real {@link SetupView} passes the address of the current
 * request, resolved through the registered {@link ClientAddressResolver}, to the bootstrap
 * service, so a wrong token, a set-up refused after a valid token and the successful set-up
 * each leave an audit event that names the client. Before, the view used the five-argument
 * command and every event carried {@code null}.
 *
 * <p>The browserless request comes from {@code 127.0.0.1}; the test trusts that peer as a
 * proxy and sets {@code X-Forwarded-For} on the request, so the address in the events can only
 * come from the resolver. Real views, real bootstrap service, real audit service; no mocks.
 */
@DisplayName("SL001 - the setup view audits every attempt with the client address")
class SetupClientAddressBrowserlessTest extends BrowserlessTest {

  private static final String CLIENT = "203.0.113.9";
  private static final String PROXY = "127.0.0.1";
  private static final String STRONG = "Glacier-Lantern-Orbit-42";

  @BeforeAll
  static void isolateStorage() {
    TestDirectories.isolateStorage();
  }

  @BeforeEach
  void setUp() {
    SkillDemoTestSupport.runDemoBootstrap();
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
    TestDirectories.writeKnownToken();
    TestDirectories.forgetBootstrapCompletion();
    TestDirectories.resetBootstrapWiring();
    JCustosServiceResolver.setClientAddressResolver(ClientAddressResolver.trustedProxies(PROXY));
    mockRequest().getHeaders().put(TrustedProxyClientAddressResolver.X_FORWARDED_FOR, List.of(CLIENT));
  }

  @AfterEach
  void tearDown() {
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
    TestDirectories.resetBootstrapWiring();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("wrong token, refused password and success each carry the forwarded client address")
  void everySetupAttemptCarriesTheClientAddress() {
    submitSetup("WRNG-TKNS-2222-3333-BBBB", STRONG);
    assertTrue(auditEvents().stream().anyMatch(e -> e instanceof BootstrapTokenRejected r
            && CLIENT.equals(r.clientAddress())),
        "the rejected token must name the client: " + auditEvents());

    submitSetup(TestDirectories.KNOWN_TOKEN, "Ab1-x");
    List<BootstrapSetupRejected> rejected = auditEvents().stream()
        .filter(BootstrapSetupRejected.class::isInstance)
        .map(BootstrapSetupRejected.class::cast)
        .filter(r -> CLIENT.equals(r.clientAddress()))
        .toList();
    assertEquals(1, rejected.size(),
        "a refused set-up with a valid token leaves one event with the client: " + auditEvents());
    assertEquals(BootstrapSetupRejected.REASON_PASSWORD_POLICY_VIOLATION, rejected.getFirst().reason());
    assertFalse(BootstrapWiring.instance().stateService().hasAdministrator());

    submitSetup(TestDirectories.KNOWN_TOKEN, STRONG);
    assertTrue(auditEvents().stream().anyMatch(e -> e instanceof BootstrapAdminCreated c
            && CLIENT.equals(c.clientAddress())),
        "the created administrator must name the client: " + auditEvents());
  }

  // ── helpers ────────────────────────────────────────────────────

  private void submitSetup(String token, String password) {
    navigate(SetupView.class);
    field(PasswordField.class, "Bootstrap token").setValue(token);
    field(PasswordField.class, "New password").setValue(password);
    field(PasswordField.class, "Repeat password").setValue(password);
    test($view(Button.class).all().stream()
        .filter(b -> "Create administrator".equals(b.getText()))
        .findFirst().orElseThrow()).click();
  }

  private <F extends Component & HasLabel> F field(Class<F> type, String label) {
    return $view(type).all().stream()
        .filter(f -> label.equals(f.getLabel()))
        .findFirst()
        .orElseThrow(() -> new AssertionError("no field labelled '" + label + "'"));
  }

  /** The harness's servlet request behind the current {@link VaadinRequest}. */
  private static MockRequest mockRequest() {
    ServletRequest request = (VaadinServletRequest) VaadinRequest.getCurrent();
    while (request instanceof ServletRequestWrapper wrapper) {
      request = wrapper.getRequest();
    }
    return (MockRequest) request;
  }

  private static List<AuditEvent> auditEvents() {
    return JCustosServiceResolver.securityAuditService().query(AuditQuery.all());
  }
}
