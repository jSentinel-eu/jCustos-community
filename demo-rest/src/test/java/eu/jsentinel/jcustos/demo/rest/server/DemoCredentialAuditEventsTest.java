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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CredentialVerificationFailed;
import eu.jsentinel.jcustos.audit.CredentialVerificationSucceeded;
import eu.jsentinel.jcustos.audit.DefaultCompositeAuditService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.demo.rest.cli.CliOperationClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB19 (CWE-778): the demo builds its bootstrap without {@code .audit(...)} - its audit
 * service is the {@link DefaultCompositeAuditService} from {@code META-INF/services}. The
 * bootstrap still registers a {@code CredentialAuditPublisher} over it, so every login over
 * HTTP writes one credential event. Real server on loopback, real user store, real PBKDF2
 * pipeline, real SPI audit service.
 */
@DisplayName("Demo REST login - credential audit events on the META-INF/services audit path (SB19)")
class DemoCredentialAuditEventsTest {

  private DemoRestServer server;

  @BeforeEach
  void start() throws Exception {
    JCustosServiceResolver.resetAll();
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
  }

  @AfterEach
  void stop() {
    if (server != null) {
      server.stop();
    }
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("success, wrong password and unknown user each write their credential event")
  void loginsWriteCredentialEvents() throws Exception {
    assertInstanceOf(DefaultCompositeAuditService.class,
        JCustosServiceResolver.findJCustosAuditService().orElseThrow(),
        "the demo's audit service comes from META-INF/services");
    assertTrue(JCustosServiceResolver.findCredentialAuditPublisher().isPresent(),
        "the bootstrap registers a publisher without .audit(...)");

    CliOperationClient client = new CliOperationClient("http://localhost:" + server.port());
    assertEquals(OK.code(), client.login("admin", "admin").statusCode());
    assertEquals(UNAUTHORIZED.code(), client.login("editor", "not-the-password").statusCode());
    assertEquals(UNAUTHORIZED.code(), client.login("nobody-at-all", "whatever").statusCode());

    List<AuditEvent> events = JCustosServiceResolver.securityAuditService().query(AuditQuery.all());
    List<CredentialVerificationSucceeded> succeeded = events.stream()
        .filter(CredentialVerificationSucceeded.class::isInstance)
        .map(CredentialVerificationSucceeded.class::cast).toList();
    List<CredentialVerificationFailed> failed = events.stream()
        .filter(CredentialVerificationFailed.class::isInstance)
        .map(CredentialVerificationFailed.class::cast).toList();

    assertEquals(1, succeeded.size(), events.toString());
    assertEquals("admin", succeeded.getFirst().username());
    assertEquals(2, failed.size(), events.toString());
    assertEquals("editor", failed.get(0).username());
    assertEquals(InternalAuditEventType.VERIFICATION_FAILED_MISMATCH,
        failed.get(0).internalAuditEventType());
    assertEquals("nobody-at-all", failed.get(1).username());
    assertEquals(InternalAuditEventType.VERIFICATION_DUMMY_PATH,
        failed.get(1).internalAuditEventType());
    for (AuditEvent event : events) {
      assertFalse(event.toString().contains("not-the-password"), event.toString());
    }
  }
}
