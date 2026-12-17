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
import eu.jsentinel.jcustos.accountlifecycle.PasswordResetService;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.demo.rest.domain.DemoDocumentStore;
import eu.jsentinel.jcustos.demo.rest.domain.DemoRolePermissionMapping;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUserStore;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.util.Map;

import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * SB73, NB03 (CWE-640): the password-reset request returns the plain token only behind the
 * insecure development switch {@value DemoRestServer#INSECURE_RESET_TOKEN_ECHO_PROPERTY}
 * ({@link DemoHandlers#enableInsecureResetTokenEcho()}). Real handlers, reset service, token
 * store and outbox; the request is the demo's own.
 */
@DisplayName("DemoHandlers - the reset token reaches the caller only behind the development switch")
class DemoResetTokenEchoSwitchTest {

  private DemoHandlers handlers;
  private DemoNotificationOutbox outbox;

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    StoreBackedJCustosAuditService audit =
        new StoreBackedJCustosAuditService(new InMemoryAuditEventStore());
    JCustosServiceResolver.setJCustosAuditService(audit);
    DemoTokenStore tokens = new DemoTokenStore();
    DemoUserStore users = new DemoUserStore(PasswordHashingServices.defaults(),
        DemoUserStore.InsecureSeed.DEMO_ACCOUNTS_AND_ADMINISTRATOR);
    outbox = new DemoNotificationOutbox();
    PasswordResetService reset = new PasswordResetService(new InMemorySingleUseTokenStore<>(),
        new Sha256TokenHasher(), audit, outbox, TenantId.DEFAULT, Clock.systemUTC());
    handlers = new DemoHandlers(users, tokens, new DemoDocumentStore(),
        new DemoOperationRegistry(),
        new DemoSubjectResolver(tokens, new DemoRolePermissionMapping()),
        NoopLoginAttemptPolicy.INSTANCE, new InMemoryJCustosVersionStore(), reset,
        null, null, null, null, null);
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("switch off (default): generic answer, the token goes to the outbox")
  void defaultAnswerCarriesNoToken() {
    Map<String, Object> answer = requestReset("viewer");
    assertEquals(Map.of("subjectId", "viewer", "status", "accepted"), answer);
    assertEquals(1, outbox.plainTokens(
        JCustosNotification.Kind.PASSWORD_RESET_REQUESTED, "viewer").size());
  }

  @Test
  @DisplayName("switch on: the answer carries the outbox token and its expiry")
  void switchBringsTheTokenBack() {
    handlers.enableInsecureResetTokenEcho();
    Map<String, Object> answer = requestReset("viewer");
    assertEquals(outbox.plainTokens(
            JCustosNotification.Kind.PASSWORD_RESET_REQUESTED, "viewer").getLast(),
        answer.get("token"));
    assertNotNull(answer.get("expiresAt"));
    assertEquals(Map.of("subjectId", "nobody", "status", "accepted"), requestReset("nobody"),
        "an unknown account still gets the generic answer");
  }

  private Map<String, Object> requestReset(String subjectId) {
    DemoHttpRequest request = new DemoHttpRequest("POST", "/api/password-reset/request",
        Map.of(), Map.of(), "{\"subjectId\":\"" + subjectId + "\"}", "203.0.113.7");
    DemoHttpResponse response = new DemoHttpResponse();
    handlers.requestPasswordReset(request, response);
    assertEquals(OK.code(), response.status());
    return DemoJson.decodeObject(response.getBody());
  }
}
