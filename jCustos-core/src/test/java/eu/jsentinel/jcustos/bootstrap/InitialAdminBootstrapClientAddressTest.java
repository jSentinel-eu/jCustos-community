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
package eu.jsentinel.jcustos.bootstrap;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.BootstrapAdminCreated;
import eu.jsentinel.jcustos.audit.BootstrapSetupRejected;
import eu.jsentinel.jcustos.audit.BootstrapTokenRejected;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL001 (CWE-778, CWE-223): every attempt that reaches the token check leaves one audit event
 * carrying the client address of the command; a valid token followed by a rejection is
 * audited as {@link BootstrapSetupRejected}.
 */
@DisplayName("SL001 — the set-up audit carries the client address and covers every rejection")
class InitialAdminBootstrapClientAddressTest {

  private static final String CLIENT = "203.0.113.9";
  private static final String OK_PASSWORD = "correct horse battery staple";
  private static final String TOKEN = "ABCD-EFGH-JKLM-NPQR-STUV";
  private static final Instant NOW = Instant.parse("2026-12-26T10:00:00Z");

  private final List<AuditEvent> events = new ArrayList<>();

  @BeforeEach
  void wireAudit() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(new JCustosAuditService() {
      @Override public void publish(AuditEvent event) {
        events.add(event);
      }

      @Override public List<AuditEvent> query(AuditQuery query) {
        return List.of();
      }
    });
  }

  @AfterEach
  void clearAudit() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a wrong token is audited as BootstrapTokenRejected(Mismatch) with the address")
  void mismatchCarriesTheAddress() {
    InitialAdminBootstrapService service = service(new AdminStore());

    InitialAdminCreationResult result = service.createInitialAdmin(command("WXYZ-WXYZ-WXYZ-WXYZ-WXYZ",
        "root", OK_PASSWORD, CLIENT));

    assertInstanceOf(InitialAdminCreationResult.InvalidBootstrapToken.class, result);
    assertEquals(1, events.size());
    BootstrapTokenRejected rejected = assertInstanceOf(BootstrapTokenRejected.class, events.getFirst());
    assertEquals("Mismatch", rejected.reason());
    assertEquals(CLIENT, rejected.clientAddress());
  }

  @Test
  @DisplayName("a successful set-up is audited as BootstrapAdminCreated with the address")
  void createdCarriesTheAddress() {
    InitialAdminBootstrapService service = service(new AdminStore());

    InitialAdminCreationResult result = service.createInitialAdmin(command(TOKEN, "root",
        OK_PASSWORD, CLIENT));

    assertInstanceOf(InitialAdminCreationResult.Created.class, result);
    assertEquals(1, events.size());
    BootstrapAdminCreated created = assertInstanceOf(BootstrapAdminCreated.class, events.getFirst());
    assertEquals("root", created.username());
    assertEquals(CLIENT, created.clientAddress());
  }

  @Test
  @DisplayName("a valid token with a password below the policy is audited as BootstrapSetupRejected")
  void passwordPolicyViolationIsAudited() {
    InitialAdminBootstrapService service = service(new AdminStore());

    InitialAdminCreationResult result = service.createInitialAdmin(command(TOKEN, "root",
        "short", CLIENT));

    assertInstanceOf(InitialAdminCreationResult.PasswordPolicyViolation.class, result);
    assertSetupRejected(BootstrapSetupRejected.REASON_PASSWORD_POLICY_VIOLATION);
  }

  @Test
  @DisplayName("a valid token with an invalid user name is audited as BootstrapSetupRejected")
  void invalidUsernameIsAudited() {
    InitialAdminBootstrapService service = service(new AdminStore());

    InitialAdminCreationResult result = service.createInitialAdmin(command(TOKEN,
        "root admin; drop", OK_PASSWORD, CLIENT));

    assertInstanceOf(InitialAdminCreationResult.InvalidUsername.class, result);
    assertSetupRejected(BootstrapSetupRejected.REASON_INVALID_USERNAME);
  }

  @Test
  @DisplayName("a valid token and a failing administrator store is audited as BootstrapSetupRejected")
  void internalErrorIsAudited() {
    AdminStore admins = new AdminStore();
    admins.failOnCreate = true;
    InitialAdminBootstrapService service = service(admins);

    InitialAdminCreationResult result = service.createInitialAdmin(command(TOKEN, "root",
        OK_PASSWORD, CLIENT));

    assertInstanceOf(InitialAdminCreationResult.InternalError.class, result);
    assertSetupRejected(BootstrapSetupRejected.REASON_INTERNAL_ERROR);
  }

  @Test
  @DisplayName("the five-argument command still works; the events carry no address")
  void fiveArgumentCommandIsCompatible() {
    InitialAdminBootstrapService service = service(new AdminStore());

    service.createInitialAdmin(new CreateInitialAdminCommand(TOKEN, "root",
        "short".toCharArray(), "Root", null));
    service.createInitialAdmin(new CreateInitialAdminCommand(TOKEN, "root",
        OK_PASSWORD.toCharArray(), "Root", null));

    assertEquals(2, events.size());
    assertNull(assertInstanceOf(BootstrapSetupRejected.class, events.get(0)).clientAddress());
    assertNull(assertInstanceOf(BootstrapAdminCreated.class, events.get(1)).clientAddress());
  }

  @Test
  @DisplayName("toString shows the address but neither the token nor the password")
  void toStringShowsTheAddressOnly() {
    String text = command(TOKEN, "root", OK_PASSWORD, CLIENT).toString();

    assertTrue(text.contains("clientAddress=" + CLIENT), text);
    assertFalse(text.contains(TOKEN), text);
    assertFalse(text.contains(OK_PASSWORD), text);
  }

  // ── fixtures ─────────────────────────────────────────────────────────────

  private void assertSetupRejected(String reason) {
    assertEquals(1, events.size(), "exactly one event: " + events);
    BootstrapSetupRejected rejected = assertInstanceOf(BootstrapSetupRejected.class, events.getFirst());
    assertEquals(reason, rejected.reason());
    assertEquals(CLIENT, rejected.clientAddress());
    // neither the user name nor the password reaches the event
    assertFalse(rejected.toString().contains("root"), rejected.toString());
    assertFalse(rejected.toString().contains(OK_PASSWORD), rejected.toString());
  }

  private static CreateInitialAdminCommand command(String token, String username, String password,
                                                   String clientAddress) {
    return new CreateInitialAdminCommand(token, username, password.toCharArray(), "Root", null,
        clientAddress);
  }

  private static InitialAdminBootstrapService service(AdminStore admins) {
    InMemoryBootstrapTokenStore tokens = new InMemoryBootstrapTokenStore();
    tokens.save(new BootstrapToken(TOKEN, NOW));
    BootstrapStateService state = new BootstrapStateService(admins, BootstrapMode.TRANSIENT_CONSOLE);
    return new InitialAdminBootstrapService(state, tokens, admins,
        PasswordHashingServices.defaults(), new MinimumLengthPasswordPolicy(8),
        BootstrapConfiguration.transientConsole(), Clock.fixed(NOW, ZoneOffset.UTC));
  }

  /** A real, list-backed administrator store that can be told to fail on create. */
  private static final class AdminStore implements AdministratorAccountStore {
    private final List<NewAdministrator> admins = new ArrayList<>();
    boolean failOnCreate;

    @Override public synchronized boolean hasAnyAdministrator() {
      return !admins.isEmpty();
    }

    @Override public synchronized void createAdministrator(NewAdministrator newAdministrator) {
      if (failOnCreate) {
        throw new IllegalStateException("administrator store unavailable");
      }
      admins.add(newAdministrator);
    }
  }
}
