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
package eu.jsentinel.jcustos.demo.app.security.model;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RoleAssigned;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.audit.UserCreated;
import eu.jsentinel.jcustos.audit.UserDeleted;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.app.TestDirectories;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL063 (CWE-778): every change the directory makes names its actor in the audit event -
 * {@code createdBy}, {@code deletedBy}, {@code assignedBy}, {@code revokedBy}; the demo accounts
 * name {@link DemoUserDirectory#SYSTEM_DEMO_SEED}; a {@code null} actor is refused before
 * anything changes; the deprecated signatures without an actor record
 * {@link DemoUserDirectory#SYSTEM_UNATTRIBUTED}, never {@code null}; a failing audit service
 * does not block the change. Real directory, real hashing, recording audit sink. No mocks.
 */
@DisplayName("SL063 - InMemoryDemoUserDirectory names the actor of every change")
class InMemoryDemoUserDirectoryActorTest {

  private static final SubjectId ALICE = SubjectId.of("1000");
  private static final SubjectId BOB = SubjectId.of("1001");
  private static final String STRONG_PASSWORD = "Quill-Harbour-7392";

  private RecordingAuditSink audit;
  private InMemoryDemoUserDirectory directory;

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    audit = new RecordingAuditSink();
    JCustosServiceResolver.setJCustosAuditService(audit);
    directory = TestDirectories.withDemoAccounts(PasswordHashingServices.defaults());
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("the demo accounts are created by system:demo-seed")
  void seedNamesTheSystemActor() {
    List<UserCreated> created = audit.events().stream()
        .filter(UserCreated.class::isInstance).map(UserCreated.class::cast).toList();
    assertEquals(2, created.size(), audit.events().toString());
    created.forEach(event -> assertEquals("system:demo-seed", event.createdBy()));
  }

  @Test
  @DisplayName("create, assign, revoke and delete carry the actor each call passes")
  void everyMutationCarriesItsActor() {
    audit.clear();
    MyUser carol = directory.createUser("carol", STRONG_PASSWORD, "Carol",
        Set.of(AuthorizationRole.USER), ALICE).getOrThrow();
    directory.assignRole(carol.id(), AuthorizationRole.NERD, BOB);
    directory.revokeRole(carol.id(), AuthorizationRole.NERD, ALICE);
    directory.deleteUser(carol.id(), BOB);

    List<AuditEvent> events = audit.events();
    assertEquals(4, events.size(), events.toString());
    assertEquals("1000", assertInstanceOf(UserCreated.class, events.get(0)).createdBy());
    assertEquals("1001", assertInstanceOf(RoleAssigned.class, events.get(1)).assignedBy());
    assertEquals("1000", assertInstanceOf(RoleRevoked.class, events.get(2)).revokedBy());
    assertEquals("1001", assertInstanceOf(UserDeleted.class, events.get(3)).deletedBy());
  }

  @Test
  @DisplayName("a null actor is refused before anything changes and before any event")
  void nullActorChangesNothing() {
    audit.clear();
    assertThrows(NullPointerException.class, () -> directory.createUser(
        "carol", STRONG_PASSWORD, "Carol", Set.of(AuthorizationRole.USER), null));
    assertThrows(NullPointerException.class, () -> directory.addUser(
        "dave", STRONG_PASSWORD, new MyUser(50L, "Dave", EnumSet.of(AuthorizationRole.USER)),
        null));
    assertThrows(NullPointerException.class,
        () -> directory.assignRole(2L, AuthorizationRole.ADMIN, null));
    assertThrows(NullPointerException.class,
        () -> directory.revokeRole(2L, AuthorizationRole.USER, null));
    assertThrows(NullPointerException.class, () -> directory.deleteUser(2L, null));

    assertTrue(audit.events().isEmpty(), audit.events().toString());
    assertTrue(directory.findByCredentials(new Credentials("carol", STRONG_PASSWORD)).isEmpty());
    assertTrue(directory.findByCredentials(new Credentials("dave", STRONG_PASSWORD)).isEmpty());
    MyUser user = directory.findById(2L).orElseThrow();
    assertFalse(user.roles().contains(AuthorizationRole.ADMIN));
    assertTrue(user.roles().contains(AuthorizationRole.USER));
  }

  @Test
  @DisplayName("the deprecated signatures record system:unattributed, never null")
  @SuppressWarnings("deprecation")
  void deprecatedSignaturesAreNeverAnonymous() {
    audit.clear();
    directory.assignRole(2L, AuthorizationRole.NERD);
    directory.revokeRole(2L, AuthorizationRole.NERD);
    directory.deleteUser(3L);

    List<AuditEvent> events = audit.events();
    assertEquals(3, events.size(), events.toString());
    assertEquals("system:unattributed",
        assertInstanceOf(RoleAssigned.class, events.get(0)).assignedBy());
    assertEquals("system:unattributed",
        assertInstanceOf(RoleRevoked.class, events.get(1)).revokedBy());
    assertEquals("system:unattributed",
        assertInstanceOf(UserDeleted.class, events.get(2)).deletedBy());
  }

  @Test
  @DisplayName("a failing audit service does not block the change")
  void failingAuditServiceDoesNotBlock() {
    JCustosServiceResolver.setJCustosAuditService(new FailingAuditService());
    directory.assignRole(2L, AuthorizationRole.NERD, ALICE);
    assertTrue(directory.findById(2L).orElseThrow().roles().contains(AuthorizationRole.NERD));
  }

  /** An audit service whose publish always fails. */
  private static final class FailingAuditService implements JCustosAuditService {

    @Override
    public void publish(AuditEvent event) {
      throw new IllegalStateException("synthetic audit failure");
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.of();
    }
  }
}
