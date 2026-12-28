package eu.jsentinel.jcustos.demo.skill.standalone;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.RoleAssigned;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.audit.UserCreated;
import eu.jsentinel.jcustos.audit.UserDeleted;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.InMemoryUserDirectory;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.User;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.UserDirectory;
import eu.jsentinel.jcustos.demo.skill.standalone.security.roles.AuthorizationRole;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * SL113 (CWE-778): every change made on behalf of an administrator names the administrator.
 * Until 00.86.00 the directory audited {@code UserCreated}, {@code RoleAssigned},
 * {@code RoleRevoked} and {@code UserDeleted} with the actor {@code null} - in the audit
 * contract of {@code jCustos-core} "anonymous or system" - so two administrators could not be
 * told apart in the audit trail. The signatures without an actor remain the system's path.
 *
 * <p>No mocks: the real {@link InMemoryUserDirectory} and the real
 * {@code StoreBackedJCustosAuditService} of {@code jCustos-core} over an in-memory event store.
 */
@DisplayName("SL113 — the user directory audits the acting administrator")
class AdministratorActorAuditTest {

  private static final String MEMBER_PASSWORD = "Harbour-Quartz-Meadow-17";
  private static final String FIRST_ADMIN = "7";
  private static final String SECOND_ADMIN = "8";
  private static final Pattern NULL_ACTOR = Pattern.compile(
      "new (UserCreated|UserDeleted|RoleAssigned|RoleRevoked)\\([^;]*,\\s*null\\)\\)");

  private StoreBackedJCustosAuditService audit;

  @BeforeEach
  void recordAudit() {
    audit = new StoreBackedJCustosAuditService(new InMemoryAuditEventStore());
    JCustosServiceResolver.setJCustosAuditService(audit);
  }

  @AfterEach
  void resetAudit() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("create, assign, revoke and delete carry the actor they are given")
  void everyChangeNamesTheAdministrator() {
    UserDirectory directory = new InMemoryUserDirectory();
    assertEquals(List.of(FIRST_ADMIN, FIRST_ADMIN, FIRST_ADMIN, FIRST_ADMIN),
        actorsOfAFullAccountLifecycle(directory, "eve-sl113", 40L, FIRST_ADMIN));
  }

  @Test
  @DisplayName("two administrators are told apart")
  void twoAdministratorsAreToldApart() {
    UserDirectory directory = new InMemoryUserDirectory();
    actorsOfAFullAccountLifecycle(directory, "eve-sl113", 40L, FIRST_ADMIN);
    assertEquals(List.of(SECOND_ADMIN, SECOND_ADMIN, SECOND_ADMIN, SECOND_ADMIN),
        actorsOfAFullAccountLifecycle(directory, "carol-sl113", 41L, SECOND_ADMIN));
  }

  @Test
  @DisplayName("the signatures without an actor are the system's: every event without an actor")
  void signaturesWithoutAnActorAuditTheSystem() {
    UserDirectory directory = new InMemoryUserDirectory();
    assertEquals(Arrays.asList(null, null, null, null),
        actorsOfAFullAccountLifecycle(directory, "grace-sl113", 42L, null));
  }

  @Test
  @DisplayName("the start accounts are the system's: UserCreated without an actor")
  void startAccountsAreAuditedAsTheSystem() {
    InMemoryUserDirectory directory = new InMemoryUserDirectory();
    directory.seedInsecureDemoAccounts();

    List<UserCreated> created = events(UserCreated.class);
    assertEquals(2, created.size(), created.toString());
    created.forEach(event -> assertNull(event.createdBy(), event.toString()));
  }

  @Test
  @DisplayName("the directory source audits no account change with a fixed null actor")
  void noFixedNullActorInTheSource() throws IOException {
    String source = Files.readString(Path.of(
        "src/main/java/eu/jsentinel/jcustos/demo/skill/standalone/security/model/InMemoryUserDirectory.java"));
    assertFalse(NULL_ACTOR.matcher(source).find(),
        "an account event is still audited with the actor null");
  }

  /**
   * Creates {@code username}, grants and takes the {@code ADMIN} role and deletes the account
   * on behalf of {@code actorId} - through the signatures without an actor when it is
   * {@code null}. Answers the actors of {@code UserCreated}, {@code RoleAssigned},
   * {@code RoleRevoked} and {@code UserDeleted}.
   */
  @SuppressWarnings("deprecation")
  private List<String> actorsOfAFullAccountLifecycle(UserDirectory directory,
                                                              String username, long id,
                                                              String actorId) {
    User user = new User(id, username, EnumSet.of(AuthorizationRole.USER));
    if (actorId == null) {
      directory.addUser(username, MEMBER_PASSWORD.toCharArray(), user).getOrThrow();
      directory.assignRole(id, AuthorizationRole.ADMIN);
      directory.revokeRole(id, AuthorizationRole.ADMIN);
      directory.deleteUser(id);
    } else {
      directory.addUser(username, MEMBER_PASSWORD.toCharArray(), user, actorId).getOrThrow();
      directory.assignRole(id, AuthorizationRole.ADMIN, actorId);
      directory.revokeRole(id, AuthorizationRole.ADMIN, actorId);
      directory.deleteUser(id, actorId);
    }
    String subjectId = String.valueOf(id);
    return Arrays.asList(
        only(events(UserCreated.class).stream()
            .filter(e -> e.username().equals(username)).map(UserCreated::createdBy).toList()),
        only(events(RoleAssigned.class).stream()
            .filter(e -> e.subjectId().equals(subjectId)).map(RoleAssigned::assignedBy).toList()),
        only(events(RoleRevoked.class).stream()
            .filter(e -> e.subjectId().equals(subjectId)).map(RoleRevoked::revokedBy).toList()),
        only(events(UserDeleted.class).stream()
            .filter(e -> e.username().equals(username)).map(UserDeleted::deletedBy).toList()));
  }

  private <E extends AuditEvent> List<E> events(Class<E> type) {
    return audit.query(AuditQuery.all()).stream().filter(type::isInstance).map(type::cast).toList();
  }

  private static String only(List<String> actors) {
    assertEquals(1, actors.size(), actors.toString());
    return actors.getFirst();
  }
}
