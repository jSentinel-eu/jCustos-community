package eu.jsentinel.jcustos.demo.skill.rest;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.RoleAssigned;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.audit.UserCreated;
import eu.jsentinel.jcustos.audit.UserDeleted;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuthHandler;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.InMemoryUserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.User;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.roles.AuthorizationRole;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.regex.Pattern;

import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * SL113 (CWE-778): every change the users endpoint makes names the administrator who made it.
 * Until 00.86.00 the directory audited {@code UserCreated}, {@code RoleAssigned},
 * {@code RoleRevoked} and {@code UserDeleted} with the actor {@code null} - in the audit
 * contract of {@code jCustos-core} "anonymous or system" - so two administrators could not be
 * told apart in the audit trail.
 *
 * <p>No mocks: the real JDK {@code HttpServer} on loopback, the real
 * {@link InMemoryUserDirectory} and the real {@code StoreBackedJCustosAuditService} of
 * {@code jCustos-core} over an in-memory event store.
 */
@DisplayName("SL113 — the users endpoint audits the acting administrator")
class AdministratorActorAuditTest {

  private static final String ADMIN = "admin";
  private static final String ADMIN_PASSWORD = "admin";
  private static final String OPS = "ops-admin";
  private static final String OPS_PASSWORD = "Glacier-Lantern-Orbit-42";
  private static final String MEMBER_PASSWORD = "Harbour-Quartz-Meadow-17";
  private static final String ROLE_TO_CHANGE = AuthorizationRole.ADMIN.name();
  private static final Pattern NULL_ACTOR = Pattern.compile(
      "new (UserCreated|UserDeleted|RoleAssigned|RoleRevoked)\\([^;]*,\\s*null\\)\\)");

  private static RestServer server;
  private static DemoHttp http;
  private static InMemoryUserDirectory directory;
  private static long opsId;
  private StoreBackedJCustosAuditService audit;

  @BeforeAll
  static void startServer() throws Exception {
    TokenStore.INSTANCE.clear();
    AuthHandler.useLoginRateLimit(null);
    directory = new InMemoryUserDirectory();
    UserDirectoryProvider.setDirectory(directory);
    server = RestServer.start(0);
    directory.seedInsecureDemoAccounts();
    http = new DemoHttp(server.port());
    opsId = http.createUser(http.login(ADMIN, ADMIN_PASSWORD), OPS, OPS_PASSWORD, ROLE_TO_CHANGE);
  }

  @AfterAll
  static void stopServer() {
    server.stop();
    TokenStore.INSTANCE.clear();
    UserDirectoryProvider.reset();
    JCustosServiceResolver.resetAll();
  }

  @BeforeEach
  void recordAudit() {
    audit = new StoreBackedJCustosAuditService(new InMemoryAuditEventStore());
    JCustosServiceResolver.setJCustosAuditService(audit);
  }

  @Test
  @DisplayName("create, assign, revoke and delete by the administrator with id 1 carry the actor \"1\"")
  void everyChangeNamesTheAdministrator() throws Exception {
    assertEquals(List.of("1", "1", "1", "1"),
        actorsOfAFullAccountLifecycle(http.login(ADMIN, ADMIN_PASSWORD), "eve-sl113"));
  }

  @Test
  @DisplayName("a second administrator is told apart: the same changes carry its own id")
  void twoAdministratorsAreToldApart() throws Exception {
    String ops = String.valueOf(opsId);
    assertEquals(List.of(ops, ops, ops, ops),
        actorsOfAFullAccountLifecycle(http.login(OPS, OPS_PASSWORD), "carol-sl113"));
  }

  @Test
  @DisplayName("the start accounts are the system's: UserCreated without an actor")
  void startAccountsAreAuditedAsTheSystem() {
    InMemoryUserDirectory fresh = new InMemoryUserDirectory(PasswordHashingServices.defaults());
    fresh.seedInsecureDemoAccounts();

    List<UserCreated> created = events(UserCreated.class);
    assertEquals(2, created.size(), created.toString());
    created.forEach(event -> assertNull(event.createdBy(), event.toString()));
  }

  @Test
  @DisplayName("the directory audits the actor it is given; the deprecated signatures audit the system")
  void directoryAuditsTheGivenActor() {
    InMemoryUserDirectory fresh = new InMemoryUserDirectory(PasswordHashingServices.defaults());
    // another administrator, so the revocation is not refused for the last one
    fresh.seedInsecureDemoAccounts();
    User grace = fresh.createUser("grace-sl113", MEMBER_PASSWORD, "Grace",
        EnumSet.of(AuthorizationRole.USER), "7").getOrThrow();
    fresh.assignRole(grace.id(), AuthorizationRole.ADMIN, "7");
    fresh.revokeRole(grace.id(), AuthorizationRole.ADMIN);
    fresh.deleteUser(grace.id(), "8");

    assertEquals("7", events(UserCreated.class).stream()
        .filter(e -> e.username().equals("grace-sl113")).findFirst().orElseThrow().createdBy());
    assertEquals("7", events(RoleAssigned.class).getFirst().assignedBy());
    assertNull(events(RoleRevoked.class).getFirst().revokedBy());
    assertEquals("8", events(UserDeleted.class).getFirst().deletedBy());
  }

  @Test
  @DisplayName("the directory source audits no account change with a fixed null actor")
  void noFixedNullActorInTheSource() throws IOException {
    String source = Files.readString(Path.of(
        "src/main/java/eu/jsentinel/jcustos/demo/skill/rest/security/model/InMemoryUserDirectory.java"));
    assertFalse(NULL_ACTOR.matcher(source).find(),
        "an account event is still audited with the actor null");
  }

  /**
   * Creates {@code username} as the administrator behind {@code token}, grants and takes the
   * {@code ADMIN} role and deletes the account, all over HTTP. Answers the actors of
   * {@code UserCreated}, {@code RoleAssigned}, {@code RoleRevoked} and {@code UserDeleted}.
   */
  private List<String> actorsOfAFullAccountLifecycle(String token, String username)
      throws Exception {
    long id = http.createUser(token, username, MEMBER_PASSWORD, AuthorizationRole.USER.name());
    String path = "/api/users/" + id;
    assertEquals(OK.code(), http.send("POST", path + "/roles/" + ROLE_TO_CHANGE, token, null).status());
    assertEquals(OK.code(), http.send("DELETE", path + "/roles/" + ROLE_TO_CHANGE, token, null).status());
    assertEquals(OK.code(), http.send("DELETE", path, token, null).status());

    String subjectId = String.valueOf(id);
    List<String> actors = new ArrayList<>();
    actors.add(only(events(UserCreated.class).stream()
        .filter(e -> e.username().equals(username)).map(UserCreated::createdBy).toList()));
    actors.add(only(events(RoleAssigned.class).stream()
        .filter(e -> e.subjectId().equals(subjectId)).map(RoleAssigned::assignedBy).toList()));
    actors.add(only(events(RoleRevoked.class).stream()
        .filter(e -> e.subjectId().equals(subjectId)).map(RoleRevoked::revokedBy).toList()));
    actors.add(only(events(UserDeleted.class).stream()
        .filter(e -> e.username().equals(username)).map(UserDeleted::deletedBy).toList()));
    return actors;
  }

  private <E extends AuditEvent> List<E> events(Class<E> type) {
    return audit.query(AuditQuery.all()).stream().filter(type::isInstance).map(type::cast).toList();
  }

  private static String only(List<String> actors) {
    assertEquals(1, actors.size(), actors.toString());
    return actors.getFirst();
  }
}
