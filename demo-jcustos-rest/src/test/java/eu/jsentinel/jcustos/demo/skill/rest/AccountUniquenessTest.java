package eu.jsentinel.jcustos.demo.skill.rest;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuthHandler;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.InMemoryUserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.User;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryError;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.roles.AuthorizationRole;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.svenruppert.dependencies.core.net.HttpStatus.CONFLICT;
import static com.svenruppert.dependencies.core.net.HttpStatus.NOT_FOUND;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB38: creating a user never replaces an account. Up to 00.84.20 a second
 * {@code POST /api/users} with a name in use replaced the account in the list
 * while the old record kept resolving its open tokens, and with the only
 * administrator's name it removed the last administrator. End to end over the
 * real JDK {@code HttpServer} on loopback with the real
 * {@link InMemoryUserDirectory}; the directory rules are also checked against
 * the directory itself.
 */
@DisplayName("SB38 — an account is never replaced, ids are never reused")
class AccountUniquenessTest {

  private static final String ADMIN = "admin";
  private static final String ADMIN_PASSWORD = "admin";
  private static final Pattern WHOAMI_ID = Pattern.compile("\"id\":\"(\\d+)\"");

  private static RestServer server;
  private static DemoHttp http;
  private static InMemoryUserDirectory directory;

  @BeforeAll
  static void startServer() throws Exception {
    TokenStore.INSTANCE.clear();
    AuthHandler.useLoginRateLimit(null);
    directory = new InMemoryUserDirectory();
    UserDirectoryProvider.setDirectory(directory);
    server = RestServer.start(0);
    directory.seedInsecureDemoAccounts();
    http = new DemoHttp(server.port());
  }

  @AfterAll
  static void stopServer() {
    server.stop();
    TokenStore.INSTANCE.clear();
    UserDirectoryProvider.reset();
  }

  @Test
  @DisplayName("a second POST /api/users with a name in use answers 409 and keeps the account")
  void duplicateNameIsRefused() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    long eve = http.createUser(admin, "eve-dup", "Eve-pass-2026", "USER");
    String eveToken = http.login("eve-dup", "Eve-pass-2026");

    DemoHttp.Response again = http.post("/api/users",
        "{\"username\":\"eve-dup\",\"password\":\"Eve-new-pass-2026\",\"role\":\"ADMIN\"}", admin);
    assertEquals(CONFLICT.code(), again.status(), again.body());
    assertEquals("{\"error\":\"user already exists\"}", again.body());

    assertEquals(OK.code(),
        loginStatus("eve-dup", "Eve-pass-2026"), "the old password still signs in");
    assertEquals(UNAUTHORIZED.code(),
        loginStatus("eve-dup", "Eve-new-pass-2026"), "the new password was not stored");
    DemoHttp.Response whoami = http.get("/api/whoami", eveToken);
    assertEquals(OK.code(), whoami.status());
    assertEquals(eve, idOf(whoami.body()), "the open token still names the original account");
    String users = http.get("/api/users", admin).body();
    assertEquals(1, occurrences(users, "\"name\":\"eve-dup\""), users);
    assertTrue(users.contains("{\"id\":" + eve + ",\"name\":\"eve-dup\",\"roles\":[\"USER\"]}"), users);
  }

  @Test
  @DisplayName("POST /api/users with the only administrator's name answers 409; the administrator stays")
  void lastAdministratorCannotBeReplaced() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    DemoHttp.Response replace = http.post("/api/users",
        "{\"username\":\"" + ADMIN + "\",\"password\":\"Other-pass-2026\",\"role\":\"USER\"}", admin);
    assertEquals(CONFLICT.code(), replace.status(), replace.body());

    assertTrue(directory.hasAnyAdministrator());
    assertEquals(OK.code(), http.get("/api/whoami", admin).status());
    assertTrue(http.get("/api/users", admin).body()
        .contains("{\"id\":1,\"name\":\"Administrator\",\"roles\":[\"ADMIN\",\"USER\"]}"));
  }

  @Test
  @DisplayName("PUT /api/users/{id}/password keeps the id and ends the open sessions")
  void passwordChangeKeepsTheIdAndRevokesTokens() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    long bob = http.createUser(admin, "bob-reset", "Bob-pass-2026", "USER");
    String bobToken = http.login("bob-reset", "Bob-pass-2026");

    DemoHttp.Response change = http.send("PUT", "/api/users/" + bob + "/password",
        admin, "{\"password\":\"Bob-new-pass-2026\"}");
    assertEquals(OK.code(), change.status(), change.body());

    assertEquals(UNAUTHORIZED.code(),
        http.get("/api/whoami", bobToken).status(), "the old token is revoked");
    assertEquals(UNAUTHORIZED.code(), loginStatus("bob-reset", "Bob-pass-2026"));
    String fresh = http.login("bob-reset", "Bob-new-pass-2026");
    assertEquals(bob, idOf(http.get("/api/whoami", fresh).body()), "the id is kept");
    assertEquals(NOT_FOUND.code(), http.send("PUT", "/api/users/999999/password", admin,
        "{\"password\":\"Bob-new-pass-2026\"}").status());
  }

  @Test
  @DisplayName("the directory refuses a taken name or id and leaves the account and its hash alone")
  void directoryRefusesTakenNameAndId() {
    InMemoryUserDirectory dir = new InMemoryUserDirectory(PasswordHashingServices.defaults());
    User grace = dir.createUser("grace", "Grace-pass-2026", "Grace",
        EnumSet.of(AuthorizationRole.USER)).getOrThrow();
    String hash = dir.storedPasswordHash("grace").orElseThrow();

    assertEquals(UserDirectoryError.USERNAME_TAKEN, errorOf(dir.addUser("grace", "Other-pass-2026",
        new User(4711L, "Other", EnumSet.of(AuthorizationRole.ADMIN)))));
    assertEquals(UserDirectoryError.USERNAME_TAKEN, errorOf(dir.createUser("grace", "Other-pass-2026",
        "Other", EnumSet.of(AuthorizationRole.ADMIN))));
    assertEquals(UserDirectoryError.ID_TAKEN, errorOf(dir.addUser("heidi", "Heidi-pass-2026",
        new User(grace.id(), "Heidi", EnumSet.of(AuthorizationRole.USER)))));

    assertEquals(hash, dir.storedPasswordHash("grace").orElseThrow());
    assertEquals(grace, dir.findById(grace.id()).orElseThrow());
    assertTrue(dir.findById(4711L).isEmpty());
    assertTrue(dir.storedPasswordHash("heidi").isEmpty());
    assertEquals(List.of(grace), dir.all().toList());
    assertTrue(dir.findByCredentials(new Credentials("grace", "Grace-pass-2026")).isPresent());
  }

  @Test
  @DisplayName("the directory itself refuses to delete or demote the last administrator")
  void directoryKeepsTheLastAdministrator() {
    InMemoryUserDirectory dir = new InMemoryUserDirectory(PasswordHashingServices.defaults());
    User root = dir.createUser("root", "Root-pass-2026", "Root",
        EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)).getOrThrow();
    User user = dir.createUser("ivan", "Ivan-pass-2026", "Ivan",
        EnumSet.of(AuthorizationRole.USER)).getOrThrow();
    List<User> before = dir.all().sorted((a, b) -> Long.compare(a.id(), b.id())).toList();

    assertEquals(UserDirectoryError.LAST_ADMINISTRATOR, errorOf(dir.deleteUser(root.id())));
    assertEquals(UserDirectoryError.LAST_ADMINISTRATOR,
        errorOf(dir.revokeRole(root.id(), AuthorizationRole.ADMIN)));

    assertEquals(before, dir.all().sorted((a, b) -> Long.compare(a.id(), b.id())).toList());
    assertEquals(root, dir.findById(root.id()).orElseThrow());
    assertEquals(user, dir.findById(user.id()).orElseThrow());
    assertTrue(dir.hasAnyAdministrator());
    assertEquals(UserDirectoryError.UNKNOWN_USER, errorOf(dir.deleteUser(999L)));
  }

  @Test
  @DisplayName("ids are never reused: a new account gets an id above every id ever issued")
  void idsAreNeverReused() {
    InMemoryUserDirectory dir = new InMemoryUserDirectory(PasswordHashingServices.defaults());
    dir.createUser("root", "Root-pass-2026", "Root", EnumSet.of(AuthorizationRole.ADMIN)).getOrThrow();
    dir.createUser("judy", "Judy-pass-2026", "Judy", EnumSet.of(AuthorizationRole.USER)).getOrThrow();
    User highest = dir.createUser("ken", "Ken-pass-2026", "Ken",
        EnumSet.of(AuthorizationRole.USER)).getOrThrow();
    assertTrue(dir.deleteUser(highest.id()).isSuccess());

    User next = dir.createUser("lena", "Lena-pass-2026", "Lena",
        EnumSet.of(AuthorizationRole.USER)).getOrThrow();
    assertTrue(next.id() > highest.id(), next.id() + " must be above " + highest.id());
  }

  @Test
  @DisplayName("twenty concurrent creations get twenty different ids")
  void concurrentCreationsGetDistinctIds() throws Exception {
    InMemoryUserDirectory dir = new InMemoryUserDirectory(PasswordHashingServices.defaults());
    ExecutorService pool = Executors.newFixedThreadPool(20);
    try {
      List<Callable<Long>> tasks = new ArrayList<>();
      for (int i = 0; i < 20; i++) {
        String name = "parallel-" + i;
        tasks.add(() -> dir.createUser(name, "Parallel-pass-2026", name,
            EnumSet.of(AuthorizationRole.USER)).getOrThrow().id());
      }
      Set<Long> ids = new TreeSet<>();
      for (Future<Long> id : pool.invokeAll(tasks)) {
        ids.add(id.get());
      }
      assertEquals(20, ids.size(), ids.toString());
      assertEquals(20L, dir.all().count());
    } finally {
      pool.shutdownNow();
    }
  }

  private static int loginStatus(String username, String password) throws Exception {
    return http.post("/api/auth/login",
        "{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}", null).status();
  }

  private static long idOf(String whoami) {
    Matcher m = WHOAMI_ID.matcher(whoami);
    assertTrue(m.find(), whoami);
    return Long.parseLong(m.group(1));
  }

  private static int occurrences(String text, String part) {
    int count = 0;
    for (int at = text.indexOf(part); at >= 0; at = text.indexOf(part, at + 1)) {
      count++;
    }
    return count;
  }

  private static UserDirectoryError errorOf(Result<User, UserDirectoryError> result) {
    return result.fold(user -> null, error -> error);
  }
}
